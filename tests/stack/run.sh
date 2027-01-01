#!/usr/bin/env bash
# ============================================================================
# The whole product on separate machines, with real tunnels
# ============================================================================
# Six systemd containers on one network: a control plane, three nodes, a
# customer, and "net", which stands in for the internet.
#
# Real here: WireGuard in the kernel, nftables, ufw, certbot against Pebble
# (Let's Encrypt's test CA), Quad9 over TLS, IPv6 through the tunnel, reboots.
# Pretend: the blockchain (tests/emulation/fake_explorer.py), the IPv6
# internet, and the three countries.
#
#   sudo modprobe wireguard
#   ./tests/stack/run.sh             install.sh by hand on each machine
#   ./tests/stack/run.sh launch      scripts/launch.sh, from a seventh one
#   APK=x.apk ./tests/stack/run.sh android
#                                    by hand, and the customer is the Android
#                                    app on the emulator adb is connected to
#
# Needs docker, go, python3 and a kernel with WireGuard and IPv6. It creates
# and removes containers named ztv-* and a network named ztv-wan.
set -uo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"
WORK="$(mktemp -d)"
DOMAIN=0trustvpn.com
NODES="zur rey buc"
SITE4=198.51.100.7
SITE6=2001:db8:ffff::7
HOW="${1:-by-hand}"
declare -A V4=([cp]=10 [zur]=11 [rey]=12 [buc]=13 [net]=50 [cust]=100)
[[ "$HOW" == launch ]] && V4[pc]=60
FAILED=0

on()    { local c=$1; shift; docker exec "ztv-$c" bash -c "$*"; }
check() { # name, expected, actual
    if [[ "$2" == "$3" ]]; then echo "  PASS  $1"
    else echo "  FAIL  $1 (wanted '$2', got '$3')"; FAILED=$((FAILED + 1)); fi
}
step()  { echo; echo "== $*"; }
die()   { echo "  FAIL  $*"; exit 1; }
logs()  {
    for f in "$WORK"/*.log; do echo "--- $f"; tail -40 "$f"; done
    for c in "${!V4[@]}"; do
        echo "--- $c"; on "$c" 'systemctl --failed --no-legend; journalctl _TRANSPORT=stdout -p info -n 40 --no-pager -o cat
            grep -B12 -iE "error" /var/log/apt/term.log | tail -40' || true
    done
}
cleanup() {
    local rc=$?
    (( rc == 0 )) || logs
    for c in "${!V4[@]}"; do docker rm -f "ztv-$c"; done >/dev/null 2>&1
    docker network rm ztv-wan >/dev/null 2>&1
}
trap cleanup EXIT

# --------------------------------------------------------------- machines ----
step "machines"
docker build -q -t ztv-vps - >/dev/null <<'D' || die "the machine image did not build"
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    systemd systemd-sysv systemd-resolved dbus openssh-server ca-certificates \
    curl iproute2 iputils-ping dnsutils sudo git python3 >/dev/null
RUN rm -f /usr/sbin/policy-rc.d
CMD ["/sbin/init"]
D
docker network create --ipv6 --subnet 203.0.113.0/24 --subnet 2001:db8:77::/64 \
    ztv-wan >/dev/null || die "no network"
for c in "${!V4[@]}"; do
    docker run -d --privileged --cgroupns=host --name "ztv-$c" --hostname "$c" \
        --network ztv-wan --ip "203.0.113.${V4[$c]}" --ip6 "2001:db8:77::${V4[$c]}" \
        --add-host $DOMAIN:203.0.113.10 --add-host www.$DOMAIN:203.0.113.10 \
        --add-host acme.test:203.0.113.50 --add-host api6.ipify.org:$SITE6 \
        --add-host api.ipify.org:$SITE4 --tmpfs /run --tmpfs /run/lock \
        -v /sys/fs/cgroup:/sys/fs/cgroup:rw -v "$ROOT:/src:ro" \
        ztv-vps >/dev/null || die "could not start $c"
done
sleep 4

# "net" is every machine's router. It answers for the pretend addresses itself
# and passes the rest to the real internet.
( cd client && CGO_ENABLED=0 go build -o "$WORK/0trust" ./cmd/0trust \
    && CGO_ENABLED=0 go build -o "$WORK/0trust-obfs" ./cmd/0trust-obfs ) \
    || die "the client did not build"
GOBIN="$WORK" go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.3 \
    || die "pebble did not build"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=stack test CA" \
    -keyout "$WORK/ca.key" -out "$WORK/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=acme.test" \
    -keyout "$WORK/s.key" -out "$WORK/s.csr" 2>/dev/null
openssl x509 -req -in "$WORK/s.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" \
    -CAcreateserial -days 2 -out "$WORK/s.crt" 2>/dev/null \
    -extfile <(echo "subjectAltName=DNS:acme.test,DNS:api.ipify.org,DNS:api6.ipify.org")
cat > "$WORK/site.py" <<'P'
"""Tells a visitor the address they came from, over http and https."""
import http.server, socket, ssl, sys, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        big = b"x" * {"/big": 5_000_000, "/huge": 400_000_000}.get(self.path, 0)
        body = big or self.client_address[0].removeprefix("::ffff:").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a): pass
class S(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("/root/s.crt", "/root/s.key")
secure = S(("::", 443), H)
secure.socket = tls.wrap_socket(secure.socket, server_side=True)
threading.Thread(target=secure.serve_forever, daemon=True).start()
S(("::", 80), H).serve_forever()
P
cat > "$WORK/chain.py" <<'P'
"""The emulation suite's explorer, plus POST /<address>/<sats> to pay one."""
import sys
sys.path.insert(0, "/src/tests/emulation")
import fake_explorer as f
from http.server import ThreadingHTTPServer
class H(f.H):
    def do_POST(self):
        _, address, sats = self.path.split("/")
        f.pay(address, int(sats))
        self._json(200, {"ok": True})
ThreadingHTTPServer(("0.0.0.0", 8097), H).serve_forever()
P
echo '{"pebble":{"listenAddress":"0.0.0.0:14000","managementListenAddress":"0.0.0.0:15000",
"certificate":"/root/s.crt","privateKey":"/root/s.key","httpPort":80,"tlsPort":443}}' \
    > "$WORK/pebble.json"
for f in pebble pebble.json s.crt s.key site.py chain.py; do
    docker cp -q "$WORK/$f" ztv-net:/root/ || die "copy $f"
done
on net "ip addr add $SITE4/32 dev eth0; ip -6 addr add $SITE6/128 dev eth0
    ip -6 route replace unreachable default metric 1   # the real one is not reachable from here
    sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
        net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0
    systemd-run -q --unit site python3 /root/site.py
    systemd-run -q --unit chain python3 /root/chain.py
    # Left alone it refuses one request in twenty, to try the client's retry,
    # and certbot retries only once.
    systemd-run -q --unit pebble -E PEBBLE_WFE_NONCEREJECT=0 /root/pebble -config /root/pebble.json
    sleep 3; systemctl is-active site chain pebble" || die "the pretend internet did not start"
docker cp -q "$WORK/ca.crt" ztv-net:/usr/local/share/ca-certificates/lab.crt
on net "update-ca-certificates >/dev/null 2>&1; curl -fsS https://acme.test:15000/roots/0" \
    > "$WORK/le.crt" || die "no root certificate from pebble"

# A real VPS shares no network with the customer or the other nodes, so leave
# only the route to the router and the default through it.
routes() {
    on "$1" "ip route replace 203.0.113.50 dev eth0; ip route replace default via 203.0.113.50
        ip route del 203.0.113.0/24 dev eth0 2>/dev/null
        ip -6 route replace 2001:db8:77::50 dev eth0
        ip -6 route replace default via 2001:db8:77::50; true"
}
for c in cp $NODES cust ${V4[pc]:+pc}; do
    for f in ca le; do docker cp -q "$WORK/$f.crt" "ztv-$c:/usr/local/share/ca-certificates/$f.crt"; done
    on "$c" "update-ca-certificates >/dev/null 2>&1; cp -r /src /root/r; chown -R root: /root/r; mkdir -p ~/.config/letsencrypt
        echo 'server = https://acme.test:14000/dir' > ~/.config/letsencrypt/cli.ini"
    routes "$c"
done

# ----------------------------------------------------------- installing ----
step "installing, $HOW"
ZPUB="$(python3 - <<'P'
import secrets, sys
sys.path[:0] = ["tests/emulation", "api"]
import harness
# A new wallet, because the real explorer knows the well-known test ones.
print(harness.account_zpub_from_mnemonic(secrets.token_hex(16)))
P
)" || die "no test wallet"
by_hand() {
    on cp "cd /root/r && ./scripts/check-wallet.sh --pin $ZPUB >/dev/null \
        && ./scripts/install.sh --mode production --domain $DOMAIN --email ops@example.com \
           --wallet $ZPUB --non-interactive" > "$WORK/cp.log" 2>&1 || die "install.sh --mode production"
    for r in $NODES; do
        token="$(on cp "sudo -u 0trust python3 /opt/0trust/api/mint-provision-token.py \
            --region $r --role both --uses 20 --ttl 86400" | awk '/--provision-token/ {print $2}')"
        arch="$(on "$r" "dpkg --print-architecture; mkdir -p /root/r/client/dist")"
        docker cp -q "$WORK/0trust-obfs" "ztv-$r:/root/r/client/dist/0trust-obfs-linux-$arch"
        spare=""; [[ "$r" == buc ]] && spare="--extra-ip 203.0.113.23"
        on "$r" "cd /root/r && ./scripts/install.sh --mode node --control-url https://$DOMAIN \
            --region $r --role both --wg-port 51820 --obfs-port 443 $spare \
            --provision-token $token --non-interactive" > "$WORK/$r.log" 2>&1 \
            || die "install.sh --mode node on $r"
    done
}
launch() {
    on pc "export DEBIAN_FRONTEND=noninteractive; apt-get install -y -qq age gpg >/dev/null 2>&1
        mkdir -p ~/.0trust-launch; ssh-keygen -q -t ed25519 -N '' -f ~/.0trust-launch/id_ed25519
        cd /root/r && ./scripts/check-wallet.sh --pin $ZPUB >/dev/null
        printf '%s\n' DOMAIN=$DOMAIN EMAIL=ops@example.com CONTROL=203.0.113.10 \
            NODE_ZUR=203.0.113.11 NODE_REY=203.0.113.12 NODE_BUC=203.0.113.13 \
            SPARE_BUC=203.0.113.23 WALLET_BTC=$ZPUB > ~/.0trust-launch/launch.conf" || die "the operator's computer"
    key="$(on pc "cat ~/.0trust-launch/id_ed25519.pub")"
    for c in cp $NODES; do
        on "$c" "mkdir -p ~/.ssh; chmod 700 ~/.ssh; echo '$key' >> ~/.ssh/authorized_keys
            systemctl start ssh"
    done
    on pc "cd /root/r && ./scripts/launch.sh --plan" > "$WORK/plan.log" 2>&1 || die "launch.sh --plan"
    check "a dry run changes nothing" "" "$(on cp "ls /etc/0trust /opt/0trust-src 2>/dev/null")"
    # The published relay can be older than this checkout.
    arch="$(on pc "mkdir -p /root/relay; dpkg --print-architecture")"
    docker cp -q "$WORK/0trust-obfs" "ztv-pc:/root/relay/0trust-obfs-linux-$arch"
    on pc "cd /root/r && RELAY_DIR=/root/relay ./scripts/launch.sh" 2>&1 | tee "$WORK/launch.log"
    if [[ "${PIPESTATUS[0]}" != 0 ]]; then
        on pc "tail -n 60 ~/.0trust-launch/logs/control.log"
        die "launch.sh"
    fi
    # What an operator does to update: customers must not notice.
    keys="$(for r in $NODES; do on "$r" "wg show wg0 public-key"; done)"
    on pc "cd /root/r && RELAY_DIR=/root/relay ./scripts/launch.sh" > "$WORK/again.log" 2>&1 || die "launch.sh, a second time"
    check "a second run keeps every node's key" "$keys" \
        "$(for r in $NODES; do on "$r" "wg show wg0 public-key"; done)"
}
android() { by_hand; }
"${HOW//-/_}"
for r in $NODES; do
    check "$r runs WireGuard in the kernel" wireguard \
        "$(on "$r" "ip -d link show wg0 | grep -om1 wireguard; pgrep -a wireguard-go")"
done
on cp "echo NODE_RPC_BTC=http://203.0.113.50:8097 >> /etc/0trust/api.env
    echo ZTV_PRICE_API=http://203.0.113.50:8097/0/public/Ticker >> /etc/0trust/api.env
    systemctl restart 0trust-api"
serial() { on cp "echo | openssl s_client -connect 127.0.0.1:443 -servername $DOMAIN 2>/dev/null | openssl x509 -noout -serial"; }
first="$(serial)"
on cp "certbot renew --force-renewal" > "$WORK/renew.log" 2>&1; sleep 2
check "a renewed certificate is the one nginx serves" yes \
    "$([[ -n "$first" && "$(serial)" != "$first" ]] && echo yes || echo no)"

sleep 35     # one heartbeat, which is how the control plane learns about IPv6

# --------------------------------------------------------------- customer ----
cat > "$WORK/trial.py" <<'P'
"""Sign up for the free trial the way the web page does."""
import hashlib, itertools, json, urllib.request
def call(path, body=None):
    r = urllib.request.Request("https://0trustvpn.com/api/v1" + path,
                               json.dumps(body).encode() if body else None,
                               {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=20))
c = call("/trial/challenge")
for i in itertools.count():
    h = hashlib.sha256(f"{c['nonce']}:{i}".encode()).digest()
    if int.from_bytes(h, "big") >> (256 - c["bits"]) == 0:
        break
c["solution"] = str(i)
print(call("/trial", {k: c[k] for k in ("nonce", "expires_at", "signature", "solution")})["token"])
P
docker cp -q "$WORK/trial.py" ztv-cust:/root/
if [[ "$HOW" == android ]]; then
    token="$(on cust "python3 /root/trial.py")" || die "no free trial"
    # "net" answers for the pretend internet; the phone gets there through a
    # node or not at all.
    python3 tests/stack/android.py "$APK" "$WORK/le.crt" "$token" || die "the Android app"
    exit "$(( FAILED > 0 ))"
fi
step "customer"
docker cp -q "$WORK/0trust" ztv-cust:/usr/local/bin/0trust
on cust "export DEBIAN_FRONTEND=noninteractive
    apt-get install -y -qq wireguard-tools iptables nftables >/dev/null 2>&1
    umount /etc/resolv.conf; mkdir -p /etc/systemd/resolved.conf.d
    printf '[Resolve]\nDNS=9.9.9.9\n' > /etc/systemd/resolved.conf.d/x.conf
    systemctl enable --now systemd-resolved; systemctl restart systemd-resolved
    ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf" >/dev/null 2>&1
cat > "$WORK/dns.py" <<'P'
"""Ask the node's resolver for fresh names and count packets leaving on UDP 53."""
import socket, subprocess, threading, uuid
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind(("eth0", 0))
s.settimeout(4)
answers = []
def ask():
    for _ in range(3):
        answers.append(subprocess.run(
            ["dig", "+time=3", "+tries=1", "@10.64.0.1", f"{uuid.uuid4().hex}.example.com"],
            capture_output=True, text=True).stdout)
threading.Thread(target=ask).start()
clear = 0
try:
    while True:
        p = s.recv(2048)
        # IPv4, UDP, to port 53
        clear += p[12:14] == b"\x08\x00" and p[23] == 17 and p[36:38] == b"\x00\x35"
except TimeoutError:
    pass
print("answered" if all("NXDOMAIN" in a or "NOERROR" in a for a in answers) and answers
      else "no answer", clear)
P
on cust "python3 /root/trial.py | 0trust login" || die "the free trial did not log in"

seen4() { on cust "curl -s -m8 http://$SITE4/ || echo dead"; }
seen6() { on cust "curl -s -m8 'http://[$SITE6]/' || echo dead"; }
through() { # name, exit region
    check "$1: a website sees the exit" "203.0.113.${V4[$2]}" "$(seen4)"
    check "$1: over IPv6 too" "2001:db8:77::${V4[$2]}" "$(seen6)"
    check "$1: names resolve through the node" ok \
        "$(on cust "getent ahostsv4 quad9.net >/dev/null && echo ok || echo dead")"
    check "$1: a 5 MB page loads" 5000000 \
        "$(on cust "curl -s -m30 -o /dev/null -w '%{size_download}' http://$SITE4/big")"
}
connect() { on cust "timeout 90 0trust connect $*" > "$WORK/connect.log" 2>&1 \
    || { echo "  FAIL  0trust connect $*"; tail -8 "$WORK/connect.log"; FAILED=$((FAILED + 1)); }; }

check "before connecting, a website sees the customer" 203.0.113.100 "$(seen4)"
for r in $NODES; do connect "$r"; through "$r" "$r"; done
connect "zur --exit rey"; through "two hops" rey

step "stealth"
# "net" routes everything between the machines, so it sees what a network
# provider at either end would. A WireGuard packet starts with 1 to 4 and
# three zero bytes.
cat > "$WORK/spy.py" <<'P'
"""Count the UDP packets passing through that are recognizably WireGuard."""
import collections, socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0800))
s.bind(("eth0", 0)); s.settimeout(1)
seen, end = collections.Counter(), time.time() + 20
while time.time() < end:
    try: p = s.recv(2048)[14:]
    except TimeoutError: continue
    if p[9] == 17:
        u = p[(p[0] & 15) * 4 + 8:]
        seen["udp"] += 1
        seen["wireguard"] += len(u) >= 32 and 1 <= u[0] <= 4 and u[1:4] == b"\0\0\0"
print("udp" if seen["udp"] > 500 else "nothing", seen["wireguard"])
P
docker cp -q "$WORK/spy.py" ztv-net:/root/
spy() { # expected, name
    docker exec ztv-net python3 /root/spy.py > "$WORK/spy.txt" & local pid=$!
    sleep 1; on cust "0trust disconnect" >/dev/null; connect "$3"
    on cust "curl -s -m8 -o /dev/null http://$SITE4/big"
    wait $pid; check "$2" "$1" "$(cat "$WORK/spy.txt")"
}
path() { on cust "0trust status" | sed -n 's/.*transport *: *//p'; }
speed() { on cust "curl -s -m30 -o /dev/null -w '%{speed_download}' http://$SITE4/huge" \
    | awk -v n="$1" '{printf "        %s: %.0f Mbit/s\n", n, $1 * 8 / 1e6}'; }
spy "udp 0" "one hop: nothing on the wire is recognizable" buc
through "stealth" buc
check "stealth is on without being asked for" yes "$([[ "$(path)" == *"sealed UDP"* ]] && echo yes || path)"
speed "stealth"
spy "udp 0" "two hops: nor is anything between the nodes" "rey --exit zur"
through "stealth and two hops" zur
connect "--no-stealth zur"; through "plain WireGuard" zur
check "which status calls direct" yes "$([[ "$(path)" == direct* ]] && echo yes || path)"
speed "plain WireGuard"
docker exec ztv-net python3 /root/spy.py > "$WORK/spy.txt" & sleep 1
on cust "curl -s -m8 -o /dev/null http://$SITE4/big"; wait $!
check "and is recognizable, so the check above means something" yes \
    "$([[ "$(cut -d' ' -f2 "$WORK/spy.txt")" -gt 100 ]] && echo yes || cat "$WORK/spy.txt")"

# A network that lets no UDP out, first under a live tunnel and then from the
# start, and then one that blocks our website as well.
connect "--stealth zur"
on net "ip rule add from 203.0.113.100 ipproto udp blackhole pref 10"
for _ in $(seq 20); do [[ "$(path)" == *HTTPS* ]] && break; sleep 1; done
through "UDP cut under a live tunnel" zur
check "it moved to HTTPS by itself" yes "$([[ "$(path)" == *HTTPS* ]] && echo yes || path)"
speed "stealth over HTTPS"
on cust "0trust disconnect" >/dev/null
connect "rey --exit buc"; through "connecting where UDP is blocked, two hops" buc
on cust "0trust disconnect" >/dev/null
on net "ip rule add from 203.0.113.100 to 203.0.113.10 blackhole pref 11"
connect zur; through "and where our website is blocked too" zur
on net "ip rule del pref 10; ip rule del pref 11"

# A filter that slows UDP down instead of blocking it.
on cust "0trust disconnect" >/dev/null; connect zur
on cust "nft add table ip slow
    nft add chain ip slow in '{ type filter hook input priority 0; }'
    nft add rule ip slow in ip saddr 203.0.113.11 meta l4proto udp numgen random mod 100 '<' 25 drop"
for _ in $(seq 6); do
    on cust "curl -s -m10 -o /dev/null http://$SITE4/huge"
    [[ "$(path)" == *HTTPS* ]] && break
done
check "a quarter of UDP lost: it moved to HTTPS by itself" yes \
    "$([[ "$(path)" == *HTTPS* ]] && echo yes || path)"
through "where UDP is slowed down" zur
on cust "nft flush chain ip slow in"

# Either of a node's addresses can be on somebody's list.
for a in 203.0.113.13 203.0.113.23; do
    on net "ip rule add from 203.0.113.100 to $a blackhole pref 12"
    on cust "0trust disconnect" >/dev/null; connect buc; through "with $a blocked" buc
    on net "ip rule del pref 12"
done

on cust "0trust disconnect" >/dev/null; connect "--max-stealth zur"
through "maximum stealth" zur
check "which is HTTPS from the start" yes "$([[ "$(path)" == *HTTPS* ]] && echo yes || path)"
speed "maximum stealth"

# Outside the tunnel nothing may name us or look a name up, while connecting too.
cat > "$WORK/leak.py" <<'P'
"""Count this machine's lookups, and mentions of our name, outside the tunnel."""
import socket, time
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
s.bind(("eth0", 0)); s.settimeout(1)
packets = dns = named = 0
end = time.time() + 25
while time.time() < end:
    try: p = s.recv(65535)
    except TimeoutError: continue
    packets += 1
    named += b"0trust" in p
    if p[12:14] == b"\x08\x00" and p[23] in (6, 17):
        n = 14 + (p[14] & 15) * 4
        # port 53, or 853 for lookups over TLS
        dns += any(q in (b"\x00\x35", b"\x03\x55") for q in (p[n:n + 2], p[n + 2:n + 4]))
print("busy" if packets > 100 else "nothing seen", dns, named)
P
docker cp -q "$WORK/leak.py" ztv-cust:/root/
leaks() { # name, how to connect
    on cust "0trust disconnect" >/dev/null
    docker exec ztv-cust python3 /root/leak.py > "$WORK/leak.txt" & local pid=$!
    sleep 1; connect "$2"
    on cust "getent ahostsv4 example.com; curl -s -m8 -o /dev/null http://$SITE4/big" >/dev/null
    wait $pid
    check "$1: no lookup and no mention of us outside the tunnel" "busy 0 0" "$(cat "$WORK/leak.txt")"
}
leaks "maximum stealth" "--max-stealth zur"
leaks "stealth" "--stealth zur"
check "a stranger finds an ordinary web server" "200 nginx/1.24.0 (Ubuntu)" \
    "$(on cust "curl -sk -m8 -o /dev/null -w '%{http_code} %header{server}' https://203.0.113.11/")"
on cust "0trust disconnect" >/dev/null; connect zur; through "back on an open network" zur

step "nothing leaks"
connect zur
docker cp -q "$WORK/dns.py" ztv-zur:/root/
check "the node looks names up, and never in the clear" "answered 0" "$(on zur "python3 /root/dns.py")"

# --------------------------------------------------------------- payments ----
step "payments"
expires() { on cp "sqlite3 /var/lib/0trust/0trust.db 'select max(expires_at) from accounts'"; }
pay() { # share of the price
    local out address amount
    out="$(on cust "0trust topup --months 1")"
    address="$(awk '$1=="address" {print $2}' <<<"$out")"
    amount="$(awk '$1=="amount" {print $2}' <<<"$out")"
    on net "curl -s -XPOST http://127.0.0.1:8097/$address/$(python3 -c "print(round($amount*1e8*$1))")" >/dev/null
    on cp "systemctl start 0trust-poll"
}
t0="$(expires)"; pay 0.5
check "half the price buys nothing" "$t0" "$(expires)"
pay 1
check "a paid month is added to the trial" "$((t0 + 30 * 86400))" "$(expires)"
through "the tunnel survived paying" zur

# ---------------------------------------------------------------- reboots ----
step "reboots"
docker restart -t 10 ztv-zur >/dev/null; sleep 3; routes zur
for _ in $(seq 24); do
    sleep 5
    [[ "$(on zur "systemctl is-active 0trust-meshd 0trust-obfs dnsmasq stubby" | sort -u)" == active ]] && break
done
on cust "0trust disconnect" >/dev/null 2>&1; connect zur; through "a rebooted node" zur
docker restart -t 10 ztv-cp >/dev/null; sleep 12; routes cp
check "the control plane comes back by itself" active \
    "$(on cp "systemctl is-active nginx 0trust-api 0trust-poll.timer" | sort -u)"
check "a control plane reboot does not cut the customer off" 203.0.113.11 "$(seen4)"
connect buc; through "after the control plane rebooted" buc
on cust "0trust disconnect" >/dev/null
check "after disconnecting, a website sees the customer" 203.0.113.100 "$(seen4)"

step "privacy checks"
for c in cp $NODES; do
    on "$c" "cd /root/r && ./scripts/audit-verify.sh" > "$WORK/audit-$c.log" 2>&1
    # These addresses belong to no country, so that one check cannot pass here.
    check "audit-verify.sh passes on $c" "" \
        "$(grep 'FAIL' "$WORK/audit-$c.log" | grep -vE 'juris-public-ip-geolocate|PASS:|Any FAIL' | awk '{print $1}' | tr '\n' ' ')"
    check "audit-verify.sh ran on $c" yes "$(grep -q 'PASS:' "$WORK/audit-$c.log" && echo yes || echo no)"
done

echo; echo "  $FAILED failed"
exit "$(( FAILED > 0 ))"
