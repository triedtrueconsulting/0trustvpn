#!/usr/bin/env python3
"""
The stealth transport and the post-quantum key exchange, with real packets.

Stealth is a claim: that a network watching this connection cannot tell it is
WireGuard, and that it gets through where UDP is blocked. Someone who needs a
VPN to reach the internet is choosing on it, so nothing here is checked by
reading source. The real 0trust-obfs is started, the real client relay is
driven through a box in the middle that records or blocks what it sees, and
the Android app's own copy of the transport is compiled and driven the same
way.
"""
import base64, json, os, re, select, socket, sqlite3, ssl, struct, subprocess, sys, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H

FAIL, PASS, NOTRUN = [], [], []
def check(n, ok, d=""):
    (PASS if ok else FAIL).append(n)
    print(("  PASS  " if ok else "  FAIL  ") + n + ("" if ok else f"\n          {d}"))

def notrun(n, why):
    """
    A check that could not run, recorded so it cannot read as a pass.

    Section [9] is the ONLY thing anywhere that executes the Android app's
    own copy of the obfuscated transport, and it needs a Kotlin compiler it
    has to fetch. When that fetch fails the honest outcome is neither PASS
    nor FAIL — but a bare `69 passed, 0 failed` reads as the former, which
    is precisely the SKIP-standing-in-for-a-pass shape CLAUDE.md warns
    about. The summary names it instead.
    """
    NOTRUN.append(n)
    print(f"  ----  {n}\n          NOT RUN: {why}")

EMU = os.path.dirname(os.path.abspath(__file__))
TMP = H.tempdir("0trust-obfs-")
DB = os.path.join(TMP, "0trust.db")
sys.path.insert(0, os.path.join(H.REPO, "api"))
os.environ["ZTV_DB_PATH"] = DB
import main as api_main; api_main.init_db()
H.boot(DB)

PROCS = []


k32 = H.genkey


def mint(region="zur", role="both", uses=5):
    import hashlib, secrets
    token = "ztvp-" + secrets.token_urlsafe(18)
    now = int(time.time())
    c = sqlite3.connect(DB, isolation_level=None)
    c.execute("""INSERT INTO provision_tokens
                   (token_hash, region, role, created_at, expires_at, max_uses)
                 VALUES (?,?,?,?,?,?)""",
              (hashlib.sha256(token.encode()).hexdigest(), region, role,
               now, now + 3600, uses))
    c.close()
    return token


def provision(region, ip, wg_port=51820, obfs_port=0, obfs_key="", role="both", **more):
    body = {"pubkey": k32(), "public_ip": ip, "region": region, "role": role,
            "wg_port": wg_port, "obfs_port": obfs_port, "obfs_key": obfs_key, **more}
    return H.call("POST", "/api/v1/node/provision", body,
                  headers={"X-Provision-Token": mint(region, role)})


def free_port():
    """Free for UDP and TCP, and outside the range the relay treats as entry
    ports."""
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u, \
                socket.socket() as t:
            u.bind(("127.0.0.1", 0))
            p = u.getsockname()[1]
            try:
                t.bind(("127.0.0.1", p))
            except OSError:
                continue
        if not 52000 <= p <= 59999:
            return p


def wg_echo(port):
    """A stand-in for the node's WireGuard listener: echo with a marker."""
    import threading
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sk.bind(("127.0.0.1", port))
    def loop():
        while True:
            try:
                d, a = sk.recvfrom(65535)
            except OSError:
                return
            sk.sendto(b"PONG:" + d, a)
    t = threading.Thread(target=loop, daemon=True); t.start()
    return sk


class Middlebox:
    """The network between a customer and a node: one port for UDP and TCP,
    recording both, and able to drop the UDP."""

    def __init__(self, to):
        self.to, self.port = ("127.0.0.1", to), free_port()
        self.udp_out, self.tcp_out, self.block = [], [], False
        self.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.front.bind(("127.0.0.1", self.port))
        self.back = {}
        self.tcp = socket.socket()
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", self.port)); self.tcp.listen(16)
        for f in (self._udp, self._accept):
            threading.Thread(target=f, daemon=True).start()

    def _udp(self):
        while True:
            d, a = self.front.recvfrom(65535)
            if self.block:
                continue
            self.udp_out.append(d)
            if a not in self.back:
                b = self.back[a] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                b.connect(self.to)
                threading.Thread(target=self._reply, args=(b, a), daemon=True).start()
            self.back[a].send(d)

    def _reply(self, b, a):
        while True:
            try:
                d = b.recv(65535)
            except OSError:
                continue
            if not self.block:
                self.front.sendto(d, a)

    def _accept(self):
        while True:
            c, _ = self.tcp.accept()
            up = socket.create_connection(self.to)
            seen = bytearray(); self.tcp_out.append(seen)
            threading.Thread(target=self._pipe, args=(c, up, seen), daemon=True).start()
            threading.Thread(target=self._pipe, args=(up, c, None), daemon=True).start()

    @staticmethod
    def _pipe(a, b, seen):
        try:
            while d := a.recv(65535):
                if seen is not None:
                    seen += d
                b.sendall(d)
        except OSError:
            pass
        for x in (a, b):
            try: x.shutdown(socket.SHUT_RDWR)
            except OSError: pass


HANDSHAKE = b"\x01\0\0\0" + b"handshake".ljust(144, b"\0")

def ask(port, msg=HANDSHAKE, tries=1, wait=6.0):
    """Send one datagram to a relay's loopback port and return the answer."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
        c.settimeout(wait)
        for _ in range(tries):
            c.sendto(msg, ("127.0.0.1", port))
            try:
                return c.recv(65535)
            except OSError:
                pass
    return b""

def tls_get(port, path, extra=""):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), 5) as raw, \
            ctx.wrap_socket(raw) as c:
        c.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n{extra}Connection: close\r\n\r\n".encode())
        out = b""
        try:
            while d := c.recv(4096):
                out += d
        except (OSError, ssl.SSLError):
            pass
        return c.version(), out.decode(errors="replace")


try:
    print("[1] building the two binaries the node and the client actually run")
    dist = os.path.join(TMP, "dist"); os.makedirs(dist)
    env = {**os.environ, "CGO_ENABLED": "0"}
    for pkg, out in (("./cmd/0trust-obfs", "0trust-obfs"), ("./cmd/0trust", "0trust")):
        r = subprocess.run(["go", "build", "-o", os.path.join(dist, out), pkg],
                           cwd=os.path.join(H.REPO, "client"), env=env,
                           capture_output=True, text=True, timeout=300)
        check(f"{out} builds", r.returncode == 0, r.stderr[-500:])
    OBFS = os.path.join(dist, "0trust-obfs")

    def helper(*a, **kw):
        r = subprocess.run([OBFS, *a], capture_output=True, text=True, timeout=30, **kw)
        return r.stdout.split()

    PIN, CERT = helper("-new-cert", "static.example-hosting.net")
    ZUR_EK, ZUR_SEED = helper("-new-kem")

    print("\n[2] the control plane advertises a relay only where one exists")
    OBFS_KEY = k32()
    st, b = provision("zur", "203.0.113.10", wg_port=51820,
                      obfs_port=443, obfs_key=OBFS_KEY, tls_pin=PIN,
                      tls_host="static.example-hosting.net", kem_ek=ZUR_EK)
    check("a node enrols with a relay", st == 200, (st, b))
    ZUR = b
    st, b = provision("rey", "203.0.113.20", wg_port=51820)
    check("and one without", st == 200, (st, b))

    tok, _ = H.paid_account(1)
    st, j = H.call("POST", "/api/v1/wg/register",
                   {"pubkey": k32(), "device_name": "laptop", "region": "zur"},
                   headers={"X-Account-Token": tok})
    check("register succeeds", st == 200, (st, j))
    ob = (j or {}).get("obfuscation")
    check("the zur config carries an obfuscation block", bool(ob), j)
    if ob:
        check("it names the relay's endpoint, not the tunnel's",
              ob["endpoint"] == "203.0.113.10:443", ob)
        check("it hands over the node's key", ob["key"] == OBFS_KEY, ob)
        check("the forwarding target is the node's own loopback",
              ob["target"] == "127.0.0.1:51820", ob)
        check("and the MTU leaves room for what sealing adds",
              j["mtu"] - ob["mtu"] >= 37,
              f"plain {j['mtu']} vs stealth {ob['mtu']}")
        check("and what the HTTPS path needs",
              (ob["kind"], ob["tls_pin"], ob["tls_host"]) ==
              ("relay2", PIN, "static.example-hosting.net"), ob)

    _, j2 = H.call("POST", "/api/v1/wg/register",
                   {"pubkey": k32(), "device_name": "phone", "region": "rey"},
                   headers={"X-Account-Token": tok})
    check("a node with no relay advertises none", j2.get("obfuscation") is None,
          "a client told to use a relay that is not there gets a tunnel that "
          "never handshakes")

    _, j3 = H.call("POST", "/api/v1/wg/register",
                   {"pubkey": k32(), "device_name": "multi", "region": "zur",
                    "exit_region": "rey"},
                   headers={"X-Account-Token": tok})
    ob3 = j3.get("obfuscation")
    entry_port = j3["peers"][0]["endpoint"].rsplit(":", 1)[1]
    check("multi-hop points the relay at the device's ENTRY port",
          bool(ob3) and ob3["target"] == f"127.0.0.1:{entry_port}",
          f"peer {j3['peers'][0]['endpoint']} vs target {ob3 and ob3['target']} "
          "— the relay's allowlist is keyed on exactly this port")

    print("\n[2b] spare addresses")
    spare = [{"ip": f"198.51.100.{i}", "tls_pin": k32(), "tls_host": ""} for i in range(1, 7)]
    st, _ = provision("fra", "203.0.113.40", wg_port=51820, obfs_port=443,
                      obfs_key=k32(), tls_pin=PIN, relays=spare)
    check("a node enrols with six", st == 200, st)
    told = []
    for _ in range(8):
        t, _ = H.paid_account(1)
        for key in (k32(), k32()):
            _, r_ = H.call("POST", "/api/v1/wg/register",
                           {"pubkey": key, "device_name": "x", "region": "fra"},
                           headers={"X-Account-Token": t})
            o = r_["obfuscation"]
            told.append([o["endpoint"]] + [a["endpoint"] for a in o["others"]])
            check_plain = r_["peers"][0]["endpoint"]
    check("an account is told two of them and then the main one",
          all(len(set(t)) == 3 and t[2] == "203.0.113.40:443"
              and t[0].startswith("198.51.100.") for t in told), told)
    check("the same two on every device", all(a == b for a, b in zip(told[::2], told[1::2])), told)
    check("and not everybody the same ones", len({tuple(sorted(t)) for t in told}) > 1, told)
    check("plain WireGuard stays on the main address", check_plain == "203.0.113.40:51820", check_plain)
    by_ip = {s_["ip"]: s_["tls_pin"] for s_ in spare}
    check("each with its own certificate", all(
        a["tls_pin"] == by_ip[a["endpoint"].split(":")[0]] for a in o["others"][:1]), o)
    st, b = provision("fra", "203.0.113.41", obfs_port=443, obfs_key=k32(),
                      relays=[{"ip": "1.2.3.4; rm", "tls_pin": k32()}])
    check("something that is not an address is refused", st == 422, (st, b))
    sqlite3.connect(DB).executescript("DELETE FROM device_nodes WHERE node_id LIKE 'fra%';"
                                      "UPDATE mesh_nodes SET active = 0 WHERE region = 'fra';")

    print("\n[3] a half-configured relay is refused")
    for label, extra in (
        ("a port with no key",   {"obfs_port": 443}),
        ("a key with no port",   {"obfs_key": k32()}),
        ("the WireGuard port",   {"obfs_port": 51820, "obfs_key": k32()}),
        ("a key that is not base64", {"obfs_port": 443, "obfs_key": "!!!!"}),
        ("a 16-byte key", {"obfs_port": 443,
                           "obfs_key": base64.b64encode(os.urandom(16)).decode()}),
        ("a key exchange key that is not one", {"kem_ek": k32()}),
    ):
        st, b = provision("buc", "203.0.113.30", **extra)
        check(f"refused: {label}", st in (400, 422), (st, b))

    print("\n[4] real packets, and what the network sees of them")
    wg_port, relay_port = free_port(), free_port()
    echo = wg_echo(wg_port)
    elsewhere_port = free_port()            # a service the relay was not told about
    elsewhere = wg_echo(elsewhere_port)
    # A stand-in for the control plane's own HTTPS port.
    control = socket.socket(); control.bind(("127.0.0.1", 0)); control.listen(4)
    def control_loop():
        while True:
            c, _ = control.accept()
            c.sendall(b"CONTROL:" + c.recv(100)); c.close()
    threading.Thread(target=control_loop, daemon=True).start()
    p = subprocess.Popen(
        [OBFS, "--listen", f"127.0.0.1:{relay_port}",
         "--wg-ports", f"{wg_port},52000-52009",
         "--control", "127.0.0.1:%d" % control.getsockname()[1]],
        env={**os.environ, "ZTV_OBFS_KEY": OBFS_KEY, "ZTV_OBFS_TLS": CERT},
        stdout=open(os.path.join(TMP, "relay.log"), "w"), stderr=subprocess.STDOUT)
    PROCS.append(p)
    H_up = time.time() + 10
    while time.time() < H_up:
        try:
            socket.create_connection(("127.0.0.1", relay_port), 1).close(); break
        except OSError:
            time.sleep(0.1)
    check("the relay is running", p.poll() is None,
          open(os.path.join(TMP, "relay.log")).read())

    # The client half, from the very package the CLI uses.
    probe_dir, probe_pkg = H.go_probe("relay", '''package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/0trust/cli/internal/obfs"
)

func main() {
	var hop obfs.Hop
	if err := json.Unmarshal([]byte(os.Args[1]), &hop); err != nil {
		panic(err)
	}
	r, err := obfs.NewRelay(hop)
	if err == nil {
		err = r.Start()
	}
	if err != nil {
		fmt.Println("ERR", err)
		os.Exit(1)
	}
	fmt.Println(r.Local.Port())
	io.Copy(io.Discard, os.Stdin)
	r.Close()
}
''')
    CLIENT = os.path.join(dist, "client-relay")
    r = subprocess.run(["go", "build", "-o", CLIENT, probe_pkg], env=env,
                       cwd=os.path.join(H.REPO, "client"),
                       capture_output=True, text=True, timeout=300)
    import shutil
    shutil.rmtree(probe_dir, ignore_errors=True)
    check("the client half builds", r.returncode == 0, r.stderr[-400:])

    def client_relay(node_port, port=None, **ep):
        """Start a client relay to a node; returns its loopback port."""
        hop = {"endpoint": f"127.0.0.1:{node_port}", "key": OBFS_KEY,
               "tls_pin": PIN, "tls_host": "static.example-hosting.net",
               "port": port or wg_port, **ep}
        q = subprocess.Popen([CLIENT, json.dumps(hop)], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, text=True)
        PROCS.append(q)
        return int(q.stdout.readline())

    def path_of(port):
        return ask(port, b"0trust path?", wait=1).decode()

    def settle(port, want, secs=10):
        end = time.time() + secs
        while time.time() < end and path_of(port) != want:
            time.sleep(0.1)
        return path_of(port)

    open_net = Middlebox(relay_port)
    c1 = client_relay(open_net.port)
    got = ask(c1)
    check("a WireGuard handshake completes the round trip", got == b"PONG:" + HANDSHAKE,
          got[:40])
    check("over UDP, the fast path", settle(c1, "path:udp") == "path:udp", path_of(c1))
    open_net.udp_out.clear()
    for _ in range(40):
        ask(c1)
    wire = [d for d in open_net.udp_out if len(d) < 1000]
    check("the network saw every packet", len(wire) >= 40, len(wire))
    sizes = {len(d) for d in wire}
    check("the same message is never the same size twice in a row for long",
          len(sizes) > 15,
          f"{sorted(sizes)} — WireGuard's handshake is always 148 bytes, and a "
          "fixed amount on top of a fixed size is still a signature")
    constant = [k for k in range(min(map(len, wire)))
                if len({d[k] for d in wire}) < 8]
    check("and no byte of it stays the same", not constant,
          f"positions {constant} hardly vary — that is what a filter matches")
    bulk = b"\x04\0\0\0" + os.urandom(1388)
    open_net.udp_out.clear()
    check("a full-size packet comes back whole", ask(c1, bulk) == b"PONG:" + bulk)
    check("with exactly the overhead the MTU leaves room for",
          [len(d) for d in open_net.udp_out if len(d) > 1300] == [len(bulk) + 37],
          [len(d) for d in open_net.udp_out])

    print("\n[5] a network that blocks UDP")
    blocked = Middlebox(relay_port); blocked.block = True
    t0 = time.time()
    c2 = client_relay(blocked.port)
    got = ask(c2)
    took = time.time() - t0
    check("the first handshake still gets through", got == b"PONG:" + HANDSHAKE, got[:40])
    check("in under four seconds", took < 4, f"{took:.1f}s")
    check("over HTTPS", path_of(c2) == "path:https", path_of(c2))
    check("a full-size packet too", ask(c2, bulk) == b"PONG:" + bulk)
    flow = bytes(blocked.tcp_out[0]) if blocked.tcp_out else b""
    check("which opens like a browser's TLS connection",
          flow[:3] == b"\x16\x03\x01" and b"static.example-hosting.net" in flow
          and b"\x02h2\x08http/1.1" in flow, flow[:80])
    check("with a post-quantum key share in it (X25519MLKEM768)",
          struct.pack(">HH", 0x11ec, 1216) in flow, "not offered")
    check("and nothing of what is inside", b"handshake" not in flow
          and b"websocket" not in flow and b"sid=" not in flow)

    # The laptop is carried from a network that passes UDP to one that does not.
    check("a tunnel already up moves over when UDP stops",
          ask(c1) == b"PONG:" + HANDSHAKE)
    open_net.block = True
    for _ in range(12):
        if ask(c1, wait=1.0) and path_of(c1) == "path:https":
            break
    check("by itself, within a dozen seconds", path_of(c1) == "path:https", path_of(c1))

    print("\n[6] strangers, probers and people with the key")
    ver, page = tls_get(relay_port, "/")
    check("a browser finds a web server nobody set up, over TLS 1.3",
          ver == "TLSv1.3" and page.startswith("HTTP/1.1 200") and "Welcome to nginx!" in page, page)
    check("and an ordinary 404 anywhere else",
          tls_get(relay_port, "/admin")[1].startswith("HTTP/1.1 404"))
    up = "Upgrade: websocket\r\nX-Mode: d\r\nCookie: sid=" + "A" * 64 + "\r\n"
    # Connection: close is already in the request, so this is a bad upgrade
    # twice over; what matters is that it looks like the page.
    check("a wrong password looks exactly like no password",
          tls_get(relay_port, "/", up)[1].split("\r\n\r\n")[1] ==
          page.split("\r\n\r\n")[1])
    c3 = client_relay(relay_port, tls_pin=helper("-new-cert", "x")[0])
    blocked_pin = Middlebox(relay_port); blocked_pin.block = True
    c4 = client_relay(blocked_pin.port, tls_pin=helper("-new-cert", "x")[0])
    check("a client refuses a certificate that is not the node's",
          ask(c4, wait=4) == b"" and path_of(c4) == "path:", path_of(c4))
    sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); sk.settimeout(1.5)
    sk.sendto(os.urandom(200), ("127.0.0.1", relay_port))
    for d in open_net.udp_out[-3:]:
        sk.sendto(d, ("127.0.0.1", relay_port))
    # A recorded probe, which the node answered the first time.
    fresh = Middlebox(relay_port); c5 = client_relay(fresh.port); settle(c5, "path:udp")
    probe_pkt = max(fresh.udp_out, key=len)
    sk.sendto(probe_pkt, ("127.0.0.1", relay_port))
    try:
        answered = sk.recvfrom(65535)[0]
    except socket.timeout:
        answered = b""
    sk.close()
    check("random bytes and replayed packets get no reply", not answered,
          "a reply tells a prober that something speaks here")
    # Every customer holds the relay key, so the port list is all that stands
    # between this and an open proxy with a published password.
    for label, box in (("UDP", relay_port), ("HTTPS", None)):
        if box is None:
            mb = Middlebox(relay_port); mb.block = True; box = mb.port
        c6 = client_relay(box, port=elsewhere_port)
        check(f"a port off the list gets nothing over {label}", ask(c6, wait=3) == b"",
              "the relay forwards anywhere it is asked to")

    print("\n[7] enrolment writes the relay's environment, and removes it")
    box = os.path.join(TMP, "box"); os.makedirs(box)
    root = os.path.join(box, "root")
    for d in ("etc/wireguard", "etc/0trust", "var/0trust", "etc/dnsmasq.d",
              "etc/nftables.d", "lib"):
        os.makedirs(os.path.join(root, d), exist_ok=True)
    for f in ("node-runtime.sh", "node-runtime-apply.sh"):
        shutil.copy(os.path.join(H.REPO, "scripts", f), os.path.join(root, "lib", f))
    os.chmod(os.path.join(root, "lib", "node-runtime-apply.sh"), 0o755)

    # ONE enrolment token, reused — that is what makes the second call a
    # reboot rejoining as the same node rather than a second box registering
    # at the same address. Minting a fresh token per call tested nothing
    # about turning the relay off, because the old row stayed behind
    # advertising it.
    boot_token = mint("buc", uses=5)

    def run_enroll(obfs_port, wg_port_=51820, ip="203.0.113.99", spares=""):
        envf = os.path.join(box, "node.env")
        open(envf, "w").write(
            f"CONTROL_URL={H.API}\nREGION=buc\nNODE_ROLE=both\n"
            f"WG_PORT={wg_port_}\nOBFS_PORT={obfs_port}\nEXTRA_IPS={spares}\n"
            f"ZTV_PROVISION_TOKEN={boot_token}\n")
        return subprocess.run(
            ["bash", os.path.join(H.REPO, "scripts", "node-enroll.sh")],
            capture_output=True, text=True, timeout=180, cwd=root,
            env={**os.environ,
                 "PATH": os.path.join(EMU, "bin") + ":" + os.environ["PATH"],
                 "STUB_LOG": os.path.join(box, "stub.log"), "STUB_STATE": root,
                 "ZTV_ROOT": root, "ZTV_NODE_ENV": envf, "ZTV_RELAY_BIN": OBFS,
                 "ZTV_LIBDIR": os.path.join(root, "lib"),
                 "ZTV_PUBLIC_IP": ip, "ZTV_NODE_IPV6": "false", "HOME": box})

    obfs_env = os.path.join(root, "etc/0trust/obfs.env")
    r = run_enroll(8443)
    check("enrolment with a relay succeeds", r.returncode == 0,
          (r.stdout + r.stderr)[-600:])
    check("it writes obfs.env", os.path.exists(obfs_env),
          (r.stdout + r.stderr)[-300:])
    if os.path.exists(obfs_env):
        txt = open(obfs_env).read()
        key_line = [l for l in txt.splitlines() if l.startswith("ZTV_OBFS_KEY=")]
        key_val = key_line[0].split("=", 1)[1] if key_line else ""
        check("with a real 32-byte key",
              len(base64.b64decode(key_val or "")) == 32, repr(key_val))
        check("listening on the configured port",
              "ZTV_OBFS_LISTEN=0.0.0.0:8443" in txt, txt)
        check("and an allowlist of this node's own ports only",
              "ZTV_OBFS_WG_PORTS=51820,52000-59999" in txt, txt)
        check("the file is root-only — the key must not be world-readable",
              oct(os.stat(obfs_env).st_mode)[-3:] == "600",
              oct(os.stat(obfs_env).st_mode))
        ev = dict(l.split("=", 1) for l in txt.splitlines() if "=" in l)
        c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
        row = c.execute("SELECT * FROM mesh_nodes WHERE public_ip='203.0.113.99'").fetchone()
        check("the certificate it serves is the one it published",
              row["tls_pin"] == ev["ZTV_OBFS_PIN"] and ev["ZTV_OBFS_TLS"], ev.get("ZTV_OBFS_PIN"))
        men = open(os.path.join(root, "etc/0trust/meshd.env")).read()
        seed = re.search(r"^ZTV_NODE_KEM_SEED=(.+)$", men, re.M)
        import pq
        box_ = pq.seal_for_node(row["kem_ek"], {"dev": "psk"})
        r2 = subprocess.run([OBFS, "-open-psks"], input=json.dumps(box_), text=True,
                            capture_output=True, env={"ZTV_NODE_KEM_SEED": seed.group(1) if seed else ""})
        check("and it holds the key to what is sealed for it",
              r2.returncode == 0 and json.loads(r2.stdout) == {"dev": "psk"}, r2.stderr)
        # The control plane must have been told the same port.
        row = [n for n in
               sqlite3.connect(DB).execute(
                   "SELECT obfs_port, obfs_key FROM mesh_nodes WHERE public_ip='203.0.113.99'")]
        check("and the control plane records the same port and key",
              bool(row) and row[0][0] == 8443 and row[0][1] == key_val,
              f"db={row} file_key={key_val[:12]}...")

    r = run_enroll(8443, spares="198.51.100.7,198.51.100.8")
    ev = dict(l.split("=", 1) for l in open(obfs_env).read().splitlines() if "=" in l)
    pins, certs = ev["ZTV_OBFS_PIN"].split(","), ev["ZTV_OBFS_TLS"].split(",")
    check("with spare addresses the relay listens on each by itself", r.returncode == 0 and
          ev["ZTV_OBFS_LISTEN"] == "203.0.113.99:8443,198.51.100.7:8443,198.51.100.8:8443",
          ev.get("ZTV_OBFS_LISTEN", r.stderr[-400:]))
    check("with a certificate for each", len(set(pins)) == len(set(certs)) == 3, pins)
    told = json.loads(sqlite3.connect(DB).execute(
        "SELECT relay_ips FROM mesh_nodes WHERE public_ip='203.0.113.99'").fetchone()[0])
    check("and the control plane knows them", [(t["ip"], t["tls_pin"]) for t in told] ==
          [("198.51.100.7", pins[1]), ("198.51.100.8", pins[2])], told)
    r = run_enroll(8443)
    check("taking them away takes them back", r.returncode == 0 and sqlite3.connect(DB).execute(
        "SELECT relay_ips FROM mesh_nodes WHERE public_ip='203.0.113.99'").fetchone()[0] is None)

    r = run_enroll(0)
    check("re-enrolling with the relay off succeeds", r.returncode == 0,
          (r.stdout + r.stderr)[-600:])
    check("and REMOVES the stale obfs.env", not os.path.exists(obfs_env),
          "the unit's ConditionPathExists keys on this file; leaving it would "
          "restart-loop a relay with a key the control plane no longer knows")
    row = [n for n in sqlite3.connect(DB).execute(
        "SELECT id, obfs_port FROM mesh_nodes WHERE public_ip='203.0.113.99'")]
    check("the reboot rejoined as ONE node, not a second row", len(row) == 1, row)
    check("and the control plane stops advertising the relay",
          len(row) == 1 and row[0][1] == 0,
          f"{row} — a stale advertisement sends every opted-in client to a "
          "port nothing is listening on")

    r = run_enroll(51820)
    check("enrolment refuses a relay port that is the WireGuard port",
          r.returncode != 0 and "WireGuard port" in (r.stdout + r.stderr),
          (r.stdout + r.stderr)[-300:])

    print("\n[8] the claims match what the code does")
    unit_raw = open(os.path.join(H.REPO, "systemd", "0trust-obfs.service")).read()
    # Comments stripped first. The previous version of this check read the
    # whole file and matched CAP_NET_ADMIN inside the comment EXPLAINING why
    # the unit does not have it — the same shape as grepping for
    # '--no-access-log' and finding the sentence above the flag.
    unit = "\n".join(l for l in unit_raw.splitlines()
                     if not l.lstrip().startswith("#"))
    check("the relay runs unprivileged, separately from meshd",
          "DynamicUser=yes" in unit and "CAP_NET_ADMIN" not in unit,
          "this parses bytes from strangers; it must not hold meshd's "
          "privileges over wg, nftables and routing")
    user = re.search(r"^User=(.+)$", unit, re.M)
    check("under a name systemd will allocate",
          user is not None and not user.group(1)[0].isdigit(),
          "a dynamic user whose name starts with a digit is refused, and the "
          "relay then never starts")
    enrol = [l.strip() for l in open(os.path.join(
        H.REPO, "scripts", "node-enroll.sh")) if not l.lstrip().startswith("#")]
    check("and enrolment starts it, since an unmet condition is never retried",
          any("--no-block restart 0trust-obfs.service" in l for l in enrol))
    check("and it is given no writable path anywhere",
          "ProtectSystem=strict" in unit and "ReadWritePaths" not in unit,
          "the relay holds no state across a restart and must never record "
          "who talked to it")
    # The flow table's cap and the unit's fd limit are one decision in two
    # files, so they are checked against each other.
    #
    # The reaper evicts idle flows, which bounds the STEADY state and not the
    # peak — its own comment names running out of file descriptors as the
    # failure mode, and a sender doing thousands of packets a second from
    # distinct source ports reaches that inside one 30-second tick. Every
    # customer on a node holds the same pre-shared key, so producing a valid
    # packet is not a high bar, and the source address is not verified before
    # the flow is created.
    #
    # The cap only helps if it binds BEFORE the fd limit does. Below it,
    # net.ListenUDP fails first, which the relay logs per packet — and at
    # that rate the log line is the denial of service.
    relay_src = open(os.path.join(H.REPO, "client", "internal", "obfs",
                                  "server.go")).read()
    m = re.search(r"^const MaxFlows = (\d+)", relay_src, re.M)
    check("the relay declares a flow cap", m is not None,
          "without one, a single sender opens a socket and a goroutine per "
          "source port until the node runs out of file descriptors")
    n = re.search(r"^LimitNOFILE=(\d+)$", unit, re.M)
    check("and the unit sets an explicit fd limit", n is not None,
          "otherwise the headroom is systemd's DefaultLimitNOFILE and Go "
          "raising the soft limit at startup, neither of which this "
          "repository controls")
    if m and n:
        check("the fd limit is comfortably above the flow cap",
              int(n.group(1)) >= int(m.group(1)) * 4,
              f"LimitNOFILE={n.group(1)} against MaxFlows={m.group(1)} — the "
              f"cap has to bind first, or ListenUDP fails and the per-packet "
              f"error log becomes the load")

    inst = open(os.path.join(H.REPO, "scripts", "install.sh")).read()
    check("install.sh verifies the relay is LISTENING, not merely started",
          "ss -lun" in inst and "NOTHING is listening" in inst,
          "systemctl start returning 0 says the unit launched, not that "
          "anything answers — bug class #16")
    pkg = " ".join(open(os.path.join(H.REPO, "client", "internal", "obfs",
                                     "packet.go")).read().replace("//", "").split())
    for phrase in ("It is not authentication",
                   "not protection against traffic analysis"):
        check(f"the package states plainly: {phrase!r}", phrase in pkg)

    print("\n[8b] the real CLI, from connect to disconnect")
    HOME_ = os.path.join(TMP, "home"); os.makedirs(HOME_, exist_ok=True)
    WGDIR = os.path.join(TMP, "wg"); os.makedirs(WGDIR, exist_ok=True)
    CLI = os.path.join(dist, "0trust")
    cli_env = {**os.environ, "HOME": HOME_,
               "XDG_CONFIG_HOME": os.path.join(HOME_, ".config"),
               "ZTV_API_BASE": H.API,
               "PATH": os.path.join(EMU, "bin") + ":" + os.environ["PATH"],
               "STUB_LOG": os.path.join(TMP, "stub.log"), "STUB_STATE": TMP,
               "ZTV_WG_CONFIG_DIR": WGDIR}

    def cli(*a, env=None, stdin=None):
        r = subprocess.run([CLI, *a], env={**cli_env, **(env or {})},
                           capture_output=True, text=True, input=stdin, timeout=120)
        return r.returncode, r.stdout + r.stderr

    conf = os.path.join(WGDIR, "0trust0.conf")
    rc, out = cli("login", stdin=tok + "\n")
    check("the CLI logs in", rc == 0, out)

    if os.geteuid() != 0:
        # connect requires euid 0 and says so. Skipping silently here would
        # be the SKIP-standing-in-for-a-pass shape; say which it is.
        print("      (not root — connect cannot run; the relay halves are "
              "covered above)")
        rc, out = cli("connect", "zur")
        check("connect without root refuses rather than half-running",
              rc != 0 and not os.path.exists(conf), out[-300:])
    else:
        def state_():
            return json.load(open(os.path.join(HOME_, ".config", "0trust", "state.json")))
        def db_psk():
            c = sqlite3.connect(DB)
            return c.execute("SELECT psk, psk_pq FROM devices WHERE pubkey = ?",
                             (state_()["public_key"],)).fetchone()
        def conf_psk():
            m = re.search(r"PresharedKey = (\S+)", open(conf).read())
            return m and m.group(1)

        rc, out = cli("connect", "zur")
        check("a plain `connect` is stealth, without being asked",
              rc == 0 and "stealth ON" in out, out[-600:])
        ob_cfg = open(conf).read()
        m = re.search(r"Endpoint = 127\.0\.0\.1:(\d+)", ob_cfg)
        check("the peer endpoint is the local relay", bool(m), ob_cfg)
        check("and the MTU leaves room for it", "MTU = 1360" in ob_cfg,
              ob_cfg + "\n  a handshake fits at any MTU, so getting this "
              "wrong brings the tunnel up healthy and drops full-size packets")
        check("state records a live relay", state_().get("relay_pid", 0) > 0, state_())
        if m:
            check("something is listening on that loopback port",
                  path_of(int(m.group(1))).startswith("path:"))
        check("status does not claim a way through that it has not found",
              "no way through" in cli("status")[1], cli("status")[1][-400:])

        psk1, agreed = db_psk()
        check("client and control plane agreed the same pre-shared key",
              bool(psk1) and conf_psk() == psk1, (conf_psk(), psk1))
        check("with ML-KEM", bool(agreed), agreed)

        cli("disconnect")
        rc, out = cli("connect", "zur")
        check("a reconnect keeps that key, so it does not wait for the node",
              rc == 0 and conf_psk() == psk1 == db_psk()[0], out[-300:])
        st_ = state_(); st_["psk_at"] -= 8 * 86400
        json.dump(st_, open(os.path.join(HOME_, ".config", "0trust", "state.json"), "w"))
        rc, out = cli("connect", "zur")
        check("and after a week it is replaced",
              rc == 0 and conf_psk() == db_psk()[0] != psk1, out[-300:])

        # A client that has lost its state must not be told "you have it".
        st_ = state_(); st_["psk"] = k32()
        json.dump(st_, open(os.path.join(HOME_, ".config", "0trust", "state.json"), "w"))
        rc, out = cli("connect", "zur")
        check("a client holding the wrong key gets a new one",
              rc == 0 and conf_psk() == db_psk()[0], out[-300:])

        rc, out = cli("connect", "rey")
        check("a node with no relay connects directly and says so",
              rc == 0 and "does not run a relay" in out, out[-500:])
        check("its config points at the node, not loopback",
              "127.0.0.1:" not in open(conf).read(), open(conf).read())
        check("and status says direct", "direct" in cli("status")[1], cli("status")[1][-400:])

        rc, out = cli("connect", "zur", "--no-stealth")
        plain = open(conf).read()
        check("--no-stealth points straight at the node",
              rc == 0 and "Endpoint = 203.0.113.10:51820" in plain, plain)
        rc, out = cli("connect", "zur")
        check("and is remembered", "203.0.113.10:51820" in open(conf).read(), out[-300:])
        rc, out = cli("connect", "zur", "--obfuscate")
        check("the old name of the option still turns it on",
              rc == 0 and "stealth ON" in out, out[-300:])
        rc, out = cli("connect", "zur", "--no-steatlh")
        check("a misspelled option is refused, not ignored",
              rc != 0 and "--no-steatlh" in out, out[-300:])

        rc, out = cli("connect", "zur", "--max-stealth")
        check("maximum stealth connects and says what it costs",
              rc == 0 and "maximum stealth ON" in out and "slower" in out, out[-400:])
        rc, out = cli("connect", "rey")
        check("and refuses a node that cannot do it, rather than connect openly",
              rc != 0 and "Nothing was connected" in out, out[-400:])
        cli("connect", "zur", "--stealth")
        check("--stealth goes back to normal", state_().get("max_stealth") is not True, state_())

        rc, out = cli("disconnect")
        check("disconnect clears the relay from state",
              not state_().get("relay_active") and not state_().get("relay_pid"), state_())

    print("\n[8c] no pre-shared key crosses the network readable")
    dev = k32()
    offer_ek, offer_seed = helper("-new-kem")
    raw = json.dumps(H.call("POST", "/api/v1/wg/register",
                            {"pubkey": dev, "device_name": "pq", "region": "zur",
                             "supports_psk": True, "kem_ek": offer_ek},
                            headers={"X-Account-Token": tok}))
    dev_psk = sqlite3.connect(DB).execute(
        "SELECT psk FROM devices WHERE pubkey = ?", (dev,)).fetchone()[0]
    check("not in the answer to the client", dev_psk and dev_psk not in raw, raw[-300:])
    st, pe = H.call("GET", f"/api/v1/wg/peers?node_id={ZUR['node_id']}",
                    headers={"X-Node-Psk": ZUR["node_psk"]})
    check("nor in the answer to the node", st == 200 and dev_psk not in json.dumps(pe)
          and "preshared_key" not in json.dumps(pe), str(pe)[:300])
    r = subprocess.run([OBFS, "-open-psks"], capture_output=True, text=True,
                       input=json.dumps(pe), env={"ZTV_NODE_KEM_SEED": ZUR_SEED})
    check("and the node opens it with its own key",
          r.returncode == 0 and json.loads(r.stdout).get(dev) == dev_psk, r.stderr)
    r = subprocess.run([OBFS, "-open-psks"], capture_output=True, text=True,
                       input=json.dumps(pe), env={"ZTV_NODE_KEM_SEED": offer_seed})
    check("which nobody else's key does", r.returncode != 0, r.stdout)

    print("\n[9] the Android app's own transport, compiled and run")
    # A second implementation of a wire format is a liability: two
    # implementations can disagree, and a disagreement here is a tunnel that
    # silently will not come up in the one country where the customer needed
    # it. The Android app cannot run the Go binary — wireguard-android brings
    # the tunnel up inside the app process, so the relay has to live there
    # too — so the mitigation is that the Kotlin is tested AGAINST the Go,
    # with real packets, rather than each against itself.
    #
    # This works at all only because these files carry no android.* references. If somebody adds one, this section stops
    # compiling and the check below says why.
    KT = os.path.join(H.REPO, "mobile", "android", "app", "src", "main",
                      "java", "vpn", "zerotrust", "app")
    PURE = ["ObfsCrypto.kt", "ObfsRelay.kt", "AllowedIps.kt", "PostQuantum.kt"]
    for f in PURE:
        body = open(os.path.join(KT, f)).read()
        code = "\n".join(l for l in body.splitlines()
                         if not l.lstrip().startswith(("*", "//", "/*")))
        check(f"{f} has no android.* reference", "android." not in code,
              "an android import here would stop this file compiling off a "
              "device, and the interop run below is the only thing that ever "
              "executes the app's copy of the transport")

    # The toolchain for the one check that ever EXECUTES the Android copy
    # of the transport.
    #
    # mobile/android/syntax-check.sh already provisions exactly the jar set
    # the compiler needs in order to START — kotlin-compiler, stdlib,
    # reflect, script-runtime, daemon-embeddable, trove4j and coroutines —
    # into this same cache, and its fetch is idempotent. So ask it, rather
    # than keeping a second copy of that list here.
    #
    # Nothing used to do that. The stdlib path was computed and handed to
    # -cp, and whether the jar existed depended on what happened to be left
    # in /tmp. With the cache half-populated the compiler died on its first
    # instruction (`NoClassDefFoundError: kotlin/jvm/internal/Intrinsics`)
    # and this reported "the app's transport compiles on a plain JVM: FAIL"
    # with a Java stack trace attached — a missing jar in the harness
    # presented as a defect in the product. That is the inversion of
    # CLAUDE.md's bug class #17: not a SKIP standing in for a pass, but a
    # harness gap standing in for a failure. Either way the check was not
    # measuring the thing it is named after, and nobody could have told
    # from the output.
    kt_cache = os.environ.get("KOTLIN_CACHE_DIR") or "/tmp/0trust-kotlinc-2.0.20"
    kotlinc = os.path.join(kt_cache, "kotlin-compiler-2.0.20.jar")
    stdlib = os.path.join(kt_cache, "kotlin-stdlib-2.0.20.jar")
    prov = subprocess.run(
        ["bash", os.path.join(H.REPO, "mobile", "android", "syntax-check.sh")],
        capture_output=True, text=True, timeout=900,
        env={**os.environ, "KOTLIN_CACHE_DIR": kt_cache})
    # The library the app takes ML-KEM from, at the version it takes.
    gradle = open(os.path.join(H.REPO, "mobile", "android", "app", "build.gradle.kts")).read()
    bcv = re.search(r"org\.bouncycastle:bcprov-jdk18on:([\d.]+)", gradle).group(1)
    bc = os.path.join(kt_cache, f"bcprov-jdk18on-{bcv}.jar")
    for base in ("https://maven-central.storage-download.googleapis.com/maven2",
                 "https://repo1.maven.org/maven2"):
        if not os.path.exists(bc):
            subprocess.run(["curl", "-fsS", "--retry", "3", "-o", bc + ".tmp", base +
                            f"/org/bouncycastle/bcprov-jdk18on/{bcv}/bcprov-jdk18on-{bcv}.jar"])
            if os.path.exists(bc + ".tmp"):
                os.replace(bc + ".tmp", bc)
    libs = stdlib + ":" + bc
    if not all(map(os.path.exists, (kotlinc, stdlib, bc))):
        # A genuine "does not apply" only if the toolchain cannot be had at
        # all — no network, or Maven Central rate-limiting the fetch. Say so
        # specifically, and never attempt a compile that is certain to die
        # for want of a jar.
        notrun("the app's transport compiles on a plain JVM",
               f"could not assemble the Kotlin toolchain in {kt_cache}; "
               f"syntax-check.sh returned {prov.returncode}: "
               f"{(prov.stdout + prov.stderr).strip()[-200:]}")
    else:
        work = os.path.join(TMP, "kt"); os.makedirs(work, exist_ok=True)

        # Driver: exercises the complement AND runs the relay against the Go
        # node binary already listening from section [4].
        open(os.path.join(work, "Drive.kt"), "w").write('''
import vpn.zerotrust.app.AllowedIps
import vpn.zerotrust.app.ControlProxy
import vpn.zerotrust.app.LossMeter
import vpn.zerotrust.app.ObfsRelay
import vpn.zerotrust.app.PskOffer
import vpn.zerotrust.app.RelayEndpoint
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress

fun ipToLong(s: String): Long {
    val p = s.split(".")
    return (p[0].toLong() shl 24) or (p[1].toLong() shl 16) or
           (p[2].toLong() shl 8) or p[3].toLong()
}

fun complementOfSeveral(): Boolean {
    for (set in listOf(listOf("203.0.113.10", "203.0.113.11"), listOf("8.8.8.8", "8.8.8.8"),
                       listOf("0.0.0.0", "255.255.255.255", "128.0.0.1"))) {
        val gone = set.map { ipToLong(it) }.toSet()
        var next = 0L; var missing = 0L      // in order, so gaps are what is left out
        for (b in AllowedIps.excludingV4(*set.toTypedArray())) {
            val lo = ipToLong(b.address)
            if (lo < next) { println("COMPLEMENT-FAIL $set overlap"); return false }
            for (a in next until lo) { if (a !in gone) return false; missing++ }
            next = lo + (1L shl (32 - b.prefix))
        }
        for (a in next until (1L shl 32)) { if (a !in gone) return false; missing++ }
        if (missing != gone.size.toLong()) { println("COMPLEMENT-FAIL $set"); return false }
    }
    return true
}

fun complement(): Boolean {
    if (!complementOfSeveral()) return false
    // The excluded address must be in NO block, the blocks must not overlap,
    // and together they must cover every address but that one. Getting this
    // wrong in the generous direction routes a slice of the internet outside
    // the tunnel with no error anywhere, so it is checked rather than read.
    val cases = listOf("203.0.113.10", "0.0.0.0", "255.255.255.255", "1.2.3.4",
                       "127.0.0.1", "10.64.0.1", "8.8.8.8", "192.168.1.1",
                       "172.16.31.255", "9.255.255.254")
    for (c in cases) {
        val blocks = AllowedIps.excludingV4(c)
        if (blocks.size != 32) { println("COMPLEMENT-FAIL $c size"); return false }
        val target = ipToLong(c)
        var total = 0L
        val seen = ArrayList<Pair<Long, Long>>()
        for (b in blocks) {
            val lo = ipToLong(b.address)
            val size = 1L shl (32 - b.prefix)
            if (lo % size != 0L) { println("COMPLEMENT-FAIL $c align $b"); return false }
            val hi = lo + size - 1
            if (target in lo..hi) { println("COMPLEMENT-FAIL $c covers target"); return false }
            for ((olo, ohi) in seen) if (lo <= ohi && olo <= hi) {
                println("COMPLEMENT-FAIL $c overlap"); return false
            }
            seen.add(lo to hi); total += size
        }
        if (total != (1L shl 32) - 1) { println("COMPLEMENT-FAIL $c total=$total"); return false }
    }
    // ::/0 must survive whole: the tunnel always claims v6 so it cannot leak
    // around us, and without a v6 address that blackholes it.
    if (!AllowedIps.forRelay(listOf("203.0.113.10")).contains("::/0")) {
        println("COMPLEMENT-FAIL v6 default route dropped"); return false
    }
    if (AllowedIps.supportsExclusion("2001:db8::1")) {
        println("COMPLEMENT-FAIL claims it can exclude a v6 node"); return false
    }
    return true
}

fun ask(port: Int, msg: ByteArray): ByteArray? {
    val c = DatagramSocket(); c.soTimeout = 8000
    c.send(DatagramPacket(msg, msg.size, InetAddress.getByName("127.0.0.1"), port))
    val p = DatagramPacket(ByteArray(65535), 65535)
    return try { c.receive(p); p.data.copyOf(p.length) } catch (t: Throwable) { null }
}

fun main(args: Array<String>) {
    println(if (complement()) "COMPLEMENT-OK" else "COMPLEMENT-BAD")
    val key = System.getenv("KEY")
    val pin = args[3]; val wg = args[2].toInt()
    val hs = ByteArray(148).also { it[0] = 1; "handshake".toByteArray().copyInto(it, 4) }
    val big = ByteArray(1392) { (it * 7).toByte() }.also { it[0] = 4 }
    val pong = "PONG:".toByteArray()

    // args 0: a network that passes UDP. args 1: one that does not.
    for ((name, port) in listOf("OPEN" to args[0].toInt(), "BLOCKED" to args[1].toInt())) {
        val r = ObfsRelay(listOf(RelayEndpoint("127.0.0.1", port, key, pin)), wg)
        val local = r.start()
        val a = ask(local, hs)
        println("$name handshake ${a.contentEquals(pong + hs)}")
        println("$name full ${ask(local, big).contentEquals(pong + big)}")
        // Larger than UDP can carry once sealed, so the send fails.
        val c = DatagramSocket()
        val huge = ByteArray(65500)
        c.send(DatagramPacket(huge, huge.size, InetAddress.getByName("127.0.0.1"), local))
        Thread.sleep(200)
        println("$name after-failure ${ask(local, hs).contentEquals(pong + hs)}")
        println("$name path ${r.path}")
        r.stop()
        println("$name stopped ${!r.isRunning}")
    }

    val wrong = ObfsRelay(listOf(RelayEndpoint("127.0.0.1", args[1].toInt(), key, args[4])), wg)
    val wl = wrong.start(); Thread.sleep(3000)
    println("WRONGPIN ${wrong.path}"); wrong.stop()

    val good = RelayEndpoint("127.0.0.1", args[0].toInt(), key, pin)
    val top = ObfsRelay(listOf(good), wg, true)
    println("MAX ${ask(top.start(), hs).contentEquals(pong + hs)} ${top.path}"); top.stop()

    // Nobody at the first address.
    val nobody = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
    val spare = ObfsRelay(listOf(RelayEndpoint("127.0.0.1", nobody.localPort, key, pin), good), wg)
    println("SPARE ${ask(spare.start(), hs).contentEquals(pong + hs)}"); spare.stop()

    val m = LossMeter(); var after = -1
    for (i in 0..9) if (m.bad(i * 5_000L, i * 1000L, i * 800L) && after < 0) after = i
    val fine = LossMeter()
    println("LOSS $after ${(0..50).any { fine.bad(it * 5_000L, it * 1000L, it * 980L) }}")

    ControlProxy(RelayEndpoint("127.0.0.1", args[0].toInt(), key, pin)).use { p ->
        val s = java.net.Socket(); s.connect(p.address); s.soTimeout = 8000
        s.getOutputStream().write("CONNECT example.com:443 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n".toByteArray())
        val b = ByteArray(200); var n = s.getInputStream().read(b)
        s.getOutputStream().write("hello".toByteArray())
        val m = s.getInputStream().read(b, n, 100)
        println("CONTROL " + String(b, 0, n + maxOf(m, 0)).replace("\\r\\n", "|"))
    }

    val o = PskOffer()
    println("OFFER " + o.publicKey)
    println("PSK " + o.psk(readLine()!!, "device-key"))
    println("PSKID " + PskOffer.id("abc"))
}
''')
        srcs = [os.path.join(KT, f) for f in PURE] + [os.path.join(work, "Drive.kt")]
        r = subprocess.run(
            ["java", "-cp", os.path.join(kt_cache, "*"),
             "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
             "-cp", libs, "-d", os.path.join(work, "out"), "-nowarn"] + srcs,
            capture_output=True, text=True, timeout=900)
        compiled = os.path.isdir(os.path.join(work, "out"))
        # Second line of defence on the same confusion. A compiler that
        # cannot start does not produce Kotlin diagnostics — it produces a
        # JVM stack trace, and attributing that to the app's sources is what
        # sent the last person down a dead end. Distinguish the two by what
        # the output actually looks like: `file.kt:12:5: error:` is a verdict
        # on the code, `Exception in thread "main"` is not.
        blew_up = re.search(r"(NoClassDefFoundError|ClassNotFoundException"
                            r"|Exception in thread \"main\")",
                            r.stdout + r.stderr)
        if not compiled and blew_up:
            notrun("the app's transport compiles on a plain JVM",
                   f"the Kotlin compiler itself failed to start "
                   f"({blew_up.group(1)}), which says nothing about the "
                   f"app's sources: "
                   f"{(r.stdout + r.stderr).strip()[-300:]}")
        else:
            log = r.stdout + r.stderr
            why = re.findall(r"^(?:exception: |Caused by: |.*error: ).*", log, re.M)
            check("the app's transport compiles on a plain JVM", compiled,
                  "\n          ".join(why[:6]) or log[-600:])

        if compiled:
            shut = Middlebox(relay_port); shut.block = True
            kt = subprocess.Popen(
                ["java", "-cp", os.path.join(work, "out") + ":" + libs, "DriveKt",
                 str(relay_port), str(shut.port), str(wg_port), PIN,
                 helper("-new-cert", "x")[0]],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, env={**os.environ, "KEY": OBFS_KEY})
            out, want_psk = "", None
            for line in kt.stdout:
                out += line
                if line.startswith("OFFER "):
                    import pq
                    want_psk, ct = pq.new_device_psk(line.split()[1], "device-key")
                    kt.stdin.write(ct + "\n"); kt.stdin.flush()
            kt.wait(timeout=90)
            check("the AllowedIPs complement covers everything but the node, "
                  "exactly", "COMPLEMENT-OK" in out, out[-500:])
            for net, path in (("OPEN", "UDP"), ("BLOCKED", "HTTPS")):
                word = "with UDP" if net == "OPEN" else "with UDP blocked"
                for what in ("handshake", "full", "after-failure", "stopped"):
                    check(f"{word}: {what}", f"{net} {what} true" in out, out[-900:])
                check(f"{word}: it uses {path}", f"{net} path {path}\n" in out, out[-900:])
            check("it refuses a certificate that is not the node's",
                  "WRONGPIN NONE" in out, out[-500:])
            check("maximum stealth uses HTTPS where UDP works too", "MAX true HTTPS" in out, out[-900:])
            check("a node blocked at one address is reached at another", "SPARE true" in out, out[-900:])
            check("a path that loses a fifth is left, one that loses 2% is not",
                  "LOSS 3 false" in out, out[-900:])
            check("the way to the control plane through a node works",
                  "CONTROL HTTP/1.1 200 OK||CONTROL:hello" in out, out[-500:])
            check("it agrees the same post-quantum key as the control plane",
                  bool(want_psk) and f"PSK {want_psk}\n" in out, out[-300:])
            check("and names a key the same way", f"PSKID {pq.key_id('abc')}\n" in out,
                  out[-300:])

    print("\n[10] what the apps may and may not claim")
    # Android HAS the switch now, so "obfuscat" is no longer banned there.
    # The absolutes never stop being banned, on any surface.
    for root, label in ((os.path.join(H.REPO, "mobile", "android"), "Android"),
                        (os.path.join(H.REPO, "mobile", "ios"), "iOS")):
        hits = []
        for dirpath, _, files in os.walk(root):
            if "/build/" in dirpath or "/.gradle" in dirpath:
                continue
            for f in files:
                if not f.endswith((".kt", ".swift", ".xml", ".strings")):
                    continue
                try:
                    txt = open(os.path.join(dirpath, f), encoding="utf-8",
                               errors="replace").read().lower()
                except OSError:
                    continue
                for w in ("undetectable", "untraceable", "unblockable",
                          "invisible", "bypass censorship", "great firewall"):
                    if w in txt:
                        hits.append(f"{f}: {w}")
        check(f"the {label} app makes no absolute stealth claim", not hits, hits)

    # iOS still has no switch, so it still must not offer one.
    ios_hits = []
    for dirpath, _, files in os.walk(os.path.join(H.REPO, "mobile", "ios")):
        for f in files:
            if f.endswith(".swift"):
                t = open(os.path.join(dirpath, f), encoding="utf-8",
                         errors="replace").read().lower()
                if "dpi protection" in t or "stealth" in t:
                    ios_hits.append(f)
    check("iOS promises no stealth, because it has none", not ios_hits,
          f"{ios_hits} — WireGuardKit owns the packet path there and no relay "
          "sits in front of it; a switch would be a control that does nothing")

    # And the Android switch must render the FACT, not the preference.
    st = open(os.path.join(H.REPO, "mobile", "android", "app", "src", "main",
                           "java", "vpn", "zerotrust", "app", "AppState.kt")).read()
    check("Android tracks the running relay separately from the setting",
          "obfuscationActive" in st and "it.obfs != null" in st,
          "reading the preference where the fact belongs is how a tick mark "
          "comes to imply unrecognizable traffic over plain WireGuard")
    ma = open(os.path.join(H.REPO, "mobile", "android", "app", "src", "main",
                           "java", "vpn", "zerotrust", "app", "MainActivity.kt")).read()
    check("and the hint under the switch says so when they disagree",
          "this node runs no relay" in ma, "the switch alone cannot say it")

finally:
    for p in PROCS:
        p.terminate()
        try:
            p.wait(timeout=5)
        except Exception:
            p.kill()
    H.shutdown()

print(f"\n  {len(PASS)} passed, {len(FAIL)} failed"
      + (f", {len(NOTRUN)} NOT RUN" if NOTRUN else ""))
if FAIL:
    print("  failures: " + ", ".join(FAIL))
if NOTRUN:
    print("  not run:  " + ", ".join(NOTRUN))
    print("  these are not passes — the app's copy of the transport is a")
    print("  SECOND implementation of the wire format and this module is the")
    print("  only thing that ever executes it.")
sys.exit(1 if FAIL else 0)
