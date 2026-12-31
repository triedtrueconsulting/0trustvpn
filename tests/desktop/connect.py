#!/usr/bin/env python3
"""
Connect, change region and disconnect with a real client on a real desktop.

    sudo python3 tests/desktop/connect.py path/to/0trust

The emulation suite drives the client against stub `wg` and `wg-quick`
commands, so what the platform's own WireGuard does with our config is exactly
what it cannot see. This opens real tunnels: the real control plane, the real
client binary, WireGuard as the platform ships it, and two throwaway userspace
nodes (wgpeer/) on this machine, one of which later gets the real stealth relay.
Each node answers inside the tunnel with its
own name, so "changed region" means the traffic moved, not that a command
exited 0.

It takes over the machine's default route while it runs. Meant for CI runners.
"""
import os, socket, subprocess, sys, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "emulation"))
import harness as H                                                 # noqa: E402

WINDOWS = os.name == "nt"
CLIENT = os.path.abspath(sys.argv[1])
WG = r"C:\Program Files\WireGuard\wg.exe" if WINDOWS else "wg"
NODES = {"zur": 51901, "rey": 51902}
failed = []
STALL = 420


def check(name, ok, detail=""):
    print(f"{'  ok  ' if ok else ' FAIL '} {name}" + ("" if ok else f"\n        {detail}"),
          flush=True)
    if not ok:
        failed.append(name)


def client(*args, stdin=""):
    """Run the client, show what a customer would see, return (code, output)."""
    try:
        p = subprocess.run([CLIENT, *args], env=ENV, text=True, encoding="utf-8",
                           errors="replace", stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, input=stdin, timeout=120)
        code, out = p.returncode, p.stdout
    except subprocess.TimeoutExpired as e:
        code, out = -1, f"timed out\n{e.stdout or ''}"
    print(f"$ 0trust {' '.join(args)}   -> {code}")
    print("    | " + out.strip().replace("\n", "\n    | "), flush=True)
    return code, out


def who_answers():
    """The node on the far end of the tunnel, or '' when there is no tunnel."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        return opener.open("http://10.64.0.1/", timeout=4).read().decode()
    except OSError:
        return ""


def stalled():
    """
    Say where a hung run stopped, then give the machine its network back.

    A stall with the tunnel up also cuts the CI runner off, so without this the
    job runs into its time limit and its log is lost.
    """
    def run(*cmd):
        try:
            return subprocess.run(cmd, text=True, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=30).stdout
        except (OSError, subprocess.TimeoutExpired) as e:
            return f"{e}\n"

    try:
        print(f"\n FAIL  stalled for {STALL}s; what was running:", flush=True)
        if WINDOWS:
            print(run("tasklist"), flush=True)
            run(r"C:\Program Files\WireGuard\wireguard.exe",
                "/uninstalltunnelservice", "0trust0")
            return
        words = ("PPID", "0trust", "wg", "wireguard", "networksetup", "route")
        for line in run("ps", "axww", "-o", "pid,ppid,etime,stat,command").splitlines():
            if any(w in line for w in words):
                print(line)
        print(run("netstat", "-rn")[:4000], flush=True)
        for name in ("0trust ", "wg-quick ", "networksetup ", "wireguard-go "):
            run("pkill", "-f", name)
        restore_dns()
    finally:
        os._exit(1)


def interfaces():
    p = subprocess.run([WG, "show", "interfaces"], text=True, capture_output=True)
    return p.stdout.split()


def dns_settings():
    """What each network service on a Mac is set to resolve with."""
    if sys.platform != "darwin":
        return {}
    def ask(*args):
        return subprocess.run(["networksetup", *args], text=True, capture_output=True,
                              timeout=30).stdout.splitlines()
    return {s: [l for l in ask("-getdnsservers", s) if " " not in l] or ["Empty"]
            for s in ask("-listallnetworkservices")[1:] if not s.startswith("*")}


def restore_dns():
    for service, servers in DNS_BEFORE.items():
        subprocess.run(["networksetup", "-setdnsservers", service, *servers], timeout=30)


tmp = H.tempdir("0trust-desktop-")
db = os.path.join(tmp, "db.sqlite")
ENV = {**os.environ, "HOME": tmp, "XDG_CONFIG_HOME": os.path.join(tmp, "config"),
       "APPDATA": tmp, "ZTV_API_BASE": H.API}
DNS_BEFORE = dns_settings()

if sys.platform == "darwin":
    # wg-quick routes the node's address through the real gateway, so the tunnel
    # cannot capture its own packets. Our nodes are on 127.0.0.1, where that
    # cuts off the nodes and the control plane, and a customer's never is. Hide
    # those calls from it. Undoing them instead made wg-quick, which watches for
    # route changes, redo them. wg-quick puts the system's own directories first
    # in PATH, so only a function gets ahead of the real command.
    ENV["BASH_FUNC_route%%"] = (
        '() { case " $* " in *" get "*) ;; *" 127.0.0.1 "*) return 0 ;; esac; '
        'command route "$@"; }')

# With the tunnel up this machine resolves through the node, as a customer does,
# and a CI runner that cannot look up its own service is lost.
resolver = ""
if sys.platform == "darwin":
    with open("/etc/resolv.conf") as f:
        resolver = next((l.split()[1] for l in f if l.startswith("nameserver ")), "")

peer_bin = os.path.join(tmp, "wgpeer.exe" if WINDOWS else "wgpeer")
subprocess.run(["go", "build", "-o", peer_bin, "."], cwd=os.path.join(HERE, "wgpeer"),
               check=True, env={**os.environ, "CGO_ENABLED": "0"})

obfs_bin = os.path.join(tmp, "0trust-obfs.exe" if WINDOWS else "0trust-obfs")
subprocess.run(["go", "build", "-o", obfs_bin, "./cmd/0trust-obfs"],
               cwd=os.path.join(H.REPO, "client"), check=True,
               env={**os.environ, "CGO_ENABLED": "0"})


def start_relay():
    """Give the first node a stealth relay, as enrolling one does."""
    def helper(*args):
        return subprocess.run([obfs_bin, *args], text=True, capture_output=True,
                              check=True).stdout.split()
    key, (pin, cert) = helper("-genkey")[0], helper("-new-cert", "static.example.net")
    peers.append(subprocess.Popen(
        [obfs_bin, "-listen", "127.0.0.1:51943", "-wg-ports", str(NODES["zur"]),
         "-control", H.API.split("/")[2]],
        env={**os.environ, "ZTV_OBFS_KEY": key, "ZTV_OBFS_TLS": cert}))
    c = sqlite3.connect(db)
    c.execute("UPDATE mesh_nodes SET obfs_port=51943, obfs_key=?, tls_pin=?,"
              " tls_host='static.example.net' WHERE id='zur'", (key, pin))
    c.commit(); c.close()
    time.sleep(1)


def dns_rules():
    """On Windows, the resolver our rule sends every lookup to."""
    if not WINDOWS:
        return ""
    return subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "(Get-DnsClientNrptRule | Where-Object Comment -eq '0trust').NameServers -join ' '"],
        text=True, capture_output=True, timeout=60).stdout.strip()


watchdog = threading.Timer(STALL, stalled)
watchdog.daemon = True
watchdog.start()

peers = []
try:
    H.boot(db)
    H.seed_nodes(db, [(r, r, "both", "127.0.0.1") for r in NODES])
    import sqlite3
    for region, port in NODES.items():
        p = subprocess.Popen([peer_bin, "-node", region, "-api", H.API,
                              "-psk", H.NODE_PSK, "-port", str(port), "-dns", resolver],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        peers.append(p)
        pub = p.stdout.readline().strip()
        c = sqlite3.connect(db)
        c.execute("UPDATE mesh_nodes SET pubkey=?, endpoint=? WHERE id=?",
                  (pub, f"127.0.0.1:{port}", region))
        c.commit(); c.close()
    token, _ = H.paid_account()

    client("version")
    check("signs in", client("login", stdin=token + "\n")[0] == 0)
    check("nothing answers before connecting", who_answers() == "")

    code, out = client("connect", "zur")
    check("connects to the first region", code == 0, f"exit {code}")
    check("and traffic reaches that node", who_answers() == "zur", repr(who_answers()))
    code, out = client("status")
    tunnel = next((l for l in out.splitlines() if l.strip().startswith("tunnel")), "")
    if resolver:
        try:
            found = socket.getaddrinfo("github.com", 443)
        except OSError as e:
            found, tunnel = [], f"{tunnel}; {e}"
        check("names resolve through the tunnel", bool(found), tunnel)
    check("status says the tunnel is up", code == 0 and "up" in tunnel, tunnel)

    code, out = client("connect", "rey")
    check("connects to a second region while connected", code == 0, f"exit {code}")
    got = who_answers()
    check("and traffic moved to the second node", got == "rey", f"answered by {got!r}")

    start_relay()
    for flag, carrier in (("--stealth", "sealed UDP"), ("--max-stealth", "HTTPS")):
        code, out = client("connect", "zur", flag)
        check(f"connects with {flag}", code == 0, f"exit {code}")
        got = who_answers()
        check("and traffic reaches the node", got == "zur", f"answered by {got!r}")
        code, out = client("status")
        check(f"over {carrier}", carrier in out, out)
        if WINDOWS:
            rules = dns_rules()
            check("and Windows asks only the tunnel for names", "10.64.0.1" in rules, repr(rules))

    code, out = client("disconnect")
    check("disconnects", code == 0, f"exit {code}")
    time.sleep(2)
    check("and no tunnel is left", interfaces() == [], str(interfaces()))
    check("and the node no longer answers", who_answers() == "")
    after = dns_settings()
    rules = dns_rules()
    check("and no rule for name lookups is left", rules == "", repr(rules))
    check("and the DNS settings are back as they were", after == DNS_BEFORE,
          f"{DNS_BEFORE} became {after}")
    code, out = client("status")
    tunnel = next((l for l in out.splitlines() if l.strip().startswith("tunnel")), "")
    check("status says the tunnel is down", code == 0 and "down" in tunnel, tunnel)
finally:
    if failed:
        H.dump_logs()
    # Whatever happened, give the machine its network back.
    if interfaces():
        print("cleaning up a tunnel the client left behind")
        if WINDOWS:
            subprocess.run([r"C:\Program Files\WireGuard\wireguard.exe",
                            "/uninstalltunnelservice", "0trust0"])
        else:
            for conf in ("/etc/wireguard/0trust0.conf", "/usr/local/etc/wireguard/0trust0.conf"):
                if os.path.exists(conf):
                    subprocess.run(["wg-quick", "down", conf])
    if dns_settings() != DNS_BEFORE:
        restore_dns()
    for p in peers:
        p.kill()
    H.shutdown()

print(f"\n{len(failed)} failed" if failed else "\nall passed")
sys.exit(1 if failed else 0)
