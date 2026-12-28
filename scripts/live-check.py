#!/usr/bin/env python3
"""
Prove a finished deployment works, from the control plane, as a customer.

    sudo python3 scripts/live-check.py tunnel zur rey buc
    sudo WALLET_BTC=zpub... python3 scripts/live-check.py payment

tunnel   takes a free trial, then opens a real WireGuard tunnel to each region
         and across each pair of countries. It passes only when a web page
         fetched through the tunnel, looked up on the tunnel's own resolver,
         says the visitor came from the exit node's address.
payment  opens a real invoice, and passes only when its address is the one the
         operator's wallet derives and the poller can ask the explorer about it.

Green services prove neither: a node can heartbeat all day while it drops
every packet, and a wrong wallet key has no symptom at all.

The tunnel lives in its own network namespace, so the server's own traffic
never goes through it. Everything created here is removed, except the trial
account, which expires by itself.
"""
import hashlib, json, os, re, sqlite3, subprocess, sys, time, traceback
import urllib.error, urllib.request

API = os.environ.get("ZTV_CHECK_API", "http://127.0.0.1:8080")
DB = os.environ.get("ZTV_DB_PATH", "/var/lib/0trust/0trust.db")
IP_URLS = os.environ.get("ZTV_IP_URLS",
                         "https://api.ipify.org https://ifconfig.co/ip https://icanhazip.com").split()
NS = IFACE = "ztvcheck"
# A node learns about a new device on its next poll, up to 40 seconds away.
WAIT = 100
TRIES = 6


def say(ok, text):
    print(f"[{'✓' if ok else '!'}] {text}", flush=True)
    return ok


def call(method, path, body=None, token=None):
    req = urllib.request.Request(
        API + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"X-Account-Token": token} if token else {})})
    try:
        return json.load(urllib.request.urlopen(req, timeout=60))
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{method} {path.split('?')[0]}: HTTP {e.code} "
                           f"{e.read().decode(errors='replace')[:200]}") from None
    except OSError as e:              # refused, timed out, or cut off
        raise RuntimeError(f"{method} {path.split('?')[0]}: no answer from the service ({e}). "
                           "See: journalctl -u 0trust-api") from None


def run(*cmd, stdin=None, check=True):
    p = subprocess.run(cmd, input=stdin, text=True, capture_output=True)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(cmd[:4])}: {p.stderr.strip()[:200]}")
    return p.stdout.strip()


def query(sql, *args):
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    try:
        return c.execute(sql, args).fetchone()
    finally:
        c.close()


def trial():
    ch = call("GET", "/api/v1/trial/challenge")
    n = 0
    while int.from_bytes(hashlib.sha256(f"{ch['nonce']}:{n}".encode()).digest(),
                         "big") >> (256 - ch["bits"]):
        n += 1
    return call("POST", "/api/v1/trial", {
        "nonce": ch["nonce"], "expires_at": ch["expires_at"],
        "signature": ch["signature"], "solution": str(n), "source": "check"})["token"]


def close_tunnel():
    run("ip", "link", "del", IFACE, check=False)
    run("ip", "netns", "del", NS, check=False)
    run("rm", "-rf", f"/etc/netns/{NS}", check=False)


def open_tunnel(cfg, private):
    """
    Make the interface here and then move it: its encrypted packets keep
    leaving through this server's network, while the namespace has the tunnel
    as its only way out. So nothing in there can succeed by going around it.
    """
    peer = cfg["peers"][0]
    run("ip", "netns", "add", NS)
    run("ip", "link", "add", IFACE, "type", "wireguard")
    psk = f"PresharedKey = {peer['preshared_key']}\n" if peer.get("preshared_key") else ""
    run("wg", "setconf", IFACE, "/dev/stdin", stdin=(
        f"[Interface]\nPrivateKey = {private}\n[Peer]\nPublicKey = {peer['public_key']}\n"
        f"{psk}Endpoint = {peer['endpoint']}\nAllowedIPs = 0.0.0.0/0\n"
        "PersistentKeepalive = 5\n"))
    run("ip", "link", "set", IFACE, "netns", NS)
    run("ip", "-n", NS, "addr", "add", cfg["interface_ip"], "dev", IFACE)
    run("ip", "-n", NS, "link", "set", IFACE, "mtu", str(cfg["mtu"]), "up")
    run("ip", "-n", NS, "link", "set", "lo", "up")
    run("ip", "-n", NS, "route", "add", "default", "dev", IFACE)
    os.makedirs(f"/etc/netns/{NS}", exist_ok=True)
    with open(f"/etc/netns/{NS}/resolv.conf", "w") as f:
        f.write(f"nameserver {cfg['dns'][0]}\n")


def try_route(entry, exit_, token, private, public):
    name = f"{entry} to {exit_}" if exit_ else entry
    cfg = call("POST", "/api/v1/wg/register", {
        "pubkey": public, "device_name": "launch check", "region": entry,
        "exit_region": exit_, "supports_psk": True}, token)
    want = query("SELECT public_ip FROM mesh_nodes WHERE id = ?", cfg["exit_node"])[0]
    close_tunnel()
    open_tunnel(cfg, private)
    deadline, shook, seen = time.time() + WAIT, False, ""
    while time.time() < deadline and not seen:
        out = run("ip", "netns", "exec", NS, "wg", "show", IFACE, "latest-handshakes")
        shook = out.split()[-1:] not in ([], ["0"])
        if not shook:
            time.sleep(2)
            continue
        for url in IP_URLS:
            got = run("ip", "netns", "exec", NS, "curl", "-4", "-fsS", "--noproxy", "*",
                      "--max-time", "8", url, check=False)
            if re.fullmatch(r"\d+(\.\d+){3}", got):
                seen = got
                break
    if seen == want:
        return say(True, f"{name}: websites see {seen}, the {exit_ or entry} node")
    if seen:
        return say(False, f"{name}: websites see {seen}, but the node is {want}")
    if shook:
        return say(False, f"{name}: the node answers, but no web page loads through it")
    return say(False, f"{name}: {cfg['peers'][0]['endpoint']} never answered. Is that UDP "
                      "port blocked by the provider's firewall?")


def tunnel(regions):
    if subprocess.run(["ip", "link", "add", "dev", "ztvprobe", "type", "wireguard"],
                      capture_output=True).returncode:
        return say(False, "this server cannot run WireGuard, so it cannot test the nodes. "
                          "Connect with the app from another machine instead.")
    run("ip", "link", "del", "ztvprobe")
    routes = [(r, None) for r in regions]
    if len(regions) > 1:
        routes += [(r, regions[(i + 1) % len(regions)]) for i, r in enumerate(regions)]
    token = trial()
    say(True, "the free trial works")
    private = run("wg", "genkey")
    public = run("wg", "pubkey", stdin=private)
    good = True
    try:
        for entry, exit_ in routes:
            try:
                good &= try_route(entry, exit_, token, private, public)
            except RuntimeError as e:
                good = say(False, f"{entry}{f' to {exit_}' if exit_ else ''}: {e}")
    finally:
        close_tunnel()
        try:
            call("DELETE", f"/api/v1/devices/{public}", token=token)
        except RuntimeError:
            pass                      # it was never registered
    return good


def payment():
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "api"))
    import chainwatch
    key = os.environ["WALLET_BTC"]
    # A wallet used before makes the first invoice slow: the service skips its
    # used addresses one lookup at a time, gives up with a 502 after a while,
    # and carries on from there on the next request.
    for attempt in range(TRIES):
        try:
            made = call("POST", "/api/v1/account", {"months": 1, "currency": "BTC"})
            break
        except RuntimeError as e:
            if "HTTP 502" not in str(e) or attempt == TRIES - 1:
                raise
            time.sleep(2)
    m = call("GET", f"/api/v1/payment/{made['invoice_id']}/methods")["methods"][0]
    index = query("SELECT derivation_index FROM invoices WHERE id = ?", made["invoice_id"])[0]
    mine = chainwatch.receive_address(key, index, coin="BTC")
    if m["address"] != mine:
        return say(False, f"the checkout gives out {m['address']}, but this wallet's address "
                          f"number {index} is {mine}. Another wallet is set in the dashboard.")
    say(True, f"a ${made['amount_usd']} month is {m['amount']} BTC, to your own address {mine}")
    before = time.time()
    p = subprocess.run(["systemctl", "start", "0trust-poll.service"], capture_output=True)
    log = run("journalctl", "-u", "0trust-poll", "--since", f"@{int(before)}",
              "-o", "cat", "--no-pager", check=False)
    if p.returncode or not re.search(r"checked \d+ pending", log) \
            or f"failed for {made['invoice_id']}" in log:
        return say(False, f"the payment watcher had trouble: {log.strip()[-300:]}")
    return say(True, "the payment watcher checked it on the blockchain")


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "tunnel":
        check = lambda: tunnel(sys.argv[2:])
    elif sys.argv[1:] == ["payment"]:
        check = payment
    else:
        sys.exit(__doc__)
    try:
        sys.exit(not check())
    except RuntimeError as e:
        sys.exit(not say(False, str(e)))
    except Exception as e:
        # launch.sh shows only the marked lines, so a bare traceback would
        # leave the operator with a failure and no reason. It goes to the log.
        traceback.print_exc()
        sys.exit(not say(False, f"the check itself failed: {type(e).__name__}: {e}"))
