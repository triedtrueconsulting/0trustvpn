#!/usr/bin/env python3
"""
Drive the Android app on an emulator against the servers run.sh set up.

    android.py <apk> <root certificate> <account token>

It taps what a customer taps, and lets a website say which address the phone
came from. The emulator needs an Android 13 image without Google Play, because
the test has to make it trust the pretend certificate authority.
"""
import os, re, subprocess, sys, tempfile, time
import xml.etree.ElementTree as ET

APK, ROOT_CERT, TOKEN = sys.argv[1:4]
APP = "vpn.zerotrust.app"
SITE = "http://198.51.100.7/"
SITE6 = "http://[2001:db8:ffff::7]/"
failed = 0

# The Android image has no curl, so the phone gets a small one: it prints the
# page, or its size when the page is long.
FETCH = """package main
import ("fmt"; "io"; "net/http"; "os"; "time")
func main() {
	c := http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse }}
	if len(os.Args) > 2 { c.Timeout = 10 * time.Second }
	r, err := c.Get(os.Args[1])
	if err != nil { fmt.Println("dead"); return }
	b, err := io.ReadAll(r.Body)
	if err != nil { fmt.Println("cut off after", len(b)); return }
	if len(b) > 1000 { fmt.Println(len(b)) } else { fmt.Print(string(b)) }
}
"""


def adb(*args, check=True, timeout=120):
    p = subprocess.run(["adb", *args], capture_output=True, timeout=timeout)
    out = p.stdout.decode(errors="replace")
    if check and p.returncode:
        sys.exit(f"adb {' '.join(args)}: {out}{p.stderr.decode(errors='replace')}")
    return out.strip()


def shell(cmd, **kw):
    return adb("shell", cmd, **kw)


def check(name, want, got):
    global failed
    ok = want == got
    failed += not ok
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + ("" if ok else f" (wanted {want!r}, got {got!r})"),
          flush=True)


def screen():
    """Every visible text on the screen, with where to tap it."""
    shell("uiautomator dump /data/local/tmp/ui.xml", check=False)
    raw = shell("cat /data/local/tmp/ui.xml", check=False)
    seen = []
    try:
        nodes = ET.fromstring(raw).iter("node")
    except ET.ParseError:
        return seen
    for n in nodes:
        x1, y1, x2, y2 = map(int, re.findall(r"\d+", n.get("bounds")))
        for text in {n.get("text"), n.get("content-desc")} - {"", None}:
            seen.append((text, (x1 + x2) // 2, (y1 + y2) // 2))
    return seen


def wait(*texts, seconds=60, scroll=False):
    """The first of these texts to show up, as (text, x, y)."""
    end, n = time.time() + seconds, 0
    while time.time() < end:
        now = screen()
        for want in texts:
            for item in now:
                if item[0] == want:
                    return item
        if scroll:
            # Down for a while, then back up: the target may be either way.
            a, b = (1700, 900) if n % 8 < 4 else (900, 1700)
            shell(f"input swipe 500 {a} 500 {b} 300")
            n += 1
        time.sleep(1)
    print("  on screen:", [t for t, _, _ in screen()])
    sys.exit(f"  FAIL  never saw {' or '.join(texts)}")


def tap(*texts, **kw):
    item = wait(*texts, **kw)
    shell(f"input tap {item[1]} {item[2]}")
    return item[0]


def visits(url):
    return shell(f"/data/local/tmp/fetch '{url}' quick", check=False)


def connected(name, exit_v4, exit_v6):
    state = wait("Connected", "Not connected", seconds=90, scroll=True)[0]
    check(f"{name}: the app says it is connected", "Connected", state)
    check(f"{name}: a website sees the exit", exit_v4, visits(SITE))
    check(f"{name}: over IPv6 too", exit_v6, visits(SITE6))
    check(f"{name}: a 5 MB page loads", "5000000",
          shell(f"/data/local/tmp/fetch '{SITE}big'", check=False))
    check(f"{name}: names resolve through the node", True,
          "bytes from" in shell("ping -c1 -W5 dns.quad9.net", check=False)
          or "PING dns.quad9.net (" in shell("ping -c1 -W5 dns.quad9.net", check=False))


def disconnect():
    tap("Disconnect", scroll=True)
    wait("Disconnected", scroll=True)


def choose(field, country):
    tap(field, scroll=True)
    tap(country)


def main():
    adb("root"); time.sleep(3); adb("wait-for-device")
    # Trust the pretend certificate authority, and find the control plane.
    name = subprocess.run(["openssl", "x509", "-subject_hash_old", "-noout", "-in", ROOT_CERT],
                          capture_output=True, text=True, check=True).stdout.strip()
    adb("push", ROOT_CERT, f"/data/local/tmp/{name}.0")
    store = "/system/etc/security/cacerts"
    shell(f"mkdir -p /data/local/tmp/ca && cp {store}/* /data/local/tmp/{name}.0 /data/local/tmp/ca/ "
          f"&& mount -t tmpfs tmpfs {store} && cp /data/local/tmp/ca/* {store}/ "
          f"&& chmod 644 {store}/* && chcon u:object_r:system_file:s0 {store}/*")
    shell("printf '127.0.0.1 localhost\\n203.0.113.10 0trustvpn.com\\n' > /data/local/tmp/hosts "
          "&& chmod 644 /data/local/tmp/hosts && chcon u:object_r:system_file:s0 /data/local/tmp/hosts "
          "&& mount -o bind /data/local/tmp/hosts /system/etc/hosts")
    adb("unroot", check=False); time.sleep(3); adb("wait-for-device")
    for s in ("window_animation", "transition_animation", "animator_duration"):
        shell(f"settings put global {s}_scale 0")

    with tempfile.TemporaryDirectory() as d:
        open(f"{d}/fetch.go", "w").write(FETCH)
        subprocess.run(["go", "build", "-o", f"{d}/fetch", f"{d}/fetch.go"], check=True,
                       env={**os.environ, "CGO_ENABLED": "0"})
        adb("push", f"{d}/fetch", "/data/local/tmp/fetch")
    shell("chmod 755 /data/local/tmp/fetch")

    adb("install", APK, timeout=300)
    shell(f"pm grant {APP} android.permission.POST_NOTIFICATIONS")
    adb("logcat", "-c")
    shell(f"am start -W -n {APP}/.MainActivity")

    print("\n== the Android app", flush=True)
    check("the phone reaches the control plane on its own", True,
          visits("http://203.0.113.10/") not in ("", "dead"))
    check("before connecting, the website is out of reach", "dead", visits(SITE))
    tap("Account token", "XXXX-XXXX-XXXX-XXXX")
    shell(f"input text {TOKEN}")
    shell("input keyevent 111")        # close the keyboard
    tap("Sign in")
    wait("Connect")
    tap("Connect")
    # Android asks once whether this app may be a VPN.
    if wait("OK", "Connected", "Not connected", seconds=60)[0] == "OK":
        tap("OK")
    connected("Zurich", "203.0.113.11", "2001:db8:77::11")
    disconnect()
    check("after disconnecting, the website is out of reach", "dead", visits(SITE))

    choose("Entry", "Reykjavik, Iceland")
    tap("Multi-hop", scroll=True)
    choose("Exit", "Bucharest, Romania")
    tap("Connect", scroll=True)
    connected("two hops", "203.0.113.13", "2001:db8:77::13")
    disconnect()

    tap("Connect", scroll=True)
    connected("stealth and two hops", "203.0.113.13", "2001:db8:77::13")
    item = wait("On — a network filter cannot tell this is WireGuard, and HTTPS takes "
                "over where UDP is blocked.",
                "Requested, but this node runs no relay — connected directly and "
                "identifiable as WireGuard.", scroll=True)
    check("stealth is on without being asked for", True, item[0].startswith("On"))
    disconnect()

    # The entry node stops answering. The app must not call that connected.
    subprocess.run(["docker", "pause", "ztv-rey"], check=True, stdout=subprocess.DEVNULL)
    tap("Connect", scroll=True)
    check("a server that does not answer is not called connected", "Not connected",
          wait("Connected", "Not connected", seconds=90, scroll=True)[0])
    subprocess.run(["docker", "unpause", "ztv-rey"], check=True, stdout=subprocess.DEVNULL)
    tap("Try again", scroll=True)
    connected("the server is back", "203.0.113.13", "2001:db8:77::13")
    disconnect()


try:
    main()
finally:
    log = adb("logcat", "-d", check=False)
    crash = re.search(r"FATAL EXCEPTION(.*\n){1,25}", log)
    if crash:
        failed += 1
        print(crash.group(0))
    if failed or sys.exc_info()[0]:
        print("\n".join(l for l in log.splitlines()
                        if re.search(r"WireGuard|zerotrust|0trust|okhttp", l, re.I)
                        and "UAPI" not in l)[-6000:])
print(f"\n  {failed} failed")
sys.exit(failed > 0)
