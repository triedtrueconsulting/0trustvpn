#!/usr/bin/env python3
"""
scripts/launch.sh, up to the point where it would change a server.

`ssh` is a stand-in that plays four healthy servers and records how it was
called. Skips (77) without ssh-keygen. What this guards: a wrong answer must stop the run before anything is
sent, and no key may ever appear in a process list. Installing for real needs
real machines; docs/DEPLOY.md's command ends with its own proof for that.
"""
import os, re, shutil, socket, stat, subprocess, sys, threading
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H

FAIL, PASS = [], []
def check(n, ok, d=""):
    (PASS if ok else FAIL).append(n)
    print(("  PASS  " if ok else "  FAIL  ") + n + ("" if ok else f"\n          {d}"))

if not shutil.which("ssh-keygen"):
    print("  SKIP  ssh-keygen not installed")
    sys.exit(77)

TMP = H.tempdir("0trust-launch-")
BIN, ARGV = os.path.join(TMP, "bin"), os.path.join(TMP, "argv")
os.makedirs(BIN)
with open(os.path.join(BIN, "ssh"), "w") as f:
    f.write(f"""#!{sys.executable}
import os, re, sys
open({ARGV!r}, "a").write(" ".join(sys.argv) + "\\n")
body = sys.stdin.read()
host = re.findall(r"@([0-9.]+)", " ".join(sys.argv))[-1]
if host == os.environ.get("DOWN"):
    sys.exit("ssh: connect to host " + host + " port 22: No route to host")
if "ztvprobe" in body:
    if host == os.environ.get("LXC"):
        print("    - it cannot run WireGuard"); sys.exit(1)
elif "cdn-cgi/trace" in body:
    print({{"203.0.113.11": "CH", "203.0.113.12": "IS"}}.get(host, "RO"))
elif "getent" in body:
    print(os.environ.get("DNS", "203.0.113.10"))
""")
os.chmod(os.path.join(BIN, "ssh"), 0o755)

# The account key from the BIP84 specification's test vectors, and its first
# receive address as printed there.
ZPUB = ("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtf"
        "SdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs")
FIRST = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
GOOD = dict(DOMAIN="0trustvpn.com", EMAIL="a@example.com", CONTROL="203.0.113.10",
            NODE_ZUR="203.0.113.11", NODE_REY="203.0.113.12", NODE_BUC="203.0.113.13",
            WALLET_BTC="later", BACKUP_KEY="skip")
n = 0

def plan(env=None, **change):
    global n
    n += 1
    d = os.path.join(TMP, f"home{n}")
    os.makedirs(d)
    with open(os.path.join(d, "launch.conf"), "w") as f:
        f.writelines(f"{k}={v}\n" for k, v in {**GOOD, **change}.items())
    p = subprocess.run(
        [os.path.join(H.REPO, "scripts", "launch.sh"), "--plan"],
        env={**os.environ, "HOME": d, "ZTV_LAUNCH_DIR": d,
             "PATH": BIN + os.pathsep + os.environ["PATH"], **(env or {})},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, timeout=120)
    return p.returncode, re.sub(r"\x1b\[[0-9;]*m", "", p.stdout), d

pin_before = open(os.path.join(H.REPO, "scripts", "wallet.pin")).read()

print("[1] a good set of answers")
rc, out, d = plan()
check("the plan passes", rc == 0 and "Everything is ready" in out, out[-600:])
check("and says what an unset wallet means", "cannot pay" in out, out[-600:])
key = os.path.join(d, "id_ed25519")
check("the ssh key is readable by its owner only",
      os.path.exists(key) and stat.S_IMODE(os.stat(key).st_mode) == 0o600)
check("a missing node is called out",
      "2 of 3 nodes" in plan(NODE_BUC="")[1])

print("[2] wrong answers stop before any server is touched")
for name, change, want in [
    ("one server listed twice", dict(NODE_REY="203.0.113.11"), "listed twice"),
    ("an impossible address", dict(NODE_REY="203.0.113.999"), "NODE_REY must be"),
    ("a domain with https://", dict(DOMAIN="https://0trustvpn.com"), "DOMAIN must be"),
    ("a private wallet key", dict(WALLET_BTC="zprvAWgYBBk7JR8Gj"), "PRIVATE key"),
    ("a mistyped wallet key", dict(WALLET_BTC=ZPUB.replace("4wAc", "4wAd")), "was refused"),
    ("another wallet than the pinned one", dict(WALLET_BTC=ZPUB), "wallet.pin"),
    ("the private backup key", dict(BACKUP_KEY="AGE-SECRET-KEY-1ABC"), "PRIVATE key"),
    ("a port multi-hop needs", dict(WG_PORT="53000"), "52000-59999"),
    ("both services on one port", dict(OBFS_PORT="443"), "must differ"),
    ("a misspelled setting", dict(EMIAL="x"), "unknown setting EMIAL"),
]:
    open(ARGV, "w").close()
    rc, out, _ = plan(**change)
    check(name, rc != 0 and want in out and not open(ARGV).read(), out[-400:])

print("[3] problems on the servers")
rc, out, _ = plan(env={"DOWN": "203.0.113.12"})
check("an unreachable server is named, with the key to add",
      rc != 0 and "cannot log in to rey (203.0.113.12)" in out and "ssh-ed25519 " in out, out[-600:])
rc, out, _ = plan(env={"LXC": "203.0.113.11"})
check("a server without WireGuard is refused, and only that one",
      rc != 0 and "zur (203.0.113.11) is not suitable" in out
      and out.count("is not suitable") == 1, out[-600:])
rc, out, _ = plan(env={"DNS": "198.51.100.7"})
check("a domain pointing elsewhere gets the exact records to set",
      rc != 0 and "A   www   203.0.113.10" in out, out[-600:])

print("[4] the wallet key stays private")
pin = os.path.join(TMP, "wallet.pin")
open(ARGV, "w").close()
subprocess.run([os.path.join(H.REPO, "scripts", "check-wallet.sh"), "--pin-file", pin,
                "--pin", ZPUB], check=True, capture_output=True)
rc, out, _ = plan(env={"ZTV_WALLET_PIN_FILE": pin}, WALLET_BTC=ZPUB)
check("a pinned wallet passes and shows its first address",
      rc == 0 and FIRST in out, out[-600:])
check("it is never on an ssh command line", ZPUB not in open(ARGV).read())
check("and the repository's own pin is left alone",
      open(os.path.join(H.REPO, "scripts", "wallet.pin")).read() == pin_before)

print("[5] a proof that cannot finish says why, on a line launch.sh shows")


def proof(*answers):
    """Run the payment proof against a service that gives these answers in turn."""
    srv = socket.create_server(("127.0.0.1", 0))
    url = f"http://127.0.0.1:{srv.getsockname()[1]}"

    def serve():
        for answer in answers:
            with srv.accept()[0] as c:
                c.recv(65536)
                c.sendall(answer)
    if not answers:
        srv.close()
    else:
        threading.Thread(target=serve, daemon=True).start()
    p = subprocess.run([sys.executable, os.path.join(H.REPO, "scripts", "live-check.py"), "payment"],
                       capture_output=True, text=True, timeout=60,
                       env={**os.environ, "ZTV_CHECK_API": url, "WALLET_BTC": ZPUB})
    srv.close()
    return p.returncode, [l for l in p.stdout.splitlines() if l.startswith("[!]")], p.stderr


BUSY = b"HTTP/1.0 502 Bad Gateway\r\n\r\nstill looking"
NONSENSE = b"HTTP/1.0 200 OK\r\n\r\nnot json"
for name, answers, want in [
    ("a service that is down", [], "no answer from the service"),
    ("a service that hangs up", [b""], "no answer from the service"),
    ("an answer that makes no sense", [NONSENSE], "the check itself failed"),
    ("a slow wallet lookup is asked again", [BUSY, BUSY, NONSENSE], "the check itself failed"),
    ("but not for ever", [BUSY] * 6 + [NONSENSE], "HTTP 502"),
]:
    rc, lines, err = proof(*answers)
    check(name, rc == 1 and len(lines) == 1 and want in lines[0], f"{rc} {lines} {err[-300:]}")

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
sys.exit(bool(FAIL))
