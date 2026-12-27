#!/usr/bin/env python3
"""
Run scripts/indexnow.py against a local site and a local IndexNow endpoint.

The script runs unattended once a day on a box nobody is watching, and both
ways it can go wrong are quiet: submitting pages that did not change, which
gets a site ignored, or recording a submission no engine accepted, which
means the change is never announced at all.
"""
import http.server, json, os, re, shutil, subprocess, sys, threading
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H

FAIL, PASS = [], []
def check(n, ok, d=""):
    (PASS if ok else FAIL).append(n)
    print(("  PASS  " if ok else "  FAIL  ") + n + ("" if ok else f"\n          {d}"))

TMP = H.tempdir("0trust-indexnow-")
WEB = os.path.join(TMP, "www")
STATE = os.path.join(TMP, "state.json")
KEY = "0123456789abcdef0123456789abcdef"
SCRIPT = os.path.join(H.REPO, "scripts", "indexnow.py")
got, answer, key_live = [], [200], [False]


class Site(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_GET(self):
        ok = self.path == "/indexnow-key.txt" and key_live[0]
        self.send_response(200 if ok else 404)
        self.end_headers()
        if ok:
            self.wfile.write(KEY.encode() + b"\n")

    def do_POST(self):
        got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(answer[0])
        self.end_headers()


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{srv.server_port}"

# The real site with its sitemap pointed at the local server, so the mapping
# from a URL to its file is tested on the pages that ship.
shutil.copytree(os.path.join(H.REPO, "web"), WEB)
SITEMAP = os.path.join(WEB, "sitemap.xml")
text = open(SITEMAP).read().replace("https://0trustvpn.com", BASE)
open(SITEMAP, "w").write(text)
URLS = set(re.findall(r"<loc>([^<]+)</loc>", text))


def run(*extra):
    got.clear()
    env = dict(os.environ, ZTV_INDEXNOW_ENDPOINT=BASE + "/indexnow", no_proxy="127.0.0.1")
    r = subprocess.run([sys.executable, SCRIPT, "--webroot", WEB, "--state", STATE,
                        *extra], capture_output=True, text=True, env=env, timeout=60)
    return r.returncode, r.stdout + r.stderr


rc, out = run()
check("a missing key is an error and sends nothing", rc == 1 and not got, out)
open(os.path.join(WEB, "indexnow-key.txt"), "w").write(KEY + "\n")

rc, out = run()
check("before the domain serves the key it waits, without failing",
      rc == 0 and not got and not os.path.exists(STATE), out)

key_live[0] = True
rc, out = run("--dry-run")
check("a dry run sends nothing", rc == 0 and not got and "/linux-vpn" in out, out)

answer[0] = 429
rc, out = run()
check("a refusal is reported and not recorded as sent",
      rc == 1 and len(got) == 1 and not os.path.exists(STATE), out)

answer[0] = 202
rc, out = run()
check("the first accepted run names every page in the sitemap",
      rc == 0 and len(got) == 1 and set(got[0]["urlList"]) == URLS, (out, got))
check("and carries the host, the key and nothing else",
      bool(got) and set(got[0]) == {"host", "key", "keyLocation", "urlList"}
      and got[0]["host"] == "127.0.0.1" and got[0]["key"] == KEY
      and got[0]["keyLocation"] == BASE + "/indexnow-key.txt", got)

rc, out = run()
check("an unchanged site submits nothing", rc == 0 and not got, out)

with open(os.path.join(WEB, "help.html"), "a") as f:
    f.write("<!-- edited -->\n")
rc, out = run()
check("one edited page submits that page alone",
      rc == 0 and got and got[0]["urlList"] == [BASE + "/help"], (out, got))

open(SITEMAP, "w").write(re.sub(
    r"(?s)  <url>\s*<loc>[^<]*/renew</loc>.*?</url>\n", "", text))
rc, out = run()
check("a page that left the sitemap is submitted once",
      rc == 0 and got and got[0]["urlList"] == [BASE + "/renew"], (out, got))
rc, out = run()
check("and only once", rc == 0 and not got, out)

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
sys.exit(1 if FAIL else 0)
