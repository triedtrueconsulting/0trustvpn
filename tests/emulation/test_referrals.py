#!/usr/bin/env python3
"""
Invite codes against a running control plane: both rewards, once each, on
every path a payment can settle through, and nothing left behind afterwards.

The last part matters as much as the money. The link between an account and
its inviter is the only record in this product that connects two customers,
and privacy.html gives it an end date.
"""
import http.cookiejar, http.server, json, os, sqlite3, subprocess, sys, threading, time
import urllib.error, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H

FAIL, PASS = [], []
def check(n, ok, d=""):
    (PASS if ok else FAIL).append(n)
    print(("  PASS  " if ok else "  FAIL  ") + n + ("" if ok else f"\n          {d}"))

TMP = H.tempdir("0trust-referrals-"); DB = os.path.join(TMP, "0trust.db")
os.environ["ZTV_DB_PATH"] = DB
API_DIR = os.path.join(H.REPO, "api")
sys.path.insert(0, API_DIR)
import main as api_main; api_main.init_db()
import poll_invoices, referrals
H.seed_nodes(DB)
DAY, MONTH = 86400, 30 * 86400


def sql(q, *a):
    c = sqlite3.connect(DB, timeout=30); c.row_factory = sqlite3.Row
    with c:
        rows = c.execute(q, a).fetchall()
    c.close()
    return rows

def status(tok):
    return H.call("GET", "/api/v1/account/status", headers={"X-Account-Token": tok})[1]

def acct_id(tok):
    return sql("SELECT id FROM accounts WHERE token_hash=?", api_main.hash_token(tok))[0]["id"]

def signup(code="", months=1):
    st, b = H.call("POST", "/api/v1/account", {"months": months, "invite": code})
    assert st == 200, (st, b)
    return b["token"], b["invoice_id"]

def invite(tok):
    return H.call("POST", "/api/v1/account/invite", headers={"X-Account-Token": tok})

def sweep():
    r = subprocess.run([sys.executable, os.path.join(API_DIR, "sweep.py")],
                       capture_output=True, text=True, timeout=120,
                       env=dict(os.environ, ZTV_DB_PATH=DB))
    assert r.returncode == 0, r.stderr[-800:]

def days_left(tok):
    return round((status(tok)["expires_at"] - time.time()) / DAY, 1)


H.boot(DB, workers=2)
srv = None
try:
    print("\n[1] getting a code")
    fresh, _ = signup()
    check("an account that never paid cannot invite", invite(fresh)[0] == 403, invite(fresh))
    inviter, _ = H.paid_account()
    st, inv = invite(inviter)
    check("a paid account gets a code", st == 200 and len(inv["code"]) == 11, inv)
    check("asking again returns the same one", invite(inviter)[1]["code"] == inv["code"])
    code = inv["code"]

    print("\n[2] a code that cannot work is refused before any money moves")
    n = sql("SELECT COUNT(*) c FROM accounts")[0]["c"]
    st, b = H.call("POST", "/api/v1/account", {"months": 1, "invite": "AAAAA-AAAAA"})
    check("an unknown code is refused with a reason", st == 400 and "does not exist" in b["detail"], b)
    check("and leaves no account behind", sql("SELECT COUNT(*) c FROM accounts")[0]["c"] == n)
    st, b = H.call("POST", "/api/v1/account/topup", {"months": 1, "invite": code},
                   headers={"X-Account-Token": inviter})
    check("your own code is refused", st == 400 and "your own" in b["detail"], b)
    other, _ = H.paid_account()
    st, b = H.call("POST", "/api/v1/account/topup", {"months": 1, "invite": code},
                   headers={"X-Account-Token": other})
    check("an account that already paid cannot use one", st == 400, b)

    print("\n[3] the friend's month arrives with the payment, once")
    friend, invoice = signup(code.lower().replace("-", " "))
    check("nothing is given before payment", status(friend)["status"] != "active")
    before = status(inviter)["expires_at"]
    H.settle(invoice)
    check("one paid month and one free one", 59.9 <= days_left(friend) <= 60, days_left(friend))
    for _ in range(3):
        H.settle(invoice)
    check("a replayed webhook gives nothing more", days_left(friend) <= 60, days_left(friend))
    check("the inviter waits", status(inviter)["expires_at"] == before)
    check("and can see one is on its way", invite(inviter)[1]["pending"] == 1)
    _, top = H.call("POST", "/api/v1/account/topup", {"months": 1},
                    headers={"X-Account-Token": friend})
    H.settle(top["invoice_id"])
    check("a second payment earns no second reward",
          89.8 <= days_left(friend) <= 90, days_left(friend))

    print("\n[4] the inviter's month, and then forgetting")
    fid = acct_id(friend)
    sql("UPDATE invite_links SET paid_at = paid_at - ? WHERE account_id=?", 34 * DAY, fid)
    sweep()
    check("not before the refund window is over", status(inviter)["expires_at"] == before)
    sql("UPDATE invite_links SET paid_at = paid_at - ? WHERE account_id=?", 2 * DAY, fid)
    sweep()
    check("then exactly one month", status(inviter)["expires_at"] == before + MONTH,
          status(inviter)["expires_at"] - before)
    check("the link is gone", not sql("SELECT 1 FROM invite_links WHERE account_id=?", fid))
    sweep()
    check("another sweep gives nothing", status(inviter)["expires_at"] == before + MONTH)
    after = invite(inviter)[1]
    check("only a count is left", after["months_earned"] == 1 and after["pending"] == 0, after)

    lapsed, _ = H.paid_account()
    lcode = invite(lapsed)[1]["code"]
    f2, i2 = signup(lcode); H.settle(i2)
    sql("UPDATE accounts SET expires_at=?, status='expired' WHERE id=?",
        int(time.time()) - 5 * DAY, acct_id(lapsed))
    sql("UPDATE invite_links SET paid_at=1 WHERE account_id=?", acct_id(f2))
    sweep()
    s = status(lapsed)
    check("a lapsed inviter is brought back for a full month",
          s["status"] == "active" and 29.9 <= days_left(lapsed) <= 30, s)

    unpaid, _ = signup(code)
    sql("UPDATE invite_links SET created_at=1 WHERE account_id=?", acct_id(unpaid))
    sweep()
    check("a code never followed by a payment is forgotten too",
          not sql("SELECT 1 FROM invite_links WHERE account_id=?", acct_id(unpaid)))

    print("\n[5] the other two ways a payment settles, and a refund")
    f3, i3 = signup(code)
    c = sqlite3.connect(DB, timeout=30, isolation_level=None); c.row_factory = sqlite3.Row
    c.execute("BEGIN IMMEDIATE")
    poll_invoices.credit(c, c.execute("SELECT * FROM invoices WHERE id=?", (i3,)).fetchone(),
                         int(time.time()))
    c.execute("COMMIT"); c.close()
    check("the invoice poller gives it", 59.9 <= days_left(f3) <= 60, days_left(f3))

    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    csrf = {}
    def adm(path, body=None):
        r = urllib.request.Request(H.API + "/api/v1/admin" + path, method="POST",
            data=json.dumps(body or {}).encode(),
            headers={"Content-Type": "application/json", **csrf})
        with opener.open(r, timeout=30) as resp:
            return json.loads(resp.read())
    out = adm("/setup", {"username": "ops", "password": "correct horse battery 9"})
    csrf["X-Admin-CSRF"] = out["csrf"]
    f4, i4 = signup(code)
    out = adm(f"/invoices/{i4}/settle")
    check("settling by hand gives it, and reports the right date",
          59.9 <= days_left(f4) <= 60 and out["expires_at"] == status(f4)["expires_at"], out)
    adm(f"/invoices/{i4}/refund")
    s = status(f4)
    check("a refund takes back the bought month and the free one",
          s["status"] == "expired" and s["expires_at"] <= time.time() + 5, s)
    was = status(inviter)["expires_at"]
    check("and the inviter's reward is cancelled",
          not sql("SELECT 1 FROM invite_links WHERE account_id=?", acct_id(f4)))
    st, b = H.call("POST", "/api/v1/account/topup", {"months": 1, "invite": code},
                   headers={"X-Account-Token": f4})
    check("a refunded account cannot use a code again", st == 400, b)

    print("\n[6] the pages, in a browser")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        sync_playwright = None
        print("  SKIP  playwright not installed")
    seen = []
    class Site(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a): pass
        def translate_path(self, p):
            p = p.split("?")[0]
            f = "index.html" if p == "/" else p.lstrip("/")
            full = os.path.join(H.REPO, "web", f)
            return full if os.path.exists(full) else full + ".html"
        def relay(self):
            n = int(self.headers.get("Content-Length") or 0)
            r = urllib.request.Request(H.API + self.path, method=self.command,
                data=self.rfile.read(n) if self.command == "POST" else None,
                headers={k: v for k, v in self.headers.items()
                         if k.lower() in ("content-type", "x-account-token")})
            try:
                with urllib.request.urlopen(r, timeout=30) as x: st, d = x.status, x.read()
            except urllib.error.HTTPError as e: st, d = e.code, e.read()
            self.send_response(st); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(d))); self.end_headers(); self.wfile.write(d)
        def do_GET(self):
            seen.append(self.path)
            return self.relay() if self.path.startswith("/api/") else super().do_GET()
        def do_POST(self): self.relay()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    if sync_playwright:
        with sync_playwright() as pw:
            br = H.launch_chromium(pw)
            p = br.new_page()
            p.goto(base + "/invite")
            p.fill("#tok", inviter); p.click("#get")
            p.wait_for_selector("#cardLink:not(.hide)")
            link = p.text_content("#link")
            check("the invite page shows the link", link == f"{base}/#invite={code}", link)
            check("and the link does not contain the account token",
                  inviter not in link and inviter.replace("-", "") not in link)

            p = br.new_page(); p.goto(link)
            p.wait_for_function("document.getElementById('inviteCode').value")
            p.evaluate("openSignup()")
            check("the signup form has the code filled in and explains it",
                  p.input_value("#inviteCode") == code and p.is_visible('#stage1 [data-invite="note"]'))
            p.fill("#inviteCode", "WRONG"); p.click("#stage1 .btn-primary")
            p.wait_for_selector("#inviteErr:not(.hide)")
            check("a wrong code comes back to the form with the reason",
                  p.is_visible("#stage1") and "does not exist" in p.text_content("#inviteErr"))
            p.fill("#inviteCode", code); p.click("#stage1 .btn-primary")
            p.wait_for_function("/^[A-Z0-9-]{19}$/.test(document.getElementById('uuidValue').textContent)")
            tok = p.text_content("#uuidValue")
            check("the signup is linked to the inviter", bool(sql(
                "SELECT 1 FROM invite_links WHERE account_id=? AND inviter_id=?",
                acct_id(tok), acct_id(inviter))))
            check("trial links carry the code on", p.get_attribute(".sitenav-cta", "href")
                  == "/trial#invite=" + code, p.get_attribute(".sitenav-cta", "href"))
            check("opening an invite link sends the code to no server",
                  not any(code in s for s in seen), [s for s in seen if code in s])

            print("\n[7] switched off")
            sql("INSERT INTO settings (key, value, updated_at) VALUES ('ZTV_REFERRALS_ENABLED','0',0)")
            p = br.new_page(); p.goto(base + "/#invite=" + code)
            p.wait_for_load_state("networkidle"); p.evaluate("openSignup()")
            check("the signup form no longer mentions invites", not p.is_visible("#inviteCode"))
            br.close()
    check("codes are refused", H.call("POST", "/api/v1/account",
          {"months": 1, "invite": code})[0] == 400)
    check("and nobody can get one", invite(inviter)[0] == 404)
finally:
    if srv: srv.shutdown()
    H.shutdown()

print(f"\n  {len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    print("  failures: " + ", ".join(FAIL))
sys.exit(1 if FAIL else 0)
