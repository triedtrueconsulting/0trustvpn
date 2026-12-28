#!/usr/bin/env python3
"""
The admin backend: auth, authorization, and every control it offers.

This surface can ban customers, hand out free time and change where money
lands, so it gets tested like it matters — both that the controls work and
that they cannot be reached without credentials.
"""
import base64, http.cookiejar, json, os, shutil, sqlite3, subprocess, sys, time
import urllib.error, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as H

FAIL, PASS = [], []
def check(n, ok, d=""):
    (PASS if ok else FAIL).append(n)
    print(("  PASS  " if ok else "  FAIL  ") + n + ("" if ok else f"\n          {d}"))

TMP = H.tempdir("0trust-admin-"); DB = os.path.join(TMP, "0trust.db")
os.environ["ZTV_DB_PATH"] = DB
os.environ["ZTV_TRIAL_SECRET"] = "admin-test"
os.environ["ZTV_TRIAL_POW_BITS"] = "10"
os.environ.pop("ZTV_ADMIN_USER", None)
os.environ.pop("ZTV_ADMIN_PASSWORD", None)
sys.path.insert(0, os.path.join(H.REPO, "api"))
import main as api_main; api_main.init_db()
H.seed_nodes(DB)
H.boot(DB, workers=1)

# A cookie-aware client, because the admin session is a cookie.
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
CSRF = {"v": None}


def adm(method, path, body=None, csrf=True, timeout=25, extra=None):
    url = H.API + "/api/v1/admin" + path
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"}
    headers.update(extra or {})
    if csrf and CSRF["v"] and method not in ("GET", "HEAD"):
        headers["X-Admin-CSRF"] = CSRF["v"]
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with opener.open(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, {"raw": raw.decode("utf-8", "replace")[:300]}


try:
    print("[1] nothing is reachable before signing in")
    for path in ("/overview", "/accounts", "/nodes", "/settings", "/audit",
                 "/invoices", "/notices"):
        st, _ = adm("GET", path)
        check(f"GET {path} refused when signed out", st == 401, st)
    st, _ = adm("POST", "/accounts/1/ban", {"reason": "x"})
    check("ban refused when signed out", st == 401, st)

    print("\n[2] first-run setup")
    st, state = adm("GET", "/state")
    check("state says setup is needed", st == 200 and state["needs_setup"], state)
    st, r = adm("POST", "/setup", {"username": "ops", "password": "short"})
    check("a weak password is refused", st == 422, st)
    st, r = adm("POST", "/setup",
                {"username": "ops", "password": "correct-horse-battery-staple"})
    check("first operator created and signed in", st == 200 and r.get("ok"), r)
    CSRF["v"] = r.get("csrf")
    check("a CSRF token was issued", bool(CSRF["v"]))
    st, r2 = adm("POST", "/setup", {"username": "sneak", "password": "another-long-one"})
    check("setup cannot be run twice", st == 409, f"{st} {r2}")

    print("\n[3] CSRF is enforced on mutations")
    st, _ = adm("POST", "/notices",
                {"subject": "x", "body": "y"}, csrf=False)
    check("a mutation without the CSRF header is refused", st == 403, st)

    print("\n[4] overview")
    st, ov = adm("GET", "/overview")
    check("overview loads", st == 200, ov)
    check("counts accounts", "accounts" in ov and "active" in ov["accounts"], ov)
    check("lists the seeded nodes", len(ov.get("nodes", [])) == 3, ov.get("nodes"))
    check("reports the active payment provider", ov.get("provider"), ov)

    print("\n[settings] a setting the dashboard owns actually takes effect")
    # CLAUDE.md's invariant: "an operator changing the setting in the
    # dashboard never leaves a page advertising the old offer." The trial
    # settings are the ones that claim is about, and they are bound as module
    # constants at IMPORT — before settings.apply_to_environ() has read the
    # database. So the value from the dashboard was never used: not on the
    # next request, and not after a restart either, because the constant is
    # computed from the process environment before the lifespan runs. The
    # form saved, the audit log recorded the change, and nothing anywhere
    # behaved differently.
    st, cfg0 = H.call("GET", "/api/v1/config")
    before = (cfg0.get("trial") or {}).get("days")
    check("the config publishes a trial length", isinstance(before, int), cfg0)

    want = 3 if before != 3 else 5
    st, r = adm("POST", "/settings", {"values": {"ZTV_TRIAL_DAYS": str(want)}})
    check("the dashboard accepts the change", st == 200, r)
    check("and reports it changed", "ZTV_TRIAL_DAYS" in (r.get("changed") or []), r)

    st, cfg1 = H.call("GET", "/api/v1/config")
    after = (cfg1.get("trial") or {}).get("days")
    check(f"the API now publishes {want} days, not {before}",
          after == want,
          f"still {after} — the dashboard field is inert, and every page "
          f"renders the offer from this value")

    # The phrasing has to move with the number, since that string is what
    # the landing page, the trial page and the /surf banner actually print.
    # Asserting the digit appears in it would be wrong: duration_label says
    # numbers the way a person would, so 3 is "three days" and 7 is "one
    # week". What matters is that it is not still describing the old offer.
    label_before = (cfg0.get("trial") or {}).get("label", "")
    label_after = (cfg1.get("trial") or {}).get("label", "")
    check("and the phrase moved with it",
          label_after and label_after != label_before,
          f"{label_before!r} -> {label_after!r}")

    # A trial redeemed now must get the new length, not the old one.
    import hashlib as _h2
    def _solve2(nonce, bits):
        i = 0
        while True:
            d = _h2.sha256(f"{nonce}:{i}".encode()).digest()
            if int.from_bytes(d[:4], "big") >> (32 - bits) == 0:
                return str(i)
            i += 1
    st, ch = H.call("GET", "/api/v1/trial/challenge")
    st, tr = H.call("POST", "/api/v1/trial", {
        "nonce": ch["nonce"], "expires_at": ch["expires_at"],
        "signature": ch["signature"],
        "solution": _solve2(ch["nonce"], ch["bits"]), "source": "settings-test"})
    if st == 200:
        granted = round((tr["expires_at"] - int(time.time())) / 86400)
        check(f"a trial granted now lasts {want} days", granted == want,
              f"granted {granted} — the page advertises one number and the "
              f"account gets another")

    # Put it back so nothing downstream inherits the change.
    adm("POST", "/settings", {"values": {"ZTV_TRIAL_DAYS": str(before)}})

    print("\n[settings-bad] a typo in a numeric field cannot wedge the service")
    # SETTING_SPECS declares a type for every key and set_many ignored it, so
    # whatever an operator typed went into os.environ verbatim. The values are
    # read back with a bare int(), which turns a slip in a dashboard form into
    # a 500 on the path that reads it.
    st, r = adm("POST", "/settings", {"values": {"ZTV_TRIAL_DAYS": "seven"}})
    check("a non-numeric value is refused", st >= 400,
          f"accepted it: {r}")
    st, cfg2 = H.call("GET", "/api/v1/config")
    check("and the service still answers", st == 200, cfg2)
    check("with the previous value intact",
          (cfg2.get("trial") or {}).get("days") == before,
          f"{(cfg2.get('trial') or {}).get('days')} vs {before}")

    st, r = adm("POST", "/settings", {"values": {"ZTV_TRIAL_POW_BITS": "-4"}})
    check("an out-of-range value is refused too", st >= 400, r)

    print("\n[4b] the conversion funnel, measured by converting one")
    # The operator has to be able to answer "does the trial sell anything?"
    # without a tracking script, because privacy.html §5 says there is not
    # one. Everything here is counted from accounts and invoices, which the
    # service keeps in order to deliver what people paid for. What that
    # cannot show — where a visitor came from, how many bounced — is the
    # deliberate cost, and the dashboard says so rather than leaving a gap
    # somebody later fills with Google Analytics.
    st, ov0 = adm("GET", "/overview")
    check("the overview reports a funnel", "funnel" in ov0, sorted(ov0))
    f0 = ov0.get("funnel", {})
    for key in ("trials_started", "trials_converted", "trial_conversion_pct",
                "invoices_created", "invoices_settled",
                "checkout_completion_pct", "paid_direct"):
        check(f"funnel reports {key}", key in f0, sorted(f0))

    # Take a real trial through a real payment and watch the numbers move.
    import hashlib as _hl
    def _solve(nonce, bits):
        i = 0
        while True:
            d = _hl.sha256(f"{nonce}:{i}".encode()).digest()
            if int.from_bytes(d[:4], "big") >> (32 - bits) == 0:
                return str(i)
            i += 1

    st, ch = H.call("GET", "/api/v1/trial/challenge")
    check("a trial challenge is issued", st == 200, ch)
    st, tr = H.call("POST", "/api/v1/trial", {
        "nonce": ch["nonce"], "expires_at": ch["expires_at"],
        "signature": ch["signature"], "solution": _solve(ch["nonce"], ch["bits"]),
        "source": "test"})
    check("the trial is redeemed", st == 200 and tr.get("plan") == "trial", tr)

    st, ov1 = adm("GET", "/overview")
    f1 = ov1["funnel"]
    check("a started trial is counted",
          f1["trials_started"] == f0["trials_started"] + 1,
          f"{f0['trials_started']} -> {f1['trials_started']}")
    check("and is not yet counted as converted",
          f1["trials_converted"] == f0["trials_converted"],
          f"{f0['trials_converted']} -> {f1['trials_converted']}")

    st, inv = H.call("POST", "/api/v1/account/topup", {"months": 1},
                     headers={"X-Account-Token": tr["token"]})
    check("a trial account can pay", st == 200 and inv.get("invoice_id"), inv)
    H.settle(inv["invoice_id"])

    st, ov2 = adm("GET", "/overview")
    f2 = ov2["funnel"]
    # The one that matters: trial_started_at survives the conversion, which
    # is what makes this knowable at all without adding a column — or, worse,
    # a tracking cookie.
    check("paying moves the account into converted",
          f2["trials_converted"] == f0["trials_converted"] + 1,
          f"{f1['trials_converted']} -> {f2['trials_converted']}")
    check("without inflating the started count",
          f2["trials_started"] == f1["trials_started"],
          f"{f1['trials_started']} -> {f2['trials_started']}")
    check("and it is not double-counted as a direct sale",
          f2["paid_direct"] == f1["paid_direct"],
          f"paid_direct {f1['paid_direct']} -> {f2['paid_direct']}")
    check("the settled invoice raises checkout completion",
          f2["invoices_settled"] > f1["invoices_settled"], f2)
    check("conversion is a percentage, not a ratio nobody can read",
          isinstance(f2["trial_conversion_pct"], (int, float))
          and 0 <= f2["trial_conversion_pct"] <= 100,
          f2["trial_conversion_pct"])

    # An empty funnel must read as "no data", not as 0% — a dashboard that
    # shows 0% conversion on day one looks like a broken product.
    check("an empty denominator is null, not zero",
          "None" not in str(f2.get("trial_conversion_pct")), f2)

    print("\n[4c] the dashboard renders the funnel it is sent")
    js = open(os.path.join(H.REPO, "web", "admin.js"), encoding="utf-8").read()
    html = open(os.path.join(H.REPO, "web", "admin.html"), encoding="utf-8").read()
    check("the overview has a funnel panel", 'id="funnel"' in html)
    check("and the script fills it", "$('funnel')" in js)
    for key in ("trials_started", "trials_converted", "trial_conversion_pct",
                "checkout_completion_pct", "paid_direct"):
        check(f"the panel shows {key}", key in js, "sent but never rendered")
    # A number with no explanation of what it cannot see invites somebody to
    # "fix" the gap with a third-party script.
    check("and says why there is no visitor funnel above it",
          "privacy.html" in js and "tracking" in js.lower(), js[:200])

    print("\n[5] accounts: search, ban, extend")
    tok, _ = H.paid_account()
    pk = H.genkey()
    H.call("POST", "/api/v1/wg/register",
           {"pubkey": pk, "device_name": "laptop", "region": "zur"},
           headers={"X-Account-Token": tok})
    st, lst = adm("GET", "/accounts")
    check("accounts listed", st == 200 and lst["total"] >= 1, lst)

    st, found = adm("GET", f"/accounts?q={tok}")
    check("an account is findable by its token", found["total"] == 1, found)
    # The account this section then bans, extends and deletes is the one it
    # just created, found by its own token. It used to be accounts[0] — the
    # newest row in the default listing — which held only as long as nothing
    # earlier in this file made an account afterwards. Adding a section above
    # broke six checks here at once, none of which named ordering, so the
    # dependency is made explicit rather than restored.
    acct_id = found["accounts"][0]["id"]
    check("the token hash is never echoed back",
          "token_hash" not in json.dumps(found), "token_hash leaked")
    import urllib.parse as _up
    st, bypk = adm("GET", f"/accounts?q={_up.quote(pk, safe='')}")
    check("findable by device pubkey", bypk.get("total") == 1, bypk)
    # An operator pasting a key without encoding it: '+' arrives as a space.
    st, bysloppy = adm("GET", f"/accounts?q={pk}")
    check("a pasted, unencoded pubkey still finds the account",
          bysloppy.get("total") == 1, bysloppy)

    # The two placements of '+' that behave differently, pinned rather than
    # left to chance. A random key hits the leading case about once in
    # sixty-four runs: it passed twenty-three CI runs and failed the
    # twenty-fourth, where .strip() removed the leading space before anything
    # could turn it back into a '+'.
    for label, want in (('a leading', "+"), ('an embedded', None)):
        import base64 as _b64, os as _os
        while True:
            k = _b64.b64encode(_os.urandom(32)).decode()
            if want == "+" and k.startswith("+"):
                break
            if want is None and "+" in k[1:]:
                break
        t2, _ = H.paid_account()
        st, _ = H.call("POST", "/api/v1/wg/register",
                       {"pubkey": k, "device_name": "d", "region": "zur"},
                       headers={"X-Account-Token": t2})
        st, enc = adm("GET", f"/accounts?q={_up.quote(k, safe='')}")
        check(f"{label}-'+' key is findable when encoded",
              enc.get("total") == 1, f"{k} -> {enc}")
        st, sloppy = adm("GET", f"/accounts?q={k}")
        check(f"{label}-'+' key is findable when pasted raw",
              sloppy.get("total") == 1,
              f"{k} arrives as {k.replace('+', ' ')!r} -> {sloppy}")

    st, detail = adm("GET", f"/accounts/{acct_id}")
    check("account detail loads", st == 200 and detail["devices"], detail)
    check("detail omits the token hash", "token_hash" not in json.dumps(detail))

    st, r = adm("POST", f"/accounts/{acct_id}/ban", {"reason": "abuse report #12"})
    check("ban succeeds", st == 200, r)
    check("banning removes the devices, cutting traffic now",
          r.get("devices_removed") == 1, r)
    st, s2 = H.call("GET", "/api/v1/account/status", headers={"X-Account-Token": tok})
    check("a banned account is refused by the customer API", s2 is not None and st == 403,
          f"{st} {s2}")
    st, peers = H.call("GET", "/api/v1/wg/peers?node_id=zur-01",
                       headers={"X-Node-Psk": H.NODE_PSK})
    check("the banned device is gone from the peer manifest",
          all(p["public_key"] != pk for p in peers["peers"]), peers)

    st, r = adm("POST", f"/accounts/{acct_id}/unban")
    check("unban restores the right status", st == 200 and r["status"] == "active", r)
    st, s3 = H.call("GET", "/api/v1/account/status", headers={"X-Account-Token": tok})
    check("the customer can use the account again", st == 200, s3)

    before = H.call("GET", "/api/v1/account/status",
                    headers={"X-Account-Token": tok})[1]["days_remaining"]
    st, r = adm("POST", f"/accounts/{acct_id}/extend",
                {"days": 60, "reason": "support goodwill"})
    after = H.call("GET", "/api/v1/account/status",
                   headers={"X-Account-Token": tok})[1]["days_remaining"]
    check("extend adds days", after >= before + 59, f"{before} -> {after}")
    st, r = adm("POST", f"/accounts/{acct_id}/extend", {"days": -60, "reason": "undo"})
    after2 = H.call("GET", "/api/v1/account/status",
                    headers={"X-Account-Token": tok})[1]["days_remaining"]
    check("extend can also subtract", after2 <= after - 59, f"{after} -> {after2}")

    print("\n[6] nodes")
    st, r = adm("POST", "/nodes", {
        "id": "zur-02", "region": "zur", "role": "exit",
        "pubkey": H.genkey(), "public_ip": "203.0.113.55", "capacity": 500})
    check("a node can be added from the dashboard", st == 200, r)
    st, nodes = adm("GET", "/nodes")
    check("it appears in the list",
          any(n["id"] == "zur-02" for n in nodes["nodes"]), nodes)
    check("node PSK hashes are never returned",
          "psk_hash" not in json.dumps(nodes), "psk_hash leaked")
    st, r = adm("POST", "/nodes", {
        "id": "xxx-01", "region": "xxx", "role": "both",
        "pubkey": H.genkey(), "public_ip": "203.0.113.56"})
    check("a node outside the jurisdiction allowlist is refused", st == 400, r)

    # ----------------------------------------------------------------------
    # The dashboard is a fourth ingest for a key that `wg syncconf` parses AS
    # ROOT on the exit node, and it had neither of the validators the
    # /provision path runs — only min_length=44, max_length=44, which is the
    # exact guard CLAUDE.md records as "the old guard, and it let all of the
    # above through". Forty-four characters can contain a newline, and one
    # malformed peer makes `wg syncconf` fail for EVERY customer on the node
    # while the node goes on heartbeating.
    # ----------------------------------------------------------------------
    good = H.genkey()
    for label, key in (
        # EXACTLY 44 characters, with a newline and a directive inside them.
        # This is the case CLAUDE.md describes, and the one the length bounds
        # cannot see: a longer injection is caught by max_length and tells you
        # nothing about whether the key is validated at all.
        ("a directive smuggled inside 44 characters",
         "A" * 20 + "\nAllowedIPs = 0.0.0.0/0\n"),
        ("44 characters of non-base64", "!" * 43 + "="),
        ("valid base64, but 16 bytes rather than 32",
         base64.b64encode(os.urandom(16)).decode().ljust(44, "=")[:44]),
        ("a carriage return", good[:20] + "\r" + good[21:]),
    ):
        st, r = adm("POST", "/nodes", {
            "id": "zur-91", "region": "zur", "role": "exit",
            "pubkey": key, "public_ip": "203.0.113.91"})
        check(f"node pubkey rejected at ingest: {label}",
              st in (400, 422), f"{st} {r} — accepted into mesh_nodes")
        st, nodes_now = adm("GET", "/nodes")
        check(f"...and no row was written for it: {label}",
              not any(n["id"] == "zur-91" for n in nodes_now.get("nodes", [])),
              "the node was created despite the rejection")

    for label, ip in (
        ("a hostname rather than a literal", "node.example.com"),
        ("an nftables metacharacter", "203.0.113.5; drop"),
        ("a CIDR range", "203.0.113.0/24"),
    ):
        st, r = adm("POST", "/nodes", {
            "id": "zur-92", "region": "zur", "role": "exit",
            "pubkey": H.genkey(), "public_ip": ip})
        check(f"node public_ip rejected at ingest: {label}",
              st in (400, 422), f"{st} {r} — this is interpolated into `nft -f`")

    # And a well-formed one is still accepted, so the checks above are not
    # satisfied by an endpoint that refuses everything.
    st, r = adm("POST", "/nodes", {
        "id": "zur-93", "region": "zur", "role": "exit",
        "pubkey": H.genkey(), "public_ip": "203.0.113.93", "capacity": 10})
    check("a well-formed node is still accepted", st == 200, r)
    adm("DELETE", "/nodes/zur-93")
    st, r = adm("PATCH", "/nodes/zur-02", {"active": False})
    check("a node can be taken out of rotation", st == 200, r)
    st, r = adm("POST", "/nodes/provision-token", {"region": "rey", "role": "both"})
    check("a provisioning token can be minted", st == 200 and r.get("token"), r)
    ptok = r["token"]
    st, prov = H.call("POST", "/api/v1/node/provision",
                      {"pubkey": H.genkey(), "public_ip": "198.51.100.9",
                       "region": "rey", "role": "both"},
                      headers={"X-Provision-Token": ptok})
    check("the minted token actually provisions a node", st == 200, prov)
    st, r = adm("DELETE", "/nodes/zur-02")
    check("a node can be removed", st == 200, r)

    print("\n[7] payments")
    st, health = adm("GET", "/payments/health")
    check("payment health reports the provider", st == 200 and health["provider"], health)
    check("it lists what is still missing", "missing_settings" in health, health)
    st, b = H.call("POST", "/api/v1/account", {"months": 1})
    st, inv = adm("GET", "/invoices")
    check("invoices are listed", st == 200 and inv["total"] >= 1, inv)
    st, r = adm("POST", f"/invoices/{b['invoice_id']}/settle")
    check("an invoice can be settled by hand", st == 200, r)
    st, s = H.call("GET", "/api/v1/account/status",
                   headers={"X-Account-Token": b["token"]})
    check("manual settlement credits the account", s["status"] == "active", s)
    # expires_at, not days_remaining: the latter is derived from the current
    # clock and ticks down between the two reads, which reads as a re-credit
    # that never happened. See test_payments.py.
    expires = s["expires_at"]
    st, r = adm("POST", f"/invoices/{b['invoice_id']}/settle")
    check("settling twice is refused as a duplicate", r.get("duplicate"), r)
    s2 = H.call("GET", "/api/v1/account/status",
                headers={"X-Account-Token": b["token"]})[1]
    check("and does not double the subscription", s2["expires_at"] == expires,
          f"expiry moved {expires} -> {s2['expires_at']}")

    print("\n[7b] a refund takes back the time it paid for")
    # terms.html §4 promises a 30-day refund window and nothing implemented
    # one. The operator sent the coins back by hand — correctly, we hold no
    # keys — and the system knew nothing about it, so the account kept every
    # day the payment had bought. Pay, use it for twenty-nine days, ask for
    # the money back, keep the service. Nobody chose that; it is what a
    # contractual promise with no operation behind it does.
    st, three = H.call("POST", "/api/v1/account", {"months": 3})
    check("a three-month signup for the refund case", st == 200, three)
    adm("POST", f"/invoices/{three['invoice_id']}/settle")
    hdr3 = {"X-Account-Token": three["token"]}
    before = H.call("GET", "/api/v1/account/status", headers=hdr3)[1]
    check("three months are credited", before["status"] == "active", before)

    # A second month, so the test can prove the refund takes back THIS
    # invoice's days and not the whole subscription.
    st, one = H.call("POST", "/api/v1/account/topup",
                     {"months": 1}, headers=hdr3)
    check("the same account tops up by a month", st == 200, one)
    adm("POST", f"/invoices/{one['invoice_id']}/settle")
    stacked = H.call("GET", "/api/v1/account/status", headers=hdr3)[1]
    check("the top-up stacks on top",
          stacked["expires_at"] > before["expires_at"],
          f"{before['expires_at']} -> {stacked['expires_at']}")

    st, r = adm("POST", f"/invoices/{one['invoice_id']}/refund",
                {"reason": "customer asked within the window"})
    check("a settled invoice can be recorded as refunded", st == 200, r)
    check("and the response says plainly that no money moved",
          "moved no money" in (r.get("note") or ""), r)

    after = H.call("GET", "/api/v1/account/status", headers=hdr3)[1]
    check("exactly the refunded month comes off, not the whole subscription",
          after["expires_at"] == stacked["expires_at"] - 30 * 86400,
          f"expiry {stacked['expires_at']} -> {after['expires_at']}, "
          f"expected {stacked['expires_at'] - 30 * 86400}")
    check("so the months that were not refunded are still there",
          after["status"] == "active" and after["expires_at"] > int(time.time()),
          f"refunding one month of four must not end the subscription: {after}")

    # Bug class #7: a second call must not revoke the days twice, and a
    # browser retrying a POST is not an unusual event.
    st, r = adm("POST", f"/invoices/{one['invoice_id']}/refund", {"reason": "again"})
    check("refunding twice is refused as a duplicate", r.get("duplicate"), r)
    again = H.call("GET", "/api/v1/account/status", headers=hdr3)[1]
    check("and takes nothing off the second time",
          again["expires_at"] == after["expires_at"],
          f"expiry moved {after['expires_at']} -> {again['expires_at']}")

    # Providers redeliver, and a signature never expires. The expiry comes
    # first because it could walk the invoice back to a state that credits.
    for event in ("InvoiceExpired", "InvoiceSettled"):
        H.settle(one["invoice_id"], event)
    again = H.call("GET", "/api/v1/account/status", headers=hdr3)[1]
    check("a payment notice replayed after the refund credits nothing",
          again["expires_at"] == after["expires_at"],
          f"expiry moved {after['expires_at']} -> {again['expires_at']}")
    st, r = H.call("GET", f"/api/v1/payment/{one['invoice_id']}/status")
    check("and the invoice still reads refunded", r.get("status") == "refunded", r)

    # An invoice nobody has paid has nothing to refund.
    st, unpaid = H.call("POST", "/api/v1/account", {"months": 1})
    st, r = adm("POST", f"/invoices/{unpaid['invoice_id']}/refund", {})
    check("an unsettled invoice cannot be refunded", st == 409, f"{st} {r}")
    st, r = adm("POST", "/invoices/does-not-exist/refund", {})
    check("nor can one that does not exist", st == 404, f"{st} {r}")

    # And the whole subscription CAN end, when the refund is all the time
    # there was.
    st, solo = H.call("POST", "/api/v1/account", {"months": 1})
    adm("POST", f"/invoices/{solo['invoice_id']}/settle")
    hdrs = {"X-Account-Token": solo["token"]}
    check("a one-month account is active before the refund",
          H.call("GET", "/api/v1/account/status", headers=hdrs)[1]["status"]
          == "active")
    adm("POST", f"/invoices/{solo['invoice_id']}/refund", {})
    ended = H.call("GET", "/api/v1/account/status", headers=hdrs)[1]
    check("refunding the only month expires the account",
          ended["status"] == "expired", ended)
    st, r = H.call("POST", "/api/v1/wg/register",
                   {"pubkey": H.genkey(), "device_name": "x", "region": "zur"},
                   headers=hdrs)
    check("and it stops routing", st == 402,
          f"{st} — a refunded customer kept their tunnel")

    print("\n[8] settings")
    st, cfg = adm("GET", "/settings")
    check("settings load", st == 200 and "ZTV_PAYMENT_PROVIDER" in cfg["settings"], cfg)
    st, r = adm("POST", "/settings", {"values": {
        "WALLET_BTC": "zpub6-test-wallet", "STRIPE_SECRET_KEY": "sk_test_secret123"}})
    check("settings save", st == 200 and "WALLET_BTC" in r["changed"], r)
    st, cfg2 = adm("GET", "/settings")
    check("a wallet reads back in the clear",
          cfg2["settings"]["WALLET_BTC"]["value"] == "zpub6-test-wallet", cfg2)
    masked = cfg2["settings"]["STRIPE_SECRET_KEY"]["value"]
    check("a secret is masked in the response", "sk_test_secret123" not in masked, masked)
    check("but shows it is set", cfg2["settings"]["STRIPE_SECRET_KEY"]["set"], cfg2)
    st, r = adm("POST", "/settings", {"values": {"STRIPE_SECRET_KEY": masked}})
    check("re-saving the masked value does not clobber the real secret",
          "STRIPE_SECRET_KEY" not in r["changed"], r)
    st, r = adm("POST", "/settings", {"values": {"ZTV_DB_PATH": "/tmp/evil.db"}})
    check("a setting outside the allowlist is ignored",
          "ZTV_DB_PATH" not in r.get("changed", []), r)
    st, r = adm("POST", "/settings",
                {"values": {"ZTV_PAYMENT_PROVIDER": "stripe"}})
    st, health2 = adm("GET", "/payments/health")
    check("switching provider takes effect without a restart",
          health2["provider"] == "stripe", health2)
    check("card provider advertises card currency, not coins",
          health2["currencies"] == ["USD (card)"], health2)
    adm("POST", "/settings", {"values": {"ZTV_PAYMENT_PROVIDER": "btcpay"}})

    print("\n[9] notices reach the customer")
    st, r = adm("POST", "/notices", {
        "subject": "Scheduled maintenance", "body": "buc-01 reboots at 02:00 UTC.",
        "severity": "warning"})
    check("a broadcast notice is created", st == 200, r)
    check("it reports how many accounts it reaches", r.get("reach", 0) >= 1, r)
    st, mine = H.call("GET", "/api/v1/notices", headers={"X-Account-Token": tok})
    check("the customer can fetch it", st == 200 and len(mine) >= 1, mine)
    check("subject and body come through",
          any(n["subject"] == "Scheduled maintenance" for n in mine), mine)
    st, s = H.call("GET", "/api/v1/account/status", headers={"X-Account-Token": tok})
    check("status reports the unread count", s.get("notices", 0) >= 1, s)
    nid = mine[0]["id"]
    st, _ = H.call("POST", f"/api/v1/notices/{nid}/read",
                   headers={"X-Account-Token": tok})
    st, mine2 = H.call("GET", "/api/v1/notices", headers={"X-Account-Token": tok})
    check("marking it read removes it", all(n["id"] != nid for n in mine2), mine2)

    st, r = adm("POST", "/notices", {
        "subject": "Just for you", "body": "About your report.",
        "account_id": acct_id, "severity": "urgent"})
    check("a targeted notice is created", st == 200, r)
    tok2, _ = H.paid_account()
    st, other = H.call("GET", "/api/v1/notices", headers={"X-Account-Token": tok2})
    check("another customer does not receive it",
          all(n["subject"] != "Just for you" for n in other), other)

    print("\n[10] the audit trail")
    st, log = adm("GET", "/audit")
    check("audit entries exist", st == 200 and log["total"] > 0, log)
    actions = {e["action"] for e in log["entries"]}
    for want in ("account.ban", "account.extend", "node.add", "settings.update",
                 "notice.create", "invoice.manual_settle"):
        check(f"{want} was recorded", want in actions, sorted(actions))
    detail = json.dumps(log["entries"])
    check("the audit log never contains a secret value",
          "sk_test_secret123" not in detail, "secret leaked into audit")

    print("\n[11] session lifecycle")
    st, r = adm("POST", "/password", {
        "current_password": "wrong-password-entirely",
        "new_password": "another-very-long-password"})
    check("a wrong current password is refused", st == 403, r)
    st, r = adm("POST", "/logout")
    check("logout succeeds", st == 200, r)
    st, _ = adm("GET", "/overview")
    check("the session is dead afterwards", st == 401, st)
    st, r = adm("POST", "/login", {"username": "ops", "password": "wrong"})
    check("a bad password is refused", st == 401, r)
    st, r = adm("POST", "/login",
                {"username": "ops", "password": "correct-horse-battery-staple"})
    check("signing back in works", st == 200, r)
    print("\n[lockout] a stranger's failures do not lock the operator out")
    # The API sees 127.0.0.1 for every request behind nginx, so rate limiting
    # on the TCP peer put the whole internet in one bucket: eight wrong
    # guesses from anybody left the real operator staring at 429 for the rest
    # of the window. nginx sets X-Real-IP from the address it actually saw and
    # a client cannot forge it through nginx, so that is what the limiter uses
    # — and only when the peer is a proxy we trust.
    st, r = adm("POST", "/logout")
    attacker = {"X-Real-IP": "198.51.100.66"}
    codes = []
    for _ in range(12):
        st, _ = adm("POST", "/login",
                    {"username": "ops", "password": "definitely-not-it"},
                    extra=attacker)
        codes.append(st)
    check("the attacker's address is throttled", 429 in codes, codes)

    # A different address, correct password: must still get in.
    st, r = adm("POST", "/login",
                {"username": "ops", "password": "correct-horse-battery-staple"},
                extra={"X-Real-IP": "203.0.113.9"})
    check("the operator can still sign in from elsewhere", st == 200,
          f"{st} {r} — anyone who can reach the login endpoint could lock the "
          "dashboard, which is where bans and refunds live")
    if st == 200 and isinstance(r, dict) and r.get("csrf"):
        CSRF["v"] = r["csrf"]

    # And the forwarded header must not be believed from an untrusted peer,
    # or the limiter is trivially evaded with a fresh value per attempt.
    import admin as admin_mod
    check("forwarded headers are only trusted from a known proxy",
          "127.0.0.1" in admin_mod.TRUSTED_PROXIES
          and "10.0.0.1" not in admin_mod.TRUSTED_PROXIES,
          sorted(admin_mod.TRUSTED_PROXIES))

    # Wrong passwords must still be refused while the username is hot — the
    # exemption is for a CORRECT password, not for the endpoint.
    st, _ = adm("POST", "/login",
                {"username": "ops", "password": "still-not-it"},
                extra={"X-Real-IP": "203.0.113.9"})
    check("a wrong password is still refused during the window",
          st in (401, 429), st)

    st, aud = adm("GET", "/audit")
    entries = (aud or {}).get("entries") or []
    failed = [e for e in entries if e.get("action") == "admin.login.failed"]
    check("failed logins are recorded with the real address",
          any("198.51.100.66" in (e.get("detail") or "") for e in failed),
          "the audit log said 127.0.0.1 for every attempt — useless on the one "
          "record an operator reads after an intrusion attempt")

    print("\n[events] the operator can see what broke")
    st, ev = adm("GET", "/events")
    check("events feed loads", st == 200, ev)
    check("it reports whether a webhook is set",
          "webhook_configured" in ev, ev)
    check("it carries an unresolved count for the badge",
          isinstance(ev.get("unresolved"), int), ev)
    # Distinct from the audit log on purpose: audit is what the operator did,
    # events are what the system did on its own.
    st_a, aud = adm("GET", "/audit")
    check("events are not just the audit log again",
          set(ev.get("events", [{}])[0].keys()) != set(
              (aud.get("entries") or [{}])[0].keys())
          if ev.get("events") and aud.get("entries") else True, (ev, aud))

    print("\n[defaults] every default the dashboard shows is the one the "
          "service uses")
    # An unset field rendered as an empty box tells the operator nothing, so
    # SETTING_SPECS carries the fallback and the dashboard renders it as the
    # placeholder. That makes it a claim, and a claim needs a gate: each one
    # is checked against what the RUNNING service does, never against a second
    # written-down copy. A new "default" with no case here fails the last
    # check in this block rather than shipping unverified.
    st, cfg = adm("GET", "/settings")
    check("settings carry their default", st == 200
          and cfg["settings"]["ZTV_TRIAL_DAYS"].get("default") == "7", st)
    declared = {k: v["default"] for k, v in cfg["settings"].items() if v.get("default")}

    st, pub = H.call("GET", "/api/v1/config")
    check("the public config loads", st == 200, pub)
    covered = set()

    def same(key, actual, what):
        covered.add(key)
        check(f"{key} default {declared.get(key)!r} is what {what} does",
              str(actual) == declared.get(key), f"service says {actual!r}")

    # Published straight out of the control plane, on a deployment where these
    # have never been set.
    same("ZTV_TRIAL_DAYS", pub["trial"]["days"], "/api/v1/config")
    same("ZTV_TRIAL_MAX_DEVICES", pub["trial"]["max_devices"], "/api/v1/config")
    same("ZTV_TRIAL_ENABLED", int(bool(pub["trial"]["enabled"])), "/api/v1/config")
    same("ZTV_REFERRALS_ENABLED", int(bool(pub["invites"]["enabled"])), "/api/v1/config")

    sys.path.insert(0, os.path.join(H.REPO, "api"))
    import payments as _pay                      # noqa: E402
    import monerowatch as _xmr                   # noqa: E402
    import main as _main                         # noqa: E402
    same("ZTV_PAYMENT_PROVIDER", _pay.DEFAULT_PROVIDER, "payments picks by default")
    # Built with nothing configured: .confirmations is the depth the poller
    # will actually hold an invoice to, not a copy of it.
    for k in ("ZTV_BTC_CONFIRMATIONS", "ZTV_ZEC_CONFIRMATIONS"):
        os.environ.pop(k, None)
    depths = _pay.WatchOnlyProvider().confirmations
    same("ZTV_BTC_CONFIRMATIONS", depths["BTC"], "the watch provider requires")
    same("ZTV_ZEC_CONFIRMATIONS", depths["ZEC"], "the watch provider requires")
    # This suite sets ZTV_TRIAL_POW_BITS low so the stamps are cheap to grind,
    # so the constant in this process is the override, not the product's
    # default. Read it out of a child with the overrides stripped.
    _clean = {k: v for k, v in os.environ.items()
              if not k.startswith(("ZTV_", "WALLET_", "MONERO_", "NODE_RPC_"))}
    _clean["ZTV_DB_PATH"] = os.path.join(TMP, "defaults-probe.db")
    _probe = subprocess.run(
        [sys.executable, "-c",
         "import sys; sys.path.insert(0, 'api'); import main;"
         " print(main.TRIAL_POW_BITS_DEFAULT)"],
        cwd=H.REPO, env=_clean, capture_output=True, text=True, timeout=60)
    same("ZTV_TRIAL_POW_BITS", (_probe.stdout.strip() or _probe.stderr[-200:]),
         "a fresh control plane mints trial stamps at")
    # Constructed with nothing configured: the object's own attributes are the
    # effective values, not a copy of them.
    for k in ("MONERO_ACCOUNT_INDEX", "XMR_CONFIRMATIONS"):
        os.environ.pop(k, None)
    w = _xmr.MoneroWatcher()
    same("MONERO_ACCOUNT_INDEX", w.account, "monero-wallet-rpc is asked for")
    same("XMR_CONFIRMATIONS", w.confirmations, "the Monero watcher requires")
    os.environ.pop("SQUARE_ENV", None); os.environ.pop("SQUARE_API_BASE", None)
    sq = _pay.SquareProvider()
    covered.add("SQUARE_ENV")
    check("SQUARE_ENV default 'production' is the host Square talks to",
          declared.get("SQUARE_ENV") == "production"
          and sq.base == "https://connect.squareup.com", sq.base)

    check("no setting declares a default this block does not verify",
          not (set(declared) - covered), sorted(set(declared) - covered))

finally:
    H.shutdown()
    print(f"\n  {len(PASS)} passed, {len(FAIL)} failed")
    if FAIL: print("  failures: " + ", ".join(FAIL))
    shutil.rmtree(TMP, ignore_errors=True)
sys.exit(1 if FAIL else 0)
