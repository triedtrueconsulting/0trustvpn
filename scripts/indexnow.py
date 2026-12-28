#!/usr/bin/env python3
"""
Tell search engines which public pages changed, and only those.

Run daily by 0trust-indexnow.timer on a production control plane. It speaks
IndexNow (indexnow.org), which Bing, Yandex, Seznam, Naver and others share
between them. Google does not take part: it finds changes by re-reading
sitemap.xml, which has to be handed to Search Console once by a human.

What this does NOT do is raise a ranking. It shortens the wait between a
page changing and a crawler looking at it, and nothing more.

What leaves the box: the public host name, the public key that proves we
control it, and the public URLs that changed. Nothing about a customer or a
visitor is read, let alone sent. docs/AUDIT.md section 9 lists it.

The rules it holds itself to:

  * A page is submitted when its bytes changed since the last ACCEPTED
    submission. IndexNow asks for changes only, and a daily resubmission of
    everything is how a site gets treated as spam.
  * Nothing is submitted until the key file is readable at the public URL.
    That proves the domain, TLS and nginx are really up, so a box installed
    before its DNS exists waits quietly instead of announcing dead links.
  * State is written only after an engine accepts. A failure is retried on
    the next run with nothing lost.

    indexnow.py --webroot /var/www/0trust --state /var/lib/0trust-indexnow/state.json
    indexnow.py ... --dry-run      # say what would be sent, send nothing

To switch it off for good: sudo touch /etc/0trust/indexnow.off
"""
import argparse, hashlib, json, os, re, sys
import urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET

ENDPOINT = "https://api.indexnow.org/indexnow"
KEY_FILE = "indexnow-key.txt"
KEY_RE = re.compile(r"^[A-Za-z0-9-]{8,128}$")
AGENT = "indexnow-submit/1.0"
LOC = "{http://www.sitemaps.org/schemas/sitemap/0.9}loc"


def page_file(webroot, url):
    """The file nginx serves for a clean URL: / is index.html, /x is x.html."""
    name = urllib.parse.urlsplit(url).path.strip("/") or "index"
    return os.path.join(webroot, name + ".html")


def fingerprints(webroot):
    """{url: sha256 of the page} for every sitemap entry that has a file."""
    out = {}
    for loc in ET.parse(os.path.join(webroot, "sitemap.xml")).iter(LOC):
        url = (loc.text or "").strip()
        try:
            with open(page_file(webroot, url), "rb") as f:
                out[url] = hashlib.sha256(f.read()).hexdigest()
        except FileNotFoundError:
            print(f"[!] {url} is in the sitemap and has no page", file=sys.stderr)
    return out


def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            state = json.load(f)
        return state if isinstance(state, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}      # worst case is one extra submission of every page


def save_state(path, state):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1, sort_keys=True)
    os.replace(tmp, path)


def key_is_live(key_url, key):
    req = urllib.request.Request(key_url, headers={"User-Agent": AGENT})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.read(256).decode("ascii", "replace").strip() == key
    except (urllib.error.URLError, OSError):
        return False


def submit(endpoint, host, key, key_url, urls):
    body = json.dumps({"host": host, "key": key, "keyLocation": key_url,
                       "urlList": urls}).encode()
    req = urllib.request.Request(endpoint, data=body, headers={
        "Content-Type": "application/json; charset=utf-8", "User-Agent": AGENT})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--webroot", required=True)
    ap.add_argument("--state", required=True)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    endpoint = os.environ.get("ZTV_INDEXNOW_ENDPOINT", ENDPOINT)

    now = fingerprints(a.webroot)
    old = load_state(a.state)
    # A URL that left the sitemap is a change too: the crawler should look
    # again and find it gone.
    changed = sorted([u for u in now if old.get(u) != now[u]]
                     + [u for u in old if u not in now])
    if not changed:
        print("[ok] no page changed since the last submission")
        return 0
    if a.dry_run:
        print("\n".join(["would submit:"] + changed))
        return 0

    try:
        with open(os.path.join(a.webroot, KEY_FILE), encoding="ascii") as f:
            key = f.read().strip()
    except FileNotFoundError:
        key = ""
    if not KEY_RE.match(key):
        print(f"[!] {a.webroot}/{KEY_FILE} is missing or malformed; "
              "re-run install.sh to create it", file=sys.stderr)
        return 1

    first = urllib.parse.urlsplit(changed[0])
    key_url = f"{first.scheme}://{first.netloc}/{KEY_FILE}"
    if not key_is_live(key_url, key):
        # Not a failure: this is every box between install and DNS.
        print(f"[..] {key_url} does not serve our key yet; nothing submitted")
        return 0

    status = submit(endpoint, first.hostname, key, key_url, changed)
    if status not in (200, 202):
        print(f"[!] IndexNow answered {status}; will retry next run",
              file=sys.stderr)
        return 1
    save_state(a.state, now)
    print(f"[ok] submitted {len(changed)} changed page(s), answer {status}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ET.ParseError) as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(1)
