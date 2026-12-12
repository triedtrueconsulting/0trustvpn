#!/usr/bin/env python3
"""
Keep the one CDN disclosure that is true of THIS deployment.

Whether a deployment sits behind Cloudflare is decided at install time
(`install.sh --cloudflare`), but privacy.html §5a and llms.txt are static
files — and they used to say "this website is served through Cloudflare"
on every server the installer touched, behind a CDN or not. On a direct
deployment that is a binding document naming a third party that is not in
the path, and an answer engine quoting it back as a fact about the product.
audit-verify.sh's `cdn-disclosed` was built to catch exactly that and would
have gone red on every such box.

So the source carries both versions, fenced:

    <!-- CDN:BEGIN behind -->  ...true when Cloudflare fronts the site...  <!-- CDN:END -->
    <!-- CDN:BEGIN direct -->  ...true when it does not...                 <!-- CDN:END -->

and this script, run by the installer on the DEPLOYED copy, keeps one and
deletes the other along with every marker. It fails closed: an unknown
variant, an unclosed or nested block, or a marker left over afterwards is
an error and nothing is written, because a half-rendered policy is worse
than the installer stopping.

    render-cdn-disclosure.py <webroot> behind|direct
"""
import os, re, sys

FENCE = re.compile(r"[ \t]*<!-- CDN:(BEGIN (\w+)|END) -->[ \t]*\n?")
VARIANTS = ("behind", "direct")


def render(text, keep):
    out, pos, current = [], 0, None
    for m in FENCE.finditer(text):
        chunk = text[pos:m.start()]
        if current is None or current == keep:
            out.append(chunk)
        variant = m.group(2)
        if variant is not None:
            if current is not None:
                raise ValueError("nested CDN:BEGIN")
            if variant not in VARIANTS:
                raise ValueError(f"unknown CDN variant {variant!r}")
            current = variant
        else:
            if current is None:
                raise ValueError("CDN:END without a BEGIN")
            current = None
        pos = m.end()
    if current is not None:
        raise ValueError("unclosed CDN:BEGIN")
    out.append(text[pos:])
    result = "".join(out)
    if "CDN:BEGIN" in result or "CDN:END" in result:
        raise ValueError("a marker survived rendering")
    return result


def main(argv):
    if len(argv) != 3 or argv[2] not in VARIANTS:
        print(__doc__.strip().splitlines()[-1].strip(), file=sys.stderr)
        return 2
    root, keep = argv[1], argv[2]
    rendered = {}
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            if not fn.endswith((".html", ".txt")):
                continue
            p = os.path.join(dirpath, fn)
            src = open(p, encoding="utf-8").read()
            if "<!-- CDN:" not in src:
                continue
            try:
                rendered[p] = render(src, keep)
            except ValueError as e:
                print(f"{p}: {e} — nothing written", file=sys.stderr)
                return 1
    # Validate everything before writing anything.
    for p, text in rendered.items():
        open(p, "w", encoding="utf-8").write(text)
    print(f"[ok] CDN disclosure: kept '{keep}' in {len(rendered)} file(s)")
    return 0 if rendered else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
