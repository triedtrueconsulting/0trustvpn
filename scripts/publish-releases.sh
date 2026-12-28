#!/usr/bin/env bash
# ============================================================================
# Put the built apps on the website's download page.
# ============================================================================
# download.html links /releases/<version>/<file>, and nginx serves that
# straight out of the web root — but nothing put files there. The builds live
# in git on their own branch (claude/app-builds, under releases/<version>/),
# kept apart from the code so ~100 MB of binaries per release never enters
# the source history. This copies one release from that branch into the web
# root, on the control plane, run from the checkout:
#
#   sudo ./scripts/publish-releases.sh                  # every release on the branch
#   sudo ./scripts/publish-releases.sh --version 0.1.0
#   sudo ./scripts/publish-releases.sh --ref origin/claude/app-builds --webroot /var/www/0trust
#
# It refuses rather than publishing something wrong: every file must match
# the SHA256SUMS that came with it, and the copy is staged and swapped in so a
# half-written release is never what a customer downloads. It then says,
# plainly, which download links still have no file behind them and whether
# the release is signed — an unsigned one is served, but verify-release.sh
# tells every customer it could not be verified, which is the truth.
# ============================================================================
set -euo pipefail
log()  { printf '\033[1;33m[+] %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m[✓] %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m[!] %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[1;31m[!] %s\033[0m\n' "$*" >&2; exit 1; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REF="origin/claude/app-builds" WEBROOT="${ZTV_WEBROOT:-/var/www/0trust}" ONLY="" FETCH=1
while [[ $# -gt 0 ]]; do
    case "$1" in
        --ref) REF="${2:?}"; shift 2 ;;
        --webroot) WEBROOT="${2:?}"; shift 2 ;;
        --version) ONLY="${2:?}"; shift 2 ;;
        --no-fetch) FETCH=0; shift ;;
        -h|--help) sed -n 2,22p "$0"; exit 0 ;;
        *) die "unknown option $1" ;;
    esac
done
[[ -d "$WEBROOT" ]] || die "$WEBROOT does not exist — is the site installed?"

if [[ $FETCH -eq 1 && "$REF" == origin/* ]]; then
    log "Fetching ${REF#origin/}"
    git -C "$REPO" fetch -q origin "+refs/heads/${REF#origin/}:refs/remotes/$REF" \
        || die "could not fetch ${REF#origin/} from origin"
fi
git -C "$REPO" rev-parse --verify -q "$REF^{commit}" >/dev/null || die "$REF not found"

mapfile -t versions < <(git -C "$REPO" ls-tree -d --name-only "$REF" releases/ 2>/dev/null \
                        | sed 's|^releases/||')
[[ ${#versions[@]} -gt 0 ]] || die "$REF has no releases/<version>/ directories"
if [[ -n "$ONLY" ]]; then
    printf '%s\n' "${versions[@]}" | grep -qxF "$ONLY" || die "$REF has no releases/$ONLY"
    versions=("$ONLY")
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
git -C "$REPO" archive "$REF" releases/ | tar -x -C "$STAGE"

rc=0
for v in "${versions[@]}"; do
    src="$STAGE/releases/$v"
    [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$ ]] || die "refusing odd version name $v"
    [[ -f "$src/SHA256SUMS" ]] || die "releases/$v has no SHA256SUMS — not publishing an unhashed release"
    ( cd "$src" && sha256sum --quiet -c SHA256SUMS ) \
        || die "releases/$v: a file does not match its SHA256SUMS — nothing published"
    n=$(grep -c . "$src/SHA256SUMS")

    mkdir -p "$WEBROOT/releases"
    dest="$WEBROOT/releases/$v"
    tmp="$WEBROOT/releases/.$v.new"
    rm -rf "$tmp"; cp -a "$src" "$tmp"
    chown -R www-data:www-data "$tmp" 2>/dev/null || true
    rm -rf "$dest.old"; [[ -d "$dest" ]] && mv "$dest" "$dest.old"
    mv "$tmp" "$dest"; rm -rf "$dest.old"
    ok "published $v: $n files at /releases/$v/"

    if [[ -f "$dest/SHA256SUMS.asc" ]]; then
        ok "  signed (SHA256SUMS.asc present)"
    else
        warn "  NOT signed: customers' verify-release.sh will say it could not be verified."
        warn "  Sign it on the machine holding the release key: scripts/sign-release.sh $v"
    fi
    page="$WEBROOT/download.html"
    if [[ -f "$page" ]]; then
        missing=()
        while read -r f; do
            [[ -n "$f" && -e "$dest/$f" ]] || missing+=("$f")
        done < <(grep -oE "/releases/$v/[A-Za-z0-9._+-]+" "$page" | sed "s|/releases/$v/||" | sort -u)
        if (( ${#missing[@]} )); then
            warn "  the download page links ${#missing[@]} file(s) this release does not have:"
            printf '      %s\n' "${missing[@]}" >&2
            rc=3
        else
            ok "  every download link for $v has a file behind it"
        fi
    fi
done
exit $rc
