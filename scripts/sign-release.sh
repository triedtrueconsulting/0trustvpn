#!/usr/bin/env bash
# ============================================================================
# Sign a release that was built somewhere the release key is not.
# ============================================================================
# release.sh with RELEASE_UNSIGNED=1 builds and hashes everything on a build
# host and signs nothing, because the release key is generated on the
# operator's own machine (scripts/generate-keys.sh) and never leaves it. This
# is the other half, and it runs ON THAT MACHINE:
#
#   git fetch origin claude/app-builds
#   ./scripts/sign-release.sh 0.1.0 --key <fingerprint> \
#       [--apk-keystore my-release.jks --apk-alias 0trust] [--push]
#
# What it does, in order, refusing at the first thing that is wrong:
#   1. checks out releases/<version>/ from the builds branch into a temporary
#      worktree (your own checkout is not touched);
#   2. checks every file against the SHA256SUMS the build host wrote — what
#      you sign must be exactly what was built, so a mismatch stops here;
#   3. optionally signs the Android APK: the build host ships it unsigned as
#      0trust-<version>-unsigned.apk, because a debug-signed APK is
#      debuggable (adb run-as can read the app's stored keys) and must never
#      be the public download. apksigner turns it into 0trust-<version>.apk,
#      the name the download page links;
#   4. re-hashes, signs SHA256SUMS with your key, verifies the signature, and
#      exports pubkey.asc;
#   5. commits that to the builds branch, and pushes it only with --push.
#
# Then on the server: ./scripts/publish-releases.sh puts it on the website.
# ============================================================================
set -euo pipefail
log() { printf '\033[1;33m[+] %s\033[0m\n' "$*"; }
ok()  { printf '\033[1;32m[✓] %s\033[0m\n' "$*"; }
die() { printf '\033[1;31m[!] %s\033[0m\n' "$*" >&2; exit 1; }

VERSION="${1:-}"; shift || true
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$ ]] \
    || die "usage: sign-release.sh <version> --key <fingerprint> [--apk-keystore F --apk-alias A] [--ref R] [--push]"
KEY="" KS="" ALIAS="" REF="origin/claude/app-builds" BRANCH="claude/app-builds" PUSH=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --key) KEY="${2:?}"; shift 2 ;;
        --apk-keystore) KS="${2:?}"; shift 2 ;;
        --apk-alias) ALIAS="${2:?}"; shift 2 ;;
        --ref) REF="${2:?}"; shift 2 ;;
        --branch) BRANCH="${2:?}"; shift 2 ;;
        --push) PUSH=1; shift ;;
        *) die "unknown option $1" ;;
    esac
done
[[ "$KEY" =~ ^[0-9A-Fa-f]{40}$ ]] || die "--key wants the full 40-character fingerprint"
gpg --list-secret-keys "$KEY" >/dev/null 2>&1 \
    || die "the secret half of $KEY is not on this machine — run this where it is"
if [[ -n "$KS" ]]; then
    [[ -f "$KS" && -n "$ALIAS" ]] || die "--apk-keystore needs an existing file and --apk-alias"
    KS="$(realpath "$KS")"   # the rest runs from another directory
    command -v apksigner >/dev/null && command -v zipalign >/dev/null \
        || die "apksigner and zipalign are needed (Android SDK build-tools on PATH)"
fi

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
git -C "$REPO" rev-parse --verify -q "$REF^{commit}" >/dev/null \
    || die "$REF not found — git fetch origin ${REF#origin/} first"
WT="$(mktemp -d)"
cleanup() { git -C "$REPO" worktree remove --force "$WT" >/dev/null 2>&1 || true; rm -rf "$WT"; }
trap cleanup EXIT
git -C "$REPO" worktree add -q --detach "$WT" "$REF"
DIR="$WT/releases/$VERSION"
[[ -f "$DIR/SHA256SUMS" ]] || die "$REF has no releases/$VERSION/SHA256SUMS"
cd "$DIR"

log "Checking every file against the build host's SHA256SUMS"
sha256sum --quiet -c SHA256SUMS || die "a file does not match SHA256SUMS — not signing it"
ok "$(grep -c . SHA256SUMS) files match"

UNSIGNED_APK="0trust-$VERSION-unsigned.apk"
if [[ -n "$KS" ]]; then
    [[ -f "$UNSIGNED_APK" ]] || die "no $UNSIGNED_APK in this release to sign"
    log "Signing the APK with $KS ($ALIAS)"
    zipalign -f -p 4 "$UNSIGNED_APK" aligned.apk
    apksigner sign --ks "$KS" --ks-key-alias "$ALIAS" --out "0trust-$VERSION.apk" aligned.apk
    rm -f aligned.apk "0trust-$VERSION.apk.idsig" "$UNSIGNED_APK"
    apksigner verify "0trust-$VERSION.apk" >/dev/null || die "apksigner could not verify its own output"
    ok "0trust-$VERSION.apk"
fi

log "Re-hashing and signing SHA256SUMS with $KEY"
rm -f SHA256SUMS SHA256SUMS.asc pubkey.asc
# Into a temporary name: redirecting straight to SHA256SUMS creates the file
# before find runs, and the manifest then lists (a stale hash of) itself.
find . -maxdepth 1 -type f ! -name build-info.txt ! -name SHA256SUMS \
     ! -name SHA256SUMS.asc ! -name pubkey.asc ! -name '.sums.*' -printf '%P\n' \
    | sort | xargs sha256sum > .sums.new
mv .sums.new SHA256SUMS
gpg --local-user "$KEY" --output SHA256SUMS.asc --detach-sign --armor SHA256SUMS
gpg --verify SHA256SUMS.asc SHA256SUMS 2>/dev/null || die "the signature does not verify"
gpg --armor --export "$KEY" > pubkey.asc
sed -i "s|^Signed by:.*|Signed by:    $KEY|" build-info.txt 2>/dev/null || true
ok "signed"

cd "$WT"
git add -A "releases/$VERSION"
git -c user.name="${GIT_AUTHOR_NAME:-0trust release}" -c user.email="${GIT_AUTHOR_EMAIL:-0trustvpn@proton.me}" \
    commit -q -m "Sign release $VERSION"
if [[ $PUSH -eq 1 ]]; then
    git push origin "HEAD:refs/heads/$BRANCH"
    ok "pushed to $BRANCH — now run scripts/publish-releases.sh on the server"
else
    SHA=$(git rev-parse HEAD)
    git -C "$REPO" update-ref "refs/heads/$BRANCH-signed" "$SHA"
    ok "committed as $BRANCH-signed ($SHA); push it with:"
    echo "    git push origin $BRANCH-signed:$BRANCH"
fi
