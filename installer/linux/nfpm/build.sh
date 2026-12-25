#!/usr/bin/env bash
# ============================================================================
# Build the .rpm (x86_64 + aarch64) and the Arch package (x86_64)
# ============================================================================
# Output, in installer/linux/nfpm/out/:
#   0trust-<version>-1.x86_64.rpm
#   0trust-<version>-1.aarch64.rpm
#   0trust-<version>-1-x86_64.pkg.tar.zst
#
# Reads $VERSION (default 0.1.0) and the prebuilt binaries in client/dist/
# (run `make linux` in client/ first). Needs Go and nothing else: nfpm writes
# both formats itself, so no rpmbuild and no makepkg. It is pinned, and Go
# checks it against the public checksum database.
# ============================================================================
set -euo pipefail
NFPM=github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.2

ok()  { printf '\033[1;32m[✓] %s\033[0m\n' "$*"; }
die() { printf '\033[1;31m[!] %s\033[0m\n' "$*" >&2; exit 1; }

export VERSION="${VERSION:-0.1.0}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
BIN_DIR="${BIN_DIR:-$REPO_DIR/client/dist}"
OUT_DIR="${OUT_DIR:-$REPO_DIR/installer/linux/nfpm/out}"
command -v go >/dev/null || die "go not in PATH"

# A fixed timestamp, so two builds of one commit give the same bytes.
PKG_MTIME="$(TZ=UTC git -C "$REPO_DIR" log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ \
             --format=%cd 2>/dev/null || true)"
export PKG_MTIME="${PKG_MTIME:-1980-01-01T00:00:00Z}"
SOURCE_DATE_EPOCH="$(date -u -d "$PKG_MTIME" +%s)"
export SOURCE_DATE_EPOCH

rm -rf "$OUT_DIR"; mkdir -p "$OUT_DIR"
TOOLS="$(mktemp -d)"
trap 'rm -rf "$TOOLS"' EXIT
( cd "$TOOLS" && GOBIN="$TOOLS" go install "$NFPM" ) || die "couldn't fetch nfpm"

build() {
    local format="$1" file="$3"
    export PKG_ARCH="$2" BIN="$BIN_DIR/0trust-linux-$2"
    [[ -f "$BIN" ]] || die "$BIN missing — run 'make linux' in client/ first"
    ( cd "$REPO_DIR" && render > "$TOOLS/nfpm.yaml" \
        && "$TOOLS/nfpm" package -f "$TOOLS/nfpm.yaml" -p "$format" -t "$OUT_DIR/$file" ) \
        || die "$file failed"
    ok "$OUT_DIR/$file"
}

# nfpm expands variables in some fields only, so do them all here.
render() {
    sed -e "s|\${PKG_ARCH}|$PKG_ARCH|" -e "s|\${VERSION}|$VERSION|" \
        -e "s|\${PKG_MTIME}|$PKG_MTIME|" -e "s|\${BIN}|$BIN|" \
        installer/linux/nfpm/nfpm.yaml
}

build rpm       amd64 "0trust-$VERSION-1.x86_64.rpm"
build rpm       arm64 "0trust-$VERSION-1.aarch64.rpm"
build archlinux amd64 "0trust-$VERSION-1-x86_64.pkg.tar.zst"
