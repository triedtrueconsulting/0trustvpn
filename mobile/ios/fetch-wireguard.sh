#!/usr/bin/env bash
# ============================================================================
# Fetch WireGuardKit into vendor/, at one pinned commit, ready for Xcode.
# ============================================================================
# It cannot be a plain Swift package URL, for four reasons, each found by a
# real xcodebuild:
#
#   - its Package.swift says swift-tools-version 5.3 and then uses .v12/.v15,
#     which need 5.5, so current Xcode refuses the manifest;
#   - WireGuardKitC.h uses u_int32_t and friends without including the header
#     that declares them, which the iOS 18 SDK stopped forgiving;
#   - it links libwg-go.a, the Go data plane, which SwiftPM does not build -
#     the WireGuardGoBridge target in project.yml runs its Makefile;
#   - the parser for wg-quick text is in upstream's app, not in the package.
#
# This dependency carries the crypto, so the commit is checked, not a tag.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
REPO=https://github.com/WireGuard/wireguard-apple
COMMIT=2fec12a6e1f6e3460b6ee483aa00ad29cddadab1   # 1.0.16-27
DIR=vendor/wireguard-apple

# Keyed on this script too, so editing a patch below refreshes an old copy.
STAMP="$COMMIT $(cksum < fetch-wireguard.sh)"

if [[ "$(cat "$DIR/.stamp" 2>/dev/null)" != "$STAMP" ]]; then
    rm -rf vendor/wireguard-apple
    git init -q "$DIR"
    git -C "$DIR" fetch -q --depth 1 "$REPO" "$COMMIT"
    git -C "$DIR" checkout -q FETCH_HEAD
    [[ "$(git -C "$DIR" rev-parse HEAD)" == "$COMMIT" ]] \
        || { echo "wireguard-apple is not at $COMMIT" >&2; exit 1; }

    perl -pi -e 's/^\/\/ swift-tools-version:5\.3$/\/\/ swift-tools-version:5.5/' "$DIR/Package.swift"
    grep -q '^// swift-tools-version:5.5$' "$DIR/Package.swift" \
        || { echo "Package.swift changed upstream; review this script" >&2; exit 1; }

    H="$DIR/Sources/WireGuardKitC/WireGuardKitC.h"
    perl -0pi -e 's/^#include/#include <sys\/types.h>\n#include/m' "$H"
    grep -q '^#include <sys/types.h>$' "$H" \
        || { echo "WireGuardKitC.h changed upstream; review this script" >&2; exit 1; }

    mkdir -p vendor/wg-quick
    { echo 'import WireGuardKit'
      cat "$DIR/Sources/Shared/Model/TunnelConfiguration+WgQuickConfig.swift"
    } > vendor/wg-quick/TunnelConfiguration+WgQuickConfig.swift
    cp "$DIR/Sources/Shared/Model/String+ArrayConversion.swift" vendor/wg-quick/
    echo "$STAMP" > "$DIR/.stamp"
fi
command -v go >/dev/null || { echo "Go is needed to build the WireGuard data plane: brew install go" >&2; exit 1; }
echo "WireGuardKit ready ($COMMIT)"
