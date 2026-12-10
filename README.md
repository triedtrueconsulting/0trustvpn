# 0trustvpn test builds — commit 167e5a1

Built from `claude/zero-trust-vpn-migration-irshxp` at 167e5a1 on 2026-12-10.
**These are TEST builds, not a release.** They are not signed with a release
key, and SHA256SUMS is not PGP-signed, so it shows a download is intact but
not who made it.

| File | For |
|---|---|
| `0trustvpn-android-debug.apk` | Android 8+ (debug-signed, sideload only) |
| `0trust-windows-amd64.exe` / `-arm64.exe` | Windows CLI + browser GUI (`0trust gui`). No MSI: that needs a Windows host with WiX. |
| `0trust_0.1.0_amd64.deb` / `_arm64.deb` | Debian / Ubuntu |
| `0trust-0.1.0-x86_64.AppImage` | Other Linux distributions |
| `0trust-linux-*`, `0trust-darwin-*` | Bare CLI binaries (macOS has no kill switch) |

No iOS build: it needs a Mac and an Apple Developer account.

## Update order

These clients use the per-device pre-shared key. A node on older software
cannot, and WireGuard refuses the handshake when only one side has the key,
so update in this order or new clients connect and pass no traffic:

1. each node: `git pull && sudo ./scripts/install.sh --refresh-node-files`
2. the control plane
3. then these clients

## Android: "App not installed"

This APK is signed with the build machine's debug key, which is probably not
the key the APK already on the phone used, and Android will not upgrade
across keys. Uninstall the old app first. That discards the stored device
key, so the phone registers as a new device: delete the old one from the
device list, since it counts toward the device cap.

## Verify

    sha256sum -c SHA256SUMS --ignore-missing
