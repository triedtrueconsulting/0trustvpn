# 0trustvpn builds

This branch holds built apps, kept off the code branches so the binaries
never enter the source history. The website serves them: on the control
plane, `sudo ./scripts/publish-releases.sh` copies `releases/<version>/`
from here into `/var/www/0trust/releases/`, which is where
https://0trustvpn.com/download links.

## releases/0.1.0 — built from 3e986a4, NOT yet signed

| File | Platform |
|---|---|
| `0trust-0.1.0-windows-amd64.exe`, `-arm64.exe` | Windows (CLI + `0trust gui`) |
| `0trust-0.1.0-darwin-amd64`, `-arm64` | macOS |
| `0trust_0.1.0_amd64.deb`, `_arm64.deb` | Debian / Ubuntu |
| `0trust-0.1.0-x86_64.AppImage`, `-aarch64.AppImage` | other Linux |
| `0trust-0.1.0-linux-amd64`, `-arm64` | bare Linux binary |
| `0trust-obfs-linux-*` | the node's obfuscation relay |
| `0trust-0.1.0-unsigned.apk` | Android — **cannot be installed until signed** |

Not here: the Windows MSI (needs a Windows host with WiX v4/v5) and the iOS
app (needs a Mac and an Apple Developer account).

To finish the release, on the machine that holds the release key and the
Android keystore:

    git fetch origin claude/app-builds
    ./scripts/sign-release.sh 0.1.0 --key <release-fingerprint> \
        --apk-keystore <your.jks> --apk-alias <alias> --push

That signs the APK into `0trust-0.1.0.apk` (the name the download page
links), signs SHA256SUMS, and pushes here. Then re-run
`publish-releases.sh` on the server.
