# sideinstall.github.io

The site of [Sideinstall Web](https://github.com/sideinstall/SideInstall), served at https://sideinstall.github.io.

Everything here is the output of `scripts/publish-site.sh` in the SideInstall repository (`build.txt` says which commits). Source, issues and documentation live there. Publishing moves to GitHub Actions later.

## The pairing helper

Pairing needs a small helper on the iPhone's own network. It lives in [sideinstall/PairingHelper](https://github.com/sideinstall/PairingHelper), with its binaries in that repository's releases. This site keeps two short URLs for it, copied from there:

| File | Run |
|---|---|
| [`helper.sh`](helper.sh) | `curl -fsSL https://sideinstall.github.io/helper.sh \| sh` (Linux, macOS): downloads the build for this machine from PairingHelper's latest release and runs it. |
| [`pair-helper.swift`](pair-helper.swift) | `curl -fsSLO https://sideinstall.github.io/pair-helper.swift && swift pair-helper.swift` (a Mac), or paste it into Swift Playgrounds (an iPad). |

On Windows, download [`pair-helper-windows-x86_64.exe`](https://github.com/sideinstall/PairingHelper/releases/latest/download/pair-helper-windows-x86_64.exe) and double-click it. The helper prints a QR code; scan it with the iPhone's camera to open the page connected to it. See PairingHelper's README for how it works.
