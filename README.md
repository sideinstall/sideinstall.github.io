# sideinstall.github.io

The site of [Sideinstall Web](https://github.com/sideinstall/SideInstall), served at https://sideinstall.github.io.

## The mDNS relay for pairing

`pair-helper.swift` is maintained by hand here. Everything else is build output (see below), including the Rust helper.

To pair, iOS's Settings › Privacy & Security › Developer Mode › "Pair with …" only lists a host announced over mDNS on the iPhone's own network, and the iPhone connects to that host. Safari can do neither, so a machine on the **same L2 network as the iPhone** (same Wi-Fi/LAN, multicast must reach it) runs one of these helpers. The helper announces what the page asks for and passes the iPhone's connection to and from the page. Keys, the code you type and SRP all stay in the page. The helper never sees them.

| File | For | Run |
|---|---|---|
| [`helper.sh`](helper.sh) → `helper/pair-helper-*` (Rust; source in [SideInstall/tools/pair-helper](https://github.com/sideinstall/SideInstall/tree/main/tools/pair-helper)) | Linux x86_64 and aarch64 (static), macOS (universal); also a Linux VM with bridged networking, Android Termux and WSL1 (untested on the last two) | `curl -fsSL https://sideinstall.github.io/helper.sh \| sh`. It downloads the build for this machine into `$TMPDIR` and runs it. Nothing to install. |
| [`helper.exe`](helper.exe) (the same Rust helper) | Windows 10 and 11 (x64; ARM runs it emulated) | Download it and double-click. It's unsigned: if SmartScreen says "Windows protected your PC", click More info, then Run anyway. Allow it when Windows Firewall asks. Close the window to stop it. |
| [`pair-helper.swift`](pair-helper.swift) | macOS; iPad with Swift Playgrounds | Mac: `curl -fsSLO https://sideinstall.github.io/pair-helper.swift && swift pair-helper.swift`. iPad: paste it into a new playground and run it (untested; it needs Local Network access). One file, no packages. |

Each prints a QR code (in Swift Playgrounds, it shows it as a picture). Scan it with the iPhone's camera: the page opens and connects to the helper straight over the LAN with WebRTC, so pairing needs no Tailscale or Wisp relay. The helper is an ICE-lite peer whose offer (address, port, ICE credentials, certificate fingerprint) is in the QR code; the page answers it and checks in, and the answer never has to come back. On top of the data channel runs the same link as over TCP. Each run makes a new offer, so scan again after restarting the helper.

All of them listen on 50891 for the page: UDP for WebRTC, and TCP, over IPv4 and IPv6, for a page that types the address in (`IP:50891`, `[IPv6]:50891`) and reaches the helper through its connection (a Wisp relay, or Tailscale with a subnet route to this network). The Rust version listens on 50890 for the iPhone (or a free port when that one is taken) and writes its own announcement: the page's service name and TXT, with the IPv4 and up to two IPv6 addresses of the interface the page reached it through, and the port it really listens on, sent on that interface over IPv4 and IPv6 (on every LAN interface when the page came through a tunnel). It leaves out link-local and deprecated IPv6 addresses and interfaces without multicast. The Swift version announces through the system's Bonjour on a port the system picks.

## Build output

Everything else is the output of `scripts/publish-site.sh` in the SideInstall repository (`build.txt` says which commit). Source, issues and documentation live there. Publishing moves to GitHub Actions later.
