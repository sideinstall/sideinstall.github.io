# sideinstall.github.io

The site of [Sideinstall Web](https://github.com/sideinstall/SideInstall), served at https://sideinstall.github.io.

## The mDNS relay for pairing

`pair-helper.sh` and `pair-helper.swift` are maintained by hand here. Everything else is build output (see below), including the Rust helper.

To pair, iOS's Settings › Privacy & Security › Developer Mode › "Pair with …" only lists a host announced over mDNS on the iPhone's own network, and the iPhone connects to that host. Safari can do neither, so a machine on the **same L2 network as the iPhone** (same Wi-Fi/LAN, multicast must reach it) runs one of these helpers. The helper announces what the page asks for and passes the iPhone's connection to and from the page. Keys, the code you type and SRP all stay in the page. The helper never sees them.

| File | For | Run |
|---|---|---|
| [`helper.sh`](helper.sh) → `helper/pair-helper-*` (Rust; source in [SideInstall/tools/pair-helper](https://github.com/sideinstall/SideInstall/tree/main/tools/pair-helper)) | Linux x86_64 and aarch64 (static), macOS (universal); also a Linux VM with bridged networking, Android Termux and WSL1 (untested on the last two) | `curl -fsSL https://sideinstall.github.io/helper.sh \| sh`. It downloads the build for this machine into `$TMPDIR` and runs it. Nothing to install. It prints a QR code: scan it with the iPhone's camera to open the page with the helper's address filled in. |
| [`helper.exe`](helper.exe) (the same Rust helper) | Windows 10 and 11 (x64; ARM runs it emulated) | Download it and double-click. It's unsigned: if SmartScreen says "Windows protected your PC", click More info, then Run anyway. Allow it when Windows Firewall asks. Close the window to stop it. |
| [`pair-helper.sh`](pair-helper.sh) | Linux, a Linux VM with bridged networking, Android Termux, WSL1 (not WSL2: its NAT hides it from the LAN), macOS | `curl -fsSL https://sideinstall.github.io/pair-helper.sh \| sh`, or paste the file into a terminal. Needs `socat`. |
| [`pair-helper.swift`](pair-helper.swift) | macOS; iPad with Swift Playgrounds | Mac: `curl -fsSLO https://sideinstall.github.io/pair-helper.swift && swift pair-helper.swift`. iPad: paste it into a new playground and run it (untested; it needs Local Network access). |

All of them listen on TCP 50891 for the page, over IPv4 and IPv6 (the shell version when the machine has IPv6), and print the addresses to type (`IP:50891`, `[IPv6]:50891`). A page that reaches the helper over IPv6 gets an AAAA record in the announcement, so the iPhone connects over IPv6 too. The shell version also listens on 50890 for the iPhone and sends the page's raw mDNS packet to 224.0.0.251:5353. The Rust version listens on 50890 too (or a free port when that one is taken) and writes its own announcement: the page's service name and TXT, with the IPv4 and up to two IPv6 addresses of the interface the page reached it through, and the port it really listens on, sent on that interface over IPv4 and IPv6 (on every LAN interface when the page came through a tunnel). It leaves out link-local and deprecated IPv6 addresses and interfaces without multicast. The Swift version announces through the system's Bonjour on a port the system picks. The page reaches the helper through its connection (a Wisp relay, or Tailscale with a subnet route or exit node to this network).

## Build output

Everything else is the output of `scripts/publish-site.sh` in the SideInstall repository (`build.txt` says which commit). Source, issues and documentation live there. Publishing moves to GitHub Actions later.
