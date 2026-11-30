#!/bin/sh
# Sideinstall Web: mDNS relay for pairing (shell version).
#
# Run it on any machine on the iPhone's own Wi-Fi network (the same L2
# network, so its multicast reaches the iPhone): Linux, a Linux VM with
# bridged networking, Android Termux, or WSL1 (not WSL2: its NAT hides it
# from the LAN). Then enter this machine's IP address on the page.
#
#   curl -fsSL https://sideinstall.github.io/pair-helper.sh | sh
#
# or paste this whole file into the terminal. Needs socat:
#   Debian/Ubuntu/WSL: sudo apt install socat     Termux: pkg install socat
#   Alpine: apk add socat    Fedora: sudo dnf install socat    macOS: brew install socat
#
# It does only what Safari can't: it sends the mDNS announcement the page
# builds (so Settings › Privacy & Security › Developer Mode lists "Pair with
# Sideinstall Web") and passes the iPhone's connection to and from the page.
# Pairing itself (keys, the code you type, SRP) runs in the page; this script
# never sees the code or the keys.
#
# Link with the page, on the page's connection to port 50891:
#   page → helper  "SIWH" | 1 | interface IPv4 (4) | u16 len | announcement | u16 len | goodbye
#   helper → page  "SIWA" | u8 len | version       announcing
#                  "SIWD" | u8 len | iPhone's IP   then raw bytes both ways
# The iPhone connects to port 50890.

# A subshell function: pasted into a terminal, Ctrl+C and errors end only this.
siw_pair_helper() (
  page_port=50891
  device_port=50890

  if ! command -v socat >/dev/null 2>&1; then
    echo "This needs socat. Install it, then run this again:"
    echo "  Debian/Ubuntu/WSL: sudo apt install socat   Termux: pkg install socat"
    echo "  Alpine: apk add socat   Fedora: sudo dnf install socat   macOS: brew install socat"
    exit 1
  fi

  dir=$(mktemp -d 2>/dev/null || mktemp -d -t siw)
  [ -d "$dir" ] || { echo "Can't make a temporary folder."; exit 1; }

  # One page session: reads the page's hello from stdin, announces, waits
  # for the iPhone, then joins the two connections.
  cat > "$dir/page.sh" <<'EOF'
dir=$1
device_port=$2
exec 3<&0
rd() { dd bs=1 count="$1" <&3 2>/dev/null; }
u16() { set -- $(rd 2 | od -An -tu1); echo $(( $1 * 256 + $2 )); }
[ "$(rd 4)" = "SIWH" ] || { echo "Something that isn't the page connected; ignored." >&2; exit 0; }
set -- $(rd 1 | od -An -tu1)
if [ "$1" != 1 ]; then
  msg="this helper speaks link version 1, the page $1: get the latest helper"
  printf 'SIWE'; printf "\\$(printf '%03o' "${#msg}")"; printf '%s' "$msg"
  exit 0
fi
set -- $(rd 4 | od -An -tu1)
iface="$1.$2.$3.$4"   # 0.0.0.0: the page came over IPv6; use the default interface
rd "$(u16)" > "$dir/announce"
rd "$(u16)" > "$dir/goodbye"
printf 'SIWA\001%s' 1

send() {
  socat -u "OPEN:$1" "UDP4-DATAGRAM:224.0.0.251:5353,ip-multicast-if=$iface,ip-multicast-ttl=255" 2>/dev/null ||
    socat -u "OPEN:$1" "UDP4-DATAGRAM:224.0.0.251:5353" 2>/dev/null
}
( while :; do send "$dir/announce"; send "$dir/announce"; sleep 2; done ) &
announcer=$!
echo "Announcing (interface $iface). On the iPhone: Settings › Privacy & Security › Developer Mode › Pair with …" >&2

rm -f "$dir/up" "$dir/down"
mkfifo "$dir/up" "$dir/down"
cat "$dir/up" &                 # iPhone → page
up=$!
cat <&3 > "$dir/down" &         # page → iPhone
down=$!
socat -d0 "$TCP_LISTEN:$device_port,reuseaddr,accept-timeout=600$DUAL" "SYSTEM:sh '$dir/device.sh' '$dir'"
{ kill "$announcer" "$up" "$down"; wait "$announcer" "$up" "$down"; } 2>/dev/null
send "$dir/goodbye"
echo "Pairing connection closed. Waiting for the page again." >&2
EOF

  # The iPhone's connection (stdin/stdout); socat sets SOCAT_PEERADDR.
  cat > "$dir/device.sh" <<'EOF'
dir=$1
exec 3<&0
# A dual-stack listener shows an IPv4 iPhone as ::ffff:a.b.c.d (maybe in brackets).
ip=$(printf '%s' "${SOCAT_PEERADDR:-}" | sed -e 's/^\[//' -e 's/\]$//' -e 's/^::ffff://')
echo "The iPhone connected from $ip. Type the code the page shows." >&2
{ printf 'SIWD'; printf "\\$(printf '%03o' "${#ip}")"; printf '%s' "$ip"; cat <&3; } > "$dir/up" &
to_page=$!
cat "$dir/down" &
to_iphone=$!
# Either side hanging up ends the session (POSIX sh has no `wait -n`).
while kill -0 "$to_page" 2>/dev/null && kill -0 "$to_iphone" 2>/dev/null; do sleep 1; done
kill "$to_page" "$to_iphone" 2>/dev/null
EOF

  # Listen on IPv4 and IPv6 when this machine has IPv6 (a page can reach the
  # helper over IPv6, and an iPhone then connects to its IPv6 address).
  if [ -e /proc/net/if_inet6 ] || ifconfig 2>/dev/null | grep -q 'inet6 '; then
    TCP_LISTEN=TCP6-LISTEN DUAL=,ipv6only=0
  else
    TCP_LISTEN=TCP4-LISTEN DUAL=
  fi
  export TCP_LISTEN DUAL

  addresses=$( (ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1) ||
    true)
  [ -n "$addresses" ] || addresses=$(hostname -I 2>/dev/null)
  [ -n "$addresses" ] || addresses=$(ifconfig 2>/dev/null | awk '/inet / && $2 != "127.0.0.1" {print $2}' | sed 's/addr://')
  # Stable addresses only: skip privacy (temporary) and deprecated ones.
  addresses6=$( (ip -6 -o addr show scope global 2>/dev/null | grep -v -e temporary -e deprecated | awk '{print $4}' | cut -d/ -f1) || true)
  [ -n "$addresses6" ] || addresses6=$(ifconfig 2>/dev/null | awk '/inet6 / && !/temporary|deprecated/ {print $2}' | grep -v -e '^fe[89ab]' -e '^::1$' -e '%')
  echo "Sideinstall Web mDNS relay (shell, link version 1)"
  if [ -n "$addresses" ]; then
    # printf repeats its format for each address: "a:50891 b:50891".
    echo "Enter this machine's address in the page:" $(printf "%s:$page_port " $addresses)
    [ -z "$addresses6" ] || [ -z "$DUAL" ] || echo "  or over IPv6:" $(printf "[%s]:$page_port " $addresses6)
  else
    echo "Enter this machine's Wi-Fi/LAN IPv4 address in the page (port $page_port)."
  fi
  echo "Waiting for the page… (Ctrl+C to quit)"

  trap 'rm -rf "$dir"; exit 0' INT TERM
  while :; do
    socat "$TCP_LISTEN:$page_port,reuseaddr$DUAL" "SYSTEM:sh '$dir/page.sh' '$dir' $device_port" || {
      echo "Can't listen on port $page_port (is the helper already running?)."
      break
    }
  done
  rm -rf "$dir"
)

siw_pair_helper "$@"
