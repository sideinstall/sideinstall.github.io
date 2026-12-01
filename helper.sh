#!/bin/sh
# Sideinstall Web's pairing helper: downloads the build for this machine
# from the latest release of https://github.com/sideinstall/PairingHelper
# and runs it. A site publishing Sideinstall Web serves this script as
# helper.sh, with its own address below, so the QR code opens that site.
# Options go to the helper:
#
#   curl -fsSL https://sideinstall.github.io/helper.sh | sh
#   curl -fsSL https://sideinstall.github.io/helper.sh | sh -s -- --page-port 50892
set -eu

releases=https://github.com/sideinstall/PairingHelper/releases/latest/download
base="${SIW_HELPER_BASE:-$releases}"
# The page the QR code opens (SideInstall's publish-site.sh fills this in).
site="${SIW_SITE:-https://sideinstall.github.io/}" # published-site
os=$(uname -s)
arch=$(uname -m)
case "$os-$arch" in
  Linux-x86_64 | Linux-amd64) file=pair-helper-linux-x86_64 ;;
  Linux-aarch64 | Linux-arm64) file=pair-helper-linux-aarch64 ;;
  Darwin-*) file=pair-helper-macos ;;
  MINGW* | MSYS* | CYGWIN*)
    echo "On Windows, download $releases/pair-helper-windows-x86_64.exe and double-click it." >&2
    exit 1
    ;;
  *)
    echo "No pair-helper build for $os $arch. On a Mac or an iPad, the Swift version works:" >&2
    echo "  https://github.com/sideinstall/PairingHelper/blob/main/swift/pair-helper.swift" >&2
    exit 1
    ;;
esac

bin="${TMPDIR:-/tmp}/sideinstall-pair-helper"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$base/$file" -o "$bin.part"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$bin.part" "$base/$file"
else
  echo "Needs curl or wget." >&2
  exit 1
fi
chmod +x "$bin.part"
mv "$bin.part" "$bin"
SIW_SITE="$site"
export SIW_SITE
exec "$bin" "$@"
