#!/bin/sh
# Sideinstall Web's pairing helper: downloads the build for this machine
# from sideinstall.github.io and runs it (published there as helper.sh).
# Options go to the helper:
#
#   curl -fsSL https://sideinstall.github.io/helper.sh | sh
#   curl -fsSL https://sideinstall.github.io/helper.sh | sh -s -- --page-port 50892
set -eu

base="${SIW_HELPER_BASE:-https://sideinstall.github.io/helper}"
os=$(uname -s)
arch=$(uname -m)
case "$os-$arch" in
  Linux-x86_64 | Linux-amd64) file=pair-helper-linux-x86_64 ;;
  Linux-aarch64 | Linux-arm64) file=pair-helper-linux-aarch64 ;;
  Darwin-*) file=pair-helper-macos ;;
  MINGW* | MSYS* | CYGWIN*)
    echo "On Windows, download https://sideinstall.github.io/helper.exe and double-click it." >&2
    exit 1
    ;;
  *)
    echo "No pair-helper build for $os $arch. Use the shell version (needs socat):" >&2
    echo "  curl -fsSL https://sideinstall.github.io/pair-helper.sh | sh" >&2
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
exec "$bin" "$@"
