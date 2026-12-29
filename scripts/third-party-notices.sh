#!/usr/bin/env bash
set -euo pipefail

# Compiles and runs scripts/third-party-notices.rs with the pinned rustc so
# every platform (Linux, macOS, ubuntu-vm, Windows Git Bash) produces identical
# THIRD-PARTY-NOTICES.txt bytes without adding a workspace crate (P5.6, UP-43).
#
#   scripts/third-party-notices.sh --build-log FILE --target TRIPLE --program LABEL --out FILE
#   scripts/third-party-notices.sh --check-ledger-only

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/scripts/third-party-notices.rs"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

[[ -f "$SRC" ]] || fail "missing $SRC"
command -v rustc > /dev/null || fail "rustc is required"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-notices-bin.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

bin="$tmp/third-party-notices"
case "$(uname -s 2> /dev/null || true)" in
  MINGW* | MSYS* | CYGWIN*) bin="${bin}.exe" ;;
esac

rustc --edition 2024 -O -D warnings "$SRC" -o "$bin"
exec "$bin" "$@"
