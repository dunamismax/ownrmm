#!/usr/bin/env bash
set -euo pipefail

# Prints the processor a Windows executable (a PE file) was built for, read
# from its own header: `x86_64`, `aarch64` or `x86`. CI uses it to check that
# each Windows build of the agent really is for the target it was asked for.
#
#   scripts/pe-machine.sh FILE
#
# The layout is Microsoft's "PE Format" (learn.microsoft.com/windows/win32/debug/pe-format):
# the four bytes at offset 0x3c give the offset of the signature `PE\0\0`, and
# the two bytes after the signature are the machine type, little-endian.
# scripts/test-pe-machine.sh proves it on hand-made headers.

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

[[ $# -eq 1 ]] || fail "usage: $0 FILE"
file="$1"
[[ -f "$file" ]] || fail "$file is not a file"

# Prints COUNT bytes at OFFSET as lowercase hex, in file order, with no spaces:
# fewer than COUNT, or none, where the file ends first.
bytes_at() {
  { od -An -v -tx1 -j "$1" -N "$2" "$file" 2> /dev/null || true; } | tr -d ' \n'
}

[[ "$(bytes_at 0 2)" == "4d5a" ]] || fail "$file is not a Windows executable (no MZ header)"

raw="$(bytes_at 60 4)"
[[ ${#raw} -eq 8 ]] || fail "$file is too short to hold a PE header offset"
pe_offset=$((16#${raw:6:2}${raw:4:2}${raw:2:2}${raw:0:2}))

[[ "$(bytes_at "$pe_offset" 4)" == "50450000" ]] || fail "$file has no PE signature at offset $pe_offset"

raw="$(bytes_at $((pe_offset + 4)) 2)"
[[ ${#raw} -eq 4 ]] || fail "$file ends before its machine type"
machine="${raw:2:2}${raw:0:2}"

case "$machine" in
  8664) echo x86_64 ;;
  aa64) echo aarch64 ;;
  014c) echo x86 ;;
  *) fail "$file is built for machine type 0x$machine, which this script does not know" ;;
esac
