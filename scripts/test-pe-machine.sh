#!/usr/bin/env bash
set -euo pipefail

# Proves scripts/pe-machine.sh reads the machine type from a PE header, and
# refuses a file that is not one. The files are a few hand-made header bytes,
# so the test runs anywhere, with no Windows toolchain.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
READER="$ROOT/scripts/pe-machine.sh"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-pe-machine.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT

cases=0
failures=0

# Writes a file that is a DOS header whose field at 0x3c points at PE_OFFSET,
# padding up to it, then the PE signature and the two machine bytes given as
# octal escapes in file order.
make_pe() {
  local file="$1" pe_offset="$2" machine="$3" low high
  low="$(printf '%03o' $((pe_offset % 256)))"
  high="$(printf '%03o' $((pe_offset / 256)))"
  {
    printf 'MZ'
    head -c 58 /dev/zero
    printf '%b' "\\0${low}\\0${high}\\0000\\0000"
    head -c $((pe_offset - 64)) /dev/zero
    printf 'PE\000\000'
    printf '%b' "$machine"
    head -c 18 /dev/zero
  } > "$file"
}

expect_machine() {
  local label="$1" file="$2" want="$3" got
  cases=$((cases + 1))
  if got="$("$READER" "$file" 2>&1)" && [[ "$got" == "$want" ]]; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label (wanted '$want', got '$got')"
  fi
}

expect_refused() {
  local label="$1" file="$2" fragment="$3" output
  cases=$((cases + 1))
  if output="$("$READER" "$file" 2>&1)"; then
    failures=$((failures + 1))
    echo "FAIL  should be refused: $label (printed '$output')"
  elif ! grep -Fq -- "$fragment" <<< "$output"; then
    failures=$((failures + 1))
    echo "FAIL  refused for the wrong reason: $label (wanted '$fragment', got '$output')"
  else
    echo "ok    refused: $label"
  fi
}

make_pe "$SCRATCH/x64.exe" 128 '\144\206'
expect_machine "an x86-64 executable" "$SCRATCH/x64.exe" x86_64

make_pe "$SCRATCH/arm64.exe" 128 '\144\252'
expect_machine "an ARM64 executable" "$SCRATCH/arm64.exe" aarch64

make_pe "$SCRATCH/x86.exe" 128 '\114\001'
expect_machine "a 32-bit x86 executable" "$SCRATCH/x86.exe" x86

make_pe "$SCRATCH/far.exe" 600 '\144\252'
expect_machine "a PE header past the first 256 bytes" "$SCRATCH/far.exe" aarch64

make_pe "$SCRATCH/odd.exe" 128 '\304\001'
expect_refused "a machine type nobody listed" "$SCRATCH/odd.exe" "machine type 0x01c4"

printf '\177ELF' > "$SCRATCH/elf"
head -c 200 /dev/zero >> "$SCRATCH/elf"
expect_refused "a file that is not a Windows executable" "$SCRATCH/elf" "no MZ header"

printf 'MZ' > "$SCRATCH/short.exe"
expect_refused "a file that ends after MZ" "$SCRATCH/short.exe" "too short"

{
  printf 'MZ'
  head -c 58 /dev/zero
  printf '\200\000\000\000'
  head -c 100 /dev/zero
} > "$SCRATCH/nosig.exe"
expect_refused "a DOS header with no PE signature behind it" "$SCRATCH/nosig.exe" "no PE signature"

expect_refused "a file that does not exist" "$SCRATCH/missing.exe" "is not a file"

echo
if [[ "$failures" -gt 0 ]]; then
  echo "$failures of $cases cases FAILED."
  exit 1
fi
echo "All $cases cases passed."
