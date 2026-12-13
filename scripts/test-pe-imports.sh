#!/usr/bin/env bash
set -euo pipefail

# Proves scripts/pe-imports.sh reads a PE file's import tables, refuses a file
# it cannot read, and with --no-c-runtime fails on every C runtime DLL and on
# nothing else. The files are hand-made headers and tables, so the test runs
# anywhere, with no Windows toolchain. CI's Windows jobs run the same check on
# real executables: one that must pass, and one linked against the runtime's
# DLLs that must fail (scripts/ci-agent-build.sh).

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
READER="$ROOT/scripts/pe-imports.sh"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-pe-imports.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT

cases=0
failures=0

# Writes a PE file with one section, which holds an import table and a
# delay-load table.
#
#   make_pe FILE KIND IMPORTS DELAYED [FAULT]
#
# KIND is `pe32+` (64-bit) or `pe32`. IMPORTS and DELAYED are DLL names
# separated by commas, or empty for no table of that kind. The section sits at
# another place in the file (0x400) than in memory (0x2000), so a reader that
# confuses the two finds nothing. FAULT damages the file in one way:
#
#   unterminated    the import table has no entry of zeros and runs to the end
#   stray           the import table's address is in no section
#   nameless        an import's name address is zero while its other fields are not
#   wild-name       an import's name address is in no section
#   open-name       the last name has no end
#   odd-name        a name holds a path separator
#   old-delay       the delay-load table's attributes say its fields are not relative addresses
#   magic           the optional header is of an unknown kind
# shellcheck disable=SC2016  # the dollars are perl's
make_pe() {
  perl -e '
    use strict;
    use warnings;
    my ($file, $kind, $imports, $delayed, $fault) = @ARGV;
    $fault //= "";
    my @imports = split /,/, $imports;
    my @delayed = split /,/, $delayed;
    my $plus = $kind eq "pe32+";
    my ($memory, $place) = (0x2000, 0x400);

    # The section: the import table, the delay-load table, then the names. A
    # table with no end comes after the names, so that it runs out of the file.
    my $import_size = @imports ? 20 * (@imports + 1) : 0;
    my $delay_size = @delayed ? 32 * (@delayed + 1) : 0;
    my $tables_last = $fault eq "unterminated";
    my $names_at = $tables_last ? 0 : $import_size + $delay_size;
    my ($names, @import_names, @delay_names) = ("");
    for my $name (@imports) { push @import_names, $memory + $names_at + length $names; $names .= "$name\0"; }
    for my $name (@delayed) { push @delay_names, $memory + $names_at + length $names; $names .= "$name\0"; }
    chop $names if $fault eq "open-name";

    my $section = "";
    for my $index (0 .. $#imports) {
        my $name = $import_names[$index];
        $name = 0 if $fault eq "nameless" && $index == 0;
        $name = 0x90000 if $fault eq "wild-name" && $index == 0;
        $section .= pack("V5", 0x3000, 0, 0, $name, 0x3000);
    }
    $section .= pack("V5", 0, 0, 0, 0, 0) if @imports && !$tables_last;
    for my $index (0 .. $#delayed) {
        $section .= pack("V8", $fault eq "old-delay" ? 0 : 1, $delay_names[$index], 0x3000, 0x3000, 0x3000, 0, 0, 0);
    }
    $section .= pack("V8", (0) x 8) if @delayed;
    $section = $tables_last ? $names . $section : $section . $names;

    my $import_at = @imports ? $memory + ($tables_last ? length $names : 0) : 0;
    $import_at = 0x90000 if $fault eq "stray";
    my $delay_at = @delayed ? $import_at + $import_size : 0;

    my @directories = (0, 0) x 16;
    @directories[2, 3] = ($import_at, $import_size);
    @directories[26, 27] = ($delay_at, $delay_size);
    my $magic = $fault eq "magic" ? 0x0107 : $plus ? 0x20b : 0x10b;
    my $optional = pack("v", $magic) . ("\0" x (($plus ? 108 : 92) - 2)) . pack("V", 16) . pack("V32", @directories);

    my $out = "MZ" . ("\0" x 58) . pack("V", 0x80) . ("\0" x 64);
    $out .= "PE\0\0" . pack("v2 V3 v2", $plus ? 0x8664 : 0x014c, 1, 0, 0, 0, length $optional, 0x22);
    $out .= $optional;
    $out .= pack("a8 V4 V2 v2 V", ".rdata", length $section, $memory, length $section, $place, 0, 0, 0, 0, 0x40000040);
    $out .= "\0" x ($place - length $out);
    $out .= $section;
    open(my $fh, ">:raw", $file) or die "cannot write $file\n";
    print $fh $out;
    close $fh;
  ' "$@"
}

# The list the reader prints, on one line.
expect_imports() {
  local label="$1" file="$2" want="$3" got
  cases=$((cases + 1))
  if got="$("$READER" "$file" 2>&1 | tr '\n' ' ')" && [[ "${got% }" == "$want" ]]; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label (wanted '$want', got '${got% }')"
  fi
}

# The reader, with or without the check, must fail and say why.
expect_refused() {
  local label="$1" fragment="$2" output
  shift 2
  cases=$((cases + 1))
  if output="$("$READER" "$@" 2>&1)"; then
    failures=$((failures + 1))
    echo "FAIL  should be refused: $label (printed '$output')"
  elif ! grep -Fq -- "$fragment" <<< "$output"; then
    failures=$((failures + 1))
    echo "FAIL  refused for the wrong reason: $label (wanted '$fragment', got '$output')"
  else
    echo "ok    refused: $label"
  fi
}

expect_passes() {
  local label="$1" output
  shift
  cases=$((cases + 1))
  if output="$("$READER" "$@" 2>&1)"; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label (got '$output')"
  fi
}

# What a statically linked agent imports: Windows itself, and nothing of the C runtime.
static='KERNEL32.dll,ntdll.dll,bcryptprimitives.dll,api-ms-win-core-synch-l1-2-0.dll,WS2_32.dll'

make_pe "$SCRATCH/static.exe" pe32+ "$static" ""
expect_imports "a 64-bit executable's imports, lower case and sorted" "$SCRATCH/static.exe" \
  "api-ms-win-core-synch-l1-2-0.dll bcryptprimitives.dll kernel32.dll ntdll.dll ws2_32.dll"
expect_passes "an executable that imports only Windows itself passes the check" --no-c-runtime "$SCRATCH/static.exe"

make_pe "$SCRATCH/static32.exe" pe32 "$static" ""
expect_imports "a 32-bit executable's optional header is laid out differently" "$SCRATCH/static32.exe" \
  "api-ms-win-core-synch-l1-2-0.dll bcryptprimitives.dll kernel32.dll ntdll.dll ws2_32.dll"

make_pe "$SCRATCH/delayed.exe" pe32+ "KERNEL32.dll" "USER32.dll,kernel32.DLL"
expect_imports "delay-loaded DLLs are listed too, and a name is listed once" "$SCRATCH/delayed.exe" "kernel32.dll user32.dll"

make_pe "$SCRATCH/none.exe" pe32+ "" ""
expect_imports "an executable with no import table lists nothing" "$SCRATCH/none.exe" ""
expect_refused "an executable that imports nothing cannot pass the check" "imports no DLL at all" --no-c-runtime "$SCRATCH/none.exe"

# The fixture the check must fail on: what the linker writes for a program
# built against the runtime's DLLs (/MD), as Rust does without +crt-static.
make_pe "$SCRATCH/dynamic.exe" pe32+ \
  "KERNEL32.dll,VCRUNTIME140.dll,api-ms-win-crt-runtime-l1-1-0.dll,api-ms-win-crt-heap-l1-1-0.dll,ntdll.dll" ""
expect_refused "a program linked against the runtime's DLLs" \
  "imports the C runtime from a DLL: api-ms-win-crt-heap-l1-1-0.dll api-ms-win-crt-runtime-l1-1-0.dll vcruntime140.dll." \
  --no-c-runtime "$SCRATCH/dynamic.exe"
expect_imports "without the check, the same file is only listed" "$SCRATCH/dynamic.exe" \
  "api-ms-win-crt-heap-l1-1-0.dll api-ms-win-crt-runtime-l1-1-0.dll kernel32.dll ntdll.dll vcruntime140.dll"

for runtime in vcruntime140.dll VCRUNTIME140_1.dll vcruntime140d.dll ucrtbase.dll ucrtbased.dll msvcp140.dll \
  msvcp140_1.dll msvcr120.dll msvcrt.dll concrt140.dll api-ms-win-crt-stdio-l1-1-0.dll; do
  make_pe "$SCRATCH/one.exe" pe32+ "KERNEL32.dll,$runtime" ""
  expect_refused "an import of $runtime" "imports the C runtime from a DLL" --no-c-runtime "$SCRATCH/one.exe"
done

make_pe "$SCRATCH/delayed-runtime.exe" pe32+ "KERNEL32.dll" "ucrtbase.dll"
expect_refused "a runtime DLL that is only delay-loaded" "imports the C runtime from a DLL: ucrtbase.dll." \
  --no-c-runtime "$SCRATCH/delayed-runtime.exe"

for near in vcruntime.dll.mui api-ms-win-core-crt-l1-1-0.dll ucrt.dll myvcruntime140.dll; do
  make_pe "$SCRATCH/near.exe" pe32+ "KERNEL32.dll,$near" ""
  expect_passes "a name that only resembles a runtime DLL: $near" --no-c-runtime "$SCRATCH/near.exe"
done

make_pe "$SCRATCH/unterminated.exe" pe32+ "KERNEL32.dll" "" unterminated
expect_refused "an import table that runs to the end of the file" "ends before the end of the import table" "$SCRATCH/unterminated.exe"

make_pe "$SCRATCH/stray.exe" pe32+ "KERNEL32.dll" "" stray
expect_refused "an import table at an address in no section" "names an address in no section for the import table" "$SCRATCH/stray.exe"

make_pe "$SCRATCH/nameless.exe" pe32+ "KERNEL32.dll,ntdll.dll" "" nameless
expect_refused "an import with no name" "has an import with no name" "$SCRATCH/nameless.exe"

make_pe "$SCRATCH/wild-name.exe" pe32+ "KERNEL32.dll,ntdll.dll" "" wild-name
expect_refused "a name at an address in no section" "names an address in no section for the name" "$SCRATCH/wild-name.exe"

make_pe "$SCRATCH/open-name.exe" pe32+ "KERNEL32.dll" "" open-name
expect_refused "a name the file ends inside" "ends inside the name" "$SCRATCH/open-name.exe"

make_pe "$SCRATCH/odd-name.exe" pe32+ 'KERNEL32.dll,..\evil.dll' ""
expect_refused "a name that is not a file name" "holds a name that is not a file name" "$SCRATCH/odd-name.exe"

make_pe "$SCRATCH/old-delay.exe" pe32+ "KERNEL32.dll" "USER32.dll" old-delay
expect_refused "a delay-load table of the old kind" "delay-load table of the old kind" "$SCRATCH/old-delay.exe"

make_pe "$SCRATCH/magic.exe" pe32+ "KERNEL32.dll" "" magic
expect_refused "an optional header of an unknown kind" "of a kind this script does not know (0x0107)" "$SCRATCH/magic.exe"

printf '\177ELF' > "$SCRATCH/elf"
head -c 200 /dev/zero >> "$SCRATCH/elf"
expect_refused "a file that is not a Windows executable" "no MZ header" "$SCRATCH/elf"

printf 'MZ' > "$SCRATCH/short.exe"
expect_refused "a file that ends after MZ" "ends before its PE header offset" "$SCRATCH/short.exe"

{
  printf 'MZ'
  head -c 58 /dev/zero
  printf '\200\000\000\000'
  head -c 100 /dev/zero
} > "$SCRATCH/nosig.exe"
expect_refused "a DOS header with no PE signature behind it" "no PE signature" "$SCRATCH/nosig.exe"

head -c 300 "$SCRATCH/static.exe" > "$SCRATCH/cut.exe"
expect_refused "a file cut off inside its headers" "ends before" "$SCRATCH/cut.exe"

expect_refused "a file that does not exist" "is not a file" "$SCRATCH/missing.exe"
expect_refused "no file at all" "usage:" --no-c-runtime

echo
if [[ "$failures" -gt 0 ]]; then
  echo "$failures of $cases cases FAILED."
  exit 1
fi
echo "All $cases cases passed."
