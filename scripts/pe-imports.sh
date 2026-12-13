#!/usr/bin/env bash
set -euo pipefail

# Prints the DLLs a Windows executable (a PE file) imports, read from its own
# import tables: lower case, one name per line, sorted. CI uses it to check that
# a Windows build of the agent links the C runtime statically (R-2): an agent
# that imports a runtime DLL would need a redistributable installed on every
# machine it is sent to.
#
#   scripts/pe-imports.sh FILE                   the list
#   scripts/pe-imports.sh --no-c-runtime FILE    the list, and exit 1 if a name
#                                                on it is a C or C++ runtime DLL
#
# The layout is Microsoft's "PE Format" (learn.microsoft.com/windows/win32/debug/pe-format,
# read 2026-12-13): the optional header's data directories give the address of
# the import directory table (entry 1, 20 bytes a DLL) and of the delay-load
# directory table (entry 13, 32 bytes a DLL), each ended by an entry of zeros,
# and the section table says where in the file an address is. Both tables are
# read: a DLL that is loaded at first use is needed all the same.
#
# The runtime DLLs are those of Microsoft's "C runtime (CRT) and C++ standard
# library (STL) .lib files" and "Universal CRT deployment" (learn.microsoft.com/cpp,
# read 2026-12-13): ucrtbase.dll, vcruntime<version>.dll, msvcp<version>.dll and
# its later parts (msvcp140_1.dll), concrt140.dll, each with a debug twin that
# ends in `d`, and the forwarders api-ms-win-crt-*.dll through which a program
# reaches the Universal CRT. The runtimes before Visual Studio 2015 were
# msvcr<version>.dll, and the system's own old one is msvcrt.dll.
# api-ms-win-core-*.dll are Windows itself, not the C runtime.
#
# It fails safe. A file that is not a PE file, a table that runs past the end of
# the file, an address in no section and a name that is not a file name are
# errors, never an empty list. With --no-c-runtime an executable that imports
# nothing at all is an error too: every Windows program imports kernel32.dll or
# ntdll.dll, so an empty list means this script read the file wrongly.
#
# scripts/test-pe-imports.sh proves it on hand-made files. It needs perl.

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

check=false
if [[ "${1:-}" == --no-c-runtime ]]; then
  check=true
  shift
fi
[[ $# -eq 1 ]] || fail "usage: $0 [--no-c-runtime] FILE"
file="$1"
[[ -f "$file" ]] || fail "$file is not a file"
command -v perl > /dev/null || fail "perl is required"

# The program arrives as an argument, not on standard input, so that it is the
# same bytes on every runner whatever the shell does with a here-document.
# shellcheck disable=SC2016  # the dollars are perl's
reader='
use strict;
use warnings;

my $file = shift;
open(my $in, "<:raw", $file) or die "ERROR: cannot open $file\n";
my $data = do { local $/; <$in> };
close $in;
my $length = length $data;

sub bail { print STDERR "ERROR: $file $_[0]\n"; exit 1 }

sub u16 {
    my ($at, $what) = @_;
    bail("ends before $what") if $at < 0 || $at + 2 > $length;
    return unpack("v", substr($data, $at, 2));
}

sub u32 {
    my ($at, $what) = @_;
    bail("ends before $what") if $at < 0 || $at + 4 > $length;
    return unpack("V", substr($data, $at, 4));
}

bail("is not a Windows executable (no MZ header)") unless $length >= 2 && substr($data, 0, 2) eq "MZ";
my $pe = u32(0x3c, "its PE header offset");
bail("has no PE signature at offset $pe") unless $pe + 4 <= $length && substr($data, $pe, 4) eq "PE\0\0";

my $section_count = u16($pe + 6, "its section count");
my $optional_size = u16($pe + 20, "the size of its optional header");
my $optional = $pe + 24;
my $magic = u16($optional, "its optional header");
my $directories = $magic == 0x10b ? 96 : $magic == 0x20b ? 112
    : bail(sprintf("has an optional header of a kind this script does not know (0x%04x)", $magic));
my $directory_count = u32($optional + $directories - 4, "its count of data directories");

# Each section: where it starts in memory, how much of it the file holds, and where in the file.
my @sections;
my $table = $optional + $optional_size;
for my $index (0 .. $section_count - 1) {
    my $entry = $table + 40 * $index;
    push @sections, [u32($entry + 12, "its section table"), u32($entry + 16, "its section table"),
                     u32($entry + 20, "its section table")];
}

# The place in the file of an address in memory.
sub offset_of {
    my ($address, $what) = @_;
    for my $section (@sections) {
        my ($start, $held, $at) = @$section;
        return $at + $address - $start if $address >= $start && $address - $start < $held;
    }
    bail(sprintf("names an address in no section for %s (0x%x)", $what, $address));
}

# The address of one data directory, or 0 where the file has none.
sub directory {
    my ($index, $what) = @_;
    return 0 if $index >= $directory_count;
    bail("has an optional header too short for $what") if $directories + 8 * ($index + 1) > $optional_size;
    return u32($optional + $directories + 8 * $index, $what);
}

my %names;

sub note_name {
    my ($address, $what) = @_;
    my $at = offset_of($address, "the name of $what");
    my $end = index($data, "\0", $at);
    bail("ends inside the name of $what") if $end < 0;
    my $name = substr($data, $at, $end - $at);
    bail("holds a name that is not a file name for $what") unless $name =~ /\A[A-Za-z0-9._+-]{1,255}\z/;
    $names{lc $name} = 1;
}

# One table of entries of a fixed size, ended by an entry of zeros.
sub read_table {
    my ($index, $size, $what, $name_of) = @_;
    my $address = directory($index, "the $what");
    return unless $address;
    my $at = offset_of($address, "the $what");
    for (my $entry = 0; ; $entry++) {
        bail("has a $what with no end") if $entry >= 4096;
        my @fields = map { u32($at + $size * $entry + 4 * $_, "the end of the $what") } 0 .. $size / 4 - 1;
        last unless grep { $_ != 0 } @fields;
        note_name($name_of->(@fields), "an entry of the $what");
    }
}

# The import directory table: the name is the fourth field.
read_table(1, 20, "import table", sub {
    bail("has an import with no name") unless $_[3];
    return $_[3];
});

# The delay-load directory table: attributes first, then the name. Bit 0 of the
# attributes says the fields are addresses relative to the image, as every
# linker since Visual C++ 7 writes them.
read_table(13, 32, "delay-load table", sub {
    bail("has a delay-load table of the old kind, which this script does not read") unless $_[0] & 1;
    bail("has a delay-loaded import with no name") unless $_[1];
    return $_[1];
});

print "$_\n" for sort keys %names;
'

imports="$(perl -e "$reader" "$file")" || exit 1
[[ -z "$imports" ]] || printf '%s\n' "$imports"

if [[ "$check" == true ]]; then
  [[ -n "$imports" ]] || fail "$file imports no DLL at all, which no Windows program does: the check proved nothing"
  runtime="$(grep -E '^(vcruntime|ucrtbase|msvcr|msvcp|concrt)[0-9a-z_]*\.dll$|^api-ms-win-crt-' <<< "$imports" | tr '\n' ' ' || true)"
  if [[ -n "$runtime" ]]; then
    fail "$file imports the C runtime from a DLL: ${runtime% }. The agent links it statically (+crt-static, R-2)"
  fi
fi
