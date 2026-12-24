#!/usr/bin/env bash
set -euo pipefail

# Tests scripts/trim-target.pl on a made-up target folder. It compiles nothing.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
T="$WORK/a folder/target"
D="$T/debug"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# The script asks `ps` what runs. This one answers from a file, so a build on this machine changes nothing here.
mkdir -p "$WORK/bin"
printf '#!/bin/sh\ncat "%s/running"\n' "$WORK" > "$WORK/bin/ps"
chmod +x "$WORK/bin/ps"

# file <path> <age in hours>: 1 MiB, written that long ago
file() {
  mkdir -p "$(dirname "$1")"
  head -c 1048576 /dev/zero | tr '\0' 'x' > "$1"
  perl -e 'my $t = time - $ARGV[1] * 3600; utime $t, $t, $ARGV[0] or die' "$1" "$2"
}

fill() {
  rm -rf "$T"
  mkdir -p "$D"
  echo > "$T/CACHEDIR.TAG"
  echo /bin/zsh > "$WORK/running"
  : > "$D/.cargo-lock"
  # Our crate: an old copy and a middle one, and one from a moment ago
  file "$D/deps/ours_a-aaaaaaaaaaaaaaaa.one.rcgu.o" 50
  file "$D/deps/libours_a-aaaaaaaaaaaaaaaa.rlib" 50
  file "$D/deps/ours_a-aaaaaaaaaaaaaaaa.dSYM/Contents/dwarf" 50
  file "$D/.fingerprint/ours-a-aaaaaaaaaaaaaaaa/lib" 50
  file "$D/deps/libours_a-bbbbbbbbbbbbbbbb.rlib" 20
  file "$D/deps/libours_a-cccccccccccccccc.rlib" 0
  file "$D/incremental/ours_a-1abcdefghijkl/s-one/query-cache.bin" 40
  # Somebody else's, in use for weeks and for months
  file "$D/deps/libserde-dddddddddddddddd.rlib" 200
  file "$D/deps/libserde-eeeeeeeeeeeeeeee.rlib" 2000
  # What Cargo puts beside them, and a folder that is not Cargo's
  file "$D/ownrmm-server" 90
  file "$T/other/notes" 5000
}

# trim <limit in MiB> [arguments]
trim() {
  local limit
  limit="$(perl -e 'print $ARGV[0] / 1024' "$1")"
  shift
  PATH="$WORK/bin:$PATH" "$ROOT/scripts/trim-target.pl" --target "$T" --limit-gb "$limit" "$@"
}

count() { find "$T" -type f -size +1000k | wc -l | tr -d ' '; }
gone() { for path in "$@"; do [[ ! -e "$D/$path" ]] || fail "$path is still there"; done; }
kept() { for path in "$@"; do [[ -e "$D/$path" ]] || fail "$path has gone"; done; }

fill
trim 100 | grep -q 'under the limit' || fail "a folder under the limit is not reported so"
[[ "$(count)" == 11 ]] || fail "something was deleted under the limit"

# 11 MiB with a limit of 10: down to two thirds of it. The oldest go first, each with all its files.
trim 10 --dry-run | grep -q 'would delete 2 old builds' || fail "the dry run does not name two builds"
[[ "$(count)" == 11 ]] || fail "the dry run deleted something"
trim 10 | grep -q 'deleted 2 old builds' || fail "not two builds"
gone deps/libserde-eeeeeeeeeeeeeeee.rlib deps/ours_a-aaaaaaaaaaaaaaaa.one.rcgu.o deps/libours_a-aaaaaaaaaaaaaaaa.rlib \
  deps/ours_a-aaaaaaaaaaaaaaaa.dSYM .fingerprint/ours-a-aaaaaaaaaaaaaaaa
kept deps/libours_a-bbbbbbbbbbbbbbbb.rlib incremental/ours_a-1abcdefghijkl

# However low the limit is: what is new, what others wrote and what is not a build stay.
trim 1 > /dev/null
gone deps/libours_a-bbbbbbbbbbbbbbbb.rlib incremental/ours_a-1abcdefghijkl
kept deps/libours_a-cccccccccccccccc.rlib deps/libserde-dddddddddddddddd.rlib ownrmm-server ../other/notes

# Space that two copies share is free only when both have gone.
fill
mkdir -p "$D/incremental/ours_a-2abcdefghijkl/s-two"
ln "$D/deps/ours_a-aaaaaaaaaaaaaaaa.one.rcgu.o" "$D/incremental/ours_a-2abcdefghijkl/s-two/one.o"
trim 1 | grep -q 'had 0.0 GB' || fail "no report"
gone incremental/ours_a-2abcdefghijkl deps/ours_a-aaaaaaaaaaaaaaaa.one.rcgu.o

# While Cargo runs, or a test that it built, nothing is deleted.
for running in cargo /somewhere/bin/rustc "$(cd "$T" && pwd -P)/debug/deps/ours_a-bbbbbbbbbbbbbbbb"; do
  fill
  echo "$running" >> "$WORK/running"
  trim 1 | grep -q 'nothing was deleted' || fail "$running does not stop it"
  [[ "$(count)" == 11 ]] || fail "something was deleted while $running ran"
done

# A server started from target/debug/ stops nothing, because that file always stays.
fill
echo "$(cd "$T" && pwd -P)/debug/ownrmm-server" >> "$WORK/running"
trim 10 | grep -q 'deleted 2 old builds' || fail "a running server stops it"

# It can wait for the end of a build.
fill
echo cargo >> "$WORK/running"
(sleep 1; echo /bin/zsh > "$WORK/running") &
trim 10 --wait-min 1 | grep -q 'deleted 2 old builds' || fail "it does not wait for the build"

# While somebody holds Cargo's lock, nothing is deleted.
fill
perl -MFcntl=:flock -e 'open my $f, "+<", $ARGV[0] or die; flock $f, LOCK_EX or die; open my $r, ">", $ARGV[1]; close $r; sleep 60' \
  "$D/.cargo-lock" "$WORK/held" &
holder=$!
for _ in $(seq 100); do [[ -e "$WORK/held" ]] && break; sleep 0.05; done
trim 1 | grep -q 'A build is running' || fail "a held lock does not stop it"
kill "$holder"
[[ "$(count)" == 11 ]] || fail "something was deleted under a held lock"

# A folder that Cargo did not mark is never touched.
fill
rm "$T/CACHEDIR.TAG"
if trim 1 2> /dev/null; then fail "a folder without CACHEDIR.TAG was accepted"; fi
[[ "$(count)" == 11 ]] || fail "something was deleted in a folder that is not Cargo's"

echo "trim-target: all checks passed"
