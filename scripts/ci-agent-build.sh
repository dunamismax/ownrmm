#!/usr/bin/env bash
set -euo pipefail

# Builds the agent in release mode with one TLS crypto provider and records what
# P1.5a compares the two providers by (R-2): how long the build took, how large
# the executable is, which build tools the runner had, and on Windows which DLLs
# the executable imports. CI runs it for each provider on every runner.
#
#   scripts/ci-agent-build.sh PROVIDER [TARGET]     PROVIDER is aws-lc-rs or ring
#   scripts/ci-agent-build.sh --dynamic-crt [TARGET]
#
# With TARGET the build is for that target triple, else for the machine it runs
# on. Each provider is built in a directory of its own under target/p1-5a/, so
# that neither build starts from what the other compiled and the two times can
# be compared. A build that finds its directory already there says so: its time
# is not a measurement.
#
# The executable is run where the runner's processor can run it: it has each
# provider it was built with make the first bytes of a TLS 1.3 connection, and
# exits 0 if that worked (crates/ownrmm-agent/src/main.rs).
#
# A Windows executable is checked twice: it is built for the target's processor
# (scripts/pe-machine.sh), and it imports no C runtime DLL
# (scripts/pe-imports.sh --no-c-runtime), because .cargo/config.toml links the
# runtime statically.
#
# --dynamic-crt builds the fixture that check must fail on: the agent with no
# provider, linked against the runtime's DLLs as Rust does without +crt-static.
# It fails unless the check refuses that executable and names vcruntime.
#
# The last line of a run is one record, `P1.5a key=value ...`, which is what the
# step's evidence is read from.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

[[ $# -ge 1 && $# -le 2 ]] || fail "usage: $0 PROVIDER|--dynamic-crt [TARGET]"
what="$1"
target="${2:-}"

host="$(rustc -vV | tr -d '\r' | sed -n 's/^host: //p')"
[[ -n "$host" ]] || fail "rustc did not name its host"
built_for="${target:-$host}"

case "$what" in
  aws-lc-rs | ring) name="$what" ;;
  --dynamic-crt) name=dynamic-crt ;;
  *) fail "unknown provider '$what': aws-lc-rs or ring" ;;
esac

target_dir="target/p1-5a/$name"
cold=yes
[[ ! -d "$target_dir" ]] || cold=no

build=(cargo build --release --locked -p ownrmm-agent --target-dir "$target_dir")
out="$target_dir/release"
if [[ -n "$target" ]]; then
  build+=(--target "$target")
  out="$target_dir/$target/release"
fi
exe="$out/ownrmm-agent"
windows=no
if [[ "$built_for" == *-windows-* ]]; then
  windows=yes
  exe="$exe.exe"
fi

# The first line a tool prints for its version, with no spaces, or `absent`.
# The whole output is read before its first line is taken: a tool cut off by a
# closed pipe would look absent.
tool() {
  local output
  if output="$("$@" 2> /dev/null)" && [[ -n "$output" ]]; then
    output="${output%%$'\n'*}"
    output="${output//$'\r'/}"
    echo "${output// /_}"
  else
    echo absent
  fi
}

if [[ "$what" == --dynamic-crt ]]; then
  [[ "$windows" == yes ]] || fail "--dynamic-crt is for a Windows target, and this build is for $built_for"
  echo "Building ownrmm-agent for $built_for against the C runtime's DLLs..."
  # RUSTFLAGS replaces the flags of .cargo/config.toml, which link it statically.
  RUSTFLAGS="-C target-feature=-crt-static" "${build[@]}"
  if output="$(./scripts/pe-imports.sh --no-c-runtime "$exe" 2>&1)"; then
    echo "$output"
    fail "the import check passed an executable that was linked against the C runtime's DLLs"
  fi
  echo "$output"
  grep -q 'imports the C runtime from a DLL: .*vcruntime' <<< "$output" \
    || fail "the import check failed on that executable, but not for importing vcruntime"
  refused="$(sed -n 's/.*imports the C runtime from a DLL: \(.*\)\. The agent.*/\1/p' <<< "$output" | tr ' ' ',')"
  echo "The import check refused it, as it must."
  echo "P1.5a fixture=dynamic-crt target=$built_for host=$host check=refused runtime_imports=$refused"
  exit 0
fi

echo "Tools on this runner:"
cmake="$(tool cmake --version)"
nasm="$(tool nasm -v)"
clang="$(tool clang --version)"
printf '  cmake: %s\n  nasm:  %s\n  clang: %s\n' "$cmake" "$nasm" "$clang"

# Downloading is not building: fetch first, so that the time below is the compiler's.
cargo fetch --locked

echo "Building ownrmm-agent for $built_for with $name (cold: $cold)..."
SECONDS=0
"${build[@]}" --features "tls-$name"
seconds="$SECONDS"

[[ -f "$exe" ]] || fail "the build left no $exe"
size="$(wc -c < "$exe" | tr -d ' ')"

run="not-run"
if [[ "$built_for" == "$host" ]]; then
  "$exe" || fail "$exe did not make a TLS 1.3 ClientHello with $name on this runner"
  run=ok
else
  echo "Not run: built for $built_for, and this runner is $host."
fi

imports="-"
if [[ "$windows" == yes ]]; then
  machine="$(./scripts/pe-machine.sh "$exe")"
  echo "$exe is built for $machine"
  [[ "$built_for" == "$machine"-* ]] || fail "$exe is built for $machine, not for $built_for"
  echo "$exe imports:"
  ./scripts/pe-imports.sh --no-c-runtime "$exe"
  imports="$(./scripts/pe-imports.sh "$exe" | tr '\n' ',')"
  imports="${imports%,}"
fi

echo "P1.5a provider=$name target=$built_for host=$host cold=$cold build_seconds=$seconds size_bytes=$size run=$run cmake=$cmake nasm=$nasm clang=$clang imports=$imports"
