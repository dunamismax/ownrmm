#!/usr/bin/env bash
set -euo pipefail

# Builds the agent in release mode as CI's agent jobs do, and checks what was
# built (R-2). P1.5a wrote it to compare two TLS crypto providers; the agent has
# one now, and this is how each Windows build of it is judged.
#
#   scripts/ci-agent-build.sh [TARGET]
#   scripts/ci-agent-build.sh --dynamic-crt [TARGET]
#
# With TARGET the build is for that target triple, else for the machine it runs
# on.
#
# The executable is run where the runner's processor can run it: it has its TLS
# crypto provider make the first bytes of a TLS 1.3 connection, and exits 0 if
# that worked (crates/ownrmm-agent/src/main.rs).
#
# A Windows executable is checked twice: it is built for the target's processor
# (scripts/pe-machine.sh), and it imports no C runtime DLL
# (scripts/pe-imports.sh --no-c-runtime), because .cargo/config.toml links the
# runtime statically.
#
# No executable may be able to download or install an update before the agent can
# read a policy that says so (scripts/agent-cannot-install.sh).
#
# No executable may trust the development release key, whose seed is public
# (scripts/agent-trusts-no-dev-key.sh).
#
# --dynamic-crt builds the fixture that check must fail on: the same agent,
# linked against the runtime's DLLs as Rust does without +crt-static, in a
# directory of its own. It fails unless the check refuses that executable and
# names vcruntime.
#
# The last line of a run is one record, `agent-build key=value ...`: the time
# the build took (a measurement only when `cold=yes`, which is when the build
# found no directory from an earlier one), the executable's size, the build
# tools the runner had, and on Windows the DLLs the executable imports.

# Expected door position for the plain Windows build (`WU-4`, `P3.2d5`):
# `open` now that `windows-updates` is a default feature of `ownrmm-agent` (revert to `closed` if reverted).
EXPECTED_DOOR=open

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

case "$EXPECTED_DOOR" in
  closed | open) ;;
  *) fail "EXPECTED_DOOR must be 'closed' or 'open', got: $EXPECTED_DOOR" ;;
esac

fixture=no
if [[ "${1:-}" == --dynamic-crt ]]; then
  fixture=yes
  shift
fi
[[ $# -le 1 ]] || fail "usage: $0 [--dynamic-crt] [TARGET]"
target="${1:-}"
[[ "$target" != -* ]] || fail "usage: $0 [--dynamic-crt] [TARGET]"

host="$(rustc -vV | tr -d '\r' | sed -n 's/^host: //p')"
[[ -n "$host" ]] || fail "rustc did not name its host"
built_for="${target:-$host}"

target_dir=target
[[ "$fixture" == no ]] || target_dir=target/dynamic-crt

build=(cargo build --release --locked -p ownrmm-agent --target-dir "$target_dir")
out="$target_dir/release"
if [[ -n "$target" ]]; then
  build+=(--target "$target")
  out="$target_dir/$target/release"
fi
# On Windows the script builds that whoever compares CI's build with their own
# runs as well (docs/release-signing.md). It takes one exact compiler.
if [[ "$fixture" == no && "$host" == *-windows-* && "$target" == *-windows-* ]]; then
  build=(powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/agent-build.ps1 -Target "$target")
  # What ships is compiled from nothing. The cache may hold objects of an older
  # compiler, and nothing would say so (UP-43).
  rm -rf "$out" "$target_dir/release"
fi
cold=yes
[[ ! -d "$out" ]] || cold=no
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

if [[ "$fixture" == yes ]]; then
  [[ "$windows" == yes ]] || fail "--dynamic-crt is for a Windows target, and this build is for $built_for"
  echo "Building ownrmm-agent for $built_for against the C runtime's DLLs..."
  # RUSTFLAGS replaces the flags of .cargo/config.toml, which link it statically.
  # Build the opposite door position so the same fixture proves agent-cannot-install.sh rejects it.
  if [[ "$EXPECTED_DOOR" == closed ]]; then
    RUSTFLAGS="-C target-feature=-crt-static" "${build[@]}" --features windows-updates
  else
    RUSTFLAGS="-C target-feature=-crt-static" "${build[@]}" --no-default-features
  fi
  if output="$(./scripts/pe-imports.sh --no-c-runtime "$exe" 2>&1)"; then
    echo "$output"
    fail "the import check passed an executable that was linked against the C runtime's DLLs"
  fi
  echo "$output"
  grep -q 'imports the C runtime from a DLL: .*vcruntime' <<< "$output" \
    || fail "the import check failed on that executable, but not for importing vcruntime"
  refused="$(sed -n 's/.*imports the C runtime from a DLL: \(.*\)\. The agent.*/\1/p' <<< "$output" | tr ' ' ',')"
  echo "The import check refused it, as it must."
  if [[ "$EXPECTED_DOOR" == closed ]]; then
    ./scripts/agent-cannot-install.sh --expect-open --windows "$exe"
    if ./scripts/agent-cannot-install.sh --expect-closed --windows "$exe" > /dev/null 2>&1; then
      fail "an executable built with windows-updates passed --expect-closed"
    fi
  else
    ./scripts/agent-cannot-install.sh --expect-closed --windows "$exe"
    if ./scripts/agent-cannot-install.sh --expect-open --windows "$exe" > /dev/null 2>&1; then
      fail "an executable built with --no-default-features passed --expect-open"
    fi
  fi
  echo "agent-build fixture=dynamic-crt target=$built_for host=$host check=refused runtime_imports=$refused"
  exit 0
fi

echo "Tools on this runner:"
cmake="$(tool cmake --version)"
nasm="$(tool nasm -v)"
clang="$(tool clang --version)"
printf '  cmake: %s\n  nasm:  %s\n  clang: %s\n' "$cmake" "$nasm" "$clang"

# Downloading is not building: fetch first, so that the time below is the compiler's.
cargo fetch --locked

echo "Building ownrmm-agent for $built_for (cold: $cold)..."
SECONDS=0
notices="$out/ownrmm-agent.THIRD-PARTY-NOTICES.txt"
if [[ "$host" == *-windows-* && "$target" == *-windows-* ]]; then
  "${build[@]}"
else
  build_log="$(mktemp "${TMPDIR:-/tmp}/ownrmm-agent-build.XXXXXX.jsonl")"
  trap 'rm -f "$build_log"' EXIT
  "${build[@]}" --message-format=json-render-diagnostics > "$build_log"
  ./scripts/third-party-notices.sh \
    --build-log "$build_log" \
    --target "$built_for" \
    --program "ownrmm-agent" \
    --out "$notices"
fi
seconds="$SECONDS"

[[ -f "$exe" ]] || fail "the build left no $exe"
[[ -s "$notices" ]] || fail "the build left no $notices"
size="$(wc -c < "$exe" | tr -d ' ')"

run="not-run"
if [[ "$built_for" == "$host" ]]; then
  "$exe" || fail "$exe could not make a TLS 1.3 ClientHello on this runner"
  run=ok
else
  echo "Not run: built for $built_for, and this runner is $host."
fi

# `WU-4`, `P3.2d5`: verify the plain build matches EXPECTED_DOOR.
./scripts/agent-cannot-install.sh --self-test
if [[ "$windows" == yes ]]; then
  ./scripts/agent-cannot-install.sh "--expect-$EXPECTED_DOOR" --windows "$exe"
else
  ./scripts/agent-cannot-install.sh --expect-closed "$exe"
fi

# `PR-98`: an update is signed with a key that only the owner has.
./scripts/agent-trusts-no-dev-key.sh --self-test
if [[ "$run" == ok ]]; then
  ./scripts/agent-trusts-no-dev-key.sh --run "$exe"
else
  ./scripts/agent-trusts-no-dev-key.sh "$exe"
fi

# `TM-1` / `SR-001`, `TM-8`: scan the release binary for forbidden tokens,
# private keys, database credentials, dev release keys, and dev-ca markers.
./scripts/check-binary-hygiene.sh --self-test
./scripts/check-binary-hygiene.sh --program agent "$exe"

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

echo "agent-build target=$built_for host=$host cold=$cold build_seconds=$seconds size_bytes=$size sha256=$(sha256sum "$exe" | cut -d' ' -f1) notices_sha256=$(sha256sum "$notices" | cut -d' ' -f1) run=$run cmake=$cmake nasm=$nasm clang=$clang imports=$imports"
