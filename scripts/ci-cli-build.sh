#!/usr/bin/env bash
set -euo pipefail

# Builds ownrmm-cli in release mode for an operator's Windows PC, where it signs
# scripts (docs/signing.md), and checks what was built as the agent's builds are
# checked: it runs, it is built for the target's processor, and it imports no C
# runtime DLL, so it needs nothing installed beside it.
#
#   scripts/ci-cli-build.sh TARGET
#
# The check for the development release key (agent-trusts-no-dev-key.sh) does not
# fit this program: it holds that key's notice as text because it looks for it in
# the programs that it signs. It is built without the feature.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

[[ $# -eq 1 && "$1" == *-windows-* ]] || fail "usage: $0 TARGET (a Windows target)"
target="$1"
exe="target/$target/release/ownrmm-cli.exe"
notices="target/$target/release/ownrmm-cli.THIRD-PARTY-NOTICES.txt"

cargo fetch --locked
# Compiled from nothing: the cache may hold objects of an older compiler (UP-43).
rm -rf "target/$target/release" target/release
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/agent-build.ps1 -Package ownrmm-cli -Target "$target"
[[ -f "$exe" ]] || fail "the build left no $exe"
[[ -s "$notices" ]] || fail "the build left no $notices"

# It has no command that does nothing, so it is asked for its usage, which ends with 2.
usage="$("$exe" --help 2>&1 | tr -d '\r')" || true
[[ "$usage" == "usage: ownrmm-cli "* ]] || fail "$exe does not run on this machine"

machine="$(./scripts/pe-machine.sh "$exe")"
[[ "$target" == "$machine"-* ]] || fail "$exe is built for $machine, not for $target"
echo "$exe imports:"
./scripts/pe-imports.sh --no-c-runtime "$exe"
# `TM-1` / `SR-001`: scan the release binary for forbidden tokens, private keys,
# database credentials, and the development release key seed/public key.
./scripts/check-binary-hygiene.sh --program cli "$exe"
echo "cli-build target=$target size_bytes=$(wc -c < "$exe" | tr -d ' ') sha256=$(sha256sum "$exe" | cut -d' ' -f1) notices_sha256=$(sha256sum "$notices" | cut -d' ' -f1)"
