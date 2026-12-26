#!/usr/bin/env bash
set -euo pipefail

# Fails if an agent executable could download or install a Windows update
# (docs/spec/patching.md, WU-4; P3.1c).
#
# Until P3.2d5 opens the door, only a build with the feature `lab-install` may.
# The same goes for restarting the machine (WU-136): that call is imported by name.
# The agent calls the Windows Update Agent by the names of its methods, so a
# program that can start a download or an install holds those names as text, and
# one that cannot does not. The name of the search is the counter-check: a
# Windows agent without it was not read properly, and proves nothing.
#
#   scripts/agent-cannot-install.sh [--windows] EXE
#   scripts/agent-cannot-install.sh --self-test

FORBIDDEN=(BeginDownload EndDownload BeginInstall EndInstall AcceptEula CreateUpdateDownloader lab-install.json InitiateShutdownW)
COUNTER_CHECK=BeginSearch

holds() {
  LC_ALL=C grep -aqF -- "$2" "$1"
}

check() {
  local exe="$1" windows="$2" name found=()
  [[ -s "$exe" ]] || { echo "ERROR: no executable at $exe" >&2; return 1; }
  if [[ "$windows" == yes ]] && ! holds "$exe" "$COUNTER_CHECK"; then
    echo "ERROR: $exe does not hold $COUNTER_CHECK, so this check cannot judge it" >&2
    return 1
  fi
  for name in "${FORBIDDEN[@]}"; do
    if holds "$exe" "$name"; then found+=("$name"); fi
  done
  if [[ ${#found[@]} -gt 0 ]]; then
    echo "ERROR: $exe can install updates or restart the machine: it holds ${found[*]}" >&2
    return 1
  fi
  echo "$exe cannot download or install updates, or restart the machine"
}

self_test() {
  local dir name
  dir="$(mktemp -d)"
  # shellcheck disable=SC2064 # the directory is known now
  trap "rm -rf '$dir'" EXIT
  printf 'MZ\0\0BeginSearch\0EndSearch\0' > "$dir/good"
  check "$dir/good" yes > /dev/null || { echo "ERROR: the self-test's good file was refused" >&2; exit 1; }
  for name in "${FORBIDDEN[@]}"; do
    { cat "$dir/good"; printf 'x%sy\0' "$name"; } > "$dir/bad"
    if check "$dir/bad" yes > /dev/null 2>&1; then
      echo "ERROR: the self-test's file with $name passed" >&2
      exit 1
    fi
  done
  printf 'MZ\0' > "$dir/unread"
  if check "$dir/unread" yes > /dev/null 2>&1 || check "$dir/missing" no > /dev/null 2>&1; then
    echo "ERROR: the self-test's unreadable file passed" >&2
    exit 1
  fi
  echo "agent-cannot-install.sh: the self-test passed"
}

case "${1:-}" in
  --self-test) self_test ;;
  --windows) [[ $# -eq 2 ]] || exit 2; check "$2" yes ;;
  "" | -*) echo "usage: $0 [--windows] EXE | --self-test" >&2; exit 2 ;;
  *) [[ $# -eq 1 ]] || exit 2; check "$1" no ;;
esac
