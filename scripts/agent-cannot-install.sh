#!/usr/bin/env bash
set -euo pipefail

# Checks whether an agent executable can download or install Windows updates,
# restart the machine, or hold Windows' own automatic updating
# (docs/spec/patching.md, WU-4, WU-136, WU-170; P3.1c, P3.2d4, P3.2d5).
#
# The agent calls the Windows Update Agent by the names of its methods, imports
# InitiateShutdownW by name, and holds a marker string in the code that takes
# the hold on Windows' own updating. BeginSearch is the counter-check: a
# Windows agent without it was not read properly, and proves nothing.
#
#   scripts/agent-cannot-install.sh [--expect-closed] [--windows] EXE
#       Refuses EXE if any of the 8 markers appear (default when no mode flag
#       is given).
#   scripts/agent-cannot-install.sh --expect-open [--windows] EXE
#   scripts/agent-cannot-install.sh --can [--windows] EXE
#       Requires every one of the 8 markers to appear in EXE. A marker that the
#       linker drops would let any program pass --expect-closed unnoticed
#       (P3.2d4, P3.2d5). `--can` is kept as an alias for `--expect-open`.
#   scripts/agent-cannot-install.sh --self-test

FORBIDDEN=(BeginDownload EndDownload BeginInstall EndInstall AcceptEula CreateUpdateDownloader InitiateShutdownW takes-a-hold-on-windows-updates)
COUNTER_CHECK=BeginSearch

usage() {
  echo "usage: $0 [--expect-closed | --expect-open | --can] [--windows] EXE | --self-test" >&2
  exit 2
}

holds() {
  LC_ALL=C grep -aqF -- "$2" "$1"
}

check_closed() {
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
    echo "ERROR: $exe can install updates, restart the machine or hold the updates of Windows: it holds ${found[*]}" >&2
    return 1
  fi
  echo "$exe cannot download or install updates, restart the machine or hold the updates of Windows"
}

check_open() {
  local exe="$1" windows="$2" name missing=()
  [[ -s "$exe" ]] || { echo "ERROR: no executable at $exe" >&2; return 1; }
  if [[ "$windows" == yes ]] && ! holds "$exe" "$COUNTER_CHECK"; then
    echo "ERROR: $exe does not hold $COUNTER_CHECK, so this check cannot judge it" >&2
    return 1
  fi
  for name in "${FORBIDDEN[@]}"; do
    holds "$exe" "$name" || missing+=("$name")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    echo "ERROR: $exe is expected to hold every update/restart/hold marker and is missing ${missing[*]}" >&2
    return 1
  fi
  echo "$exe can download and install updates, restart the machine and hold the updates of Windows, and this check sees each of them"
}

self_test() {
  local dir name other
  dir="$(mktemp -d)"
  # shellcheck disable=SC2064 # the directory is known now
  trap "rm -rf '$dir'" EXIT
  printf 'MZ\0\0BeginSearch\0EndSearch\0' > "$dir/good"
  "$0" --expect-closed --windows "$dir/good" > /dev/null || { echo "ERROR: --expect-closed --windows refused good file" >&2; exit 1; }
  "$0" --windows "$dir/good" > /dev/null || { echo "ERROR: default --windows refused good file" >&2; exit 1; }
  "$0" --expect-closed "$dir/good" > /dev/null || { echo "ERROR: --expect-closed refused good file" >&2; exit 1; }
  "$0" "$dir/good" > /dev/null || { echo "ERROR: default mode refused good file" >&2; exit 1; }
  if "$0" --expect-open --windows "$dir/good" > /dev/null 2>&1 \
    || "$0" --expect-open "$dir/good" > /dev/null 2>&1 \
    || "$0" --can "$dir/good" > /dev/null 2>&1; then
    echo "ERROR: good file without markers passed --expect-open/--can" >&2
    exit 1
  fi

  for name in "${FORBIDDEN[@]}"; do
    { cat "$dir/good"; printf 'x%sy\0' "$name"; } > "$dir/bad"
    if "$0" --expect-closed --windows "$dir/bad" > /dev/null 2>&1 \
      || "$0" --windows "$dir/bad" > /dev/null 2>&1 \
      || "$0" --expect-closed "$dir/bad" > /dev/null 2>&1; then
      echo "ERROR: file with $name passed --expect-closed" >&2
      exit 1
    fi
    if "$0" --expect-open --windows "$dir/bad" > /dev/null 2>&1; then
      echo "ERROR: file with only $name passed --expect-open" >&2
      exit 1
    fi
  done

  { cat "$dir/good"; printf '%s\0' "${FORBIDDEN[@]}"; } > "$dir/able"
  "$0" --expect-open --windows "$dir/able" > /dev/null || { echo "ERROR: --expect-open --windows refused able file" >&2; exit 1; }
  "$0" --expect-open "$dir/able" > /dev/null || { echo "ERROR: --expect-open refused able file" >&2; exit 1; }
  "$0" --can "$dir/able" > /dev/null || { echo "ERROR: --can refused able file" >&2; exit 1; }
  "$0" --can --windows "$dir/able" > /dev/null || { echo "ERROR: --can --windows refused able file" >&2; exit 1; }
  if "$0" --expect-closed --windows "$dir/able" > /dev/null 2>&1 \
    || "$0" --expect-closed "$dir/able" > /dev/null 2>&1 \
    || "$0" --windows "$dir/able" > /dev/null 2>&1; then
    echo "ERROR: able file passed --expect-closed" >&2
    exit 1
  fi

  for name in "${FORBIDDEN[@]}"; do
    { cat "$dir/good"; for other in "${FORBIDDEN[@]}"; do [[ "$other" == "$name" ]] || printf '%s\0' "$other"; done; } > "$dir/dropped"
    if "$0" --expect-open --windows "$dir/dropped" > /dev/null 2>&1 \
      || "$0" --expect-open "$dir/dropped" > /dev/null 2>&1 \
      || "$0" --can "$dir/dropped" > /dev/null 2>&1; then
      echo "ERROR: file without $name passed --expect-open/--can" >&2
      exit 1
    fi
  done

  printf 'MZ\0' > "$dir/unread"
  { cat "$dir/unread"; printf '%s\0' "${FORBIDDEN[@]}"; } > "$dir/unread-able"
  if "$0" --expect-closed --windows "$dir/unread" > /dev/null 2>&1 \
    || "$0" --expect-open --windows "$dir/unread-able" > /dev/null 2>&1 \
    || "$0" --expect-closed "$dir/missing" > /dev/null 2>&1 \
    || "$0" --expect-open "$dir/missing" > /dev/null 2>&1 \
    || "$0" --can "$dir/missing" > /dev/null 2>&1; then
    echo "ERROR: unreadable or missing file passed" >&2
    exit 1
  fi

  echo "agent-cannot-install.sh: the self-test passed"
}

mode=""
windows=no
exe=""

if [[ $# -eq 1 && "$1" == --self-test ]]; then
  self_test
  exit 0
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --expect-closed)
      [[ -z "$mode" ]] || usage
      mode=closed
      ;;
    --expect-open | --can)
      [[ -z "$mode" ]] || usage
      mode=open
      ;;
    --windows)
      [[ "$windows" == no ]] || usage
      windows=yes
      ;;
    --self-test | -*)
      usage
      ;;
    *)
      [[ -z "$exe" ]] || usage
      exe="$1"
      ;;
  esac
  shift
done

[[ -n "$exe" ]] || usage
case "${mode:-closed}" in
  closed) check_closed "$exe" "$windows" ;;
  open) check_open "$exe" "$windows" ;;
esac
