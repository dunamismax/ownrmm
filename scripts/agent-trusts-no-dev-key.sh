#!/usr/bin/env bash
set -euo pipefail

# Fails if an agent executable trusts the development release key
# (docs/spec/protocol.md, PR-98; P4.5b).
#
# The seed of that key is public, so whoever controls a server could replace
# such an agent. A program that trusts it says so: it holds a notice as text,
# and it prints the key's identifier when it is asked for its keys. Where this
# machine can run the program it is asked, and an answer that is not one fails.
#
#   scripts/agent-trusts-no-dev-key.sh [--run] EXE
#   scripts/agent-trusts-no-dev-key.sh --self-test
#
# A test in crates/ownrmm-proto/src/manifest.rs keeps these two up to date.

NOTICE="THIS PROGRAM TRUSTS THE DEVELOPMENT RELEASE KEY"
DEV_KEY=ec63470793c577b0

check() {
  local exe="$1" run="$2" keys
  [[ -s "$exe" ]] || { echo "ERROR: no executable at $exe" >&2; return 1; }
  if LC_ALL=C grep -aqF -- "$NOTICE" "$exe"; then
    echo "ERROR: $exe trusts the development release key: it was built with dev-release-key" >&2
    return 1
  fi
  if [[ "$run" == yes ]]; then
    keys="$("$exe" updates keys | tr -d '\r')" || { echo "ERROR: $exe does not say which keys it trusts" >&2; return 1; }
    if [[ ! "$keys" =~ ^trusted\ release\ keys:\ ([0-9]+)($'\n'|$) ]]; then
      echo "ERROR: $exe does not say which keys it trusts" >&2
      return 1
    fi
    if [[ "$(grep -cE '^[0-9a-f]{16}$' <<< "$keys" || true)" != "${BASH_REMATCH[1]}" ]]; then
      echo "ERROR: $exe names another number of keys than it says" >&2
      return 1
    fi
    if grep -qF -- "$DEV_KEY" <<< "$keys"; then
      echo "ERROR: $exe trusts the development release key $DEV_KEY" >&2
      return 1
    fi
    echo "$exe says: ${keys%%$'\n'*}"
  fi
  echo "$exe does not trust the development release key"
}

self_test() {
  local dir
  dir="$(mktemp -d)"
  # shellcheck disable=SC2064 # the directory is known now
  trap "rm -rf '$dir'" EXIT
  program() {
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "$dir/$1"
    chmod +x "$dir/$1"
  }
  passes() { check "$dir/$1" yes > /dev/null 2>&1 || { echo "ERROR: the self-test's program '$1' was refused" >&2; exit 1; }; }
  fails() {
    if check "$dir/$1" "${2:-yes}" > /dev/null 2>&1; then
      echo "ERROR: the self-test's program '$1' passed" >&2
      exit 1
    fi
  }
  program none "echo 'trusted release keys: 0'"
  program two "printf 'trusted release keys: 2\n1111111111111111\n2222222222222222\n'"
  passes none
  passes two
  program dev "printf 'trusted release keys: 1\n%s\n' $DEV_KEY"
  program notice "echo 'trusted release keys: 0' # $NOTICE"
  program silent "true"
  program broken "echo 'trusted release keys: 0'; exit 1"
  program miscounts "printf 'trusted release keys: 0\n1111111111111111\n'"
  for name in dev notice silent broken miscounts missing; do fails "$name"; done
  # Also where the program cannot be run.
  fails notice no
  echo "agent-trusts-no-dev-key.sh: the self-test passed"
}

case "${1:-}" in
  --self-test) self_test ;;
  --run) check "${2:?usage: $0 [--run] EXE}" yes ;;
  "") echo "usage: $0 [--run] EXE | --self-test" >&2; exit 1 ;;
  *) check "$1" no ;;
esac
