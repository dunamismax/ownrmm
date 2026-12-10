#!/usr/bin/env bash
set -euo pipefail

# CI's path filter: decides which jobs a push needs from the files it changed.
# .github/workflows/ci.yml runs it first and starts the other jobs from its answer.
#
#   scripts/ci-filter.sh                 reads changed paths on standard input, one per line
#   scripts/ci-filter.sh --base COMMIT   compares COMMIT with HEAD (what CI does)
#   scripts/ci-filter.sh --all           every job
#   scripts/ci-filter.sh --explain       prints the rule each path on standard input matched
#
# It prints three lines, `rust=`, `web=` and `ops=`, each `true` or `false`:
#
#   rust   the Rust gate on Linux, Windows and macOS, and the Windows agent builds
#   web    the web gate
#   ops    shellcheck, actionlint, and the checks of the workflows themselves
#
# It fails safe. A path no rule names, a base commit that is missing or is not
# an ancestor of HEAD, and a change to the workflows all select every job. Only
# a path a rule calls prose selects none, so a push of prose alone runs this
# filter and nothing else.
#
# A new directory, or a new file at the repository root, needs a rule in
# classify() below. scripts/test-ci-filter.sh fails while a tracked file has
# none, and proves each rule. OWNRMM_WORKSPACE_ROOT points this script at
# another repository; only that test sets it.

ROOT="${OWNRMM_WORKSPACE_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$ROOT"

fail() {
  echo "ERROR: $*" >&2
  exit 2
}

# Prints the rule one path matches: `prose`, `everything`, `unknown`, or the
# jobs it selects separated by spaces. The first matching pattern wins. In a
# `case` pattern `*` also matches `/`, so `docs/*` covers every depth.
classify() {
  local path="$1"
  case "$path" in
    # The working manuals, wherever they sit, and the documents no job reads.
    AGENTS.md | */AGENTS.md | LICENSE | docs/* | licenses/*) echo prose ;;
    # What decides how every job runs or what every checkout holds.
    .github/* | .gitattributes | .gitignore) echo everything ;;
    # The wire types generate web/src/lib/api/, so a change there is a change to both sides.
    crates/ownrmm-proto/*) echo "rust web" ;;
    crates/* | .sqlx/* | Cargo.toml | Cargo.lock | rust-toolchain.toml | rustfmt.toml | clippy.toml) echo rust ;;
    # Scripts the Rust gate runs.
    scripts/check-workspace.sh | scripts/test-check-workspace.sh) echo "rust ops" ;;
    scripts/sqlx-prepare.sh | scripts/ci-install-sqlx-cli.sh) echo "rust ops" ;;
    web/* | site/*) echo web ;;
    scripts/* | deploy/* | installer/*) echo ops ;;
    # Prose at the repository root: README.md, BUILD.md, CONTRIBUTING.md.
    */*) echo unknown ;;
    *.md) echo prose ;;
    *) echo unknown ;;
  esac
}

rust=false
web=false
ops=false

select_all() {
  rust=true
  web=true
  ops=true
}

explain=false
note_path() {
  local path="$1" rule job
  [[ -n "$path" ]] || return 0
  rule="$(classify "$path")"
  if [[ "$explain" == true ]]; then
    printf '%s\t%s\n' "$rule" "$path"
  fi
  case "$rule" in
    prose) ;;
    everything)
      echo "ci-filter: every job, because $path changed" >&2
      select_all
      ;;
    unknown)
      echo "ci-filter: every job, because no rule names $path (add one to scripts/ci-filter.sh)" >&2
      select_all
      ;;
    *)
      for job in $rule; do
        case "$job" in
          rust) rust=true ;;
          web) web=true ;;
          ops) ops=true ;;
          *) fail "classify() named an unknown job '$job' for $path" ;;
        esac
      done
      ;;
  esac
}

mode=stdin
base=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --all) mode=all ;;
    --explain) explain=true ;;
    --base)
      [[ $# -ge 2 ]] || fail "--base needs a commit (an empty one selects every job)"
      mode=base
      base="$2"
      shift
      ;;
    *) fail "unknown argument '$1'" ;;
  esac
  shift
done

case "$mode" in
  all)
    echo "ci-filter: every job, as asked" >&2
    select_all
    ;;
  stdin)
    while IFS= read -r path || [[ -n "$path" ]]; do
      note_path "$path"
    done
    ;;
  base)
    if [[ -z "$base" ]]; then
      echo "ci-filter: every job, because there is no earlier passing run to compare with" >&2
      select_all
    elif [[ ! "$base" =~ ^[0-9a-f]{40}$ || "$base" =~ ^0+$ ]]; then
      echo "ci-filter: every job, because '$base' is not a commit id" >&2
      select_all
    elif ! git cat-file -e "$base^{commit}" 2> /dev/null; then
      echo "ci-filter: every job, because commit $base is not in this checkout" >&2
      select_all
    elif ! git merge-base --is-ancestor "$base" HEAD; then
      echo "ci-filter: every job, because commit $base is not an ancestor of HEAD" >&2
      select_all
    else
      echo "ci-filter: comparing $base with $(git rev-parse HEAD)" >&2
      # --no-renames lists both the old and the new path of a moved file.
      while IFS= read -r -d '' path; do
        note_path "$path"
      done < <(git diff --no-renames --name-only -z "$base" HEAD)
    fi
    ;;
esac

if [[ "$explain" == false ]]; then
  printf 'rust=%s\nweb=%s\nops=%s\n' "$rust" "$web" "$ops"
fi
