#!/usr/bin/env bash
set -euo pipefail

# Proves scripts/ci-filter.sh selects the jobs it should. It checks each rule
# on its own paths, that every file tracked in this repository has a rule, and,
# in scratch repositories, that --base falls back to every job whenever the
# comparison cannot be trusted. It runs offline in a few seconds, and CI runs
# it before it trusts the filter's answer.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FILTER="$ROOT/scripts/ci-filter.sh"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-ci-filter.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT

cases=0
failures=0

# Turns three true/false words (rust, web, ops) into the filter's output on one line.
as_output() {
  local r w o
  read -r r w o <<< "$1"
  printf 'rust=%s web=%s ops=%s ' "$r" "$w" "$o"
}

# Expects the filter's answer for the given paths (the remaining arguments,
# one path each) to be `rust web ops`, written as three true/false words.
expect_jobs() {
  local label="$1" want="$2" got
  shift 2
  cases=$((cases + 1))
  got="$(printf '%s\n' "$@" | "$FILTER" 2> /dev/null | tr '\n' ' ')"
  want="$(as_output "$want")"
  if [[ "$got" == "$want" ]]; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label"
    echo "      wanted: $want"
    echo "      got:    $got"
  fi
}

nothing="false false false"
everything="true true true"

# Prose: no job.
expect_jobs "prose at the root" "$nothing" README.md BUILD.md AGENTS.md CONTRIBUTING.md LICENSE
expect_jobs "docs, specs and the license ledger" "$nothing" docs/build-history.md docs/spec/protocol.md licenses/rust-crates.md
expect_jobs "a scoped manual inside a crate" "$nothing" crates/ownrmm-agent/AGENTS.md web/AGENTS.md
expect_jobs "no path at all" "$nothing" ""

# One area each.
expect_jobs "a crate source file" "true false false" crates/ownrmm-server/src/main.rs
expect_jobs "a crate manifest" "true false false" crates/ownrmm-db/Cargo.toml
expect_jobs "a migration" "true false false" crates/ownrmm-db/migrations/0001_tenants.sql
expect_jobs "the root manifest" "true false false" Cargo.toml
expect_jobs "the lockfile" "true false false" Cargo.lock
expect_jobs "the toolchain pin" "true false false" rust-toolchain.toml
expect_jobs "the formatter settings" "true false false" rustfmt.toml
expect_jobs "the root clippy settings" "true false false" clippy.toml
expect_jobs "a pure crate's clippy settings" "true false false" crates/ownrmm-policy/clippy.toml
expect_jobs "sqlx's offline metadata" "true false false" .sqlx/query-abc.json
expect_jobs "a console source file" "false true false" web/src/routes/+page.svelte
expect_jobs "the console's Node pin" "false true false" web/.node-version
expect_jobs "the console's lockfile" "false true false" web/pnpm-lock.yaml
expect_jobs "the public site" "false true false" site/src/routes/+page.svelte
expect_jobs "a repository script" "false false true" scripts/ci-filter.sh
expect_jobs "a deploy script" "false false true" deploy/update.sh
expect_jobs "an installer file" "false false true" installer/windows/install.ps1

# More than one area.
expect_jobs "the wire types reach both sides" "true true false" crates/ownrmm-proto/src/lib.rs
expect_jobs "the workspace check is run by the Rust gate" "true false true" scripts/check-workspace.sh
expect_jobs "the workspace check's own test" "true false true" scripts/test-check-workspace.sh
expect_jobs "the sqlx metadata check is run by the Rust gate" "true false true" scripts/sqlx-prepare.sh
expect_jobs "the installer of the tool it needs" "true false true" scripts/ci-install-sqlx-cli.sh
expect_jobs "sqlx's offline metadata" "true false false" .sqlx/query-0000.json
expect_jobs "a migration" "true false false" crates/ownrmm-db/migrations/0001_platform.sql
expect_jobs "the provisioning templates" "true false false" crates/ownrmm-db/provision/cluster.sql
expect_jobs "areas add up across paths" "true true false" crates/ownrmm-cli/src/main.rs web/src/app.css README.md
expect_jobs "prose beside code does not hide the code" "false false true" BUILD.md scripts/ci-filter.sh docs/schema.md

# Everything.
expect_jobs "a workflow" "$everything" .github/workflows/ci.yml
expect_jobs "line-ending rules" "$everything" .gitattributes
expect_jobs "ignore rules" "$everything" .gitignore
expect_jobs "a new root file nobody classified" "$everything" Makefile
expect_jobs "a new directory nobody classified" "$everything" tools/thing.py
expect_jobs "prose in a directory nobody classified" "$everything" tools/README.md
expect_jobs "an unknown path beside prose" "$everything" README.md mystery/file

cases=$((cases + 1))
if [[ "$("$FILTER" --all 2> /dev/null | tr '\n' ' ')" == "rust=true web=true ops=true " ]]; then
  echo "ok    --all selects every job"
else
  failures=$((failures + 1))
  echo "FAIL  --all selects every job"
fi

cases=$((cases + 1))
if "$FILTER" --no-such-option < /dev/null > /dev/null 2>&1; then
  failures=$((failures + 1))
  echo "FAIL  an unknown argument is refused"
else
  echo "ok    an unknown argument is refused"
fi

# Every tracked file has a rule of its own, so nothing leans on the fallback.
cases=$((cases + 1))
unruled="$(git -C "$ROOT" ls-files | "$FILTER" --explain 2> /dev/null | awk -F '\t' '$1 == "unknown" { print $2 }')"
if [[ -z "$unruled" ]]; then
  echo "ok    every tracked file has a rule"
else
  failures=$((failures + 1))
  echo "FAIL  every tracked file has a rule; these have none:"
  printf '      %s\n' "${unruled//$'\n'/$'\n'      }"
fi

# --base, in a scratch repository. No git configuration is read or written
# beyond the scratch repository itself.
REPO="$SCRATCH/repo"
git_in() {
  local dir="$1"
  shift
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git -C "$dir" \
    -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false "$@"
}
commit_file() {
  local dir="$1" path="$2"
  mkdir -p "$dir/$(dirname "$path")"
  echo "$RANDOM" >> "$dir/$path"
  git_in "$dir" add -- "$path"
  git_in "$dir" commit --quiet -m "change $path"
  git_in "$dir" rev-parse HEAD
}

mkdir -p "$REPO"
git_in "$REPO" init --quiet --initial-branch=main
first="$(commit_file "$REPO" README.md)"

expect_base() {
  local label="$1" base="$2" want="$3" got
  cases=$((cases + 1))
  got="$(OWNRMM_WORKSPACE_ROOT="$REPO" "$FILTER" --base "$base" 2> /dev/null | tr '\n' ' ')"
  want="$(as_output "$want")"
  if [[ "$got" == "$want" ]]; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label"
    echo "      wanted: $want"
    echo "      got:    $got"
  fi
}

expect_base "--base at HEAD: nothing changed" "$first" "$nothing"
second="$(commit_file "$REPO" docs/notes.md)"
expect_base "--base: a prose commit" "$first" "$nothing"
third="$(commit_file "$REPO" web/src/app.css)"
expect_base "--base: a web commit" "$second" "false true false"
expect_base "--base: several commits are read together" "$first" "false true false"
commit_file "$REPO" BUILD.md > /dev/null
expect_base "--base: a failing push is not forgotten by the prose push after it" "$second" "false true false"
expect_base "--base: prose since the last passing run" "$third" "$nothing"

git_in "$REPO" mv web/src/app.css docs/app.css
git_in "$REPO" commit --quiet -m "move a file out of web"
moved="$(git_in "$REPO" rev-parse HEAD)"
expect_base "--base: a file moved out of an area still counts for it" "$(git_in "$REPO" rev-parse "$moved~1")" "false true false"
added="$(commit_file "$REPO" crates/ownrmm-db/src/lib.rs)"
git_in "$REPO" rm --quiet crates/ownrmm-db/src/lib.rs
git_in "$REPO" commit --quiet -m "delete a source file"
expect_base "--base: a deleted source file counts" "$added" "true false false"

expect_base "--base: no earlier run" "" "$everything"
expect_base "--base: the all-zero id of a new branch" "0000000000000000000000000000000000000000" "$everything"
expect_base "--base: a branch name, not a commit id" "main" "$everything"
expect_base "--base: a revision expression, not a commit id" "HEAD~1" "$everything"
expect_base "--base: a commit this checkout does not have" "1234567890abcdef1234567890abcdef12345678" "$everything"

# A commit that is in the repository but not in HEAD's history, as after a force-push.
git_in "$REPO" checkout --quiet -b side "$first"
stray="$(commit_file "$REPO" docs/stray.md)"
git_in "$REPO" checkout --quiet main
expect_base "--base: a commit that is not an ancestor of HEAD" "$stray" "$everything"

echo
if [[ "$failures" -gt 0 ]]; then
  echo "$failures of $cases cases FAILED."
  exit 1
fi
echo "All $cases cases passed."
