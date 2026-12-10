#!/usr/bin/env bash
# The Perl substitutions below are single-quoted on purpose: `$1` is Perl's.
# shellcheck disable=SC2016
set -euo pipefail

# Proves scripts/check-workflows.sh fails when it should. Each case copies the
# workflows and the three pin files to a scratch directory, breaks one rule
# there, and expects the check to fail with the message for that rule. A few
# cases break nothing and expect a pass, so a check that refuses everything is
# caught too. It runs offline in a second or two.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK="$ROOT/scripts/check-workflows.sh"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-check-workflows.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT

WORK=""
CI=""
cases=0
failures=0

new_case() {
  cases=$((cases + 1))
  WORK="$SCRATCH/case-$cases"
  mkdir -p "$WORK/.github" "$WORK/web"
  cp -R "$ROOT/.github/workflows" "$WORK/.github/workflows"
  cp "$ROOT/rust-toolchain.toml" "$WORK/"
  cp "$ROOT/web/.node-version" "$ROOT/web/package.json" "$WORK/web/"
  CI="$WORK/.github/workflows/ci.yml"
}

# Rewrites ci.yml through a Perl substitution over the whole file (so `^` and
# `$` need the /m flag, and without /g only the first match changes), and fails
# the case's setup if nothing changed: a case that breaks nothing proves nothing.
# Perl, because sed differs too much between macOS and Linux for these edits.
edit() {
  cp "$CI" "$CI.before"
  perl -0pi -e "$1" "$CI"
  if cmp -s "$CI" "$CI.before"; then
    echo "SETUP ERROR: the edit '$1' changed nothing in ci.yml" >&2
    exit 2
  fi
  rm "$CI.before"
}

run_check() {
  OWNRMM_WORKSPACE_ROOT="$WORK" "$CHECK" 2>&1
}

expect_pass() {
  local label="$1" output
  if output="$(run_check)"; then
    echo "ok    passes: $label"
  else
    failures=$((failures + 1))
    echo "FAIL  should pass: $label"
    printf '      %s\n' "${output//$'\n'/$'\n'      }"
  fi
}

expect_fail() {
  local label="$1" fragment="$2" output
  if output="$(run_check)"; then
    failures=$((failures + 1))
    echo "FAIL  should be refused: $label"
  elif ! grep -Fq -- "$fragment" <<< "$output"; then
    failures=$((failures + 1))
    echo "FAIL  refused for the wrong reason: $label (wanted '$fragment')"
    printf '      %s\n' "${output//$'\n'/$'\n'      }"
  else
    echo "ok    refused: $label"
  fi
}

command -v perl > /dev/null || {
  echo "ERROR: perl is required (it ships with macOS, Linux and Git for Windows)" >&2
  exit 1
}

rust_pin="$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$ROOT/rust-toolchain.toml")"
node_pin="$(tr -d '[:space:]' < "$ROOT/web/.node-version")"
pnpm_pin="$(sed -n 's/.*"packageManager": *"pnpm@\([^"+]*\).*/\1/p' "$ROOT/web/package.json")"

new_case
expect_pass "the workflows as they are"

# 1. Pinned actions.
new_case
edit 's|uses: actions/checkout\@[0-9a-f]{40} # (v[0-9.]+)|uses: actions/checkout\@$1|'
expect_fail "an action pinned to a tag" "every action is pinned"

new_case
edit 's|uses: actions/checkout\@[0-9a-f]{40} # v[0-9.]+|uses: actions/checkout\@main|'
expect_fail "an action pinned to a branch" "every action is pinned"

new_case
edit 's|(uses: actions/checkout\@[0-9a-f]{33})[0-9a-f]{7} # |$1 # |'
expect_fail "an action pinned to a shortened commit id" "every action is pinned"

new_case
edit 's|(uses: actions/checkout\@[0-9a-f]{40}) # v[0-9.]+|$1|'
expect_fail "a pinned action with no release named beside it" "every action is pinned"

new_case
edit 's|^(      - name: shellcheck)$|      - uses: docker://alpine:3\n$1|m'
expect_fail "a container image used as an action" "every action is pinned"

new_case
edit 's|^(      - name: shellcheck)$|      - uses: ./.github/actions/local\n$1|m'
expect_pass "an action that lives in this repository"

# 2. A read-only token.
new_case
edit 's/^  contents: read$/  contents: write/m'
expect_fail "a top-level write permission" "must be exactly 'contents: read'"

new_case
edit 's/^(  contents: read)$/$1\n  issues: read/m'
expect_fail "a second top-level permission" "must be exactly 'contents: read'"

new_case
edit 's/^permissions:\n  contents: read\n//m'
expect_fail "no top-level permissions at all" "must be exactly 'contents: read'"

new_case
edit 's/^permissions:\n  contents: read\n/permissions: read-all\n/m'
expect_fail "permissions written as one word" "must be exactly 'contents: read'"

new_case
edit 's/^      actions: read$/      actions: write/m'
expect_fail "a job granting itself a write permission" "no job has a write permission"

new_case
edit 's/^(    timeout-minutes: 10)$/$1\n    permissions: write-all/m'
expect_fail "a job granting itself every permission" "never as one word"

new_case
edit 's/^(    timeout-minutes: 10)$/$1\n    permissions:\n      contents: read\n      checks: read/m'
expect_pass "a job that names another read permission"

# 3. No secret.
new_case
edit 's/^(          EVENT_NAME: .*)$/$1\n          TOKEN: \${{ secrets.DEPLOY_TOKEN }}/m'
expect_fail "a secret passed to a step" "no workflow uses a secret"

new_case
edit 's/^(          EVENT_NAME: .*)$/$1\n          TOKEN: \${{ secrets["DEPLOY_TOKEN"] }}/m'
expect_fail "a secret read by index" "no workflow uses a secret"

new_case
edit 's/^(    timeout-minutes: 10)$/$1\n    secrets: inherit/m'
expect_fail "secrets handed on to a called workflow" "no workflow uses a secret"

new_case
edit 's/^  workflow_dispatch:$/  workflow_dispatch:\n  pull_request_target:/m'
expect_fail "a pull_request_target trigger" "a trigger that runs with this repository's token"

new_case
edit 's/^  workflow_dispatch:$/  workflow_dispatch:\n  workflow_run:\n    workflows: [CI]/m'
expect_fail "a workflow_run trigger" "a trigger that runs with this repository's token"

new_case
edit 's/^(# Rules this file keeps.*)$/$1\n# It will use secrets.SIGNING_KEY one day./m'
expect_pass "a secret named only in a comment"

# 4. No toolchain version.
new_case
edit "s|^(        run: ./scripts/check-workflows.sh)\$|\$1 # for Rust $rust_pin|m"
expect_fail "the Rust version repeated, even in a comment" "found Rust $rust_pin"

new_case
edit "s|^          node-version-file: web/.node-version\$|          node-version: $node_pin|m"
expect_fail "the Node version repeated" "found Node $node_pin"

new_case
edit "s|^(          package_json_file: web/package.json)\$|\$1\n          version: $pnpm_pin|m"
expect_fail "the pnpm version repeated" "found pnpm $pnpm_pin"

new_case
edit 's|^          node-version-file: web/.node-version$|          node-version: lts/*|m'
expect_fail "a Node version chosen in the workflow" "a toolchain is chosen by its pin file"

new_case
edit 's|^        run: cargo fmt --check$|        run: rustup default stable && cargo fmt --check|m'
expect_fail "a Rust toolchain chosen in the workflow" "a toolchain is chosen by its pin file"

new_case
edit 's|^        run: cargo fmt --check$|        run: cargo +nightly fmt --check|m'
expect_fail "a Rust toolchain chosen on a cargo command line" "a toolchain is chosen by its pin file"

new_case
echo "" > "$WORK/web/.node-version"
expect_fail "an empty Node pin file" "web/.node-version is empty"

# 5. Checkouts that keep no credential.
new_case
edit 's/^          persist-credentials: false\n//m'
expect_fail "a checkout that keeps its credential" "sets 'persist-credentials: false'"

new_case
edit 's/^          persist-credentials: false$/          persist-credentials: true/m'
expect_fail "a checkout told to keep its credential" "sets 'persist-credentials: false'"

new_case
rm "$WORK/.github/workflows/"*
expect_fail "no workflow at all" "no workflow under"

echo
if [[ "$failures" -gt 0 ]]; then
  echo "$failures of $cases cases FAILED."
  exit 1
fi
echo "All $cases cases passed."
