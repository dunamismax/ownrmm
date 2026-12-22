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
# It prints five lines, `rust=`, `server=`, `agent=`, `web=` and `ops=`, each
# `true` or `false`:
#
#   rust    the Rust gate on Linux and Windows
#   server  the real-server suite for server/CLI/DB or console changes
#   agent   agent/agent-core/shared-agent changes: starts the three Windows agent builds
#   web     the web gate for both the console and public site
#   ops     shellcheck, actionlint, and the checks of the workflows themselves
#
# It fails safe. A path no rule names, a base commit that is missing or is not
# an ancestor of HEAD, a comparison that git cannot make, and a change to the
# workflows all select every job. Only a path a rule calls prose selects none,
# so a push of prose alone runs this filter and nothing else.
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
    # Files outside crates/ that Rust code embeds (include_str! and its kin). A
    # test in the crate compares each with the code, so the Rust gate answers
    # for it wherever it sits. These rules come first: every later rule would
    # call the file prose or web. scripts/test-ci-filter.sh reads the Rust
    # sources and fails while an embedded file has no rule that names rust.
    docs/spec/multi-tenancy.md) echo "rust server" ;;                # crates/ownrmm-server/src/authz.rs
    docs/spec/remote-access-catalog.md) echo "rust server agent" ;;  # crates/ownrmm-policy/src/remote_access.rs
    web/src/lib/api/types.ts) echo "rust server web" ;;              # crates/ownrmm-proto/src/api.rs
    web/scripts/lib/security-headers.js) echo "rust server web" ;;   # crates/ownrmm-server/src/headers.rs
    # A document a web test reads: it compares the design document's tables with
    # the console's tokens, so the web gate answers for it. Before `docs/*`, which
    # would call it prose. Nothing scans for this: a test that opens another file
    # outside web/ needs its own rule here.
    docs/design.md) echo web ;;                                      # web/src/lib/design/tokens.spec.ts
    # The pin files that scripts/check-workflows.sh compares the workflows with,
    # in the ops job, beside the gate each belongs to. scripts/test-ci-filter.sh
    # runs that check in a tree of the files that start the ops job, and fails
    # while it reads any other.
    rust-toolchain.toml) echo "rust server agent ops" ;;
    web/.node-version | web/package.json) echo "server web ops" ;;
    # The working manuals, wherever they sit, and the documents no job reads.
    AGENTS.md | */AGENTS.md | LICENSE | docs/* | licenses/*) echo prose ;;
    # What decides how every job runs or what every checkout holds.
    .github/* | .gitattributes | .gitignore) echo everything ;;
    # Shared wire contract: reaches server, agent and console.
    crates/ownrmm-proto/*) echo "rust server agent web" ;;
    # Shared policy crate: used by both server and agent.
    crates/ownrmm-policy/*) echo "rust server agent" ;;
    # Agent-only crates: do not trigger `console-server`.
    crates/ownrmm-agent/* | crates/ownrmm-agent-core/*) echo "rust agent" ;;
    # Server/CLI/DB crates and sqlx metadata: do not trigger Windows `agent-windows`.
    crates/ownrmm-server/* | crates/ownrmm-cli/* | crates/ownrmm-db/* | .sqlx/*) echo "rust server" ;;
    # Any other crate directory and workspace-wide Rust configuration.
    # .cargo/config.toml decides how every crate is compiled and linked: the
    # Windows builds' static C runtime is there.
    crates/* | .cargo/* | Cargo.toml | Cargo.lock | rustfmt.toml | clippy.toml) echo "rust server agent" ;;
    # Scripts the CI jobs run. scripts/test-ci-filter.sh reads the workflows
    # and fails while a job runs a script that would not start it.
    scripts/ci-rust-toolchain.sh) echo "rust server agent ops" ;;
    scripts/check-workspace.sh | scripts/test-check-workspace.sh) echo "rust ops" ;;
    scripts/sqlx-prepare.sh | scripts/ci-install-sqlx-cli.sh | scripts/ci-postgres-version.sh) echo "rust server ops" ;;
    scripts/ci-agent-build.sh | scripts/pe-machine.sh | scripts/pe-imports.sh) echo "agent ops" ;;
    web/*) echo "server web" ;;
    site/*) echo web ;;
    scripts/* | deploy/* | installer/*) echo ops ;;
    # Prose at the repository root: README.md, BUILD.md, CONTRIBUTING.md.
    */*) echo unknown ;;
    *.md) echo prose ;;
    *) echo unknown ;;
  esac
}

rust=false
server=false
agent=false
web=false
ops=false

select_all() {
  rust=true
  server=true
  agent=true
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
          server) server=true ;;
          agent) agent=true ;;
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
      # The list goes to a file first, so that a diff that fails is seen. Read
      # straight from the command, a failure looks like the end of the list,
      # and a diff that listed nothing would start no job.
      changed="$(mktemp "${TMPDIR:-/tmp}/ownrmm-ci-filter-diff.XXXXXX")"
      trap 'rm -f "$changed"' EXIT
      # --no-renames lists both the old and the new path of a moved file.
      if git diff --no-renames --name-only -z "$base" HEAD > "$changed"; then
        while IFS= read -r -d '' path; do
          note_path "$path"
        done < "$changed"
      else
        echo "ci-filter: every job, because git could not compare $base with HEAD" >&2
        select_all
      fi
    fi
    ;;
esac

if [[ "$explain" == false ]]; then
  printf 'rust=%s\nserver=%s\nagent=%s\nweb=%s\nops=%s\n' "$rust" "$server" "$agent" "$web" "$ops"
fi
