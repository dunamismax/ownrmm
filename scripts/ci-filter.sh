#!/usr/bin/env bash
set -euo pipefail

# CI's path filter: decides which jobs a push needs from the files it changed.
# .github/workflows/ci.yml runs it first and starts the other jobs from its answer.
#
#   scripts/ci-filter.sh                 reads changed paths on standard input, one per line
#   scripts/ci-filter.sh --last-pass     compares the last commit CI passed with HEAD (what CI does)
#   scripts/ci-filter.sh --base COMMIT   compares COMMIT with HEAD
#   scripts/ci-filter.sh --all           every job
#   scripts/ci-filter.sh --explain       prints the rule each path on standard input matched
#
# It prints seven lines, `rust=`, `server=`, `agent=`, `web=`, `site=`, `ops=`
# and `installer=`, each `true` or `false`:
#
#   rust    the Rust gate on Linux and Windows, and the operator's tool for Windows
#   server  the real-server suite for server/CLI/DB or console changes
#   agent   agent/agent-core/proto/MSI/workspace-build changes: starts the three Windows agent builds, with the installer package
#   web     the console's gate and its browser tests, and the public site's gate
#   site    the public site's gate alone
#   ops     shellcheck, actionlint, and the checks of the workflows themselves
#   installer  the proof, on Windows, of where Windows Installer writes its input
#
# It fails safe. A path no rule names, a list of runs that names no passing run
# or cannot be trusted, a base commit that is missing or is not an ancestor of
# HEAD, a comparison that git cannot make, and a change to the workflows all
# select every job. Only a path a rule calls prose selects none,
# so a push of prose alone runs this filter and nothing else.
#
# A new directory, or a new file at the repository root, needs a rule in
# classify() below. scripts/test-ci-filter.sh fails while a tracked file has
# none, and proves each rule. --last-pass needs gh, with a token that can read
# the repository's Actions, and jq. OWNRMM_WORKSPACE_ROOT points this script at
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
    docs/spec/terminal.md) echo "rust server web" ;;                 # tests of ownrmm-db, ownrmm-server and the console
    docs/spec/remote-access-catalog.md) echo "rust server" ;;        # test-only include_str! in crates/ownrmm-policy/src/remote_access.rs
    licenses/web-packages.md) echo web ;;                            # web/scripts/third-party-notices.js
    licenses/rust-crates.md | licenses/texts/*) echo "rust agent" ;; # scripts/third-party-notices.rs
    docs/deploying.md) echo "rust site" ;;                           # crates/ownrmm-proto/src/manifest.rs and the site
    docs/signing.md | docs/self-hosting.md | docs/architecture.md | docs/security.md) echo site ;;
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
    # TM-75..78. Exercise the static site and deployment checks together.
    deploy/site/* | docs/spec/site-deploy.md) echo "site ops" ;;
    # TM-61..74. Kit builds, service units, startup, doctor and local proofs.
    deploy/docker/* | licenses/docker/* | scripts/test-docker-kit.sh) echo ops ;;
    # The working manuals, wherever they sit, and the documents no job reads.
    AGENTS.md | */AGENTS.md | LICENSE | docs/* | licenses/*) echo prose ;;
    # What decides how every job runs or what every checkout holds.
    .github/* | .gitattributes | .gitignore) echo everything ;;
    # Shared wire contract: reaches server, agent and console.
    crates/ownrmm-proto/*) echo "rust server agent web" ;;
    # Pure policy crate: compiled directly into ownrmm-agent.exe (via ownrmm-agent-core),
    # as well as server and console-server, so agent-windows runs when policy changes (SR-040).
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
    scripts/ci-agent-build.sh | scripts/agent-cannot-install.sh) echo "agent ops" ;;
    # The operator's tool is built whenever the Rust gate runs.
    scripts/ci-cli-build.sh) echo "rust ops" ;;
    scripts/pe-machine.sh | scripts/pe-imports.sh) echo "rust agent ops" ;;
    # Windows' builds of the agent and of the tool, and third-party license notices.
    scripts/agent-build.ps1 | scripts/third-party-notices.rs | scripts/third-party-notices.sh | scripts/test-third-party-notices.sh) echo "rust agent ops" ;;
    # A Rust test reads it as well.
    scripts/agent-trusts-no-dev-key.sh) echo "rust agent ops" ;;
    # Binary hygiene scanner (TM-1 / SR-001): run by agent-windows, cli-windows (rust), and ops.
    scripts/check-binary-hygiene.sh) echo "rust agent ops" ;;
    # Caddy template: web/scripts/lib/security-headers.spec.ts checks header parity (TM-26, SR-040).
    deploy/ownrmm-server.caddy.template) echo "web ops" ;;
    # Independent external health probe: tested in both the ops job and ownrmm-server's Rust integration suite.
    deploy/check-ownrmm-health.sh) echo "rust ops" ;;
    # Isolated staging load-test wrapper: tested in both the ops job and ownrmm-server's Rust calibration suite.
    deploy/load-test.sh) echo "rust ops" ;;
    # Isolated off-host restore drill: tested in the ops job (offline) and locally with PG 18.
    deploy/restore-drill.sh | deploy/restore-probe.sql | deploy/verify-isolated-recovery.sh | scripts/test-restore-drill.sh) echo ops ;;
    # Installs the browsers for each job that runs browser tests.
    scripts/ci-install-browsers.sh) echo "server web site ops" ;;
    web/*) echo "server web" ;;
    # The site is a project of its own. Nothing in web/ reads it, and its gate compares its pins with the console's.
    site/*) echo site ;;
    # Only Windows can run these. The proof has a job of its own, and the agent's builds run it again with the package.
    installer/windows/provisioning-proof/*) echo "agent installer" ;;
    # The agent's builds make the package and take it through its life.
    installer/windows/msi/*) echo agent ;;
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
site=false
ops=false
installer=false

select_all() {
  rust=true
  server=true
  agent=true
  web=true
  site=true
  ops=true
  installer=true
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
          site) site=true ;;
          ops) ops=true ;;
          installer) installer=true ;;
          *) fail "classify() named an unknown job '$job' for $path" ;;
        esac
      done
      ;;
  esac
}

# Prints the commit of the newest run of ci.yml on main that passed. Prints
# nothing, and says why on standard error, if the first PAGES pages of the list
# name none or if any answer cannot be trusted.
#
# It asks for the list of every run and chooses here. GitHub also filters that
# list by status or branch, but the list filtered by status has named a run
# older than the last to pass (Q-80 in docs/decisions.md). An older run is a
# safe answer, since its commit is further back and starts more jobs, so the
# search stops at the first page that names a passing run.
#
# An answer is trusted only if gh succeeded and printed one JSON object whose
# page holds as many runs as its own count says it should, each run complete.
# A page holds 50 runs, about 650 kB, and GitHub allows 100.
PER_PAGE=50
PAGES=4
last_passing_commit() {
  local page answer verdict
  for ((page = 1; page <= PAGES; page++)); do
    if ! answer="$(gh api "repos/{owner}/{repo}/actions/workflows/ci.yml/runs?per_page=$PER_PAGE&page=$page")"; then
      echo "ci-filter: GitHub did not give page $page of the list of runs" >&2
      return 0
    fi
    if ! verdict="$(jq -rs --argjson per_page "$PER_PAGE" --argjson page "$page" '
      def count: type == "number" and . >= 0 and . == floor;
      def text_or_null: type == "string" or type == "null";
      def complete:
        type == "object"
        and has("conclusion") and has("head_branch")
        and (.run_number | count)
        and (.status | type == "string")
        and (.conclusion | text_or_null)
        and (.head_branch | text_or_null)
        and (.head_sha | type == "string" and test("\\A[0-9a-f]{40}\\z"));
      if length != 1 then error("not one JSON document") else .[0] end
      | if type == "object" and (.total_count | count) and (.workflow_runs | type == "array")
        then . else error("not a list of runs") end
      | (.total_count - $per_page * ($page - 1)) as $left
      | if (.workflow_runs | length) == ([[$left, 0] | max, $per_page] | min)
        then . else error("not the number of runs GitHub counted") end
      | if all(.workflow_runs[]; complete) then . else error("a run is incomplete") end
      | [.workflow_runs[]
          | select(.status == "completed" and .conclusion == "success" and .head_branch == "main")]
      | if length > 0 then max_by(.run_number) | "\(.head_sha) \(.run_number)"
        elif $left <= $per_page then "end"
        else "more" end
    ' <<< "$answer")"; then
      echo "ci-filter: page $page of the list of runs cannot be trusted" >&2
      return 0
    fi
    case "$verdict" in
      more) ;;
      end)
        echo "ci-filter: no run in the list has passed" >&2
        return 0
        ;;
      *)
        echo "ci-filter: the last run that passed is number ${verdict#* }" >&2
        echo "${verdict% *}"
        return 0
        ;;
    esac
  done
  echo "ci-filter: none of the newest $((PER_PAGE * PAGES)) runs has passed" >&2
}

mode=stdin
base=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --all) mode=all ;;
    --explain) explain=true ;;
    --last-pass) mode=last-pass ;;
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

if [[ "$mode" == last-pass ]]; then
  base="$(last_passing_commit)"
  mode=base
fi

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
      echo "ci-filter: every job, because it was given no passing run to compare with" >&2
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
  printf 'rust=%s\nserver=%s\nagent=%s\nweb=%s\nsite=%s\nops=%s\ninstaller=%s\n' "$rust" "$server" "$agent" "$web" "$site" "$ops" "$installer"
fi
