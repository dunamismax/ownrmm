#!/usr/bin/env bash
set -euo pipefail

# Proves scripts/ci-filter.sh selects the jobs it should. It checks each rule
# on its own paths, that every file tracked in this repository has a rule,
# that every file the Rust sources embed starts the Rust jobs, that every
# script a job runs starts that job, that the workflow check reads only files
# that start its job, and, in scratch repositories, that --base falls back to
# every job whenever the comparison cannot be trusted or cannot be made, and
# that the workflow finds the last run that passed and starts every job when it
# cannot. It reads the working tree as it is, so another session's unfinished
# edits do not change what it proves. It runs offline in a few seconds, needs
# bash, git, jq and perl, and CI runs it before it trusts the filter's answer.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FILTER="$ROOT/scripts/ci-filter.sh"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-ci-filter.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT

cases=0
failures=0

# Turns true/false words (rust, server, agent, web, ops, installer, site) into the filter's output on one line. Few
# paths start the installer job or name the site, so a list of five words means that neither is selected.
as_output() {
  local r s a w o i p
  read -r r s a w o i p <<< "$1"
  printf 'rust=%s server=%s agent=%s web=%s site=%s ops=%s installer=%s ' "$r" "$s" "$a" "$w" "${p:-false}" "$o" "${i:-false}"
}

# Expects the filter's answer for the given paths (the remaining arguments,
# one path each) to be `rust server agent web ops installer site`, written as true/false words.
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

nothing="false false false false false"
everything="true true true true true true true"
site_only="false false false false false false true"

# Prose: no job.
expect_jobs "prose at the root" "$nothing" README.md BUILD.md AGENTS.md CONTRIBUTING.md LICENSE
expect_jobs "docs, specs, decisions, roadmap and prose license notes" "$nothing" docs/build-history.md docs/decisions.md docs/road-to-2.0.md docs/spec/protocol.md licenses/brand.md licenses/agent-dependencies.md
expect_jobs "scoped manuals inside crates and web" "$nothing" crates/ownrmm-db/AGENTS.md crates/ownrmm-server/AGENTS.md crates/ownrmm-agent/AGENTS.md web/AGENTS.md
expect_jobs "no path at all" "$nothing" ""

# Server/CLI/DB only: rust + server, never agent-windows.
expect_jobs "a server source file does not start agent-windows" "true true false false false" crates/ownrmm-server/src/main.rs
expect_jobs "a cli source file does not start agent-windows" "true true false false false" crates/ownrmm-cli/src/main.rs
expect_jobs "a db crate manifest does not start agent-windows" "true true false false false" crates/ownrmm-db/Cargo.toml
expect_jobs "a migration does not start agent-windows" "true true false false false" crates/ownrmm-db/migrations/0001_tenants.sql
expect_jobs "sqlx offline metadata does not start agent-windows" "true true false false false" .sqlx/query-abc.json
expect_jobs "the provisioning templates do not start agent-windows" "true true false false false" crates/ownrmm-db/provision/cluster.sql
# Pure policy crate: linked directly into ownrmm-agent.exe, so it starts agent-windows too (SR-040).
expect_jobs "the pure policy crate runs Rust gates, server tests, and agent-windows" "true true true false false" crates/ownrmm-policy/src/lib.rs
expect_jobs "policy backup and export modules start agent-windows" "true true true false false" crates/ownrmm-policy/src/backup.rs crates/ownrmm-policy/src/export_csv.rs
expect_jobs "the policy crate manifest starts agent-windows" "true true true false false" crates/ownrmm-policy/Cargo.toml
expect_jobs "a pure policy crate's clippy settings start agent-windows" "true true true false false" crates/ownrmm-policy/clippy.toml

# Agent-only: rust + agent, never console-server.
expect_jobs "an agent source file does not start console-server" "true false true false false" crates/ownrmm-agent/src/main.rs
expect_jobs "an agent-core source file does not start console-server" "true false true false false" crates/ownrmm-agent-core/src/lib.rs
expect_jobs "an agent manifest does not start console-server" "true false true false false" crates/ownrmm-agent/Cargo.toml

# Workspace-wide Rust configuration: rust + server + agent.
expect_jobs "the root manifest" "true true true false false" Cargo.toml
expect_jobs "the lockfile" "true true true false false" Cargo.lock
expect_jobs "the toolchain pin, which the workflow check reads too" "true true true false true" rust-toolchain.toml
expect_jobs "the formatter settings" "true true true false false" rustfmt.toml
expect_jobs "the root clippy settings" "true true true false false" clippy.toml
expect_jobs "cargo's settings, where the Windows builds' static C runtime is" "true true true false false" .cargo/config.toml

# Web and ops areas.
expect_jobs "a console source file" "false true false true false" web/src/routes/+page.svelte
expect_jobs "the console's Node pin, which the workflow check reads too" "false true false true true" web/.node-version
expect_jobs "the console's manifest, where the workflow check reads the pnpm pin" "false true false true true" web/package.json
expect_jobs "the site's pins, which only the site's gate reads" "$site_only" site/.node-version site/package.json
expect_jobs "the console's lockfile" "false true false true false" web/pnpm-lock.yaml
expect_jobs "the public site does not start the console's jobs" "$site_only" site/src/routes/+page.svelte
expect_jobs "a public site edit beside a console edit still starts server tests" "false true false true false false true" site/package.json web/src/app.css
expect_jobs "a repository script" "false false false false true" scripts/ci-filter.sh
expect_jobs "the local Windows agent check and lab helper scripts" "false false false false true" scripts/check-windows-agent.sh scripts/lab-windows.sh
for path in deploy/site/{common.sh,prepare.sh,publish.py,release.py,test-release.py,ownrmm.com.caddy,try-fragment.sh} docs/spec/site-deploy.md; do
  expect_jobs "site deployment starts site and ops for $path" "false false false false true false true" "$path"
done
expect_jobs "a deploy script" "false false false false true" deploy/update.sh
for path in deploy/docker/{compose.yaml,Dockerfile,Dockerfile.dockerignore,Caddyfile,provision.sh,roles.sql,restore-prepare.sql,restore-grants.sql,test-restore.sh,caddy/go.sum,test-edge.mjs,app.sh,doctor.sh,doctor.py,test-signin.mjs,test.override.yaml,start.sh,test-start.sh,test-browser.mjs,native-build.sh,native-init.sh,native-start.sh,native-caddy.service,test-native.sh,proxy-notices.sh,test-marks.sh} \
            licenses/docker/{caddy,caddy-ratelimit,postgresql}.txt scripts/test-docker-kit.sh; do
  expect_jobs "the Compose kit starts ops for $path" "false false false false true" "$path"
done
expect_jobs "an installer file" "false false false false true" installer/windows/README.md
expect_jobs "the installer proof, which its own job and the agent builds run" "false false true false false true" installer/windows/provisioning-proof/prove.ps1
expect_jobs "the installer package, which the agent builds make" "false false true false false" installer/windows/msi/build.ps1
expect_jobs "the installer lifecycle suite, which the agent builds run" "false false true false false" installer/windows/msi/lifecycle.ps1
expect_jobs "the old scripts, which only the package's tests use" "false false true false false" installer/windows/msi/old-scripts/install.ps1

# More than one area.
expect_jobs "the wire types reach rust, server, agent and web" "true true true true false" crates/ownrmm-proto/src/lib.rs
expect_jobs "an API wire contract file starts agent-windows too" "true true true true false" crates/ownrmm-proto/src/api.rs
expect_jobs "the agent build script starts rust, agent and ops" "true false true false true" scripts/agent-build.ps1
expect_jobs "the third-party notices collector and its test start rust, agent and ops" "true false true false true" scripts/third-party-notices.rs scripts/third-party-notices.sh scripts/test-third-party-notices.sh
expect_jobs "the update-installer absence check starts agent and ops" "false false true false true" scripts/agent-cannot-install.sh
expect_jobs "the workspace check is run by the Rust gate" "true false false false true" scripts/check-workspace.sh
expect_jobs "the workspace check's own test" "true false false false true" scripts/test-check-workspace.sh
expect_jobs "the sqlx metadata check is run by the Rust gate and console-server" "true true false false true" scripts/sqlx-prepare.sh
expect_jobs "the installer of sqlx-cli is run by the Rust gate and console-server" "true true false false true" scripts/ci-install-sqlx-cli.sh
expect_jobs "the toolchain installer every Rust, server and agent job runs" "true true true false true" scripts/ci-rust-toolchain.sh
expect_jobs "the PE header reader, which the agent builds and the build of the operator's tool run" "true false true false true" scripts/pe-machine.sh
expect_jobs "the PE header reader's test, which only the ops job runs" "false false false false true" scripts/test-pe-machine.sh
expect_jobs "the script the agent builds run" "false false true false true" scripts/ci-agent-build.sh
expect_jobs "the script that builds the operator's tool" "true false false false true" scripts/ci-cli-build.sh
expect_jobs "the check for the development release key" "true false true false true" scripts/agent-trusts-no-dev-key.sh
expect_jobs "the release binary hygiene scanner starts rust, agent, and ops" "true false true false true" scripts/check-binary-hygiene.sh
expect_jobs "the Caddy template starts web (header parity spec) and ops" "false false false true true" deploy/ownrmm-server.caddy.template
expect_jobs "the PE import reader, which those builds run" "true false true false true" scripts/pe-imports.sh
expect_jobs "the PE import reader's test, which only the ops job runs" "false false false false true" scripts/test-pe-imports.sh
expect_jobs "the check of the test database's version, which each job with the service runs" "true true false false true" scripts/ci-postgres-version.sh
expect_jobs "the installer of the browsers, which every job with browser tests runs" "false true false true true false true" scripts/ci-install-browsers.sh
expect_jobs "that installer's test, which only the ops job runs" "false false false false true" scripts/test-ci-install-browsers.sh
expect_jobs "that check's own test, which only the ops job runs" "false false false false true" scripts/test-ci-postgres-version.sh
expect_jobs "the independent external health probe starts rust and ops" "true false false false true" deploy/check-ownrmm-health.sh
expect_jobs "the staging load-test wrapper starts rust and ops" "true false false false true" deploy/load-test.sh
for path in deploy/{restore-drill.sh,verify-isolated-recovery.sh,restore-probe.sql} scripts/test-restore-drill.sh; do
  expect_jobs "isolated recovery starts ops for $path" "false false false false true" "$path"
done
expect_jobs "the external health probe offline test starts ops" "false false false false true" scripts/test-check-ownrmm-health.sh
# Files outside crates/ that Rust code embeds: a test in the crate compares
# each with the code, so the Rust gate answers for them too.
expect_jobs "the tenancy spec, whose permission table authz.rs embeds" "true true false false false" docs/spec/multi-tenancy.md
expect_jobs "the terminal spec, whose tables two crates and the console compare with their code" "true true false true false" docs/spec/terminal.md
expect_jobs "the remote-access catalog spec, embedded only in ownrmm-policy tests, does not start agent-windows" "true true false false false" docs/spec/remote-access-catalog.md
expect_jobs "the deploying guide feeds both ownrmm-proto tests and the public site" "true false false false false false true" docs/deploying.md
for guide in signing self-hosting architecture security; do
  expect_jobs "the public site renders docs/$guide.md" "$site_only" "docs/$guide.md"
done
expect_jobs "the generated API types, which api.rs embeds in tests only, do not start agent-windows" "true true false true false" web/src/lib/api/types.ts
expect_jobs "the console's header list, which headers.rs embeds" "true true false true false" web/scripts/lib/security-headers.js
expect_jobs "a spec no Rust code embeds is still prose" "$nothing" docs/spec/protocol.md
expect_jobs "the ledger that the build of the console compares with its bundle" "false false false true false" licenses/web-packages.md
expect_jobs "the Rust crate ledger and runtime notice texts start rust and agent" "true false true false false" licenses/rust-crates.md licenses/texts/windows-crt.txt
# A document a web test reads: web/src/lib/design/tokens.spec.ts compares the
# design document's tables with the console's tokens, so the web gate answers
# for it. The scan of the Rust sources does not see a file a web test opens.
expect_jobs "the design document, whose tables a web test compares with the tokens" "false false false true false" docs/design.md
expect_jobs "areas add up across paths" "true true false true false" crates/ownrmm-cli/src/main.rs web/src/app.css README.md
expect_jobs "server plus agent paths add up to both without web" "true true true false false" crates/ownrmm-server/src/main.rs crates/ownrmm-agent/src/main.rs
expect_jobs "prose beside code does not hide the code" "false false false false true" BUILD.md scripts/ci-filter.sh docs/schema.md

# Everything.
expect_jobs "a workflow" "$everything" .github/workflows/ci.yml
expect_jobs "line-ending rules" "$everything" .gitattributes
expect_jobs "ignore rules" "$everything" .gitignore
expect_jobs "a new root file nobody classified" "$everything" Makefile
expect_jobs "a new directory nobody classified" "$everything" tools/thing.py
expect_jobs "prose in a directory nobody classified" "$everything" tools/README.md
expect_jobs "an unknown path beside prose" "$everything" README.md mystery/file

cases=$((cases + 1))
if [[ "$("$FILTER" --all 2> /dev/null | tr '\n' ' ')" == "$(as_output "$everything")" ]]; then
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
expect_base "--base: a web commit" "$second" "false true false true false"
expect_base "--base: several commits are read together" "$first" "false true false true false"
commit_file "$REPO" BUILD.md > /dev/null
expect_base "--base: a failing push is not forgotten by the prose push after it" "$second" "false true false true false"
expect_base "--base: prose since the last passing run" "$third" "$nothing"

# The base comes from GitHub's list of runs, and an answer from GitHub can be
# out of date. The list it filters by status was one run behind once: on
# 2026-12-13 the push of 5e63bdd was compared with 96b1677, though the run for
# 2c0692c, between them, had passed four minutes earlier. An answer that is
# behind is an older commit of the same history, so the comparison reads more
# commits and can only start more jobs.
# Here: a DB commit passes, a web commit follows, and the list still names
# the commit before both.
STALE="$SCRATCH/stale"
mkdir -p "$STALE"
git_in "$STALE" init --quiet --initial-branch=main
stale_listed="$(commit_file "$STALE" README.md)"
stale_passed="$(commit_file "$STALE" crates/ownrmm-db/src/lib.rs)"
commit_file "$STALE" web/src/app.css > /dev/null
REPO="$STALE" expect_base "--base: the run that really passed last" "$stale_passed" "false true false true false"
REPO="$STALE" expect_base "--base: a list of runs that is one run behind starts more jobs, never fewer" "$stale_listed" "true true false true false"

git_in "$REPO" mv web/src/app.css docs/app.css
git_in "$REPO" commit --quiet -m "move a file out of web"
moved="$(git_in "$REPO" rev-parse HEAD)"
expect_base "--base: a file moved out of an area still counts for it" "$(git_in "$REPO" rev-parse "$moved~1")" "false true false true false"
added="$(commit_file "$REPO" crates/ownrmm-db/src/lib.rs)"
git_in "$REPO" rm --quiet crates/ownrmm-db/src/lib.rs
git_in "$REPO" commit --quiet -m "delete a source file"
expect_base "--base: a deleted source file counts" "$added" "true true false false false"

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

# The comparison itself fails. The filter must then start every job, or fail:
# an answer that names a job it will not start would let a change through
# unchecked. Both commits are present and in order, so only the diff can fail.
expect_distrust() {
  local label="$1" repo="$2" base="$3" path_prefix="$4" got status=0
  cases=$((cases + 1))
  got="$(PATH="$path_prefix$PATH" OWNRMM_WORKSPACE_ROOT="$repo" "$FILTER" --base "$base" 2> "$SCRATCH/distrust.err" | tr '\n' ' ')" || status=$?
  # Every job for another reason (a base it refused before the diff) would
  # mean the fixture is wrong, and would prove nothing about a failed diff.
  if [[ "$status" -ne 0 ]] || { [[ "$got" == "$(as_output "$everything")" ]] && grep -q 'could not compare' "$SCRATCH/distrust.err"; }; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label"
    echo "      wanted: every job because the comparison failed, or a failure"
    echo "      got:    $got(exit status $status)"
    sed 's/^/      said:   /' "$SCRATCH/distrust.err"
  fi
}

# A tree object is missing, as in a damaged or partial checkout. The only
# change since the base is prose, so a filter that read the failed diff as
# "nothing changed", or as what it listed before failing, would start no job.
BROKEN="$SCRATCH/broken"
cp -R "$REPO" "$BROKEN"
broken_base="$(git_in "$BROKEN" rev-parse HEAD)"
commit_file "$BROKEN" docs/later.md > /dev/null
tree="$(git_in "$BROKEN" rev-parse "$broken_base^{tree}")"
rm -f "$BROKEN/.git/objects/${tree:0:2}/${tree:2}"
cases=$((cases + 1))
if git_in "$BROKEN" diff --name-only "$broken_base" HEAD > /dev/null 2>&1; then
  failures=$((failures + 1))
  echo "FAIL  the fixture's diff fails (it did not: the next case proves nothing)"
else
  echo "ok    the fixture's diff fails"
fi
expect_distrust "--base: a diff that fails for a missing tree" "$BROKEN" "$broken_base" ""

# A git whose diff lists one prose path and then fails.
SHIM="$SCRATCH/shim"
mkdir -p "$SHIM"
cat > "$SHIM/git" << 'SHIM'
#!/usr/bin/env bash
for word in "$@"; do
  if [[ "$word" == diff ]]; then
    printf 'docs/half.md\0'
    echo "fatal: the diff failed on purpose" >&2
    exit 128
  fi
done
exec "$OWNRMM_TEST_REAL_GIT" "$@"
SHIM
chmod +x "$SHIM/git"
shim_base="$(git_in "$REPO" rev-parse HEAD~1)"
OWNRMM_TEST_REAL_GIT="$(command -v git)" \
  expect_distrust "--base: a diff that lists a path and then fails" "$REPO" "$shim_base" "$SHIM:"

# The last run that passed. The workflow's own step is run here, read from
# ci.yml, against a stand-in for gh, so these cases cover the request, the
# choice of a run and the comparison together. In this repository a DB commit
# passed and a web commit follows it: compared with the run that passed last,
# the web commit starts `server web`; compared with an older one, it also
# starts `rust`; and when the answer cannot be trusted, it starts every job.
LAST="$SCRATCH/last"
mkdir -p "$LAST"
git_in "$LAST" init --quiet --initial-branch=main
older="$(commit_file "$LAST" README.md)"
passed="$(commit_file "$LAST" crates/ownrmm-db/src/lib.rs)"
pushed="$(commit_file "$LAST" web/src/app.css)"
git_in "$LAST" checkout --quiet -b side "$older"
aside="$(commit_file "$LAST" docs/aside.md)"
git_in "$LAST" checkout --quiet main
since_passed="false true false true false"
since_older="true true false true false"

STEP="$SCRATCH/decide.sh"
perl -ne '
  if (/^        id: decide\s*$/) { $step = 1; next }
  if ($step && /^        run: \|\s*$/) { $body = 1; next }
  next unless $body;
  last if /^ {0,9}\S/;
  s/^ {10}//;
  print;
' "$ROOT/.github/workflows/ci.yml" > "$STEP"

# The stand-in answers the one request the filter should make, a page of every
# run of ci.yml, with the file of that page. Asked for a list that GitHub
# filters, it names a run that is out of date, as GitHub did on 2026-12-13
# (Q-80). It fails on anything else, and with the status in N.status after
# printing page N, if that file exists.
PAGES="$SCRATCH/pages"
GH="$SCRATCH/gh"
mkdir -p "$PAGES" "$GH"
cat > "$GH/gh" << 'SHIM'
#!/usr/bin/env bash
request="$*"
echo "$request" >> "$OWNRMM_TEST_PAGES/requests"
case "$request" in
  *status* | *branch*)
    echo "$OWNRMM_TEST_STALE"
    exit 0
    ;;
  'api repos/{owner}/{repo}/actions/workflows/ci.yml/runs?per_page=50&page='[0-9]) page="${request##*=}" ;;
  *)
    echo "the stand-in for gh does not know: $request" >&2
    exit 1
    ;;
esac
cat "$OWNRMM_TEST_PAGES/$page.json" || exit 1
if [[ -f "$OWNRMM_TEST_PAGES/$page.status" ]]; then
  exit "$(cat "$OWNRMM_TEST_PAGES/$page.status")"
fi
SHIM
chmod +x "$GH/gh"

# Prints one page of the list from lines of `number status conclusion commit
# branch`, newest first, with the count of all runs that GitHub gives beside it.
runs_page() {
  jq -Rn --argjson total "$1" '
    [inputs | split(" ") | {
      run_number: (.[0] | tonumber), status: .[1],
      conclusion: (if .[2] == "null" then null else .[2] end),
      head_sha: .[3], head_branch: .[4]
    }] | {total_count: $total, workflow_runs: .}'
}

# Lines for runs numbered from $1 down to $2 that all failed.
failed_runs() {
  local number
  for ((number = $1; number >= $2; number--)); do
    echo "$number completed failure $pushed main"
  done
}

new_list() {
  rm -rf "$PAGES"
  mkdir -p "$PAGES"
}

# Expects the workflow's step to give the answer $2, from $3 requests to gh,
# and to say $4 in its log. Every job is the answer to many faults, so the log
# is what shows that a case met the fault it is about. $5 is the event.
expect_last() {
  local label="$1" want="$2" requests="$3" reason="$4" event="${5:-push}" got asked status=0
  cases=$((cases + 1))
  : > "$PAGES/requests"
  : > "$PAGES/output"
  (cd "$ROOT" && PATH="$GH:$PATH" OWNRMM_WORKSPACE_ROOT="$LAST" OWNRMM_TEST_PAGES="$PAGES" \
    OWNRMM_TEST_STALE="$older" EVENT_NAME="$event" GITHUB_OUTPUT="$PAGES/output" \
    bash --noprofile --norc -eo pipefail "$STEP") > /dev/null 2> "$PAGES/said" || status=$?
  got="$(tr '\n' ' ' < "$PAGES/output")"
  asked="$(grep -c . "$PAGES/requests" || true)"
  want="$(as_output "$want")"
  if [[ "$status" -eq 0 && "$got" == "$want" && "$asked" -eq "$requests" ]] && grep -qF -- "$reason" "$PAGES/said"; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label"
    echo "      wanted: $want(exit status 0, $requests requests, saying '$reason')"
    echo "      got:    $got(exit status $status, $asked requests)"
    sed 's/^/      said:   /' "$PAGES/said"
  fi
}

new_list
runs_page 3 > "$PAGES/1.json" << RUNS
3 in_progress null $pushed main
2 completed success $passed main
1 completed success $older main
RUNS
expect_last "last pass: the newest passing run, though GitHub's filtered list is out of date" "$since_passed" 1 "number 2"
expect_last "last pass: a run started by hand asks for no list and starts every job" "$everything" 0 "as asked" workflow_dispatch

new_list
runs_page 3 > "$PAGES/1.json" << RUNS
3 in_progress null $pushed main
2 completed failure $passed main
1 completed success $older main
RUNS
expect_last "last pass: the newest finished run failed, so the pass before it counts" "$since_older" 1 "number 1"

for conclusion in cancelled skipped neutral timed_out action_required stale startup_failure null; do
  new_list
  runs_page 2 > "$PAGES/1.json" << RUNS
2 completed $conclusion $passed main
1 completed success $older main
RUNS
  expect_last "last pass: a run that ended '$conclusion' did not pass" "$since_older" 1 "number 1"
done

new_list
runs_page 3 > "$PAGES/1.json" << RUNS
3 in_progress success $passed main
2 completed success $passed side
1 completed success $older main
RUNS
expect_last "last pass: neither a run that has not finished nor one of another branch counts" "$since_older" 1 "number 1"

new_list
runs_page 3 > "$PAGES/1.json" << RUNS
1 completed success $older main
3 completed failure $pushed main
2 completed success $passed main
RUNS
expect_last "last pass: the newest is the highest number, whatever the order" "$since_passed" 1 "number 2"

new_list
runs_page 0 < /dev/null > "$PAGES/1.json"
expect_last "last pass: an empty list" "$everything" 1 "no run in the list has passed"

new_list
failed_runs 3 1 | runs_page 3 > "$PAGES/1.json"
expect_last "last pass: no run has passed" "$everything" 1 "no run in the list has passed"

new_list
runs_page 2 > "$PAGES/1.json" << RUNS
2 completed success $aside main
1 completed success $older main
RUNS
expect_last "last pass: the newest passing run is for a commit outside HEAD's history" "$everything" 1 "is not an ancestor of HEAD"

# Pages. One holds 50 runs, and the filter reads at most four.
new_list
failed_runs 52 3 | runs_page 52 > "$PAGES/1.json"
runs_page 52 > "$PAGES/2.json" << RUNS
2 completed success $passed main
1 completed success $older main
RUNS
expect_last "last pass: the newest passing run is on the second page" "$since_passed" 2 "number 2"

new_list
failed_runs 50 1 | runs_page 50 > "$PAGES/1.json"
expect_last "last pass: one full page and no pass asks for no second page" "$everything" 1 "no run in the list has passed"

new_list
failed_runs 201 152 | runs_page 201 > "$PAGES/1.json"
failed_runs 151 102 | runs_page 201 > "$PAGES/2.json"
failed_runs 101 52 | runs_page 201 > "$PAGES/3.json"
{ failed_runs 51 3 && echo "2 completed success $passed main"; } | runs_page 201 > "$PAGES/4.json"
echo '{"total_count": 201, "workflow_runs": []}' > "$PAGES/5.json"
expect_last "last pass: the last run of the fourth page is still read" "$since_passed" 4 "number 2"
failed_runs 51 2 | runs_page 201 > "$PAGES/4.json"
echo "1 completed success $older main" | runs_page 201 > "$PAGES/5.json"
expect_last "last pass: a pass beyond the fourth page is not looked for" "$everything" 4 "none of the newest 200 runs has passed"

# Answers that cannot be trusted. Each names the passing run where it can, so
# a filter that read the answer anyway would start fewer jobs and fail here.
new_list
expect_last "last pass: gh fails and says nothing" "$everything" 1 "did not give page 1"

good_page() {
  runs_page 2 << RUNS
2 completed success $passed main
1 completed success $older main
RUNS
}
new_list
good_page > "$PAGES/1.json"
expect_last "last pass: the page the next cases damage is good" "$since_passed" 1 "number 2"
echo 1 > "$PAGES/1.status"
expect_last "last pass: gh prints a page and then fails" "$everything" 1 "did not give page 1"
rm "$PAGES/1.status"

new_list
failed_runs 52 3 | runs_page 52 > "$PAGES/1.json"
expect_last "last pass: the second page cannot be had" "$everything" 2 "did not give page 2"

expect_damaged() {
  local label="$1" change="$2"
  new_list
  good_page | jq "$change" > "$PAGES/1.json"
  expect_last "last pass: $label" "$everything" 1 "page 1 of the list of runs cannot be trusted"
}
new_list
: > "$PAGES/1.json"
expect_last "last pass: an empty answer" "$everything" 1 "page 1 of the list of runs cannot be trusted"
good_page | head -c 200 > "$PAGES/1.json"
expect_last "last pass: an answer cut short" "$everything" 1 "page 1 of the list of runs cannot be trusted"
echo '<html>Unicorn!</html>' > "$PAGES/1.json"
expect_last "last pass: an answer that is not JSON" "$everything" 1 "page 1 of the list of runs cannot be trusted"
{ good_page && good_page; } > "$PAGES/1.json"
expect_last "last pass: two answers in one" "$everything" 1 "page 1 of the list of runs cannot be trusted"
expect_damaged "null" 'null'
expect_damaged "an error message in place of the list" '{message: "Server Error"}'
expect_damaged "a list that is not a list" '.workflow_runs = {}'
expect_damaged "no count of runs" 'del(.total_count)'
expect_damaged "fewer runs than GitHub says there are" '.total_count = 3'
expect_damaged "more runs than GitHub says there are" '.total_count = 1'
expect_damaged "a run that is not an object" '.workflow_runs[1] = 7'
expect_damaged "a run without a number" 'del(.workflow_runs[1].run_number)'
expect_damaged "a run without a status" 'del(.workflow_runs[1].status)'
expect_damaged "a run without a conclusion" 'del(.workflow_runs[1].conclusion)'
expect_damaged "a run without a branch" 'del(.workflow_runs[1].head_branch)'
expect_damaged "a run whose commit is not a commit id" '.workflow_runs[1].head_sha = "main"'

# Every file that Rust code embeds starts the Rust jobs. A file compiled into
# a crate is that crate's input wherever it sits: authz.rs embeds a spec under
# docs/, which is prose to every other rule. The scan below reads the tracked
# Rust sources, so a file embedded tomorrow fails here until the filter has a
# rule for it.
#
# What the scan follows, and where each path starts:
#   include_str!, include_bytes!, include!            the directory of the source file
#   #[path = "..."]                                   the directory of the source file
#   sqlx's migrate! and query_file! family            the crate's directory
# It prints `file`, `dir` or `unreadable`, a tab, the path from the repository
# root, a tab, and where it was found. `unreadable` is an argument the scan
# cannot follow (not one plain string, or a path that leaves the repository);
# the test fails on it, since it cannot say what was embedded. An argument
# built from OUT_DIR is a build script's output, which is not tracked, and is
# skipped. A file that a test opens when it runs is not found: embed it.
SCAN="$SCRATCH/embedded.pl"
cat > "$SCAN" << 'PERL'
use strict;
use warnings;

my $root = shift @ARGV;
local $/ = "\0";
my @sources = <STDIN>;
chomp @sources;

sub parent {
  my ($path) = @_;
  return $path =~ m{^(.*)/[^/]*$} ? $1 : '';
}

# Joins a directory and a relative path, and returns nothing if the result
# is absolute or leaves the repository.
sub resolve {
  my ($dir, $path) = @_;
  return undef if $path =~ m{^/} || $path =~ m{\\} || $path eq '';
  my @parts;
  for my $part (split m{/+}, "$dir/$path") {
    next if $part eq '' || $part eq '.';
    if ($part eq '..') {
      return undef unless @parts;
      pop @parts;
      next;
    }
    push @parts, $part;
  }
  return @parts ? join('/', @parts) : undef;
}

sub crate_of {
  my ($source) = @_;
  my $dir = parent($source);
  while (1) {
    return $dir if -e ($dir eq '' ? "$root/Cargo.toml" : "$root/$dir/Cargo.toml");
    return undef if $dir eq '';
    $dir = parent($dir);
  }
}

my $macros = qr{include_str|include_bytes|include|migrate|query_file(?:_as|_scalar)?(?:_unchecked)?};

for my $source (sort @sources) {
  open(my $handle, '<', "$root/$source") or next;    # deleted in the working tree
  my $text = do { local $/; <$handle> };
  close $handle;
  next unless defined $text;

  my @found;    # [offset, kind of base, literal or undef, what was written]
  while ($text =~ m{\b($macros)\s*!\s*[(\[\{]}g) {
    my ($macro, $start, $end) = ($1, $-[0], $+[0]);
    my $rest = substr($text, $end, 400);
    my $base = $macro =~ /^include/ ? 'source' : 'crate';
    my $literal;
    if ($rest =~ /\A\s*"((?:[^"\\]|\\.)*)"\s*[,)\]\}]/s) {
      $literal = $1;
    } elsif ($rest =~ /\A\s*r(#*)"(.*?)"\1\s*[,)\]\}]/s) {
      $literal = $2;
    } elsif ($macro eq 'migrate' && $rest =~ /\A\s*[)\]\}]/) {
      $literal = './migrations';    # sqlx's default
    } else {
      my ($call) = $rest =~ /\A([^;]*)/;
      next if $call =~ /\bOUT_DIR\b/;
    }
    my ($written) = substr($text, $start, 120) =~ /\A([^\n]*)/;
    push @found, [$start, $base, $literal, $written, $macro eq 'migrate'];
  }
  while ($text =~ m{#!?\s*\[\s*(?:cfg_attr\s*\([^\]]*?,\s*)?path\s*=\s*"((?:[^"\\]|\\.)*)"}g) {
    my ($literal, $start) = ($1, $-[0]);
    my ($written) = substr($text, $start, 120) =~ /\A([^\n]*)/;
    push @found, [$start, 'source', $literal, $written, 0];
  }

  for my $entry (sort { $a->[0] <=> $b->[0] } @found) {
    my ($offset, $base, $literal, $written, $is_dir) = @$entry;
    my $line = 1 + (substr($text, 0, $offset) =~ tr/\n//);
    my $where = "$source:$line";
    my $dir = $base eq 'source' ? parent($source) : crate_of($source);
    my $path = defined $literal && defined $dir ? resolve($dir, $literal) : undef;
    if (!defined $path) {
      print "unreadable\t$written\t$where\n";
    } elsif ($is_dir || -d "$root/$path") {
      print "dir\t$path\t$where\n";
    } else {
      print "file\t$path\t$where\n";
    }
  }
}
PERL

embedded_in() {
  local root="$1"
  git -C "$root" ls-files -z -- '*.rs' | perl "$SCAN" "$root"
}

# Prints one line for each embedded file under the given root that would not
# start the Rust jobs, and for each embedding the scan cannot follow. For a
# directory it asks about every tracked file in it and about a new one.
embedded_without_rust() {
  local root="$1" kind path where candidates candidate rule
  while IFS=$'\t' read -r kind path where; do
    case "$kind" in
      unreadable)
        echo "$where: cannot tell what this embeds: $path"
        continue
        ;;
      file) candidates="$path" ;;
      dir) candidates="$(git -C "$root" ls-files -- "$path")"$'\n'"$path/a-new-file" ;;
      *)
        echo "$where: the scan printed a line this test does not know: $kind"
        continue
        ;;
    esac
    while IFS=$'\t' read -r rule candidate; do
      case " $rule " in
        *" rust "* | " everything ") ;;
        *) echo "$where embeds $candidate, which the filter calls '$rule'" ;;
      esac
    done < <(printf '%s\n' "$candidates" | "$FILTER" --explain 2> /dev/null)
  done < <(embedded_in "$root")
}

cases=$((cases + 1))
embedded="$(embedded_in "$ROOT")"
missing="$(embedded_without_rust "$ROOT")"
count="$(printf '%s' "$embedded" | grep -c . || true)"
if [[ "$count" -eq 0 ]]; then
  failures=$((failures + 1))
  echo "FAIL  every file Rust code embeds starts the Rust jobs: the scan found no embedded file, so it proves nothing"
elif [[ -z "$missing" ]]; then
  echo "ok    every file Rust code embeds starts the Rust jobs ($count found)"
else
  failures=$((failures + 1))
  echo "FAIL  every file Rust code embeds starts the Rust jobs; give each a rule in scripts/ci-filter.sh:"
  printf '      %s\n' "${missing//$'\n'/$'\n'      }"
fi

# Every file embedded by ownrmm-proto, ownrmm-policy, ownrmm-agent-core, or ownrmm-agent
# must also start `agent` (or `everything`), except explicitly audited test-only inputs
# that are never compiled into ownrmm-agent.exe (`docs/deploying.md` in
# ownrmm-proto/src/manifest.rs tests, `web/src/lib/api/types.ts` in
# ownrmm-proto/src/api.rs tests, and `docs/spec/remote-access-catalog.md` in
# ownrmm-policy/src/remote_access.rs tests).
embedded_agent_gaps() {
  local root="$1" kind path where candidates candidate rule
  while IFS=$'\t' read -r kind path where; do
    case "$where" in
      crates/ownrmm-proto/* | crates/ownrmm-policy/* | crates/ownrmm-agent-core/* | crates/ownrmm-agent/*) ;;
      *) continue ;;
    esac
    case "$kind" in
      unreadable)
        echo "$where: cannot tell what this embeds: $path"
        continue
        ;;
      file) candidates="$path" ;;
      dir) candidates="$(git -C "$root" ls-files -- "$path")"$'\n'"$path/a-new-file" ;;
      *) continue ;;
    esac
    while IFS=$'\t' read -r rule candidate; do
      case "$candidate" in
        docs/deploying.md | web/src/lib/api/types.ts | docs/spec/remote-access-catalog.md) continue ;;
      esac
      case " $rule " in
        *" agent "* | " everything ") ;;
        *) echo "$where embeds $candidate, which does not start agent ('$rule')" ;;
      esac
    done < <(printf '%s\n' "$candidates" | "$FILTER" --explain 2> /dev/null)
  done < <(embedded_in "$root")
}

cases=$((cases + 1))
agent_embed_missing="$(embedded_agent_gaps "$ROOT")"
if [[ -z "$agent_embed_missing" ]]; then
  echo "ok    every non-test-only file embedded by agent/proto crates starts agent"
else
  failures=$((failures + 1))
  echo "FAIL  every non-test-only file embedded by agent/proto crates starts agent:"
  printf '      %s\n' "${agent_embed_missing//$'\n'/$'\n'      }"
fi

# The scan itself, in a scratch workspace: it must see each way of embedding,
# and report what the filter's rules do not send to the Rust jobs.
EMBED="$SCRATCH/embed"
mkdir -p "$EMBED/crates/a/src"
git_in "$EMBED" init --quiet --initial-branch=main
echo '[package]' > "$EMBED/crates/a/Cargo.toml"
cat > "$EMBED/crates/a/src/lib.rs" << 'RUST'
const VECTORS: &str = include_str!("vectors.txt");
const RAW: &str = include_str!(r"data/raw.txt");
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");
static DEFAULT: sqlx::migrate::Migrator = sqlx::migrate!();
include!(concat!(env!("OUT_DIR"), "/generated.rs"));
// The word include_str! in a comment embeds nothing.
RUST
git_in "$EMBED" add -- crates

expect_text() {
  local label="$1" want="$2" got="$3"
  cases=$((cases + 1))
  if [[ "$got" == "$want" ]]; then
    echo "ok    $label"
  else
    failures=$((failures + 1))
    echo "FAIL  $label"
    echo "      wanted: ${want//$'\n'/$'\n'              }"
    echo "      got:    ${got//$'\n'/$'\n'              }"
  fi
}

expect_text "the scan: a crate's own files, a raw string, migrations, and no build output" \
  "file crates/a/src/vectors.txt
file crates/a/src/data/raw.txt
dir crates/a/migrations
dir crates/a/migrations" \
  "$(embedded_in "$EMBED" | cut -f 1,2 | tr '\t' ' ')"
expect_text "a crate that embeds only its own files needs no rule" "" "$(embedded_without_rust "$EMBED")"

cat > "$EMBED/crates/a/src/outside.rs" << 'RUST'
const TABLE: &str = include_str!("../../../docs/table.md");
const LIST: &[u8] = include_bytes!(
    "../../../web/list.js"
);
include!("../../../scripts/shared.rs");
#[path = "../../../deploy/unit.rs"]
mod unit;
#[cfg_attr(test, path = "../../../installer/fake.rs")]
mod fake;
const QUERY: () = sqlx::query_file!("../../docs/query.sql", 1);
RUST
git_in "$EMBED" add -- crates
expect_text "the scan: each macro, an argument on its own line, and a module path" \
  "file docs/table.md
file web/list.js
file scripts/shared.rs
file deploy/unit.rs
file installer/fake.rs
file docs/query.sql" \
  "$(embedded_in "$EMBED" | grep 'outside\.rs:' | cut -f 1,2 | tr '\t' ' ')"
expect_text "an embedded file outside crates/ is reported until it has a rule" \
  "crates/a/src/outside.rs:1 embeds docs/table.md, which the filter calls 'prose'
crates/a/src/outside.rs:2 embeds web/list.js, which the filter calls 'server web'
crates/a/src/outside.rs:5 embeds scripts/shared.rs, which the filter calls 'ops'
crates/a/src/outside.rs:6 embeds deploy/unit.rs, which the filter calls 'ops'
crates/a/src/outside.rs:8 embeds installer/fake.rs, which the filter calls 'ops'
crates/a/src/outside.rs:10 embeds docs/query.sql, which the filter calls 'prose'" \
  "$(embedded_without_rust "$EMBED")"

git_in "$EMBED" rm --quiet --cached -- crates/a/src/outside.rs
rm "$EMBED/crates/a/src/outside.rs"
mkdir -p "$EMBED/docs/migrations"
echo '-- a migration' > "$EMBED/docs/migrations/0001_first.sql"
echo 'static ELSEWHERE: sqlx::migrate::Migrator = sqlx::migrate!("../../docs/migrations");' > "$EMBED/crates/a/src/elsewhere.rs"
git_in "$EMBED" add -- crates docs
expect_text "an embedded directory answers for its files and for a new one" \
  "crates/a/src/elsewhere.rs:1 embeds docs/migrations/0001_first.sql, which the filter calls 'prose'
crates/a/src/elsewhere.rs:1 embeds docs/migrations/a-new-file, which the filter calls 'prose'" \
  "$(embedded_without_rust "$EMBED")"

git_in "$EMBED" rm --quiet --cached -- crates/a/src/elsewhere.rs
rm "$EMBED/crates/a/src/elsewhere.rs"
cat > "$EMBED/crates/a/src/odd.rs" << 'RUST'
const BUILT: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/table.md"));
const ABOVE: &str = include_str!("../../../../above-the-repository.txt");
const ROOTED: &str = include_str!("/etc/hosts");
RUST
git_in "$EMBED" add -- crates
expect_text "an embedding the scan cannot follow is reported, not skipped" \
  "crates/a/src/odd.rs:1: cannot tell what this embeds: include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../docs/table.md\"));
crates/a/src/odd.rs:2: cannot tell what this embeds: include_str!(\"../../../../above-the-repository.txt\");
crates/a/src/odd.rs:3: cannot tell what this embeds: include_str!(\"/etc/hosts\");" \
  "$(embedded_without_rust "$EMBED")"

# A tracked source that is gone from the working tree, as another session's
# unfinished edit can leave it, is skipped and not an error.
rm "$EMBED/crates/a/src/odd.rs"
expect_text "a tracked source deleted from the working tree is skipped" "" "$(embedded_without_rust "$EMBED")"

# Every script a job runs starts that job. A job is started by the areas its
# `if:` names (needs.filter.outputs.rust, and so on), and a script it runs is
# its input wherever the script sits: the Rust jobs install their toolchain
# with a script under scripts/, which is the ops job's to every other rule.
# The scan below reads the workflows, so a script a job runs tomorrow fails
# here until the filter has a rule for it.
#
# What the scan follows: each scripts/NAME in a job's lines, comments left
# out, and each scripts/NAME in such a script's own lines, and so on. A longer
# path that exists (web/scripts/NAME) is that file and not a repository
# script. It prints `needs`, the job's areas, the script, and how the job
# reaches it, for a job that starts only when every area it names is true
# (one area, or several joined by `&&`); `any` and the same, for a job that
# starts when one of its areas is true (joined by `||`), where a script that
# starts one of them starts the job; or `unreadable` and a job whose `if:`
# names no area or mixes `&&` with `||`, since the test cannot say when that
# job runs. A job with no `if:` always runs, and needs no rule. It does not
# see a script whose name is put together when the job runs, or one that a
# file outside scripts/ runs (web/scripts/serve-stack.js runs
# scripts/sqlx-prepare.sh, which the Rust gate's rule already covers).
JOBS="$SCRATCH/job-scripts.pl"
cat > "$JOBS" << 'PERL'
use strict;
use warnings;

my $root = shift @ARGV;

sub lines_of {
  my ($path) = @_;
  open(my $handle, '<', $path) or return ();
  my @lines = <$handle>;
  close $handle;
  chomp @lines;
  return @lines;
}

# The repository scripts one line names, comments left out.
sub scripts_in {
  my ($line) = @_;
  return () if $line =~ /^\s*#/;
  $line =~ s/\s#.*$//;
  my @found;
  while ($line =~ m{((?:[A-Za-z0-9_.-]+/)*)scripts/([A-Za-z0-9_.-]+)}g) {
    my ($before, $name) = ($1, $2);
    $name =~ s/\.+$//;
    my $prefix = join '/', grep { $_ ne '' && $_ ne '.' && $_ ne '..' } split m{/}, $before;
    next if $prefix ne '' && -f "$root/$prefix/scripts/$name";
    push @found, "scripts/$name" if -f "$root/scripts/$name";
  }
  return @found;
}

my $directory = "$root/.github/workflows";
opendir(my $listing, $directory) or exit 0;
my @workflows = map { "$directory/$_" } sort grep { /\.ya?ml$/ } readdir $listing;
closedir $listing;
for my $workflow (@workflows) {
  my ($in_jobs, $job, @order, %areas, %conditional, %direct, %joined) = (0);
  for my $line (lines_of($workflow)) {
    if ($line =~ /^jobs:\s*$/) { $in_jobs = 1; next; }
    $in_jobs = 0 if $line =~ /^[^\s#]/;
    next unless $in_jobs;
    if ($line =~ /^  ([A-Za-z0-9_-]+):\s*$/) {
      $job = $1;
      push @order, $job;
      next;
    }
    next unless defined $job;
    if ($line =~ /^    if:(.*)$/) {
      my $condition = $1;
      $condition =~ s/\s#.*$//;
      $conditional{$job} = 1;
      $areas{$job}{$_} = 1 for $condition =~ /needs\.filter\.outputs\.([A-Za-z0-9_]+)/g;
      $joined{$job}{$_} = 1 for $condition =~ /(&&|\|\|)/g;
    }
    $direct{$job}{$_} = 1 for scripts_in($line);
  }
  for my $name (@order) {
    next unless $conditional{$name};
    my @needs = sort keys %{ $areas{$name} || {} };
    my @joins = sort keys %{ $joined{$name} || {} };
    if (!@needs || @joins > 1) {
      print "unreadable\t-\t-\tjob $name\n";    # bash reads two tabs together as one
      next;
    }
    my $kind = @joins && $joins[0] eq '||' ? 'any' : 'needs';
    my %via = map { $_ => "job $name" } keys %{ $direct{$name} || {} };
    my @queue = sort keys %via;
    while (defined(my $script = shift @queue)) {
      for my $line (lines_of("$root/$script")) {
        for my $next (scripts_in($line)) {
          next if exists $via{$next};
          $via{$next} = "$via{$script}, through $script";
          push @queue, $next;
        }
      }
    }
    print "$kind\t@needs\t$_\t$via{$_}\n" for sort keys %via;
  }
}
PERL

job_scripts_in() {
  perl "$JOBS" "$1"
}

# Prints one line for each script under the given root that a job runs and
# that would not start the job, and for each job the scan cannot place.
job_scripts_without_their_job() {
  local root="$1" kind needs script via rule area started
  while IFS=$'\t' read -r kind needs script via; do
    if [[ "$kind" != needs && "$kind" != any ]]; then
      echo "$via: cannot tell which areas start this job"
      continue
    fi
    rule="$(printf '%s\n' "$script" | "$FILTER" --explain 2> /dev/null | cut -f 1)"
    [[ "$rule" == everything ]] && continue
    started=false
    for area in $needs; do
      case " $rule " in
        *" $area "*) started=true ;;
        *) [[ "$kind" == any ]] || echo "$via runs $script and starts on '$area', but the filter calls the script '$rule'" ;;
      esac
    done
    if [[ "$kind" == any && "$started" == false ]]; then
      echo "$via runs $script and starts on one of '${needs// /\', \'}', but the filter calls the script '$rule'"
    fi
  done < <(job_scripts_in "$root")
}

cases=$((cases + 1))
reached="$(job_scripts_in "$ROOT")"
missing="$(job_scripts_without_their_job "$ROOT")"
count="$(printf '%s' "$reached" | grep -cE '^(needs|any)' || true)"
if [[ "$count" -eq 0 ]]; then
  failures=$((failures + 1))
  echo "FAIL  every script a job runs starts that job: the scan found no script in any job, so it proves nothing"
elif [[ -z "$missing" ]]; then
  echo "ok    every script a job runs starts that job ($count found)"
else
  failures=$((failures + 1))
  echo "FAIL  every script a job runs starts that job; give each a rule in scripts/ci-filter.sh:"
  printf '      %s\n' "${missing//$'\n'/$'\n'      }"
fi

# The scan itself, in a scratch tree, judged by the filter's real rules: the
# workspace check starts the Rust jobs and the ops job, and the test of the
# PE header reader starts the ops job alone.
RUNS="$SCRATCH/runs"
mkdir -p "$RUNS/.github/workflows" "$RUNS/scripts" "$RUNS/web/scripts"
cat > "$RUNS/.github/workflows/ci.yml" << 'YAML'
name: CI
jobs:
  filter:
    runs-on: ubuntu-latest
    steps:
      - run: ./scripts/test-pe-machine.sh
  rust:
    needs: filter
    if: needs.filter.outputs.rust == 'true'
    steps:
      - run: ./scripts/check-workspace.sh
      # ./scripts/pe-machine.sh is named only in a comment.
      - run: echo done # as is scripts/ci-filter.sh
  web:
    needs: filter
    if: needs.filter.outputs.web == 'true'
    defaults:
      run:
        working-directory: web
    steps:
      - run: node scripts/check-csp.js && node ../web/scripts/check-csp.js
env:
  NOT_A_JOB: scripts/test-pe-machine.sh
YAML
echo 'echo checked' > "$RUNS/scripts/check-workspace.sh"
echo 'echo tested' > "$RUNS/scripts/test-pe-machine.sh"
echo 'echo read' > "$RUNS/scripts/pe-machine.sh"
echo 'echo filtered' > "$RUNS/scripts/ci-filter.sh"
echo '// a console script' > "$RUNS/web/scripts/check-csp.js"

expect_text "the scan: a job's own scripts, and none from a comment, an unconditional job or another directory" \
  "needs rust scripts/check-workspace.sh job rust" \
  "$(job_scripts_in "$RUNS" | tr '\t' ' ')"
expect_text "a job whose scripts all start it needs no rule" "" "$(job_scripts_without_their_job "$RUNS")"

cat > "$RUNS/scripts/check-workspace.sh" << 'SH'
# A comment that names scripts/ci-filter.sh starts nothing.
"$ROOT/scripts/test-pe-machine.sh"
SH
echo './scripts/pe-machine.sh a-file' > "$RUNS/scripts/test-pe-machine.sh"
expect_text "the scan: a script reached through another script" \
  "needs rust scripts/check-workspace.sh job rust
needs rust scripts/pe-machine.sh job rust, through scripts/check-workspace.sh, through scripts/test-pe-machine.sh
needs rust scripts/test-pe-machine.sh job rust, through scripts/check-workspace.sh" \
  "$(job_scripts_in "$RUNS" | tr '\t' ' ')"
expect_text "a script that would not start the job that runs it is reported" \
  "job rust, through scripts/check-workspace.sh runs scripts/test-pe-machine.sh and starts on 'rust', but the filter calls the script 'ops'" \
  "$(job_scripts_without_their_job "$RUNS" | grep -v 'scripts/pe-machine.sh and')"

cat > "$RUNS/.github/workflows/ci.yml" << 'YAML'
jobs:
  both:
    if: needs.filter.outputs.rust == 'true' && needs.filter.outputs.web == 'true'
    steps:
      - run: ./scripts/check-workspace.sh
  sometimes:
    if: github.event_name == 'push'
    steps:
      - run: ./scripts/ci-filter.sh
YAML
echo 'echo checked' > "$RUNS/scripts/check-workspace.sh"
expect_text "a job that names two areas needs both, and a job that names none is reported" \
  "job both runs scripts/check-workspace.sh and starts on 'web', but the filter calls the script 'rust ops'
job sometimes: cannot tell which areas start this job" \
  "$(job_scripts_without_their_job "$RUNS")"

# For a job with an OR condition, either area suffices. The workspace check
# starts the Rust jobs, the test of the PE header reader starts neither.
cat > "$RUNS/.github/workflows/ci.yml" << 'YAML'
jobs:
  either:
    if: needs.filter.outputs.rust == 'true' || needs.filter.outputs.web == 'true'
    steps:
      - run: ./scripts/check-workspace.sh
      - run: ./scripts/test-pe-machine.sh
  mixed:
    if: needs.filter.outputs.rust == 'true' && needs.filter.outputs.web == 'true' || needs.filter.outputs.ops == 'true'
    steps:
      - run: ./scripts/check-workspace.sh
YAML
echo 'echo tested' > "$RUNS/scripts/test-pe-machine.sh"
expect_text "the scan: a job that starts on either of two areas" \
  "any rust web scripts/check-workspace.sh job either
any rust web scripts/test-pe-machine.sh job either
unreadable - - job mixed" \
  "$(job_scripts_in "$RUNS" | tr '\t' ' ')"
expect_text "a job that starts on either area needs one of them, and a mixed condition is reported" \
  "job either runs scripts/test-pe-machine.sh and starts on one of 'rust', 'web', but the filter calls the script 'ops'
job mixed: cannot tell which areas start this job" \
  "$(job_scripts_without_their_job "$RUNS")"

# The console's real-server tests are about the server and the console
# together, so the job that runs them starts when either side changed (and not
# on agent-only changes). The workflow is read as it is: the job that runs
# `pnpm e2e:server` has exactly that condition.
cases=$((cases + 1))
condition="$(perl -e '
  my ($job, %if, %runs);
  while (my $line = <STDIN>) {
    $job = $1 if $line =~ /^  ([A-Za-z0-9_-]+):\s*$/;
    next unless defined $job;
    $if{$job} = $1 if $line =~ /^    if:\s*(.*?)\s*$/;
    $runs{$job} = 1 if $line =~ /^\s+run:\s+pnpm e2e:server\s*$/;
  }
  print join("\n", map { "$_: " . ($if{$_} // "always") } sort keys %runs), "\n";
' < "$ROOT/.github/workflows/ci.yml")"
want_condition="console-server: needs.filter.outputs.server == 'true'"
if [[ "$condition" == "$want_condition" ]]; then
  echo "ok    the server flag controls the real-server tests"
else
  failures=$((failures + 1))
  echo "FAIL  the server flag controls the real-server tests"
  echo "      wanted: $want_condition"
  echo "      got:    ${condition//$'\n'/$'\n'              }"
fi

# The Windows agent builds start on agent changes, not server-only changes.
cases=$((cases + 1))
agent_condition="$(perl -e '
  my ($job, %if, %runs);
  while (my $line = <STDIN>) {
    $job = $1 if $line =~ /^  ([A-Za-z0-9_-]+):\s*$/;
    next unless defined $job;
    $if{$job} = $1 if $line =~ /^    if:\s*(.*?)\s*$/;
    $runs{$job} = 1 if $line =~ m{^\s+run:\s+\./scripts/ci-agent-build\.sh\b};
  }
  print join("\n", map { "$_: " . ($if{$_} // "always") } sort keys %runs), "\n";
' < "$ROOT/.github/workflows/ci.yml")"
want_agent_condition="agent-windows: needs.filter.outputs.agent == 'true'"
if [[ "$agent_condition" == "$want_agent_condition" ]]; then
  echo "ok    the Windows agent builds start when the filter says agent"
else
  failures=$((failures + 1))
  echo "FAIL  the Windows agent builds start when the filter says agent"
  echo "      wanted: $want_agent_condition"
  echo "      got:    ${agent_condition//$'\n'/$'\n'              }"
fi

# The filter compares a push with the last run of ci.yml that passed. A run on a
# schedule would answer for commits no push run has judged, so the workflow has
# none. No job runs on macOS: OwnRMM has nothing that runs there (Q-138).
cases=$((cases + 1))
if ! grep -REq '^[^#]*(macos-|schedule:)' "$ROOT/.github/workflows" &&
  grep -Fq './scripts/ci-filter.sh --last-pass' "$ROOT/.github/workflows/ci.yml" &&
  grep -Fq 'actions/workflows/ci.yml/runs?' "$FILTER"; then
  echo "ok    push runs alone set the commit to compare with, and no job runs on macOS"
else
  failures=$((failures + 1))
  echo "FAIL  push runs alone set the commit to compare with, and no job runs on macOS"
fi

# The site's gate compares the site's pins with the console's, so it starts for
# either: a change to site/ alone names only `site`.
cases=$((cases + 1))
site_condition="$(awk '/^  site:/ { job = 1; next } job && /^  [^ ]/ { exit } job && sub(/^    if: /, "")' "$ROOT/.github/workflows/ci.yml")"
if [[ "$site_condition" == "needs.filter.outputs.web == 'true' || needs.filter.outputs.site == 'true'" ]]; then
  echo "ok    the site's gate starts for the console and for the site"
else
  failures=$((failures + 1))
  echo "FAIL  the site's gate starts for the console and for the site; its condition is: $site_condition"
fi

# The Rust gate on Linux splits ownrmm-server onto a runner of its own beside
# the rest of the workspace so both halves finish in parallel. Together they
# must cover every crate and check, with OWNRMM_TEST_DATABASE_REQUIRED set on
# both so database tests never skip silently, and rust-linux must build fresh
# ownrmm-server and ownrmm-cli binaries before running the excluded workspace
# tests so ownrmm-agent-core's real_server tests never spawn a stale cached
# server binary.
cases=$((cases + 1))
linux_gate="$(awk '
  /^  (rust-linux|rust-linux-server):$/ { job = $1; next }
  job && /^  [^ ]/ { job = "" }
  job && ($1 == "if:" || $1 == "runs-on:" || $1 == "OWNRMM_TEST_DATABASE_REQUIRED:" || $1 == "run:" || /^          (cargo |\.\/scripts\/)/) {
    sub(/^ */, "")
    print job " " $0
  }
' "$ROOT/.github/workflows/ci.yml")"
want_linux_gate="rust-linux: if: needs.filter.outputs.rust == 'true'
rust-linux: runs-on: ubuntu-latest
rust-linux: OWNRMM_TEST_DATABASE_REQUIRED: \"1\"
rust-linux: run: ./scripts/ci-rust-toolchain.sh
rust-linux: run: cargo fmt --check
rust-linux: run: cargo clippy --workspace --all-targets --locked -- -D warnings
rust-linux: run: ./scripts/ci-postgres-version.sh
rust-linux: run: cargo build --bin ownrmm-server --bin ownrmm-cli --locked
rust-linux: run: cargo test --workspace --exclude ownrmm-server --locked
rust-linux: run: |
rust-linux: cargo clippy -p ownrmm-proto --all-targets --all-features --locked -- -D warnings
rust-linux: cargo test -p ownrmm-proto --all-features --locked
rust-linux: run: |
rust-linux: ./scripts/ci-install-sqlx-cli.sh
rust-linux: ./scripts/sqlx-prepare.sh --check
rust-linux-server: if: needs.filter.outputs.rust == 'true'
rust-linux-server: runs-on: ubuntu-latest
rust-linux-server: OWNRMM_TEST_DATABASE_REQUIRED: \"1\"
rust-linux-server: run: ./scripts/ci-rust-toolchain.sh
rust-linux-server: run: ./scripts/ci-postgres-version.sh
rust-linux-server: run: cargo test -p ownrmm-server --locked"
if [[ "$linux_gate" == "$want_linux_gate" ]]; then
  echo "ok    the Rust gate on Linux splits ownrmm-server cleanly without dropping any check"
else
  failures=$((failures + 1))
  echo "FAIL  the Rust gate on Linux splits ownrmm-server cleanly without dropping any check; it has:"
  printf '      %s\n' "${linux_gate//$'\n'/$'\n'      }"
fi

# The Rust gate runs the same commands on Windows as on Linux, and no step of any
# job may fail without failing its job.
cases=$((cases + 1))
windows_gate="$(awk '/^  rust-desktop:/ { job = 1; next } job && /^  [^ ]/ { exit } job && ($1 == "runs-on:" || $1 == "run:") { sub(/^ */, ""); print }' "$ROOT/.github/workflows/ci.yml")"
want_windows_gate="runs-on: windows-latest
run: ./scripts/ci-rust-toolchain.sh
run: cargo clippy --workspace --all-targets --locked -- -D warnings
run: cargo test --workspace --locked"
if [[ "$windows_gate" == "$want_windows_gate" ]] && ! grep -REq '^[^#]*continue-on-error:' "$ROOT/.github/workflows"; then
  echo "ok    the Rust gate on Windows runs clippy and the tests, and nothing may fail unseen"
else
  failures=$((failures + 1))
  echo "FAIL  the Rust gate on Windows runs clippy and the tests, and nothing may fail unseen; it has:"
  printf '      %s\n' "${windows_gate//$'\n'/$'\n'      }"
fi

# Two jobs share the console's browser projects out between runners. Each must
# hold every project of web/playwright.config.ts exactly once, pass its share on,
# and run the tests: a project no runner has would be tested nowhere.
# Prints what is wrong with the job $1, which runs the command $2, in the workflow $3.
project_gaps() {
  local job="$1" command="$2" workflow="$3" body have want
  body="$(awk -v job="  $job:" '$0 == job { inside = 1; next } inside && /^  [^ ]/ { exit } inside' "$workflow")"
  want="$(perl -0ne 'print "$1\n" while /\bname:\s*["\x27]([^"\x27]*)/g' "$ROOT/web/playwright.config.ts" | sort)"
  have="$(awk '/^        projects:$/ { list = 1; next } list && !/^          - / { exit } list { sub(/^ *- /, ""); gsub(/ /, "\n"); print }' <<< "$body" | sort)"
  [[ -n "$want" ]] || echo "web/playwright.config.ts names no project"
  [[ "$have" == "$want" ]] || echo "its runners have: ${have//$'\n'/ }; the projects are: ${want//$'\n'/ }"
  # shellcheck disable=SC2016 # GitHub fills it in, not this shell.
  grep -qxF '      OWNRMM_E2E_PROJECTS: ${{ matrix.projects }}' <<< "$body" || echo "it does not pass its projects on"
  grep -qxF "        run: $command" <<< "$body" || echo "it does not run $command"
  ! grep -Eq '^ *(exclude|include):' <<< "$body" || echo "it changes its list of projects"
}
for shared in "console-server:pnpm e2e:server" "web-browsers:pnpm e2e"; do
  cases=$((cases + 1))
  gaps="$(project_gaps "${shared%%:*}" "${shared#*:}" "$ROOT/.github/workflows/ci.yml")"
  if [[ -z "$gaps" ]]; then
    echo "ok    ${shared%%:*} runs every browser project once"
  else
    failures=$((failures + 1))
    echo "FAIL  ${shared%%:*} runs every browser project once: $gaps"
  fi
  # The same job with one project taken away, and with one named twice.
  for firefox in "" "          - firefox webkit"; do
    cases=$((cases + 1))
    awk -v job="  ${shared%%:*}:" -v firefox="$firefox" '
      /^  [^ ]/ { inside = ($0 == job) }
      inside && $0 == "          - firefox" { if (firefox != "") print firefox; next }
      { print }
    ' "$ROOT/.github/workflows/ci.yml" > "$SCRATCH/doctored.yml"
    if [[ -n "$(project_gaps "${shared%%:*}" "${shared#*:}" "$SCRATCH/doctored.yml")" ]]; then
      echo "ok    a wrong list of projects in ${shared%%:*} is seen"
    else
      failures=$((failures + 1))
      echo "FAIL  a wrong list of projects in ${shared%%:*} is seen"
    fi
  done
done

# The workflow check, which the ops job runs, reads files outside scripts/:
# the three pin files it compares the workflows with. Here it runs in a tree
# that holds only the tracked files that start the ops job, so a file it reads
# tomorrow fails here until a rule sends that file to the ops job too.
OPS_ONLY="$SCRATCH/ops-only"
mkdir -p "$OPS_ONLY"
while IFS=$'\t' read -r rule path; do
  case " $rule " in
    *" ops "* | " everything ") ;;
    *) continue ;;
  esac
  [[ -f "$ROOT/$path" ]] || continue    # deleted in the working tree
  mkdir -p "$OPS_ONLY/$(dirname "$path")"
  cp "$ROOT/$path" "$OPS_ONLY/$path"
done < <(git -C "$ROOT" ls-files | "$FILTER" --explain 2> /dev/null)
cases=$((cases + 1))
if output="$(OWNRMM_WORKSPACE_ROOT="$OPS_ONLY" "$ROOT/scripts/check-workflows.sh" 2>&1)"; then
  echo "ok    the workflow check reads only files that start the ops job"
else
  failures=$((failures + 1))
  echo "FAIL  the workflow check reads only files that start the ops job; it failed in a tree of those alone:"
  printf '      %s\n' "${output//$'\n'/$'\n'      }"
fi

echo
if [[ "$failures" -gt 0 ]]; then
  echo "$failures of $cases cases FAILED."
  exit 1
fi
echo "All $cases cases passed."
