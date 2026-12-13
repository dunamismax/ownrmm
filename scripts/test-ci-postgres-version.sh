#!/usr/bin/env bash
set -euo pipefail

# Proves scripts/ci-postgres-version.sh fails when it should. Each case writes
# a small workflow to a scratch directory and answers for the database with a
# stand-in `psql` that prints one version, so no database is needed. It runs
# offline in a second.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK="$ROOT/scripts/ci-postgres-version.sh"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-ci-postgres-version.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT

cases=0
failures=0

DIGEST_A="sha256:$(printf '%064d' 0 | tr 0 a)"
DIGEST_B="sha256:$(printf '%064d' 0 | tr 0 b)"

# A stand-in psql: prints the version the case chose, or fails as a database
# that cannot be reached does.
mkdir -p "$SCRATCH/bin"
cat > "$SCRATCH/bin/psql" << 'PSQL'
#!/usr/bin/env bash
if [[ "$OWNRMM_TEST_SERVER_VERSION" == unreachable ]]; then
  echo "psql: error: connection refused" >&2
  exit 2
fi
printf '%s\n' "$OWNRMM_TEST_SERVER_VERSION"
PSQL
chmod +x "$SCRATCH/bin/psql"

# Writes a workflow with one service for each `digest version` pair given.
workflow_with() {
  local work="$SCRATCH/case-$cases" pair number=0
  mkdir -p "$work/.github/workflows"
  {
    echo "jobs:"
    for pair in "$@"; do
      number=$((number + 1))
      printf '  job%s:\n    services:\n      postgres:\n        # A comment that says image: postgres:17 pins nothing.\n        image: postgres@%s # %s\n' \
        "$number" "${pair%% *}" "${pair#* }"
    done
    printf '      cache:\n        image: example/cache@%s # 8.2.1\n' "$DIGEST_B"
  } > "$work/.github/workflows/ci.yml"
  echo "$work"
}

# expect pass|fail LABEL SERVER_VERSION FRAGMENT PAIR...
expect() {
  local want="$1" label="$2" server="$3" fragment="$4" work output status=0
  shift 4
  cases=$((cases + 1))
  work="$(workflow_with "$@")"
  output="$(PATH="$SCRATCH/bin:$PATH" OWNRMM_WORKSPACE_ROOT="$work" OWNRMM_TEST_SERVER_VERSION="$server" \
    OWNRMM_TEST_DATABASE_URL="${URL-postgres://localhost/ownrmm_test}" "$CHECK" 2>&1)" || status=$?
  if [[ "$want" == pass && "$status" -eq 0 ]] && grep -Fq -- "$fragment" <<< "$output"; then
    echo "ok    passes: $label"
  elif [[ "$want" == fail && "$status" -ne 0 ]] && grep -Fq -- "$fragment" <<< "$output"; then
    echo "ok    refused: $label"
  else
    failures=$((failures + 1))
    echo "FAIL  should $want with '$fragment': $label (exit status $status)"
    printf '      %s\n' "${output//$'\n'/$'\n'      }"
  fi
}

expect pass "the server is the version recorded" "18.7" "PostgreSQL 18.7 (the image line records 18.7)" "$DIGEST_A 18.7"
expect pass "a packaged server that adds its build after the version" "18.7 (Debian 18.7-1.pgdg13+1)" "the image line records 18.7" "$DIGEST_A 18.7"
expect pass "two jobs with the same line" "18.7" "the image line records 18.7" "$DIGEST_A 18.7" "$DIGEST_A 18.7"

expect fail "the server is a later minor version than the record" "18.8" "runs PostgreSQL '18.8'" "$DIGEST_A 18.7"
expect fail "a version that only begins with the record" "18.70" "runs PostgreSQL '18.70'" "$DIGEST_A 18.7"
expect fail "two jobs pinned to different digests" "18.7" "name different PostgreSQL images" "$DIGEST_A 18.7" "$DIGEST_B 18.7"
expect fail "two jobs that record different versions for one digest" "18.7" "name different PostgreSQL images" "$DIGEST_A 18.7" "$DIGEST_A 18.8"
expect fail "a record of another major version, even when the server agrees" "19.1" "not a version of PostgreSQL 18" "$DIGEST_A 19.1"
expect fail "no PostgreSQL image in the workflow" "18.7" "names no PostgreSQL image by digest"
expect fail "a database that cannot be reached" "unreachable" "connection refused" "$DIGEST_A 18.7"
URL="" expect fail "no database named" "18.7" "OWNRMM_TEST_DATABASE_URL is not set" "$DIGEST_A 18.7"

# The workflow as it is: every job with the service names one image, so the
# check gets as far as asking the database.
cases=$((cases + 1))
if output="$(PATH="$SCRATCH/bin:$PATH" OWNRMM_TEST_SERVER_VERSION=unreachable \
  OWNRMM_TEST_DATABASE_URL=postgres://localhost/ownrmm_test "$CHECK" 2>&1)"; then
  failures=$((failures + 1))
  echo "FAIL  the stand-in database should have refused"
elif grep -Fq "connection refused" <<< "$output"; then
  echo "ok    the workflow's own image lines agree with each other"
else
  failures=$((failures + 1))
  echo "FAIL  the workflow's own image lines agree with each other"
  printf '      %s\n' "${output//$'\n'/$'\n'      }"
fi

echo
if [[ "$failures" -gt 0 ]]; then
  echo "$failures of $cases cases FAILED."
  exit 1
fi
echo "All $cases cases passed."
