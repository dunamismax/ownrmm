#!/usr/bin/env bash
set -euo pipefail

# Checks that CI's test database is the PostgreSQL its image line records.
#
# .github/workflows/ci.yml names the PostgreSQL service by the digest of its
# image, with the server version that digest runs in a comment on the same
# line, once in each job that has the service. This fails when the server
# OWNRMM_TEST_DATABASE_URL names is another version (a digest that runs another
# server, or a record nobody updated), and when two jobs' lines differ, since
# those jobs would then test against two servers.
#
#   OWNRMM_TEST_DATABASE_URL=postgres://... scripts/ci-postgres-version.sh
#
# It needs psql. Each job with the service runs it before the tests that use
# the database. scripts/test-ci-postgres-version.sh proves it fails when it
# should. OWNRMM_WORKSPACE_ROOT points this script at another copy of the
# repository; only that test sets it.

ROOT="${OWNRMM_WORKSPACE_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$ROOT"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

workflow=.github/workflows/ci.yml
url="${OWNRMM_TEST_DATABASE_URL:-}"
[[ -n "$url" ]] || fail "OWNRMM_TEST_DATABASE_URL is not set"

# Each line as `digest version`. scripts/check-workflows.sh holds the line's
# form: `image: name@sha256:<digest> # 1.2.3`.
recorded="$(awk '$1 == "image:" && $2 ~ /^postgres@sha256:/ { print $2, $4 }' "$workflow" | sort -u)"
[[ -n "$recorded" ]] || fail "$workflow names no PostgreSQL image by digest"
if [[ "$(grep -c . <<< "$recorded")" -ne 1 ]]; then
  fail "the jobs of $workflow name different PostgreSQL images, and would test against different servers: ${recorded//$'\n'/, }"
fi
read -r _ want <<< "$recorded"
# PostgreSQL 18 alone (D-4): a move to another major version is a decision, not a new digest.
[[ "$want" == 18.* ]] || fail "$workflow records PostgreSQL '$want' beside its image, which is not a version of PostgreSQL 18"

got="$(psql "$url" -At -c 'show server_version')"
echo "PostgreSQL $got (the image line records $want)"
# A packaged server can add its build after the version: `18.7 (Debian 18.7-1.pgdg13+1)`.
[[ "$got" == "$want" || "$got" == "$want "* ]] \
  || fail "the test database runs PostgreSQL '$got', but $workflow records $want beside its image"
