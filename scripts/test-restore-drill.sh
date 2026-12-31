#!/usr/bin/env bash
# Offline and (when PostgreSQL 18 tools are available) live end-to-end tests for
# `deploy/restore-drill.sh` (`P6.3c`, `MT-320`..`MT-323`).
#
# Always runs offline argument validation, symlink/injection-safe sealing-key parsing,
# non-custom SQL dump refusal, permission checks, and RPO anchor comparison checks
# (suitable for CI's `ops` job with zero PostgreSQL required).
#
# When PostgreSQL 18+ `initdb`/`pg_ctl`/`pg_dump`/`pg_restore` and built binaries (or
# `cargo`) are available — or when `OWNRMM_RESTORE_DRILL_FULL_REQUIRED=1` is set — also
# executes the full two-cluster isolated `--self-contained --run-negative-checks` drill!
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DRILL="$ROOT/deploy/restore-drill.sh"
umask 077

SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-test-restore-drill.XXXXXX")"
chmod 0700 "$SCRATCH"
trap 'rm -rf "$SCRATCH"' EXIT

cases=0
failures=0

pass_case() {
  cases=$((cases + 1))
  echo "ok    $1"
}

fail_case() {
  cases=$((cases + 1))
  failures=$((failures + 1))
  echo "FAIL  $1" >&2
  shift
  for line in "$@"; do
    echo "      $line" >&2
  done
}

expect_exit() {
  local label="$1" want="$2"
  shift 2
  local out err rc
  out="$SCRATCH/out"
  err="$SCRATCH/err"
  set +e
  "$@" > "$out" 2> "$err"
  rc=$?
  set -e
  if [[ "$rc" == "$want" ]]; then
    pass_case "$label"
  else
    fail_case "$label" "wanted exit $want, got $rc" "stderr: $(cat "$err")"
  fi
}

# Prepare fixtures for offline checks.
KEY_DIR="$SCRATCH/keys"
mkdir -p "$KEY_DIR"
chmod 0700 "$KEY_DIR"
GOOD_KEY_FILE="$KEY_DIR/sealing.env"
(umask 077 && printf 'OWNRMM_SEALING_KEYS=1:%s\n' "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a" > "$GOOD_KEY_FILE")

BAD_PERMS_DIR="$SCRATCH/keys-open"
mkdir -p "$BAD_PERMS_DIR"
chmod 0755 "$BAD_PERMS_DIR"
BAD_PERMS_KEY="$BAD_PERMS_DIR/sealing.env"
printf 'OWNRMM_SEALING_KEYS=1:%s\n' "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a" > "$BAD_PERMS_KEY"
chmod 0644 "$BAD_PERMS_KEY"

INJECT_MARKER="$SCRATCH/pwned"
INJECT_KEY="$KEY_DIR/inject.env"
# shellcheck disable=SC2016
(umask 077 && printf 'OWNRMM_SEALING_KEYS=1:$(touch %s)\n' "$INJECT_MARKER" > "$INJECT_KEY")

UNKNOWN_KEY="$KEY_DIR/unknown.env"
(umask 077 && printf 'PATH=/tmp/evil\nOWNRMM_SEALING_KEYS=1:%s\n' "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a" > "$UNKNOWN_KEY")

BIG_KEY="$KEY_DIR/big.env"
(umask 077 && python3 -c 'print("#" * 4200)' > "$BIG_KEY")

PLAIN_SQL_DUMP="$SCRATCH/plain.sql"
printf '\\! touch %s\nSELECT 1;\n' "$INJECT_MARKER" > "$PLAIN_SQL_DUMP"

ANCHOR_A="$SCRATCH/anchor-a.json"
ANCHOR_B="$SCRATCH/anchor-b.json"
ANCHOR_REGRESSED="$SCRATCH/anchor-regressed.json"
cat > "$ANCHOR_A" << 'JSON'
{"captured_at_ms":1800000000000,"chains":[{"chain":"platform","entries":3,"head_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"chain":"tenant:11111111-1111-4111-8111-111111111111","entries":2,"head_hex":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],"version":1}
JSON
cat > "$ANCHOR_B" << 'JSON'
{"captured_at_ms":1800000090000,"chains":[{"chain":"platform","entries":5,"head_hex":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},{"chain":"tenant:11111111-1111-4111-8111-111111111111","entries":3,"head_hex":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},{"chain":"tenant:22222222-2222-4222-8222-222222222222","entries":4,"head_hex":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}],"version":1}
JSON
cat > "$ANCHOR_REGRESSED" << 'JSON'
{"captured_at_ms":1800000090000,"chains":[{"chain":"platform","entries":2,"head_hex":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},{"chain":"tenant:11111111-1111-4111-8111-111111111111","entries":2,"head_hex":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}],"version":1}
JSON

SYMLINK_KEY="$SCRATCH/key-link.env"
ln -s "$GOOD_KEY_FILE" "$SYMLINK_KEY"
SYMLINK_DUMP="$SCRATCH/dump-link.dump"
ln -s "$PLAIN_SQL_DUMP" "$SYMLINK_DUMP"

# MT-323.5. Missing evidence must fail before archive inspection. Supply a nonempty
# placeholder for unrelated offline cases so each still reaches its own guard.
GRANTS="$SCRATCH/source.grants"
printf 'fixture\n' > "$GRANTS"
: > "$SCRATCH/empty"
ln -s "$GRANTS" "$SCRATCH/link"
mkfifo "$SCRATCH/fifo"
artifact=("$DRILL" --dump "$PLAIN_SQL_DUMP" --anchor "$ANCHOR_A" --sealing-keys-file "$GOOD_KEY_FILE")
expect_exit "missing --source-grants" 2 "${artifact[@]}"
for invalid in absent empty link fifo .; do
  expect_exit "invalid --source-grants ($invalid)" 2 "${artifact[@]}" --source-grants "$SCRATCH/$invalid"
done
expect_exit "duplicate --source-grants" 2 "${artifact[@]}" --source-grants "$GRANTS" --source-grants "$GRANTS"
expect_exit "external evidence forbidden on synthetic source" 2 "$DRILL" --self-contained --source-grants "$GRANTS"

# 1. Offline argument & security refusal checks (always run).
expect_exit "missing required flags exits 2" 2 "$DRILL"
expect_exit "--self-contained combined with --dump exits 2" 2 "$DRILL" --self-contained --dump "$PLAIN_SQL_DUMP"
expect_exit "invalid --max-anchor-age-secs=0 exits 2" 2 "$DRILL" --self-contained --max-anchor-age-secs 0
expect_exit "non-canonical --max-anchor-age-secs=01 exits 2" 2 "$DRILL" --self-contained --max-anchor-age-secs 01
expect_exit "oversized --max-anchor-age-secs exits 2" 2 "$DRILL" --self-contained --max-anchor-age-secs 31536001
expect_exit "invalid --min-sealed-rows=0 exits 2" 2 "$DRILL" --self-contained --min-sealed-rows 0
expect_exit "unpaired --synthetic-sealed-check exits 2" 2 "$DRILL" --self-contained --synthetic-sealed-check "alert_routes.secret_sealed:11111111-1111-4111-8111-111111111111"
expect_exit "symlink --dump refused (exit 2)" 2 "$DRILL" --dump "$SYMLINK_DUMP" --source-grants "$GRANTS" --anchor "$ANCHOR_A" --sealing-keys-file "$GOOD_KEY_FILE"
expect_exit "symlink --sealing-keys-file refused (exit 2)" 2 "$DRILL" --dump "$PLAIN_SQL_DUMP" --source-grants "$GRANTS" --anchor "$ANCHOR_A" --sealing-keys-file "$SYMLINK_KEY"
expect_exit "shell-injection --sealing-keys-file refused (exit 2)" 2 "$DRILL" --dump "$PLAIN_SQL_DUMP" --source-grants "$GRANTS" --anchor "$ANCHOR_A" --sealing-keys-file "$INJECT_KEY"
if [[ -e "$INJECT_MARKER" ]]; then
  fail_case "shell-injection marker must not be executed" "marker $INJECT_MARKER exists!"
else
  pass_case "shell-injection in sealing-keys-file did not execute"
fi
expect_exit "unknown variable in --sealing-keys-file refused (exit 2)" 2 "$DRILL" --dump "$PLAIN_SQL_DUMP" --source-grants "$GRANTS" --anchor "$ANCHOR_A" --sealing-keys-file "$UNKNOWN_KEY"
expect_exit "oversized --sealing-keys-file refused (exit 2)" 2 "$DRILL" --dump "$PLAIN_SQL_DUMP" --source-grants "$GRANTS" --anchor "$ANCHOR_A" --sealing-keys-file "$BIG_KEY"
expect_exit "--check-perms rejects world-readable key file (exit 1)" 1 "$DRILL" --dump "$PLAIN_SQL_DUMP" --source-grants "$GRANTS" --anchor "$ANCHOR_A" --sealing-keys-file "$BAD_PERMS_KEY" --check-perms

# Plain SQL dump with `\!` meta-command must be refused fail-closed without executing `\!`.
if command -v pg_restore > /dev/null 2>&1; then
  expect_exit "plain SQL dump (with \\!) refused fail-closed (exit 1)" 1 "$DRILL" --dump "$PLAIN_SQL_DUMP" --source-grants "$GRANTS" --anchor "$ANCHOR_A" --sealing-keys-file "$GOOD_KEY_FILE"
  if [[ -e "$INJECT_MARKER" ]]; then
    fail_case "plain SQL \\! meta-command must not execute" "marker $INJECT_MARKER exists!"
  else
    pass_case "plain SQL \\! meta-command did not execute"
  fi
fi

# 1b. Static security invariants on deploy/restore-drill.sh (`TM-48`, `TM-34`, `TM-53`, `SR-038`):
#     Unix-domain socket ONLY (zero TCP listener, zero `-A trust`), mode-0700 socket dir/perms,
#     and non-superuser `ownrmm_migration --no-owner --role=ownrmm_owner` for every `pg_restore`.
if grep -Eq -- '-A[[:space:]]+trust|listen_addresses=127\.0\.0\.1|PGUSER=postgres[[:space:]]*\\?$' "$DRILL"; then
  fail_case "restore-drill.sh must not use -A trust, TCP listen_addresses=127.0.0.1, or superuser pg_restore"
else
  pass_case "restore-drill.sh has zero -A trust, zero TCP listen_addresses, and zero superuser pg_restore"
fi
# shellcheck disable=SC2016 # matching the literal variable name in restore-drill.sh
if grep -qF "listen_addresses = ''" "$DRILL" \
  && grep -qF "unix_socket_permissions = 0700" "$DRILL" \
  && grep -qF 'chmod 0700 "$sock_dir"' "$DRILL" \
  && grep -qF -- "-A scram-sha-256" "$DRILL"; then
  pass_case "restore-drill.sh enforces Unix-socket-only (listen_addresses=''), 0700 socket dir/perms, and SCRAM-SHA-256"
else
  fail_case "restore-drill.sh missing Unix-socket-only, 0700 socket dir/perms, or SCRAM-SHA-256 hardening"
fi
if grep -qF -- "PGUSER=ownrmm_migration" "$DRILL" \
  && grep -qF -- "pg_restore --schema=app --no-owner --role=ownrmm_owner" "$DRILL"; then
  pass_case "restore-drill.sh runs pg_restore as non-superuser ownrmm_migration --no-owner --role=ownrmm_owner"
else
  fail_case "restore-drill.sh must run pg_restore as non-superuser ownrmm_migration --no-owner --role=ownrmm_owner"
fi

# 2. Offline RPO anchor comparison checks (`MT-323.2`).
RPO_OUT="$SCRATCH/rpo.out"
if "$DRILL" --rpo-only --anchor "$ANCHOR_A" --reference-anchor "$ANCHOR_B" > "$RPO_OUT" 2> "$SCRATCH/rpo.err"; then
  if grep -q '^rpo_time_secs=90$' "$RPO_OUT" \
    && grep -q '^rpo_entries_lost=7$' "$RPO_OUT" \
    && grep -q '^rpo_tenants_missing_from_backup=1$' "$RPO_OUT"; then
    pass_case "RPO calculation counts elapsed seconds, entries lost across existing + new tenants, and missing tenants"
  else
    fail_case "RPO calculation values mismatch" "$(cat "$RPO_OUT")"
  fi
else
  fail_case "RPO calculation failed unexpectedly" "$(cat "$SCRATCH/rpo.err")"
fi
expect_exit "swapped reference/backup anchors refused (exit 2)" 2 "$DRILL" --rpo-only --anchor "$ANCHOR_B" --reference-anchor "$ANCHOR_A"
expect_exit "regressed chain count in reference anchor refused (exit 2)" 2 "$DRILL" --rpo-only --anchor "$ANCHOR_A" --reference-anchor "$ANCHOR_REGRESSED"

# 3. Full live PostgreSQL 18 self-contained drill + all 4 negative checks (when PG 18 tools exist).
HAS_PG18=false
if command -v initdb > /dev/null 2>&1 && command -v pg_ctl > /dev/null 2>&1 && command -v pg_dump > /dev/null 2>&1 && command -v pg_restore > /dev/null 2>&1; then
  PG_MAJ="$(pg_dump --version | python3 -c 'import re,sys; m=re.search(r"\b(\d+)\.\d+", sys.stdin.read()); print(m.group(1) if m else "0")')"
  if [[ "$PG_MAJ" -ge 18 ]]; then
    HAS_PG18=true
  fi
fi

if [[ "$HAS_PG18" == true ]]; then
  SUMMARY="$SCRATCH/drill-summary.txt"
  if "$DRILL" --self-contained --run-negative-checks --summary-file "$SUMMARY" | tee "$SCRATCH/proof"; then
    for proof in 'app permissions match' 'create permissions match' 'portable permissions match' \
      'previous app restore refused' 'previous create restore refused' 'column drift refused' \
      'artifact evidence mismatch refused' 'populated target and PUBLIC default drift refused' \
      'verified compiled policy compression' 'automatic rewind refused' 'fresh sign-in and revocation verified'; do
      if grep -qF "ok: $proof" "$SCRATCH/proof"; then
        pass_case "$proof"
      else
        fail_case "missing proof: $proof"
      fi
    done
    if grep -q '^permission_entries=[1-9][0-9]*$' "$SUMMARY" \
      && grep -q '^rto_total_ms=[1-9][0-9]*$' "$SUMMARY" \
      && grep -q '^rpo_tenants_missing_from_backup=1$' "$SUMMARY" \
      && grep -q '^rpo_entries_lost=[1-9][0-9]*$' "$SUMMARY"; then
      pass_case "full isolated PG 18 self-contained restore drill + all 4 negative checks"
    else
      fail_case "full restore drill summary missing expected RPO/RTO metrics" "$(cat "$SUMMARY")"
    fi
  else
    fail_case "full isolated PG 18 self-contained restore drill failed"
  fi
elif [[ "${OWNRMM_RESTORE_DRILL_FULL_REQUIRED:-0}" == "1" ]]; then
  fail_case "OWNRMM_RESTORE_DRILL_FULL_REQUIRED=1 but PostgreSQL 18 tools are not on PATH"
else
  echo "skip  full live PG 18 self-contained drill (local initdb/pg_ctl 18 not installed on this runner)"
fi

echo ""
echo "test-restore-drill.sh: $cases cases, $failures failures"
[[ "$failures" == "0" ]]
