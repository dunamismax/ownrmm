#!/usr/bin/env bash
# End-to-end disposable demonstration of P1.9b isolated recovery:
#   1. Q-48 sealing-key separation (separate 0700/0600 key directory outside /etc & DB backup;
#      verified with deploy/check-backup-separation.sh and wrong-key refusal via `sealing verify`).
#   2. TM-33 / Q-17 independent audit-chain heads captured from the exact same `pg_dump --snapshot`
#      transaction (`ownrmm-cli backup snapshot`), verified against the restored database.
#   3. TM-53 quarantine of a restored instance:
#      - Automatic rewind detection via out-of-database `OWNRMM_STATE_DIR/audit-watermark.json`
#        (server exits 3, latches `quarantine.json`, binds neither listener, `/healthz` unanswered).
#      - Fresh-host armed quarantine (`ownrmm-cli restore arm-quarantine`), mechanical release gates
#        (`restore release` blocked until `restore quarantine-db`, valid sealing keys, intact chains
#        and matching anchor), offline withdrawal (`restore revoke-device`), and post-release proof
#        that pre-backup sessions fail (401), restored jobs are `lost` with erased secrets, revoked
#        devices stay revoked, and fresh sign-in decrypts the TOTP seed using the separately restored
#        sealing key.
#
# Runs entirely on disposable local PostgreSQL 18 clusters and temporary directories; touches no
# live server, database, or secret.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

die() {
  echo "ERROR: $*" >&2
  exit 1
}
step() { printf '\n== %s\n' "$*"; }

for tool in initdb pg_ctl psql pg_dump pg_restore openssl curl tar cargo python3; do
  command -v "$tool" > /dev/null || die "required tool not found on PATH: $tool"
done

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
WORK="$(mktemp -d "${TMP_BASE}/ownrmm-p19b-rehearsal.XXXXXX")"
PG1_DATA="$WORK/pg1-data"
PG2_DATA="$WORK/pg2-data"
PG1_SOCK="$WORK/pg1-sock"
PG2_SOCK="$WORK/pg2-sock"
SERVER_PID=""

cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill -TERM "$SERVER_PID" 2> /dev/null || true
    wait "$SERVER_PID" 2> /dev/null || true
  fi
  if [[ -d "$PG1_DATA" ]]; then
    pg_ctl -D "$PG1_DATA" -m immediate stop > /dev/null 2>&1 || true
  fi
  if [[ -d "$PG2_DATA" ]]; then
    pg_ctl -D "$PG2_DATA" -m immediate stop > /dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

totp_now() {
  # RFC 6238 SHA-1 6-digit TOTP from base32 seed via stdin (never on argv).
  python3 -c '
import base64, hashlib, hmac, struct, sys, time
seed = sys.stdin.read().strip().upper()
pad = "=" * ((8 - len(seed) % 8) % 8)
key = base64.b32decode(seed + pad)
counter = int(time.time()) // 30
digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
off = digest[-1] & 0x0f
code = (struct.unpack(">I", digest[off:off+4])[0] & 0x7fffffff) % 1_000_000
print(f"{code:06d}")
'
}

start_pg_cluster() {
  local data_dir="$1" sock_dir="$2" port="$3" log_file="$4"
  mkdir -p "$sock_dir"
  chmod 0700 "$sock_dir"
  initdb -D "$data_dir" -A trust -U postgres --encoding=UTF8 --locale=C > "$log_file" 2>&1
  pg_ctl -D "$data_dir" -l "$log_file" \
    -o "-k $sock_dir -h 127.0.0.1 -p $port -c listen_addresses=127.0.0.1" \
    start > /dev/null
}

provision_ownrmm_db() {
  local port="$1" web_pass="$2" mig_pass="$3"
  # Provision using the repository's own cluster.sql and database.sql (exact host 3-role layout).
  sed \
    -e "s/{db}/ownrmm/g" \
    -e "s/{web_password}/$web_pass/g" \
    -e "s/{migration_password}/$mig_pass/g" \
    "$ROOT/crates/ownrmm-db/provision/cluster.sql" \
    | psql -h 127.0.0.1 -p "$port" -U postgres -d postgres -v ON_ERROR_STOP=1 -q
  sed -e "s/{db}/ownrmm/g" "$ROOT/crates/ownrmm-db/provision/database.sql" \
    | psql -h 127.0.0.1 -p "$port" -U postgres -d ownrmm -v ON_ERROR_STOP=1 -q
}

wait_for_healthz() {
  local port="$1" mark="$2"
  for _ in $(seq 1 60); do
    if curl -fsS -H "x-ownrmm-proxy: $mark" -H "x-ownrmm-client-address: 127.0.0.1" \
      "http://127.0.0.1:$port/healthz" > /dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  die "server on port $port did not become healthy"
}

step "1. Build ownrmm-server and ownrmm-cli"
cargo build -p ownrmm-server -p ownrmm-cli --locked > /dev/null
SERVER_BIN="$ROOT/target/debug/ownrmm-server"
CLI_BIN="$ROOT/target/debug/ownrmm-cli"

step "2. Start disposable PostgreSQL 18 source cluster and provision ownrmm"
PG1_PORT="$(free_port)"
WEB_PASS="disp-web-$(openssl rand -hex 12)"
MIG_PASS="disp-mig-$(openssl rand -hex 12)"
start_pg_cluster "$PG1_DATA" "$PG1_SOCK" "$PG1_PORT" "$WORK/pg1.log"
provision_ownrmm_db "$PG1_PORT" "$WEB_PASS" "$MIG_PASS"

WEB1_URL="postgres://ownrmm_web:${WEB_PASS}@127.0.0.1:${PG1_PORT}/ownrmm"
MIG1_URL="postgres://ownrmm_migration:${MIG_PASS}@127.0.0.1:${PG1_PORT}/ownrmm"
OWNRMM_MIGRATION_DATABASE_URL="$MIG1_URL" "$SERVER_BIN" migrate > /dev/null 2>&1

step "3. Create separate Q-48 sealing-key file outside config/backup tree"
KEYS_DIR="$WORK/var-lib-ownrmm-keys"
ETC_DIR="$WORK/etc-web-apps-ownrmm"
BACKUP_DIR="$WORK/backup"
STATE1_DIR="$WORK/state1"
mkdir -p "$KEYS_DIR" "$ETC_DIR" "$BACKUP_DIR" "$STATE1_DIR"
chmod 0700 "$KEYS_DIR" "$ETC_DIR" "$STATE1_DIR"

SEALING_HEX="$(openssl rand -hex 32)"
WRONG_HEX="$(openssl rand -hex 32)"
KEY_FILE="$KEYS_DIR/sealing.env"
(umask 077 && printf 'OWNRMM_SEALING_KEYS=1:%s\n' "$SEALING_HEX" > "$KEY_FILE")
MARKER_FILE="$WORK/marker.txt"
(umask 077 && printf '%s\n' "$SEALING_HEX" > "$MARKER_FILE")

AGENT_MARK="disp-agent-mark-$(openssl rand -hex 16)"
OP_MARK="disp-operator-mark-$(openssl rand -hex 16)"
(umask 077 && printf 'OWNRMM_AGENT_ORIGIN=agent.example.test\nOWNRMM_OPERATOR_ORIGIN=https://rmm.example.test\n' > "$ETC_DIR/server.env")

step "4. Bootstrap disposable operator, sign in, create tenant/site/device/queued-secret-job"
BOOT_FILE="$WORK/bootstrap.txt"
(umask 077 && OWNRMM_DATABASE_URL="$WEB1_URL" OWNRMM_SEALING_KEYS="1:$SEALING_HEX" \
  "$CLI_BIN" bootstrap admin@example.test "Disposable Admin" > "$BOOT_FILE")
ADMIN_PASS="$(awk '/^Password \(shown once\):/ {print $NF}' "$BOOT_FILE")"
ADMIN_TOTP_SEED="$(awk '/^TOTP secret \(shown once\):/ {print $NF}' "$BOOT_FILE")"
rm -f "$BOOT_FILE"
[[ -n "$ADMIN_PASS" && -n "$ADMIN_TOTP_SEED" ]] || die "failed to parse disposable bootstrap output"

AGENT_PORT="$(free_port)"
OP_PORT="$(free_port)"
OWNRMM_DATABASE_URL="$WEB1_URL" \
  OWNRMM_AGENT_LISTEN="127.0.0.1:$AGENT_PORT" \
  OWNRMM_OPERATOR_LISTEN="127.0.0.1:$OP_PORT" \
  OWNRMM_AGENT_PROXY_SECRET="$AGENT_MARK" \
  OWNRMM_OPERATOR_PROXY_SECRET="$OP_MARK" \
  OWNRMM_OPERATOR_ORIGIN="https://rmm.example.test" \
  OWNRMM_AGENT_ORIGIN="agent.example.test" \
  OWNRMM_SEALING_KEYS="1:$SEALING_HEX" \
  OWNRMM_STATE_DIR="$STATE1_DIR" \
  "$SERVER_BIN" serve 2> "$WORK/server1.log" &
SERVER_PID=$!
wait_for_healthz "$OP_PORT" "$OP_MARK"

# Sign in via operator API (creates an active session in app.sessions + platform audit entry).
TOTP_CODE="$(printf '%s' "$ADMIN_TOTP_SEED" | totp_now)"
HEADERS_FILE="$WORK/signin-headers.txt"
SIGNIN_STATUS="$(curl -sS -o "$WORK/signin.json" -D "$HEADERS_FILE" -w '%{http_code}' \
  -H "x-ownrmm-proxy: $OP_MARK" \
  -H "x-ownrmm-client-address: 127.0.0.1" \
  -H "origin: https://rmm.example.test" \
  -H "content-type: application/json" \
  -d "{\"email\":\"admin@example.test\",\"password\":\"$ADMIN_PASS\",\"totp\":\"$TOTP_CODE\"}" \
  "http://127.0.0.1:$OP_PORT/api/v1/session")"
[[ "$SIGNIN_STATUS" == "200" ]] || die "sign-in failed with status $SIGNIN_STATUS"
SESSION_COOKIE="$(awk 'tolower($1)=="set-cookie:" {sub(/\r$/,""); sub(/^[^:]+:[[:space:]]*/,""); sub(/;.*$/,""); print; exit}' "$HEADERS_FILE")"
[[ "$SESSION_COOKIE" == __Host-ownrmm_session=* ]] || die "no session cookie returned"

# Create tenant, site, enrollment token, enroll a device, and queue an ad-hoc job with a secret parameter.
TENANT_ID="$(curl -fsS \
  -H "x-ownrmm-proxy: $OP_MARK" -H "x-ownrmm-client-address: 127.0.0.1" \
  -H "origin: https://rmm.example.test" -H "cookie: $SESSION_COOKIE" \
  -H "content-type: application/json" \
  -d '{"name":"Disposable Clinic","signed_script_mode":false}' \
  "http://127.0.0.1:$OP_PORT/api/v1/tenants" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

SITE_ID="$(curl -fsS \
  -H "x-ownrmm-proxy: $OP_MARK" -H "x-ownrmm-client-address: 127.0.0.1" \
  -H "origin: https://rmm.example.test" -H "cookie: $SESSION_COOKIE" \
  -H "content-type: application/json" \
  -d '{"name":"Lab"}' \
  "http://127.0.0.1:$OP_PORT/api/v1/tenants/$TENANT_ID/sites" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# Create enrollment token (verifies token route) and seed one synthetic device for this tenant/site.
curl -fsS \
  -H "x-ownrmm-proxy: $OP_MARK" -H "x-ownrmm-client-address: 127.0.0.1" \
  -H "origin: https://rmm.example.test" -H "cookie: $SESSION_COOKIE" \
  -H "content-type: application/json" \
  -d "{\"site_id\":\"$SITE_ID\",\"lifetime_s\":null,\"max_uses\":1}" \
  "http://127.0.0.1:$OP_PORT/api/v1/tenants/$TENANT_ID/enrollment-tokens" > /dev/null

DEVICE_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
DEV_KEY_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
DEV_PUB_HEX="$(openssl rand -hex 32)"
psql -h 127.0.0.1 -p "$PG1_PORT" -U postgres -d ownrmm -v ON_ERROR_STOP=1 -q -c "
  INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname, os_family, arch, agent_version)
  VALUES ('$DEVICE_ID', '$TENANT_ID', '$SITE_ID', now(), 'lab-01', 'windows', 'x86_64', '0.1.0');
  INSERT INTO app.device_keys (id, tenant_id, device_id, public_key, created_at)
  VALUES ('$DEV_KEY_ID', '$TENANT_ID', '$DEVICE_ID', decode('$DEV_PUB_HEX', 'hex'), now());
"

# Queue an ad-hoc job carrying a secret parameter (sealed in jobs.secret_env_sealed).
REQ_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
JOB_ID="$(curl -fsS \
  -H "x-ownrmm-proxy: $OP_MARK" -H "x-ownrmm-client-address: 127.0.0.1" \
  -H "origin: https://rmm.example.test" -H "cookie: $SESSION_COOKIE" \
  -H "content-type: application/json" \
  -d "{\"request_id\":\"$REQ_ID\",\"device_ids\":[\"$DEVICE_ID\"],\"interpreter\":\"powershell\",\"body\":\"Write-Output hi\",\"args\":[],\"env\":{\"API_KEY\":\"disposable-job-secret\"},\"secret_env\":[\"API_KEY\"],\"stdin\":null,\"timeout_s\":60,\"output_cap_bytes\":4096,\"expires_in_s\":null}" \
  "http://127.0.0.1:$OP_PORT/api/v1/tenants/$TENANT_ID/jobs/ad-hoc" | python3 -c 'import json,sys; print(json.load(sys.stdin)["jobs"][0]["id"])')"
[[ -n "$JOB_ID" ]] || die "failed to queue disposable job"

step "5. Capture synchronized pg_dump --snapshot backup + independent audit anchor"
DUMP_FILE="$BACKUP_DIR/ownrmm.dump"
ANCHOR_FILE="$WORK/offhost-anchor.json"
ETC_ARCHIVE="$BACKUP_DIR/etc-web-apps.tar.gz"
OWNRMM_MIGRATION_DATABASE_URL="$MIG1_URL" "$CLI_BIN" backup snapshot "$DUMP_FILE" "$ANCHOR_FILE"
tar -czf "$ETC_ARCHIVE" -C "$WORK" "etc-web-apps-ownrmm"

# Verify Q-48 separation: neither backup archive nor DB dump contains the sealing key path or key bytes.
"$ROOT/deploy/check-backup-separation.sh" \
  --key-path "$KEY_FILE" \
  --check-perms \
  --archive "$ETC_ARCHIVE" \
  --archive "$DUMP_FILE" \
  --marker-file "$MARKER_FILE"

step "6. Advance live DB past snapshot, then prove automatic TM-53 rewind quarantine"
# Create a second operator after the backup snapshot so platform_audit_chain_head advances.
curl -fsS \
  -H "x-ownrmm-proxy: $OP_MARK" -H "x-ownrmm-client-address: 127.0.0.1" \
  -H "origin: https://rmm.example.test" -H "cookie: $SESSION_COOKIE" \
  -H "content-type: application/json" \
  -d '{"email":"postbackup@example.test","display_name":"Post Backup","is_super_admin":false,"setup_lifetime_s":null}' \
  "http://127.0.0.1:$OP_PORT/api/v1/operators" > /dev/null

# Stop server cleanly so audit-watermark.json flushes the post-backup platform head.
kill -TERM "$SERVER_PID"
wait "$SERVER_PID"
SERVER_PID=""

# Rewind pg1's database to the earlier snapshot WITHOUT manually arming quarantine!
psql -h 127.0.0.1 -p "$PG1_PORT" -U postgres -d ownrmm -v ON_ERROR_STOP=1 -q -c "DROP SCHEMA app CASCADE;"
PGHOST=127.0.0.1 PGPORT="$PG1_PORT" PGUSER=ownrmm_migration PGPASSWORD="$MIG_PASS" \
  pg_restore -d ownrmm --role=ownrmm_owner --no-comments --exit-on-error "$DUMP_FILE"

# Starting ownrmm-server with the existing STATE1_DIR MUST detect rewind, exit 3, and bind neither port!
set +e
OWNRMM_DATABASE_URL="$WEB1_URL" \
  OWNRMM_AGENT_LISTEN="127.0.0.1:$AGENT_PORT" \
  OWNRMM_OPERATOR_LISTEN="127.0.0.1:$OP_PORT" \
  OWNRMM_AGENT_PROXY_SECRET="$AGENT_MARK" \
  OWNRMM_OPERATOR_PROXY_SECRET="$OP_MARK" \
  OWNRMM_OPERATOR_ORIGIN="https://rmm.example.test" \
  OWNRMM_AGENT_ORIGIN="agent.example.test" \
  OWNRMM_SEALING_KEYS="1:$SEALING_HEX" \
  OWNRMM_STATE_DIR="$STATE1_DIR" \
  "$SERVER_BIN" serve 2> "$WORK/server1-rewind.log"
REWIND_EXIT=$?
set -e
[[ "$REWIND_EXIT" == "3" ]] || die "expected exit 3 on database rewind, got $REWIND_EXIT"
grep -q '"event":"quarantine_entered"' "$WORK/server1-rewind.log" || die "missing quarantine_entered log"
grep -q '"reason":"database_rewind"' "$WORK/server1-rewind.log" || die "missing database_rewind reason"
! grep -q '"event":"listening"' "$WORK/server1-rewind.log" || die "listeners bound during quarantine!"
[[ -f "$STATE1_DIR/quarantine.json" ]] || die "quarantine.json was not latched"
echo "ok: automatic TM-53 rewind quarantine exited 3 with both listeners closed"

step "7. Restore dump into a fresh isolated PostgreSQL 18 cluster and run full TM-53 recovery"
PG2_PORT="$(free_port)"
start_pg_cluster "$PG2_DATA" "$PG2_SOCK" "$PG2_PORT" "$WORK/pg2.log"
provision_ownrmm_db "$PG2_PORT" "$WEB_PASS" "$MIG_PASS"
psql -h 127.0.0.1 -p "$PG2_PORT" -U postgres -d ownrmm -v ON_ERROR_STOP=1 -q -c "DROP SCHEMA app CASCADE;"
PGHOST=127.0.0.1 PGPORT="$PG2_PORT" PGUSER=ownrmm_migration PGPASSWORD="$MIG_PASS" \
  pg_restore -d ownrmm --role=ownrmm_owner --no-comments --exit-on-error "$DUMP_FILE"

WEB2_URL="postgres://ownrmm_web:${WEB_PASS}@127.0.0.1:${PG2_PORT}/ownrmm"
MIG2_URL="postgres://ownrmm_migration:${MIG_PASS}@127.0.0.1:${PG2_PORT}/ownrmm"
STATE2_DIR="$WORK/state2"

# Arm quarantine before starting restored instance.
"$CLI_BIN" restore arm-quarantine --state-dir "$STATE2_DIR"

# Confirm restored instance refuses to bind listeners while quarantined (exit 3).
set +e
OWNRMM_DATABASE_URL="$WEB2_URL" \
  OWNRMM_AGENT_LISTEN="127.0.0.1:$AGENT_PORT" \
  OWNRMM_OPERATOR_LISTEN="127.0.0.1:$OP_PORT" \
  OWNRMM_AGENT_PROXY_SECRET="$AGENT_MARK" \
  OWNRMM_OPERATOR_PROXY_SECRET="$OP_MARK" \
  OWNRMM_OPERATOR_ORIGIN="https://rmm.example.test" \
  OWNRMM_AGENT_ORIGIN="agent.example.test" \
  OWNRMM_SEALING_KEYS="1:$SEALING_HEX" \
  OWNRMM_STATE_DIR="$STATE2_DIR" \
  "$SERVER_BIN" serve 2> "$WORK/server2-q.log"
Q_EXIT=$?
set -e
[[ "$Q_EXIT" == "3" ]] || die "expected exit 3 in armed quarantine, got $Q_EXIT"

# Verify audit chains match independent anchor from the exact dump snapshot.
OWNRMM_MIGRATION_DATABASE_URL="$MIG2_URL" "$CLI_BIN" audit verify --anchor "$ANCHOR_FILE"

# Verify sealing keys: wrong key fails (1), separately restored key passes (0).
set +e
OWNRMM_MIGRATION_DATABASE_URL="$MIG2_URL" OWNRMM_SEALING_KEYS="1:$WRONG_HEX" "$CLI_BIN" sealing verify > /dev/null 2>&1
BAD_SEAL_EXIT=$?
set -e
[[ "$BAD_SEAL_EXIT" == "1" ]] || die "expected sealing verify failure with wrong key, got $BAD_SEAL_EXIT"

# Load separately restored key file into environment.
# shellcheck source=/dev/null
source "$KEY_FILE"
export OWNRMM_SEALING_KEYS
OWNRMM_MIGRATION_DATABASE_URL="$MIG2_URL" "$CLI_BIN" sealing verify

# Release MUST fail before quarantine-db (active session + unfinished job remain).
set +e
OWNRMM_MIGRATION_DATABASE_URL="$MIG2_URL" "$CLI_BIN" restore release \
  --state-dir "$STATE2_DIR" --anchor "$ANCHOR_FILE" --confirm-withdrawals-reconciled > /dev/null 2>&1
PRE_REL_EXIT=$?
set -e
[[ "$PRE_REL_EXIT" == "1" ]] || die "expected restore release blocked before quarantine-db, got $PRE_REL_EXIT"

# Sanitize restored DB and apply post-backup device revocation offline.
OWNRMM_MIGRATION_DATABASE_URL="$MIG2_URL" "$CLI_BIN" restore quarantine-db
OWNRMM_MIGRATION_DATABASE_URL="$MIG2_URL" "$CLI_BIN" restore revoke-device "$TENANT_ID" "$DEVICE_ID"

# Release quarantine with anchor prefix verification and separately restored sealing keys.
OWNRMM_MIGRATION_DATABASE_URL="$MIG2_URL" "$CLI_BIN" restore release \
  --state-dir "$STATE2_DIR" --anchor "$ANCHOR_FILE" --confirm-withdrawals-reconciled

step "8. Start recovered server and verify all post-release TM-53 invariants"
OWNRMM_DATABASE_URL="$WEB2_URL" \
  OWNRMM_AGENT_LISTEN="127.0.0.1:$AGENT_PORT" \
  OWNRMM_OPERATOR_LISTEN="127.0.0.1:$OP_PORT" \
  OWNRMM_AGENT_PROXY_SECRET="$AGENT_MARK" \
  OWNRMM_OPERATOR_PROXY_SECRET="$OP_MARK" \
  OWNRMM_OPERATOR_ORIGIN="https://rmm.example.test" \
  OWNRMM_AGENT_ORIGIN="agent.example.test" \
  OWNRMM_SEALING_KEYS="$OWNRMM_SEALING_KEYS" \
  OWNRMM_STATE_DIR="$STATE2_DIR" \
  "$SERVER_BIN" serve 2> "$WORK/server2-live.log" &
SERVER_PID=$!
wait_for_healthz "$OP_PORT" "$OP_MARK"

# Pre-backup session cookie MUST be rejected (401).
OLD_SESSION_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' \
  -H "x-ownrmm-proxy: $OP_MARK" -H "x-ownrmm-client-address: 127.0.0.1" \
  -H "cookie: $SESSION_COOKIE" \
  "http://127.0.0.1:$OP_PORT/api/v1/session")"
[[ "$OLD_SESSION_STATUS" == "401" ]] || die "expected 401 for pre-backup session cookie, got $OLD_SESSION_STATUS"

# Verify job is `lost` with erased sealed secret and device is revoked in restored DB.
JOB_STATE="$(psql -h 127.0.0.1 -p "$PG2_PORT" -U postgres -d ownrmm -XAtc \
  "SELECT state || ':' || (secret_env_sealed IS NULL)::text || ':' || (restore_lost_at IS NOT NULL)::text FROM app.jobs WHERE id = '$JOB_ID'")"
[[ "$JOB_STATE" == "lost:true:true" ]] || die "unexpected restored job state: $JOB_STATE"

DEV_REVOKED="$(psql -h 127.0.0.1 -p "$PG2_PORT" -U postgres -d ownrmm -XAtc \
  "SELECT (revoked_at IS NOT NULL)::text FROM app.devices WHERE id = '$DEVICE_ID'")"
[[ "$DEV_REVOKED" == "true" ]] || die "restored device was not revoked"

# Fresh sign-in works with password + TOTP (proving separately restored sealing key opens operator_totp.seed_sealed!).
# Note: in the rare case we're still in the same 30-second TOTP step as step 4 (whose step was saved in the backup),
# wait until the next 30-second step only if needed.
FRESH_CODE="$(printf '%s' "$ADMIN_TOTP_SEED" | totp_now)"
if [[ "$FRESH_CODE" == "$TOTP_CODE" ]]; then
  echo "Waiting for next 30s TOTP step to test fresh sign-in..."
  while [[ "$FRESH_CODE" == "$TOTP_CODE" ]]; do
    sleep 1
    FRESH_CODE="$(printf '%s' "$ADMIN_TOTP_SEED" | totp_now)"
  done
fi
FRESH_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' \
  -H "x-ownrmm-proxy: $OP_MARK" \
  -H "x-ownrmm-client-address: 127.0.0.1" \
  -H "origin: https://rmm.example.test" \
  -H "content-type: application/json" \
  -d "{\"email\":\"admin@example.test\",\"password\":\"$ADMIN_PASS\",\"totp\":\"$FRESH_CODE\"}" \
  "http://127.0.0.1:$OP_PORT/api/v1/session")"
[[ "$FRESH_STATUS" == "200" ]] || die "fresh sign-in after restore failed with status $FRESH_STATUS"

echo ""
echo "PASS: P1.9b isolated recovery rehearsal succeeded end-to-end on disposable PostgreSQL 18 clusters."
