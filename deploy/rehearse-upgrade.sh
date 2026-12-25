#!/usr/bin/env bash
# End-to-end disposable rehearsal of P1.9c (upgrade, migration safety, candidate
# isolation, and active-server fencing) on local disposable PostgreSQL 18 clusters
# and real ownrmm-server / ownrmm-cli / deploy/update.sh code paths.
#
# Touches NO live host, NO live database, and NO real secret.
#
# OWNRMM_REHEARSAL_V1_SERVER may name the server that is live today, built from its own commit with
# OWNRMM_REVISION set to forty times "1". The rehearsal then goes from that one, on its own schema, to this tree's.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

die() {
  echo "ERROR: $*" >&2
  exit 1
}
step() {
  printf '\n== %s\n' "$*"
}

for tool in initdb pg_ctl psql pg_dump pg_restore openssl curl cargo python3; do
  command -v "$tool" > /dev/null || die "required tool not found on PATH: $tool"
done

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
WORK="$(mktemp -d "${TMP_BASE}/ownrmm-p19c-rehearsal.XXXXXX")"
chmod 0700 "$WORK"

PG_DATA="$WORK/pg-data"
PG_SOCK="$WORK/pg-sock"
LIVE_PID_FILE="$WORK/live.pid"
BLOCKER_PID=""
ACTIVE2_PID=""
CAND_PID=""

cleanup() {
  for p in "$CAND_PID" "$ACTIVE2_PID" "$BLOCKER_PID"; do
    if [[ -n "$p" ]]; then
      kill -TERM "$p" 2> /dev/null || true
      wait "$p" 2> /dev/null || true
    fi
  done
  if [[ -f "$LIVE_PID_FILE" ]]; then
    local lpid
    lpid="$(cat "$LIVE_PID_FILE" 2> /dev/null || true)"
    if [[ -n "$lpid" ]]; then
      kill -TERM "$lpid" 2> /dev/null || true
      wait "$lpid" 2> /dev/null || true
    fi
  fi
  if [[ -d "$PG_DATA" ]]; then
    pg_ctl -D "$PG_DATA" -m immediate stop > /dev/null 2>&1 || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

sha256_list() {
  local dir="$1"
  if command -v sha256sum > /dev/null 2>&1; then
    (cd "$dir" && find . -type f -print0 | sort -z | xargs -0 sha256sum)
  else
    (cd "$dir" && find . -type f -print0 | sort -z | xargs -0 shasum -a 256)
  fi
}

probe_http() {
  local method="$1" url="$2" mark="$3" out="$4"
  printf 'request = "%s"\nheader = "x-ownrmm-proxy: %s"\nheader = "x-ownrmm-client-address: 127.0.0.1"\n' "$method" "$mark" \
    | curl -sS -o "$out" -w '%{http_code}' --max-time 5 --config - "$url"
}

provision_db() {
  local port="$1" db_name="$2" web_pass="$3" mig_pass="$4"
  sed \
    -e "s/{db}/${db_name}/g" \
    -e "s/{web_password}/${web_pass}/g" \
    -e "s/{migration_password}/${mig_pass}/g" \
    "$ROOT/crates/ownrmm-db/provision/cluster.sql" \
    | psql -h 127.0.0.1 -p "$port" -U postgres -d postgres -v ON_ERROR_STOP=1 -q
  sed -e "s/{db}/${db_name}/g" "$ROOT/crates/ownrmm-db/provision/database.sql" \
    | psql -h 127.0.0.1 -p "$port" -U postgres -d "$db_name" -v ON_ERROR_STOP=1 -q
}

assemble_candidate() {
  local cand_dir="$1" commit="$2" server_bin="$3" cli_bin="$4"
  mkdir -p "$cand_dir/release/deploy" "$cand_dir/release/build"
  printf '%s\n' "$commit" > "$cand_dir/release/REVISION"
  cp "$server_bin" "$cand_dir/release/ownrmm-server"
  cp "$cli_bin" "$cand_dir/release/ownrmm-cli"
  chmod 0755 "$cand_dir/release/ownrmm-server" "$cand_dir/release/ownrmm-cli"
  printf '<!doctype html><title>rehearsal</title>\n' > "$cand_dir/release/build/index.html"
  cp "$ROOT/deploy/ownrmm-server.service" "$cand_dir/release/deploy/ownrmm-server.service"
  cp "$ROOT/deploy/50-resource-boundaries.conf" "$cand_dir/release/deploy/50-resource-boundaries.conf"
  cp "$ROOT/deploy/run-server.sh" "$cand_dir/release/deploy/run-server.sh"
  cp "$ROOT/deploy/update.sh" "$cand_dir/release/deploy/update.sh"
  chmod 0755 "$cand_dir/release/deploy/run-server.sh" "$cand_dir/release/deploy/update.sh"
  sha256_list "$cand_dir/release" > "$cand_dir/release.sha256"
  printf '%s\n' "$commit" > "$cand_dir/COMMIT"
}

# Build two distinct revision binaries (REV_V1 and REV_V2) to prove real revision cutover.
REV_V1="1111111111111111111111111111111111111111"
REV_V2="2222222222222222222222222222222222222222"

step "1. Build disposable ownrmm-server (REV_V1 and REV_V2) and ownrmm-cli"
unset DATABASE_URL
OWNRMM_REVISION="$REV_V1" cargo build -p ownrmm-server -p ownrmm-cli --locked > /dev/null
SERVER_V1="$WORK/ownrmm-server-v1"
CLI_BIN="$WORK/ownrmm-cli"
cp "${OWNRMM_REHEARSAL_V1_SERVER:-$ROOT/target/debug/ownrmm-server}" "$SERVER_V1"
cp "$ROOT/target/debug/ownrmm-cli" "$CLI_BIN"

OWNRMM_REVISION="$REV_V2" cargo build -p ownrmm-server --locked > /dev/null
SERVER_V2="$WORK/ownrmm-server-v2"
cp "$ROOT/target/debug/ownrmm-server" "$SERVER_V2"

step "2. Start disposable PostgreSQL 18 cluster"
PG_PORT="$(free_port)"
mkdir -p "$PG_SOCK"
chmod 0700 "$PG_SOCK"
initdb -D "$PG_DATA" -A trust -U postgres --encoding=UTF8 --locale=C > "$WORK/pg.log" 2>&1
pg_ctl -D "$PG_DATA" -l "$WORK/pg.log" \
  -o "-k $PG_SOCK -h 127.0.0.1 -p $PG_PORT -c listen_addresses=127.0.0.1" \
  start > /dev/null

WEB_PASS="disp-web-$(openssl rand -hex 12)"
MIG_PASS="disp-mig-$(openssl rand -hex 12)"
SEALING_HEX="$(openssl rand -hex 32)"
WRONG_HEX="$(openssl rand -hex 32)"
AGENT_MARK="disp-agent-mark-$(openssl rand -hex 16)"
OP_MARK="disp-operator-mark-$(openssl rand -hex 16)"

step "3. Rehearse clean install through real deploy/update.sh cutover (empty DB -> migrate -> candidate -> active)"
provision_db "$PG_PORT" "ownrmm" "$WEB_PASS" "$MIG_PASS"
WEB_URL="postgres://ownrmm_web:${WEB_PASS}@127.0.0.1:${PG_PORT}/ownrmm"
MIG_URL="postgres://ownrmm_migration:${MIG_PASS}@127.0.0.1:${PG_PORT}/ownrmm"

SRV_DIR="$WORK/srv/ownrmm-server"
ETC_DIR="$WORK/etc/web-apps/ownrmm"
KEYS_DIR="$WORK/var/lib/ownrmm-keys"
STATE_DIR="$WORK/var/lib/ownrmm-server"
BACKUP_DIR="$WORK/var/backups/ownrmm-deploy"
mkdir -p "$SRV_DIR" "$ETC_DIR" "$KEYS_DIR" "$STATE_DIR" "$BACKUP_DIR"
chmod 0700 "$ETC_DIR" "$KEYS_DIR" "$STATE_DIR" "$BACKUP_DIR"

# Host provisioning tool layout: DATABASE_URL (not OWNRMM_DATABASE_URL) in web.env & migration.env!
(
  umask 077
  cat > "$ETC_DIR/web.env" << EOF
PGHOST=127.0.0.1
PGPORT=${PG_PORT}
PGDATABASE=ownrmm
PGUSER=ownrmm_web
PGPASSWORD=${WEB_PASS}
DATABASE_URL=${WEB_URL}
EOF
  cat > "$ETC_DIR/migration.env" << EOF
PGHOST=127.0.0.1
PGPORT=${PG_PORT}
PGDATABASE=ownrmm
PGUSER=ownrmm_migration
PGPASSWORD=${MIG_PASS}
DATABASE_URL=${MIG_URL}
EOF
  cat > "$ETC_DIR/server.env" << EOF
OWNRMM_AGENT_PROXY_SECRET=${AGENT_MARK}
OWNRMM_OPERATOR_PROXY_SECRET=${OP_MARK}
OWNRMM_OPERATOR_ORIGIN=https://rmm.example.test
OWNRMM_AGENT_ORIGIN=agent.example.test
OWNRMM_DATABASE_POOL=4
EOF
  printf 'OWNRMM_SEALING_KEYS=1:%s\n' "$SEALING_HEX" > "$KEYS_DIR/sealing.env"
)

LIVE_AGENT_PORT="$(free_port)"
LIVE_OP_PORT="$(free_port)"

# Local service driver simulating systemd stop/start of $SRV/current/deploy/run-server.sh serve.
SERVICE_DRIVER="$WORK/service-driver.sh"
cat > "$SERVICE_DRIVER" << EOF
#!/usr/bin/env bash
set -euo pipefail
case "\${1:-}" in
  stop)
    if [[ -f "$LIVE_PID_FILE" ]]; then
      pid="\$(cat "$LIVE_PID_FILE")"
      if kill -0 "\$pid" 2> /dev/null; then
        kill -TERM "\$pid"
        for _ in \$(seq 1 100); do
          kill -0 "\$pid" 2> /dev/null || break
          sleep 0.1
        done
        if kill -0 "\$pid" 2> /dev/null; then
          echo "ERROR: incumbent PID \$pid did not exit cleanly" >&2
          exit 1
        fi
      fi
      rm -f "$LIVE_PID_FILE"
    fi
    ;;
  start)
    (
      set +x
      set -a
      source "$ETC_DIR/web.env"
      source "$ETC_DIR/server.env"
      source "$KEYS_DIR/sealing.env"
      set +a
      export OWNRMM_AGENT_LISTEN="127.0.0.1:${LIVE_AGENT_PORT}"
      export OWNRMM_OPERATOR_LISTEN="127.0.0.1:${LIVE_OP_PORT}"
      export OWNRMM_STATE_DIR="$STATE_DIR"
      exec "$SRV_DIR/current/deploy/run-server.sh" serve
    ) > /dev/null 2> "$WORK/live-server.log" &
    echo \$! > "$LIVE_PID_FILE"
    ;;
  *) exit 2 ;;
esac
EOF
chmod 0755 "$SERVICE_DRIVER"

CAND_V1="$WORK/cand-v1"
CAND_V2="$WORK/cand-v2"
assemble_candidate "$CAND_V1" "$REV_V1" "$SERVER_V1" "$CLI_BIN"
assemble_candidate "$CAND_V2" "$REV_V2" "$SERVER_V2" "$CLI_BIN"

export OWNRMM_DEPLOY_REHEARSAL=1
export OWNRMM_DEPLOY_SRV="$SRV_DIR"
export OWNRMM_DEPLOY_ETC="$ETC_DIR"
export OWNRMM_DEPLOY_SEALING_ENV="$KEYS_DIR/sealing.env"
export OWNRMM_DEPLOY_STATE_DIR="$STATE_DIR"
export OWNRMM_DEPLOY_BACKUP_DIR="$BACKUP_DIR"
export OWNRMM_DEPLOY_SERVICE_DRIVER="$SERVICE_DRIVER"
export OWNRMM_DEPLOY_AGENT_LISTEN="127.0.0.1:${LIVE_AGENT_PORT}"
export OWNRMM_DEPLOY_OPERATOR_LISTEN="127.0.0.1:${LIVE_OP_PORT}"
export OWNRMM_DEPLOY_MIN_FREE_BYTES=104857600

"$ROOT/deploy/update.sh" cutover "$CAND_V1"
[[ "$(readlink "$SRV_DIR/current")" == "$SRV_DIR/releases/$REV_V1" ]] || die "current symlink not pointing to REV_V1"
cmp "$ROOT/deploy/ownrmm-server.service" "$SRV_DIR/units/ownrmm-server.service" || die "the unit was not installed"
cmp "$ROOT/deploy/50-resource-boundaries.conf" "$SRV_DIR/units/ownrmm-server.service.d/50-resource-boundaries.conf" \
  || die "the unit's drop-in was not installed"
[[ -d "$SRV_DIR/shared/agent-releases" ]] || die "the release store's folder was not made"
# What is changed by hand is put right by the next cutover.
echo "# changed by hand" >> "$SRV_DIR/units/ownrmm-server.service"

# Bootstrap an operator (writes sealed TOTP seed) so later candidate/sealing checks exercise real sealed rows.
OWNRMM_DATABASE_URL="$WEB_URL" OWNRMM_SEALING_KEYS="1:$SEALING_HEX" \
  "$CLI_BIN" bootstrap admin@example.test "Rehearsal Admin" > /dev/null

step "4. Rehearse repeated migration, two concurrent migrations, and lock timeout + fix-forward retry"
# Repeated migration (idempotent no-op).
OWNRMM_MIGRATION_DATABASE_URL="$MIG_URL" "$SERVER_V1" migrate > /dev/null 2>&1
OWNRMM_MIGRATION_DATABASE_URL="$MIG_URL" "$SERVER_V1" migrate > /dev/null 2>&1
echo "ok: repeated migration is an idempotent no-op"

# Two concurrent migrations at once on a fresh disposable database.
provision_db "$PG_PORT" "ownrmm_conc" "$WEB_PASS" "$MIG_PASS"
MIG_CONC_URL="postgres://ownrmm_conc_migration:${MIG_PASS}@127.0.0.1:${PG_PORT}/ownrmm_conc"
OWNRMM_MIGRATION_DATABASE_URL="$MIG_CONC_URL" "$SERVER_V1" migrate 2> "$WORK/conc1.log" &
P1=$!
OWNRMM_MIGRATION_DATABASE_URL="$MIG_CONC_URL" "$SERVER_V1" migrate 2> "$WORK/conc2.log" &
P2=$!
wait "$P1" || die "concurrent migration #1 failed: $(cat "$WORK/conc1.log") | #2: $(cat "$WORK/conc2.log")"
wait "$P2" || die "concurrent migration #2 failed: $(cat "$WORK/conc2.log") | #1: $(cat "$WORK/conc1.log")"
echo "ok: two concurrent migrations serialized cleanly with exit 0"

# Migration lock timeout: hold ACCESS EXCLUSIVE on app._sqlx_migrations, prove
# OWNRMM_MIGRATE_LOCK_TIMEOUT_MS=300 fails fast with SQLSTATE 55P03, then fix-forward retry succeeds!
psql -h 127.0.0.1 -p "$PG_PORT" -U postgres -d ownrmm_conc -v ON_ERROR_STOP=1 -q << 'SQL' > /dev/null 2>&1 &
BEGIN;
LOCK TABLE app._sqlx_migrations IN ACCESS EXCLUSIVE MODE;
SELECT pg_sleep(5);
ROLLBACK;
SQL
BLOCKER_PID=$!
# Wait until the lock is actually held in pg_locks.
for _ in $(seq 1 50); do
  held="$(psql -h 127.0.0.1 -p "$PG_PORT" -U postgres -d ownrmm_conc -XAtc \
    "SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'app' AND c.relname = '_sqlx_migrations' AND l.mode = 'AccessExclusiveLock' AND l.granted")"
  [[ "$held" == "1" ]] && break
  sleep 0.05
done
[[ "$held" == "1" ]] || die "blocker did not acquire AccessExclusiveLock"

set +e
OWNRMM_MIGRATION_DATABASE_URL="$MIG_CONC_URL" OWNRMM_MIGRATE_LOCK_TIMEOUT_MS=300 \
  "$SERVER_V1" migrate 2> "$WORK/lock-timeout.log"
LOCK_EXIT=$?
set -e
[[ "$LOCK_EXIT" == "1" ]] || die "expected exit 1 on lock timeout, got $LOCK_EXIT"
grep -q '55P03' "$WORK/lock-timeout.log" || die "expected SQLSTATE 55P03 in lock-timeout log: $(cat "$WORK/lock-timeout.log")"
grep -q 'lock timed out' "$WORK/lock-timeout.log" || die "expected 'lock timed out' in log"
kill -TERM "$BLOCKER_PID" 2> /dev/null || true
wait "$BLOCKER_PID" 2> /dev/null || true
BLOCKER_PID=""

# Fix-forward retry succeeds immediately after blocker releases.
OWNRMM_MIGRATION_DATABASE_URL="$MIG_CONC_URL" OWNRMM_MIGRATE_LOCK_TIMEOUT_MS=5000 "$SERVER_V1" migrate > /dev/null 2>&1
echo "ok: lock timeout failed fast with SQLSTATE 55P03 and fix-forward retry succeeded"

step "5. Rehearse insufficient disk space (R-15): update.sh refuses before staging/dump/migrate/cutover"
set +e
OWNRMM_DEPLOY_AVAIL_BYTES_OVERRIDE=1048576 "$ROOT/deploy/update.sh" cutover "$CAND_V2" > "$WORK/low-disk.out" 2> "$WORK/low-disk.err"
LOW_DISK_EXIT=$?
set -e
[[ "$LOW_DISK_EXIT" != "0" ]] || die "expected deploy/update.sh cutover to fail on insufficient disk space"
grep -q 'insufficient disk space' "$WORK/low-disk.err" || die "missing insufficient disk space error: $(cat "$WORK/low-disk.err")"
[[ ! -d "$SRV_DIR/releases/$REV_V2" ]] || die "REV_V2 must not have been staged on insufficient disk space"
[[ "$(readlink "$SRV_DIR/current")" == "$SRV_DIR/releases/$REV_V1" ]] || die "incumbent symlink changed on low disk!"
STATUS_AFTER_DISK="$(probe_http GET "http://127.0.0.1:${LIVE_OP_PORT}/healthz" "$OP_MARK" "$WORK/after-disk.json")"
[[ "$STATUS_AFTER_DISK" == "200" ]] || die "incumbent unhealthy after low-disk abort ($STATUS_AFTER_DISK)"
echo "ok: insufficient disk space aborted at preflight; incumbent REV_V1 untouched and healthy"

step "6. Rehearse candidate failure (wrong sealing key): update.sh aborts before switch; incumbent untouched"
WRONG_KEYS_FILE="$KEYS_DIR/wrong-sealing.env"
(umask 077 && printf 'OWNRMM_SEALING_KEYS=1:%s\n' "$WRONG_HEX" > "$WRONG_KEYS_FILE")
set +e
OWNRMM_DEPLOY_SEALING_ENV="$WRONG_KEYS_FILE" "$ROOT/deploy/update.sh" cutover "$CAND_V2" > "$WORK/bad-cand.out" 2> "$WORK/bad-cand.err"
BAD_CAND_EXIT=$?
set -e
[[ "$BAD_CAND_EXIT" != "0" ]] || die "expected cutover to fail when candidate sealing keys are wrong"
grep -q 'cutover stopped at step: 5 candidate' "$WORK/bad-cand.err" || die "expected stop at step 5 candidate: $(cat "$WORK/bad-cand.err")"
[[ "$(readlink "$SRV_DIR/current")" == "$SRV_DIR/releases/$REV_V1" ]] || die "incumbent symlink changed after candidate failure!"
STATUS_AFTER_CAND="$(probe_http GET "http://127.0.0.1:${LIVE_OP_PORT}/healthz" "$OP_MARK" "$WORK/after-cand.json")"
[[ "$STATUS_AFTER_CAND" == "200" ]] || die "incumbent unhealthy after candidate failure ($STATUS_AFTER_CAND)"
echo "ok: failing candidate aborted at step 5 before switch; incumbent REV_V1 untouched and healthy"

step "7. Rehearse candidate isolation beside live incumbent + two-process active fencing"
EPOCH_BEFORE="$(psql -h 127.0.0.1 -p "$PG_PORT" -U postgres -d ownrmm -XAtc "SELECT presence_epoch FROM app.platform_state WHERE singleton")"
LISTEN_BEFORE="$(psql -h 127.0.0.1 -p "$PG_PORT" -U postgres -d ownrmm -XAtc "SELECT count(*) FROM pg_stat_activity WHERE datname = 'ownrmm' AND application_name = 'ownrmm-server-listen'")"
[[ "$LISTEN_BEFORE" == "1" ]] || die "expected 1 active LISTEN/fence backend, got $LISTEN_BEFORE"

# Launch candidate manually on two free 4400-4499 ports beside live REV_V1.
CAND_A_PORT="$(free_port)"
CAND_O_PORT="$(free_port)"
OWNRMM_DATABASE_URL="$WEB_URL" \
  OWNRMM_AGENT_LISTEN="127.0.0.1:${CAND_A_PORT}" \
  OWNRMM_OPERATOR_LISTEN="127.0.0.1:${CAND_O_PORT}" \
  OWNRMM_AGENT_PROXY_SECRET="$AGENT_MARK" \
  OWNRMM_OPERATOR_PROXY_SECRET="$OP_MARK" \
  OWNRMM_OPERATOR_ORIGIN="https://rmm.example.test" \
  OWNRMM_AGENT_ORIGIN="agent.example.test" \
  OWNRMM_SEALING_KEYS="1:$SEALING_HEX" \
  OWNRMM_STATE_DIR="$STATE_DIR" \
  "$SERVER_V2" serve --candidate 2> "$WORK/cand-iso.log" &
CAND_PID=$!

for _ in $(seq 1 50); do
  if [[ "$(probe_http GET "http://127.0.0.1:${CAND_O_PORT}/healthz" "$OP_MARK" "$WORK/iso-h.json" 2> /dev/null || echo 000)" == "200" ]]; then
    break
  fi
  sleep 0.1
done
grep -q "\"revision\":\"${REV_V2}\"" "$WORK/iso-h.json" || die "candidate /healthz did not report REV_V2"
[[ "$(probe_http GET "http://127.0.0.1:${CAND_A_PORT}/healthz" "$AGENT_MARK" "$WORK/iso-a.json")" == "404" ]] || die "candidate agent /healthz not 404"
[[ "$(probe_http POST "http://127.0.0.1:${CAND_A_PORT}/v1/agent/enroll" "$AGENT_MARK" "$WORK/iso-e.json")" == "404" ]] || die "candidate enroll not 404"
[[ "$(probe_http GET "http://127.0.0.1:${CAND_O_PORT}/api/v1/session" "$OP_MARK" "$WORK/iso-s.json")" == "404" ]] || die "candidate /api/v1/session not 404"

EPOCH_DURING="$(psql -h 127.0.0.1 -p "$PG_PORT" -U postgres -d ownrmm -XAtc "SELECT presence_epoch FROM app.platform_state WHERE singleton")"
LISTEN_DURING="$(psql -h 127.0.0.1 -p "$PG_PORT" -U postgres -d ownrmm -XAtc "SELECT count(*) FROM pg_stat_activity WHERE datname = 'ownrmm' AND application_name = 'ownrmm-server-listen'")"
[[ "$EPOCH_DURING" == "$EPOCH_BEFORE" ]] || die "candidate mutated presence_epoch ($EPOCH_BEFORE -> $EPOCH_DURING)"
[[ "$LISTEN_DURING" == "1" ]] || die "candidate opened a LISTEN connection ($LISTEN_DURING)"

kill -TERM "$CAND_PID"
wait "$CAND_PID"
CAND_PID=""
echo "ok: candidate served REV_V2 /healthz + 404s with zero presence_epoch/LISTEN/sweep impact"

# Launch a second ACTIVE server while REV_V1 is still running: prove it waits on active_fence_waiting!
FENCE_A_PORT="$(free_port)"
FENCE_O_PORT="$(free_port)"
OWNRMM_DATABASE_URL="$WEB_URL" \
  OWNRMM_AGENT_LISTEN="127.0.0.1:${FENCE_A_PORT}" \
  OWNRMM_OPERATOR_LISTEN="127.0.0.1:${FENCE_O_PORT}" \
  OWNRMM_AGENT_PROXY_SECRET="$AGENT_MARK" \
  OWNRMM_OPERATOR_PROXY_SECRET="$OP_MARK" \
  OWNRMM_OPERATOR_ORIGIN="https://rmm.example.test" \
  OWNRMM_AGENT_ORIGIN="agent.example.test" \
  OWNRMM_SEALING_KEYS="1:$SEALING_HEX" \
  OWNRMM_STATE_DIR="$STATE_DIR" \
  "$SERVER_V2" serve 2> "$WORK/active2.log" &
ACTIVE2_PID=$!

for _ in $(seq 1 50); do
  grep -q '"event":"active_fence_waiting"' "$WORK/active2.log" && break
  sleep 0.1
done
grep -q '"event":"active_fence_waiting"' "$WORK/active2.log" || die "second active server did not block on active_fence_waiting"
! grep -q '"event":"listening"' "$WORK/active2.log" || die "fenced active server bound listeners while incumbent still running!"
EPOCH_WHILE_FENCED="$(psql -h 127.0.0.1 -p "$PG_PORT" -U postgres -d ownrmm -XAtc "SELECT presence_epoch FROM app.platform_state WHERE singleton")"
[[ "$EPOCH_WHILE_FENCED" == "$EPOCH_BEFORE" ]] || die "fenced active server incremented presence_epoch early!"

# Stop second active test process before running the real cutover.
kill -TERM "$ACTIVE2_PID" 2> /dev/null || true
wait "$ACTIVE2_PID" 2> /dev/null || true
ACTIVE2_PID=""
echo "ok: second active server blocked on PostgreSQL advisory fence with zero dual-active overlap"

step "8. Run full live upgrade cutover REV_V1 -> REV_V2 via real deploy/update.sh cutover"
"$ROOT/deploy/update.sh" cutover "$CAND_V2"
[[ "$(readlink "$SRV_DIR/current")" == "$SRV_DIR/releases/$REV_V2" ]] || die "current symlink not pointing to REV_V2"
cmp "$ROOT/deploy/ownrmm-server.service" "$SRV_DIR/units/ownrmm-server.service" || die "the unit was not put right"

EPOCH_AFTER="$(psql -h 127.0.0.1 -p "$PG_PORT" -U postgres -d ownrmm -XAtc "SELECT presence_epoch FROM app.platform_state WHERE singleton")"
[[ "$EPOCH_AFTER" == "$((EPOCH_BEFORE + 1))" ]] || die "expected presence_epoch to advance by +1 ($EPOCH_BEFORE -> $EPOCH_AFTER)"

# Confirm pre-migration snapshot dump + anchor were created and audit chains verify cleanly.
SNAP_COUNT="$(find "$BACKUP_DIR" -maxdepth 1 -name "pre-migrate-*-${REV_V2}.dump" | wc -l | tr -d ' ')"
[[ "$SNAP_COUNT" -ge 1 ]] || die "pre-migration snapshot dump was not created before REV_V2 cutover"
OWNRMM_MIGRATION_DATABASE_URL="$MIG_URL" "$CLI_BIN" audit verify

echo ""
echo "PASS: P1.9c upgrade, migration safety, candidate isolation, and active fencing rehearsal succeeded end-to-end."
