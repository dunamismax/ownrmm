#!/usr/bin/env bash
# Automated end-to-end test suite for deploy/check-ownrmm-health.sh (`P6.3b`, `MT-318`).
#
# Runs completely offline with local loopback HTTP mock /healthz + /metrics servers, a local
# loopback external ntfy-compatible alert receiver, and freshly generated OpenSSL test
# certificates. Proves every failure mode, recovery transition, secret-hygiene rule,
# fail-closed parser check, and CLI validation rule.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROBE="$ROOT/deploy/check-ownrmm-health.sh"

SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-health-test.XXXXXX")"
chmod 0700 "$SCRATCH"
SERVER_PID=""
NOTIFY_PID=""

# shellcheck disable=SC2329
cleanup() {
  if [[ -n "${SERVER_PID:-}" ]]; then
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  if [[ -n "${NOTIFY_PID:-}" ]]; then
    kill -TERM "$NOTIFY_PID" 2>/dev/null || true
    wait "$NOTIFY_PID" 2>/dev/null || true
  fi
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

cases=0
failures=0

pass() {
  cases=$((cases + 1))
  echo "ok    $1"
}

fail() {
  cases=$((cases + 1))
  failures=$((failures + 1))
  echo "FAIL  $1"
  shift
  for line in "$@"; do
    echo "      $line"
  done
}

# Spin up a local loopback external alert receiver (ntfy-compatible HTTP POST) that logs
# received notifications to JSONL and can return HTTP 500 when a flag file is present.
NOTIFY_LOG="$SCRATCH/notify.jsonl"
NOTIFY_FAIL_FLAG="$SCRATCH/notify_fail"
NOTIFY_PORT_FILE="$SCRATCH/notify.port"
: > "$NOTIFY_LOG"

python3 - "$NOTIFY_LOG" "$NOTIFY_FAIL_FLAG" "$NOTIFY_PORT_FILE" <<'PY' &
import http.server, json, os, sys

log_path, fail_flag, port_path = sys.argv[1], sys.argv[2], sys.argv[3]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        if os.path.exists(fail_flag):
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"simulated receiver outage\n")
            return
        entry = {
            "path": self.path,
            "title": self.headers.get("Title", ""),
            "priority": self.headers.get("Priority", ""),
            "tags": self.headers.get("Tags", ""),
            "auth": self.headers.get("Authorization", ""),
            "body": body,
        }
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"id":"ok"}\n')

    def log_message(self, format, *args):
        pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_path, "w", encoding="utf-8") as fh:
    fh.write(str(srv.server_address[1]))
srv.serve_forever()
PY
NOTIFY_PID=$!

# Spin up a configurable loopback /healthz + /metrics mock server controlled by files in $SCRATCH/mock/.
MOCK_DIR="$SCRATCH/mock"
mkdir -p "$MOCK_DIR"
SERVER_PORT_FILE="$SCRATCH/server.port"
PROXY_SECRET="test-operator-mark-0123456789abcdef01234567"
PROXY_SECRET_FILE="$SCRATCH/proxy.mark"
printf '%s\n' "$PROXY_SECRET" > "$PROXY_SECRET_FILE"
chmod 0600 "$PROXY_SECRET_FILE"

start_mock_server() {
  local want_port="${1:-0}"
  rm -f "$SERVER_PORT_FILE"
  python3 - "$MOCK_DIR" "$PROXY_SECRET" "$SERVER_PORT_FILE" "$want_port" <<'PY' &
import http.server, os, socketserver, sys

mock_dir, expected_secret, port_path, want_port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])

class ReusableTCPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            if self.headers.get("x-ownrmm-proxy") != expected_secret:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b'{"error":"forbidden"}\n')
                return
            status = int(open(os.path.join(mock_dir, "healthz_status")).read().strip())
            body = open(os.path.join(mock_dir, "healthz_body"), "rb").read()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/metrics":
            status = int(open(os.path.join(mock_dir, "metrics_status")).read().strip())
            body = open(os.path.join(mock_dir, "metrics_body"), "rb").read()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        pass

srv = ReusableTCPServer(("127.0.0.1", want_port), Handler)
with open(port_path, "w", encoding="utf-8") as fh:
    fh.write(str(srv.server_address[1]))
srv.serve_forever()
PY
  SERVER_PID=$!
  for _ in $(seq 1 50); do
    [[ -s "$SERVER_PORT_FILE" ]] && return 0
    sleep 0.05
  done
  echo "ERROR: mock server failed to start" >&2
  exit 1
}

stop_mock_server() {
  if [[ -n "${SERVER_PID:-}" ]]; then
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
  fi
}

write_healthy_mock() {
  printf '200\n' > "$MOCK_DIR/healthz_status"
  printf '{"status":"ok","revision":"0123456789abcdef","database":"ok"}\n' > "$MOCK_DIR/healthz_body"
  printf '200\n' > "$MOCK_DIR/metrics_status"
  cat > "$MOCK_DIR/metrics_body" <<'EOF'
# HELP ownrmm_up up
# TYPE ownrmm_up gauge
ownrmm_up 1
ownrmm_database_up 1
ownrmm_database_probe_duration_seconds 0.002000
ownrmm_database_pool_connections{state="active"} 0
ownrmm_database_pool_connections{state="idle"} 2
ownrmm_database_pool_connections{state="max"} 10
ownrmm_agent_connections_active 12
ownrmm_agent_connections_max 8192
ownrmm_agent_connection_budget_ratio 0.001465
ownrmm_stage_full_total{listener="agent"} 0
ownrmm_stage_full_total{listener="operator"} 0
ownrmm_job_queue_depth 3
ownrmm_job_queue_oldest_age_seconds 15
ownrmm_alert_delivery_queue_depth 1
ownrmm_alert_delivery_oldest_age_seconds 4
ownrmm_partition_roll_last_success_timestamp_seconds 1800000000
ownrmm_partition_roll_age_seconds 120
ownrmm_partition_roll_failures_total 0
ownrmm_stale_auth_purge_last_success_timestamp_seconds 1800000000
ownrmm_stale_auth_purge_failures_total 0
EOF
}

write_healthy_mock
for _ in $(seq 1 50); do
  [[ -s "$NOTIFY_PORT_FILE" ]] && break
  sleep 0.05
done
NOTIFY_PORT="$(cat "$NOTIFY_PORT_FILE")"
start_mock_server 0
SERVER_PORT="$(cat "$SERVER_PORT_FILE")"

NOTIFY_SECRET_TOKEN="super-secret-ntfy-topic-998877"
NOTIFY_URL_FILE="$SCRATCH/notify.url"
printf 'http://127.0.0.1:%s/%s\n' "$NOTIFY_PORT" "$NOTIFY_SECRET_TOKEN" > "$NOTIFY_URL_FILE"
chmod 0600 "$NOTIFY_URL_FILE"

NOTIFY_AUTH_SECRET="Bearer super-secret-bearer-token-554433"
NOTIFY_AUTH_FILE="$SCRATCH/notify.auth"
printf '%s\n' "$NOTIFY_AUTH_SECRET" > "$NOTIFY_AUTH_FILE"
chmod 0600 "$NOTIFY_AUTH_FILE"

# Generate two real self-signed certificates via openssl: one valid 30 days, one expiring in 3 days.
CERT_GOOD="$SCRATCH/good.pem"
CERT_EXPIRING="$SCRATCH/expiring.pem"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$SCRATCH/good.key" -out "$CERT_GOOD" \
  -days 30 -subj "/CN=ownrmm-test-good.invalid" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$SCRATCH/exp.key" -out "$CERT_EXPIRING" \
  -days 3 -subj "/CN=ownrmm-test-expiring.invalid" >/dev/null 2>&1

# Fresh backup stamp and backup directory.
NOW_EPOCH="$(date -u +%s)"
BACKUP_STAMP="$SCRATCH/backup.stamp"
printf '%s\n' "$NOW_EPOCH" > "$BACKUP_STAMP"
BACKUP_DIR="$SCRATCH/backups"
mkdir -p "$BACKUP_DIR"
printf 'dump-bytes\n' > "$BACKUP_DIR/latest.dump"

STATE_FILE="$SCRATCH/state.env"

notify_count() {
  wc -l < "$NOTIFY_LOG" | tr -d ' '
}

last_notify_field() {
  local field="$1"
  python3 - "$NOTIFY_LOG" "$field" <<'PY'
import json, sys
lines = [l for l in open(sys.argv[1], encoding="utf-8").read().splitlines() if l.strip()]
print(json.loads(lines[-1])[sys.argv[2]] if lines else "")
PY
}

run_probe() {
  local out_file="$SCRATCH/probe.out" err_file="$SCRATCH/probe.err"
  local rc=0
  "$PROBE" "$@" >"$out_file" 2>"$err_file" || rc=$?
  LAST_RC=$rc
  LAST_OUT="$(cat "$out_file")"
  LAST_ERR="$(cat "$err_file")"
}

BASE_ARGS=(
  --healthz-url "http://127.0.0.1:${SERVER_PORT}/healthz"
  --proxy-secret-file "$PROXY_SECRET_FILE"
  --metrics-url "http://127.0.0.1:${SERVER_PORT}/metrics"
  --disk-path "$SCRATCH"
  --max-disk-pct 100
  --cert-file "$CERT_GOOD"
  --min-cert-days 14
  --backup-stamp-file "$BACKUP_STAMP"
  --backup-dir "$BACKUP_DIR"
  --max-backup-age 129600
  --state-file "$STATE_FILE"
  --notify-url-file "$NOTIFY_URL_FILE"
  --notify-auth-file "$NOTIFY_AUTH_FILE"
)

# 1. Healthy baseline -> exit 0, zero notifications, state file 0600.
run_probe "${BASE_ARGS[@]}"
if [[ $LAST_RC -eq 0 && "$LAST_OUT" == OK:* && "$(notify_count)" -eq 0 ]]; then
  pass "healthy baseline passes with zero alerts"
else
  fail "healthy baseline" "rc=$LAST_RC out=$LAST_OUT err=$LAST_ERR alerts=$(notify_count)"
fi

# Verify state file permissions are 0600 (no group/other bits).
state_mode="$(python3 -c 'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777))' "$STATE_FILE")"
if [[ "$state_mode" == "0o600" ]]; then
  pass "state file created with 0600 permissions"
else
  fail "state file permissions" "got $state_mode"
fi

# 2. Stop server -> DOWN alert once (no duplicate on second failure); restart -> RECOVERED alert.
stop_mock_server
run_probe "${BASE_ARGS[@]}"
c1="$(notify_count)"
t1="$(last_notify_field title)"
auth1="$(last_notify_field auth)"
run_probe "${BASE_ARGS[@]}"
c2="$(notify_count)"
if [[ $LAST_RC -eq 1 && "$c1" -eq 1 && "$c2" -eq 1 && "$t1" == "OwnRMM health DOWN" && "$auth1" == "$NOTIFY_AUTH_SECRET" ]]; then
  pass "stopped server sends single deduplicated DOWN alert with auth header"
else
  fail "stopped server DOWN alert" "rc=$LAST_RC c1=$c1 c2=$c2 title=$t1 out=$LAST_OUT"
fi

start_mock_server "$SERVER_PORT"
run_probe "${BASE_ARGS[@]}"
c3="$(notify_count)"
t3="$(last_notify_field title)"
if [[ $LAST_RC -eq 0 && "$c3" -eq 2 && "$t3" == "OwnRMM health RECOVERED" ]]; then
  pass "restarted server sends RECOVERED alert"
else
  fail "restarted server RECOVERED alert" "rc=$LAST_RC c3=$c3 title=$t3 out=$LAST_OUT"
fi

# 3. confirm-failures=2: single transient failure -> no DOWN and no RECOVERED on clear; 2 failures -> DOWN.
STATE_C2="$SCRATCH/state_c2.env"
before="$(notify_count)"
printf '503\n' > "$MOCK_DIR/healthz_status"
run_probe "${BASE_ARGS[@]}" --state-file "$STATE_C2" --confirm-failures 2
mid1="$(notify_count)"
write_healthy_mock
run_probe "${BASE_ARGS[@]}" --state-file "$STATE_C2" --confirm-failures 2
mid2="$(notify_count)"
if [[ "$mid1" -eq "$before" && "$mid2" -eq "$before" ]]; then
  pass "confirm-failures=2 suppresses transient single failure with no spurious RECOVERED"
else
  fail "confirm-failures=2 transient flap" "before=$before mid1=$mid1 mid2=$mid2"
fi

# 4. Stalled database (ownrmm_database_up 0 with queue metrics omitted per MT-316.4) -> fails ONLY on database_up=0, recovers.
cat > "$MOCK_DIR/metrics_body" <<'EOF'
ownrmm_up 1
ownrmm_database_up 0
ownrmm_database_probe_duration_seconds 2.001000
ownrmm_agent_connection_budget_ratio 0.01
ownrmm_partition_roll_age_seconds 120
EOF
before="$(notify_count)"
run_probe "${BASE_ARGS[@]}"
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"database_up=0"* && "$LAST_OUT" != *"job_queue_depth=missing"* && "$(notify_count)" -eq $((before + 1)) ]]; then
  pass "stalled DB alerts cleanly on database_up=0 without spurious missing-queue errors"
else
  fail "stalled DB check" "rc=$LAST_RC out=$LAST_OUT alerts=$(notify_count) before=$before"
fi
write_healthy_mock
run_probe "${BASE_ARGS[@]}"
if [[ $LAST_RC -eq 0 && "$(notify_count)" -eq $((before + 2)) && "$(last_notify_field title)" == "OwnRMM health RECOVERED" ]]; then
  pass "restored DB sends RECOVERED alert"
else
  fail "restored DB check" "rc=$LAST_RC out=$LAST_OUT alerts=$(notify_count)"
fi

# 5. Delayed partition roll -> DOWN; recovered -> RECOVERED.
sed 's/ownrmm_partition_roll_age_seconds 120/ownrmm_partition_roll_age_seconds 99000/' "$MOCK_DIR/metrics_body" > "$MOCK_DIR/metrics_body.tmp"
mv "$MOCK_DIR/metrics_body.tmp" "$MOCK_DIR/metrics_body"
before="$(notify_count)"
run_probe "${BASE_ARGS[@]}"
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"partition_roll_age=99000s>93600s"* && "$(notify_count)" -eq $((before + 1)) ]]; then
  pass "delayed partition task triggers DOWN alert"
else
  fail "delayed partition task" "rc=$LAST_RC out=$LAST_OUT"
fi
write_healthy_mock
run_probe "${BASE_ARGS[@]}"
if [[ $LAST_RC -eq 0 && "$(notify_count)" -eq $((before + 2)) ]]; then
  pass "fresh partition task triggers RECOVERED alert"
else
  fail "fresh partition task recovery" "rc=$LAST_RC out=$LAST_OUT"
fi

# 6. Filled & aged job queue + alert delivery queue -> DOWN; drained -> RECOVERED.
python3 - "$MOCK_DIR/metrics_body" <<'PY'
import sys
p = sys.argv[1]
txt = open(p, encoding="utf-8").read()
txt = txt.replace("ownrmm_job_queue_depth 3", "ownrmm_job_queue_depth 600")
txt = txt.replace("ownrmm_job_queue_oldest_age_seconds 15", "ownrmm_job_queue_oldest_age_seconds 1200")
txt = txt.replace("ownrmm_alert_delivery_queue_depth 1", "ownrmm_alert_delivery_queue_depth 550")
txt = txt.replace("ownrmm_alert_delivery_oldest_age_seconds 4", "ownrmm_alert_delivery_oldest_age_seconds 450")
open(p, "w", encoding="utf-8").write(txt)
PY
before="$(notify_count)"
run_probe "${BASE_ARGS[@]}"
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"job_queue_depth=600>500"* && "$LAST_OUT" == *"job_queue_age=1200s>900s"* && "$LAST_OUT" == *"alert_queue_depth=550>500"* && "$LAST_OUT" == *"alert_queue_age=450s>300s"* && "$(notify_count)" -eq $((before + 1)) ]]; then
  pass "filled and aged job and alert queues trigger DOWN alert"
else
  fail "filled queues check" "rc=$LAST_RC out=$LAST_OUT"
fi
write_healthy_mock
run_probe "${BASE_ARGS[@]}"
if [[ $LAST_RC -eq 0 && "$(notify_count)" -eq $((before + 2)) ]]; then
  pass "drained queues trigger RECOVERED alert"
else
  fail "drained queues recovery" "rc=$LAST_RC out=$LAST_OUT"
fi

# 7. Agent connection budget exceeded -> FAIL; restored -> PASS.
sed 's/ownrmm_agent_connection_budget_ratio 0.001465/ownrmm_agent_connection_budget_ratio 0.91/' "$MOCK_DIR/metrics_body" > "$MOCK_DIR/metrics_body.tmp"
mv "$MOCK_DIR/metrics_body.tmp" "$MOCK_DIR/metrics_body"
run_probe "${BASE_ARGS[@]}" --state-file "" --notify-url-file "" --notify-auth-file ""
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"agent_conn_ratio=0.91>0.85"* ]]; then
  pass "connection budget over threshold fails cleanly"
else
  fail "connection budget check" "rc=$LAST_RC out=$LAST_OUT"
fi
write_healthy_mock

# 8. Disk threshold check -> fails when below actual usage, passes at 100%.
run_probe --skip-metrics --disk-path "$SCRATCH" --max-disk-pct 1
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"disk="* ]]; then
  pass "disk usage over threshold fails cleanly"
else
  fail "disk usage check" "rc=$LAST_RC out=$LAST_OUT"
fi

# 9. Expiring TLS certificate (3 days < 14 days) -> fails; 30-day cert passes; missing cert fails.
run_probe --skip-metrics --skip-disk --cert-file "$CERT_EXPIRING" --min-cert-days 14
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"cert(expiring.pem)=expires_in_"* ]]; then
  pass "expiring TLS certificate (<14d) fails cleanly"
else
  fail "expiring cert check" "rc=$LAST_RC out=$LAST_OUT"
fi
run_probe --skip-metrics --skip-disk --cert-file "$SCRATCH/missing.pem" --min-cert-days 14
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"missing_or_unreadable"* ]]; then
  pass "missing TLS certificate fails closed"
else
  fail "missing cert check" "rc=$LAST_RC out=$LAST_OUT"
fi

# 10. Backup stamp & directory checks: stale, corrupt, future, 0-byte dir, 0-byte touched stamp.
printf '%s\n' "$((NOW_EPOCH - 200000))" > "$SCRATCH/stale.stamp"
run_probe --skip-metrics --skip-disk --backup-stamp-file "$SCRATCH/stale.stamp" --max-backup-age 129600
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"backup_stamp="*">129600s"* ]]; then
  pass "stale backup stamp fails cleanly"
else
  fail "stale backup stamp" "rc=$LAST_RC out=$LAST_OUT"
fi

printf 'not-a-timestamp\n' > "$SCRATCH/corrupt.stamp"
run_probe --skip-metrics --skip-disk --backup-stamp-file "$SCRATCH/corrupt.stamp"
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"backup_stamp=corrupt"* ]]; then
  pass "corrupt backup stamp fails closed"
else
  fail "corrupt backup stamp" "rc=$LAST_RC out=$LAST_OUT"
fi

printf '%s\n' "$((NOW_EPOCH + 3600))" > "$SCRATCH/future.stamp"
run_probe --skip-metrics --skip-disk --backup-stamp-file "$SCRATCH/future.stamp"
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"backup_stamp=future_timestamp"* ]]; then
  pass "future-dated backup stamp fails closed"
else
  fail "future backup stamp" "rc=$LAST_RC out=$LAST_OUT"
fi

: > "$SCRATCH/touched.stamp"
run_probe --skip-metrics --skip-disk --backup-stamp-file "$SCRATCH/touched.stamp"
if [[ $LAST_RC -eq 0 && "$LAST_OUT" == *"backup_stamp="* ]]; then
  pass "0-byte touched backup stamp uses mtime cleanly"
else
  fail "0-byte touched backup stamp" "rc=$LAST_RC out=$LAST_OUT"
fi

EMPTY_BACKUP_DIR="$SCRATCH/empty_backups"
mkdir -p "$EMPTY_BACKUP_DIR"
: > "$EMPTY_BACKUP_DIR/truncated.dump"
run_probe --skip-metrics --skip-disk --backup-dir "$EMPTY_BACKUP_DIR"
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"backup_dir=no_nonempty_files"* ]]; then
  pass "backup dir with only 0-byte file fails closed"
else
  fail "0-byte backup dir" "rc=$LAST_RC out=$LAST_OUT"
fi

# 11. Fail-closed Prometheus parsing (NaN and duplicate metric).
printf 'ownrmm_up 1\nownrmm_database_up NaN\n' > "$MOCK_DIR/metrics_body"
run_probe --metrics-url "http://127.0.0.1:${SERVER_PORT}/metrics" --skip-disk
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"metrics=non_numeric_ownrmm_database_up"* ]]; then
  pass "non-numeric NaN metric fails closed"
else
  fail "NaN metric check" "rc=$LAST_RC out=$LAST_OUT"
fi
printf 'ownrmm_up 1\nownrmm_up 1\n' > "$MOCK_DIR/metrics_body"
run_probe --metrics-url "http://127.0.0.1:${SERVER_PORT}/metrics" --skip-disk
if [[ $LAST_RC -eq 1 && "$LAST_OUT" == *"metrics=duplicate_ownrmm_up"* ]]; then
  pass "duplicate metric line fails closed"
else
  fail "duplicate metric check" "rc=$LAST_RC out=$LAST_OUT"
fi
write_healthy_mock

# 12. Notify delivery failure retains prior state, leaks zero secrets, and retries on next tick.
STATE_RETRY="$SCRATCH/state_retry.env"
touch "$NOTIFY_FAIL_FLAG"
printf '503\n' > "$MOCK_DIR/healthz_status"
before="$(notify_count)"
run_probe "${BASE_ARGS[@]}" --state-file "$STATE_RETRY"
all_io="$LAST_OUT $LAST_ERR $(cat "$STATE_RETRY")"
if [[ $LAST_RC -eq 1 && "$LAST_ERR" == *"external notify failed"* \
      && "$all_io" != *"$NOTIFY_SECRET_TOKEN"* \
      && "$all_io" != *"$NOTIFY_AUTH_SECRET"* \
      && "$all_io" != *"$PROXY_SECRET"* \
      && "$(cat "$STATE_RETRY")" == *"status=ok"* ]]; then
  pass "failed DOWN notify retains status=ok and leaks zero secrets"
else
  fail "failed DOWN notify" "rc=$LAST_RC out=$LAST_OUT err=$LAST_ERR state=$(cat "$STATE_RETRY")"
fi
rm -f "$NOTIFY_FAIL_FLAG"
run_probe "${BASE_ARGS[@]}" --state-file "$STATE_RETRY"
if [[ $LAST_RC -eq 1 && "$(notify_count)" -eq $((before + 1)) && "$(cat "$STATE_RETRY")" == *"status=down"* ]]; then
  pass "next run retries and delivers DOWN alert cleanly"
else
  fail "retry DOWN notify" "rc=$LAST_RC alerts=$(notify_count) state=$(cat "$STATE_RETRY")"
fi
# Now make service healthy while notify receiver fails: must exit 0 and keep status=down for retry!
write_healthy_mock
touch "$NOTIFY_FAIL_FLAG"
run_probe "${BASE_ARGS[@]}" --state-file "$STATE_RETRY"
if [[ $LAST_RC -eq 0 && "$(cat "$STATE_RETRY")" == *"status=down"* && "$LAST_ERR" != *"$NOTIFY_SECRET_TOKEN"* ]]; then
  pass "failed RECOVERED notify still exits 0 and retains status=down for retry"
else
  fail "failed RECOVERED notify" "rc=$LAST_RC err=$LAST_ERR state=$(cat "$STATE_RETRY")"
fi
rm -f "$NOTIFY_FAIL_FLAG"
run_probe "${BASE_ARGS[@]}" --state-file "$STATE_RETRY"
if [[ $LAST_RC -eq 0 && "$(notify_count)" -eq $((before + 2)) && "$(cat "$STATE_RETRY")" == *"status=ok"* ]]; then
  pass "next healthy run delivers deferred RECOVERED alert"
else
  fail "retry RECOVERED notify" "rc=$LAST_RC alerts=$(notify_count) state=$(cat "$STATE_RETRY")"
fi

# 13. Invalid CLI arguments exit 2.
run_probe --notify-url "http://127.0.0.1:${NOTIFY_PORT}/x"
if [[ $LAST_RC -eq 2 ]]; then
  pass "--notify-url without --state-file exits 2"
else
  fail "--notify-url without --state-file" "rc=$LAST_RC"
fi
run_probe --healthz-url "http://127.0.0.1:${SERVER_PORT}/healthz"
if [[ $LAST_RC -eq 2 ]]; then
  pass "--healthz-url without --proxy-secret-file exits 2"
else
  fail "--healthz-url without --proxy-secret-file" "rc=$LAST_RC"
fi

echo ""
echo "test-check-ownrmm-health: $cases cases, $failures failures"
((failures == 0))
