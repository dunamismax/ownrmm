#!/usr/bin/env bash
# Reusable isolated staging load-test and calibration wrapper for P6.1a, P6.1b, and P6.1
# (`TM-10`, `TM-11`, `TM-13`, `TM-15`, `TM-41`, `TM-47`, `TM-56`, `PR-104`, `PR-118`,
#  `PR-145`, `PR-149`, `PR-195`, `MT-23`, `MT-40`, `MT-84`, `MT-315`..`MT-317`, `Q-136`).
#
# Safety invariants:
# - Never changes DNS, Caddy fragments, systemd units, or production tenants.
# - Refuses non-loopback targets unless `--allow-non-loopback-staging` is passed explicitly.
# - Reads proxy marks and operator credentials strictly from files or environment variables;
#   never writes secrets to stdout, stderr, argv, or report files.
# - Records host load average and loopback `/metrics` before and after the run, and exits
#   nonzero if any job receipt is missing, duplicated, or hash-mismatched, or if
#   `ownrmm_stage_full_total{listener="agent"}` increases.
#
# Exit codes:
#   0  Calibration / load run passed all assertions
#   1  Verification failed (omitted/duplicated/corrupted receipt, storm bound, stage_full, etc.)
#   2  Invalid arguments or refused pre-flight safety check
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

SELF_TEST=0
BINARY=""
PROFILE="release"
USE_NICE=0
ALLOW_NON_LOOPBACK=0
ALLOW_ANY_TENANT_NAME=0

AGENT_URL=""
OPERATOR_URL=""
METRICS_URL=""
STORM_AGENT_URL=""
AGENT_ORIGIN="agent.staging.internal"
OPERATOR_ORIGIN="http://127.0.0.1:4197"
TENANT_ID=""
TENANT_NAME=""
ARCHIVE_TENANT=0

AGENT_PROXY_SECRET_FILE=""
OPERATOR_PROXY_SECRET_FILE=""
OPERATOR_COOKIE_FILE=""
OPERATOR_EMAIL=""
OPERATOR_PASSWORD_FILE=""
OPERATOR_TOTP_SECRET_FILE=""

AGENTS="500"
OLDEST_PEERS="0"
NO_FEATURE_PEERS="0"
DURATION_SECS="60"
CLIENT_IPS="50"
ENROLL_CLIENT_IPS=""
HEARTBEAT_SECS="60"
INVENTORY_SECS="300"
JOB_SECS="30"
JOBS_PER_BATCH="0"
JOB_OUTPUT_BYTES="4096"
CHURN_RATE="0.0"
STORM_AT_SECS=""
STORM_JITTER_MAX_SECS="30"
PREDICTED_BOUND_SECS="45"
RECONCILE_TIMEOUT_SECS="30"
VERIFY_JOB_DETAIL=0
INJECT_OMIT=0
INJECT_DUPLICATE=0
INJECT_CORRUPT=0
REPORT_JSON=""
REPORT_MD=""

usage() {
  cat <<'EOF'
usage: deploy/load-test.sh [options]

  Mode & binary:
    --self-test                           Run offline reconciliation self-test and exit
    --binary PATH                         Path to prebuilt load_generator binary
    --profile release|debug               Cargo build profile when --binary is omitted (default: release)
    --nice                                Run load_generator at nice -n 19 (AGENTS.md §5)

  Isolated staging endpoints (loopback only unless --allow-non-loopback-staging):
    --agent-url URL                       Staging agent listener URL (e.g. ws://127.0.0.1:4441)
    --operator-url URL                    Staging operator listener URL (e.g. http://127.0.0.1:4442)
    --metrics-url URL                     Loopback Prometheus /metrics URL (e.g. http://127.0.0.1:4443/metrics)
    --storm-agent-url URL                 Optional second staging agent URL for reconnect storm failover
    --agent-origin HOST                   Staging OWNRMM_AGENT_ORIGIN (default: agent.staging.internal)
    --operator-origin ORIGIN              Staging OWNRMM_OPERATOR_ORIGIN (default: http://127.0.0.1:4197)
    --allow-non-loopback-staging          Permit non-loopback staging URLs (never use against prod)

  Staging tenant & secret files (or matching OWNRMM_* env vars):
    --tenant-id UUID                      Reuse an existing isolated staging tenant
    --tenant-name NAME                    New staging tenant name (must start with load-staging-)
    --allow-any-tenant-name               Override load-staging-* tenant-name safety guard
    --archive-tenant-on-exit              Archive staging tenant after reconciliation
    --agent-proxy-secret-file PATH        Agent proxy secret file
    --operator-proxy-secret-file PATH     Operator proxy secret file
    --operator-cookie-file PATH           Pre-authenticated operator cookie file
    --operator-email EMAIL                Operator email (with password + TOTP secret files/env)
    --operator-password-file PATH         Operator password file
    --operator-totp-secret-file PATH      Operator base32 TOTP secret file

  Workload & verification parameters:
    --agents N                            Simulated agents (default: 500; Q-136 configurable)
    --oldest-peer-count M                 Agents advertising only job.start-grant (default: 0)
    --no-feature-peer-count F             Agents advertising empty features [] per PR-149 (default: 0)
    --duration-secs S                     Steady-load duration in seconds (default: 60; 1800 for P6.1b)
    --client-ips K                        Simulated client IP count (default: 50; 1 for single-NAT test)
    --enroll-client-ips E                 Distinct IPs during enrollment (default: auto)
    --heartbeat-interval-secs S           Heartbeat interval in seconds (default: 60)
    --inventory-interval-secs S           Inventory cadence in seconds (default: 300; 0 disables)
    --job-interval-secs S                 Job batch dispatch interval in seconds (default: 30; 0 disables)
    --jobs-per-batch B                    Jobs per batch (default: 0 = auto)
    --job-output-bytes BYTES              Bounded stdout size per job (default: 4096)
    --churn-rate FLOAT                    Fraction of agents churning per minute (default: 0.0)
    --storm-at-secs T                     Trigger simultaneous disconnect storm at T seconds
    --storm-jitter-max-secs S             PR-104 reconnect jitter ceiling in seconds (default: 30)
    --predicted-reconnect-bound-secs S    Pre-test predicted reconnect bound in seconds (default: 45)
    --reconcile-timeout-secs S            Grace window after duration for in-flight jobs (default: 30)
    --verify-job-detail                   Verify GET .../jobs/{id} for every job

  Synthetic failure-detection checks (P6.1a):
    --inject-omit-receipt                 Inject 1 omitted receipt (must fail nonzero)
    --inject-duplicate-receipt            Inject 1 duplicated receipt (must fail nonzero)
    --inject-corrupt-hash                 Inject 1 corrupted output hash (must fail nonzero)

  Reports:
    --report-json PATH                    Write JSON report
    --report-md PATH                      Write Markdown report
EOF
}

bad_arg() {
  echo "ERROR: $*" >&2
  exit 2
}

is_loopback_url() {
  local url="$1"
  [[ "$url" =~ ^(http|ws)://(127\.0\.0\.1|localhost|\[::1\]):[0-9]+(/.*)?$ ]]
}

host_load_summary() {
  if [[ -r /proc/loadavg ]]; then
    awk '{ printf "%s %s %s", $1, $2, $3 }' /proc/loadavg
  elif command -v sysctl > /dev/null 2>&1; then
    sysctl -n vm.loadavg 2> /dev/null | tr -d '{}' | awk '{ printf "%s %s %s", $1, $2, $3 }'
  else
    uptime | awk -F'load average[s]?: ' '{ print $2 }'
  fi
}

scrape_stage_full() {
  local url="$1"
  local body agent_val op_val
  if ! command -v curl > /dev/null 2>&1; then
    echo "unavailable"
    return 0
  fi
  if ! body="$(curl -fsS --max-time 5 "$url" 2> /dev/null)"; then
    echo "unreachable"
    return 0
  fi
  agent_val="$(printf '%s\n' "$body" | awk '$1 == "ownrmm_stage_full_total{listener=\"agent\"}" { print $2; exit }')"
  op_val="$(printf '%s\n' "$body" | awk '$1 == "ownrmm_stage_full_total{listener=\"operator\"}" { print $2; exit }')"
  printf 'agent=%s operator=%s' "${agent_val:-n/a}" "${op_val:-n/a}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --self-test) SELF_TEST=1; shift ;;
    --binary) [[ $# -ge 2 ]] || bad_arg "--binary requires a path"; BINARY="$2"; shift 2 ;;
    --profile) [[ $# -ge 2 ]] || bad_arg "--profile requires release or debug"; PROFILE="$2"; shift 2 ;;
    --nice) USE_NICE=1; shift ;;
    --allow-non-loopback-staging) ALLOW_NON_LOOPBACK=1; shift ;;
    --allow-any-tenant-name) ALLOW_ANY_TENANT_NAME=1; shift ;;
    --archive-tenant-on-exit) ARCHIVE_TENANT=1; shift ;;
    --agent-url) [[ $# -ge 2 ]] || bad_arg "--agent-url requires a URL"; AGENT_URL="$2"; shift 2 ;;
    --operator-url) [[ $# -ge 2 ]] || bad_arg "--operator-url requires a URL"; OPERATOR_URL="$2"; shift 2 ;;
    --metrics-url) [[ $# -ge 2 ]] || bad_arg "--metrics-url requires a URL"; METRICS_URL="$2"; shift 2 ;;
    --storm-agent-url) [[ $# -ge 2 ]] || bad_arg "--storm-agent-url requires a URL"; STORM_AGENT_URL="$2"; shift 2 ;;
    --agent-origin) [[ $# -ge 2 ]] || bad_arg "--agent-origin requires a host"; AGENT_ORIGIN="$2"; shift 2 ;;
    --operator-origin) [[ $# -ge 2 ]] || bad_arg "--operator-origin requires an origin"; OPERATOR_ORIGIN="$2"; shift 2 ;;
    --tenant-id) [[ $# -ge 2 ]] || bad_arg "--tenant-id requires a UUID"; TENANT_ID="$2"; shift 2 ;;
    --tenant-name) [[ $# -ge 2 ]] || bad_arg "--tenant-name requires a name"; TENANT_NAME="$2"; shift 2 ;;
    --agent-proxy-secret-file) [[ $# -ge 2 ]] || bad_arg "--agent-proxy-secret-file requires a path"; AGENT_PROXY_SECRET_FILE="$2"; shift 2 ;;
    --operator-proxy-secret-file) [[ $# -ge 2 ]] || bad_arg "--operator-proxy-secret-file requires a path"; OPERATOR_PROXY_SECRET_FILE="$2"; shift 2 ;;
    --operator-cookie-file) [[ $# -ge 2 ]] || bad_arg "--operator-cookie-file requires a path"; OPERATOR_COOKIE_FILE="$2"; shift 2 ;;
    --operator-email) [[ $# -ge 2 ]] || bad_arg "--operator-email requires an email"; OPERATOR_EMAIL="$2"; shift 2 ;;
    --operator-password-file) [[ $# -ge 2 ]] || bad_arg "--operator-password-file requires a path"; OPERATOR_PASSWORD_FILE="$2"; shift 2 ;;
    --operator-totp-secret-file) [[ $# -ge 2 ]] || bad_arg "--operator-totp-secret-file requires a path"; OPERATOR_TOTP_SECRET_FILE="$2"; shift 2 ;;
    --agents) [[ $# -ge 2 ]] || bad_arg "--agents requires a number"; AGENTS="$2"; shift 2 ;;
    --oldest-peer-count) [[ $# -ge 2 ]] || bad_arg "--oldest-peer-count requires a number"; OLDEST_PEERS="$2"; shift 2 ;;
    --no-feature-peer-count) [[ $# -ge 2 ]] || bad_arg "--no-feature-peer-count requires a number"; NO_FEATURE_PEERS="$2"; shift 2 ;;
    --duration-secs) [[ $# -ge 2 ]] || bad_arg "--duration-secs requires seconds"; DURATION_SECS="$2"; shift 2 ;;
    --client-ips) [[ $# -ge 2 ]] || bad_arg "--client-ips requires a count"; CLIENT_IPS="$2"; shift 2 ;;
    --enroll-client-ips) [[ $# -ge 2 ]] || bad_arg "--enroll-client-ips requires a count"; ENROLL_CLIENT_IPS="$2"; shift 2 ;;
    --heartbeat-interval-secs) [[ $# -ge 2 ]] || bad_arg "--heartbeat-interval-secs requires seconds"; HEARTBEAT_SECS="$2"; shift 2 ;;
    --inventory-interval-secs) [[ $# -ge 2 ]] || bad_arg "--inventory-interval-secs requires seconds"; INVENTORY_SECS="$2"; shift 2 ;;
    --job-interval-secs) [[ $# -ge 2 ]] || bad_arg "--job-interval-secs requires seconds"; JOB_SECS="$2"; shift 2 ;;
    --jobs-per-batch) [[ $# -ge 2 ]] || bad_arg "--jobs-per-batch requires a count"; JOBS_PER_BATCH="$2"; shift 2 ;;
    --job-output-bytes) [[ $# -ge 2 ]] || bad_arg "--job-output-bytes requires bytes"; JOB_OUTPUT_BYTES="$2"; shift 2 ;;
    --churn-rate) [[ $# -ge 2 ]] || bad_arg "--churn-rate requires a float"; CHURN_RATE="$2"; shift 2 ;;
    --storm-at-secs) [[ $# -ge 2 ]] || bad_arg "--storm-at-secs requires seconds"; STORM_AT_SECS="$2"; shift 2 ;;
    --storm-jitter-max-secs) [[ $# -ge 2 ]] || bad_arg "--storm-jitter-max-secs requires seconds"; STORM_JITTER_MAX_SECS="$2"; shift 2 ;;
    --predicted-reconnect-bound-secs) [[ $# -ge 2 ]] || bad_arg "--predicted-reconnect-bound-secs requires seconds"; PREDICTED_BOUND_SECS="$2"; shift 2 ;;
    --reconcile-timeout-secs) [[ $# -ge 2 ]] || bad_arg "--reconcile-timeout-secs requires seconds"; RECONCILE_TIMEOUT_SECS="$2"; shift 2 ;;
    --verify-job-detail) VERIFY_JOB_DETAIL=1; shift ;;
    --inject-omit-receipt) INJECT_OMIT=1; shift ;;
    --inject-duplicate-receipt) INJECT_DUPLICATE=1; shift ;;
    --inject-corrupt-hash) INJECT_CORRUPT=1; shift ;;
    --report-json) [[ $# -ge 2 ]] || bad_arg "--report-json requires a path"; REPORT_JSON="$2"; shift 2 ;;
    --report-md) [[ $# -ge 2 ]] || bad_arg "--report-md requires a path"; REPORT_MD="$2"; shift 2 ;;
    *) bad_arg "unknown argument: $1" ;;
  esac
done

if [[ "$PROFILE" != "release" && "$PROFILE" != "debug" ]]; then
  bad_arg "--profile must be release or debug"
fi

resolve_binary() {
  if [[ -n "$BINARY" ]]; then
    [[ -x "$BINARY" ]] || bad_arg "--binary is not executable: $BINARY"
    echo "$BINARY"
    return 0
  fi
  if [[ "$PROFILE" == "release" ]]; then
    (cd "$ROOT" && cargo build --locked --release -p ownrmm-server --example load_generator >&2)
    echo "$ROOT/target/release/examples/load_generator"
  else
    (cd "$ROOT" && cargo build --locked -p ownrmm-server --example load_generator >&2)
    echo "$ROOT/target/debug/examples/load_generator"
  fi
}

if [[ "$SELF_TEST" -eq 1 ]]; then
  BIN="$(resolve_binary)"
  exec "$BIN" --self-test
fi

[[ -n "$AGENT_URL" ]] || bad_arg "--agent-url is required (or pass --self-test)"
[[ -n "$OPERATOR_URL" ]] || bad_arg "--operator-url is required (or pass --self-test)"

if [[ "$ALLOW_NON_LOOPBACK" -eq 0 ]]; then
  for url in "$AGENT_URL" "$OPERATOR_URL" "$METRICS_URL" "$STORM_AGENT_URL"; do
    [[ -z "$url" ]] && continue
    if ! is_loopback_url "$url"; then
      bad_arg "refusing non-loopback target '$url' without --allow-non-loopback-staging"
    fi
  done
fi

if [[ -n "$TENANT_NAME" && "$ALLOW_ANY_TENANT_NAME" -eq 0 && "$TENANT_NAME" != load-staging-* ]]; then
  bad_arg "refusing staging tenant name '$TENANT_NAME' (must start with load-staging- or pass --allow-any-tenant-name)"
fi

BIN="$(resolve_binary)"

declare -a cmd=(
  "$BIN"
  --agent-url "$AGENT_URL"
  --operator-url "$OPERATOR_URL"
  --agent-origin "$AGENT_ORIGIN"
  --operator-origin "$OPERATOR_ORIGIN"
  --agents "$AGENTS"
  --oldest-peer-count "$OLDEST_PEERS"
  --no-feature-peer-count "$NO_FEATURE_PEERS"
  --duration-secs "$DURATION_SECS"
  --client-ips "$CLIENT_IPS"
  --heartbeat-interval-secs "$HEARTBEAT_SECS"
  --inventory-interval-secs "$INVENTORY_SECS"
  --job-interval-secs "$JOB_SECS"
  --jobs-per-batch "$JOBS_PER_BATCH"
  --job-output-bytes "$JOB_OUTPUT_BYTES"
  --churn-rate "$CHURN_RATE"
  --storm-jitter-max-secs "$STORM_JITTER_MAX_SECS"
  --predicted-reconnect-bound-secs "$PREDICTED_BOUND_SECS"
  --reconcile-timeout-secs "$RECONCILE_TIMEOUT_SECS"
)

[[ "$ALLOW_NON_LOOPBACK" -eq 1 ]] && cmd+=(--allow-non-loopback-staging)
[[ "$ALLOW_ANY_TENANT_NAME" -eq 1 ]] && cmd+=(--allow-any-tenant-name)
[[ "$ARCHIVE_TENANT" -eq 1 ]] && cmd+=(--archive-tenant-on-exit)
[[ -n "$METRICS_URL" ]] && cmd+=(--metrics-url "$METRICS_URL")
[[ -n "$STORM_AGENT_URL" ]] && cmd+=(--storm-agent-url "$STORM_AGENT_URL")
[[ -n "$TENANT_ID" ]] && cmd+=(--tenant-id "$TENANT_ID")
[[ -n "$TENANT_NAME" ]] && cmd+=(--tenant-name "$TENANT_NAME")
[[ -n "$ENROLL_CLIENT_IPS" ]] && cmd+=(--enroll-client-ips "$ENROLL_CLIENT_IPS")
[[ -n "$STORM_AT_SECS" ]] && cmd+=(--storm-at-secs "$STORM_AT_SECS")
[[ -n "$AGENT_PROXY_SECRET_FILE" ]] && cmd+=(--agent-proxy-secret-file "$AGENT_PROXY_SECRET_FILE")
[[ -n "$OPERATOR_PROXY_SECRET_FILE" ]] && cmd+=(--operator-proxy-secret-file "$OPERATOR_PROXY_SECRET_FILE")
[[ -n "$OPERATOR_COOKIE_FILE" ]] && cmd+=(--operator-cookie-file "$OPERATOR_COOKIE_FILE")
[[ -n "$OPERATOR_EMAIL" ]] && cmd+=(--operator-email "$OPERATOR_EMAIL")
[[ -n "$OPERATOR_PASSWORD_FILE" ]] && cmd+=(--operator-password-file "$OPERATOR_PASSWORD_FILE")
[[ -n "$OPERATOR_TOTP_SECRET_FILE" ]] && cmd+=(--operator-totp-secret-file "$OPERATOR_TOTP_SECRET_FILE")
[[ "$VERIFY_JOB_DETAIL" -eq 1 ]] && cmd+=(--verify-job-detail)
[[ "$INJECT_OMIT" -eq 1 ]] && cmd+=(--inject-omit-receipt)
[[ "$INJECT_DUPLICATE" -eq 1 ]] && cmd+=(--inject-duplicate-receipt)
[[ "$INJECT_CORRUPT" -eq 1 ]] && cmd+=(--inject-corrupt-hash)
[[ -n "$REPORT_JSON" ]] && cmd+=(--report-json "$REPORT_JSON")
[[ -n "$REPORT_MD" ]] && cmd+=(--report-md "$REPORT_MD")

echo "load-test pre-flight: loadavg=($(host_load_summary)) agents=$AGENTS duration=${DURATION_SECS}s client_ips=$CLIENT_IPS"
if [[ -n "$METRICS_URL" ]]; then
  echo "load-test pre-flight: stage_full_before=($(scrape_stage_full "$METRICS_URL"))"
fi

rc=0
if [[ "$USE_NICE" -eq 1 ]]; then
  nice -n 19 "${cmd[@]}" || rc=$?
else
  "${cmd[@]}" || rc=$?
fi

echo "load-test post-flight: exit=$rc loadavg=($(host_load_summary))"
if [[ -n "$METRICS_URL" ]]; then
  echo "load-test post-flight: stage_full_after=($(scrape_stage_full "$METRICS_URL"))"
fi
exit "$rc"
