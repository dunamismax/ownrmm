#!/usr/bin/env bash
# Independent external health probe for ownrmm-server (`P6.3b`, `MT-318`, `MT-319`).
#
# Runs completely outside ownrmm-server and OwnRMM's own alert pipeline (`alert_routes` / `delivery`),
# requires zero database credentials, never exposes secrets on argv or in logs/stdout/stderr, and
# supports both single-shot host monitoring (`host-alert` / systemd timer) and standalone stateful
# transition alerting (`DOWN` -> `RECOVERED`) to an external ntfy-compatible HTTP receiver.
#
# Exit codes:
#   0  All enabled checks passed
#   1  One or more checks failed
#   2  Invalid command-line arguments or configuration
set -euo pipefail

METRICS_URL="http://127.0.0.1:4343/metrics"
SKIP_METRICS=0
HEALTHZ_URL=""
HEALTHZ_NO_PROXY_HEADERS=0
PROXY_SECRET_FILE=""
CLIENT_ADDRESS="127.0.0.1"
HTTP_TIMEOUT=5

MAX_PARTITION_AGE=93600
MAX_JOB_QUEUE_DEPTH=500
MAX_JOB_QUEUE_AGE=900
MAX_ALERT_QUEUE_DEPTH=500
MAX_ALERT_QUEUE_AGE=300
MAX_CONN_RATIO="0.85"

DISK_PATH="/"
SKIP_DISK=0
MAX_DISK_PCT=85

MIN_CERT_DAYS=14
declare -a CERT_FILES=()
declare -a TLS_CONNECTS=()
TLS_SERVERNAME=""

BACKUP_STAMP_FILE=""
BACKUP_DIR=""
MAX_BACKUP_AGE=129600

STATE_FILE=""
NOTIFY_URL=""
NOTIFY_URL_FILE=""
NOTIFY_AUTH_FILE=""
CONFIRM_FAILURES=1
NOTIFY_TITLE_PREFIX="OwnRMM health"

usage() {
  cat <<'EOF'
usage: deploy/check-ownrmm-health.sh [options]

  Service & metrics checks:
    --metrics-url URL             Loopback Prometheus /metrics URL (default: http://127.0.0.1:4343/metrics)
    --skip-metrics                Skip /metrics scrape and metric threshold checks
    --healthz-url URL             Optional operator /healthz URL (requires --proxy-secret-file unless --healthz-no-proxy-headers)
    --proxy-secret-file PATH      File holding OWNRMM_OPERATOR_PROXY_SECRET (passed via curl --config stdin)
    --healthz-no-proxy-headers    Allow --healthz-url without proxy headers (e.g. behind proxy front)
    --client-address IP           x-ownrmm-client-address for /healthz (default: 127.0.0.1)
    --http-timeout SECONDS        HTTP and TLS connect timeout in seconds (default: 5)

  Metric thresholds (MT-318):
    --max-partition-age SECONDS   Max ownrmm_partition_roll_age_seconds (default: 93600 = 26h)
    --max-job-queue-depth N       Max ownrmm_job_queue_depth (default: 500)
    --max-job-queue-age SECONDS   Max ownrmm_job_queue_oldest_age_seconds (default: 900 = 15m)
    --max-alert-queue-depth N     Max ownrmm_alert_delivery_queue_depth (default: 500)
    --max-alert-queue-age SECONDS Max ownrmm_alert_delivery_oldest_age_seconds (default: 300 = 5m)
    --max-conn-ratio FLOAT        Max ownrmm_agent_connection_budget_ratio (default: 0.85)

  Host checks:
    --disk-path PATH              Filesystem path for df -P check (default: /)
    --max-disk-pct PERCENT        Max disk used percent 1..100 (default: 85)
    --skip-disk                   Skip disk usage check
    --cert-file PATH              PEM certificate file to check (repeatable)
    --tls-connect HOST:PORT       TLS endpoint to probe for cert expiry (repeatable)
    --tls-servername HOST         SNI hostname for --tls-connect
    --min-cert-days DAYS          Minimum certificate remaining days (default: 14)
    --backup-stamp-file PATH      Backup timestamp file (epoch integer or 0-byte mtime stamp)
    --backup-dir PATH             Backup directory (newest non-empty regular file mtime)
    --max-backup-age SECONDS      Max backup age in seconds (default: 129600 = 36h)

  Stateful external alerting (independent of OwnRMM):
    --state-file PATH             State file (0600) for DOWN -> RECOVERED transition deduplication
    --notify-url-file PATH        File holding external ntfy-compatible HTTP POST URL (recommended in prod)
    --notify-url URL              Direct external notify URL (for local/automated tests only)
    --notify-auth-file PATH       Optional file holding Authorization header value (e.g. Bearer <token>)
    --confirm-failures N          Consecutive failures before sending DOWN alert (default: 1)
    --notify-title-prefix TEXT    Notification title prefix (default: OwnRMM health)
EOF
}

bad_arg() {
  echo "ERROR: $*" >&2
  exit 2
}

is_uint() {
  [[ "$1" =~ ^[0-9]+$ ]]
}

is_pos_int() {
  [[ "$1" =~ ^[1-9][0-9]*$ ]]
}

is_ufloat() {
  [[ "$1" =~ ^[0-9]+(\.[0-9]+)?$ ]]
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --metrics-url) [[ $# -ge 2 ]] || bad_arg "--metrics-url requires a value"; METRICS_URL="$2"; shift 2 ;;
    --skip-metrics) SKIP_METRICS=1; shift ;;
    --healthz-url) [[ $# -ge 2 ]] || bad_arg "--healthz-url requires a value"; HEALTHZ_URL="$2"; shift 2 ;;
    --proxy-secret-file) [[ $# -ge 2 ]] || bad_arg "--proxy-secret-file requires a value"; PROXY_SECRET_FILE="$2"; shift 2 ;;
    --healthz-no-proxy-headers) HEALTHZ_NO_PROXY_HEADERS=1; shift ;;
    --client-address) [[ $# -ge 2 ]] || bad_arg "--client-address requires a value"; CLIENT_ADDRESS="$2"; shift 2 ;;
    --http-timeout) [[ $# -ge 2 ]] || bad_arg "--http-timeout requires a value"; HTTP_TIMEOUT="$2"; shift 2 ;;
    --max-partition-age) [[ $# -ge 2 ]] || bad_arg "--max-partition-age requires a value"; MAX_PARTITION_AGE="$2"; shift 2 ;;
    --max-job-queue-depth) [[ $# -ge 2 ]] || bad_arg "--max-job-queue-depth requires a value"; MAX_JOB_QUEUE_DEPTH="$2"; shift 2 ;;
    --max-job-queue-age) [[ $# -ge 2 ]] || bad_arg "--max-job-queue-age requires a value"; MAX_JOB_QUEUE_AGE="$2"; shift 2 ;;
    --max-alert-queue-depth) [[ $# -ge 2 ]] || bad_arg "--max-alert-queue-depth requires a value"; MAX_ALERT_QUEUE_DEPTH="$2"; shift 2 ;;
    --max-alert-queue-age) [[ $# -ge 2 ]] || bad_arg "--max-alert-queue-age requires a value"; MAX_ALERT_QUEUE_AGE="$2"; shift 2 ;;
    --max-conn-ratio) [[ $# -ge 2 ]] || bad_arg "--max-conn-ratio requires a value"; MAX_CONN_RATIO="$2"; shift 2 ;;
    --disk-path) [[ $# -ge 2 ]] || bad_arg "--disk-path requires a value"; DISK_PATH="$2"; shift 2 ;;
    --max-disk-pct) [[ $# -ge 2 ]] || bad_arg "--max-disk-pct requires a value"; MAX_DISK_PCT="$2"; shift 2 ;;
    --skip-disk) SKIP_DISK=1; shift ;;
    --cert-file) [[ $# -ge 2 ]] || bad_arg "--cert-file requires a value"; CERT_FILES+=("$2"); shift 2 ;;
    --tls-connect) [[ $# -ge 2 ]] || bad_arg "--tls-connect requires a value"; TLS_CONNECTS+=("$2"); shift 2 ;;
    --tls-servername) [[ $# -ge 2 ]] || bad_arg "--tls-servername requires a value"; TLS_SERVERNAME="$2"; shift 2 ;;
    --min-cert-days) [[ $# -ge 2 ]] || bad_arg "--min-cert-days requires a value"; MIN_CERT_DAYS="$2"; shift 2 ;;
    --backup-stamp-file) [[ $# -ge 2 ]] || bad_arg "--backup-stamp-file requires a value"; BACKUP_STAMP_FILE="$2"; shift 2 ;;
    --backup-dir) [[ $# -ge 2 ]] || bad_arg "--backup-dir requires a value"; BACKUP_DIR="$2"; shift 2 ;;
    --max-backup-age) [[ $# -ge 2 ]] || bad_arg "--max-backup-age requires a value"; MAX_BACKUP_AGE="$2"; shift 2 ;;
    --state-file) [[ $# -ge 2 ]] || bad_arg "--state-file requires a value"; STATE_FILE="$2"; shift 2 ;;
    --notify-url) [[ $# -ge 2 ]] || bad_arg "--notify-url requires a value"; NOTIFY_URL="$2"; shift 2 ;;
    --notify-url-file) [[ $# -ge 2 ]] || bad_arg "--notify-url-file requires a value"; NOTIFY_URL_FILE="$2"; shift 2 ;;
    --notify-auth-file) [[ $# -ge 2 ]] || bad_arg "--notify-auth-file requires a value"; NOTIFY_AUTH_FILE="$2"; shift 2 ;;
    --confirm-failures) [[ $# -ge 2 ]] || bad_arg "--confirm-failures requires a value"; CONFIRM_FAILURES="$2"; shift 2 ;;
    --notify-title-prefix) [[ $# -ge 2 ]] || bad_arg "--notify-title-prefix requires a value"; NOTIFY_TITLE_PREFIX="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) bad_arg "unknown argument: $1" ;;
  esac
done

# Validate numeric and mutually dependent arguments fail-closed (exit 2).
is_pos_int "$HTTP_TIMEOUT" || bad_arg "--http-timeout must be a positive integer"
is_uint "$MAX_PARTITION_AGE" || bad_arg "--max-partition-age must be a non-negative integer"
is_uint "$MAX_JOB_QUEUE_DEPTH" || bad_arg "--max-job-queue-depth must be a non-negative integer"
is_uint "$MAX_JOB_QUEUE_AGE" || bad_arg "--max-job-queue-age must be a non-negative integer"
is_uint "$MAX_ALERT_QUEUE_DEPTH" || bad_arg "--max-alert-queue-depth must be a non-negative integer"
is_uint "$MAX_ALERT_QUEUE_AGE" || bad_arg "--max-alert-queue-age must be a non-negative integer"
is_ufloat "$MAX_CONN_RATIO" || bad_arg "--max-conn-ratio must be a non-negative decimal"
if ! is_pos_int "$MAX_DISK_PCT" || ((MAX_DISK_PCT > 100)); then
  bad_arg "--max-disk-pct must be 1..100"
fi
is_uint "$MIN_CERT_DAYS" || bad_arg "--min-cert-days must be a non-negative integer"
is_uint "$MAX_BACKUP_AGE" || bad_arg "--max-backup-age must be a non-negative integer"
is_pos_int "$CONFIRM_FAILURES" || bad_arg "--confirm-failures must be a positive integer"

if [[ -n "$HEALTHZ_URL" && "$HEALTHZ_NO_PROXY_HEADERS" -eq 0 && -z "$PROXY_SECRET_FILE" ]]; then
  bad_arg "--healthz-url requires --proxy-secret-file (or explicit --healthz-no-proxy-headers)"
fi
if [[ -n "$NOTIFY_URL" && -n "$NOTIFY_URL_FILE" ]]; then
  bad_arg "specify at most one of --notify-url or --notify-url-file"
fi
if [[ ( -n "$NOTIFY_URL" || -n "$NOTIFY_URL_FILE" ) && -z "$STATE_FILE" ]]; then
  bad_arg "--notify-url / --notify-url-file requires --state-file for transition deduplication"
fi

# Strip at most one trailing CR/LF, reject empty or embedded control characters, and return value.
read_secret_file() {
  local path="$1"
  [[ -f "$path" && -r "$path" ]] || return 1
  python3 - "$path" <<'PY'
import sys
with open(sys.argv[1], "rb") as fh:
    raw = fh.read()
if raw.endswith(b"\r\n"):
    raw = raw[:-2]
elif raw.endswith(b"\n"):
    raw = raw[:-1]
if not raw or any(b < 0x20 or b == 0x7f for b in raw):
    sys.exit(1)
sys.stdout.buffer.write(raw)
PY
}

# Escape backslash and double-quote for curl --config - double-quoted strings.
curl_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

# Portable file modification time in Unix epoch seconds.
file_mtime() {
  local path="$1"
  if stat -c %Y "$path" 2>/dev/null; then
    return 0
  fi
  stat -f %m "$path" 2>/dev/null
}

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-health.XXXXXX")"
chmod 0700 "$TMP_DIR"
LOCK_DIR=""
LOCK_FD=""

# shellcheck disable=SC2329
cleanup() {
  if [[ -n "${LOCK_FD:-}" ]]; then
    exec {LOCK_FD}>&- 2>/dev/null || true
  fi
  if [[ -n "${LOCK_DIR:-}" && -d "$LOCK_DIR" ]]; then
    rmdir "$LOCK_DIR" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

declare -a FAILURES=()
declare -a OK_NOTES=()

add_fail() {
  FAILURES+=("$1")
}

add_ok() {
  OK_NOTES+=("$1")
}

# 1. Optional operator /healthz check.
check_healthz() {
  local body="$TMP_DIR/healthz.json"
  local code rc=0
  local cfg="$TMP_DIR/healthz.curl"
  umask 077
  if [[ "$HEALTHZ_NO_PROXY_HEADERS" -eq 1 ]]; then
    {
      printf 'url = "%s"\n' "$(curl_escape "$HEALTHZ_URL")"
      printf 'max-time = %s\n' "$HTTP_TIMEOUT"
      printf 'connect-timeout = %s\n' "$HTTP_TIMEOUT"
    } > "$cfg"
  else
    local secret
    if ! secret="$(read_secret_file "$PROXY_SECRET_FILE")"; then
      add_fail "healthz=proxy_secret_unreadable"
      return
    fi
    {
      printf 'url = "%s"\n' "$(curl_escape "$HEALTHZ_URL")"
      printf 'header = "x-ownrmm-proxy: %s"\n' "$(curl_escape "$secret")"
      printf 'header = "x-ownrmm-client-address: %s"\n' "$(curl_escape "$CLIENT_ADDRESS")"
      printf 'max-time = %s\n' "$HTTP_TIMEOUT"
      printf 'connect-timeout = %s\n' "$HTTP_TIMEOUT"
    } > "$cfg"
  fi
  code="$(curl -s -o "$body" -w '%{http_code}' --config - < "$cfg" 2>/dev/null)" || rc=$?
  rm -f "$cfg"
  if ((rc != 0)); then
    add_fail "healthz=curl_exit_${rc}"
    return
  fi
  if [[ "$code" != "200" ]]; then
    add_fail "healthz=http_${code}"
    return
  fi
  if python3 - "$body" <<'PY' 2>/dev/null
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    doc = json.load(fh)
if not isinstance(doc, dict) or doc.get("status") != "ok" or doc.get("database") != "ok":
    sys.exit(1)
PY
  then
    add_ok "healthz=ok"
  else
    add_fail "healthz=unhealthy_payload"
  fi
}

# 2. Loopback /metrics scrape & strict fail-closed threshold evaluation.
check_metrics() {
  local body="$TMP_DIR/metrics.txt"
  local code rc=0
  code="$(curl -s -o "$body" -w '%{http_code}' --connect-timeout "$HTTP_TIMEOUT" --max-time "$HTTP_TIMEOUT" "$METRICS_URL" 2>/dev/null)" || rc=$?
  if ((rc != 0)); then
    add_fail "metrics=unreachable_curl_${rc}"
    return
  fi
  if [[ "$code" != "200" ]]; then
    add_fail "metrics=http_${code}"
    return
  fi

  local eval_out
  eval_out="$(awk \
    -v max_part="$MAX_PARTITION_AGE" \
    -v max_jdepth="$MAX_JOB_QUEUE_DEPTH" \
    -v max_jage="$MAX_JOB_QUEUE_AGE" \
    -v max_adepth="$MAX_ALERT_QUEUE_DEPTH" \
    -v max_aage="$MAX_ALERT_QUEUE_AGE" \
    -v max_conn="$MAX_CONN_RATIO" '
    BEGIN { bad = 0 }
    /^[[:space:]]*$/ || /^#/ { next }
    {
      if (NF != 2) { print "FAIL metrics=malformed_line"; bad = 1; exit 0 }
      key = $1
      raw = $2
      if (raw !~ /^[0-9]+(\.[0-9]+)?$/) { print "FAIL metrics=non_numeric_" key; bad = 1; exit 0 }
      if (seen[key]++) { print "FAIL metrics=duplicate_" key; bad = 1; exit 0 }
      val[key] = raw + 0
      raw_str[key] = raw
    }
    END {
      if (bad) exit 0
      if (!("ownrmm_up" in seen) || val["ownrmm_up"] != 1) {
        print "FAIL ownrmm_up=" (("ownrmm_up" in seen) ? raw_str["ownrmm_up"] : "missing")
      }
      if (!("ownrmm_database_up" in seen)) {
        print "FAIL database_up=missing"
        db_up = 0
      } else if (val["ownrmm_database_up"] != 1) {
        print "FAIL database_up=" raw_str["ownrmm_database_up"]
        db_up = 0
      } else {
        db_up = 1
      }

      if (!("ownrmm_partition_roll_age_seconds" in seen)) {
        print "FAIL partition_roll_age=missing"
      } else if (val["ownrmm_partition_roll_age_seconds"] > (max_part + 0)) {
        print "FAIL partition_roll_age=" raw_str["ownrmm_partition_roll_age_seconds"] "s>" max_part "s"
      }

      if (!("ownrmm_agent_connection_budget_ratio" in seen)) {
        print "FAIL agent_conn_ratio=missing"
      } else if (val["ownrmm_agent_connection_budget_ratio"] > (max_conn + 0)) {
        print "FAIL agent_conn_ratio=" raw_str["ownrmm_agent_connection_budget_ratio"] ">" max_conn
      }

      if (db_up == 1) {
        if (!("ownrmm_job_queue_depth" in seen)) {
          print "FAIL job_queue_depth=missing"
        } else if (val["ownrmm_job_queue_depth"] > (max_jdepth + 0)) {
          print "FAIL job_queue_depth=" raw_str["ownrmm_job_queue_depth"] ">" max_jdepth
        }
        if (!("ownrmm_job_queue_oldest_age_seconds" in seen)) {
          print "FAIL job_queue_age=missing"
        } else if (val["ownrmm_job_queue_oldest_age_seconds"] > (max_jage + 0)) {
          print "FAIL job_queue_age=" raw_str["ownrmm_job_queue_oldest_age_seconds"] "s>" max_jage "s"
        }
        if (!("ownrmm_alert_delivery_queue_depth" in seen)) {
          print "FAIL alert_queue_depth=missing"
        } else if (val["ownrmm_alert_delivery_queue_depth"] > (max_adepth + 0)) {
          print "FAIL alert_queue_depth=" raw_str["ownrmm_alert_delivery_queue_depth"] ">" max_adepth
        }
        if (!("ownrmm_alert_delivery_oldest_age_seconds" in seen)) {
          print "FAIL alert_queue_age=missing"
        } else if (val["ownrmm_alert_delivery_oldest_age_seconds"] > (max_aage + 0)) {
          print "FAIL alert_queue_age=" raw_str["ownrmm_alert_delivery_oldest_age_seconds"] "s>" max_aage "s"
        }
      }
    }
  ' "$body")"

  if [[ -z "$eval_out" ]]; then
    add_ok "metrics=ok"
  else
    while IFS= read -r line; do
      [[ -n "$line" ]] || continue
      add_fail "${line#FAIL }"
    done <<< "$eval_out"
  fi
}

# 3. Disk usage check via POSIX df -P.
check_disk() {
  local pct
  pct="$(df -P "$DISK_PATH" 2>/dev/null | awk 'NR==2 {gsub(/%/, "", $5); print $5}')"
  if ! is_uint "${pct:-}"; then
    add_fail "disk=unreadable"
    return
  fi
  if ((pct > MAX_DISK_PCT)); then
    add_fail "disk=${pct}%>${MAX_DISK_PCT}%"
  else
    add_ok "disk=${pct}%"
  fi
}

# 4. Portable TLS certificate validity check (notBefore <= now AND notAfter >= now + min_cert_days).
verify_pem_cert() {
  local label="$1" pem_path="$2"
  local dates
  if ! dates="$(openssl x509 -in "$pem_path" -noout -startdate -enddate 2>/dev/null)"; then
    add_fail "cert(${label})=unreadable_or_invalid"
    return
  fi
  local result
  result="$(python3 - "$dates" "$MIN_CERT_DAYS" <<'PY'
import datetime, sys
raw = sys.argv[1]
min_days = int(sys.argv[2])
vals = {}
for line in raw.splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        vals[k.strip()] = v.strip()
if "notBefore" not in vals or "notAfter" not in vals:
    print("FAIL missing_dates")
    sys.exit(0)
def parse_asn1_time(text):
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            dt = datetime.datetime.strptime(text, fmt)
            return dt.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            pass
    raise ValueError(text)
try:
    nb = parse_asn1_time(vals["notBefore"])
    na = parse_asn1_time(vals["notAfter"])
except ValueError:
    print("FAIL unparseable_dates")
    sys.exit(0)
now = datetime.datetime.now(datetime.timezone.utc)
if nb > now:
    print("FAIL not_yet_valid")
    sys.exit(0)
rem_s = int((na - now).total_seconds())
rem_days = rem_s // 86400
if rem_s < min_days * 86400:
    print(f"FAIL expires_in_{rem_days}d<{min_days}d")
else:
    print(f"OK {rem_days}d")
PY
)"
  if [[ "$result" == OK* ]]; then
    add_ok "cert(${label})=${result#OK }"
  else
    add_fail "cert(${label})=${result#FAIL }"
  fi
}

check_cert_file() {
  local path="$1"
  local label
  label="$(basename "$path")"
  if [[ ! -f "$path" || ! -r "$path" ]]; then
    add_fail "cert(${label})=missing_or_unreadable"
    return
  fi
  verify_pem_cert "$label" "$path"
}

check_tls_connect() {
  local target="$1"
  local pem_out="$TMP_DIR/tls_cert.pem"
  rm -f "$pem_out"
  if ! python3 - "$target" "$TLS_SERVERNAME" "$HTTP_TIMEOUT" "$pem_out" <<'PY' 2>/dev/null
import subprocess, sys
target, sni, timeout_s, out_path = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
cmd = ["openssl", "s_client", "-connect", target]
if sni:
    cmd += ["-servername", sni]
try:
    proc = subprocess.run(cmd, input=b"", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout_s)
except subprocess.TimeoutExpired:
    sys.exit(124)
text = proc.stdout.decode("utf-8", errors="replace")
start = text.find("-----BEGIN CERTIFICATE-----")
end = text.find("-----END CERTIFICATE-----")
if start == -1 or end == -1 or end < start:
    sys.exit(1)
pem = text[start : end + len("-----END CERTIFICATE-----")] + "\n"
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(pem)
PY
  then
    add_fail "tls(${target})=connect_or_cert_failed"
    return
  fi
  verify_pem_cert "$target" "$pem_out"
}

# 5. Backup age check (stamp file and/or directory of non-empty regular files).
check_backup_timestamp() {
  local label="$1" ts="$2"
  local now age
  now="$(date -u +%s)"
  age=$((now - ts))
  if ((age < -300)); then
    add_fail "${label}=future_timestamp"
  elif ((age > MAX_BACKUP_AGE)); then
    add_fail "${label}=${age}s>${MAX_BACKUP_AGE}s"
  else
    add_ok "${label}=${age}s"
  fi
}

check_backup_stamp_file() {
  local path="$1"
  if [[ ! -f "$path" || ! -r "$path" ]]; then
    add_fail "backup_stamp=missing_or_unreadable"
    return
  fi
  local ts
  if [[ -s "$path" ]]; then
    local raw
    raw="$(tr -d '[:space:]' < "$path")"
    if ! is_pos_int "$raw"; then
      add_fail "backup_stamp=corrupt"
      return
    fi
    ts="$raw"
  else
    if ! ts="$(file_mtime "$path")" || ! is_pos_int "$ts"; then
      add_fail "backup_stamp=unreadable_mtime"
      return
    fi
  fi
  check_backup_timestamp "backup_stamp" "$ts"
}

check_backup_dir() {
  local dir="$1"
  if [[ ! -d "$dir" || ! -r "$dir" ]]; then
    add_fail "backup_dir=missing_or_unreadable"
    return
  fi
  local newest="" f mtime
  while IFS= read -r -d '' f; do
    mtime="$(file_mtime "$f")" || continue
    if is_pos_int "$mtime"; then
      if [[ -z "$newest" ]] || ((mtime > newest)); then
        newest="$mtime"
      fi
    fi
  done < <(find "$dir" -maxdepth 2 -type f -size +0c -print0 2>/dev/null)
  if [[ -z "$newest" ]]; then
    add_fail "backup_dir=no_nonempty_files"
    return
  fi
  check_backup_timestamp "backup_dir" "$newest"
}

# Acquire exclusive state lock when STATE_FILE is configured (`MT-318.3`).
acquire_state_lock() {
  local parent
  parent="$(dirname "$STATE_FILE")"
  mkdir -p "$parent"
  if command -v flock >/dev/null 2>&1; then
    exec {LOCK_FD}>"${STATE_FILE}.lock"
    flock -x -w 10 "$LOCK_FD" || { echo "WARN: could not acquire state lock" >&2; return 1; }
  else
    LOCK_DIR="${STATE_FILE}.lockdir"
    local waited=0
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
      if ((waited >= 100)); then
        LOCK_DIR=""
        echo "WARN: could not acquire state lock" >&2
        return 1
      fi
      sleep 0.1
      waited=$((waited + 1))
    done
  fi
  return 0
}

send_notification() {
  local title="$1" priority="$2" tags="$3" message="$4"
  local url
  if [[ -n "$NOTIFY_URL_FILE" ]]; then
    if ! url="$(read_secret_file "$NOTIFY_URL_FILE")"; then
      echo "WARN: external notify skipped (notify_url_file_unreadable)" >&2
      return 1
    fi
  else
    url="$NOTIFY_URL"
  fi
  local cfg="$TMP_DIR/notify.curl"
  umask 077
  {
    printf 'url = "%s"\n' "$(curl_escape "$url")"
    printf 'request = "POST"\n'
    printf 'header = "Title: %s"\n' "$(curl_escape "$title")"
    printf 'header = "Priority: %s"\n' "$(curl_escape "$priority")"
    printf 'header = "Tags: %s"\n' "$(curl_escape "$tags")"
    if [[ -n "$NOTIFY_AUTH_FILE" ]]; then
      local auth
      if ! auth="$(read_secret_file "$NOTIFY_AUTH_FILE")"; then
        echo "WARN: external notify skipped (notify_auth_file_unreadable)" >&2
        return 1
      fi
      printf 'header = "Authorization: %s"\n' "$(curl_escape "$auth")"
    fi
    printf 'max-time = %s\n' "$HTTP_TIMEOUT"
    printf 'connect-timeout = %s\n' "$HTTP_TIMEOUT"
  } > "$cfg"
  local code rc=0
  code="$(curl -s -o /dev/null -w '%{http_code}' --data-binary "$message" --config - < "$cfg" 2>/dev/null)" || rc=$?
  rm -f "$cfg"
  if ((rc != 0)) || [[ ! "$code" =~ ^2[0-9][0-9]$ ]]; then
    echo "WARN: external notify failed (curl_exit=${rc}, http_status=${code:-000})" >&2
    return 1
  fi
  return 0
}

update_state_and_notify() {
  local check_ok="$1" summary="$2"
  acquire_state_lock || return 0

  local prev_status="ok" prev_consec=0 corrupt=0
  if [[ -f "$STATE_FILE" ]]; then
    if [[ ! -r "$STATE_FILE" ]]; then
      corrupt=1
    else
      local saw_status=0 saw_consec=0 line
      while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" ]] && continue
        if [[ "$line" =~ ^status=(ok|down)$ ]]; then
          prev_status="${BASH_REMATCH[1]}"
          saw_status=1
        elif [[ "$line" =~ ^consecutive_failures=([0-9]+)$ ]]; then
          prev_consec="${BASH_REMATCH[1]}"
          saw_consec=1
        else
          corrupt=1
        fi
      done < "$STATE_FILE"
      if ((saw_status == 0 || saw_consec == 0)); then
        corrupt=1
      fi
    fi
    if ((corrupt == 1)); then
      echo "WARN: state file unreadable or corrupt; resetting to ok/0" >&2
      prev_status="ok"
      prev_consec=0
    fi
  fi

  local next_status="$prev_status" next_consec="$prev_consec"
  local has_notify=0
  if [[ -n "$NOTIFY_URL" || -n "$NOTIFY_URL_FILE" ]]; then
    has_notify=1
  fi

  if ((check_ok == 1)); then
    next_consec=0
    if [[ "$prev_status" == "down" ]]; then
      if ((has_notify == 1)); then
        if send_notification "${NOTIFY_TITLE_PREFIX} RECOVERED" "default" "white_check_mark" "All OwnRMM health checks recovered (${summary})."; then
          next_status="ok"
        else
          # Retain status=down so next invocation retries RECOVERED delivery.
          next_status="down"
        fi
      else
        next_status="ok"
      fi
    fi
  else
    next_consec=$((prev_consec + 1))
    if [[ "$prev_status" == "ok" ]] && ((next_consec >= CONFIRM_FAILURES)); then
      if ((has_notify == 1)); then
        if send_notification "${NOTIFY_TITLE_PREFIX} DOWN" "high" "rotating_light" "OwnRMM health check failed (${next_consec}x): ${summary}"; then
          next_status="down"
        else
          # Retain status=ok so next invocation retries DOWN delivery.
          next_status="ok"
        fi
      else
        next_status="down"
      fi
    fi
  fi

  local parent tmp_state
  parent="$(dirname "$STATE_FILE")"
  umask 077
  tmp_state="$(mktemp "${parent}/.ownrmm-health-state.XXXXXX")"
  printf 'status=%s\nconsecutive_failures=%s\n' "$next_status" "$next_consec" > "$tmp_state"
  mv -f "$tmp_state" "$STATE_FILE"
}

# Run all enabled checks.
if [[ -n "$HEALTHZ_URL" ]]; then
  check_healthz
fi
if [[ "$SKIP_METRICS" -eq 0 ]]; then
  check_metrics
fi
if [[ "$SKIP_DISK" -eq 0 ]]; then
  check_disk
fi
for cert in "${CERT_FILES[@]}"; do
  check_cert_file "$cert"
done
for target in "${TLS_CONNECTS[@]}"; do
  check_tls_connect "$target"
done
if [[ -n "$BACKUP_STAMP_FILE" ]]; then
  check_backup_stamp_file "$BACKUP_STAMP_FILE"
fi
if [[ -n "$BACKUP_DIR" ]]; then
  check_backup_dir "$BACKUP_DIR"
fi

if ((${#FAILURES[@]} == 0)); then
  summary="$(IFS='; '; echo "${OK_NOTES[*]}")"
  [[ -n "$summary" ]] || summary="no_checks_enabled"
  if [[ -n "$STATE_FILE" ]]; then
    update_state_and_notify 1 "$summary"
  fi
  printf 'OK: %s\n' "$summary"
  exit 0
else
  summary="$(IFS='; '; echo "${FAILURES[*]}")"
  if [[ -n "$STATE_FILE" ]]; then
    update_state_and_notify 0 "$summary"
  fi
  printf 'FAIL: %s\n' "$summary"
  exit 1
fi
