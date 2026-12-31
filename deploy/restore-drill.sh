#!/usr/bin/env bash
# Repeatable isolated off-host restore drill for OwnRMM (`P6.3c`, `MT-320`..`MT-323`,
# `TM-33`, `TM-34`, `TM-53`, `Q-17`, `Q-48`, `Q-55`, `Q-56`).
#
# Runs strictly against fresh, disposable Unix-socket-only PostgreSQL 18 clusters
# (`listen_addresses = ''`, SCRAM-SHA-256 auth, non-superuser `pg_restore`) and
# mode-0700 temporary directories; never touches a live database, live state directory,
# or production port, and never passes secrets on command-line arguments.
#
# Modes:
#   1. Artifact drill (verifies an actual custom-format backup dump + off-host anchor + sealing keys):
#        deploy/restore-drill.sh \
#          --dump <FILE> \
#          --anchor <FILE> \
#          --sealing-keys-file <FILE> \
#          [--max-anchor-age-secs <1..=31536000>] \
#          [--min-sealed-rows <N>] \
#          [--check-perms] \
#          [--check-separation-marker-file <FILE>] \
#          [--synthetic-sealed-check <table.column>:<uuid> --synthetic-expected-sha256-file <FILE>] \
#          [--reference-anchor <FILE>] \
#          [--server-bin <PATH>] [--cli-bin <PATH>] \
#          [--summary-file <FILE>]
#
#   2. Self-contained synthetic drill (seeds a disposable source cluster with two tenants +
#      synthetic sealed row, captures backup snapshot, advances source DB for measurable RPO,
#      runs the full isolated artifact drill into a second disposable cluster, verifies
#      ubuntu-vm-backup `--create` custom dump compatibility, and optionally exercises all
#      four mandatory fail-closed negative failure cases):
#        deploy/restore-drill.sh --self-contained [--run-negative-checks] \
#          [--server-bin <PATH>] [--cli-bin <PATH>] [--summary-file <FILE>]
#
#   3. Standalone RPO comparison helper (offline, compares backup anchor vs reference anchor):
#        deploy/restore-drill.sh --rpo-only --anchor <FILE> --reference-anchor <FILE>
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

MODE="artifact"
RUN_NEGATIVE_CHECKS=false
DUMP_FILE=""
ANCHOR_FILE=""
SEALING_KEYS_FILE=""
MAX_ANCHOR_AGE_SECS="129600"
MIN_SEALED_ROWS="1"
CHECK_PERMS=false
SEPARATION_MARKER_FILE=""
SYNTHETIC_CHECK=""
SYNTHETIC_SHA_FILE=""
REFERENCE_ANCHOR=""
SERVER_BIN=""
CLI_BIN=""
SUMMARY_FILE=""

WORK=""
PG_CLUSTER_BASE=""
declare -a PG_DATA_DIRS=()
declare -a CHILD_PIDS=()

die() {
  echo "ERROR: $*" >&2
  exit 1
}

usage_err() {
  echo "ERROR: $*" >&2
  exit 2
}

usage() {
  cat >&2 << 'EOF'
usage:
  deploy/restore-drill.sh --dump <FILE> --anchor <FILE> --sealing-keys-file <FILE>
    [--max-anchor-age-secs <1..=31536000>] [--min-sealed-rows <N>] [--check-perms]
    [--check-separation-marker-file <FILE>]
    [--synthetic-sealed-check <table.column>:<uuid> --synthetic-expected-sha256-file <FILE>]
    [--reference-anchor <FILE>] [--server-bin <PATH>] [--cli-bin <PATH>] [--summary-file <FILE>]

  deploy/restore-drill.sh --self-contained [--run-negative-checks]
    [--max-anchor-age-secs <1..=31536000>]
    [--server-bin <PATH>] [--cli-bin <PATH>] [--summary-file <FILE>]

  deploy/restore-drill.sh --rpo-only --anchor <FILE> --reference-anchor <FILE>
EOF
  exit 2
}

step() {
  printf '\n== %s\n' "$*"
}

is_canonical_positive_int() {
  local val="$1"
  [[ "$val" =~ ^[1-9][0-9]*$ ]]
}

file_mode() {
  local target="$1"
  if stat -c '%a' "$target" 2> /dev/null; then
    return 0
  fi
  stat -f '%Lp' "$target"
}

file_size_bytes() {
  local target="$1"
  if stat -c '%s' "$target" 2> /dev/null; then
    return 0
  fi
  stat -f '%z' "$target"
}

now_mono_ms() {
  python3 -c 'import time; print(time.monotonic_ns() // 1_000_000)'
}

now_utc_ms() {
  python3 -c 'import time; print(int(time.time() * 1000))'
}

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

totp_now() {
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

# Strictly parses a non-symlink regular sealing key file without `source` or `eval` (`MT-323.2`).
load_sealing_keys_file() {
  local path="$1"
  [[ -n "$path" ]] || usage_err "sealing keys file path is empty"
  [[ ! -L "$path" ]] || usage_err "sealing keys file must not be a symlink: $path"
  [[ -f "$path" ]] || usage_err "sealing keys file does not exist or is not a regular file: $path"
  local size
  size="$(file_size_bytes "$path")"
  ((size > 0 && size <= 4096)) || usage_err "sealing keys file size out of bounds (1..=4096 bytes): $path"

  if [[ "$CHECK_PERMS" == true ]]; then
    local dir dir_mode key_mode
    dir="$(dirname "$path")"
    dir_mode="$(file_mode "$dir")"
    key_mode="$(file_mode "$path")"
    [[ "$dir_mode" == "700" ]] || die "sealing keys directory $dir has mode $dir_mode, expected 700"
    [[ "$key_mode" == "600" ]] || die "sealing keys file $path has mode $key_mode, expected 600"
  fi

  local found=""
  local raw line val
  while IFS= read -r raw || [[ -n "$raw" ]]; do
    raw="${raw%$'\r'}"
    line="${raw#"${raw%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    if [[ "$line" != OWNRMM_SEALING_KEYS=* ]]; then
      usage_err "sealing keys file contains unsupported entry (only OWNRMM_SEALING_KEYS=... is allowed)"
    fi
    [[ -z "$found" ]] || usage_err "sealing keys file contains duplicate OWNRMM_SEALING_KEYS entries"
    val="${line#OWNRMM_SEALING_KEYS=}"
    # Strictly match canonical version:64-lowercase-hex pairs; rejects all shell metacharacters.
    if [[ ! "$val" =~ ^[1-9][0-9]*:[0-9a-f]{64}(,[1-9][0-9]*:[0-9a-f]{64})*$ ]]; then
      usage_err "OWNRMM_SEALING_KEYS value in $path is malformed"
    fi
    found="$val"
  done < "$path"
  [[ -n "$found" ]] || usage_err "sealing keys file contains no OWNRMM_SEALING_KEYS entry"
  LOADED_SEALING_KEYS="$found"
}

# Computes exact RPO between backup anchor and reference anchor (`MT-323.2`).
compute_rpo_against_reference() {
  local backup_anchor="$1"
  local ref_anchor="$2"
  python3 - "$backup_anchor" "$ref_anchor" << 'PY'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    bak = json.load(f)
with open(sys.argv[2], "r", encoding="utf-8") as f:
    ref = json.load(f)

bak_ms = int(bak["captured_at_ms"])
ref_ms = int(ref["captured_at_ms"])
if ref_ms < bak_ms:
    sys.stderr.write(
        f"ERROR: reference anchor ({ref_ms}) precedes backup anchor ({bak_ms}); anchors may be swapped\n"
    )
    sys.exit(2)

bak_chains = {c["chain"]: int(c["entries"]) for c in bak["chains"]}
ref_chains = {c["chain"]: int(c["entries"]) for c in ref["chains"]}

for chain, b_count in bak_chains.items():
    if chain not in ref_chains:
        sys.stderr.write(
            f"ERROR: reference anchor is missing chain {chain} present in backup anchor\n"
        )
        sys.exit(2)
    if ref_chains[chain] < b_count:
        sys.stderr.write(
            f"ERROR: reference anchor chain {chain} has fewer entries ({ref_chains[chain]}) than backup ({b_count})\n"
        )
        sys.exit(2)

entries_lost = 0
tenants_missing = 0
for chain, r_count in ref_chains.items():
    b_count = bak_chains.get(chain, 0)
    entries_lost += r_count - b_count
    if chain.startswith("tenant:") and chain not in bak_chains:
        tenants_missing += 1

rpo_ms = ref_ms - bak_ms
print(f"rpo_time_ms={rpo_ms}")
print(f"rpo_time_secs={rpo_ms // 1000}")
print(f"rpo_entries_lost={entries_lost}")
print(f"rpo_tenants_missing_from_backup={tenants_missing}")
PY
}

# Parse CLI flags.
while [[ $# -gt 0 ]]; do
  case "$1" in
    --self-contained)
      MODE="self-contained"
      shift
      ;;
    --rpo-only)
      MODE="rpo-only"
      shift
      ;;
    --run-negative-checks)
      RUN_NEGATIVE_CHECKS=true
      shift
      ;;
    --dump)
      [[ $# -ge 2 ]] || usage
      [[ -z "$DUMP_FILE" ]] || usage_err "repeated --dump"
      DUMP_FILE="$2"
      shift 2
      ;;
    --anchor)
      [[ $# -ge 2 ]] || usage
      [[ -z "$ANCHOR_FILE" ]] || usage_err "repeated --anchor"
      ANCHOR_FILE="$2"
      shift 2
      ;;
    --sealing-keys-file)
      [[ $# -ge 2 ]] || usage
      [[ -z "$SEALING_KEYS_FILE" ]] || usage_err "repeated --sealing-keys-file"
      SEALING_KEYS_FILE="$2"
      shift 2
      ;;
    --max-anchor-age-secs)
      [[ $# -ge 2 ]] || usage
      MAX_ANCHOR_AGE_SECS="$2"
      shift 2
      ;;
    --min-sealed-rows)
      [[ $# -ge 2 ]] || usage
      MIN_SEALED_ROWS="$2"
      shift 2
      ;;
    --check-perms)
      CHECK_PERMS=true
      shift
      ;;
    --check-separation-marker-file)
      [[ $# -ge 2 ]] || usage
      [[ -z "$SEPARATION_MARKER_FILE" ]] || usage_err "repeated --check-separation-marker-file"
      SEPARATION_MARKER_FILE="$2"
      shift 2
      ;;
    --synthetic-sealed-check)
      [[ $# -ge 2 ]] || usage
      [[ -z "$SYNTHETIC_CHECK" ]] || usage_err "repeated --synthetic-sealed-check"
      SYNTHETIC_CHECK="$2"
      shift 2
      ;;
    --synthetic-expected-sha256-file)
      [[ $# -ge 2 ]] || usage
      [[ -z "$SYNTHETIC_SHA_FILE" ]] || usage_err "repeated --synthetic-expected-sha256-file"
      SYNTHETIC_SHA_FILE="$2"
      shift 2
      ;;
    --reference-anchor)
      [[ $# -ge 2 ]] || usage
      [[ -z "$REFERENCE_ANCHOR" ]] || usage_err "repeated --reference-anchor"
      REFERENCE_ANCHOR="$2"
      shift 2
      ;;
    --server-bin)
      [[ $# -ge 2 ]] || usage
      SERVER_BIN="$2"
      shift 2
      ;;
    --cli-bin)
      [[ $# -ge 2 ]] || usage
      CLI_BIN="$2"
      shift 2
      ;;
    --summary-file)
      [[ $# -ge 2 ]] || usage
      SUMMARY_FILE="$2"
      shift 2
      ;;
    -h | --help)
      usage
      ;;
    *)
      usage_err "unknown option: $1"
      ;;
  esac
done

# Validate numeric flags strictly.
if ! is_canonical_positive_int "$MAX_ANCHOR_AGE_SECS" || ((MAX_ANCHOR_AGE_SECS > 31536000)); then
  usage_err "--max-anchor-age-secs must be a canonical integer between 1 and 31536000"
fi
if ! is_canonical_positive_int "$MIN_SEALED_ROWS"; then
  usage_err "--min-sealed-rows must be a canonical positive integer"
fi
if [[ -n "$SYNTHETIC_CHECK" && -z "$SYNTHETIC_SHA_FILE" ]] || [[ -z "$SYNTHETIC_CHECK" && -n "$SYNTHETIC_SHA_FILE" ]]; then
  usage_err "--synthetic-sealed-check and --synthetic-expected-sha256-file must be provided together"
fi

if [[ "$MODE" == "rpo-only" ]]; then
  [[ -n "$ANCHOR_FILE" && -n "$REFERENCE_ANCHOR" ]] || usage_err "--rpo-only requires --anchor and --reference-anchor"
  [[ ! -L "$ANCHOR_FILE" && -f "$ANCHOR_FILE" ]] || usage_err "anchor file is missing or not a regular file"
  [[ ! -L "$REFERENCE_ANCHOR" && -f "$REFERENCE_ANCHOR" ]] || usage_err "reference anchor is missing or not a regular file"
  compute_rpo_against_reference "$ANCHOR_FILE" "$REFERENCE_ANCHOR"
  exit 0
fi

if [[ "$MODE" == "self-contained" ]]; then
  if [[ -n "$DUMP_FILE" || -n "$ANCHOR_FILE" || -n "$SEALING_KEYS_FILE" ]]; then
    usage_err "--self-contained cannot be combined with --dump, --anchor, or --sealing-keys-file"
  fi
else
  [[ -n "$DUMP_FILE" && -n "$ANCHOR_FILE" && -n "$SEALING_KEYS_FILE" ]] \
    || usage_err "artifact drill requires --dump, --anchor, and --sealing-keys-file"
  [[ "$RUN_NEGATIVE_CHECKS" == false ]] || usage_err "--run-negative-checks is valid only with --self-contained"
  [[ ! -L "$DUMP_FILE" && -f "$DUMP_FILE" ]] || usage_err "dump file must be a regular non-symlink file: $DUMP_FILE"
  [[ ! -L "$ANCHOR_FILE" && -f "$ANCHOR_FILE" ]] || usage_err "anchor file must be a regular non-symlink file: $ANCHOR_FILE"
  if [[ -n "$REFERENCE_ANCHOR" ]]; then
    [[ ! -L "$REFERENCE_ANCHOR" && -f "$REFERENCE_ANCHOR" ]] || usage_err "reference anchor must be a regular non-symlink file"
  fi
  if [[ -n "$SYNTHETIC_SHA_FILE" ]]; then
    [[ ! -L "$SYNTHETIC_SHA_FILE" && -f "$SYNTHETIC_SHA_FILE" ]] || usage_err "synthetic expected sha256 file must be a regular non-symlink file"
  fi
  load_sealing_keys_file "$SEALING_KEYS_FILE"
  # Validate custom-format archive header BEFORE touching PostgreSQL (`MT-323.2`).
  command -v pg_restore > /dev/null || die "required tool not found on PATH: pg_restore"
  if ! pg_restore --list "$DUMP_FILE" > /dev/null 2>&1; then
    die "dump file is not a valid PostgreSQL custom-format archive (plain SQL dumps are refused): $DUMP_FILE"
  fi
fi

# Verify required tools before allocating scratch clusters.
for tool in initdb pg_ctl psql pg_dump pg_restore openssl curl python3; do
  command -v "$tool" > /dev/null || die "required tool not found on PATH: $tool"
done

# Ensure PostgreSQL 18 tools are in use.
PG_MAJOR="$(pg_dump --version | python3 -c 'import re,sys; m=re.search(r"\b(\d+)\.\d+", sys.stdin.read()); print(m.group(1) if m else "")')"
[[ -n "$PG_MAJOR" && "$PG_MAJOR" -ge 18 ]] || die "PostgreSQL 18+ tools are required on PATH (found: $(pg_dump --version))"

export LC_ALL=C

# Support running as root on ubuntu-vm (where sealing.env is root:root 0600) by running
# initdb/pg_ctl under the unprivileged `postgres` user (`MT-323.1`).
PG_AS_ROOT=false
if [[ "$(id -u)" == "0" ]]; then
  PG_AS_ROOT=true
  command -v runuser > /dev/null || die "running as root requires runuser to start disposable PostgreSQL as postgres"
  id postgres > /dev/null 2>&1 || die "running as root requires the postgres system account"
fi

pg_run() {
  if [[ "$PG_AS_ROOT" == true ]]; then
    runuser -u postgres -- "$@"
  else
    "$@"
  fi
}

cleanup() {
  local pid dir
  for pid in "${CHILD_PIDS[@]:-}"; do
    [[ -n "$pid" ]] || continue
    kill -TERM "$pid" 2> /dev/null || true
    wait "$pid" 2> /dev/null || true
  done
  for dir in "${PG_DATA_DIRS[@]:-}"; do
    [[ -n "$dir" && -d "$dir" ]] || continue
    pg_run pg_ctl -D "$dir" -m immediate stop > /dev/null 2>&1 || true
  done
  [[ -n "$WORK" && -d "$WORK" ]] && rm -rf "$WORK"
  [[ -n "$PG_CLUSTER_BASE" && -d "$PG_CLUSTER_BASE" ]] && rm -rf "$PG_CLUSTER_BASE"
}
trap cleanup EXIT

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
WORK="$(mktemp -d "${TMP_BASE}/ownrmm-restore-drill.XXXXXX")"
chmod 0700 "$WORK"
# Use a short path under /tmp for PostgreSQL Unix sockets to stay well under macOS's 104-byte sun_path limit.
PG_CLUSTER_BASE="$(mktemp -d "/tmp/ormm-rd.XXXXXX")"
if [[ "$PG_AS_ROOT" == true ]]; then
  chown postgres:postgres "$PG_CLUSTER_BASE"
fi
chmod 0700 "$PG_CLUSTER_BASE"

resolve_binaries() {
  if [[ -n "$SERVER_BIN" && -n "$CLI_BIN" ]]; then
    [[ -x "$SERVER_BIN" ]] || die "server binary is not executable: $SERVER_BIN"
    [[ -x "$CLI_BIN" ]] || die "cli binary is not executable: $CLI_BIN"
    return 0
  fi
  if [[ -x "$ROOT/target/debug/ownrmm-server" && -x "$ROOT/target/debug/ownrmm-cli" ]]; then
    SERVER_BIN="$ROOT/target/debug/ownrmm-server"
    CLI_BIN="$ROOT/target/debug/ownrmm-cli"
    return 0
  fi
  if [[ -x "$ROOT/target/release/ownrmm-server" && -x "$ROOT/target/release/ownrmm-cli" ]]; then
    SERVER_BIN="$ROOT/target/release/ownrmm-server"
    CLI_BIN="$ROOT/target/release/ownrmm-cli"
    return 0
  fi
  command -v cargo > /dev/null || die "binaries not found; pass --server-bin/--cli-bin or install cargo"
  step "Building ownrmm-server and ownrmm-cli"
  (cd "$ROOT" && cargo build -p ownrmm-server -p ownrmm-cli --locked > /dev/null)
  SERVER_BIN="$ROOT/target/debug/ownrmm-server"
  CLI_BIN="$ROOT/target/debug/ownrmm-cli"
}

start_pg_cluster() {
  local name="$1" port="$2" super_pass="$3"
  local data_dir="$PG_CLUSTER_BASE/${name}-data"
  local sock_dir="$PG_CLUSTER_BASE/${name}-sock"
  local pw_file="$PG_CLUSTER_BASE/${name}-super.pw"
  local init_log="$WORK/${name}-init.log"
  local log_file="$PG_CLUSTER_BASE/${name}.log"
  pg_run mkdir -p "$sock_dir"
  pg_run chmod 0700 "$sock_dir"
  [[ "$(file_mode "$sock_dir")" == "700" ]] || die "scratch socket directory $sock_dir is not mode 0700"

  # Pass the per-cluster superuser password via a mode-0600 temp file and delete it
  # immediately after initdb so no secret enters argv or persists (`TM-48`, `SR-038`).
  (umask 077 && printf '%s\n' "$super_pass" > "$pw_file")
  if [[ "$PG_AS_ROOT" == true ]]; then
    chown postgres:postgres "$pw_file"
  fi
  chmod 0600 "$pw_file"
  if ! pg_run initdb -D "$data_dir" -A scram-sha-256 --pwfile="$pw_file" -U postgres --encoding=UTF8 --locale=C > "$init_log" 2>&1; then
    rm -f "$pw_file"
    cat "$init_log" >&2 || true
    die "initdb failed for scratch cluster '$name'"
  fi
  rm -f "$pw_file"

  # Enforce Unix-socket-only SCRAM-SHA-256 authentication with zero trust entries and
  # explicit rejection of every TCP host connection (`TM-48`, `SR-038`).
  (
    umask 077
    cat > "$data_dir/pg_hba.conf" << 'HBA'
local all postgres scram-sha-256
local ownrmm ownrmm_web scram-sha-256
local ownrmm ownrmm_migration scram-sha-256
local all all reject
host all all 0.0.0.0/0 reject
host all all ::0/0 reject
HBA
  )
  if [[ "$PG_AS_ROOT" == true ]]; then
    chown postgres:postgres "$data_dir/pg_hba.conf"
  fi
  chmod 0600 "$data_dir/pg_hba.conf"
  ! grep -Eq '^[[:space:]]*[^#].*[[:space:]]trust([[:space:]]|$)' "$data_dir/pg_hba.conf" \
    || die "scratch pg_hba.conf must contain zero trust entries"

  # Bind strictly to the mode-0700 Unix-domain socket directory: zero TCP loopback port (`TM-48`, `SR-038`).
  cat >> "$data_dir/postgresql.conf" << EOF
listen_addresses = ''
unix_socket_directories = '$sock_dir'
unix_socket_permissions = 0700
port = $port
EOF

  PG_DATA_DIRS+=("$data_dir")
  if ! pg_run pg_ctl -D "$data_dir" -l "$log_file" start > /dev/null; then
    cat "$log_file" >&2 || true
    die "pg_ctl failed to start scratch cluster '$name'"
  fi

  local listen_val
  listen_val="$(PGHOST="$sock_dir" PGPORT="$port" PGUSER=postgres PGPASSWORD="$super_pass" \
    psql -d postgres -XAtc 'SHOW listen_addresses')"
  [[ -z "$listen_val" ]] || die "scratch cluster '$name' unexpectedly bound listen_addresses='$listen_val'"
}

pg_socket_url() {
  local user="$1" pass="$2" sock_dir="$3" port="$4" db="$5"
  local enc_sock="${sock_dir//\//%2F}"
  printf 'postgresql://%s:%s@%s:%s/%s' "$user" "$pass" "$enc_sock" "$port" "$db"
}

provision_ownrmm_db() {
  local sock_dir="$1" port="$2" super_pass="$3" web_pass="$4" mig_pass="$5"
  sed \
    -e "s/{db}/ownrmm/g" \
    -e "s/{web_password}/$web_pass/g" \
    -e "s/{migration_password}/$mig_pass/g" \
    "$ROOT/crates/ownrmm-db/provision/cluster.sql" \
    | PGHOST="$sock_dir" PGPORT="$port" PGUSER=postgres PGPASSWORD="$super_pass" \
      psql -d postgres -v ON_ERROR_STOP=1 -q
  sed -e "s/{db}/ownrmm/g" "$ROOT/crates/ownrmm-db/provision/database.sql" \
    | PGHOST="$sock_dir" PGPORT="$port" PGUSER=postgres PGPASSWORD="$super_pass" \
      psql -d ownrmm -v ON_ERROR_STOP=1 -q
}

# Passes proxy header via a mode-0600 temp curl config file so neither secret enters argv
# and stdin stays dedicated to `--data-binary @-` (`MT-318`, `MT-323`).
curl_with_proxy_mark() {
  local mark="$1"
  shift
  local escaped cfg rc
  escaped="${mark//\\/\\\\}"
  escaped="${escaped//\"/\\\"}"
  cfg="$(umask 077 && mktemp "$WORK/curl-hdr.XXXXXX")"
  printf 'header = "x-ownrmm-proxy: %s"\nheader = "x-ownrmm-client-address: 127.0.0.1"\n' "$escaped" > "$cfg"
  set +e
  curl --config "$cfg" "$@"
  rc=$?
  set -e
  rm -f "$cfg"
  return "$rc"
}

wait_for_healthz() {
  local port="$1" mark="$2" out_file="$3"
  local status
  for _ in $(seq 1 60); do
    status="$(curl_with_proxy_mark "$mark" -sS -o "$out_file" -w '%{http_code}' \
      "http://127.0.0.1:$port/healthz" 2> /dev/null || true)"
    if [[ "$status" == "200" ]]; then
      return 0
    fi
    sleep 0.2
  done
  die "server on loopback port $port did not return 200 on /healthz"
}

stop_pid() {
  local pid="$1"
  if [[ -n "$pid" ]]; then
    kill -TERM "$pid" 2> /dev/null || true
    wait "$pid" 2> /dev/null || true
  fi
}

# Runs the isolated artifact restore drill (`MT-323.2`) into a fresh scratch PostgreSQL 18 cluster.
# Sets DRILL_SCRATCH_PG_SOCK, DRILL_SCRATCH_PG_PORT, DRILL_SCRATCH_PG_SUPER_PASS,
# DRILL_WEB_URL, DRILL_STATE_DIR, and timing globals.
run_artifact_drill() {
  local dump_path="$1"
  local anchor_path="$2"
  local keys_value="$3"
  local keys_file_path="$4"
  local sep_marker="$5"
  local synth_check="$6"
  local synth_sha="$7"
  local ref_anchor="$8"

  local drill_start_ms phase_start_ms
  drill_start_ms="$(now_mono_ms)"

  # Compute backup anchor age at drill start (and optional exact reference RPO).
  local drill_utc_ms anchor_captured_ms anchor_age_secs
  drill_utc_ms="$(now_utc_ms)"
  anchor_captured_ms="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["captured_at_ms"])' "$anchor_path")"
  anchor_age_secs="$(((drill_utc_ms - anchor_captured_ms) / 1000))"
  if ((anchor_age_secs < 0)); then
    anchor_age_secs=0
  fi

  local rpo_time_secs="$anchor_age_secs"
  local rpo_entries_lost="unknown"
  local rpo_tenants_missing="unknown"
  if [[ -n "$ref_anchor" ]]; then
    local rpo_out line
    rpo_out="$(compute_rpo_against_reference "$anchor_path" "$ref_anchor")"
    while IFS= read -r line; do
      case "$line" in
        rpo_time_secs=*) rpo_time_secs="${line#*=}" ;;
        rpo_entries_lost=*) rpo_entries_lost="${line#*=}" ;;
        rpo_tenants_missing_from_backup=*) rpo_tenants_missing="${line#*=}" ;;
      esac
    done <<< "$rpo_out"
  fi

  if [[ -n "$sep_marker" ]]; then
    step "Artifact drill: Q-48 sealing-key separation check on dump"
    "$ROOT/deploy/check-backup-separation.sh" \
      --key-path "$keys_file_path" \
      --archive "$dump_path" \
      --marker-file "$sep_marker"
  fi

  step "Artifact drill: start fresh isolated PostgreSQL 18 scratch cluster and provision ownrmm"
  phase_start_ms="$(now_mono_ms)"
  local pg_port="5432" super_pass web_pass mig_pass sock_dir
  sock_dir="$PG_CLUSTER_BASE/restore-sock"
  super_pass="drill-super-$(openssl rand -hex 24)"
  web_pass="drill-web-$(openssl rand -hex 12)"
  mig_pass="drill-mig-$(openssl rand -hex 12)"
  start_pg_cluster "restore" "$pg_port" "$super_pass"
  provision_ownrmm_db "$sock_dir" "$pg_port" "$super_pass" "$web_pass" "$mig_pass"
  local rto_cluster_ms="$(($(now_mono_ms) - phase_start_ms))"

  local web_url mig_url
  web_url="$(pg_socket_url ownrmm_web "$web_pass" "$sock_dir" "$pg_port" ownrmm)"
  mig_url="$(pg_socket_url ownrmm_migration "$mig_pass" "$sock_dir" "$pg_port" ownrmm)"
  local state_dir="$WORK/restore-state"
  mkdir -p "$state_dir"
  chmod 0700 "$state_dir"

  step "Artifact drill: restore schema app from custom archive as non-superuser ownrmm_migration"
  phase_start_ms="$(now_mono_ms)"
  # provision_ownrmm_db already created empty schema `app` owned by ownrmm_owner with exact grants;
  # `pg_restore --schema=app --no-owner --role=ownrmm_owner` restores strictly as non-superuser
  # `ownrmm_migration` (`SR-038`, `TM-34`, `TM-53`), skipping `CREATE DATABASE`/`CREATE SCHEMA`
  # so both `ownrmm-cli backup snapshot` and `ubuntu-vm-backup` (`--create`) dumps restore cleanly.
  PGHOST="$sock_dir" PGPORT="$pg_port" PGUSER=ownrmm_migration PGPASSWORD="$mig_pass" \
    pg_restore --schema=app --no-owner --role=ownrmm_owner --no-comments --exit-on-error -d ownrmm "$dump_path"
  local rto_pg_restore_ms="$(($(now_mono_ms) - phase_start_ms))"

  step "Artifact drill: arm TM-53 quarantine and prove server refuses to bind listeners"
  "$CLI_BIN" restore arm-quarantine --state-dir "$state_dir"
  local agent_port op_port agent_mark op_mark q_exit
  agent_port="$(free_port)"
  op_port="$(free_port)"
  agent_mark="drill-agent-mark-$(openssl rand -hex 16)"
  op_mark="drill-op-mark-$(openssl rand -hex 16)"

  set +e
  OWNRMM_DATABASE_URL="$web_url" \
    OWNRMM_AGENT_LISTEN="127.0.0.1:$agent_port" \
    OWNRMM_OPERATOR_LISTEN="127.0.0.1:$op_port" \
    OWNRMM_AGENT_PROXY_SECRET="$agent_mark" \
    OWNRMM_OPERATOR_PROXY_SECRET="$op_mark" \
    OWNRMM_OPERATOR_ORIGIN="https://drill.invalid" \
    OWNRMM_AGENT_ORIGIN="agent.drill.invalid" \
    OWNRMM_SEALING_KEYS="$keys_value" \
    OWNRMM_STATE_DIR="$state_dir" \
    "$SERVER_BIN" serve --candidate 2> "$WORK/restore-quarantined.log"
  q_exit=$?
  set -e
  [[ "$q_exit" == "3" ]] || die "expected exit 3 while quarantined, got $q_exit"
  ! grep -q '"event":"listening"' "$WORK/restore-quarantined.log" || die "server bound a listener during quarantine!"
  echo "ok: TM-53 quarantine exited 3 with both listeners closed and zero outbound work"

  step "Artifact drill: verify all audit chains against off-host anchor (Exact + freshness)"
  phase_start_ms="$(now_mono_ms)"
  OWNRMM_MIGRATION_DATABASE_URL="$mig_url" \
    "$CLI_BIN" audit verify --anchor "$anchor_path" --max-anchor-age-secs "$MAX_ANCHOR_AGE_SECS"
  local rto_audit_verify_ms="$(($(now_mono_ms) - phase_start_ms))"

  step "Artifact drill: verify sealing keys and optional synthetic sealed value"
  phase_start_ms="$(now_mono_ms)"
  local -a seal_args=(sealing verify --min-rows "$MIN_SEALED_ROWS")
  if [[ -n "$synth_check" ]]; then
    seal_args+=(--check-row "$synth_check" --expected-sha256-file "$synth_sha")
  fi
  OWNRMM_MIGRATION_DATABASE_URL="$mig_url" OWNRMM_SEALING_KEYS="$keys_value" \
    "$CLI_BIN" "${seal_args[@]}"
  local rto_sealing_verify_ms="$(($(now_mono_ms) - phase_start_ms))"

  step "Artifact drill: sanitize restored DB (restore quarantine-db)"
  phase_start_ms="$(now_mono_ms)"
  OWNRMM_MIGRATION_DATABASE_URL="$mig_url" "$CLI_BIN" restore quarantine-db
  local rto_quarantine_db_ms="$(($(now_mono_ms) - phase_start_ms))"

  step "Artifact drill: release TM-53 quarantine (PrefixExtension + freshness + §6 item 12 checklist)"
  phase_start_ms="$(now_mono_ms)"
  OWNRMM_MIGRATION_DATABASE_URL="$mig_url" OWNRMM_SEALING_KEYS="$keys_value" \
    "$CLI_BIN" restore release \
      --state-dir "$state_dir" \
      --anchor "$anchor_path" \
      --max-anchor-age-secs "$MAX_ANCHOR_AGE_SECS" \
      --confirm-withdrawals-reconciled
  local rto_release_ms="$(($(now_mono_ms) - phase_start_ms))"

  step "Artifact drill: start recovered server in --candidate mode (zero outbound work) and probe /healthz"
  phase_start_ms="$(now_mono_ms)"
  OWNRMM_DATABASE_URL="$web_url" \
    OWNRMM_AGENT_LISTEN="127.0.0.1:$agent_port" \
    OWNRMM_OPERATOR_LISTEN="127.0.0.1:$op_port" \
    OWNRMM_AGENT_PROXY_SECRET="$agent_mark" \
    OWNRMM_OPERATOR_PROXY_SECRET="$op_mark" \
    OWNRMM_OPERATOR_ORIGIN="https://drill.invalid" \
    OWNRMM_AGENT_ORIGIN="agent.drill.invalid" \
    OWNRMM_SEALING_KEYS="$keys_value" \
    OWNRMM_STATE_DIR="$state_dir" \
    "$SERVER_BIN" serve --candidate 2> "$WORK/restore-candidate.log" &
  local cand_pid=$!
  CHILD_PIDS+=("$cand_pid")

  local health_json="$WORK/restore-healthz.json"
  wait_for_healthz "$op_port" "$op_mark" "$health_json"
  python3 - "$health_json" << 'PY'
import json, sys
body = json.load(open(sys.argv[1], "r", encoding="utf-8"))
assert body.get("status") == "ok", f"unexpected status: {body}"
assert body.get("database") == "ok", f"unexpected database: {body}"
PY
  local agent_health_status
  agent_health_status="$(curl_with_proxy_mark "$agent_mark" -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$agent_port/healthz")"
  [[ "$agent_health_status" == "404" ]] || die "expected 404 on agent /healthz, got $agent_health_status"
  local rto_server_ready_ms="$(($(now_mono_ms) - phase_start_ms))"
  local rto_total_ms="$(($(now_mono_ms) - drill_start_ms))"

  stop_pid "$cand_pid"

  # Export handles for caller (e.g. self-contained active verification & negative checks).
  DRILL_SCRATCH_PG_SOCK="$sock_dir"
  DRILL_SCRATCH_PG_PORT="$pg_port"
  DRILL_SCRATCH_PG_SUPER_PASS="$super_pass"
  DRILL_WEB_URL="$web_url"
  DRILL_STATE_DIR="$state_dir"
  DRILL_AGENT_MARK="$agent_mark"
  DRILL_OP_MARK="$op_mark"

  local pg_ver
  pg_ver="$(PGHOST="$sock_dir" PGPORT="$pg_port" PGUSER=ownrmm_migration PGPASSWORD="$mig_pass" \
    psql -d ownrmm -XAtc 'SHOW server_version')"

  local summary
  summary="$(cat << EOF
drill_mode=$MODE
postgres_version=$pg_ver
rpo_anchor_age_secs=$anchor_age_secs
rpo_time_secs=$rpo_time_secs
rpo_entries_lost=$rpo_entries_lost
rpo_tenants_missing_from_backup=$rpo_tenants_missing
rto_cluster_ms=$rto_cluster_ms
rto_pg_restore_ms=$rto_pg_restore_ms
rto_audit_verify_ms=$rto_audit_verify_ms
rto_sealing_verify_ms=$rto_sealing_verify_ms
rto_quarantine_db_ms=$rto_quarantine_db_ms
rto_release_ms=$rto_release_ms
rto_server_ready_ms=$rto_server_ready_ms
rto_total_ms=$rto_total_ms
EOF
)"
  printf '\n== Restore drill summary (RPO & RTO)\n%s\n' "$summary"
  if [[ -n "$SUMMARY_FILE" ]]; then
    printf '%s\n' "$summary" > "$SUMMARY_FILE"
  fi
}

resolve_binaries

if [[ "$MODE" == "artifact" ]]; then
  run_artifact_drill \
    "$DUMP_FILE" \
    "$ANCHOR_FILE" \
    "$LOADED_SEALING_KEYS" \
    "$SEALING_KEYS_FILE" \
    "$SEPARATION_MARKER_FILE" \
    "$SYNTHETIC_CHECK" \
    "$SYNTHETIC_SHA_FILE" \
    "$REFERENCE_ANCHOR"
  echo ""
  echo "PASS: Isolated off-host restore drill succeeded."
  exit 0
fi

# ==============================================================================
# Self-contained synthetic drill mode (`MT-323.3`)
# ==============================================================================
step "Self-contained drill: start disposable source PostgreSQL 18 cluster"
SRC_PG_SOCK="$PG_CLUSTER_BASE/source-sock"
SRC_PG_PORT="5432"
SRC_SUPER_PASS="src-super-$(openssl rand -hex 24)"
SRC_WEB_PASS="src-web-$(openssl rand -hex 12)"
SRC_MIG_PASS="src-mig-$(openssl rand -hex 12)"
start_pg_cluster "source" "$SRC_PG_PORT" "$SRC_SUPER_PASS"
provision_ownrmm_db "$SRC_PG_SOCK" "$SRC_PG_PORT" "$SRC_SUPER_PASS" "$SRC_WEB_PASS" "$SRC_MIG_PASS"

SRC_WEB_URL="$(pg_socket_url ownrmm_web "$SRC_WEB_PASS" "$SRC_PG_SOCK" "$SRC_PG_PORT" ownrmm)"
SRC_MIG_URL="$(pg_socket_url ownrmm_migration "$SRC_MIG_PASS" "$SRC_PG_SOCK" "$SRC_PG_PORT" ownrmm)"
OWNRMM_MIGRATION_DATABASE_URL="$SRC_MIG_URL" "$SERVER_BIN" migrate > /dev/null 2>&1

KEYS_DIR="$WORK/var-lib-ownrmm-keys"
SRC_STATE_DIR="$WORK/src-state"
BACKUP_DIR="$WORK/backup"
mkdir -p "$KEYS_DIR" "$SRC_STATE_DIR" "$BACKUP_DIR"
chmod 0700 "$KEYS_DIR" "$SRC_STATE_DIR" "$BACKUP_DIR"

SEALING_HEX="$(openssl rand -hex 32)"
WRONG_HEX="$(openssl rand -hex 32)"
OTHER_VER_HEX="$(openssl rand -hex 32)"
KEY_FILE="$KEYS_DIR/sealing.env"
(umask 077 && printf 'OWNRMM_SEALING_KEYS=1:%s\n' "$SEALING_HEX" > "$KEY_FILE")
KEY_MARKER_FILE="$WORK/key-marker.txt"
(umask 077 && printf '%s\n' "$SEALING_HEX" > "$KEY_MARKER_FILE")

step "Self-contained drill: bootstrap operator and seed two tenants, device, secret job, and synthetic sealed route"
BOOT_FILE="$WORK/bootstrap.txt"
(umask 077 && OWNRMM_DATABASE_URL="$SRC_WEB_URL" OWNRMM_SEALING_KEYS="1:$SEALING_HEX" \
  "$CLI_BIN" bootstrap drill-admin@example.test "Drill Admin" > "$BOOT_FILE")
ADMIN_PASS="$(awk '/^Password \(shown once\):/ {print $NF}' "$BOOT_FILE")"
ADMIN_TOTP_SEED="$(awk '/^TOTP secret \(shown once\):/ {print $NF}' "$BOOT_FILE")"
rm -f "$BOOT_FILE"
[[ -n "$ADMIN_PASS" && -n "$ADMIN_TOTP_SEED" ]] || die "failed to parse bootstrap output"

SRC_AGENT_PORT="$(free_port)"
SRC_OP_PORT="$(free_port)"
SRC_AGENT_MARK="src-agent-mark-$(openssl rand -hex 16)"
SRC_OP_MARK="src-op-mark-$(openssl rand -hex 16)"
OWNRMM_DATABASE_URL="$SRC_WEB_URL" \
  OWNRMM_AGENT_LISTEN="127.0.0.1:$SRC_AGENT_PORT" \
  OWNRMM_OPERATOR_LISTEN="127.0.0.1:$SRC_OP_PORT" \
  OWNRMM_AGENT_PROXY_SECRET="$SRC_AGENT_MARK" \
  OWNRMM_OPERATOR_PROXY_SECRET="$SRC_OP_MARK" \
  OWNRMM_OPERATOR_ORIGIN="https://drill.invalid" \
  OWNRMM_AGENT_ORIGIN="agent.drill.invalid" \
  OWNRMM_SEALING_KEYS="1:$SEALING_HEX" \
  OWNRMM_STATE_DIR="$SRC_STATE_DIR" \
  "$SERVER_BIN" serve 2> "$WORK/src-server.log" &
SRC_PID=$!
CHILD_PIDS+=("$SRC_PID")
wait_for_healthz "$SRC_OP_PORT" "$SRC_OP_MARK" "$WORK/src-healthz.json"

# Sign in via stdin payload (`--data-binary @-`) so password never appears on argv.
TOTP_CODE="$(printf '%s' "$ADMIN_TOTP_SEED" | totp_now)"
HEADERS_FILE="$WORK/signin-headers.txt"
SIGNIN_STATUS="$(P="$ADMIN_PASS" T="$TOTP_CODE" python3 -c 'import json,os; print(json.dumps({"email":"drill-admin@example.test","password":os.environ["P"],"totp":os.environ["T"]}))' \
  | curl_with_proxy_mark "$SRC_OP_MARK" -sS -o "$WORK/signin.json" -D "$HEADERS_FILE" -w '%{http_code}' \
      -H "origin: https://drill.invalid" -H "content-type: application/json" \
      --data-binary @- "http://127.0.0.1:$SRC_OP_PORT/api/v1/session")"
[[ "$SIGNIN_STATUS" == "200" ]] || die "sign-in failed with status $SIGNIN_STATUS"
SESSION_COOKIE="$(awk 'tolower($1)=="set-cookie:" {sub(/\r$/,""); sub(/^[^:]+:[[:space:]]*/,""); sub(/;.*$/,""); print; exit}' "$HEADERS_FILE")"
[[ "$SESSION_COOKIE" == __Host-ownrmm_session=* ]] || die "no session cookie returned"

api_post() {
  local path="$1"
  curl_with_proxy_mark "$SRC_OP_MARK" -fsS \
    -H "origin: https://drill.invalid" \
    -H "cookie: $SESSION_COOKIE" \
    -H "content-type: application/json" \
    --data-binary @- \
    "http://127.0.0.1:$SRC_OP_PORT$path"
}

TENANT_A="$(printf '{"name":"Drill Clinic A","signed_script_mode":false}' | api_post "/api/v1/tenants" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
TENANT_B="$(printf '{"name":"Drill Clinic B"}' | api_post "/api/v1/tenants" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
SITE_A="$(printf '{"name":"Main Site"}' | api_post "/api/v1/tenants/$TENANT_A/sites" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

DEVICE_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
DEV_KEY_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
DEV_PUB_HEX="$(openssl rand -hex 32)"
PGHOST="$SRC_PG_SOCK" PGPORT="$SRC_PG_PORT" PGUSER=postgres PGPASSWORD="$SRC_SUPER_PASS" \
  psql -d ownrmm -v ON_ERROR_STOP=1 -q -c "
  INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname, os_family, arch, agent_version)
  VALUES ('$DEVICE_ID', '$TENANT_A', '$SITE_A', now(), 'drill-pc-01', 'windows', 'x86_64', '0.1.0');
  INSERT INTO app.device_keys (id, tenant_id, device_id, public_key, created_at)
  VALUES ('$DEV_KEY_ID', '$TENANT_A', '$DEVICE_ID', decode('$DEV_PUB_HEX', 'hex'), now());
"

REQ_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
JOB_ID="$(printf '{"request_id":"%s","device_ids":["%s"],"interpreter":"powershell","body":"Write-Output drill","args":[],"env":{"DRILL_SECRET":"synthetic-job-secret"},"secret_env":["DRILL_SECRET"],"stdin":null,"timeout_s":60,"output_cap_bytes":4096,"expires_in_s":null}' "$REQ_ID" "$DEVICE_ID" \
  | api_post "/api/v1/tenants/$TENANT_A/jobs/ad-hoc" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["jobs"][0]["id"])')"

# Seed a disabled synthetic alert route with a known canonical sealed JSON payload (`MT-321`, `MT-323.3`).
# Note: `alert_routes` API validates URLs against AL-23 (public domain), so insert directly via scratch DB
# using RFC 2606 `.invalid` + `enabled = false` and exact `ownrmm_db::credentials` sealing? Better: create
# via the real operator API with `enabled: false` and a syntactically valid `https://example.invalid`? Wait:
# `example.invalid` fails DNS only on test-send, NOT on CRUD create! Let's check: `enabled: false` +
# `https://drill.example.com/webhook` is NEVER dialed because `enabled: false` AND drill runs `--candidate`!
# Even safer: use RFC 2606 `https://drill.example/webhook` (reserved IANA TLD `.example`, non-routable) with `enabled: false`!
SYNTH_SECRET="synthetic-drill-value-$(openssl rand -hex 16)"
SYNTH_CANONICAL_JSON="$(printf '{"signing_secret":"%s"}' "$SYNTH_SECRET")"
SYNTH_SHA_FILE="$WORK/synthetic-expected.sha256"
SYNTH_PLAINTEXT_MARKER="$WORK/synthetic-plaintext.marker"
(umask 077 && printf '%s' "$SYNTH_CANONICAL_JSON" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())' > "$SYNTH_SHA_FILE")
(umask 077 && printf '%s\n' "$SYNTH_SECRET" > "$SYNTH_PLAINTEXT_MARKER")

SYNTH_ROUTE_ID="$(S="$SYNTH_SECRET" python3 -c 'import json,os; print(json.dumps({"name":"synthetic-drill-route","min_severity":"critical","enabled":False,"config":{"channel":"webhook","url":"https://drill.example/webhook"},"secret":{"channel":"webhook","signing_secret":os.environ["S"]}}))' \
  | api_post "/api/v1/tenants/$TENANT_A/alert-routes" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
[[ -n "$SYNTH_ROUTE_ID" ]] || die "failed to create synthetic alert route"

step "Self-contained drill: capture synchronized backup snapshot + ubuntu-vm-backup --create custom dump"
SRC_DUMP="$BACKUP_DIR/ownrmm.dump"
SRC_ANCHOR="$WORK/offhost-anchor.json"
OWNRMM_MIGRATION_DATABASE_URL="$SRC_MIG_URL" "$CLI_BIN" backup snapshot "$SRC_DUMP" "$SRC_ANCHOR"

# Also prove Q-48 separation against the synthetic plaintext secret (neither key nor plaintext is in dump).
"$ROOT/deploy/check-backup-separation.sh" \
  --key-path "$KEY_FILE" \
  --check-perms \
  --archive "$SRC_DUMP" \
  --marker-file "$KEY_MARKER_FILE"
"$ROOT/deploy/check-backup-separation.sh" \
  --key-path "$KEY_FILE" \
  --archive "$SRC_DUMP" \
  --marker-file "$SYNTH_PLAINTEXT_MARKER"

# Capture a second custom dump using ubuntu-vm-backup's exact `pg_dump --format=custom --create` flags
# while no writes happen between the two dumps so both share the exact same audit chain state.
UVB_DUMP="$BACKUP_DIR/ownrmm-uvb-create.dump"
PGHOST="$SRC_PG_SOCK" PGPORT="$SRC_PG_PORT" PGUSER=ownrmm_migration PGPASSWORD="$SRC_MIG_PASS" \
  pg_dump --format=custom --create --role=ownrmm_owner --dbname=ownrmm > "$UVB_DUMP"

step "Self-contained drill: advance source DB after backup to create measurable RPO"
sleep 1
TENANT_POST="$(printf '{"name":"Post Backup Clinic C"}' | api_post "/api/v1/tenants" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
[[ -n "$TENANT_POST" ]] || die "failed to create post-backup tenant"
REF_ANCHOR="$WORK/reference-anchor.json"
OWNRMM_MIGRATION_DATABASE_URL="$SRC_MIG_URL" "$CLI_BIN" audit verify --write-anchor "$REF_ANCHOR" > /dev/null
stop_pid "$SRC_PID"

# Run the full isolated artifact drill into a second disposable PostgreSQL 18 cluster!
CHECK_PERMS=true
load_sealing_keys_file "$KEY_FILE"
run_artifact_drill \
  "$SRC_DUMP" \
  "$SRC_ANCHOR" \
  "$LOADED_SEALING_KEYS" \
  "$KEY_FILE" \
  "$KEY_MARKER_FILE" \
  "alert_routes.secret_sealed:$SYNTH_ROUTE_ID" \
  "$SYNTH_SHA_FILE" \
  "$REF_ANCHOR"

step "Self-contained drill: verify ubuntu-vm-backup --create custom dump restores cleanly via --schema=app"
UVB_PG_SOCK="$PG_CLUSTER_BASE/uvbcheck-sock"
UVB_PG_PORT="5432"
UVB_SUPER_PASS="uvb-super-$(openssl rand -hex 24)"
UVB_WEB_PASS="uvb-web-$(openssl rand -hex 12)"
UVB_MIG_PASS="uvb-mig-$(openssl rand -hex 12)"
start_pg_cluster "uvbcheck" "$UVB_PG_PORT" "$UVB_SUPER_PASS"
provision_ownrmm_db "$UVB_PG_SOCK" "$UVB_PG_PORT" "$UVB_SUPER_PASS" "$UVB_WEB_PASS" "$UVB_MIG_PASS"
PGHOST="$UVB_PG_SOCK" PGPORT="$UVB_PG_PORT" PGUSER=ownrmm_migration PGPASSWORD="$UVB_MIG_PASS" \
  pg_restore --schema=app --no-owner --role=ownrmm_owner --no-comments --exit-on-error -d ownrmm "$UVB_DUMP"
UVB_MIG_URL="$(pg_socket_url ownrmm_migration "$UVB_MIG_PASS" "$UVB_PG_SOCK" "$UVB_PG_PORT" ownrmm)"
OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" \
  "$CLI_BIN" audit verify --anchor "$SRC_ANCHOR" --max-anchor-age-secs "$MAX_ANCHOR_AGE_SECS" > /dev/null
OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" OWNRMM_SEALING_KEYS="$LOADED_SEALING_KEYS" \
  "$CLI_BIN" sealing verify --min-rows 2 \
    --check-row "alert_routes.secret_sealed:$SYNTH_ROUTE_ID" \
    --expected-sha256-file "$SYNTH_SHA_FILE" > /dev/null
echo "ok: ubuntu-vm-backup --format=custom --create dump verified cleanly"

step "Self-contained drill: verify post-release session 401, lost job, and zero outbound deliveries on synthetic DB"
ACT_AGENT_PORT="$(free_port)"
ACT_OP_PORT="$(free_port)"
OWNRMM_DATABASE_URL="$DRILL_WEB_URL" \
  OWNRMM_AGENT_LISTEN="127.0.0.1:$ACT_AGENT_PORT" \
  OWNRMM_OPERATOR_LISTEN="127.0.0.1:$ACT_OP_PORT" \
  OWNRMM_AGENT_PROXY_SECRET="$DRILL_AGENT_MARK" \
  OWNRMM_OPERATOR_PROXY_SECRET="$DRILL_OP_MARK" \
  OWNRMM_OPERATOR_ORIGIN="https://drill.invalid" \
  OWNRMM_AGENT_ORIGIN="agent.drill.invalid" \
  OWNRMM_SEALING_KEYS="$LOADED_SEALING_KEYS" \
  OWNRMM_STATE_DIR="$DRILL_STATE_DIR" \
  "$SERVER_BIN" serve 2> "$WORK/restore-active-synth.log" &
ACT_PID=$!
CHILD_PIDS+=("$ACT_PID")
wait_for_healthz "$ACT_OP_PORT" "$DRILL_OP_MARK" "$WORK/restore-active-healthz.json"

OLD_SESSION_STATUS="$(curl_with_proxy_mark "$DRILL_OP_MARK" -sS -o /dev/null -w '%{http_code}' \
  -H "cookie: $SESSION_COOKIE" "http://127.0.0.1:$ACT_OP_PORT/api/v1/session")"
[[ "$OLD_SESSION_STATUS" == "401" ]] || die "expected 401 for pre-backup session, got $OLD_SESSION_STATUS"

JOB_STATE="$(PGHOST="$DRILL_SCRATCH_PG_SOCK" PGPORT="$DRILL_SCRATCH_PG_PORT" PGUSER=postgres PGPASSWORD="$DRILL_SCRATCH_PG_SUPER_PASS" \
  psql -d ownrmm -XAtc \
    "SELECT state || ':' || (secret_env_sealed IS NULL)::text FROM app.jobs WHERE id = '$JOB_ID'")"
[[ "$JOB_STATE" == "lost:true" ]] || die "unexpected restored job state: $JOB_STATE"

DELIVERY_COUNT="$(PGHOST="$DRILL_SCRATCH_PG_SOCK" PGPORT="$DRILL_SCRATCH_PG_PORT" PGUSER=postgres PGPASSWORD="$DRILL_SCRATCH_PG_SUPER_PASS" \
  psql -d ownrmm -XAtc \
    "SELECT count(*) FROM app.alert_deliveries")"
[[ "$DELIVERY_COUNT" == "0" ]] || die "expected 0 alert_deliveries during isolated drill, got $DELIVERY_COUNT"
stop_pid "$ACT_PID"
echo "ok: pre-backup session rejected (401), unfinished job lost/erased, 0 outbound deliveries"

# ==============================================================================
# Mandatory 4 negative failure checks (`MT-323.3`, `P6.3c`)
# ==============================================================================
if [[ "$RUN_NEGATIVE_CHECKS" == true ]]; then
  step "Negative checks: proving all 4 mandatory P6.3c failure cases fail closed with zero secret leaks"
  NEG_ERR="$WORK/neg.stderr"
  NEG_OUT="$WORK/neg.stdout"

  assert_no_secret_leak() {
    local label="$1"
    if grep -Fq "$SEALING_HEX" "$NEG_OUT" "$NEG_ERR" \
      || grep -Fq "$WRONG_HEX" "$NEG_OUT" "$NEG_ERR" \
      || grep -Fq "$OTHER_VER_HEX" "$NEG_OUT" "$NEG_ERR" \
      || grep -Fq "$SYNTH_SECRET" "$NEG_OUT" "$NEG_ERR"; then
      die "negative check '$label' leaked a secret to stdout/stderr!"
    fi
  }

  # Reset the UVB scratch DB to exact post-restore state for clean negative checks.
  # (It currently holds the exact snapshot state matching $SRC_ANCHOR before quarantine-db.)

  # --- (1) MISSING CHAIN: (1a) tenant omitted from anchor, (1b) phantom tenant in anchor missing from DB ---
  ANCHOR_OMIT="$WORK/neg-omit-chain.json"
  python3 - "$SRC_ANCHOR" "$ANCHOR_OMIT" "$TENANT_B" << 'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
doc["chains"] = [c for c in doc["chains"] if c["chain"] != f"tenant:{sys.argv[3]}"]
json.dump(doc, open(sys.argv[2], "w"))
PY
  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" \
    "$CLI_BIN" audit verify --anchor "$ANCHOR_OMIT" --max-anchor-age-secs "$MAX_ANCHOR_AGE_SECS" \
    > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 1a (omitted chain): expected exit 1, got $rc"
  grep -q "unexpected chain: tenant $TENANT_B" "$NEG_ERR" || die "neg 1a: missing expected diagnostic"
  echo "ok    negative 1a: tenant omitted from anchor -> exit 1 (unexpected chain)"

  ANCHOR_MISSING_DB="$WORK/neg-missing-db-chain.json"
  PHANTOM_TENANT="$(python3 -c 'import uuid; print(uuid.uuid4())')"
  python3 - "$SRC_ANCHOR" "$ANCHOR_MISSING_DB" "$PHANTOM_TENANT" << 'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
doc["chains"].append({"chain": f"tenant:{sys.argv[3]}", "entries": 1, "head_hex": "11" * 32})
json.dump(doc, open(sys.argv[2], "w"))
PY
  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" \
    "$CLI_BIN" audit verify --anchor "$ANCHOR_MISSING_DB" --max-anchor-age-secs "$MAX_ANCHOR_AGE_SECS" \
    > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 1b (missing chain in DB): expected exit 1, got $rc"
  grep -q "missing chain: tenant $PHANTOM_TENANT" "$NEG_ERR" || die "neg 1b: missing expected diagnostic"
  echo "ok    negative 1b: chain missing from restored DB -> exit 1 (missing chain)"

  # --- (2) MISSING/WRONG SEALING KEY & SYNTHETIC CHECKS ---
  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" OWNRMM_SEALING_KEYS="2:$OTHER_VER_HEX" \
    "$CLI_BIN" sealing verify --min-rows 1 \
    --check-row "alert_routes.secret_sealed:$SYNTH_ROUTE_ID" \
    --expected-sha256-file "$SYNTH_SHA_FILE" > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 2a (missing key version): expected exit 1, got $rc"
  grep -q "reason=missing_key_version" "$NEG_ERR" || die "neg 2a: missing_key_version not reported"
  ! grep -q "missing_row" "$NEG_ERR" || die "neg 2a: must not false-report missing_row"
  assert_no_secret_leak "2a missing key version"
  echo "ok    negative 2a: missing sealing key version -> exit 1 (missing_key_version, zero leak)"

  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" OWNRMM_SEALING_KEYS="1:$WRONG_HEX" \
    "$CLI_BIN" sealing verify --min-rows 1 > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 2b (wrong key bytes): expected exit 1, got $rc"
  grep -q "reason=decrypt_failed" "$NEG_ERR" || die "neg 2b: decrypt_failed not reported"
  assert_no_secret_leak "2b wrong key"
  echo "ok    negative 2b: wrong sealing key bytes -> exit 1 (decrypt_failed, zero leak)"

  WRONG_SHA_FILE="$WORK/neg-wrong.sha256"
  (umask 077 && printf '%064d\n' 0 > "$WRONG_SHA_FILE")
  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" OWNRMM_SEALING_KEYS="$LOADED_SEALING_KEYS" \
    "$CLI_BIN" sealing verify --min-rows 1 \
    --check-row "alert_routes.secret_sealed:$SYNTH_ROUTE_ID" \
    --expected-sha256-file "$WRONG_SHA_FILE" > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 2c (synthetic digest mismatch): expected exit 1, got $rc"
  grep -q "reason=digest_mismatch" "$NEG_ERR" || die "neg 2c: digest_mismatch not reported"
  assert_no_secret_leak "2c digest mismatch"
  echo "ok    negative 2c: synthetic sealed digest mismatch -> exit 1 (digest_mismatch, zero leak)"

  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" OWNRMM_SEALING_KEYS="$LOADED_SEALING_KEYS" \
    "$CLI_BIN" sealing verify --min-rows 999 > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 2d (min-rows underflow): expected exit 1, got $rc"
  grep -q "min_rows_not_met" "$NEG_ERR" || die "neg 2d: min_rows_not_met not reported"
  echo "ok    negative 2d: --min-rows underflow -> exit 1 (min_rows_not_met)"

  # --- (3) STALE & FUTURE-SKEWED ANCHOR on BOTH audit verify AND restore release ---
  ANCHOR_STALE="$WORK/neg-stale-anchor.json"
  ANCHOR_FUTURE="$WORK/neg-future-anchor.json"
  python3 - "$SRC_ANCHOR" "$ANCHOR_STALE" "$ANCHOR_FUTURE" << 'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
stale = dict(doc)
stale["captured_at_ms"] = max(1, int(doc["captured_at_ms"]) - 200_000_000)
json.dump(stale, open(sys.argv[2], "w"))
future = dict(doc)
future["captured_at_ms"] = int(doc["captured_at_ms"]) + 600_000
json.dump(future, open(sys.argv[3], "w"))
PY
  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" \
    "$CLI_BIN" audit verify --anchor "$ANCHOR_STALE" --max-anchor-age-secs "$MAX_ANCHOR_AGE_SECS" \
    > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 3a (stale anchor audit verify): expected exit 1, got $rc"
  grep -q "ANCHOR FRESHNESS" "$NEG_ERR" || die "neg 3a: ANCHOR FRESHNESS not reported"

  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" \
    "$CLI_BIN" audit verify --anchor "$ANCHOR_FUTURE" --max-anchor-age-secs "$MAX_ANCHOR_AGE_SECS" \
    > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 3b (future anchor audit verify): expected exit 1, got $rc"
  grep -q "ahead of current UTC clock" "$NEG_ERR" || die "neg 3b: future skew not reported"

  NEG_STATE="$WORK/neg-state"
  "$CLI_BIN" restore arm-quarantine --state-dir "$NEG_STATE" > /dev/null
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" "$CLI_BIN" restore quarantine-db > /dev/null
  SEQ_BEFORE="$(PGHOST="$UVB_PG_SOCK" PGPORT="$UVB_PG_PORT" PGUSER=postgres PGPASSWORD="$UVB_SUPER_PASS" \
    psql -d ownrmm -XAtc 'SELECT seq FROM app.platform_audit_chain_head')"

  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" OWNRMM_SEALING_KEYS="$LOADED_SEALING_KEYS" \
    "$CLI_BIN" restore release --state-dir "$NEG_STATE" --anchor "$ANCHOR_STALE" \
    --max-anchor-age-secs "$MAX_ANCHOR_AGE_SECS" --confirm-withdrawals-reconciled \
    > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 3c (stale anchor restore release): expected exit 1, got $rc"
  [[ -f "$NEG_STATE/quarantine.json" ]] || die "neg 3c: quarantine.json was removed despite stale anchor!"
  SEQ_AFTER="$(PGHOST="$UVB_PG_SOCK" PGPORT="$UVB_PG_PORT" PGUSER=postgres PGPASSWORD="$UVB_SUPER_PASS" \
    psql -d ownrmm -XAtc 'SELECT seq FROM app.platform_audit_chain_head')"
  [[ "$SEQ_BEFORE" == "$SEQ_AFTER" ]] || die "neg 3c: platform audit seq changed during blocked release"
  echo "ok    negative 3: stale & future-skewed anchor -> exit 1 on audit verify & restore release (quarantine stayed armed)"

  # --- (4) GAP SINCE CAPTURE: unanchored trailing entry, truncated tail, AND consistent whole-chain rewrite (TM-33) ---
  # (4a) UVB DB now has quarantine-db entries appended after capture -> Exact mode MUST fail with EntryCount mismatch!
  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" \
    "$CLI_BIN" audit verify --anchor "$SRC_ANCHOR" --max-anchor-age-secs "$MAX_ANCHOR_AGE_SECS" \
    > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 4a (unanchored trailing entry): expected exit 1, got $rc"
  grep -q "entry count mismatch" "$NEG_ERR" || die "neg 4a: entry count mismatch not reported"
  echo "ok    negative 4a: unanchored post-capture entries -> exit 1 (entry count mismatch)"

  # (4b) Truncated tail: anchor expects more entries than DB holds -> fails both Exact and PrefixExtension!
  ANCHOR_AHEAD="$WORK/neg-ahead-anchor.json"
  python3 - "$SRC_ANCHOR" "$ANCHOR_AHEAD" "$TENANT_B" << 'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
for c in doc["chains"]:
    if c["chain"] == f"tenant:{sys.argv[3]}":
        c["entries"] = int(c["entries"]) + 5
json.dump(doc, open(sys.argv[2], "w"))
PY
  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" \
    "$CLI_BIN" audit verify --anchor-prefix "$ANCHOR_AHEAD" --max-anchor-age-secs "$MAX_ANCHOR_AGE_SECS" \
    > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 4b (truncated tail): expected exit 1, got $rc"
  grep -q "entry count mismatch" "$NEG_ERR" || die "neg 4b: entry count mismatch not reported"
  echo "ok    negative 4b: truncated chain tail -> exit 1 (entry count mismatch)"

  # (4c) Consistent whole-chain + head-row rewrite on TENANT_B (TM-33):
  #      Plain `audit verify` exits 0, while `audit verify --anchor-prefix` catches HashMismatch (exit 1)!
  REWRITTEN_HASH="$(python3 - "$TENANT_B" << 'PY'
import hashlib, json, sys
tid = sys.argv[1]
entry = {
    "action": "tenant.consistent_rewrite",
    "actor_id": None,
    "actor_kind": "system",
    "chain": tid,
    "detail": {},
    "seq": 1,
    "target_id": None,
    "target_kind": None,
    "time_ms": 1800000000999,
    "v": 1,
}
canonical = json.dumps(entry, separators=(",", ":"), sort_keys=True).encode("utf-8")
h = hashlib.sha256(b"ownrmm.v1.audit\x00" + (b"\x00" * 32) + canonical).hexdigest()
print(h)
PY
)"
  PGHOST="$UVB_PG_SOCK" PGPORT="$UVB_PG_PORT" PGUSER=postgres PGPASSWORD="$UVB_SUPER_PASS" \
    psql -d ownrmm -v ON_ERROR_STOP=1 -q -c "
    UPDATE app.audit_events
    SET id = encode(substring(decode('$REWRITTEN_HASH', 'hex') FROM 1 FOR 16), 'hex')::uuid,
        time_ms = 1800000000999, actor_kind = 'system', actor_id = NULL,
        action = 'tenant.consistent_rewrite', target_kind = NULL, target_id = NULL,
        detail = '{}'::json,
        prev_hash = decode('$(printf '%064d' 0)', 'hex'),
        entry_hash = decode('$REWRITTEN_HASH', 'hex')
    WHERE tenant_id = '$TENANT_B'::uuid AND seq = 1;
    UPDATE app.audit_chain_heads
    SET seq = 1, head_hash = decode('$REWRITTEN_HASH', 'hex')
    WHERE tenant_id = '$TENANT_B'::uuid;
  "
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" "$CLI_BIN" audit verify > /dev/null
  set +e
  OWNRMM_MIGRATION_DATABASE_URL="$UVB_MIG_URL" \
    "$CLI_BIN" audit verify --anchor-prefix "$SRC_ANCHOR" --max-anchor-age-secs "$MAX_ANCHOR_AGE_SECS" \
    > "$NEG_OUT" 2> "$NEG_ERR"
  rc=$?
  set -e
  [[ "$rc" == "1" ]] || die "neg 4c (consistent chain rewrite): expected exit 1, got $rc"
  grep -q "hash mismatch at seq 1" "$NEG_ERR" || die "neg 4c: hash mismatch not reported"
  echo "ok    negative 4c: consistent whole-chain rewrite (TM-33) -> plain verify 0, anchored verify 1 (hash mismatch)"
fi

echo ""
echo "PASS: P6.3c isolated off-host restore drill completed cleanly."
