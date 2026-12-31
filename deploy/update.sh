#!/usr/bin/env bash
# Build, verify, and cut over ownrmm-server following the host web platform
# contract (deploy/README.md; fix-forward only, never rolls back a migration):
#
#   Step 1 (checkout owner, outside deploy lock):
#     deploy/update.sh prepare [--commit <sha>] [--allow-dirty]
#
#   Steps 2-7 (root under /usr/local/sbin/with-deploy-lock):
#     /usr/local/sbin/with-deploy-lock CANDIDATE/src/deploy/update.sh cutover CANDIDATE
#
# For disposable local rehearsal (deploy/rehearse-upgrade.sh), set
# OWNRMM_DEPLOY_REHEARSAL=1 with isolated directory/service-driver overrides.
set -Eeuo pipefail

SITE_NAME="ownrmm-server"
SERVICE_NAME="ownrmm-server.service"
SERVICE_USER="ownrmm-web"
RELEASE_DIR="release"

# Default host paths (overridable ONLY when OWNRMM_DEPLOY_REHEARSAL=1).
SRV="/srv/www/$SITE_NAME"
ETC="/etc/web-apps/ownrmm"
SEALING_ENV="/var/lib/ownrmm-keys/sealing.env"
STATE_DIR="/var/lib/ownrmm-server"
BACKUP_DIR="/var/backups/ownrmm-deploy"
WORK_ROOT="${OWNRMM_DEPLOY_WORK_ROOT:-$HOME/web-work}"
LIVE_AGENT_LISTEN="127.0.0.1:4341"
LIVE_OPERATOR_LISTEN="127.0.0.1:4342"
UNIT_DIR="/etc/systemd/system"
SERVICE_DRIVER=""
REHEARSAL="${OWNRMM_DEPLOY_REHEARSAL:-0}"

# Minimum free disk space required before building, staging, dumping, or migrating (2 GiB default, R-15).
MIN_FREE_BYTES="${OWNRMM_DEPLOY_MIN_FREE_BYTES:-2147483648}"

if [[ "$REHEARSAL" == "1" ]]; then
  SRV="${OWNRMM_DEPLOY_SRV:-$SRV}"
  ETC="${OWNRMM_DEPLOY_ETC:-$ETC}"
  SEALING_ENV="${OWNRMM_DEPLOY_SEALING_ENV:-$SEALING_ENV}"
  STATE_DIR="${OWNRMM_DEPLOY_STATE_DIR:-$STATE_DIR}"
  BACKUP_DIR="${OWNRMM_DEPLOY_BACKUP_DIR:-$BACKUP_DIR}"
  LIVE_AGENT_LISTEN="${OWNRMM_DEPLOY_AGENT_LISTEN:-$LIVE_AGENT_LISTEN}"
  LIVE_OPERATOR_LISTEN="${OWNRMM_DEPLOY_OPERATOR_LISTEN:-$LIVE_OPERATOR_LISTEN}"
  SERVICE_DRIVER="${OWNRMM_DEPLOY_SERVICE_DRIVER:-}"
  UNIT_DIR="${OWNRMM_DEPLOY_UNIT_DIR:-$SRV/units}"
fi

die() {
  echo "ERROR: $*" >&2
  exit 1
}

step() {
  printf '\n== %s\n' "$*"
}

sha256_file_list() {
  local dir="$1"
  if command -v sha256sum > /dev/null 2>&1; then
    (cd "$dir" && find . -type f -print0 | sort -z | xargs -0 sha256sum)
  else
    (cd "$dir" && find . -type f -print0 | sort -z | xargs -0 shasum -a 256)
  fi
}

sha256_check() {
  local dir="$1" sumfile="$2"
  if command -v sha256sum > /dev/null 2>&1; then
    (cd "$dir" && sha256sum --quiet -c "$sumfile")
  else
    (cd "$dir" && shasum -a 256 --quiet -c "$sumfile")
  fi
}

# Available bytes on the filesystem containing the nearest existing ancestor of $1.
# OWNRMM_DEPLOY_AVAIL_BYTES_OVERRIDE is honored only in rehearsal mode for deterministic R-15 testing.
available_bytes_for_path() {
  local target="$1"
  if [[ "$REHEARSAL" == "1" && -n "${OWNRMM_DEPLOY_AVAIL_BYTES_OVERRIDE:-}" ]]; then
    printf '%s\n' "$OWNRMM_DEPLOY_AVAIL_BYTES_OVERRIDE"
    return 0
  fi
  local probe="$target"
  while [[ ! -e "$probe" && "$probe" != "/" ]]; do
    probe="$(dirname "$probe")"
  done
  local avail_kb
  avail_kb="$(df -Pk "$probe" | awk 'NR==2 {print $4}')"
  [[ "$avail_kb" =~ ^[0-9]+$ ]] || die "could not determine available disk space for $probe"
  printf '%s\n' "$((avail_kb * 1024))"
}

dir_size_bytes() {
  local dir="$1"
  local kb
  kb="$(du -sk "$dir" | awk '{print $1}')"
  [[ "$kb" =~ ^[0-9]+$ ]] || die "could not determine directory size for $dir"
  printf '%s\n' "$((kb * 1024))"
}

check_disk_space() {
  local label="$1" path="$2" required_bytes="$3"
  local avail
  avail="$(available_bytes_for_path "$path")"
  if ((avail < required_bytes)); then
    die "insufficient disk space for $label ($path): available=${avail}B < required=${required_bytes}B (incumbent untouched; fix forward)"
  fi
  echo "disk space ok for $label: available=${avail}B >= required=${required_bytes}B"
}

# Portable atomic symlink swap using rename(2): never dereferences an existing directory symlink on Linux or macOS.
atomic_symlink_switch() {
  local target="$1" link="$2"
  local staging="${link}.next.$$"
  ln -sfn "$target" "$staging"
  if mv -Tf "$staging" "$link" 2> /dev/null; then
    return 0
  fi
  python3 -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$staging" "$link"
}

# Require the host-wide deploy lock on fd 9 in production mode.
require_lock() {
  if [[ "$REHEARSAL" == "1" ]]; then
    return 0
  fi
  [[ $EUID == 0 ]] || die 'run cutover as root through /usr/local/sbin/with-deploy-lock'
  [[ "$(readlink /proc/$$/fd/9)" == "/run/web-deploy/lock" ]] || die 'the shared deploy lock must be descriptor 9'
  flock -n 9 || die 'the shared deploy lock is not held'
}

# Pick two free loopback ports strictly in the host contract's 4400-4499 candidate range (P1.9a).
pick_candidate_ports() {
  python3 -c '
import socket, sys
found = []
for port in range(4400, 4500):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
        found.append((port, s))
        if len(found) == 2:
            break
    except OSError:
        s.close()
if len(found) < 2:
    sys.exit(1)
ports = [p for p, _ in found]
for _, s in found:
    s.close()
print(f"{ports[0]} {ports[1]}")
' || die 'could not find two free candidate loopback ports in 4400-4499'
}

# Read a single KEY=VALUE from an env file without printing it or executing arbitrary shell code.
read_env_value() {
  local file="$1" key="$2"
  python3 - "$file" "$key" << 'PY'
import sys
path, want = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as fh:
    for raw in fh:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip() != want:
            continue
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        sys.stdout.write(v)
        sys.exit(0)
sys.exit(1)
PY
}

# Escape backslash and double quote for curl --config double-quoted string values (`TM-47`, `SR-041`).
curl_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

# Send an HTTP request via curl passing proxy mark via stdin (--config -) so no secret appears on argv.
probe_http() {
  local method="$1" url="$2" mark="$3" out_body="$4" extra_header="${5:-}"
  local esc_method esc_mark esc_extra cfg
  esc_method="$(curl_escape "$method")"
  esc_mark="$(curl_escape "$mark")"
  cfg="$(printf 'request = "%s"\nheader = "x-ownrmm-proxy: %s"\nheader = "x-ownrmm-client-address: 127.0.0.1"\n' "$esc_method" "$esc_mark")"
  if [[ -n "$extra_header" ]]; then
    esc_extra="$(curl_escape "$extra_header")"
    cfg="${cfg}$(printf 'header = "%s"\n' "$esc_extra")"
  fi
  printf '%s' "$cfg" | curl -sS -o "$out_body" -w '%{http_code}' --max-time 5 --config - "$url"
}

check_healthz_json() {
  local body_file="$1" expected_commit="$2"
  python3 - "$body_file" "$expected_commit" << 'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
expected = sys.argv[2]
ok = (
    data.get("status") == "ok"
    and data.get("database") == "ok"
    and data.get("revision") == expected
)
if not ok:
    sys.stderr.write(f"unexpected /healthz body: status={data.get('status')} database={data.get('database')} revision={data.get('revision')} expected={expected}\n")
    sys.exit(1)
PY
}

run_with_migration_env() {
  (
    set +x
    # shellcheck source=/dev/null
    source "$ETC/migration.env"
    local mig_url="${OWNRMM_MIGRATION_DATABASE_URL:-${DATABASE_URL:-}}"
    unset DATABASE_URL
    OWNRMM_MIGRATION_DATABASE_URL="$mig_url" "$@"
  )
}

# Installs the unit and its drop-in when the release brings other ones, and makes the release store's folder
# (contract, section 8, step 5). The running process keeps what it has until it is started again.
install_host_files() {
  local release="$1"
  [[ -d "$SRV/shared/agent-releases" ]] || {
    # Root writes, and the service's account only reads (PR-210).
    mkdir -p "$SRV/shared/agent-releases"
    chmod 0755 "$SRV/shared" "$SRV/shared/agent-releases"
    echo "made: $SRV/shared/agent-releases"
  }
  local unit="$release/deploy/$SERVICE_NAME" limits="$release/deploy/50-resource-boundaries.conf"
  local live_unit="$UNIT_DIR/$SERVICE_NAME" live_limits="$UNIT_DIR/$SERVICE_NAME.d/50-resource-boundaries.conf"
  if cmp -s "$unit" "$live_unit" && cmp -s "$limits" "$live_limits"; then
    echo "unit unchanged"
    return 0
  fi
  if [[ "$REHEARSAL" != "1" ]]; then
    systemd-analyze verify "$unit" || die "systemd refuses the release's unit"
  fi
  mkdir -p "$UNIT_DIR/$SERVICE_NAME.d"
  install -m 0644 "$unit" "$live_unit"
  install -m 0644 "$limits" "$live_limits"
  if [[ "$REHEARSAL" != "1" ]]; then
    systemctl daemon-reload
    [[ "$(systemctl show "$SERVICE_NAME" -p LoadState --value)" == "loaded" ]] || die 'systemd did not load the installed unit'
  fi
  echo "unit installed"
}

service_stop() {
  if [[ -n "$SERVICE_DRIVER" ]]; then
    "$SERVICE_DRIVER" stop
  else
    systemctl stop "$SERVICE_NAME"
  fi
}

service_start() {
  if [[ -n "$SERVICE_DRIVER" ]]; then
    "$SERVICE_DRIVER" start
  else
    systemctl start "$SERVICE_NAME"
  fi
}

cmd_prepare() {
  local allow_dirty=0
  local commit_arg=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --allow-dirty) allow_dirty=1 ;;
      --commit)
        [[ $# -ge 2 ]] || die '--commit requires a commit hash'
        commit_arg="$2"
        shift
        ;;
      *) die "unknown prepare option: $1" ;;
    esac
    shift
  done

  local repo
  repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  if [[ "$REHEARSAL" != "1" ]]; then
    [[ $EUID != 0 ]] || die 'prepare as the checkout owner, not root'
  fi
  if ((allow_dirty == 0)); then
    [[ -z "$(git -C "$repo" status --porcelain)" ]] || die 'the checkout has uncommitted changes; commit or remove them first'
    git -C "$repo" fetch --quiet origin
  fi

  local commit
  if [[ -n "$commit_arg" ]]; then
    commit="$(git -C "$repo" rev-parse "${commit_arg}^{commit}")"
  else
    commit="$(git -C "$repo" rev-parse HEAD)"
    if ((allow_dirty == 0)); then
      [[ "$commit" == "$(git -C "$repo" rev-parse origin/main)" ]] || die "$commit is not origin/main; pull or push first"
    fi
  fi
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || die "invalid commit id: $commit"

  mkdir -p "$WORK_ROOT"
  check_disk_space "build work directory" "$WORK_ROOT" "$MIN_FREE_BYTES"

  local candidate="$WORK_ROOT/$SITE_NAME-$commit"
  [[ ! -e "$candidate" ]] || die "$candidate already exists; remove it to prepare again"
  mkdir -p "$candidate/src"

  step "1. Export and build $commit in $candidate"
  git -C "$repo" archive "$commit" | tar -x -C "$candidate/src"

  # Keep Cargo target/ on disk inside the work directory, never /tmp (deploy/README.md).
  (
    cd "$candidate/src"
    unset DATABASE_URL
    export CARGO_TARGET_DIR="$candidate/target"
    export OWNRMM_REVISION="$commit"
    cargo build --release --locked -p ownrmm-server -p ownrmm-cli --message-format=json-render-diagnostics \
      > "$candidate/cargo-build.jsonl"
    host_target="$(rustc -vV | tr -d '\r' | sed -n 's/^host: //p')"
    [[ -n "$host_target" ]] || die 'rustc did not name its host target'
    ./scripts/third-party-notices.sh \
      --build-log "$candidate/cargo-build.jsonl" \
      --target "$host_target" \
      --program "ownrmm-server and ownrmm-cli" \
      --out "$candidate/THIRD-PARTY-NOTICES.txt"
  )

  # Build the static operator console.
  (
    cd "$candidate/src/web"
    if command -v node-26 > /dev/null 2>&1; then
      node-26 pnpm install --frozen-lockfile
      node-26 pnpm run build
    else
      pnpm install --frozen-lockfile
      pnpm run build
    fi
  )

  step "2. Assemble immutable release directory"
  local release="$candidate/$RELEASE_DIR"
  mkdir -p "$release/deploy"
  printf '%s\n' "$commit" > "$release/REVISION"
  cp "$candidate/target/release/ownrmm-server" "$release/ownrmm-server"
  cp "$candidate/target/release/ownrmm-cli" "$release/ownrmm-cli"
  cp "$candidate/THIRD-PARTY-NOTICES.txt" "$release/THIRD-PARTY-NOTICES.txt"
  chmod 0755 "$release/ownrmm-server" "$release/ownrmm-cli"
  chmod 0644 "$release/THIRD-PARTY-NOTICES.txt"
  cp -a "$candidate/src/web/build" "$release/build"
  cp "$candidate/src/deploy/ownrmm-server.service" "$release/deploy/ownrmm-server.service"
  cp "$candidate/src/deploy/50-resource-boundaries.conf" "$release/deploy/50-resource-boundaries.conf"
  cp "$candidate/src/deploy/ownrmm-server.caddy.template" "$release/deploy/ownrmm-server.caddy.template"
  cp "$candidate/src/deploy/run-server.sh" "$release/deploy/run-server.sh"
  cp "$candidate/src/deploy/update.sh" "$release/deploy/update.sh"
  cp "$candidate/src/deploy/check-ownrmm-health.sh" "$release/deploy/check-ownrmm-health.sh"
  chmod 0755 "$release/deploy/run-server.sh" "$release/deploy/update.sh" "$release/deploy/check-ownrmm-health.sh"

  [[ -z "$(find "$release" -type l -print)" ]] || die 'the release must hold no symbolic link'
  sha256_file_list "$release" > "$candidate/release.sha256"
  printf '%s\n' "$commit" > "$candidate/COMMIT"

  printf '\nCandidate prepared: %s\nCommit: %s\n' "$candidate" "$commit"
  printf 'Deploy (as root): /usr/local/sbin/with-deploy-lock %s/src/deploy/update.sh cutover %s\n' "$candidate" "$candidate"
}

CURRENT_STEP="init"
CAND_PID=""
TMP_PROBE=""

cmd_cutover() {
  local candidate="${1:?usage: update.sh cutover CANDIDATE_DIRECTORY}"
  require_lock

  CURRENT_STEP="1 preflight"
  CAND_PID=""
  TMP_PROBE="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-cutover-probe.XXXXXX")"
  chmod 0700 "$TMP_PROBE"

  on_exit() {
    local status=$?
    if [[ -n "${CAND_PID:-}" ]]; then
      kill -TERM "$CAND_PID" 2> /dev/null || true
      wait "$CAND_PID" 2> /dev/null || true
    fi
    if [[ -n "${TMP_PROBE:-}" ]]; then
      rm -rf "$TMP_PROBE"
    fi
    if ((status != 0)); then
      echo "cutover stopped at step: ${CURRENT_STEP:-unknown} (live release: $(readlink "$SRV/current" 2> /dev/null || echo none)); fix forward" >&2
    fi
  }
  trap on_exit EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  # --- 1. Preflight checks (BEFORE staging, dumping, migrating, or touching incumbent). ---
  step "$CURRENT_STEP"
  [[ ! -L "$candidate" && -d "$candidate" && ! -L "$candidate/$RELEASE_DIR" && -d "$candidate/$RELEASE_DIR" ]] \
    || die 'candidate directory or release path is missing or a symbolic link'
  [[ ! -L "$candidate/COMMIT" && -f "$candidate/COMMIT" && ! -L "$candidate/release.sha256" && -f "$candidate/release.sha256" ]] \
    || die 'candidate directory is incomplete; run deploy/update.sh prepare first'
  local commit
  commit="$(cat "$candidate/COMMIT")"
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || die 'COMMIT is not a 40-character commit id'
  [[ "$(cat "$candidate/$RELEASE_DIR/REVISION")" == "$commit" ]] || die 'release REVISION does not match COMMIT'
  [[ -x "$candidate/$RELEASE_DIR/ownrmm-server" && -x "$candidate/$RELEASE_DIR/ownrmm-cli" ]] \
    || die 'candidate release is missing ownrmm-server or ownrmm-cli'
  [[ -s "$candidate/$RELEASE_DIR/THIRD-PARTY-NOTICES.txt" ]] \
    || die 'candidate release is missing THIRD-PARTY-NOTICES.txt'
  [[ -x "$candidate/$RELEASE_DIR/deploy/run-server.sh" ]] \
    || die 'candidate release is missing deploy/run-server.sh'

  for req_file in "$ETC/web.env" "$ETC/migration.env" "$ETC/server.env" "$SEALING_ENV"; do
    [[ -f "$req_file" ]] || die "required environment file is missing: $req_file"
  done

  # Verify sufficient free disk space BEFORE staging, dumping, or migrating (R-15).
  local rel_bytes required_bytes
  rel_bytes="$(dir_size_bytes "$candidate/$RELEASE_DIR")"
  required_bytes=$((rel_bytes * 2 + 67108864))
  if ((MIN_FREE_BYTES > required_bytes)); then
    required_bytes="$MIN_FREE_BYTES"
  fi
  check_disk_space "release staging" "$SRV" "$required_bytes"
  check_disk_space "pre-migration backup" "$BACKUP_DIR" "$required_bytes"

  # --- 2. Stage the immutable release. ----------------------------------------------------
  CURRENT_STEP="2 stage"
  step "$CURRENT_STEP"
  local release="$SRV/releases/$commit"
  mkdir -p "$SRV/releases"
  if [[ -d "$release" ]]; then
    [[ ! -L "$release" ]] || die "$release must not be a symbolic link"
    [[ -z "$(find "$release" -type l -print)" ]] || die "$release contains a symbolic link"
    sha256_check "$release" "$candidate/release.sha256" || die "$release exists with different content"
    [[ "$(cd "$release" && find . -type f | wc -l | tr -d ' ')" == "$(wc -l < "$candidate/release.sha256" | tr -d ' ')" ]] \
      || die "$release exists with extra files"
  else
    [[ ! -L "$release" ]] || die "$release must not be a symbolic link"
    rm -rf "$release.staging"
    cp -a "$candidate/$RELEASE_DIR" "$release.staging"
    # Reject symlinks BEFORE root chown/chmod/sha256_check (`TM-47`, `TM-56`, `SR-041`).
    if [[ -L "$release.staging" || -n "$(find "$release.staging" -type l -print)" ]]; then
      rm -rf "$release.staging"
      die 'staged release must hold no symbolic link'
    fi
    if [[ "$REHEARSAL" != "1" ]]; then
      chown -R root:root "$release.staging"
      chmod -R u=rwX,go=rX "$release.staging"
      chmod 0755 "$release.staging/ownrmm-server" "$release.staging/ownrmm-cli" \
        "$release.staging/deploy/run-server.sh" "$release.staging/deploy/update.sh" \
        "$release.staging/deploy/check-ownrmm-health.sh"
    fi
    sha256_check "$release.staging" "$candidate/release.sha256" || die 'staged release checksum mismatch'
    if ! mv -T "$release.staging" "$release" 2> /dev/null; then
      mv "$release.staging" "$release"
    fi
  fi
  echo "staged: $release"

  # --- 3. Pre-migration database dump + audit anchor (TM-33, R-15). -----------------------
  CURRENT_STEP="3 dump"
  step "$CURRENT_STEP"
  mkdir -p "$BACKUP_DIR"
  chmod 0700 "$BACKUP_DIR"
  local stamp dump_file anchor_file has_migrations
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  dump_file="$BACKUP_DIR/pre-migrate-${stamp}-${commit}.dump"
  anchor_file="$BACKUP_DIR/pre-migrate-${stamp}-${commit}.anchor.json"

  has_migrations="$(
    set +x
    # shellcheck source=/dev/null
    source "$ETC/migration.env"
    export PGHOST PGPORT PGDATABASE PGUSER PGPASSWORD
    psql -v ON_ERROR_STOP=1 -XAt \
      -c "SELECT set_config('role', current_database() || '_owner', false);" \
      -c "SELECT to_regclass('app._sqlx_migrations') IS NOT NULL;" \
      | tail -n 1
  )"
  if [[ "$has_migrations" == "t" ]]; then
    run_with_migration_env "$release/ownrmm-cli" backup snapshot "$dump_file" "$anchor_file"
    echo "snapshot saved: $dump_file"
  else
    echo "clean install: database has no prior schema; skipping pre-migration snapshot"
  fi

  # --- 4. Apply pending migrations as the migration role (MT-19, TM-56). ------------------
  CURRENT_STEP="4 migrate"
  step "$CURRENT_STEP"
  OWNRMM_MIGRATE_LOCK_TIMEOUT_MS="${OWNRMM_MIGRATE_LOCK_TIMEOUT_MS:-5000}" \
    run_with_migration_env "$release/ownrmm-server" migrate

  # --- 5. Run isolated candidate on two free loopback ports in 4400-4499 (P1.9a, TM-56). --
  CURRENT_STEP="5 candidate"
  step "$CURRENT_STEP"
  local cand_agent_port cand_op_port
  read -r cand_agent_port cand_op_port <<< "$(pick_candidate_ports)"
  ((cand_agent_port >= 4400 && cand_agent_port <= 4499 && cand_op_port >= 4400 && cand_op_port <= 4499)) \
    || die "candidate ports outside 4400-4499: $cand_agent_port $cand_op_port"

  local agent_mark op_mark
  agent_mark="$(read_env_value "$ETC/server.env" OWNRMM_AGENT_PROXY_SECRET)" \
    || die "OWNRMM_AGENT_PROXY_SECRET missing in $ETC/server.env"
  op_mark="$(read_env_value "$ETC/server.env" OWNRMM_OPERATOR_PROXY_SECRET)" \
    || die "OWNRMM_OPERATOR_PROXY_SECRET missing in $ETC/server.env"

  local cand_log="$TMP_PROBE/candidate.log"
  (
    set +x
    set -a
    # shellcheck source=/dev/null
    source "$ETC/web.env"
    # shellcheck source=/dev/null
    source "$ETC/server.env"
    # shellcheck source=/dev/null
    source "$SEALING_ENV"
    set +a
    export OWNRMM_AGENT_LISTEN="127.0.0.1:$cand_agent_port"
    export OWNRMM_OPERATOR_LISTEN="127.0.0.1:$cand_op_port"
    export OWNRMM_STATE_DIR="$STATE_DIR"
    if [[ "$REHEARSAL" != "1" && "$EUID" == 0 ]]; then
      if command -v setpriv > /dev/null 2>&1; then
        exec setpriv --reuid="$SERVICE_USER" --regid="$SERVICE_USER" --init-groups -- "$release/deploy/run-server.sh" serve --candidate
      else
        exec runuser -u "$SERVICE_USER" -m -- "$release/deploy/run-server.sh" serve --candidate
      fi
    else
      exec "$release/deploy/run-server.sh" serve --candidate
    fi
  ) > /dev/null 2> "$cand_log" &
  CAND_PID=$!

  local cand_ready=0 cand_status
  for _ in $(seq 1 50); do
    if ! kill -0 "$CAND_PID" 2> /dev/null; then
      wait "$CAND_PID" || true
      CAND_PID=""
      cat "$cand_log" >&2
      die "candidate process exited before becoming healthy"
    fi
    cand_status="$(probe_http GET "http://127.0.0.1:${cand_op_port}/healthz" "$op_mark" "$TMP_PROBE/cand-healthz.json" 2> /dev/null || echo 000)"
    if [[ "$cand_status" == "200" ]]; then
      cand_ready=1
      break
    fi
    sleep 0.2
  done
  ((cand_ready == 1)) || {
    cat "$cand_log" >&2
    die "candidate /healthz did not return 200 on 127.0.0.1:${cand_op_port}"
  }

  check_healthz_json "$TMP_PROBE/cand-healthz.json" "$commit" || die "candidate /healthz revision/status mismatch"

  # Verify candidate agent listener answers 404 on /healthz and /v1/agent/enroll, and operator refuses /api/*.
  local agent_health_status agent_enroll_status op_session_status
  agent_health_status="$(probe_http GET "http://127.0.0.1:${cand_agent_port}/healthz" "$agent_mark" "$TMP_PROBE/a1.json")"
  [[ "$agent_health_status" == "404" ]] || die "expected 404 on candidate agent /healthz, got $agent_health_status"

  agent_enroll_status="$(probe_http POST "http://127.0.0.1:${cand_agent_port}/v1/agent/enroll" "$agent_mark" "$TMP_PROBE/a2.json")"
  [[ "$agent_enroll_status" == "404" ]] || die "expected 404 on candidate agent /v1/agent/enroll, got $agent_enroll_status"

  op_session_status="$(probe_http GET "http://127.0.0.1:${cand_op_port}/api/v1/session" "$op_mark" "$TMP_PROBE/o1.json")"
  [[ "$op_session_status" == "404" ]] || die "expected 404 on candidate operator /api/v1/session, got $op_session_status"

  # Stop candidate cleanly before cutover.
  kill -TERM "$CAND_PID"
  wait "$CAND_PID" || die "candidate did not exit cleanly on SIGTERM"
  CAND_PID=""
  echo "candidate ok on 127.0.0.1:${cand_agent_port} / 127.0.0.1:${cand_op_port} (revision $commit)"

  # --- 6. Fence incumbent, switch current symlink, and activate new release (TM-56). ------
  CURRENT_STEP="6 switch"
  step "$CURRENT_STEP"
  install_host_files "$release"
  # Stop incumbent FIRST so it drains, flushes presence, syncs watermark, closes its DB pool,
  # and releases the PostgreSQL active-server session advisory lock before the new release starts.
  service_stop
  atomic_symlink_switch "$release" "$SRV/current"
  echo "current -> $(readlink "$SRV/current")"
  service_start

  # --- 7. Verify live active release. -----------------------------------------------------
  CURRENT_STEP="7 live check"
  step "$CURRENT_STEP"
  local live_ready=0 live_status
  for _ in $(seq 1 60); do
    live_status="$(probe_http GET "http://${LIVE_OPERATOR_LISTEN}/healthz" "$op_mark" "$TMP_PROBE/live-healthz.json" 2> /dev/null || echo 000)"
    if [[ "$live_status" == "200" ]]; then
      if check_healthz_json "$TMP_PROBE/live-healthz.json" "$commit" 2> /dev/null; then
        live_ready=1
        break
      fi
    fi
    sleep 0.25
  done
  ((live_ready == 1)) || die "live /healthz on ${LIVE_OPERATOR_LISTEN} did not report ok for $commit"

  local live_agent_status
  live_agent_status="$(probe_http GET "http://${LIVE_AGENT_LISTEN}/healthz" "$agent_mark" "$TMP_PROBE/live-agent.json")"
  [[ "$live_agent_status" == "404" ]] || die "expected 404 on live agent /healthz, got $live_agent_status"

  if [[ "$REHEARSAL" != "1" ]] && command -v logger > /dev/null 2>&1; then
    logger -t web-deploy "$SITE_NAME $commit live"
  fi
  trap - EXIT
  rm -rf "$TMP_PROBE"
  TMP_PROBE=""
  printf '\nDeployed %s %s: %s\n' "$SITE_NAME" "$commit" "$release"
}

usage() {
  cat >&2 << 'EOF'
usage: deploy/update.sh <prepare|cutover> ...

  prepare [--commit <sha>] [--allow-dirty]
      Export, build, and checksum a candidate release outside the deploy lock.

  cutover <candidate_dir>
      Stage, dump, migrate, run an isolated candidate on 4400-4499, fence the
      incumbent, switch the current symlink, activate, and verify live /healthz.
      Must run as root inside /usr/local/sbin/with-deploy-lock (except rehearsal).
EOF
  exit 2
}

[[ $# -ge 1 ]] || usage
subcmd="$1"
shift
case "$subcmd" in
  prepare) cmd_prepare "$@" ;;
  cutover) cmd_cutover "$@" ;;
  *) usage ;;
esac
