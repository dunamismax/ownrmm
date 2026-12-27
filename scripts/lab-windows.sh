#!/usr/bin/env bash
set -euo pipefail

# Reusable helper for Windows lab VM verification (`P1.6`, `P2.2`, `P3.1`, etc.).
# Zero lab hostnames, SSH aliases, IPs, VM names, checkpoint names or usernames
# are stored in this repository: supply them via CLI arguments or environment
# variables (`OWNRMM_LAB_HYPERV_HOST`, `OWNRMM_LAB_VM_NAME`,
# `OWNRMM_LAB_CHECKPOINT`, `OWNRMM_LAB_VM_SSH`).
#
# Subcommands:
#   test <dev-vm-ssh-alias>
#   fetch [--run <id>] [--out <dir>] [--artifact <name>]
#   push <vm-ssh-alias> <local-exe> <remote-path>
#   reset [--no-wait] <hyperv-alias> <vm-name> <checkpoint> <vm-ssh-alias>
#   wait-quiet <vm-ssh-alias>
#   check-clean <vm-ssh-alias>

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_ARTIFACT="ownrmm-agent-x86_64-pc-windows-msvc-windows-latest"
DEFAULT_OUT_DIR="$ROOT/artifacts/lab-builds"
SSH_WAIT_TIMEOUT_S="${OWNRMM_LAB_SSH_TIMEOUT_S:-180}"
QUIET_TIMEOUT_S="${OWNRMM_LAB_QUIET_TIMEOUT_S:-3600}"
QUIET_HOLD_S="${OWNRMM_LAB_QUIET_HOLD_S:-120}"

die() {
  echo "ERROR: $*" >&2
  exit 1
}

usage() {
  cat << 'EOF'
Usage: scripts/lab-windows.sh <subcommand> [options]

Subcommands:
  test <dev-vm-ssh-alias>
      Run the current tracked agent sources with native Windows cargo test.

  fetch [--run <id>] [--out <dir>] [--artifact <name>]
      Download the CI-built static-CRT Windows agent artifact via `gh run download`
      into artifacts/lab-builds/ (or --out <dir>) and print each file's SHA-256 and
      size. --artifact ownrmm-agent-msi-x86_64-pc-windows-msvc has the installer
      package and its scripts, in a folder of its own.
      Without --run, picks the newest passing `ci.yml` run on `main` that uploaded
      the artifact.

  push <vm-ssh-alias> <local-exe> <remote-path>
      Copy <local-exe> to <vm-ssh-alias>:<remote-path> using legacy `scp -O`
      (compatible with Windows 10 Win32-OpenSSH as well as Windows 11 and Server 2019).

  reset [--no-wait] <hyperv-alias> <vm-name> <checkpoint> <vm-ssh-alias>
      Restore the named Hyper-V checkpoint on <hyperv-alias> (`Restore-VMSnapshot`),
      ensure the VM is running (`Start-VM`), wait for non-interactive SSH
      (`ssh -o BatchMode=yes`), confirm no OwnRMM service or directories remain,
      and wait until the VM is quiet (see wait-quiet). --no-wait skips that last
      wait, for a test that wants a busy PC.
      Missing positional args fall back to OWNRMM_LAB_HYPERV_HOST,
      OWNRMM_LAB_VM_NAME, OWNRMM_LAB_CHECKPOINT, and OWNRMM_LAB_VM_SSH.

  wait-quiet <vm-ssh-alias>
      Wait until Windows has finished its own work: no installation, servicing,
      updater, Defender scan or update, or maintenance task, the clock right and
      the processor idle, for OWNRMM_LAB_QUIET_HOLD_S seconds (120) without a
      break. Prints what is busy when that changes. Exits non-zero after
      OWNRMM_LAB_QUIET_TIMEOUT_S seconds (3600) and names what still is.

  check-clean <vm-ssh-alias>
      Print Windows Defender Real-Time Protection status and verify that no
      OwnRMMAgent service, C:\Program Files\OwnRMM, or C:\ProgramData\OwnRMM
      remains on the VM (exits non-zero if any OwnRMM leftover is present).

  -h, --help
      Show this help text.
EOF
}

require_cmd() {
  command -v "$1" > /dev/null 2>&1 || die "required command not found: $1"
}

validate_safe_arg() {
  local label="$1" value="$2"
  [[ -n "$value" ]] || die "$label must not be empty"
  case "$label" in
    *-alias) [[ "$value" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]] || die "invalid SSH alias" ;;
    remote-path)
      # Legacy scp passes the path through a remote command interpreter.
      [[ "$value" =~ ^([Cc]:/)?[a-zA-Z0-9_.][a-zA-Z0-9_./-]*$ && "/$value/" != */../* ]] ||
        die "use a simple path with forward slashes and no spaces"
      ;;
    *) [[ "$value" =~ ^[a-zA-Z0-9][a-zA-Z0-9._\ -]*$ ]] || die "expected a literal $label" ;;
  esac
}

ps_single_quote() {
  local s="$1"
  printf "'%s'" "${s//\'/\'\'}"
}

sha256_file() {
  local file="$1"
  if command -v shasum > /dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  elif command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  else
    die "neither shasum nor sha256sum is available"
  fi
}

file_size_bytes() {
  local file="$1"
  wc -c < "$file" | tr -d '[:space:]'
}

# Only the designated build VM has the opt-in marker. Keep Cargo's target
# directory warm, but never overlay an older checkout (deleted modules matter).
cmd_test() (
  [[ $# -eq 1 ]] || die "test requires the dedicated build VM's SSH alias"
  local host="$1" tmp digest remote script encoded file
  validate_safe_arg vm-ssh-alias "$host"
  cd "$ROOT"
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  # Include working-tree edits, but never .git, local config, output or
  # untracked files. Refuse to silently test without a newly added module.
  local inputs=(Cargo.toml Cargo.lock rust-toolchain.toml .cargo/config.toml
    'crates/*/Cargo.toml' 'crates/*.rs')
  git ls-files --others --exclude-standard -- "${inputs[@]}" > "$tmp/untracked"
  [[ ! -s "$tmp/untracked" ]] || die "stage new Rust sources and manifests before testing"
  git ls-files -z -- "${inputs[@]}" > "$tmp/files"
  while IFS= read -r -d '' file; do
    [[ -f "$file" && ! -L "$file" ]] || die "expected a regular tracked file (stage deletions first)"
  done < "$tmp/files"
  COPYFILE_DISABLE=1 tar -czf "$tmp/src.tgz" --null -T "$tmp/files"
  digest="$(sha256_file "$tmp/src.tgz")"
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "invalid source digest"
  remote="OwnRMMDev/$digest.tgz"
  ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -- "$host" \
    'powershell.exe -NoProfile -NonInteractive -OutputFormat Text -Command "if (!(Test-Path -LiteralPath OwnRMMDev/native-test-box -PathType Leaf)) { exit 1 }"' \
    || die "unavailable or not the dedicated build VM"
  scp -O -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=15 -- "$tmp/src.tgz" "$host:$remote"
  script="$(cat << 'PS1'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$base = Join-Path $HOME 'OwnRMMDev'
$archive = Join-Path $base 'DIGEST.tgz'
if ((Get-FileHash $archive).Hash -ne 'DIGEST') { throw 'Source digest mismatch' }
# Exclusive directory doubles as the reservation for the shared build cache.
$src = New-Item -ItemType Directory (Join-Path $base 'testing')
try {
  tar.exe -xmzf $archive -C $src.FullName
  if ($LASTEXITCODE) { throw 'Source extraction failed' }
  Set-Location $src.FullName
  $env:CARGO_TARGET_DIR = Join-Path $base 'target'
  foreach ($tool in 'nasm','cmake','rustc','cargo') {
    & $tool --version
    if ($LASTEXITCODE) { throw "Missing tool: $tool" }
  }
  # Cargo uses mtimes. Give changed files the VM's extraction time even
  # after a revert or clock skew. Reuse timestamps only for identical bytes
  # from the last successful run. A failed build invalidates this record.
  $record = Join-Path $base 'tested.json'
  $old = @{}
  if (Test-Path $record) {
    $old = Get-Content $record -Raw | ConvertFrom-Json
    Remove-Item $record
  }
  $new = @{}
  foreach ($f in Get-ChildItem -File -Recurse -Force) {
    $key = $f.FullName.Substring($src.FullName.Length + 1)
    $hash = (Get-FileHash -LiteralPath $f.FullName).Hash
    if ($old.$key.hash -eq $hash) {
      $f.LastWriteTimeUtc = [datetime]::FromFileTimeUtc($old.$key.time)
    }
    $new[$key] = @{hash=$hash; time=$f.LastWriteTimeUtc.ToFileTimeUtc()}
  }
  cargo test --locked -p ownrmm-agent
  $result = $LASTEXITCODE
  if (!$result) { $new | ConvertTo-Json | Set-Content $record -Encoding UTF8 }
} finally {
  Set-Location $base
  Remove-Item -LiteralPath $archive
  Remove-Item -LiteralPath $src.FullName -Recurse -Force
}
exit $result
PS1
)"
  encoded="$(printf '%s' "${script//DIGEST/$digest}" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')"
  ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=15 -- "$host" \
    "powershell.exe -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand $encoded"
)

FETCH_STAGING=""
FETCH_CHILD_PID=""

fetch_stop_child() {
  local pid="${FETCH_CHILD_PID:-}" tries=0
  [[ -n "$pid" ]] || return 0
  if kill -0 "$pid" 2> /dev/null; then
    kill -TERM "$pid" 2> /dev/null || true
    while (( tries < 5 )) && kill -0 "$pid" 2> /dev/null; do
      LC_NUMERIC=C sleep 0.1
      tries=$((tries + 1))
    done
    if kill -0 "$pid" 2> /dev/null; then
      kill -KILL "$pid" 2> /dev/null || true
    fi
  fi
  wait "$pid" 2> /dev/null || true
  FETCH_CHILD_PID=""
}

fetch_cleanup() {
  fetch_stop_child
  if [[ -n "${FETCH_STAGING:-}" ]]; then
    rm -rf -- "$FETCH_STAGING"
    FETCH_STAGING=""
  fi
}

fetch_on_signal() {
  local code="$1"
  trap - EXIT INT TERM HUP
  fetch_cleanup
  exit "$code"
}

cmd_fetch() {
  require_cmd gh

  local run_id=""
  local out_dir="$DEFAULT_OUT_DIR"
  local artifact="$DEFAULT_ARTIFACT"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --run)
        [[ $# -ge 2 ]] || die "--run requires a workflow run id"
        run_id="$2"
        shift 2
        ;;
      --out)
        [[ $# -ge 2 ]] || die "--out requires a directory path"
        out_dir="$2"
        shift 2
        ;;
      --artifact)
        [[ $# -ge 2 ]] || die "--artifact requires an artifact name"
        artifact="$2"
        shift 2
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        die "unknown argument to fetch: $1"
        ;;
    esac
  done

  [[ "$artifact" =~ ^[a-zA-Z0-9._-]+$ ]] || die "invalid artifact name"
  if [[ -z "$run_id" ]]; then
    local candidate_ids candidate found=""
    candidate_ids="$(gh run list --workflow ci.yml --branch main --status success --limit 20 --json databaseId --jq '.[].databaseId')"
    [[ -n "$candidate_ids" ]] || die "no passing ci.yml runs found on main"
    while IFS= read -r candidate; do
      [[ -n "$candidate" ]] || continue
      if gh api "repos/{owner}/{repo}/actions/runs/${candidate}/artifacts" \
        --jq ".artifacts[] | select(.name == \"${artifact}\" and .expired == false) | .id" | grep -q .; then
        found="$candidate"
        break
      fi
    done <<< "$candidate_ids"
    [[ -n "$found" ]] || die "no recent passing ci.yml run on main has an unexpired '${artifact}' artifact (pass --run <id>)"
    run_id="$found"
  fi

  [[ "$run_id" =~ ^[0-9]+$ ]] || die "invalid run id"
  local dest="$out_dir/run-${run_id}"
  # Another artifact than the agent's program has several files, and gets a folder of its own.
  [[ "$artifact" == "$DEFAULT_ARTIFACT" ]] || dest="$dest/$artifact"
  mkdir -p -- "$dest"

  FETCH_CHILD_PID=""
  FETCH_STAGING="$(mktemp -d "${dest%/}/.fetch.XXXXXX")"
  trap 'fetch_cleanup' EXIT
  trap 'fetch_on_signal 130' INT
  trap 'fetch_on_signal 143' TERM
  trap 'fetch_on_signal 129' HUP

  echo "Downloading '${artifact}' from CI run ${run_id} into ${dest}..."
  gh run download "$run_id" --name "$artifact" --dir "$FETCH_STAGING" &
  FETCH_CHILD_PID=$!
  local gh_rc=0
  wait "$FETCH_CHILD_PID" || gh_rc=$?
  FETCH_CHILD_PID=""
  if (( gh_rc != 0 )); then
    fetch_cleanup
    trap - EXIT INT TERM HUP
    return "$gh_rc"
  fi

  if [[ "$artifact" == "$DEFAULT_ARTIFACT" ]]; then
    [[ -f "$FETCH_STAGING/ownrmm-agent.exe" ]] || die "expected executable not found after download: $dest/ownrmm-agent.exe"
  fi

  local staged base target file
  local -a staged_files=()
  for staged in "$FETCH_STAGING"/*; do
    [[ -f "$staged" ]] || continue
    staged_files+=("$staged")
  done
  if (( ${#staged_files[@]} == 0 )); then
    die "the artifact holds no file: $artifact"
  fi

  local -a fetched_files=()
  for staged in "${staged_files[@]}"; do
    base="${staged##*/}"
    target="$dest/$base"
    mv -f -- "$staged" "$target"
    fetched_files+=("$target")
  done

  fetch_cleanup
  trap - EXIT INT TERM HUP

  printf 'run_id=%s\nartifact=%s\n' "$run_id" "$artifact"
  for file in "${fetched_files[@]}"; do
    printf 'path=%s\nsize_bytes=%s\nsha256=%s\n' "$file" "$(file_size_bytes "$file")" "$(sha256_file "$file")"
  done
}

cmd_push() {
  require_cmd scp
  [[ $# -eq 3 ]] || die "push requires 3 arguments: <vm-ssh-alias> <local-exe> <remote-path>"

  local ssh_alias="$1"
  local local_exe="$2"
  local remote_path="$3"

  validate_safe_arg "vm-ssh-alias" "$ssh_alias"
  validate_safe_arg "remote-path" "$remote_path"
  [[ -f "$local_exe" ]] || die "local executable does not exist: $local_exe"

  local digest size
  digest="$(sha256_file "$local_exe")"
  size="$(file_size_bytes "$local_exe")"
  echo "Pushing ${local_exe} (${size} B, sha256=${digest}) to ${ssh_alias}:${remote_path} via scp -O..."
  scp -O -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=15 -- "$local_exe" "${ssh_alias}:${remote_path}"
  echo "Push complete."
}

cmd_check_clean() {
  require_cmd ssh
  [[ $# -eq 1 ]] || die "check-clean requires 1 argument: <vm-ssh-alias>"

  local ssh_alias="$1"
  validate_safe_arg "vm-ssh-alias" "$ssh_alias"

  # Use -EncodedCommand so the remote shell's parser (cmd.exe or PowerShell) never
  # mangles quotes or variables.
  local ps_script encoded
  ps_script="$(cat << 'PS1'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$svc = (Get-Service -Name 'OwnRMMAgent' -ErrorAction SilentlyContinue) -ne $null
$prog = Test-Path -LiteralPath 'C:\Program Files\OwnRMM'
$state = Test-Path -LiteralPath 'C:\ProgramData\OwnRMM'
$rtp = 'unknown'
try {
  $mp = Get-MpComputerStatus -ErrorAction Stop
  $rtp = [string]$mp.RealTimeProtectionEnabled
} catch {
  $rtp = 'unavailable'
}
$os = [System.Environment]::OSVersion.Version.ToString()
Write-Output ("os={0} defender_rtp={1} svc={2} prog={3} state={4}" -f $os, $rtp, $svc, $prog, $state)
if ($svc -or $prog -or $state) {
  exit 2
}
PS1
)"
  encoded="$(printf '%s' "$ps_script" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')"

  ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=15 -- "$ssh_alias" \
    "powershell.exe -NoProfile -NonInteractive -EncodedCommand ${encoded}"
}

QUIET_PROBE_PID=""
QUIET_PROBE_OUT=""
QUIET_NOW_MS=0

# Current timestamp in milliseconds without requiring Bash 5 or external timeout tools.
quiet_now_ms() {
  local raw="${EPOCHREALTIME:-}" sec frac
  if [[ "$raw" =~ ^([0-9]+)[.,]([0-9]{3}) ]]; then
    sec="${BASH_REMATCH[1]}"
    frac="${BASH_REMATCH[2]}"
    QUIET_NOW_MS=$((sec * 1000 + 10#$frac))
    return 0
  fi
  if command -v perl > /dev/null 2>&1; then
    QUIET_NOW_MS="$(perl -MTime::HiRes=time -e 'printf "%.0f\n", time * 1000' 2> /dev/null || true)"
    if [[ "$QUIET_NOW_MS" =~ ^[0-9]+$ ]]; then
      return 0
    fi
  fi
  QUIET_NOW_MS=$((SECONDS * 1000))
}

# Stop an active probe child with bounded TERM grace, then KILL, and reap it.
quiet_stop_probe() {
  local pid="${QUIET_PROBE_PID:-}" tries=0
  [[ -n "$pid" ]] || return 0
  if kill -0 "$pid" 2> /dev/null; then
    kill -TERM "$pid" 2> /dev/null || true
    while (( tries < 5 )) && kill -0 "$pid" 2> /dev/null; do
      LC_NUMERIC=C sleep 0.1
      tries=$((tries + 1))
    done
    if kill -0 "$pid" 2> /dev/null; then
      kill -KILL "$pid" 2> /dev/null || true
    fi
  fi
  wait "$pid" 2> /dev/null || true
  QUIET_PROBE_PID=""
}

quiet_cleanup() {
  quiet_stop_probe
  if [[ -n "${QUIET_PROBE_OUT:-}" ]]; then
    rm -f "$QUIET_PROBE_OUT"
    QUIET_PROBE_OUT=""
  fi
}

quiet_on_signal() {
  local code="$1"
  trap - EXIT INT TERM HUP
  quiet_cleanup
  exit "$code"
}

# Sleep up to $1 ms without running past $2 (deadline_ms).
# Short slices keep signal cleanup responsive and avoid background timers.
quiet_sleep_bounded() {
  local want_ms="$1" limit_ms="$2" target_ms slice_ms slice_arg
  quiet_now_ms
  target_ms=$((QUIET_NOW_MS + want_ms))
  if (( target_ms > limit_ms )); then
    target_ms=$limit_ms
  fi
  while (( QUIET_NOW_MS < target_ms )); do
    slice_ms=$((target_ms - QUIET_NOW_MS))
    if (( slice_ms > 100 )); then
      slice_ms=100
    fi
    printf -v slice_arg '%d.%03d' "$((slice_ms / 1000))" "$((slice_ms % 1000))"
    LC_NUMERIC=C sleep "$slice_arg"
    quiet_now_ms
  done
}

# Encoded command for one look at the VM, about ten seconds long. Prints "quiet ..." or "busy: ...".
quiet_probe_encoded() {
  local script
  script="$(cat << 'PS1'
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$busy = @()
# After a restore the guest shows the checkpoint's time until it is corrected.
$off = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - CLIENT_TIME
if ([Math]::Abs($off) -gt 120) { $busy += "clock ${off}s off" }
function Look { Get-CimInstance Win32_PerfRawData_PerfOS_Processor -Filter "Name='_Total'" }
$a = Look
Start-Sleep 10
$b = Look
# This raw counter is idle time. The other clock does not jump with the date.
$idle = ($b.PercentProcessorTime - $a.PercentProcessorTime) / 1e7
$time = ($b.Timestamp_PerfTime - $a.Timestamp_PerfTime) / $b.Frequency_PerfTime
$cpu = [int][Math]::Max(0, 100 * (1 - $idle / $time))
$m = $null
try { if ([Threading.Mutex]::TryOpenExisting('Global\_MSIExecute', [ref]$m)) { $busy += 'Windows Installer' } }
catch [UnauthorizedAccessException] { $busy += 'Windows Installer' }
$names = '^(TiWorker|TrustedInstaller|DismHost|wuauclt|SetupHost|setup|MicrosoftEdgeUpdate|updater|OneDriveSetup|' +
  'MpCmdRun|MpSigStub|mpam-.*|AM_.*|UpdatePlatform.*|MRT|CompatTelRunner|ngen|ngentask|mscorsvw|defrag)\.exe$'
foreach ($p in Get-CimInstance Win32_Process) {
  # Edge's updater leaves one idle process behind (/c) for hours.
  if ($p.Name -match $names -and $p.CommandLine -notmatch 'MicrosoftEdgeUpdate\.exe"? /c$') { $busy += $p.Name }
}
$s = New-Object -ComObject Schedule.Service
$s.Connect()
foreach ($t in $s.GetRunningTasks(1)) {
  $dir = $t.Path.Substring(0, [Math]::Max(1, $t.Path.LastIndexOf('\')))
  try { $xml = $s.GetFolder($dir).GetTask($t.Name).Definition.XmlText } catch { continue }
  if ($xml.Contains('<MaintenanceSettings>')) { $busy += "task $($t.Name)" }
}
if ($cpu -gt 15) { $busy += "processor $cpu%" }
if ($busy) { 'busy: ' + (($busy | Sort-Object -Unique) -join ', ') } else { "quiet processor $cpu%" }
PS1
)"
  printf '%s' "${script//CLIENT_TIME/$(date +%s)}" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n'
}

cmd_wait_quiet() {
  require_cmd ssh
  [[ $# -eq 1 ]] || die "wait-quiet requires 1 argument: <vm-ssh-alias>"
  local ssh_alias="$1"
  validate_safe_arg "vm-ssh-alias" "$ssh_alias"
  [[ "$QUIET_TIMEOUT_S" =~ ^[1-9][0-9]{0,4}$ ]] || die "invalid quiet timeout"
  [[ "$QUIET_HOLD_S" =~ ^(0|[1-9][0-9]{0,3})$ ]] || die "invalid quiet hold time"

  echo "Waiting up to ${QUIET_TIMEOUT_S}s until ${ssh_alias} has been quiet for ${QUIET_HOLD_S}s..."
  local tmp_base="${TMPDIR:-/tmp}"
  QUIET_PROBE_PID=""
  QUIET_PROBE_OUT="$(mktemp "${tmp_base%/}/ownrmm-lab-quiet.XXXXXX")"
  trap 'quiet_cleanup' EXIT
  trap 'quiet_on_signal 130' INT
  trap 'quiet_on_signal 143' TERM
  trap 'quiet_on_signal 129' HUP

  quiet_now_ms
  local start_ms=$QUIET_NOW_MS
  local deadline_ms=$((start_ms + QUIET_TIMEOUT_S * 1000))
  local hold_ms=$((QUIET_HOLD_S * 1000))
  local quiet_since_ms="" look="" last="" last_busy=""
  local began_ms remaining_ms connect_timeout encoded probe_timed_out probe_rc raw elapsed_s quiet_after_s quiet_for_s

  while true; do
    quiet_now_ms
    remaining_ms=$((deadline_ms - QUIET_NOW_MS))
    if (( remaining_ms <= 0 )); then
      break
    fi
    began_ms=$QUIET_NOW_MS
    encoded="$(quiet_probe_encoded)"
    quiet_now_ms
    remaining_ms=$((deadline_ms - QUIET_NOW_MS))
    if (( remaining_ms <= 0 )); then
      break
    fi
    connect_timeout=$(((remaining_ms + 999) / 1000))
    if (( connect_timeout < 1 )); then
      connect_timeout=1
    elif (( connect_timeout > 10 )); then
      connect_timeout=10
    fi

    : > "$QUIET_PROBE_OUT"
    ssh -n -o BatchMode=yes -o StrictHostKeyChecking=yes -o "ConnectTimeout=${connect_timeout}" \
      -o ServerAliveInterval=10 -o ServerAliveCountMax=3 -- "$ssh_alias" \
      "powershell.exe -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand ${encoded}" \
      > "$QUIET_PROBE_OUT" 2> /dev/null &
    QUIET_PROBE_PID=$!

    probe_timed_out=0
    while kill -0 "$QUIET_PROBE_PID" 2> /dev/null; do
      quiet_now_ms
      if (( QUIET_NOW_MS >= deadline_ms )); then
        probe_timed_out=1
        break
      fi
      LC_NUMERIC=C sleep 0.05
    done

    if (( probe_timed_out )); then
      quiet_stop_probe
      quiet_now_ms
      quiet_since_ms=""
      look="busy: probe timed out"
    else
      probe_rc=0
      wait "$QUIET_PROBE_PID" || probe_rc=$?
      QUIET_PROBE_PID=""
      quiet_now_ms
      if (( probe_rc != 0 )); then
        quiet_since_ms=""
        look="busy: no answer over SSH"
      else
        raw="$(tr -d '\r' < "$QUIET_PROBE_OUT")"
        # Only the exact word counts as quiet, and never after the overall deadline.
        case "$raw" in
          "quiet "*)
            if (( QUIET_NOW_MS >= deadline_ms )); then
              quiet_since_ms=""
              look="busy: probe timed out"
            else
              [[ -n "$quiet_since_ms" ]] || quiet_since_ms=$began_ms
              if (( QUIET_NOW_MS - quiet_since_ms >= hold_ms )); then
                quiet_after_s=$(((quiet_since_ms - start_ms) / 1000))
                quiet_for_s=$(((QUIET_NOW_MS - quiet_since_ms) / 1000))
                (( quiet_after_s >= 0 )) || quiet_after_s=0
                (( quiet_for_s >= 0 )) || quiet_for_s=0
                echo "Quiet after ${quiet_after_s}s, and for ${quiet_for_s}s since (${raw})."
                quiet_cleanup
                trap - EXIT INT TERM HUP
                return 0
              fi
              look=quiet
            fi
            ;;
          "busy: "*)
            quiet_since_ms=""
            look="$raw"
            last_busy="$raw"
            ;;
          *)
            quiet_since_ms=""
            look="busy: no usable answer from the VM"
            ;;
        esac
      fi
    fi

    # The processor's number changes at every look, so it does not make a new line.
    if [[ "${look//[0-9]/}" != "${last//[0-9]/}" ]]; then
      elapsed_s=$(((QUIET_NOW_MS - start_ms) / 1000))
      (( elapsed_s >= 0 )) || elapsed_s=0
      echo "  ${elapsed_s}s ${look}"
      last="$look"
    fi
    if (( probe_timed_out || QUIET_NOW_MS >= deadline_ms )); then
      break
    fi
    quiet_sleep_bounded 1000 "$deadline_ms"
  done

  local last_seen
  if [[ -n "$last_busy" && "$look" != "$last_busy" ]]; then
    case "$look" in
      "busy: probe timed out") last_seen="${last_busy} (probe timed out)" ;;
      "busy: no answer over SSH") last_seen="${last_busy} (then no answer over SSH)" ;;
      "busy: no usable answer from the VM") last_seen="${last_busy} (then no usable answer from the VM)" ;;
      quiet) last_seen="${last_busy} (then quiet, hold incomplete)" ;;
      "") last_seen="$last_busy" ;;
      *) last_seen="${last_busy} (then ${look})" ;;
    esac
  else
    last_seen="${look:-busy: probe timed out}"
  fi
  quiet_cleanup
  trap - EXIT INT TERM HUP
  die "${ssh_alias} was not quiet for ${QUIET_HOLD_S}s within ${QUIET_TIMEOUT_S}s; last seen: ${last_seen}"
}

cmd_reset() {
  require_cmd ssh

  local wait_quiet=1
  if [[ "${1:-}" == --no-wait ]]; then
    wait_quiet=0
    shift
  fi
  [[ $# -le 4 ]] || die "reset takes at most four arguments"
  [[ "$SSH_WAIT_TIMEOUT_S" =~ ^[1-9][0-9]{0,3}$ ]] || die "invalid SSH wait timeout"
  local hyperv_alias="${1:-${OWNRMM_LAB_HYPERV_HOST:-}}"
  local vm_name="${2:-${OWNRMM_LAB_VM_NAME:-}}"
  local checkpoint="${3:-${OWNRMM_LAB_CHECKPOINT:-}}"
  local vm_ssh_alias="${4:-${OWNRMM_LAB_VM_SSH:-}}"

  validate_safe_arg "hyperv-alias" "$hyperv_alias"
  validate_safe_arg "vm-name" "$vm_name"
  validate_safe_arg "checkpoint" "$checkpoint"
  validate_safe_arg "vm-ssh-alias" "$vm_ssh_alias"

  local q_vm q_cp ps_script encoded
  q_vm="$(ps_single_quote "$vm_name")"
  q_cp="$(ps_single_quote "$checkpoint")"
  ps_script="$(cat << PS1
\$ErrorActionPreference = 'Stop'
\$vm = ${q_vm}
\$cp = ${q_cp}
\$machine = @(Get-VM -Name \$vm | Where-Object { \$_.Name -ceq \$vm })
if (\$machine.Count -ne 1) { throw 'Expected exactly one VM' }
\$snap = @(Get-VMSnapshot -VM \$machine[0] | Where-Object { \$_.Name -ceq \$cp })
if (\$snap.Count -ne 1) { throw 'Expected exactly one checkpoint' }
Restore-VMSnapshot -VMSnapshot \$snap[0] -Confirm:\$false
\$state = (Get-VM -Name \$vm).State
if (\$state -ne 'Running') {
  Start-VM -Name \$vm
}
Write-Output ("restored vm={0} checkpoint={1} state={2}" -f \$vm, \$cp, (Get-VM -Name \$vm).State)
PS1
)"
  encoded="$(printf '%s' "$ps_script" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')"

  echo "Restoring Hyper-V checkpoint '${checkpoint}' on VM '${vm_name}' via ${hyperv_alias}..."
  ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=20 -- "$hyperv_alias" \
    "powershell.exe -NoProfile -NonInteractive -EncodedCommand ${encoded}"

  echo "Waiting up to ${SSH_WAIT_TIMEOUT_S}s for non-interactive SSH on ${vm_ssh_alias}..."
  local deadline=$((SECONDS + SSH_WAIT_TIMEOUT_S))
  while true; do
    if ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 -o ConnectionAttempts=1 -- "$vm_ssh_alias" "cmd /c echo ready" > /dev/null 2>&1; then
      break
    fi
    if (( SECONDS >= deadline )); then
      die "timed out waiting for SSH on ${vm_ssh_alias} after ${SSH_WAIT_TIMEOUT_S}s"
    fi
    sleep 3
  done

  echo "SSH responded on ${vm_ssh_alias}; verifying clean state..."
  cmd_check_clean "$vm_ssh_alias"
  if (( wait_quiet )); then
    cmd_wait_quiet "$vm_ssh_alias"
  else
    echo "Not waiting: Windows may still be busy with its own work (--no-wait)."
  fi
}

main() {
  if [[ $# -eq 0 ]]; then
    usage >&2
    exit 2
  fi
  local sub="$1"
  shift
  case "$sub" in
    test) cmd_test "$@" ;;
    fetch) cmd_fetch "$@" ;;
    push) cmd_push "$@" ;;
    reset) cmd_reset "$@" ;;
    wait-quiet) cmd_wait_quiet "$@" ;;
    check-clean) cmd_check_clean "$@" ;;
    -h | --help) usage ;;
    *)
      echo "ERROR: unknown subcommand '$sub'" >&2
      usage >&2
      exit 2
      ;;
  esac
}

main "$@"
