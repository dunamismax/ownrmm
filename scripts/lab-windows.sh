#!/usr/bin/env bash
set -euo pipefail

# Reusable helper for Windows lab VM verification (`P1.6`, `P2.2`, `P3.1`, etc.).
# Zero lab hostnames, SSH aliases, IPs, VM names, checkpoint names or usernames
# are stored in this repository: supply them via CLI arguments or environment
# variables (`OWNRMM_LAB_HYPERV_HOST`, `OWNRMM_LAB_VM_NAME`,
# `OWNRMM_LAB_CHECKPOINT`, `OWNRMM_LAB_VM_SSH`).
#
# Subcommands:
#   fetch [--run <id>] [--out <dir>] [--artifact <name>]
#   push <vm-ssh-alias> <local-exe> <remote-path>
#   reset <hyperv-alias> <vm-name> <checkpoint> <vm-ssh-alias>
#   check-clean <vm-ssh-alias>

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_ARTIFACT="ownrmm-agent-x86_64-pc-windows-msvc-windows-latest"
DEFAULT_OUT_DIR="$ROOT/artifacts/lab-builds"
SSH_WAIT_TIMEOUT_S="${OWNRMM_LAB_SSH_TIMEOUT_S:-180}"

die() {
  echo "ERROR: $*" >&2
  exit 1
}

usage() {
  cat << 'EOF'
Usage: scripts/lab-windows.sh <subcommand> [options]

Subcommands:
  fetch [--run <id>] [--out <dir>] [--artifact <name>]
      Download the CI-built static-CRT Windows agent artifact via `gh run download`
      into artifacts/lab-builds/ (or --out <dir>) and print its SHA-256 and size.
      Without --run, picks the newest passing `ci.yml` run on `main` that uploaded
      the artifact.

  push <vm-ssh-alias> <local-exe> <remote-path>
      Copy <local-exe> to <vm-ssh-alias>:<remote-path> using legacy `scp -O`
      (compatible with Windows 10 Win32-OpenSSH as well as Windows 11 and Server 2019).

  reset <hyperv-alias> <vm-name> <checkpoint> <vm-ssh-alias>
      Restore the named Hyper-V checkpoint on <hyperv-alias> (`Restore-VMSnapshot`),
      ensure the VM is running (`Start-VM`), wait for non-interactive SSH
      (`ssh -o BatchMode=yes`), and confirm no OwnRMM service or directories remain.
      Missing positional args fall back to OWNRMM_LAB_HYPERV_HOST,
      OWNRMM_LAB_VM_NAME, OWNRMM_LAB_CHECKPOINT, and OWNRMM_LAB_VM_SSH.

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
  # Reject CR/LF and NUL bytes; PowerShell single-quote escaping handles the rest.
  if [[ "$value" == *$'\n'* || "$value" == *$'\r'* ]]; then
    die "$label must not contain newline characters"
  fi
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

  local dest="$out_dir/run-${run_id}"
  mkdir -p "$dest"
  rm -f "$dest/ownrmm-agent.exe"

  echo "Downloading '${artifact}' from CI run ${run_id} into ${dest}..."
  gh run download "$run_id" --name "$artifact" --dir "$dest"

  local exe="$dest/ownrmm-agent.exe"
  [[ -f "$exe" ]] || die "expected executable not found after download: $exe"

  local digest size
  digest="$(sha256_file "$exe")"
  size="$(file_size_bytes "$exe")"
  printf 'path=%s\nrun_id=%s\nartifact=%s\nsize_bytes=%s\nsha256=%s\n' \
    "$exe" "$run_id" "$artifact" "$size" "$digest"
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
  scp -O -o BatchMode=yes -o ConnectTimeout=15 -- "$local_exe" "${ssh_alias}:${remote_path}"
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

  ssh -o BatchMode=yes -o ConnectTimeout=15 -- "$ssh_alias" \
    "powershell.exe -NoProfile -NonInteractive -EncodedCommand ${encoded}"
}

cmd_reset() {
  require_cmd ssh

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
Restore-VMSnapshot -VMName \$vm -Name \$cp -Confirm:\$false
\$state = (Get-VM -Name \$vm).State
if (\$state -ne 'Running') {
  Start-VM -Name \$vm
}
Write-Output ("restored vm={0} checkpoint={1} state={2}" -f \$vm, \$cp, (Get-VM -Name \$vm).State)
PS1
)"
  encoded="$(printf '%s' "$ps_script" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')"

  echo "Restoring Hyper-V checkpoint '${checkpoint}' on VM '${vm_name}' via ${hyperv_alias}..."
  ssh -o BatchMode=yes -o ConnectTimeout=20 -- "$hyperv_alias" \
    "powershell.exe -NoProfile -NonInteractive -EncodedCommand ${encoded}"

  echo "Waiting up to ${SSH_WAIT_TIMEOUT_S}s for non-interactive SSH on ${vm_ssh_alias}..."
  local deadline=$((SECONDS + SSH_WAIT_TIMEOUT_S))
  while true; do
    if ssh -o BatchMode=yes -o ConnectTimeout=5 -o ConnectionAttempts=1 -- "$vm_ssh_alias" "cmd /c echo ready" > /dev/null 2>&1; then
      break
    fi
    if (( SECONDS >= deadline )); then
      die "timed out waiting for SSH on ${vm_ssh_alias} after ${SSH_WAIT_TIMEOUT_S}s"
    fi
    sleep 3
  done

  echo "SSH responded on ${vm_ssh_alias}; verifying clean state..."
  cmd_check_clean "$vm_ssh_alias"
}

main() {
  if [[ $# -eq 0 ]]; then
    usage >&2
    exit 2
  fi
  local sub="$1"
  shift
  case "$sub" in
    fetch) cmd_fetch "$@" ;;
    push) cmd_push "$@" ;;
    reset) cmd_reset "$@" ;;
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
