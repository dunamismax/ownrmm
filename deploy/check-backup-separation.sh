#!/usr/bin/env bash
# Verify Q-48 sealing-key separation:
#   1. The sealing-key file path is canonical, absolute, and outside /etc, /srv/www
#      and /var/lib/ownrmm-server (so ubuntu-vm-backup's /etc/web-apps, unowned-/etc
#      and /srv/www collectors never sweep it in).
#   2. When --check-perms is given, its directory is mode 0700 and the file is mode 0600.
#   3. When --backup-config-dir is given (e.g. ubuntu-vm-backup/config), neither
#      paths.txt nor applications.json references the key path or any ancestor directory.
#   4. When --archive (tar/tar.gz/dump/file/dir) is given, neither the key path nor an
#      optional synthetic --marker-file (read from a file, never passed on argv)
#      appears anywhere inside the archive or decompressed pg_dump output.
#
# Usage:
#   deploy/check-backup-separation.sh \
#     [--key-path /var/lib/ownrmm-keys/sealing.env] \
#     [--check-perms] \
#     [--backup-config-dir DIR] \
#     [--archive PATH ...] \
#     [--marker-file FILE]
set -euo pipefail

KEY_PATH="/var/lib/ownrmm-keys/sealing.env"
CHECK_PERMS=false
BACKUP_CONFIG_DIR=""
MARKER_FILE=""
ARCHIVES=()
CLEAN_MARKER_FILE=""
SCRATCH_DIRS=()

cleanup() {
  if [[ -n "$CLEAN_MARKER_FILE" && -f "$CLEAN_MARKER_FILE" ]]; then
    rm -f "$CLEAN_MARKER_FILE"
  fi
  for dir in "${SCRATCH_DIRS[@]}"; do
    [[ -n "$dir" && -d "$dir" ]] && rm -rf "$dir"
  done
}
trap cleanup EXIT

die() {
  echo "ERROR: $*" >&2
  exit 1
}

usage() {
  echo "usage: $0 [--key-path PATH] [--check-perms] [--backup-config-dir DIR] [--archive PATH]... [--marker-file FILE]" >&2
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --key-path)
      [[ $# -ge 2 ]] || usage
      KEY_PATH="$2"
      shift 2
      ;;
    --check-perms)
      CHECK_PERMS=true
      shift
      ;;
    --backup-config-dir)
      [[ $# -ge 2 ]] || usage
      BACKUP_CONFIG_DIR="$2"
      shift 2
      ;;
    --archive)
      [[ $# -ge 2 ]] || usage
      ARCHIVES+=("$2")
      shift 2
      ;;
    --marker-file)
      [[ $# -ge 2 ]] || usage
      MARKER_FILE="$2"
      shift 2
      ;;
    -h | --help)
      usage
      ;;
    *)
      usage
      ;;
  esac
done

# 1. Path rules (Q-48): canonical absolute path, no dot segments or double slashes,
#    outside /etc, /srv/www, and /var/lib/ownrmm-server.
[[ "$KEY_PATH" == /* ]] || die "key path must be absolute: $KEY_PATH"
[[ "$KEY_PATH" != */ ]] || die "key path must name a file, not a directory: $KEY_PATH"
[[ "$KEY_PATH" != *//* ]] || die "key path must not contain empty path segments: $KEY_PATH"
case "/$KEY_PATH/" in
  */./* | */../*)
    die "key path must be canonical without '.' or '..' segments: $KEY_PATH"
    ;;
esac
case "$KEY_PATH" in
  /etc | /etc/* | /srv/www | /srv/www/* | /var/lib/ownrmm-server | /var/lib/ownrmm-server/*)
    die "key path must live outside /etc, /srv/www and /var/lib/ownrmm-server (Q-48): $KEY_PATH"
    ;;
esac
KEY_DIR="$(dirname "$KEY_PATH")"
KEY_BASE="$(basename "$KEY_PATH")"
KEY_DIR_BASE="$(basename "$KEY_DIR")"

# 2. Optional permission checks on the key directory and file (portable GNU + BSD stat).
file_mode() {
  local target="$1"
  if stat -c '%a' "$target" 2> /dev/null; then
    return 0
  fi
  stat -f '%Lp' "$target"
}

if [[ "$CHECK_PERMS" == true ]]; then
  [[ -d "$KEY_DIR" ]] || die "key directory does not exist: $KEY_DIR"
  [[ -f "$KEY_PATH" ]] || die "key file does not exist: $KEY_PATH"
  dir_mode="$(file_mode "$KEY_DIR")"
  key_mode="$(file_mode "$KEY_PATH")"
  [[ "$dir_mode" == "700" ]] || die "key directory $KEY_DIR has mode $dir_mode, expected 700"
  [[ "$key_mode" == "600" ]] || die "key file $KEY_PATH has mode $key_mode, expected 600"
fi

# 3. Optional backup configuration check (ubuntu-vm-backup config/paths.txt, config/secrets.txt,
#    and config/applications.json). Check the key path, its directory, and every ancestor directory
#    up to / (both literal lines and shell glob patterns) so broad entries like /var/lib or /var/*
#    cannot silently sweep the key file into the database backup archive.
check_pattern_list() {
  local cfg="$1"
  local raw line anc
  while IFS= read -r raw || [[ -n "$raw" ]]; do
    line="${raw%%#*}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -n "$line" ]] || continue
    for anc in "${ANCESTORS[@]}"; do
      # shellcheck disable=SC2254
      case "$anc" in
        $line | ${line%/} | ${line%/}/*)
          die "backup configuration $cfg covers sealing-key path $anc (violates Q-48)"
          ;;
      esac
    done
  done < "$cfg"
  if grep -Fq "$KEY_DIR" "$cfg" || grep -Fq "$KEY_PATH" "$cfg"; then
    die "backup configuration $cfg references sealing key path $KEY_DIR (violates Q-48)"
  fi
}

if [[ -n "$BACKUP_CONFIG_DIR" ]]; then
  [[ -d "$BACKUP_CONFIG_DIR" ]] || die "backup config directory does not exist: $BACKUP_CONFIG_DIR"
  ANCESTORS=()
  cur="$KEY_PATH"
  while [[ "$cur" != "/" && "$cur" != "." ]]; do
    ANCESTORS+=("$cur")
    cur="$(dirname "$cur")"
  done

  if [[ -f "$BACKUP_CONFIG_DIR/paths.txt" ]]; then
    check_pattern_list "$BACKUP_CONFIG_DIR/paths.txt"
  fi

  if [[ -f "$BACKUP_CONFIG_DIR/secrets.txt" ]]; then
    check_pattern_list "$BACKUP_CONFIG_DIR/secrets.txt"
  fi

  if [[ -f "$BACKUP_CONFIG_DIR/applications.json" ]]; then
    cfg="$BACKUP_CONFIG_DIR/applications.json"
    for anc in "${ANCESTORS[@]}"; do
      if grep -Fq "\"$anc\"" "$cfg" || grep -Fq "\"${anc}/\"" "$cfg"; then
        die "backup configuration $cfg covers sealing-key ancestor $anc (violates Q-48)"
      fi
    done
    if grep -Fq "$KEY_DIR" "$cfg" || grep -Fq "$KEY_PATH" "$cfg"; then
      die "backup configuration $cfg references sealing key path $KEY_DIR (violates Q-48)"
    fi
  fi
fi

# 4. Prepare stripped marker in a mode-0600 temp file so the marker value never appears on grep's argv.
if [[ -n "$MARKER_FILE" ]]; then
  [[ -f "$MARKER_FILE" ]] || die "marker file does not exist: $MARKER_FILE"
  old_umask="$(umask)"
  umask 077
  tmp_base="${TMPDIR:-/tmp}"
  tmp_base="${tmp_base%/}"
  CLEAN_MARKER_FILE="$(mktemp "${tmp_base}/ownrmm-sep-marker.XXXXXX")"
  tr -d '\r\n' < "$MARKER_FILE" > "$CLEAN_MARKER_FILE"
  printf '\n' >> "$CLEAN_MARKER_FILE"
  umask "$old_umask"
  [[ -s "$CLEAN_MARKER_FILE" && "$(wc -c < "$CLEAN_MARKER_FILE")" -gt 1 ]] \
    || die "marker file is empty: $MARKER_FILE"
fi

# 5. Archive/directory/dump inspection for path entries and synthetic marker leakage.
extract_tar_safely() {
  local archive="$1"
  local dest="$2"
  local old_umask
  old_umask="$(umask)"
  umask 077
  if tar --help 2>&1 | grep -q -- '--no-same-owner'; then
    tar --no-same-owner --no-same-permissions -xf "$archive" -C "$dest"
  else
    tar -xf "$archive" -C "$dest"
  fi
  umask "$old_umask"
}

check_tar_archive() {
  local archive="$1"
  local listing line normalized
  listing="$(tar -tf "$archive")"
  while IFS= read -r line; do
    normalized="${line#./}"
    normalized="${normalized#/}"
    if [[ "$normalized" == "$KEY_BASE" || "$normalized" == "$KEY_DIR_BASE/$KEY_BASE" || "$normalized" == *"/$KEY_DIR_BASE/$KEY_BASE" ]]; then
      die "archive $archive contains sealing key path entry: $line"
    fi
  done <<< "$listing"

  if [[ -n "$CLEAN_MARKER_FILE" ]]; then
    local scratch tmp_base
    tmp_base="${TMPDIR:-/tmp}"
    tmp_base="${tmp_base%/}"
    scratch="$(mktemp -d "${tmp_base}/ownrmm-sep-check.XXXXXX")"
    SCRATCH_DIRS+=("$scratch")
    extract_tar_safely "$archive" "$scratch"
    if grep -rFq -f "$CLEAN_MARKER_FILE" "$scratch"; then
      die "archive $archive contains synthetic sealing-key marker (violates Q-48)"
    fi
  fi
}

for target in "${ARCHIVES[@]}"; do
  [[ -e "$target" ]] || die "archive path does not exist: $target"
  if [[ -d "$target" ]]; then
    if [[ -e "$target/$KEY_BASE" ]] || find "$target" -path "*/$KEY_DIR_BASE/$KEY_BASE" | grep -q .; then
      die "backup directory $target contains sealing key file"
    fi
    if [[ -n "$CLEAN_MARKER_FILE" ]] && grep -rFq -f "$CLEAN_MARKER_FILE" "$target"; then
      die "backup directory $target contains synthetic sealing-key marker (violates Q-48)"
    fi
  elif [[ "$target" == *.tar || "$target" == *.tar.gz || "$target" == *.tgz || "$target" == *.tar.zst ]]; then
    check_tar_archive "$target"
  else
    # Raw file or PostgreSQL custom dump (compressed table data).
    if [[ -n "$CLEAN_MARKER_FILE" ]]; then
      if grep -aFq -f "$CLEAN_MARKER_FILE" "$target"; then
        die "backup file $target contains synthetic sealing-key marker (violates Q-48)"
      fi
      if command -v pg_restore > /dev/null 2>&1 && pg_restore --list "$target" > /dev/null 2>&1; then
        if pg_restore -f - "$target" | grep -aFq -f "$CLEAN_MARKER_FILE"; then
          die "decompressed PostgreSQL dump $target contains synthetic sealing-key marker (violates Q-48)"
        fi
      fi
    fi
  fi
done

echo "ok: Q-48 sealing-key separation verified for $KEY_PATH (${#ARCHIVES[@]} archive(s) checked)"
