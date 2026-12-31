#!/usr/bin/env bash
# TM-47, TM-48, TM-53, TM-69. Explicit start on a dedicated local host.
set -euo pipefail
umask 077
ulimit -c 0
unset SSLKEYLOGFILE
fail() { echo "kit: $1" >&2; exit 1; }
[[ $EUID == 0 && $# == 0 ]] || fail 'run as root with no arguments'
cd /srv/www/ownrmm-server/current
config=/etc/web-apps/ownrmm
state=/var/lib/ownrmm-server
for unit in ownrmm-server ownrmm-edge; do
  status=$(systemctl show -p ActiveState --value "$unit")
  [[ $status == inactive || $status == failed ]] || fail 'stop both services before starting'
done
[[ ! -e $state/quarantine.json && ! -L $state/quarantine.json ]] || fail 'quarantine active'
[[ -f $config/first-start || -s $state/audit-watermark.json ]] || fail 'audit watermark missing'
(
  # Read only the two root-owned, single-setting files. Never evaluate them as shell code.
  IFS= read -r db < "$config/migration.env"
  IFS= read -r keys < /var/lib/ownrmm-keys/sealing.env
  [[ $db == OWNRMM_MIGRATION_DATABASE_URL=* && $keys == OWNRMM_SEALING_KEYS=* ]]
  export OWNRMM_MIGRATION_DATABASE_URL="${db#*=}" OWNRMM_SEALING_KEYS="${keys#*=}"
  ./ownrmm-server migrate
  ./ownrmm-cli sealing verify >/dev/null
)
close_on_error() {
  local status=$?
  trap - EXIT HUP INT TERM
  systemctl stop ownrmm-edge ownrmm-server || fail 'cannot confirm shutdown, isolate the host'
  exit "$status"
}
trap close_on_error EXIT
trap 'exit 1' HUP INT TERM
rm -f "$config/first-start"
systemctl start ownrmm-server
deadline=$((SECONDS + 60))
until (exec 3<>/dev/tcp/127.0.0.1/4342) 2>/dev/null; do
  ((SECONDS < deadline)) || fail 'server readiness timed out'
  sleep 1
done
./deploy/test-marks.sh /etc/ownrmm-marks
systemctl start ownrmm-edge
root=/var/lib/ownrmm-edge/caddy/pki/authorities/local/root.crt
deadline=$((SECONDS + 60))
until [[ -s $root ]] && (exec 3<>/dev/tcp/127.0.0.1/443) 2>/dev/null; do
  ((SECONDS < deadline)) || fail 'local TLS startup timed out'
  sleep 1
done
# Reuse the doctor's verified TLS 1.3 requests without any Compose dependency.
python3 -IB - "$root" <<'PY'
import runpy
import signal
import sys
signal.alarm(25)
from pathlib import Path
live = runpy.run_path("deploy/doctor.py")["live"]
root = Path(sys.argv[1]).read_text(encoding="ascii")
for role in ("agent", "operator"):
    live(role + ".localhost", ["127.0.0.1"], role, 443, root)
PY
trap - EXIT HUP INT TERM
echo 'PASS both local TLS routes. Back up sealing material independently before bootstrap.'
