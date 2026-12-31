#!/usr/bin/env bash
# TM-47, TM-48, TM-69. Read-only assertions for a dedicated systemd example.
set -euo pipefail
[[ $EUID == 0 ]]
systemctl is-active --quiet ownrmm-server
systemctl is-active --quiet ownrmm-edge
for unit in ownrmm-server ownrmm-edge; do
  pid=$(systemctl show -p MainPID --value "$unit")
  [[ $pid =~ ^[1-9][0-9]*$ && -r /proc/$pid/environ ]]
  if grep -aq OWNRMM_MIGRATION_DATABASE_URL "/proc/$pid/environ"; then exit 1; else test "$?" = 1; fi
done
# Require peer access, and a password challenge even for a local TCP connection.
runuser -u postgres -- env -i PATH=/usr/bin:/bin psql -XAtqw -d ownrmm -c 'SELECT current_user' | grep -Fxq postgres
for role in ownrmm_web ownrmm_migration; do
  if result=$(env -i PATH=/usr/bin:/bin LC_ALL=C PGPASSFILE=/dev/null psql -XAtqw -h 127.0.0.1 \
      -U "$role" -d ownrmm -c 'SELECT 1' 2>&1); then exit 1; fi
  [[ $result == *'no password supplied'* ]]
done
for user in ownrmm-web ownrmm-edge; do
  runuser -u "$user" -- test -x /srv/www/ownrmm-server/current
  runuser -u "$user" -- test ! -x /var/lib/ownrmm-keys
  runuser -u "$user" -- test ! -r /etc/web-apps/ownrmm/migration.env
done
property() { systemctl show ownrmm-server -p "$1" --value; }
[[ $(property User) == ownrmm-web && $(property MemoryMax) == 2147483648 ]]
[[ $(property CPUQuotaPerSecUSec) == 4s && $(property TasksMax) == 256 ]]
[[ $(property ProtectSystem) == strict && $(property NoNewPrivileges) == yes ]]
[[ $(systemctl show ownrmm-edge -p User --value) == ownrmm-edge ]]
for port in 443 4341 4342 4343; do
  [[ $(ss -Hlnt "sport = :$port" | awk '{print $4}') == "127.0.0.1:$port" ]]
done
[[ -z $(ss -Hlnt 'sport = :2019') ]]
[[ -s /var/lib/ownrmm-server/audit-watermark.json ]]
[[ $(stat -c '%a:%U' /var/lib/ownrmm-keys/sealing.env) == 600:root ]]
[[ $(stat -c '%a:%U' /etc/web-apps/ownrmm/migration.env) == 600:root ]]
/srv/www/ownrmm-server/current/deploy/test-marks.sh /etc/ownrmm-marks
echo 'PASS systemd identities, limits, migration isolation, loopback sockets and private state'
