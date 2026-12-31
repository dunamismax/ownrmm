#!/usr/bin/env bash
# TM-63, TM-69. Dedicated clean host only. Never start services or repair state.
set -euo pipefail
umask 077
ulimit -c 0
cd "$(dirname "$0")"
fail() { echo "kit: $1" >&2; exit 1; }
[[ $EUID == 0 && $# == 1 && $1 == --new-local-instance ]] || fail 'requires root and --new-local-instance'
cmp -s .env.example .env || fail 'expected unchanged local example'
config=/etc/web-apps/ownrmm
marks=/etc/ownrmm-marks
keys=/var/lib/ownrmm-keys
base=/srv/www/ownrmm-server
units=/etc/systemd/system
for path in "$config" "$marks" "$keys" "$base" /var/lib/ownrmm-{server,edge} \
  "$units"/ownrmm-{server,edge}.service "$units/ownrmm-server.service.d"; do
  [[ ! -e $path && ! -L $path ]] || fail 'refusing existing installation'
done
# Use only the local peer socket. Never take a database URL from the caller.
admin() {
  runuser -u postgres -- env -i PATH=/usr/bin:/bin \
    PGOPTIONS='-c log_statement=none -c log_min_duration_statement=-1 -c log_min_duration_sample=-1 -c log_transaction_sample_rate=0 -c log_min_error_statement=panic' \
    psql -XqAtw -h /var/run/postgresql -p 5432 -v ON_ERROR_STOP=1 -d postgres "$@"
}
safe=$(admin -c "SELECT current_setting('server_version_num')::int / 10000 = 18
  AND current_setting('listen_addresses') IN ('localhost','127.0.0.1')
  AND current_setting('password_encryption') = 'scram-sha-256'
  AND EXISTS (SELECT FROM pg_hba_file_rules WHERE type = 'local' AND auth_method = 'peer')
  AND EXISTS (SELECT FROM pg_hba_file_rules WHERE type = 'host' AND auth_method = 'scram-sha-256')
  AND NOT EXISTS (SELECT FROM pg_hba_file_rules WHERE error IS NOT NULL OR
    CASE WHEN type = 'local' THEN auth_method NOT IN ('peer','reject') OR options IS NOT NULL
         ELSE auth_method NOT IN ('scram-sha-256','reject') END)
  AND (SELECT datcollate = 'C' AND pg_encoding_to_char(encoding) = 'UTF8' FROM pg_database WHERE datname='template0')
  AND NOT EXISTS (SELECT FROM pg_database WHERE datname='ownrmm')
  AND NOT EXISTS (SELECT FROM pg_roles WHERE rolname IN ('ownrmm_owner','ownrmm_web','ownrmm_migration'))")
[[ $safe == t ]] || fail 'expected fresh loopback PostgreSQL 18 with C, UTF8, peer and SCRAM'
for user in ownrmm-web ownrmm-edge; do
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$user"
done
install -d -m 0700 "$config" "$keys"
install -d -m 0750 -g ownrmm-edge "$marks"
# The private umask must not make intermediate release paths root-only.
# Leave any existing parent alone. Verify traversal with both service identities.
if [[ ! -e /srv/www ]]; then install -d -m 0755 /srv/www; fi
install -d -m 0755 "$base" "$base/shared" "$base/shared/agent-releases" "$base/releases" "$units/ownrmm-server.service.d"
for user in ownrmm-web ownrmm-edge; do
  runuser -u "$user" -- test -x "$base/releases" || fail 'service cannot traverse release path'
  runuser -u "$user" -- test ! -x "$keys" || fail 'sealing directory must stay private'
done
install -m 0644 ../ownrmm-server.service "$units/"
install -m 0644 ../50-resource-boundaries.conf "$units/ownrmm-server.service.d/"
install -m 0644 native-caddy.service "$units/ownrmm-edge.service"
install -m 0600 .env.example "$config/origins.env"
random_hex() { openssl rand -hex 32; }
web=$(random_hex)
migration=$(random_hex)
agent=$(random_hex)
operator=$(random_hex)
sealing=$(random_hex)
printf '%s' "$agent" > "$marks/agent"
printf '%s' "$operator" > "$marks/operator"
chgrp ownrmm-edge "$marks"/{agent,operator}
chmod 0440 "$marks"/{agent,operator}
printf 'OWNRMM_SEALING_KEYS=1:%s\n' "$sealing" > "$keys/sealing.env"
printf 'OWNRMM_DATABASE_URL=postgres://ownrmm_web:%s@127.0.0.1/ownrmm\n' "$web" > "$config/web.env"
printf 'OWNRMM_MIGRATION_DATABASE_URL=postgres://ownrmm_migration:%s@127.0.0.1/ownrmm\n' "$migration" > "$config/migration.env"
{
  echo 'OWNRMM_AGENT_ORIGIN=agent.localhost'
  echo 'OWNRMM_OPERATOR_ORIGIN=https://operator.localhost'
  printf 'OWNRMM_AGENT_PROXY_SECRET=%s\nOWNRMM_OPERATOR_PROXY_SECRET=%s\n' "$agent" "$operator"
} > "$config/server.env"
{
  printf '\\set web %s\n\\set migration %s\n' "$web" "$migration"
  cat roles.sql
} | admin >/dev/null 2>&1 || fail 'role or schema initialization failed, keep services stopped'
touch "$config/first-start"
systemctl daemon-reload
echo 'Initialized. Back up sealing.env separately before bootstrap.'
