#!/usr/bin/env bash
# TM-63, TM-64. One shot, no network. Never initialize part of an existing installation.
set -euo pipefail
umask 077
refuse() { echo "kit provision: $1" >&2; exit 1; }
random_hex() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
cluster=/var/lib/postgresql
files=(/web/password /migration/password /marks/agent /marks/operator /sealing/keys /state/initialized)
if [[ -e "$cluster/kit-ready" ]]; then
  [[ -s "$PGDATA/PG_VERSION" && $(<"$PGDATA/PG_VERSION") == 18 ]] || refuse 'expected PostgreSQL 18 data'
  for file in "${files[@]}"; do
    [[ -s "$file" && -f "$file" && ! -L "$file" ]] || refuse "missing or invalid $file, recover the volume"
  done
  exit 0
fi
for dir in "$cluster" /web /migration /marks /sealing /state; do
  [[ -z "$(find "$dir" -mindepth 1 -print -quit)" ]] || refuse 'partial or unrecognized installation, recover the volumes'
done
mkdir "$cluster/kit-initializing"
install -d -m 0700 -o postgres -g postgres "$PGDATA"
gosu postgres initdb --locale=C --encoding=UTF8 --auth-local=peer --auth-host=scram-sha-256 > /dev/null
# initdb's TCP rules are loopback-only. Add just these two remote logins.
printf '%s\n' 'host ownrmm ownrmm_web,ownrmm_migration all scram-sha-256' >> "$PGDATA/pg_hba.conf"
gosu postgres pg_ctl -w -t 60 -o "-c listen_addresses='' -c log_min_error_statement=panic -c log_statement=none" start > /dev/null
stop_db() { gosu postgres pg_ctl -w -t 60 -m fast stop > /dev/null; }
trap stop_db EXIT

for file in /web/password /migration/password /marks/agent /marks/operator; do
  random_hex > "$file"
  [[ $(wc -c < "$file") == 64 ]] || refuse 'random input incomplete'
done
printf '1:%s' "$(random_hex)" > /sealing/keys
[[ $(wc -c < /sealing/keys) == 66 ]] || refuse 'sealing input incomplete'
{
  printf '\\set web %s\n' "$(< /web/password)"
  printf '\\set migration %s\n' "$(< /migration/password)"
  cat /opt/kit/roles.sql
} | gosu postgres psql -Xq -v ON_ERROR_STOP=1 -d postgres > /dev/null 2>&1 || refuse 'role or schema initialization failed'
stop_db
trap - EXIT
echo 1 > /state/initialized
echo 1 > /state/fresh
chown -R 10001:10001 /state /web /migration /sealing
chmod 0700 /state /web /migration /sealing
chown -R root:10001 /marks
chmod 0750 /marks
chmod 0440 /marks/agent /marks/operator
mv "$cluster/kit-initializing" "$cluster/kit-ready"
