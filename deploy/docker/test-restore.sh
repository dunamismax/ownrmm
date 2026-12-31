#!/usr/bin/env bash
# TM-74. Receives a pre-bootstrap archive on stdin in a networkless PG18 container.
set -euo pipefail
umask 077
ulimit -c 0
cd /kit
[[ ${OWNRMM_TEST_DATABASE_REQUIRED:-} == 1 && ${OWNRMM_TEST_DATABASE_URL:-} == postgres:///ownrmm_test ]]
[[ $(id -un) == postgres && ! -e /scratch/db ]]
export PGDATA=/scratch/db PGHOST=/scratch
cat > /scratch/kit.dump
initdb --locale=C --encoding=UTF8 --auth-local=peer --auth-host=scram-sha-256 > /dev/null
pg_ctl -w -t 60 -o "-k /scratch -c listen_addresses=127.0.0.1 -c max_connections=500 -c log_min_error_statement=panic" start > /dev/null
trap 'pg_ctl -w -t 60 -m fast stop >/dev/null' EXIT
random_hex() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
password=$(random_hex)
{
  printf '\\set web %s\n' "$(random_hex)"
  printf '\\set migration %s\n' "$password"
  cat roles.sql
} | psql -Xqtw -v ON_ERROR_STOP=1 -d postgres > /dev/null 2>&1
as_migration() {
  PGHOST=127.0.0.1 PGUSER=ownrmm_migration PGPASSWORD="$password" "$@"
}
check_grants() {
  as_migration psql -XqAtw -d ownrmm < restore-grants.sql
}
case "$1" in
  corrected) as_migration psql -Xqtw -d ownrmm < restore-prepare.sql ;;
  previous) ;;
  *) exit 1 ;;
esac
as_migration pg_restore --schema=app --no-owner --role=ownrmm_owner --no-comments \
  --exit-on-error --single-transaction -d ownrmm /scratch/kit.dump
if [[ $1 == previous ]]; then
  if reason=$(check_grants 2>&1); then exit 1; fi
  [[ $reason == *'unexpected audit permissions'* ]]
  exit 0
fi
if reason=$(as_migration psql -Xqtw -d ownrmm < restore-prepare.sql 2>&1); then exit 1; fi
[[ $reason == *'expected migration login and fresh kit schema'* ]]
check_grants
psql -Xqtw -v ON_ERROR_STOP=1 -d ownrmm < test-roles.sql > /dev/null
