#!/usr/bin/env bash
# Writes, or with --check verifies, sqlx's offline query metadata in .sqlx/.
#
# The query macros in ownrmm-db are checked against a real schema. This script makes a throwaway database beside
# the one OWNRMM_TEST_DATABASE_URL names, provisions it as the owner's host would
# (crates/ownrmm-db/provision/), applies the migrations as the owner role, runs `cargo sqlx prepare`, and drops
# the database and its three roles again.
#
#   OWNRMM_TEST_DATABASE_URL=postgres://localhost/ownrmm_test ./scripts/sqlx-prepare.sh           # rewrite .sqlx/
#   OWNRMM_TEST_DATABASE_URL=postgres://localhost/ownrmm_test ./scripts/sqlx-prepare.sh --check   # what CI runs
#   OWNRMM_TEST_DATABASE_URL=postgres://localhost/ownrmm_test ./scripts/sqlx-prepare.sh --keep    # leave the
#       database in place and print a DATABASE_URL for it, to write queries against
#
# It needs psql and sqlx-cli (`cargo install sqlx-cli --version <the pinned sqlx> --locked
# --no-default-features --features postgres`). The URL must name a database whose name contains `test`, and the
# role it connects as must be allowed to create databases and roles.
set -euo pipefail

mode="write"
case "${1:-}" in
  "") ;;
  --check) mode="check" ;;
  --keep) mode="keep" ;;
  *) echo "usage: $0 [--check | --keep]" >&2; exit 2 ;;
esac

admin_url="${OWNRMM_TEST_DATABASE_URL:-}"
if [[ -z "$admin_url" ]]; then
  echo "sqlx-prepare: OWNRMM_TEST_DATABASE_URL is not set" >&2
  exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
provision="$root/crates/ownrmm-db/provision"

# The URL's parts. Only the plain form is read: postgres://[user[:password]@]host[:port]/database
rest="${admin_url#postgres://}"
rest="${rest#postgresql://}"
if [[ "$rest" == "$admin_url" || "$rest" == *\?* ]]; then
  echo "sqlx-prepare: OWNRMM_TEST_DATABASE_URL must be postgres://[user[:password]@]host[:port]/database" >&2
  exit 2
fi
base_db="${rest##*/}"
authority="${rest%/*}"
host_port="${authority##*@}"
if [[ "$base_db" != *test* || ! "$base_db" =~ ^[a-z][a-z0-9_]*$ ]]; then
  echo "sqlx-prepare: refusing a database whose name does not contain 'test'" >&2
  exit 2
fi

db="${base_db}_prep$$"
password="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"

render() {
  sed -e "s/{db}/$db/g" -e "s/{web_password}/$password/g" -e "s/{migration_password}/$password/g" "$1"
}

drop_all() {
  psql "$admin_url" -q -v ON_ERROR_STOP=0 \
    -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" \
    -c "DROP ROLE IF EXISTS ${db}_web" \
    -c "DROP ROLE IF EXISTS ${db}_migration" \
    -c "DROP ROLE IF EXISTS ${db}_owner" >/dev/null 2>&1 || true
}
if [[ "$mode" != "keep" ]]; then
  trap drop_all EXIT
fi

render "$provision/cluster.sql" | psql "$admin_url" -q -v ON_ERROR_STOP=1 >/dev/null
render "$provision/database.sql" | psql "${admin_url%/*}/$db" -q -v ON_ERROR_STOP=1 >/dev/null

# The migration role, with the owner's rights for the session: what `ownrmm_db::migrate` does with SET ROLE.
DATABASE_URL="postgres://${db}_migration:${password}@${host_port}/${db}?options=-c%20role%3D${db}_owner"
export DATABASE_URL

cd "$root"
sqlx migrate run --source crates/ownrmm-db/migrations >/dev/null

case "$mode" in
  write) cargo sqlx prepare --workspace -- --all-targets --all-features --locked ;;
  check) cargo sqlx prepare --workspace --check -- --all-targets --all-features --locked ;;
  keep)
    echo "export DATABASE_URL='$DATABASE_URL'"
    echo "# when finished:"
    echo "#   psql '$admin_url' -c 'DROP DATABASE $db WITH (FORCE)' -c 'DROP ROLE ${db}_web' -c 'DROP ROLE ${db}_migration' -c 'DROP ROLE ${db}_owner'"
    ;;
esac
