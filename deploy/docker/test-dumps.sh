#!/usr/bin/env bash
# TM-64. Disposable databases only. Plain SQL makes pg_dump's portable switch effective.
set -euo pipefail
[[ ${OWNRMM_TEST_DATABASE_REQUIRED:-} == 1 && ${OWNRMM_TEST_DATABASE_URL:-} == postgres:///ownrmm_test ]] || exit 1
test_db=${OWNRMM_TEST_DATABASE_URL##*/}
for db in "$test_db" "${test_db}_portable"; do
  options=()
  expected=l
  if [[ "$db" == ownrmm_test_portable ]]; then
    options+=(--no-toast-compression)
    expected=''
  fi
  createdb --template template0 --owner ownrmm_owner "$db"
  export PGDATABASE="$db"
  pg_dump "${options[@]}" ownrmm | psql -Xq -v ON_ERROR_STOP=1 > /dev/null
  method=$(psql -XAt -v ON_ERROR_STOP=1 -c "SELECT attcompression FROM pg_attribute
    WHERE attrelid = 'app.compiled_policies'::regclass AND attname = 'document'")
  [[ "$method" == "$expected" ]]
  [[ $(psql -XAt -c 'SELECT count(*) FROM app._sqlx_migrations WHERE success') -ge 52 ]]
  unset PGDATABASE
  dropdb "$db"
done
echo 'PASS lz4 and portable dumps restored with error-stop'
