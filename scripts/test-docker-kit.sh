#!/usr/bin/env bash
# TM-61..74, P5.3. --check reads configuration only. --stack owns one disposable
# Compose project and never uses a checkout .env or the host's HTTPS port.
set -euo pipefail
cd "$(dirname "$0")/.."
kit=deploy/docker
export KIT_AGENT=agent.localhost KIT_OPERATOR=operator.localhost
unset DATABASE_URL COMPOSE_PROFILES COMPOSE_ENV_FILES KIT_TEST_PORT skew SSLKEYLOGFILE
project="kitproof$(openssl rand -hex 8)"
compose() { docker compose --env-file /dev/null -p "$project" -f "$kit/compose.yaml" "$@"; }
dc() { compose -f "$kit/test.override.yaml" "$@"; }
fail() { echo "FAIL: $1" >&2; exit 1; }
node_image=node:26.13.1-trixie-slim@sha256:abe7e5a82b61a8ef67b315b85497c9e65173387ccf2f4a029248184b8e020be5
check_model() {
  jq -e '
    .networks.database.internal and
    (.services | keys == ["caddy","db","migrate","provision","server"]) and
    (.services | [to_entries[] | select(.value.ports) | .key] == ["caddy"]) and
    (.services.caddy.ports | length == 1 and .[0].target == 443 and .[0].host_ip == "127.0.0.1") and
    (.services.db.networks | keys == ["database"]) and
    (.services.db.volumes | map(.target) == ["/var/lib/postgresql"]) and
    (.services.provision.network_mode == "none") and
    (.services.server.network_mode == "service:caddy") and
    (.services.server.volumes | map(.target) | sort == ["/marks","/sealing","/state","/web"]) and
    (.services.server.volumes | all(.target == "/state" or .read_only)) and
    (.services.caddy.volumes | map(.target) | sort == ["/data","/marks"]) and
    (.services.caddy.depends_on.migrate.condition == "service_completed_successfully") and
    (.services.server.depends_on.migrate.condition == "service_completed_successfully") and
    (.services | all(.read_only and (.image == null or (.image | test("@sha256:[0-9a-f]{64}$"))))) and
    (.services.server.environment | keys == ["OWNRMM_AGENT_LISTEN","OWNRMM_AGENT_ORIGIN","OWNRMM_OPERATOR_LISTEN","OWNRMM_OPERATOR_ORIGIN","OWNRMM_STATE_DIR"])
  ' > /dev/null
}
model=$(compose config --format json)
check_model <<< "$model" || fail 'unexpected Compose configuration'
dc config --format json | check_model || fail 'unsafe proof configuration'
for mutation in '.services.caddy.ports[0].host_ip = "0.0.0.0"' '.services.db.image = "postgres:18"' '.services.server.ports = [{}]' \
    '.services.server.network_mode = "host"' '.services.server.volumes += [{"target":"/migration"}]'; do
  if jq "$mutation" <<< "$model" | check_model; then fail 'accepted broken configuration'; fi
done
awk 'toupper($1) == "FROM" { if ($2 !~ /@sha256:[a-f0-9]+$/ && $2 != "base") exit 1
    if ($2 != "base" && length(substr($2, index($2, "@") + 8)) != 64) exit 1
    count++ } END { if (count != 7) exit 1 }' "$kit/Dockerfile" || fail 'unreviewed image or stage'
grep -Fq "FROM $(jq -r '.services.db.image' <<< "$model") AS provision" "$kit/Dockerfile"
grep -Fq "FROM $node_image AS console" "$kit/Dockerfile"
for text in caddy caddy-ratelimit postgresql; do test -s "licenses/docker/$text.txt"; done
python3 -IB -c 'import runpy; runpy.run_path("deploy/docker/doctor.py")'
echo 'PASS pinned inputs, service boundaries, notices and five rejected configurations'
"$kit/test-start.sh"
case "${1:-}" in
  --check) exit 0 ;;
  --stack) ;;
  *) fail 'use --check or --stack' ;;
esac

# Require a local engine because the test bind mounts two files from this checkout.
endpoint=${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}
[[ $endpoint == unix://* ]] || fail 'a local Docker socket is required'
export OWNRMM_TEST_DATABASE_REQUIRED=1 OWNRMM_TEST_DATABASE_URL=postgres:///ownrmm_test
cleanup() {
  local code=$?
  trap - EXIT
  dc down --volumes --rmi local --timeout 60 > /dev/null 2>&1 || fail 'project cleanup failed'
  for kind in container network volume; do
    [[ -z $(docker "$kind" ls -q --filter "label=com.docker.compose.project=$project") ]] || fail "remaining $kind"
  done
  echo 'PASS project cleanup'
  exit "$code"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
database() { dc exec -T db psql -Xq -v ON_ERROR_STOP=1 -d ownrmm "$@"; }
closed() {
  [[ $(dc ps --status running --services) == db ]] || fail 'runtime opened during recovery or failure'
}
refused_up() {
  if dc up -d --no-build > /dev/null 2>&1; then fail "accepted $1"; fi
  closed
  [[ $(dc ps -a --format '{{.ExitCode}}' "$2") == "$3" ]] || fail "wrong refusal for $1"
  echo "PASS closed on $1"
}
ready() {
  local deadline=$((SECONDS + 65))
  until dc exec -T caddy test -s /data/caddy/pki/authorities/local/root.crt 2>/dev/null &&
    dc exec -T caddy bash -c 'exec 3<>/dev/tcp/127.0.0.1/443' 2>/dev/null; do
    ((SECONDS < deadline)) || fail 'TLS startup'
    sleep 1
  done
  dc exec -T caddy bash < "$kit/test-marks.sh"
}
doctor() {
  (
    cd "$kit"
    export COMPOSE_PROJECT_NAME="$project" COMPOSE_FILE=compose.yaml:test.override.yaml COMPOSE_DISABLE_ENV_FILE=1
    if [[ -n ${skew:-} ]]; then
      # Move only the diagnostic process clock. Query the unmodified database.
      python3 -IB -c 'import runpy, time
now = time.time
time.time = lambda: now() + 120
runpy.run_path("doctor.py", run_name="__main__")' "$@"
    else
      ./doctor.sh "$@"
    fi
  )
}
offline() { dc run -T --rm --no-deps --entrypoint bash provision -ec "$1"; }
accept_doctor() {
  local result expected
  expected="doctor: DNS, port, database, relative clock and sealing checks passed, $2
Back up every sealing key version separately from the database and configuration before bootstrap."
  result=$(doctor "$1" 2>&1) || fail "doctor failed $1 ($2)"
  [[ $result == "$expected" ]] || fail "unexpected doctor output on success ($2)"
  echo "PASS $1 $2"
}
reject_doctor() {
  local result status
  result=$(doctor "$1" 2>&1) && fail "doctor accepted $2" || status=$?
  [[ $status == 1 && $result == "doctor: $2" ]] || fail "unexpected doctor output for $2"
  echo "PASS $1 refused: $2"
}
# No raw row data or secrets leave the project. Compare transaction IDs on all three rows.
account_versions() {
  database -Atc 'SELECT o.xmin,p.xmin,t.xmin FROM app.operators o
    JOIN app.operator_passwords p ON p.operator_id=o.id JOIN app.operator_totp t ON t.operator_id=o.id'
}
bootstrap() {
  local original refusal status
  dc exec -T caddy cat /data/caddy/pki/authorities/local/root.crt
  dc exec -T server app.sh bootstrap synthetic@example.test Synthetic
  original=$(account_versions)
  [[ -n $original ]] || fail 'first operator missing'
  refusal=$(dc exec -T server app.sh bootstrap different@example.test Second 2>&1) && fail 'repeated bootstrap' || status=$?
  [[ $status == 1 && $refusal == 'ownrmm-cli: this instance already has an operator; nothing was changed' ]] ||
    fail 'unexpected repeat bootstrap output'
  [[ $(database -Atc 'SELECT count(*) FROM app.operators') == 1 && $(account_versions) == "$original" ]] ||
    fail 'bootstrap changed an account or factor'
}
KIT_TEST_PORT=$(python3 -I -c 'import socket
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])')
export KIT_TEST_PORT
dc build --quiet
KIT_OPERATOR=agent.localhost reject_doctor --before 'expected distinct lowercase DNS names'
KIT_AGENT=unresolved.invalid reject_doctor --before 'agent DNS resolution failed'
KIT_OPERATOR=unresolved.invalid reject_doctor --after 'operator DNS resolution failed'
reject_doctor --before 'database is not running'
dc up -d --no-build --wait --wait-timeout 90 db
closed
reject_doctor --before 'database unavailable or migrations missing'
database -c 'ALTER ROLE ownrmm_migration NOLOGIN'
refused_up 'failed migration login' migrate 1
database -c 'ALTER ROLE ownrmm_migration LOGIN'
dc run --rm --no-deps -T migrate > /dev/null 2>&1
offline 'cp -p /sealing/keys /sealing/original'
accept_doctor --before 'certificate issuance pending'
skew=yes reject_doctor --before 'database and host clocks disagree'
database -c 'UPDATE app._sqlx_migrations SET success=false WHERE version=1'
reject_doctor --before 'database migrations incomplete'
database -c 'UPDATE app._sqlx_migrations SET success=true WHERE version=1'
offline 'test -s /state/fresh; test -s /state/migrated; cmp /sealing/keys /sealing/original'
database -c 'ALTER ROLE ownrmm_web NOLOGIN'
reject_doctor --before 'web database login failed'
database -c 'ALTER ROLE ownrmm_web LOGIN'
database -c 'ALTER ROLE ownrmm_migration NOLOGIN'
reject_doctor --before 'migration login or sealing verification failed'
database -c 'ALTER ROLE ownrmm_migration LOGIN'
closed
dc up -d --no-build
ready
accept_doctor --after 'both HTTPS routes verified'
skew=yes reject_doctor --after 'database and host clocks disagree'
database -c 'ALTER ROLE ownrmm_web NOLOGIN'
reject_doctor --after 'web database login failed'
database -c 'ALTER ROLE ownrmm_web LOGIN'
# Replace only the proof's trust input, leaving both live TLS endpoints in place.
ca_dir=/data/caddy/pki/authorities/local
dc exec -T caddy mv "$ca_dir/root.crt" "$ca_dir/saved"
reject_doctor --after 'local certificate root missing'
dc exec -T caddy bash -ec 'cp /data/caddy/certificates/*/operator.localhost/operator.localhost.crt /data/caddy/pki/authorities/local/root.crt'
reject_doctor --after 'agent TLS certificate or handshake failed'
dc exec -T caddy mv "$ca_dir/saved" "$ca_dir/root.crt"
reject_doctor --before 'HTTPS port unavailable'
KIT_TEST_PORT=$((KIT_TEST_PORT == 4443 ? 4444 : 4443)) reject_doctor --after 'unexpected HTTPS publication'
database < "$kit/test-roles.sql" > /dev/null
echo 'PASS three roles, session defaults, owner privileges, denied DDL, migrated schema and no initial operator'
dc exec -T -e OWNRMM_TEST_DATABASE_REQUIRED -e OWNRMM_TEST_DATABASE_URL db bash < "$kit/test-dumps.sh"
# TM-74. Compare catalog permissions before any operator or job exists.
restore_fixture() {
  local file mounts=()
  for file in test-restore.sh roles.sql restore-prepare.sql restore-grants.sql test-roles.sql; do
    mounts+=(-v "$PWD/$kit/$file:/kit/$file:ro")
  done
  dc exec -T db pg_dump --format=custom --role=ownrmm_owner --schema=app ownrmm |
    docker run --rm -i --network none --pull never --user postgres --read-only \
      --cap-drop ALL --security-opt no-new-privileges --ulimit core=0 \
      --tmpfs /scratch:uid=999,gid=999,mode=0700,size=512m \
      -e OWNRMM_TEST_DATABASE_REQUIRED -e OWNRMM_TEST_DATABASE_URL \
      "${mounts[@]}" --entrypoint bash "$(jq -r '.services.db.image' <<< "$model")" \
      /kit/test-restore.sh "$1"
}
source_grants=$(database -At < "$kit/restore-grants.sql")
restore_fixture previous
restored_grants=$(restore_fixture corrected)
[[ -n $source_grants && $source_grants == "$restored_grants" ]] || fail 'restored privileges differ'
echo 'PASS rejected broad restore defaults, verified archive grants and fresh object privileges'
for service in server caddy db; do
  dc exec -T "$service" bash -ec 'test ! -e /migration; test -r /proc/1/environ
    if grep -aq OWNRMM_MIGRATION_DATABASE_URL /proc/1/environ; then exit 1; else test "$?" = 1; fi'
done
# shellcheck disable=SC2016 # Check the uid and files in the container.
dc exec -T server bash -ec '
  test "$(id -u)" = 10001
  test -s /state/audit-watermark.json
  test -s /usr/local/bin/THIRD-PARTY-NOTICES.txt
  for text in caddy caddy-ratelimit postgresql; do test -s "/usr/share/doc/ownrmm/$text.txt"; done'
dc exec -T caddy test -s /srv/console/third-party-notices.txt
dc exec -T caddy grep -Fq 'github.com/mholt/caddy-ratelimit@v0.1.0' /usr/share/doc/ownrmm/CADDY-NOTICES.txt
echo 'PASS runtime mount and credential isolation, state and packaged notices'
bootstrap | docker run --rm -i --network "${project}_edge" --read-only --cap-drop ALL \
  -v "$PWD/$kit/test-signin.mjs:/test-signin.mjs:ro" \
  -v "$PWD/web/scripts/lib/totp.js:/totp.mjs:ro" "$node_image" node /test-signin.mjs
echo 'PASS single bootstrap, fixed repeat refusal, original account and both factors unchanged'
[[ $(database -Atc 'SELECT count(*) FROM app.operator_totp') == 1 ]] || fail 'no sealed row'
accept_doctor --after 'both HTTPS routes verified'
database -c 'UPDATE app.operator_totp SET seed_key_version=2'
reject_doctor --after 'missing sealing version'
database -c 'UPDATE app.operator_totp SET seed_key_version=1'
dc stop server caddy
dc up -d --no-build
ready
accept_doctor --after 'both HTTPS routes verified'
echo 'PASS restart with the original sealing material'
for network in edge database; do
  dc exec -T caddy cat /data/caddy/pki/authorities/local/root.crt |
    docker run --rm -i --network "${project}_$network" --read-only --cap-drop ALL \
      -v "$PWD/$kit/test-edge.mjs:/test-edge.mjs:ro" \
      -v "$PWD/web/scripts/lib/security-headers.js:/security-headers.mjs:ro" \
      "$node_image" node /test-edge.mjs
done

dc stop server caddy
reject_doctor --after 'server or proxy is not running'
# An operator certificate under the agent name must fail offline too.
cert_job() { dc run -T --rm --no-deps --entrypoint bash caddy -ec "$1"; }
cert_job 'cd /data/caddy/certificates/*/agent.localhost; mv agent.localhost.crt saved
  cp ../operator.localhost/operator.localhost.crt agent.localhost.crt'
reject_doctor --before 'stored certificate invalid or untrusted'
cert_job 'cd /data/caddy/certificates/*/agent.localhost; mv saved agent.localhost.crt'
offline 'cp /state/audit-watermark.json /state/copy'
accept_doctor --before 'stored certificates verified'
offline 'cmp /state/copy /state/audit-watermark.json; rm /state/copy'
offline 'cmp /sealing/keys /sealing/original; test ! -e /state/migrated'
offline 'mv /state/audit-watermark.json /state/saved'
reject_doctor --before 'audit watermark missing'
refused_up 'missing audit watermark' migrate 1
offline 'mv /state/saved /state/audit-watermark.json'
offline 'mv /sealing/keys /sealing/saved'
reject_doctor --before 'sealing file missing or unreadable'
refused_up 'missing sealing material' provision 1
offline 'test ! -e /sealing/keys; umask 077; { printf "1:"; od -An -N32 -tx1 /dev/urandom | tr -d " \n"; } > /sealing/keys; chown 10001 /sealing/keys'
reject_doctor --before 'sealed value cannot be opened'
refused_up 'wrong sealing material' migrate 1
offline 'sed "s/^1:/2:/" /sealing/saved > /sealing/keys'
reject_doctor --before 'missing sealing version'
refused_up 'missing sealing version' migrate 1
offline 'printf "1:defaced" > /sealing/keys'
reject_doctor --before 'malformed sealing setting'
offline 'cat /sealing/saved > /sealing/keys; printf "\0" >> /sealing/keys'
reject_doctor --before 'malformed sealing setting'
offline 'cat /sealing/saved > /sealing/keys; printf "\n" >> /sealing/keys'
reject_doctor --before 'malformed sealing setting'
refused_up 'malformed sealing setting' migrate 1
offline 'mv /sealing/saved /sealing/keys; cmp /sealing/keys /sealing/original'
dc run -T --rm --no-deps --entrypoint ownrmm-cli migrate restore arm-quarantine --state-dir /state > /dev/null
offline 'cp /state/quarantine.json /state/copy'
reject_doctor --before 'quarantine active'
offline 'cmp /state/copy /state/quarantine.json; rm /state/copy'
refused_up 'TM-53 quarantine' migrate 3

# TM-71, TM-72. The ordinary entry point refuses quarantine. Rehearse the
# guide's offline maintenance path against this project's populated database.
# Capture output privately, including failed CLI diagnostics and audit heads.
maintenance() {
  # shellcheck disable=SC2016 # Load credentials only in the one-shot process.
  dc run --rm --no-deps -T --entrypoint bash migrate -ec '
    test -s /state/quarantine.json
    test ! -e /state/migrated
    password=$(< /migration/password)
    [[ $password =~ ^[a-f0-9]{64}$ ]]
    export OWNRMM_MIGRATION_DATABASE_URL="postgres://ownrmm_migration:$password@db/ownrmm"
    if [[ $1 == migrate ]]; then exec ownrmm-server migrate; fi
    export OWNRMM_SEALING_KEYS
    OWNRMM_SEALING_KEYS=$(< /sealing/keys)
    exec ownrmm-cli "$@"' kit "$@"
}
refused_maintenance() {
  local code=$1 reason=$2 output status
  shift 2
  output=$(maintenance "$@" 2>&1) && fail 'maintenance unexpectedly succeeded' || status=$?
  [[ $status == "$code" && $output == *"$reason"* ]] || fail 'unexpected maintenance refusal'
  closed
  offline 'cmp /state/quarantine.json /state/copy; test ! -e /state/migrated'
}
offline 'cp /state/quarantine.json /state/copy'
# A real SQLx failure after connection and SET ROLE, not a rejected login.
flip_checksum() {
  database -c 'UPDATE app._sqlx_migrations SET checksum = set_byte(checksum, 0, get_byte(checksum, 0) # 1) WHERE version = 1'
}
flip_checksum
refused_maintenance 1 migrate_failed migrate
flip_checksum
maintenance migrate >/dev/null 2>&1
maintenance sealing verify --min-rows 1 >/dev/null 2>&1
echo 'PASS failed migration and offline migration with quarantine intact'
maintenance restore quarantine-db >/dev/null 2>&1
refused_maintenance 2 'refusing to release' restore release --state-dir /state
echo 'PASS sanitation and missing withdrawal confirmation keep quarantine armed'
