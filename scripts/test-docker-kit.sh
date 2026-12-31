#!/usr/bin/env bash
# TM-61..64, P5.3a. --check reads configuration only. --stack owns one disposable
# Compose project and never uses a checkout .env or the host's HTTPS port.
set -euo pipefail
cd "$(dirname "$0")/.."
kit=deploy/docker
export KIT_AGENT=agent.localhost KIT_OPERATOR=operator.localhost
unset DATABASE_URL COMPOSE_PROFILES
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
    (.services.caddy.ports | length == 1 and .[0].target == 443) and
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
for mutation in '.services.db.image = "postgres:18"' '.services.server.ports = [{}]' \
    '.services.server.network_mode = "host"' '.services.server.volumes += [{"target":"/migration"}]'; do
  if jq "$mutation" <<< "$model" | check_model; then fail 'accepted broken configuration'; fi
done
awk 'toupper($1) == "FROM" { if ($2 !~ /@sha256:[a-f0-9]+$/ && $2 != "base") exit 1
    if ($2 != "base" && length(substr($2, index($2, "@") + 8)) != 64) exit 1
    count++ } END { if (count != 7) exit 1 }' "$kit/Dockerfile" || fail 'unreviewed image or stage'
grep -Fq "FROM $(jq -r '.services.db.image' <<< "$model") AS provision" "$kit/Dockerfile"
grep -Fq "FROM $node_image AS console" "$kit/Dockerfile"
for text in caddy caddy-ratelimit postgresql; do test -s "licenses/docker/$text.txt"; done
echo 'PASS pinned inputs, service boundaries, notices and four rejected configurations'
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
dc build --quiet
dc up -d --no-build --wait --wait-timeout 90 db
closed
database -c 'ALTER ROLE ownrmm_migration NOLOGIN'
refused_up 'failed migration login' migrate 1
database -c 'ALTER ROLE ownrmm_migration LOGIN'
dc up -d --no-build
ready
database < "$kit/test-roles.sql" > /dev/null
echo 'PASS three roles, session defaults, owner privileges, denied DDL, migrated schema and no initial operator'
dc exec -T -e OWNRMM_TEST_DATABASE_REQUIRED -e OWNRMM_TEST_DATABASE_URL db bash < "$kit/test-dumps.sh"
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
for network in edge database; do
  dc exec -T caddy cat /data/caddy/pki/authorities/local/root.crt |
    docker run --rm -i --network "${project}_$network" --read-only --cap-drop ALL \
      -v "$PWD/$kit/test-edge.mjs:/test-edge.mjs:ro" \
      -v "$PWD/web/scripts/lib/security-headers.js:/security-headers.mjs:ro" \
      "$node_image" node /test-edge.mjs
done

# Create one encrypted row for restart validation. Never capture the one-time output.
dc exec -T server app.sh bootstrap synthetic@example.test Synthetic > /dev/null
[[ $(database -Atc 'SELECT count(*) FROM app.operator_totp') == 1 ]] || fail 'no sealed row'
dc stop server caddy
dc up -d --no-build
ready
echo 'PASS restart with the original sealing material'
dc stop server caddy
offline() { dc run -T --rm --no-deps --entrypoint bash provision -ec "$1"; }
offline 'mv /state/audit-watermark.json /state/saved'
refused_up 'missing audit watermark' migrate 1
offline 'mv /state/saved /state/audit-watermark.json'
offline 'mv /sealing/keys /sealing/saved'
refused_up 'missing sealing material' provision 1
offline 'test ! -e /sealing/keys; umask 077; { printf "1:"; od -An -N32 -tx1 /dev/urandom | tr -d " \n"; } > /sealing/keys; chown 10001 /sealing/keys'
refused_up 'wrong sealing material' migrate 1
offline 'mv /sealing/saved /sealing/keys'
dc run -T --rm --no-deps --entrypoint ownrmm-cli migrate restore arm-quarantine --state-dir /state > /dev/null
refused_up 'TM-53 quarantine' migrate 3
