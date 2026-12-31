#!/usr/bin/env bash
# TM-68. Dedicated local installation only. Keep the same model through cleanup.
set -euo pipefail
cd "$(dirname "$0")"
fail() { echo "kit: $1" >&2; exit 1; }
if [[ $# != 0 || ! -f .env || -L .env ]] || ! cmp -s .env.example .env; then
  fail 'copy the unchanged local .env.example to .env'
fi
[[ -z ${COMPOSE_FILE:-}${COMPOSE_ENV_FILES:-}${COMPOSE_PROJECT_NAME:-}${KIT_AGENT:-}${KIT_OPERATOR:-}${BUILDX_BUILDER:-}${BUILDKIT_HOST:-} ]] ||
  fail 'unset Compose, builder and origin overrides'
export COMPOSE_FILE=compose.yaml COMPOSE_PROJECT_NAME=ownrmm
endpoint=${DOCKER_HOST:-}
if [[ -z $endpoint || -n ${DOCKER_CONTEXT:-} ]]; then
  endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
fi
[[ $endpoint == unix://* ]] || fail 'use a local Docker socket'
unset DOCKER_CONTEXT
export DOCKER_HOST="$endpoint" BUILDX_BUILDER=default
docker compose config --format json | jq -e '
  .name == "ownrmm" and
  (.services | [to_entries[] | select(.value.ports) | .key] == ["caddy"]) and
  (.services.caddy | .environment.KIT_AGENT == "agent.localhost" and
    .environment.KIT_OPERATOR == "operator.localhost" and
    (.ports | length == 1 and .[0].host_ip == "127.0.0.1" and
      .[0].published == "443" and .[0].target == 443 and .[0].protocol == "tcp"))
' >/dev/null || fail 'expected loopback-only local example'
running=$(docker compose ps --services --status running)
[[ -z $running ]] || fail 'stop the existing project before starting'
docker compose build --quiet
docker compose up --no-build -d --wait --wait-timeout 90 db
docker compose run --rm --no-deps -T migrate
./doctor.sh --before

close_on_error() {
  local status=$? left
  trap - EXIT INT TERM HUP
  if ! docker compose stop -t 60 server caddy ||
    ! left=$(docker compose ps --services --status running server caddy) || [[ -n $left ]]; then
    fail 'could not verify shutdown, keep the host isolated and stop the project'
  fi
  exit "$status"
}
trap close_on_error EXIT
trap 'exit 1' INT TERM HUP
docker compose up --no-build -d
deadline=$((SECONDS + 65))
until docker compose exec -T caddy bash -c 'exec 3<>/dev/tcp/127.0.0.1/443' 2>/dev/null; do
  ((SECONDS < deadline)) || fail 'HTTPS readiness timed out'
  sleep 1
done
./doctor.sh --after
trap - EXIT INT TERM HUP
