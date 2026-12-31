#!/usr/bin/env bash
# TM-68. Exercise control flow without changing any Docker project or reading .env.
set -euo pipefail
cd "$(dirname "$0")"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cp start.sh .env.example "$scratch/"
cd "$scratch"
cp .env.example .env
cat > docker <<'SH'
#!/usr/bin/env bash
set -eu
[[ $1 == compose && $COMPOSE_FILE == compose.yaml && $COMPOSE_PROJECT_NAME == ownrmm ]]
echo "$2" >> calls
case "$2" in
  config)
    if [[ $fixture == wildcard ]]; then sed 's/127.0.0.1/0.0.0.0/' model; else cat model; fi ;;
  ps) if [[ $fixture == running ]]; then echo server; fi ;;
  run) [[ $fixture != migration ]] ;;
  up) if [[ $* != *--wait* && $fixture == partial ]]; then exit 1; fi ;;
  stop) [[ $fixture != stop-error ]] ;;
  exec|build) ;;
  *) exit 1 ;;
esac
SH
cat > doctor.sh <<'SH'
#!/usr/bin/env bash
echo "$1" >> calls
[[ $fixture != "$1" && ( $1 != --after || $fixture != stop-error ) ]]
SH
chmod +x docker doctor.sh
unset COMPOSE_FILE COMPOSE_PROJECT_NAME COMPOSE_ENV_FILES DOCKER_CONTEXT KIT_AGENT KIT_OPERATOR BUILDX_BUILDER BUILDKIT_HOST
export PATH="$scratch:$PATH" DOCKER_HOST=unix:///no-engine fixture
cat > model <<'JSON'
{"name":"ownrmm","services":{"caddy":{"environment":{"KIT_AGENT":"agent.localhost","KIT_OPERATOR":"operator.localhost"},"ports":[{"host_ip":"127.0.0.1","published":"443","target":443,"protocol":"tcp"}]}}}
JSON
expect_failure() {
  fixture=$1
  : > calls
  if ./start.sh > result 2>&1 || [[ $(paste -sd, calls) != "$2" ]]; then
    echo "FAIL unexpected startup sequence for $fixture" >&2
    exit 1
  fi
}
echo '# changed' >> .env
expect_failure names ''
cp .env.example .env
DOCKER_HOST=tcp://unavailable.invalid expect_failure remote ''
COMPOSE_FILE=other.yaml expect_failure override ''
BUILDX_BUILDER=other expect_failure builder ''
expect_failure wildcard 'config'
expect_failure running 'config,ps'
expect_failure migration 'config,ps,build,up,run'
expect_failure --before 'config,ps,build,up,run,--before'
expect_failure partial 'config,ps,build,up,run,--before,up,stop,ps'
expect_failure --after 'config,ps,build,up,run,--before,up,exec,--after,stop,ps'
expect_failure stop-error 'config,ps,build,up,run,--before,up,exec,--after,stop'
grep -Fq 'could not verify shutdown' result
echo 'PASS eleven startup refusals including partial startup and live doctor cleanup'
