#!/usr/bin/env bash
# TM-76. Called inside the isolated service, in the root of a fresh export.
set -Eeuo pipefail
[[ $EUID != 0 && $(id -un) == web-build ]] || exit 1
[[ $# == 1 && $1 =~ ^[a-f0-9]{40}$ ]] || exit 1
commit=$1
work=/var/lib/web-build/work/ownrmm.com-$commit
[[ $HOME == "$work/home" && $(pwd -P) == "$work/src" && ! -e .git ]] || exit 1
# shellcheck source=deploy/site/common.sh
source deploy/site/common.sh
cd site
[[ $(cat .node-version) == "$NODE_VERSION" && $(node-26 node --version) == "v$NODE_VERSION" ]] || die 'wrong Node version'
[[ $(node-26 pnpm --version) == 12.18.0 ]] || die 'wrong pnpm version'
export PLAYWRIGHT_BROWSERS_PATH="$HOME/browsers"
mkdir -m 700 "$PLAYWRIGHT_BROWSERS_PATH"
node-26 pnpm install --frozen-lockfile
node-26 pnpm run check
node-26 pnpm run lint
node-26 pnpm run test
node-26 pnpm run build

# A free port for the reference server, outside the platform's table and its
# 4400-4499 range for release candidates.
free_port() {
  local port listeners
  for _ in {1..50}; do
    port=$((20000 + RANDOM % 20000))
    listeners=$(ss -Hltn "sport = :$port") || die 'cannot check ports'
    if [[ -z $listeners ]]; then
      echo "$port"
      return 0
    fi
  done
  die 'no free port for the reference server'
}

# Only the locked user-space headless shell in this work directory.
node-26 pnpm exec playwright install --only-shell --no-remove chromium
browser_port=$(free_port)
E2E_PORT=$browser_port CI=1 node-26 pnpm exec playwright test --project chromium

# What the live check compares: the commit, served as /version.txt.
printf '%s\n' "$commit" > build/version.txt
smoke_port=$(free_port)
PORT=$smoke_port node-26 node scripts/serve-build.js > /dev/null &
smoke_pid=$!
trap 'kill "$smoke_pid" 2> /dev/null || true' EXIT
node-26 node scripts/smoke.js "http://127.0.0.1:$smoke_port" --revision "$commit" --wait 20
kill "$smoke_pid"
wait "$smoke_pid" 2> /dev/null || true
trap - EXIT

# No deploy controls, package tree or executable instructions in the handoff.
bad=$(find build \( ! -type d ! -type f \) -o -iname '*.js' -o -iname '*.mjs' -o -iname '*.cjs' \
  -o -iname '*.map' -o -iname '*.wasm' -o -iname '*.json')
[[ -z $bad ]] || die 'unexpected link, script, data or special file'
mkdir "$work/release"
printf '%s\n' "$commit" > "$work/release/REVISION"
mv build "$work/release/build"
