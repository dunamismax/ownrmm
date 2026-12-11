#!/usr/bin/env bash
# Build and test origin/main as the checkout's owner, outside the deploy lock
# (step 1 of the deploy flow; README.md). It never touches anything live, and it
# prints the exact cutover command.
#
#   deploy/site/prepare.sh
#
# Run it on ubuntu-vm as sawyer, from a checkout of the repository
# (~/github/ownrmm) whose HEAD is origin/main.
set -Eeuo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=deploy/site/common.sh
source "$repo/deploy/site/common.sh"
[[ $EUID != 0 ]] || die 'prepare as the checkout owner, not root'
[[ -z $(git -C "$repo" status --porcelain) ]] || die 'the checkout has changes; commit or remove them first'
git -C "$repo" fetch --quiet origin
commit=$(git -C "$repo" rev-parse HEAD)
[[ $commit == "$(git -C "$repo" rev-parse origin/main)" ]] || die "$commit is not origin/main; pull or push first"
candidate=$HOME/web-work/$HOST-$commit
[[ ! -e $candidate ]] || die "$candidate exists; remove it to prepare again"
mkdir -p "$candidate/src"

step "Build and test $commit in $candidate"
# The whole repository, so that the release can carry deploy/site/ and the
# cutover runs the scripts of the commit it deploys.
git -C "$repo" archive "$commit" | tar -x -C "$candidate/src"
cd "$candidate/src/site"
[[ $(cat .node-version) == "$NODE_VERSION" ]] || die ".node-version is not $NODE_VERSION"
node-26 pnpm install --frozen-lockfile
node-26 pnpm run check
node-26 pnpm run lint
node-26 pnpm run test
node-26 pnpm run build

# A free port for the reference server, outside the platform's table and its
# 4400-4499 range for release candidates.
free_port() {
  local port
  for _ in {1..50}; do
    port=$((20000 + RANDOM % 20000))
    ss -Hltn "sport = :$port" | grep -q . || {
      echo "$port"
      return 0
    }
  done
  die 'no free port for the reference server'
}

# The browser tests against the build: WCAG 2.2 AA in both colour schemes, the
# policy, the headers, and the smoke check itself. Chromium only, which is the
# browser the host has; CI runs all five projects on every push.
E2E_PORT=$(free_port) CI=1 node-26 pnpm exec playwright test --project chromium

# What the live check compares: the commit, served as /version.txt.
printf '%s\n' "$commit" > build/version.txt
smoke_port=$(free_port)
PORT=$smoke_port "$NODE" scripts/serve-build.js > /dev/null &
smoke_pid=$!
trap 'kill "$smoke_pid" 2> /dev/null || true' EXIT
"$NODE" scripts/smoke.js "http://127.0.0.1:$smoke_port" --revision "$commit" --wait 20
kill "$smoke_pid"
wait "$smoke_pid" 2> /dev/null || true
trap - EXIT

step 'Assemble the release'
# REVISION, the built site, and deploy/ (the Caddy fragment and these scripts,
# as the release was deployed with them). No node_modules: nothing runs.
release=$candidate/$RELEASE_DIR
mkdir -p "$release"
printf '%s\n' "$commit" > "$release/REVISION"
cp -a build "$release/build"
cp -a "$candidate/src/deploy/site" "$release/deploy"
[[ -z $(find "$release" -type l -print) ]] || die 'the release must hold no symbolic link'
[[ -z $(scripts_in "$release/build") ]] || die 'the built site holds a script'
(cd "$release" && find . -type f -print0 | sort -z | xargs -0 sha256sum) > "$candidate/release.sha256"
printf '%s\n' "$commit" > "$candidate/COMMIT"
printf '\nCandidate prepared: %s\nCommit: %s\n' "$candidate" "$commit"
printf 'Deploy (as root): /usr/local/sbin/with-deploy-lock %s/deploy/site/cutover.sh %s\n' "$candidate/src" "$candidate"
