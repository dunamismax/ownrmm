#!/usr/bin/env bash
# TM-61, TM-69. Run as the builder, before root installs a reviewed release.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $EUID != 0 ]] || { echo 'kit: build as an unprivileged user' >&2; exit 1; }
umask 022
out=$PWD/target/native-kit
mkdir -p target
mkdir "$out" "$out/deploy"
export SQLX_OFFLINE=true
cargo build --locked --release -p ownrmm-server -p ownrmm-cli --message-format=json-render-diagnostics > target/kit-build.jsonl
cp target/release/ownrmm-{server,cli} "$out/"
scripts/third-party-notices.sh --build-log target/kit-build.jsonl --target "$(rustc -vV | sed -n 's/^host: //p')" \
  --program 'ownrmm-server and ownrmm-cli' --out "$out/THIRD-PARTY-NOTICES.txt"
(
  cd deploy/docker/caddy
  export GOTOOLCHAIN=local CGO_ENABLED=0
  go build -mod=readonly -trimpath -o "$out/caddy" .
  go mod verify
  ../proxy-notices.sh > "$out/CADDY-NOTICES.txt"
  "$out/caddy" list-modules | grep -Fx http.handlers.rate_limit
)
(cd web && pnpm install --frozen-lockfile && pnpm run build)
cp -R web/build "$out/"
cp LICENSE licenses/docker/*.txt "$out/"
cp deploy/run-server.sh deploy/docker/{native-start.sh,test-marks.sh,doctor.py} "$out/deploy/"
# Preserve the kit routes, including both file marks. Bind only the local interface.
sed -e '1a\
	default_bind 127.0.0.1
' -e 's|/marks/|/etc/ownrmm-marks/|g' -e 's|/srv/console|/srv/www/ownrmm-server/current/build|g' \
  deploy/docker/Caddyfile > "$out/Caddyfile"
KIT_AGENT=agent.localhost KIT_OPERATOR=operator.localhost "$out/caddy" adapt --config "$out/Caddyfile" |
  jq -e '[.apps.http.servers[].listen[]] == ["127.0.0.1:443"] and .admin.disabled' >/dev/null
