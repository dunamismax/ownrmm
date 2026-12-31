#!/usr/bin/env bash
# TM-62. Allow DNS names only before any Caddyfile environment substitution.
set -euo pipefail
valid_name() {
  local label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
  [[ ${#1} -le 253 && $1 =~ ^($label\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$ ]]
}
if ! valid_name "$KIT_AGENT" || ! valid_name "$KIT_OPERATOR" || [[ $KIT_AGENT == "$KIT_OPERATOR" ]]; then
  echo 'kit: expected distinct lowercase DNS names' >&2
  exit 1
fi
# The namespace exists before serve. No proxy listener until the marked health check passes.
healthy() (
  exec 3<>/dev/tcp/127.0.0.1/4342 || exit 1
  printf 'GET /healthz HTTP/1.1\r\nHost: %s\r\nx-ownrmm-proxy: %s\r\nx-ownrmm-client-address: 127.0.0.1\r\nConnection: close\r\n\r\n' \
    "$KIT_OPERATOR" "$(< /marks/operator)" >&3 || exit 1
  read -r -t 2 line <&3 && [[ $line == 'HTTP/1.1 200 '* ]]
)
deadline=$((SECONDS + 60))
until healthy 2>/dev/null; do
  ((SECONDS < deadline)) || { echo 'kit: server readiness timed out' >&2; exit 1; }
  sleep 1
done
exec caddy run --config /etc/caddy/Caddyfile
