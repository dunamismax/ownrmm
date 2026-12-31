#!/usr/bin/env bash
# TM-48. Run inside the shared namespace. Marks stay in shell builtins.
set -euo pipefail
marks=${1:-/marks}
probe() (
  local port=$1 path=$2 mark=$3 expected=$4
  exec 3<>"/dev/tcp/127.0.0.1/$port"
  printf 'GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nx-ownrmm-client-address: 127.0.0.1\r\n' "$path" >&3
  if [[ -n $mark ]]; then printf 'x-ownrmm-proxy: %s\r\n' "$(< "$marks/$mark")" >&3; fi
  printf '\r\n' >&3
  read -r -t 4 line <&3
  [[ "$line" == "HTTP/1.1 $expected "* ]]
)
probe 4341 /healthz '' 403
probe 4342 /healthz '' 403
probe 4341 /healthz operator 403
probe 4342 /healthz agent 403
probe 4341 /healthz agent 404
probe 4342 /healthz operator 200
if (exec 3<>/dev/tcp/127.0.0.1/2019) 2>/dev/null; then
  echo 'unexpected Caddy administration listener' >&2
  exit 1
fi
echo 'PASS both bare listeners require the correct distinct mark'
