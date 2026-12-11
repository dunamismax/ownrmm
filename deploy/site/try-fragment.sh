#!/usr/bin/env bash
# Serves site/build through ownrmm.com.caddy with a Caddy on this machine, and
# runs the site's smoke check against it, before a changed fragment goes near
# the host. Plain HTTP on loopback: the names become two local ports and the
# root becomes site/build; every other line is the fragment as it ships.
#
#   deploy/site/try-fragment.sh        after `pnpm build` in site/
#
# Needs `caddy` (the host runs 2.11.9) and Node. Nothing is installed or left
# running. What only the public server does (certificates, the redirect from
# http://) is checked by the deploy itself.
set -Eeuo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=deploy/site/common.sh
source "$repo/deploy/site/common.sh"
command -v caddy > /dev/null || die 'caddy is not installed'
[[ -f $repo/site/build/index.html ]] || die 'no site/build: run pnpm build in site/ first'

port() {
  local port
  for _ in {1..50}; do
    port=$((20000 + RANDOM % 20000))
    if ! (echo > "/dev/tcp/127.0.0.1/$port") 2> /dev/null; then
      echo "$port"
      return 0
    fi
  done
  die 'no free port'
}
apex=$(port)
www=$(port)
[[ $apex != "$www" ]] || www=$((apex + 1))

scratch=$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-fragment.XXXXXX")
caddy_pid=
cleanup() {
  [[ -z $caddy_pid ]] || kill "$caddy_pid" 2> /dev/null || true
  rm -rf "$scratch"
}
trap cleanup EXIT

sed -e "s|^www\.$HOST {|http://127.0.0.1:$www {|" \
  -e "s|^$HOST {|http://127.0.0.1:$apex {|" \
  -e "s|redir https://$HOST{uri}|redir http://127.0.0.1:$apex{uri}|" \
  -e "s|root \* $SRV/current/build|root * $repo/site/build|" \
  "$repo/deploy/site/$FRAGMENT.caddy" > "$scratch/site.caddy"
grep -q "127.0.0.1:$apex {" "$scratch/site.caddy" || die 'the fragment no longer names the apex as this script expects'
grep -q "root \* $repo/site/build" "$scratch/site.caddy" || die 'the fragment no longer names its root as this script expects'
printf '{\n\tadmin off\n\tauto_https off\n\tpersist_config off\n}\nimport %s/site.caddy\n' "$scratch" > "$scratch/Caddyfile"
caddy validate --config "$scratch/Caddyfile" --adapter caddyfile > "$scratch/validate.log" 2>&1 || {
  cat "$scratch/validate.log" >&2
  die 'caddy refused the fragment'
}
caddy run --config "$scratch/Caddyfile" --adapter caddyfile > "$scratch/caddy.log" 2>&1 &
caddy_pid=$!

node "$repo/site/scripts/smoke.js" "http://127.0.0.1:$apex" --wait 10

# The two checks of --public that plain HTTP on loopback can make.
etag=$(curl -fsS -o /dev/null -D - "http://127.0.0.1:$apex/" | tr -d '\r' | awk 'tolower($1) == "etag:" { print $2 }')
[[ -n $etag ]] || die 'the home page has no ETag'
# Lower case with tr, not ${x,,}: the Mac's own bash is 3.2.
revalidated=$(curl -sS -o /dev/null -D - -H "If-None-Match: $etag" "http://127.0.0.1:$apex/" | tr -d '\r' | tr '[:upper:]' '[:lower:]')
[[ $revalidated == 'http/1.1 304 '* ]] || die 'a conditional request is not a 304'
[[ $revalidated == *"content-security-policy: default-src 'none';"* ]] || die 'a 304 lacks the policy'
location=$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' "http://127.0.0.1:$www/a/path?q=1")
[[ $location == "301 http://127.0.0.1:$apex/a/path?q=1" ]] || die "www answered $location"
echo "The fragment serves site/build as the smoke check expects, revalidates with a 304, and redirects www."
