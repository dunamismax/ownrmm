#!/usr/bin/env bash
# MT-22, TM-34, TM-53, TM-64. Docker exec does not inherit PID 1's secrets.
set -euo pipefail
umask 077
fail() { echo "kit: $1" >&2; exit 1; }
password() {
  local value
  value=$(< "$1/password") || return 1
  [[ $value =~ ^[0-9a-f]{64}$ ]] || return 1
  printf '%s' "$value"
}
web() {
  local value
  value=$(password /web) || fail 'web password unavailable'
  export OWNRMM_DATABASE_URL="postgres://ownrmm_web:$value@db/ownrmm"
}
[[ -s /state/initialized ]] || fail 'state missing'
if [[ -e /state/quarantine.json || -L /state/quarantine.json ]]; then
  echo 'kit: quarantine active' >&2
  exit 3
fi
[[ -s /state/fresh || -s /state/audit-watermark.json ]] || fail 'audit watermark missing'
# TM-66. Shell variables cannot preserve NULs or trailing line breaks.
[[ -f /sealing/keys && ! -L /sealing/keys && -s /sealing/keys && -r /sealing/keys ]] || fail 'sealing file missing or unreadable'
bytes=$(stat -c %s /sealing/keys)
((bytes <= 607)) || fail 'malformed sealing setting'
[[ $(LC_ALL=C tr -cd '0-9a-f:,' < /sealing/keys | wc -c) == "$bytes" ]] || fail 'malformed sealing setting'
OWNRMM_SEALING_KEYS=$(< /sealing/keys)
export OWNRMM_SEALING_KEYS
case "$1" in
  migrate|doctor)
    if [[ $1 == migrate ]]; then rm -f /state/migrated; fi
    value=$(password /migration) || fail 'migration password unavailable'
    export OWNRMM_MIGRATION_DATABASE_URL="postgres://ownrmm_migration:$value@db/ownrmm"
    if [[ $1 == doctor ]]; then
      # Never print row identifiers. Keep at most one fixed diagnosis per failure type.
      if ! ownrmm-cli sealing verify 2>&1 | awk '
        /reason=missing_key_version$/ { missing=1 }
        /reason=decrypt_failed$/ { wrong=1 }
        /OWNRMM_SEALING_KEYS is not valid/ { malformed=1 }
        END {
          if (missing) print "missing sealing version"
          if (wrong) print "sealed value cannot be opened"
          if (malformed) print "malformed sealing setting"
        }'; then
        fail 'migration login or sealing verification failed'
      fi
      if [[ -s /state/fresh ]]; then echo fresh; else echo initialized; fi
      exit 0
    fi
    ownrmm-server migrate
    ownrmm-cli sealing verify > /dev/null
    # A single active start per successful preflight, including after a stop.
    (set -C; echo 1 > /state/migrated)
    ;;
  serve)
    web
    OWNRMM_AGENT_PROXY_SECRET=$(< /marks/agent)
    OWNRMM_OPERATOR_PROXY_SECRET=$(< /marks/operator)
    export OWNRMM_AGENT_PROXY_SECRET OWNRMM_OPERATOR_PROXY_SECRET
    rm /state/migrated || fail 'run the migration service first'
    rm -f /state/fresh
    exec ownrmm-server serve
    ;;
  bootstrap)
    web
    exec ownrmm-cli "$@"
    ;;
  *) fail 'unknown action' ;;
esac
