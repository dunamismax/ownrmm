#!/usr/bin/env bash
# Exec wrapper for ownrmm-server under systemd (or local rehearsal).
# Bridges the host provisioning tool's DATABASE_URL (from web.env) into
# OWNRMM_DATABASE_URL in memory so there is never a second password file that
# can drift and no secret ever appears on a command line (P1.9a, P1.9c).
set -euo pipefail

if [[ -z "${OWNRMM_DATABASE_URL:-}" && -n "${DATABASE_URL:-}" ]]; then
  export OWNRMM_DATABASE_URL="$DATABASE_URL"
fi
unset DATABASE_URL PGPASSWORD PGHOST PGPORT PGDATABASE PGUSER

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/../ownrmm-server" "$@"
