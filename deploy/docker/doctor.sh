#!/usr/bin/env bash
# TM-65..66. Compose reads its own configuration. Never source .env.
set -euo pipefail
cd "$(dirname "$0")"
command -v python3 >/dev/null || { echo 'doctor: Python 3 is required' >&2; exit 1; }
unset SSLKEYLOGFILE
exec python3 -IB doctor.py "$@"
