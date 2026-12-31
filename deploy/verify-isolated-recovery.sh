#!/usr/bin/env bash
# P1.9b and MT-323.5 use one recovery path. The synthetic source advances its
# watermark after backup. The verified restore must latch on that watermark,
# separately from the fresh-host latch, then pass the withdrawal and login checks.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
unset DATABASE_URL
cargo build -p ownrmm-server -p ownrmm-cli --locked
exec ./deploy/restore-drill.sh --self-contained --run-negative-checks \
  --server-bin target/debug/ownrmm-server --cli-bin target/debug/ownrmm-cli
