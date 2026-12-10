#!/usr/bin/env bash
set -euo pipefail

# Installs sqlx-cli for `scripts/sqlx-prepare.sh --check`, at the version of sqlx
# that Cargo.lock pins, so that the tool and the library it checks never differ
# and no workflow names a version. It is built from crates.io with only the
# PostgreSQL driver and no TLS backend: CI's database is on localhost.
#
#   scripts/ci-install-sqlx-cli.sh
#
# The binaries land in ~/.cargo/bin, which CI caches with the crates; a cached
# one of the right version is kept. On a developer's machine the same command
# works, and so does any sqlx-cli of the same minor version.

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

version="$(awk '
  $0 == "[[package]]" { in_sqlx = 0 }
  $0 == "name = \"sqlx\"" { in_sqlx = 1 }
  in_sqlx && $1 == "version" { gsub(/"/, "", $3); print $3; exit }
' "$root/Cargo.lock")"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "ERROR: could not read the version of sqlx from Cargo.lock" >&2
  exit 1
fi

installed="$(cargo sqlx --version 2>/dev/null | awk '{ print $NF }' || true)"
if [[ "$installed" == "$version" ]]; then
  echo "sqlx-cli $version is already installed"
  exit 0
fi

cargo install sqlx-cli --version "=$version" --locked --no-default-features --features postgres
installed="$(cargo sqlx --version | awk '{ print $NF }')"
if [[ "$installed" != "$version" ]]; then
  echo "ERROR: installed sqlx-cli $installed, wanted $version" >&2
  exit 1
fi
echo "sqlx-cli $installed"
