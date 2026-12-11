#!/usr/bin/env bash
# Shared shell glue for deploying the ownrmm.com site on ubuntu-vm. Sourced by
# prepare.sh, cutover.sh and try-fragment.sh; README.md says how they fit. The
# flow is the host's web platform contract (docs/web-platform.md in the owner's
# ubuntu-vm-backup repository): build and test outside the lock, then stage,
# check, switch and verify inside it. Fix forward only.
# shellcheck shell=bash disable=SC2034
set -Eeuo pipefail

HOST=ownrmm.com
SRV=/srv/www/ownrmm.com
# The site is static: Caddy serves $SRV/current/build from disk. No unit, no
# port, no database and no settings in /etc/web-apps.
FRAGMENT=ownrmm.com
SITE=/etc/caddy/sites/$FRAGMENT.caddy
# Node 26 from the platform path, for the smoke check. Builds use the
# /usr/local/bin/node-26 wrapper, which also puts pnpm on PATH.
NODE=/opt/node-26/bin/node
NODE_VERSION=26.13.1
# The prepared release inside a candidate directory.
RELEASE_DIR=release

die() {
  echo "ERROR: $*" >&2
  exit 1
}
step() { printf '\n== %s\n' "$*"; }

# Privileged steps run only inside the host-wide lock, as descriptor 9.
require_lock() {
  [[ $EUID == 0 ]] || die 'run as root through /usr/local/sbin/with-deploy-lock'
  [[ $(readlink /proc/$$/fd/9) == /run/web-deploy/lock ]] || die 'the shared deploy lock must be descriptor 9'
  flock -n 9 || die 'the shared deploy lock is not held'
}

# What this deploy must never change: other sites, every unit, and the shared
# Caddy setup.
preserved() {
  sha256sum /etc/caddy/Caddyfile /usr/local/lib/caddy/caddy
  find /etc/caddy/sites -maxdepth 1 -type f ! -name "$FRAGMENT.caddy" -print0 | sort -z | xargs -0 -r sha256sum
  find /etc/systemd/system -maxdepth 1 -type f -name '*.service' -print0 | sort -z | xargs -0 -r sha256sum
  find /srv/www -mindepth 2 -maxdepth 2 -name current ! -path "$SRV/current" -printf '%p -> %l\n' | sort
}

# Any file in a release that is, or exists only for, a script. The site ships
# none (D-8); its build already fails on one, and this checks what is staged.
scripts_in() {
  find "$1" -type f \( -iname '*.js' -o -iname '*.mjs' -o -iname '*.cjs' -o -iname '*.map' -o -iname '*.wasm' \) -print
}
