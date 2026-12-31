#!/usr/bin/env bash
# Constants shared by the isolated build and the local fragment check.
# shellcheck shell=bash disable=SC2034
set -Eeuo pipefail

HOST=ownrmm.com
SRV=/srv/www/ownrmm.com
FRAGMENT=ownrmm.com
NODE_VERSION=26.13.1

die() {
  echo "ERROR: $*" >&2
  exit 1
}
