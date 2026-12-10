#!/usr/bin/env bash
set -euo pipefail

# Installs actionlint for CI's Linux runner: one pinned release, from the
# project's own GitHub releases, refused unless its SHA-256 is the one written
# here. Both values were read from the release on 2026-12-10; change them together.
#
#   scripts/ci-install-actionlint.sh DIRECTORY    leaves DIRECTORY/actionlint
#
# On a developer's machine, install actionlint however you like (for example
# `brew install actionlint`); the workflows only need it to pass.

VERSION="1.7.12"
SHA256_LINUX_AMD64="8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

[[ $# -eq 1 ]] || fail "usage: $0 DIRECTORY"
dest="$1"
[[ "$(uname -s)-$(uname -m)" == "Linux-x86_64" ]] || fail "this script holds a checksum for Linux x86_64 only"

archive="actionlint_${VERSION}_linux_amd64.tar.gz"
mkdir -p "$dest"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --output "$dest/$archive" \
  "https://github.com/rhysd/actionlint/releases/download/v${VERSION}/${archive}"
echo "${SHA256_LINUX_AMD64}  $dest/$archive" | sha256sum --check --strict -
tar -xzf "$dest/$archive" -C "$dest" actionlint
rm "$dest/$archive"
"$dest/actionlint" -version
