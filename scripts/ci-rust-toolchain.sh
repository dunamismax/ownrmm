#!/usr/bin/env bash
set -euo pipefail

# Installs the Rust toolchain that rust-toolchain.toml pins, with the components
# it lists, and checks that this is the toolchain `cargo` will use. CI runs it on
# every runner; the version is written in rust-toolchain.toml and nowhere else.
#
#   scripts/ci-rust-toolchain.sh [TARGET...]    also adds each target triple
#
# On a developer's machine `rustup` does the same on the first `cargo` command,
# so nobody needs to run this by hand.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

pinned="$(sed -n 's/^channel = "\([0-9][0-9.]*\)"$/\1/p' rust-toolchain.toml)"
[[ -n "$pinned" ]] || fail "rust-toolchain.toml names no exact channel"

# With no toolchain named, rustup installs the one the file in this directory pins.
rustup toolchain install --no-self-update
for target in "$@"; do
  rustup target add "$target"
done

for tool in rustc cargo; do
  got="$("$tool" --version)"
  echo "$got"
  [[ "$got" == "$tool $pinned "* ]] || fail "$tool is '$got', but rust-toolchain.toml pins $pinned"
done
cargo fmt --version
cargo clippy --version
