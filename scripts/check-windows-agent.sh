#!/usr/bin/env bash
set -euo pipefail

# Fast local Windows compile & clippy check for `ownrmm-agent` and its crates
# on macOS or Linux, before pushing to Windows CI.
#
# What this catches in seconds without a Windows host or linker:
#   - Every `#[cfg(windows)]` syntax, type, trait, borrow, dead-code and clippy
#     `-D warnings` error across `ownrmm-proto`, `ownrmm-policy`,
#     `ownrmm-agent-core`, and `ownrmm-agent` (both binary and `--all-targets`
#     including `src/os/windows/` and `tests.rs`), with default features and
#     with `--features dev-ca`.
#
# How it works:
#   `aws-lc-sys` ships pre-generated Rust bindings for `x86_64-pc-windows-msvc`,
#   so metadata/clippy checking needs no Windows C compiler or NASM. Using
#   Cargo's native `[target.<triple>.<links>]` build-script override skips only
#   `aws-lc-sys`'s C build script while keeping full Cargo dependency resolution
#   and clippy linting intact.
#
# What still requires native Windows (CI's `Rust gate (Windows)` / `Agent build`
# and Windows 10/11/Server lab VMs):
#   - Compiling `aws-lc-sys` C/assembly with MSVC + NASM (`Q-92`).
#   - Linking `ownrmm-agent.exe` (`+crt-static`) and checking PE headers/imports.
#   - Running Windows unit/integration tests and live `LocalSystem` lab checks.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGET="x86_64-pc-windows-msvc"

die() {
  echo "ERROR: $*" >&2
  exit 1
}

usage() {
  cat << 'EOF'
Usage: scripts/check-windows-agent.sh [--help]

Type-checks and runs `cargo clippy --all-targets -- -D warnings` for
`ownrmm-proto`, `ownrmm-policy`, `ownrmm-agent-core`, and `ownrmm-agent`
(default features and `--features dev-ca`) targeting `x86_64-pc-windows-msvc`
from macOS or Linux.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
elif [[ $# -gt 0 ]]; then
  die "unknown argument: $1 (try --help)"
fi

command -v cargo > /dev/null 2>&1 || die "cargo not found in PATH"
command -v rustup > /dev/null 2>&1 || die "rustup not found in PATH"
command -v jq > /dev/null 2>&1 || die "jq not found in PATH"

if ! rustup target list --installed | grep -qx "$TARGET"; then
  die "Rust target '$TARGET' is not installed; run: rustup target add $TARGET"
fi

aws_lc_links="$(
  cargo metadata --locked --format-version 1 \
    | jq -r '.packages[] | select(.name == "aws-lc-sys") | .links // empty' \
    | head -n 1
)"
[[ -n "$aws_lc_links" ]] || die "could not determine 'links' key for aws-lc-sys from cargo metadata"
[[ "$aws_lc_links" =~ ^[A-Za-z0-9_]+$ ]] || die "unexpected aws-lc-sys links value: $aws_lc_links"

cfg_override="target.${TARGET}.${aws_lc_links}.rustc-cfg=[\"x86_64_pc_windows_msvc\"]"
inc_override="target.${TARGET}.${aws_lc_links}.include=\"\""

echo "Checking Windows target (${TARGET}) for ownrmm-proto, ownrmm-policy, ownrmm-agent-core, ownrmm-agent (all targets)..."
SQLX_OFFLINE=true cargo clippy \
  --config "$cfg_override" \
  --config "$inc_override" \
  -p ownrmm-proto \
  -p ownrmm-policy \
  -p ownrmm-agent-core \
  -p ownrmm-agent \
  --all-targets \
  --locked \
  --target "$TARGET" \
  -- -D warnings

echo "Checking Windows target (${TARGET}) for ownrmm-agent --features dev-ca (all targets)..."
SQLX_OFFLINE=true cargo clippy \
  --config "$cfg_override" \
  --config "$inc_override" \
  -p ownrmm-agent \
  --features dev-ca \
  --all-targets \
  --locked \
  --target "$TARGET" \
  -- -D warnings

echo "Checking Windows target (${TARGET}) for ownrmm-agent --no-default-features --features dev-ca (all targets)..."
SQLX_OFFLINE=true cargo clippy \
  --config "$cfg_override" \
  --config "$inc_override" \
  -p ownrmm-agent \
  --no-default-features \
  --features dev-ca \
  --all-targets \
  --locked \
  --target "$TARGET" \
  -- -D warnings

echo "Checking Windows target (${TARGET}) for ownrmm-agent --features dev-ca,dev-release-key (all targets)..."
SQLX_OFFLINE=true cargo clippy \
  --config "$cfg_override" \
  --config "$inc_override" \
  -p ownrmm-agent \
  --features dev-ca,dev-release-key \
  --all-targets \
  --locked \
  --target "$TARGET" \
  -- -D warnings

echo "Windows agent clippy check passed (${TARGET}; note: aws-lc-sys C build, linking, and runtime tests still run on Windows CI and lab VMs)."
