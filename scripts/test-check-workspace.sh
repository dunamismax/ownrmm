#!/usr/bin/env bash
set -euo pipefail

# Proves scripts/check-workspace.sh fails when it should. Each case copies the
# workspace to a scratch directory, breaks one rule there, and expects the
# check to fail with the message for that rule. A few cases break nothing and
# expect a pass, so a check that refuses everything is caught too.
#
# Third-party crates are stood in for by empty local crates of the same name
# (the checks go by name), so the whole test runs offline in a few seconds and
# never touches the real workspace.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK="$ROOT/scripts/check-workspace.sh"
SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-check-workspace.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT

WORK=""
cases=0
failures=0

# Starts a case: a fresh copy of the workspace, without build output.
new_case() {
  cases=$((cases + 1))
  WORK="$SCRATCH/case-$cases"
  mkdir -p "$WORK"
  cp "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$ROOT/clippy.toml" "$ROOT/rust-toolchain.toml" "$WORK/"
  cp -R "$ROOT/crates" "$WORK/crates"
  mkdir -p "$WORK/deploy"
  cp "$ROOT"/deploy/*.sh "$WORK/deploy/"
}

# Adds one line to a table of a crate's manifest, creating the table if needed.
add_dep() {
  local manifest="$WORK/crates/$1/Cargo.toml" header="$2" line="$3"
  if grep -Fxq -- "$header" "$manifest"; then
    awk -v h="$header" -v l="$line" '{ print } $0 == h { print l }' "$manifest" > "$manifest.new"
    mv "$manifest.new" "$manifest"
  else
    printf '\n%s\n%s\n' "$header" "$line" >> "$manifest"
  fi
}

# Adds one line to the root [workspace.dependencies].
add_workspace_dep() {
  awk -v l="$1" '{ print } $0 == "[workspace.dependencies]" { print l }' "$WORK/Cargo.toml" > "$WORK/Cargo.toml.new"
  mv "$WORK/Cargo.toml.new" "$WORK/Cargo.toml"
}

# Creates an empty local crate standing in for a third-party crate of that name.
# A crate the workspace already pins (sqlx and tokio, from P0.6; p256 and rsa,
# from P1.2n) is used as it is: a second declaration would be a duplicate key,
# and the real crate proves more than a stand-in.
fake_crate() {
  local name="$1"
  if grep -Eq "^$name = " "$WORK/Cargo.toml"; then
    return 0
  fi
  mkdir -p "$WORK/fake/$name/src"
  printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n' "$name" > "$WORK/fake/$name/Cargo.toml"
  printf '//! A stand-in.\n' > "$WORK/fake/$name/src/lib.rs"
  add_workspace_dep "$name = { path = \"fake/$name\" }"
}

relock() {
  (cd "$WORK" && cargo generate-lockfile --offline --quiet)
}

run_check() {
  OWNRMM_WORKSPACE_ROOT="$WORK" "$CHECK" 2>&1
}

expect_pass() {
  local label="$1" output
  if output="$(run_check)"; then
    echo "ok    passes: $label"
  else
    failures=$((failures + 1))
    echo "FAIL  should pass: $label"
    printf '      %s\n' "${output//$'\n'/$'\n'      }"
  fi
}

expect_fail() {
  local label="$1" fragment="$2" output
  if output="$(run_check)"; then
    failures=$((failures + 1))
    echo "FAIL  should be refused: $label"
  elif ! grep -Fq -- "$fragment" <<< "$output"; then
    failures=$((failures + 1))
    echo "FAIL  refused for the wrong reason: $label (wanted '$fragment')"
    printf '      %s\n' "${output//$'\n'/$'\n'      }"
  else
    echo "ok    refused: $label"
  fi
}

new_case
expect_pass "the workspace as it is"

new_case
mkdir -p "$WORK/crates/ownrmm-extra/src"
sed 's/^name = "ownrmm-db"$/name = "ownrmm-extra"/' "$WORK/crates/ownrmm-db/Cargo.toml" > "$WORK/crates/ownrmm-extra/Cargo.toml"
expect_fail "an eighth crate" "A new crate needs the owner's approval"

new_case
# Loosens a pin the workspace really has, so the case needs nothing the lockfile lacks.
sed 's/^serde_json = "=[0-9.]*"$/serde_json = "1"/' "$WORK/Cargo.toml" > "$WORK/Cargo.toml.new"
mv "$WORK/Cargo.toml.new" "$WORK/Cargo.toml"
grep -Fxq 'serde_json = "1"' "$WORK/Cargo.toml" || {
  echo "ERROR: the root Cargo.toml no longer pins serde_json on a line of its own; give this case another crate" >&2
  exit 1
}
expect_fail "a third-party crate that is not pinned exactly" "at an exact version"

new_case
add_dep ownrmm-policy '[dependencies]' 'serde = "=1.0.0"'
expect_fail "a dependency declared outside [workspace.dependencies]" "is taken with 'name.workspace = true'"

new_case
add_dep ownrmm-agent-core '[dependencies]' 'ownrmm-db.workspace = true'
relock
expect_fail "the agent core depending on the database layer" "the agent never links the database layer or the server"

new_case
fake_crate sqlx
add_dep ownrmm-agent '[dev-dependencies]' 'sqlx.workspace = true'
relock
expect_fail "the agent reaching sqlx through a dev dependency" "the agent never links the database layer or the server"

new_case
fake_crate native-tls
add_dep ownrmm-agent "[target.'cfg(windows)'.dependencies]" 'native-tls.workspace = true'
relock
expect_fail "the agent linking an operating system's TLS stack on Windows only" "never uses the operating system's TLS stack or trust store"

new_case
add_dep ownrmm-server '[dependencies]' 'ownrmm-agent-core.workspace = true'
relock
expect_fail "the server depending on an agent crate" "nothing on the server side depends on an agent crate"

new_case
add_dep ownrmm-policy '[dependencies]' 'ownrmm-db.workspace = true'
relock
expect_fail "the policy crate depending on the database layer" "ownrmm-policy depends on ownrmm-proto only"

new_case
fake_crate tokio
add_dep ownrmm-proto '[dev-dependencies]' 'tokio.workspace = true'
relock
expect_fail "a pure crate with an async runtime in its tests" "a pure crate has no async runtime"

new_case
fake_crate getrandom
add_dep ownrmm-policy '[build-dependencies]' 'getrandom.workspace = true'
relock
expect_fail "a pure crate reading the system's randomness" "a pure crate is passed its time and randomness"

new_case
fake_crate getrandom
add_dep ownrmm-policy '[dev-dependencies]' 'getrandom.workspace = true'
relock
expect_pass "a pure crate whose tests alone use the system's randomness"

new_case
printf 'pub fn now() -> std::time::Instant {\n    std::time::Instant::now()\n}\n' >> "$WORK/crates/ownrmm-policy/src/lib.rs"
expect_fail "a pure crate reading the clock" "is a pure crate: no file system"

new_case
printf 'pub async fn later() {}\n' >> "$WORK/crates/ownrmm-proto/src/lib.rs"
expect_fail "a pure crate with async code" "is a pure crate: no file system"

new_case
printf '# drift\n' >> "$WORK/crates/ownrmm-policy/clippy.toml"
expect_fail "the two purity clippy.toml files differing" "must be identical to"

new_case
grep -v 'Instant::now' "$WORK/crates/ownrmm-proto/clippy.toml" > "$WORK/crates/ownrmm-proto/clippy.toml.new"
mv "$WORK/crates/ownrmm-proto/clippy.toml.new" "$WORK/crates/ownrmm-proto/clippy.toml"
cp "$WORK/crates/ownrmm-proto/clippy.toml" "$WORK/crates/ownrmm-policy/clippy.toml"
expect_fail "a purity ban removed from both clippy.toml files" "no longer bans"

new_case
fake_crate sqlx
add_dep ownrmm-server '[dependencies]' 'sqlx.workspace = true'
relock
expect_fail "the server depending on sqlx directly" "only ownrmm-db depends on sqlx directly"

# The workspace as it is: ownrmm-db depends on sqlx, and the server and the
# operator tool reach it through ownrmm-db. Before P0.6 this case added sqlx.
new_case
grep -Fxq 'sqlx.workspace = true' "$WORK/crates/ownrmm-db/Cargo.toml" || add_dep ownrmm-db '[dependencies]' 'sqlx.workspace = true'
relock
expect_pass "ownrmm-db depending on sqlx, and the server reaching it through ownrmm-db"

new_case
fake_crate p256
add_dep ownrmm-server '[dependencies]' 'p256.workspace = true'
relock
expect_fail "the server depending on p256 directly" "only ownrmm-db depends on p256 or rsa directly"

new_case
fake_crate rsa
add_dep ownrmm-cli '[dev-dependencies]' 'rsa.workspace = true'
relock
expect_fail "the operator tool depending on rsa directly, in its tests" "only ownrmm-db depends on p256 or rsa directly"

new_case
fake_crate p256
add_dep ownrmm-agent '[dev-dependencies]' 'p256.workspace = true'
relock
expect_fail "the agent reaching p256 through a dev dependency" "the agent links neither p256, rsa nor what they bring"

new_case
fake_crate rsa
add_dep ownrmm-agent-core "[target.'cfg(windows)'.dependencies]" 'rsa.workspace = true'
relock
expect_fail "the agent core linking rsa on Windows only" "the agent links neither p256, rsa nor what they bring"

# A crate that came in with the two, taken by itself: the name is refused
# whichever crate brings it.
new_case
fake_crate crypto-bigint
add_dep ownrmm-agent '[build-dependencies]' 'crypto-bigint.workspace = true'
relock
expect_fail "the agent reaching a crate that came with p256 and rsa" "the agent links neither p256, rsa nor what they bring"

new_case
fake_crate rsa
add_dep ownrmm-proto '[dev-dependencies]' 'rsa.workspace = true'
relock
expect_fail "a pure crate verifying a signature in its tests" "a pure crate reads a passkey's bytes and verifies no signature"

# In the policy crate's tests, so that the pure crates' rule is what refuses it:
# a normal dependency of ownrmm-policy is in the agent's tree too, and the
# agent's wall would speak first.
new_case
fake_crate ecdsa
add_dep ownrmm-policy '[dev-dependencies]' 'ecdsa.workspace = true'
relock
expect_fail "a pure crate reaching a crate that came with p256 and rsa in its tests" "a pure crate reads a passkey's bytes and verifies no signature"

new_case
fake_crate der
add_dep ownrmm-policy '[dependencies]' 'der.workspace = true'
relock
expect_fail "the agent reaching a crate that came with p256 and rsa through the policy crate" "the agent links neither p256, rsa nor what they bring"

# The workspace as it is: ownrmm-db depends on both, and the server and the
# operator tool reach them through ownrmm-db. A check that refused either
# crate everywhere would fail here.
new_case
for name in p256 rsa; do
  grep -Fxq "$name.workspace = true" "$WORK/crates/ownrmm-db/Cargo.toml" || {
    echo "ERROR: crates/ownrmm-db/Cargo.toml no longer takes $name; this case and the rule it proves need another look" >&2
    exit 1
  }
done
relock
expect_pass "ownrmm-db depending on p256 and rsa, and the server reaching them through ownrmm-db"

new_case
grep -v -e '^\[lints\]$' -e '^workspace = true$' "$WORK/crates/ownrmm-db/Cargo.toml" > "$WORK/crates/ownrmm-db/Cargo.toml.new"
mv "$WORK/crates/ownrmm-db/Cargo.toml.new" "$WORK/crates/ownrmm-db/Cargo.toml"
expect_fail "a crate that does not inherit the workspace lints" "must hold '[lints]' with 'workspace = true'"

new_case
grep -v '^unwrap_used' "$WORK/crates/ownrmm-agent/Cargo.toml" > "$WORK/crates/ownrmm-agent/Cargo.toml.new"
mv "$WORK/crates/ownrmm-agent/Cargo.toml.new" "$WORK/crates/ownrmm-agent/Cargo.toml"
expect_fail "the agent's lint tables drifting from the workspace's" "must repeat the root [workspace.lints.clippy]"

new_case
sed 's/^unsafe_code = "forbid"$/unsafe_code = "deny"/' "$WORK/Cargo.toml" > "$WORK/Cargo.toml.new"
mv "$WORK/Cargo.toml.new" "$WORK/Cargo.toml"
expect_fail "the workspace no longer forbidding unsafe" 'must hold unsafe_code = "forbid"'

new_case
add_dep ownrmm-server '[features]' 'default = ["dev-release-key"]'
expect_fail "the server trusting the development key by default" "its default features turn on dev-release-key"

new_case
add_dep ownrmm-server '[features]' 'default = ["lab"]'
add_dep ownrmm-server '[features]' 'lab = ["ownrmm-proto/dev-release-key"]'
expect_fail "a default feature that turns one on by a way round" "its default features turn on ownrmm-proto/dev-release-key"

new_case
sed 's/^ownrmm-proto\.workspace = true$/ownrmm-proto = { workspace = true, features = ["dev-release-key"] }/' "$WORK/crates/ownrmm-cli/Cargo.toml" > "$WORK/crates/ownrmm-cli/Cargo.toml.new"
mv "$WORK/crates/ownrmm-cli/Cargo.toml.new" "$WORK/crates/ownrmm-cli/Cargo.toml"
expect_fail "a dependency that turns one on" "its dependency on ownrmm-proto turns on dev-release-key"

new_case
printf 'cargo build --release -p ownrmm-server --features dev-release-key\n' >> "$WORK/deploy/update.sh"
expect_fail "a deploy that names a feature" "deploy/ builds what ships"

new_case
printf 'pub fn peek(p: *const u8) -> u8 {\n    unsafe { *p }\n}\n' >> "$WORK/crates/ownrmm-server/src/main.rs"
expect_fail "unsafe code in the server" "unsafe code lives only under"

new_case
{
  printf '#![allow(unsafe_code)]\n'
  cat "$WORK/crates/ownrmm-agent/src/main.rs"
} > "$WORK/crates/ownrmm-agent/src/main.rs.new"
mv "$WORK/crates/ownrmm-agent/src/main.rs.new" "$WORK/crates/ownrmm-agent/src/main.rs"
expect_fail "the agent allowing unsafe outside src/os/" "unsafe code lives only under"

new_case
printf '#[cfg(windows)]\npub fn only_here() {}\n' >> "$WORK/crates/ownrmm-agent-core/src/lib.rs"
expect_fail "the agent core naming an operating system in cfg" "names an operating system in cfg outside"

new_case
printf '#[cfg(all(feature = "windows-updates", windows))]\npub fn mixed() {}\n' >> "$WORK/crates/ownrmm-agent-core/src/lib.rs"
expect_fail "the agent core combining a Cargo feature with an operating-system cfg" "names an operating system in cfg outside"

new_case
printf 'pub fn family() -> bool {\n    cfg!(target_os = "macos")\n}\n' >> "$WORK/crates/ownrmm-agent/src/main.rs"
expect_fail "the agent naming an operating system in cfg! outside src/os/" "names an operating system in cfg outside"

new_case
mkdir -p "$WORK/crates/ownrmm-agent/src/os"
printf '#![allow(unsafe_code)]\n#[cfg(windows)]\npub fn peek(p: *const u8) -> u8 {\n    // SAFETY: a stand-in for the test.\n    unsafe { *p }\n}\n' > "$WORK/crates/ownrmm-agent/src/os/windows.rs"
expect_pass "unsafe and operating-system cfg under the agent's src/os/"

echo
if [[ "$failures" -gt 0 ]]; then
  echo "$failures of $cases cases FAILED."
  exit 1
fi
echo "All $cases cases passed."
