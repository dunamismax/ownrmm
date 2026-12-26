#!/usr/bin/env bash
set -euo pipefail

# Checks the workspace rules of AGENTS.md sections 6 and 8 that the compiler
# does not check by itself:
#
#   1. The seven crates, and no crate nobody classified.
#   2. Every dependency is taken from [workspace.dependencies], and every
#      third-party version there is pinned exactly.
#   3. The dependency walls: the agent never reaches the database or the server,
#      nothing on the server side reaches the agent, and the agent never links an
#      operating system's TLS stack or trust store (D-10).
#   4. The pure crates (ownrmm-proto, ownrmm-policy): no async runtime, network,
#      database or TLS dependency, the clippy purity bans, and a text backstop.
#   5. SQL stays in ownrmm-db: no other crate depends on sqlx directly.
#   6. A passkey's signature is verified in ownrmm-db: no other crate depends on
#      p256 or rsa directly, and neither they nor any crate they brought into the
#      workspace is anywhere in an agent crate's or a pure crate's tree.
#   7. The lint tables: every crate inherits the workspace's, except ownrmm-agent,
#      whose own tables differ only in `unsafe_code = "deny"`.
#   8. `unsafe` appears only under crates/ownrmm-agent/src/os/, and the agent
#      crates name an operating system in `cfg` only there.
#
# Dependency checks cover normal, build and dev dependencies on every target,
# with every feature of the crate on, so a Windows-only, dev-only or
# feature-gated crate cannot slip past them.
#
# scripts/test-check-workspace.sh proves each check fails when it should.
# OWNRMM_WORKSPACE_ROOT points this script at another copy of the workspace;
# only that test sets it.

ROOT="${OWNRMM_WORKSPACE_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$ROOT"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

command -v jq > /dev/null || fail "jq is required (https://jqlang.org)"

pure_crates="ownrmm-proto ownrmm-policy"
agent_crates="ownrmm-agent-core ownrmm-agent"
server_side_crates="ownrmm-db ownrmm-server ownrmm-cli"
expected_crates="ownrmm-agent ownrmm-agent-core ownrmm-cli ownrmm-db ownrmm-policy ownrmm-proto ownrmm-server"

all_edges="normal,build,dev"

# The two crates that verify a passkey's signature, and the fourteen that came
# into the lockfile with them (P1.2n, read from `cargo tree` on 2026-12-13;
# licenses/rust-crates.md, "A passkey's signature"). They are on the server side
# alone. If an agent crate or a pure crate comes to need one of the fourteen for
# a reason of its own, that is a decision: take the name out of the second list
# in the commit that records why in licenses/.
passkey_verifiers='p256|rsa'
passkey_verifier_tree="$passkey_verifiers|base16ct|cpubits|crypto-bigint|crypto-primes|der|ecdsa|elliptic-curve|ff|group|primefield|primeorder|rfc6979|sec1|wnaf"

# Prints the unique crate names in a crate's dependency tree, one per line,
# without the crate itself. The second argument is the kinds of dependency to
# follow; extra arguments go to `cargo tree`.
deps_of() {
  local crate="$1" edges="$2"
  shift 2
  cargo tree --locked -p "$crate" --all-features --target all -e "$edges" --prefix none "$@" \
    | awk -v self="$crate" 'NF && $1 != self { print $1 }' | sort -u
}

# Fails if any name in a crate's dependency tree, following the given kinds of
# dependency, matches the pattern (an extended regular expression matched
# against the whole name).
forbid_in_tree() {
  local crate="$1" edges="$2" pattern="$3" why="$4"
  shift 4
  local hit
  hit="$(deps_of "$crate" "$edges" "$@" | grep -E "^($pattern)\$" | tr '\n' ' ' || true)"
  if [[ -n "$hit" ]]; then
    fail "$crate depends on ${hit% }: $why"
  fi
}

# Prints the entries of one TOML table (no comments, no blank lines).
toml_table() {
  local file="$1" table="$2"
  awk -v want="[$table]" '
    /^\[/ { inside = ($0 == want); next }
    inside && NF && $1 !~ /^#/ { print }
  ' "$file"
}

echo "Checking the crate list..."
found_crates="$(for manifest in crates/*/Cargo.toml; do basename "$(dirname "$manifest")"; done | sort | tr '\n' ' ')"
if [[ "${found_crates% }" != "$expected_crates" ]]; then
  fail "crates/ holds '${found_crates% }', expected '$expected_crates' (D-3). A new crate needs the owner's approval and a place in this script"
fi

echo "Checking dependency declarations and exact pins..."
for manifest in crates/*/Cargo.toml; do
  bad="$(awk '
    /^\[/ {
      inside = ($0 ~ /^\[(.*\.)?(dev-|build-)?dependencies\]$/)
      if ($0 ~ /^\[(.*\.)?(dev-|build-)?dependencies\..+\]$/) { print "table " $0 }
      next
    }
    inside && NF && $1 !~ /^#/ {
      if ($0 !~ /^[A-Za-z0-9_-]+\.workspace = true$/ && $0 !~ /^[A-Za-z0-9_-]+ = \{.*workspace = true.*\}$/) { print $0 }
    }
  ' "$manifest")"
  if [[ -n "$bad" ]]; then
    fail "$manifest: every dependency is taken with 'name.workspace = true' on one line, found: $bad"
  fi
done
inexact="$(cargo metadata --locked --no-deps --format-version 1 \
  | jq -r '.packages[] | .name as $crate | .dependencies[]
           | select(.path == null)
           | select(((.source // "") | startswith("registry+") | not)
                    or (.req | test("^=[0-9]+\\.[0-9]+\\.[0-9]+") | not))
           | "\($crate) -> \(.name) \(.req) \(.source // "")"' | sort -u)"
if [[ -n "$inexact" ]]; then
  fail "every third-party crate comes from the registry at an exact version ('=1.2.3') in [workspace.dependencies], found: $inexact"
fi

echo "Checking the dependency walls..."
forbid_in_tree ownrmm-proto "$all_edges" 'ownrmm-.*' "ownrmm-proto depends on no other workspace crate"
forbid_in_tree ownrmm-policy "$all_edges" 'ownrmm-(db|server|cli|agent|agent-core)' "ownrmm-policy depends on ownrmm-proto only"
for crate in $agent_crates; do
  forbid_in_tree "$crate" "$all_edges" 'ownrmm-db|ownrmm-server|ownrmm-cli|sqlx(-.*)?' \
    "the agent never links the database layer or the server (AGENTS.md section 6)"
  forbid_in_tree "$crate" "$all_edges" 'native-tls|openssl|openssl-sys|schannel|security-framework|rustls-native-certs|rustls-platform-verifier' \
    "the agent brings its own TLS and never uses the operating system's TLS stack or trust store (D-10)"
  forbid_in_tree "$crate" "$all_edges" "$passkey_verifier_tree" \
    "a passkey's signature is verified on the server side alone, and the agent links neither p256, rsa nor what they bring (AGENTS.md section 6)"
done
for crate in $server_side_crates; do
  forbid_in_tree "$crate" "$all_edges" 'ownrmm-agent|ownrmm-agent-core' \
    "nothing on the server side depends on an agent crate (AGENTS.md section 6)"
done

echo "Checking the pure crates..."
async_or_io='tokio(-.*)?|async-std|async-io|async-executor|async-global-executor|smol|mio|polling|futures(-.*)?|hyper(-.*)?|reqwest|axum(-.*)?|tower(-.*)?|tonic|warp|actix-.*|sqlx(-.*)?|rustls(-.*)?|native-tls|openssl|openssl-sys|tungstenite|socket2|curl|curl-sys|ureq|isahc|surf|h2|h3|quinn(-.*)?'
ambient_state='getrandom|tempfile|iana-time-zone'
for crate in $pure_crates; do
  forbid_in_tree "$crate" "$all_edges" "$async_or_io" \
    "a pure crate has no async runtime and no network, database or TLS dependency, tests included (AGENTS.md section 8)"
  forbid_in_tree "$crate" "normal,build" "$ambient_state" \
    "a pure crate is passed its time and randomness and touches no file (AGENTS.md section 8); only its tests may use these"
  forbid_in_tree "$crate" "$all_edges" "$passkey_verifier_tree" \
    "a pure crate reads a passkey's bytes and verifies no signature: p256, rsa and what they bring stay out of its tree, tests included (AGENTS.md section 6)"
done

guard="crates/ownrmm-proto/clippy.toml"
[[ -f "$guard" ]] || fail "missing $guard"
for needle in '"std::time::SystemTime::now"' '"std::time::Instant::now"' '"std::fs::File"' '"std::net::TcpStream"' '"std::process::Command"'; do
  grep -Fq "$needle" "$guard" || fail "$guard no longer bans $needle"
done
cmp -s "$guard" crates/ownrmm-policy/clippy.toml || fail "crates/ownrmm-policy/clippy.toml must be identical to $guard"
for line in 'allow-unwrap-in-tests = true' 'allow-expect-in-tests = true'; do
  grep -Fxq "$line" clippy.toml || fail "clippy.toml (root) must contain '$line'"
  grep -Fxq "$line" "$guard" || fail "$guard must contain '$line', as the root clippy.toml does"
done

# A backstop for what clippy's path bans can miss (a glob import, a new API).
impure='std::(fs|net|process|thread|env)([^A-Za-z0-9_]|$)|(^|[^A-Za-z0-9_])(SystemTime|Instant|TcpStream|TcpListener|UdpSocket)([^A-Za-z0-9_]|$)|(^|[^A-Za-z0-9_])async[[:space:]]+(fn|move|\{)'
for crate in $pure_crates; do
  if grep -rnE "$impure" "crates/$crate/src" --include='*.rs' | grep -Ev '^[^:]+:[0-9]+:[[:space:]]*//'; then
    fail "$crate is a pure crate: no file system, network, process, thread, environment, clock or async code (AGENTS.md section 8)"
  fi
done

echo "Checking that SQL stays in ownrmm-db..."
for manifest in crates/*/Cargo.toml; do
  crate="$(basename "$(dirname "$manifest")")"
  [[ "$crate" == "ownrmm-db" ]] && continue
  forbid_in_tree "$crate" "$all_edges" 'sqlx(-.*)?' \
    "only ownrmm-db depends on sqlx directly; other crates use what ownrmm-db exports (AGENTS.md section 6)" \
    --depth 1
done

echo "Checking that a passkey's signature is verified in ownrmm-db..."
for manifest in crates/*/Cargo.toml; do
  crate="$(basename "$(dirname "$manifest")")"
  [[ "$crate" == "ownrmm-db" ]] && continue
  forbid_in_tree "$crate" "$all_edges" "$passkey_verifiers" \
    "only ownrmm-db depends on p256 or rsa directly; other crates call ownrmm_db::credentials (AGENTS.md section 6)" \
    --depth 1
done

# A `dev-` feature opens something that a build which ships keeps shut: a key
# whose seed is public, a CA of one's own, the terminals before their step. It
# is named on the command line of a test or a lab build and nowhere else. The
# server also refuses to compile with dev-terminals in a release build, which
# holds only while a release build has no debug assertions.
echo "Checking that nothing turns a dev- feature on by itself..."
features="$(cargo metadata --locked --no-deps --format-version 1 | jq -r '
  .packages[]
  | .name as $crate
  | .features as $features
  | ( { seen: [], next: ["default"] }
      | until(.next == [];
          (.seen + .next | unique) as $seen
          | { seen: $seen, next: ([.next[] | $features[.] // [] | .[]] | unique | . - $seen) })
      | .seen[] | select(test("(^|[/?])dev-")) | "\($crate): its default features turn on \(.)" ),
    ( .dependencies[] | .name as $on | .features[] | select(startswith("dev-"))
      | "\($crate): its dependency on \($on) turns on \(.)" )
')" || fail "could not read the features of the workspace"
[[ -z "$features" ]] || fail "a dev- feature is on by itself (AGENTS.md section 3): $features"
# Prints the lines of the files that match. A file that cannot be read fails.
matching_lines() {
  local pattern="$1" status=0
  shift
  grep -nHE -e "$pattern" "$@" || status=$?
  [[ "$status" -le 1 ]] || fail "could not search $*"
}
settings=(Cargo.toml)
if [[ -f .cargo/config.toml ]]; then settings+=(.cargo/config.toml); fi
found="$(matching_lines 'debug[-_]assertions|DEBUG_ASSERTIONS' "${settings[@]}")"
[[ -z "$found" ]] || fail "no profile sets debug-assertions: a release build must refuse the dev- features that look at them: $found"
found="$(matching_lines '--(all-)?features|cargo.*[[:space:]]-F|DEBUG_ASSERTIONS' deploy/*.sh)"
[[ -z "$found" ]] || fail "deploy/ builds what ships, with no feature named (AGENTS.md section 10): $found"

echo "Checking the lint tables..."
[[ "$(toml_table Cargo.toml workspace.lints.rust | grep -c '^unsafe_code = "forbid"$')" == "1" ]] \
  || fail "Cargo.toml: [workspace.lints.rust] must hold unsafe_code = \"forbid\""
for manifest in crates/*/Cargo.toml; do
  crate="$(basename "$(dirname "$manifest")")"
  if [[ "$crate" == "ownrmm-agent" ]]; then
    for group in rust clippy; do
      want="$(toml_table Cargo.toml "workspace.lints.$group" | sed 's/^unsafe_code = "forbid"$/unsafe_code = "deny"/')"
      have="$(toml_table "$manifest" "lints.$group")"
      [[ "$want" == "$have" ]] \
        || fail "$manifest: [lints.$group] must repeat the root [workspace.lints.$group], with unsafe_code = \"deny\" as its only difference"
    done
    [[ -z "$(toml_table "$manifest" lints)" ]] || fail "$manifest: ownrmm-agent carries its own lint tables and cannot also inherit the workspace's"
  else
    [[ "$(toml_table "$manifest" lints)" == "workspace = true" ]] \
      || fail "$manifest: must hold '[lints]' with 'workspace = true' and nothing else"
    for group in rust clippy rustdoc; do
      [[ -z "$(toml_table "$manifest" "lints.$group")" ]] || fail "$manifest: lints are set in the root Cargo.toml, not per crate"
    done
  fi
done

echo "Checking where unsafe and operating-system cfg appear..."
os_dir="crates/ownrmm-agent/src/os/"
# A crate-level attribute can switch a lint back on or off; only src/os/ may allow unsafe.
unsafe_use='(^|[^A-Za-z0-9_])unsafe([^A-Za-z0-9_]|$)|unsafe_code|unsafe_op_in_unsafe_fn'
if grep -rnE "$unsafe_use" crates --include='*.rs' | grep -v "^$os_dir" | grep -Ev '^[^:]+:[0-9]+:[[:space:]]*//'; then
  fail "unsafe code lives only under $os_dir (AGENTS.md section 8)"
fi
os_cfg='cfg!?[[:space:]]*\(.*(windows|unix|target_os|target_family|target_env|target_vendor)'
for crate in $agent_crates; do
  if grep -rnE "$os_cfg" "crates/$crate" --include='*.rs' | grep -v "^$os_dir" | grep -Ev '^[^:]+:[0-9]+:[[:space:]]*//'; then
    fail "$crate names an operating system in cfg outside $os_dir: put the code behind a trait in ownrmm-agent-core and implement it there (AGENTS.md section 8)"
  fi
done

echo "Workspace rules verified OK."
