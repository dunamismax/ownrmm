#!/usr/bin/env bash
set -euo pipefail

# Scans compiled release binaries for forbidden tokens, private keys, embedded
# database credentials, development release keys, and development CA markers
# (docs/spec/threat-model.md, TM-1 / SR-001, TM-8, PR-3, PR-98).
#
#   scripts/check-binary-hygiene.sh --program agent|cli|server [--allow-dev-ca] EXE
#   scripts/check-binary-hygiene.sh --self-test
#
# Every text rule is scanned in both raw ASCII/UTF-8 bytes and UTF-16LE bytes.
# Findings report only the rule ID, encoding, and byte offset — never matched
# secret bytes. Needs perl.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MANIFEST_SOURCE="$ROOT/crates/ownrmm-proto/src/manifest.rs"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

usage() {
  fail "usage: $0 --program agent|cli|server [--allow-dev-ca] EXE | --self-test"
}

scan_binary() {
  local program="$1" allow_dev_ca="$2" exe="$3"
  [[ "$program" == agent || "$program" == cli || "$program" == server ]] || {
    echo "ERROR: usage: $0 --program agent|cli|server [--allow-dev-ca] EXE | --self-test" >&2
    return 1
  }
  [[ -n "$exe" ]] || {
    echo "ERROR: missing binary path" >&2
    return 1
  }
  [[ -f "$exe" && ! -L "$exe" && -s "$exe" ]] || {
    echo "ERROR: binary does not exist, is a symlink, or is empty: $exe" >&2
    return 1
  }

  perl -e '
    use strict;
    use warnings;
    use bytes;

    my ($program, $allow_dev_ca, $path) = @ARGV;
    open(my $fh, "<:raw", $path) or die "ERROR: cannot open $path: $!\n";
    my $data = do { local $/; <$fh> };
    close($fh);
    die "ERROR: binary is empty: $path\n" if !defined($data) || length($data) == 0;

    sub u16_lit {
      my ($s) = @_;
      return join("", map { $_ . "\x00" } split(//, $s));
    }

    sub u16_re {
      my ($s) = @_;
      return join("", map { quotemeta($_) . "\\x00" } split(//, $s));
    }

    my @hits;

    sub check_lit {
      my ($rule, $lit) = @_;
      my $pos = index($data, $lit);
      push @hits, [$rule, "ascii", $pos] if $pos >= 0;
      my $u16 = u16_lit($lit);
      my $upos = index($data, $u16);
      push @hits, [$rule, "utf16le", $upos] if $upos >= 0;
    }

    sub check_raw {
      my ($rule, $bytes) = @_;
      my $pos = index($data, $bytes);
      push @hits, [$rule, "raw", $pos] if $pos >= 0;
    }

    sub check_re {
      my ($rule, $ascii_re, $u16_re) = @_;
      if ($data =~ $ascii_re) {
        push @hits, [$rule, "ascii", $-[0]];
      }
      if ($data =~ $u16_re) {
        push @hits, [$rule, "utf16le", $-[0]];
      }
    }

    my $U_ENROLL_D = u16_re("ownrmm-enroll-v1.");
    my $U_ENROLL_U = u16_re("ownrmm_enroll_");
    my $U_TRUST    = u16_re("ownrmm-trust-v1.");
    my $U_OP       = u16_re("ownrmm-operator-v1.");
    my $U_HOST     = u16_re("__Host-ownrmm_");
    my $U_SESS     = u16_re("session");
    my $U_CERE     = u16_re("ceremony");
    my $U_SEAL     = u16_re("OWNRMM_SEALING_KEYS=");
    my $U_BEG      = u16_re("-----BEGIN ");
    my $U_OPENSSH  = u16_re("OPENSSH ");
    my $U_RSA      = u16_re("RSA ");
    my $U_EC       = u16_re("EC ");
    my $U_DSA      = u16_re("DSA ");
    my $U_ENC      = u16_re("ENCRYPTED ");
    my $U_PKEND    = u16_re("PRIVATE KEY-----");
    my $U_PG       = u16_re("postgres");
    my $U_QL       = u16_re("ql");
    my $U_SCHEME   = u16_re("://");
    my $U_GHP      = u16_re("ghp_");
    my $U_GHPAT    = u16_re("github_pat_");
    my $U_AKIA     = u16_re("AKIA");
    my $U_XOX      = u16_re("xox");

    # 1. OwnRMM enrollment token (full token shape only; bare TOKEN_PREFIX is compiled into agent/cli).
    check_re(
      "ownrmm_enroll_token",
      qr{(?:ownrmm-enroll-v1\.[A-Za-z0-9_-]{43}|ownrmm_enroll_[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])},
      qr{(?:${U_ENROLL_D}(?:[A-Za-z0-9_-]\x00){43}|${U_ENROLL_U}(?:[A-Za-z0-9_-]\x00){20,})(?![A-Za-z0-9_-]\x00)}
    );

    # 2. OwnRMM trust anchor line with key (SI-n).
    check_re(
      "ownrmm_trust_line",
      qr{ownrmm-trust-v1\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43}\.[0-9]+\.[A-Za-z0-9_-]{6,}},
      qr{${U_TRUST}(?:[0-9a-f]\x00){8}-\x00(?:[0-9a-f]\x00){4}-\x00(?:[0-9a-f]\x00){4}-\x00(?:[0-9a-f]\x00){4}-\x00(?:[0-9a-f]\x00){12}\.\x00(?:[A-Za-z0-9_-]\x00){43}\.\x00(?:[0-9]\x00)+\.\x00(?:[A-Za-z0-9_-]\x00){6,}}
    );

    # 3. OwnRMM operator key line.
    check_re(
      "ownrmm_operator_line",
      qr{ownrmm-operator-v1\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{6,}},
      qr{${U_OP}(?:[A-Za-z0-9_-]\x00){43}\.\x00(?:[A-Za-z0-9_-]\x00){6,}}
    );

    # 4. OwnRMM session or ceremony cookie with non-empty token value.
    check_re(
      "ownrmm_cookie_value",
      qr{__Host-ownrmm_(?:session|ceremony)=[A-Za-z0-9_-]{20,}},
      qr{${U_HOST}(?:${U_SESS}|${U_CERE})=\x00(?:[A-Za-z0-9_-]\x00){20,}}
    );

    # 5. OwnRMM sealing key assignment.
    check_re(
      "ownrmm_sealing_key",
      qr{OWNRMM_SEALING_KEYS=[1-9][0-9]*:[0-9a-fA-F]{64}},
      qr{${U_SEAL}[1-9]\x00(?:[0-9]\x00)*:\x00(?:[0-9a-fA-F]\x00){64}}
    );

    # 6. PEM / OpenSSH private key headers.
    check_re(
      "private_key_pem",
      qr{-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----},
      qr{${U_BEG}(?:${U_OPENSSH}|${U_RSA}|${U_EC}|${U_DSA}|${U_ENC})?${U_PKEND}}
    );

    # 7. PostgreSQL URL with embedded credentials.
    check_re(
      "postgres_url_cred",
      qr{postgres(?:ql)?://[^:@/\s\x00]{1,64}:[^@/\s\x00]{6,}@},
      qr{${U_PG}(?:${U_QL})?${U_SCHEME}(?:[^:@/\s\x00]\x00){1,64}:\x00(?:[^@/\s\x00]\x00){6,}@\x00}
    );

    # 8. Common external token prefixes.
    check_re(
      "external_token",
      qr{(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{20,})},
      qr{(?:${U_GHP}(?:[A-Za-z0-9]\x00){36}|${U_GHPAT}(?:[A-Za-z0-9_]\x00){82}|${U_AKIA}(?:[0-9A-Z]\x00){16}|${U_XOX}[baprs]\x00-\x00(?:[A-Za-z0-9-]\x00){20,})}
    );

    # 9. Development release key notice (PR-98). ownrmm-cli legitimately holds the
    #    notice string because `release sign` refuses binaries containing it.
    if ($program ne "cli") {
      check_lit("dev_release_notice", "THIS PROGRAM TRUSTS THE DEVELOPMENT RELEASE KEY");
    }

    # 10. Raw DEV_RELEASE_KEY_SEED (crates/ownrmm-proto/src/manifest.rs, PR-98).
    check_lit("dev_release_seed", "ownrmm development release key!!");

    # 11. Development release Ed25519 public key (raw 32 bytes and 43-char base64url,
    #     derived from DEV_RELEASE_KEY_SEED, key_id ec63470793c577b0).
    check_raw("dev_release_pubkey", pack("H*", "0bae18d94435f7d3c7444307cf29714ca8aedc18663c22c534f63022004516d3"));
    check_lit("dev_release_pubkey", "C64Y2UQ199PHREMHzylxTKiu3BhmPCLFNPYwIgBFFtM");

    # 12. Development CA markers (PR-3, TM-8): forbidden in release agent binaries.
    if ($program eq "agent" && $allow_dev_ca ne "yes") {
      for my $marker ("--dev-ca", "dev_ca_path", "OWNRMM_DEV_CA") {
        check_lit("dev_ca_marker", $marker);
      }
    }

    if (@hits) {
      for my $hit (@hits) {
        my ($rule, $enc, $offset) = @$hit;
        print STDERR "ERROR: binary hygiene violation: rule=$rule encoding=$enc offset=$offset file=$path\n";
      }
      exit 1;
    }
    print "binary hygiene ok ($program): $path\n";
  ' -- "$program" "$allow_dev_ca" "$exe"
}

self_test() {
  local dir
  dir="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-binary-hygiene.XXXXXX")"
  # shellcheck disable=SC2064 # dir is fixed for this run
  trap "rm -rf '$dir'" EXIT

  # Verify constants match crates/ownrmm-proto/src/manifest.rs when present.
  if [[ -f "$MANIFEST_SOURCE" ]]; then
    grep -qF 'pub const DEV_RELEASE_KEY_SEED: [u8; 32] = *b"ownrmm development release key!!";' "$MANIFEST_SOURCE" \
      || fail "DEV_RELEASE_KEY_SEED in $MANIFEST_SOURCE drifted from scanner"
    grep -qF 'pub const DEV_RELEASE_KEY_NOTICE: &str = "THIS PROGRAM TRUSTS THE DEVELOPMENT RELEASE KEY";' "$MANIFEST_SOURCE" \
      || fail "DEV_RELEASE_KEY_NOTICE in $MANIFEST_SOURCE drifted from scanner"
  fi

  local cases=0

  make_u16() {
    perl -e 'use bytes; my $s = shift; print join("", map { $_ . "\x00" } split(//, $s));' -- "$1"
  }

  expect_pass() {
    local label="$1" prog="$2" allow="$3" file="$4" out
    cases=$((cases + 1))
    if ! out="$(scan_binary "$prog" "$allow" "$file" 2>&1)"; then
      echo "$out" >&2
      fail "self-test expected PASS for '$label'"
    fi
  }

  expect_fail() {
    local label="$1" prog="$2" allow="$3" file="$4" want_rule="$5" secret_needle="${6:-}" out
    cases=$((cases + 1))
    if out="$(scan_binary "$prog" "$allow" "$file" 2>&1)"; then
      echo "$out" >&2
      fail "self-test expected FAIL ($want_rule) for '$label', but it passed"
    fi
    grep -qF "rule=$want_rule " <<< "$out" \
      || fail "self-test '$label' failed without reporting rule=$want_rule: $out"
    if [[ -n "$secret_needle" ]] && grep -qF -- "$secret_needle" <<< "$out"; then
      fail "self-test '$label' leaked matched secret bytes to output!"
    fi
  }

  # 1. Clean synthetic binary with benign prefixes/strings that must NOT false-positive.
  local clean="$dir/clean.exe"
  printf 'MZ\x00ownrmm-enroll-v1.\x00__Host-ownrmm_session=;\x00postgres://localhost/ownrmm_test\x00P08Df0I7-QkMbwHPV3V_vGjxpqWTfqBD_7tf6iF6dnQ\x00' > "$clean"
  expect_pass "clean synthetic agent binary" agent no "$clean"
  expect_pass "clean synthetic cli binary" cli no "$clean"
  expect_pass "clean synthetic server binary" server no "$clean"

  # 2. Missing, empty, and symlinked files must fail closed.
  cases=$((cases + 1))
  if scan_binary agent no "$dir/missing.exe" > /dev/null 2>&1; then
    fail "self-test expected missing file to fail"
  fi
  : > "$dir/empty.exe"
  cases=$((cases + 1))
  if scan_binary agent no "$dir/empty.exe" > /dev/null 2>&1; then
    fail "self-test expected empty file to fail"
  fi
  if MSYS=winsymlinks:nativestrict CYGWIN=winsymlinks:nativestrict ln -s "$clean" "$dir/link.exe" 2>/dev/null \
    && [[ -L "$dir/link.exe" ]]; then
    cases=$((cases + 1))
    if scan_binary agent no "$dir/link.exe" > /dev/null 2>&1; then
      fail "self-test expected symlinked file to fail"
    fi
  else
    case "$(uname -s)" in
      MINGW*|MSYS*|CYGWIN*)
        echo "check-binary-hygiene.sh: skipping symlink self-test (host cannot create native symlinks)" >&2
        ;;
      *)
        fail "self-test could not create symlink $dir/link.exe"
        ;;
    esac
  fi

  # 3. Every forbidden rule in ASCII (and verify zero secret bytes leak to stderr).
  local tok43="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop0"
  local hex64="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

  printf 'MZ\x00ownrmm-enroll-v1.%s\x00' "$tok43" > "$dir/neg-enroll-dash.exe"
  expect_fail "ASCII ownrmm-enroll-v1 token" agent no "$dir/neg-enroll-dash.exe" ownrmm_enroll_token "$tok43"

  printf 'MZ\x00ownrmm_enroll_%s\x00' "$tok43" > "$dir/neg-enroll-under.exe"
  expect_fail "ASCII ownrmm_enroll_ token" agent no "$dir/neg-enroll-under.exe" ownrmm_enroll_token "$tok43"

  printf 'MZ\x00ownrmm-trust-v1.11111111-1111-4111-8111-111111111111.%s.5.38b4e95a\x00' "$tok43" > "$dir/neg-trust.exe"
  expect_fail "ASCII ownrmm trust line" agent no "$dir/neg-trust.exe" ownrmm_trust_line "$tok43"

  printf 'MZ\x00ownrmm-operator-v1.%s.461cb8dc\x00' "$tok43" > "$dir/neg-op.exe"
  expect_fail "ASCII ownrmm operator line" agent no "$dir/neg-op.exe" ownrmm_operator_line "$tok43"

  printf 'MZ\x00__Host-ownrmm_session=%s\x00' "$tok43" > "$dir/neg-cookie.exe"
  expect_fail "ASCII ownrmm session cookie" agent no "$dir/neg-cookie.exe" ownrmm_cookie_value "$tok43"

  printf 'MZ\x00OWNRMM_SEALING_KEYS=1:%s\x00' "$hex64" > "$dir/neg-seal.exe"
  expect_fail "ASCII ownrmm sealing key" agent no "$dir/neg-seal.exe" ownrmm_sealing_key "$hex64"

  printf 'MZ\x00-----BEGIN OPENSSH PRIVATE KEY-----\x00' > "$dir/neg-pem.exe"
  expect_fail "ASCII OpenSSH private key header" agent no "$dir/neg-pem.exe" private_key_pem "OPENSSH PRIVATE KEY"

  printf 'MZ\x00postgresql://ownrmm_web:SuperSecretPass123@127.0.0.1:5432/ownrmm\x00' > "$dir/neg-pg.exe"
  expect_fail "ASCII postgres URL credential" agent no "$dir/neg-pg.exe" postgres_url_cred "SuperSecretPass123"

  printf 'MZ\x00ghp_0123456789abcdefghijklmnopqrstuvwxyz\x00' > "$dir/neg-ext.exe"
  expect_fail "ASCII external GitHub token" agent no "$dir/neg-ext.exe" external_token "ghp_0123456789"

  printf 'MZ\x00THIS PROGRAM TRUSTS THE DEVELOPMENT RELEASE KEY\x00' > "$dir/neg-notice.exe"
  expect_fail "ASCII dev release notice (agent)" agent no "$dir/neg-notice.exe" dev_release_notice "DEVELOPMENT RELEASE KEY"
  expect_fail "ASCII dev release notice (server)" server no "$dir/neg-notice.exe" dev_release_notice "DEVELOPMENT RELEASE KEY"
  expect_pass "ASCII dev release notice allowed for cli" cli no "$dir/neg-notice.exe"

  printf 'MZ\x00ownrmm development release key!!\x00' > "$dir/neg-seed.exe"
  expect_fail "ASCII dev release seed (agent)" agent no "$dir/neg-seed.exe" dev_release_seed "development release key!!"
  expect_fail "ASCII dev release seed (cli)" cli no "$dir/neg-seed.exe" dev_release_seed "development release key!!"

  perl -e 'use bytes; print "MZ\x00", pack("H*", "0bae18d94435f7d3c7444307cf29714ca8aedc18663c22c534f63022004516d3"), "\x00"' > "$dir/neg-pub-raw.exe"
  expect_fail "raw 32-byte dev release pubkey" agent no "$dir/neg-pub-raw.exe" dev_release_pubkey

  printf 'MZ\x00C64Y2UQ199PHREMHzylxTKiu3BhmPCLFNPYwIgBFFtM\x00' > "$dir/neg-pub-b64.exe"
  expect_fail "ASCII base64url dev release pubkey" agent no "$dir/neg-pub-b64.exe" dev_release_pubkey "C64Y2UQ199PHREM"

  printf 'MZ\x00--dev-ca\x00' > "$dir/neg-devca-flag.exe"
  expect_fail "ASCII --dev-ca marker (agent strict)" agent no "$dir/neg-devca-flag.exe" dev_ca_marker
  expect_pass "ASCII --dev-ca marker allowed with --allow-dev-ca" agent yes "$dir/neg-devca-flag.exe"

  printf 'MZ\x00dev_ca_path\x00' > "$dir/neg-devca-cfg.exe"
  expect_fail "ASCII dev_ca_path marker" agent no "$dir/neg-devca-cfg.exe" dev_ca_marker

  printf 'MZ\x00OWNRMM_DEV_CA\x00' > "$dir/neg-devca-env.exe"
  expect_fail "ASCII OWNRMM_DEV_CA marker" agent no "$dir/neg-devca-env.exe" dev_ca_marker

  # 4. UTF-16LE negative fixtures (including odd-offset alignment).
  { printf 'MZ\x01'; make_u16 "ownrmm-enroll-v1.$tok43"; } > "$dir/neg-u16-enroll.exe"
  expect_fail "UTF-16LE ownrmm-enroll-v1 token" agent no "$dir/neg-u16-enroll.exe" ownrmm_enroll_token "$tok43"

  { printf 'MZ\x00'; make_u16 "THIS PROGRAM TRUSTS THE DEVELOPMENT RELEASE KEY"; } > "$dir/neg-u16-notice.exe"
  expect_fail "UTF-16LE dev release notice" agent no "$dir/neg-u16-notice.exe" dev_release_notice

  { printf 'MZ\x00'; make_u16 "-----BEGIN OPENSSH PRIVATE KEY-----"; } > "$dir/neg-u16-pem.exe"
  expect_fail "UTF-16LE OpenSSH private key" agent no "$dir/neg-u16-pem.exe" private_key_pem

  { printf 'MZ\x00'; make_u16 "postgres://ownrmm_web:SuperSecretPass123@127.0.0.1/ownrmm"; } > "$dir/neg-u16-pg.exe"
  expect_fail "UTF-16LE postgres URL credential" agent no "$dir/neg-u16-pg.exe" postgres_url_cred "SuperSecretPass123"

  { printf 'MZ\x00'; make_u16 "ownrmm development release key!!"; } > "$dir/neg-u16-seed.exe"
  expect_fail "UTF-16LE dev release seed" agent no "$dir/neg-u16-seed.exe" dev_release_seed

  { printf 'MZ\x00'; make_u16 "C64Y2UQ199PHREMHzylxTKiu3BhmPCLFNPYwIgBFFtM"; } > "$dir/neg-u16-pub.exe"
  expect_fail "UTF-16LE dev release pubkey b64" agent no "$dir/neg-u16-pub.exe" dev_release_pubkey

  { printf 'MZ\x00'; make_u16 "--dev-ca"; } > "$dir/neg-u16-devca.exe"
  expect_fail "UTF-16LE --dev-ca marker" agent no "$dir/neg-u16-devca.exe" dev_ca_marker

  echo "check-binary-hygiene.sh: self-test passed ($cases cases)"
}

program=""
allow_dev_ca=no
if [[ "${1:-}" == "--self-test" ]]; then
  [[ $# -eq 1 ]] || usage
  self_test
  exit 0
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --program)
      [[ $# -ge 2 ]] || usage
      program="$2"
      shift 2
      ;;
    --allow-dev-ca)
      allow_dev_ca=yes
      shift
      ;;
    --*)
      usage
      ;;
    *)
      break
      ;;
  esac
done

[[ -n "$program" && $# -eq 1 ]] || usage
scan_binary "$program" "$allow_dev_ca" "$1"
