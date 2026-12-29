#!/usr/bin/env bash
set -euo pipefail

# Proves scripts/third-party-notices.rs (via scripts/third-party-notices.sh):
#   1. Collects deterministic THIRD-PARTY-NOTICES.txt from cargo build JSON + metadata.
#   2. Includes Rust stdlib (Windows vs Unix) and Windows CRT notices appropriately,
#      excludes proc-macro and build-script crates from linked notices, preserves
#      companion COPYRIGHT/NOTICE files, and satisfies AND/OR SPDX expressions.
#   3. Fails closed on missing/empty license text, unsatisfied AND expressions,
#      extra/missing ledger rows, version/license mismatches, and test-only crates.
#   4. Reconciles the real repository ledger (licenses/rust-crates.md) cleanly.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/ownrmm-test-notices.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

# Compile once into $tmp so every test case runs in milliseconds.
BIN="$tmp/third-party-notices"
case "$(uname -s 2> /dev/null || true)" in
  MINGW* | MSYS* | CYGWIN*) BIN="${BIN}.exe" ;;
esac
rustc --edition 2024 -O -D warnings "$ROOT/scripts/third-party-notices.rs" -o "$BIN"

MIT_TEXT='Copyright 2026 Example Authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.'

APACHE_TEXT='Apache License
Version 2.0, January 2004
http://www.apache.org/licenses/

TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION'

BSD3_TEXT='Copyright 2026 Router Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:
1. Redistributions of source code must retain the above copyright notice.
2. Redistributions in binary form must reproduce the above copyright notice.
3. Neither the name of the copyright holder nor the names of its contributors
   may be used to endorse or promote products derived from this software.'

UNICODE_TEXT='UNICODE LICENSE V3

Copyright (c) 1991-2024 Unicode, Inc. All rights reserved.
Permission is hereby granted, free of charge, to any person obtaining a copy of
Unicode data files and any associated documentation.'

COMBINED_TEXT="Combined Crypto Library
Copyright Amazon.com, Inc. or its affiliates.
Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.
$APACHE_TEXT
$MIT_TEXT
$BSD3_TEXT
MIT No Attribution (MIT-0)"

make_fixture() {
  local dir="$1"
  local crlf="${2:-no}"
  rm -rf "$dir"
  mkdir -p "$dir/crates/alpha-1.0.0" \
    "$dir/crates/beta-2.1.0" \
    "$dir/crates/gamma-0.5.0" \
    "$dir/crates/crypto-1.0.0" \
    "$dir/crates/helper-macro-0.1.0" \
    "$dir/crates/build-tool-0.2.0" \
    "$dir/crates/dev-only-0.3.0"

  write_txt() {
    local dest="$1" body="$2"
    if [[ "$crlf" == yes ]]; then
      printf '%s\n' "$body" | sed 's/$/\r/' > "$dest"
    else
      printf '%s\n' "$body" > "$dest"
    fi
  }

  write_txt "$dir/crates/alpha-1.0.0/LICENSE-MIT" "$MIT_TEXT"
  write_txt "$dir/crates/alpha-1.0.0/LICENSE-APACHE" "$APACHE_TEXT"

  write_txt "$dir/crates/beta-2.1.0/LICENSE" "$MIT_TEXT"
  write_txt "$dir/crates/beta-2.1.0/LICENSE.bsd" "$BSD3_TEXT"

  write_txt "$dir/crates/gamma-0.5.0/COPYRIGHT" "Copyright 2026 Gamma Contributors"
  write_txt "$dir/crates/gamma-0.5.0/LICENSE-MIT" "$MIT_TEXT"
  write_txt "$dir/crates/gamma-0.5.0/LICENSE-UNICODE" "$UNICODE_TEXT"

  write_txt "$dir/crates/crypto-1.0.0/LICENSE" "$COMBINED_TEXT"
  write_txt "$dir/crates/helper-macro-0.1.0/LICENSE" "$MIT_TEXT"
  write_txt "$dir/crates/build-tool-0.2.0/LICENSE" "$MIT_TEXT"
  write_txt "$dir/crates/dev-only-0.3.0/LICENSE" "$MIT_TEXT"

  cat > "$dir/metadata.json" << JSON
{
  "workspace_members": ["ws/app 0.1.0"],
  "packages": [
    {
      "id": "ws/app 0.1.0",
      "name": "ownrmm-demo",
      "version": "0.1.0",
      "license": "MIT",
      "license_file": null,
      "manifest_path": "$dir/Cargo.toml",
      "targets": [{"kind": ["bin"]}]
    },
    {
      "id": "reg/alpha 1.0.0",
      "name": "alpha",
      "version": "1.0.0",
      "license": "MIT OR Apache-2.0",
      "license_file": null,
      "manifest_path": "$dir/crates/alpha-1.0.0/Cargo.toml",
      "targets": [{"kind": ["lib"]}]
    },
    {
      "id": "reg/beta 2.1.0",
      "name": "beta",
      "version": "2.1.0",
      "license": "MIT AND BSD-3-Clause",
      "license_file": null,
      "manifest_path": "$dir/crates/beta-2.1.0/Cargo.toml",
      "targets": [{"kind": ["lib"]}]
    },
    {
      "id": "reg/gamma 0.5.0",
      "name": "gamma",
      "version": "0.5.0",
      "license": "(MIT OR Apache-2.0) AND Unicode-3.0",
      "license_file": null,
      "manifest_path": "$dir/crates/gamma-0.5.0/Cargo.toml",
      "targets": [{"kind": ["lib"]}]
    },
    {
      "id": "reg/crypto 1.0.0",
      "name": "crypto",
      "version": "1.0.0",
      "license": "ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT-0)",
      "license_file": null,
      "manifest_path": "$dir/crates/crypto-1.0.0/Cargo.toml",
      "targets": [{"kind": ["lib"]}]
    },
    {
      "id": "reg/helper-macro 0.1.0",
      "name": "helper-macro",
      "version": "0.1.0",
      "license": "MIT",
      "license_file": null,
      "manifest_path": "$dir/crates/helper-macro-0.1.0/Cargo.toml",
      "targets": [{"kind": ["proc-macro"]}]
    },
    {
      "id": "reg/build-tool 0.2.0",
      "name": "build-tool",
      "version": "0.2.0",
      "license": "MIT",
      "license_file": null,
      "manifest_path": "$dir/crates/build-tool-0.2.0/Cargo.toml",
      "targets": [{"kind": ["lib"]}]
    },
    {
      "id": "reg/dev-only 0.3.0",
      "name": "dev-only",
      "version": "0.3.0",
      "license": "MIT",
      "license_file": null,
      "manifest_path": "$dir/crates/dev-only-0.3.0/Cargo.toml",
      "targets": [{"kind": ["lib"]}]
    }
  ],
  "resolve": {
    "nodes": [
      {
        "id": "ws/app 0.1.0",
        "deps": [
          {"pkg": "reg/alpha 1.0.0", "dep_kinds": [{"kind": null}]},
          {"pkg": "reg/beta 2.1.0", "dep_kinds": [{"kind": null}]},
          {"pkg": "reg/gamma 0.5.0", "dep_kinds": [{"kind": null}]},
          {"pkg": "reg/crypto 1.0.0", "dep_kinds": [{"kind": null}]},
          {"pkg": "reg/helper-macro 0.1.0", "dep_kinds": [{"kind": null}]},
          {"pkg": "reg/build-tool 0.2.0", "dep_kinds": [{"kind": "build"}]},
          {"pkg": "reg/dev-only 0.3.0", "dep_kinds": [{"kind": "dev"}]}
        ]
      },
      {"id": "reg/alpha 1.0.0", "deps": []},
      {"id": "reg/beta 2.1.0", "deps": []},
      {"id": "reg/gamma 0.5.0", "deps": []},
      {"id": "reg/crypto 1.0.0", "deps": []},
      {"id": "reg/helper-macro 0.1.0", "deps": [{"pkg": "reg/build-tool 0.2.0", "dep_kinds": [{"kind": null}]}]},
      {"id": "reg/build-tool 0.2.0", "deps": []},
      {"id": "reg/dev-only 0.3.0", "deps": []}
    ]
  }
}
JSON

  cat > "$dir/build.jsonl" << 'JSONL'
{"reason":"compiler-artifact","package_id":"reg/build-tool 0.2.0","target":{"kind":["lib"]}}
{"reason":"compiler-artifact","package_id":"reg/helper-macro 0.1.0","target":{"kind":["proc-macro"]}}
{"reason":"compiler-artifact","package_id":"reg/alpha 1.0.0","target":{"kind":["lib"]}}
{"reason":"compiler-artifact","package_id":"reg/beta 2.1.0","target":{"kind":["lib"]}}
{"reason":"compiler-artifact","package_id":"reg/gamma 0.5.0","target":{"kind":["lib"]}}
{"reason":"compiler-artifact","package_id":"reg/crypto 1.0.0","target":{"kind":["lib"]}}
{"reason":"compiler-artifact","package_id":"ws/app 0.1.0","target":{"kind":["bin"]}}
JSONL

  cat > "$dir/tree-all.txt" << 'TREE'
ownrmm-demo v0.1.0
alpha v1.0.0
beta v2.1.0
gamma v0.5.0
crypto v1.0.0
helper-macro v0.1.0
build-tool v0.2.0
dev-only v0.3.0
TREE

  cat > "$dir/tree-nodev.txt" << 'TREE'
ownrmm-demo v0.1.0
alpha v1.0.0
beta v2.1.0
gamma v0.5.0
crypto v1.0.0
helper-macro v0.1.0
build-tool v0.2.0
TREE

  cat > "$dir/ledger.md" << 'MD'
# Rust crates

## Built with

### Linked into what ships

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `alpha` | `1.0.0` | MIT OR Apache-2.0 | test |
| `beta` | `2.1.0` | MIT AND BSD-3-Clause | test |
| `build-tool` | `0.2.0` | MIT | build only |
| `crypto` | `1.0.0` | ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT-0) | test |
| `gamma` | `0.5.0` | (MIT OR Apache-2.0) AND Unicode-3.0 | test |
| `helper-macro` | `0.1.0` | MIT | proc macro |

### Tests and code generation only

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `dev-only` | `0.3.0` | MIT | tests |
MD
}

run_case() {
  local dir="$1" target="$2" out="$3"
  "$BIN" \
    --build-log "$dir/build.jsonl" \
    --metadata "$dir/metadata.json" \
    --workspace-tree "$dir/tree-all.txt" \
    --workspace-nodev-tree "$dir/tree-nodev.txt" \
    --ledger "$dir/ledger.md" \
    --texts-dir "$ROOT/licenses/texts" \
    --target "$target" \
    --program "ownrmm-demo" \
    --out "$out"
}

refuses() {
  local label="$1" want="$2" dir="$3"
  local out_log="$tmp/err.log"
  if run_case "$dir" "x86_64-pc-windows-msvc" "$dir/out.txt" > "$out_log" 2>&1; then
    cat "$out_log" >&2
    echo "FAIL: expected failure ($label), but succeeded" >&2
    exit 1
  fi
  if ! grep -qF -- "$want" "$out_log"; then
    cat "$out_log" >&2
    echo "FAIL: $label did not report '$want'" >&2
    exit 1
  fi
  echo "ok    refused: $label"
}

# 1. Positive Windows build + deterministic repeatability across different dirs & CRLF vs LF inputs.
make_fixture "$tmp/win-a" no
make_fixture "$tmp/win-b" yes
run_case "$tmp/win-a" "x86_64-pc-windows-msvc" "$tmp/win-a.txt" > /dev/null
run_case "$tmp/win-b" "x86_64-pc-windows-msvc" "$tmp/win-b.txt" > /dev/null
cmp -s "$tmp/win-a.txt" "$tmp/win-b.txt" || { echo "FAIL: Windows notices differed across runs/CRLF"; exit 1; }
! grep -q $'\r' "$tmp/win-a.txt" || { echo "FAIL: output contains CR byte"; exit 1; }
! grep -qF "$tmp" "$tmp/win-a.txt" || { echo "FAIL: output leaked local temp path"; exit 1; }
grep -qF "Microsoft Windows C Runtime" "$tmp/win-a.txt" || { echo "FAIL: Windows build missing CRT notice"; exit 1; }
grep -qF "The Rust Standard Library (rustc 1.99.1, Windows MSVC targets)" "$tmp/win-a.txt" || { echo "FAIL: Windows build missing Rust stdlib notice"; exit 1; }
grep -qF "alpha 1.0.0 (MIT OR Apache-2.0)" "$tmp/win-a.txt" || { echo "FAIL: missing alpha"; exit 1; }
grep -qF "beta 2.1.0 (MIT AND BSD-3-Clause)" "$tmp/win-a.txt" || { echo "FAIL: missing beta"; exit 1; }
grep -qF "Router Authors" "$tmp/win-a.txt" || { echo "FAIL: missing beta BSD-3-Clause text"; exit 1; }
grep -qF "Copyright 2026 Gamma Contributors" "$tmp/win-a.txt" || { echo "FAIL: missing gamma COPYRIGHT"; exit 1; }
grep -qF "UNICODE LICENSE V3" "$tmp/win-a.txt" || { echo "FAIL: missing gamma Unicode-3.0"; exit 1; }
! grep -qF "helper-macro 0.1.0" "$tmp/win-a.txt" || { echo "FAIL: proc-macro leaked into notices"; exit 1; }
! grep -qF "build-tool 0.2.0" "$tmp/win-a.txt" || { echo "FAIL: build-only dep leaked into notices"; exit 1; }
! grep -qF "dev-only 0.3.0" "$tmp/win-a.txt" || { echo "FAIL: dev-only dep leaked into notices"; exit 1; }
echo "ok    Windows positive collection & byte-for-byte repeatability (LF/CRLF & path independent)"

# 2. Positive Linux build omits Windows CRT and uses Unix Rust stdlib notice.
run_case "$tmp/win-a" "x86_64-unknown-linux-gnu" "$tmp/linux.txt" > /dev/null
! grep -qF "Microsoft Windows C Runtime" "$tmp/linux.txt" || { echo "FAIL: Linux build included Windows CRT notice"; exit 1; }
grep -qF "The Rust Standard Library (rustc 1.99.1, Unix targets)" "$tmp/linux.txt" || { echo "FAIL: Linux build missing Unix stdlib notice"; exit 1; }
echo "ok    Linux positive collection (Unix stdlib, no Windows CRT)"

# 3. Negative fail-closed tests.
make_fixture "$tmp/neg-missing-file"
rm -f "$tmp/neg-missing-file/crates/alpha-1.0.0/LICENSE-MIT" "$tmp/neg-missing-file/crates/alpha-1.0.0/LICENSE-APACHE"
refuses "missing license file" "no license text file found" "$tmp/neg-missing-file"

make_fixture "$tmp/neg-empty-file"
printf '   \n\t\n' > "$tmp/neg-empty-file/crates/alpha-1.0.0/LICENSE-MIT"
rm -f "$tmp/neg-empty-file/crates/alpha-1.0.0/LICENSE-APACHE"
refuses "empty license file" "is empty" "$tmp/neg-empty-file"

make_fixture "$tmp/neg-unsatisfied-and"
rm -f "$tmp/neg-unsatisfied-and/crates/beta-2.1.0/LICENSE.bsd"
refuses "unsatisfied AND license expression" "missing license text satisfying 'BSD-3-Clause'" "$tmp/neg-unsatisfied-and"

# shellcheck disable=SC2016  # literal Markdown backticks
{
  make_fixture "$tmp/neg-extra-ledger"
  echo '| `ghost-crate` | `9.9.9` | MIT | stale |' >> "$tmp/neg-extra-ledger/ledger.md"
  refuses "extra crate in ledger" "extra crate in ledger" "$tmp/neg-extra-ledger"

  make_fixture "$tmp/neg-missing-ledger"
  grep -v '`alpha`' "$tmp/neg-missing-ledger/ledger.md" > "$tmp/neg-missing-ledger/ledger2.md"
  mv "$tmp/neg-missing-ledger/ledger2.md" "$tmp/neg-missing-ledger/ledger.md"
  refuses "missing crate in ledger" "workspace crate missing from ledger: alpha 1.0.0" "$tmp/neg-missing-ledger"

  make_fixture "$tmp/neg-test-only-compiled"
  sed 's/| `alpha` | `1.0.0` | MIT OR Apache-2.0 | test |//' "$tmp/neg-test-only-compiled/ledger.md" > "$tmp/neg-test-only-compiled/ledger2.md"
  echo '| `alpha` | `1.0.0` | MIT OR Apache-2.0 | test |' >> "$tmp/neg-test-only-compiled/ledger2.md"
  mv "$tmp/neg-test-only-compiled/ledger2.md" "$tmp/neg-test-only-compiled/ledger.md"
  refuses "compiled crate listed only in tests section" "missing from shipping sections of ledger: alpha 1.0.0" "$tmp/neg-test-only-compiled"

  make_fixture "$tmp/neg-version-mismatch"
  sed 's/`1.0.0`/`1.0.1`/' "$tmp/neg-version-mismatch/ledger.md" > "$tmp/neg-version-mismatch/ledger2.md"
  mv "$tmp/neg-version-mismatch/ledger2.md" "$tmp/neg-version-mismatch/ledger.md"
  refuses "version mismatch in ledger" "extra crate in ledger not in workspace tree: alpha 1.0.1" "$tmp/neg-version-mismatch"
}

make_fixture "$tmp/neg-license-mismatch"
sed 's/MIT AND BSD-3-Clause/MIT/' "$tmp/neg-license-mismatch/ledger.md" > "$tmp/neg-license-mismatch/ledger2.md"
mv "$tmp/neg-license-mismatch/ledger2.md" "$tmp/neg-license-mismatch/ledger.md"
refuses "license mismatch in ledger" "license mismatch for beta 2.1.0" "$tmp/neg-license-mismatch"

make_fixture "$tmp/neg-empty-log"
: > "$tmp/neg-empty-log/build.jsonl"
refuses "empty build log" "build log contains no compiled workspace artifacts" "$tmp/neg-empty-log"

# 4. Real workspace ledger reconciliation + unpacked crate verification.
./scripts/third-party-notices.sh --check-ledger-only
echo "third-party-notices.sh: every case holds"
