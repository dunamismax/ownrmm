# Rust crates

Every third-party Rust crate OwnRMM builds with, at its exact version, with its license. OwnRMM is MIT licensed ([LICENSE](../LICENSE)); every crate here must be compatible with that, and nothing under a copyleft license is linked into the server, the agent or the tools ([AGENTS.md](../AGENTS.md#12-repository-boundaries)).

A crate is pinned exactly (`name = "=1.2.3"`) in `[workspace.dependencies]` in the root [Cargo.toml](../Cargo.toml) and taken with `name.workspace = true`; `scripts/check-workspace.sh` refuses anything else. The commit that first uses a crate adds its row here, and a row for every crate it brings in. Read versions and licenses from `cargo metadata --locked`, never from memory.

## Built with

Read from `cargo metadata --locked` on 2026-12-10 (`P0.5`). axum, tokio, sqlx, rustls and the Argon2 and WebAuthn crates are chosen and pinned at first use.

Every license below is MIT, Apache-2.0, BSD or the Unlicense, or offers one of them as a choice; where a crate offers a choice, OwnRMM takes MIT or Apache-2.0. `unicode-ident` adds the Unicode-3.0 license for the data tables it carries, which is permissive.

### Linked into what ships

`ownrmm-proto` is a dependency of every other crate, so these are in the server, the agent and the tools.

| Crate | Version | License | Used by | Purpose |
| --- | --- | --- | --- | --- |
| `block-buffer` | `0.12.2` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `digest` |
| `cfg-if` | `1.0.5` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `chacha20`, `curve25519-dalek`, `getrandom`, `sha2` |
| `const-oid` | `0.10.3` | Apache-2.0 OR MIT | `ownrmm-proto`, and so every binary | Brought in by `digest` |
| `cpufeatures` | `0.3.2` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `chacha20`, `curve25519-dalek`, `sha2` |
| `crypto-common` | `0.2.2` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `digest` |
| `curve25519-dalek` | `5.1.0` | BSD-3-Clause | `ownrmm-proto`, and so every binary | Brought in by `ed25519-dalek` |
| `curve25519-dalek-derive` | `0.1.1` | MIT/Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `curve25519-dalek` |
| `digest` | `0.11.3` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `curve25519-dalek`, `sha2` |
| `ed25519` | `3.0.0` | Apache-2.0 OR MIT | `ownrmm-proto`, and so every binary | Brought in by `ed25519-dalek` |
| `ed25519-dalek` | `3.0.0` | BSD-3-Clause | `ownrmm-proto`, and so every binary | Ed25519 signing and strict verification (PR-19, PR-20) |
| `fiat-crypto` | `0.3.0` | MIT OR Apache-2.0 OR BSD-1-Clause | `ownrmm-proto`, and so every binary | Brought in by `curve25519-dalek` |
| `hybrid-array` | `0.4.16` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `block-buffer`, `crypto-common` |
| `itoa` | `1.0.19` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `serde_json` |
| `libc` | `0.2.191` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `cpufeatures`, `errno`, `getrandom`, `rustix`, `wait-timeout` |
| `memchr` | `2.8.4` | Unlicense OR MIT | `ownrmm-proto`, and so every binary | Brought in by `serde_json`, `winnow` |
| `proc-macro2` | `1.0.107` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `borsh-derive`, `curve25519-dalek-derive`, `quote`, `serde_derive`, `syn`, `thiserror-impl`, `ts-rs-macros` |
| `quote` | `1.0.47` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `borsh-derive`, `curve25519-dalek-derive`, `serde_derive`, `syn`, `thiserror-impl`, `ts-rs-macros` |
| `rustc_version` | `0.4.1` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `curve25519-dalek` |
| `semver` | `1.0.28` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `rustc_version` |
| `serde` | `1.0.230` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Serialising and deserialising the wire types |
| `serde_core` | `1.0.230` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `serde`, `serde_json`, `toml_datetime` |
| `serde_derive` | `1.0.230` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `serde`, `serde_core` |
| `serde_json` | `1.0.157` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | JSON for the wire types, fed from the crate's own strict parser |
| `sha2` | `0.11.3` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | SHA-256 (PR-14, MT-91) |
| `signature` | `3.0.0` | Apache-2.0 OR MIT | `ownrmm-proto`, and so every binary | Brought in by `ed25519` |
| `subtle` | `2.6.1` | BSD-3-Clause | `ownrmm-proto`, and so every binary | Brought in by `curve25519-dalek`, `ed25519-dalek` |
| `syn` | `2.0.119` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `curve25519-dalek-derive`, `ts-rs-macros` |
| `syn` | `3.0.10` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `borsh-derive`, `serde_derive`, `thiserror-impl` |
| `typenum` | `1.20.1` | MIT OR Apache-2.0 | `ownrmm-proto`, and so every binary | Brought in by `hybrid-array` |
| `unicode-ident` | `1.0.27` | (MIT OR Apache-2.0) AND Unicode-3.0 | `ownrmm-proto`, and so every binary | Brought in by `proc-macro2`, `syn` |
| `zeroize` | `1.9.2` | Apache-2.0 OR MIT | `ownrmm-proto`, and so every binary | Brought in by `curve25519-dalek`, `ed25519-dalek` |
| `zmij` | `1.0.23` | MIT | `ownrmm-proto`, and so every binary | Brought in by `serde_json` |

`proc-macro2`, `quote`, `syn` (two versions), `serde_derive`, `curve25519-dalek-derive`, `unicode-ident`, `rustc_version` and `semver` run only while the workspace is compiled (derive macros and a build script); no byte of them is in a binary. `libc` and `cpufeatures` are taken on some targets only.

### Tests and code generation only

Never in a release build of any binary: `proptest` is a dev-dependency, and `ts-rs` is a dev-dependency and an optional dependency behind the `typescript` feature, which only the TypeScript generator enables.

| Crate | Version | License | Used by | Purpose |
| --- | --- | --- | --- | --- |
| `autocfg` | `1.5.1` | Apache-2.0 OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `num-traits` |
| `bit-set` | `0.11.1` | Apache-2.0 OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `bit-vec` | `0.10.2` | Apache-2.0 OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `bit-set`, `proptest` |
| `bitflags` | `2.13.2` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest`, `rustix` |
| `chacha20` | `0.10.2` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `core_detect` | `1.0.0` | MIT/Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `errno` | `0.3.15` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `rustix` |
| `fastrand` | `2.5.0` | Apache-2.0 OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `tempfile` |
| `fnv` | `1.0.7` | Apache-2.0 / MIT | `ownrmm-proto` (tests and the generator) | Brought in by `rusty-fork` |
| `getrandom` | `0.4.4` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `rand`, `tempfile` |
| `linux-raw-sys` | `0.12.1` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `rustix` |
| `num-traits` | `0.2.19` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `once_cell` | `1.21.4` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `borsh-derive`, `tempfile` |
| `proptest` | `1.12.0` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Property tests of every message |
| `quick-error` | `1.2.3` | MIT/Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `rusty-fork` |
| `r-efi` | `7.2.0` | MIT OR Apache-2.0 OR LGPL-2.1-or-later | `ownrmm-proto` (tests and the generator) | Brought in by `getrandom` |
| `rand` | `0.10.5` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `rand_core` | `0.10.1` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `chacha20`, `getrandom`, `rand`, `rand_xorshift` |
| `rand_xorshift` | `0.5.0` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `regex-syntax` | `0.8.12` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `rustix` | `1.1.6` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `tempfile` |
| `rusty-fork` | `0.3.1` | MIT/Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `tempfile` | `3.27.0` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest`, `rusty-fork` |
| `termcolor` | `1.4.1` | Unlicense OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `ts-rs-macros` |
| `thiserror` | `2.0.21` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `ts-rs` |
| `thiserror-impl` | `2.0.21` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `thiserror` |
| `ts-rs` | `12.0.1` | MIT | `ownrmm-proto` (tests and the generator) | Generates `web/src/lib/api/` from the operator API's types |
| `ts-rs-macros` | `12.0.1` | MIT | `ownrmm-proto` (tests and the generator) | Brought in by `ts-rs` |
| `unarray` | `0.1.4` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `wait-timeout` | `0.2.1` | MIT/Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `rusty-fork` |
| `winapi-util` | `0.1.11` | Unlicense OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `termcolor` |
| `windows-link` | `0.2.1` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `windows-sys` |
| `windows-sys` | `0.61.2` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `errno`, `rustix`, `tempfile`, `winapi-util` |

### The fuzz harness

`crates/ownrmm-proto/fuzz/` is outside the workspace, has its own `Cargo.lock`, and is built only by `cargo fuzz` on a developer's machine. Beyond the crates above it uses:

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `arbitrary` | `1.5.0` | MIT OR Apache-2.0 | Brought in by `libfuzzer-sys` |
| `cc` | `1.13.0` | MIT OR Apache-2.0 | Brought in by `libfuzzer-sys` |
| `find-msvc-tools` | `0.1.17` | MIT OR Apache-2.0 | Brought in by `libfuzzer-sys` |
| `jobserver` | `0.1.35` | MIT OR Apache-2.0 | Brought in by `libfuzzer-sys` |
| `libfuzzer-sys` | `0.4.13` | (MIT OR Apache-2.0) AND NCSA | The libFuzzer runtime and its entry macro |
| `shlex` | `2.0.1` | MIT OR Apache-2.0 | Brought in by `libfuzzer-sys` |

A direct dependency of `ownrmm-agent-core` or `ownrmm-agent` also needs a line in [agent-dependencies.md](agent-dependencies.md) saying why the agent needs it.
