# Rust crates

Every third-party Rust crate OwnRMM builds with, at its exact version, with its license. OwnRMM is MIT licensed ([LICENSE](../LICENSE)); every crate here must be compatible with that, and nothing under a copyleft license is linked into the server, the agent or the tools ([AGENTS.md](../AGENTS.md#12-repository-boundaries)).

A crate is pinned exactly (`name = "=1.2.3"`) in `[workspace.dependencies]` in the root [Cargo.toml](../Cargo.toml) and taken with `name.workspace = true`; `scripts/check-workspace.sh` refuses anything else. The commit that first uses a crate adds its row here, and a row for every crate it brings in. Read versions and licenses from `cargo metadata --locked`, never from memory.

Every finished release build (`ownrmm-agent.exe` and its MSI, `ownrmm-cli.exe`, and the `ownrmm-server` + `ownrmm-cli` release staged by `deploy/update.sh`) collects its `THIRD-PARTY-NOTICES.txt` from what that build actually compiled (`cargo build --message-format=json-render-diagnostics` + `cargo metadata --locked`) via `scripts/third-party-notices.rs`, and fails closed if any compiled crate's license text is missing or empty, if its SPDX license expression is unsatisfied, or if this ledger disagrees with the workspace's resolved crates (`P5.6`).

## Built with

Read from `cargo metadata --locked` on 2026-12-10 (`P0.5`, `P0.6` for the database layer, `P1.1` for the server, and `P1.2a` for operators' credentials) and on 2026-12-13 (`P1.2n` for a passkey's signature). rustls and its crypto provider, aws-lc-rs, were added on 2026-12-13 (`P1.5a`), `webpki-roots` (plus `sha1` reaching the agent) on 2026-12-14 (`P1.5b`), and `windows-sys` reaching `ownrmm-agent` on Windows targets on 2026-12-15 (`P1.6c`).

Every license below is MIT, Apache-2.0, BSD or the Unlicense, or offers one of them as a choice, except where a section names another permissive license; where a crate offers a choice, OwnRMM takes MIT or Apache-2.0. `unicode-ident` adds the Unicode-3.0 license for the data tables it carries, which is permissive.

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

### The database layer

Added on 2026-12-10 (`P0.6`), read from `cargo metadata --locked` and `cargo tree -p ownrmm-db -e no-dev --target all`. Only `ownrmm-db` depends directly on `sqlx` (`scripts/check-workspace.sh` enforces this). Both `ownrmm-db` and `ownrmm-server` depend directly on `tokio`. The server and the operator tool include both crates. Neither reaches the agent. `sqlx` is taken with no TLS backend and no `json`, `chrono` or `time` feature; its macros and the crates they need run only at compile time. A crate that an earlier table already lists is not repeated.

The licenses new to this ledger are Zlib and BSL-1.0 (each offered beside MIT or Apache-2.0, or permissive by itself), and Unicode-3.0 for the ICU data that `idna` uses to read a host name; all are permissive.

`Cargo.lock` also names crates that no OwnRMM build compiles, because Cargo resolves every optional dependency of every crate: sqlx's MySQL and SQLite drivers and what only they need. They have no row here. `cargo tree` is what says a crate is built.

`sqlx-postgres` signs in with SCRAM, which needs random bytes, so `rand`, `getrandom` and what they bring are linked into the server and the operator tool. They entered this ledger with `proptest` (`P0.5`) and were listed under tests only until `P1.1` corrected it; their versions and licenses were right throughout. The same goes for `thiserror`, `bitflags`, `num-traits`, `once_cell` and the two `windows` crates.

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `allocator-api2` | `0.2.22` | MIT OR Apache-2.0 | Brought in by `hashbrown` |
| `atoi` | `2.0.0` | MIT | Brought in by `sqlx-postgres` |
| `autocfg` | `1.5.1` | Apache-2.0 OR MIT | Brought in by `num-traits` |
| `base64` | `0.22.1` | MIT OR Apache-2.0 | Brought in by `sqlx-core`, `sqlx-postgres` |
| `bitflags` | `2.13.2` | MIT OR Apache-2.0 | Brought in by `objc2-core-foundation`, `redox_syscall`, `sqlx-postgres` |
| `byteorder` | `1.5.1` | Unlicense OR MIT | Brought in by `sqlx-postgres` |
| `bytes` | `1.12.2` | MIT | Brought in by `sqlx-core`, `tokio` |
| `chacha20` | `0.10.2` | MIT OR Apache-2.0 | Brought in by `rand` |
| `cmov` | `0.5.4` | Apache-2.0 OR MIT | Brought in by `ctutils` |
| `crc` | `3.4.0` | MIT OR Apache-2.0 | Brought in by `sqlx-core`, `sqlx-postgres` |
| `crc-catalog` | `2.5.0` | MIT OR Apache-2.0 | Brought in by `crc` |
| `crossbeam-queue` | `0.3.14` | MIT OR Apache-2.0 | Brought in by `sqlx-core` |
| `crossbeam-utils` | `0.8.23` | MIT OR Apache-2.0 | Brought in by `crossbeam-queue` |
| `ctutils` | `0.4.9` | Apache-2.0 OR MIT | Brought in by `digest` |
| `displaydoc` | `0.2.7` | MIT OR Apache-2.0 | Brought in by `icu_collections`, `icu_locale_core`, `icu_properties`, `icu_provider`, `tinystr`, `zerotrie` |
| `dotenvy` | `0.15.7` | MIT | Brought in by `sqlx-macros-core`, `sqlx-postgres` |
| `either` | `1.19.0` | MIT OR Apache-2.0 | Brought in by `sqlx-core`, `sqlx-macros-core` |
| `equivalent` | `1.0.3` | Apache-2.0 OR MIT | Brought in by `hashbrown`, `indexmap` |
| `etcetera` | `0.11.0` | MIT OR Apache-2.0 | Brought in by `sqlx-postgres` |
| `event-listener` | `5.4.2` | Apache-2.0 OR MIT | Brought in by `sqlx-core` |
| `foldhash` | `0.2.0` | Zlib | Brought in by `hashbrown` |
| `form_urlencoded` | `1.2.3` | MIT OR Apache-2.0 | Brought in by `url` |
| `futures-channel` | `0.3.34` | MIT OR Apache-2.0 | Brought in by `sqlx-postgres` |
| `futures-core` | `0.3.34` | MIT OR Apache-2.0 | Brought in by `futures-channel`, `futures-intrusive`, `futures-util`, `sqlx-core`, `sqlx-postgres`, `tokio-stream` |
| `futures-intrusive` | `0.5.0` | MIT OR Apache-2.0 | Brought in by `sqlx-core` |
| `futures-io` | `0.3.34` | MIT OR Apache-2.0 | Brought in by `futures-util`, `sqlx-core` |
| `futures-sink` | `0.3.34` | MIT OR Apache-2.0 | Brought in by `futures-channel`, `futures-util` |
| `futures-task` | `0.3.34` | MIT OR Apache-2.0 | Brought in by `futures-util` |
| `futures-util` | `0.3.34` | MIT OR Apache-2.0 | Brought in by `sqlx-core`, `sqlx-postgres` |
| `getrandom` | `0.4.4` | MIT OR Apache-2.0 | The server's random source, as a direct dependency of `ownrmm-server` (`P1.1`); also brought in by `rand` |
| `hashbrown` | `0.16.1` | MIT OR Apache-2.0 | Brought in by `hashlink`, `sqlx-core` |
| `hashbrown` | `0.17.2` | MIT OR Apache-2.0 | Brought in by `indexmap` |
| `hashlink` | `0.11.1` | MIT OR Apache-2.0 | Brought in by `sqlx-core` |
| `heck` | `0.5.0` | MIT OR Apache-2.0 | Brought in by `sqlx-macros-core` |
| `hex` | `0.4.3` | MIT OR Apache-2.0 | Brought in by `sqlx-macros-core`, `sqlx-postgres` |
| `hkdf` | `0.13.0` | MIT OR Apache-2.0 | Brought in by `sqlx-postgres` |
| `hmac` | `0.13.0` | MIT OR Apache-2.0 | Brought in by `hkdf`, `sqlx-postgres` |
| `icu_collections` | `2.4.0` | Unicode-3.0 | Brought in by `icu_normalizer`, `icu_properties` |
| `icu_locale_core` | `2.4.0` | Unicode-3.0 | Brought in by `icu_properties`, `icu_provider` |
| `icu_normalizer` | `2.4.0` | Unicode-3.0 | Brought in by `idna_adapter` |
| `icu_normalizer_data` | `2.4.0` | Unicode-3.0 | Brought in by `icu_normalizer` |
| `icu_properties` | `2.4.0` | Unicode-3.0 | Brought in by `icu_normalizer`, `idna_adapter` |
| `icu_properties_data` | `2.4.0` | Unicode-3.0 | Brought in by `icu_properties` |
| `icu_provider` | `2.4.0` | Unicode-3.0 | Brought in by `icu_normalizer`, `icu_properties` |
| `idna` | `1.1.0` | MIT OR Apache-2.0 | Brought in by `url` |
| `idna_adapter` | `1.2.2` | Apache-2.0 OR MIT | Brought in by `idna` |
| `indexmap` | `2.14.2` | Apache-2.0 OR MIT | Brought in by `sqlx-core` |
| `libredox` | `0.1.25` | MIT | Brought in by `whoami` |
| `litemap` | `0.8.3` | Unicode-3.0 | Brought in by `icu_locale_core` |
| `lock_api` | `0.4.14` | MIT OR Apache-2.0 | Brought in by `futures-intrusive`, `parking_lot` |
| `log` | `0.4.35` | MIT OR Apache-2.0 | Brought in by `sqlx-core`, `sqlx-postgres`, `tracing` |
| `md-5` | `0.11.0` | MIT OR Apache-2.0 | Brought in by `sqlx-postgres` |
| `mio` | `1.2.5` | MIT | Brought in by `tokio` |
| `num-traits` | `0.2.19` | MIT OR Apache-2.0 | Brought in by `atoi` |
| `objc2-core-foundation` | `0.3.2` | Zlib OR Apache-2.0 OR MIT | Brought in by `objc2-system-configuration` |
| `objc2-system-configuration` | `0.3.2` | Zlib OR Apache-2.0 OR MIT | Brought in by `whoami` |
| `once_cell` | `1.21.4` | MIT OR Apache-2.0 | Brought in by `tracing-core` |
| `parking` | `2.2.1` | Apache-2.0 OR MIT | Brought in by `event-listener` |
| `parking_lot` | `0.12.5` | MIT OR Apache-2.0 | Brought in by `futures-intrusive` |
| `parking_lot_core` | `0.9.12` | MIT OR Apache-2.0 | Brought in by `parking_lot` |
| `percent-encoding` | `2.3.2` | MIT OR Apache-2.0 | Brought in by `form_urlencoded`, `sqlx-core`, `url` |
| `pin-project-lite` | `0.2.19` | Apache-2.0 OR MIT | Brought in by `event-listener`, `futures-util`, `tokio`, `tokio-stream`, `tracing` |
| `potential_utf` | `0.1.6` | Unicode-3.0 | Brought in by `icu_collections` |
| `r-efi` | `7.2.0` | MIT OR Apache-2.0 OR LGPL-2.1-or-later | Brought in by `getrandom` |
| `rand` | `0.10.5` | MIT OR Apache-2.0 | Brought in by `sqlx-postgres` |
| `rand_core` | `0.10.1` | MIT OR Apache-2.0 | Brought in by `chacha20`, `getrandom`, `rand` |
| `redox_syscall` | `0.5.18` | MIT | Brought in by `parking_lot_core` |
| `scopeguard` | `1.2.0` | MIT OR Apache-2.0 | Brought in by `lock_api` |
| `slab` | `0.4.12` | MIT | Brought in by `futures-util` |
| `smallvec` | `1.16.6` | MIT OR Apache-2.0 | Brought in by `icu_normalizer`, `idna`, `parking_lot_core`, `sqlx-core`, `sqlx-postgres` |
| `socket2` | `0.6.5` | MIT OR Apache-2.0 | Brought in by `tokio` |
| `sqlx` | `0.9.1` | MIT OR Apache-2.0 | PostgreSQL access: compile-time-checked queries, the connection pool and the migrator (D-4) |
| `sqlx-core` | `0.9.1` | MIT OR Apache-2.0 | Brought in by `sqlx`, `sqlx-macros`, `sqlx-macros-core`, `sqlx-postgres` |
| `sqlx-macros` | `0.9.1` | MIT OR Apache-2.0 | Brought in by `sqlx` |
| `sqlx-macros-core` | `0.9.1` | MIT OR Apache-2.0 | Brought in by `sqlx-macros` |
| `sqlx-postgres` | `0.9.1` | MIT OR Apache-2.0 | Brought in by `sqlx`, `sqlx-macros-core` |
| `stable_deref_trait` | `1.2.1` | MIT OR Apache-2.0 | Brought in by `yoke` |
| `stringprep` | `0.1.5` | MIT/Apache-2.0 | Brought in by `sqlx-postgres` |
| `synstructure` | `0.14.0` | MIT | Brought in by `yoke-derive`, `zerofrom-derive` |
| `thiserror` | `2.0.21` | MIT OR Apache-2.0 | Brought in by `sqlx-core`, `sqlx-macros-core`, `sqlx-postgres` |
| `thiserror-impl` | `2.0.21` | MIT OR Apache-2.0 | Brought in by `thiserror` |
| `tinystr` | `0.8.5` | Unicode-3.0 | Brought in by `icu_locale_core` |
| `tinyvec` | `1.13.3` | Zlib OR Apache-2.0 OR MIT | Brought in by `unicode-normalization` |
| `tokio` | `1.54.1` | MIT | The async runtime for `sqlx` and the server (D-3) |
| `tokio-stream` | `0.1.19` | MIT | Brought in by `sqlx-core` |
| `tracing` | `0.1.44` | MIT | Brought in by `sqlx-core`, `sqlx-postgres` |
| `tracing-attributes` | `0.1.31` | MIT | Brought in by `tracing` |
| `tracing-core` | `0.1.36` | MIT | Brought in by `tracing` |
| `unicode-bidi` | `0.3.18` | MIT OR Apache-2.0 | Brought in by `stringprep` |
| `unicode-normalization` | `0.1.26` | (MIT OR Apache-2.0) AND Unicode-3.0 | Brought in by `stringprep` |
| `unicode-properties` | `0.1.5` | (MIT OR Apache-2.0) AND Unicode-3.0 | Brought in by `stringprep` |
| `url` | `2.5.9` | MIT OR Apache-2.0 | Brought in by `sqlx-core`, `sqlx-macros-core` |
| `utf8_iter` | `1.1.0` | Apache-2.0 OR MIT | Brought in by `icu_collections`, `idna` |
| `utf_types` | `1.0.0` | Apache-2.0 OR MIT | Brought in by `utf8_iter` |
| `uuid` | `1.29.3` | Apache-2.0 OR MIT | Brought in by `sqlx-core`, `sqlx-postgres` |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Brought in by `mio` |
| `whoami` | `2.1.3` | Apache-2.0 OR BSL-1.0 OR MIT | Brought in by `sqlx-postgres` |
| `windows-link` | `0.2.1` | MIT OR Apache-2.0 | Brought in by `parking_lot_core`, `windows-sys` |
| `windows-sys` | `0.61.2` | MIT OR Apache-2.0 | Brought in by `etcetera`, `mio`, `socket2`, `tokio` |
| `writeable` | `0.6.4` | Unicode-3.0 | Brought in by `icu_locale_core`, `icu_provider` |
| `yoke` | `0.8.4` | Unicode-3.0 | Brought in by `icu_collections`, `icu_provider`, `zerotrie`, `zerovec` |
| `yoke-derive` | `0.8.4` | Unicode-3.0 | Brought in by `yoke` |
| `zerofrom` | `0.1.8` | Unicode-3.0 | Brought in by `icu_collections`, `icu_provider`, `yoke`, `zerotrie`, `zerovec` |
| `zerofrom-derive` | `0.1.8` | Unicode-3.0 | Brought in by `zerofrom` |
| `zerotrie` | `0.2.5` | Unicode-3.0 | Brought in by `icu_properties`, `icu_provider` |
| `zerovec` | `0.11.9` | Unicode-3.0 | Brought in by `icu_collections`, `icu_locale_core`, `icu_normalizer`, `icu_properties`, `icu_provider`, `potential_utf`, `tinystr` |
| `zerovec-derive` | `0.11.7` | Unicode-3.0 | Brought in by `zerovec` |

### The server

Added on 2026-12-10 (`P1.1`), read from `cargo metadata --locked` and `cargo tree -p ownrmm-server -e no-dev --target all`. `axum`, `hyper` and `hyper-util` are direct dependencies of `ownrmm-server` alone, so these are in the server and in nothing else: not the operator tool, and never the agent. `axum` is taken with one feature, `matched-path`, and `hyper` with `http1` and `server`: no HTTP/2, no client, no TLS (the reverse proxy ends TLS, D-21), no JSON, form or query extractor, and no `tracing`. The server also turns on four more features of `tokio`: `net`, `signal`, `io-util` and `macros`, which is where `tokio-macros` and, on Unix, `signal-hook-registry` and `errno` come from.

`getrandom` (in the table above) is the server's random source, and `P1.1` made it a direct dependency of `ownrmm-server`; `rand` had already linked it in.

Every license here is MIT or Apache-2.0, or offers one of them. `matchit` is MIT and carries a BSD-3-Clause notice for code it took from another router; both are permissive.

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `atomic-waker` | `1.1.2` | Apache-2.0 OR MIT | Brought in by `hyper` |
| `axum` | `0.8.9` | MIT | The router, extractors and middleware of both APIs (D-3). No JSON extractor: every body goes through `ownrmm-proto` |
| `axum-core` | `0.5.6` | MIT | Brought in by `axum` |
| `errno` | `0.3.15` | MIT OR Apache-2.0 | Brought in by `signal-hook-registry` |
| `http` | `1.6.0` | MIT OR Apache-2.0 | Brought in by `axum`, `axum-core`, `http-body`, `http-body-util`, `hyper`, `hyper-util` |
| `http-body` | `1.1.0` | MIT | Brought in by `axum`, `axum-core`, `http-body-util`, `hyper`, `hyper-util` |
| `http-body-util` | `0.1.5` | MIT | Brought in by `axum`, `axum-core` |
| `httparse` | `1.10.1` | MIT OR Apache-2.0 | Brought in by `hyper` |
| `httpdate` | `1.0.3` | MIT OR Apache-2.0 | Brought in by `hyper` |
| `hyper` | `1.13.1` | MIT | HTTP/1.1 on each connection, driven by the server itself so that it can bound headers and connections |
| `hyper-util` | `0.1.22` | MIT | The glue between hyper, tokio and axum's router |
| `matchit` | `0.8.4` | MIT AND BSD-3-Clause | Brought in by `axum` |
| `mime` | `0.3.18` | MIT OR Apache-2.0 | Brought in by `axum`, `axum-core` |
| `signal-hook-registry` | `1.4.9` | MIT OR Apache-2.0 | Brought in by `tokio` |
| `sync_wrapper` | `1.0.3` | Apache-2.0 | Brought in by `axum`, `axum-core`, `tower` |
| `tokio-macros` | `2.7.2` | MIT | Brought in by `tokio` |
| `tower` | `0.5.3` | MIT | Brought in by `axum` |
| `tower-layer` | `0.3.3` | MIT | Brought in by `axum`, `axum-core`, `tower` |
| `tower-service` | `0.3.3` | MIT | Brought in by `axum`, `axum-core`, `hyper-util`, `tower` |

`tokio-macros` runs only while the workspace is compiled.

### Operators' credentials

Added on 2026-12-10 (`P1.2a`), read from `cargo metadata --locked` and `cargo tree -e no-dev --target all` for `ownrmm-db`, `ownrmm-server` and `ownrmm-cli`. `argon2`, `chacha20poly1305`, `hmac`, `sha1` and `subtle` are direct dependencies of `ownrmm-db` in its module `credentials` (`sha1` was also added to `ownrmm-agent-core` in `P1.5b` solely for RFC 6455's `Sec-WebSocket-Accept` digest, and `subtle` is already in the agent through `ownrmm-proto` and `rustls`; the rest stay on the server side alone, since `scripts/check-workspace.sh` refuses `ownrmm-db` anywhere in an agent crate's tree). All are RustCrypto crates in pure Rust, with no C code and no build script that compiles any.

- `argon2` is taken with `alloc` and `zeroize` and without `password-hash`, `getrandom` or `rand_core`: OwnRMM writes and reads the PHC string itself, strictly, and a salt is bytes the caller draws. `chacha20poly1305` is taken with `alloc` and `zeroize` and without `getrandom`: a nonce is bytes the caller draws.
- `hmac`, `subtle`, `chacha20` and `zeroize` were linked already, through `sqlx` and `ed25519-dalek`, and have rows above; `hmac` and `subtle` are now direct dependencies of `ownrmm-db` as well. `sha1` was named in `Cargo.lock` before and built by nothing.
- `getrandom` (in the first table) is now a direct dependency of `ownrmm-cli` too: `bootstrap` draws the first operator's password, seed, salt, nonce and identifier from the operating system.
- `Cargo.lock` also names `password-hash` and `phc`, optional dependencies of `argon2` that no OwnRMM build compiles. They have no row.

Every license here is MIT or Apache-2.0 at the taker's choice.

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `aead` | `0.6.1` | MIT OR Apache-2.0 | Brought in by `chacha20poly1305` |
| `argon2` | `0.6.0` | MIT OR Apache-2.0 | Hashes an operator's password: Argon2id (RFC 9106), at the parameters in `docs/security.md`, section 15 |
| `base64ct` | `1.8.3` | Apache-2.0 OR MIT | Brought in by `argon2` |
| `blake2` | `0.11.0` | MIT OR Apache-2.0 | Brought in by `argon2` |
| `chacha20poly1305` | `0.11.0` | Apache-2.0 OR MIT | Seals a value the server must read back, such as a TOTP seed: XChaCha20-Poly1305 |
| `cipher` | `0.5.2` | MIT OR Apache-2.0 | Brought in by `chacha20`, `chacha20poly1305` |
| `inout` | `0.2.6` | MIT OR Apache-2.0 | Brought in by `aead`, `cipher` |
| `poly1305` | `0.9.1` | Apache-2.0 OR MIT | Brought in by `chacha20poly1305` |
| `sha1` | `0.11.0` | MIT OR Apache-2.0 | HMAC-SHA-1 for a TOTP code (RFC 6238) in `ownrmm-db`, and RFC 6455 `Sec-WebSocket-Accept` in `ownrmm-agent-core` (`P1.5b`) and `ownrmm-server` (`P1.3e`) |
| `universal-hash` | `0.6.1` | MIT OR Apache-2.0 | Brought in by `poly1305` |

`argon2` and `blake2` are compiled optimised in every profile (`[profile.dev.package.*]` in the root `Cargo.toml`), because an unoptimised Argon2 takes seconds for one hash.

### A passkey's signature

Added on 2026-12-13 (`P1.2n`). Each version, license and feature list was read that day from the registry (`cargo info`, and crates.io's record of each release for its date and that it is not yanked), then from `cargo metadata --locked`; what ships was read from `cargo tree -e no-dev --target all` for `ownrmm-server`, `ownrmm-cli`, `ownrmm-agent` and `ownrmm-agent-core`, taken before the pin and after it and compared. `p256` and `rsa` are direct dependencies of `ownrmm-db` alone, for its module `credentials`, so these sixteen crates are in the server and the operator tool and never in the agent: `scripts/check-workspace.sh` refuses the two as a direct dependency of any other crate, and refuses all sixteen anywhere in an agent crate's or a pure crate's tree. Since `P1.2x`, the passkey verifier in `ownrmm-db` uses `p256` for ES256 and `rsa` for RS256. The shipping verifier uses these libraries for signature checks (OA-84). It also derives a decoy ES256 verification key for OA-42. Only tests and builds with `test-support` use `p256` to sign simulated authenticator responses.

- `p256` (released 2026-07-03) is taken with one feature, `ecdsa`, and without its defaults: no `std`, `getrandom`, `pem`, `pkcs8` or `precomputed-tables`. `ecdsa` turns on `arithmetic` and `sha256`, which is where `ecdsa`, `elliptic-curve`, `primefield`, `primeorder` and the rest of the curve's arithmetic come from. It checks ES256: ECDSA over P-256 with SHA-256.
- `rsa` (released 2026-11-08) is taken with one feature, `pkcs1v15`, and without its defaults: no `std`, no `getrandom`, and no `encoding`, so `pkcs1`, `pkcs8` and `spki` are not built. A key is made from the modulus and the exponent that OwnRMM's own readers took from a COSE key. It checks RS256: RSASSA-PKCS1-v1_5 with SHA-256.
- No random source came with them. No `getrandom` feature is on in any of the sixteen, and none was switched on in a crate that was already here. `crypto-bigint`, and through the two crates `crypto-common` and `signature`, have their `rand_core` feature on: `rand_core` `0.10.1` is a crate of traits with no dependency and no feature, which `rand` had already linked into the server and the operator tool.
- Two of the sixteen are built and never called: `rfc6979` (the nonce of a deterministic signature) is a dependency of `ecdsa` that cannot be turned off, and `crypto-primes` (finding a prime, for making a key) is one of `rsa`.
- All sixteen are pure Rust: none has a build script, a procedural macro or C code, so the server's build needs no C compiler for them.
- They also use crates this ledger already lists, which have no second row: `const-oid`, `crypto-common`, `ctutils`, `digest`, `hmac`, `hybrid-array`, `num-traits` (and `autocfg` to build it), `rand_core`, `sha2`, `signature`, `subtle` and `zeroize`. In the server and the operator tool they turn these features on in them: `zeroize` in `block-buffer`, `digest`, `hmac`, `hybrid-array` and `sha2`; `subtle` in `ctutils` and `hybrid-array`; `rand_core` in `crypto-common`; `alloc`, `digest` and `rand_core` in `signature`; `i128` in `subtle`; and `alloc` in `zeroize`. The trees of the agent crates and of the pure crates, features included, are the same line for line as before the pin.
- `Cargo.lock` also names `serdect` `0.4.3`, an optional dependency of several of these crates that no OwnRMM build compiles. It has no row.
- The sixteen are the sixteen that OA-85 counted, name for name.
- Known against them (OA-85): `p256`'s arithmetic has never been independently audited, by its own README; `rsa` was audited in 2019 and has changed since. `cargo audit` on 2026-12-13, with 1,641 advisories loaded, reported nothing against any crate in `Cargo.lock`; RUSTSEC-2023-0071, a timing leak of an RSA private key, is fixed from `rsa` `0.10.0` and never concerned verification, which uses no secret.

Every license here is MIT or Apache-2.0 at the taker's choice; none is copyleft.

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `base16ct` | `1.0.0` | Apache-2.0 OR MIT | Brought in by `elliptic-curve`, `sec1` |
| `cpubits` | `0.1.1` | MIT OR Apache-2.0 | Brought in by `crypto-bigint` |
| `crypto-bigint` | `0.7.12` | Apache-2.0 OR MIT | Brought in by `crypto-primes`, `elliptic-curve`, `primefield`, `rfc6979`, `rsa` |
| `crypto-primes` | `0.7.2` | Apache-2.0 OR MIT | Brought in by `rsa` |
| `der` | `0.8.3` | Apache-2.0 OR MIT | Brought in by `ecdsa`, `sec1` |
| `ecdsa` | `0.17.1` | Apache-2.0 OR MIT | Brought in by `p256` |
| `elliptic-curve` | `0.14.3` | Apache-2.0 OR MIT | Brought in by `ecdsa`, `p256`, `primeorder` |
| `ff` | `0.14.0` | MIT/Apache-2.0 | Brought in by `elliptic-curve`, `group`, `primefield`, `wnaf` |
| `group` | `0.14.0` | MIT/Apache-2.0 | Brought in by `elliptic-curve`, `wnaf` |
| `p256` | `0.14.0` | Apache-2.0 OR MIT | Verifies a passkey's ES256 signature (OA-57, OA-65). Used for nothing else |
| `primefield` | `0.14.0` | Apache-2.0 OR MIT | Brought in by `p256`, `primeorder`, `wnaf` |
| `primeorder` | `0.14.0` | Apache-2.0 OR MIT | Brought in by `p256` |
| `rfc6979` | `0.6.0` | Apache-2.0 OR MIT | Brought in by `ecdsa` |
| `rsa` | `0.10.0` | MIT OR Apache-2.0 | Verifies a passkey's RS256 signature (OA-57, OA-65). Used for nothing else |
| `sec1` | `0.8.1` | Apache-2.0 OR MIT | Brought in by `elliptic-curve` |
| `wnaf` | `0.14.1` | Apache-2.0 OR MIT | Brought in by `primeorder` |

### The agent's TLS

Added on 2026-12-13 (`P1.5a`). Each version and license was read that day from the registry (`cargo info`, and crates.io's record of each release for its date and that it is not yanked), then from `cargo metadata --locked --all-features`; what ships was read from `cargo tree -p ownrmm-agent -e no-dev --target all`, taken before the pin and after it and compared. Since `P2.6d` (2026-12-21), `ownrmm-server` also links `rustls` (enabling `tls12` solely in `crates/ownrmm-server/Cargo.toml` so `ownrmm-agent` remains strictly TLS 1.3-only per `PR-2`) and `webpki-roots` for constrained outbound HTTPS/TLS delivery (`AL-27`, `TM-38`), adding zero new crates to `Cargo.lock`. No version already in `Cargo.lock` moved.

- `rustls` (released 2026-12-11) is taken without its defaults, with two features: `std`, and `aws_lc_rs` for its crypto provider. There is no `tls12`, so the agent cannot speak anything older than TLS 1.3 (PR-2), and no `logging`.
- `aws-lc-rs` (released 2026-12-12) is the provider: a Rust interface to AWS-LC, a C library with assembly that `aws-lc-sys` (released 2026-12-12) carries as source and compiles with the build machine's C compiler. The owner chose it over `ring` on 2026-12-13, from CI builds of both on every target; [agent-dependencies.md](agent-dependencies.md) has the measurements and the reasons.
- `aws-lc-sys` has two habits that [.cargo/config.toml](../.cargo/config.toml) turns off for every build. It looks for an AWS-LC installed on the build machine and links that in place of its own source (`AWS_LC_SYS_USE_SYSTEM=0` stops the search). And `rustls`'s `aws_lc_rs` feature turns on `aws-lc-rs/prebuilt-nasm`: for `x86_64-pc-windows-msvc`, on a build machine with no NASM assembler, it would link 26 object files that ship already assembled inside the crate (`AWS_LC_SYS_PREBUILT_NASM=0` makes that build fail instead; whether such objects may ever be linked is Q-92 in `docs/decisions.md`).
- The licenses new to this ledger are ISC (`rustls-webpki`, `untrusted`, and part of AWS-LC), which is permissive and close to MIT in its terms, and CC0-1.0 and MIT-0 as choices beside Apache-2.0. `aws-lc-sys`'s license field names the licenses of the code AWS-LC is made of: ISC, Apache-2.0, MIT, MIT-0 and BSD-3-Clause. It names neither the OpenSSL license nor a copyleft one. Where a crate offers a choice, OwnRMM takes MIT or Apache-2.0. All of it is compatible with MIT. A release of the agent carries `aws-lc-sys`'s `LICENSE` with its notices.
- `Cargo.lock` also names `ring`, a second `getrandom` (`0.2.17`), `windows-sys` `0.52.0` and the `windows-targets` crates under it. They entered the lockfile with the comparison, and stay because Cargo resolves an optional dependency of `rustls-webpki`. No OwnRMM build compiles them, so they have no row here: `cargo tree` is what says a crate is built.

- `webpki-roots` `1.0.12` (released 2026-11-10, not yanked, added 2026-12-14 in `P1.5b`) carries Mozilla's CA root certificates compiled into the agent (PR-3, D-10). Its license is `CDLA-Permissive-2.0` (Community Data License Agreement Permissive 2.0), a permissive data license compatible with MIT. It adds no transitive crate beyond `rustls-pki-types`, which was already linked.
- `sha1` `0.11.0` (already pinned in `Cargo.lock` for TOTP in `ownrmm-db`, listed under Operators' credentials above) was also added as a direct dependency of `ownrmm-agent-core` on 2026-12-14 (`P1.5b`) solely to compute RFC 6455's `Sec-WebSocket-Accept` handshake digest. It adds no transitive crate beyond `cfg-if`, `cpufeatures` and `digest`, which were already linked through `ownrmm-proto`.
- `windows-sys` `0.61.2` and `windows-link` `0.2.1` (both `MIT OR Apache-2.0`, already pinned in `Cargo.lock` and listed under The database layer above) were added on 2026-12-15 (`P1.6c`) under `[target.'cfg(windows)'.dependencies]` of `ownrmm-agent` alone for the Windows `LocalSystem` SCM service, ACL/reparse-point custody checks, DPAPI device-key protection, `GetTickCount64` clock, and handle/listening-port inspection. Zero new crates entered `Cargo.lock`, and no non-Windows target links them.

Linked into the agent:

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `aws-lc-rs` | `1.20.0` | ISC AND (Apache-2.0 OR ISC) | The TLS crypto provider: key exchange (the post-quantum hybrid X25519MLKEM768 among them), AEAD, hashing, signature verification and random bytes |
| `aws-lc-sys` | `0.48.0` | ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) | Brought in by `aws-lc-rs`: AWS-LC's C and assembly source, and its build |
| `once_cell` | `1.21.4` | MIT OR Apache-2.0 | Brought in by `rustls`. Listed under the database layer already; this is where it first reaches the agent |
| `rustls` | `0.23.49` | Apache-2.0 OR ISC OR MIT | The agent's TLS 1.3 client (D-10, PR-2) |
| `rustls-pki-types` | `1.16.0` | MIT OR Apache-2.0 | Brought in by `rustls`, `rustls-webpki`, `webpki-roots`: the types of a certificate, a key and a server name |
| `rustls-webpki` | `0.103.17` | ISC | Brought in by `rustls`: verifies a server's certificate against the roots it is given |
| `sha1` | `0.11.0` | MIT OR Apache-2.0 | RFC 6455 `Sec-WebSocket-Accept` digest in `ownrmm-agent-core` (`P1.5b`). Listed under Operators' credentials already; this is where it first reaches the agent |
| `untrusted` | `0.9.0` | ISC | Brought in by `rustls-webpki`: a reader for bytes that are not trusted yet |
| `webpki-roots` | `1.0.12` | CDLA-Permissive-2.0 | Mozilla's CA root certificates compiled into the agent (PR-3, D-10) |
| `windows-link` | `0.2.1` | MIT OR Apache-2.0 | Brought in by `windows-sys` on Windows targets (`P1.6c`). Listed under the database layer already; this is where it first reaches the Windows agent |
| `windows-sys` | `0.61.2` | MIT OR Apache-2.0 | Raw Win32 FFI bindings for Windows service, ACL/reparse-point custody, DPAPI key protection, and handle/socket inspection in `ownrmm-agent` on Windows targets alone (`P1.6c`). Listed under the database layer already |

Run while the agent is compiled, by `aws-lc-sys`'s build script, with no byte in the executable:

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `cc` | `1.14.0` | MIT OR Apache-2.0 | Brought in by `aws-lc-sys`, `cmake`: finds and runs the C compiler |
| `cmake` | `0.1.58` | MIT OR Apache-2.0 | Brought in by `aws-lc-sys`: runs CMake, for the builds that use it |
| `dunce` | `1.0.5` | CC0-1.0 OR MIT-0 OR Apache-2.0 | Brought in by `aws-lc-sys`: Windows paths without the `\\?\` prefix |
| `find-msvc-tools` | `0.1.18` | MIT OR Apache-2.0 | Brought in by `cc`: finds Microsoft's compiler and linker |
| `jobserver` | `0.1.35` | MIT OR Apache-2.0 | Brought in by `cc`. Listed under the fuzz harness already |
| `pkg-config` | `0.3.34` | MIT OR Apache-2.0 | Brought in by `aws-lc-sys`: the search for an installed AWS-LC, which `.cargo/config.toml` turns off |
| `shlex` | `2.0.1` | MIT OR Apache-2.0 | Brought in by `cc`. Listed under the fuzz harness already |

`jobserver` also brings `getrandom` `0.4.4` and `r-efi` (both listed above) into the build script's tree, on some targets: neither is linked into the agent by it.

### The signing tool's terminal

Added on 2026-12-23 (`P4.6s`), read from `cargo metadata --locked`, `cargo info` and `cargo tree -p ownrmm-cli -e no-dev --target all`. `crossterm` is a direct dependency of `ownrmm-cli` alone: it is in the operator tool, not in the server and never in the agent. The tool has to hide what is typed, to throw away what was typed ahead or pasted, and to know the size of the window ([signed-intent.md](../docs/spec/signed-intent.md#15-the-signing-tool), SI-45 to SI-50). Each needs a call to the operating system that Rust's library does not have, and `unsafe` is forbidden in that crate. `crossterm` is taken without its default features, with `events` and `windows`.

`zeroize` was in every binary already. It is now a direct dependency of `ownrmm-cli`, `ownrmm-db` and `ownrmm-server` as well, to wipe keys, passphrases and secrets.

For its connection to the server the tool uses `rustls` and `webpki-roots`, which are in this ledger under [the agent's TLS](#the-agents-tls). `mio`, `parking_lot`, `errno`, `signal-hook-registry` and `bitflags` were in the tool already, through `sqlx` and `tokio`. **`rustix` and `linux-raw-sys` were linked into tests only and now ship in the operator tool** (on macOS and Linux).

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `crossterm` | `0.29.0` | MIT | The terminal: hidden input, discarding input, the window's size |
| `crossterm_winapi` | `0.9.1` | MIT | Brought in by `crossterm` (Windows) |
| `document-features` | `0.2.12` | MIT OR Apache-2.0 | Brought in by `crossterm`; runs only while it is compiled |
| `linux-raw-sys` | `0.12.1` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Brought in by `rustix` (Linux) |
| `litrs` | `1.1.0` | MIT OR Apache-2.0 | Brought in by `document-features`; runs only while it is compiled |
| `rustix` | `1.1.6` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | Brought in by `crossterm` (macOS and Linux) |
| `signal-hook` | `0.3.18` | Apache-2.0/MIT | Brought in by `crossterm`, `signal-hook-mio` (macOS and Linux) |
| `signal-hook-mio` | `0.2.5` | MIT OR Apache-2.0 | Brought in by `crossterm` (macOS and Linux) |
| `winapi` | `0.3.9` | MIT/Apache-2.0 | Brought in by `crossterm`, `crossterm_winapi` (Windows) |
| `winapi-i686-pc-windows-gnu`, `winapi-x86_64-pc-windows-gnu` | `0.4.0` | MIT/Apache-2.0 | Brought in by `winapi` for targets that OwnRMM does not build |

### Tests and code generation only

Never in a release build of any binary: `proptest` is a dev-dependency, and `ts-rs` is a dev-dependency and an optional dependency behind the `typescript` feature, which only the TypeScript generator enables. `ts-rs` is taken with `no-serde-warnings` (`P1.2a`), which adds no crate: it silences the warning ts-rs prints for a serde attribute it has no use for.

| Crate | Version | License | Used by | Purpose |
| --- | --- | --- | --- | --- |
| `bit-set` | `0.11.1` | Apache-2.0 OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `bit-vec` | `0.10.2` | Apache-2.0 OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `bit-set`, `proptest` |
| `core_detect` | `1.0.0` | MIT/Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `fastrand` | `2.5.0` | Apache-2.0 OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `tempfile` |
| `fnv` | `1.0.7` | Apache-2.0 / MIT | `ownrmm-proto` (tests and the generator) | Brought in by `rusty-fork` |
| `linux-raw-sys` | `0.12.1` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `ownrmm-proto` (tests and the generator), and since `P4.6s` the operator tool (above) | Brought in by `rustix` |
| `proptest` | `1.12.0` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Property tests of every message |
| `quick-error` | `1.2.3` | MIT/Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `rusty-fork` |
| `rand_xorshift` | `0.5.0` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `regex-syntax` | `0.8.12` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `rustix` | `1.1.6` | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `ownrmm-proto` (tests and the generator), and since `P4.6s` the operator tool (above) | Brought in by `tempfile` |
| `rusty-fork` | `0.3.1` | MIT/Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `tempfile` | `3.27.0` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest`, `rusty-fork` |
| `termcolor` | `1.4.1` | Unlicense OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `ts-rs-macros` |
| `ts-rs` | `12.0.1` | MIT | `ownrmm-proto` (tests and the generator) | Generates `web/src/lib/api/` from the operator API's types |
| `ts-rs-macros` | `12.0.1` | MIT | `ownrmm-proto` (tests and the generator) | Brought in by `ts-rs` |
| `unarray` | `0.1.4` | MIT OR Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `proptest` |
| `wait-timeout` | `0.2.1` | MIT/Apache-2.0 | `ownrmm-proto` (tests and the generator) | Brought in by `rusty-fork` |
| `winapi-util` | `0.1.11` | Unlicense OR MIT | `ownrmm-proto` (tests and the generator) | Brought in by `termcolor` |

### The fuzz harness

`crates/ownrmm-proto/fuzz/` and `crates/ownrmm-agent-core/fuzz/` are outside the workspace, each has its own `Cargo.lock`, and both are built only by `cargo fuzz` on a developer's machine (sharing the same external `libfuzzer-sys = "=0.4.13"` harness and adding zero new compiled crates beyond the workspace). Beyond the crates above they use:

| Crate | Version | License | Purpose |
| --- | --- | --- | --- |
| `arbitrary` | `1.5.0` | MIT OR Apache-2.0 | Brought in by `libfuzzer-sys` |
| `cc` | `1.13.0` | MIT OR Apache-2.0 | Brought in by `libfuzzer-sys` |
| `find-msvc-tools` | `0.1.17` | MIT OR Apache-2.0 | Brought in by `libfuzzer-sys` |
| `jobserver` | `0.1.35` | MIT OR Apache-2.0 | Brought in by `libfuzzer-sys` |
| `libfuzzer-sys` | `0.4.13` | (MIT OR Apache-2.0) AND NCSA | The libFuzzer runtime and its entry macro |
| `shlex` | `2.0.1` | MIT OR Apache-2.0 | Brought in by `libfuzzer-sys` |

A direct dependency of `ownrmm-agent-core` or `ownrmm-agent` also needs a line in [agent-dependencies.md](agent-dependencies.md) saying why the agent needs it.

## Runtime and primary-source notices

Looked up directly from primary vendor files and official documentation on 2026-12-29 (`P5.6`), and shipped automatically inside every program's `THIRD-PARTY-NOTICES.txt` from [texts/](texts/) so minimal CI and build-PC toolchains (`profile = "minimal"`, no `rust-docs`) produce identical bytes (`UP-43`).

### Rust standard library (`rustc 1.99.1`)

- **Primary sources inspected (2026-12-29):** pinned `rustc 1.99.1` toolchain `share/doc/rust/COPYRIGHT-library.html`, `share/doc/rust/licenses/MIT.txt`, `share/doc/rust/licenses/Unicode-3.0.txt`, `lib/rustlib/src/rust/library/std/Cargo.toml`, `lib/rustlib/src/rust/library/vendor/`, and the target `.rlib` sets in `lib/rustlib/x86_64-pc-windows-msvc/lib/`, `lib/rustlib/x86_64-unknown-linux-gnu/lib/`, and `lib/rustlib/aarch64-apple-darwin/lib/`.
- **In-tree files:** `core`, `alloc`, `std`, `panic_unwind`, `panic_abort`, `std_detect`, `unwind`, `compiler_builtins`, `windows_link`, `library/backtrace` (Alex Crichton / The Rust Project Developers), and `library/std/src/sync/mpmc` (The Crossbeam Project Developers / The Rust Project Developers) are dual-licensed `Apache-2.0 OR MIT` (OwnRMM takes `MIT`). `library/core/src/unicode` is licensed under `Unicode-3.0` (Copyright 1991-2024 Unicode, Inc.). `library/std/src/sys/sync/mutex/fuchsia.rs` is Fuchsia-only and not compiled on Windows or Linux.
- **Out-of-tree crates compiled into target `std` `.rlib`s** (excluding unrelated targets such as WASI/UEFI/SGX/Fuchsia and build/test tools such as `autocfg` or `clap` that `COPYRIGHT-library.html` lists for the whole Rust repository):
  - *Windows MSVC (`x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`):* `cfg-if` `1.0.4` (`MIT OR Apache-2.0`), `hashbrown` `0.17.1` (`MIT OR Apache-2.0`, `default-features = false`, no `foldhash`), `rustc-demangle` `0.1.28` (`MIT/Apache-2.0`), `rustc-literal-escaper` `0.0.8` (`Apache-2.0 OR MIT`).
  - *Unix (`x86_64-unknown-linux-gnu`, `aarch64-apple-darwin`):* the Windows set above plus `addr2line` `0.27.1` (`Apache-2.0 OR MIT`), `adler2` `2.0.1` (`0BSD OR MIT OR Apache-2.0`), `gimli` `0.34.0` (`MIT OR Apache-2.0`), `libc` `0.2.189` (`MIT OR Apache-2.0`), `memchr` `2.8.3` (`Unlicense OR MIT`), `miniz_oxide` `0.9.1` (`MIT OR Zlib OR Apache-2.0`), `object` `0.39.1` (`Apache-2.0 OR MIT`).
- **Texts shipped:** [texts/rust-stdlib-windows.txt](texts/rust-stdlib-windows.txt) (Windows targets) or [texts/rust-stdlib-unix.txt](texts/rust-stdlib-unix.txt) (Unix targets), together with verbatim [texts/MIT.txt](texts/MIT.txt) and [texts/Unicode-3.0.txt](texts/Unicode-3.0.txt) from `rustc 1.99.1`. When `rust-toolchain.toml` is bumped, re-verify `std`'s `.rlib` set and `COPYRIGHT-library.html` and update these files in the same commit.

### Windows statically linked C runtime (`+crt-static`)

- **Primary sources inspected (2026-12-29):**
  - Installed Windows SDK `10.0.26100.0` license `C:\Program Files (x86)\Windows Kits\10\Licenses\10.0.26100.0\sdk_license.rtf` (`EULAID:WIN10SDK.RTM.AUG_2018_en-US`, Section 2(a) *Distributable Code*) and `sdk_third_party_notices.rtf`;
  - Microsoft Learn Windows SDK `REDIST.TXT` list (`https://go.microsoft.com/fwlink/?LinkId=524842`, resolving to `https://learn.microsoft.com/en-us/legal/windows-sdk/redist`), which explicitly lists static `.lib` directories `Windows Kits\10\Lib\<version>\ucrt\{x86,x64,arm,arm64}` (`libucrt.lib`) and `Windows Kits\10\Lib\<version>\um\{x86,x64,arm,arm64}` as Distributable Code;
  - Installed Visual Studio 2022 Build Tools `Licenses\1033\Redist.txt` (`https://aka.ms/vs/17/redist.txt`), `Licenses\1033\ThirdPartyNotices.txt`, Microsoft Learn *Distributable Code for Visual Studio 2022* (`https://learn.microsoft.com/en-us/visualstudio/releases/2022/redistribution`), and the Visual Studio License Directory (`https://visualstudio.microsoft.com/license-terms/`).
- **Findings:**
  - Windows release builds (`ownrmm-agent.exe`, `ownrmm-cli.exe`) link Release static CRT libraries (`libcmt.lib`, `libvcruntime.lib` from MSVC toolset `14.44.35207`; `libucrt.lib` from Windows SDK `10.0.26100.0`) via `+crt-static` — never the non-redistributable debug libraries (`libcmtd.lib`, `libvcruntimed.lib`) and never the C++ STL (`libcpmt.lib`).
  - Under Microsoft's Distributable Code terms, `.lib` files may never be redistributed raw, and may only be distributed as the linked output inside an executable that adds significant primary functionality, for use on Microsoft Windows operating systems only, without altering Microsoft's notices, without implying Microsoft endorsement, and without placing Microsoft's Distributable Code under an Excluded (copyleft) license. OwnRMM itself is MIT licensed; the statically linked Microsoft runtime portions remain licensed under Microsoft's terms, not MIT.
  - Neither `sdk_third_party_notices.rtf` nor Build Tools `ThirdPartyNotices.txt` imposes any additional third-party open-source notice for the linked C runtime.
- **Text shipped:** [texts/windows-crt.txt](texts/windows-crt.txt) is included automatically in `THIRD-PARTY-NOTICES.txt` for every `*-windows-msvc` target build and omitted on Unix builds.

### `aws-lc` (`aws-lc-rs` `1.20.0` and `aws-lc-sys` `0.48.0`)

- **Primary sources inspected (2026-12-29):** Cargo registry cache `aws-lc-sys-0.48.0/LICENSE` (20,337 bytes), `aws-lc-sys-0.48.0/aws-lc/LICENSE` (identical content, 1 trailing space difference), `aws-lc-sys-0.48.0/aws-lc/third_party/fiat/LICENSE`, and `aws-lc-rs-1.20.0/LICENSE` (11,085 bytes).
- **Findings:** `aws-lc-sys-0.48.0/LICENSE` is a self-contained combined notice covering every compiled component of AWS-LC: Amazon AWS-LC (`Apache-2.0 OR ISC`), BoringSSL / Google Inc. (`ISC` 2014–2024 and `Apache-2.0` 2025–2026, plus individual contributors Brian Smith, Robert Nagy, Arm Ltd), OpenSSL (`Apache-2.0` 1998–2011) and original SSLeay (`Apache-2.0` 1995–1998 Eric Young, plus Sun Microsystems, Nokia, Intel), `mlkem-native` & `mldsa-native` (`Apache-2.0 OR ISC OR MIT`), Fiat Cryptography (`MIT` 2015–2020, matching `aws-lc/third_party/fiat/LICENSE`), `s2n-bignum` (`Apache-2.0 OR ISC OR MIT-0`), Jitter Entropy RNG (`BSD-3-Clause` 2017–2025 Stephan Mueller, with Amazon expressly electing BSD-3-Clause and NOT GPLv2), and Keccak/AES reference code (`CC0-1.0`), followed by the complete license texts of Apache-2.0, ISC, MIT, BSD-3-Clause, and MIT-0. Including `aws-lc-rs`'s `LICENSE` and `aws-lc-sys`'s `LICENSE` verbatim covers all required notices.

### Published crates without an embedded license file

Only two crates in the workspace omit a license file from their published crates.io tarballs: `objc2-core-foundation` `0.3.2` and `objc2-system-configuration` `0.3.2` (both `Zlib OR Apache-2.0 OR MIT`, macOS only, never compiled into Windows or Linux builds). Their upstream MIT license text (`https://github.com/madsmtm/objc2/blob/main/LICENSE-MIT.txt`, read 2026-12-29) is kept under [texts/crates/](texts/crates/) for local macOS builds, mirroring `web/scripts/lib/license-texts/`. Every crate compiled into Windows or Linux builds ships its own license file inside its package.
