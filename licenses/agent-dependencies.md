# The agent's dependencies, and why each is there

Every crate in the agent's dependency tree runs as `SYSTEM` on every managed computer. So each **direct** dependency of `ownrmm-agent-core` or `ownrmm-agent` is listed here with the reason the agent needs it and what was considered instead, and the tree is kept as small as the work allows ([AGENTS.md](../AGENTS.md#3-autonomy-and-owner-gates)). Versions and licenses are in [rust-crates.md](rust-crates.md).

Add the row in the commit that adds the dependency. A dependency with no row here does not go in.

## Direct dependencies

Five external crates at runtime since `P1.6c` (2026-12-15). Only Windows targets link `windows-sys`.

| Crate | Used by | Why the agent needs it | What it brings in | Considered instead |
| --- | --- | --- | --- | --- |
| `rustls` | `ownrmm-agent-core` | The agent's TLS (D-10): one TLS 1.3 client that is the same on every operating system, verifies the server against roots the agent is given, and never reads a machine's trust store. Taken with `std` and `aws_lc_rs` alone: without `tls12` nothing older than TLS 1.3 is compiled in (PR-2) | `rustls-pki-types`, `rustls-webpki`, `untrusted`, `once_cell`, the provider below, and `subtle` and `zeroize`, which were here already | The operating system's TLS (Schannel, Secure Transport, OpenSSL): D-10 rules it out, and `scripts/check-workspace.sh` refuses each crate that reaches one. Writing TLS here: not something to write at all |
| `webpki-roots` | `ownrmm-agent-core` | The compiled-in Mozilla CA root program (PR-3, D-10), pinned at build time so every endpoint verifies server certificates against the same root set without touching the machine's trust store | Nothing new (`rustls-pki-types`, already in the tree through `rustls`) | Hand-maintaining a PEM bundle in the repository: drifts silently from Mozilla's root program and adds parser code. OS trust store crates (`rustls-native-certs`, `rustls-platform-verifier`): forbidden by D-10 |
| `sha1` | `ownrmm-agent-core` | Computes RFC 6455's `Sec-WebSocket-Accept` handshake digest (`SHA-1(key || GUID)`) for the agent's WebSocket channel (PR-42). Used for nothing else in the agent | Nothing new (`cfg-if`, `cpufeatures`, `digest`, already in the tree through `ownrmm-proto`) | Hand-written SHA-1: unnecessary duplication when the exact crate (`sha1` `0.11.0`, pure Rust, no default features) is already pinned in `Cargo.lock`. Full WebSocket crates (`tungstenite`): pull 30+ crates including `url`/`idna`/`icu_*` |
| `sha2` | `ownrmm-agent-core` | Streaming SHA-256 verification of release downloads (PR-101) without buffering up to 64 MiB in memory | Nothing new (already in the tree through `ownrmm-proto`) | Buffering the entire release in RAM to hash via `ownrmm_proto::encoding::sha256` |
| `windows-sys` | `ownrmm-agent` (Windows targets only) | Raw Win32 FFI bindings for the `LocalSystem` SCM service, handle-based ACL and reparse-point custody enforcement, DPAPI device-key protection, sleep-counting `GetTickCount64` clock, Session 0 Job Object process/pipe containment (`Win32_System_JobObjects`, `Win32_System_Pipes`, `Win32_System_RemoteDesktop`), handle/listening-port inspection, and native `hardware` + `os` + `network` + `accounts` + `software` + `services` + `readiness` inventory & capability collection (`Win32_NetworkManagement_IpHelper`, `Win32_NetworkManagement_Ndis`, `Win32_NetworkManagement_NetManagement`, `Win32_System_Com`, `Win32_System_LibraryLoader`, `Win32_System_Ole`, `Win32_System_Registry`, `Win32_System_Rpc`, `Win32_System_Services`, `Win32_System_TpmBaseServices`, `Win32_System_Variant`, `Win32_System_WindowsProgramming`, `Win32_System_Wmi`), and `NtCreateFile` with its types (`Wdk_Foundation`, `Wdk_Storage_FileSystem`; `P4.2a`): the only call that opens a file relative to an open folder, so that nobody can lead `SYSTEM` astray with a link in a user's profile (`BK-3`) (`P1.6c`, `P1.6d`, `P1.6e`, `P1.6g`, `D-9`, `D-11`, `TM-9`, `TM-16`, `TM-39`, `TM-40`, `TM-49`). Since `P3.1b` also the read-only calls to the Windows Update Agent, by name through `IDispatch`, which needed no feature beyond those listed (D-18, `WU-26`). Since `P3.1c` a build with the feature `windows-updates`, and no default build yet, also calls it to download and install, asks the network list what the connection costs, and makes the volatile registry key of `WU-114`. No new crate and no new `windows-sys` feature. Since `P3.2c` also the notice before a restart (`WU-84` to `WU-91`): the agent's own program in the user's session, with a window of plain Win32 (`Win32_System_Environment`, `Win32_Graphics_Gdi`, `Win32_UI_Controls`, `Win32_UI_HiDpi`, `Win32_UI_Input_KeyboardAndMouse`, `Win32_UI_WindowsAndMessaging`). That adds `user32.dll`, `gdi32.dll` and `userenv.dll` to the imports; the service had the first two loaded already, through `ole32.dll`. No new crate. Since `P4.3b2` also terminals through ConPTY (`RT-29` to `RT-34`, `RT-52`), with `Win32_System_Console`. No new crate and no new DLL. Since `P4.1a` also the version and the signature of an installed RustDesk (`PR-311`, `PR-312`), with `Win32_Security_WinTrust`: `version.dll` and `wintrust.dll` are loaded from `System32` at that moment and are not in the imports. No new crate. Taken with minimal explicit Win32 features only and no Schannel/TLS/WinHTTP features | `windows-link` (already in `Cargo.lock`, pure `extern "system"` linkage against core Windows system DLLs; zero C code and zero C runtime DLL imports) | `windows` (heavier COM/projection wrapper crate with larger compile-time and codegen footprint); hand-writing `extern "system"` declarations for dozens of Win32 structs and constants (error-prone across x64 and ARM64) |

### Direct test dependency

| Crate | Used by | Why the tests need it |
| --- | --- | --- |
| `ed25519-dalek` | `ownrmm-agent-core` tests only | [The TLS tests](../crates/ownrmm-agent-core/src/tests/pki.rs) generate their own certificates. Reusing the crate already linked through `ownrmm-proto` avoids another certificate generator. |

## Considered and not taken

**A crate for SQLite** (`P4.2a`, 2026-12-26). The agent reads Duplicati's databases with a reader of its own of about 700 lines, and 450 more that know Duplicati (`backup/sqlite.rs`, `backup/duplicati.rs`). The known crate is `rusqlite` `0.44.0` with `libsqlite3-sys` `0.41.0` (both MIT, SQLite itself in the public domain). It would bring:

- SQLite's C source, compiled into the agent and run as `SYSTEM` on files that a user can write. The package is 2.8 MB, and SQLite's makers give less than 1 MB for the finished library, for an agent of about 6 MB. Its flaws become ours, and each one asks for a release of the agent.
- Five crates that the agent does not have: these two, `fallible-iterator`, `fallible-streaming-iterator` and `smallvec`, beside `bitflags`, and at build time `pkg-config` and `vcpkg`.
- **A lock.** SQLite takes a shared lock to read, which can hold up Duplicati's commit, and for a database with a write-ahead log it needs the `-shm` file, which it creates where it may ([Read-Only Databases](https://www.sqlite.org/wal.html#read_only_databases)). Its way without a lock, `immutable=1`, also looks for no change, and its makers warn of wrong answers then ([URI filenames](https://www.sqlite.org/uri.html)).
- **Opening by path.** SQLite opens the database and the files beside it by itself. To keep `BK-3` the agent would need a file system layer of its own in C's terms, which is more `unsafe` code and not less.

What the own reader costs instead: it knows SQLite's file format as published and has to be kept right by us. It refuses what it does not know, reads only tables with row numbers, and is held by tests, by a live SQLite that writes meanwhile, and by a fuzzer (`BK-4`, `BK-5`).

## The TLS crypto provider

`rustls` does no cryptography itself: a provider does. The agent's is `aws-lc-rs` `1.20.0`, through `rustls`'s `aws_lc_rs` feature. It is not a direct dependency, and it is held to the same bar. [rust-crates.md](rust-crates.md) lists every crate it brings.

| Provider | Why the agent needs it | What it brings in | What it asks of a build |
| --- | --- | --- | --- |
| `aws-lc-rs` | Every primitive of a TLS 1.3 connection, with the post-quantum hybrid key exchange X25519MLKEM768 offered first. It is the provider `rustls` builds with by default | Linked: `aws-lc-rs` and `aws-lc-sys`, which is AWS-LC's C and assembly source (a 9.8 MB crate). At build time: `cc`, `cmake`, `dunce`, `find-msvc-tools`, `jobserver`, `pkg-config`, `shlex` | A C compiler on every target (clang, for `aarch64-pc-windows-msvc`, by its own guide). For `x86_64-pc-windows-msvc`, the NASM assembler: [.cargo/config.toml](../.cargo/config.toml) refuses the 26 object files that ship assembled inside the crate (Q-92 in `docs/decisions.md`), and its search for an AWS-LC installed on the build machine |

### How it was chosen

R-2 named two providers, `aws-lc-rs` and `ring` (`0.17.14`). `P1.5a` built the agent with each, under `rustls` `0.23.49`, for every target in CI, and the owner chose `aws-lc-rs` on 2026-12-13. Each row is a release build of `ownrmm-agent` that started from nothing, after the crates were downloaded, with the C runtime linked statically on Windows. "Ran" means the executable had the provider make a TLS 1.3 ClientHello on that runner and exited 0. Rows on `windows-11-arm` are CI run `49182047438` (commit `f7dd7be`); the others are run `49181147711` (commit `5d6c2cf`).

| Target | Built on | Provider | Build | Size, bytes | Ran | DLLs imported |
| --- | --- | --- | --- | --- | --- | --- |
| `x86_64-pc-windows-msvc` | `windows-latest` | `aws-lc-rs` | 53 s | 2,272,256 | Yes | `api-ms-win-core-synch-l1-2-0`, `bcryptprimitives`, `kernel32`, `ntdll` |
| `x86_64-pc-windows-msvc` | `windows-latest` | `ring` | 25 s | 1,304,576 | Yes | Those four, and `advapi32`, `bcrypt` |
| `aarch64-pc-windows-msvc` | `windows-latest`, an x86-64 machine | `aws-lc-rs` | 85 s | 2,180,096 | It cannot run there | The four |
| `aarch64-pc-windows-msvc` | `windows-latest`, an x86-64 machine | `ring` | 36 s | 1,138,176 | It cannot run there | The six |
| `aarch64-pc-windows-msvc` | `windows-11-arm` | `aws-lc-rs` | 47 s | 2,224,128 | Yes | The four |
| `aarch64-pc-windows-msvc` | `windows-11-arm` | `ring` | 38 s | 1,139,712 | Yes | The six |
| `x86_64-unknown-linux-gnu` | `ubuntu-latest` | `aws-lc-rs` | 45 s | 4,006,424 | Yes | |
| `x86_64-unknown-linux-gnu` | `ubuntu-latest` | `ring` | 23 s | 1,738,424 | Yes | |
| `aarch64-apple-darwin` | `macos-latest` | `aws-lc-rs` | 55 s | 2,982,048 | Yes | |
| `aarch64-apple-darwin` | `macos-latest` | `ring` | 32 s | 1,444,096 | Yes | |

Nothing failed, and no build needed a tool its runner lacked. The runners' tools come from GitHub's images and are not pinned: `windows-latest` had CMake 4.5.0, NASM 2.16.01 and clang 20.1.8; `windows-11-arm` had CMake 4.5.1, clang 22.1.8 and no NASM; the Linux and macOS runners had CMake 4.5.1, clang and no NASM. No Windows executable imported a C runtime DLL. The ClientHello was 285 bytes with `ring` and 1,515 bytes with `aws-lc-rs`, whose first key share is the post-quantum hybrid.

Why `aws-lc-rs`, though it is about 1 MB larger on Windows and takes about twice as long to build:

- **It is the maintained path.** `rustls` builds with it by default. `rustls` `0.23.48` and later mark the function that returns the `ring` provider as deprecated, with the note "no support for post-quantum algorithms" (`src/crypto/ring/mod.rs`), and `ring`'s last release was on 2025-03-11. An installed agent changes its provider only by an update.
- **It has post-quantum key exchange,** and `ring` has none.
- **On Windows x86-64 it is assembled from source.** A build of `ring` from the registry always links 12 object files that ship already assembled inside the crate (`pregenerated/*-x86_64-nasm.o`), and its `build.rs` has no switch that assembles their source instead. `aws-lc-sys` assembles its own with NASM, as it did in CI.

What it costs, and what a later step watches: the size and the build time above; seven build-time crates against three; the two build settings; and a first message that no longer fits one packet, which some inspecting middleboxes mishandle (Q-93 in `docs/decisions.md`, for `P1.5b` to test).

## Reaching the agent through `ownrmm-proto`

`ownrmm-proto` is in every agent build, so its direct dependencies are held to the same bar (`P0.5`). Together they bring 32 crates into the tree (two are versions of `syn`), of which 9 run only at compile time; none is an async runtime, a network, TLS or database crate, and none reaches a random source ([rust-crates.md](rust-crates.md) lists them all).

| Crate | Why the agent needs it | What it brings in | Considered instead |
| --- | --- | --- | --- |
| `ed25519-dalek` | The device's identity: it signs the enrollment proof and every handshake, and verifies a release manifest, strictly (PR-19, PR-20). Taken without `rand_core`: a key is made from 32 bytes the caller supplies | `curve25519-dalek` and its `fiat-crypto` field arithmetic, `ed25519`, `signature`, `subtle`, `zeroize` (the key is wiped on drop), `sha2` | Writing Ed25519 here: not something to write twice. `ring` and `aws-lc-rs`: C and assembly, a build that R-2 already worries about, and neither exposes the strict checks of PR-20 as plainly. `ed25519-compact`: smaller, but its verification rules are its own and less widely reviewed |
| `sha2` | SHA-256 of a token, a script, a policy, a release and an audit entry. Already in the tree through `ed25519-dalek` | `digest`, `block-buffer`, `crypto-common`, `hybrid-array`, `typenum`, `cpufeatures` | None: it adds no crate that `ed25519-dalek` does not already bring |
| `serde` | The wire types' mapping to and from JSON, derived, so that the agent and the server cannot disagree about a member's name or type | `serde_core`, and at compile time `serde_derive`, `syn`, `quote`, `proc-macro2` | Hand-written mapping for every message: several thousand lines that would have to be kept in step with the server by hand |
| `serde_json` | Writing JSON, and building typed values from the tree that the crate's own strict parser produced. It never parses bytes from the network: `ownrmm_proto::json` does, so there is one parser and it enforces section 3 of the protocol | `itoa`, `memchr`, `zmij` | A second hand-written serialiser. The parser *is* hand-written, because no parser offered the duplicate-member, integer-only and depth rules together |

## What the agent never links

`scripts/check-workspace.sh` fails the gate if either agent crate's tree, on any target, contains:

- `sqlx`, `ownrmm-db`, `ownrmm-server` or `ownrmm-cli`: the agent has no database and no server code.
- `native-tls`, `openssl`, `schannel`, `security-framework`, `rustls-native-certs` or `rustls-platform-verifier`: the agent brings its own TLS and its own roots, and never uses the operating system's TLS stack or trust store (D-10).
- `p256`, `rsa`, or any of the fourteen crates that came into the workspace with them (`base16ct`, `cpubits`, `crypto-bigint`, `crypto-primes`, `der`, `ecdsa`, `elliptic-curve`, `ff`, `group`, `primefield`, `primeorder`, `rfc6979`, `sec1`, `wnaf`): a passkey's signature is verified on the server side alone (`P1.2n`; [rust-crates.md](rust-crates.md), "A passkey's signature"). If the agent comes to need one of the fourteen for a reason of its own, the name leaves the script's list in the commit that gives it a row above.
