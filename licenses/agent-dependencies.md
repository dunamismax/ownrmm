# The agent's dependencies, and why each is there

Every crate in the agent's dependency tree runs as `SYSTEM` or `root` on every managed computer. So each **direct** dependency of `ownrmm-agent-core` or `ownrmm-agent` is listed here with the reason the agent needs it and what was considered instead, and the tree is kept as small as the work allows ([AGENTS.md](../AGENTS.md#3-autonomy-and-owner-gates)). Versions and licenses are in [rust-crates.md](rust-crates.md).

Add the row in the commit that adds the dependency. A dependency with no row here does not go in.

## Direct dependencies

One, since `P1.5a` (2026-12-13), and optional while that step compares the two TLS crypto providers: a build of the agent that names neither `tls-aws-lc-rs` nor `tls-ring` links none of it.

| Crate | Used by | Why the agent needs it | What it brings in | Considered instead |
| --- | --- | --- | --- | --- |
| `rustls` | `ownrmm-agent-core` | The agent's TLS (D-10): one TLS 1.3 client that is the same on every operating system, verifies the server against roots the agent is given, and never reads a machine's trust store. Taken with `std` alone: without `tls12` nothing older than TLS 1.3 is compiled in (PR-2), and no provider comes unless a feature below names it | `rustls-pki-types`, `rustls-webpki`, `untrusted`, `once_cell`, and `subtle` and `zeroize`, which were here already | The operating system's TLS (Schannel, Secure Transport, OpenSSL): D-10 rules it out, and `scripts/check-workspace.sh` refuses each crate that reaches one. Writing TLS here: not something to write at all |

## The two TLS crypto providers being compared

`rustls` does no cryptography itself: a provider does. R-2 names two, and `P1.5a` builds the agent with each on every target to choose one. Neither is a direct dependency: each comes through a feature of `rustls`, turned on by a feature of `ownrmm-agent-core`. **The step ends with one of these rows moved into the table above and the other deleted, with its feature.** [rust-crates.md](rust-crates.md) lists every crate each brings.

| Provider | Feature | Why the agent would need it | What it brings in | What it asks of a build |
| --- | --- | --- | --- | --- |
| `aws-lc-rs` `1.20.0` | `tls-aws-lc-rs` | Every primitive of a TLS 1.3 connection, with the post-quantum hybrid key exchange X25519MLKEM768 offered first. It is the provider `rustls` builds with by default | Linked: `aws-lc-rs` and `aws-lc-sys`, which is AWS-LC's C and assembly source (a 9.8 MB crate). At build time: `cc`, `cmake`, `dunce`, `find-msvc-tools`, `jobserver`, `pkg-config`, `shlex` | A C compiler on every target, which its own guide says must be clang-cl for `aarch64-pc-windows-msvc`. On `x86_64-pc-windows-msvc`, NASM, or else the 26 object files that ship assembled inside the crate. `AWS_LC_SYS_USE_SYSTEM=0`, or it links an AWS-LC it finds installed (`.cargo/config.toml` sets it) |
| `ring` `0.17.14` | `tls-ring` | Every primitive of a TLS 1.3 connection with classical key exchange (X25519, P-256, P-384). No post-quantum key exchange: `rustls` `0.23.48` deprecated this provider for that reason | Linked: `ring` (Rust, C and assembly, a 1.5 MB crate), `getrandom` `0.2.17`, and on Windows `windows-sys` `0.52.0` with one import library. At build time: `cc`, `find-msvc-tools`, `shlex` | A C compiler on every target, which must be clang for `aarch64-pc-windows-msvc`. On `x86_64-pc-windows-msvc` it always links the 12 object files that ship assembled inside the crate: a build from the registry cannot assemble their source instead |

What CI measured for each (build time, executable size, the tools each runner had, and the DLLs each Windows executable imports) is in the step's evidence in `BUILD.md`.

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
