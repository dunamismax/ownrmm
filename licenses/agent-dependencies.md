# The agent's dependencies, and why each is there

Every crate in the agent's dependency tree runs as `SYSTEM` or `root` on every managed computer. So each **direct** dependency of `ownrmm-agent-core` or `ownrmm-agent` is listed here with the reason the agent needs it and what was considered instead, and the tree is kept as small as the work allows ([AGENTS.md](../AGENTS.md#3-autonomy-and-owner-gates)). Versions and licenses are in [rust-crates.md](rust-crates.md).

Add the row in the commit that adds the dependency. A dependency with no row here does not go in.

## Direct dependencies

**None yet.** The two agent crates depend only on the workspace's own `ownrmm-proto` and `ownrmm-policy`.

| Crate | Used by | Why the agent needs it | What it brings in | Considered instead |
| --- | --- | --- | --- | --- |
| | | | | |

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
