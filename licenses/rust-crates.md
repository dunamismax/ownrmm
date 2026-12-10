# Rust crates

Every third-party Rust crate OwnRMM builds with, at its exact version, with its license. OwnRMM is MIT licensed ([LICENSE](../LICENSE)); every crate here must be compatible with that, and nothing under a copyleft license is linked into the server, the agent or the tools ([AGENTS.md](../AGENTS.md#12-repository-boundaries)).

A crate is pinned exactly (`name = "=1.2.3"`) in `[workspace.dependencies]` in the root [Cargo.toml](../Cargo.toml) and taken with `name.workspace = true`; `scripts/check-workspace.sh` refuses anything else. The commit that first uses a crate adds its row here, and a row for every crate it brings in. Read versions and licenses from `cargo metadata --locked`, never from memory.

## Built with

**None yet.** The workspace skeleton (`P0.1`) has no third-party crate: `Cargo.lock` lists the seven workspace crates and nothing else (checked with `cargo metadata --locked` on 2026-12-10). axum, tokio, sqlx, rustls and the Ed25519, Argon2 and WebAuthn crates are chosen and pinned at first use.

| Crate | Version | License | Used by | Purpose |
| --- | --- | --- | --- | --- |
| | | | | |

A direct dependency of `ownrmm-agent-core` or `ownrmm-agent` also needs a line in [agent-dependencies.md](agent-dependencies.md) saying why the agent needs it.
