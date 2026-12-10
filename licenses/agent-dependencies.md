# The agent's dependencies, and why each is there

Every crate in the agent's dependency tree runs as `SYSTEM` or `root` on every managed computer. So each **direct** dependency of `ownrmm-agent-core` or `ownrmm-agent` is listed here with the reason the agent needs it and what was considered instead, and the tree is kept as small as the work allows ([AGENTS.md](../AGENTS.md#3-autonomy-and-owner-gates)). Versions and licenses are in [rust-crates.md](rust-crates.md).

Add the row in the commit that adds the dependency. A dependency with no row here does not go in.

## Direct dependencies

**None yet.** At `P0.1` the two agent crates depend only on the workspace's own `ownrmm-proto` and `ownrmm-policy`.

| Crate | Used by | Why the agent needs it | What it brings in | Considered instead |
| --- | --- | --- | --- | --- |
| | | | | |

## What the agent never links

`scripts/check-workspace.sh` fails the gate if either agent crate's tree, on any target, contains:

- `sqlx`, `ownrmm-db`, `ownrmm-server` or `ownrmm-cli`: the agent has no database and no server code.
- `native-tls`, `openssl`, `schannel`, `security-framework`, `rustls-native-certs` or `rustls-platform-verifier`: the agent brings its own TLS and its own roots, and never uses the operating system's TLS stack or trust store (D-10).
