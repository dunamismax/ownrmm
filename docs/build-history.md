# Build history

> **Agents: do not read this file.** It is the record of finished work, kept so that
> [BUILD.md](../BUILD.md) can stay short. Nothing in it is needed to do the work: what is
> still to do is in `BUILD.md`, and every rule or lesson that still applies is in
> [AGENTS.md](../AGENTS.md) and the other files in `docs/`. Open it only when the owner asks
> about the history, or to follow a link that points here, and then search it (`grep`)
> instead of reading it through.

How it is kept: when a session's entry leaves `BUILD.md`'s handoff log, or a finished step or
phase leaves `BUILD.md`, paste it under the marker below, newest first, under a heading that
says when and what, without reading the rest of this file. Preserve the text verbatim. Commit
the move together with the change to `BUILD.md`.

<!-- Paste below this line, newest first. -->

## 2026-12-10 · `P0.1` finished (Phase 0 · Foundations)

- [x] **P0.1 · Workspace skeleton and pinned toolchains** · Track O, alone · Depends on: none
  - [x] `LICENSE` holds the MIT text with the copyright line `Copyright (c) 2026 Stephen Sawyer`, worded as in the owner's other MIT repositories, and `README.md` links to it. `.gitignore` covers build output, `node_modules/`, `artifacts/`, `.env` files and key material. `.gitattributes` keeps LF line endings, with CRLF only where a Windows file type needs it.
  - [x] `rust-toolchain.toml` pins Rust `1.99.1` with `clippy` and `rustfmt`. The root `Cargo.toml` is a workspace of the seven crates in [AGENTS.md](AGENTS.md#6-stack-and-layout), edition 2024, each compiling with a doc comment and nothing else, with `[workspace.lints]` (`unsafe_code` forbidden everywhere except the agent's operating-system backends) and exact-pinned `[workspace.dependencies]`.
  - [x] `scripts/check-workspace.sh` fails when a crate breaks a dependency wall of [AGENTS.md](AGENTS.md#6-stack-and-layout): the agent crates never reach `sqlx` or `ownrmm-db`, the server never depends on an agent crate, and `ownrmm-proto` and `ownrmm-policy` have no I/O or async dependency. It checks normal, build and dev dependencies on every target.
  - [x] `web/` is a SvelteKit 3 project on the host's baseline versions (read from `config/web-platform.json` on the host over SSH, Q-7) with `@sveltejs/adapter-static`: one placeholder page, a strict Content-Security-Policy with a build check that fails on inline script or style, Vitest, and Playwright with `@axe-core/playwright`.
  - [x] `CONTRIBUTING.md` says how to set up a machine and run each gate. `licenses/` records every third-party crate and package with its exact version and license.
  - [x] Every command in [AGENTS.md](AGENTS.md#7-commands) that applies yet has been run, and that section and its toolchain table are corrected to match what was pinned.
  - Evidence: the `P0.1` commit (2026-12-10), on the owner's Mac (macOS arm64, load average 4 to 5.5). Rust `1.99.1`: `cargo fmt --check`, clippy with `-D warnings`, `cargo test --workspace --locked` and the release build pass over seven crates with no third-party crate; `scripts/check-workspace.sh` passes, and `scripts/test-check-workspace.sh` shows it refusing 23 deliberately broken workspaces and passing 3 sound ones. Web on the host baseline (`ubuntu-vm-backup` commit `926d79b`, 22 packages): `pnpm check`, `pnpm lint`, `pnpm test` (22 tests) and `pnpm build` pass from a frozen install; the build was seen to fail on a style attribute, on an inline script and on a third-party stylesheet; and `pnpm e2e` passes 20 of 20 in five browser projects (strict policy on every response, no console error, no request to another origin, WCAG 2.2 AA in light and dark).
  - Deployed: not applicable. Nothing in this step is served anywhere.

## Handoff moved from `BUILD.md` on 2026-12-10

**2026-12-10 · The plan reviewed and the three foundational documents written (no code; nothing deployed).**

- **Written:** `README.md`, `AGENTS.md` and this file, from the owner's plan of the same day, in the form of the owner's other repositories (elchess, Spring Tide, Rust From The Ground Up, C From The Ground Up, RiverMind Poker, FeltPrep). `origin` now pushes to both GitHub and Codeberg.
- **Changed from the plan, each for a stated reason:** the Windows 7 proof moved from Phase 1 to `P0.3` (R-1, R-2). Steps were added for things the plan's feature list had and its phases did not: metrics and monitors (`P2.6`), schedules and triggers (`P2.7`), signed-script mode (`P4.6`), OpenID Connect (`P5.4`) and operations (`P6.3`). The agent and operator APIs listen on separate loopback ports (`P1.1`). Everything else the review raised is an open question with a proposed default (Q-5 to Q-20), not a change.
- **Checked today:** Rust `1.99.1`, Node `26.13.1` and pnpm `12.18.0` are installed on the Mac. Both remotes exist and were empty. `ownrmm.com` has no DNS records. Rust's `*-win7-windows-msvc` targets are Tier 3 with no prebuilt standard library, and the standard Windows targets need Windows 10 (rustc book). rustls uses `aws-lc-rs` by default, which needs cmake to build, with `ring` as the alternative (rustls documentation). Azure Trusted Signing is now Artifact Signing, USD 9.99 a month on the Basic plan (Microsoft's pricing page).
- **Not checked:** the host. The plan's release path and ports are unverified against the platform contract, and `4330` is known to be taken. No library version beyond the three toolchains has been looked up; `P0.1` pins them.
- **Next:** `P0.1`. What the owner is asked for first is under **Waiting on the owner** in **Now**.
