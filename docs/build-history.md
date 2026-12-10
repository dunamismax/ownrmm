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

## 2026-12-10 · `P0.2` finished (Phase 0 · Foundations)

- [x] **P0.2 · Continuous integration** · Track O · Depends on: P0.1
  - [x] GitHub Actions runs on every push to `main`, behind a path filter: the Rust gate on Linux (against `postgres:18`), on `windows-latest` and on `macos-latest`; the web gate; and a build of `ownrmm-agent` for `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` (D-26).
  - [x] Toolchain versions are read from `rust-toolchain.toml`, `web/.node-version` and `packageManager`, and repeated nowhere in a workflow. Every third-party action is pinned to a commit.
  - [x] `actionlint`, `shellcheck` and the path filter's own tests run in CI. A push that changes only prose runs the filter alone.
  - [x] The workflow's token is read-only and no secret is available to it yet.
  - Note (from `P0.1`): the Rust gate includes `./scripts/check-workspace.sh` (it needs `jq`) and `./scripts/test-check-workspace.sh`; the web gate includes `pnpm e2e`, which needs `pnpm exec playwright install --with-deps` on a Linux runner. The path filter needs rules for the root `clippy.toml`, `rustfmt.toml`, `rust-toolchain.toml` and each crate's `clippy.toml`. The repository is public (`gh repo view`, 2026-12-10), so standard runners cost nothing.
  - Built as: `.github/workflows/ci.yml` (jobs: path filter; scripts and workflows; Rust gate on Linux, Windows and macOS; agent build for both Windows targets; web gate), `scripts/ci-filter.sh` with `scripts/test-ci-filter.sh`, `scripts/check-workflows.sh` with `scripts/test-check-workflows.sh`, `scripts/pe-machine.sh` with `scripts/test-pe-machine.sh`, `scripts/ci-rust-toolchain.sh` and `scripts/ci-install-actionlint.sh`. The filter compares a push with the commit of the last run that passed, not with the push before it, and starts every job for a path no rule names.
  - Evidence: `9be0d37` and `d1b4b1f` (2026-12-10). Run `48620078673` passed all eight jobs: the Rust `1.99.1` gate on `ubuntu-26.04` (with a PostgreSQL 18.7 service), `windows-2025` and `macos-26-arm64`; both agent builds, each executable's own header read back as its target's processor; the web gate on Node `26.13.1` and pnpm `12.18.0` (22 unit and 20 browser tests); and shellcheck `0.11.0`, actionlint `1.7.12` and 30 + 50 + 9 script test cases. Run `48621405465`, a push of `CONTRIBUTING.md` and `README.md` alone, ran the filter and skipped every other job. `scripts/check-workflows.sh` holds the pins, the read-only token and the absence of secrets in CI, and `gh secret list` shows the repository has none.
  - CI: run `48620078673` (all jobs) and run `48621405465` (the filter alone), both green.
  - Deployed: not applicable. Nothing in this step is served anywhere.

## Handoff moved from `BUILD.md` on 2026-12-10 (after `P0.2`)

**2026-12-10 · Pre-build review tightened five traps before `P0.1` (docs only; no code yet).**

- **RLS and cross-tenant paths (`Q-8`, `P0.4`, `P0.6`):** required transaction-scoped `SET LOCAL` / `set_config(..., true)` (never session-level `SET` across pooled connections) and made `docs/spec/multi-tenancy.md` specify the mechanism—within the host's three-role contract—for sign-in, enrollment, agent handshake, batched presence, job/alert workers, `super_admin` views and platform-level audit events before migration 1 is written.
- **Decoupled script backpressure (`P0.4`, `P1.4`, `P1.6`):** reworded `P1.4`'s streaming criterion so backpressure from a slow or backgrounded browser tab never reaches the endpoint's child-process pipe (which would stall `powershell.exe`/`cmd.exe` until timeout), and required `P1.6` to keep draining stdout/stderr past the Q-11 cap.
- **Portable admin origin (`Q-19`) and Windows 7 CRT/import checks (`P0.3`, `R-2`):** shifted `Q-19`'s default from a machine-specific `ubuntu-vm.<tailnet>.ts.net` name (which would break passkeys if `Q-4` moves the control plane) to a host-independent business subdomain over tailnet IP with ACME DNS-01; sharpened `P0.3` to verify `/MT` static CRT consistency and check PE imports for Win8+ symbols such as `ProcessPrng` (`bcryptprimitives.dll`).
- **Shared-checkout git sync and Wave 3 deps (`BUILD.md`, `AGENTS.md`, `P0.5`):** replaced unconditional `git pull --rebase` (which aborts on another active track's dirty files) with fetch-then-push when `origin/main` is an ancestor and clean-tree rebase when diverged, forbade `--autostash`/`git stash` with active peers, added pre-wave dependency-pinning commits before Wave 3, and gated the TypeScript generator behind an optional feature so it stays out of `ownrmm-agent`.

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
