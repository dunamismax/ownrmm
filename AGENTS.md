# Working on OwnRMM

The working manual for every coding agent, and every person, who changes this repository. Read it before you change anything, then read **Now** in [BUILD.md](BUILD.md). `BUILD.md` says what to build and records where work stands; this file says how to work. When they disagree about what to build, `BUILD.md` wins. When they disagree about how to work, this file wins.

> **No AI attribution, ever.** Commit messages, tags, release notes, code, comments, docs and file headers never mention Claude, Anthropic, ChatGPT, OpenAI, Gemini or any other AI tool. No `Co-Authored-By` trailers, no "Generated with ..." lines, no tool signatures. Use the configured git identity and never change git config. Re-read every commit message before committing and remove anything your tooling added by default.

> **This software runs commands as `SYSTEM` and `root` on other people's computers.** A mistake here is not a failed page load. It is a clinic's workstation rebooting mid-appointment, or an attacker with a whole fleet. Development builds talk only to lab machines. No enrollment token, device key, operator credential or signing key is ever written into this repository, a log, a commit message or a chat. When a rule in [section 8](#8-conventions-and-invariants) or [section 11](#11-security-baseline) is in your way, the rule stays and you ask the owner.

Contents:

1. [What OwnRMM is](#1-what-ownrmm-is)
2. [Session workflow](#2-session-workflow)
3. [Autonomy and owner gates](#3-autonomy-and-owner-gates)
4. [Git](#4-git)
5. [Parallel sessions and background runs](#5-parallel-sessions-and-background-runs)
6. [Stack and layout](#6-stack-and-layout)
7. [Commands](#7-commands)
8. [Conventions and invariants](#8-conventions-and-invariants)
9. [Testing pitfalls](#9-testing-pitfalls)
10. [The live server](#10-the-live-server)
11. [Security baseline](#11-security-baseline)
12. [Repository boundaries](#12-repository-boundaries)
13. [Documentation](#13-documentation)
14. [Toolchain](#14-toolchain)
15. [Context7 documentation lookup](#15-context7-documentation-lookup)

---

## 1. What OwnRMM is

A self-hosted remote monitoring and management platform, MIT licensed, written from scratch: one **Rust** server (`ownrmm-server`), one small **Rust** agent (`ownrmm-agent`) on every managed computer, a static **SvelteKit 3 + Svelte 5** console, and **PostgreSQL 18** as the only thing that holds state. Its first job is to replace Datto RMM and Kaseya on the owner's own fleet of Windows 10 and 11 machines. Its second is to be an RMM anyone can host and audit. [BUILD.md](BUILD.md#the-10-product) defines the 1.0 product.

**Status.** The protocol types and manifest verifier, tenant database, queue, audit chains, two guarded listeners and password/TOTP operator API are built through `P1.2a`, and every operator route judges its authority again where it commits (`P1.2s`), with one operator's changes run one at a time (`P1.2w`), each in its operator's turn, which it takes before it takes a connection (`P1.2q`). The CLI bootstraps the first operator, recovers an operator from the host and verifies chains. Setup tokens, ceremonies and passkeys have their tables, their database functions and their wire types (`P1.2d`), and a WebAuthn response has its readers and its verifier (`P1.2x`). The job (`P1.4a`), tenant lifecycle, site, enrollment and fleet (`P1.3a`), and inventory (`P1.6a`) contracts are frozen in `docs/spec/`, `ownrmm-proto` and `web/src/lib/api/types.ts`, and `ownrmm-db` implements site/enrollment/device/archive storage (`P1.3b`), partitioned `job_output` retention (`P1.4b`), and full job transitions, secret custody/erasure, restore quarantine and global/tenant script libraries (`P1.4c`). A `super_admin` sees, creates, changes, disables and recovers operators through the API, a new operator sets a password with a TOTP seed, or a passkey, with a single-use setup token (`P1.2o`), and a signed-in operator sees, adds and removes their own passkeys and replaces their own TOTP seed (`P1.2k`). Passkey sign-in and passkey step-up routes are built and proved over real sockets and in Chromium/Mobile Chrome CDP browser tests, with only Windows Hello verification on a Windows lab machine still open (`P1.2i`). The full `P1.3` enrollment and agent channel family is built and proved over real sockets: tenant list, site and enrollment-token routes (`P1.3c`), `POST /v1/agent/enroll` (`P1.3d`), `GET /v1/agent/channel` (`P1.3e`), device revocation and tenant archive (`P1.3f`), and device list/detail, `GET /api/v1/fleet/devices`, in-memory batched presence flushing with stale-epoch protection and `0008_devices_fillfactor.sql` (`fillfactor = 45`, `100%` HOT at 2,500 devices, `P1.3`). The tenant and global script library, version-approval and job creation/listing/cancellation/output APIs (`P1.4d`, `P1.4l`: 22 routes across tenant/global libraries, technician approval/withdrawal and jobs, operator API wire types in `ownrmm-proto` and `web/src/lib/api/types.ts`, `PR-150` reserved names, `PR-135` Windows rules, `MT-99` Place 11 -> Place 13 locking + `Change::rejudge`, `PR-144`/`TM-50` sealed secrets, `PR-158` `request_id` idempotency, and exact `MT-91` 65,536-byte audit boundary enforcement), job dispatch and recovery (`P1.4e`: single dedicated `LISTEN` wakeup connection outside the pool per `MT-23`/`PR-145`, reconnect and 30 s single-statement-per-tenant reconcile, non-cancelable startup and periodic expiry sweep, 5-minute `busy`/`journal_full` backoff and `device_journal_full` alert, `PR-156` `hello` replay ordering, `job.start-grant` feature gating, and full `job.ack`/`job.start_request`/`job.status`/`job.output`/`job.result` channel handling), live job output streaming (`P1.4f`: `GET /api/v1/tenants/{tenant_id}/jobs/{job_id}/output/stream` on `ownrmm.operator.v1` with `MT-112` immediate authority-withdrawal revocations, register-then-recheck upgrade guard, monotonic 5 s recheck, decoupled two-leg flow control with bounded 32-piece drop-to-catchup, and `PR-87` cap-before-duplicate enforcement), end-to-end jobs and script runs integration proofs (`P1.4`: simulated process-launch counter across every fault point, offline delivery & expiry, ad-hoc step-up & audit verification, `P1.3f` revocation/archive with live/queued jobs and open streams, and `TM-50` erasure verification before and after delivery, cancellation, expiry and purge), and endpoint inventory storage, `inventory.v1` agent-channel ingestion (`SectionAssembler` with `PR-165` 64-assembly global cap and 30 s timer), and the 4 operator inventory/history/software-search routes (`P1.6b`: migration `0009_inventory.sql` measured at 2,500 devices in `docs/schema.md`, 75 operator routes total) are built and proved over real sockets, unlocking `P1.5`, `P1.8d` and `P1.9b`. The policy crate contains documentation. The agent core holds the agent's TLS 1.3 transport (`rustls` with `aws-lc-rs`, compiled-in Mozilla roots, SPKI pinning, `CONNECT` proxy, resumable bounded WebSocket, server-time estimator and retry policy, `P1.5a`–`P1.5b`, D-28), OS abstraction traits, atomic integrity-tagged offline policy cache, bounded result spool, protocol-compliant agent loop and unprivileged simulated driver with boundary fault injection (`P1.5c`), plus the unified durable job journal, parameter/script custody and `PR-153`/`PR-154`/`PR-156` start-grant execution engine (`P1.5d`). The agent executable runs the TLS ClientHello probe by default (for CI), `self-check`, an unprivileged `simulated` mode (with optional `--state-dir`, `--reset-identity` for `Q-55`, `--duration-s`, and `dev-ca`-only `--port`/`--dev-ca`/`--connect` for local TLS 1.3 runs against `ownrmm-server`), and on Windows the `LocalSystem` service, custody, and Session 0 script-runner backend (`install`, `start`, `stop`, `uninstall`, `service`, `verify-custody`, `verify-scripts`, `P1.6c` and `P1.6g`, proved on CI and Windows 10/11/Server 2019 lab VMs). `P1.5` proves first-run identity generation, `TM-1` private-key custody, real-server enrollment/handshake/jobs/revocation denial/re-enrollment, `Q-55`/`TM-52`, and the 120 s release idle baseline (`0.025%` CPU, `4.55 MiB` peak RSS, `1.91 MiB` physical footprint; budget in `docs/security.md`, section 17). The console has its design kit, one `https://localhost` local origin with `/api/*` WebSocket upgrade forwarding in front of a real server, full sign-in (passkey and password+TOTP), operator setup, operator and own-factor management, role-gated overview/tenant roles/tenant archive, sites and enrollment tokens, live fleet and tenant device browsing, tenant software search, seven-section device inventory (with offline last-observed services), tenant/global script libraries, job execution, cancellation, live `ownrmm.operator.v1` output streaming, `Q-29` secret warnings, `MT-88` auditor output restriction, audit viewer with entry hashes/filtering and reactive step-up flows (`P1.8a`, `P1.8e`, `P1.8b`, `P1.8c`, `P1.8d`). The [public site](https://ownrmm.com) is live. CI filters every push to `main` and runs the selected jobs, the console's real-server browser tests among them. See [Now](BUILD.md#now) for verification gaps and the next step.

These settled decisions (the `D-n` table in [BUILD.md](BUILD.md#settled-decisions)) settle most design questions. Change one only with the owner's explicit approval.

- **MIT, clean-room, one edition** (D-1). No code from any other RMM or remote-support product, and no paid tier.
- **Two binaries and one database** (D-2). No Redis, no message broker, no task queue service, no Node process in production.
- **A Rust server in seven small crates** (D-3): axum, tokio, sqlx, rustls. The compiler enforces the boundaries between crates.
- **PostgreSQL 18 alone, through sqlx** (D-4). Compile-time-checked SQL, forward-only migrations, and the job queue in the database.
- **Multi-tenant from the first migration** (D-5). Composite tenant-keyed foreign keys everywhere, and a `TenantScope` before any query.
- **Policy cascades with provenance** (D-6), under **four roles** (D-7).
- **A static console** (D-8) under a strict Content-Security-Policy, with no third-party request of any kind.
- **One agent codebase, the operating system behind traits** (D-9). Windows 10, 11 and Server first, macOS and Linux after, with no Windows 7 and no 32-bit Windows (D-26). A machine reports what it can do, and what does not apply is never an error.
- **The agent brings its own TLS** (D-10): rustls, TLS 1.3, compiled-in roots, outbound only. It never listens. Its cryptography is `aws-lc-rs` (D-28).
- **Every device has its own Ed25519 identity, and agents share no secret** (D-11).
- **Updates are signed by a key that is kept offline** (D-12). The server cannot use the updater to change what the agent is. In default mode a compromised server still controls the endpoint through scripts; signed-script mode (D-13) narrows that, and says what it leaves open.
- **Signed-script mode** (D-13), **step-up for high-risk actions** (D-14), **an append-only, hash-chained audit log** (D-15), and **split agent and admin origins** (D-16).
- **Defender and Windows Update are desired state** (D-17, D-18), enforced by the agent from a cached policy, online or offline.
- **RustDesk and backups are integrated, not rebuilt** (D-19).
- **1.0 is proven, and claims are measured** (D-23, D-25).
- **The road to 2.0 is decided** (D-27): Phases 7 to 16 follow `v1.0.0` in order as `1.x` releases. Phase 17 declares `2.0`.

When choosing between two ways of doing something, prefer the one that is measured over the one that is assumed, and the one that fails safe over the one that fails open.

## 2. Session workflow

[BUILD.md](BUILD.md#how-to-keep-this-file)'s **How to keep this file** is the full procedure. The essentials:

1. **Orient.** Read **Now** in `BUILD.md`, plus the scoped `AGENTS.md` of any directory you will edit, once those exist. Run `git status --short --branch` and `git log -5 --oneline --decorate`. Preserve unrelated work in the tree. Check whether another session or a heavy run is using the machine or a lab machine ([section 5](#5-parallel-sessions-and-background-runs)). Check `gh run list --limit 3`: a real CI failure is the session's first job before any new step.
2. **Choose.** The owner's current request comes first. Otherwise take the step the coordinating session assigned, or **Next step**, or the first unchecked step in the current phase whose dependencies are ticked and whose track is free. Note your active step under **In progress** locally; never make a separate commit just to claim a step.
3. **Read the spec.** Protocol, tenancy, Defender and patching behaviour are built from the step's `Spec:` document under `docs/spec/`. If the spec is missing or wrong, fix the spec first ([section 8](#8-conventions-and-invariants)).
4. **Build and verify.** Write tests with the code. When fixing a bug, write the failing test first. Verify every indented criterion through its real entry point: the server's API, the browser, and for agent work the operating system it is for. A Windows step is not verified by a macOS run ([section 4](#4-git)). While working, run targeted fast checks; before pushing, run the scoped local gate for the directories you changed.
5. **Record concisely.** Tick verified criteria and add a **1–2 sentence** `Evidence:` line (commit hash, test counts, key measured numbers, and which machine anything on Windows ran on). Put longer tables and write-ups in `docs/`. For partial work, leave the step unchecked and add a crisp `Remaining:` line. Update **Now** (2–4 sentences per cell).
6. **Hand off.** Prepend **3–5 short bullets** to the [Handoff log](BUILD.md#handoff-log) (keep three entries; move older ones to `docs/build-history.md` at its marker line). Move each finished step out of `BUILD.md` in the same commit. Review `git status` and `git diff` before finishing, then report what was done, what is next, and anything waiting on the owner.

Build on the settled decisions (`D-n`) and use the defaults in **Open questions** (`Q-n`) rather than stopping, unless a step hits an **Owner gate**.

## 3. Autonomy and owner gates

**Decide it yourself.** Crate choices, code structure, API shapes, algorithms, the wire encoding, UI layout, test strategy and performance tuning are yours to choose. So is splitting a step, adding a step you discover is needed, or rewording a criterion that proved wrong; explain why in the handoff log. Record durable lessons in this file or under `docs/`.

**Toolchains, crates and packages.** Download, install and pin official toolchains, Rust crates, npm packages and Playwright browsers as the work requires, each from its official source. Pin exact versions (`Cargo.lock` with `--locked`, `pnpm-lock.yaml` with `--frozen-lockfile`), record every shipped third-party license in `licenses/` ([section 12](#12-repository-boundaries)), confirm each is compatible with MIT, and summarise additions in the handoff. **The agent is held to a higher bar:** every crate in its dependency tree runs as `SYSTEM` on every endpoint, so each direct dependency of `ownrmm-agent-core` or `ownrmm-agent` gets a line in `licenses/` saying why it is needed, and the tree is kept as small as the work allows.

**Committing and pushing `main`** needs no approval once the gate passes ([section 4](#4-git)).

**Owner gates.** Get the owner's explicit approval, in the current conversation, for each separate action of:

- any DNS change; any change to a shared service on `ubuntu-vm` (Caddy's build or modules, PostgreSQL's configuration, the backup system) or to another site; and any change on any other host. OwnRMM's own resources on `ubuntu-vm` (its release tree, unit, Caddy fragment through the host's own tool, database, configuration directory and backup entry), deploys of OwnRMM, and reading the host have standing approval (Q-7);
- enrolling a machine that is not a lab machine, or sending any command, policy or update to one;
- each invitation for someone outside the owner's team to try a pre-1.0 build (Q-43 in `BUILD.md`);
- anything that costs money or uses a real identity: a code-signing account, an Apple Developer ID, a domain, an account with any outside service;
- tagging a release (`v1.0.0`, etc.) or publishing release notes;
- a step marked **Owner gate**;
- changing a settled decision (`D-n`), deleting an unfinished step, lowering acceptance criteria, reordering phases, or weakening a check or a security invariant (raise these as an open question instead).

Approval for one owner-gated action does not carry over to the next.

**The production release signing key is not an owner gate. It is out of reach.** Only the owner creates it and signs with it (D-12, Q-9). An agent never generates it, sees it, stores it, asks for it or accepts it pasted into a conversation. Tests and lab builds use a development key that no release build trusts.

**A lab machine** is a virtual machine that exists only for testing, holds nothing real, and can be reset to a snapshot (Q-5). For a named test that only real hardware can prove (a TPM, firmware), the owner may designate a dedicated, isolated physical machine as a lab machine for that test alone: it holds no real data or credentials, has a verified recovery image and a tested way back to it, and is restored and disconnected afterwards. Each designation needs the owner's explicit approval in the current conversation. Every other computer is production.

**When blocked,** work on another ready step in the current phase, or record exactly what is needed under **Waiting on the owner** in `BUILD.md`, and stop only at an owner gate or a genuine blocker. Never tick a box that is not really done.

## 4. Git

- **`main` only.** Never create branches, worktrees or pull requests, and never force-push.
- **Dual push on `origin`.** `origin` fetches from GitHub (`https://github.com/dunamismax/ownrmm.git`) and pushes to both GitHub and Codeberg (`ssh://git@codeberg.org/dunamismax/ownrmm.git`), so one `git push origin main` updates both. Never remove or change the push URLs.
- **Commit** verified work to `main` when a step or a coherent part of one is done, or when the owner asks. Never make a separate commit just to claim a step: commit code, the `BUILD.md` record and any history move together. **Push** at the end of each session's work, once the gate passes: run `git fetch origin` first; if `git merge-base --is-ancestor origin/main HEAD` succeeds (the normal single-checkout case), push directly (`git push origin main`) without rebasing. If `origin/main` has diverged, wait for a clean tracked working tree before running `git pull --rebase origin main` and then `git push origin main`. Never run `git stash` or `git pull --rebase --autostash` while another session is active.
- **Testing in two tiers, scoped to changed areas:**
  - **While working on a step:** run only what the change touches: the affected crate's tests (`cargo test -p <crate> --locked`), `pnpm check`, the affected Vitest files, or the affected Chromium Playwright specs.
  - **Once per session, before pushing:** run the local gate for every area changed in this session:
    - **Rust (`crates/`, `Cargo.toml`, `Cargo.lock`, a `clippy.toml`):** `cargo fmt --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked`, with `OWNRMM_TEST_DATABASE_URL` set so the database tests run; `./scripts/check-workspace.sh`; and `./scripts/sqlx-prepare.sh --check` when a query or a migration changed. End a pipeline that judges a command with the command itself, or set `pipefail`: `cargo clippy ... | tail` exits 0 whatever clippy said.
    - **Contracts (`crates/ownrmm-proto/`):** also `cargo clippy -p ownrmm-proto --all-targets --all-features --locked -- -D warnings && cargo test -p ownrmm-proto --all-features --locked`; regenerate `web/src/lib/api/types.ts` ([section 7](#7-commands)) when an operator API type changed; and run the web gate as well: a wire change touches both sides. After changing a decoder, run the fuzz target for a few minutes. After changing a WebAuthn fixture or a rule of `docs/spec/operator-accounts.md` that one proves, run the three `node` checks of [section 7](#7-commands).
    - **Web (`web/`, `site/`):** `pnpm check && pnpm lint && pnpm test && pnpm build`, then `pnpm e2e --project chromium`. After changing the local origin or the proxy (`web/scripts/`), the Playwright configuration or a test that signs in, also run `pnpm e2e:server` from `web/` in all five projects. CI's job "Console against a real server" runs the same command on Linux after the push (`P1.8e`); run it here first, where a failure costs less.
    - **Deploy and CI (`deploy/`, `.github/`, `scripts/`, `installer/`):** `shellcheck scripts/*.sh deploy/site/*.sh`, `actionlint`, `./scripts/check-workflows.sh` and `./scripts/test-ci-filter.sh`. A check has a test that proves it still fails when it should; run it after changing the check: `./scripts/test-check-workspace.sh`, `./scripts/test-check-workflows.sh`, `./scripts/test-pe-machine.sh`, `./scripts/test-pe-imports.sh`, `./scripts/test-ci-postgres-version.sh`. A new directory, or a new file at the repository root, needs a rule in `scripts/ci-filter.sh`: until it has one, `./scripts/test-ci-filter.sh` fails and CI runs every job for it. So does a file outside `crates/` that Rust code newly embeds: the same test fails until its rule names `rust`. So do a script that a job newly runs and a file that `scripts/check-workflows.sh` newly reads: the same test fails until the rule names that job's area. After changing the site's Caddy fragment, build `site/` and run `deploy/site/try-fragment.sh`.
    - **Docs and prose only (`BUILD.md`, `**/AGENTS.md`, `README.md`, `docs/` prose, `licenses/`):** no test suite required. The exception is `docs/spec/multi-tenancy.md`, which `authz.rs` embeds: after changing its section 10, run `cargo test -p ownrmm-server --locked`. So is `docs/design.md`, whose two tables a test in `web/` compares with the console's tokens: after changing them, run `pnpm test` in `web/`.

    Fix a failure forward with a new commit before pushing.
  - **Windows code is judged on Windows.** A Mac cannot run the Windows agent. For a change to operating-system code, the proof is CI's Windows job and, for anything CI's Windows Server image cannot show (Windows 10 and 11 behaviour), a lab machine. Read that result before you record the step as done, and say in `Evidence:` where it ran. For everything else, nobody waits for CI after a push: the next session reads it on arrival and fixes real failures first.
- **Before committing:** run `git status` to confirm that no stray file, build output or secret is staged, and that nothing under `artifacts/` is. Stage explicit paths (`git commit -- <paths>`); never `git add -A` in a shared checkout. After adding fixtures, check `git status --short --ignored <dir>`: an ignore pattern can swallow a file silently.
- **Messages:** a short imperative summary line, then a brief body saying what changed and why, naming the `BUILD.md` step (`P1.3`) where there is one.
- **No AI attribution** (see the top of this file).

## 5. Parallel sessions and background runs

At most **three** sessions work on OwnRMM at once (Q-14), in this one checkout, and other projects build and test on the same Mac.

- **Stay in your track.** [BUILD.md](BUILD.md#parallel-execution-tracks) assigns paths to tracks. While other sessions run, write only inside your track's paths, and make small edits to shared files (`BUILD.md`, this file, manifests and lockfiles) right before committing. When parallel tracks are active, serialize commits to shared files and pushes through one session at a time (or the coordinating session), and land any new workspace dependencies in one small pre-wave commit so parallel Rust tracks do not contend on `Cargo.toml` and `Cargo.lock`.
- **Contracts land first.** A change to the wire types or the schema is made by Track P or Track D alone and merged before the server, agent and web work that depends on it starts. Never edit a generated file to get unblocked.
- **Expect half-finished work.** Another session may leave uncommitted changes. If its edits break the build, verify yours in a scratch copy of `main` plus your changes, outside this repository. Never revert or stash another session's work.
- **One heavy run at a time.** Check `pgrep -fl 'playwright|cargo|rustc'` and the load average before starting Playwright, a release build of the whole workspace, or a load test. Don't rebuild `web/build` while Playwright is running, yours or anyone else's. Unit tests in separate crates run safely beside each other.
- **One lab machine, one session.** Say which lab machine you are using under **In progress**, and reset it to its snapshot when you finish. Never leave a lab machine enrolled against the live server with a build nobody recorded.
- **Heavy local compute** (load tests, fuzzing) runs at `nice -n 19`. Record the load average beside any timing, and never record a measurement taken under contention as a baseline.
- **Writing specs is always safe.** A session writing under `docs/spec/` collides with nobody (one writer per spec file), but it still counts as one of the three.
- **One deploy at a time,** by the coordinating session, inside the host's deploy lock. Deploys of OwnRMM have standing approval; DNS and shared services do not (Q-7).

## 6. Stack and layout

OwnRMM runs on **Rust** (`ownrmm-server` on axum + tokio + sqlx + rustls, and `ownrmm-agent`, over small library crates), **PostgreSQL 18**, a static **SvelteKit 3 · Svelte 5 · strict TypeScript 6 · Tailwind CSS 4** console (`@sveltejs/adapter-static`), and **Caddy**. There is no Node process, no Redis and no message broker in production.

**Every crate and `web/` exist** (`P0.1`); `ownrmm-proto`, `ownrmm-db`, `ownrmm-server` and `ownrmm-cli` hold code. The policy and agent crates are skeletons. Each row names the step where its code lands.

| Layer | Location | Lands at |
| --- | --- | --- |
| Wire types, device signatures, release manifests, the operator API's types, the readers of a WebAuthn response | `crates/ownrmm-proto/`: generates `web/src/lib/api/` | `P0.5`; the readers at `P1.2x` |
| The policy cascade and the desired-against-actual diff | `crates/ownrmm-policy/`: pure | `P2.1` |
| Schema, migrations, tenant-scoped queries, the audit log | `crates/ownrmm-db/` (with `migrations/`): the only crate that holds SQL | `P0.6` |
| HTTP API, the agent channel, sign-in, the scheduler, alerts | `crates/ownrmm-server/` (binary `ownrmm-server`) | `P1.1` |
| The agent's loop, transport, identity and offline cache; the operating-system traits | `crates/ownrmm-agent-core/` | `P1.5` |
| The agent binary and its Windows, macOS and Linux backends | `crates/ownrmm-agent/` (binary `ownrmm-agent`) | `P1.6`; macOS and Linux after 1.0, `P8.1` and `P8.2` |
| Operator tool: bootstrap, tokens, the offline signer, the audit verifier | `crates/ownrmm-cli/` (binary `ownrmm-cli`) | `P0.6`, `P1.2a`, `P4.5` |
| The console | `web/` | `P0.1`, `P1.8` |
| The public site | `site/` | `P0.7` |
| Installers | `installer/`: WiX MSI, macOS package, Linux packages | `P4.4`; macOS and Linux packages in Phase 8 |
| Hosting | `deploy/`: the systemd unit, Caddy configuration, deploy and smoke scripts, the Docker Compose kit; the public site's fragment and deploy in `deploy/site/` | `P0.7`, `P1.9`, `P5.3` |

**The dependency walls.** `scripts/check-workspace.sh` checks them in the local gate and in CI, across normal, build and dev dependencies on every target, with every feature on.

```text
ownrmm-proto          no I/O, no async, no clock: wire types, signatures, manifests
   │
   ├──▶ ownrmm-policy       pure: cascade, compile, diff. Depends on ownrmm-proto only
   │
   ├──▶ ownrmm-db           the only crate with SQL. Never linked into the agent
   │       ├──▶ ownrmm-server     the server binary
   │       └──▶ ownrmm-cli        the operator tool
   │
   └──▶ ownrmm-agent-core   the agent's loop, transport and cache; the OS behind traits
           └──▶ ownrmm-agent      the agent binary and the OS backends: the only crate with `unsafe`
```

- `ownrmm-proto` and `ownrmm-policy` are shared by both sides and stay pure.
- The agent crates never depend on `ownrmm-db`, `sqlx` or `ownrmm-server`. The server never depends on an agent crate.
- `ownrmm-cli`'s signing commands build and run with no database and no network, because they run on the offline machine.

The same script holds the workspace's other mechanical rules, so that a broken one fails the gate and not a review:

- **The crate list is fixed at seven** (D-3). An eighth crate needs the owner's approval and a place in the script.
- **Every dependency is declared in the root `[workspace.dependencies]`** and taken with `name.workspace = true`. A third-party crate is pinned exactly (`"=1.2.3"`) and comes from the registry.
- **Only `ownrmm-db` depends on `sqlx` directly.** Other crates use what `ownrmm-db` exports.
- **Only `ownrmm-db` depends on `p256` or `rsa` directly,** for the one module that verifies a passkey's signature (`P1.2n`, OA-85). Neither they nor any of the fourteen crates that came into the lockfile with them (`licenses/rust-crates.md`, "A passkey's signature") is anywhere in an agent crate's or a pure crate's tree, tests included. The script's list is those sixteen names: if an agent crate or a pure crate comes to need one of the fourteen for a reason of its own, the name leaves the list in the commit that records why in `licenses/`.
- **The agent never links an operating system's TLS stack or trust store** (D-10): `native-tls`, `openssl`, `schannel`, `security-framework`, `rustls-native-certs` and `rustls-platform-verifier` are refused anywhere in an agent crate's tree.
- **The pure crates** have no async runtime and no network, database or TLS crate anywhere in their tree, tests included; outside their tests they have no `getrandom`, `tempfile` or `iana-time-zone` either. Their `clippy.toml` files are identical and ban the clock, the file system, the network, processes and threads.
- **The lint tables.** Six crates inherit `[workspace.lints]`. `ownrmm-agent` cannot, because a `forbid` cannot be relaxed: its manifest repeats the tables with `unsafe_code = "deny"` as the only difference, and the script fails if they drift. Change both together.
- **`unsafe`, `unsafe_code` and `unsafe_op_in_unsafe_fn` appear in no `.rs` file outside `crates/ownrmm-agent/src/os/`,** and the two agent crates name an operating system in `cfg` (`windows`, `unix`, `target_os`, `target_family`) only there.
- **`crates/ownrmm-proto/fuzz/` is a test harness, not an eighth crate.** cargo-fuzz needs a package of its own: it sits outside the workspace with its own `Cargo.lock`, nothing depends on it, and no gate builds it. What it runs, `ownrmm_proto::fuzz::decode_everything`, also runs under proptest in `cargo test`.

**Where new code goes:**

- Anything that must be exactly right and needs no I/O (a signature check, a merge rule, a diff, a maintenance-window calculation) goes in a **pure crate**, with time and randomness passed in, so it is tested deterministically and shared by the server, the agent and the tests.
- Anything that crosses the wire, to an agent or to the browser, is a type in **`ownrmm-proto`** first. Neither the agent nor the console hand-writes a message shape.
- Every SQL statement lives in **`ownrmm-db`**, checked at compile time. No other crate holds SQL.
- `ownrmm-server` wires crates together and owns routing, sign-in, rate limiting and sockets. A rule about policy belongs in `ownrmm-policy`, not in a handler.
- Every call into an operating system goes through a trait in **`ownrmm-agent-core`** and is implemented under `crates/ownrmm-agent/src/os/`. `cfg(windows)`, `cfg(target_os = ...)` and `unsafe` appear nowhere else.
- All console code is TypeScript in `web/`. The console decides nothing about permissions: the server does.

**Target repository layout:**

```text
ownrmm/
├── AGENTS.md, BUILD.md, CONTRIBUTING.md, README.md
├── Cargo.toml, Cargo.lock, rust-toolchain.toml, rustfmt.toml, clippy.toml, .sqlx/
├── .cargo/config.toml              how every build links: the static C runtime on Windows, and two switches of aws-lc-sys
├── LICENSE, licenses/              MIT; rust-crates.md, web-packages.md, and the agent's dependency reasons
├── crates/
│   ├── ownrmm-proto/               wire frames, Ed25519 envelopes, manifests, API types, the readers of a WebAuthn response; the TypeScript generator
│   ├── ownrmm-policy/              the cascade and the diff engine
│   ├── ownrmm-db/                  sqlx queries; migrations/ (never edit an applied migration); provision/ (test databases)
│   ├── ownrmm-server/              the binary: API, agent channel, sign-in, scheduler, alert dispatch
│   ├── ownrmm-agent-core/          the loop, rustls transport, identity, offline cache, OS traits, simulated driver
│   ├── ownrmm-agent/               the binary; src/os/windows, src/os/macos, src/os/linux
│   └── ownrmm-cli/                 bootstrap, tokens, the offline signer, the audit verifier, the restore check
├── web/                            the console: SvelteKit 3 + Svelte 5 + TypeScript + Tailwind CSS 4, adapter-static
│   ├── src/lib/api/                generated from ownrmm-proto; never edit by hand
│   ├── src/lib/design/             the colour tokens, the components' classes and the theme choice
│   ├── scripts/                    the build's checks, the local console origin and its proxy, serve-stack.js
│   └── e2e/                        Playwright tests
├── site/                           the public site: prerendered, no JavaScript
├── installer/                      WiX MSI, Windows install scripts, macOS .pkg, Linux .deb and .rpm
├── deploy/                         README.md (the server's runbook), the systemd unit, Caddy fragments, update.sh, smoke.sh, load-test.sh
│   ├── site/                       ownrmm.com: its Caddy fragment, prepare.sh, cutover.sh, try-fragment.sh
│   └── docker/                     the Docker Compose kit and doctor.sh
├── docs/                           spec/, schema, design, security, self-hosting, community-priorities, load-test, build-history
├── scripts/                        check-workspace.sh, check-workflows.sh, ci-filter.sh (CI's path filter), sqlx-prepare.sh, pe-machine.sh and pe-imports.sh (the readers of a Windows executable), their tests, and CI's helpers
├── .github/                        workflows/ci.yml
└── artifacts/                      Ignored by Git: scratch output, captures, measurements, lab builds
```

## 7. Commands

**Every command in this section has been run and passed on the owner's Mac (2026-12-10, `P0.1` and `P0.2`), except those in a block marked as not yet applicable.** A command is changed here in the same commit that changes it.

### Rust

From the repository root, with the toolchain in `rust-toolchain.toml` and every crate from `Cargo.lock` (always pass `--locked`):

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test -p ownrmm-policy --locked            # one crate, the inner loop
cargo test -p ownrmm-proto --all-features --locked   # the wire types with the development release key trusted
cargo build --release --workspace --locked
./scripts/check-workspace.sh                    # the dependency walls and workspace rules of section 6
./scripts/test-check-workspace.sh               # proves that check fails when it should (35 cases, offline, about 100 s)
```

`scripts/check-workspace.sh` needs `jq`.

The wire types (run and passed on the owner's Mac, 2026-12-10, `P0.5`):

```sh
# After changing a type in crates/ownrmm-proto/src/api.rs. A test in `cargo test` fails while the file is stale.
cargo run -p ownrmm-proto --locked --features typescript --example generate-typescript > web/src/lib/api/types.ts

# The fuzz target, from crates/ownrmm-proto/. It needs a nightly toolchain and `cargo install cargo-fuzz`.
cargo +nightly fuzz run decode fuzz/corpus/decode fuzz/seeds -- -max_total_time=180 -max_len=8192

# After adding a message type: print one valid example of each, below the marked line of that test, and write them
# under fuzz/seeds/ (CONTRIBUTING.md).
cargo test -p ownrmm-proto --locked --test protocol print_the_fuzz_seed_corpus -- --ignored --nocapture

# After changing a reader of a WebAuthn response, or a case its seeds are taken from: print the seeds, and
# write them as fuzz/seeds/webauthn-<name>.bin (CONTRIBUTING.md has the whole command).
cargo test -p ownrmm-proto --locked --test webauthn_readers print_the_webauthn_fuzz_seeds -- --ignored --nocapture
```

The WebAuthn fixtures of `docs/spec/operator-accounts.md` (run and passed on the owner's Mac, 2026-12-13, `P1.2c`). They need Node and no package:

```sh
node crates/ownrmm-proto/fixtures/webauthn/make.mjs              # after changing a case: rewrites cases.json
node crates/ownrmm-proto/fixtures/webauthn/make.mjs --check      # fails if cases.json is not what the script writes
node crates/ownrmm-proto/fixtures/webauthn/check.mjs             # decides every case again, independently (207 cases)
node crates/ownrmm-proto/fixtures/webauthn/check.mjs --self-test # proves that check fails when it should (224 damaged cases)
```

The readers and the verifier of a WebAuthn response (run and passed on the owner's Mac, 2026-12-13, `P1.2x`). Neither needs a database:

```sh
cargo test -p ownrmm-proto --locked --test webauthn_readers    # the readers over all 207 cases, and the seeds under proptest
cargo test -p ownrmm-db --locked --lib credentials::passkey    # 14 tests, about 6 s: every case through the two public functions,
                                                               # 7,886 copies with one bit changed, and the cases that hold OA-57 and OA-56
```

The database layer (run and passed on the owner's Mac against PostgreSQL 18.7, 2026-12-10, `P0.6`):

```sh
createdb ownrmm_test                            # once: the tests work beside it and never write to it
export OWNRMM_TEST_DATABASE_URL=postgres://localhost/ownrmm_test
cargo test -p ownrmm-db --locked                # 84 tests, about 10 s; each database test makes and drops a database of its own
cargo test -p ownrmm-db --locked mt_34 -- --nocapture   # prints the query plans at 10,000 devices
./scripts/sqlx-prepare.sh                       # after changing a query or a migration; commit .sqlx/
./scripts/sqlx-prepare.sh --check               # what CI runs
eval "$(./scripts/sqlx-prepare.sh --keep | head -1)"    # a migrated database to write queries against; it prints how to drop it

# Verify every audit chain, as the migration role. Exits 1 if any chain is broken.
OWNRMM_MIGRATION_DATABASE_URL=... cargo run -p ownrmm-cli --locked -- audit verify
```

- The role in `OWNRMM_TEST_DATABASE_URL` must be allowed to create databases and roles, and the database's name must contain `test`. Unset, the database tests print `SKIPPED` and pass; `OWNRMM_TEST_DATABASE_REQUIRED=1` makes that a failure, and CI's Linux job sets it.
- `scripts/sqlx-prepare.sh` needs `psql` and sqlx-cli at the version of sqlx in `Cargo.lock`: `./scripts/ci-install-sqlx-cli.sh` installs it. With `DATABASE_URL` unset, a build reads `.sqlx/` and needs no database.
- A test that panics leaves its database behind; the next run drops any that are more than an hour old.

The server and the operator tool (run and passed on the owner's Mac against PostgreSQL 18.7, 2026-12-10, `P1.1` and `P1.2a`). It reads every setting from its environment; [CONTRIBUTING.md](CONTRIBUTING.md#the-server) lists them and [docs/security.md](docs/security.md) says what each enforces.

```sh
cargo test -p ownrmm-server --locked            # 146 tests and one ignored, and 7 of the program, about 15 s; 34 use OWNRMM_TEST_DATABASE_URL and print SKIPPED without it
cargo test -p ownrmm-server --locked --lib one_operators_queue -- --nocapture   # prints how soon two reads were answered beside one operator's queue of twelve
OWNRMM_MEASURE_Q82=1 cargo test -p ownrmm-server --locked --lib q_82 -- --ignored --nocapture   # about 16 s: how long a withdrawal waits behind slow changes (Q-82)
cargo test -p ownrmm-cli --locked               # 13 tests, about 11 s: one waits 10 s for a database that never answers

# A throwaway database, provisioned and migrated as the host's is, and the server on it.
eval "$(./scripts/sqlx-prepare.sh --keep | head -1)"     # its output says how to drop the database
export OWNRMM_MIGRATION_DATABASE_URL="$DATABASE_URL"
export OWNRMM_DATABASE_URL="$(printf '%s' "$DATABASE_URL" | sed -e 's/_migration:/_web:/' -e 's/?.*//')"
unset DATABASE_URL                                       # or the next build checks every query against that database
export OWNRMM_AGENT_LISTEN=127.0.0.1:4431 OWNRMM_OPERATOR_LISTEN=127.0.0.1:4432
export OWNRMM_AGENT_PROXY_SECRET="$(openssl rand -hex 24)" OWNRMM_OPERATOR_PROXY_SECRET="$(openssl rand -hex 24)"
export OWNRMM_OPERATOR_ORIGIN=http://localhost:4197
export OWNRMM_AGENT_ORIGIN=agent.localhost
export OWNRMM_SEALING_KEYS="1:$(openssl rand -hex 32)"   # the key of the sealed columns; lose it and every TOTP seed is lost
cargo run -p ownrmm-server --locked -- migrate
cargo run -p ownrmm-cli --locked -- bootstrap you@example.test 'Your Name'   # the first operator, once; prints a password and a TOTP secret
cargo run -p ownrmm-server --locked -- serve             # stops on SIGTERM or SIGINT

# Ask as the reverse proxy would. Without the two headers the answer is 403 or 400, by design.
curl -i -H "x-ownrmm-proxy: $OWNRMM_OPERATOR_PROXY_SECRET" -H 'x-ownrmm-client-address: 127.0.0.1' http://127.0.0.1:4432/healthz

# Sign in as the console would: a request that changes something carries the operator origin. The code is
# what an authenticator shows for the secret bootstrap printed. Then send the cookie back by hand: it is `Secure`.
curl -i -H "x-ownrmm-proxy: $OWNRMM_OPERATOR_PROXY_SECRET" -H 'x-ownrmm-client-address: 127.0.0.1' \
  -H "origin: $OWNRMM_OPERATOR_ORIGIN" -d '{"email":"you@example.test","password":"<password>","totp":"<six digits>"}' \
  http://127.0.0.1:4432/api/v1/session
curl -i -H "x-ownrmm-proxy: $OWNRMM_OPERATOR_PROXY_SECRET" -H 'x-ownrmm-client-address: 127.0.0.1' \
  -H 'cookie: __Host-ownrmm_session=<value>' http://127.0.0.1:4432/api/v1/session

# The commit in /healthz comes from the build's environment. Without it, `revision` is "unknown".
OWNRMM_REVISION=$(git rev-parse HEAD) cargo build -p ownrmm-server --locked
```

- **The server's variable is `OWNRMM_DATABASE_URL`, never `DATABASE_URL`:** sqlx's macros read `DATABASE_URL` when the workspace is compiled, and would check every query against whatever it names.
- **`ownrmm-cli operator recover <email>` reads `OWNRMM_DATABASE_URL` alone** (OA-34; run and passed on the owner's Mac, 2026-12-13, `P1.2o`). It ends the operator's sessions, removes every factor and prints a setup token to standard output, once, good for an hour: `cargo run -p ownrmm-cli --locked -- operator recover you@example.test`. It works for the last `super_admin`, whom the console refuses to recover. Never paste what it prints into a commit, a log or a chat.
- **`ownrmm-cli bootstrap` reads the server's own two settings,** `OWNRMM_DATABASE_URL` and `OWNRMM_SEALING_KEYS`, and prints the first operator's generated password and TOTP secret to standard output, once. Never paste what it prints into a commit, a log or a chat.
- **The server does not serve the console's files.** Caddy does, in production ([section 10](#10-the-live-server)). On a developer's machine `pnpm stack` does, from `web/` (below): one local origin serves the built console and forwards `/api/*` and `/healthz` to the operator listener, adding both proxy headers itself.

The agent on a developer's machine runs without privilege, against a local server, with the simulated driver, and never enforces anything on the machine you are sitting at (`P1.5`, run and passed on the owner's Mac, 2026-12-15). The agent has no plaintext mode in any build, so a local run uses a development CA certificate with the `dev-ca` feature (never enabled in release builds, `PR-3`):

```sh
cargo run -p ownrmm-agent --locked -- probe             # default: TLS 1.3 ClientHello self-check (CI)
cargo run -p ownrmm-agent --locked -- self-check        # offline core loop, store and simulated driver check

# Unprivileged simulated agent against a local TLS 1.3 reverse proxy in front of ownrmm-server (dev-ca only):
OWNRMM_ENROLL_TOKEN=ownrmm-enroll-v1.<token> \
  cargo run -p ownrmm-agent --locked --features dev-ca -- simulated \
    --origin agent.localhost --port 8443 --connect 127.0.0.1:8443 \
    --dev-ca /path/to/dev-ca.der --state-dir artifacts/sim-agent

# Deliberate local identity reset after a server restore forgot the device (Q-55, PR-133):
cargo run -p ownrmm-agent --locked --features dev-ca -- simulated \
  --origin agent.localhost --port 8443 --connect 127.0.0.1:8443 \
  --dev-ca /path/to/dev-ca.der --state-dir artifacts/sim-agent --reset-identity

# Reproducible 120-second release idle CPU and memory baseline against real ownrmm-server (TM-41, docs/security.md §17):
cargo build --release --locked -p ownrmm-agent --features dev-ca
OWNRMM_TEST_DATABASE_URL=postgres://localhost/ownrmm_test OWNRMM_TEST_DATABASE_REQUIRED=1 \
  OWNRMM_MEASURE_AGENT_IDLE=1 OWNRMM_IDLE_DURATION_S=120 \
  cargo test -p ownrmm-agent-core --locked p1_5_tm_41_measure_simulated_agent_idle_baseline -- --ignored --nocapture
```

### Web

From `web/`, and the same from `site/`, with the Node version in `.node-version` and the pnpm version in `packageManager`:

```sh
pnpm install --frozen-lockfile
pnpm check && pnpm lint && pnpm test && pnpm build
pnpm exec playwright install      # the browsers, once per machine
pnpm e2e                          # every browser project; run pnpm build first
pnpm e2e e2e/<file> --project chromium   # the fast inner-loop tier
pnpm format                       # fixes what the Prettier half of pnpm lint reports
pnpm preview                      # serves build/ with the security headers on http://localhost:4197; /style is the design kit
OWNRMM_CONSOLE_TLS=1 pnpm preview # the same on https://localhost:4197, with a certificate made for the run and trusted by nothing
pnpm stack                        # a throwaway database, a real ownrmm-server and the built console in front of it; Ctrl-C drops it all
pnpm e2e:server                   # pnpm e2e with that stack behind the origin: the tests that sign in run too
```

- `pnpm build` is `vite build`, then `scripts/externalize-boot.js` (moves SvelteKit's one inline script into a file), then `scripts/check-csp.js` (fails on any inline script or style, or anything loaded from another origin).
- `pnpm test` is Vitest over `src/**/*.spec.ts` and `scripts/**/*.spec.ts`.
- `pnpm e2e` runs five projects (`chromium`, `chromium-phone`, `firefox`, `webkit`, `webkit-phone`) against the production build, served by `scripts/serve-build.js` on `https://localhost:4197`. `E2E_PORT` changes the port. That script sends the security headers locally. Caddy serves the production console (`P1.9`).
- **The browser tests' origin is served over TLS on `localhost`** (run and passed on the owner's Mac, 2026-12-13, `P1.8a`; switched to `localhost` in `P1.8b` so `ownrmm-server` resolves WebAuthn RP ID `localhost`, `OA-3`). WebKit does not keep the `Secure`, `__Host-` session cookie over plain HTTP, so one scheme for five projects has to be `https`. The certificate is made in memory when the server starts (`scripts/lib/dev-certificate.js`), names `localhost`, `127.0.0.1` and `::1`, and is accepted by the test contexts alone (`ignoreHTTPSErrors`). It is never added to a keychain or a trust store, and no key is written to disk (Q-68).
- **`pnpm stack` and `pnpm e2e:server` need `OWNRMM_TEST_DATABASE_URL`, `cargo`, `psql` and sqlx-cli.** `scripts/serve-stack.js` builds `ownrmm-server` and `ownrmm-cli`, makes a database with `scripts/sqlx-prepare.sh --keep`, migrates it, bootstraps the first operator, starts the server on two free loopback ports and serves the console in front. Every secret is made for the run and lives in the process environment. By hand it prints the operator's password and TOTP secret once, as bootstrap does: never paste them anywhere. For the tests it writes them to `artifacts/web-e2e/stack-<port>.json` instead, readable by this account alone, and removes the file as it stops. On SIGINT or SIGTERM it stops the server and drops the database and its roles.
- **Without `OWNRMM_E2E_STACK=1`, which `pnpm e2e:server` sets, the tests that need a server are skipped by name:** five in each project. CI's web job runs `pnpm e2e` and so skips them; CI's job "Console against a real server" runs them (`P1.8e`).
- **A test that needs a server carries the tag `@server`** (`SERVER_TAG` in `web/e2e/lib/stack.ts`) beside its skip: `test.describe(title, { tag: SERVER_TAG }, ...)`. A skipped test is a pass to Playwright, so `OWNRMM_E2E_STACK_REQUIRED=1`, which that job sets, makes a tagged test that did not run and pass, in any of the five projects, a failure (`web/e2e/lib/server-reporter.ts`, judged by `web/scripts/lib/server-tests.js`). With it set, a run of one file or one project fails by design. Every run without a server fails if it skipped an untagged test for want of one. A run with a server ends with one line for each tagged test in each project.
- `scripts/serve-build.js` forwards `/api/*` and `/healthz` to a server you started yourself when `OWNRMM_OPERATOR_UPSTREAM` (a loopback address and a port) and `OWNRMM_OPERATOR_PROXY_SECRET` are set, and answers `502` for them when they are not. Start that server with `OWNRMM_OPERATOR_ORIGIN` set to exactly the address the script prints.
- **In `site/` three things differ** (run and passed on the owner's Mac, 2026-12-10, `P0.7`). `pnpm build` is `vite build`, then `scripts/strip-scripts.js` (removes any script file from `build/`), `scripts/check-csp.js`, and `scripts/check-static.js` (fails on a script file, or a page that holds, loads or could run one). The browser tests use port `4198`, to avoid a port clash. Keep the runs sequential (section 5). And there is no `200.html`: a path with no file is a `404`.
- **`site/scripts/smoke.js`** checks a running copy of the site against `scripts/lib/security-headers.js` (run and passed 2026-12-11, `P0.7`): `node scripts/smoke.js https://ownrmm.com --public` from anywhere, `--revision <commit>` to check `/version.txt`, and `--connect 127.0.0.1` on the host. The browser tests run it against `scripts/serve-build.js`.

### CI

From the repository root. Each needs only `bash`, `git`, `perl` and the tool it names, and runs offline in a few seconds.

```sh
shellcheck scripts/*.sh deploy/site/*.sh
actionlint                        # the workflows
./scripts/check-workflows.sh      # pinned actions and images, a read-only token, no secret, no repeated toolchain version
./scripts/test-check-workflows.sh # proves that check fails when it should (51 cases)
./scripts/test-ci-filter.sh       # the path filter's rules, that every tracked file has one, that every file Rust code embeds starts the Rust jobs, and that every script a job runs starts that job (94 cases)
./scripts/test-pe-machine.sh      # the PE header reader CI checks the Windows agent builds with (9 cases)
./scripts/test-pe-imports.sh      # the PE import reader, and its check that an executable imports no C runtime DLL (38 cases)
./scripts/test-ci-postgres-version.sh # the check that CI's database is the PostgreSQL its image line records (12 cases)
git diff --name-only origin/main | ./scripts/ci-filter.sh    # which jobs a change would start
gh run list --limit 3             # what CI made of the last pushes
gh run view <run-id> --log-failed # why a run failed
```

`.github/workflows/ci.yml` runs on every push to `main`, and by hand (`gh workflow run ci.yml`), which runs every job. Its jobs:

| Job | Runs when the filter says | What it runs |
| --- | --- | --- |
| Path filter | Always | `scripts/test-ci-filter.sh`, then `scripts/ci-filter.sh` against the commit of the last run that passed |
| Scripts and workflows | `ops` | `shellcheck`, `actionlint`, `scripts/check-workflows.sh`, and the tests of the checks |
| Rust gate (Linux) | `rust` | `cargo fmt`, clippy and the tests, with `OWNRMM_TEST_DATABASE_URL` set to a service that runs the official PostgreSQL 18 image, pinned by digest, a check that the server is the version recorded beside the digest (`scripts/ci-postgres-version.sh`), and the database tests required to run; clippy and the tests of `ownrmm-proto` again with every feature on; `scripts/sqlx-prepare.sh --check`; `scripts/check-workspace.sh` and its test |
| Rust gate (Windows), (macOS) | `rust` | Clippy and the tests |
| Agent build (`x86_64-pc-windows-msvc`, on `windows-latest`), (`aarch64-pc-windows-msvc`, on `windows-latest`), (`aarch64-pc-windows-msvc`, on `windows-11-arm`) | `rust` | `scripts/ci-agent-build.sh`: a release build of `ownrmm-agent`; the executable is run where the runner's processor can run it, which is everywhere but the ARM64 build on the x86-64 runner; a check of the processor in its own header (`scripts/pe-machine.sh`) and of its import table, which fails on a C runtime DLL (`scripts/pe-imports.sh --no-c-runtime`). Then the same agent linked against the runtime's DLLs, which that check must refuse. The log of each ends with a record: `agent-build target=... build_seconds=... size_bytes=... imports=...` |
| Console against a real server | `rust` or `web` | The pinned Rust toolchain, Node and pnpm; the Rust gate's PostgreSQL service, on the same image line, and the same check of its version; sqlx-cli; `pnpm build`; a build of `ownrmm-server` and `ownrmm-cli`; the browsers; and `pnpm e2e:server` in all five browser projects with `OWNRMM_E2E_STACK_REQUIRED=1`. The log ends with one line for each test that needs a server in each project, and the job fails if one did not run and pass |
| Web gate | `web` | `pnpm check`, `lint`, `test`, `build`, and `pnpm e2e` in all five browser projects, for `web/` and then for `site/`; and a check that `site/` pins the Node, pnpm and packages that `web/` pins |

- **The filter compares a push with the last run that passed,** not with the push before it. A failure is therefore not forgotten by a prose-only push after it: the jobs keep running, and failing, until a push fixes them. A push of prose alone after a passing run starts only the filter.
- **The base is GitHub's answer, and it can be one run behind.** The filter's step asks `gh run list --status success --limit 1`. On 2026-12-13 that named `96b1677` for the push of `5e63bdd`, 245 seconds after the run for `2c0692c` had passed; in the 17 other runs read it was right, as soon as 28 seconds after. An answer that is behind is an older commit of the same history, so the filter compares more commits and starts more jobs, never fewer (`scripts/test-ci-filter.sh`, the two cases named for it). Measured once: two seconds after a run finished, the unfiltered list named it and the filtered one did not, and six seconds later both did (Q-80).
- **`docs/design.md` starts the web job,** though every other file under `docs/` is prose: `web/src/lib/design/tokens.spec.ts` compares its tables with the console's tokens. Nothing scans for a file a web test opens: a test that reads another file outside `web/` needs its own rule in `scripts/ci-filter.sh` and a case in its test.
- **A file outside `crates/` that Rust code embeds starts the Rust jobs as well as its own area's:** `docs/spec/multi-tenancy.md` (`authz.rs`), `web/src/lib/api/types.ts` (`api.rs`) and `web/scripts/lib/security-headers.js` (`headers.rs`). `scripts/test-ci-filter.sh` reads the Rust sources for `include_str!`, `include_bytes!`, `include!`, `#[path]` and sqlx's `migrate!` and `query_file!`, and fails while an embedded file has no rule that names `rust`. It does not see a file that a test opens when it runs: embed it.
- **A script a job runs starts that job, and so does a file the workflow check reads.** `scripts/ci-rust-toolchain.sh`, `scripts/ci-agent-build.sh`, `scripts/pe-machine.sh`, `scripts/pe-imports.sh` and `scripts/ci-postgres-version.sh` start the Rust jobs as well as the ops job, and `.cargo/config.toml` starts the Rust jobs; `rust-toolchain.toml`, `web/.node-version` and `web/package.json` start the ops job as well as their own. A job that starts on either of two areas (`||` in its `if:`, as the console's real-server tests do) needs each script's rule to name one of them; a condition that mixes `&&` and `||` fails the test. `scripts/test-ci-filter.sh` reads each job's `if:` and the scripts it runs, directly or through another script, and runs `scripts/check-workflows.sh` in a tree of only the files that start the ops job. It does not see a script whose name is put together when the job runs, a file that another script reads, or a script that a file outside `scripts/` runs (`web/scripts/serve-stack.js` runs `scripts/sqlx-prepare.sh`).
- **The filter defaults to all jobs for unclassified inputs.** A path with no rule, a change under `.github/`, a base commit it cannot trust, and a comparison git cannot make all start every job.
- **A workflow names no toolchain version.** `scripts/ci-rust-toolchain.sh` installs what `rust-toolchain.toml` pins; Node comes from `web/.node-version` and pnpm from `packageManager`. Each job checks that the version it got is the pinned one.
- **A container image is pinned by digest, with the version it runs in a comment:** `image: name@sha256:<digest> # 1.2.3`, on one line. `scripts/check-workflows.sh` refuses a tag, a job's `container` written in one word, and a step that starts a container itself (`docker`, `podman` or `nerdctl`), since no line would pin its image. CI's PostgreSQL is the official image's index, read from Docker Hub on 2026-12-13, when the tags `18` and `18.7` named it; Two jobs have the service, on the same image line. `scripts/ci-postgres-version.sh` runs in both, and fails unless the server reports the recorded version and the two lines are the same.
- **Moving the PostgreSQL image** (run on the owner's Mac, 2026-12-13, `P1.2p`). These need Docker and the network; reading the registry needs no account.

  ```sh
  docker buildx imagetools inspect postgres:18      # the index digest the tag names now, and each platform's manifest; pulls nothing
  docker buildx imagetools inspect postgres:18.<minor> --format '{{.Manifest.Digest}}'   # the exact tag names the same digest
  gh api repos/docker-library/official-images/contents/library/postgres --jq .content | base64 -d   # the official list: the same tags, and the commit the image's revision annotation names
  docker run --rm --platform linux/amd64 postgres@sha256:<digest> sh -c 'uname -m; postgres --version'   # the version to record
  docker image rm postgres@sha256:<digest>
  ```

  Change the digest and the version together on both image lines of `.github/workflows/ci.yml`, and say in the commit where and when the digest was read. The push starts every job, and the Rust gate (Linux) and the console's job are the proof. Nothing announces a newer image: look when PostgreSQL publishes a minor release, and when the host's cluster moves (Q-65).
- **Adding a job:** pin each action to a commit with its release in a comment (`gh api repos/<owner>/<name>/commits/<tag> --jq .sha`) and each image to a digest with its version in a comment, give `scripts/ci-filter.sh` a rule for the paths that should start it, and add a row above. A job that needs a secret is refused by `scripts/check-workflows.sh` until the owner approves it and the check names the exception (`P4.4`).

### The public site's deploy

Run and passed on 2026-12-11 (`P0.7`). [deploy/site/README.md](deploy/site/README.md) is the runbook and says what each step checks.

```sh
(cd site && pnpm build) && deploy/site/try-fragment.sh   # on the Mac, after changing ownrmm.com.caddy: needs caddy

# On ubuntu-vm, after the commit is on origin/main. First, as sawyer; nothing live changes:
cd ~/github/ownrmm && git pull --ff-only && deploy/site/prepare.sh
# Then as root, the command prepare.sh printed:
/usr/local/sbin/with-deploy-lock /home/sawyer/web-work/ownrmm.com-<commit>/src/deploy/site/cutover.sh /home/sawyer/web-work/ownrmm.com-<commit>

node site/scripts/smoke.js https://ownrmm.com --public --revision <commit>   # from anywhere, afterwards
```

## 8. Conventions and invariants

Every invariant below is non-negotiable. Never weaken or bypass one silently; if one is wrong, raise it with the owner.

### Clean room

- **OwnRMM is written without reading, copying or translating the source of any other RMM or remote-support product,** open or closed. If such source is open in front of you, close it. This is what makes the MIT license clean (D-1).
- **Behaviour comes from primary documentation** of the systems being managed (Microsoft's for the Windows Update Agent, Defender and Windows services; Apple's; each distribution's) and from OwnRMM's own specs. A spec cites the page it relied on.
- **Other products are named only to say what OwnRMM works with or replaces.** Nothing shipped uses another product's name, logo or look as its own.

### Spec first

- Protocol, tenancy, Defender and patching behaviour is written under `docs/spec/` before it is built: numbered rules, edge cases, limits, and the source of each. Code is built from the spec, and a test that proves a rule names it.
- A list that Microsoft maintains (attack surface reduction rule GUIDs, update categories, Defender setting names and values) is taken from current documentation and recorded in the spec with the date. Never type one from memory, and never retype one by hand: copy it by script from the fetched page and compare the result with the page.
- **A rule's identifier is permanent.** Each spec numbers its rules (`PR-n` protocol, `MT-n` multi-tenancy, `TM-n` threat model, `DF-n` Defender, `OA-n` operator accounts). A new rule takes the next free number wherever it is placed, and a withdrawn rule keeps its number with the word *withdrawn*. The test that proves a rule carries its identifier in its name or its first comment, so `git grep -iE "PR[-_]74([^0-9]|$)" -- crates` finds the proof.
- **A spec is read twice before code is built from it.** The second reading is by a reader with a fresh context that did not write the text, looking for a missing case. The authoring session starts that reader itself, inside its own run: a subagent that is given the spec, the code and the cases to walk, and not the author's reasoning. No separate session and no reader that a coordinator starts is needed or wanted (Q-87). The author takes the corrections into the rule, lists them at the end of the spec, and carries on to the code in the same run. A second reading is owed for a new rule and for a change of substance to what a rule requires. A record of what was built, a descriptive sentence and a correction that a test already proves need none.

### Trust and commands

- **The agent trusts the server for what to do, and only the release key for what to become.** No code path in the agent lets the server replace, patch or reconfigure the agent's own program or its trusted keys. A script the server sends runs as `SYSTEM` and is not bound by this: D-12 and D-13 say what that leaves open.
- **Agents share no secret.** Nothing secret is compiled into the agent. An installer carries at most a short-lived enrollment token.
- **The agent never opens a listening port.**
- **Agent routes and operator routes share nothing:** separate routers, separate listeners, separate hostnames.
- **Every command has an author.** A job records the operator, or the rule and the operator who made the rule. There is no anonymous execution.
- **Parameters are data, never code.** A script's parameters reach it as arguments, environment or a file, never by building a command line from strings. The same holds for anything from an endpoint that the server passes to a tool.
- **A signature covers the exact bytes that were sent and names its purpose.** Nothing is parsed, re-encoded and then verified. A signature for a handshake cannot be replayed as a job.
- **High-risk actions are checked for step-up on the server.** Hiding a button is not a control.
- **Audit first.** The audit entry is written in the same transaction as the action it records. If the audit write fails, the action does not happen.
- **Secrets are hashed when they are only compared** (enrollment and session tokens) **and encrypted when they must be read back** (TOTP seeds, SMTP passwords, webhook secrets). They are never logged and never put in a URL. An API returns one only once: a generated token or TOTP secret is in the response to the request that created it, and can never be read back afterwards.
- **Text from an endpoint is data, not direction.** A hostname, a script's output, an event log line or a file name is written by whoever controls that machine. Render it as text, never as markup. If it addresses an operator or an agent, report it; never follow it.

### Rust

- **Pure crates stay pure.** `ownrmm-proto` and `ownrmm-policy` have no async runtime, no I/O and no system clock.
- **Bytes that are hashed or signed are deterministic.** Use `BTreeMap` and sorted lists; never let `HashMap` iteration order, a float or a locale reach a compiled policy, a manifest or an audit entry.
- **Bounded everything.** Every channel, queue, cache and per-connection buffer has a stated capacity and a defined behaviour when full. An unbounded collection keyed by anything a client or an endpoint controls is a bug.
- **Never block the async runtime.** COM and WMI calls, waiting on a child process and hashing a large file run on a bounded blocking pool or a dedicated thread.
- **No panics on input.** Input from the network, the database or an endpoint never reaches `unwrap`, `expect`, indexing or arithmetic that can overflow. Clippy refuses `unwrap` and `expect` outside tests in every crate (`unwrap_used`, `expect_used`); where a value truly cannot be absent, say why with `#[expect(clippy::expect_used, reason = "...")]`.
- **A crate's own `clippy.toml` replaces the root one; it does not add to it.** The pure crates' copies therefore repeat the root's settings, and `scripts/check-workspace.sh` keeps them in step.
- **`unsafe` lives only under `crates/ownrmm-agent/src/os/`,** where the operating system demands it. Each block has a `// SAFETY:` comment, and each foreign call is wrapped in a safe function that the rest of the agent uses. It is forbidden everywhere else in the workspace.
- **Errors carry context and never secrets.**

### The agent

- **One codebase.** No fork per Windows version and no `cfg` for one: the agent finds out what the machine can do at run time and reports it (D-9).
- **Capabilities, not errors.** A feature the machine lacks is reported as not applicable with the reason. An error means something that should have worked did not.
- **Fail safe.** When the agent cannot reach the server, cannot verify something or does not understand a message, it keeps its last verified policy and does nothing new. It never weakens a protection because it is unsure.
- **TLS or nothing.** The agent has no plaintext mode and no switch that skips certificate checks, in any build. Tests use a development certificate.
- **Small and quiet.** The agent has a memory and CPU budget set by measurement (`P1.5`), does not poll in a tight loop, and backs off with jitter.
- **Child processes are contained.** A timeout ends the whole process tree (a Job Object on Windows), output is capped, and handles are not inherited.
- **Files are written atomically** (a temporary file, a sync, a rename) into a directory only the service account can write.
- **Never run an enforcing agent on a machine you are not prepared to rebuild.** On a developer's machine the agent runs without privilege with the simulated driver. Real backends run on CI runners and lab machines.

### Windows

- **The C runtime is linked statically,** so the agent needs no redistributable installed (R-2). `.cargo/config.toml` sets `+crt-static` for both Windows targets, for every build, and CI reads each agent executable's import table and fails on a runtime DLL (`scripts/pe-imports.sh --no-c-runtime`; `P1.5a`). An environment that sets `RUSTFLAGS` replaces those flags: never set it for a build that ships. `scripts/ci-agent-build.sh --dynamic-crt` does it once, on purpose, to build the executable the check must refuse. `P1.6` repeats the proof on lab machines.
- **Prefer the operating system's own interface to starting PowerShell.** Where Windows offers COM or WMI for a task, use it: it is typed, faster, and does not depend on the PowerShell version. Starting a PowerShell process for the agent's own work is the fallback, and the spec says why.
- **A script's parameters reach PowerShell and `cmd` through the environment, never the command line.** Windows hands a child one command-line string, and no quoting is safe for every interpreter (`docs/spec/protocol.md`, PR-135). The agent starts an interpreter from a fixed absolute path and never searches `PATH` for one (PR-138).
- **Anything the agent itself runs through PowerShell must work on Windows PowerShell 5.1,** which every supported Windows ships with. PowerShell 7 may be absent from an endpoint.
- **COM runs on its own thread** with an explicit apartment, timeouts and cancellation.
- **The service's files are a security boundary.** The program, its configuration and its key are writable only by `SYSTEM` and Administrators. The service path is quoted. Nothing is loaded from a directory a standard user can write.
- **Time is stored in UTC with the device's zone beside it.** Maintenance windows are computed in the device's local time by a pure function with the clock passed in.

### Database and tenancy

- **Every tenant-owned table carries `tenant_id` and references its parents through `(tenant_id, id)`.** A new table that skips this is a bug, whatever it stores.
- **A tenant-scoped query is written through a `TenantScope`,** setting tenant context with transaction-scoped `SET LOCAL` / `set_config(..., true)` inside an explicit transaction (never session-level `SET`, which leaks across pooled `sqlx` connections). Pre-tenant lookups (sign-in, enrollment, agent handshake) and cross-tenant paths (background workers, `super_admin` views) live in one clearly named module using the mechanism specified in `docs/spec/multi-tenancy.md`, keeping direct table access as the web role strictly tenant-locked.
- **Queries are literal SQL in `ownrmm-db`,** checked at compile time. Commit `.sqlx/` whenever a query or migration changes. A test's attempts at what the server must never do are unchecked SQL, and live in `ownrmm-db` too.
- **`ownrmm-db` is given its identifiers and its time.** No column generates an `id` and no function reads the clock: the caller passes both (a time as milliseconds, PR-15), so every test is deterministic. The sweeps alone read the database's clock (MT-93).
- **The pool is private, and reads and writes go through a `TenantTx`.** A new query is a method on `TenantTx` that names `tenant_id` in its `WHERE` clause; a lookup before the tenant is known is a function in `ownrmm_db::cross_tenant` over an `x_` function that the spec's section 7 lists first. The caller records an action with `TenantTx::audit`, and the entry is written by `commit`, last.
- **The platform's rows go through `ownrmm_db::platform`.** Operators, their credentials and their sessions belong to no tenant: a change is made in a `PlatformTx`, which appends to the platform's audit chain as it commits, and the caller records the action with `PlatformTx::audit`. A single-statement lookup that every request makes is a function there that takes the `Db`.
- **A row lock has a place, and the database layer keeps the order** (MT-95). A statement of `ownrmm-db` that can wait for a row (`FOR SHARE`, `FOR NO KEY UPDATE`, an `UPDATE` or a `DELETE` of a row that exists, an insert that may meet another's unique key) first notes its place in the transaction's `Held` (`authority.rs`), which refuses a lock above one that is held, a lock that would be strengthened and a guarded row without its guard (`ErrorKind::LockOrder`). A new kind of row gets a `Place` there and a line in MT-95's list in one commit. Exclusive is `FOR NO KEY UPDATE`; never `FOR UPDATE` on a row of `operators`, `sessions` or `tenants`, which foreign keys point at. A change to anyone's role holds the tenant's row exclusively.
- **An operator's row and a session's row have no sharer** (MT-95, Q-79). Whatever takes one takes it exclusively: `lock_actor`, `lock_operator`, `lock_session` and `lock_session_at_once` take no mode. One operator's changes, sign-ins and whatever changes that operator run one at a time, so a sign-out or a disabling waits for those that asked before it and not for those that ask after. A tenant's row is the one a caller still chooses a `Hold` for. A change that one operator makes to another takes both operators' rows before the session's row, with `PlatformTx::lock_actor_and`: a session's row comes after every operator's, so the second cannot be taken afterwards.
- **An operator's other rows are noted by their operator, and need that operator's row** (MT-95; `docs/schema.md`, "Ceremonies, setup tokens and passkeys"). A setup token, a passkey, the count of an operator's factors, and a ceremony of a session or of a setup token are refused unless the transaction already holds that operator's row exclusively. A `sign_in` ceremony is the one row taken before its operator, and before everything else. A change that will end its operator's other sessions after it has consumed a ceremony locks them first (`lock_other_sessions`): a session's row comes before a ceremony's.
- **A renewal asks for its session's row without waiting** (MT-95, Q-84): `lock_session_at_once`, which is `SKIP LOCKED`, and never `lock_session`. A renewal comes before its request's turn, so nothing bounds how many of them wait at a row that a change holds. `Renewable::NotNow` means the row is held or gone: write nothing and let the request go on. `Renewable::Revoked` is `401`.
- **A transaction's end can be awaited:** `PlatformTx::rollback` and `TenantTx::rollback` return a `RolledBack`, in one of three ways. Each is the end as far as a caller can know, also the statement's own error with no `ROLLBACK` sent yet. A transaction that is only dropped is rolled back later, by the pool, after the statement in flight has been answered, and nothing learns when.
- **A lookup that finds whose turn to take is a function that takes the `Db`,** never a method of a transaction (MT-95, OA-77): `session_by_token`, `operator_for_sign_in`, `setup_token_by_hash`, `passkey_of`. A request that began its transaction to look would wait for a turn while it holds a connection.
- **An operator is created after the actor's rows are locked,** when the transaction holds every other row it will take. `create_operator` can wait at the address for another transaction, and `Held` gives the address its turn after every row and before the heads; the new row has no turn, whichever identifier is the lower. After it a transaction takes only the rows it makes for the new operator and a head.
- **An operator's own row is changed by `change_operator`, last** (OA-22, MT-95; `docs/schema.md`, "Changing and listing operators"). The caller holds that operator's row, ends the sessions and the setup token first, and afterwards takes a head and nothing else: the address has its turn whether or not it changes. `OperatorChange::against` says, from the row read under the lock, what the change will alter. After `ErrorKind::Unique` or `ErrorKind::Check` the transaction has failed: drop it, since a commit of it keeps nothing.
- **A transaction that only reads begins with `begin_read`:** one snapshot, read only, no lock. One that changes anything locks what its authority rests on first (`lock_actor`, `lock_tenant`, `lock_role`).
- **A secret reaches the database layer already hashed or sealed.** `ownrmm_db::credentials` is the one module that hashes a password (`PasswordHash`), seals a value (`SealingKeys`, bound to its column and row) or computes a TOTP code, for the server and `ownrmm-cli` alike. It reads no clock and no random source: a salt, a nonce and a seed are passed in. No other crate calls Argon2, the cipher or HMAC-SHA-1.
- **A WebAuthn response is verified by `ownrmm_db::credentials::verify_assertion` and `verify_registration`, and by nothing else** (OA-8). Each takes what the caller holds as plain values (the ceremony as it was consumed, the setup token's judgement, the operator and the record it looked up, the counts) and the request's `credential`, compares what the caller passes with whatever there is to compare it with (the lookups with the response, the route's purpose and operator with what the ceremony was consumed as), and returns a result that only that module can make. The relying party is made from the operator origin alone (`RelyingParty::of_origin`), so the RP ID is never set apart from it. `p256` and `rsa` are called in that module alone, for the arithmetic of one signature: no other crate calls a signature library for a passkey. The DER of an ES256 signature is read by `ownrmm-proto`, and an RS256 signature's length and value are compared before the library sees it (OA-57, OA-86). `verify_assertion` computes exactly one verification whatever it returns, the decoy's when its checks end early (OA-42); a route that judges an attempt without calling it calls `Decoy::spend`. A disagreement with a case of `cases.json` is a fault in the code or in a rule: the case is never edited (OA-83).
- **A new table goes in four places in one commit:** MT-9 or MT-10 in the tenancy spec first, then its migration, `docs/schema.md`, and the list it belongs to in `crates/ownrmm-db/src/tests/mod.rs`, with a row for each fixture tenant in `seed_tenant` if a tenant owns it. Catalog tests check the schema against the fixture lists. Review both documents separately.
- **Rows are claimed in a materialized CTE, never in a subquery of `FROM`** (`WITH claimed AS MATERIALIZED (SELECT ... FOR UPDATE SKIP LOCKED) UPDATE ... FROM claimed`). A locking subquery in `FROM` can run again for each row, and its `LIMIT` then bounds nothing (MT-93).
- **An audit entry's `detail` is `json`, never `jsonb`,** so that its bytes come back as they went in (MT-92). Other documents are `jsonb`, cross to Rust as text, and are parsed by `ownrmm_proto::json`.
- **Expand and contract.** Never edit an applied migration. A change the running release cannot tolerate is split across two deploys.
- **`audit_events` only grows.** No migration, query or maintenance job updates or deletes a row in it.
- **Every list is paginated and every filter is indexed.** A query's plan is checked at realistic sizes (2,500 devices and the retention of Q-12) before it ships.
- **The host's role model:** tables in schema `app`, created through the owner role; the running server connects as the web role, which cannot run DDL. The host limits the web role to 12 connections and 30 seconds a statement (platform contract, section 7, read 2026-12-10), so keep the connection pool small ([section 10](#10-the-live-server)).

### Protocol and API

- **An old agent must keep working against a new server, for a long time.** Agents update on their own schedule, and a laptop can be off for months. The server speaks every protocol version still in the fleet. Dropping one is the owner's decision.
- **Change the Rust types, regenerate, land both sides together.** `web/src/lib/api/` is generated, and CI fails if it is stale.
- **Every frame is bounded** in size and rate, on both sides. An unknown well-formed type gets a typed error (PR-57). Keep the framing, sequence, rate and handshake closures of PR-55, PR-118 and PR-127.
- **One parser reads every message from a peer: `ownrmm_proto::json`.** It enforces the encoding rules of `docs/spec/protocol.md`, section 3 (size before parsing, no duplicate member, integers only, 16 levels), and typed values are built from the tree it produced. Never hand bytes from an agent, a server or a browser to `serde_json::from_slice` or `from_str`: a second parser is a second opinion about what a message says.
- **A decoder's error carries none of its input, and `Debug` never shows a value that may be secret.** A refused message can hold a token or a script parameter, and errors and `Debug` output end up in logs. A type that holds a key, a token, or a script's arguments, environment, input or output writes its own `Debug` that shows names and sizes only (PR-144).
- **Encoding checks what decoding checks.** A message is written through its type's `encode`, which refuses a value its own decoder would refuse, so nothing OwnRMM sends is rejected by a peer that follows the spec.
- **A signature is made and checked through `ownrmm_proto::sign`,** which puts the purpose in front of the payload, verifies strictly, and refuses a key of the wrong family (PR-20 to PR-26). No other crate calls an Ed25519 library directly.
- **A job's times and the answer to a start request are judged in `ownrmm_proto::job`, and nowhere a second time** (PR-146, PR-154). A time is compared with a job's expiry through `expired_at`: a job is expired at `expires_ms` itself. An offer's times are `FullOffer::check_times`, an answer's age is `start_answer_in_time`, and the order of a refusal's reasons is `judge_start`, which the server calls with what it read under the job's lock. A frame that belongs to a feature says so (`AgentFrame::feature`, `ServerFrame::feature`), and a feature's frames are added without changing a byte of a frame of version 1: a test holds those to the seeds an earlier build wrote.
- **A WebAuthn response is read by `ownrmm_proto::webauthn`, and by nothing else** (OA-8): the request's `credential`, client data, authenticator data, the attestation object, a COSE key and an ES256 signature's DER. Each reader gives a typed value or one reason of OA-44, and `docs/spec/operator-accounts.md`, "Read", says which reasons are a reader's to decide. A reader reads nothing the server holds but the RP ID. A new reader joins `fuzz::decode_everything` with a seed under `fuzz/seeds/`, and where what it accepts has one encoding, it writes that encoding back and the fuzz function compares.

### The server

`docs/security.md` states every rule and number below in full, with its test.

- **A route is a row in a table.** `agent_routes` and `operator_routes` in `crates/ownrmm-server/src/routes.rs` are the only places a route is added, each listener's router is built from its table alone, and the tests read the same tables. Agent paths are under `/v1/agent/`; operator paths are `/healthz` and `/api/`. No path is ever in both (D-16, TM-12).
- **Nothing answers without the proxy's mark, and no switch turns that off** (TM-48). A test, a developer and a deploy's smoke check all send the two headers the proxy would. The client address is believed only after the mark, and is used only as a salted hash.
- **The guard's order is fixed:** mark, client address, rate limit, `Origin`, declared size, then the router. A new check takes its place in `guard.rs` and in the table in `docs/security.md`, not in a handler.
- **A request to upgrade on the operator API is an unsafe request.** A WebSocket opens with a `GET`, so the guard asks it for the operator origin as it does a `POST` (TM-27).
- **A handler reads a body with `respond::read_json`,** which is `guard::read_body` and `ownrmm-proto`'s parser. axum is built without its JSON, form and query extractors so that nothing else can. A member that may be `null` and may not be left out is declared with `deserialize_with = "present"` in `api.rs`: serde reads a missing optional member as `null`.
- **A refusal is a `Refusal`,** which writes the body in the listener's own shape. A handler never builds an error body by hand.
- **A route says what it asks of its caller,** in its row: `Open`, `Session`, or an `Action`, which is one row of the permission table (`authz.rs`). The gate is part of the route (`access.rs`). A handler behind an `Action` takes `Extension<Granted>` and calls `granted.confirm(facts)` first: that is the only way it gets the operator and the tenant, and where the cells that depend on the request are settled. `Facts::none()` is the safe side: a conditional permission is refused and a conditional step-up demanded until the handler says otherwise.
- **A change takes its operator's turn before it takes a connection** (MT-95, Q-83; `turns.rs`; `docs/security.md`, section 14). One of an operator's changes is in its transaction and the rest wait in memory, in the order they asked, so one operator's queue holds one connection. The turn is taken where a change's transaction begins and nowhere else: by `access.rs`, and by the sign-in for the operator its lookup found. It is taken once, for the actor alone, immediately before `begin`, by a request that holds no connection, no row and no other turn: that is what keeps a wait for a turn off every cycle. A new route that takes an operator's row takes the turn through `access.rs` (`platform_transaction`), keyed by an identifier the server read from a row.
- **A transaction that holds a turn is never left to be dropped** (MT-95). It lives in a `turns::Kept` with its turn. Dropped open, because the client went away or the handler returned early, both go to a task that awaits the rollback and lets the turn go when that returns, however it returns. The commit runs in a task from its start (`Kept::commit` / `Kept::commit_then`, which `Change::commit` / `Change::commit_then` call): sqlx's `commit` takes the transaction, so one that ran in the request's own future could not be finished when the request is dropped; non-blocking post-commit effects that must fire whenever PostgreSQL commits (such as closing revoked or archived agent channels with `4403`) go in `commit_then` so an operator disconnect mid-commit cannot skip them. Never call `PlatformTx::commit` or `TenantTx::commit` on a transaction that holds a turn, and never take the transaction out of its `Kept`.
- **Nothing slow is done under an operator's turn or row, and nothing is asked of the pool there** (MT-95, OA-77). A handler reads its body and hashes a password before it asks `access.rs` for its transaction, which is where the turn is taken. While that transaction is open it uses that transaction's connection and no other: what it needs from the pool (`cross_tenant`, a `SuperAdminView`, `session_info`) it reads before it asks for the transaction or after `Change::commit`. Every other connection may be held by a change that waits for the same operator's row, so a second request to the pool waits for them while they wait for it, and only the pool's ten seconds end that.
- **A handler does not open a transaction itself** (MT-95; `docs/security.md`, section 14). It asks `access.rs`: `Cleared::platform_change`, `tenant_change` or `tenant_creation` for a change, `Signed::change` for a route behind `Session`, `Cleared::platform_read` or `tenant_read` for a read. Each judges the request again, under the locks its authority rests on or on the read's one snapshot, and a change is committed with `Change::commit`, which judges the limits of time once more after the last lock. The time of a change and of its audit entry is `change.now_ms`, read after the locks; `signed.now_ms` is the gate's and dates nothing that is stored. A code is judged, and a session or a proof dated, at the clock read after the TOTP row is locked.
- **A read is a `GET`, and a `GET` never renews a session** (Q-45). The gate renews for every other method, in a transaction of its own. A route the console polls is therefore a `GET`, and a `GET` that must write an audit entry is judged as a change.
- **The permission table is the document's.** A row changes in `docs/spec/multi-tenancy.md`, section 10, and in `authz.rs` in one commit; a test compares them cell for cell. A route acts in the tenant its path names (`{tenant_id}`) if and only if its action is a row of the tenant's part.
- **Another tenant is `404`.** No role there, no such tenant and an identifier that is not one are the same answer (MT-65). `403` is for a role that may not, and for a missing step-up.
- **A change writes one entry per required chain in its transaction** (MT-45 to MT-47, MT-72, MT-98). Tenant creation writes both. Refusals write no success entry. Keep mandatory failure audits. Use identifiers and fixed words, plus only the non-secret fields required by D-15 and PR-144.
- **Every sign-in failure is the same answer after the same work** (TM-25): one password hash is computed for each attempt the limits let through, against a decoy when the address names nobody. A new way to fail joins the one `401`.
- **A password is hashed through `password.rs`,** off the async runtime and behind its semaphore. Nothing else calls `PasswordHash::create` or `verify` in the server.
- **Every number is a field of `Bounds`** (`state.rs`) and a row in `docs/security.md`, added in the same commit. Nothing but a test changes a default.
- **A log value is never something a request sent.** It is a number, a flag, or text from a fixed set: a route's template, an error's kind, a salted hash. No path, header, body or address reaches a line, and a secret's `Debug` shows nothing.
- **The clock and the random source are in `entropy.rs`, and nowhere else.** Everything else is passed a time or bytes, so its tests are exact. A limit's window is measured on the monotonic clock. A time that is stored or compared (an expiry, a proof's age, a TOTP step, an audit entry) is read from the state's `Wall`, which a test moves forward and the running server never does.
- **The server starts whether or not the database is up,** and says which on `GET /healthz`. A setting that is missing or wrong stops it, naming the variable and never its value.
- **A client can hold a connection at three stages, and each has a deadline and a room.** Before a request's headers and in an upgrade that is not complete (`listener.rs`), and while a body arrives (`guard.rs`). A room (`room.rs`) holds a fixed number, and one more arrival makes the one that has been inside longest give way (TM-57). A new stage gets a deadline, a room, a `Bounds` field for each and a row in `docs/security.md`, and its bound joins the sum that a test in `state.rs` holds under the listener's connections.
- **A handler upgrades a connection with `listener::Connection::upgrade`, and with nothing else.** Never `hyper::upgrade::on` in a handler, and never a task spawned for the upgraded stream: the connection's own task runs it, so it keeps its place in the listener's bound and a shutdown ends it. The handler calls `Pending::established` when the peer has proved what the protocol asks, and watches `Pending::closing`.
- **A change one operator makes to another asks `Cleared::platform_change_to`** (MT-95, OA-23; `P1.2o`). The handler says, from the request's body alone, whether the change could leave no usable `super_admin` (`disabled: true`, `is_super_admin: false`, `recover: true`). The function then takes the platform's one row, both operators' rows and the actor's session's row, and judges the actor before it returns the other operator. A handler answers `404` and `409` only after it, counts `usable_super_admins_besides` only where it said yes, and ends sessions, then a setup token, then changes the operator's row, in that order.
- **A setup route asks `access::setup_lookup`, then `FoundSetup::change`, and commits with `Setup::commit`** (OA-27, OA-77). The token is judged on the pool before any turn, under its operator's row and its own, and after the last lock. Nothing is hashed, verified or begun for a token the first refuses, and every refused token is `Refusal::SetupRefused` with one `operator.setup_failed` entry. A request that must keep a ceremony consumed commits before it answers its refusal (OA-14). One that must ask the pool for more after giving its transaction up awaits `Kept::rolled_back` first.
- **A ceremony's cookie and its options are `ceremony.rs`'s** (OA-17, OA-60). No handler writes a cookie's attributes, an RP ID or a list of algorithms itself; the RP ID is `RelyingParty::rp_id`, and a route that takes a passkey answers `404` when `state.relying_party` is `None` (OA-3).
- **A secret that passes through an answer is in that one answer.** A setup token and a new TOTP seed are made, hashed or sealed, and returned in the response of the request that made them, and nothing can read either back. Their request and answer types show sizes alone in `Debug`, and an audit entry names a token by its identifier.
- **A permit for blocking work goes into the worker.** A request's future is dropped when its client hangs up, and the blocking worker runs on. A permit that the async caller holds is then free while the work it bounds is still running (`password::Turns::take`).

### Web

- **Strict Content-Security-Policy: no inline script or style.** The build fails on any (`web/scripts/check-csp.js`), and on a `style:` directive or an `{@html}` tag in a component. Dynamic sizes and colours are SVG attributes or generated classes, never `style="..."`. The headers themselves are listed once, in `web/scripts/lib/security-headers.js`; the server's and Caddy's must match it.
- **SvelteKit writes two things the policy refuses, and the build removes both:** its inline start-up script (moved to a file by `web/scripts/externalize-boot.js`, which needs `paths.relative: false`) and the `style` attribute on its route announcer (removed by `web/scripts/announcer-style.ts`, with the same rules in `web/src/app.css`). Each fails the build if a SvelteKit upgrade changes what it expects.
- **No request leaves the console's own origin.** No CDN, no third-party font, no analytics.
- **A colour is a token.** `web/src/lib/design/tokens.css` is the one place a colour is written, each token on one line as `light-dark(#light, #dark)`. Tailwind's own palette is switched off. A component uses a token, in a pairing that `contrast.ts` lists, and never a `dark:` variant ([docs/design.md](docs/design.md)). A new token goes into `tokens.css`, `contrast.ts`, `classes.ts`, `app.css` and both tables of `docs/design.md` in one commit; `pnpm test` fails until they agree. A new component goes into `kit.css`, `/style` and `docs/design.md` together.
- **The local origin is the reverse proxy's contract in small** (`docs/security.md`, section 9). `web/scripts/lib/forward.js` replaces the two proxy headers and rewrites nothing else: never `Set-Cookie`, never `Origin`. It forwards only to a loopback address, and exactly `/api/*` and `/healthz`. The session cookie is never weakened to make a browser accept it: the origin is served over TLS instead.
- **The public site ships no JavaScript** (D-8). `site/src/routes/+layout.ts` turns the client off, the build removes any script file and fails if one is left or a page refers to one, and the site's own policy (`site/scripts/lib/security-headers.js`) is `default-src 'none'` with only its own styles, images and fonts let back in. A page there never gets a `<script>`, a form, or anything that needs one: what it says is in the HTML. Its theme follows the reader's colour-scheme setting, because a switch would need a script.
- **`site/` pins exactly what `web/` pins:** the same `.node-version`, `packageManager`, `pnpm-workspace.yaml` and `devDependencies`, in files of its own. CI compares them. Change a version in both directories in one commit, and regenerate both lockfiles.
- **The site says only what is true today.** Its status paragraph is updated in the commit that changes what is built, as the README is.
- **SvelteKit 3 and Svelte 5 as the owner's other repositories use them:** SvelteKit's options live in `vite.config.ts`, components use runes only, and Tailwind CSS 4 is configured in CSS with theme tokens. Look the current API up before writing against it ([section 15](#15-context7-documentation-lookup)).
- **pnpm only, exact pins, and the host's baseline versions** for packages the baseline names ([section 14](#14-toolchain)). No `npm`, `npx`, `yarn` or `bun` anywhere.
- **Accessible by construction.** Every control is reachable and operable by keyboard, contrast is verified in tests in both themes, and motion respects `prefers-reduced-motion`. Counts, times and versions use tabular numerals so columns do not jitter.
- **Never edit generated files by hand.** Change the generator and commit both.

## 9. Testing pitfalls

Specific to an RMM:

- **CI's Windows runners are Windows Server, run as an administrator, and have Defender and Windows Update set up by the image.** A Defender or update test that passes there proves the code path, not the behaviour of a Windows 10 or 11 workstation. Lab machines prove that.
- **A test never changes the security posture of the machine it runs on** unless that machine is a lab machine and the test says so by an environment variable. A test that turns off real-time protection on a developer's laptop is a bug in the test.
- **Never use the real clock** in a test of backoff, token expiry, step-up age or a maintenance window. Pass the time in.
- **Daylight-saving changes and time zones break window arithmetic.** Test a window that spans the change in both directions.
- **Windows PowerShell 5.1 is not PowerShell 7.** A script the agent runs that has only been tried under `pwsh` has not been tested.
- **Line endings, path separators and command-line length differ on Windows.** Trim input with `trim()`, build paths with `Path::join`, and remember the 32,767-character command-line limit.

Carried over from the owner's other projects, where each cost a session to learn:

- **Test database isolation.** `OWNRMM_TEST_DATABASE_URL` must name a disposable database whose name contains `test`; the code refuses any other. Each test uses its own throwaway database beside it (`ownrmm_db::testing::TestDatabase`), not a schema: the schema's name and the roles' names are fixed by the spec. Database tests that skip when the variable is unset are a trap: always set it locally, and set `OWNRMM_TEST_DATABASE_REQUIRED=1` where a skip must be a failure.
- **sqlx accepts only literal SQL in its checked macros:** one string literal, or literals joined with `+`. It refuses `concat!` and `format!` (0.9.1: `expected string literal`). A `macro_rules!` that passes a literal through (`"SELECT ... " + $mode`) is how one statement gets two locking clauses (`authority.rs`).
- **Bound every wait by wall-clock time, not event-loop turns.**
- **Close sockets and streams in tests.** A WebSocket or event stream left open hangs Chromium and WebKit at teardown.
- **Assert on browser console errors.** A Content-Security-Policy refusal is only a console message: the page still looks right.
- **Playwright file arguments come before `--project`.**
- **Caddy and cached responses.** Security headers must be identical on `200` and `304` responses; check a hard reload and a cached reload.
- **A long or data-hungry test is opt-in by an environment variable and `#[ignore]`,** and says so in its ignore message, so `cargo test` stays fast and never passes by skipping silently.
- **`curl | grep -q` under `pipefail`** fails when `grep` exits early. Fetch the page in full, then match.
- **A port that is free on the Mac is not free on the server.** Check the host before choosing one.
- **Timing tests under load.** Record the load average on any timing failure, but look for a real race before calling it a flake.
- **Clippy's exemption for `expect` and `unwrap` in tests reaches only `#[test]` functions and `#[cfg(test)]` modules.** A helper function in a file under `tests/` is neither: give the file a crate-level `#![expect(clippy::expect_used, reason = "...")]`.
- **A test of a limit must be over the limit.** A frame that was meant to be "too large" and was not hid a real bug for one run (`P0.5`): assert the size of the fixture, or choose a limit far below it.
- **macOS `sed` is not GNU `sed`.** A script that runs on the Mac and on CI's Linux cannot use `0,/re/` addresses, `\n` in a replacement or a one-line `c\`. Use `awk`, or `perl -0pe` for an edit that spans lines.

- **A locking clause locks every row that reaches it, also the rows an `OFFSET` then passes over.** `LockRows` sits under `Limit` in the plan, so `ORDER BY ... OFFSET n FOR UPDATE SKIP LOCKED` locks the `n` rows it keeps as well as those it returns. To take all but the newest `n`, count first and take the oldest `count - n` (`LIMIT greatest((SELECT count(*) ...) - n, 0)`), as `begin_ceremony` does (`P1.2d`).
- **A row-level-security refusal and a missing privilege are the same SQLSTATE, `42501`.** A test that expects one must rule out the other: check the privilege from the catalog, or assert which tables lack it.
- **PostgreSQL checks a row against its policy before its constraints.** An `INSERT` or `UPDATE` that breaks both gets `42501`, not the constraint's error, so a constraint is tested as a role the policy does not bind.
- **`ownrmm-db` has no `serde_json`.** A test there that changes a request's `credential` holds it as `ownrmm_proto::json::Value` and makes the request's type with `json::from_value` (`P1.2x`).
- **Nothing signs a registration response that has no attestation.** A copy with one bit changed is refused only where the server compares something: the RP ID's hash, the type, the challenge, the origin. Elsewhere it is accepted, as another credential or unchanged, which is what OA-68's second gesture is for. A test of "no changed copy is accepted" is for assertions and self attestations (`P1.2x`).
- **A query that searches `pg_prepared_statements` or `pg_stat_activity` for a piece of text finds itself.** Compare the whole statement.
- **`pg_inherits` lists a partitioned table's indexes as well as its partitions.** Filter on `relkind = 'r'` to count partitions.
- **A statement cancelled from Rust is still running in PostgreSQL.** Dropping the future does not stop it, and its connection is not reusable until it ends. A test that cancels a query should cancel a short one.
- **A crate that becomes a real dependency breaks the stand-in the workspace test made for it.** `scripts/test-check-workspace.sh` uses the real crate when the workspace already pins one of that name.
- **A build of the whole workspace gives a shared crate the features every member asks of it.** After `P1.2n`, `cargo build --workspace` compiles `signature` and `crypto-common` with `rand_core`, and `digest`, `sha2`, `block-buffer` and `hybrid-array` with `zeroize`, because the server's crates ask for them, and links those copies into the agent too (`cargo tree --workspace -e no-dev,features`). `scripts/check-workspace.sh` reads each crate's own tree. Build an agent that is measured or shipped with `-p ownrmm-agent`, as CI's agent job does: that tree was the same line for line before and after the pin.

- **`DATABASE_URL` in your shell changes how the workspace compiles.** sqlx's macros read it and check every query against that database. The server's own variable is `OWNRMM_DATABASE_URL`; unset `DATABASE_URL` after `scripts/sqlx-prepare.sh --keep`.
- **Code that only a `#[cfg(unix)]` test uses is dead code on Windows,** and `-D warnings` fails CI's Windows job on it. Put the helpers and their imports in a `#[cfg(unix)]` module. Check before pushing: `rustup target add x86_64-pc-windows-msvc`, then `SQLX_OFFLINE=true cargo clippy -p <crate> --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings` type-checks on a Mac with no linker.
- **Stopping an accept loop does not stop the connections it spawned.** They are tasks of their own unless they sit in a `JoinSet` the loop owns. A test of the drain timeout found this (`P1.1`).
- **hyper-util's `GracefulShutdown` (0.1.22) cannot watch an HTTP/1 connection that allows upgrades,** which the agent channel needs. `listener.rs` does its own; do not swap it back.
- **hyper answers a request it cannot parse by itself,** with a bare `400` or `431`, before any middleware runs. A test of the server's own check must send a request hyper accepts: a `content-length` of `u64::MAX` is hyper's `431`, not the server's `413`.
- **A server that answers before it has read a whole body may reset the connection, and the client can lose the answer.** A test of "too large" declares the size without sending it, or sends only a little more than the limit.
- **A crate that the ledger lists under tests can start to ship.** Comparing a new tree with "what is already in `licenses/rust-crates.md`" hides it. Compare each binary's `cargo tree -e no-dev --target all` with the sections that say what ships (`P1.1` found thirteen such rows).

- **serde reads a missing `Option` member as `None`.** A request whose `null` means "remove" then removes when the member is merely left out. A test of the role route found it (`P1.2a`); the fix is `deserialize_with`, which makes the member required.
- **A test that signs in many times meets the sign-in limits,** which count on the monotonic clock that a test's `Wall` does not move. Use `roomy_bounds()`; only the test of the limits keeps them small.
- **Only an unsafe request keeps a test's session alive.** A `GET` does not renew (Q-45): a test that moves the clock by more than an hour in steps sends `POST /api/v1/session/activity` between them.
- **A TOTP code is accepted once.** A test that signs in or steps up twice as one operator moves the wall clock one step first (`World::next_code`), as a person would wait for the next code.
- **A test database's web role has the host's limits:** 30 seconds a statement and 30 seconds idle in a transaction (`provision/database.sql`). A transaction a test holds open for longer is ended (`25P03`), and a wait for its lock ends with `57014`. To lower one, set it as the host does: `ALTER ROLE <db>_web IN DATABASE <db> SET ...`. A setting on the role alone loses to the one in the database.
- **PostgreSQL lets a new `FOR SHARE` pass an exclusive lock that is already waiting for the row** (measured on 18.7, `P1.2s`). A test must not assert that a later sharer waits behind a waiting withdrawal. Only a tenant's row is shared now, and MT-95 says what that means for an archive and a change of role.
- **A row's queue is kept only among requests that are already waiting** (measured on 18.7, `P1.2w`). Requests that wait for one row get it in the order they began to wait; one that arrives in the instant the row passes from one holder to the next takes it first. A test establishes the order of asking by seeing each request wait before it sends the next (`until_waiting`), and asserts an order only for those. It asserts none for a request that arrives while the row changes hands, and none among requests that waited behind a transaction that changed the row, as a disabling does: those are let go onto the new version of the row one by one, which is seen to keep the order and is not promised to.
- **A request that waits for a row holds a connection, and a test database's web role has twelve.** One operator's requests no longer wait at a row for each other: they wait for the operator's turn, in memory, and hold one connection between them (`P1.2q`), so a test parks as many of one operator's changes as it likes behind a held one on the default pool. What still waits at a row is a request of another operator, and a transaction of the test's own. A test that parks `n` of those needs a server pool of `n + 2` (`World::start_with_pool`): one for the gate's lookup of the next to arrive, and one to spare. The server's pool, the world's own two connections and the pool a test holds its locks with must together stay within the role's limit of twelve (`provision/cluster.sql`, the host's number). One more, and sqlx asks again until its ten seconds are up and reports `no connection`, which reads like a lock that was never taken.
- **A request that should be waiting is seen waiting.** `ownrmm_db::testing::waiting_for_a_lock` counts the web role's connections that wait for a lock, and `in_a_transaction` those that are inside a transaction; a held body is counted by its room (`Stage::Body`); a sign-in that waits to hash by `password::Turns::waiting`; a request that waits for its operator's turn by `turns::Turns::waiting_for` (`until_queued` in the tests); an abandoned transaction that is being rolled back by `Turns::ending`; and a commit and the request that waits for it by `Turns::committing`. Never sleep and assume. To meet a limit to the millisecond on real sockets, stop the wall clock first (`Wall::stop`).
- **A client that goes away is a spawned request whose task is aborted.** `JoinHandle::abort` drops the test client's connection with its request unanswered, and hyper then drops the request. The test must see that the server noticed before it goes on (`Turns::ending`, a count that falls): until then the request is simply still there, and whatever is asserted holds for the wrong reason.
- **Tasks that are spawned in an order do not ask in that order.** A test spawned forty requests for one turn, one after another, and then awaited them in the order it had spawned them; on CI's Linux runner one of them had asked ahead of an earlier one, was given the turn, and the earlier one waited out its 20 seconds (`P1.2q`, run `49168076144`). Where the order matters, see each request counted as waiting before the next is sent. Where it does not, take whichever has finished.
- **A time read after two awaits is the later one's.** `landed(a).await` and then `landed(b).await` followed by `asked.elapsed()` measured nothing about `a` (`P1.2q`, the first run of its measurement). Time each answer in a task of its own (`timed` in `tests/turns.rs`).
- **PostgreSQL ended a statement at its limit about 0.15 seconds late,** in every run (18.7, a limit of 3 seconds, load 4). A wait that is set equal to the statement limit therefore runs out first: a request that waited for a turn for exactly the limit was answered `503` 0.14 seconds before the change it waited for was ended.
- **`ownrmm-db` has tokio without its macros.** There is no `select!` in its tests: race two futures with `std::future::poll_fn` (`abandoned_at` in `tests/authority.rs`).
- **A test's wall clock runs.** `Wall` moves with real time unless it is stopped, so a time the server stored a moment ago is not `world.now_ms()`: compare with `>=`, or stop the clock.
- **A pool of one connection and an open transaction is a ten-second wait** for the next statement on the pool, then `Unavailable`. A test that holds a `PlatformTx` or a `TenantTx` and also calls a pool lookup needs a pool of two.
- **`Db::close` waits for every connection to come back.** A test that still holds a `PlatformTx` or a `TenantTx` when it calls `db.close().await` waits for ever, with no statement running and nothing waiting in `pg_stat_activity` (`P1.2e`). Drop every transaction first. And do not pipe a test run through `tail`: a run that hangs then prints nothing at all. Write it to a file.
- **A changed query does not compile offline.** `SQLX_OFFLINE=true`, or no `DATABASE_URL`, compiles only the queries in `.sqlx/`. After editing SQL, run `./scripts/sqlx-prepare.sh`, or compile against `--keep`'s database.
- **Unoptimised Argon2 takes seconds for one hash.** The root `Cargo.toml` optimises `argon2` and `blake2` in every profile, and the server's tests use small parameters through `Bounds`; `ownrmm-db` tests the real ones.
- **A layer on one route runs after the router has matched it,** so it can read the path's parameters (`RawPathParams`) but is given no state: the request guard puts the `AppState` in the request's extensions for it.
- **Two answers written in different seconds are not the same bytes.** hyper adds `Date` from the system clock, and no code of the server sets it. Compare answers with `client::same_answer`, which checks each `Date` and then sets it; never compare `reply.headers` as sent. To prove a comparison holds across a second, wait with `client::second_after`; do not rerun until it passes (`P1.2t`).
- **A long specification page is cut off when it is fetched as a page.** WebAuthn came back cut at section 7.2, step 7, at every offset (`P1.2c`). Before citing a step number, read the whole page: `curl` its dated URL and strip the tags.
- **A process substitution hides its command's failure.** `done < <(git diff ...)` reads a failed diff as an empty list, and CI's filter then started no job (`P1.2f`). Write the output to a file and test the command's exit status.
- **`IFS=$'\t' read` joins two tabs into one separator,** because a tab is whitespace to bash. A line with an empty field in the middle shifts every later field left. Print a placeholder (`-`) for an empty field (`P1.2p`).

- **Every new connection takes a place among those waiting for headers, and every request with a body takes one among the arriving bodies.** A test that holds a stage at its bound sets its holders up after everything else it sends, or its own next request displaces one. Where the order matters, wait on `room.occupied()` between arrivals.
- **hyper drops a request when its client closes the connection** (`half_close` is off). The handler's future is cancelled at its next await and writes nothing more, its audit entry included.
- **hyper's connection future keeps what it held after it resolves,** until it is dropped: a request cut short, a response not written. Scope it, as `listener::connection` does.
- **A test of a body that keeps arriving must stop sending before the deadline.** A client that writes after the server has answered and closed gets a reset, and can lose the answer. Compare the answer's time with the last piece's.
- **Two requests sent together need not be handled together.** On a busy machine one password hash ends before the other request has been read, and a test that waits for "two workers hashing" then waits for ever. Send pairs until two overlap (`two_hashing` in `tests/lifetime.rs`). Running three copies of the test binary at once found it (`P1.2g`).
- **`quick_bounds()` gives the database 300 ms to answer `GET /healthz`.** A test that is not about that timeout and needs a `200` sets `health_timeout` itself: under load a test database takes longer.

- **WebKit does not keep a `Secure` cookie from `http://127.0.0.1` or `http://localhost`;** Chromium and Firefox do (measured 2026-12-13, Playwright 1.65.1). A browser test that needs the session cookie runs over TLS.
- **WebKit's Tab key stops only at text fields,** as Safari's does. A test reaches a link, a button or a radio button with `Alt+Tab` there. And WebKit does not call a radio button `:focus-visible` when an arrow key moved the focus to it: draw that ring with `:focus-within`.
- **A `401` or a `502` answered to a page's own `fetch` is a console error in the browser.** A test that asserts no console error asks for an expected refusal with Playwright's `request`, outside the page.
- **Every browser project signs in as the one operator bootstrap made,** a TOTP code is accepted once, and sign-in is limited to 10 attempts in 5 minutes for an address. `withFreshCode` in `web/e2e/lib/stack.ts` makes the sign-ins of a run take turns for a code; keep a run to one sign-in for each project until `P1.2b` can create more operators.
- **A client that closes its side after writing a request gets no answer to a forwarded one.** The local origin, like hyper, drops a request whose client went away. A hand-written test client writes and waits for the answer to close the connection.
- **`web/`'s Prettier pads Markdown tables.** Do not run it over `docs/`: `tokens.spec.ts` reads `docs/design.md`'s rows as the rest of the repository writes them, with one space each side of a cell.
- **A server started with `&` inside one command outlives it,** and the next run finds its port taken. Check `lsof -nP -iTCP:4197 -sTCP:LISTEN` before a run. `serve-stack.js` refuses a taken port before it makes a database.
- **`pgrep -fl 'cargo'` also matches every process started with `~/.cargo/bin` in its arguments or environment.** To see a build that is really running, use `ps -axo pid,comm | grep -E '/(cargo|rustc)$'`.
- **Every sign-in in a server test moves the wall clock thirty seconds** (`World::next_code`). After ten of them a proof made by the first is five minutes old: take a new session before a route that asks for step-up, or the answer is `403 step_up_required` and reads like a broken route (`P1.2o`).
- **A second request by an operator whose change is held waits for that operator's turn.** A test that holds one change of an actor and sends another as the same actor waits out its patience. Use another actor.
- **With the platform's head held by the test, no change of anyone's is answered:** every commit asks for it. Show that something does not wait with a read.
- **A dead setup token with two faults gets the first word of OA-27's order.** Moving the clock to make one token expire expires every token issued before it, and `expired` comes before `disabled`: give the others a longer life.
- **A software authenticator signs for the server's own challenge** (`tests/authenticator.rs`, with `ownrmm_db::credentials::SoftwareKey`, which exists only with `test-support`). A socket test of a route that takes a WebAuthn response uses it; the fixtures of `cases.json` have fixed challenges and are the verifier's, not a route's.
- **A Playwright reporter changes the run's result only from a promise.** `onEnd` must be `async` to return `{ status: 'failed' }`: the type refuses a plain return (`P1.8e`).
- **`config.projects` in a reporter lists every project of the configuration, also under `--project`.** The tests of a project that was filtered out are simply absent from the suite, which is how `web/e2e/lib/server-reporter.ts` sees that a project did not run.

- **`scripts/test-check-workspace.sh` copies `crates/` whole,** the fuzz harness's build output included. While another session runs the fuzz target, the copy fails on a file that has just gone (`cp: ... No such file or directory`) and the test reports a failure that is not one (`P1.5a`). Run it when no fuzz run is active.
- **`cargo metadata` without `--all-features` leaves out every package that only an optional dependency or a feature that is off reaches.** Read a license with `cargo metadata --locked --all-features`. And a crate that no build compiles can stay in `Cargo.lock`: after `P1.5a` it still names `ring`, through an optional dependency of `rustls-webpki`. `cargo tree` says what is built.
- **A dependency that deprecates what you call fails `-D warnings`.** Where the call sits behind a feature, write `#[cfg_attr(feature = "...", expect(deprecated, reason = "..."))]`: a plain `#[expect]` is itself a warning in every build where the call is compiled out.
- **A Windows program built against the C runtime's DLLs imports the Universal CRT as `api-ms-win-crt-*.dll`, and never names `ucrtbase.dll`.** `api-ms-win-core-*.dll` is Windows itself. A check for runtime imports that looks for `ucrtbase.dll` and `vcruntime*.dll` alone misses most of them (`P1.5a`).
- **A build time taken on the owner's Mac is not a measurement:** `sccache` is the compiler wrapper there, and a "cold" build of the agent took 10 seconds. CI's runners have none.
- **A changed manifest can need a changed lockfile even when it only removes something.** Dropping the `ring` feature took one line out of `Cargo.lock`, and until it was regenerated every `--locked` build in the checkout would have failed (`P1.5a`). Change the two together, and check with `cargo metadata --locked` at once.
- **On macOS/BSD, a `TcpStream` accepted from a nonblocking `TcpListener` inherits `O_NONBLOCK`.** Explicitly call `set_nonblocking(false)` before running a synchronous TLS handshake on an accepted socket (`P1.5`).
- **`psql -c` with multiple statements runs inside an implicit transaction block,** which refuses `DROP DATABASE`. Pass each `DROP DATABASE` / `DROP ROLE` statement in its own `-c` flag (or on stdin) so cleanup runs outside a transaction (`P1.5`).

Add a pitfall here when one costs you time; put a temporary workaround in `BUILD.md` instead.

## 10. The live server

**The public site is live; the server is not deployed.** https://ownrmm.com has been served since 2026-12-11 (`P0.7`): static files that Caddy reads from `/srv/www/ownrmm.com/current/build`, with no unit, port or database, deployed by `deploy/site/` and listed in the host's backup inventory. Deploys and changes to OwnRMM's own resources on `ubuntu-vm` have standing approval; DNS, shared services, other sites and other hosts are owner gates (Q-7).

The owner's instance will run on `ubuntu-vm` under that host's web platform contract, `docs/web-platform.md` in the owner's `ubuntu-vm-backup` repository on the host, **which wins over this file where they differ**. Read it before any host work. **`P1.9a` read the host on 2026-12-13 without changing it, and [deploy/README.md](deploy/README.md) records what it found:** start any host work for the server there. Nothing of the server's is on the host yet. What the site's deploy proved (the deploy lock, `caddy-apply`, the release layout, the backup inventory) and what that reading found are verified; everything a deploy would do is not, and `P1.9b` to `P1.9e` prove it and correct this section.

- **The host is shared.** It serves a dozen public sites. Touch only OwnRMM's own release tree, unit, Caddy fragment, database and configuration directory. Never restart Caddy, PostgreSQL or another site's unit. Take the host's deploy lock around the whole of any operation that changes shared state.
- **Services.** `ownrmm-server` is one Rust binary under its own sandboxed systemd unit with hard memory and CPU limits (Q-15), listening on loopback only, on two ports: one for the agent API and one for the operator API. The console's static files are served directly by Caddy. Its release tree is `/srv/www/ownrmm-server`, its unit `ownrmm-server.service` and its account `ownrmm-web`, with `ownrmm` as the name of its database and of its configuration directory, `/etc/web-apps/ownrmm/` (Q-73, decided 2026-12-13). The host's contract is written for Node sites: `deploy/README.md` lists the six rules a Rust binary cannot follow to the letter and what the server does in their place (Q-76).
- **What the server asks of the host** (built and tested, `P1.1`; `docs/security.md`, section 9). The two listen addresses are in the unit's `Environment=` line, where the contract's candidate step rewrites them. Root-only files under `/etc/web-apps/ownrmm/` supply the database URL, the operator origin, the agent origin and the two proxy secrets. The host's tool writes `DATABASE_URL`, not `OWNRMM_DATABASE_URL`: `P1.9d` closes that. The server also needs `OWNRMM_SEALING_KEYS` (`P1.2a`). Generate sealing keys once on the host. Keep them and their recovery copy apart from database backups. **They cannot live in `/etc/web-apps/ownrmm/`:** the host's backup holds that directory beside every database's dump (read 2026-12-13), so they live in `/var/lib/ownrmm-keys/sealing.env` (`0700`/`0600 root:root`), outside `/etc`, loaded by the unit via `EnvironmentFile=`, with the owner's recovery copy kept off the host (Q-48, decided 2026-12-13; separation proved on `ubuntu-vm` 2026-12-15 in `P1.9b`). The first operator is created on the host by `ownrmm-cli bootstrap`, run with the server's own settings. Caddy must add `x-ownrmm-proxy` (that listener's secret) and `x-ownrmm-client-address` (the peer's address) to every request it forwards, replacing anything a client sent. A fragment is readable by every account on the host and Caddy loads no environment file, so it reads each secret from a file that root and its own account alone can read (Q-74). It must keep its idle connections to the server under 60 seconds, and fewer of them to each listener than it lets wait for headers (128 for operators, 1,024 for agents). Caddy's defaults are 2 minutes and 32, so the server's fragment sets its own transport. The server refuses a request without the mark, so a smoke check that goes around Caddy sends the headers itself. Migrations run with `ownrmm-server migrate` and `OWNRMM_MIGRATION_DATABASE_URL`. The build is given the commit in `OWNRMM_REVISION`, which `/healthz` reports.
- **The ports are `4341` for the agent API and `4342` for the operator API,** chosen on 2026-12-13 as the next free pair: nothing listened on either, and no fragment or unit named either. The contract's port table was two ports behind the host that day, so `ss -ltn`, `/etc/caddy/sites` and the units are the authority, not the table. Nothing reserves a port before a unit holds it: run the three checks again before installing. A candidate takes two ports from `4400` to `4499`.
- **A Caddy snippet's name is shared by every fragment on the host,** because they are all imported into one Caddyfile. The site's fragment defines `ownrmm-site-headers`; the server's (`P1.9`) chooses another name, and `caddy-apply --check` refuses a clash.
- **The host's backup fails on anything live it does not cover.** A new directory under `/srv`, unit or site needs its row in `ubuntu-vm-backup`'s `config/applications.json` or `config/paths.txt` before the next 07:30 UTC run (`sudo bin/coverage` shows the gaps). The site's row is kind `site` with no entry point, so the restore drill checks its files and starts nothing. The server's row is the same kind, because the drill starts an entry point with Node and nothing else; its unit goes in `config/paths.txt`, and its database needs no entry.
- **The hostnames are `rmm-agent.<business domain>` for agents and `rmm.<business domain>` for operators** (Q-2, Q-19, Q-34). The business domain itself is not named yet and is never written in this repository; its DNS is on Cloudflare, and the operator hostname gets its certificate by ACME DNS-01. **The host's Caddy has no Cloudflare DNS module (read 2026-12-13). The owner decided to add it with the host's own `caddy-build` and approved that one rebuild (Q-35): `P1.9d` shows the owner the exact command and the tool's check of every site's configuration before it runs it.** The agent hostname is public and forwards `/v1/agent/*` and nothing else. The operator hostname answers only on the tailnet (`100.64.0.0/10` and the tailnet's IPv6 range). The agent hostname is written into every installed agent and passkeys are bound to the operator hostname, so each is chosen once.
- **Releases are immutable and fix-forward; there is no rollback.** A release is built from `git archive` of `origin/main` outside the deploy lock, staged in its own directory named for the commit, run as a candidate, and switched in by a `current` symlink. A release that misbehaves is fixed in a new commit. Migrations are additive so the release still serving keeps working.
- **A restart is normal for agents.** They reconnect by themselves with jittered backoff, and a deploy must not need anything else of them. A change to any site's fragment is one too: `caddy-apply` reloads Caddy, and a reload closes every upgraded connection.
- **No agent of this instance is given a pin.** The host's Caddy makes a new key for every certificate, cannot make the next key ahead of time, and its keys are left out of the host's backup, so old and new pins cannot overlap across a renewal (Q-75; `deploy/README.md`, Certificates and pins).
- **An agent runs a root step itself, over `ssh root@ubuntu-vm`** (the owner, 2026-12-13); `sudo` in the building account asks for a password. This changes who types a command, not what needs approval. Every owner gate of [section 3](#3-autonomy-and-owner-gates) stands: DNS, a shared service, another site, another host. Reading the host and changing OwnRMM's own resources keep their standing approval (Q-7). A change still goes through the deploy lock and the host's own tools (`caddy-apply`, `bin/provision-app-database`), as one command, and as root an agent still reads no env file and prints no secret.
- **Caddy changes go through the host's own tool,** never by copying a fragment into place or reloading Caddy directly.
- **Secrets live in root-only files on the host.** Never print an env file or a database URL, pass a secret on a command line, or copy one anywhere; refer to keys by name.
- **Backups.** The host's daily backup dumps every database, and a new site must be entered in the backup's configuration, with its restore check passing, before the next run.
- **Only lab machines enroll** against this instance until the owner approves the shadow run (`P6.4`). The instance stays on `ubuntu-vm` through 1.0 (Q-4), and the threat model states what sharing the host with public sites risks.

## 11. Security baseline

- **Everything from the network is untrusted,** from an agent as much as from a browser. The server validates type, size, rate and authority for every request and frame, and an enrolled device is trusted only to speak for itself.
- **An operator sees only their tenants,** and the answer for another tenant's resource is `404`, not `403`.
- **Device keys** are generated on the device and never leave it. **Enrollment tokens** are random, short-lived, bound to one tenant and site, limited in uses, stored only as hashes and shown once. **Revocation** takes effect at once.
- **Passwords** are hashed with Argon2id at recorded parameters (`docs/security.md`, section 15), and a password alone never signs anyone in. **Session tokens** are random, expiring and stored only as SHA-256 hashes. The session cookie is `HttpOnly`, `SameSite=Lax` and `Secure`.
- **Step-up** is required on the server for every high-risk action (D-14), from a proof no older than five minutes and bound to the session.
- **No default credential and no open sign-up,** in any build or kit. The first administrator is created on the server by `ownrmm-cli`.
- **The agent's update path accepts only the release key** (D-12), and refuses a downgrade.
- **Rate limits exist in the server and in Caddy; keep both.** They are keyed by a salted hash of the client address (IPv6 by `/64`). Enrollment and sign-in have their own, tighter limits.
- **Never log** a token, a key, a password, a TOTP code, a raw client address, or script output.
- **Every resource is capped:** request bodies, frame size and rate, connections per device, script output, upload size, jobs per device, terminal session length, and the server's memory.
- **Outbound requests the server makes for an operator** (webhooks, storage checks) cannot reach the server's own network, and their destinations are validated after DNS resolution.
- **Headers:** a strict Content-Security-Policy (`default-src 'self'`, `script-src 'self'`, `style-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, a restrictive `Permissions-Policy`, and `Strict-Transport-Security`.
- **Every operator action that changes anything is written to the audit log,** and the log cannot be edited through the server.
- **Secrets never enter Git.** Database credentials, the session secret, SMTP and webhook secrets and signing credentials live in root-only files on the host, CI's secret store, or an untracked local `.env`.
- **CI is part of the attack surface.** Third-party actions are pinned to a commit and container images to a digest, the workflow's token is read-only by default, and only a job that signs can reach signing credentials, and only from `main`. `scripts/check-workflows.sh` holds the first three in CI, and refuses any secret until the signing job exists.
- **OwnRMM sends nothing to this project or to anyone else.** No telemetry, no update check against a third party, no analytics.

## 12. Repository boundaries

- **OwnRMM is MIT licensed and clean-room** (D-1). Keep `LICENSE` intact once it exists. No file is copied or adapted from another RMM or remote-support product ([section 8](#8-conventions-and-invariants)).
- **RustDesk is a separate program under the AGPL.** OwnRMM starts it through `rustdesk://`, reads its local status and configuration, and can run its official installer after verifying it. OwnRMM contains none of its code and does not redistribute its binaries from this repository.
- **Never add a crate, npm package, font, icon set, image or dataset** without recording its exact version and license in `licenses/` and confirming the license is compatible with MIT. Nothing under a copyleft license is linked into the server, the agent or the console.
- **The `ubuntu-vm-backup` repository is the owner's, not OwnRMM's.** With the owner's approval, agents change only OwnRMM's own rows in it. Its other contents, and every other site on the host, are out of bounds.
- **The owner's fleet is not in this repository.** No real hostname, tenant name, machine name, address, inventory or screenshot of a production console is committed, in a fixture, a test, a doc or an issue. Fixtures are synthetic.
- **Keep scratch output under `artifacts/`** (lab builds, captures, measurements) and build output under `target/`, `web/build/` and `site/build/`, out of Git.

## 13. Documentation

This file, [BUILD.md](BUILD.md), [README.md](README.md), [CONTRIBUTING.md](CONTRIBUTING.md), `docs/build-history.md`, [licenses/](licenses/), [docs/community-priorities.md](docs/community-priorities.md), [docs/schema.md](docs/schema.md), [docs/security.md](docs/security.md), [docs/design.md](docs/design.md), [docs/brand/](docs/brand/README.md), [deploy/site/README.md](deploy/site/README.md), [deploy/README.md](deploy/README.md) and the five specs under [docs/spec/](docs/spec/) exist today. Each other row names the step that creates the file.

| File | What belongs there |
| --- | --- |
| [BUILD.md](BUILD.md) | Phases, steps, acceptance criteria, evidence, settled decisions (`D-n`), risks (`R-n`), open questions (`Q-n`), parallel tracks, handoff log |
| `docs/build-history.md` | Finished steps, closed phases and older handoffs moved verbatim from `BUILD.md`. **Do not read** during normal work; paste newest first at its marker line |
| [README.md](README.md) | What OwnRMM is, for someone deciding whether to use it. Kept true to what is built: update it when a phase lands |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Setting up a development machine and running and testing each part; deploying is added at `P1.9` |
| [licenses/](licenses/) | `rust-crates.md` and `web-packages.md`: every third-party crate and package with its exact version and license. `agent-dependencies.md`: why the agent needs each of its direct dependencies, and how its TLS crypto provider was chosen, with what CI measured for both candidates. `brand.md`: what the artwork is made of |
| [docs/spec/threat-model.md](docs/spec/threat-model.md) | Assets, attackers, trust boundaries, and what each compromise is worth. Every control (`TM-n`) names the step that builds it and the test that proves it |
| [docs/spec/protocol.md](docs/spec/protocol.md) | Agent protocol v1 and the release manifest (`PR-n`). Rules added after its second pass are listed in its last sections. The job contract (the start grant, the server's states of a job, cancellation, deadlines, the key of a run request) is PR-153 to PR-158, in section 10, with its reading at the end |
| [docs/spec/multi-tenancy.md](docs/spec/multi-tenancy.md) | The tenant model, the database's roles and row-level security, the cross-tenant functions, the policy cascade and the permission table (`MT-n`). What building it settled is in **Built**. MT-95 holds the order of every row lock and when authority is judged; what `P1.2s` wrote there, and the reading of it, are in its last section |
| [docs/spec/defender-baseline.md](docs/spec/defender-baseline.md) | Every managed Defender setting, its values and built-in default, and what the agent does when something else owns it (`DF-n`) |
| [docs/spec/operator-accounts.md](docs/spec/operator-accounts.md) | Creating, changing and recovering operators, setup tokens, an operator's own factors, passkeys, and exactly what the server checks in a WebAuthn response (`OA-n`). Its fixtures, the script that writes them and the script that checks them are in `crates/ownrmm-proto/fixtures/webauthn/` |
| [docs/spec/defender-baseline-sources.md](docs/spec/defender-baseline-sources.md) | What each page of Microsoft's documentation said on the day the baseline was written. Replaced as a whole, with its date, when the baseline is revised |
| `docs/spec/patching.md` | WUA, rings, windows and reboots (write at `P3.1a` before the driver) |
| `docs/spec/software.md` | Packages, third-party patching and vulnerabilities (`P7.1`, road to 2.0) |
| `docs/spec/baselines.md` | BitLocker, local administrator passwords and the hardening families beyond Defender (Phase 9, road to 2.0) |
| [docs/brand/](docs/brand/README.md) | The mark, wordmark, icons and artwork, the script that draws them (`node docs/brand/draw.mjs`), the palette, and where each file is used. Change the script, never a file it writes |
| [docs/community-priorities.md](docs/community-priorities.md) | Verified operator research, self-hosted RMM adoption gaps, ranked roadmap decisions, and criteria that would change the ranking |
| [docs/schema.md](docs/schema.md) | Every table, index and function, the roles and what each may do, the row locks and their order, the audit chains, the job queue, measured sizes for metrics and measured query plans. A step that adds a table or a function adds it here |
| [docs/design.md](docs/design.md) | The console's colour tokens and both themes, the contrast of every pairing a component may make, type, components, rules, and what checks each (`P1.8a`). A step that adds a token or a component adds it here, and `web/src/lib/design/tokens.spec.ts` holds its two tables to the stylesheet |
| [docs/security.md](docs/security.md) | Every rule and number the server enforces, with the place that enforces it and the test that proves it: the two listeners, the proxy's mark, `Origin`, rate limits, bounds, response headers, logs, and what the reverse proxy must do. Sections 11 to 16: sign-in, sessions, step-up, the routes and the row of the permission table each asks for, how a password is hashed and a value sealed, and how to report a vulnerability (`P1.2a`); and, in section 14, how a request is judged again where it commits (`P1.2s`). A step that adds a security parameter or a route adds it here |
| `docs/security-review.md` | The audit (`P6.2`) |
| `docs/release-signing.md` | How the owner creates, keeps and uses the release key (`P4.5`) |
| [deploy/site/README.md](deploy/site/README.md) | How ownrmm.com is deployed on the host, what each step checks, and what to do when one fails (`P0.7`) |
| [deploy/README.md](deploy/README.md) | The server's runbook, begun: what the host gives it (the contract's paths, the ports, Caddy's build and defaults, certificates and pins, the database tool's limits, what the backup takes) and the open points (`P1.9a`). `P1.9b` to `P1.9e` add the deploy itself |
| `docs/self-hosting.md` | Docker and bare-metal installation, upgrades, backups and restores (`P5.3`) |
| `docs/load-test.md`, `docs/shadow-run.md` | Load-test commands, conditions and results; the weekly comparison with the old tools (`P6.1`, `P6.4`) |
| This file (`AGENTS.md`) | Durable conventions, verified commands, invariants and recurring pitfalls |

Write plainly, in short sentences, for a reader who has not seen the conversation that produced the document. State facts with their source and mark anything unverified as unverified. Update this file when you establish a durable convention, a verified command or a recurring pitfall; put session status and temporary workarounds in `BUILD.md`. When an area's rules grow long, split them into a scoped manual (`crates/ownrmm-agent/AGENTS.md`, `web/AGENTS.md`) and link it from [section 8](#8-conventions-and-invariants).

## 14. Toolchain

Pin every version exact (`rust-toolchain.toml`, `Cargo.lock` with `--locked`, `.node-version`, `packageManager`, `pnpm-lock.yaml` with `--frozen-lockfile`). **A web package in the host's baseline uses the baseline version**, whatever the registry offers: the authoritative list is `config/web-platform.json` in the owner's `ubuntu-vm-backup` repository (read it on the host over SSH, Q-7), and a shared package is bumped for every site together, never for OwnRMM alone.

**Pinned by `P0.1` on 2026-12-10.** The web versions are the host baseline as read that day (`ubuntu-vm-backup` commit `926d79b`); [licenses/web-packages.md](licenses/web-packages.md) lists every package.

| Tool | Version | Where pinned |
| --- | --- | --- |
| Rust (`rustc`, `cargo`, `clippy`, `rustfmt`) | `1.99.1` (the house pin), edition 2024, resolver 3 | `rust-toolchain.toml`; `rust-version` in the root `Cargo.toml` |
| Third-party Rust crates | Each is chosen at first use and pinned exactly (`"=1.2.3"`). From `P0.5`: `ed25519-dalek` `3.0.0`, `serde` `1.0.230`, `serde_json` `1.0.157`, `sha2` `0.11.3`; for tests and code generation only, `proptest` `1.12.0` and `ts-rs` `12.0.1`. From `P0.6`, in `ownrmm-db` alone: `sqlx` `0.9.1` (PostgreSQL, the macros and the migrator; no TLS backend) and `tokio` `1.54.1`. From `P1.1`, in `ownrmm-server` alone: `axum` `0.8.9` (its router and middleware; no JSON, form or query extractor), `hyper` `1.13.1` (HTTP/1.1 server only), `hyper-util` `0.1.22` and `getrandom` `0.4.4`. From `P1.2a`, in `ownrmm-db` alone: `argon2` `0.6.0`, `chacha20poly1305` `0.11.0`, `hmac` `0.13.0`, `sha1` `0.11.0` and `subtle` `2.6.1`, each without its random-source feature; `getrandom` is also `ownrmm-cli`'s. From `P1.2n`, in `ownrmm-db` alone and for verifying a passkey's signature alone: `p256` `0.14.0` (no default features, `ecdsa`) and `rsa` `0.10.0` (no default features, `pkcs1v15`), with no random-source feature; `credentials/passkey.rs` is their one caller (`P1.2x`). From `P1.5a`, in `ownrmm-agent-core` alone: `rustls` `0.23.49` (no default features; `std` and `aws_lc_rs`), which brings `aws-lc-rs` `1.20.0` and `aws-lc-sys` `0.48.0`. From `P1.5b`, in `ownrmm-agent-core` alone: `webpki-roots` `1.0.12` (Mozilla's compiled-in CA roots, `CDLA-Permissive-2.0`), plus `sha1` `0.11.0` (already pinned for `ownrmm-db`, used solely for RFC 6455 `Sec-WebSocket-Accept`) and `sha2` `0.11.3` (already in the agent via `ownrmm-proto`, used for streaming release verification). From `P1.6c` and `P1.6g`, in `ownrmm-agent` on Windows targets alone: `windows-sys` `0.61.2` (already in `Cargo.lock` alongside `windows-link` `0.2.1`, minimal explicit Win32 features for SCM service, ACL/reparse-point custody, DPAPI key protection, `GetTickCount64`, handle/socket inspection, Win32 Job Objects, anonymous pipes, and Session ID queries) | `[workspace.dependencies]` in the root `Cargo.toml`, `Cargo.lock`, `licenses/rust-crates.md` |
| sqlx-cli | The version of `sqlx` in `Cargo.lock` (`0.9.1`), built with the PostgreSQL driver alone. A developer's and CI's tool for `scripts/sqlx-prepare.sh`; nothing ships with it | `scripts/ci-install-sqlx-cli.sh` reads the version from `Cargo.lock` |
| cargo-fuzz | `0.13.2` with a nightly toolchain (`nightly-2026-12-06` on the owner's Mac) and `libfuzzer-sys` `0.4.13`. A developer's tool: CI does not run it | `crates/ownrmm-proto/fuzz/Cargo.toml` and its own `Cargo.lock` |
| Node.js | `26.13.1` (build time only: nothing runs on Node in production) | `web/.node-version` and `site/.node-version`, and `engines.node` in each `package.json` |
| pnpm | `12.18.0` | `packageManager` in `web/package.json` and `site/package.json`; `saveExact` and `engineStrict` in each `pnpm-workspace.yaml` |
| SvelteKit, Svelte | `@sveltejs/kit` `3.4.0`, `svelte` `5.58.1`, `@sveltejs/vite-plugin-svelte` `7.3.1` | `web/package.json`, `web/pnpm-lock.yaml` |
| `@sveltejs/adapter-static` | `4.0.1`. Not in the host baseline, which lists `adapter-node`; this is the release the owner's other static site uses | `web/package.json` |
| TypeScript, Vite, Tailwind CSS | `typescript` `6.0.3`, `vite` `8.3.8`, `tailwindcss` and `@tailwindcss/vite` `4.3.5` | `web/package.json` |
| Vitest, Playwright, axe | `vitest` `5.1.1`, `@playwright/test` `1.65.1`, `@axe-core/playwright` `4.14.0` | `web/package.json` |
| ESLint, Prettier | `eslint` `10.15.0`, `typescript-eslint` `8.73.0`, `eslint-plugin-svelte` `3.24.1`, `prettier` `3.10.1` and its Svelte and Tailwind plugins | `web/package.json` |
| Windows targets | `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`; no 32-bit build (D-26) | The `agent-windows` job in `.github/workflows/ci.yml` |
| GitHub Actions | `actions/checkout` `v7.0.1`, `actions/cache` `v6.1.0`, `actions/setup-node` `v7.2.0`, `actions/upload-artifact` `v7.0.2`, `pnpm/action-setup` `v6.1.1`, each by commit id. The runners are GitHub's own, by label: `ubuntu-latest`, `windows-latest`, `macos-latest` and, for the native ARM64 agent build, `windows-11-arm` (`P1.5a`) | `.github/workflows/ci.yml` |
| actionlint | `1.7.12` in CI, with its SHA-256 | `scripts/ci-install-actionlint.sh` |
| TLS crypto provider | `aws-lc-rs` `1.20.0` (D-28, chosen by the owner on 2026-12-13 from `P1.5a`'s CI builds of it and of `ring`; `licenses/agent-dependencies.md` has the measurements). Its C and assembly are `aws-lc-sys` `0.48.0`, so every build of the workspace needs a C compiler, and a build for `x86_64-pc-windows-msvc` also needs the NASM assembler, because `.cargo/config.toml` refuses the assembled objects the crate would fall back to (Q-92). CI's runners had CMake, clang and, on `windows-latest`, NASM 2.16.01: they come with GitHub's images and are not pinned | The `aws_lc_rs` feature of `rustls` in `[workspace.dependencies]`, `Cargo.lock`, and `.cargo/config.toml` for its two switches |
| PostgreSQL | `18` (`18.7` on the owner's Mac, where `P0.6`'s tests ran) | The host cluster; in CI the official image by digest (`18.7`, read 2026-12-13), in `.github/workflows/ci.yml`; the Docker Compose kit pins its own (`P5.3`) |
| Caddy | The host's own build, with its rate-limiting plugin | The host; the Docker Compose kit pins its own |
| WiX | Pinned when the installer is built | `installer/` (`P4.4`) |
| `jq`, `shellcheck`, `perl` | Any recent version (`jq` `1.8.2` and `shellcheck` `0.11.0` on the owner's Mac; CI uses its runner's) | Not pinned: `scripts/check-workspace.sh` uses only basic `jq`, and `scripts/test-check-workflows.sh` only basic `perl` |

Look up current documentation rather than relying on memory ([section 15](#15-context7-documentation-lookup)).

## 15. Context7 documentation lookup

Use Context7 MCP whenever working with a library, framework, SDK, API, CLI tool or platform service, including familiar ones: axum, tokio, sqlx, rustls, the `windows` crate, SvelteKit 3, Svelte 5 runes, Tailwind CSS 4, Playwright, Caddy, WiX. Prefer Context7 to web search for library docs. Skip it for pure logic and for refactoring inside this codebase.

1. Call `resolve-library-id` with the library name and topic unless an exact `/org/project` ID is known.
2. Select the best match by exact name, description relevance, source reputation (High or Medium) and benchmark score.
3. Call `query-docs` with a specific question; query distinct concepts separately.
4. Implement and answer directly from the fetched documentation, for the version pinned in this repository.

Context7 covers libraries. **For the operating systems themselves** (the Windows Update Agent, Defender's management interface, Windows services, `launchd`, `softwareupdate`), read the vendor's own documentation, and cite the page in the spec.
