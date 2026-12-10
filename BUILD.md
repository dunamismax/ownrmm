# OwnRMM build tracker

What is left to build for OwnRMM 1.0, and where it stands. Start with **Now**, then read [AGENTS.md](AGENTS.md) for how to work. The [phase overview](#phase-overview) gives the order, and every open step has acceptance criteria that can be checked.

**Finished work is not kept here.** Once a step or phase is done and its record is complete, move it word for word to `docs/build-history.md`, along with older handoffs. Agents do not read that file during normal work: what still applies lives here, in [AGENTS.md](AGENTS.md) and in `docs/` (see [How to keep this file](#how-to-keep-this-file)).

**Jump to:** [Now](#now) · [The 1.0 product](#the-10-product) · [How to keep this file](#how-to-keep-this-file) · [Settled decisions](#settled-decisions) · [Known risks and fallbacks](#known-risks-and-fallbacks) · [Open questions](#open-questions) · [Phase overview](#phase-overview) · [Parallel tracks](#parallel-execution-tracks) · [Release checklist](#10-release-checklist) · [Phase 0](#phase-0--foundations) · [Phase 1](#phase-1--the-core-slice) · [Phase 2](#phase-2--defender-and-alerting) · [Phase 3](#phase-3--windows-update) · [Phase 4](#phase-4--remote-support-backups-and-signed-distribution) · [Phase 5](#phase-5--macos-linux-and-the-public-kit) · [Phase 6](#phase-6--proof-and-10) · [After 1.0](#after-10) · [Handoff log](#handoff-log)

## Now

| | |
| --- | --- |
| **Current phase** | **Phase 1 · The core slice**, in progress: `P1.1` (the server skeleton and its security baseline) is done. Phase 0 stays open for one thing, the deploy half of `P0.7`, which waits on the owner's DNS and blocks nothing. |
| **Next step** | **`P1.2`** (operators, sessions, roles and step-up, Track S): it has notes "from `P0.6`", "from `P0.4`" and "from `P1.1`" saying what exists and what it adds. `P1.3` needs `P1.2` for its first criterion. `P1.5` (the agent core, Track A) depends only on `P0.5` and can run beside either in another session. `P0.7`'s deploy is taken by whichever session first finds `ownrmm.com` resolving. |
| **In progress** | None. |
| **Background run** | None. |
| **Community priorities** | The [operator research and ranked decisions](docs/community-priorities.md) inform the open steps below. Its figures and links have not been checked a second time against their sources, and the note says so. The first feedback opportunity is the Windows lab walkthrough, `P1.10`; inviting anyone outside the owner's own team to follow it is an owner gate (Q-43). |
| **Waiting on the owner** | Nothing blocks Phase 1. At `P0.7`: the four DNS steps for `ownrmm.com` that the step lists (Q-33); `dig` still showed no nameservers on 2026-12-10, at the end of `P1.1`. Q-39 to Q-42, each with a default. Before `P1.6`: the Hyper-V lab with Windows 10, Windows 11 and Windows Server 2019 or later VMs, reachable over the tailnet, which the owner has not built yet (Q-5, Q-21). At `P1.9`: the business domain's name, and a Cloudflare token scoped to that zone that the owner places in a root-only file on the host (Q-2, Q-19, Q-34). |
| **Live site** | Not deployed. `ownrmm.com` has no DNS records and is not delegated to any nameserver (checked with `dig`, 2026-12-10). The site in `site/` is ready to deploy once it is. |
| **`main`** | `ownrmm-proto` (the wire types, signatures, manifests and the audit entry's hash) and `ownrmm-db` (the schema and its migrations, `TenantScope`, the audit chains, the job queue) are built, and `ownrmm-cli` has one command, `audit verify`. `ownrmm-server` has `serve` and `migrate`: two loopback listeners that share no route, the request guard (the proxy's mark, the client address, a rate limit, `Origin`, the body's size), the security headers, and one route, `GET /healthz`; `docs/security.md` states each rule and number. The agent core, the agent and the policy crate are empty skeletons, `web/` is a placeholder console, and `site/` is the public site, built and tested and not deployed. CI checks every push on Linux, Windows and macOS behind a path filter, with the database tests on PostgreSQL 18. The specs are under `docs/spec/` and the schema is explained in `docs/schema.md`. No feature yet. |
| **Last updated** | 2026-12-10 (the lab walkthrough split out of `P1.9` as `P1.10`, and Q-43 added; docs only). |

## The 1.0 product

OwnRMM 1.0 is a remote monitoring and management platform that a small IT team hosts itself: one **Rust** server (`ownrmm-server`), one small native **Rust** agent (`ownrmm-agent`) on every managed computer, a static **SvelteKit 3 + Svelte 5** console, and **PostgreSQL 18** as the only thing that holds state. It manages Windows 10, 11 and Server, macOS and Linux for many tenants at once, each with its own sites, devices, policies, operators and audit trail.

An operator signs in with a passkey and sees every device of the tenants they may see, with what matters about each: inventory, disk and memory, pending reboots, patch state, Defender state, RustDesk and backups. They set policy once, at the level it belongs to (everyone, one tenant, one site, one ring, one device), and the agent holds each machine to it whether or not it can reach the server. Defender's protections and attack surface reduction rules are enforced, and an exclusion that policy did not allow raises an alert. Windows updates arrive in staged rings, inside maintenance windows, with reboots that never surprise the person at the desk. The operator runs a library script or opens a shell after a second proof of identity, and every such action is in an append-only log.

It is built so that each kind of compromise is contained. A stolen enrollment token cannot impersonate an enrolled machine. A stolen machine is only itself. A server that has been taken over still cannot ship an agent update, because updates are signed by a key that never touches a server, and a tenant that wants more can require every script to carry an operator's signature that the endpoint checks for itself.

1.0 is declared by proof, not by a feature count (D-23): 2,500 simulated agents held for at least 30 minutes on the host, a written security audit with every finding closed, and a 30 to 60 day run beside Datto RMM on the owner's real fleet through one Patch Tuesday, after which Datto RMM and Kaseya are cancelled.

**Not in the plan, and so not in 1.0 unless the owner adds it:** a remote desktop of its own (RustDesk does that, D-19), ticketing or billing, mobile device management, monitoring of network devices, patching of third-party Windows applications, and a hosted service for other people's fleets.

**First usable milestone (end of Phase 1):** on a lab Windows 11 PC and a lab Windows 10 PC, run one install command, see both machines appear in the console with their inventory, run a script on each and watch its output arrive live, and read the audit entry it left.

The [1.0 release checklist](#10-release-checklist) defines "done" precisely.

## How to keep this file

1. **Orient.** Read **Now**, then [AGENTS.md](AGENTS.md) (and any scoped `AGENTS.md` in a directory you edit). Run `git status --short --branch` and `git log -5 --oneline`. Preserve unrelated work in the tree. Once CI exists, check recent runs (`gh run list --limit 3`): a real failure is the session's first job before any new step.
2. **Choose.** The owner's current request comes first. Otherwise take the step the coordinating session assigned, or **Next step**, or the first unchecked step in the current phase whose dependencies are ticked and whose track is free ([Parallel tracks](#parallel-execution-tracks)).
3. **Claim without commit churn.** Do not make a separate commit or push just to claim a step. Note it under **In progress** locally, and commit the code, this file's record and any history move together when the step is finished.
4. **Build and verify.** Write tests with the code. Indented checkboxes under each step are its **Done when** criteria: verify every one through its real entry point (the server's API, the agent on a real operating system, the browser, or the live host) as well as with automated suites. Follow the two-tier local gate in [AGENTS.md](AGENTS.md#4-git).
5. **Record concisely.** Tick each verified criterion, then tick the step. Add a **1–2 sentence** `Evidence:` line (commit hash, test counts, key measured numbers, and for anything that ran on Windows, which machine). Longer tables and write-ups belong in `docs/`. For partial work, leave the step unchecked and add a crisp `Remaining:` line.
6. **Move finished work out immediately.** Once a ticked step is verified (and deployed, if it changes what is deployed), cut the whole step from here and paste it verbatim under the marker at the top of `docs/build-history.md`, in the same commit. Durable rules, pitfalls and invariants belong in `AGENTS.md` or `docs/`, never only in the history.
7. **Advance.** Keep each cell of **Now** to 2–4 crisp sentences. When a phase's steps are all ticked, tick the phase in [Phase overview](#phase-overview), move the closed phase section to `docs/build-history.md`, and advance **Current phase**.
8. **Hand off.** Prepend **3–5 short bullets** to the [Handoff log](#handoff-log) (keep the newest three entries here; move older ones to `docs/build-history.md`).

**Changing the plan.** You may split a step (`P2.2` → `P2.2a`, `P2.2b`), add a step discovered to be necessary, or reword a criterion that proved wrong; explain why in the handoff log. Never delete an unfinished step, lower acceptance criteria, reorder phases, alter a settled decision or weaken a security invariant without the owner's explicit approval: raise an open question instead.

**Owner gates.** Each of these needs the owner's explicit approval, every time: any DNS change; any change on a host beyond OwnRMM's own resources on `ubuntu-vm`, which, with deploys of OwnRMM, have standing approval (Q-7); enrolling, or sending a command to, a machine that is not a lab machine; anything that costs money or uses a real identity (code-signing accounts, domains, accounts with outside services); inviting anyone outside the owner's own team to try a build before 1.0 (Q-43); tagging a release or publishing release notes; and any step marked **Owner gate**. The production release signing key is never an agent's to touch: the owner creates it and signs with it (D-12, Q-9). Committing and pushing `main` once the gate passes needs no approval ([AGENTS.md](AGENTS.md#3-autonomy-and-owner-gates)).

**Step format.** `- [ ] **P<phase>.<step> · Title** · Track <letter> · Depends on: <step IDs or none>` optionally followed by `· **Owner gate:** <action>`. A `Spec:` line names the document the step is built from. Indented checkboxes list verification criteria; below them go `Evidence:`, `CI:`, `Deployed:`, and (if partial) `Remaining:`.

**Ticking.** Tick a box only when the work is committed, the tests pass, and the behaviour has been verified through its real entry point. Never delete a ticked item: move finished steps to `docs/build-history.md`.

## Settled decisions

Build on these; change one only with the owner's explicit approval, and record any change here. Every row comes from the owner's plan of 2026-12-10, except that the owner dropped Windows 7 the same day: D-1, D-9, D-10 and D-18 were reworded and D-26 added. Where the plan review suggested a refinement, it is an [open question](#open-questions) with a proposed default, not a change to a row here.

| ID | Decision |
| --- | --- |
| D-1 | **An MIT, clean-room RMM with one edition.** OwnRMM is written from scratch, with no code from any other RMM or remote-support product, and released under the MIT License. There is no open core and no paid tier: multi-tenancy, roles, single sign-on and the audit log are in the one edition. Its first goal is to replace Datto RMM and Kaseya on the owner's own fleet of Windows 10 and 11 machines. Its second is to be a self-hosted RMM anyone can run and audit. |
| D-2 | **Two binaries and one database.** One server (`ownrmm-server`), one agent (`ownrmm-agent`), a static web console, and PostgreSQL 18 as the only stateful dependency. No Redis, NATS, Celery or other broker, and no Node process in production. |
| D-3 | **The server is Rust, one binary:** axum, tokio, sqlx and rustls, in a Cargo workspace of seven small crates (`ownrmm-proto`, `ownrmm-policy`, `ownrmm-db`, `ownrmm-server`, `ownrmm-agent-core`, `ownrmm-agent`, `ownrmm-cli`), so that each crate is one session's track and the compiler enforces the boundaries. |
| D-4 | **PostgreSQL 18 alone, through sqlx.** Queries are checked against the schema at compile time, with the offline metadata committed. Migrations are forward-only and expand-and-contract. The database has separate owner, web and migration roles, with tables in schema `app`. Jobs are a queue in the database (`FOR UPDATE SKIP LOCKED`), woken by `LISTEN`/`NOTIFY`. |
| D-5 | **Multi-tenant from the first migration.** Tenant, then site, then device. Every tenant-owned table carries `tenant_id` and references its parents through composite `(tenant_id, id)` foreign keys, so the database itself refuses to link one tenant's device to another tenant's policy or script. Every operator request resolves to a `TenantScope`, or to an explicit super-admin view, before any query runs. |
| D-6 | **Policy cascades, with provenance.** Global default, then tenant, then site, then ring or tag, then one device. The server compiles the effective policy for each device as a versioned, deterministic document that records which level set each value, and sends that document to the agent. |
| D-7 | **Four roles.** `super_admin` (every tenant, the global library, server settings), `tenant_admin` (everything inside assigned tenants), `technician` (see devices, run approved scripts, approve patches, start RustDesk, and open a shell where allowed), and `auditor` (read-only: compliance, patch state, inventory and the audit log). A technician may also reboot a machine and run RustDesk's verified installer (Q-25), and an auditor does not read script output (Q-32). |
| D-8 | **The console is static.** SvelteKit 3, Svelte 5, strict TypeScript 6 and Tailwind CSS 4, built with `@sveltejs/adapter-static`. Dark and light themes. A strict Content-Security-Policy (`script-src 'self'`, no inline script or style), no CDN, no third-party font and no analytics. WCAG 2.2 AA, checked by Playwright with axe-core. The public site in `site/` is prerendered and ships no JavaScript. |
| D-9 | **One agent codebase, with the operating system behind traits.** Windows 10, 11 and Server (D-26) are first-class from the start; macOS and Linux follow over the same protocol and the same traits (Phase 5). The agent reports what a machine can do (`conpty`, `defender_modern`, `security_center2`, `wua_com`, `ps_version`, `bitlocker`, `tpm`), and a policy that does not apply to a machine is marked not applicable, never an error. |
| D-10 | **The agent's transport is its own.** rustls with TLS 1.3 and root certificates compiled in, never the operating system's TLS stack or trust store, so the agent speaks the same TLS on every operating system and does not depend on what each machine's store holds. The server's key can be pinned. The channel is a WebSocket on port 443, outbound only: the agent never listens. It keeps a local cache so it can work offline. |
| D-11 | **Every device has its own identity, and agents share no secret.** An administrator creates a short-lived enrollment token bound to one tenant and site, single-use or with a quota. The agent generates an Ed25519 key pair on the machine, keeps the private key readable by `SYSTEM` alone and protected with DPAPI on Windows (`0600 root:root` elsewhere), and enrolls with its public key and the token. Every later connection is an Ed25519 challenge-response over TLS. A stolen token cannot impersonate an enrolled machine, and a machine can be revoked at once. |
| D-12 | **Agent updates are signed offline.** An Ed25519 release key that is kept off every server signs each release manifest (`version`, `target_triple`, `sha256`, `min_version`). The agent has the public key compiled in. A server that has been fully compromised cannot make an agent install anything. |
| D-13 | **Signed-script mode, per tenant.** A tenant can require that every script carry an operator's Ed25519 signature, which the agent verifies before running it, so that even a compromised server cannot run code on that tenant's machines. |
| D-14 | **Operator sign-in and step-up.** Passkeys (WebAuthn), Argon2id passwords with TOTP, and OpenID Connect (Google, Microsoft Entra, Authentik, Keycloak). A high-risk action needs a fresh WebAuthn or TOTP proof made in the last five minutes: an ad-hoc script, an interactive terminal, relaxing a Defender policy, uninstalling an agent, and creating an enrollment token. Step-up also covers the further actions of Q-26. |
| D-15 | **An append-only audit log.** Every sign-in, enrollment, policy change, script run (with the script's SHA-256, its parameters, the exit code and a hash of the bounded output), terminal session, reboot and RustDesk launch is written to `audit_events`, hash-chained (`prev_hash` into `entry_hash`), with `UPDATE` and `DELETE` revoked from the server's database role. A parameter that a script declares as secret is recorded by name only (Q-29). |
| D-16 | **Split origins.** Agents reach a public hostname that forwards only `/v1/agent/*`, with strict rate limits and no sign-in page or admin route. Operators use a separate hostname. On the owner's host that hostname answers only on the tailnet; in the public release it is protected by D-14. The project's own site, `ownrmm.com`, is separate again. |
| D-17 | **Defender is desired state, not a script.** A typed, versioned policy covers real-time, behaviour, IOAV and script scanning, network protection, PUA protection, cloud-delivered protection with its block level and timeout, and every attack surface reduction rule (disabled, audit, block or warn, with per-rule exclusions). The agent audits Tamper Protection, alerts when signatures are more than 48 hours old, compares local exclusions with the policy's allowlist and raises a high-severity alert on any other, and re-checks and repairs drift every 15 to 60 minutes from its cached policy, connected or not. Network protection and PUA protection start in `audit` (Q-30), per-rule exclusions are stored and not applied until a supported local way is verified (Q-28), and a Windows Server is left alone until its primary antivirus is declared (Q-31). |
| D-18 | **Windows Update through the Windows Update Agent's COM interface.** Rings: `Canary` (+0 days), `Standard` (+7) and `Critical` (+14, or manual approval). Controls by category, per-KB approve, decline and hold, maintenance windows in the device's local time, and reboot policy (suppress, notify with snooze, or only inside a window), with a fleet-wide pending-reboot view. |
| D-19 | **RustDesk and backups are integrated, not rebuilt.** OwnRMM discovers each machine's RustDesk ID, service state and relay, checks the relay against the tenant's own, offers a one-click `rustdesk://<id>` connect, and can install or repair RustDesk from an installer whose SHA-256 and Authenticode signature it has verified. It monitors Duplicati jobs locally, with no backup passphrase stored on the server, and can check a Backblaze B2 bucket for freshness. It builds no remote desktop of its own. |
| D-20 | **Inventory, metrics and alerts.** Hardware and OS inventory including SMART health, BitLocker, installed software, services, network adapters, uptime, pending reboot and local administrators (with an alert on an unexpected new one). A 60-second heartbeat with CPU, memory and disk figures, kept for a bounded time. Alerts are deduplicated, suppressed while flapping, acknowledged, and routed per tenant by SMTP, JSON webhook, Discord, Slack, ntfy or Pushover. |
| D-21 | **Hosting.** The owner's instance runs on `ubuntu-vm` under that host's web platform contract, which wins where this file differs: Caddy in front, a sandboxed systemd unit with hard memory and CPU limits, the host's PostgreSQL 18 cluster, immutable releases switched by a `current` symlink under the deploy lock, and a place in the host's nightly backup and restore drill. Everyone else gets a Docker Compose kit (`ownrmm-server`, `postgres:18`, Caddy) with a `doctor.sh` preflight. |
| D-22 | **Windows builds are code-signed before broad deployment.** The agent executable and its MSI are Authenticode-signed in CI. Unsigned or test-signed builds are for lab machines only (Q-3). |
| D-23 | **1.0 is proven.** A load test of 2,500 concurrent agents for at least 30 minutes on the host, inside the unit's limits, with no dropped job and a survived reconnect storm; an adversarial security audit; and a 30 to 60 day shadow run beside Datto RMM across the owner's fleet through a full Patch Tuesday cycle. Then Datto RMM and Kaseya are cancelled and `v1.0.0` is tagged. |
| D-24 | **House engineering process.** `main` only: no branches, worktrees, pull requests or force-pushes. `origin` pushes to GitHub and Codeberg. No AI attribution anywhere, ever. Exact pinned toolchains and lockfiles. A two-tier local test gate. Contracts and specs land before the code built on them. Finished work moves out of this file. Third-party licenses are recorded in `licenses/`. |
| D-25 | **Measured, not assumed.** A claim that OwnRMM works on a version of Windows, holds 2,500 agents, or resists an attack rests on a test or a recorded measurement, with its command, machine and conditions written down. |
| D-26 | **No Windows 7, and a floor for Windows.** Decided by the owner on 2026-12-10: Windows 7 is out of the project entirely, because no Windows 7 machine moves over from Datto and the wider community does not need it. The supported versions are Windows 10 version 1809 and later, Windows 11, and Windows Server 2019 and later, all of which have ConPTY. The agent is built for `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`, with no 32-bit Windows build; ARM64 is unsupported until it has been tested on a real machine. |

## Known risks and fallbacks

Each risk has a step that checks it and a fallback if the check fails.

| ID | Risk | Checked at | Fallback |
| --- | --- | --- | --- |
| R-1 | **Retired 2026-12-10:** Windows 7 left the project (D-26). The original risk: **neither way of building for Windows 7 holds up.** Rust's standard Windows targets need Windows 10. The `*-win7-windows-msvc` targets are Tier 3, with no prebuilt standard library, so they need a locally built one (rustc book, read 2026-12-10). Linking Windows 7 API thunks into a stable build is a community technique whose own authors give no guarantee. | `P0.3` | Use whichever route passes. If only the Tier 3 target works, pin one nightly toolchain for the Windows 7 builds alone. If neither does, record the measured gap and the owner decides what Windows 7 gets. |
| R-2 | **A crate in the agent's dependency tree does not build or link cleanly on Windows with the C runtime linked statically:** a C or CMake crypto dependency that conflicts with `/MT` (`LIBCMT` against `MSVCRT`), or one that pulls in a runtime DLL (`vcruntime*.dll`, `ucrtbase.dll`). | `P1.5`, `P1.6` | Switch the TLS crypto provider between `aws-lc-rs` and `ring` behind the same trait, and check the PE import table in CI. Do not rely on `graviola`, which requires AVX2-era CPUs, or on unaudited alpha providers such as `rustls-rustcrypto`, in production. Found in `P1.5`, before the rest of the agent is built on it. |
| R-3 | **Defender or SmartScreen treats the agent or its installer as unwanted software.** Remote-administration tools are a category antivirus products watch. | `P1.6`, `P4.4` | Sign the builds (D-22), submit them to Microsoft for analysis, and document what an administrator will see. The agent never adds an exclusion for itself without the operator being told. |
| R-4 | **Something else owns a Defender setting.** Tamper Protection, Group Policy, Intune or a third-party antivirus can block or override a local change. | `P2.2` | Read back after every write, report the setting as managed elsewhere with what owns it, and do not retry in a loop. |
| R-5 | **A bad agent update strands endpoints** that can no longer be reached to fix. | `P4.5` | Updates roll out by ring, the new version must check in healthy before the old one is removed, and the agent goes back by itself if it does not. Proven by shipping a deliberately broken build to test agents. |
| R-6 | **A compromised server is fleet-wide `SYSTEM`.** D-12 stops it replacing the agent; in the default mode it can still run scripts. | `P0.4`, `P6.2` | Signed-script mode (D-13), step-up, an admin origin that is not on the internet, and a threat model that states the remaining risk plainly, including that the owner's instance shares its host with public sites through 1.0 (Q-4). |
| R-7 | **A network that inspects TLS breaks the agent,** because the agent trusts its compiled-in roots and not the machine's store. | `P1.5`, `P1.6` | A clear local diagnostic, support for an HTTP proxy, and a documented firewall exception for the agent hostname. The agent never falls back to trusting the machine's store silently. |
| R-8 | **Driving the Windows Update Agent from Rust is harder than it looks:** COM apartments, and calls that block for minutes. | `P3.1` | A dedicated COM thread with timeouts and cancellation. |
| R-9 | **The shared host cannot hold 2,500 agents inside its limits.** | `P6.1` | Record the measured ceiling and tune. The control plane stays on `ubuntu-vm` through 1.0 (Q-4), so if the ceiling is below the target the owner decides between a larger unit and a machine of its own. |
| R-10 | **The audit chain proves little if the database owner is compromised,** since a whole chain can be rewritten consistently. | `P0.6`, `P6.3` | Anchor the chain's head somewhere the server cannot write (Q-17). |
| R-11 | **The project is too large.** | Every phase | Each phase ends in something that runs and is useful by itself. The Phase 1 slice already replaces the commonest daily use of an RMM. |

## Open questions

When a new design or operational question comes up, add a row with a sensible default, marked as a default, and keep moving unless it is an **Owner gate**. Use each default until the owner decides otherwise.

Q-1 to Q-4 are the plan's own questions and Q-5 to Q-20 came out of the plan review. **The owner answered all of them on 2026-12-10,** and Q-21 to Q-24 record what the owner said about the fleet the same day. Each of those answers is now a decision: change one only with the owner's approval.

**Q-25 to Q-29 came out of the specs (`P0.4`), and the owner answered them on 2026-12-10.** Q-30 to Q-38 record what else the owner decided that day, when asked about everything still open. Each answer is now a decision: change one only with the owner's approval.

**Q-39 came out of `P0.5`, Q-40 and Q-41 out of `P0.6`, and Q-42 out of `P1.1`. None is answered yet.** Each has a default, which the work uses until the owner decides.

| ID | Question | Answer | Needed by |
| --- | --- | --- | --- |
| Q-1 | **Is any Windows machine in the fleet 32-bit?** | **Decided:** no 32-bit Windows build. The only 32-bit machines ran Windows 7, which is out of the project (D-26). The agent is built for x64 and ARM64. | P0.2 |
| Q-2 | **Which hostnames does the owner's own fleet use?** | **Confirmed.** `ownrmm.com` stays the public project site. The owner's fleet runs on a separate business domain, kept out of this repository and named only in the host's configuration. The agent hostname is written into every installed agent, so it is chosen once, before the first machine outside the lab enrolls. | P1.9 |
| Q-3 | **Which service signs the Windows builds?** | **Confirmed.** Microsoft's Artifact Signing, which the plan calls by its old name, Azure Trusted Signing: the Basic plan is USD 9.99 a month (Microsoft's pricing page, read 2026-12-10). Whether the owner's business qualifies, and how quickly SmartScreen comes to trust a new publisher, are checked at `P4.4`. Lab builds are unsigned or test-signed until then. Money and identity: an owner gate. | P4.4 |
| Q-4 | **Does the control plane get its own machine?** | **Decided:** the owner's instance stays on `ubuntu-vm` through 1.0, production machines included. The host also serves a dozen public sites, and whoever controls the server controls the fleet, so the threat model states that risk plainly (R-6, `P0.4`), and `P6.1`'s measurements show whether the unit is big enough (R-9). | P0.4, P6.1 |
| Q-5 | **Where do agents test on real Windows?** CI offers Windows Server only. | **Decided:** lab virtual machines on the owner's Hyper-V machine, which is on the tailnet (Q-21): Windows 10, Windows 11 and Windows Server 2019 or later, reset to a checkpoint and reached by SSH. Until they exist, Windows steps go as far as CI allows and say so in `Remaining:`. | P1.6 |
| Q-6 | **Which way are the Windows 7 builds made?** | **Closed:** Windows 7 is out of the project (D-26). | — |
| Q-7 | **Do host work and deploys have standing approval,** as they do for the owner's other sites? | **Decided:** yes, for OwnRMM's own resources on `ubuntu-vm`: its release tree, systemd unit, Caddy fragment (through the host's own tool), database, configuration directory and backup entry, and deploys of OwnRMM. Reading the host (the platform contract, `config/web-platform.json`, free ports) is covered too. Still needing the owner's approval each time: any DNS change, any change to a shared service (Caddy's build or modules, PostgreSQL's configuration, the backup system itself) or to another site, any other host, and enrolling or commanding a machine that is not a lab machine. | P0.1, P0.7, P1.9 |
| Q-8 | **Is row-level security optional, or on?** The plan calls it an optional second barrier. | **Confirmed.** On from the first migration, on every tenant-owned table, with the server's role unable to bypass it. Tenant context is set only per transaction (`SET LOCAL` / `set_config(..., true)`, never session-level `SET` across pooled connections), and pre-tenant and cross-tenant server paths are designed in `docs/spec/multi-tenancy.md` (`P0.4`) within the host's three-role model before migration 1 is written. | P0.4, P0.6 |
| Q-9 | **Who holds the release signing key, and how?** | **Confirmed.** The owner creates it on a machine that is offline, keeps it and a backup off every server and out of every repository, and signs each release by hand with `ownrmm-cli`. Tests and lab builds use a development key that no release build trusts. | P4.5 |
| Q-10 | **Where do operators' signing keys live in signed-script mode,** and how does an agent come to trust them without trusting the server? | **Confirmed.** Each operator's key is made on their own machine by `ownrmm-cli` and never uploaded. The list of trusted operator keys is itself signed by a tenant root key held offline, and the agent learns that root at install time, not from the server. | P4.6 |
| Q-11 | **What is kept from script output and terminal sessions?** Output can contain personal or clinical data. | **Confirmed.** Script output is stored up to a cap (256 KiB a run) for 90 days, per tenant, and the audit log keeps only its hash. A terminal session records who, which machine, when and how long, and no transcript. | P1.4, P4.3 |
| Q-12 | **How long are metrics and history kept?** | **Confirmed.** 60-second samples for 14 days and hourly rollups for 13 months, in partitions that are dropped on schedule. Inventory keeps its current state and a change history. Audit events are kept for good. | P2.6 |
| Q-13 | **Is the browser terminal written here, or is it xterm.js?** | **Confirmed.** Test xterm.js under the strict Content-Security-Policy first. Write a terminal only if it cannot pass, since a correct terminal emulator is a large piece of work. | P4.3 |
| Q-14 | **How many sessions work in the checkout at once?** | **Confirmed.** At most three, in the tracks under [Parallel tracks](#parallel-execution-tracks), as in the owner's other repositories. | Every phase |
| Q-15 | **Resource limits for the server's unit.** | **Decided:** start at `MemoryHigh=1G`, `MemoryMax=2G` and a database pool of at most 20, and re-size from `P6.1`'s measurements. `P1.9` confirms the host has the room. A limit is raised only with the measurement recorded. Read on the host, 2026-12-10: its provisioning tool gives the web role a connection limit of 12, The owner decided the same day: the pool is 10 or fewer, inside that limit, with no change to the shared cluster, and is re-sized only from `P6.1`'s measurements. | P1.9, P6.1 |
| Q-16 | **How do agent updates roll out?** | **Confirmed.** By the device's patch ring: canary machines first, then standard, then critical, each after the one before has checked in healthy (R-5). | P4.5 |
| Q-17 | **Where is the audit chain anchored?** | **Confirmed.** The newest `entry_hash` of each tenant's chain is written daily to a place the server's own credentials cannot change, starting with the host's off-site backup. | P6.3 |
| Q-18 | **Which versions are supported at 1.0?** | **Decided:** Windows 10 version 1809 and later, Windows 11, and Windows Server 2019 and later (D-26). Windows on ARM is built in CI and unsupported until it has been tested on a real machine. macOS and Linux versions are settled when Phase 5 opens. | P1.6, Phase 5 |
| Q-19 | **How does the tailnet-only admin origin get its name and certificate?** A hostname that answers only on the tailnet cannot pass the usual public certificate challenge, and passkeys are bound to the hostname they were made on. | **Decided:** a host-independent subdomain of the owner's business domain (for example, `app.<your-domain>`) resolving only to the host's tailnet IP, with Caddy obtaining its certificate via ACME DNS-01 (no public port 443 required). Avoid a machine-specific `ubuntu-vm.<tailnet>.ts.net` hostname: `ts.net` is on the Public Suffix List, so moving the control plane off `ubuntu-vm` later (Q-4) would invalidate every operator passkey. The business domain's DNS is on Cloudflare, so Caddy uses its Cloudflare DNS module with an API token scoped to that one zone, kept in a root-only file on the host. If the host's Caddy build lacks the module, adding it changes a shared service and needs the owner's approval (Q-7). | P1.9 |
| Q-20 | **Is "OwnRMM" free to use as a name?** | **Confirmed.** No trademark search has been done. The name is used as it is; the search is the owner's to make before 1.0 is announced. | Phase 6 |
| Q-21 | **What is the Windows lab?** | Hyper-V on a machine of the owner's that is on the tailnet. Sessions reach the VMs by SSH and reset them with Hyper-V checkpoints. A session names the VM it is using under **In progress**; lab addresses are never committed. On 2026-12-10 the lab is not built: the owner builds it before `P1.6`, and the coordinating session says so at the check-in before a session would need it. | P1.6 |
| Q-22 | **What does the fleet run today besides Datto RMM and Kaseya?** | The owner's own machines and a few clients' machines, so several tenants from the start. Some machines are joined to Active Directory, and Group Policy can own Defender and Windows Update settings there (R-4). Their antivirus is Datto's, which leaves with Datto RMM at cutover, so on those machines Defender becomes the active antivirus that day (`P2.3`, `P6.5`). | P0.4, P2.2 |
| Q-23 | **Which tools does OwnRMM work beside on the owner's fleet?** | A self-hosted RustDesk server, Duplicati backups, and Backblaze B2 as their destination (D-19). No alert channel is needed before the others. | P4.1, P4.2, P2.6 |
| Q-24 | **Is there a date 1.0 must meet?** | No. 1.0 comes when its proofs pass (D-23), and the shadow run is scheduled for coverage, not for a renewal date. | P6.4 |
| Q-25 | **May a technician reboot a machine and run RustDesk's verified installer?** D-7 names neither. | **Decided:** yes to both, as built-in actions of the same kind as an approved library script (`docs/spec/multi-tenancy.md`, MT-69). | P1.2, P4.1 |
| Q-26 | **Does step-up cover more than D-14's five actions?** The threat model found that D-14 leaves side doors: an operator who can write a library script and run it has run an ad-hoc script without the proof. | **Decided:** step-up is also required to create, edit or approve a library script (a tenant's or the global one); to give a tenant role, create or change an operator, or make a `super_admin`; to change how operators sign in; to create, edit or delete a schedule or a triggered remediation; to turn signed-script mode off or technician terminals on; to revoke a device or archive a tenant; and to change one's own passkeys, password or TOTP (MT-71; threat model, section 6, items 4 and 5). It adds checks and removes none. | P1.2 |
| Q-27 | **Does the owner keep a second release key, apart from the first?** With one key, losing it ends updates for good, and its theft cannot be answered by an update. The protocol lets an agent trust up to three (`docs/spec/protocol.md`, PR-98). | **Decided:** yes, two keys from the first signed release, kept in different places, so either can retire the other. `P4.5` writes down how each is made and kept. | P4.5 |
| Q-28 | **How are per-rule exclusions for attack surface reduction rules applied?** D-17 asks for them. Microsoft documents them only through Group Policy (and its registry settings), Intune and the Defender portal, not through Defender's local management interface (`docs/spec/defender-baseline.md`, DF-29). | **Decided:** 1.0 applies the global exclusion list that every rule honours, which the local interface does support; per-rule entries are kept in policy and marked not applicable until `P2.2` has verified a supported way on lab machines. The agent does not write the Group Policy registry value itself, which would make it a second policy source on domain machines. | P2.2 |
| Q-29 | **Are script parameters that hold a secret kept in the audit log?** D-15 puts a run's parameters in the audit entry, and the audit log is kept for good and read by auditors. | **Decided:** a parameter that a script declares as secret is recorded in the audit entry by its name only, with neither its value nor any hash of it, because a hash of a short secret in a log that is kept for good can be guessed. The server holds the value only until the job is delivered or expires, and nowhere after that; every other parameter is recorded as D-15 says. The console still warns, where a script is written, that scripts and parameters should not carry a secret (threat model, TM-50 and section 6, item 7). | P1.4 |
| Q-30 | **Do network protection and PUA protection start in `audit` or in `block`?** D-17 names both and gives no mode. | **Decided:** both start in `audit` as built-in values, for the reasons in `docs/spec/defender-baseline.md`, DF-17. A policy raises either to `block`. | P2.2 |
| Q-31 | **Is Defender enforced on a Windows Server before anyone has said which antivirus is primary there?** | **Decided:** no. A server is reported and left alone until an operator declares its primary antivirus (DF-60). | P2.2, P2.3 |
| Q-32 | **May an `auditor` read what a script printed?** D-7 does not say, and output can hold personal or clinical data (Q-11). | **Decided:** no. An auditor sees that a job ran, who started it and the hash of its output (`docs/spec/multi-tenancy.md`, MT-88). | P1.2, P1.4 |
| Q-33 | **How does `ownrmm.com` come to point at the host?** `P0.7` is an owner gate for DNS. | **Decided:** the session that builds `site/` changes no DNS and reports the exact records to create. The owner adds them, and a later session deploys the site and finishes the step. Until then `P0.7` stays open with a `Remaining:` line and blocks nothing in Phase 1. | P0.7 |
| Q-34 | **What are the two hostnames called?** (Q-2, Q-19) | **Decided:** `rmm-agent.<business domain>` for agents and `rmm.<business domain>` for operators. The domain itself stays out of this repository; the owner names it at `P1.9`. | P1.9 |
| Q-35 | **What if the host's Caddy build lacks the Cloudflare DNS module?** (Q-19) | **Decided:** the session checks the build first. If the module is missing it changes nothing on Caddy, records what it found and stops for the owner. | P1.9 |
| Q-36 | **How does someone report a vulnerability in private?** | **Decided:** through GitHub's private vulnerability reporting on `dunamismax/ownrmm`, so that no email address is in the repository. The owner approved turning that repository setting on (2026-12-10). `docs/security.md` and `CONTRIBUTING.md` point to it. | P1.2 |
| Q-37 | **Is there an Apple Developer ID for the macOS package?** | **Answered:** the owner already has one and makes signing available when `P5.1` is reached. No credential is pasted into a conversation or stored in this repository. Until then the macOS agent is built and tested unsigned, and `P5.1` remains an owner gate. | P5.1 |
| Q-38 | **What does a session do with a new owner question in the middle of its work?** | **Decided:** what this section's first paragraph says. It records the question here with a safe default, marked as a default, and keeps working, and the coordinating session brings each new one to the owner at the next check-in. A session stops only at an owner gate or where no default is safe. | Every phase |
| Q-39 | **May a schedule or a triggered remediation run a script that has a secret parameter?** The server must erase a secret parameter's value once the job is delivered (Q-29), and a schedule would have to keep it between runs. | **Default, not yet decided:** no. In 1.0 only a job that an operator starts directly may carry a secret parameter; the server refuses a schedule or trigger whose script declares one (`docs/spec/protocol.md`, PR-144, item 6). The alternative is to keep the value, encrypted, for as long as the schedule lives, which Q-29's answer rules out as written. | P2.7 |
| Q-40 | **Does the server ever reach PostgreSQL on another machine?** `ownrmm-db` is built with no TLS backend for its database connection. | **Default, not yet decided:** no. On the owner's host the cluster is on loopback with SCRAM, and in the Docker Compose kit it is on the kit's private network, so nothing crosses a network that others share. A database on another machine is not supported in 1.0; supporting one means adding a TLS backend to `sqlx`, pinned and recorded like any crate. | P5.3 |
| Q-41 | **Does Q-12's retention for metrics stand at 2,500 devices?** Measured at `P0.6`: 60-second samples for 14 days and hourly rollups for 13 months are about 23 GB on disk at that size (`docs/schema.md`, section 8), on a host that other sites share (R-9). | **Default, not yet decided:** Q-12 stands, and `P2.6` first halves the size by keying the two tables on `(tenant_id, device_id, time)` with no separate `id` and no second index, which needs MT-84 reworded. If about 12 GB is still too much, the choices are a shorter retention for samples or a longer interval between them, and they are the owner's. | P2.6 |
| Q-42 | **How does the reverse proxy prove itself to the server: a secret header on loopback ports, or a Unix socket?** TM-48 allows either. `P1.1` built the first, as the step's words ask: two loopback ports, and a secret mark for each that Caddy adds. A local account that is not the proxy then cannot get a request served, but it can still hold connections open and delay real ones (`docs/security.md`, section 10). A Unix socket that only Caddy's account may open closes that too, and needs the host's contract to allow a site that listens on no port. | **Default, not yet decided:** the marks on two loopback ports, as built. `P1.9` reads the host's contract first; if a socket fits it with no change to a shared service, that session proposes the change before the first deploy, and the owner decides. | P1.9 |
| Q-43 | **May people outside the owner's own team be invited to try OwnRMM before 1.0?** The lab walkthrough and the research note look to voluntary outside evaluations. Until `P4.4` and `P6.2` the agent is unsigned and unaudited, and it runs as `SYSTEM`. | **Decided (2026-12-10):** each invitation is an owner gate. Until the owner approves one, the walkthrough is followed by a fresh session and by the owner. An evaluator runs an instance of their own on disposable machines with synthetic data, never the owner's instance (`AGENTS.md`, section 10), and is told plainly that the build is unsigned and has had no security audit. | P1.10 |

## Phase overview

- [ ] **Phase 0 · Foundations.** The workspace and pinned toolchains (`P0.1`, done), CI on Linux, Windows and macOS (`P0.2`, done), the threat model and the protocol, multi-tenancy and Defender specs (`P0.4`, done), the wire types and signatures (`P0.5`, done), the tenant schema and audit log (`P0.6`, done), and the project site placeholder (`P0.7`, built; its deploy waits on DNS).
- [ ] **Phase 1 · The core slice.** The server and its security baseline (`P1.1`, done), operators, roles and step-up (`P1.2`), enrollment and the agent channel (`P1.3`), jobs and script runs (`P1.4`), the agent core (`P1.5`), the Windows agent (`P1.6`), the console (`P1.8`), the first deploy (`P1.9`) and the lab walkthrough (`P1.10`). **`P1.9` meets the first usable milestone.**
- [ ] **Phase 2 · Defender and alerting.** The policy engine (`P2.1`), Defender on Windows 10 and 11 (`P2.2`), third-party antivirus and the Defender handover (`P2.3`), offline enforcement (`P2.4`), the compliance matrix (`P2.5`), metrics, monitors and alerts (`P2.6`), and schedules and triggered remediations (`P2.7`).
- [ ] **Phase 3 · Windows Update.** The Windows Update Agent driver (`P3.1`), rings, approvals, windows and reboots (`P3.2`), and patch compliance with exports (`P3.3`).
- [ ] **Phase 4 · Remote support, backups and signed distribution.** The RustDesk bridge (`P4.1`), backup monitors (`P4.2`), the interactive shell (`P4.3`), the installer and code signing (`P4.4`), signed self-update (`P4.5`) and signed-script mode (`P4.6`).
- [ ] **Phase 5 · macOS, Linux and the public kit.** The macOS agent (`P5.1`), the Linux agent (`P5.2`), the Docker Compose kit (`P5.3`), OpenID Connect sign-in (`P5.4`) and the documentation site (`P5.5`).
- [ ] **Phase 6 · Proof and 1.0.** The load and resilience proof (`P6.1`), the security audit (`P6.2`), backups, a restore drill and observability (`P6.3`), the shadow run (`P6.4`), and decommissioning the old tools and `v1.0.0` (`P6.5`).

Phases 2, 3 and 4 depend on Phase 1. Across them, `P3.2` needs `P2.1`, and `P4.1` and `P4.2` need `P2.6`. Phase 5's agents can start once `P1.5` is done.

## Parallel execution tracks

OwnRMM is built by **at most three sessions at once** (Q-14), in one checkout on `main`. Tracks are file ownership: while two sessions run, each stays inside its own paths. A session may hold more than one track, one after the other.

| Track | Owned paths | Work |
| --- | --- | --- |
| **Track P · Contracts and policy** | `crates/ownrmm-proto/`, `crates/ownrmm-policy/`, `docs/spec/`, `web/src/lib/api/` (generated) | The wire types, signatures, manifests, the policy cascade and diff, and the specs. **Single writer:** one session at a time. |
| **Track D · Data** | `crates/ownrmm-db/` (with its `migrations/`), `.sqlx/`, `docs/schema.md` | The schema, tenant-scoped queries and the audit log. **Single writer.** |
| **Track S · Server** | `crates/ownrmm-server/`, `crates/ownrmm-cli/` | The HTTP API, the agent channel, sign-in, the scheduler, alerts, and the operator tool. |
| **Track A · Agent** | `crates/ownrmm-agent-core/`, `crates/ownrmm-agent/`, `installer/` | The agent's loop, transport and cache, each operating system's backend, and the installers. |
| **Track W · Web** | `web/` except `web/src/lib/api/`, and `site/` | The console, its design kit and browser tests, and the public site. |
| **Track O · Ops** | `deploy/`, `.github/`, `scripts/`, `licenses/`, the root manifests and lockfiles | CI, deploy scripts, units, Caddy, the Docker kit, load tests and the license ledger. |

**Safe concurrent waves for Phases 0 and 1** (three sessions; no two cells in a row write the same files):

| Wave | Session 1 | Session 2 | Session 3 |
| --- | --- | --- | --- |
| **Wave 1** (done) | `P0.1` (alone: it creates the workspace every other step builds in) | | |
| **Wave 2** (done) | `P0.2` (Track O) | `P0.4` (Track P, specs) | |
| **Wave 3** | `P0.5` (Track P, done) | `P0.6` (Track D, done) | `P0.7` (Track W; built, deploy waits on DNS) |
| **Wave 4** | `P1.1` (done), then `P1.2` (Track S) | `P1.5`, then `P1.6` (Track A) | `P1.8` (Track W) |
| **Wave 5** | `P1.3`, then `P1.4` (Track S) | `P1.6`, continued on the lab (Track A) | `P1.9`, then `P1.10` (Track O) |

Later phases publish their waves here when they open. The pattern repeats: **Tracks P and D land a phase's contract and schema changes first; Tracks S, A and W then build against the merged contract.**

**Collision and hardware rules for simultaneous sessions:**

1. **Single-writer shared files.** Only one session at a time edits `crates/ownrmm-proto/`, `crates/ownrmm-db/migrations/`, the routing and wiring in `crates/ownrmm-server/src/`, the root `Cargo.toml` and `Cargo.lock`, or `web/package.json` and its lockfile. Before a parallel wave where multiple Rust tracks need new crates (such as Wave 3's `P0.5` and `P0.6`), the coordinating session lands one small dependency-pinning commit to `Cargo.toml`, `Cargo.lock` and `licenses/` first so parallel tracks do not contend on those files mid-wave.
2. **Explicit staging and a late `BUILD.md` edit.** Never run `git add -A` in the shared checkout. Edit `BUILD.md` only right before committing, and stage explicit paths (`git commit -- <paths>`). When parallel tracks are active, serialize commits to shared files (`BUILD.md`, manifests, lockfiles) and pushes through one session at a time (or the coordinating session).
3. **Safe sync before push, never force or autostash.** Never run `git stash` or `git pull --rebase --autostash` while another session is active: stashing hides another session's in-progress files from its compiler or test runner. Because `git pull --rebase` refuses a dirty tracked working tree even when `origin/main` has not moved, run `git fetch origin` first; if `git merge-base --is-ancestor origin/main HEAD` succeeds (the normal single-checkout case), run `git push origin main` directly without rebasing. If `origin/main` has diverged, wait for a clean working tree (at a wave boundary) before running `git pull --rebase origin main`. A conflict in a file outside your track means a track rule was broken: stop and report it.
4. **One heavy run at a time on this Mac.** Check `pgrep -fl 'playwright|cargo|rustc'` and the load average before starting Playwright, a release build of the whole workspace, or a load test.
5. **Generated files are regenerated, never hand-edited:** the API's TypeScript types and sqlx's offline metadata (`.sqlx/`).
6. **One lab machine, one session.** A session that is testing on a lab virtual machine says which under **In progress**, and resets it to its snapshot when done.
7. **One deploy at a time,** by the coordinating session, and only with the owner's approval (Q-7).

---

## 1.0 release checklist

- [ ] A Windows 10, Windows 11 and Windows Server machine each enroll with one command, appear in the console with full inventory, and stay connected through reboots, sleep and a change of network (Phase 1).
- [ ] No two agents share a secret; an enrolled machine cannot be impersonated with a token; a revoked machine is cut off at once (`P1.3`, D-11).
- [ ] Tenant isolation is enforced by the database and proven by a test that tries every cross-tenant link and read; each of the four roles sees and does exactly what the permission table says (`P0.6`, `P1.2`, D-5, D-7).
- [ ] Defender policy is enforced and its drift repaired with the server unreachable; an exclusion outside policy raises an alert; a setting owned by something else is reported and not fought (Phase 2, D-17).
- [ ] Windows updates install by ring, inside maintenance windows, with the reboot behaviour policy promises, on Windows 10, 11 and Server (Phase 3, D-18).
- [ ] Scripts run with live output, schedules and triggers; a shell opens on every supported system; every high-risk action demands step-up on the server (`P1.4`, `P2.7`, `P4.3`, D-14).
- [ ] RustDesk connects in one click and is checked against the tenant's relay; backup health is reported with no backup secret on the server (`P4.1`, `P4.2`, D-19).
- [ ] The agent and its installer are code-signed; an update is accepted only when the offline release key signed it, and a broken update rolls itself back (`P4.4`, `P4.5`, D-12, D-22).
- [ ] Signed-script mode stops a server that the tests have deliberately made malicious (`P4.6`, D-13).
- [ ] The audit log is append-only, its chain verifies end to end after a restore, and its head is anchored off the host (`P0.6`, `P6.3`, D-15).
- [ ] The console passes WCAG 2.2 AA in both themes, enforces a strict Content-Security-Policy and makes no third-party request; the agent endpoint serves no operator route (`P1.1`, `P1.8`, D-8, D-16).
- [ ] macOS and Linux agents enroll, report, patch and run scripts over the same protocol (Phase 5).
- [ ] The Docker Compose kit brings up a working instance on a clean machine, and the self-hosting guide matches it (`P5.3`).
- [ ] 2,500 agents are held for 30 minutes inside the unit's limits with no lost job, and a reconnect storm is survived, by measurement (`P6.1`, D-23, D-25).
- [ ] A security audit is on record with every finding fixed or accepted by the owner; backups are verified by a restore drill; `licenses/` matches what is shipped (`P6.2`, `P6.3`).
- [ ] The shadow run is complete, Datto RMM and Kaseya are cancelled, CI passes on `main`, and `v1.0.0` is tagged with the owner's approval (`P6.4`, `P6.5`).

---

## Phase 0 · Foundations

Everything later phases stand on: a workspace that builds, checks that run on every push, and the contracts that let server, agent and web work proceed side by side. No feature ships in this phase. `P0.1` (the workspace skeleton), `P0.2` (continuous integration), `P0.4` (the four specs), `P0.5` (the wire types and signatures) and `P0.6` (the tenant schema and the audit log) are finished and in `docs/build-history.md`.

- [ ] **P0.7 · The project site placeholder** · Track W and O · Depends on: P0.1 · **Owner gate:** DNS (Q-7)
  - [x] `site/` is a prerendered SvelteKit site that ships no JavaScript: what OwnRMM is, its status, the architecture, and links to the source on GitHub and Codeberg. It passes the accessibility check and the strict policy.
    - Evidence: `0dd3260`. `site/build/` is four files (one page, one stylesheet, the icon, `robots.txt`) and no script; `pnpm build` fails if one appears. On the owner's Mac: 21 Vitest tests, and 30 Playwright tests across the five browser projects (WCAG 2.2 AA with axe in both colour schemes, every link reached by keyboard, a policy of `default-src 'none'` that was seen to refuse an inline script, a same-origin script and an inline style).
    - CI: run `48643485795` on `3af8a87` passed all eight jobs; its web gate ran the site's check, lint, unit tests, build and all five browser projects on Linux, after comparing the site's pins with the console's.
  - [ ] Once the owner has pointed `ownrmm.com` at the host, the site is served under the host's platform contract, `www` redirects to the apex, the host's conformance check passes, and every host change is recorded here.
  - Note (from `P0.2`): a change under `site/` already starts CI's web gate, but that job builds and tests `web/` only. Add `site/` to it in the commit that creates `site/`.
  - Note (owner, 2026-12-10): the session that builds the site changes no DNS. It reports the exact records for `ownrmm.com` and `www`, the owner adds them, and a later session deploys (Q-33).
  - Remaining: the second criterion, which waits on the owner's DNS (below). Then a session reads the platform contract's section on a static site and deploys under the host's deploy lock: a release tree under `/srv/www/ownrmm.com`, a Caddy fragment through the host's own tool that serves `site/build/`, redirects `www` to the apex and sends the headers of `site/scripts/lib/security-headers.js` on `200`, `304` and `404` alike, an entry in the host's site list and backup configuration if the contract asks for one for a site with no database, and the host's conformance check. The site has no unit, no port and no database. Decide there whether the host wants a `404.html`; the build has none.
  - The DNS records the owner adds (read on the host and with `dig`, 2026-12-10; nothing was changed):
    1. `ownrmm.com` must be a zone in the owner's Cloudflare account, with the registrar's nameservers set to the two that Cloudflare assigns it. `dig NS ownrmm.com` returns nothing today, so the domain is not delegated anywhere yet.
    2. An `A` record for `ownrmm.com` (the apex, `@`) and an `A` record for `www`, both holding the host's public IPv4 address, which is the address `dunamismax.com` resolves to. Both **DNS only** (grey cloud, not proxied), TTL automatic, as the host's other sites are (`docs/SERVER.md` on the host: DNS-only `A` records, no proxy).
    3. No `AAAA` record: the host has no public IPv6 address.
    4. Both names added to the list the host's `cloudflare-ddns` job keeps (it rewrites 26 fixed records in eleven zones to the current address every five minutes). The address is not static, so a record outside that list goes stale when it changes. That job is a shared service, and its list is the owner's to change (Q-7).

## Phase 1 · The core slice

A machine enrolls, appears in the console, and runs a script while an operator watches. This phase ends at the first usable milestone. `P1.1` (the server skeleton and its security baseline) is finished and in `docs/build-history.md`; `docs/security.md` states what it enforces.

- [ ] **P1.2 · Operators, sessions, roles and step-up** · Track S · Depends on: P1.1
  - [ ] Passkey registration and sign-in; password sign-in with Argon2id at recorded parameters and a mandatory TOTP code; opaque session tokens stored only as hashes; a cookie that is `HttpOnly`, `SameSite=Lax` and `Secure`.
  - [ ] The first super-admin is created only by `ownrmm-cli bootstrap` on the server. There is no open sign-up page and no default credential.
  - [ ] The four roles are enforced on the server for every route, proven by a test that walks the spec's permission table as each role, including an operator of a second tenant, who must see nothing.
  - [ ] Each high-risk action (D-14) is refused without a WebAuthn or TOTP proof made in the last five minutes and bound to the session.
  - [ ] Sign-in is rate-limited per client and per account and does not reveal whether an account exists. Every sign-in, failure and step-up is in the audit log.
  - Note (from `P1.1`): a route is a row in `operator_routes` (`crates/ownrmm-server/src/routes.rs`), and the tests that hold the two listeners apart read that table. The guard already refuses an unsafe method without the operator origin, so a cookie session needs no second defence against another site's page; it puts the client's key in the request's extensions for a route's own limit. Sign-in's limits are new `Rule`s and new limiters in `AppState`. A handler reads a body with `guard::read_body` and answers a refusal with a `Refusal`; random bytes for a token or an identifier come from `entropy::random_bytes`. Each number this step adds (Argon2id's parameters, a session's life, the step-up window, the sign-in limits) goes in `docs/security.md`, which also gains how to report a vulnerability. The WebAuthn, Argon2 and TOTP crates are pinned at first use, with their licenses.
  - Note (from `P0.6`): the tables for operators, passkeys, passwords, TOTP seeds and sessions exist, with no function yet that writes them: this step adds those to `ownrmm-db`, and a transaction for platform rows that appends to the platform's chain as `TenantTx::commit` does for a tenant's. It also chooses the cipher and holds the key for every *sealed* column (`docs/schema.md`, section 2). `TenantScope::for_operator` and `SuperAdminView::for_session` take an operator the caller has authenticated, and do not check a session's expiry.
  - Note (from `P0.4`): the permission table is section 10 of `docs/spec/multi-tenancy.md`, and the test that walks it is MT-80. It applies two readings the owner confirmed on 2026-12-10: Q-25 (what a technician may do beyond D-7's words) and Q-26 (step-up on more than D-14's five actions). An auditor does not read script output (Q-32). `docs/security.md` names GitHub's private vulnerability reporting as the way to report a vulnerability, and this step turns that repository setting on (Q-36).

- [ ] **P1.3 · Enrollment and the agent channel** · Track S · Depends on: P1.1
  - Spec: `docs/spec/protocol.md`.
  - [ ] An operator with the right role and a fresh step-up creates an enrollment token bound to one tenant and site, with an expiry and a use count. Only its hash is stored, and it is shown once.
  - [ ] `POST /v1/agent/enroll` takes a token and a public key, creates the device and spends one use. A spent token, an expired one and one for another site are all refused the same way.
  - [ ] The agent's WebSocket is authenticated by challenge-response against the device's stored key before any other frame is read. A revoked device is disconnected at once and cannot reconnect. One device holds one live connection.
  - [ ] Every frame is bounded in size and rate, a silent connection is closed on a timer, and each connection's queues have a stated capacity and a defined behaviour when full.
  - [ ] Presence is kept in memory and written to the database in batches, so 2,500 heartbeats a minute are not 2,500 writes.
  - Note (from `P1.1`): the agent's routes go in `agent_routes`, under `/v1/agent/`. The limiter and the four address rules of the protocol's section 16 exist (`Rule::ENROLL_REQUESTS`, `ENROLL_REFUSALS`, `CHANNEL_UPGRADES`, `HANDSHAKE_FAILURES`, with `Limiter::check` to count and `peek` to ask): this step adds a limiter for each to `AppState` and applies it on its route, the enrollment limit before the body is read (PR-32). The agent listener already refuses a declared body over 8 KiB, answers every refusal as `{"error": ...}` through `Refusal`, and serves each connection with upgrades allowed, ending it gracefully on shutdown; the channel must send `bye` and close with `1012` there (PR-118). axum is built without its `ws` feature: choose the WebSocket crate and pin it first.
  - Note (from `P0.6`): already in `ownrmm-db`: `TenantScope::for_enrollment_token` and `for_device` (MT-38, MT-39), `TenantTx::insert_device`, which returns `false` without aborting the transaction when a key is taken, and `cross_tenant::presence_flush` with `take_presence_epoch`. Still to add there: locking a token's row and the checks of PR-35 to PR-37 in their order, spending a use, revoking a device, and what `hello` stores.

- [ ] **P1.4 · Jobs and script runs** · Track S · Depends on: P1.3
  - [ ] A script library with versions, typed parameters, operating-system filters, a timeout and an output cap. A run is a job row that moves through queued, sent, acknowledged, running and finished, each change recorded with its time.
  - [ ] A job for an offline device waits and is delivered on reconnect until it expires. No job runs twice, proven by a test that drops the connection at every stage.
  - [ ] Output streams to the operator as it arrives and is stored up to the cap (Q-11). Flow control is decoupled between the two legs: the agent drains child output smoothly into the server's bounded buffer (up to the cap), and backpressure or drop-to-catchup applies only on the server-to-browser leg so a slow, backgrounded or disconnected browser tab can never stall an endpoint script.
  - [ ] An ad-hoc script needs step-up. The audit entry holds the script's SHA-256, its parameters, the target, the exit code and the hash of the stored output.
  - Note (from `P1.1`): a request to upgrade on the operator API must carry the operator origin, or the guard refuses it (TM-27), so a browser's live-output socket is already safe from another site's page. Whatever streams to the browser is a route in `operator_routes` like any other.
  - Note (from `P0.6`): `jobs` and `job_output` exist with every state of PR-77 and PR-139, and `TenantTx` can queue a job, claim a device's queued jobs four at a time, and expire one; `cross_tenant::due_job_expiry` is the sweep. Still to add: the library's functions, every other state change, storing output, and sealing a secret parameter into `secret_env_sealed`. A claim is written as a materialized CTE (MT-93): keep it so.
  - Note (from `P0.4`): on Windows a script's parameters reach PowerShell and `cmd` through the environment only, never the command line (PR-135), so the library's typed parameters are named as environment variables. The job states the server keeps are PR-139, and the hash in the audit entry is the server's own (PR-129). A parameter that a script declares as secret is recorded in the audit entry by name only, with no value and no hash (Q-29, TM-50). How a job marks one is PR-144 (`secret_env`), which also says when the server erases the value: when the job is acknowledged, when any frame about it is accepted, or when it reaches a final state, with expiry recorded within 5 minutes. PR-139 gained a server-side `cancelled` state for a job cancelled before it was acknowledged, and PR-75 now defines *acknowledged*.

- [ ] **P1.5 · The agent core** · Track A · Depends on: P0.5
  - [ ] `ownrmm-agent-core` holds the agent's loop with every operating-system call behind a trait, and a simulated driver, so the whole loop is tested on any machine without privilege.
  - [ ] Transport: rustls, TLS 1.3 only, compiled-in roots, an optional pinned server key and an optional HTTP proxy. The machine's trust store is never consulted. A failed handshake says why in the local log: a wrong clock, an intercepting proxy, a wrong pin (R-7).
  - [ ] The TLS crypto provider (`aws-lc-rs` or `ring`) is chosen by building the agent with each for every target in CI, with the C runtime linked statically on Windows, and the choice and its reasons are recorded as a settled decision (R-2).
  - [ ] Identity: the key is generated on first run and never leaves the machine. Enrollment, the handshake and re-enrollment after revocation are tested against a real server.
  - [ ] Reconnection uses jittered exponential backoff with a cap and survives the server's address changing. A test with a thousand simulated agents shows a server restart does not bring them all back in the same second.
  - [ ] An offline cache, written atomically, holds the last policy and any unsent results. A power cut in the middle of a write leaves the previous file intact.
  - [ ] The agent's memory and CPU at idle are measured and recorded, and a budget is set from the measurement.
  - Note (from `P0.5`): the frames, the handshake and the limits are in `ownrmm-proto`; `SigningKey::from_seed` takes 32 bytes that this crate draws from the operating system's random source, since the pure crates reach none. PR-144, item 4, says where an accepted job's parameters are kept until it starts (one file in the job's directory, durable before the journal write, deleted when the process is created) and that a job without that file ends `failed_to_start`.
  - Note (from `P0.4`): the journal and its rules are what make a job run at most once (PR-73 to PR-81, PR-136, PR-137, PR-141); the threat model's TM-15 says what the tests must kill and lose to prove it. The agent's own time limits are PR-127 and PR-131.

- [ ] **P1.6 · The Windows agent** · Track A · Depends on: P1.5
  - [ ] A Windows service under `LocalSystem` with install, start, stop, uninstall and restart-on-failure. Its program, configuration and key are writable only by `SYSTEM` and Administrators; the key is readable by `SYSTEM` alone and protected with DPAPI; the service path is quoted; nothing is loaded from a directory a standard user can write.
  - [ ] Inventory: hostname, OS edition and build, CPU, memory, disks with SMART health, BitLocker state, network adapters and addresses, installed software, services, local administrators, uptime and pending reboot, with the capability flags of D-9.
  - [ ] Scripts: PowerShell and CMD, with a timeout that ends the whole process tree, an output cap (continuing to drain stdout/stderr past the cap while discarding excess bytes so a chatty child process never deadlocks on a full Windows pipe), the exit code and live streaming. Parameters are passed as data and never spliced into a command line.
  - [ ] A scripted install takes the server address and an enrollment token and enrolls. (The MSI comes at `P4.4`.)
  - [ ] The release build links the C runtime statically (`+crt-static`), and a CI check of the PE import table fails on any C runtime DLL (`vcruntime*.dll`, `ucrtbase.dll`, `msvcr*.dll`) (R-2).
  - [ ] Verified on Windows 10, Windows 11 and Windows Server 2019 or later lab machines as well as CI's Windows runners, with what Defender said about the unsigned build recorded (R-3).
  - Note (from `P0.2`): CI already builds both Windows targets and reads each executable's processor with `scripts/pe-machine.sh`. That script reads the header only; the import-table check needs a real PE reader, for example `llvm-readobj` from the pinned toolchain's `llvm-tools` component. `windows-latest` is Windows Server 2025 (2026-12-10).

- [ ] **P1.8 · The operator console** · Track W · Depends on: P1.2 (and the generated types from P0.5)
  - [ ] Sign-in with a passkey, or a password and TOTP; a tenant and site switcher; a live fleet table; a device page; the script library with a run and its live output; and the audit log.
  - [ ] Search a tenant's reported software by name and installed version. Results show device, site and inventory time. A two-tenant fixture includes identical product names, two versions and a device awaiting its first inventory. The device view also shows last-observed services while the device is offline.
  - [ ] An authorized operator can close the browser after starting a read-only library diagnostic and return to its version, target, status and permitted output. Exercise an offline queue, a completed run, a failed or expired run, and a lost result (PR-139). An auditor sees the audit record with the output hash where available and cannot read output (MT-88).
  - [ ] Dark and light themes from one set of tokens, documented in `docs/design.md` and shown on a `/style` page for the owner to review.
  - [ ] A strict Content-Security-Policy with no inline script or style, checked by the build, and no request to any other origin.
  - [ ] Anything that came from an endpoint (a hostname, a software name, script output) is rendered as text and can never become markup.
  - [ ] Every page passes `@axe-core/playwright` at WCAG 2.2 AA in both themes and works by keyboard alone. Browser tests cover each flow and fail on any console error.
  - [ ] A step-up prompt appears wherever the server demands one, and an operator is never shown a control their role cannot use.
  - Note (from `P1.1`): the server does not serve the console's files, and answers nothing without the proxy's two headers. A developer's browser therefore needs one local origin that serves `web/build` (or Vite) and forwards `/api/*` and `/healthz` to the operator listener with `x-ownrmm-proxy` and `x-ownrmm-client-address` added: extend `web/scripts/serve-build.js` or Vite's proxy to do it, and set `OWNRMM_OPERATOR_ORIGIN` to that origin (`http://localhost:<port>` is accepted). The console's policy is `connect-src 'self'`, so the API must be same-origin in every setting.

- [ ] **P1.9 · The first deploy** · Track O · Depends on: P1.4, P1.8 · **Owner gate:** the hostnames and their DNS records (Q-2, Q-19), and any change to a shared service on the host (Q-7)
  - [ ] The host's platform contract is re-read first and wins where this step differs. The release path, the configuration directory and the ports come from the contract and from what `ss -ltn` and `/etc/caddy/sites` show free. (The plan guessed `4330` and `4331`; `4330` was already in use on 2026-12-09.)
  - [ ] The database is provisioned by the host's own tool with owner, web and migration roles, and migrations run as the migration role.
  - [ ] `ownrmm-server` runs as a sandboxed systemd unit with hard memory and CPU limits (Q-15), listening on loopback only.
  - [ ] In Caddy, the agent hostname forwards `/v1/agent/*` and nothing else, with its own rate-limit zones. The operator hostname answers only from the tailnet, checked from an address outside it. Both send the security headers on `200` and `304` responses alike.
  - [ ] `deploy/update.sh` follows the contract's flow, fix-forward with no rollback: build outside the deploy lock, then stage, dump the database, migrate, run a candidate, switch, verify that `/healthz` reports the commit, and record. Connected agents reconnect by themselves after the restart.
  - [ ] The instance is entered in the host's backup and its restore check passes, and every other site on the host is confirmed healthy afterwards.
  - [ ] A lab Windows 11 machine and a lab Windows 10 machine enroll against the live endpoint over the public internet. No production machine enrolls before `P6.4`.
  - Note (from `P1.1`): what the server needs from the host is in `docs/security.md`, section 9, and `AGENTS.md`, section 10. The unit's root-only environment file holds `OWNRMM_DATABASE_URL`, the two listen addresses, `OWNRMM_OPERATOR_ORIGIN` and two proxy secrets that Caddy must also read without other accounts being able to. Caddy sets `x-ownrmm-proxy` and `x-ownrmm-client-address` on what it forwards, replacing a client's own, and closes idle connections to the server in under 60 seconds. `/healthz` exists on the operator listener only, so the candidate check asks that port with the two headers, and proves the agent listener is up by its `404`. Build with `OWNRMM_REVISION` set to the commit, and migrate with `ownrmm-server migrate` and `OWNRMM_MIGRATION_DATABASE_URL`. Decide Q-42 (marks or a Unix socket) from the contract before the first deploy.
  - Note (from `P0.4`): TM-48 (`P1.1` built the server's side: a request without the proxy's mark is refused) is proved here, from another unprivileged account on the host. A pinned server key is safe only if the proxy keeps its key across renewals and agents carry two pins (threat model, section 6, item 13); check what the host's Caddy does before any agent is given a pin.
  - Note (owner, 2026-12-10): the hostnames are `rmm-agent.<business domain>` and `rmm.<business domain>` (Q-34), and the pool is 10 or fewer (Q-15). If the host's Caddy lacks the Cloudflare DNS module, change nothing on Caddy and stop for the owner (Q-35).

- [ ] **P1.10 · The lab walkthrough** · Track O · Depends on: P1.9 · **Owner gate:** inviting anyone outside the owner's own team to follow it (Q-43)
  - [ ] A lab-only guide under `docs/`, using synthetic tenants and disposable VMs, goes from setup to first inventory, a harmless diagnostic and its audit entry, and then uninstalls the test agent. It gives a specific diagnosis for one deliberately mismatched TLS hostname.
  - [ ] A session that did not write the guide, started fresh with the guide and the lab's access details and nothing else, follows it from start to finish on lab VMs reset to their checkpoints. Its time to first inventory and every place it had to guess are recorded, and the guide is corrected for each.
  - [ ] A person who did not write the guide follows it the same way: the owner, or an outside evaluator once the owner has approved inviting one (Q-43). Their time to first inventory, where they needed help, and the one missing capability they name are recorded as [the research note](docs/community-priorities.md#what-could-change-the-ranking) asks. This criterion waits on a person: it keeps the step open and blocks nothing in Phase 2.
  - Note (owner, 2026-12-10): this was one criterion of `P1.9`, split out so that the first deploy and the first usable milestone do not wait on a person's time. The first two criteria are a session's to finish; the third is not. Only lab machines enroll against the owner's instance (`AGENTS.md`, section 10), so an outside evaluator needs an instance of their own, and the first supported way to install one is `P5.3`'s kit.

## Phase 2 · Defender and alerting

The reason the owner's fleet has an RMM at all: Defender hardened, kept hardened, and reported on.

- [ ] **P2.1 · `ownrmm-policy`: the cascade and the diff** · Track P · Depends on: P0.5
  - Spec: `docs/spec/multi-tenancy.md` (the cascade) and `docs/spec/defender-baseline.md`.
  - [ ] A pure crate. Given the policies at each level it compiles one device's effective policy, with the level that set each value. Given desired and actual state it returns a typed diff.
  - [ ] The compiled document is versioned and reproducible byte for byte, so its hash identifies it.
  - [ ] Unit and property tests cover every merge rule in the spec, including lists that add up across levels (exclusions) and values a lower level may not weaken.
  - [ ] A setting that a device's capabilities rule out compiles to not applicable, with the reason, and never to an error.
  - Note (from `P0.4`): the merge is defined as a fold in MT-85, and its tests are MT-81. The compiled document always carries every setting's value; "not applicable" is judged by the server for display and by the agent for enforcement, and never changes the document (MT-59). The Defender family's settings, kinds and built-in values are section 4 of the baseline.

- [ ] **P2.2 · Defender on Windows 10, 11 and Server** · Track A · Depends on: P2.1, P1.6
  - Spec: `docs/spec/defender-baseline.md`.
  - [ ] Reads and writes every setting in the baseline through the interface the spec names for it: real-time, behaviour, IOAV and script scanning; network protection; PUA protection; cloud protection with its block level and timeout; and every attack surface reduction rule in each of its modes, with per-rule exclusions.
  - [ ] Reads Tamper Protection and never tries to change it. Reports signature age and alerts past 48 hours. Reports the exclusions present and flags any that policy does not allow.
  - [ ] After every write it reads the value back. A value that will not hold because Tamper Protection, Group Policy, an MDM or another antivirus owns it is reported once as managed elsewhere, with what owns it, and is not retried in a loop (R-4).
  - [ ] Verified on Windows 10, Windows 11 and Windows Server lab machines, including one with Tamper Protection on and one with a conflicting Group Policy.
  - Note (from `P0.4`): Microsoft's documentation leaves thirteen things open, listed in section 11 of the spec. Establish each on the lab machines and record it in the spec before writing the code that depends on it, starting with which settings the WMI `Set` method accepts (DF-7). Per-rule exclusions are stored and not applied in 1.0 unless this step verifies a supported local way (Q-28). Network protection and PUA protection start in `audit` (Q-30), and a server is left alone until its primary antivirus is declared (Q-31).

- [ ] **P2.3 · Third-party antivirus and the Defender handover** · Track A · Depends on: P2.2
  - [ ] The agent reports every antivirus registered with Windows Security Center and its state, and whether Defender is active, passive or off. While another antivirus owns protection, Defender policy is reported as `docs/spec/defender-baseline.md` says, never as drift.
  - [ ] When that antivirus is removed and Defender becomes active, the agent applies the cached Defender policy within one drift interval and reports the change. Tested on a lab machine by installing and then removing a third-party antivirus (Q-22).
  - Note (from `P0.4`): the spec leaves a Windows Server alone until an operator declares which antivirus is primary there (`server_primary_antivirus`, DF-60), because the agent cannot see another product on a server. The handover is DF-45 to DF-49.

- [ ] **P2.4 · Offline enforcement** · Track A · Depends on: P2.2
  - [ ] The agent stores the compiled policy, checks for drift on the schedule the policy sets (15 to 60 minutes), and repairs it with no connection to the server. Results queue and upload on reconnect.
  - [ ] The cached policy is protected like the device key. A cache that fails its integrity check is discarded and reported, never applied.
  - [ ] A test cuts the network, changes a setting by hand, and sees it restored and later reported.

- [ ] **P2.5 · Policy editing and the compliance matrix** · Track S and W · Depends on: P2.1, P2.2
  - [ ] Operators edit policy at each level, see any device's effective policy with where each value came from, and preview what a change will alter before saving it. Weakening a Defender setting needs step-up (D-14).
  - [ ] One screen shows every tenant, site and device as compliant, drifting, failing or not applicable, with the desired and actual value of each field that differs. It stays responsive at 2,500 devices (measured).
  - [ ] Show the time of the last Defender observation and which authority controls a setting when known. Document when a report becomes stale. A fixture that resumes heartbeats without a fresh Defender report stays visibly stale and is excluded from the current compliant count.

- [ ] **P2.6 · Metrics, monitors and alerts** · Track S, A and W · Depends on: P1.6
  - Note (from `P0.6`): `metric_samples` and `metric_rollups` exist, partitioned by day and by month, and `cross_tenant::roll_partitions` makes and drops their partitions; the server must call it when it starts and once a day. Measured: about 23 GB at 2,500 devices, over half of it keys (`docs/schema.md`, section 8). Decide the tables' key before storing a sample: the default of Q-41 is the natural key with no `id`, which needs MT-84 reworded and a new migration. `alerts`, `alert_routes` and the delivery sweep (`cross_tenant::due_alert_delivery`) exist in their smallest form.
  - [ ] A 60-second heartbeat carries CPU, memory and disk figures. Storage is partitioned by time and old partitions are dropped on schedule (Q-12), with the table's size at 2,500 devices worked out in `docs/schema.md`.
  - [ ] Monitors (disk space, a service's state, event log matches, an unexpected local administrator, signature age, pending reboot) raise alerts that are deduplicated, suppressed while flapping, and acknowledged by an operator.
  - [ ] Alerts route per tenant to SMTP, JSON webhooks, Discord, Slack, ntfy and Pushover. Each channel has a test button, its secrets are stored encrypted, and a webhook cannot be pointed at the server's own network.
  - [ ] Group simultaneous device-offline notifications within one tenant and site. A test drops ten monitored devices, checks one site notification with all ten devices still inspectable, then restores nine and verifies the remaining device stays visible. Describe the observed connectivity loss without guessing its cause.
  - [ ] Document a versioned webhook payload with tenant scope, incident ID, event ID and state. A test receiver opens one synthetic ticket and closes it on recovery, including a retried delivery of each event. The same outage at a second tenant has its own incident.

- [ ] **P2.7 · Schedules and triggered remediations** · Track S and W · Depends on: P1.4, P2.6
  - Note (from `P0.6`): the table of rules does not exist yet. This step creates it (tenant-owned: the three places `AGENTS.md` section 8 names), adds the foreign key from `jobs.rule_id`, and adds its sweep, `app.x_due_schedules`, to the spec's section 7 first (MT-36, MT-93).
  - Note (from `P0.5`): a schedule or trigger cannot carry a secret parameter in 1.0 unless the owner decides otherwise (Q-39; PR-144, item 6).
  - [ ] A library script runs on a schedule, on enrollment (an onboarding bundle), or when a monitor fails, with a limit on how often a trigger may fire so that a remediation cannot loop.
  - [ ] Every automatic run is attributed in the audit log to its rule and to the operator who created the rule.

## Phase 3 · Windows Update

- [ ] **P3.1 · The Windows Update Agent driver** · Track A · Depends on: P1.6
  - [ ] Search, download and install through the WUA COM interfaces (`IUpdateSession`, `IUpdateSearcher`, `IUpdateDownloader`, `IUpdateInstaller`) on a dedicated COM thread, with timeouts and cancellation, never blocking the agent's loop (R-8).
  - [ ] Reports each update's KB, title, categories, severity, size and state, and whether a reboot is pending. Reports where updates come from (Microsoft Update or WSUS) and does not fight a WSUS or Group Policy configuration.
  - [ ] Verified on Windows 10, Windows 11 and Windows Server lab machines, including a failed install and a reboot in the middle of one.

- [ ] **P3.2 · Rings, approvals, windows and reboots** · Track P, S and A · Depends on: P3.1, P2.1
  - Spec: `docs/spec/patching.md`, written first.
  - [ ] Rings `Canary` (+0 days), `Standard` (+7) and `Critical` (+14, or manual approval) defer an update from its release date. Categories can be included or excluded, and a KB can be approved, declined or held at any level of the cascade.
  - [ ] Maintenance windows are in the device's local time and survive a daylight-saving change (tested). Nothing installs outside a window unless an operator says so.
  - [ ] Reboot policy is one of suppress, notify with snooze, or only inside a window. A test shows a signed-in user is never rebooted without the notice the policy promises.
  - [ ] It works offline from the cached policy, as Defender does (`P2.4`).
  - [ ] Planned patch maintenance can silence expected reboot-related availability notifications for the selected devices until the window ends. Keep their event history. A lab test verifies that an unrelated security alert is still delivered and a device still unavailable after the window alerts again.

- [ ] **P3.3 · Patch compliance and exports** · Track S and W · Depends on: P3.2
  - [ ] A dashboard of patch state by tenant, site, ring and device, a fleet-wide pending-reboot view, and each device's history.
  - [ ] CSV and PDF exports for an insurer or an auditor, generated on the server with no outside service, stating the date, the scope and the policy in force.
  - [ ] Show the last successful Windows scan, latest attempt and reason, effective ring and next eligible window where known. Test a verified installation, failed scan, pending reboot, missed window and a stale or never-scanned laptop. The dashboard and both exports reconcile to the same scoped device total for the same snapshot, with stale and unknown devices counted separately from verified compliance.
  - [ ] A device whose Windows release is past the end of Microsoft's servicing is shown as such and never as fully patched.

## Phase 4 · Remote support, backups and signed distribution

- [ ] **P4.1 · The RustDesk bridge** · Track A, S and W · Depends on: P1.6, P2.6
  - [ ] The agent reports the RustDesk ID, service state and version, and the configured server and its public key. A monitor fails when they differ from the tenant's own relay.
  - [ ] Every device row and page has a Connect action that opens `rustdesk://<id>` and writes an audit entry. No RustDesk password or permanent credential is stored on the server.
  - [ ] In the lab, show a technician the last reported service and relay state before connecting. Exercise a healthy device, a stopped service and a relay mismatch. The latter two explain what needs attention. The audit entry identifies a launch request and only reports a completed connection if there is independent session evidence.
  - [ ] Deploy or repair downloads the installer from the source the tenant configures and installs it only after its SHA-256, its Authenticode signature and its signer match pinned values.
  - [ ] OwnRMM contains no RustDesk code and redistributes no RustDesk binary ([AGENTS.md](AGENTS.md#12-repository-boundaries)).

- [ ] **P4.2 · Backup monitors** · Track A, S and W · Depends on: P2.6
  - [ ] Duplicati: each job's last run, result, duration and last error, read on the machine. No passphrase or storage key ever reaches the server.
  - [ ] An optional Backblaze B2 freshness check, using a read-only key scoped to one bucket and stored encrypted.
  - [ ] Backup state appears beside patch and Defender state and feeds the same alerts.
  - [ ] Show the source and time of the last Duplicati result and of the optional B2 observation separately. Test a failed job with a recent object, a successful but overdue job, and a device with no report. A backup monitor labels recovery as untested unless a restore has actually been verified.

- [ ] **P4.3 · The interactive shell** · Track A, S and W · Depends on: P1.4
  - [ ] ConPTY on every supported Windows (D-26), and a POSIX PTY in Phase 5, behind one trait.
  - [ ] Opening a session needs the role and a fresh step-up. A session has an idle timeout and a hard maximum, ends when the operator's session ends, and is recorded in the audit log as Q-11 decides.
  - [ ] The browser terminal works under the strict policy (Q-13), and by keyboard and screen reader as far as a terminal can.
  - Note (from `P0.4`): in a tenant with signed-script mode, a terminal the server opens is code the server runs. The threat model's TM-18 requires that it be refused there unless it carries an operator's signature, or signed-script mode protects nothing. Design the terminal's opening frame with `P4.6` in mind.

- [ ] **P4.4 · The installer and code signing** · Track A and O · Depends on: P1.6 · **Owner gate:** the signing account and its cost (Q-3)
  - [ ] A WiX MSI that installs silently with the server address and enrollment token as properties, upgrades in place and uninstalls cleanly. The token is not left in the MSI's log or in the registry.
  - [ ] The agent and the MSI are Authenticode-signed and timestamped in CI through the owner's signing account. The workflow can sign only from `main`, and its credentials can do nothing but sign.
  - [ ] A fresh Windows 10 and a fresh Windows 11 machine install it with Defender and SmartScreen on, and what each says is recorded (R-3).
  - Note (from `P0.2`): `scripts/check-workflows.sh` refuses every secret in a workflow. The signing job is the one exception: name it in that check (that job only, and only on `main`) in the commit that adds it, with a test.

- [ ] **P4.5 · Signed self-update** · Track A, S and O · Depends on: P4.4 · **Owner gate:** the release key (Q-9)
  - [ ] `ownrmm-cli` signs a release manifest with no database and no network, because it runs on the offline machine. The agent accepts an update only if the manifest verifies against its compiled-in key, names its target, is newer than what is installed, and the download matches the manifest's SHA-256.
  - [ ] A server that offers a manifest signed by any other key, or a genuine old one, is refused, and the refusal is reported. This is tested against a test server made deliberately malicious.
  - [ ] Updates roll out by ring (Q-16). The new version must check in healthy before the old one is removed; if it does not, the agent goes back to the old version by itself. A test ships a build that cannot connect, and every test agent recovers (R-5).
  - [ ] The key's creation, storage, backup and use are written in `docs/release-signing.md` and carried out by the owner.
  - Note (from `P0.5`): `ownrmm_proto::manifest` signs and verifies a manifest already, with the checks of PR-100 in order. `RELEASE_PUBLIC_KEYS` there is empty, so a build accepts no update until this step adds the owner's public keys (one to three, Q-27); the development key is trusted only with the `dev-release-key` feature, and CI must check that a release build of the agent does not enable it (PR-98).
  - Note (from `P0.4`): the manifest and the agent's checks are PR-97 to PR-103, PR-130 and PR-142. Two things are this step's to settle: how the owner knows that the file whose hash he signs was built from the source he reviewed (threat model, TM-46), and how the two release keys the owner decided on are made and kept apart (Q-27).

- [ ] **P4.6 · Signed-script mode** · Track P, A and S · Depends on: P1.4, P4.5
  - [ ] A tenant can require that every script carry an operator's Ed25519 signature. The agent verifies it against keys it trusts independently of the server (Q-10) and refuses anything else, an ad-hoc script included.
  - [ ] With the mode on, a test server that tries to run an unsigned or altered script on an endpoint fails.

## Phase 5 · macOS, Linux and the public kit

- [ ] **P5.1 · The macOS agent** · Track A · Depends on: P1.5 · **Owner gate:** an Apple Developer ID for signing and notarisation
  - [ ] A `launchd` daemon for arm64 and x64, with inventory, `zsh`, `bash` and `osascript` scripts, and a POSIX PTY shell.
  - [ ] Compliance for FileVault, Gatekeeper, SIP, XProtect and the firewall; `softwareupdate` and Homebrew inventory and updates under the same ring model.
  - [ ] RustDesk, Duplicati and Time Machine monitors, and a signed, notarised `.pkg`.
  - Note (owner, 2026-12-10): the owner already has an Apple Developer ID and makes signing available when this step is reached (Q-37). Build and test unsigned until then.

- [ ] **P5.2 · The Linux agent** · Track A · Depends on: P1.5
  - [ ] A systemd service for x64 and arm64, with inventory, `bash`, `sh` and `python3` scripts, and a POSIX PTY shell.
  - [ ] Package updates through `apt`, `dnf`, `pacman` and `zypper`, and posture for the firewall (UFW, nftables), SSH and automatic updates.
  - [ ] RustDesk, Duplicati, restic and systemd-unit monitors; a `.deb`, an `.rpm` and a tarball built in CI, with the distributions tested listed in `docs/` (Q-18).

- [ ] **P5.3 · The self-hosting kit** · Track O · Depends on: P1.9
  - Note (from `P1.1`): the server refuses to start unless both listen addresses are loopback (TM-47), which two containers cannot give it. This step adds an explicit setting for a listener on the kit's private network, keeps the proxy's marks required there, and says in `docs/security.md` what then stands between the network and the listeners.
  - Note (from `P0.6`): the kit must provision the three roles, schema `app` and the owner's default privileges as the host does; `crates/ownrmm-db/provision/` is that recipe, written for test databases with throwaway passwords. The migrations rely on the role names being `<database>_owner`, `_web` and `_migration` (MT-18). The server reaches PostgreSQL without TLS (Q-40), so the kit keeps the database on its private network.
  - [ ] `deploy/docker/` brings up `ownrmm-server`, `postgres:18` and Caddy with one command from a copied `.env.example`. A new operator reaches a working console in about a minute on a clean machine, timed and recorded.
  - [ ] `./doctor.sh` checks ports, DNS, certificates, the database and the clock, before and after.
  - [ ] Outside a private network the admin origin is public, so the kit's defaults are passkeys, or a password with TOTP, sign-in rate limits, and no default credential of any kind.
  - [ ] `docs/self-hosting.md` covers Docker and bare-metal systemd with Caddy, upgrades, backups and a restore.
  - [ ] On an isolated lab host, follow the public guide to upgrade an instance and restore its backup into a fresh instance. Verify tenant visibility and compare the restored audit head with the off-host anchor for that backup. Reapply a lab revocation made since the backup before reopening the listener and verify the device stays revoked (threat model, section 6, item 12). Record elapsed time and prerequisites. Exercise core sign-in and inventory with project-operated services unreachable and without a project account.

- [ ] **P5.4 · OpenID Connect sign-in** · Track S and W · Depends on: P1.2
  - [ ] The authorisation-code flow with PKCE (`S256`), signed `state`, `nonce`, and signature verification against the provider's keys, tested against a local stub and documented for Google, Microsoft Entra, Authentik and Keycloak.
  - [ ] A high-risk action still needs a local step-up after an OpenID Connect sign-in.

- [ ] **P5.5 · The documentation site** · Track W · Depends on: P0.7, P5.3
  - [ ] `ownrmm.com` carries the install guide for each operating system, the self-hosting guide, the architecture and the security document, generated from `docs/` so that there is one copy.
  - [ ] No tracker and no third-party request. If a demo is shown, its data is synthetic and says so.
  - [ ] An evaluator can find the supported releases and platforms, instructions to verify a signed release, the public security advisories, private reporting channel and a way to contribute a redacted lab reproduction. Verify each path from the published guide.

## Phase 6 · Proof and 1.0

- [ ] **P6.1 · The load and resilience proof** · Track O and S · Depends on: Phases 1 to 4
  - [ ] A load generator speaks the real protocol as 2,500 agents (real handshakes, heartbeats, inventory, and jobs with output) against a staging instance on the host for at least 30 minutes.
  - [ ] `docs/load-test.md` records the command, the host's load and the unit's limits, and the results: p99 heartbeat and job-dispatch latency, zero lost or duplicated jobs, and memory and CPU inside the limits (D-25).
  - [ ] A reconnect storm: every agent is dropped at once and the server's address changes, as it does when the host's dynamic DNS moves. All reconnect within a stated time and the server stays up.
  - [ ] A server restart in the middle of the run loses no job. If the host cannot reach the target, the measured ceiling is recorded and the owner decides (R-9).

- [ ] **P6.2 · The security audit** · Track O, with fixes in every track · Depends on: Phases 1 to 5
  - [ ] An adversarial review, made by sessions other than the ones that built each part, covers tenant isolation, enrollment abuse, command and argument injection, the Windows service's files and permissions, WebSocket authentication, sessions and step-up, the update path, the Content-Security-Policy, the CI pipeline and a dependency audit.
  - [ ] `docs/security-review.md` lists every finding as fixed, or as accepted by the owner with the reason. The threat model's table is re-checked line by line against the code.

- [ ] **P6.3 · Backups, a restore drill and observability** · Track O · Depends on: P1.9
  - Note (from `P0.6`): `ownrmm-cli audit verify` verifies every chain as the migration role and prints each chain's head, which is what the anchor of Q-17 is compared with. It reads its connection string from `OWNRMM_MIGRATION_DATABASE_URL`; the host's `migration.env` calls the same value `DATABASE_URL`.
  - [ ] Structured logs, metrics on loopback, and an alert when the service is down that travels by a path OwnRMM itself is not part of.
  - [ ] Nightly backups through the host's system, and a restore drill into a scratch database that verifies the audit chain end to end, with its time recorded. The chain's head is anchored off the host (Q-17).
  - [ ] A written runbook for the worst day, a compromised server: how to revoke every device, rotate what can be rotated, and re-enroll the fleet.

- [ ] **P6.4 · The shadow run** · Track O · Depends on: P6.1, P6.2, P6.3, P4.4, P4.5 · **Owner gate:** enrolling production machines
  - [ ] OwnRMM is deployed beside Datto RMM across the owner's real fleet, canary ring first, for 30 to 60 days that include a full Patch Tuesday cycle.
  - [ ] Each week its patch state, Defender state, RustDesk and backup checks are compared with what Datto RMM reports, and every difference is explained in `docs/shadow-run.md`.
  - [ ] No machine lost its agent, was rebooted against policy, or was left less protected than before.

- [ ] **P6.5 · Decommission and `v1.0.0`** · Track O · Depends on: P6.4 · **Owner gate:** cancelling Datto RMM and Kaseya, the tag and the release notes
  - [ ] The owner removes the old agents and cancels the subscriptions.
  - [ ] Every machine that ran Datto's antivirus shows Defender active and compliant with its policy within one drift interval of that antivirus being removed (Q-22).
  - [ ] `README.md`, `CONTRIBUTING.md` and `docs/` describe what shipped, the [release checklist](#10-release-checklist) is fully ticked, and `v1.0.0` is tagged and its notes published with the owner's approval.

## After 1.0

Nothing is scheduled after 1.0. These are ideas that came up during the plan review, kept here so that they are not lost. None is a decision, and each becomes a phase with steps and criteria only if the owner opens it.

- A second operator's approval before any action that touches a whole tenant or the whole fleet.
- Device keys held in the TPM where a machine has one.
- Commands signed by the operator's passkey itself, so that step-up is verified on the endpoint and not only by the server.
- Patching of third-party Windows applications is the first expansion to investigate. Collect the packages and update channels that block adoption and the expected handling of running applications, exceptions and failed installs before committing to a catalog. Searching reported names and versions is planned for `P1.8`.
- Monitoring of network devices.

When you find work you are not doing now, add it here or as a step, never only in chat or a commit message.

---

## Handoff log

Newest first. Keep three entries (3–5 short bullets each) and move older ones to `docs/build-history.md`, at its marker line.

**2026-12-10 · The lab walkthrough became `P1.10`, and outside trials became an owner gate (docs only; nothing to deploy).**

- **Split, with the owner's approval:** the walkthrough criterion that the roadmap review added to `P1.9` is now its own step, `P1.10`. It needed someone who did not write the guide, so `P1.9` and the first usable milestone would have waited on a person.
- **Who follows the guide:** a fresh session first, which a session can finish, and then a person, which keeps `P1.10` open and blocks nothing in Phase 2.
- **Q-43, decided:** inviting anyone outside the owner's own team before 1.0 is an owner gate, because until `P4.4` and `P6.2` the agent is unsigned, unaudited and runs as `SYSTEM`. An evaluator uses an instance of their own.
- **Marked unverified:** `docs/community-priorities.md` now says its figures and links have not been checked a second time against their sources.
- **Next:** unchanged. `P1.2`, with `P1.5` ready beside it.

**2026-12-10 · `P1.1` finished: the server skeleton and its security baseline (pushed; nothing to deploy: the server has no host yet, `P1.9`, and the site still waits on DNS).**

- **Built:** `ownrmm-server serve` and `migrate`. Two loopback listeners, each with a router built from its own table of routes, so the agent listener answers `404` to every operator route. One guard before every handler: the proxy's mark, the client address the proxy wrote, a rate limit keyed by its salted hash, `Origin` on unsafe methods and upgrades, and the body's size. `GET /healthz` from a real query, `503` when the database does not answer. Bounded connections and headers, a graceful shutdown, JSON logs that hold nothing a request sent. The step is in `docs/build-history.md`.
- **Proven on real sockets,** as the proxy and as everything that is not the proxy, and against the built program with signals: 56 tests. Each of nine controls was broken on purpose and a test failed every time. One test found a real fault first: connections outlived a shutdown whose drain time had run out.
- **Chosen here, within the plan** (`docs/security.md` states each; `AGENTS.md`, section 8, "The server"): the proxy proves itself with a secret header, one for each listener; settings come from the environment under `OWNRMM_` names, never `DATABASE_URL`; the server starts whether or not the database is up; `/healthz` is the operator listener's alone; the server drives hyper itself and takes axum without its JSON extractor; no static files are served by the server. The license ledger had thirteen crates filed under tests that sqlx links into the server; they are moved.
- **For the owner, none blocking:** Q-42 (the proxy's proof: the secret header as built, or a Unix socket that also stops a neighbour on the host from holding connections; default: as built, and `P1.9` proposes a socket if the host's contract allows one). Still open: the DNS for `ownrmm.com` (`P0.7`), and Q-39 to Q-41.
- **Next:** `P1.2` (operators, sessions, roles and step-up, Track S), with `P1.5` (the agent core, Track A) ready beside it. `P1.2`, `P1.3`, `P1.4`, `P1.8`, `P1.9` and `P5.3` each have a note "from `P1.1`".

**2026-12-10 · Community research and roadmap review.**

- Ranked seven operator needs in [the research notes](docs/community-priorities.md), with the surveys, field reports and limits of the evidence.
- Added acceptance cases to existing steps for stale compliance, job outcomes, inventory search, quiet alerts, remote support, backup evidence and independent installation and recovery.
- Put third-party Windows application patching first for post-1.0 investigation. The Windows lab walkthrough is the first opportunity to collect evidence from prospective operators.
