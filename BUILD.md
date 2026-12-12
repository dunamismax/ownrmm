# OwnRMM build tracker

What is left to build for OwnRMM 1.0 and on the road to 2.0, and where it stands. Start with **Now**, then read [AGENTS.md](AGENTS.md) for how to work. The [phase overview](#phase-overview) gives the order, and every open step has acceptance criteria that can be checked.

**Finished work is not kept here.** Once a step or phase is done and its record is complete, move it word for word to `docs/build-history.md`, along with older handoffs. Agents do not read that file during normal work: what still applies lives here, in [AGENTS.md](AGENTS.md) and in `docs/` (see [How to keep this file](#how-to-keep-this-file)).

**Jump to:** [Now](#now) · [The 1.0 product](#the-10-product) · [How to keep this file](#how-to-keep-this-file) · [Settled decisions](#settled-decisions) · [Known risks and fallbacks](#known-risks-and-fallbacks) · [Open questions](#open-questions) · [Phase overview](#phase-overview) · [Parallel tracks](#parallel-execution-tracks) · [Release checklist](#10-release-checklist) · [Phase 1](#phase-1--the-core-slice) · [Phase 2](#phase-2--defender-and-alerting) · [Phase 3](#phase-3--windows-update) · [Phase 4](#phase-4--remote-support-backups-and-signed-distribution) · [Phase 5](#phase-5--the-public-kit) · [Phase 6](#phase-6--proof-and-10) · [Road to 2.0](#road-to-20) · [2.0 checklist](#20-release-checklist) · [Handoff log](#handoff-log)

## Now

| | |
| --- | --- |
| **Current phase** | **Phase 1 · The core slice**, in progress: `P1.1` (the server's security baseline) and `P1.2a` (operators, sessions, roles and step-up, with a password and a TOTP code) are done. `P1.2` was split: passkeys and the routes that manage operators are `P1.2b`. Phase 0 closed on 2026-12-11, when `P0.7` put the site live at https://ownrmm.com. |
| **Next step** | `P1.2t` investigates the intermittent TM-25 test. A different reader can take `P1.2r` alongside it and Track O can take `P1.2f`. Land contract changes before consumers. |
| **In progress** | Reviewing the plan, specs and gate evidence. No implementation or lab work. |
| **Background run** | None. |
| **Community priorities** | The [operator research](docs/community-priorities.md) compares existing offerings and traces seven priorities to practitioner accounts and published evidence. At the Windows lab walkthrough (`P1.10`), record which task an evaluator could replace and where they stopped or needed help. Each outside invitation requires the owner's approval (Q-43). |
| **Waiting on the owner** | Phase 1 can proceed. Before lab work confirm Q-21 aliases, snapshots and host permissions privately. P1.9 needs Q-34 hostnames, the owner-staged zone credential, separate DNS approvals and a backup boundary for sealing keys. See Q-39 to Q-45 for existing defaults and Q-43 for invitations. |
| **Live site** | [ownrmm.com](https://ownrmm.com) and the host's current symlink both identify `917f96f` (checked 2026-12-12). The server is undeployed. [Site runbook](deploy/site/README.md) |
| **Host follow-up** | The 2026-12-12 backup recovered the site files but failed overall coverage, including two other projects. DDNS still runs `3997eb4` without the new site names. The owner previously requested the xrayservice `bea58d3` change. Resume in that project only after backup coverage, credential staging and current approval checks, since a host address change can strand the site. |
| **`main`** | The protocol and manifest checks, PostgreSQL tenant isolation, job queue and audit chains are built. The server has two guarded loopback listeners, with health and ten operator API routes covering sign-in, sessions, step-up, password changes, tenants, roles and audit logs. The CLI can bootstrap the first operator and verify the audit chains. The agent, policy engine and operator console are placeholders, and the static public site is live. |
| **Last updated** | 2026-12-12, plan review on `5d8b880`. The latest five runs passed, with only the path filter on the newest. Local Rust gate passed on repeat with PostgreSQL 18.7 after one TM-25 failure. |

## The 1.0 product

OwnRMM 1.0 is a remote monitoring and management platform that a small IT team hosts itself: one **Rust** server (`ownrmm-server`), one small native **Rust** agent (`ownrmm-agent`) on every managed computer, a static **SvelteKit 3 + Svelte 5** console, and **PostgreSQL 18** as the only thing that holds state. It manages Windows 10, 11 and Server for many tenants at once, each with its own sites, devices, policies, operators and audit trail.

An operator signs in with a passkey and sees every device of the tenants they may see, with what matters about each: inventory, disk and memory, pending reboots, patch state, Defender state, RustDesk and backups. They set policy once, at the level it belongs to (everyone, one tenant, one site, one ring, one device), and the agent holds each machine to it whether or not it can reach the server. Defender's protections and attack surface reduction rules are enforced, and an exclusion that policy did not allow raises an alert. Windows updates arrive in staged rings, inside maintenance windows, with reboots that never surprise the person at the desk. The operator runs a library script or opens a shell after a second proof of identity, and every such action is in an append-only log.

It is built so that each kind of compromise is contained. A stolen enrollment token cannot impersonate an enrolled machine. A stolen machine is only itself. A server that has been taken over still cannot ship an agent update, because updates are signed by a key that never touches a server, and a tenant that wants more can require every script to carry an operator's signature that the endpoint checks for itself.

1.0 is declared by proof, not by a feature count (D-23): 2,500 simulated agents held for at least 30 minutes on the host, a written security audit with every finding closed, and a 30 to 60 day run beside Datto RMM on the owner's real fleet through one Patch Tuesday, after which Datto RMM and Kaseya are cancelled.

**Not in 1.0:** the macOS and Linux agents, patching of third-party applications, monitoring of network devices, and everything else on the [road to 2.0](#road-to-20) (D-27). **Not in the plan at all, even for 2.0:** a remote desktop of its own (RustDesk does that, D-19), a ticketing or billing system of its own, mobile device management, a hosted service for other people's fleets, and an AI model hosted by OwnRMM.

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

Build on these; change one only with the owner's explicit approval, and record any change here. Every row comes from the owner's plan of 2026-12-10, except that the owner dropped Windows 7 the same day: D-1, D-9, D-10 and D-18 were reworded and D-26 added. On 2026-12-11 the owner moved the macOS and Linux agents out of 1.0 and decided the road to 2.0 (D-27): D-9 was reworded, and D-7, D-19 and D-23 each gained a sentence about 2.0. Where the plan review suggested a refinement, it is an [open question](#open-questions) with a proposed default, not a change to a row here.

| ID | Decision |
| --- | --- |
| D-1 | **An MIT, clean-room RMM with one edition.** OwnRMM is written from scratch, with no code from any other RMM or remote-support product, and released under the MIT License. There is no open core and no paid tier: multi-tenancy, roles, single sign-on and the audit log are in the one edition. Its first goal is to replace Datto RMM and Kaseya on the owner's own fleet of Windows 10 and 11 machines. Its second is to be a self-hosted RMM anyone can run and audit. |
| D-2 | **Two binaries and one database.** One server (`ownrmm-server`), one agent (`ownrmm-agent`), a static web console, and PostgreSQL 18 as the only stateful dependency. No Redis, NATS, Celery or other broker, and no Node process in production. |
| D-3 | **The server is Rust, one binary:** axum, tokio, sqlx and rustls, in a Cargo workspace of seven small crates (`ownrmm-proto`, `ownrmm-policy`, `ownrmm-db`, `ownrmm-server`, `ownrmm-agent-core`, `ownrmm-agent`, `ownrmm-cli`), so that each crate is one session's track and the compiler enforces the boundaries. |
| D-4 | **PostgreSQL 18 alone, through sqlx.** Queries are checked against the schema at compile time, with the offline metadata committed. Migrations are forward-only and expand-and-contract. The database has separate owner, web and migration roles, with tables in schema `app`. Jobs are a queue in the database (`FOR UPDATE SKIP LOCKED`), woken by `LISTEN`/`NOTIFY`. |
| D-5 | **Multi-tenant from the first migration.** Tenant, then site, then device. Every tenant-owned table carries `tenant_id` and references its parents through composite `(tenant_id, id)` foreign keys, so the database itself refuses to link one tenant's device to another tenant's policy or script. Every operator request resolves to a `TenantScope`, or to an explicit super-admin view, before any query runs. |
| D-6 | **Policy cascades, with provenance.** Global default, then tenant, then site, then ring or tag, then one device. The server compiles the effective policy for each device as a versioned, deterministic document that records which level set each value, and sends that document to the agent. |
| D-7 | **Four roles.** `super_admin` (every tenant, the global library, server settings), `tenant_admin` (everything inside assigned tenants), `technician` (see devices, run approved scripts, approve patches, start RustDesk, and open a shell where allowed), and `auditor` (read-only: compliance, patch state, inventory and the audit log). A technician may also reboot a machine and run RustDesk's verified installer (Q-25), and an auditor does not read script output (Q-32). From 2.0 (`P13.3`), custom roles made from rows of the permission table join the four built-in roles, which stay (D-27). |
| D-8 | **The console is static.** SvelteKit 3, Svelte 5, strict TypeScript 6 and Tailwind CSS 4, built with `@sveltejs/adapter-static`. Dark and light themes. A strict Content-Security-Policy (`script-src 'self'`, no inline script or style), no CDN, no third-party font and no analytics. WCAG 2.2 AA, checked by Playwright with axe-core. The public site in `site/` is prerendered and ships no JavaScript. |
| D-9 | **One agent codebase, with the operating system behind traits.** Windows 10, 11 and Server (D-26) are first-class from the start; macOS and Linux follow over the same protocol and the same traits after 1.0 (Phase 8). The agent reports what a machine can do (`conpty`, `defender_modern`, `security_center2`, `wua_com`, `ps_version`, `bitlocker`, `tpm`), and a policy that does not apply to a machine is marked not applicable, never an error. |
| D-10 | **The agent's transport is its own.** rustls with TLS 1.3 and root certificates compiled in, never the operating system's TLS stack or trust store, so the agent speaks the same TLS on every operating system and does not depend on what each machine's store holds. The server's key can be pinned. The channel is a WebSocket on port 443, outbound only: the agent never listens. It keeps a local cache so it can work offline. |
| D-11 | **Every device has its own identity, and agents share no secret.** An administrator creates a short-lived enrollment token bound to one tenant and site, single-use or with a quota. The agent generates an Ed25519 key pair on the machine, keeps the private key readable by `SYSTEM` alone and protected with DPAPI on Windows (`0600 root:root` elsewhere), and enrolls with its public key and the token. Every later connection is an Ed25519 challenge-response over TLS. A stolen token cannot impersonate an enrolled machine, and a machine can be revoked at once. |
| D-12 | **Agent updates are signed offline.** An Ed25519 release key that is kept off every server signs each release manifest (`version`, `target_triple`, `sha256`, `min_version`). The agent has the public key compiled in. A server that has been fully compromised cannot make an agent install anything. |
| D-13 | **Signed-script mode, per tenant.** A tenant can require that every script carry an operator's Ed25519 signature, which the agent verifies before running it, so that even a compromised server cannot run code on that tenant's machines. |
| D-14 | **Operator sign-in and step-up.** Passkeys (WebAuthn), Argon2id passwords with TOTP, and OpenID Connect (Google, Microsoft Entra, Authentik, Keycloak). A high-risk action needs a fresh WebAuthn or TOTP proof made in the last five minutes: an ad-hoc script, an interactive terminal, relaxing a Defender policy, uninstalling an agent, and creating an enrollment token. Step-up also covers the further actions of Q-26. |
| D-15 | **An append-only audit log.** Every sign-in, enrollment, policy change, script run (with the script's SHA-256, its parameters, the exit code and a hash of the bounded output), terminal session, reboot and RustDesk launch is written to `audit_events`, hash-chained (`prev_hash` into `entry_hash`), with `UPDATE` and `DELETE` revoked from the server's database role. A parameter that a script declares as secret is recorded by name only (Q-29). |
| D-16 | **Split origins.** Agents reach a public hostname that forwards only `/v1/agent/*`, with strict rate limits and no sign-in page or admin route. Operators use a separate hostname. On the owner's host that hostname answers only on the tailnet; in the public release it is protected by D-14. The project's own site, `ownrmm.com`, is separate again. |
| D-17 | **Defender is desired state, not a script.** A typed, versioned policy covers real-time, behaviour, IOAV and script scanning, network protection, PUA protection, cloud-delivered protection with its block level and timeout, and every attack surface reduction rule (disabled, audit, block or warn, with per-rule exclusions). The agent audits Tamper Protection, alerts when signatures are more than 48 hours old, compares local exclusions with the policy's allowlist and raises a high-severity alert on any other, and re-checks and repairs drift every 15 to 60 minutes from its cached policy, connected or not. Network protection and PUA protection start in `audit` (Q-30), per-rule exclusions are stored and not applied until a supported local way is verified (Q-28), and a Windows Server is left alone until its primary antivirus is declared (Q-31). |
| D-18 | **Windows Update through the Windows Update Agent's COM interface.** Rings: `Canary` (+0 days), `Standard` (+7) and `Critical` (+14, or manual approval). Controls by category, per-KB approve, decline and hold, maintenance windows in the device's local time, and reboot policy (suppress, notify with snooze, or only inside a window), with a fleet-wide pending-reboot view. |
| D-19 | **RustDesk and backups are integrated, not rebuilt.** OwnRMM discovers each machine's RustDesk ID, service state and relay, checks the relay against the tenant's own, offers a one-click `rustdesk://<id>` connect, and can install or repair RustDesk from an installer whose SHA-256 and Authenticode signature it has verified. It monitors Duplicati jobs locally, with no backup passphrase stored on the server, and can check a Backblaze B2 bucket for freshness. It builds no remote desktop of its own. 2.0 deepens the integration (`P10.3`) and still builds none (D-27). |
| D-20 | **Inventory, metrics and alerts.** Hardware and OS inventory including SMART health, BitLocker, installed software, services, network adapters, uptime, pending reboot and local administrators (with an alert on an unexpected new one). A 60-second heartbeat with CPU, memory and disk figures, kept for a bounded time. Alerts are deduplicated, suppressed while flapping, acknowledged, and routed per tenant by SMTP, JSON webhook, Discord, Slack, ntfy or Pushover. |
| D-21 | **Hosting.** The owner's instance runs on `ubuntu-vm` under that host's web platform contract, which wins where this file differs: Caddy in front, a sandboxed systemd unit with hard memory and CPU limits, the host's PostgreSQL 18 cluster, immutable releases switched by a `current` symlink under the deploy lock, and a place in the host's nightly backup and restore drill. Everyone else gets a Docker Compose kit (`ownrmm-server`, `postgres:18`, Caddy) with a `doctor.sh` preflight. |
| D-22 | **Windows builds are code-signed before broad deployment.** The agent executable and its MSI are Authenticode-signed in CI. Unsigned or test-signed builds are for lab machines only (Q-3). |
| D-23 | **1.0 is proven.** A load test of 2,500 concurrent agents for at least 30 minutes on the host, inside the unit's limits, with no dropped job and a survived reconnect storm; an adversarial security audit; and a 30 to 60 day shadow run beside Datto RMM across the owner's fleet through a full Patch Tuesday cycle. Then Datto RMM and Kaseya are cancelled and `v1.0.0` is tagged. 2.0 is declared differently, when every 2.0 phase is ticked (D-27). |
| D-24 | **House engineering process.** `main` only: no branches, worktrees, pull requests or force-pushes. `origin` pushes to GitHub and Codeberg. No AI attribution anywhere, ever. Exact pinned toolchains and lockfiles. A two-tier local test gate. Contracts and specs land before the code built on them. Finished work moves out of this file. Third-party licenses are recorded in `licenses/`. |
| D-25 | **Measured, not assumed.** A claim that OwnRMM works on a version of Windows, holds 2,500 agents, or resists an attack rests on a test or a recorded measurement, with its command, machine and conditions written down. |
| D-26 | **No Windows 7, and a floor for Windows.** Decided by the owner on 2026-12-10: Windows 7 is out of the project entirely, because no Windows 7 machine moves over from Datto and the wider community does not need it. The supported versions are Windows 10 version 1809 and later, Windows 11, and Windows Server 2019 and later, all of which have ConPTY. The agent is built for `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`, with no 32-bit Windows build; ARM64 is unsupported until it has been tested on a real machine. |
| D-27 | **The road to 2.0.** Decided by the owner on 2026-12-11, one question at a time, from the research in `docs/community-priorities.md`. 1.0 is what the owner's own fleet needs: Windows 10, 11 and Server; the macOS and Linux agents move to Phase 8. After `v1.0.0`, Phases 7 to 16 follow in their numbered order, each shipping as a `1.x` release: software and vulnerabilities, macOS and Linux, desired state beyond Defender, technician tools, network and server monitoring, the API and connectors, reports and MSP features, mobile apps and languages, hardening OwnRMM itself, and scale to 25,000 agents with high availability. 2.0 is declared when every one of those phases is ticked: feature-complete, unlike D-23, with each claim within it still measured (D-25). Remote support stays RustDesk (D-19). AI is an MCP server over the public API, used with a model the operator brings; OwnRMM hosts none and calls none on its own. The mobile apps are built with Tauri 2 and use no push service of the project's own. Out of scope even for 2.0: MDM for phones and tablets, a ticketing or billing system of OwnRMM's own, a remote desktop of its own, a hosted service and a hosted model. |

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

**Q-39 came out of `P0.5`, Q-40 and Q-41 out of `P0.6`, Q-42 out of `P1.1`, and Q-44 and Q-45 out of `P1.2a`. None is answered yet.** Each has a default, which the work uses until the owner decides. (Q-43 is decided.)

| ID | Question | Answer | Needed by |
| --- | --- | --- | --- |
| Q-1 | **Is any Windows machine in the fleet 32-bit?** | **Decided:** no 32-bit Windows build. The only 32-bit machines ran Windows 7, which is out of the project (D-26). The agent is built for x64 and ARM64. | P0.2 |
| Q-2 | **Which hostnames does the owner's own fleet use?** | **Confirmed.** `ownrmm.com` stays the public project site. The owner's fleet runs on a separate business domain, kept out of this repository and named only in the host's configuration. The agent hostname is written into every installed agent, so it is chosen once, before the first machine outside the lab enrolls. | P1.9 |
| Q-3 | **Which service signs the Windows builds?** | **Confirmed.** Microsoft's Artifact Signing, which the plan calls by its old name, Azure Trusted Signing: the Basic plan is USD 9.99 a month on a paid Azure subscription and includes 5,000 signatures/month (Microsoft's pricing page, checked 2026-12-10). Public Trust organization validation cross-checks business registries (such as D-U-N-S), so whether the owner's business qualifies, and how quickly SmartScreen comes to trust a new publisher, are checked at `P4.4`. Lab builds are unsigned or test-signed until then. Money and identity: an owner gate. | P4.4 |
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
| Q-18 | **Which versions are supported at 1.0?** | **Decided:** Windows 10 version 1809 and later, Windows 11, and Windows Server 2019 and later (D-26). Windows on ARM is built in CI and unsupported until it has been tested on a real machine. macOS and Linux versions are settled when Phase 8 opens. | P1.6, Phase 8 |
| Q-19 | **How does the tailnet-only admin origin get its name and certificate?** A hostname that answers only on the tailnet cannot pass the usual public certificate challenge, and passkeys are bound to the hostname they were made on. | **Decided:** a host-independent subdomain of the owner's business domain (for example, `app.<your-domain>`) resolving only to the host's tailnet IP, with Caddy obtaining its certificate via ACME DNS-01 (no public port 443 required). Avoid a machine-specific `ubuntu-vm.<tailnet>.ts.net` hostname: `ts.net` is on the Public Suffix List, so moving the control plane off `ubuntu-vm` later (Q-4) would invalidate every operator passkey. The business domain's DNS is on Cloudflare, so Caddy uses its Cloudflare DNS module with an API token scoped to that one zone, kept in a root-only file on the host. If the host's Caddy build lacks the module, adding it changes a shared service and needs the owner's approval (Q-7). | P1.9 |
| Q-20 | **Is "OwnRMM" free to use as a name?** | **Confirmed.** No trademark search has been done. The name is used as it is; the search is the owner's to make before 1.0 is announced. | Phase 6 |
| Q-21 | **What is the Windows lab?** | Hyper-V on a machine of the owner's that is on the tailnet. Sessions reach the VMs by SSH and reset them with Hyper-V checkpoints. A session names the VM it is using under **In progress**; lab addresses are never committed. On 2026-12-11 the owner is building it: five VMs on the Hyper-V host that also runs `ubuntu-vm`, each with 8 GB of memory, an 80 GB disk and Tailscale. They are Windows 10 22H2, Windows 10 IoT Enterprise LTSC 2021 (21H2), Windows 11 26H2, Windows 11 IoT Enterprise LTSC 2024 (24H2) and Windows Server 2019, which is the only one on the 1809 build that Q-18 names as the floor. The owner expects all five to be up by the time the site is live, and gives their SSH host aliases to the session that reaches `P1.6`. The lab shares its host with `ubuntu-vm`, so its VMs are shut down while `P6.1` measures, and a timing taken with them running is not a baseline (`AGENTS.md`, section 5). | P1.6 |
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
| Q-33 | **How does `ownrmm.com` come to point at the host?** `P0.7` is an owner gate for DNS. | **Decided:** the session that builds `site/` changes no DNS and reports the exact records to create. The owner adds them, and a later session deploys the site and finishes the step. Until then `P0.7` stays open with a `Remaining:` line and blocks nothing in Phase 1. On 2026-12-11 the owner registered the domain and added the records, and the site went live the same day (`P0.7`). | P0.7 |
| Q-34 | **What are the two hostnames called?** (Q-2, Q-19) | **Decided:** `rmm-agent.<business domain>` for agents and `rmm.<business domain>` for operators. The domain itself stays out of this repository; the owner names it at `P1.9`. | P1.9 |
| Q-35 | **What if the host's Caddy build lacks the Cloudflare DNS module?** (Q-19) | **Decided:** the session checks the build first. If the module is missing it changes nothing on Caddy, records what it found and stops for the owner. | P1.9 |
| Q-36 | **How does someone report a vulnerability in private?** | **Decided:** through GitHub's private vulnerability reporting on `dunamismax/ownrmm`, so that no email address is in the repository. The owner approved turning that repository setting on (2026-12-10). `docs/security.md` and `CONTRIBUTING.md` point to it. | P1.2 |
| Q-37 | **Is there an Apple Developer ID for the macOS package?** | **Answered:** the owner already has one and makes signing available when `P8.1` (once `P5.1`) is reached. No credential is pasted into a conversation or stored in this repository. Until then the macOS agent is built and tested unsigned, and `P8.1` remains an owner gate. | P8.1 |
| Q-38 | **What does a session do with a new owner question in the middle of its work?** | **Decided:** what this section's first paragraph says. It records the question here with a safe default, marked as a default, and keeps working, and the coordinating session brings each new one to the owner at the next check-in. A session stops only at an owner gate or where no default is safe. | Every phase |
| Q-39 | **May a schedule or a triggered remediation run a script that has a secret parameter?** The server must erase a secret parameter's value once the job is delivered (Q-29), and a schedule would have to keep it between runs. | **Default, not yet decided:** no. In 1.0 only a job that an operator starts directly may carry a secret parameter; the server refuses a schedule or trigger whose script declares one (`docs/spec/protocol.md`, PR-144, item 6). The alternative is to keep the value, encrypted, for as long as the schedule lives, which Q-29's answer rules out as written. | P2.7 |
| Q-40 | **Does the server ever reach PostgreSQL on another machine?** `ownrmm-db` is built with no TLS backend for its database connection. | **Default, not yet decided:** no. On the owner's host the cluster is on loopback with SCRAM, and in the Docker Compose kit it is on the kit's private network, so nothing crosses a network that others share. A database on another machine is not supported in 1.0; supporting one means adding a TLS backend to `sqlx`, pinned and recorded like any crate. `P16.2` adds that support for 2.0 (D-27). | P5.3, P16.2 |
| Q-41 | **Does Q-12's retention for metrics stand at 2,500 devices?** Measured at `P0.6`: 60-second samples for 14 days and hourly rollups for 13 months are about 23 GB on disk at that size (`docs/schema.md`, section 8), on a host that other sites share (R-9). | **Default, not yet decided:** Q-12 stands, and `P2.6` first halves the size by keying the two tables on `(tenant_id, device_id, time)` with no separate `id` and no second index, which needs MT-84 reworded. If about 12 GB is still too much, the choices are a shorter retention for samples or a longer interval between them, and they are the owner's. | P2.6 |
| Q-42 | **How does the reverse proxy prove itself to the server: a secret header on loopback ports, or a Unix socket?** TM-48 allows either. `P1.1` built the first, as the step's words ask: two loopback ports, and a secret mark for each that Caddy adds. A local account that is not the proxy then cannot get a request served, but it can still hold connections open and delay real ones (`docs/security.md`, section 10). A Unix socket that only Caddy's account may open closes that too, and needs the host's contract to allow a site that listens on no port. | **Default, not yet decided:** the marks on two loopback ports, as built. `P1.9` reads the host's contract first; if a socket fits it with no change to a shared service, that session proposes the change before the first deploy, and the owner decides. | P1.9 |
| Q-43 | **May people outside the owner's own team be invited to try OwnRMM before 1.0?** The lab walkthrough and the research note look to voluntary outside evaluations. Until `P4.4` and `P6.2` the agent is unsigned and unaudited, and it runs as `SYSTEM`. | **Decided (2026-12-10):** each invitation is an owner gate. Until the owner approves one, the walkthrough is followed by a fresh session and by the owner. An evaluator runs an instance of their own on disposable machines with synthetic data, never the owner's instance (`AGENTS.md`, section 10), and is told plainly that the build is unsigned and has had no security audit. | P1.10 |
| Q-44 | **Does signing in count as the proof of a second factor for the next five minutes?** D-14 asks for "a fresh WebAuthn or TOTP proof made in the last five minutes" before a high-risk action. A sign-in with a password and a TOTP code is such a proof, made then, by that session. | **Default, not yet decided:** yes, as built (`docs/security.md`, section 13). The window runs from sign-in, so an operator who signs in to do one high-risk thing is not asked twice, and a code is accepted once, so asking again at once would make them wait up to 30 seconds for the next code. The stricter choice is that only `POST /api/v1/session/step-up` counts; it is one line (`step_up_ms` at sign-in). What either choice is worth to a thief: a session stolen in its first five minutes, against one stolen within five minutes of any step-up, which D-14 already accepts. | P1.2b |
| Q-45 | **How long does an operator's session last?** D-14 does not say. | **Default, not yet decided:** 12 hours from sign-in whatever happens, and 60 minutes without a request, as built (`docs/security.md`, section 12). A console left open on a fleet view makes requests and so stays signed in for the 12 hours; one left on a page that asks nothing is signed out after an hour. Both are fields of `Bounds`. | P1.8 |

## Phase overview

- [x] **Phase 0 · Foundations.** The workspace and pinned toolchains (`P0.1`), CI on Linux, Windows and macOS (`P0.2`), the threat model and the protocol, multi-tenancy and Defender specs (`P0.4`), the wire types and signatures (`P0.5`), the tenant schema and audit log (`P0.6`), and the project site, live at https://ownrmm.com (`P0.7`). Closed on 2026-12-11; every step is in `docs/build-history.md`.
- [ ] **Phase 1 · The core slice.** The server and its security baseline (`P1.1`, done), operators, sessions, roles and step-up with a password and TOTP (`P1.2a`, done), passkeys and managing operators (`P1.2b`), enrollment and the agent channel (`P1.3`), jobs and script runs (`P1.4`), the agent core (`P1.5`), the Windows agent (`P1.6`), the console (`P1.8`), the first deploy (`P1.9`) and the lab walkthrough (`P1.10`). **`P1.9` meets the first usable milestone.**
- [ ] **Phase 2 · Defender and alerting.** The policy engine (`P2.1`), Defender on Windows 10 and 11 (`P2.2`), third-party antivirus and the Defender handover (`P2.3`), offline enforcement (`P2.4`), the compliance matrix (`P2.5`), metrics, monitors and alerts (`P2.6`), and schedules and triggered remediations (`P2.7`).
- [ ] **Phase 3 · Windows Update.** The Windows Update Agent driver (`P3.1`), rings, approvals, windows and reboots (`P3.2`), and patch compliance with exports (`P3.3`).
- [ ] **Phase 4 · Remote support, backups and signed distribution.** The RustDesk bridge (`P4.1`), backup monitors (`P4.2`), the interactive shell (`P4.3`), the installer and code signing (`P4.4`), signed self-update (`P4.5`) and signed-script mode (`P4.6`).
- [ ] **Phase 5 · The public kit.** The Docker Compose kit (`P5.3`), OpenID Connect sign-in (`P5.4`) and the documentation site (`P5.5`). The macOS and Linux agents, once `P5.1` and `P5.2`, are `P8.1` and `P8.2` on the road to 2.0.
- [ ] **Phase 6 · Proof and 1.0.** The load and resilience proof (`P6.1`), the security audit (`P6.2`), backups, a restore drill and observability (`P6.3`), the shadow run (`P6.4`), and decommissioning the old tools and `v1.0.0` (`P6.5`).

Phases 2, 3 and 4 depend on Phase 1. Across them, `P3.2` needs `P2.1`, and `P4.1` and `P4.2` need `P2.6`.

**The [road to 2.0](#road-to-20)** (D-27). None of these phases starts before `v1.0.0`, and each ships as a `1.x` release.

- [ ] **Phase 7 · Software and vulnerabilities.** Packages and deployment (`P7.1`), third-party patching (`P7.2`), vulnerabilities (`P7.3`), and feature updates, drivers and firmware (`P7.4`).
- [ ] **Phase 8 · macOS and Linux.** The macOS agent (`P8.1`), the Linux agent (`P8.2`), and applications and vulnerabilities on both (`P8.3`).
- [ ] **Phase 9 · Desired state beyond Defender.** BitLocker and recovery keys (`P9.1`), local administrator passwords (`P9.2`), hardening families (`P9.3`), and baselines mapped to frameworks (`P9.4`).
- [ ] **Phase 10 · Technician tools, remote support and incident response.** Background tools (`P10.1`), custom fields, saved filters and Wake-on-LAN (`P10.2`), deeper remote support (`P10.3`), incident response (`P10.4`), and asset lifecycle (`P10.5`).
- [ ] **Phase 11 · Network, servers and backups.** Probes and discovery (`P11.1`), SNMP and network checks (`P11.2`), Windows Server roles (`P11.3`), and more backup monitors (`P11.4`).
- [ ] **Phase 12 · API, automation and connectors.** Service accounts and the public API (`P12.1`), policy as code and data export (`P12.2`), an MCP server (`P12.3`), ticket and documentation connectors (`P12.4`), alert channels and the event stream (`P12.5`), importers from other RMMs (`P12.6`), and the community script library (`P12.7`).
- [ ] **Phase 13 · Reports, evidence and MSP features.** Reports (`P13.1`), evidence packs (`P13.2`), custom roles and SCIM (`P13.3`), the client portal and branding (`P13.4`), the tray app (`P13.5`), and Microsoft 365, read-only (`P13.6`).
- [ ] **Phase 14 · Mobile apps and languages.** iOS and Android apps (`P14.1`) and translations (`P14.2`).
- [ ] **Phase 15 · Hardening OwnRMM itself.** Two-person approval (`P15.1`), device keys in the TPM (`P15.2`), commands signed by the operator's passkey (`P15.3`), the second security review (`P15.4`), and an uninstall that needs a code (`P15.5`).
- [ ] **Phase 16 · Scale and availability.** Several server instances (`P16.1`), a database that survives a machine (`P16.2`), and the 25,000-agent proof (`P16.3`).
- [ ] **Phase 17 · 2.0.** `v2.0.0` (`P17.1`).

## Parallel execution tracks

OwnRMM is built by **at most three sessions at once** (Q-14), in one checkout on `main`. Tracks are file ownership: while two sessions run, each stays inside its own paths. A session may hold more than one track, one after the other.

| Track | Owned paths | Work |
| --- | --- | --- |
| **Track P · Contracts and policy** | `crates/ownrmm-proto/`, `crates/ownrmm-policy/`, `docs/spec/`, `web/src/lib/api/` (generated) | The wire types, signatures, manifests, the policy cascade and diff, and the specs. **Single writer:** one session at a time. |
| **Track D · Data** | `crates/ownrmm-db/` (with its `migrations/`), `.sqlx/`, `docs/schema.md` | The schema, tenant-scoped queries and the audit log. **Single writer.** |
| **Track S · Server** | `crates/ownrmm-server/`, `crates/ownrmm-cli/` | The HTTP API, the agent channel, sign-in, the scheduler, alerts, and the operator tool. |
| **Track A · Agent** | `crates/ownrmm-agent-core/`, `crates/ownrmm-agent/`, `installer/` | The agent's loop, transport and cache, each operating system's backend, and the installers. |
| **Track W · Web** | `web/` except `web/src/lib/api/`, and `site/`, and `mobile/` once `P14.1` creates it | The console, its design kit and browser tests, the public site, and the mobile apps. |
| **Track O · Ops** | `deploy/`, `.github/`, `scripts/`, `licenses/`, the root manifests and lockfiles | CI, deploy scripts, units, Caddy, the Docker kit, load tests and the license ledger. |

**Safe concurrent waves for Phases 0 and 1** (three sessions; no two cells in a row write the same files):

| Wave | Session 1 | Session 2 | Session 3 |
| --- | --- | --- | --- |
| **Wave 1** (done) | `P0.1` (alone: it creates the workspace every other step builds in) | | |
| **Wave 2** (done) | `P0.2` (Track O) | `P0.4` (Track P, specs) | |
| **Wave 3** | `P0.5` (Track P, done) | `P0.6` (Track D, done) | `P0.7` (Track W, done) |
| **Wave 4** | `P1.1` (done), `P1.2a` (done), then `P1.2b` (Track S) | `P1.5`, then `P1.6` (Track A) | `P1.8` (Track W) |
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
- [ ] Tenant isolation is enforced by the database and proven by a test that tries every cross-tenant link and read; each of the four roles sees and does exactly what the permission table says (`P0.6`, `P1.2a`, D-5, D-7).
- [ ] Defender policy is enforced and its drift repaired with the server unreachable; an exclusion outside policy raises an alert; a setting owned by something else is reported and not fought (Phase 2, D-17).
- [ ] Windows updates install by ring, inside maintenance windows, with the reboot behaviour policy promises, on Windows 10, 11 and Server (Phase 3, D-18).
- [ ] Scripts run with live output, schedules and triggers; a shell opens on every supported system; every high-risk action demands step-up on the server (`P1.4`, `P2.7`, `P4.3`, D-14).
- [ ] RustDesk connects in one click and is checked against the tenant's relay; backup health is reported with no backup secret on the server (`P4.1`, `P4.2`, D-19).
- [ ] The agent and its installer are code-signed; an update is accepted only when the offline release key signed it, and a broken update rolls itself back (`P4.4`, `P4.5`, D-12, D-22).
- [ ] Signed-script mode stops a server that the tests have deliberately made malicious (`P4.6`, D-13).
- [ ] The audit log is append-only, its chain verifies end to end after a restore, and its head is anchored off the host (`P0.6`, `P6.3`, D-15).
- [ ] The console passes WCAG 2.2 AA in both themes, enforces a strict Content-Security-Policy and makes no third-party request; the agent endpoint serves no operator route (`P1.1`, `P1.8`, D-8, D-16).
- [ ] The Docker Compose kit brings up a working instance on a clean machine, and the self-hosting guide matches it (`P5.3`).
- [ ] 2,500 agents are held for 30 minutes inside the unit's limits with no lost job, and a reconnect storm is survived, by measurement (`P6.1`, D-23, D-25).
- [ ] A security audit is on record with every finding fixed or accepted by the owner; backups are verified by a restore drill; `licenses/` matches what is shipped (`P6.2`, `P6.3`).
- [ ] The shadow run is complete, Datto RMM and Kaseya are cancelled, CI passes on `main`, and `v1.0.0` is tagged with the owner's approval (`P6.4`, `P6.5`).

---

## Phase 1 · The core slice

A machine enrolls, appears in the console, and runs a script while an operator watches. This phase ends at the first usable milestone. `P1.1` (the server skeleton and its security baseline) and `P1.2a` (operators, sessions, roles and step-up, with a password and a TOTP code) are finished and in `docs/build-history.md`; `docs/security.md` states what they enforce.

- [ ] **P1.2t · Reproduce the sign-in comparison failure** · Track S · Depends on: P1.2a
  - Spec: [sign-in](docs/security.md#11-sign-in), [TM-25](docs/spec/threat-model.md). Files: `ownrmm-server/src/tests/{signin,permissions,client}.rs`.
  - [ ] Exercise all six refusals across a real HTTP second boundary and under concurrency. Identify the differing header safely. Keep byte equality for application headers and body, status, one hash per attempt and audit reasons. Control transport time in the fixture if needed. Test a deliberately changed header still fails. Check the analogous MT-87 comparison.
  - Remaining: `5d8b880` failed once at `signin.rs:235` (load 15.26 on inspection). The full gate, 24 isolated retries and eight server library runs then passed. No differing value captured. Do not assume a cause.

- [ ] **P1.2r · Independent spec reading** · Track P · Depends on: P1.2a
  - Spec: [review rule](AGENTS.md#8-conventions-and-invariants). Files: [protocol](docs/spec/protocol.md), [tenancy](docs/spec/multi-tenancy.md), [threat model](docs/spec/threat-model.md).
  - [ ] A reader other than the author walks the 2026-12-12 diffs and PR-145–152, MT-95–98 and TM-51–56 against the earlier rules. Trace lost replies, same-ID restores, cancellation, server restart, credential races, clock changes and key retirement. Record corrections at each spec's end and resolve pending labels before dependent code. New contracts still require their own independent pass.

- [ ] **P1.2f · Run Rust checks for embedded files** · Track O · Depends on: P0.2
  - Spec: [CI](AGENTS.md#ci), [TM-43](docs/spec/threat-model.md). Files: `scripts/{ci-filter,test-ci-filter}.sh`.
  - [ ] First prove that a lone `docs/spec/multi-tenancy.md` change misses `authz.rs` and changes to `web/src/lib/api/types.ts` and `web/scripts/lib/security-headers.js` miss `api.rs` and `headers.rs`. Require Rust for all three, retaining web for both web inputs. Compare every embedded tracked file with filter output. Inject a diff failure and require all jobs or a failed filter.

- [ ] **P1.2b · Passkeys, and managing operators** · Track S (with D and P for what it adds) · Depends on: P1.2a
  - [ ] Passkey registration and sign-in (WebAuthn), with user verification required. A passkey signs in by itself: it is something the operator has and something they are or know.
  - [ ] A WebAuthn proof made in the last five minutes and bound to the session is accepted for each high-risk action (D-14), beside a TOTP code, and nothing else is.
  - [ ] An operator adds and removes their own passkeys and replaces their own TOTP seed, each with step-up (MT-71) and each one audit entry. Replacing a seed does not lock out an operator who abandons it half-way.
  - [ ] A `super_admin` creates, disables and changes an operator and makes a `super_admin`, each with step-up (MT-71) and each one audit entry in the platform's chain. A new operator sets their own credentials through a single-use, short-lived setup token whose hash alone is stored; no operator ever chooses or sees another's secret.
  - [ ] The walk of MT-80 covers every route this step adds without a change to the test, and each sign-in and step-up path is in the audit log.
  - Note (why this step exists): `P1.2` was split on 2026-12-10. `P1.2a` built everything that does not need WebAuthn: the first two criteria above are the halves of `P1.2`'s first and fourth that were left. The third and fourth are new: the permission table has a row for an operator's own passkeys and TOTP and a row for managing operators, and `P1.2`'s criteria built neither, so an instance had a first operator and no way to add another. The handoff log of 2026-12-10 says why.
  - Note (from `P1.2a`, what exists): sessions, the cookie, the limits and the audit entries of sign-in are in `signin.rs` and `session.rs`, and a passkey sign-in joins them: it creates the session the same way (`open_session`), is limited by client address, and fails with the same `401`. `NewSession::step_up_ms` is where a sign-in says whether it proved a second factor (Q-44). `PlatformTx::mark_step_up` is the proof for step-up, whatever made it. The row "Add or remove their own passkey, change their password or TOTP" and the row "Create, disable or change an operator; make a `super_admin`" are in `authz.rs` already; a route names one and the walk covers it. `PlatformTx::create_operator` and `disable_operator` exist and no route calls them. `operator_passkeys` exists with no function that writes it; the setup token needs a new platform table (the three places of `AGENTS.md`, section 8).
  - Note (from `P1.2a`, to decide here): the WebAuthn crate. `webauthn-rs` is MPL-2.0 and links OpenSSL, and `AGENTS.md` section 12 lets nothing under a copyleft license into the server, so the choice is between a permissively licensed crate and verifying an assertion here: ES256 (`-7`) with `p256` and RS256 (`-257`) for RSA-backed TPMs (many Windows Hello devices default to RS256, so accepting both avoids locking out Windows operators), a CBOR reader for the credential's key, and the checks of the WebAuthn specification written down first, as a spec is. Discoverable credentials let the sign-in page ask for no address, so it reveals nothing about accounts (TM-25). Which further algorithms to accept beside ES256 and RS256 is a question for the owner only if a device the owner uses needs another.
  - Note (from `P0.4`): `docs/security.md` names GitHub's private vulnerability reporting, and `P1.2a` turned the repository setting on (Q-36).

- [ ] **P1.3 · Enrollment and the agent channel** · Track S · Depends on: P1.1
  - Spec: `docs/spec/protocol.md`.
  - [ ] An operator with the right role and a fresh step-up creates an enrollment token bound to one tenant and site, with an expiry and a use count. Only its hash is stored, and it is shown once.
  - [ ] `POST /v1/agent/enroll` takes a token and a public key, creates the device and spends one use. A spent token, an expired one and one for another site are all refused the same way.
  - [ ] The agent's WebSocket is authenticated by challenge-response against the device's stored key before any other frame is read. A revoked device is disconnected at once and cannot reconnect. One device holds one live connection.
  - [ ] Every frame is bounded in size and rate, a silent connection is closed on a timer, and each connection's queues have a stated capacity and a defined behaviour when full.
  - [ ] Presence is kept in memory and written to the database in batches, so 2,500 heartbeats a minute are not 2,500 writes.
  - [ ] A flush writes only what changed. A connect or a disconnect goes in the next batch; a connected device's last-seen time is written at most once per interval, which is a field of `Bounds`. The churn this leaves on `devices`, the table the fleet view reads, is measured at 2,500 devices: dead rows and growth over an hour, recorded in `docs/schema.md`. If HOT updates do not absorb it, presence moves to a narrow table of its own before `P1.9` (MT-40 still describes what is kept).
  - Note (from `P1.2a`): the route that creates a token names `Action::ManageEnrollmentTokens` and confirms with `Facts::none().holds(Condition::CreatesToken)`, which is what asks for step-up; the one that revokes confirms with `rules_out(Condition::CreatesToken)`. The gate has already opened the tenant the path names (`cleared.scope()`), and the audit entry goes in that `TenantTx`. A random token is `entropy::random_bytes`, shown once and stored as its SHA-256, as a session's is (`session.rs`). An agent route's access is `Open`: it authenticates a device in its own way, and `mt_64_every_route_names_what_it_asks_and_a_tenants_action_names_its_tenant` holds every agent route to that.
  - Note (from `P1.1`): the agent's routes go in `agent_routes`, under `/v1/agent/`. The limiter and the four address rules of the protocol's section 16 exist (`Rule::ENROLL_REQUESTS`, `ENROLL_REFUSALS`, `CHANNEL_UPGRADES`, `HANDSHAKE_FAILURES`, with `Limiter::check` to count and `peek` to ask): this step adds a limiter for each to `AppState` and applies it on its route, the enrollment limit before the body is read (PR-32). The agent listener already refuses a declared body over 8 KiB, answers every refusal as `{"error": ...}` through `Refusal`, and serves each connection with upgrades allowed, ending it gracefully on shutdown; the channel must send `bye` and close with `1012` there (PR-118). axum is built without its `ws` feature: choose the WebSocket crate and pin it first.
  - Note (from `P0.6`): already in `ownrmm-db`: `TenantScope::for_enrollment_token` and `for_device` (MT-38, MT-39), `TenantTx::insert_device`, which returns `false` without aborting the transaction when a key is taken, and `cross_tenant::presence_flush` with `take_presence_epoch`. Still to add there: locking a token's row and the checks of PR-35 to PR-37 in their order, spending a use, revoking a device, and what `hello` stores.

- [ ] **P1.4 · Jobs and script runs** · Track S · Depends on: P1.3
  - [ ] A script library with versions, typed parameters, operating-system filters, a timeout and an output cap. A run is a job row that moves through queued, sent, acknowledged, running and finished, each change recorded with its time.
  - [ ] A job for an offline device waits and is delivered on reconnect until it expires. No job runs twice, proven by a test that drops the connection at every stage.
  - [ ] A wakeup is only a hint. The server's one listening connection (MT-23) wakes the channel of the job's device in memory, through a map with one entry for each connected device, removed when it disconnects. A lost notification never strands a job. When the listening connection is re-established, and every 30 seconds whatever happens, the server offers each connected device the queued jobs it has not yet been offered (PR-75). A test drops the listening connection while jobs are queued, and each job is offered within the interval. Write this into `docs/spec/protocol.md` as a rule first.
  - [ ] The size of `job_output` at 2,500 devices, at a stated job rate with 90 days kept (Q-11), is worked out in `docs/schema.md` as the metrics' was. If deleting expired output would cost the host more vacuum work than dropping a partition, the table is partitioned by month and retention drops partitions, as it does for metrics (MT-84). Decide this before the table holds data.
  - [ ] Output streams to the operator as it arrives and is stored up to the cap (Q-11). Flow control is decoupled between the two legs: the agent drains child output smoothly into the server's bounded buffer (up to the cap), and backpressure or drop-to-catchup applies only on the server-to-browser leg so a slow, backgrounded or disconnected browser tab can never stall an endpoint script.
  - [ ] An ad-hoc script needs step-up. The audit entry holds the script's SHA-256, its parameters, the target, the exit code and the hash of the stored output.
  - Note (from `P1.2a`): the rows this step's routes name are in `authz.rs`: `RunApprovedScript`, `RunAdHocScript`, `CancelJob`, `SeeJobs`, `ReadJobOutput`, `ReadScriptText` and `EditTenantLibrary`. Three of their cells depend on the request, and the handler states each as a fact: `JobATechnicianCouldStart`, `ScriptApprovedForTechnicians`. A secret parameter is sealed with `SealingKeys::seal(SealedPlace::JobSecretEnv, <the job's id>, ...)`, which exists; the server's keys are in its state.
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

- [ ] **P1.6 · The Windows agent** · Track A (with S and D for storing inventory) · Depends on: P1.5, and P1.3 for inventory storage
  - [ ] A Windows service under `LocalSystem` with install, start, stop, uninstall and restart-on-failure. Its program, configuration and key are writable only by `SYSTEM` and Administrators; the key is readable by `SYSTEM` alone and protected with DPAPI; the service path is quoted; nothing is loaded from a directory a standard user can write.
  - [ ] Inventory: hostname, manufacturer, model and serial number, BIOS version and date, OS edition, build and activation, CPU, memory, disks with SMART health, BitLocker state, TPM version, Secure Boot, domain, Entra or workgroup join, the signed-in and last signed-in user, network adapters and addresses, installed software, services, local administrators, uptime and pending reboot, with the capability flags of D-9.
  - [ ] A Windows 10 device reports whether it meets Windows 11's hardware requirements (TPM 2.0, UEFI with Secure Boot, a supported processor, memory and storage), and which ones it fails. On Windows 10 the agent reports which Extended Security Updates licence year is activated, if any, read from Windows' own licence record; on every machine it reports whether the 2023 Secure Boot certificates are present. Sources are recorded in the spec with their date. [Windows 11 requirements](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements) · [ESU activation](https://learn.microsoft.com/en-us/windows/whats-new/enable-extended-security-updates) · [Secure Boot certificate expiry](https://support.microsoft.com/help/5062710)
  - [ ] The agent sends an inventory section only when its hash has changed, and in full after enrollment and once a day. The server keeps each section's current state and a history of its changes (Q-12), and a section that arrives unchanged writes nothing. The tables go in the three places of `AGENTS.md`, section 8, with their size at 2,500 devices worked out in `docs/schema.md`.
  - Note (owner, 2026-12-11): the second criterion and the longer inventory list were added at the owner's request when the road to 2.0 was planned. Every item is read-only and adds no new risk. Windows 10's commercial ESU Year 1 ended on 2026-10-13, so the licence year decides whether a Windows 10 device is patched at all (`P3.3`).
  - [ ] Scripts: PowerShell and CMD, with a timeout that ends the whole process tree, an output cap (continuing to drain stdout/stderr past the cap while discarding excess bytes so a chatty child process never deadlocks on a full Windows pipe), the exit code and live streaming. Parameters are passed as data and never spliced into a command line. Every script runs as `SYSTEM` in session 0. Nothing in 1.0 runs a script as the signed-in user, and the only process the agent starts in a user's session is `P3.2`'s notice mode, which runs no code from the server.
  - [ ] A scripted install takes the server address and an enrollment token and enrolls. (The MSI comes at `P4.4`.)
  - [ ] The release build links the C runtime statically (`+crt-static`), and a CI check of the PE import table fails on any C runtime DLL (`vcruntime*.dll`, `ucrtbase.dll`, `msvcr*.dll`) (R-2).
  - [ ] Verified on Windows 10, Windows 11 and Windows Server 2019 or later lab machines as well as CI's Windows runners, with what Defender said about the unsigned build recorded (R-3).
  - Note (from `P0.2`): CI already builds both Windows targets and reads each executable's processor with `scripts/pe-machine.sh`. That script reads the header only; the import-table check needs a real PE reader, for example `llvm-readobj` from the pinned toolchain's `llvm-tools` component. `windows-latest` is Windows Server 2025 (2026-12-10).

- [ ] **P1.8 · The operator console** · Track W · Depends on: P1.2a, and P1.2b for the passkey (and the generated types from P0.5)
  - [ ] Sign-in with a passkey, or a password and TOTP; a tenant and site switcher; a live fleet table; a device page; the script library with a run and its live output; and the audit log.
  - [ ] Search a tenant's reported software by name and installed version. Results show device, site and inventory time. A two-tenant fixture includes identical product names, two versions and a device awaiting its first inventory. The device view also shows last-observed services while the device is offline.
  - [ ] An authorized operator can close the browser after starting a read-only library diagnostic and return to its version, target, status and permitted output. Exercise an offline queue, a completed run, a failed or expired run, and a lost result (PR-139). An auditor sees the audit record with the output hash where available and cannot read output (MT-88).
  - [ ] Dark and light themes from one set of tokens, documented in `docs/design.md` and shown on a `/style` page for the owner to review.
  - [ ] A strict Content-Security-Policy with no inline script or style, checked by the build, and no request to any other origin.
  - [ ] Anything that came from an endpoint (a hostname, a software name, script output) is rendered as text and can never become markup.
  - [ ] Every page passes `@axe-core/playwright` at WCAG 2.2 AA in both themes and works by keyboard alone. Browser tests cover each flow and fail on any console error.
  - [ ] A step-up prompt appears wherever the server demands one, and an operator is never shown a control their role cannot use.
  - Note (from `P1.2a`): the API's types are in `web/src/lib/api/types.ts`: `SignInRequest`, `SessionInfo` (who is signed in, their tenants and roles, and until when a step-up holds), `StepUpRequest`, `TenantInfo`, `SetTenantRoleRequest`, `AuditEvent` and `Page`. `docs/security.md`, section 14, lists the routes. A `401 unauthenticated` means sign in; a `403 step_up_required` means ask for a code and send the request again; a `403 permission_denied` means the control should not have been shown. A TOTP code is accepted once, so a step-up straight after signing in needs the authenticator's next code: say so in the prompt. The session cookie is always `Secure` and `__Host-`: check early what each of the five test browsers does with it on `http://localhost`, and if any refuses it, serve the local origin over TLS with a development certificate; the server has no switch that weakens the cookie and should get none. A session lasts 12 hours and ends after 60 minutes without a request (Q-45).
  - Note (from `P1.1`): the server does not serve the console's files, and answers nothing without the proxy's two headers. A developer's browser therefore needs one local origin that serves `web/build` (or Vite) and forwards `/api/*` and `/healthz` to the operator listener with `x-ownrmm-proxy` and `x-ownrmm-client-address` added: extend `web/scripts/serve-build.js` or Vite's proxy to do it, and set `OWNRMM_OPERATOR_ORIGIN` to that origin (`http://localhost:<port>` is accepted). The console's policy is `connect-src 'self'`, so the API must be same-origin in every setting.

- [ ] **P1.9 · The first deploy** · Track O · Depends on: P1.4, P1.8 · **Owner gate:** the hostnames and their DNS records (Q-2, Q-19), and any change to a shared service on the host (Q-7)
  - [ ] The host's platform contract is re-read first and wins where this step differs. The release path, the configuration directory and the ports come from the contract and from what `ss -ltn` and `/etc/caddy/sites` show free. (The plan guessed `4330` and `4331`; `4330` was already in use on 2026-12-09.)
  - [ ] The database is provisioned by the host's own tool with owner, web and migration roles, and migrations run as the migration role.
  - [ ] `ownrmm-server` runs as a sandboxed systemd unit with hard memory and CPU limits (Q-15), listening on loopback only.
  - [ ] In Caddy, the agent hostname forwards `/v1/agent/*` and nothing else, with its own rate-limit zones. The operator hostname answers only from the tailnet, checked from an address outside it. Both send the security headers on `200` and `304` responses alike.
  - [ ] `deploy/update.sh` follows the contract's flow, fix-forward with no rollback: build outside the deploy lock, then stage, dump the database, migrate, run a candidate, switch, verify that `/healthz` reports the commit, and record. Connected agents reconnect by themselves after the restart.
  - [ ] The instance is entered in the host's backup and its restore check passes, and every other site on the host is confirmed healthy afterwards.
  - [ ] A lab Windows 11 machine and a lab Windows 10 machine enroll against the live endpoint over the public internet. To close this milestone, use the `P1.6` Windows agent and the console to see each machine's inventory, watch live output from a harmless diagnostic on each, and find the matching audit records. No production machine enrolls before `P6.4`.
  - Note (from `P1.2a`): the unit's environment file also holds `OWNRMM_SEALING_KEYS` (`1:` and 64 hexadecimal characters from the host's own random source, made once). Without it no TOTP seed can be read, so a copy is kept where the database's backup is not, and the restore check of `P6.3` needs it. The first operator is created on the host by `ownrmm-cli bootstrap <email> <name>`, run once with that file's variables; it prints a password and a TOTP secret to the terminal, which the owner takes down then and nobody pastes anywhere. Measure one password hash on the host and put the number beside the Mac's in `docs/security.md`, section 15.
  - Note (from `P1.1`): what the server needs from the host is in `docs/security.md`, section 9, and `AGENTS.md`, section 10. The unit's root-only environment file holds `OWNRMM_DATABASE_URL`, the two listen addresses, `OWNRMM_OPERATOR_ORIGIN` and two proxy secrets that Caddy must also read without other accounts being able to. Caddy sets `x-ownrmm-proxy` and `x-ownrmm-client-address` on what it forwards, replacing a client's own, and closes idle connections to the server in under 60 seconds. `/healthz` exists on the operator listener only, so the candidate check asks that port with the two headers, and proves the agent listener is up by its `404`. Build with `OWNRMM_REVISION` set to the commit, and migrate with `ownrmm-server migrate` and `OWNRMM_MIGRATION_DATABASE_URL`. Decide Q-42 (marks or a Unix socket) from the contract before the first deploy.
  - Note (from `P0.4`): TM-48 (`P1.1` built the server's side: a request without the proxy's mark is refused) is proved here, from another unprivileged account on the host. A pinned server key is safe only if the proxy keeps its key across renewals and agents carry two pins (threat model, section 6, item 13); check what the host's Caddy does before any agent is given a pin.
  - Note (owner, 2026-12-10): the hostnames are `rmm-agent.<business domain>` and `rmm.<business domain>` (Q-34), and the pool is 10 or fewer (Q-15). If the host's Caddy lacks the Cloudflare DNS module, change nothing on Caddy and stop for the owner (Q-35).

- [ ] **P1.10 · The lab walkthrough** · Track O · Depends on: P1.9 · **Owner gate:** inviting anyone outside the owner's own team to follow it (Q-43)
  - [ ] A lab-only guide under `docs/`, using synthetic tenants and disposable VMs, goes from setup to first inventory, a harmless diagnostic and its audit entry, and then uninstalls the test agent. It gives a specific diagnosis for one deliberately mismatched TLS hostname.
  - [ ] A session that did not write the guide, started fresh with the guide and the lab's access details and nothing else, follows it from start to finish on lab VMs reset to their checkpoints. Its time to first inventory and every place it had to guess are recorded, and the guide is corrected for each.
  - [ ] A person who did not write the guide follows it the same way: the owner, or an outside evaluator once the owner has approved inviting one (Q-43). Record elapsed time to first inventory on completion, where they needed help or stopped, whether they found the result after reopening the console, and the one missing capability they name. Keep incomplete attempts in the [walkthrough findings](docs/community-priorities.md#what-could-change-the-ranking). This criterion waits on a person: it keeps the step open and blocks nothing in Phase 2.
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
  - [ ] Monitors (disk space, a service's state, event log matches, an unexpected local administrator, signature age, pending reboot, missing 2023 Secure Boot certificates) raise alerts that are deduplicated, suppressed while flapping, and acknowledged by an operator.
  - [ ] Alerts route per tenant to SMTP, JSON webhooks, Discord, Slack, ntfy and Pushover. Each channel has a test button, its secrets are stored encrypted, and a webhook cannot be pointed at the server's own network.
  - [ ] An agent that is uninstalled sends a final frame first, and the device shows "agent removed" (with who removed it, where Windows records that) apart from "offline", with an alert of its own. A device that falls silent without that frame stays "offline".
  - [ ] A monitor raises a high-severity alert when a remote-access product that is not on the tenant's allowlist appears in a device's installed software, services or running processes. The list of products is kept in the repository with its sources and date, and RustDesk pointed at the tenant's own relay is allowed by default (D-19).
  - Note (owner, 2026-12-11): the two criteria above were added from the research of that day. An alert on agent removal is among the most requested features on Atera's public board (1,505 votes), and Huntress reports a 277% rise in 2025 in attackers' abuse of legitimate remote-access tools ([Huntress 2026 threat report](https://www.huntress.com/resources/2026-cyber-threat-report)). An uninstall that needs a code from the console is `P15.5`.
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
  - [ ] The notice reaches each signed-in user. The service starts `ownrmm-agent` in notice mode in that user's session, handing it one pipe handle and nothing else, and it shows the policy's message with Snooze (up to the policy's limit) and Restart now. No port, no named pipe and no second executable (D-2); the notice process runs as the user, holds no key, and can do nothing but report the user's choice. The service treats what arrives on the pipe as untrusted input from that user: a fixed set of bounded messages, none of which can make the service start anything. Tested with two users signed in, a locked session and none, and with a notice process replaced by one that sends malformed and oversized messages.
  - Note (owner, 2026-12-11): the last criterion was added because the agent runs as `SYSTEM` with no window, and no step built anything the person at the desk can see. Write how the notice mode is started and what the pipe carries into `docs/spec/patching.md` first; it is also the base for 2.0's end-user tray app.
  - [ ] It works offline from the cached policy, as Defender does (`P2.4`).
  - [ ] Planned patch maintenance can silence expected reboot-related availability notifications for the selected devices until the window ends. Keep their event history. A lab test verifies that an unrelated security alert is still delivered and a device still unavailable after the window alerts again.

- [ ] **P3.3 · Patch compliance and exports** · Track S and W · Depends on: P3.2
  - [ ] A dashboard of patch state by tenant, site, ring and device, a fleet-wide pending-reboot view, and each device's history.
  - [ ] CSV and PDF exports for an insurer or an auditor, generated on the server with no outside service, stating the date, the scope and the policy in force.
  - [ ] Show the last successful Windows scan, latest attempt and reason, effective ring and next eligible window where known. Test a verified installation, failed scan, pending reboot, missed window and a stale or never-scanned laptop. The dashboard and both exports reconcile to the same scoped device total for the same snapshot, with stale and unknown devices counted separately from verified compliance.
  - [ ] A device past the end of applicable Microsoft servicing is labelled out of servicing and never shown as fully patched. Test Windows 10 cases for an out-of-service edition, a still-serviced LTSC edition, and a release with confirmed or unknown ESU coverage. A Windows 10 device is labelled ESU-covered only when the licence year it reports (`P1.6`) covers the current ESU year. A successful scan with zero offered updates cannot establish coverage. The dashboard and both exports preserve the distinction.
  - [ ] Patch latency. Each tenant sets a target in days for each severity (default 14 for critical, 30 for important). The dashboard and both exports show, per device and severity, the days from an update's release to its verified install, the share of updates that met the target over the last 12 months, and each exception with who recorded it and why. Tested with a fixture that misses one target and records one exception. [Cyber Essentials v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf) · [HIPAA Security Rule proposal, 2025](https://www.govinfo.gov/content/pkg/FR-2025-01-06/html/2024-30983.htm)
  - Note (owner, 2026-12-11): the latency criterion was added because cyber-insurance applications now ask for days to patch against a target over twelve months, not only for the state today. The 2025 HIPAA proposal (critical within 15 days, high within 30) was not final when this was written. [Microsoft servicing tables](https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client) · [Windows 10 ESU](https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates)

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
  - [ ] ConPTY on every supported Windows (D-26), behind a trait that a POSIX PTY implements in Phase 8.
  - [ ] Opening a session needs the role and a fresh step-up. A session has an idle timeout and a hard maximum, ends when the operator's session ends, and is recorded in the audit log as Q-11 decides.
  - [ ] The browser terminal works under the strict policy (Q-13), and by keyboard and screen reader as far as a terminal can.
  - Note (from `P0.4`): in a tenant with signed-script mode, a terminal the server opens is code the server runs. The threat model's TM-18 requires that it be refused there unless it carries an operator's signature, or signed-script mode protects nothing. Design the terminal's opening frame with `P4.6` in mind.

- [ ] **P4.4 · The installer and code signing** · Track A and O · Depends on: P1.6 · **Owner gate:** the signing account and its cost (Q-3)
  - [ ] A WiX MSI that installs silently with the server address and enrollment token as properties, upgrades in place and uninstalls cleanly. The token is not left in the MSI's log or in the registry.
  - [ ] The agent and the MSI are Authenticode-signed and timestamped in CI through the owner's signing account. The workflow can sign only from `main`, and its credentials can do nothing but sign.
  - [ ] A fresh Windows 10 and a fresh Windows 11 machine install it with Defender and SmartScreen on, and what each says is recorded (R-3).
  - [ ] Mass deployment, documented and tried on lab machines: the signed MSI run by the outgoing RMM's own job (Datto RMM, for the owner's fleet), a Group Policy software installation, and a one-line PowerShell install for a single machine. Each takes a site's enrollment token, and none leaves the token in a log, a PowerShell transcript or the registry.
  - Note (owner, 2026-12-11): the mass-deployment criterion was added because `P6.4` enrolls the owner's fleet and no step said how the agent reaches it.
  - Note (from `P0.2`): `scripts/check-workflows.sh` refuses every secret in a workflow. The signing job is the one exception: name it in that check (that job only, and only on `main`) in the commit that adds it, with a test.
  - Note (self-hosting distribution): because the server address and enrollment token are passed at install time as MSI properties rather than compiled into the binary, each Windows target's signed agent and MSI work for every self-hosted instance with no per-server rebuild or signing subscription. `P4.5`'s `docs/release-signing.md` also documents how an operator who wants full build sovereignty compiles and signs with their own release keys.

- [ ] **P4.5 · Signed self-update** · Track A, S and O · Depends on: P4.4 · **Owner gate:** the release key (Q-9)
  - [ ] `ownrmm-cli` signs a release manifest with no database and no network, because it runs on the offline machine. The agent accepts an update only if the manifest verifies against its compiled-in key, names its target, is newer than what is installed, and the download matches the manifest's SHA-256.
  - [ ] A server that offers a manifest signed by any other key, or a genuine old one, is refused, and the refusal is reported. This is tested against a test server made deliberately malicious.
  - [ ] Updates roll out by ring (Q-16). The new version must check in healthy before the old one is removed; if it does not, the agent goes back to the old version by itself. A test ships a build that cannot connect, and every test agent recovers (R-5).
  - [ ] The rollback does not depend on the new program. Before the swap, the agent writes a record of the update where only `SYSTEM` and Administrators can write. The old program, or a helper copy of it, holds the deadline: if the new version has not completed its handshake with the server within a deadline the spec sets (90 seconds by default), the old program is put back and started. A reboot in the middle of the swap resumes or reverses it from that record. Tested with a build that exits at start, a build that starts and never connects, and a power cut at each step of the swap. How Windows lets the running program be replaced is recorded in the spec, from Microsoft's documentation and a lab test.
  - [ ] The spec says how PR-130's `previously_failed` treats a rollback during which the server could not be reached at all, so that a network outage cannot bar a good release for good, and a release that breaks its own connection is not retried for ever.
  - [ ] The key's creation, storage, backup and use are written in `docs/release-signing.md` and carried out by the owner.
  - Note (from `P0.5`): `ownrmm_proto::manifest` signs and verifies a manifest already, with the checks of PR-100 in order. `RELEASE_PUBLIC_KEYS` there is empty, so a build accepts no update until this step adds the owner's public keys (one to three, Q-27); the development key is trusted only with the `dev-release-key` feature, and CI must check that a release build of the agent does not enable it (PR-98).
  - Note (from `P0.4`): the manifest and the agent's checks are PR-97 to PR-103, PR-130 and PR-142. Two things are this step's to settle: how the owner knows that the file whose hash he signs was built from the source he reviewed (threat model, TM-46), and how the two release keys the owner decided on are made and kept apart (Q-27).

- [ ] **P4.6 · Signed-script mode** · Track P, A and S · Depends on: P1.4, P4.5
  - [ ] A tenant can require that every script carry an operator's Ed25519 signature. The agent verifies it against keys it trusts independently of the server (Q-10) and refuses anything else, an ad-hoc script included.
  - [ ] With the mode on, a test server that tries to run an unsigned or altered script on an endpoint fails.
  - [ ] The mode is a one-way ratchet from the server's side (PR-143). Leaving it, or replacing the tenant root key, takes one of two things. One is a statement signed by the tenant root key under a purpose of its own, bound to that device and to a sequence number so it cannot be replayed. The other is an administrator's action on the machine itself. The root key and the mode are kept in the agent's configuration, writable only by `SYSTEM` and Administrators, with inherited permissions removed. Tested: a test server that sends every frame and policy it can still leaves the agent in the mode.

## Phase 5 · The public kit

What makes v1.0.0 something anyone can install, sign in to and read about. The macOS and Linux agents were `P5.1` and `P5.2` until 2026-12-11, when the owner moved them to the road to 2.0 (`P8.1`, `P8.2`): 1.0 is Windows 10, 11 and Server. The remaining steps keep their numbers, since other documents name them.

- [ ] **P5.3 · The self-hosting kit** · Track O · Depends on: P1.9
  - Note (from `P1.2a`): the kit must make `OWNRMM_SEALING_KEYS` on first start, keep it out of the database's volume, and tell the operator to back it up; `doctor.sh` checks that it is set and well formed. The first operator is `ownrmm-cli bootstrap`, run inside the server's container.
  - Note (from `P1.1`): the server refuses to start unless both listen addresses are loopback (TM-47), which two containers cannot give it. This step adds an explicit setting for a listener on the kit's private network, keeps the proxy's marks required there, and says in `docs/security.md` what then stands between the network and the listeners.
  - Note (from `P0.6`): the kit must provision the three roles, schema `app` and the owner's default privileges as the host does; `crates/ownrmm-db/provision/` is that recipe, written for test databases with throwaway passwords. The migrations rely on the role names being `<database>_owner`, `_web` and `_migration` (MT-18). The server reaches PostgreSQL without TLS (Q-40), so the kit keeps the database on its private network.
  - [ ] `deploy/docker/` brings up `ownrmm-server`, `postgres:18` and Caddy with one command from a copied `.env.example`. A new operator reaches a working console in about a minute on a clean machine, timed and recorded.
  - [ ] `./doctor.sh` checks ports, DNS, certificates, the database and the clock, before and after.
  - [ ] Outside a private network the admin origin is public, so the kit's defaults are passkeys, or a password with TOTP, sign-in rate limits, and no default credential of any kind.
  - [ ] `docs/self-hosting.md` covers Docker and bare-metal systemd with Caddy, upgrades, backups and a restore.
  - [ ] On an isolated lab host, follow the public guide to upgrade an instance and restore its backup into a fresh instance. Verify tenant visibility and compare the restored audit head with the off-host anchor for that backup. Reapply a lab revocation made since the backup before reopening the listener and verify the device stays revoked (threat model, section 6, item 12). Record elapsed time and prerequisites. Exercise core sign-in and inventory with project-operated services unreachable and without a project account.

- [ ] **P5.4 · OpenID Connect sign-in** · Track S and W · Depends on: P1.2a
  - [ ] The authorisation-code flow with PKCE (`S256`), signed `state`, `nonce`, and signature verification against the provider's keys, tested against a local stub and documented for Google, Microsoft Entra, Authentik and Keycloak.
  - [ ] A high-risk action still needs a local step-up after an OpenID Connect sign-in.
  - Note (from `P1.2a`): a session says whether signing in proved a second factor in `NewSession::step_up_ms`. An OpenID Connect sign-in passes `None` there, and the criterion above follows; `mt_80_every_row_is_enforced_for_every_role_and_an_outsider_is_told_nothing` already walks the table with such a session.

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
  - [ ] `docs/security-review.md` lists every finding as fixed, or as accepted by the owner with the reason. Record the revision, scope, review methods, relationship of reviewers to the project, and evidence for each fix. Identify any independent third-party assessment separately so operators can judge the assurance for themselves. The threat model's table is re-checked line by line against the code.

- [ ] **P6.3 · Backups, a restore drill and observability** · Track O · Depends on: P1.9
  - Note (from `P1.2a`): two things were left for this step. An ended session's row stays in `sessions` for good: add the sweep that deletes rows long past their expiry, minding that `sa_view_uses` references them. And nothing re-seals a value under a newer sealing key: a key can be added and the old one must be kept until a command that re-seals exists (`docs/security.md`, section 15). The restore drill needs the sealing keys as well as the database.
  - Note (from `P0.6`): `ownrmm-cli audit verify` verifies every chain as the migration role and prints each chain's head, which is what the anchor of Q-17 is compared with. It reads its connection string from `OWNRMM_MIGRATION_DATABASE_URL`; the host's `migration.env` calls the same value `DATABASE_URL`.
  - [ ] Structured logs, metrics on loopback, and an alert when the service is down that travels by a path OwnRMM itself is not part of.
  - [ ] Nightly backups through the host's system, and a restore drill into a scratch database that verifies the audit chain end to end, with its time recorded. The chain's head is anchored off the host (Q-17).
  - [ ] A written runbook for the worst day, a compromised server: how to revoke every device, rotate what can be rotated, and re-enroll the fleet.

- [ ] **P6.4 · The shadow run** · Track O · Depends on: P6.1, P6.2, P6.3, P4.4, P4.5 · **Owner gate:** enrolling production machines
  - [ ] OwnRMM is deployed beside Datto RMM across the owner's real fleet, canary ring first, for 30 to 60 days that include a full Patch Tuesday cycle.
  - [ ] Rehearse coexistence on lab machines first. Name one tool responsible for changing each Defender setting, installing updates and initiating reboots in each ring. Verify the observing tool leaves those actions alone through a disconnect and reconnect before transferring responsibility on a canary.
  - [ ] Each week compare patch state, Defender state, RustDesk and backup checks with Datto RMM. Resolve discrepancies with timestamped evidence from the endpoint or backup destination. Record the responsible tool, how late each observation was, and the explanation for every difference in `docs/shadow-run.md`, using aggregate counts and synthetic examples.
  - [ ] No machine lost its agent, was rebooted against policy, or was left less protected than before.

- [ ] **P6.5 · Decommission and `v1.0.0`** · Track O · Depends on: P6.4 · **Owner gate:** cancelling Datto RMM and Kaseya, the tag and the release notes
  - [ ] The owner removes the old agents and cancels the subscriptions.
  - [ ] Every machine that ran Datto's antivirus shows Defender active and compliant with its policy within one drift interval of that antivirus being removed (Q-22).
  - [ ] `README.md`, `CONTRIBUTING.md` and `docs/` describe what shipped, the [release checklist](#10-release-checklist) is fully ticked, and `v1.0.0` is tagged and its notes published with the owner's approval.

## Road to 2.0

1.0 replaces Datto RMM and Kaseya on the owner's Windows fleet. 2.0 makes OwnRMM a complete RMM for the businesses, MSPs and sysadmins that 1.0 does not yet serve. The owner chose every phase below, one decision at a time, on 2026-12-11 (D-27), from the research recorded in [docs/community-priorities.md](docs/community-priorities.md#beyond-10-the-road-to-20).

**How it works.** No step here starts before `v1.0.0`, unless the owner says otherwise. After that, each phase ships as a `1.x` release when its steps are done. 2.0 is declared when every phase is ticked (D-27); within each phase, every claim is still measured (D-25). The criteria below are the least each step must prove. When a phase opens, it gets its spec, its waves under [Parallel tracks](#parallel-execution-tracks) and fuller criteria, like any phase. The rules of [How to keep this file](#how-to-keep-this-file) and every invariant of `AGENTS.md` apply unchanged. In particular, a new family of settings is specified under `docs/spec/` before it is built, and a high-risk action asks for step-up on the server.

**Out of scope, even for 2.0:** mobile device management for phones and tablets, a ticketing or billing system of OwnRMM's own (it connects to one instead, `P12.4`), a remote desktop of its own (D-19), a hosted service for other people's fleets, and any AI model hosted by OwnRMM.

### Phase 7 · Software and vulnerabilities

Third-party patching is the gap operators name first (Kaseya's 2024 benchmark: 22%, up from 16%), and every commercial RMM has it. This phase comes first after 1.0.

- [ ] **P7.1 · Packages and deployment** · Track P, S, A and W · Depends on: v1.0.0
  - Spec: `docs/spec/software.md`, written first. It records how the agent finds and runs WinGet as `SYSTEM`, from Microsoft's documentation, with the date.
  - [ ] A package is a WinGet identifier or a file in the tenant's own package store, pinned by SHA-256 and, where it is signed, by its signer. An operator installs, updates or removes it on a device, a site or a saved filter's devices.
  - [ ] Install, update and removal run as `SYSTEM`, and success is read back from the machine as the installed version, never from an exit code alone. A failed or partial install says why.
  - [ ] Required and forbidden software is desired state. The agent installs what is missing and removes what is forbidden from its cached policy, connected or not (`P2.4`), and reports what it changed.
  - [ ] Verified on Windows 10, 11 and Server lab machines, including a package whose hash no longer matches, which is refused.

- [ ] **P7.2 · Third-party patching** · Track P, S, A and W · Depends on: P7.1, P3.2
  - [ ] Application updates follow `P3.2`'s rings, approvals, holds and maintenance windows. A policy says what happens to an application that is running: wait, close it after the user's notice (`P3.2`'s notice mode), or skip until the next window.
  - [ ] Application patch state and latency join `P3.3`'s dashboard and exports, and reconcile to the same device totals.
  - [ ] The applications OwnRMM can patch are listed plainly, with how each one's updates are found. An application it cannot patch is shown as such, never as up to date.
  - Note: before choosing the catalog, ask which packages, release channels and exceptions block a switch ([community priorities](docs/community-priorities.md#ranked-decisions), rank 6).

- [ ] **P7.3 · Vulnerabilities** · Track P, S and W · Depends on: P7.1
  - [ ] OS builds and installed software are matched to published CVEs, with CISA's Known Exploited Vulnerabilities catalog ranked first. The server fetches its feeds on a schedule, as an outbound request checked as `AGENTS.md` section 11 says. An instance with no internet imports them as a file.
  - [ ] A finding names the update or package that fixes it, and closes when the device reports the fixed version.
  - [ ] Tested against a fixed snapshot of the feeds. An unknown or ambiguous match is shown as unknown, never as clean.

- [ ] **P7.4 · Feature updates, drivers and firmware** · Track P, A, S and W · Depends on: P3.2, P1.6
  - [ ] Windows feature updates and the Windows 10 to 11 upgrade run as a campaign: readiness from `P1.6`, a ring, a window, `P3.2`'s notice, a result for each device, and a pause that holds every device not yet started.
  - [ ] Driver and BIOS updates come through Windows Update's driver category, then through Dell's, HP's and Lenovo's own command-line tools where they are installed. Each make is verified on a physical lab machine of that make, and which machines those are is the owner's to say when the phase opens.
  - [ ] A failed upgrade leaves the device on its previous version and reports why.

### Phase 8 · macOS and Linux

Broad platform support, moved out of 1.0 on 2026-12-11. `P8.1` and `P8.2` were `P5.1` and `P5.2`. Their criteria are unchanged, apart from depending on Phase 7 for applications.

- [ ] **P8.1 · The macOS agent** · Track A · Depends on: P1.5, v1.0.0 · **Owner gate:** an Apple Developer ID for signing and notarisation
  - [ ] A `launchd` daemon for arm64 and x64, with inventory, `zsh`, `bash` and `osascript` scripts, and a POSIX PTY shell.
  - [ ] Compliance for FileVault, Gatekeeper, SIP, XProtect and the firewall; `softwareupdate` and Homebrew inventory and updates under the same ring model.
  - [ ] RustDesk, Duplicati and Time Machine monitors, and a signed, notarised `.pkg`.
  - Note (owner, 2026-12-10): the owner already has an Apple Developer ID and makes signing available when this step is reached (Q-37). Build and test unsigned until then.

- [ ] **P8.2 · The Linux agent** · Track A · Depends on: P1.5, v1.0.0
  - [ ] A systemd service for x64 and arm64, with inventory, `bash`, `sh` and `python3` scripts, and a POSIX PTY shell.
  - [ ] Package updates through `apt`, `dnf`, `pacman` and `zypper`, and posture for the firewall (UFW, nftables), SSH and automatic updates.
  - [ ] RustDesk, Duplicati, restic and systemd-unit monitors; a `.deb`, an `.rpm` and a tarball built in CI, with the distributions tested listed in `docs/` (Q-18).

- [ ] **P8.3 · Applications and vulnerabilities on macOS and Linux** · Track P, A and S · Depends on: P8.1, P8.2, P7.1, P7.3
  - [ ] Phase 7's package model on Homebrew and `.pkg` installers, and on each distribution's own packages: install, update, remove, required and forbidden.
  - [ ] Phase 7's vulnerability matching for macOS builds and distribution packages, using each vendor's own security data, with the source of each recorded.

### Phase 9 · Desired state beyond Defender

The model of D-17, applied to more of the machine. A setting is typed and versioned, set at the level of the cascade it belongs to, enforced offline from the cached policy, read back after every write, and never fought when something else owns it (R-4).

- Spec: `docs/spec/baselines.md`, one section for each family, with the interfaces used, what owns a setting when the agent cannot, and each source with its date. Like the Defender baseline, it is read twice before code is built from it.

- [ ] **P9.1 · BitLocker and recovery keys** · Track P, A, S and W · Depends on: P2.1, P2.4
  - [ ] Policy can require BitLocker on the OS drive and on fixed data drives, with the encryption method and protector it names. The agent turns it on and reads it back. A drive that Group Policy or an MDM controls is reported as managed elsewhere.
  - [ ] Each recovery password is read on the device and stored sealed. A key that changes on the device replaces the stored one, and the previous key is kept for 90 days.
  - [ ] Revealing a key needs the role, a fresh step-up and writes one audit entry naming the device and volume. Policy can rotate the key after a reveal. An auditor sees that a key exists, never the key.
  - [ ] FileVault recovery keys on macOS are escrowed the same way once `P8.1` is done.
  - [ ] The threat model states what the server holding every disk's key is worth to a thief, and what sealing and step-up leave.
  - Note: HHS's breach guidance treats encrypted data as secured only if the key is kept apart from the data ([HHS](https://www.hhs.gov/hipaa/for-professionals/breach-notification/guidance/index.html)). The recovery password is readable through WMI ([GetKeyProtectorNumericalPassword](https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectornumericalpassword-win32-encryptablevolume)).

- [ ] **P9.2 · Local administrator passwords** · Track P, A, S and W · Depends on: P9.1
  - [ ] Policy names a local administrator account for each device. The agent sets a random password of the policy's length, rotates it on a schedule and after each reveal, and sends it sealed. A reveal works as for a BitLocker key.
  - [ ] Membership of the local Administrators group is desired state with an allowlist. This extends D-20's alert on an unexpected administrator.
  - [ ] A device where Windows LAPS already backs up to Active Directory or Entra ID is reported and left alone, so that a password never has two managers.
  - Note: Windows LAPS backs up only to Active Directory or Entra ID ([LAPS CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/laps-csp)), so a workgroup PC has no Microsoft escrow at all.

- [ ] **P9.3 · Hardening families** · Track P, A, S and W · Depends on: P2.1, P2.4
  - [ ] Each of these is a typed family, enforced and repaired offline as Defender is:
    - Windows Firewall on for each profile, with its default inbound action;
    - a screen lock after inactivity, and a lockout after failed sign-ins;
    - autorun off;
    - removable storage allowed, read-only or blocked;
    - SMBv1 off.
  - [ ] Generic resources: a service's start type and state, a registry value, and a scheduled task's presence, each declared, enforced and reported with the level that set it.
  - [ ] A setting that Group Policy or an MDM owns is reported as managed elsewhere and never fought. The agent never writes Group Policy's own registry values (the reasoning of Q-28).

- [ ] **P9.4 · Baselines mapped to frameworks** · Track P and W · Depends on: P9.1, P9.2, P9.3
  - [ ] A baseline template aligned to CIS Controls v8.1, Implementation Group 1. Each of its settings is mapped to Cyber Essentials and to the Essential Eight's maturity levels, and each source is recorded with its date.
  - [ ] The compliance matrix (`P2.5`) shows each family as it shows Defender, and Phase 13's evidence packs read from it.

### Phase 10 · Technician tools, remote support and incident response

What a technician does every day without disturbing the person at the desk, and what they do when a machine looks compromised.

- [ ] **P10.1 · Background tools** · Track P, A, S and W · Depends on: P1.4
  - [ ] The tools:
    - files: browse, download, and upload, bounded in size;
    - processes: list and end;
    - services: start, stop, restart, and change start type;
    - event logs: query and filter;
    - the registry: read, and write with step-up.
  - [ ] Each tool is a row of the permission table, and each use writes one audit entry. Nothing a device returns is rendered as markup.
  - [ ] Each works while the user is signed in and undisturbed, verified on Windows 10, 11 and Server, and on macOS and Linux where the tool applies.

- [ ] **P10.2 · Custom fields, saved filters and Wake-on-LAN** · Track P, D, S, A and W · Depends on: P1.4, P2.7
  - [ ] Custom fields per tenant, typed as text, number, date, choice or flag. Only a script's declared output or an operator writes one. They are shown and filtered in the fleet table, and monitors can use them.
  - [ ] Saved filters (dynamic groups) over inventory, custom fields and state are targets for scripts, schedules, policy and reports, resolved when they run. A bulk action shows its device count first, and needs step-up above a size the tenant sets.
  - [ ] Wake-on-LAN through another online agent on the same subnet, audited.

- [ ] **P10.3 · Remote support, deeper** · Track A, S and W · Depends on: P4.1
  - [ ] Attended access, where the user accepts, and unattended access are policy for each tenant.
  - [ ] Where RustDesk supports it, a secret for one session is made on the device and shown to the technician once; the server never stores it. Check what RustDesk offers in its own documentation first.
  - [ ] Session start and end are recorded from RustDesk's own records, not from the click (`P4.1`'s launch evidence, extended).
  - [ ] A tenant may name another remote tool it already uses. OwnRMM opens it from a URL template with the device's identifier and audits the launch. D-19 stands: OwnRMM builds no remote desktop of its own.

- [ ] **P10.4 · Incident response** · Track P, A, S and W · Depends on: P2.2, P10.1
  - [ ] Isolating a device makes its firewall allow only OwnRMM's own connection until an operator lifts it. It needs step-up, and it survives a reboot and a lost connection.
  - [ ] Defender actions from the device page: a quick or full scan, a signature update, the threat history, and remediation.
  - [ ] A triage bundle (processes, autoruns, recent event logs, network connections), hashed and kept as script output is (Q-11).
  - [ ] The presence and health of common EDR agents (Microsoft Defender for Endpoint, Huntress, SentinelOne, CrowdStrike and others) are reported per device, so that evidence packs can say which machines have one. Defender Antivirus alone is antivirus, not EDR, on insurers' forms.

- [ ] **P10.5 · Asset lifecycle** · Track A, S and W · Depends on: P1.6
  - [ ] Each laptop reports its battery's design and full-charge capacity, and its cycle count where reported. A monitor alerts below a set health.
  - [ ] Archiving a retired device revokes its agent and keeps its history and audit trail. The device can still be found, and restored.
  - [ ] Warranty dates from Dell, HP and Lenovo, opt-in for each tenant with the tenant's own API key (sealed), shown with the date they were read.

### Phase 11 · Network, servers and backups

Monitoring past the machines that run an agent. Nearly every commercial RMM discovers and polls network devices; Level and Action1 are the exceptions.

- [ ] **P11.1 · Probes and discovery** · Track P, A, S and W · Depends on: P1.6
  - [ ] An operator gives a Windows or Linux agent the probe role for a site, with step-up. The probe finds devices on the subnets its policy names (ARP, ping) and lists unmanaged computers. It installs the agent on one only when an operator says so, with step-up.
  - [ ] A probe never listens, and sends nothing outside the networks its policy names.

- [ ] **P11.2 · SNMP and network checks** · Track P, A, S and W · Depends on: P11.1, P2.6
  - [ ] SNMP v2c and v3 (authPriv) polling of switches, firewalls, printers, UPS units and NAS boxes, with interface, status and supply readings. Credentials are sealed.
  - [ ] Ping, TCP port, HTTP and TLS certificate-expiry monitors run from a probe or from the server, with D-20's alert rules. The server's own checks cannot reach its own network (`AGENTS.md`, section 11).

- [ ] **P11.3 · Windows Server roles** · Track A, S and W · Depends on: P2.6
  - [ ] Monitors for:
    - Active Directory replication and services, DNS, and DHCP scope use;
    - Hyper-V virtual machines' state, checkpoint age and replication;
    - SQL Server services and last backup, and IIS application pools;
    - Storage Spaces, and RAID controller health where the vendor's tool is installed;
    - certificates in the machine store nearing expiry.
  - [ ] Each is verified on a lab server with the role installed, and reported as not applicable elsewhere (D-9).

- [ ] **P11.4 · More backup monitors** · Track A, S and W · Depends on: P4.2
  - [ ] Veeam Agent and Backup & Replication, Windows Server Backup, restic, Borg, Kopia, Macrium, Synology Active Backup and Time Machine: the last result, its age and any error, read on the machine with no backup secret sent to the server.
  - [ ] A restore test is recorded: who, when, what was restored and whether it opened. A report can then tell "backed up" from "restore tested", for each device.

### Phase 12 · API, automation and connectors

Everything the console does becomes available to an operator's own scripts and tools, and OwnRMM connects to the systems an MSP already runs.

- [ ] **P12.1 · Service accounts and the public API** · Track P, D and S · Depends on: v1.0.0
  - [ ] Service accounts with scoped, expiring tokens, stored as hashes. Each token is bound to rows of the permission table and to tenants. A token cannot pass step-up, so it cannot perform a high-risk action alone. How a token passes the request guard is written in `docs/security.md` before it is built.
  - [ ] An OpenAPI document generated from `ownrmm-proto`, versioned, with a written promise of compatibility. The console uses nothing the document does not describe.
  - [ ] `ownrmm-cli` and a PowerShell module over the public API.

- [ ] **P12.2 · Policy as code and data export** · Track P, S and W · Depends on: P12.1
  - [ ] Policies, scripts, monitors and saved filters export to files and apply from them, with a diff first. An apply writes one audit entry for each change.
  - [ ] A tenant's whole data (devices, inventory, history, policies, scripts, alerts and the audit chain) exports to a documented open format, and the chain in the export verifies with `ownrmm-cli`. Leaving OwnRMM is easy.

- [ ] **P12.3 · An MCP server** · Track S · Depends on: P12.1
  - [ ] `ownrmm-cli` serves MCP over the public API with a service-account token, so an operator's own AI tool can read the fleet and propose actions.
  - [ ] A proposed change waits in the console for a person's approval, with step-up where the row needs it. The audit entry names the approver and marks the action as AI-proposed.
  - [ ] OwnRMM hosts no model and makes no outside request of its own (no telemetry).

- [ ] **P12.4 · Ticket and documentation connectors** · Track S and W · Depends on: P2.6, P12.1
  - [ ] Ticket connectors open, update and close one ticket per incident (`P2.6`'s incident and event IDs): Zammad first, which the owner uses, then HaloPSA, Autotask and ConnectWise PSA. A retried delivery never opens a second ticket.
  - [ ] Assets and their inventory are kept in step with Hudu and IT Glue, one way, from OwnRMM.
  - [ ] Each connector's secret is sealed, and its destination is checked as any outbound request is.

- [ ] **P12.5 · Alert channels and the event stream** · Track S and W · Depends on: P2.6
  - [ ] Microsoft Teams joins `P2.6`'s channels through a Workflows webhook (Microsoft retired Office 365 connectors in 2026), along with Telegram, Matrix and Gotify.
  - [ ] Every outgoing webhook is signed with an HMAC over its body and a timestamp, with a secret for each route.
  - [ ] The audit log and alert events stream to a SIEM, over syslog with TLS and as JSON lines. Each audit entry carries its chain hashes.

- [ ] **P12.6 · Coming from another RMM** · Track S and W · Depends on: P12.1
  - [ ] Import tenants, sites and the user's own scripts, with their parameters, from CSV and from the export files of the most common RMMs, with a dry run first.
  - [ ] A published guide to running OwnRMM beside the old tool, where one tool owns each setting, update and reboot (from `P6.4`'s rehearsal).
  - [ ] Only exports of the user's own data are read; no code of another product is (D-1).

- [ ] **P12.7 · The community script library** · Track P and O · Depends on: P1.4, P4.6
  - [ ] Scripts in the repository, MIT-licensed, each with typed parameters, a test on lab machines and a review by someone who did not write it. Each release lists every script's hash in a manifest signed as releases are (D-12), under a purpose of its own (PR-20).
  - [ ] A tenant imports a script by version and hash. A newer version is offered, never applied silently.
  - [ ] In signed-script mode, an imported script still needs a signature from one of the tenant's own operators (D-13).

### Phase 13 · Reports, evidence and MSP features

What an MSP hands its clients, and what lets it run many clients from one instance.

- [ ] **P13.1 · Reports** · Track S and W · Depends on: P3.3
  - [ ] Reports for each tenant on fleet health, patching and latency, Defender and posture, backups, alerts and changes. They are built on the server with no outside service, scheduled and emailed, and carry the tenant's logo.
  - [ ] Each states its scope, time and policy, carries its own hash and the audit chain's head, and verifies with `ownrmm-cli`.

- [ ] **P13.2 · Evidence packs** · Track P, S and W · Depends on: P13.1, P9.4
  - [ ] Packs mapped to the HIPAA Security Rule, CIS Controls v8.1 IG1, Cyber Essentials, the Essential Eight and common cyber-insurance questions. Each says what OwnRMM can show and what it cannot (training, backup immutability, MFA outside OwnRMM unless `P13.6` supplies it), and names its sources with their dates.
  - [ ] A pack covers a stated period of up to 12 months from stored history, not only today's state.

- [ ] **P13.3 · Custom roles and SCIM** · Track P, D and S · Depends on: P1.2b
  - [ ] Custom roles made from rows of the permission table, beside the four built-in roles (D-7). A custom role can never hold a `super_admin` row, and the walk of MT-80 covers custom roles.
  - [ ] SCIM 2.0 provisioning of operators from an identity provider. Each change is audited, and a deprovisioned operator's sessions end at once.

- [ ] **P13.4 · Client portal and branding** · Track S and W · Depends on: P13.1, P13.3
  - [ ] A client's own users sign in to a portal that shows their tenant's devices and reports and lets them raise a request. They can change nothing, and the portal is a role like any other.
  - [ ] Per-tenant branding (name, logo, colours) of the portal, the tray app and reports. The agent's binary and its signature never change.

- [ ] **P13.5 · The tray app** · Track A, S and W · Depends on: P3.2, P12.4
  - [ ] Built on `P3.2`'s notice mode: the same binary, running in the user's session as the user, holding no key.
  - [ ] "Get help": the user describes the problem, and the request carries device facts and, only if the user agrees, a screenshot. It opens an incident or a ticket.
  - [ ] "About this computer" shows the device's name and address and the tenant's support contact. Self-service installs offer the applications the tenant approved (`P7.1`). A tenant can turn the tray app off.

- [ ] **P13.6 · Microsoft 365, read-only** · Track S and W · Depends on: P12.1
  - [ ] A tenant connects its Microsoft 365 tenant by granting an app read-only scopes. The secret is sealed.
  - [ ] Users, MFA registration, licences, and each device's Entra join and Intune state are read on a schedule, shown beside the device, and used by the evidence packs.
  - [ ] Nothing is changed in Microsoft 365. User onboarding and offboarding stay with the admin centre or a tool built for it.

### Phase 14 · Mobile apps and languages

- [ ] **P14.1 · iOS and Android apps** · Track W · Depends on: P12.1, P1.8 · **Owner gate:** the store accounts and each publication
  - [ ] Built with Tauri 2 from the console's own code, under `mobile/`. Like the fuzz harness, it is outside the seven crates, with its own lockfile, and its packages are recorded in `licenses/`.
  - [ ] Sign-in with a passkey. On a phone an operator triages and acknowledges alerts, reads a device, runs an approved script and passes step-up.
  - [ ] No push service of the project's own: alerts reach phones through ntfy or Pushover, as in 1.0, and the app opens an alert from their link.
  - [ ] The apps can be built and installed from source as well as from the stores.

- [ ] **P14.2 · Languages** · Track W · Depends on: P1.8
  - [ ] The console, the tray app and the mobile apps are translatable, with dates, numbers and time zones that follow the locale. They ship in English and in the languages contributors maintain, each checked by a native speaker.
  - [ ] A missing translation falls back to English, and a test fails on any string that is not in the catalog.

### Phase 15 · Hardening OwnRMM itself

The ideas the plan review parked until after 1.0, and the agent tamper protection operators ask for. Each is measured against the threat model.

- [ ] **P15.1 · Two-person approval** · Track P, D, S and W · Depends on: P10.2
  - [ ] An action on a whole tenant or fleet (a bulk script, a policy that weakens protection, revoking many devices) waits for a second operator's approval. Both are audited, and the approver cannot be the requester.

- [ ] **P15.2 · Device keys in the TPM** · Track A and S · Depends on: P1.5
  - [ ] Where a machine has a TPM 2.0, the device key is made in it and cannot be exported; elsewhere it is a software key as D-11 says. Each device reports which.
  - [ ] An enrolled device moves to a TPM key without re-enrolling, by a proof that its old key signs.

- [ ] **P15.3 · Commands signed by the operator's passkey** · Track P, A and S · Depends on: P1.2b, P4.6
  - [ ] A high-risk command carries a WebAuthn assertion made by the operator's own passkey over the command's bytes. The agent checks it against keys it trusts independently of the server, so step-up holds even against a server that has been taken over.

- [ ] **P15.4 · The second security review** · Track O, with fixes in every track · Depends on: Phases 7 to 14, P15.1, P15.2, P15.3, P15.5
  - [ ] An adversarial review of everything 2.0 added, recorded in `docs/security-review.md` as `P6.2`'s was, with every finding fixed or accepted by the owner.

- [ ] **P15.5 · Uninstall needs a code** · Track A, S and W · Depends on: P4.4
  - [ ] Removing the agent needs a one-time code, made in the console with step-up and audited, and the MSI refuses to remove the agent without it. The threat model states what a local administrator can still do.

### Phase 16 · Scale and availability

1.0 proves 2,500 agents on one shared host. 2.0 serves larger MSPs and companies, and survives one machine failing.

- [ ] **P16.1 · Several server instances** · Track S and O · Depends on: v1.0.0
  - [ ] Several instances share the agent connections behind the proxy, and a job reaches its device whichever instance holds its connection.
  - [ ] Upgrades with no downtime for operators. Agents reconnect by themselves.

- [ ] **P16.2 · A database that survives a machine** · Track D and O · Depends on: P16.1
  - [ ] PostgreSQL with a standby and failover. The server reaches a database on another machine over TLS, with the TLS backend pinned and recorded like any crate (Q-40 reopened).

- [ ] **P16.3 · The 25,000-agent proof** · Track O and S · Depends on: P16.1, P16.2
  - [ ] The test runs 25,000 agents for 24 hours, with a reconnect storm and one server instance killed mid-run. No job may be lost or duplicated, and the run is measured and recorded in `docs/load-test.md` (D-25).

### Phase 17 · 2.0

- [ ] **P17.1 · `v2.0.0`** · Track O · Depends on: Phases 7 to 16 · **Owner gate:** the tag and its release notes
  - [ ] Every step of Phases 7 to 16 is ticked and has shipped in a `1.x` release.
  - [ ] `README.md`, `CONTRIBUTING.md`, `docs/` and the site describe what shipped.
  - [ ] `v2.0.0` is tagged and its notes published with the owner's approval.

## 2.0 release checklist

2.0 is feature-complete when each line holds (D-27). Each claim within it is still measured (D-25).

- [ ] Applications are deployed, patched and removed in rings with evidence, and vulnerabilities are matched and closed (Phase 7).
- [ ] macOS and Linux agents enroll, report, patch and run scripts over the same protocol (Phase 8).
- [ ] BitLocker, local administrator passwords and the hardening families are desired state, with keys and passwords escrowed behind step-up (Phase 9).
- [ ] Background tools, custom fields, saved filters, deeper RustDesk support, incident response and asset lifecycle are in the console (Phase 10).
- [ ] Probes discover and poll the network, and server roles and the major backup tools are monitored (Phase 11).
- [ ] The public API, policy as code, the MCP server, the ticket and documentation connectors, the SIEM stream, the importers and the community library work (Phase 12).
- [ ] Reports, evidence packs, custom roles, SCIM, the client portal, branding, the tray app and Microsoft 365 reading work (Phase 13).
- [ ] The iOS and Android apps are published with the owner's approval, and the interfaces are translatable (Phase 14).
- [ ] Two-person approval, TPM keys, passkey-signed commands and uninstall codes are in, and a second security review is closed (Phase 15).
- [ ] 25,000 agents with a server instance killed, by measurement (Phase 16).
- [ ] `v2.0.0` is tagged with the owner's approval (`P17.1`).

## Ideas not yet scheduled

Ideas that are not decisions. Each becomes a step only if the owner adds it. Everything that was here on 2026-12-10 is now a step on the road to 2.0: two-person approval (`P15.1`), TPM keys (`P15.2`), passkey-signed commands (`P15.3`), third-party patching (`P7.2`) and network monitoring (Phase 11).

- Running a script as the signed-in user, for per-user settings and installs. 1.0 runs every script as `SYSTEM` (`P1.6`). This would need the care that `P3.2`'s notice mode takes across sessions, and a row of the permission table of its own.

When you find work you are not doing now, add it here or as a step, never only in chat or a commit message.

---

## Handoff log

Newest first. Keep three entries (3–5 short bullets each) and move older ones to `docs/build-history.md`, at its marker line.

**2026-12-11 · The public site, the console placeholder and the brand artwork redesigned (`917f96f`, live on ownrmm.com).**

- The homepage separates what is built from the Windows roadmap, and the road to 2.0 opens in a `<details>` element with no JavaScript. The old section links still land, and the console placeholder shows the new wordmark and stays disconnected.
- `docs/brand/draw.mjs` draws the new three-facet mark, the wordmarks and the server illustration in both schemes. Run again in a scratch copy, it reproduced every file except the social card's font-rendered text. No dependency changed.
- Review fixes before commit: the tracker link is a literal (the site's lint refused a computed external `href`), headings are tracked less tightly, the security band is darker and edged in the dark scheme, and the illustration's alt text names all four managed computers.
- **Evidence** (owner's Mac): both web gates passed, with Vitest at 32 site and 22 console tests. Playwright passed in all five projects, with 41 site tests passed, 4 skipped by design, and 20 console tests passed; the axe WCAG 2.2 AA checks ran in both schemes.
- **Next:** unchanged, `P1.2b` or `P1.3`, with `P1.5` beside either.

**2026-12-11 · A design review's five points checked against the specs (docs only).**

- **Already covered:** the server cannot switch signed-script mode off (PR-143, TM-17); one `LISTEN` connection, not one per agent (MT-23); presence in memory with batched flushes (MT-40); metrics partitioned and dropped (Q-12); Authenticode signing (D-22, Q-3); and the name (Q-20).
- **Added:** `P1.3` measures the presence flush's churn on `devices`. `P1.4` stops a lost wakeup from stranding a job and sizes `job_output`'s retention. `P1.6` stores inventory only when it changed, and states that every 1.0 script runs as `SYSTEM`. `P3.2` treats the notice pipe as untrusted. `P4.5` makes the rollback independent of the new program and settles PR-130 after an outage. `P4.6` names the legitimate way out of signed-script mode.
- **Idea, not scheduled:** running a script as the signed-in user.
- **Next:** unchanged. `P1.2b` or `P1.3`, with `P1.5` beside either.

**2026-12-11 · The road to 2.0, decided by the owner one question at a time (docs only; nothing deployed).**

- **1.0 is narrower:** the macOS and Linux agents left 1.0 (`P5.1` and `P5.2` are now `P8.1` and `P8.2`). Windows Server, the kit, OIDC and the docs site stay. D-9 was reworded, and D-27 records the road to 2.0.
- **1.0 gained** (owner-approved): fuller inventory, Windows 11 readiness, ESU licence year and Secure Boot certificates (`P1.6`); agent-removal and unexpected remote-tool alerts (`P2.6`); a reboot notice in the user's session (`P3.2`); patch latency (`P3.3`); and mass deployment (`P4.4`).
- **Road to 2.0:** Phases 7 to 16, each a `1.x` release: software and vulnerabilities first, then macOS and Linux, desired state beyond Defender, technician tools, network and server monitoring, the API and connectors (Zammad first, an MCP server), reports and MSP features, Tauri mobile apps and languages, hardening, and 25,000 agents with HA. 2.0 is feature-complete when Phase 17 is ticked.
- **Research:** three surveys (operator demand, nineteen competing products, compliance and insurance) are summarised with sources in [community priorities](docs/community-priorities.md#beyond-10-the-road-to-20).
- **Next:** unchanged. `P1.2b` or `P1.3`, with `P1.5` beside either.
