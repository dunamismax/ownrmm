# OwnRMM build tracker

What is left to build for OwnRMM 1.0 and on the road to 2.0, and where it stands. Read [AGENTS.md](AGENTS.md) first, then **Now**. The [phase overview](#phase-overview) gives the order, and every open step has acceptance criteria that can be checked.

**Finished work is not kept here.** Once a step or phase is done and its record is complete, move it word for word to `docs/build-history.md`, along with older handoffs. Agents do not read that file during normal work: what still applies lives here, in [AGENTS.md](AGENTS.md) and in `docs/` (see [How to keep this file](#how-to-keep-this-file)).

**Jump to:** [Now](#now) · [The 1.0 product](#the-10-product) · [How to keep this file](#how-to-keep-this-file) · [Settled decisions](#settled-decisions) · [Known risks and fallbacks](#known-risks-and-fallbacks) · [Open questions](#open-questions) · [Phase overview](#phase-overview) · [Parallel tracks](#parallel-execution-tracks) · [Release checklist](#10-release-checklist) · [Phase 1](#phase-1--the-core-slice) · [Phase 2](#phase-2--defender-and-alerting) · [Phase 3](#phase-3--windows-update) · [Phase 4](#phase-4--remote-support-backups-and-signed-distribution) · [Phase 5](#phase-5--the-public-kit) · [Phase 6](#phase-6--proof-and-10) · [Road to 2.0](#road-to-20) · [2.0 checklist](#20-release-checklist) · [Handoff log](#handoff-log)

## Now

| | |
| --- | --- |
| **Current phase** | **Phase 1 · The core slice**, in progress: `P1.1` (the server's security baseline) and `P1.2a` (operators, sessions, roles and step-up, with a password and a TOTP code) are built, and `P1.2g` bounded how long a client can hold a request. `P1.8a` gave the console its design kit and one local origin in front of a real server. `P1.2s` made every route judge its authority again where it commits, after every wait, and is closed. `P1.2` was split: passkeys and the routes that manage operators are `P1.2b`. Phase 0 closed on 2026-12-11, when `P0.7` put the site live at https://ownrmm.com. |
| **Next step** | `P1.2m` closed on 2026-12-13: MT-95's lock order was read by a session of its own, and its corrections are in the rule and noted under the steps that own the code. Next on Track P, one at a time: `P1.2d` (with Track D), `P1.3a` and `P1.4a`; `P1.2o` waits for `P1.2d` alone, and Q-79 may change how it locks the actor's row. `P1.8e` (Track O) is built and lands next in this wave, before `P1.8b` (Q-70), and `P1.5a` (Tracks A and O) can start early; `P1.8b` waits for `P1.8e` and `P1.2b`. Land contract changes before consumers. |
| **In progress** | `P1.8e` (Track O, with Track W for its tests) is built in the working tree and lands next in this wave. No lab is reserved. |
| **Background run** | The push that closes `P1.2m` changes prose in three documents. `docs/spec/multi-tenancy.md` is one of them, which `authz.rs` embeds, so the Rust jobs start. Check CI on arrival. |
| **Community priorities** | The [operator research](docs/community-priorities.md) compares existing offerings and traces seven priorities to practitioner accounts and published evidence. At the Windows lab walkthrough (`P1.10`), record which task an evaluator could replace and where they stopped or needed help. Each outside invitation requires the owner's approval (Q-43). |
| **Waiting on the owner** | Nothing blocks Phase 1's build steps. Q-79 is open: whether every change takes its own operator's row exclusively, because the bound behind Q-78 did not hold (`P1.2m`); Q-78 stands until the owner answers. The owner answered Q-42 and Q-55 to Q-78 on 2026-12-13, and chose the sealing keys' place (Q-48) and the route to the operator hostname's certificate (Q-35); `P1.9a`'s blockers stay recorded privately. Before lab work confirm Q-21 aliases, snapshots and host permissions privately. `P1.9d` needs Q-34's hostnames, the owner-staged zone credential and a separate approval for each DNS record, and shows the owner the Caddy rebuild's command before it runs it (Q-35). P4.4c brings the CI signing design back to the owner (Q-49). Q-54 waits until before `P15.2`. |
| **Live site** | [ownrmm.com](https://ownrmm.com) and the host's current symlink both identify `917f96f` (checked 2026-12-12). The server is undeployed; what the host gives it was read on 2026-12-13. [Site runbook](deploy/site/README.md) · [server runbook, begun](deploy/README.md) |
| **Host follow-up** | The host's backup of 2026-12-12 restored ownrmm.com's files; its failures were in other projects, which are outside this repository. A host address or DNS change can strand the site, and is an owner gate (Q-7). |
| **`main`** | The protocol and manifest checks, PostgreSQL tenant isolation, job queue and audit chains are built. The server has two guarded loopback listeners, with health and eleven operator API routes covering sign-in, sessions, step-up, password changes, tenants, roles and audit logs. Every one judges its authority again where it commits: under the locks on the rows it rests on, in one documented order, and against the clock after the last lock. A read never renews a session. On both listeners a request's headers, its body and an upgrade in progress each have a deadline and a bound. The CLI can bootstrap the first operator and verify the audit chains. The agent and policy engine are placeholders. The console has its colour tokens, both themes and a `/style` page, and one local origin serves it in front of a real server in its tests; it has no sign-in page yet. The static public site is live. |
| **Last updated** | 2026-12-13, `P1.2m` (prose only): MT-95's lock order was read by a separate session, nine corrections are in the specs, and Q-79 is new. Earlier the same day the owner's decisions and `P1.2r`, `P1.2t`, `P1.2f`, `P1.2c`, `P1.2g`, `P1.2p`, `P1.2v`, `P1.8a`, `P1.9a` and `P1.2s` landed. |

## The 1.0 product

OwnRMM 1.0 is a remote monitoring and management platform that a small IT team hosts itself: one **Rust** server (`ownrmm-server`), one small native **Rust** agent (`ownrmm-agent`) on every managed computer, a static **SvelteKit 3 + Svelte 5** console, and **PostgreSQL 18** as the only thing that holds state. It manages Windows 10, 11 and Server for many tenants at once, each with its own sites, devices, policies, operators and audit trail.

An operator signs in with a passkey and sees every device of the tenants they may see, with what matters about each: inventory, disk and memory, pending reboots, patch state, Defender state, RustDesk and backups. They set policy once, at the level it belongs to (everyone, one tenant, one site, one ring, one device), and the agent holds each machine to it whether or not it can reach the server. Defender's protections and attack surface reduction rules are enforced, and an exclusion that policy did not allow raises an alert. Windows updates arrive in staged rings, inside maintenance windows, with reboots that never surprise the person at the desk. The operator runs an approved library script within their role or opens a shell after a fresh second proof, and every such action is in an append-only log.

A token cannot authenticate as an enrolled device. An offline key protects the signed updater. In default mode a compromised server can still run arbitrary code as `SYSTEM`, including replacing files. Signed-script mode needs independent authorization on every execution path (P4.6). See [residual risk](docs/spec/threat-model.md#6-what-remains) before making a containment claim.

1.0 is declared by proof, not by a feature count (D-23): 2,500 simulated agents held for at least 30 minutes on the host, a written security audit with every finding closed, and a 30 to 60 day run beside Datto RMM on the owner's real fleet through one Patch Tuesday, after which Datto RMM and Kaseya are cancelled.

**Not in 1.0:** the macOS and Linux agents, patching of third-party applications, monitoring of network devices, and everything else on the [road to 2.0](#road-to-20) (D-27). **Not in the plan at all, even for 2.0:** a remote desktop of its own (RustDesk does that, D-19), a ticketing or billing system of its own, mobile device management, a hosted service for other people's fleets, and an AI model hosted by OwnRMM.

**First usable milestone (end of Phase 1):** on a lab Windows 11 PC and a lab Windows 10 PC, run one install command, see both machines appear in the console with their inventory, run a script on each and watch its output arrive live, and read the audit entry it left.

The [1.0 release checklist](#10-release-checklist) defines "done" precisely.

## How to keep this file

1. **Orient.** Read [AGENTS.md](AGENTS.md), then **Now** (and any scoped `AGENTS.md` in a directory you edit). Run `git status --short --branch` and `git log -5 --oneline`. Preserve unrelated work in the tree. Check recent runs (`gh run list --limit 3`): a real failure is the session's first job before any new step.
2. **Choose.** The owner's current request comes first. Otherwise take the step the coordinating session assigned, or **Next step**, or the first unchecked step in the current phase whose dependencies are ticked and whose track is free ([Parallel tracks](#parallel-execution-tracks)).
3. **Claim without commit churn.** Do not make a separate commit or push just to claim a step. Note it under **In progress** locally, and commit the code, this file's record and any history move together when the step is finished.
4. **Build and verify.** Write tests with the code. Indented checkboxes under each step are its **Done when** criteria: verify every one through its real entry point (the server's API, the agent on a real operating system, the browser, or the live host) as well as with automated suites. Follow the two-tier local gate in [AGENTS.md](AGENTS.md#4-git).
5. **Record concisely.** Tick each verified criterion, then tick the step. Add a **1–2 sentence** `Evidence:` line (commit hash, test counts, key measured numbers, and for anything that ran on Windows, which machine). Longer tables and write-ups belong in `docs/`. For partial work, leave the step unchecked and add a crisp `Remaining:` line.
6. **Move finished work out immediately.** Once a ticked step is verified (and deployed, if it changes what is deployed), cut the whole step from here and paste it verbatim under the marker at the top of `docs/build-history.md`, in the same commit. Durable rules, pitfalls and invariants belong in `AGENTS.md` or `docs/`, never only in the history.
7. **Advance.** Keep each cell of **Now** to 2–4 crisp sentences. When a phase's steps are all ticked, tick the phase in [Phase overview](#phase-overview), move the closed phase section to `docs/build-history.md`, and advance **Current phase**.
8. **Hand off.** Prepend **3–5 short bullets** to the [Handoff log](#handoff-log) (keep the newest three entries here; move older ones to `docs/build-history.md`).

**Changing the plan.** You may split a step (`P2.2` → `P2.2a`, `P2.2b`), add a step discovered to be necessary, or reword a criterion that proved wrong; explain why in the handoff log. Never delete an unfinished step, lower acceptance criteria, reorder phases, alter a settled decision or weaken a security invariant without the owner's explicit approval: raise an open question instead.

**Owner gates.** Each of these needs the owner's explicit approval, every time: any DNS change; any change on a host beyond OwnRMM's own resources on `ubuntu-vm`, which, with deploys of OwnRMM, have standing approval (Q-7); enrolling, or sending a command, policy or update to, a machine that is not a lab machine; anything that costs money or uses a real identity (code-signing accounts, domains, accounts with outside services); inviting anyone outside the owner's own team to try a build before 1.0 (Q-43); tagging a release or publishing release notes; and any step marked **Owner gate**. The production release signing key is never an agent's to touch: the owner creates it and signs with it (D-12, Q-9). Committing and pushing `main` once the gate passes needs no approval ([AGENTS.md](AGENTS.md#3-autonomy-and-owner-gates)).

**Step format.** `- [ ] **P<phase>.<step> · Title** · Track <letter> · Depends on: <step IDs or none>` optionally followed by `· **Owner gate:** <action>`. A `Spec:` line names the rules the step is built from and the code it touches ([Reading a step](#parallel-execution-tracks) explains it). Indented checkboxes list verification criteria; below them go `Evidence:`, `CI:`, `Deployed:`, and (if partial) `Remaining:`. A `Note` records what earlier work left for a step: what already exists in the code, and what is still to decide. Notes under a family's unsuffixed step (`P1.3`) apply to every step of that family (`P1.3a` to `P1.3f`): read them before starting any of its steps.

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
| D-12 | **Agent updates are signed offline.** An Ed25519 release key that is kept off every server signs each release manifest (`version`, `target_triple`, `sha256`, `min_version`). The agent has the public key compiled in. Its updater installs nothing else: the server cannot use it to replace the agent's program or its trusted keys. A script still runs as `SYSTEM`, so in default mode a compromised server can run privileged code and change the machine's files, and every endpoint it reached is treated as compromised. |
| D-13 | **Signed-script mode, per tenant.** A tenant can require that every script carry an operator's Ed25519 signature, which the agent verifies before running it. The signature covers the exact script, target, parameters, limits and expiry, and cannot be replayed. Every other way to run code there (terminal input, schedules, repair actions) is refused or signed the same way. The guarantee holds only while the signing keys, the signing software and the endpoint are intact, and it does not cover policy: a compromised server can still change settings such as Defender's, or stop service. |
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
| R-1 | Retired. D-26 excludes Windows 7. | P0.3 | There is no Windows 7 build and no workaround. |
| R-2 | The statically linked C runtime (CRT) or the TLS crypto provider fails on a target. | P1.5a, P1.6 | Build and run the agent with each of the two pinned providers on both architectures. Keep only one provider, and it must pass both the link check and the runtime-import check. If neither passes, block shipping and record the imports that failed. In production, do not rely on `graviola`, which needs processors from the AVX2 era or later, or on an unaudited alpha provider such as `rustls-rustcrypto`. |
| R-3 | Microsoft Defender or SmartScreen blocks the agent's build. | P1.6, P4.4 | Stop distributing the build. Record its digest and the detection. Verify its signature and provenance. Arrange a review by the antivirus vendor, with the owner's authorization, and retest on clean VMs. The agent never adds an exclusion for itself (DF-4). |
| R-4 | An authority other than OwnRMM controls a setting. | P2.2 | The agent reads the setting back. It leaves in place the state that the other owner, or an unknown owner, set, and an operator is notified when that state changes. Follow DF-39 to DF-41 before writing the setting again. |
| R-5 | An update leaves the agent unable to connect. | P4.5 | Stop the update ring. The agent recovers the previous program it kept locally (its predecessor), as PR-151 requires, and reports the failure. Before the ring resumes, a replacement with a higher version is proven on canary machines. This recovery path is proven by shipping a deliberately broken build to lab agents. |
| R-6 | The control plane is compromised, including through a compromise of the shared host. | P4.6, P6.3 | Assume the attacker could run privileged commands on devices in the default mode (signed-script mode off). Isolate both origins, freeze work, follow the tested incident runbook, and re-establish trust out of band. Verify the signed-mode matrix independently. |
| R-7 | TLS inspection, a proxy or a wrong clock stops the agent's TLS connection. | P1.5b, P1.6h | The agent keeps its current policy and writes the PR-109 diagnostics to its local log. Correct the clock, or ask the network administrator for an exception for the agent hostname. Retest both pins before a certificate renewal. Never turn off certificate verification. |
| R-8 | The Windows Update Agent hangs or returns partial results. | P3.1c | Stop scheduling, request cancellation, record outcomes that are unknown, and keep heartbeats going. Wait for the operation to complete, reconcile the revisions by rescanning, and retry only the eligible revisions that are still missing. |
| R-9 | OwnRMM exceeds the shared host's limits. | P6.1 | Stop the load and check that the neighbouring sites are unharmed. Record the ceiling reached and the resource that limited it, tune within Q-4 and Q-15, and repeat. A missed target blocks the release. Escalate to the owner any change of host or of limits. |
| R-10 | The audit history is rewritten or truncated. | P1.9b, P6.3 | Compare the full set of chain heads and lengths with the independent snapshot. If they differ, keep the server offline, preserve both copies, and try the last backup that matches. Treat the entries after the last anchor as uncertain. |
| R-11 | **The project is too large.** | Every phase | Each phase ends in something that runs and is useful by itself. The Phase 1 slice already replaces the commonest daily use of an RMM. |
| R-12 | Agents already in the fleet cannot speak a new safety extension of the protocol. | P1.4a, P4.5 | Disable the affected operation, and keep the transport and policy those agents can use. Test the signed upgrade path from the oldest peer still deployed. If an agent cannot be reached that way, arrange an authorized local recovery. |
| R-13 | A sealing key is missing, or the revocation history is incomplete. | P1.9b, P5.3, P6.3 | Keep the listeners and workers disabled. Recover the matching keys separately. If the history is incomplete, invalidate the access it affects and reconcile work by hand before reopening. Never generate a replacement key over existing data. |
| R-14 | The sealing key or the release key is compromised. | P4.5, P6.3 | Freeze the rollout. Rotate the exposed underlying secrets, not only the wrapping keys. Treat as untrusted every endpoint that could have accepted an unauthorized release. Recover from known-good media under the owner's control. |
| R-15 | A migration fails, or the host runs short of disk space. | P1.9c, P2.6a | Stop before cutover. Verify the incumbent release (the one still serving) and the reserve. Preserve the dumps and the audit log. Recover space only through verified retention. Rehearse the forward repair on the failing snapshot first. |
| R-16 | A step is too large for one session. | Every phase | Keep the step's integration test. Split out, as its own step, the first dependency that can be verified independently, and record what remains before switching tracks. |

## Open questions

When a new design or operational question comes up, add a row with a sensible default, marked as a default, and keep moving unless it is an **Owner gate**. Use each default until the owner decides otherwise.

Q-1 to Q-4 are the plan's own questions and Q-5 to Q-20 came out of the plan review. **The owner answered all of them on 2026-12-10,** and Q-21 to Q-24 record what the owner said about the fleet the same day. Each of those answers is now a decision: change one only with the owner's approval.

**Q-25 to Q-29 came out of the specs (`P0.4`), and the owner answered them on 2026-12-10.** Q-30 to Q-38 record what else the owner decided that day, when asked about everything still open. Each answer is now a decision: change one only with the owner's approval.

**Q-39 came out of `P0.5`, Q-40 and Q-41 out of `P0.6`, Q-42 out of `P1.1`, and Q-44 and Q-45 out of `P1.2a`; Q-46 to Q-53 came out of the plan review of 2026-12-12.** The owner decided all of them on 2026-12-12 except Q-42. Q-43 is decided. Q-54 came out of the readability pass of 2026-12-12 and is not decided: the owner decides it before `P15.2`.

**Q-55 to Q-78 came out of the steps that landed on 2026-12-13** (`P1.2r`, `P1.2c`, `P1.2g`, `P1.2p`, `P1.2v`, `P1.8a`, `P1.9a` and `P1.2s`). **The owner answered all of them that day,** when asked about everything still open, together with Q-42 and with the choices the host preflight left under Q-35 and Q-48. Each answer is now a decision: change one only with the owner's approval.

**Q-79 came out of `P1.2m` on 2026-12-13 and is open.** Its default is in force until the owner answers.

| ID | Question | Answer | Needed by |
| --- | --- | --- | --- |
| Q-1 | **Is any Windows machine in the fleet 32-bit?** | **Decided:** no 32-bit Windows build. The only 32-bit machines ran Windows 7, which is out of the project (D-26). The agent is built for x64 and ARM64. | P0.2 |
| Q-2 | **Which hostnames does the owner's own fleet use?** | **Confirmed.** `ownrmm.com` stays the public project site. The owner's fleet runs on a separate business domain, kept out of this repository and named only in the host's configuration. The agent hostname is written into every installed agent, so it is chosen once, before the first machine outside the lab enrolls. | P1.9 |
| Q-3 | **Which service signs the Windows builds?** | **Confirmed.** Microsoft's Artifact Signing, which the plan calls by its old name, Azure Trusted Signing: the Basic plan is USD 9.99 a month on a paid Azure subscription and includes 5,000 signatures/month (Microsoft's pricing page, checked 2026-12-10). Public Trust organization validation cross-checks business registries (such as D-U-N-S), so whether the owner's business qualifies, and how quickly SmartScreen comes to trust a new publisher, are checked at `P4.4`. Lab builds are unsigned or test-signed until then. Money and identity: an owner gate. | P4.4 |
| Q-4 | **Does the control plane get its own machine?** | **Decided:** the owner's instance stays on `ubuntu-vm` through 1.0, production machines included. The host also serves a dozen public sites, and whoever controls the server controls the fleet, so the threat model states that risk plainly (R-6, `P0.4`), and `P6.1`'s measurements show whether the unit is big enough (R-9). | P0.4, P6.1 |
| Q-5 | **Where do agents test on real Windows?** CI offers Windows Server only. | **Decided:** lab virtual machines on the owner's Hyper-V machine, which is on the tailnet (Q-21): Windows 10, Windows 11 and Windows Server 2019 or later, reset to a checkpoint and reached by SSH. Until they exist, Windows steps go as far as CI allows and say so in `Remaining:`. | P1.6 |
| Q-6 | **Which way are the Windows 7 builds made?** | **Closed:** Windows 7 is out of the project (D-26). | — |
| Q-7 | **Do host work and deploys have standing approval,** as they do for the owner's other sites? | **Decided:** yes, for OwnRMM's own resources on `ubuntu-vm`: its release tree, systemd unit, Caddy fragment (through the host's own tool), database, configuration directory and backup entry, and deploys of OwnRMM. Reading the host (the platform contract, `config/web-platform.json`, free ports) is covered too. Still needing the owner's approval each time: any DNS change, any change to a shared service (Caddy's build or modules, PostgreSQL's configuration, the backup system itself) or to another site, any other host, and enrolling or commanding a machine that is not a lab machine. The owner, 2026-12-13: an agent runs a root command on the host over `ssh root@ubuntu-vm`. This changes who types a command and nothing that needs approval above; the deploy lock and the host's own tools are still used. | P0.1, P0.7, P1.9 |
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
| Q-35 | **What if the host's Caddy build lacks the Cloudflare DNS module?** (Q-19) | **Decided:** the session checks the build first. If the module is missing it changes nothing on Caddy, records what it found and stops for the owner. Read on the host, 2026-12-13 (`P1.9a`): the module is missing. The build has `rate_limit` and no DNS provider, so the owner was asked how the operator hostname gets its certificate. **Decided (2026-12-13):** add `caddy-dns/cloudflare` to the host's Caddy build with the host's own `caddy-build`, as Q-19 planned. The owner approved that one rebuild of a shared service. `P1.9d` shows the owner the exact command and the tool's check of every site's configuration before it runs it, inside the deploy lock, and any other change to Caddy is a new gate (Q-7). | P1.9 |
| Q-36 | **How does someone report a vulnerability in private?** | **Decided:** through GitHub's private vulnerability reporting on `dunamismax/ownrmm`, so that no email address is in the repository. The owner approved turning that repository setting on (2026-12-10). `docs/security.md` and `CONTRIBUTING.md` point to it. | P1.2 |
| Q-37 | **Is there an Apple Developer ID for the macOS package?** | **Answered:** the owner already has one and makes signing available when `P8.1` (once `P5.1`) is reached. No credential is pasted into a conversation or stored in this repository. Until then the macOS agent is built and tested unsigned, and `P8.1` remains an owner gate. | P8.1 |
| Q-38 | **What does a session do with a new owner question in the middle of its work?** | **Decided:** what this section's first paragraph says. It records the question here with a safe default, marked as a default, and keeps working, and the coordinating session brings each new one to the owner at the next check-in. A session stops only at an owner gate or where no default is safe. | Every phase |
| Q-39 | **May a schedule or a triggered remediation run a script that has a secret parameter?** The server must erase a secret parameter's value once the job is delivered (Q-29), and a schedule would have to keep it between runs. | **Decided (2026-12-12), as the default proposed:** no. In 1.0 only a job that an operator starts directly may carry a secret parameter; the server refuses a schedule or trigger whose script declares one (`docs/spec/protocol.md`, PR-144, item 6). The alternative is to keep the value, encrypted, for as long as the schedule lives, which Q-29's answer rules out as written. | P2.7 |
| Q-40 | **Does the server ever reach PostgreSQL on another machine?** `ownrmm-db` is built with no TLS backend for its database connection. | **Decided (2026-12-12), as the default proposed:** no. On the owner's host the cluster is on loopback with SCRAM, and in the Docker Compose kit it is on the kit's private network, so nothing crosses a network that others share. A database on another machine is not supported in 1.0; supporting one means adding a TLS backend to `sqlx`, pinned and recorded like any crate. `P16.2` adds that support for 2.0 (D-27). | P5.3, P16.2 |
| Q-41 | **Does Q-12's retention for metrics stand at 2,500 devices?** Measured at `P0.6`: 60-second samples for 14 days and hourly rollups for 13 months are about 23 GB on disk at that size (`docs/schema.md`, section 8), on a host that other sites share (R-9). | **Decided (2026-12-12), as the default proposed:** preserve retention and MT-84. About 23 GB is a projection from sample rows (docs/schema.md section 8). Compare a scratch composite-key layout including indexes and write cost. No assumed halving. Bring any rule or retention change to the owner. | P2.6a |
| Q-42 | **How does the reverse proxy prove itself to the server: a secret header on loopback ports, or a Unix socket?** TM-48 allows either. `P1.1` built the first, as the step's words ask: two loopback ports, and a secret mark for each that Caddy adds. A local account that is not the proxy then cannot get a request served, but it can still hold connections open and delay real ones (`docs/security.md`, section 10). A Unix socket that only Caddy's account may open closes that too, and needs the host's contract to allow a site that listens on no port. | **Decided (2026-12-13), as the default proposed:** the marks on two loopback ports, as built. `P1.9` reads the host's contract first; if a socket fits it with no change to a shared service, that session proposes the change before the first deploy, and the owner decides. Read on the host, 2026-12-13 (`P1.9a`): the contract allows a fragment only `reverse_proxy 127.0.0.1:<port>` and a candidate only a port, so a socket does not fit it unchanged. The default stands, and no change is proposed. | P1.9 |
| Q-43 | **May people outside the owner's own team be invited to try OwnRMM before 1.0?** The lab walkthrough and the research note look to voluntary outside evaluations. Until `P4.4` and `P6.2` the agent is unsigned and unaudited, and it runs as `SYSTEM`. | **Decided (2026-12-10):** each invitation is an owner gate. Until the owner approves one, the walkthrough is followed by a fresh session and by the owner. An evaluator runs an instance of their own on disposable machines with synthetic data, never the owner's instance (`AGENTS.md`, section 10), and is told plainly that the build is unsigned and has had no security audit. | P1.10 |
| Q-44 | **Does signing in count as the proof of a second factor for the next five minutes?** D-14 asks for "a fresh WebAuthn or TOTP proof made in the last five minutes" before a high-risk action. A sign-in with a password and a TOTP code is such a proof, made then, by that session. | **Decided (2026-12-12), as the default proposed:** as built for local TOTP only, extend only to verified local WebAuthn. Measure from proof time. A stolen fresh session inherits the remaining window. Never credit OIDC. Test the exact five-minute boundary after lock waits. Built for TOTP in `P1.2s`, 2026-12-13: the boundary is tested to the millisecond, after a held body and after a wait at the last lock, and a proof is dated when its code is judged. | P1.2s, P1.2b, P5.4 |
| Q-45 | **How long does an operator's session last?** D-14 does not say. | **Decided (2026-12-12), as the default proposed:** retain 12 hours absolute and 60 minutes idle. Deny at equality. Today polling can keep it alive. Count deliberate user activity only for renewal, bound streams by both deadlines and test a fleet tab left untouched. Built in `P1.2s`, 2026-12-13: equality denies, and polling no longer renews; how a request counts as activity is Q-77. | P1.2s, P1.8 |
| Q-46 | How can setup and enrollment show secrets once under AGENTS sections 8 and 11? | **Decided (2026-12-12):** the server generates the token or TOTP secret from its own random source, so it can guarantee its strength, and returns it once, in the response to the request that created it. It is stored only hashed or sealed, never returned again, and never placed in a URL, a log or browser storage. The console shows it once and keeps no copy. AGENTS section 8 and TM-34 say the same. | P1.2c, P1.3a |
| Q-47 | What happens on uncertain time, roaming or a metered network? | **Decided (2026-12-12), as the default proposed:** preserve protection, bounded heartbeats and results. Refresh time before new work, defer bulk transfers and installs on metered links, never authenticate to a captive portal. Report the deferral. | P1.5b, P3.2 |
| Q-48 | Where are sealing keys and revocation evidence kept? | **Decided (2026-12-12), as the default proposed:** separately recoverable under independent access, outside the DB backup and its configuration archive. Test actual archive coverage before deployment. If host integration needs a shared change, wait for specific approval. Keep each version through the last dependent backup. Read on the host, 2026-12-13 (`P1.9a`): the backup holds `/etc/web-apps/`, where the contract puts every setting, beside the dump of every database. **Decided (2026-12-13):** one root-only file outside `/etc` that the unit loads, with the owner's recovery copy kept off the host. It is an exception to the contract's rule that every setting lives in `/etc/web-apps/`, and the backup's configuration does not change. `P1.9b` names the path and proves on disposable data that the backup does not take it ([deploy/README.md](deploy/README.md#backup)). | P1.9b, P6.3 |
| Q-49 | What if MSI properties or CI signing violate current controls? | **Decided (2026-12-12):** block the affected distribution step rather than relax a control. The MSI takes a protected one-time enrollment input, never the token (P4.4b). The workflow check keeps refusing every secret: a narrowly constrained CI signing design is brought to the owner at P4.4c, with its negative tests, and nothing changes before that approval. | P4.4 |
| Q-50 | What makes a report current? | **Decided (2026-12-12), as the default proposed:** expire after two missed scheduled observations, including bounded jitter, using server receipt and known observation age. Older, missing, ambiguous or offline-buffered records cannot establish current compliance. Publish thresholds by signal. | P2.5, P3.3 |
| Q-51 | What is safe after signing key theft? | **Decided (2026-12-12), as the default proposed:** two trusted keys give availability, not a guaranteed race win against a thief. Stop updates, verify installed digests and trust independently. Use local recovery if proof is incomplete. Only the owner handles release keys. | P4.5, P6.3 |
| Q-52 | Can the lab matrix be proved? | **Decided (2026-12-12), as the default proposed:** Q-21 describes planned machines. Confirm access and reset permissions for each host before changes. Leave unsupported hardware and missing OS evidence open. Never substitute production or assume physical machines meet the VM definition. | P1.6, P7.4 |
| Q-53 | When can an automatic job run in signed mode? | **Decided (2026-12-12), as the default proposed:** deny until an independent signature covers that execution, target, parameters, expiry and anti-replay state. No secret schedules under Q-39. | P2.7, P4.6 |
| Q-54 | **May a device key held in a TPM use another algorithm than Ed25519?** D-11 makes every device identity an Ed25519 key, and PR-20 to PR-26 verify only that family. Most TPM 2.0 chips make ECDSA P-256 and RSA keys, and few or none make Ed25519, so `P15.2`'s non-exportable TPM key cannot meet D-11 on most hardware. The choices are a second key family (P-256) for TPM-held keys, which changes D-11 and the protocol, or keeping Ed25519 with the TPM only protecting the key at rest, which gives up non-exportability. | **Default, not yet decided:** device keys stay software Ed25519 keys under D-11, and `P15.2` does not start until the owner decides. Nothing before 2.0 depends on it. Asked on 2026-12-13: the owner decides before `P15.2`, and the default stands until then. | P15.2 |
| Q-55 | **How does a device that the server forgot come back?** A restore to before a device's enrollment forgets it: its agent gets `4401`, has not been told it is revoked, and PR-133 forbids it to enroll again whatever token it is given. | **Decided (2026-12-13), as the default proposed:** only by a deliberate local reset by an administrator of the machine, which discards the `device_id` and the key and enrolls as a new device. A token alone never moves an agent that holds a `device_id`. The alternative, letting `4401` with a new token enroll again, saves a visit and lets a stray token on an enrolled machine make a second device. The restore's change record (Q-48) should carry enrollments, so that this is rare. | P1.5, P6.3 |
| Q-56 | **After a restore, do the jobs that were still queued in the backup run?** A backup cannot say what was delivered after it was taken. The agent's journal stops a second run unless it was lost in the same period. | **Decided (2026-12-13), as the default proposed:** no. A restored server ends every unfinished job as `lost` and offers none in full; an operator starts them again, and a late result from an agent still corrects the record (`docs/spec/protocol.md`, PR-148). | P1.4c, P1.9b, P6.3 |
| Q-57 | **Does a probation that fails only because the server could not be reached bar the release?** PR-151 rolls back on any uncertainty and bars the version until a higher verified release is installed, so a deploy that collides with a rollout bars a good release on the agents it caught. | **Decided (2026-12-13), as the default proposed:** yes, as PR-151 says. The agent begins a swap only on a live connection, which narrows the window, and `P4.5a` measures how often it happens. The alternative is to tell an unreachable server from a failed check, which a broken release could imitate. | P4.5a |
| Q-58 | **Does changing or removing any sign-in factor end the operator's other sessions?** Changing the password already does (`P1.2a`). A passkey or a TOTP seed that is removed or replaced may be the one an attacker's session was made with. | **Decided (2026-12-13), as the default proposed:** yes, for every factor (`docs/spec/multi-tenancy.md`, MT-95). It adds a check and removes none. | P1.2k |
| Q-59 | **Are multi-device (synced) passkeys accepted for operators?** A synced passkey can be restored onto a new device by whoever controls the operator's Apple, Google or password-manager account, so it is as safe as that account. | **Decided (2026-12-13), as the default proposed:** yes. The backup flags are recorded and shown (`docs/spec/operator-accounts.md`, OA-53). The alternative is a server setting that accepts only device-bound passkeys, which shuts out iCloud Keychain and Google Password Manager. | P1.2k, P1.2i |
| Q-60 | **How long does a setup token live?** It lets its holder set an operator's credentials, and a new operator may not be at their desk when it is issued. | **Decided (2026-12-13), as the default proposed:** one hour, and between ten minutes and one day when the `super_admin` who issues it asks (OA-25). The alternative is a fixed day. | P1.2o |
| Q-61 | **Does recovery remove an operator's old factors at once?** An operator who needs recovery cannot sign in, so their factors are lost or in someone else's hands. | **Decided (2026-12-13), as the default proposed:** yes: when the token is issued, in the same transaction, with their sessions, and only when the request says so (OA-33). The alternative keeps the old factors until the new setup completes, which leaves a stolen one working meanwhile. | P1.2o |
| Q-62 | **When a stage is full, who gives way?** Only so many connections may wait for headers, send a body or be in an unfinished upgrade at once (TM-57). The server cannot tell a slow client from a new one that is about to be quick. | **Decided (2026-12-13), as the default proposed:** the one held longest gives way and the arrival is served, so a full stage never refuses a real request (built, `P1.2g`). The alternative refuses the arrival with `503` and lets holders keep their places until their deadlines. The default's cost: a flood of arrivals can displace a real connection that is, for an instant, the oldest. Revisit with `P6.1`'s storm numbers. | P1.2g, P6.1 |
| Q-63 | **How many places does each stage have?** The sizes are estimates: 1,024 waiting for headers, 256 bodies and 4,096 upgrades in progress on the agent listener, and 128, 64 and 32 on the operator listener. | **Decided (2026-12-13), as the default proposed:** keep them until `P6.1` measures a reconnect storm. The agent listener then has 2,816 of its 8,192 connections left for established channels, so a fleet above that needs `agent_connections` raised with them. | P1.2g, P6.1 |
| Q-64 | **Is a sign-in audited when its client hangs up before the answer?** The HTTP layer drops a request when its client closes the connection, so such a sign-in gets no answer and writes no `operator.sign_in_failed` entry, though both limits were spent and the hash is computed. Nothing is learned by hanging up. | **Decided (2026-12-13), as the default proposed:** leave it, and say so (`docs/security.md`, section 10). The alternative finishes a sign-in's bookkeeping in a task that outlives the request, which MT-45 read strictly would ask for. | P1.2g, P1.2s |
| Q-65 | **How often is the digest of CI's PostgreSQL image reviewed?** CI names the image by digest (`P1.2p`), so it no longer follows PostgreSQL's minor releases by itself, and nothing announces a newer image. | **Decided (2026-12-13), as the default proposed:** nothing automatic. A session looks when PostgreSQL publishes a minor release or the host's cluster moves, and follows `AGENTS.md`, section 7. The default's cost: CI's server can lag the host's by a minor version, and the gate's version check sees disagreement with the record, not age. The alternatives are a dated reminder at each phase close, or a scheduled workflow that compares the tag's digest with the pin, which is one more trigger and job to keep. | P1.2p, P5.3 |
| Q-66 | **Do CI's runner images stay moving labels?** `ubuntu-latest`, `windows-latest` and `macos-latest` change under the workflow, with the `psql`, `shellcheck` and system libraries they carry. | **Decided (2026-12-13), as the default proposed:** leave them, and let each job keep checking the versions it depends on, as the Rust and web jobs do. Pinning a runner (`ubuntu-26.04`) trades drift for an image GitHub retires on its own schedule. Decide before `P4.4c` signs anything in CI. | P1.2p, P4.4c |
| Q-67 | **Should writing a response have a deadline?** A client that is sent more than the socket's buffers hold, and never reads it, keeps its connection until it lets go. TM-57 bounds a client that is not yet being answered, and not this. Only a request that carried the proxy's mark is sent an answer of any size, and the host's proxy reads at once. | **Decided (2026-12-13), as the default proposed:** no deadline. The listener's connection bound is what bounds it, as `docs/security.md`, section 10, says, and `P6.2` reviews it with the real proxy in front. The alternative is a deadline for writing a response in `listener.rs`, with a field of `Bounds` and a row of `docs/security.md`, section 6. | P1.2v, P1.9, P6.2 |
| Q-68 | **How is the local console origin served to a browser that will not keep a `Secure` cookie over HTTP?** The session cookie is `Secure` and `__Host-`, and the server has no switch that weakens it. Chromium and Firefox keep it from `http://127.0.0.1`; WebKit does not (measured 2026-12-13). | **Decided (2026-12-13), as the default proposed:** over TLS, with a certificate made in memory for each run and trusted by nothing (built, `P1.8a`). The browser tests accept it for their own contexts; by hand the origin is plain HTTP unless `OWNRMM_CONSOLE_TLS=1`, and a person accepts their browser's warning. The alternative is a development authority in the system's trust store, which every other program on the machine would then trust too. | P1.8a, P1.8 |
| Q-69 | **Where is an operator's choice of theme kept?** It is one of system, light and dark. | **Decided (2026-12-13), as the default proposed:** in that browser's local storage, and never on the server (built, `P1.8a`). The alternative is a column of the operator's row, which follows them between browsers and costs a route, a migration and an audit entry for a colour. | P1.8a, P1.8 |
| Q-70 | **Do the browser tests that need a real server run in CI?** They need the Rust toolchain, PostgreSQL, sqlx-cli and the browsers in one job, and the web job has only the last. | **Decided (2026-12-13), as the default proposed:** not yet. They are skipped by name in CI and run locally with `pnpm e2e:server`, which the local gate asks for after a change to the origin or the tests. `P1.8e` adds the job, and the owner decided that it is taken early, before `P1.8b`. Until then nothing has shown that WebKit on Linux keeps the cookie. | P1.8a, P1.8e |
| Q-71 | **Does `pnpm dev` reach the server?** Vite's development server is not served with the console's headers and does not forward the API. | **Decided (2026-12-13), as the default proposed:** no. The console is developed against its production build behind the local origin (`pnpm build`, then `pnpm stack`), which is what the policy check and the browser tests cover. Revisit in `P1.8b` if that loop is too slow. | P1.8a, P1.8b |
| Q-72 | **Are the console's status colours and surfaces right?** The brand gave the text, accent and background colours. The colours for healthy, warning and critical, their soft backgrounds and the raised and sunken surfaces were chosen by `P1.8a` so that every pairing passes WCAG 2.2 AA in both themes. | **Decided (2026-12-13):** keep them as `P1.8a` chose them (`docs/design.md`, section 1, says how to open `/style`). A colour changes in one line of `tokens.css`, and the tests then measure it. | P1.8a, P1.8 |
| Q-73 | **What is the server's release directory called?** The host's contract names a site's directory for its primary domain. Q-2 keeps the business domain out of this repository, where the unit and the deploy scripts name the path. | **Decided (2026-12-13), as the default proposed:** the fixed name `ownrmm-server`: `/srv/www/ownrmm-server`, the unit `ownrmm-server.service` and the account `ownrmm-web`, with `ownrmm` as the database's and the configuration directory's name. The alternative is the contract's letter, with the name given to every script and the unit written at deploy time. Nothing is created before `P1.9d`. | P1.9d |
| Q-74 | **Where does Caddy read the two proxy marks from?** A fragment is readable by every account on the host, Caddy loads no environment file, and its account cannot enter `/etc/web-apps/`. | **Decided (2026-12-13), as the default proposed:** two files that root and the `caddy` account alone can read, in a directory of OwnRMM's own, read with `{file.*}`. `P1.9d` names the directory and makes it: the owner approved it with this answer, and it is OwnRMM's own resource (Q-7). The alternative is a drop-in on Caddy's unit, which changes a shared service. | P1.9d |
| Q-75 | **Does the owner's instance give its agents a pin?** The host's Caddy makes a new key for every certificate, cannot make the next key ahead of time, and its keys are left out of the host's backup, so old and new pins cannot overlap across a renewal ([deploy/README.md](deploy/README.md#certificates-and-pins)). | **Decided (2026-12-13), as the default proposed:** no. Its agents verify against the compiled-in roots (PR-3). PR-4 stays in the protocol for an instance whose operator holds the keys. | P1.5, P1.9 |
| Q-76 | **Does the host's contract get words for a server that is not Node?** Six of its rules cannot be followed to the letter by a Rust binary ([deploy/README.md](deploy/README.md#what-the-contract-does-not-say-about-a-rust-server)). | **Decided (2026-12-13), as the default proposed:** the server follows that table, and `P1.9d` proposes wording for the owner's contract before the first deploy. No tool on the host has to change. | P1.9d |
| Q-77 | **Which requests renew a session's idle time?** Q-45 says only deliberate activity does, and the server cannot see intent. | **Decided (2026-12-13), as the default proposed:** by method. A request that is not a `GET` or a `HEAD` renews, and a read never does, so a console that polls ends at 60 minutes. `POST /api/v1/session/activity` changes nothing else and is what a console sends when an operator who only reads presses a key or a button (MT-95; `docs/security.md`, section 12). It fails safe: a console that forgets to send it signs its operator out early. The alternative, marking the polled requests, fails open when a mark is forgotten. | P1.2s, P1.8b |
| Q-78 | **May a sign-out, a disabling or an archive be made to wait by the changes it would stop?** Each waits for the changes in flight that rest on the row it changes, and PostgreSQL lets a new one join them past a waiting withdrawal (measured on 18.7). | **Decided (2026-12-13), as the default proposed:** accept it and bound it. Changes hold their locks for one short transaction and one address sends ten requests a second, so a gap comes within milliseconds; a withdrawal that meets the 30-second statement limit changes nothing, is answered `503` and is made again. `P1.2o` and `P1.3f` test a disabling and an archive under a stream of changes. The alternative is a flag that changes check before they take the row, which is one more thing to keep right. **The bound was found too strong by `P1.2m`: see Q-79.** | P1.2o, P1.3f |
| Q-79 | **Should every change take its own operator's row exclusively, so that a disabling cannot be held off?** Q-78 accepted that a withdrawal can be made to wait, on the reasoning that one address sends ten requests a second. `P1.2m` found that the limit is 600 a minute for an address, which may be spent at once, and that it is keyed by address and not by session or operator. A session used from many addresses at once (a stolen one), or changes that overlap, can hold the operator's row shared without a gap, and keep that session's sign-out and that operator's disabling, recovery and change of password answering `503` for as long as its holder sends and the session lives: twelve hours at most. Measured on PostgreSQL 18.7: sharers pass a waiting exclusive request, and exclusive requests for one row wait in the order they came. | **Default, until the owner answers: Q-78 stands.** MT-95 says what is bounded and what is not; a withdrawal is `503` and is made again; whoever administers the host can stop the server and use `ownrmm-cli operator recover`. The options, recommended first: **(a)** every change, and a sign-in, takes its actor's operator row exclusively, so one operator's changes run one at a time and a withdrawal waits only for those that came before it, a pool's worth at most; it is a change of mode in `access.rs` and `signin.rs`, the tenant's row stays shared, and some of `P1.2s`'s socket tests may need rework. **(b)** Keep Q-78 as it is. **(c)** A limit on changes keyed by the operator, which narrows the gap and does not close it when a change runs long. **(d)** The flag Q-78 set aside, which changes check before they take the row. | P1.2o |

The later owner limit in Q-15 supersedes 20. Use a pool of **at most 10** and count the listener and any candidate within the role limit of 12. Q-42 marks authenticate the proxy. They cannot prevent local socket exhaustion. Q-3 prices and Q-21 availability are dated observations to recheck at use.

## Phase overview

- [x] **Phase 0 · Foundations.** The workspace and pinned toolchains (`P0.1`), CI on Linux, Windows and macOS (`P0.2`), the threat model and the protocol, multi-tenancy and Defender specs (`P0.4`), the wire types and signatures (`P0.5`), the tenant schema and audit log (`P0.6`), and the project site, live at https://ownrmm.com (`P0.7`). Closed on 2026-12-11; its completed steps are in `docs/build-history.md`.
- [ ] **Phase 1 · The core slice.** The server and its security baseline (`P1.1`, done), operators, sessions, roles and step-up with a password and TOTP (`P1.2a`, done), passkeys and managing operators (`P1.2b`), enrollment and the agent channel (`P1.3`), jobs and script runs (`P1.4`), the agent core (`P1.5`), the Windows agent (`P1.6`), the console (`P1.8`), the first deploy (`P1.9`) and the lab walkthrough (`P1.10`). **`P1.9` meets the first usable milestone.**
- [ ] **Phase 2 · Defender and alerting.** The policy engine (`P2.1`), Defender on Windows 10 and 11 (`P2.2`), third-party antivirus and the Defender handover (`P2.3`), offline enforcement (`P2.4`), the compliance matrix (`P2.5`), metrics, monitors and alerts (`P2.6`), and schedules and triggered remediations (`P2.7`).
- [ ] **Phase 3 · Windows Update.** The Windows Update Agent driver (`P3.1`), rings, approvals, windows and reboots (`P3.2`), and patch compliance with exports (`P3.3`).
- [ ] **Phase 4 · Remote support, backups and signed distribution.** The RustDesk bridge (`P4.1`), backup monitors (`P4.2`), the interactive shell (`P4.3`), the installer and code signing (`P4.4`), signed self-update (`P4.5`) and signed-script mode (`P4.6`).
- [ ] **Phase 5 · The public kit.** The Docker Compose kit (`P5.3`), OpenID Connect sign-in (`P5.4`) and the documentation site (`P5.5`). The macOS and Linux agents, once `P5.1` and `P5.2`, are `P8.1` and `P8.2` on the road to 2.0.
- [ ] **Phase 6 · Proof and 1.0.** The load and resilience proof (`P6.1`), the security audit (`P6.2`), backups, a restore drill and observability (`P6.3`), the shadow run (`P6.4`), and decommissioning the old tools and `v1.0.0` (`P6.5`).

Phases 2, 3 and 4 require Phase 1 to be finished. There is one exception. P1.10's last criterion waits on a person to follow the lab guide, and that wait does not hold up Phase 2: Phase 2 may start once P1.10b is done. Record both statuses (P1.10b done, P1.10 still open), and keep Phase 1 unchecked. The exception is Phase 2's alone: a step of Phase 3 or 4 waits for P1.10, even when the dependencies it lists are all in Phase 1. The dependencies that steps below name on other phases apply in addition to these. Phase 5 starts after Phases 1 to 4, and Phase 6 after Phase 5.

**The [road to 2.0](#road-to-20)** (D-27). After `v1.0.0` each phase from 7 through 16 ships as a `1.x` release in order. Phase 17 closes 2.0.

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
| **Track S · Server** | `crates/ownrmm-server/`, `crates/ownrmm-cli/`, `docs/security.md` | The HTTP API, the agent channel, sign-in, the scheduler, alerts, and the operator tool. |
| **Track A · Agent** | `crates/ownrmm-agent-core/`, `crates/ownrmm-agent/`, `installer/` | The agent's loop, transport and cache, each operating system's backend, and the installers. |
| **Track W · Web** | `web/` except `web/src/lib/api/`, `site/`, `docs/design.md`, `docs/brand/` and `mobile/` once `P14.1` creates it | The console, its design kit and browser tests, the public site, and the mobile apps. |
| **Track O · Ops** | `deploy/`, `.github/`, `scripts/`, `licenses/`, the root manifests and lockfiles, other docs and runbooks | CI, deploy scripts, units, Caddy, the Docker kit, load tests and the license ledger. |

**Reading a step.** A step's `Spec:` line names the rules it is built from. `TM-n` are the numbered controls in the [threat model](docs/spec/threat-model.md)'s table, `PR-n` the rules of the [protocol](docs/spec/protocol.md), `MT-n` the rules of [multi-tenancy](docs/spec/multi-tenancy.md), `DF-n` the rules of the [Defender baseline](docs/spec/defender-baseline.md) and `OA-n` the rules of [operator accounts](docs/spec/operator-accounts.md); search for an identifier to find the rule and the test that proves it. Each rule a step cites brings with it the proof that the rule names. `Touches:` names the areas of code the step changes, including the tests beside them, and `Files:` names exact paths. Every step also inherits the checks below.

- A session works on one unchecked step. Steps come in families. A step whose ID ends in a letter (`P1.3a`, `P1.3b`) is a child: a piece that can be built and verified on its own. The step with the same ID and no letter (`P1.3`) is the family's integration step. It checks that the children work together, and it cannot be ticked until every child is ticked. At the start of each session, read **Now**, these track rules, the step you will work on and its integration step, the rules the step cites, and the existing tests in its scope. When a prerequisite closes, record its ID as closed in the next step that depends on it, so that nobody has to look it up in `docs/build-history.md`. The P1.2 family is the one exception to the naming: it has no unsuffixed `P1.2` step. `P1.2a` is already closed, and the rest of the family ends at `P1.2b`, which is its integration step. In every other family the unsuffixed ID is kept for the integration step. A criterion that lists a range or a checklist of cases stays unticked until every case passes.
- When a step names more than one track, or repeats a case (for example on several platforms), plan it as numbered sessions listed under the step in dependency order. Each session takes one contract, one persistence change, one consumer, one monitor, one platform or one lab cohort. The step's own proof still has to pass at the end. Each such session inherits its step's `Spec:` line, owner gates and prerequisites. An owner-gated action is approved on its own, when a session reaches it. Each session tests through the public entry point of the layer it changes, and includes a fixture that must be rejected. Merge the reviewed specifications and wire types first, then the schema, then the consumers. For a new table, one session reserves Tracks P and D together and lands the four required files in one commit (`AGENTS.md`, section 8). No consumer of the table starts in parallel until that commit lands.
- Every new route inherits TM-22 to TM-27, TM-32, TM-34, TM-51 and MT-64 to MT-80, MT-95 to MT-98, and a route for operators or their credentials also OA-70 to OA-77. Its tests go through real sockets, use the production roles, and include a request for a foreign tenant. Every table a step adds or changes inherits TM-29 to TM-32 and MT-9 to MT-13. Every change to the agent channel inherits TM-5, TM-10, TM-19, TM-52 and PR-10 to PR-26, PR-53, PR-120 to PR-124, PR-149. Its tests pair old and new peers in both directions: an old agent with a new server, and a new agent with an old server. Every launcher (code that starts a process) inherits TM-15 to TM-18, TM-39, TM-40, TM-45, TM-49, TM-50 and PR-135, PR-144, PR-147, PR-150, PR-152 where they apply. Every dependency change inherits TM-43 to TM-45. If a rule a step needs is missing, add it to the spec first, as `AGENTS.md` section 8 says.
- **Windows lab + CI** means CI's Windows job plus disposable Windows 10, Windows 11 and Windows Server 2019 or later VMs for operating-system behaviour, unless a check is specific to one operating system. Log the build, the architecture, the commands, the expected and observed values, the snapshot reset and the test counts. A claim that Windows 10 1809 is supported (the oldest version) needs a run on a Windows 10 1809 client. Server 2019 is a separate system and does not stand in for it. ARM64 stays unsupported until there is evidence for D-26. A check of sleep or hardware that needs a native machine, when no suitable VM exists, stays unticked. Changes to any other host need their own approvals.
- Steps that change the console inherit P1.8's checks of accessibility, both themes, keyboard use, the Content-Security-Policy, and running against a real server. Tests of an external integration use receivers the test controls and synthetic fixtures. A test criterion never justifies contacting a real recipient, enrolling a device that is not a lab machine, or publishing anything.
- **The first independent assignments** (P1.2t, P1.2r and P1.2f) are closed. P1.2c, P1.2g, P1.2m, P1.2p, P1.2s, P1.2v and P1.8a are closed too. P1.2d (Tracks P and D), P1.3a or P1.4a (Track P, one at a time) are ready. P1.9a (Track O) is closed; P1.5a (Tracks A and O) and P1.8e (Track O) can start early. A session reserves every track its step names and releases them when its commit lands. Changes to manifests land one at a time, before the parallel sessions that use them start. Never run an integration step at the same time as any of its unfinished children. A step that checks the generated API types also reserves Track W, so that the check runs against a console checkout no other session is changing.

**Collision and hardware rules for simultaneous sessions:**

1. **Single-writer shared files.** Only one session at a time edits `crates/ownrmm-proto/`, `crates/ownrmm-db/migrations/`, the routing and wiring in `crates/ownrmm-server/src/`, the root `Cargo.toml` and `Cargo.lock`, or `web/package.json` and its lockfile. Before a parallel wave where multiple Rust tracks need new crates (such as Wave 3's `P0.5` and `P0.6`), the coordinating session lands one small dependency-pinning commit to `Cargo.toml`, `Cargo.lock` and `licenses/` first so parallel tracks do not contend on those files mid-wave.
2. **Explicit staging and a late `BUILD.md` edit.** Never run `git add -A` in the shared checkout. Edit `BUILD.md` only right before committing, and stage explicit paths (`git commit -- <paths>`). When parallel tracks are active, serialize commits to shared files (`BUILD.md`, manifests, lockfiles) and pushes through one session at a time (or the coordinating session).
3. **Safe sync before push, never force or autostash.** Never run `git stash` or `git pull --rebase --autostash` while another session is active: stashing hides another session's in-progress files from its compiler or test runner. Because `git pull --rebase` refuses a dirty tracked working tree even when `origin/main` has not moved, run `git fetch origin` first; if `git merge-base --is-ancestor origin/main HEAD` succeeds (the normal single-checkout case), run `git push origin main` directly without rebasing. If `origin/main` has diverged, wait for a clean working tree (at a wave boundary) before running `git pull --rebase origin main`. A conflict in a file outside your track means a track rule was broken: stop and report it.
4. **One heavy run at a time on this Mac.** Check `pgrep -fl 'playwright|cargo|rustc'` and the load average before starting Playwright, a release build of the whole workspace, or a load test.
5. **Generated files are regenerated, never hand-edited:** the API's TypeScript types and sqlx's offline metadata (`.sqlx/`).
6. **One lab machine, one session.** A session that is testing on a lab virtual machine says which under **In progress**, and resets it to its snapshot when done.
7. **One deploy at a time,** by the coordinating session, inside the host deploy lock and within Q-7. Get separate approval for every action outside that grant.

---

## 1.0 release checklist

- [ ] A Windows 10, Windows 11 and Windows Server machine each enroll with one command, appear in the console with full inventory, and stay connected through reboots, sleep and a change of network (Phase 1).
- [ ] No two agents share a secret; an enrolled machine cannot be impersonated with a token; a revoked machine is cut off at once (`P1.3`, D-11).
- [ ] Tenant isolation is enforced by the database and proven by a test that tries every cross-tenant link and read; each of the four roles sees and does exactly what the permission table says (`P0.6`, `P1.2a`, D-5, D-7).
- [ ] Defender policy is enforced and its drift repaired with the server unreachable; an exclusion outside policy raises an alert; a setting owned by something else is reported and not fought (Phase 2, D-17).
- [ ] Windows updates install by ring, inside maintenance windows, with the reboot behaviour policy promises, on Windows 10, 11 and Server (Phase 3, D-18).
- [ ] Scripts run with live output, schedules and triggers; a shell opens on every supported system; every high-risk action demands step-up on the server (`P1.4`, `P2.7`, `P4.3`, D-14).
- [ ] RustDesk connects in one click and is checked against the tenant's relay; backup health is reported with no backup secret on the server (`P4.1`, `P4.2`, D-19). Verify that Backblaze B2 is monitored with its own read-only credentials, stored sealed and separate from the backup's.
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

A machine enrolls, appears in the console, and runs a script while an operator watches. This phase ends at the first usable milestone. `P1.1` (the server skeleton and its security baseline), `P1.2a` (operators, sessions, roles and step-up, with a password and a TOTP code) and `P1.2s` (authority judged again where a request commits) are finished and in `docs/build-history.md`; `docs/security.md` states what they enforce.

- [ ] **P1.2d · Persist ceremonies** · Track P, D · Depends on: P1.2c (closed), P1.2v (closed)
  - Spec: TM-22 to TM-25; MT-64 to MT-80, MT-95, MT-98; OA-10 to OA-19, OA-25 to OA-28, OA-71, OA-78; [security](docs/security.md). Touches: platform migrations, passkeys, setup.
  - [ ] A test makes two consumers race to use the same challenge, which is bounded, and the same setup-token digest. Exactly one of them can commit. An expired or replaced token fails. Each stored ceremony is bound to the browser, the action, the account where it is known and the session where there is one. No secret is stored in cleartext.
  - Note (from `P1.2c`): the wire types of OA-71 are not in `api.rs`. Add them here, for every later step of the family, because those steps hold Track S alone and `api.rs` is Track P's; regenerate `types.ts` and reserve Track W for it. `credential` is a JSON object that the type does not look inside (OA-46). OA-78 lists the two tables, the two columns, the functions and the tests.
  - Note (from `P1.2v`): consuming is one statement that finds the ceremony by its purpose, lifetime and binding (OA-14). The cleanup takes ceremonies that are no longer open, consumed ones included (OA-16). A pending seed is sealed again for the operator's row when its ceremony completes (OA-18). A setup token's issue time is compared (OA-27). Storing a passkey judges OA-67 again under the operator's row lock, with a race test (OA-68). `algorithm` is the text `ES256` or `RS256`, the registration type lets the four `toJSON()` copies hold any JSON value, and `authenticatorAttachment` is optional text (OA-46, OA-61, OA-71). The fixtures are 207 cases.
  - Note (from `P1.2s`): MT-95's list gives a setup token place 4, a ceremony place 5 and the passkey rows place 6, before the password and TOTP rows. Each gets a `Place` in `crates/ownrmm-db/src/authority.rs` with the first statement that locks its row, and that statement notes it in the transaction's `Held` first. A change to a factor holds the operator's row exclusively (`guard_operator`), and sessions are ended before factors are changed. The expiry of a ceremony and of a setup token is judged against the clock read after the last lock (MT-95, "Before the commit").
  - Note (from `P1.2m`): the cleanup of ceremonies, and the removal of the oldest for a bound (OA-16), take their rows with `SKIP LOCKED` and wait for none: nothing above a ceremony serializes them (MT-95, "Rows of one kind"). A setup token and a ceremony are locked `FOR NO KEY UPDATE` if anything points at them. A setup request finds its operator by the token's hash, locks the operator, then the token, and reads the token again. The comments on `authority::Place` still number the places as they were before places 7 and 13 were added: renumber them with the places this step adds.

- [ ] **P1.2o · Manage operators** · Track S · Depends on: P1.2d, P1.2s (closed), P1.2m (closed)
  - Spec: TM-22 to TM-25; MT-64 to MT-80, MT-95, MT-98; OA-20 to OA-35, OA-70 to OA-77, OA-87 to OA-91; [security](docs/security.md). Touches: routes, platform handlers, CLI.
  - [ ] A `super_admin` creates, disables and changes an operator and makes a `super_admin`, each with step-up (MT-71) and each one audit entry in the platform's chain. A new operator sets their own credentials through a single-use, short-lived setup token whose hash alone is stored; no operator ever chooses or sees another's secret.
  - [ ] A test races two demotions of the last administrators. One usable administrator remains. The sessions of the affected operators are invalidated. A disabled account or an abandoned setup cannot be used. A test with two users proves Q-46.
  - Note (from `P1.2c`): the row "See operators and which sign-in methods each has" is proposed in OA-76 and enters the permission table and `authz.rs` in this step's commit. `ownrmm-cli operator recover` is OA-34, and `setup_refused` and `passkey_refused` are two new refusals (OA-72). Q-60 and Q-61 are decided (2026-12-13).
  - Note (from `P1.2v`): disabling an operator ends their unspent setup token in the same transaction, with `setup_token_ended` in the entry (OA-22, OA-75). `operator.setup_failed` has the reason `clock` (OA-27). A new token is recovery for an operator who has any passkey, password hash or seed (OA-26), and a `super_admin` may recover themself when another usable one remains (OA-33). The loser of two changes is answered as the gate would before `409` (OA-23), and a lifetime outside 600 to 86,400 seconds is `400` (OA-25).
  - Note (from `P1.2s`): a handler opens its transaction through `access.rs` and commits with `Change::commit` (`AGENTS.md`, section 8). Whether a change takes `platform_state` first is decided from the request alone: a body that says `disabled: true` or `is_super_admin: false`, and every recovery (MT-95, OA-7). Two operators' rows are taken in ascending order of identifier, which the database layer refuses to do otherwise. Ending an operator's sessions is one statement under that operator's row held exclusively. Test a disabling under a stream of that operator's changes: a withdrawal that meets the statement limit is `503` and is made again (Q-78). `TestDatabase::demote_super_admin` stands in for this step's route in `tests/authority.rs`; use the route there once it exists.
  - Note (from `P1.2m`): `PlatformTx::create_operator` notes the new row at place 2 by its identifier, so it is refused once the actor's session is held: insert the new row after the actor's rows, and give the address, not the row, its turn in `Held` (Track D, with this step). Change an address by the last statement before the head, after the sessions and the token the request ends. Issuing a setup token holds the target's row exclusively. Place 1 is taken for `recover: true`, whatever the rows hold. Test the disabling under a stream sent from more than one address and with one change held in its transaction. If the owner answers Q-79 with its first option, the actor's operator row becomes exclusive in `access.rs` and `signin.rs` before this step builds on them.

- [ ] **P1.2k · Register and rotate factors** · Track S · Depends on: P1.2o
  - Spec: TM-22 to TM-25; MT-64 to MT-80, MT-95, MT-98; OA-36 to OA-40, OA-60 to OA-69; [security](docs/security.md). Touches: account, routes, step-up.
  - [ ] An operator adds and removes their own passkeys and replaces their own TOTP seed, each with step-up (MT-71) and each one audit entry. Replacing a seed does not lock out an operator who abandons it half-way.
  - [ ] The server replaces an old factor only after the operator proves possession of the new one. A setup that is still pending expires, and it cannot be used to sign in. Removals that run concurrently cannot remove the operator's last usable sign-in method.
  - Note (from `P1.2r`): MT-95 says that changing or removing any sign-in factor ends the operator's other sessions, as a password change does. The owner decided it on 2026-12-13 (Q-58).
  - Note (from `P1.2c`): a new passkey is stored only after a second gesture confirms it (OA-68), and adding one ends the operator's other sessions as removing one does (OA-40).
  - Note (from `P1.2v`): `POST /api/v1/account/totp` is `409` for an operator with no password. A wrong code for a pending seed is `403 step_up_failed` with no entry and no step-up count, and the code that confirms a seed is kept as its last accepted step (OA-39). A passkey's limit and duplicate are judged again as it is stored: race two confirmations at nine passkeys (OA-68, OA-89).
  - Note (from `P1.2s`): `PUT /api/v1/account/password` is the pattern: `cleared.platform_change(state, Hold::Exclusive)`, the other sessions ended before the factor is changed, `change.now_ms` for every time that is stored, and `change.commit(state)`. A code for a pending seed is judged against the clock read after its row is locked.

- [ ] **P1.2i · Sign in and confirm with passkeys** · Track S · Depends on: P1.2k, P1.2g (closed)
  - Spec: TM-22 to TM-25; MT-64 to MT-80, MT-95, MT-98; OA-41 to OA-59, OA-83, OA-90, OA-92; [security](docs/security.md). Touches: signin, session, routes.
  - [ ] An operator can register a passkey and sign in with it (WebAuthn), and the server requires user verification. A passkey signs in by itself: it is something the operator has and something they are or know.
  - [ ] A WebAuthn proof made in the last five minutes and bound to the session is accepted for each high-risk action (D-14), beside a TOTP code, and nothing else is.
  - [ ] A passkey sign-in uses the same session, refusal and throttling paths as a TOTP sign-in. The server rejects a proof replayed in another tab or for another action, a swapped user handle, and a wrong relying party (RP) or origin. Test a discoverable passkey in a browser, and Windows Hello on a Windows lab machine.
  - Note (from `P1.2c`): the verifier gives every case of `crates/ownrmm-proto/fixtures/webauthn/cases.json` its `expect`, the reason included (OA-83). One small dependency commit pins the signature crates before the step that first verifies an assertion: `p256` `=0.14.0` (`ecdsa`) with `rsa` `=0.10.0` (`pkcs1v15`), no default features, in `ownrmm-db` alone, is what the owner chose on 2026-12-13 (16 new crates, none in the agent), over `ring` `=0.17.14`, the measured alternative (operator-accounts.md, section 10). On the lab machine, record any extension output an authenticator sends unasked, against OA-54. Q-59 is decided (2026-12-13): synced passkeys are accepted.
  - Note (from `P1.2v`): a failed sign-in names the user handle's operator before the credential's, and the account's limit is counted once the request is read; a request over it abandons its transaction (OA-42, OA-74). Every judged attempt costs one verification, the decoy's when the checks end early. The sign-in routes read no session (OA-41). In each browser and on the lab machine, record whether `authenticatorAttachment` is ever `null` and whether a step-up finds its authenticator without `transports` (operator-accounts.md, What remains, item 10).

- [ ] **P1.2b · Passkeys and operator integration** · Track S · Depends on: P1.2i, P1.2p (closed)
  - Spec: TM-22 to TM-25; MT-64 to MT-80, MT-95, MT-98; OA-70, OA-75, OA-76, OA-87, OA-91; [security](docs/security.md). Touches: tests/permissions, authz, security.
  - [ ] Every existing MT-80 case is kept unchanged. The table-driven walk is extended to every method and path this step adds, with valid resources and both outcomes of each condition: unauthenticated, stale, fresh, wrong-session, wrong-role and foreign-tenant requests, with the exact audit entries and state changes each makes. Every open path is checked against an exact allowlist and its own authentication tests. Each sign-in and step-up path is in the audit log.
  - [ ] The existing cases of the walk stay unchanged: this step adds cases and changes or removes none. Also test the exact set of open routes, and valid request bodies for every case MT-98 lists (each conditional outcome, named resource, role and proof case). If a new case is incompatible with the existing walk, leave the incompatibility open for the owner.
  - Note (why this step exists): `P1.2` was split on 2026-12-10. `P1.2a` built everything that does not need WebAuthn: its sub-steps carry what was left: the halves of `P1.2`'s first and fourth criteria, and the permission table's rows for an operator's own passkeys and TOTP and for managing operators, which `P1.2`'s criteria built neither of, so an instance had a first operator and no way to add another. The handoff log of 2026-12-10 says why.
  - Note (from `P1.2a`, what exists): sessions, the cookie, the limits and the audit entries of sign-in are in `signin.rs` and `session.rs`, and a passkey sign-in joins them: it creates the session the same way (`open_session`), is limited by client address, and fails with the same `401`. `NewSession::step_up_ms` is where a sign-in says whether it proved a second factor (Q-44). `PlatformTx::mark_step_up` is the proof for step-up, whatever made it. The row "Add or remove their own passkey, change their password or TOTP" and the row "Create, disable or change an operator; make a `super_admin`" are in `authz.rs` already; a route names one and the walk covers it. `PlatformTx::create_operator` and `disable_operator` exist and no route calls them. `operator_passkeys` exists with no function that writes it; the setup token needs a new platform table (the three places of `AGENTS.md`, section 8).
  - Note (decided by `P1.2c`, 2026-12-13): the WebAuthn checks are OwnRMM's own code, built from `docs/spec/operator-accounts.md` and proved by its fixtures, and a library does only the arithmetic of one signature. `webauthn-rs` is refused (MPL-2.0). The owner chose `p256` with `rsa` on 2026-12-13, over `ring`, the measured alternative; it is not pinned yet (the note under `P1.2i`). ES256 and RS256 are accepted and nothing else (OA-65); which further algorithm to accept is a question for the owner only if a device the owner uses needs another.
  - Note (from `P0.4`): `docs/security.md` names GitHub's private vulnerability reporting, and `P1.2a` turned the repository setting on (Q-36).
  - Note (from `P1.2v`): the walk's exact answers and audit deltas follow the reading: `setup_refused` has six causes and one answer (OA-28), `limit` is the one refusal of a registration that is `409` (OA-69), and a wrong code for a pending seed writes no entry (OA-31, OA-39).

- [ ] **P1.3a · Tenant lifecycle and site contracts** · Track P · Depends on: P1.2r (closed)
  - Spec: TM-1 to TM-7, TM-10 to TM-13; PR-27 to PR-53; MT-38 to MT-40, MT-95, MT-97. Touches: api, tenancy, protocol.
  - [ ] Write in the spec, for sites, enrollment, revocation, archive, the device list and the fleet: the permissions, the paths, the limits, the pagination and the audit deltas (the audit entries each change adds). Include the open routes and the duplicate-key event. Follow Q-46 (decided 2026-12-12) wherever a route returns a secret.
  - Note (from `P1.2r`): PR-35 now says a repeat writes no audit entry, PR-36 says which devices it means, and PR-133 says the agent erases an abandoned pending key and what happens to a device the server forgot (Q-55). MT-7 and MT-39 changed for archived tenants: see `P1.3f`.

- [ ] **P1.3b · Site storage and admission locks** · Track P, D · Depends on: P1.3a
  - Spec: TM-1 to TM-7, TM-10 to TM-13; PR-27 to PR-53; MT-38 to MT-40, MT-95, MT-97. Touches: sites, devices, cross_tenant, migrations.
  - [ ] Tests race each of these against the enrollment checks of PR-35 to PR-37: a token's final use, a revoked device, a failed audit write and an archive. Each test verifies that exactly one use is spent or none, and that the result is in exactly the right tenant, site and audit chain. Keep the token digests that PR-35 needs. Bound the storage each tenant can use, and measure the rows kept, refusals included. Store the duplicate-key alert durably before any notification is sent.
  - Note (from `P1.2r`): the lock order's fixed points are in MT-95: the tenant's row, then a token, a device and a job, with the audit chain heads last.
  - Note (from `P1.2s`): an enrollment token has place 10 and a device place 11 in MT-95's list, after the tenant's row, which an enrollment takes shared first. Add each `Place` to `crates/ownrmm-db/src/authority.rs` with its first locking statement. A site and any other row of the tenant is place 13: several in one transaction are taken in ascending order of identifier.
  - Note (from `P1.2m`): `Held` keeps the ascending order of several rows at each place it adds, unless the tenant's row is held exclusively; for devices it keeps it always, because the presence flush holds no tenant's row. Exclusive on a token and on a device is `FOR NO KEY UPDATE`: devices point at a token, and many rows at a device.

- [ ] **P1.3c · Site and token API** · Track S · Depends on: P1.3b, P1.2s (closed), P1.2g (closed)
  - Spec: TM-1 to TM-7, TM-10 to TM-13; PR-27 to PR-53; MT-38 to MT-40, MT-95, MT-97. Touches: routes, tenant handlers, CLI.
  - [ ] An operator with the right role and a fresh step-up creates an enrollment token bound to one tenant and one site, with an expiry and a use count. Only its hash is stored, and it is shown once.
  - [ ] Tests create and list a site and revoke a token, and repeat each as every role. Test an unknown site and another tenant's site. The site is bound only from the token. Prove that extra site fields in a request cannot change that binding (PR-12). Confirm that the condition `CreatesToken` holds only when a token is issued. Test the default and maximum time to live (TTL) and use count, and the aggregation of audit entries in PR-125. See Q-46.
  - Note (from `P1.2s`): a handler opens its transaction through `access.rs` (`tenant_change`, `tenant_read`) and commits with `Change::commit`; the gate's judgement alone is not enough (`docs/security.md`, section 14). A route the console polls is a `GET`, which never renews a session. A row's condition ("to create") is established before `tenant_change`, and one that depends on a row is read under the transaction's locks.
  - Note (from `P1.2m`): renaming or deleting a site changes a unique key that devices and tokens point at, which takes the stronger lock by itself: do it under the tenant's row held exclusively (MT-95, "Statements that are stronger by themselves").

- [ ] **P1.3d · Admit a new device** · Track S · Depends on: P1.3c
  - Spec: TM-1 to TM-7, TM-10 to TM-13; PR-27 to PR-53; MT-38 to MT-40, MT-95, MT-97. Touches: agent_routes, limits, state.
  - [ ] `POST /v1/agent/enroll` takes a token and a signed proof that contains the public key, creates the device and spends one use. For a key not yet registered, a spent, an expired and a revoked token each get the same refusal (PR-39). A key already registered through another site's token cannot move to this site. PR-35 is the only case in which a repeat succeeds.
  - [ ] A test loses the answer after the enrollment commits. The same key, still active, with the original token still gets the same device ID back after the token is used up, has expired or is revoked. The repeat writes no new audit entry and spends no use. A test shows that the enrollment rate limit applies before the body is read (PR-32). Another shows that, after the tenth failure near the edge of a window, requests are refused for ten full minutes. Correct `docs/security.md` section 5 in the same commit.
  - Note (from `P1.2g`): the guard already gives an enrollment's body 10 seconds and a place among 256. A body that does not arrive in time is `408 timeout`, and one that gave way is `503 unavailable` (PR-39, as amended and not yet read by a second reader). The route reads its body with `respond::read_json` and gets both for nothing.
  - Note (from `P1.2v`): a `408` or a `503` is not a refused enrollment: it does not count towards that limit and is not audited or counted under PR-125 (PR-39, as read). PR-40 now names `408` among what the agent retries.

- [ ] **P1.3e · Authenticate and bound the channel** · Track S · Depends on: P1.3d
  - Spec: TM-1 to TM-7, TM-10 to TM-13; PR-27 to PR-53; MT-38 to MT-40, MT-95, MT-97. Touches: agent_routes, handshake, limits.
  - [ ] The agent's WebSocket is authenticated by challenge-response against the device's stored key before any other frame is read. A revoked device is disconnected at once and cannot reconnect. One device holds one live connection.
  - [ ] Every frame is bounded in size and rate, a silent connection is closed on a timer, and each connection's queues have a stated capacity and a defined behaviour when full.
  - [ ] A test races a revocation against the registration of a connection. A test replaces a connection and closes the old one late, then asserts that there is one live mapping and that the PR-51 alert was raised. Also test the resource limits before authentication, wrong signatures, the version pairs of PR-149, the `bye` frame at shutdown and close code `1012`.
  - Note (from `P1.2g`): upgrade with `listener::Connection::upgrade`, and with nothing else, and call `Pending::established` when `welcome` has been sent (`AGENTS.md`, section 8). Until then the listener holds the connection to 10 seconds from the `101` and to 4,096 in progress, and closes it with no close frame: send PR-127's `4408` before that deadline or it is never sent. Watch `Pending::closing` to say `1001`. An established channel has no deadline from the listener: PR-63's silence timer is this step's.
  - Note (from `P1.2v`): the listener's upgrade deadline and PR-43's `4408` are both 10 seconds from the `101`, so the `4408` is a race as built. Give the agent listener's deadline a margin over the 10 seconds, or set the channel's own timer under it, and test that the `4408` is sent; the bound and its row in `docs/security.md`, section 6, change with it (protocol.md, Request lifetime).

- [ ] **P1.3f · Revoke and archive** · Track P, D, S · Depends on: P1.3e
  - Spec: TM-6, TM-23, TM-24, TM-32; PR-49, PR-110 to PR-112, PR-139, PR-144; MT-7, MT-39, MT-71, MT-95, MT-97, MT-98. Touches: tenant routes, revocation, archive and channel tests.
  - [ ] Through the operator API, revoke one device and archive one of two tenants. A request without the required proof is refused. Race each against an enrollment in flight. Verify that the connection closes at once, a reconnect is denied, the history is kept and can only be read, and the other tenant is not affected.
  - Note (from `P1.2r`): code to change here, found by the reading and not changed by it: `app.x_device_tenant` (`crates/ownrmm-db/migrations/0003_cross_tenant.sql`) skips an archived tenant, so a revoked device of one gets `4401`. MT-7 and MT-39 now say it must not skip, so that the handshake ends in `4403`. Change it in a new migration, with `docs/schema.md`'s row for the function. MT-97 also says an archive ends jobs as `revoked`, closes channels with `4403`, and writes one counting entry in each chain.
  - Note (from `P1.2s`): an archive holds the tenant's row exclusively, and the requests it lands on already answer `404` or, for a `super_admin`, `409` (`tests/authority.rs`, with `TestDatabase::archive_tenant` standing in for this step's route: use the route there once it exists). `app.x_presence_flush` changes many devices in no order and would deadlock with an archive: give it an order (tenant, then device) in the new migration (MT-95, "Rows of one kind"). Test an archive under a stream of changes in the tenant (Q-78).
  - Note (from `P1.2m`): the flush locks its devices in order by a statement that names the order, since an `UPDATE` alone promises none, and the archive takes its devices in the same order: the tenant's row does not serialize the two. The same migration makes the sweeps take jobs and devices `FOR NO KEY UPDATE SKIP LOCKED`. A flush that waits holds every device it has taken, in every tenant: weigh a short lock timeout, or `SKIP LOCKED` with a retry. Send the stream of the archive's test from devices as well as operators (Q-79).

- [ ] **P1.3 · Enrollment and the agent channel** · Track D, S · Depends on: P1.3f
  - Spec: TM-1 to TM-7, TM-10 to TM-13; PR-27 to PR-53; MT-38 to MT-40, MT-95, MT-97. Touches: presence, fleet, schema.
  - [ ] Presence is kept in memory and written to the database in batches, so 2,500 heartbeats a minute are not 2,500 writes.
  - [ ] A flush writes only what changed. A connect or a disconnect goes in the next batch; a connected device's last-seen time is written at most once per interval, which is a field of `Bounds`. The churn this leaves on `devices`, the table the fleet view reads, is measured at 2,500 devices: dead rows and growth over an hour, recorded in `docs/schema.md`. If HOT updates do not absorb it, presence moves to a narrow table of its own before `P1.9` (MT-40 still describes what is kept).
  - [ ] After a restart, a test replays a flush with an old epoch. The test checks that a stale flush changes no row and that the fleet endpoint shows the latest state.
  - Note (from `P1.2a`): the route that creates a token names `Action::ManageEnrollmentTokens` and confirms with `Facts::none().holds(Condition::CreatesToken)`, which is what asks for step-up; the one that revokes confirms with `rules_out(Condition::CreatesToken)`. The gate has already opened the tenant the path names (`cleared.scope()`), and the audit entry goes in that `TenantTx`. A random token is `entropy::random_bytes`, shown once and stored as its SHA-256, as a session's is (`session.rs`). An agent route's access is `Open`: it authenticates a device in its own way, and `mt_64_every_route_names_what_it_asks_and_a_tenants_action_names_its_tenant` holds every agent route to that.
  - Note (from `P1.1`): the agent's routes go in `agent_routes`, under `/v1/agent/`. The limiter and the four address rules of the protocol's section 16 exist (`Rule::ENROLL_REQUESTS`, `ENROLL_REFUSALS`, `CHANNEL_UPGRADES`, `HANDSHAKE_FAILURES`, with `Limiter::check` to count and `peek` to ask): this step adds a limiter for each to `AppState` and applies it on its route, the enrollment limit before the body is read (PR-32). The agent listener already refuses a declared body over 8 KiB, answers every refusal as `{"error": ...}` through `Refusal`, and serves each connection with upgrades allowed, ending it gracefully on shutdown; the channel must send `bye` and close with `1012` there (PR-118). axum is built without its `ws` feature: choose the WebSocket crate and pin it first.
  - Note (from `P0.6`): already in `ownrmm-db`: `TenantScope::for_enrollment_token` and `for_device` (MT-38, MT-39), `TenantTx::insert_device`, which returns `false` without aborting the transaction when a key is taken, and `cross_tenant::presence_flush` with `take_presence_epoch`. Still to add there: locking a token's row and the checks of PR-35 to PR-37 in their order, spending a use, revoking a device, and what `hello` stores.

- [ ] **P1.4a · Freeze the job contract** · Track P · Depends on: P1.2r (closed)
  - Spec: TM-15, TM-35, TM-50; PR-69 to PR-90, PR-129, PR-139, PR-144 to PR-150; MT-23, MT-88, MT-91, MT-93, MT-95. Touches: protocol, api, job, fixtures.
  - [ ] Write in the spec, and have it reviewed: PR-147's wire states, deadlines and the order of cancellation. First write tests that fail today: one for a time exactly equal to a job's expiry, and one for a delayed job whose original lifetime is over 30 days. Replace the existing expectation that accepts equality with one that rejects it. Keep success at the last instant, and test overflow.
  - Note (from `P1.2r`): the reading left these for this step to write into the spec and have read: the frames of PR-147's grant (request, grant, refusal and its reasons), how long a grant may wait, the feature's name and PR-122's last sentence, and a final state for "granted and never started" if `interrupted` is not wanted. PR-145 now defines *eligible*, PR-148 says a reminder after `job.cancel` is what resolves a cancel, and a name PR-150 reserves makes an offer `invalid`. Also decide whether an operator's request to run a script carries a key that makes a repeated request the same job: a lost reply otherwise makes two jobs.
  - Note (from `P1.2m`): say how a job's creation establishes that its script's version is approved. MT-95's list shares the rows of places 7 and 13 with nobody, so the version cannot change in that respect, or changes in it only under the tenant's row held exclusively (MT-95, "Under the locks").

- [ ] **P1.4b · Size output and design retention** · Track P, D · Depends on: P1.4a
  - Spec: TM-15, TM-35, TM-50; PR-69 to PR-90, PR-129, PR-139, PR-144 to PR-150; MT-23, MT-88, MT-91, MT-93, MT-95. Touches: job_output, schema, migrations.
  - [ ] The size of `job_output` at 2,500 devices, at a stated job rate with 90 days kept (Q-11), is worked out in `docs/schema.md` as the metrics' was. If deleting expired output would cost the host more vacuum work than dropping a partition, the table is partitioned by month and retention drops partitions, as it does for metrics (MT-84). Decide this before the table holds data.
  - [ ] Run the purge twice against aged rows of active and of archived tenants. Hashes and audit chains are preserved. Verify the 90-day boundary, even inside the oldest partition that remains. Test restored data before access is reopened.
  - Note (from `P1.2r`): MT-97 says the retention path for archived tenants is a function of section 7 that deletes expired output and nothing else. Add it to `docs/spec/multi-tenancy.md` first (MT-36).

- [ ] **P1.4c · Persist job transitions** · Track P, D · Depends on: P1.4b, P1.3b
  - Spec: TM-15, TM-35, TM-50; PR-69 to PR-90, PR-129, PR-139, PR-144 to PR-150; MT-23, MT-88, MT-91, MT-93, MT-95. Touches: jobs, library, migrations.
  - [ ] A test races claims from two transactions against more than four jobs. It proves the limit on total slots, the materialized claim, exactly one durable grant, every transition of PR-139, and the late correction and expiry of PR-148, including the erasure of a secret when the audit write fails.
  - Note (from `P1.2r`): code to change here, found by the reading and not changed by it: `TenantTx::claim_queued_jobs` bounds one claim at four and does not count the jobs already sent, acknowledged or running (MT-42, PR-145). The grant's durable record holds the nonce or its hash (PR-147). A restored server ends every unfinished job as `lost` (PR-148, Q-56), and a job whose sealed value cannot be opened is never offered and expires.
  - Note (from `P1.2s`): `claim_queued_jobs` and the sweeps lock jobs `FOR UPDATE`, which makes an insert of a row that points at the job wait. MT-95's exclusive mode is `FOR NO KEY UPDATE`; change the claim to it here unless a key of the job really changes. A job is place 12 in the order, after its device and the tenant's row, which a device's or a worker's transaction takes shared first.

- [ ] **P1.4d · Library and run API** · Track S · Depends on: P1.4c, P1.3
  - Spec: TM-15, TM-35, TM-50; PR-69 to PR-90, PR-129, PR-139, PR-144 to PR-150; MT-23, MT-88, MT-91, MT-93, MT-95. Touches: routes, library, job handlers.
  - [ ] The server rejects a technician's run of a version that is not approved, an invalid operating system or range, and environment names that conflict. A run pins the script's version, and its secret values are sealed. The server refuses a canonical audit payload larger than 65,536 bytes before the job is queued. An audit event is never truncated. Test the sizes at the boundary.
  - Note (from `P1.2r`): the server refuses a parameter name that PR-150 reserves, when a script is saved and when a job is queued.

- [ ] **P1.4l · Approve library versions** · Track P, D, S · Depends on: P1.4d
  - Spec: TM-23, TM-24, TM-32, TM-50; PR-135, PR-144; MT-70, MT-71, MT-88, MT-95, MT-98. Touches: global and tenant libraries, approval routes and audit tests.
  - [ ] Tests use both libraries, the global one and a tenant's, through the API. An edit creates a version that is not approved. A technician may read and run only the approved version. Withdrawing approval blocks later runs. Verify the global library's scope, isolation between tenants, step-up on every edit and entries in the correct chains.

- [ ] **P1.4e · Dispatch and recover** · Track S · Depends on: P1.4l
  - Spec: TM-15, TM-35, TM-50; PR-69 to PR-90, PR-129, PR-139, PR-144 to PR-150; MT-23, MT-88, MT-91, MT-93, MT-95. Touches: channel, scheduler, registry.
  - [ ] A wakeup is only a hint. The server's one listening connection (MT-23) wakes the channel of the job's device in memory, through a map with one entry for each connected device, removed when it disconnects. A lost notification never strands a job. When the listening connection is re-established, and every 30 seconds whatever happens, the server offers each connected device the eligible queued jobs it has not yet been offered (PR-75). A test drops the listening connection while jobs are queued. With free slots, each job is offered within the interval. A test fills all four slots of a device, releases one and verifies that the next job is offered within 30 seconds. Follow PR-145.
  - [ ] Over real authenticated sockets, tests lose acknowledgments, race a cancel against a grant, and restart the server during a replay. They confirm exactly one grant, no leaked slots and no job sent to the wrong device.
  - Note (from `P1.2r`): PR-145 now says the 30-second reconcile is one statement for each tenant that has a connected device, never one for each device, and that `journal_full` is retried after five minutes. After `job.cancel`, a reminder resolves the cancel (PR-148), and reminders stop at a final state (PR-136).

- [ ] **P1.4f · Bound and stream output** · Track D, S · Depends on: P1.4e
  - Spec: TM-15, TM-35, TM-50; PR-69 to PR-90, PR-129, PR-139, PR-144 to PR-150; MT-23, MT-88, MT-91, MT-93, MT-95. Touches: output, stream routes.
  - [ ] Output streams to the operator as it arrives and is stored up to the cap (Q-11). Flow control is decoupled between the two legs: the agent drains child output smoothly into the server's bounded buffer (up to the cap), and backpressure or drop-to-catchup applies only on the server-to-browser leg so a slow, backgrounded or disconnected browser tab can never stall an endpoint script.
  - [ ] Through both sockets, test a slow subscriber, a revoked subscriber, holes and duplicates in the output, the cap, empty output, a restart and the final hash. A late authentic result corrects only a job that is eligible for correction. An `auditor` is refused access to output, even to a replay.
  - Note (from `P1.2s`): MT-95 says a stream is no renewal, ends at the earlier of its session's two deadlines, and that a frame which asks for a change is judged as a change. It leaves to this step, in the spec before the code: how soon an open stream learns of a withdrawal that another request committed, and what becomes of a frame in between.

- [ ] **P1.4 · Jobs and script runs** · Track S · Depends on: P1.4f, P1.5d
  - Spec: TM-15, TM-35, TM-50; PR-69 to PR-90, PR-129, PR-139, PR-144 to PR-150; MT-23, MT-88, MT-91, MT-93, MT-95. Touches: job integration tests.
  - [ ] The server keeps a script library with versions, typed parameters, operating-system filters, a timeout and an output cap. A run is a job row that moves through queued, sent, acknowledged, running and finished, and each change is recorded with its time.
  - [ ] A job for an offline device waits and is delivered on reconnect until it expires. No job runs twice, proven by a test that drops the connection at every stage.
  - [ ] An ad-hoc script needs step-up. The audit entry holds the script's SHA-256, public parameters and secret names only (Q-29), the target, the exit code and the hash of the stored output.
  - [ ] A test runs the real server with a simulated counter of process launches. At every fault point, a normal run that succeeds counts exactly one launch, and an interrupted run counts at most one. Repeat the tests of P1.3f (revocation and archive) with live and queued jobs and open streams. Verify TM-50 before and after cancellation, expiry and purge.
  - Note (from `P1.2a`): the rows this step's routes name are in `authz.rs`: `RunApprovedScript`, `RunAdHocScript`, `CancelJob`, `SeeJobs`, `ReadJobOutput`, `ReadScriptText` and `EditTenantLibrary`. Three of their cells depend on the request, and the handler states each as a fact: `JobATechnicianCouldStart`, `ScriptApprovedForTechnicians`. A secret parameter is sealed with `SealingKeys::seal(SealedPlace::JobSecretEnv, <the job's id>, ...)`, which exists; the server's keys are in its state.
  - Note (from `P1.1`): a request to upgrade on the operator API must carry the operator origin, or the guard refuses it (TM-27), so a browser's live-output socket is already safe from another site's page. Whatever streams to the browser is a route in `operator_routes` like any other.
  - Note (from `P0.6`): `jobs` and `job_output` exist with every state of PR-77 and PR-139, and `TenantTx` can queue a job, claim a device's queued jobs four at a time, and expire one; `cross_tenant::due_job_expiry` is the sweep. Still to add: the library's functions, every other state change, storing output, and sealing a secret parameter into `secret_env_sealed`. A claim is written as a materialized CTE (MT-93): keep it so.
  - Note (from `P0.4`): on Windows a script's parameters reach PowerShell and `cmd` through the environment only, never the command line (PR-135), so the library's typed parameters are named as environment variables. The job states the server keeps are PR-139, and the hash in the audit entry is the server's own (PR-129). A parameter that a script declares as secret is recorded in the audit entry by name only, with no value and no hash (Q-29, TM-50). How a job marks one is PR-144 (`secret_env`), which also says when the server erases the value: when the job is acknowledged, when any frame about it is accepted, or when it reaches a final state, with expiry recorded within 5 minutes. PR-139 gained a server-side `cancelled` state for a job cancelled before it was acknowledged, and PR-75 now defines *acknowledged*.

- [ ] **P1.5a · Prove the TLS provider and import checks** · Track A, O · Depends on: P0.5
  - Spec: TM-1, TM-8, TM-15, TM-19, TM-41, TM-52; PR-1 to PR-26, PR-53, PR-104, PR-133, PR-141, PR-144 to PR-150. Touches: agent manifests, CI, scripts, licenses.
  - [ ] Choose the TLS crypto provider, `aws-lc-rs` or `ring`, by building the agent with each one for every target in CI, with the C runtime linked statically on Windows. Record the measured choice and its reasons in the step's `Evidence:` line, and propose it as a settled decision (R-2). It becomes one only when the owner approves it (next criterion).
  - [ ] Record the results of both providers across every target (the two target matrices). Add a fixture that the runtime-import check must fail on, and record that it fails. Give the measured choice to the owner for approval before adding its row to the settled decisions (`D-n`). Keep the change that selects the provider separate from every other manifest edit.

- [ ] **P1.5b · Transport and retry** · Track A · Depends on: P1.5a, P1.2r (closed)
  - Spec: TM-1, TM-8, TM-15, TM-19, TM-41, TM-52; PR-1 to PR-26, PR-53, PR-104, PR-133, PR-141, PR-144 to PR-150. Touches: core transport, clock, retry.
  - [ ] Transport: the agent connects with rustls, TLS 1.3 only, compiled-in root certificates, an optional pinned server key and an optional HTTP proxy. It never consults the machine's trust store. When a TLS connection fails, the local log says which check failed: the certificate's validity dates, its issuer, the name, or the pin (PR-109). Tests cover a wrong clock, TLS inspection by a middlebox, and a wrong pin, and the log never claims a cause the agent has not proved (R-7).
  - [ ] The agent reconnects with exponential backoff that has random jitter and a maximum delay, and it still reconnects when the server's address changes. A test with a thousand simulated agents restarts the server and shows that they do not all come back in the same second.
  - [ ] Tests simulate clock skew, the wall clock jumping, a long suspend, stale DNS answers, the network changing to or from metered, a captive portal that answers with HTML, and a proxy that demands credentials. In every case the agent forwards no credential, follows no redirect, never falls back to another source of trust, and does not reconnect in a loop. Check the behaviour against Q-47 and PR-146.
  - Note (from `P1.2r`): PR-146 now defines a backward jump (a server time more than 60 seconds behind the estimate, a default for this step to measure and correct in the spec) and an uncertain resume, and says the estimate never moves back within one connection.

- [ ] **P1.5c · Loop and durable cache** · Track A · Depends on: P1.5b
  - Spec: TM-1, TM-8, TM-15, TM-19, TM-41, TM-52; PR-1 to PR-26, PR-53, PR-104, PR-133, PR-141, PR-144 to PR-150. Touches: core traits, driver, store.
  - [ ] `ownrmm-agent-core` holds the agent's loop, with every operating-system call behind a trait, and a simulated driver that implements those traits. Tests run the whole loop on any machine, without privilege.
  - [ ] The agent keeps an offline cache of the last policy and any results not yet sent, and writes it atomically. A power cut in the middle of a write leaves the previous file intact.
  - [ ] Tests inject a short write, a full disk, an invalid integrity tag and an interrupted replace at each boundary of a cache write. The spool of unsent results has a limit on its bytes and a limit on its number of entries. When the spool is full, the agent rejects new work before it discards any result the server has not acknowledged. Through every one of these failures the agent keeps the last verified policy.

- [ ] **P1.5d · Journal and start grant** · Track A · Depends on: P1.5c, P1.4a
  - Spec: TM-1, TM-8, TM-15, TM-19, TM-41, TM-52; PR-1 to PR-26, PR-53, PR-104, PR-133, PR-141, PR-144 to PR-150. Touches: core journal, process simulation.
  - [ ] Run TM-15's tests against the simulated agent with a journal that is empty, one that is corrupt, and one rewound to an earlier copy holding the same job ID. Kill the agent between journal writes and process events. Exercise a missing parameter file, stale start grants, cancellation and lost acknowledgments. Disconnect after the start grant and before the process is spawned. Assert that nothing starts while the agent is offline (zero offline starts), and that the job launches at most once across the resumed grant and the delayed original grant. No process is ever started twice or without a grant.
  - Note (from `P1.2r`): PR-147 now says the grant covers a job's process only, the agent asks only when it could start at once, it starts only on a connection that is alive by PR-62, and a refused second request ends the job `interrupted` with no start time. TM-15's proof gained that case.

- [ ] **P1.5 · The agent core** · Track A · Depends on: P1.5d, P1.4
  - Spec: TM-1, TM-8, TM-15, TM-19, TM-41, TM-52; PR-1 to PR-26, PR-53, PR-104, PR-133, PR-141, PR-144 to PR-150. Touches: core integration tests, resource budget.
  - [ ] Identity: the agent generates its key on first run, and the key never leaves the machine. Tests run enrollment, the handshake, and re-enrollment after revocation against a real server.
  - [ ] Measure and record the agent's memory and CPU use at idle, and set a budget from that measurement.
  - [ ] For the idle baseline, taken with the simulated driver, record the build, the duration of the measurement, the CPU use and the peak memory. The same measurement is repeated on Windows in P1.6. An agent whose credential has been revoked cannot resume work.
  - Note (from `P0.5`): the frames, the handshake and the limits are in `ownrmm-proto`; `SigningKey::from_seed` takes 32 bytes that this crate draws from the operating system's random source, since the pure crates reach none. PR-144, item 4, says where an accepted job's parameters are kept until it starts (one file in the job's directory, durable before the journal write, deleted when the process is created) and that a job without that file ends `failed_to_start`.
  - Note (from `P0.4`): the journal and its rules are what make a job run at most once (PR-73 to PR-81, PR-136, PR-137, PR-141); the threat model's TM-15 says what the tests must kill and lose to prove it. The agent's own time limits are PR-127 and PR-131.

- [ ] **P1.6a · Define inventory** · Track P · Depends on: P1.3a
  - Spec: TM-9, TM-16, TM-39 to TM-41, TM-45, TM-49; PR-65 to PR-81, PR-133 to PR-141, PR-150; MT-13, MT-95. Touches: protocol, api, inventory fixtures.
  - [ ] Specify, for every inventory field the steps below collect (`P1.6d` and `P1.6e`): its section, how a section is split into bounded chunks, how chunks are acknowledged, the section's canonical hash, the time at the source, its privacy handling, and its capability and unknown states. Write tests that replay missing and out-of-order changes against peers of every protocol version PR-149 says must be tested.

- [ ] **P1.6b · Store and serve inventory** · Track P, D, S · Depends on: P1.6a, P1.3
  - Spec: TM-9, TM-16, TM-39 to TM-41, TM-45, TM-49; PR-65 to PR-81, PR-133 to PR-141, PR-150; MT-13, MT-95. Touches: inventory migrations, queries, routes.
  - [ ] Tests cover duplicate sections, sections from an older generation, a dropped chunk, and a device that has no inventory. Through API requests, verify that inventory history is scoped to its tenant, that search by installed version works, and that the last observation of an offline device is still served.
  - Note (from `P1.2m`): `cross_tenant::sa_tenants` and `sa_devices` were built before MT-95 and judge their caller with no lock. Whichever step first gives one a route, this one if it serves the fleet table across tenants, routes it through `access.rs` as a protected change: a `GET` that writes an entry is no read (MT-95, "Reads").

- [ ] **P1.6c · Windows service and custody** · Track A · Depends on: P1.5
  - Spec: TM-9, TM-16, TM-39 to TM-41, TM-45, TM-49; PR-65 to PR-81, PR-133 to PR-141, PR-150; MT-13, MT-95. Verified on Windows lab machines and in CI. Touches: os/windows service, identity, cache.
  - [ ] The agent runs as a Windows service under `LocalSystem` that can be installed, started, stopped and uninstalled, and that restarts on failure. Its program, configuration and key are writable only by `SYSTEM` and Administrators. The key is readable by `SYSTEM` alone and protected with DPAPI (the Windows Data Protection API). The service path is quoted. Nothing is loaded from a directory a standard user can write.
  - [ ] Exercise each of these: boot before the network is up, a stop from the Service Control Manager while work is running, restart throttling, recovery after a crash, a file pending deletion, an invalid access control list (ACL), and reparse points. Check the agent's handles, that a non-administrator is denied, that the agent has no listening port, and that its DPAPI-protected identity is still there after a restart.

- [ ] **P1.6d · Collect inventory** · Track A · Depends on: P1.6c, P1.6a
  - Spec: TM-9, TM-16, TM-39 to TM-41, TM-45, TM-49; PR-65 to PR-81, PR-133 to PR-141, PR-150; MT-13, MT-95. Verified on Windows lab machines and in CI. Touches: os/windows inventory.
  - [ ] The agent collects this inventory: hostname, manufacturer, model and serial number, BIOS version and date, operating system edition, build and activation, CPU, memory, disks with SMART health, BitLocker state, TPM version, Secure Boot, domain, Entra or workgroup join, the signed-in and last signed-in user, network adapters and addresses, installed software, services, local administrators, uptime and pending reboot. Each comes with the capability flags of D-9.
  - [ ] Compare each field the agent reports with a dated observation of the same machine made independently through the operating system, including software installed per user and the profiles of users who are not loaded. When data is unavailable or access to it is denied, the agent records that explicitly. Build the hardware, operating system, network, software and account collectors in five separate sessions.

- [ ] **P1.6e · Verify readiness** · Track P, A · Depends on: P1.6d
  - Spec: TM-9, TM-16, TM-39 to TM-41, TM-45, TM-49; PR-65 to PR-81, PR-133 to PR-141, PR-150; MT-13, MT-95. Verified on Windows lab machines and in CI. Touches: inventory spec and Windows licensing.
  - [ ] A Windows 10 device reports whether it meets Windows 11's hardware requirements (TPM 2.0, UEFI with Secure Boot, a supported processor, memory and storage), and which ones it fails. On Windows 10 the agent reports which Extended Security Updates licence year is activated, if any, read from Windows' own licence record; on every machine it reports whether the 2023 Secure Boot certificates are present. Sources are recorded in the spec with their date. [Windows 11 requirements](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements) · [ESU activation](https://learn.microsoft.com/en-us/windows/whats-new/enable-extended-security-updates) · [Secure Boot certificate expiry](https://support.microsoft.com/help/5062710)
  - [ ] Tests cover an Extended Security Updates licence record that is activated, one that has expired, one that is absent and one that cannot be read. The firmware's capability and the presence of the 2023 certificates are reported as separate facts. The agent never infers that updates are installed from the device's entitlement to them.

- [ ] **P1.6f · Deliver inventory** · Track A, D, S · Depends on: P1.6b, P1.6e
  - Spec: TM-9, TM-16, TM-39 to TM-41, TM-45, TM-49; PR-65 to PR-81, PR-133 to PR-141, PR-150; MT-13, MT-95. Verified on Windows lab machines and in CI. Touches: inventory sender, storage, API.
  - [ ] The agent sends an inventory section only when the section's hash has changed. It sends every section in full after enrollment and once a day. The server keeps each section's current state and a history of its changes (Q-12), and a section that arrives unchanged writes nothing. Each new table goes in the four places that `AGENTS.md`, section 8, lists for a new table, and `docs/schema.md` works out its size at 2,500 devices.
  - [ ] A test loses the receipt for a section, then changes that section twice while the agent is offline. After the agent reconnects, compare the newest complete report with what the console's API returns. The history holds no duplicate entry.

- [ ] **P1.6g · Run scripts in Session 0** · Track A · Depends on: P1.6c, P1.4
  - Spec: TM-9, TM-16, TM-39 to TM-41, TM-45, TM-49; PR-65 to PR-81, PR-133 to PR-141, PR-150; MT-13, MT-95. Verified on Windows lab machines and in CI. Touches: os/windows process and pipes.
  - [ ] Scripts: the agent runs PowerShell and CMD scripts with a timeout that ends the whole process tree, an output cap, the exit code and live streaming of output. Past the cap the agent keeps draining stdout and stderr and discards the excess bytes, so a child process that writes a lot never deadlocks on a full Windows pipe. Parameters are passed as data and never spliced into a command line. Every script runs as `SYSTEM` in session 0. Nothing in 1.0 runs a script as the signed-in user, and the only process the agent starts in a user's session is `P3.2`'s notice mode, which runs no code from the server.
  - [ ] The agent starts each interpreter from a fixed absolute path, in an environment it controls. Tests cover Unicode, empty values, shell metacharacters, both pipes flooded at once, a descendant process that holds a pipe open, a stop and a timeout. After each, verify that no process survives and that no process holds a handle it was not meant to inherit.
  - Note (from `P1.2r`): two things PR-146 and PR-150 left for the Windows backend to settle and record in the spec: that the clock behind `timeout_s` counts sleep, and the reserved parameter names.

- [ ] **P1.6h · Install and reconnect** · Track A · Depends on: P1.6f, P1.6g
  - Spec: TM-9, TM-16, TM-39 to TM-41, TM-45, TM-49; PR-65 to PR-81, PR-133 to PR-141, PR-150; MT-13, MT-95. Verified on Windows lab machines and in CI. Touches: installer, service configuration.
  - [ ] A scripted install takes the server's address and an enrollment token, and the agent enrolls. (The MSI comes at `P4.4`.)
  - [ ] The install receives the token through protected input. Inspect the logs and the processes' arguments for it. Reboot, sleep, hibernate where the machine supports it, move to another network, and reconnect behind a proxy. Interrupt an enrollment and repeat PR-133's checks. Compare the agent's idle use with the baseline recorded in P1.5.

- [ ] **P1.6 · The Windows agent** · Track A, O · Depends on: P1.6h
  - Spec: TM-9, TM-16, TM-39 to TM-41, TM-45, TM-49; PR-65 to PR-81, PR-133 to PR-141, PR-150; MT-13, MT-95. Verified on Windows lab machines and in CI. Touches: CI, PE checks, lab matrix.
  - [ ] The release build links the C runtime statically (`+crt-static`), and a CI check of the PE import table fails on any C runtime DLL (`vcruntime*.dll`, `ucrtbase.dll`, `msvcr*.dll`) (R-2).
  - [ ] The agent is verified on lab machines running Windows 10, Windows 11 and Windows Server 2019 or later, as well as on CI's Windows runners. What Defender said about the unsigned build is recorded (R-3).
  - [ ] For each supported operating system, record the result of the build, the install, the inventory, one harmless script, its audit record, recovery and the uninstall. List every variant that was not tested on the step's `Remaining:` line.
  - Note (owner, 2026-12-11): the extended inventory criterion and its longer list were added at the owner's request when the road to 2.0 was planned. Every item is read-only and adds no new risk. Windows 10's commercial ESU Year 1 ended on 2026-10-13, so the licence year decides whether a Windows 10 device is patched at all (`P3.3`).
  - Note (from `P0.2`): CI already builds both Windows targets and reads each executable's processor with `scripts/pe-machine.sh`. That script reads the header only; the import-table check needs a real PE reader, for example `llvm-readobj` from the pinned toolchain's `llvm-tools` component. `windows-latest` is Windows Server 2025 (2026-12-10).

- [ ] **P1.8b · Exercise sign-in and operator setup** · Track W · Depends on: P1.8a (closed), P1.8e, P1.2b
  - Spec: TM-22 to TM-27, TM-35, TM-50; MT-64 to MT-80, MT-88, MT-95, MT-98. Touches: web auth, operators, roles.
  - [ ] A step-up prompt appears wherever the server demands one, and an operator is never shown a control their role cannot use.
  - [ ] Walk through the console from the bootstrapped first operator to a second operator, sign-in with a passkey and with TOTP, an abandoned credential rotation, disabling an operator, signing out, and the session ending at exactly its timeout. The console asks for step-up only when the server answers `step_up_required`. It prevents a duplicate submission, and it never replays a request after a tenant switch.
  - Note (from `P1.2s`): a `GET` never renews a session, so a console that only polls is signed out at 60 minutes (Q-45, Q-77). When the operator presses a key or a button and the console has sent nothing but reads for a minute, it sends `POST /api/v1/session/activity` (`204`, no body), and never on a timer. A `401` on any request means sign in again. Test a fleet tab left untouched for an hour.

- [ ] **P1.8c · Enroll and browse devices** · Track W · Depends on: P1.8b, P1.6b
  - Spec: TM-22 to TM-27, TM-35, TM-50; MT-64 to MT-80, MT-88, MT-95, MT-98. Touches: web sites, tokens, fleet, devices.
  - [ ] An operator can search a tenant's reported software by name and by installed version. Each result shows the device, its site and the inventory's time. A fixture with two tenants includes identical product names, two versions, and a device still awaiting its first inventory. The device view also shows the services last observed on the device while it is offline.
  - [ ] Create, revoke and use a lab enrollment token. Switch tenants while a response is pending, and verify that no row from the previous tenant appears in the new tenant's view. Check that a disconnection shows live, and check archiving.

- [ ] **P1.8d · Run and review jobs** · Track W · Depends on: P1.8c, P1.4
  - Spec: TM-22 to TM-27, TM-35, TM-50; MT-64 to MT-80, MT-88, MT-95, MT-98. Touches: web library, job, audit.
  - [ ] An authorized operator can start a read-only diagnostic from the script library, close the browser, and come back to see the run's script version, target, status and the output they are permitted to see. Exercise a run queued for an offline device, a completed run, a failed or expired run, and a lost result (PR-139). An auditor sees the audit record, with the output's hash where one is available, and cannot read the output (MT-88).
  - [ ] Anything that came from an endpoint (a hostname, a software name, script output) is rendered as text and can never become markup.
  - [ ] Exercise cancelling a run and catching up on live output. Verify that the audit record holds only the names of secret parameters, and that the console warns the operator before they enter parameters (Q-29).

- [ ] **P1.8e · Run the console's real-server tests in CI** · Track O · Depends on: P1.8a (closed)
  - Spec: TM-22, TM-27, TM-43, TM-48; [CI](AGENTS.md#ci). Files: `.github/workflows/ci.yml`, `scripts/{ci-filter,test-ci-filter,check-workflows}.sh`.
  - [ ] A CI job with the pinned Rust toolchain, the PostgreSQL service pinned as the Rust gate's is, sqlx-cli, Node, pnpm and the browsers runs `pnpm e2e:server` in all five projects whenever the filter says `rust` or `web`. Its log shows every test that needs a server ran in every project, and the job fails if one was skipped.
  - [ ] WebKit on the runner keeps the `Secure`, `__Host-` cookie over the run's TLS origin, or what it does instead is recorded and the test says why.
  - [ ] The job has a row in `AGENTS.md`, section 7, a rule in `scripts/ci-filter.sh` with its case, and passes `scripts/check-workflows.sh` with no secret.
  - Note (from the owner, 2026-12-13, Q-70): take this step early, before `P1.8b` builds the sign-in pages. `P1.8b` now waits for it.
  - Note (from `P1.8a`): added because the web job has no Rust toolchain or database, so CI skips the three real-server tests in each project by name (Q-70). `web/scripts/serve-stack.js` needs `OWNRMM_TEST_DATABASE_URL`, `cargo`, `psql` and sqlx-cli (`scripts/ci-install-sqlx-cli.sh`), and builds the server itself.
  - Note (from `P1.9a`'s landing, recorded and not looked into): on 2026-12-13 the path filter compared the push of `5e63bdd` with `96b1677`, not with `2c0692c`, although the run for `2c0692c` had finished with success about four minutes before that push (its log says `ci-filter: comparing 96b1677... with 5e63bdd...`). It started every job, which is the safe side. Nobody has looked into why. Whoever takes a Track O step next reproduces it with a failing test first.

- [ ] **P1.8 · The operator console** · Track W · Depends on: P1.8d, P1.8e, P1.6
  - Spec: TM-22 to TM-27, TM-35, TM-50; MT-64 to MT-80, MT-88, MT-95, MT-98. Touches: web/e2e, design.
  - [ ] The console has: sign-in with a passkey, or a password and TOTP; a tenant and site switcher; a live fleet table; a device page; the script library with a run and its live output; and the audit log.
  - [ ] Every page passes `@axe-core/playwright` at WCAG 2.2 AA in both themes and works by keyboard alone. Browser tests cover each flow and fail on any console error.
  - [ ] The tests use real API responses, and one run uses a Windows lab machine. Check keyboard focus, zoom, contrast, error messages and live status announcements against WCAG 2.2 AA by hand, and record the results.
  - Note (from `P1.8a`): `docs/design.md` and `/style` are the design kit; a colour is a token, and a new component goes into `kit.css`, `/style` and that document together. The home page has no sign-in form yet: the sign-in test calls `fetch` from the page. Every browser project signs in as the one bootstrapped operator, a TOTP code is accepted once, and sign-in is limited to 10 attempts in 5 minutes for an address: `withFreshCode` in `web/e2e/lib/stack.ts` makes sign-ins take turns, and a run stays at one sign-in for each project until `P1.2b` can create more operators. The local origin answers `501` to an upgrade; the step that adds a live stream forwards it in `web/scripts/lib/console-origin.js`. `pnpm dev` does not forward the API (Q-71). The cookie question below is answered: WebKit refuses it over HTTP, and the tests run over TLS (Q-68).
  - Note (from `P1.2a`): the API's types are in `web/src/lib/api/types.ts`: `SignInRequest`, `SessionInfo` (who is signed in, their tenants and roles, and until when a step-up holds), `StepUpRequest`, `TenantInfo`, `SetTenantRoleRequest`, `AuditEvent` and `Page`. `docs/security.md`, section 14, lists the routes. A `401 unauthenticated` means sign in; a `403 step_up_required` means ask for a code and send the request again; a `403 permission_denied` means the control should not have been shown. A TOTP code is accepted once, so a step-up straight after signing in needs the authenticator's next code: say so in the prompt. The session cookie is always `Secure` and `__Host-`: check early what each of the five test browsers does with it on `http://localhost`, and if any refuses it, serve the local origin over TLS with a development certificate; the server has no switch that weakens the cookie and should get none. A session lasts 12 hours and ends after 60 minutes without a request (Q-45).
  - Note (from `P1.1`): the server does not serve the console's files, and answers nothing without the proxy's two headers. A developer's browser therefore needs one local origin that serves `web/build` (or Vite) and forwards `/api/*` and `/healthz` to the operator listener with `x-ownrmm-proxy` and `x-ownrmm-client-address` added: extend `web/scripts/serve-build.js` or Vite's proxy to do it, and set `OWNRMM_OPERATOR_ORIGIN` to that origin (`http://localhost:<port>` is accepted). The console's policy is `connect-src 'self'`, so the API must be same-origin in every setting.

- [ ] **P1.9b · Prepare isolated recovery** · Track O, S · Depends on: P1.9a (closed), P1.4
  - Spec: TM-12, TM-13, TM-28, TM-33, TM-34, TM-47, TM-48, TM-53, TM-56; PR-1 to PR-4, PR-118; MT-23, MT-40; [security](docs/security.md). Touches: deploy backup checks, CLI, runbook.
  - [ ] Before any live secret exists, demonstrate on disposable data that the sealing keys are kept and restored separately. Also demonstrate that the head of each audit chain is retained independently, taken from the same [dump snapshot](https://www.postgresql.org/docs/18/app-pgdump.html), and demonstrate TM-53's quarantine of a restored instance. Q-48 applies.
  - Note (from `P1.2r`): TM-53's quarantine is now defined in the last section of `docs/spec/threat-model.md`. A server cannot see by itself that its database was rewound; this step chooses the mark kept outside the database (the one to try first is named there) and says whether the health route answers during quarantine. Q-55 and Q-56 are decided (2026-12-13).
  - Note (from `P1.9a`): the host's backup takes `/etc/web-apps/` whole, every file under `/etc` that no package owns, and the dump of every database, and keeps them together. A sealing key in `/etc/web-apps/ownrmm/` is therefore beside the database's backup (Q-48). The owner chooses between a file outside `/etc` that the unit loads, which the contract's section 6 does not describe, and an exclusion in the backup's own configuration, which is a shared change. The backup's drill starts an entry point with Node only: it checks the server's files and cannot start the server, so the proof of quarantine is OwnRMM's own (`deploy/README.md`, Backup).

- [ ] **P1.9c · Rehearse upgrade and candidate** · Track O, S · Depends on: P1.9b, P1.8
  - Spec: TM-12, TM-13, TM-28, TM-33, TM-34, TM-47, TM-48, TM-53, TM-56; PR-1 to PR-4, PR-118; MT-23, MT-40; [security](docs/security.md). Touches: deploy/update.sh, unit, server startup.
  - [ ] Rehearse migrating from every supported old schema to the current one. Also rehearse a repeated migration, two migrations at once, a lock timeout, insufficient disk space and a candidate that fails. On a clean install, rehearse the same checks against an empty database. The version that is serving stays compatible throughout each expansion, and no destructive change is made while old code still reads what it changes. A candidate cannot take the presence epoch, dispatch jobs, run a sweep or accept clients. The old process is fenced off before the new one is activated. After a migration, problems are fixed forward.
  - Note (from `P1.9a`): a candidate takes two ports from 4400 to 4499, one for each listener. Both listen addresses are in the unit's `Environment=` line, where the contract's candidate step rewrites them. The host removes a build's work directory after a few days, so nothing is kept in one between deploys.

- [ ] **P1.9d · Provision and restrict access** · Track O · Depends on: P1.9c · **Owner gate:** each hostname and DNS record, each shared host change
  - Spec: TM-12, TM-13, TM-28, TM-33, TM-34, TM-47, TM-48, TM-53, TM-56; PR-1 to PR-4, PR-118; MT-23, MT-40; [security](docs/security.md). Touches: deploy, unit, Caddy fragment.
  - [ ] The database is provisioned by the host's own tool with owner, web and migration roles, and migrations run as the migration role.
  - [ ] `ownrmm-server` runs as a sandboxed systemd unit with hard memory and CPU limits (Q-15), listening on loopback only.
  - [ ] In Caddy, the agent hostname forwards `/v1/agent/*` and nothing else, with its own rate-limit zones. The operator hostname answers only from the tailnet, checked from an address outside it. Both send the security headers on `200` and `304` responses alike.
  - [ ] If the host's Caddy lacks the Cloudflare DNS module (Q-35), stop. Keep the web and migration roles separate. Test both listeners' proxy marks, that client-sent address headers are replaced, the proxy's and the server's limits, that the agent hostname cannot reach any operator path, that a local request without the mark from another account is refused, and that the operator hostname refuses the public internet outside the tailnet. Count the database connections of the active server, the candidate and any `LISTEN` connection, and check the total against Q-15. The owner runs `ownrmm-cli bootstrap` privately. Record how long one password hash takes on the host.
  - Note (from `P1.9a`): start at `deploy/README.md`. The Caddy build has no Cloudflare DNS module: stop for the owner before anything else (Q-35). Run the three port checks again for 4341 and 4342, and add both to the contract's table. The fragment sets its own transport (`versions 1.1`, `keepalive 30s`, `keepalive_idle_conns_per_host 16`): Caddy's default keeps an idle connection for 2 minutes, over the server's 60 seconds. A fragment is readable by every account, so each mark is read with `{file.*}` from a file that root and `caddy` alone can read (Q-74); prove that no line ending reaches the header. The host's tool writes `DATABASE_URL`, and the server reads `OWNRMM_DATABASE_URL` and `OWNRMM_MIGRATION_DATABASE_URL`: close that without a second copy that can drift. Set `TasksMax` above the server's threads. Give no agent a pin (Q-75). An agent runs each root step itself over `ssh root@ubuntu-vm`, as one command inside the deploy lock (the owner, 2026-12-13; `AGENTS.md`, section 10): the owner gates of this step are unchanged. The cluster allows 100 connections, 97 of them for every site's roles, whose limits already add up to more: count the real connections. The agent hostname must join the host's dynamic-DNS list, which is the owner's. Before the next backup, the release tree goes in `config/applications.json` (kind `site`, no entry point) and the unit in `config/paths.txt`.

- [ ] **P1.9e · Cut over and prove recovery** · Track O, S · Depends on: P1.9d
  - Spec: TM-12, TM-13, TM-28, TM-33, TM-34, TM-47, TM-48, TM-53, TM-56; PR-1 to PR-4, PR-118; MT-23, MT-40; [security](docs/security.md). Touches: deploy/update.sh, smoke, backup.
  - [ ] `deploy/update.sh` follows the contract's flow, fix-forward with no rollback: build outside the deploy lock, then stage, dump the database, migrate, run a candidate, switch, verify that `/healthz` reports the commit, and record. Connected agents reconnect by themselves after the restart.
  - [ ] The instance is entered in the host's backup and its restore check passes, and every other site on the host is confirmed healthy afterwards.
  - [ ] Check that the candidate reports its revision on `/healthz` asked with the proxy's mark, and that the agent listener answers `404`. Check every unrelated site, an independent alert that the instance is down, connection draining, and the deploy lock. After recovery, compare the recovered audit chain heads with the retained ones, and test decryption without printing any secret.

- [ ] **P1.9 · The first deploy** · Track O · Depends on: P1.9e, P1.6, P1.8 · **Owner gate:** the hostnames and their DNS records (Q-2, Q-19), and any change to a shared service on the host (Q-7)
  - Spec: TM-12, TM-13, TM-28, TM-33, TM-34, TM-47, TM-48, TM-53, TM-56; PR-1 to PR-4, PR-118; MT-23, MT-40; [security](docs/security.md). Touches: deploy smoke, lab log.
  - [ ] A lab Windows 11 machine and a lab Windows 10 machine enroll against the live endpoint over the public internet. To close this milestone, use the `P1.6` Windows agent and the console to see each machine's inventory, watch live output from a harmless diagnostic on each, and find the matching audit records. No production machine enrolls before `P6.4`.
  - Note (from `P1.2a`): the server also needs `OWNRMM_SEALING_KEYS` (`1:` and 64 hexadecimal characters from the host's own random source, made once). Without it no TOTP seed can be read. Where it lives and where its copy is kept follow Q-48: never in the database's backup or the configuration archive the host backs up, and the restore check of `P6.3` needs it. The first operator is created on the host by `ownrmm-cli bootstrap <email> <name>`, run once with that file's variables; it prints a password and a TOTP secret to the terminal, which the owner takes down then and nobody pastes anywhere. Measure one password hash on the host and put the number beside the Mac's in `docs/security.md`, section 15.
  - Note (from `P1.1`): what the server needs from the host is in `docs/security.md`, section 9, and `AGENTS.md`, section 10. The unit's root-only environment file holds `OWNRMM_DATABASE_URL`, the two listen addresses, `OWNRMM_OPERATOR_ORIGIN` and two proxy secrets that Caddy must also read without other accounts being able to. Caddy sets `x-ownrmm-proxy` and `x-ownrmm-client-address` on what it forwards, replacing a client's own, and closes idle connections to the server in under 60 seconds. `/healthz` exists on the operator listener only, so the candidate check asks that port with the two headers, and proves the agent listener is up by its `404`. Build with `OWNRMM_REVISION` set to the commit, and migrate with `ownrmm-server migrate` and `OWNRMM_MIGRATION_DATABASE_URL`. Decide Q-42 (marks or a Unix socket) from the contract before the first deploy.
  - Note (from `P0.4`): TM-48 (`P1.1` built the server's side: a request without the proxy's mark is refused) is proved here, from another unprivileged account on the host. A pinned server key is safe only if the proxy keeps its key across renewals and agents carry two pins (threat model, section 6, item 13); check what the host's Caddy does before any agent is given a pin. Checked by `P1.9a`: it makes a new key at every renewal and cannot make the next one ahead of time, so no agent is given a pin on this instance (Q-75; `deploy/README.md`, Certificates and pins).
  - Note (owner, 2026-12-10): the hostnames are `rmm-agent.<business domain>` and `rmm.<business domain>` (Q-34), and the pool is 10 or fewer (Q-15). If the host's Caddy lacks the Cloudflare DNS module, change nothing on Caddy and stop for the owner (Q-35).

- [ ] **P1.10a · Write the lab guide** · Track O · Depends on: P1.9
  - Spec: TM-8, TM-15, TM-24; PR-27 to PR-39; MT-80, MT-88. Touches: docs walkthrough.
  - [ ] A lab-only guide under `docs/`, using synthetic tenants and disposable VMs, goes from setup to first inventory, a harmless diagnostic and its audit entry, and then uninstalls the test agent. It gives a specific diagnosis for one deliberately mismatched TLS hostname.

- [ ] **P1.10b · Test the guide cold** · Track O · Depends on: P1.10a
  - Spec: TM-8, TM-15, TM-24; PR-27 to PR-39; MT-80, MT-88. Touches: docs walkthrough and findings.
  - [ ] A session that did not write the guide, started fresh with the guide and the lab's access details and nothing else, follows it from start to finish on lab VMs reset to their checkpoints. Its time to first inventory and every place it had to guess are recorded, and the guide is corrected for each.

- [ ] **P1.10 · The lab walkthrough** · Track O · Depends on: P1.10b · **Owner gate:** inviting anyone outside the owner's own team to follow it (Q-43)
  - Spec: TM-8, TM-15, TM-24; PR-27 to PR-39; MT-80, MT-88. Touches: docs/community-priorities.md.
  - [ ] A person who did not write the guide follows it the same way: the owner, or an outside evaluator once the owner has approved inviting one (Q-43). Record elapsed time to first inventory on completion, where they needed help or stopped, whether they found the result after reopening the console, and the one missing capability they name. Keep incomplete attempts in the [walkthrough findings](docs/community-priorities.md#what-could-change-the-ranking). This criterion waits on a person: it keeps the step open and blocks nothing in Phase 2.
  - Note (owner, 2026-12-10): this was one criterion of `P1.9`, split out so that the first deploy and the first usable milestone do not wait on a person's time. `P1.10a` and `P1.10b` are a session's to finish; `P1.10` itself is not. Only lab machines enroll against the owner's instance (`AGENTS.md`, section 10), so an outside evaluator needs an instance of their own, and the first supported way to install one is `P5.3`'s kit.

## Phase 2 · Defender and alerting

This phase proves that OwnRMM covers, enforces and reports Defender's settings. Use P2.4b to rehearse observer-only operation, in which OwnRMM reports and writes nothing, before control is transferred.

- [ ] **P2.1a · Compile Defender policy** · Track P · Depends on: P1.6, P1.9, P1.10b
  - Spec: TM-19, TM-20; PR-92 to PR-96; MT-53 to MT-63, MT-81, MT-85, MT-96; DF-61. Touches: policy fold and protocol fixtures.
  - [ ] The compiled policy document carries a version. Compiling the same input again gives the same bytes, so the document's hash identifies it.
  - [ ] Unit tests and property tests cover every merge rule in the spec. They include lists that add up across levels (exclusions) and values that a lower level may not weaken.
  - [ ] A test reorders input that means the same thing and checks that the canonical bytes, the locks, the winning values and the provenance (the level that set each value) do not change. Tests cover a conflict at every level.

- [ ] **P2.1 · `ownrmm-policy`: the cascade and the diff** · Track P · Depends on: P2.1a
  - Spec: TM-19, TM-20; PR-92 to PR-96; MT-53 to MT-63, MT-81, MT-85, MT-96; DF-61. Touches: policy diff and property tests.
  - [ ] `ownrmm-policy` is a pure crate. Given the policies at each level, it compiles one device's effective policy and records the level that set each value. Given the desired state and the actual state, it returns a typed diff.
  - [ ] A test changes only the device's capabilities and shows that the compiled bytes stay identical (MT-59). When the agent or the server evaluates a setting the device does not support, the result is "not applicable" with the reason, never an error.
  - [ ] Tests cover every kind of weakening, both when the effective value changes and when it does not. They include an explicit override that sets the same value as a built-in floor, moving a device, and assigning a policy to an empty tag.
  - Note (from `P0.4`): the merge is defined as a fold in MT-85, and its tests are MT-81. The compiled document always carries every setting's value; "not applicable" is judged by the server for display and by the agent for enforcement, and never changes the document (MT-59). The Defender family's settings, kinds and built-in values are section 4 of the baseline.

- [ ] **P2.2a · Resolve Defender interface gaps** · Track P, A · Depends on: P2.1, P1.6
  - Spec: TM-19 to TM-21, TM-52; PR-92 to PR-96; MT-59, MT-96; DF-1 to DF-63. Verified on Windows lab machines and in CI. Touches: defender-baseline section 11, Windows probes.
  - [ ] Resolve all thirteen open checks in section 11 of the Defender baseline before any code depends on their results. Work on one group of related checks per session. For each check, record the dated Microsoft sources, the operating system, the Defender platform version, what owns the policy, and the value read back. Never write a Group Policy (GPO) value to make a setting look supported (Q-28).

- [ ] **P2.2b · Observe protection** · Track A · Depends on: P2.2a
  - Spec: TM-19 to TM-21, TM-52; PR-92 to PR-96; MT-59, MT-96; DF-1 to DF-63. Verified on Windows lab machines and in CI. Touches: os/windows Defender reads.
  - [ ] The agent reads the state of Tamper Protection and never tries to change it. It reports the age of Defender's signatures, and alerts when they are more than 48 hours old. It reports the exclusions present on the machine and flags any that the policy does not allow.
  - [ ] Tests exercise every DF-56 state, a signature age of exactly 48 hours and one over 48 hours, and exclusions both when they are visible and when they are hidden. This step produces the findings on the machine; P2.6 verifies their delivery again. An exclusion list that cannot be read can never prove compliance.

- [ ] **P2.2c · Apply and check baseline** · Track A · Depends on: P2.2b
  - Spec: TM-19 to TM-21, TM-52; PR-92 to PR-96; MT-59, MT-96; DF-1 to DF-63. Verified on Windows lab machines and in CI. Touches: os/windows Defender writes.
  - [ ] The agent reads and writes every setting in the baseline through the interface the spec names for it: real-time, behaviour, IOAV (downloaded files and attachments) and script scanning; network protection; PUA (potentially unwanted application) protection; cloud protection with its block level and timeout; and every attack surface reduction rule in each of its modes. Per-rule exclusions are stored, validated and shown with their scope. They are applied only through an interface verified on lab machines. Otherwise each one is reported not applicable with the reason. It is never broadened to a global exclusion and never written as Group Policy's registry value (Q-28).
  - [ ] After every write the agent reads the value back. A value that will not hold because Tamper Protection, Group Policy, an MDM or another antivirus owns it is reported once as managed elsewhere, with what owns it, and is not retried in a loop (R-4).
  - [ ] Work on one family of settings per session. Prove every supported mode by reading it back, even after a write reported [apparent success](https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview). Tests cover: each attack surface reduction rule staying matched to its own action in the two parallel lists; a dependency that is unavailable; a local state that is already stricter; and no writes at all on a Windows Server whose primary antivirus has not been declared. If applying per-rule exclusions is not proven, keep it open under Q-28.

- [ ] **P2.2 · Defender on Windows 10, 11 and Server** · Track A · Depends on: P2.2c
  - Spec: TM-19 to TM-21, TM-52; PR-92 to PR-96; MT-59, MT-96; DF-1 to DF-63. Verified on Windows lab machines and in CI. Touches: Windows integration tests.
  - [ ] Defender support is verified on Windows 10, Windows 11 and Windows Server lab machines. They include one machine with Tamper Protection on and one with a conflicting Group Policy.
  - [ ] Verify that DF-41's suppression (notify once, do not write again in a loop) still holds after the agent restarts and after a policy change. Check that DF-63's removal of the agent's own exclusions never removes an exclusion that was added independently.
  - Note (from `P0.4`): Microsoft's documentation leaves thirteen things open, listed in section 11 of the spec. Establish each on the lab machines and record it in the spec before writing the code that depends on it, starting with which settings the WMI `Set` method accepts (DF-7). Per-rule exclusions are stored and not applied in 1.0 unless this step verifies a supported local way (Q-28). Network protection and PUA protection start in `audit` (Q-30), and a server is left alone until its primary antivirus is declared (Q-31).

- [ ] **P2.3a · Detect antivirus ownership** · Track A · Depends on: P2.2
  - Spec: TM-19 to TM-21; PR-92 to PR-96; MT-96; DF-45, DF-60. Verified on Windows lab machines and in CI. Touches: os/windows AV state.
  - [ ] The agent reports every antivirus registered with Windows Security Center and its state, and whether Defender is active, passive or off. While another antivirus owns protection, Defender policy is reported as `docs/spec/defender-baseline.md` says, never as drift.
  - [ ] On Windows Server, the agent requires the primary antivirus to be declared explicitly. Tests cover: no antivirus provider, Windows Security Center unavailable, a stale registration, Defender passive, and no protection at all. The agent reports unknown and unprotected separately, and a test exercises DF-49.

- [ ] **P2.3 · Third-party antivirus and the Defender handover** · Track A · Depends on: P2.3a, P2.4
  - Spec: TM-19 to TM-21; PR-92 to PR-96; MT-96; DF-45, DF-60. Verified on Windows lab machines and in CI. Touches: Windows handover tests.
  - [ ] When that antivirus is removed and Defender becomes active, the agent applies the cached Defender policy within one drift interval and reports the change. This is tested on a lab machine by installing and then removing a third-party antivirus (Q-22).
  - [ ] A test keeps the agent disconnected from the server while the antivirus is removed and the machine reboots. Time the case with the worst jitter. On the transition, the agent rechecks every setting and keeps the evidence until it can upload it. If protection fails to become active, the rollout stops.
  - Note (from `P0.4`): the spec leaves a Windows Server alone until an operator declares which antivirus is primary there (`server_primary_antivirus`, DF-60), because the agent cannot see another product on a server. The handover is DF-45 to DF-49.

- [ ] **P2.4a · Persist and deliver policy** · Track P, D, S · Depends on: P2.1
  - Spec: TM-19, TM-20, TM-39, TM-40, TM-52; PR-92 to PR-96, PR-146, PR-149; MT-59, MT-95, MT-96; DF-41, DF-61. Touches: policy storage, channel, report API.
  - [ ] Specify the policy report and its acknowledgement before building them. First write a test that shows the existing database constraint, which allows six compliance values, rejects DF-56 states such as `not_enforced` and `drift`. Then add a forward migration, and show that all nine DF-56 states are stored and read back unchanged. The migration preserves historical values explicitly. Tests cover compiling on assignment, a changed hash, an incompatible family, a stale acknowledgement, and a reconnect through the real agent channel.

- [ ] **P2.4b · Enforce offline** · Track A · Depends on: P2.4a, P2.2
  - Spec: TM-19, TM-20, TM-39, TM-40, TM-52; PR-92 to PR-96, PR-146, PR-149; MT-59, MT-95, MT-96; DF-41, DF-61. Verified on Windows lab machines and in CI. Touches: core policy cache and cycle.
  - [ ] The agent stores the compiled policy, checks for drift on the schedule the policy sets (15 to 60 minutes), and repairs it with no connection to the server. Results queue on the device and upload when it reconnects.
  - [ ] The cached policy is protected like the device key. A cache that fails its integrity check is discarded and reported, never applied.
  - [ ] Include an explicit observation-only policy for P6.4, under which the agent makes no local writes, including across a reboot. A change of ownership must satisfy MT-96. Each cycle's deadline is set on the monotonic clock. DF-50's jitter never pushes a handover past DF-47's deadline of one drift interval after the change: the deadline wins. `P2.3` tests the handover itself on a lab machine. A resume from sleep triggers a check. The state DF-55 lists survives a crash. A corrupt incoming document never replaces good state.

- [ ] **P2.4 · Offline enforcement** · Track A, S · Depends on: P2.4b
  - Spec: TM-19, TM-20, TM-39, TM-40, TM-52; PR-92 to PR-96, PR-146, PR-149; MT-59, MT-95, MT-96; DF-41, DF-61. Verified on Windows lab machines and in CI. Touches: offline lab tests and report ingest.
  - [ ] A test cuts the network, changes a setting by hand, and sees it restored and later reported.
  - [ ] Tests disconnect the agent while it sends a report, restart it after a repair, and replay reports. Each change produces exactly one transition, and a duplicate policy causes no repeated action. Tests also cover a peer that is the wrong device and a peer that has been stale for 180 days.

- [ ] **P2.5a · Authorize policy changes** · Track P, D, S · Depends on: P2.4a
  - Spec: TM-20, TM-21, TM-23, TM-24; PR-92 to PR-96; MT-63, MT-80, MT-95, MT-96; DF-56, DF-61. Touches: policy API and assignments.
  - [ ] Tests built as MT-98 requires exercise creating, previewing, editing, deleting and assigning a policy, and moving a device across sites, rings and tags. A test races two previews. The server rejects a change made against a stale base version, and judges again inside the commit whether the change weakens protection. A move that is refused changes no target.
  - Note (from `P1.2s`): MT-95 says where the weakening fact comes from: rows that change only under the tenant's row, which this change holds exclusively, and the global policy and the version of the built-in values read once and used for both compiles, since no lock of the tenant guards them.
  - Note (from `P1.2m`): a change of the global policy moves `platform_state.global_policy_version`, so it takes place 1 first, by its route (MT-95, "Place 1 is decided from the request").

- [ ] **P2.5g · Recompile across tenants** · Track P, D, S · Depends on: P2.5a
  - Spec: TM-20, TM-23, TM-24; PR-92 to PR-96; MT-41, MT-62, MT-63, MT-86, MT-96; DF-61. Touches: global policy, tenant sweep and channel.
  - [ ] Tests change the global policy and the built-in defaults, each on its own. A recompile sweep over two tenants is stopped and resumed while local policies are edited at the same time. Verify that each affected hash reaches its device, that no stale version wins, and that weakening requires the super-admin proof and an entry in the platform audit chain.

- [ ] **P2.5b · Edit and preview** · Track W · Depends on: P2.5g, P2.4
  - Spec: TM-20, TM-21, TM-23, TM-24; PR-92 to PR-96; MT-63, MT-80, MT-95, MT-96; DF-56, DF-61. Touches: web policy forms and e2e.
  - [ ] Operators edit policy at each level, see any device's effective policy with where each value came from, and preview what a change will alter before saving it. Weakening a Defender setting needs step-up (D-14).
  - [ ] A test checks that the preview matches the committed version and its provenance for each setting. Tests include an empty scope and a conflict that requires a new preview.

- [ ] **P2.5 · Policy editing and the compliance matrix** · Track S, W · Depends on: P2.5b, P2.3
  - Spec: TM-20, TM-21, TM-23, TM-24; PR-92 to PR-96; MT-63, MT-80, MT-95, MT-96; DF-56, DF-61. Touches: matrix API, web/e2e.
  - [ ] One screen shows every authorized tenant, site and device with counts for compliant, drifting, failing, not applicable, stale and unknown, with the desired and actual value of each field that differs. It stays responsive at 2,500 devices (measured).
  - [ ] The screen shows the time of the last Defender observation and, when it is known, which authority controls a setting. Document when a report becomes stale. A fixture device whose heartbeats resume without a fresh Defender report stays visibly stale and is left out of the current compliant count.
  - [ ] An operator can drill into every DF-56 state. Unknown and stale are reported separately. At 2,500 devices, record the host, the dataset, and the 95th-percentile time from changing a filter to the result being visible, over 30 changes, in both themes. That time must be 1 second or less on the recorded test machine.

- [ ] **P2.6a · Bound metric growth** · Track P, D, S · Depends on: P1.6, P1.9, P1.10b
  - Spec: TM-21, TM-34, TM-37, TM-38; PR-59, PR-110, PR-149; MT-23, MT-84, MT-95; DF-41, DF-56. Touches: heartbeat, partitions, scheduler, schema.
  - [ ] A test replays 14 days of one-minute samples and 13 months of hourly data. Verify that partitions are created at startup and daily, that rollups are idempotent and run before the data they read expires, and that missed runs and late-arriving samples are handled. The sizing includes indexes, the write-ahead log (WAL), backup space and the disk alert threshold (Q-41).

- [ ] **P2.6b · Ingest metrics** · Track A, S · Depends on: P2.6a
  - Spec: TM-21, TM-34, TM-37, TM-38; PR-59, PR-110, PR-149; MT-23, MT-84, MT-95; DF-41, DF-56. Verified on Windows lab machines and in CI. Touches: Windows metrics and heartbeat ingest.
  - [ ] A 60-second heartbeat carries CPU, memory and disk figures. Storage is partitioned by time and old partitions are dropped on schedule (Q-12), with the table's size at 2,500 devices worked out in `docs/schema.md`.
  - [ ] Tests cover missing disks, counters that are discontinuous, a duplicate heartbeat and a stalled database. Whether a device counts as alive never depends on how fresh its metrics are.

- [ ] **P2.6c · Track one incident** · Track P, D, S, W · Depends on: P2.6b, P2.4a
  - Spec: TM-21, TM-34, TM-37, TM-38; PR-59, PR-110, PR-149; MT-23, MT-84, MT-95; DF-41, DF-56. Touches: alert migrations, API, monitor worker, web.
  - [ ] Monitors (disk space, a service's state, event log matches, an unexpected local administrator, signature age, pending reboot, missing 2023 Secure Boot certificates) raise alerts that are deduplicated, suppressed while flapping, and acknowledged by an operator.
  - [ ] Device-offline notifications that happen at the same time within one tenant and site are grouped. A test drops ten monitored devices and checks that one site notification is sent and that all ten devices can still be inspected. It then restores nine and verifies that the remaining device stays visible. The notification describes the observed loss of connectivity and does not guess its cause.
  - [ ] Build one monitor per session. Test each at its exact threshold and one sample on either side. Pin the debounce, flap, recovery and stale thresholds in fixtures. A test races an acknowledgement against a recovery. Test reopening, and replay after a restart, with event IDs that stay stable. Include findings with a duplicate key and findings of unauthorized exclusions.

- [ ] **P2.6d · Constrain outbound delivery** · Track S · Depends on: P2.6c
  - Spec: TM-21, TM-34, TM-37, TM-38; PR-59, PR-110, PR-149; MT-23, MT-84, MT-95; DF-41, DF-56. Touches: destinations, delivery worker.
  - [ ] Test both the test send and real delivery against TM-38: every address a name resolves to, IPv6, redirects, a DNS answer that changes, a timeout, the payload ceiling and a TLS failure. The server connects only to addresses it has checked. It uses no implicit proxy or credentials, and diagnostics show none. The queue, the send rate and the retries are bounded, and a permanent failure is made visible.

- [ ] **P2.6e · Deliver notifications** · Track S, W · Depends on: P2.6d
  - Spec: TM-21, TM-34, TM-37, TM-38; PR-59, PR-110, PR-149; MT-23, MT-84, MT-95; DF-41, DF-56. Touches: channel adapters, web alert settings.
  - [ ] Alerts route per tenant to SMTP, JSON webhooks, Discord, Slack, ntfy and Pushover. Each channel has a test button, its secrets are stored encrypted, and a webhook cannot be pointed at the server's own network.
  - [ ] Document a versioned webhook payload that carries the tenant scope, the incident ID, the event ID and the state. In a test, a receiver opens one synthetic ticket and closes it on recovery, even when each event's delivery is retried. The same outage at a second tenant has an incident of its own.
  - [ ] Build one channel adapter per session, each tested against a receiver the test controls. Tests exercise markup, mentions, a failed send, a duplicate delivery and a delayed recovery. By default no test uses a real recipient or account. Using reports from lab machines, verify the DF-41 notifications and the high-severity alerts for exclusions.

- [ ] **P2.6f · Report uninstall** · Track P, A, S · Depends on: P2.6c
  - Spec: TM-21, TM-34, TM-37, TM-38; PR-59, PR-110, PR-149; MT-23, MT-84, MT-95; DF-41, DF-56. Verified on Windows lab machines and in CI. Touches: protocol, Windows uninstaller, routes and alerts.
  - [ ] An agent that is uninstalled sends a final frame first, and the device shows "agent removed" (with who removed it, where Windows records that) apart from "offline", with an alert of its own. A device that falls silent without that frame stays "offline".
  - [ ] Add the uninstall route, protected by step-up, and test removal done locally on the machine separately. Also test a missing receipt, a sudden power loss and a removal report that is not authenticated. Store the confirmed history, with the actor recorded as unknown when who removed the agent cannot be determined. Check this again with the MSI in P4.4.

- [ ] **P2.6 · Metrics, monitors and alerts** · Track P, A, S, W · Depends on: P2.6e, P2.6f, P2.3
  - Spec: TM-21, TM-34, TM-37, TM-38; PR-59, PR-110, PR-149; MT-23, MT-84, MT-95; DF-41, DF-56. Verified on Windows lab machines and in CI. Touches: Windows observations, catalog, relay identity, alerts.
  - [ ] A monitor raises a high-severity alert when a remote-access product that is not on the tenant's allowlist appears in a device's installed software, services or running processes. The list of products is kept in the repository with its sources and date, and RustDesk pointed at the tenant's own relay is allowed by default (D-19).
  - [ ] Test each source of evidence (installed software, services, running processes) on its own. A relay that is unknown or does not match never inherits the trusted exception. P4.1 uses the same identity check again.
  - Note (from `P0.6`): `metric_samples` and `metric_rollups` exist, partitioned by day and by month, and `cross_tenant::roll_partitions` makes and drops their partitions; the server must call it when it starts and once a day. Measured: about 23 GB at 2,500 devices, over half of it keys (`docs/schema.md`, section 8). Decide the tables' key by measurement before storing a sample (Q-41, `P2.6a`); MT-84 stands unless the owner rewords it. `alerts`, `alert_routes` and the delivery sweep (`cross_tenant::due_alert_delivery`) exist in their smallest form.
  - Note (owner, 2026-12-11): two criteria of this family were added from the research of that day. An alert on agent removal is among the most requested features on Atera's public board (1,505 votes), and Huntress reports a 277% rise in 2025 in attackers' abuse of legitimate remote-access tools ([Huntress 2026 threat report](https://www.huntress.com/resources/2026-cyber-threat-report)). An uninstall that needs a code from the console is `P15.5`.

- [ ] **P2.7a · Persist rules safely** · Track P, D · Depends on: P1.4, P2.6
  - Spec: TM-15, TM-23, TM-50; PR-139, PR-144 to PR-148; MT-89, MT-95, MT-97. Touches: tenancy, rule schema, jobs, sweep.
  - [ ] Before writing code, specify the sweep `app.x_due_schedules`, the rule foreign key (from `jobs.rule_id`) and the constraint that makes each occurrence unique. Concurrent workers and a restart create one job per occurrence. Tests cover missed times, a daylight-saving fold (a local time that occurs twice), the cooldown and the automatic cutoff that stops a loop. The server rejects secret parameters (Q-39).

- [ ] **P2.7b · Evaluate triggers** · Track S · Depends on: P2.7a
  - Spec: TM-15, TM-23, TM-50; PR-139, PR-144 to PR-148; MT-89, MT-95, MT-97. Touches: scheduler, incidents, enrollment.
  - [ ] Every automatic run is attributed in the audit log to its rule and to the operator who created the rule.
  - [ ] Before each dispatch, the server checks again the creator, the creator's permissions, the immutable script version, the scope and the approval. An archive, a demotion or a withdrawn approval stops pending triggers and raises the MT-89 alert. The onboarding trigger fires once, even when PR-35 answers a repeated enrollment. Refusals are written to the audit log.

- [ ] **P2.7 · Schedules and triggered remediations** · Track S, W · Depends on: P2.7b
  - Spec: TM-15, TM-23, TM-50; PR-139, PR-144 to PR-148; MT-89, MT-95, MT-97. Touches: rule routes and web/e2e.
  - [ ] A library script runs on a schedule, on enrollment (an onboarding bundle), or when a monitor fails, with a limit on how often a trigger may fire so that a remediation cannot loop.
  - [ ] For each trigger, a test sets it through the console, provokes it twice, verifies the cooldown, disables it, and checks that the next occurrence did not run. Bind tenants in signed-script mode to P4.6 before these triggers are enabled.
  - Note (from `P0.6`): the table of rules does not exist yet. This step creates it (tenant-owned: the three places `AGENTS.md` section 8 names), adds the foreign key from `jobs.rule_id`, and adds its sweep, `app.x_due_schedules`, to the spec's section 7 first (MT-36, MT-93).
  - Note (from `P0.5`): a schedule or trigger cannot carry a secret parameter in 1.0 unless the owner decides otherwise (Q-39; PR-144, item 6).

## Phase 3 · Windows Update

- [ ] **P3.1a · Write patch rules first** · Track P · Depends on: P1.6, P1.9, P1.10
  - Spec: TM-19, TM-45, TM-52; PR-65, PR-146, PR-149; MT-59, `docs/spec/patching.md` (P3.1a). Touches: docs/spec/patching.md, protocol, api.
  - [ ] Write `docs/spec/patching.md` with numbered rules, and have it read a second time by someone who did not write it. It defines an update's identity as its UpdateID plus revision; updates with several KB (Microsoft Knowledge Base) numbers or none; the source; release evidence; supersedence; policy; approvals; and the notice and restart state machines. It covers [asynchronous completion](https://learn.microsoft.com/en-us/windows/win32/wua_sdk/guidelines-for-asynchronous-wua-operations) and [partial results](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/ne-wuapi-operationresultcode), with tests.

- [ ] **P3.1b · Scan and report** · Track A · Depends on: P3.1a
  - Spec: TM-19, TM-45, TM-52; PR-65, PR-146, PR-149; MT-59, `docs/spec/patching.md` (P3.1a). Verified on Windows lab machines and in CI. Touches: os/windows WUA scan.
  - [ ] The agent reports each update's KB number, title, categories, severity, size and state, and whether a reboot is pending. It reports where updates come from (Microsoft Update or WSUS) and does not fight a WSUS or Group Policy configuration.
  - [ ] Tests exercise a machine that is offline, WSUS unavailable, updates managed externally, an empty scan and a changed revision. The agent keeps the last successful scan separate from a failed attempt. It never changes the configured source.

- [ ] **P3.1c · Download and install** · Track A · Depends on: P3.1b
  - Spec: TM-19, TM-45, TM-52; PR-65, PR-146, PR-149; MT-59, `docs/spec/patching.md` (P3.1a). Verified on Windows lab machines and in CI. Touches: os/windows WUA worker.
  - [ ] The agent searches, downloads and installs through the Windows Update Agent (WUA) COM interfaces (`IUpdateSession`, `IUpdateSearcher`, `IUpdateDownloader`, `IUpdateInstaller`) on a dedicated COM thread, with timeouts and cancellation, never blocking the agent's loop (R-8).
  - [ ] Tests cover a result code (HRESULT) for each item, partial success, a busy Windows Update Agent, a pending reboot, declined licence terms, an update that needs attention, low disk space, a pause on a metered connection, cancellation and a late callback. The agent stores its intent before it starts. Operations that change the machine never overlap. After a completion whose outcome is uncertain, the agent scans again before any retry.

- [ ] **P3.1 · The Windows Update Agent driver** · Track A · Depends on: P3.1c
  - Spec: TM-19, TM-45, TM-52; PR-65, PR-146, PR-149; MT-59, `docs/spec/patching.md` (P3.1a). Verified on Windows lab machines and in CI. Touches: Windows update integration.
  - [ ] The driver is verified on Windows 10, Windows 11 and Windows Server lab machines, including a failed install and a reboot in the middle of one.
  - [ ] Compare each revision's own result with the installed state after the reboot. A successful status for the whole batch cannot, alone, close an update. Outcomes that stay unresolved are recorded separately.

- [ ] **P3.2a · Calculate eligibility** · Track P · Depends on: P3.1, P2.1
  - Spec: TM-19, TM-23, TM-52, TM-54; PR-92 to PR-96, PR-146, PR-149; MT-63, MT-69, MT-95, `docs/spec/patching.md` (P3.1a). Touches: policy, time fixtures, patching spec.
  - [ ] Rings `Canary` (+0 days), `Standard` (+7) and `Critical` (+14, or manual approval) defer an update from its release date. Categories can be included or excluded, and a KB can be approved, declined or held at any level of the cascade.
  - [ ] Maintenance windows are in the device's local time, and a test shows they survive a daylight-saving change. Nothing installs outside a window unless an operator says so.
  - [ ] Tests cover missing release evidence, a hold and an approval that conflict, supersedence, windows that cross midnight, local times that are skipped or repeated, a change of time zone, and resume. A slot whose local time does not exist is skipped, and a repeated occurrence is used once. When eligibility is unknown, the update is deferred. Scoped overrides are written to the audit log.

- [ ] **P3.2b · Approve and distribute** · Track P, D, S, W · Depends on: P3.2a, P2.4
  - Spec: TM-19, TM-23, TM-52, TM-54; PR-92 to PR-96, PR-146, PR-149; MT-63, MT-69, MT-95, `docs/spec/patching.md` (P3.1a). Touches: approval schema, policy API, web rings.
  - [ ] A test takes every approval, hold, exception and reboot action through its row of the permission table. After a concurrent change, the server requires a fresh preview. Verify that the intended device gets the effective version and that a foreign device gets none.

- [ ] **P3.2c · Prove notice isolation** · Track P, A · Depends on: P3.1a
  - Spec: TM-19, TM-23, TM-52, TM-54; PR-92 to PR-96, PR-146, PR-149; MT-63, MT-69, MT-95, `docs/spec/patching.md` (P3.1a). Verified on Windows lab machines and in CI. Touches: patching spec, os/windows notice.
  - [ ] The notice reaches each signed-in user. The service starts `ownrmm-agent` in notice mode in that user's session, handing it one pipe handle and nothing else, and it shows the policy's message with Snooze (up to the policy's limit) and Restart now. There is no port, no named pipe and no second executable (D-2). The notice process runs as the user, holds no key, and can do nothing but report the user's choice. The service treats what arrives on the pipe as untrusted input from that user: a fixed set of bounded messages, none of which can make the service start anything. This is tested with two users signed in, with a locked session, with no one signed in, and with a notice process replaced by one that sends malformed and oversized messages.
  - [ ] Prove the cross-session handoff before anything relies on it. Windows [forbids cross-session handle inheritance](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw). So the service must transfer one restricted handle after the notice process has started, and verify the transfer. No service handle is inherited, and there is no listener and no named pipe. Defer on failure.

- [ ] **P3.2d · Enforce reboot policy** · Track A · Depends on: P3.2b, P3.2c
  - Spec: TM-19, TM-23, TM-52, TM-54; PR-92 to PR-96, PR-146, PR-149; MT-63, MT-69, MT-95, `docs/spec/patching.md` (P3.1a). Verified on Windows lab machines and in CI. Touches: Windows patch and notice scheduler.
  - [ ] Reboot policy is one of suppress, notify with snooze, or only inside a window. A test shows a signed-in user is never rebooted without the notice the policy promises.
  - [ ] A test disconnects the agent after it receives the policy. The agent enforces the cached approvals, window and reboot limits, including through a restart. While the time is uncertain, it starts no newly approved work (P2.4).
  - [ ] Prove that devices under P6.4's observation-only policy neither install updates nor start reboots. Immediately before an install and before a restart, the agent checks the policy, the user sessions and the window again. Snoozes survive a reboot. Tests cover conflicting replies, a locked user, a newly connected user, a stale reply and a lost notice. The agent never catches up a missed reboot, and never interrupts a Windows Update Agent operation in progress when the window closes.

- [ ] **P3.2 · Rings, approvals, windows and reboots** · Track A, S, W · Depends on: P3.2d, P2.6
  - Spec: TM-19, TM-23, TM-52, TM-54; PR-92 to PR-96, PR-146, PR-149; MT-63, MT-69, MT-95, `docs/spec/patching.md` (P3.1a). Verified on Windows lab machines and in CI. Touches: availability events, patch UI and lab.
  - [ ] Planned patch maintenance can silence expected reboot-related availability notifications for the selected devices until the window ends. Their event history is kept. A lab test verifies that an unrelated security alert is still delivered, and that a device still unavailable after the window alerts again.
  - [ ] In each ring, test a normal install and an offline install from the notice to the signed-in user through to the verified state after the reboot. Confirm that the `suppress` policy never reboots.
  - Note (owner, 2026-12-11): the criterion for a notice the person at the desk can see was added because the agent runs as `SYSTEM` with no window, and no step built anything the person at the desk can see. Write how the notice mode is started and what the pipe carries into `docs/spec/patching.md` first; it is also the base for 2.0's end-user tray app.

- [ ] **P3.3a · Store scan evidence** · Track P, D, S · Depends on: P3.2
  - Spec: TM-24, TM-35, TM-36; PR-149; MT-80, MT-95, `docs/spec/patching.md` (P3.1a). Touches: patch history, scope queries, servicing data.
  - [ ] Verify the Microsoft lifecycle sources, each versioned and dated, by edition, build, entitlement and time. For a full rolling year, store each update's revision, its release evidence, its install, and each exception's actor and reason. Anything whose date is unknown stays outside the verified targets and remains visible.

- [ ] **P3.3b · Browse compliance** · Track S, W · Depends on: P3.3a
  - Spec: TM-24, TM-35, TM-36; PR-149; MT-80, MT-95, `docs/spec/patching.md` (P3.1a). Touches: patch dashboard, API.
  - [ ] The console has a dashboard of patch state by tenant, site, ring and device, a fleet-wide view of pending reboots, and each device's history.
  - [ ] Every rollup and every drilldown is compared with a fixed two-tenant dataset that has missing observations. A failed scan cannot turn the last result green.

- [ ] **P3.3c · Export one frozen scope** · Track S · Depends on: P3.3b
  - Spec: TM-24, TM-35, TM-36; PR-149; MT-80, MT-95, `docs/spec/patching.md` (P3.1a). Touches: export routes and rendering.
  - [ ] The server generates CSV and PDF exports for an insurer or an auditor, with no outside service. Each states the date, the scope and the policy in force.
  - [ ] Tests exercise inventory and compliance exports as well as patch state, including cross-tenant and auditor cases. Both formats are tested against concurrent updates, a revoked role, foreign IDs, spreadsheet formula prefixes after whitespace, embedded newlines and external PDF resources. Open both files offline and count their rows.

- [ ] **P3.3 · Patch compliance and exports** · Track S, W · Depends on: P3.3c
  - Spec: TM-24, TM-35, TM-36; PR-149; MT-80, MT-95, `docs/spec/patching.md` (P3.1a). Touches: patch UI and export reconciliation.
  - [ ] The console shows the last successful Windows scan, the latest attempt and its reason, the effective ring and the next eligible window, where known. Tests cover a verified installation, a failed scan, a pending reboot, a missed window, and a laptop that is stale or has never been scanned. The dashboard and both exports reconcile to the same scoped device total for the same snapshot, with stale and unknown devices counted separately from verified compliance.
  - [ ] A device past the end of applicable Microsoft servicing is labelled out of servicing and never shown as fully patched. Tests cover Windows 10 cases for an out-of-service edition, a still-serviced LTSC edition, and a release with confirmed or unknown ESU (Extended Security Updates) coverage. A Windows 10 device is labelled ESU-covered only when the licence year it reports (`P1.6`) covers the current ESU year. A successful scan with zero offered updates cannot establish coverage. The dashboard and both exports preserve the distinction.
  - [ ] The dashboard and exports report patch latency. Each tenant sets a target in days for each severity (default 14 for critical, 30 for important). The dashboard and both exports show, per device and severity, the days from an update's release to its verified install, the share of updates that met the target over the last 12 months, and each exception with who recorded it and why. This is tested with a fixture that misses one target and records one exception. [Cyber Essentials v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf) · [HIPAA Security Rule proposal, 2025](https://www.govinfo.gov/content/pkg/FR-2025-01-06/html/2024-30983.htm)
  - Note (owner, 2026-12-11): the latency criterion was added because cyber-insurance applications now ask for days to patch against a target over twelve months, not only for the state today. The 2025 HIPAA proposal (critical within 15 days, high within 30) was not final when this was written. [Microsoft servicing tables](https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client) · [Windows 10 ESU](https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates)

## Phase 4 · Remote support, backups and signed distribution

- [ ] **P4.1a · Observe the relay** · Track P, A, S · Depends on: P1.6, P2.6
  - Spec: TM-18, TM-23, TM-24, TM-38; PR-149, PR-152; MT-69, MT-95. Verified on Windows lab machines and in CI. Touches: Windows inventory, relay monitor.
  - [ ] The agent reports the RustDesk ID, the state and version of the RustDesk service, and the relay server RustDesk is configured to use, with that server's public key. A monitor fails when the configured server or its key differs from the tenant's own relay.
  - [ ] The monitor never accepts a relay whose identity is unknown, a stale observation, or a mismatch in either field (the server or its key). The tests reuse the fixtures of P2.6.

- [ ] **P4.1b · Audit connect** · Track S, W · Depends on: P4.1a
  - Spec: TM-18, TM-23, TM-24, TM-38; PR-149, PR-152; MT-69, MT-95. Touches: launch API and device UI.
  - [ ] Every device row and every device page in the console has a Connect action. It opens `rustdesk://<id>` and writes an audit entry. The server stores no RustDesk password and no permanent credential.
  - [ ] Before connecting, the console shows the technician the last reported state of the RustDesk service and of the relay. Try this in the lab with a healthy device, a device whose service is stopped, and a device whose relay does not match. For the stopped service and the relay mismatch, the console explains what needs attention. The audit entry records a request to launch. It records a completed connection only if there is independent evidence that a session took place.
  - [ ] Only a RustDesk ID in its canonical form is parsed. No launch happens when permission is denied, when the URI has unexpected components, or when the audit write fails. Nothing treats a click on Connect as proof that a connection was made.

- [ ] **P4.1 · The RustDesk bridge** · Track A, S, W · Depends on: P4.1b
  - Spec: TM-18, TM-23, TM-24, TM-38; PR-149, PR-152; MT-69, MT-95. Verified on Windows lab machines and in CI. Touches: Windows repair, tenant configuration, web.
  - [ ] To deploy or repair RustDesk, the agent downloads the installer from the source the tenant configures. It installs it only after the installer's SHA-256 hash, its Authenticode signature and its signer all match pinned values.
  - [ ] OwnRMM contains no RustDesk code and redistributes no RustDesk binary ([AGENTS.md](AGENTS.md#12-repository-boundaries)).
  - [ ] Tests show that the agent refuses an installer whose bytes changed, one with the wrong signer, one that matches only an old pin, and a changed destination. The agent checks the installer again at the moment it runs it, and checks the RustDesk service again after a repair. Every repair path is included in P4.6's list of process-start paths.

- [ ] **P4.2a · Read backup results** · Track P, A, S · Depends on: P2.6
  - Spec: TM-24, TM-34, TM-37, TM-38; PR-149; MT-80, MT-95. Verified on Windows lab machines and in CI. Touches: Windows monitors, observations.
  - [ ] The agent reads each Duplicati backup job's last run, result, duration and last error on the machine itself. No backup passphrase or storage key ever reaches the server.
  - [ ] The agent sends only fields on an allowlist, and redacts diagnostic strings before it sends them. A test inspects synthetic raw frames and the logs for the secrets in its fixtures, and finds none.

- [ ] **P4.2b · Check bucket freshness** · Track D, S · Depends on: P2.6d
  - Spec: TM-24, TM-34, TM-37, TM-38; PR-149; MT-80, MT-95. Touches: bucket config and outbound worker.
  - [ ] The server offers an optional freshness check on a Backblaze B2 bucket. It uses a read-only key scoped to one bucket, and stores that key encrypted.
  - [ ] Test against a stand-in B2 service: the key's scope to one bucket, results that span several pages, a stale object, failed authentication, and destinations the outbound worker must refuse. The key has no permission to write, to delete or to decrypt a backup.

- [ ] **P4.2 · Backup monitors** · Track S, W · Depends on: P4.2a, P4.2b, P3.3
  - Spec: TM-24, TM-34, TM-37, TM-38; PR-149; MT-80, MT-95. Touches: backup API, device page, alerts.
  - [ ] The console shows backup state beside patch and Defender state, and backup state feeds the same alerts.
  - [ ] The console shows the source and time of the last Duplicati result, and separately the source and time of the optional B2 observation. Tests cover a failed job whose bucket still has a recent object, a job that succeeded but is overdue, and a device that has sent no report. A backup monitor labels recovery as untested unless a restore has actually been verified.

- [ ] **P4.3a · Specify terminal lifecycle** · Track P · Depends on: P1.4
  - Spec: TM-16 to TM-18, TM-23, TM-26, TM-27, TM-49, TM-51; PR-149, PR-152; MT-80, MT-95. Touches: protocol and API.
  - [ ] The spec states the terminal's bounds on frame size and rate, how a resize works, the idle and hard time limits, what happens when authorization is lost, teardown when either side disconnects, and how a crash is audited. No terminal input, no transcript and no replayable join credential appears in any log.

- [ ] **P4.3b · Contain terminal processes** · Track A · Depends on: P4.3a, P1.6
  - Spec: TM-16 to TM-18, TM-23, TM-26, TM-27, TM-49, TM-51; PR-149, PR-152; MT-80, MT-95. Verified on Windows lab machines and in CI. Touches: PTY trait and os/windows.
  - [ ] The agent runs terminals through ConPTY on every supported Windows (D-26). ConPTY sits behind a trait, which a POSIX pseudo-terminal (PTY) implements in Phase 8.
  - [ ] Test a disconnect under heavy output, a resize, a timeout, and a stop of the agent service. In each case, verify that the whole process tree in the job ends, its handles close, and input cannot reconnect to another session.

- [ ] **P4.3c · Enforce the session lease** · Track D, S · Depends on: P4.3b
  - Spec: TM-16 to TM-18, TM-23, TM-26, TM-27, TM-49, TM-51; PR-149, PR-152; MT-80, MT-95. Touches: terminal routes, session and audit.
  - [ ] Opening a terminal session requires the role that allows it and a fresh step-up. A session has an idle timeout and a hard maximum length. It ends when the operator's sign-in session ends. It is recorded in the audit log as Q-11 decides.
  - [ ] Verify that terminals are off by default for technicians, and that turning them on in the tenant's settings requires proof and writes an audit entry. Test each way a session must end: terminals disabled, the operator's role lost, the device archived, sign-out, an abandoned browser tab, and a server restart. Count the open and end records in the audit log. Reject any reuse of an ended session, and deliver none of its buffered input or output.

- [ ] **P4.3 · The interactive shell** · Track W · Depends on: P4.3c, P1.8
  - Spec: TM-16 to TM-18, TM-23, TM-26, TM-27, TM-49, TM-51; PR-149, PR-152; MT-80, MT-95. Touches: web terminal, design and e2e.
  - [ ] The browser terminal works under the strict Content-Security-Policy (Q-13), and can be used by keyboard and with a screen reader.
  - [ ] Follow Q-13 first: try xterm.js under the policy before writing a terminal. Using the keyboard and a screen reader, enter and leave the terminal, send a command, and hear its output and a disconnection. The terminal ignores control sequences that ask it to navigate elsewhere or to use the clipboard. The tests include a live Windows lab machine as the endpoint.
  - Note (from `P0.4`): in a tenant with signed-script mode, a terminal the server opens is code the server runs. The threat model's TM-18 requires that it be refused there unless it carries an operator's signature, or signed-script mode protects nothing. Design the terminal's opening frame with `P4.6` in mind.

- [ ] **P4.4a · Prove protected provisioning** · Track A, O · Depends on: P1.6, P2.6f
  - Spec: TM-2, TM-39, TM-40, TM-42 to TM-46; PR-27 to PR-39, PR-133; MT-69, MT-95. Verified on Windows lab machines and in CI. Touches: installer, CI fixtures.
  - [ ] Before any real credential is used, install with synthetic marker values in place of the enrollment input. Check that no marker appears in [Windows Installer logging](https://learn.microsoft.com/en-us/windows/win32/msi/securing-the-installation) in its verbose and failure modes, in process arguments, in event logs, in the registry, in transforms or in transcripts. If MSI properties cannot meet every rule, stop, as Q-49 decides.

- [ ] **P4.4b · Exercise MSI lifecycle** · Track A · Depends on: P4.4a
  - Spec: TM-2, TM-39, TM-40, TM-42 to TM-46; PR-27 to PR-39, PR-133; MT-69, MT-95. Verified on Windows lab machines and in CI. Touches: installer and service.
  - [ ] One signed WiX MSI installs silently, upgrades in place and uninstalls cleanly. It takes the server address and a reference to a protected one-time enrollment input (for example a file that only `SYSTEM` and Administrators can read), never the token itself. Only the installing service consumes the input and removes it. No raw token reaches the command line, an MSI property, a transform, the registry, deployment history, a transcript or a log. Success, failure, interruption and cleanup are verified on all three delivery paths.
  - [ ] Also test a repair, an upgrade cancelled halfway, a retry, a pending restart, an uninstall while offline, and a reinstall. The device's identity and trust survive every upgrade. An unauthorized downgrade is rejected. Verify what cleanup does and what a final removal deletes. One generic agent binary and one MSI for each target architecture work against two different server hosts.

- [ ] **P4.4c · Isolate signing** · Track O · Depends on: P4.4b · **Owner gate:** signing account, cost and any change to the workflow security check separately
  - Spec: TM-2, TM-39, TM-40, TM-42 to TM-46; PR-27 to PR-39, PR-133; MT-69, MT-95. Touches: CI, scripts/check-workflows.sh and tests.
  - [ ] The agent and the MSI are Authenticode-signed and timestamped in CI through the owner's signing account. The workflow can sign only from `main`, and its credentials can do nothing but sign.
  - [ ] The workflow check (`scripts/check-workflows.sh`) makes no exception by default. Prove that forks, pull requests, other refs, untrusted artifacts and every other job get no signing authority. On each architecture, verify the signer's identity, the timestamp and the digest. Keep Authenticode signing separate from the release key of Q-9.

- [ ] **P4.4 · The installer and code signing** · Track A, O · Depends on: P4.4c · **Owner gate:** the signing account and its cost (Q-3)
  - Spec: TM-2, TM-39, TM-40, TM-42 to TM-46; PR-27 to PR-39, PR-133; MT-69, MT-95. Verified on Windows lab machines and in CI. Touches: installer and deployment guide.
  - [ ] A fresh Windows 10 and a fresh Windows 11 machine install it with Defender and SmartScreen on, and what each says is recorded (R-3).
  - [ ] Mass deployment, documented and tried on lab machines: the signed MSI run by the outgoing RMM's own job (Datto RMM, for the owner's fleet), a Group Policy software installation, and a one-line PowerShell install for a single machine. Each takes a site's enrollment token, and none leaves the token in a log, a PowerShell transcript or the registry.
  - [ ] Test each distribution path in its own lab session. Any account with an outside service needs the owner's authorization first. Test a failed enrollment and a replacement token, inspecting the same places as P4.4a for the token.
  - Note (owner, 2026-12-11): the mass-deployment criterion was added because `P6.4` enrolls the owner's fleet and no step said how the agent reaches it.
  - Note (from `P0.2`): `scripts/check-workflows.sh` refuses every secret in a workflow. The signing job would be the one exception. Its design goes to the owner first (Q-49, `P4.4c`); only after that approval is it named in that check (that job only, and only on `main`), in the commit that adds it, with a test.
  - Note (self-hosting distribution): because the server address and the enrollment input are given at install time (the address as an MSI property, the token through a protected one-time input, `P4.4b`) rather than compiled into the binary, each Windows target's signed agent and MSI work for every self-hosted instance with no per-server rebuild or signing subscription. `P4.5`'s `docs/release-signing.md` also documents how an operator who wants full build sovereignty compiles and signs with their own release keys.

- [ ] **P4.5a · Specify swap and recovery** · Track P · Depends on: P4.4
  - Spec: TM-14, TM-40, TM-42, TM-46, TM-55; PR-97 to PR-103, PR-130, PR-142, PR-149, PR-151; MT-95. Touches: protocol and release fixtures.
  - [ ] The spec says how PR-130's `previously_failed` treats a rollback during which the server could not be reached at all, so that a network outage cannot bar a good release for good, and a release that breaks its own connection is not retried for ever.
  - [ ] Before any code is written, the spec fixes the exact health deadline, the states of the update transaction, what cached state counts as compatible, and how the service recovers. Under PR-151, a higher verified release is what replaces a barred version, even after an outage. The server never offers a rolled-back version again to test whether connectivity is back.
  - Note (from `P1.2r`): PR-151 gained four requirements from the reading: a candidate in probation sends its first heartbeat as soon as it has sent `hello`; a retired release key stays retired through a rollback only by a protected record outside the program; a release signed only by a new key needs an earlier release that carries that key, named by `min_version`; and recovery never restores the journal, that record or the barred versions. Q-57 is the owner's decision (2026-12-13) for a probation that failed because the server was unreachable.

- [ ] **P4.5b · Verify manifests offline** · Track P, A, S · Depends on: P4.5a
  - Spec: TM-14, TM-40, TM-42, TM-46, TM-55; PR-97 to PR-103, PR-130, PR-142, PR-149, PR-151; MT-95. Verified on Windows lab machines and in CI. Touches: manifest, CLI, agent verifier.
  - [ ] `ownrmm-cli` signs a release manifest with no database and no network, because it runs on the offline machine. The agent accepts an update only if the manifest verifies against its compiled-in key, names its target, is newer than what is installed, and the download matches the manifest's SHA-256.
  - [ ] A server that offers a manifest signed by any other key, or a genuine old one, is refused, and the refusal is reported. This is tested against a test server made deliberately malicious.
  - [ ] Tests use development fixtures only. Verify that signing needs no network and no database. Verify that the agent rejects a malformed manifest, a manifest for the wrong target, an installed version below the manifest's minimum version, a version equal to the installed one, and a changed file. Exercise two trusted public release keys (roots) and the retirement of one, including a stale peer: an agent that was offline through the change.

- [ ] **P4.5s · Serve verified releases** · Track S · Depends on: P4.5b
  - Spec: TM-10, TM-12, TM-14, TM-46; PR-7 to PR-9, PR-98 to PR-103, PR-131, PR-142, PR-151; MT-95. Touches: agent routes, immutable release storage and tests.
  - [ ] The server serves the exact bytes of each release, addressed by their content hash, through the agent listener. Tests cover an unknown hash, a wrong size, changed content, truncation, a timeout, a redirect, a wrong origin, a blocked old client and an upgrade through a verified intermediate release. The route never exposes the admin origin and never takes a file path from a request.

- [ ] **P4.5c · Recover on Windows** · Track A · Depends on: P4.5b
  - Spec: TM-14, TM-40, TM-42, TM-46, TM-55; PR-97 to PR-103, PR-130, PR-142, PR-149, PR-151; MT-95. Verified on Windows lab machines and in CI. Touches: Windows updater and service.
  - [ ] The rollback does not depend on the new program. Before the swap, the agent writes a record of the update where only `SYSTEM` and Administrators can write. The old program, or a helper copy of it, holds the deadline: if the new version has not completed its handshake with the server within a deadline the spec sets (90 seconds by default), the old program is put back and started. A reboot in the middle of the swap resumes or reverses it from that record. Tested with a build that exits at start, a build that starts and never connects, and a power cut at each step of the swap. How Windows lets the running program be replaced is recorded in the spec, from Microsoft's documentation and a lab test.
  - [ ] Also test a full disk, a rename that Windows denies, a crash of the helper, a corrupt update record, a reboot after the swap, and a handshake whose heartbeat is never acknowledged. After each, prove that exactly one healthy agent service runs, and that the agent's journal, its mode and its trust are intact. Quarantine if neither image verifies.

- [ ] **P4.5d · Gate each ring** · Track P, D, S, A · Depends on: P4.5c, P4.5s
  - Spec: TM-14, TM-40, TM-42, TM-46, TM-55; PR-97 to PR-103, PR-130, PR-142, PR-149, PR-151; MT-95. Verified on Windows lab machines and in CI. Touches: rollout storage, server and lab.
  - [ ] Updates roll out by ring (Q-16). The new version must check in healthy before the old one is removed; if it does not, the agent goes back to the old version by itself. A test ships a build that cannot connect, and every test agent recovers (R-5).
  - [ ] The server freezes which devices belong to each wave and records every target. A single stale, failing, missing or rolled-back observation blocks promotion to the next ring. After a restart, the rollout resumes without sending a failed version out again.

- [ ] **P4.5 · Signed self-update** · Track O, S · Depends on: P4.5d · **Owner gate:** owner alone creates and uses the two production keys (Q-9, Q-27)
  - Spec: TM-14, TM-40, TM-42, TM-46, TM-55; PR-97 to PR-103, PR-130, PR-142, PR-149, PR-151; MT-95. Touches: docs/release-signing.md, release verification.
  - [ ] The key's creation, storage, backup and use are written in `docs/release-signing.md` and carried out by the owner.
  - [ ] The owner verifies that the build comes from the reviewed revision, compares it with an independent build before signing, and checks the Authenticode signature and timestamp on the final bytes and the exact manifest digest. Verify that actual release builds hold the Q-27 public keys and refuse development signatures. No production private key material enters this process.
  - Note (from `P0.5`): `ownrmm_proto::manifest` signs and verifies a manifest already, with the checks of PR-100 in order. `RELEASE_PUBLIC_KEYS` there is empty, so a build accepts no update until this step adds the owner's public keys (one to three, Q-27); the development key is trusted only with the `dev-release-key` feature, and CI must check that a release build of the agent does not enable it (PR-98).
  - Note (from `P0.4`): the manifest and the agent's checks are PR-97 to PR-103, PR-130 and PR-142. Two things are this step's to settle: how the owner knows that the file whose hash he signs was built from the source he reviewed (threat model, TM-46), and how the two release keys the owner decided on are made and kept apart (Q-27).

- [ ] **P4.6a · Define signed intent** · Track P · Depends on: P1.4, P4.5
  - Spec: TM-17, TM-18, TM-50, TM-52; PR-143, PR-144, PR-149, PR-152; MT-89, MT-95. Touches: protocol, canonical vectors.
  - [ ] The spec defines a signed intent that binds Q-10's trust provisioning, the signer, the device, the immutable script, the full execution parameters, the limits, freshness and cancellation. Review how an intent could be replayed across machines, key lists, schedules and restores. Any execution path without a verified equivalent is denied.
  - Note (from `P1.2r`): PR-152 now names the one source of freshness that does not depend on the server (time passed on the clock of PR-53 since the agent last verified something the independent signer signed) and the rollback of an endpoint that defeats anti-replay state. Close that case or state it as what remains.

- [ ] **P4.6b · Provision and revoke trust** · Track A, S · Depends on: P4.6a
  - Spec: TM-17, TM-18, TM-50, TM-52; PR-143, PR-144, PR-149, PR-152; MT-89, MT-95. Verified on Windows lab machines and in CI. Touches: CLI, installer, agent trust store.
  - [ ] The mode is a one-way ratchet from the server's side (PR-143). Leaving it, or replacing the tenant root key, takes one of two things. One is a statement signed by the tenant root key under a purpose of its own, bound to that device and to a sequence number so it cannot be replayed. The other is an administrator's action on the machine itself. The root key and the mode are kept in the agent's configuration, writable only by `SYSTEM` and Administrators, with inherited permissions removed. Tested: a test server that sends every frame and policy it can still leaves the agent in the mode.
  - [ ] Trust is provisioned on the machine itself before its first contact with the server. Test an expired, a reordered and a revoked key list, a loss of trustworthy time, a reinstall and a stale cache. The agent rejects any rollback to a weaker configuration.

- [ ] **P4.6c · Verify before spawn** · Track A, S · Depends on: P4.6b
  - Spec: TM-17, TM-18, TM-50, TM-52; PR-143, PR-144, PR-149, PR-152; MT-89, MT-95. Verified on Windows lab machines and in CI. Touches: agent dispatcher, CLI signer, scheduler.
  - [ ] A tenant can require that every script carry an operator's Ed25519 signature. The agent verifies it against keys it trusts independently of the server (Q-10) and refuses anything else, an ad-hoc script included.
  - [ ] With the mode on, a test server that tries to run an unsigned or altered script on an endpoint fails.
  - [ ] Alter each bound field on its own, one at a time. Test a repeat after a restart of the agent and after a restart of the server, stale trust, and automatic jobs. A signed schedule that lacks authorization for each run does not fire.

- [ ] **P4.6 · Signed-script mode** · Track A, S, W · Depends on: P4.6c, P4.1, P4.3, P2.7
  - Spec: TM-17, TM-18, TM-50, TM-52; PR-143, PR-144, PR-149, PR-152; MT-89, MT-95. Verified on Windows lab machines and in CI. Touches: execution matrix, web, agent integration.
  - [ ] List every path by which the agent starts a process, including repair and terminal input. On each path, show that a hostile server is refused, that a correctly signed request runs, and that revocation is enforced. Count the processes actually launched. PR-152 bars a terminal that is authorized only when it opens.

## Phase 5 · The public kit

What makes v1.0.0 something anyone can install, sign in to and read about. The macOS and Linux agents were `P5.1` and `P5.2` until 2026-12-11, when the owner moved them to the road to 2.0 (`P8.1`, `P8.2`): 1.0 is Windows 10, 11 and Server. The remaining steps keep their numbers, since other documents name them.

- [ ] **P5.3a · Package the stack** · Track O · Depends on: P1.9
  - Spec: TM-12, TM-13, TM-22, TM-33, TM-34, TM-47, TM-48, TM-53; PR-1 to PR-4; MT-13, MT-23; [security](docs/security.md). Touches: deploy/docker, provision scripts.
  - [ ] The kit pins every image by its digest. Caddy and the server share one network namespace, so the server keeps loopback and the proxy's marks. Only Caddy is exposed. A test from a sibling container shows the server cannot be reached directly. The kit provisions all three database roles with the correct default privileges. The migration credentials stay outside the running service.

- [ ] **P5.3b · Bootstrap and diagnose** · Track O, S · Depends on: P5.3a
  - Spec: TM-12, TM-13, TM-22, TM-33, TM-34, TM-47, TM-48, TM-53; PR-1 to PR-4; MT-13, MT-23; [security](docs/security.md). Touches: doctor.sh, CLI and configuration.
  - [ ] `./doctor.sh` checks ports, DNS, certificates, the database and the clock, before and after.
  - [ ] Outside a private network the admin origin is public, so the kit's defaults are passkeys, or a password with TOTP, sign-in rate limits, and no default credential of any kind.
  - [ ] The kit generates the sealing keys once, outside the database's storage. When rows already exist, it fails if a key version is missing or does not match. Running it again does not generate new keys. Check that each failed prerequisite gives a specific diagnosis and a nonzero exit, and prints no secret.

- [ ] **P5.3c · Time clean installs** · Track O · Depends on: P5.3b
  - Spec: TM-12, TM-13, TM-22, TM-33, TM-34, TM-47, TM-48, TM-53; PR-1 to PR-4; MT-13, MT-23; [security](docs/security.md). Touches: deploy/docker, docs/self-hosting.md.
  - [ ] `deploy/docker/` brings up `ownrmm-server`, `postgres:18` and Caddy with one command from a copied `.env.example`. Time first sign-in on a clean machine and record the result.
  - [ ] `docs/self-hosting.md` covers Docker and bare-metal systemd with Caddy, upgrades, backups and a restore.
  - [ ] Measure the time from the copied example to a signed-in console on a named clean host, with its prerequisites recorded. The time includes pulling the images. Record cold and warm times separately. The target is 60 seconds or less, cold. Test both documented paths.

- [ ] **P5.3 · The self-hosting kit** · Track O · Depends on: P5.3c
  - Spec: TM-12, TM-13, TM-22, TM-33, TM-34, TM-47, TM-48, TM-53; PR-1 to PR-4; MT-13, MT-23; [security](docs/security.md). Touches: self-hosting guide and isolated restore.
  - [ ] On an isolated lab host, follow the public guide to upgrade an instance and restore its backup into a fresh instance. Verify tenant visibility, and compare the restored audit head with the off-host anchor for that backup. Before reopening the listener, reapply a lab revocation made since the backup, and verify the device stays revoked (threat model, section 6, item 12). Record the elapsed time and the prerequisites. Show that core sign-in and inventory work while services the project operates are unreachable, and without a project account.
  - [ ] Isolate the restore as P1.9b does. Also test missing history, a wrong key, a previously dispatched job and a failed migration. No public listener opens, no outbound delivery happens and no scheduler runs until reconciliation succeeds.
  - Note (from `P1.2a`): the kit must make `OWNRMM_SEALING_KEYS` on first start, keep it out of the database's volume, and tell the operator to back it up; `doctor.sh` checks that it is set and well formed. The first operator is `ownrmm-cli bootstrap`, run inside the server's container.
  - Note (from `P1.1`): the server refuses to start unless both listen addresses are loopback (TM-47), which two containers cannot give it. This step adds an explicit setting for a listener on the kit's private network, keeps the proxy's marks required there, and says in `docs/security.md` what then stands between the network and the listeners. (Since 2026-12-12 `P5.3a` first tries one network namespace shared by Caddy and the server, which keeps loopback. The private-network listener is the fallback only if that cannot work, and loosening TM-47 that way needs the owner's approval.)
  - Note (from `P0.6`): the kit must provision the three roles, schema `app` and the owner's default privileges as the host does; `crates/ownrmm-db/provision/` is that recipe, written for test databases with throwaway passwords. The migrations rely on the role names being `<database>_owner`, `_web` and `_migration` (MT-18). The server reaches PostgreSQL without TLS (Q-40), so the kit keeps the database on its private network.

- [ ] **P5.4a · Bind external identities** · Track P, D, S · Depends on: P1.2b, P2.6d
  - Spec: TM-22 to TM-25, TM-27, TM-38, TM-51; MT-80, MT-95, MT-98; [security](docs/security.md). Touches: operator API, identity migration, callbacks.
  - [ ] An external identity is matched by its [issuer and subject](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) only. Linking one to an operator is an explicit action that requires step-up. Nothing links by email address, and no role is created implicitly. Test a duplicate link, a disabled account, the same email address at two issuers, and recovery of the last administrator.

- [ ] **P5.4b · Validate the authorization response** · Track S · Depends on: P5.4a
  - Spec: TM-22 to TM-25, TM-27, TM-38, TM-51; MT-80, MT-95, MT-98; [security](docs/security.md). Touches: signin, discovery, key cache.
  - [ ] The authorisation-code flow with PKCE (`S256`), signed `state`, `nonce`, and signature verification against the provider's keys, tested against a local stub and documented for Google, Microsoft Entra, Authentik and Keycloak.
  - [ ] The `state` is bound to one browser and one attempt. The server rejects a replay, an issuer mix-up, and a wrong audience, redirect, algorithm, time or nonce. Test a rotation of the provider's keys and a provider timeout under the outbound limits. Local recovery keeps working.

- [ ] **P5.4 · OpenID Connect sign-in** · Track S, W · Depends on: P5.4b, P1.8
  - Spec: TM-22 to TM-25, TM-27, TM-38, TM-51; MT-80, MT-95, MT-98; [security](docs/security.md). Touches: session, web sign-in, permission tests.
  - [ ] A high-risk action still needs a local step-up after an OpenID Connect sign-in.
  - [ ] Through the API, try to change the sign-in settings as each role, with and without local proof, including as the last usable administrator. The new session gets no local proof from the sign-in. With a stub identity provider, try every high-risk action before and after a fresh local verification.
  - Note (from `P1.2a`): a session says whether signing in proved a second factor in `NewSession::step_up_ms`. An OpenID Connect sign-in passes `None` there, and the criterion above follows; `mt_80_every_row_is_enforced_for_every_role_and_an_outsider_is_told_nothing` already walks the table with such a session.

- [ ] **P5.5a · Reconcile shipped documentation** · Track W, O · Depends on: P0.7, P5.3, P5.4, P4.5, P4.6
  - Spec: TM-26, TM-42, TM-46. Touches: site, README, CONTRIBUTING and guides.
  - [ ] `ownrmm.com` carries the install guide for each operating system, the self-hosting guide, the architecture and the security document, generated from `docs/` so that there is one copy.
  - [ ] No tracker and no third-party request. If a demo is shown, its data is synthetic and says so.
  - [ ] Check the README's phase order and status against **Now**, each claim against the evidence it names, the signing instructions against a known-good file and a changed file, and the platform labels against D-26. The documents keep unsigned lab builds, release artifacts and unverified options apart.

- [ ] **P5.5 · The documentation site** · Track W, O · Depends on: P5.5a
  - Spec: TM-26, TM-42, TM-46. Touches: site/e2e, deploy/site and guides.
  - [ ] An evaluator can find the supported releases and platforms, instructions to verify a signed release, the public security advisories, the private reporting channel, and a way to contribute a redacted lab reproduction. Verify each of these paths from the published guide.
  - [ ] The check is made by a fresh evaluator who follows only public links; any invitation follows Q-43. Check the deployed revision, the navigation, the Content-Security-Policy, and that no third-party request is made.

## Phase 6 · Proof and 1.0

- [ ] **P6.1a · Calibrate load and failure checks** · Track O, S · Depends on: P5.5, P4.2, P3.3, P2.7
  - Spec: TM-10, TM-11, TM-13, TM-15, TM-41, TM-47, TM-56; PR-104, PR-118, PR-145, PR-149; MT-23, MT-40, MT-84. Touches: load harness, staging and docs/load-test.md.
  - [ ] Phases 1 to 4 must be complete. Use an isolated staging tenant, and change no real address. Record the distribution of client addresses, the rate limits, connection churn, output sizes, and the release and resource caps. Write down the predicted reconnect bound before testing. Show that the harness detects a synthetic receipt that was deliberately left out or duplicated. Before the baseline, have the authorized operator shut down the Q-21 lab VMs.

- [ ] **P6.1b · Measure steady load** · Track O, S · Depends on: P6.1a
  - Spec: TM-10, TM-11, TM-13, TM-15, TM-41, TM-47, TM-56; PR-104, PR-118, PR-145, PR-149; MT-23, MT-40, MT-84. Touches: deploy/load-test.sh and report.
  - [ ] A load generator speaks the real protocol as 2,500 agents (real handshakes, heartbeats, inventory, and jobs with output) against a staging instance on the host for at least 30 minutes.
  - [ ] `docs/load-test.md` records the command, the host's load and the unit's limits, and the results: p99 heartbeat and job-dispatch latency, zero lost or duplicated jobs, and memory and CPU inside the limits (D-25).
  - [ ] Also record the database pool and listener use, queue age, the growth of disk and of the write-ahead log (WAL), the headroom under each cap, and the health of neighboring sites on the host. On contention, or any impact on a neighbor, abort the run and discard the baseline.

- [ ] **P6.1 · The load and resilience proof** · Track O, S · Depends on: P6.1b
  - Spec: TM-10, TM-11, TM-13, TM-15, TM-41, TM-47, TM-56; PR-104, PR-118, PR-145, PR-149; MT-23, MT-40, MT-84. Touches: staging recovery and report.
  - [ ] A reconnect storm: every agent is dropped at once and the server's address changes, as it does when the host's dynamic DNS moves. All reconnect within a stated time and the server stays up.
  - [ ] A server restart in the middle of the run loses no job. If the host cannot reach the target, the measured ceiling is recorded and the owner decides (R-9).
  - [ ] Make the address change in isolation, with the real rate limits. Match every issued ID to its grant, execution, result and hash. Include the oldest peer and a stalled database. After any tuning, test the whole bound again.
  - Note (from `P1.2g`): the stage sizes are unmeasured (Q-63). Count the `stage_full` lines during the reconnect storm: any for the agent listener means real connections gave way, and decides Q-62 and Q-63.

- [ ] **P6.2a · Trace every threat control** · Track O · Depends on: P6.3, P6.1, P5.5
  - Spec: TM-1 to TM-56; PR-145 to PR-152; MT-95 to MT-98. Touches: docs/security-review.md.
  - [ ] All of Phases 1 to 5 must be complete. Give each of TM-1 to TM-56 one row naming the file that enforces it, the step that owns it, its positive and refusal test names, the exact command, the environment, the revision and the observed result. A control with missing evidence stays open. Include the actual signed builds and the latest deployed configuration.

- [ ] **P6.2b · Review one component per session** · Track O · Depends on: P6.2a
  - Spec: TM-1 to TM-56; PR-145 to PR-152; MT-95 to MT-98. Touches: review evidence and affected tracks.
  - [ ] An adversarial review, made by sessions other than the ones that built each part, covers tenant isolation, enrollment abuse, command and argument injection, the Windows service's files and permissions, WebSocket authentication, sessions and step-up, the update path, the Content-Security-Policy, the CI pipeline and a dependency audit.
  - [ ] Record how each reviewer is independent. Reproduce each finding in an isolated fixture, assign its fix to the owning track, and have the fixed revision retested independently.

- [ ] **P6.2 · The security audit** · Track O · Depends on: P6.2b
  - Spec: TM-1 to TM-56; PR-145 to PR-152; MT-95 to MT-98. Touches: review report, licenses.
  - [ ] `docs/security-review.md` lists every finding as fixed, or as accepted by the owner with the reason. Record the revision, scope, review methods, relationship of reviewers to the project, and evidence for each fix. Identify any independent third-party assessment separately so operators can judge the assurance for themselves. The threat model's table is re-checked line by line against the code.
  - [ ] Reconcile the dependency trees and binaries that ship against the ledger in `licenses/`. After every later change to the release, repeat the checks it affects. No acceptance by the owner can waive a release criterion.

- [ ] **P6.3a · Rotate sealing keys and bound stale data** · Track P, D, S · Depends on: P5.3, P5.4
  - Spec: TM-6, TM-32 to TM-35, TM-53, TM-56; PR-110, PR-144, PR-147; MT-45, MT-95, MT-97; [security](docs/security.md). Touches: CLI, session and sealed-column migrations.
  - [ ] List every sealed column. Interrupt and resume resealing while other writes go on. Verify an old backup and a current backup, each under its own set of keys. Refuse to retire a key early. Purge expired sessions in bounded batches, with an explicit, reviewed solution for the rows of `sa_view_uses` that reference them, for grants and for audit evidence.
  - Note (from `P1.2m`): the sweep that deletes sessions long past their end (the note from `P1.2a` under `P6.3`) takes them with `FOR UPDATE SKIP LOCKED` in a transaction of its own (MT-95, "Statements that are stronger by themselves").

- [ ] **P6.3b · Detect service failure externally** · Track O, S · Depends on: P1.9, P6.3a
  - Spec: TM-6, TM-32 to TM-35, TM-53, TM-56; PR-110, PR-144, PR-147; MT-45, MT-95, MT-97; [security](docs/security.md). Touches: unit, metrics, independent probe.
  - [ ] Structured logs, metrics on loopback, and an alert when the service is down that travels by a path OwnRMM itself is not part of.
  - [ ] Stop a test instance, stall its database, delay a partition task and fill a queue. Confirm that the external path receives the down alert and the recovery, each within the documented thresholds. Verify the loopback checks for queue age, the connection budget, disk, the certificate and the age of the last backup. No metric label holds an endpoint identifier or a secret.

- [ ] **P6.3c · Restore from off-host storage** · Track O, S · Depends on: P6.3b
  - Spec: TM-6, TM-32 to TM-35, TM-53, TM-56; PR-110, PR-144, PR-147; MT-45, MT-95, MT-97; [security](docs/security.md). Touches: restore tool, runbook and CLI.
  - [ ] Nightly backups through the host's system, and a restore drill into a scratch database that verifies the audit chain end to end, with its time recorded. The chain's head is anchored off the host (Q-17).
  - [ ] Verify the head of each tenant's chain and of the platform's chain, all from the identical backup snapshot. The drill fails on a missing chain, a missing key, a stale anchor or a gap since capture. Restore in isolation with outbound work disabled, and verify a synthetic sealed value. Record the actual interval of data lost and the time until service is safely back.
  - Note (from `P1.2r`): the threat model's section 6, item 12, now lists what a restore undoes beyond revocations: a disabled operator, a changed password or second factor, a sign-out, an archive, a withdrawn approval, a cancelled job, and devices enrolled since. The change record covers each, or the procedure reports it as lost.

- [ ] **P6.3 · Backups, a restore drill and observability** · Track O, S · Depends on: P6.3c, P4.5, P4.6
  - Spec: TM-6, TM-32 to TM-35, TM-53, TM-56; PR-110, PR-144, PR-147; MT-45, MT-95, MT-97; [security](docs/security.md). Touches: incident runbook and drill.
  - [ ] A written runbook for the worst day, a compromised server: how to revoke every device, rotate what can be rotated, and re-enroll the fleet.
  - [ ] Rehearse on lab copies. Freeze job dispatch and incoming traffic, rebuild from trusted artifacts, and invalidate sessions, grants and tokens. Rotate the database, proxy, integration and sealing secrets. Reconcile the revocations made since the backup, quarantine jobs whose state is uncertain, and require a clean recovery for each untrusted device. Exercise Q-27 separately, without production keys.
  - Note (from `P1.2a`): two things were left for this step. An ended session's row stays in `sessions` for good: add the sweep that deletes rows long past their expiry, minding that `sa_view_uses` references them. And nothing re-seals a value under a newer sealing key: a key can be added and the old one must be kept until a command that re-seals exists (`docs/security.md`, section 15). The restore drill needs the sealing keys as well as the database.
  - Note (from `P0.6`): `ownrmm-cli audit verify` verifies every chain as the migration role and prints each chain's head, which is what the anchor of Q-17 is compared with. It reads its connection string from `OWNRMM_MIGRATION_DATABASE_URL`; the host's `migration.env` calls the same value `DATABASE_URL`.

- [ ] **P6.4o · Verify observation-only operation** · Track O · Depends on: P6.1, P6.2, P6.3
  - Spec: TM-19, TM-20, TM-52, TM-54; PR-92 to PR-96, PR-149; MT-95, MT-96; DF-45 to DF-50. Touches: Windows lab evidence in `docs/shadow-run.md` against P2.4b and P3.2d.
  - [ ] In the lab, use an observer that was explicitly provisioned as one. Record which tool owns each setting, each patch action and each reboot. There are no competing writes before, during or after a disconnect or a reboot. Prove that a transfer of authority requires approval, an audit entry and a fresh policy that applies. If the implementation changes after P6.2 is ticked and before the shadow run starts, repeat the checks of P6.2 that the change affects (P6.2's second criterion) and record them here. This step closes when no such change is left unchecked.

- [ ] **P6.4a · Rehearse ownership transfer** · Track O · Depends on: P6.4o, P4.4, P4.5
  - Spec: TM-19 to TM-21, TM-52, TM-54; PR-149; MT-95; DF-45, DF-60. Touches: docs/shadow-run.md and Windows lab.
  - [ ] Rehearse coexistence on lab machines first. Name one tool responsible for changing each Defender setting, installing updates and initiating reboots in each ring. Verify the observing tool leaves those actions alone through a disconnect and reconnect before transferring responsibility on a canary.
  - [ ] For each ring, record how management responsibility is rolled back, the stop signals, the reset and the evidence. If no tested observation-only path exists, production stays closed.

- [ ] **P6.4b · Begin shadow observation** · Track O · Depends on: P6.4a · **Owner gate:** each production enrollment, command, policy and update
  - Spec: TM-19 to TM-21, TM-52, TM-54; PR-149; MT-95; DF-45, DF-60. Touches: shadow run register.
  - [ ] Record the authorized targets privately. Record the dates, the reference counts, the owner of each tool and the full Patch Tuesday cycle. Stop adding machines on a missing agent, a loss of protection or an unauthorized action.

- [ ] **P6.4c · Compare one week per session** · Track O · Depends on: P6.4b
  - Spec: TM-19 to TM-21, TM-52, TM-54; PR-149; MT-95; DF-45, DF-60. Touches: docs/shadow-run.md.
  - [ ] Each week compare patch state, Defender state, RustDesk and backup checks with Datto RMM. Resolve discrepancies with timestamped evidence from the endpoint or backup destination. Record the responsible tool, how late each observation was, and the explanation for every difference in `docs/shadow-run.md`, using aggregate counts and synthetic examples.
  - [ ] Track each weekly interval separately. The series stays open until the required duration has passed and every discrepancy is resolved.

- [ ] **P6.4 · The shadow run** · Track O · Depends on: P6.4c · **Owner gate:** enrolling production machines
  - Spec: TM-19 to TM-21, TM-52, TM-54; PR-149; MT-95; DF-45, DF-60. Touches: shadow evidence.
  - [ ] OwnRMM is deployed beside Datto RMM across the owner's real fleet, canary ring first, for 30 to 60 days that include a full Patch Tuesday cycle.
  - [ ] No machine lost its agent, was rebooted against policy, or was left less protected than before.
  - [ ] Compare the complete set of machines at the start and at the end, offline devices included. An item with missing evidence stays open. Check the owner's authorization again for each action. Get approval before any scheduled policy, command or update affects production.

- [ ] **P6.5a · Verify antivirus transition by cohort** · Track O · Depends on: P6.4 · **Owner gate:** each production change and old-agent removal by owner
  - Spec: TM-19 to TM-21, TM-42, TM-46; PR-151; MT-96; DF-45, DF-60. Touches: cutover register.
  - [ ] Every machine that ran Datto's antivirus shows Defender active and compliant with its policy within one drift interval of that antivirus being removed (Q-22).
  - [ ] Reconcile every affected device, offline exceptions included. On the first failure, pause, restore protection under the approved plan, and verify again before any cancellation.

- [ ] **P6.5b · Confirm cancellation and release readiness** · Track O, W · Depends on: P6.5a · **Owner gate:** each cancellation by owner
  - Spec: TM-19 to TM-21, TM-42, TM-46; PR-151; MT-96; DF-45, DF-60. Touches: release checklist, docs and site.
  - [ ] The owner removes the old agents and cancels the subscriptions.
  - [ ] Before any announcement, record Q-20 with the owner. Verify every non-release item on the release checklist, the updated security evidence, and CI for the exact candidate, Rust and web jobs included. Record the two cancellations separately. Leave the tag and the publication unchecked.

- [ ] **P6.5 · Decommission and `v1.0.0`** · Track O · Depends on: P6.5b · **Owner gate:** cancelling Datto RMM and Kaseya, the tag and the release notes
  - Spec: TM-19 to TM-21, TM-42, TM-46; PR-151; MT-96; DF-45, DF-60. Touches: release checklist and records.
  - [ ] `README.md`, `CONTRIBUTING.md` and `docs/` describe what shipped, the [release checklist](#10-release-checklist) is fully ticked, and `v1.0.0` is tagged and its notes published with the owner's approval.
  - [ ] Get the owner's approval for the tag and, separately, for publication. Before closing the last checklist item, verify the commit the tag points to and the notes as published.

## Road to 2.0

1.0 replaces Datto RMM and Kaseya on the owner's Windows fleet. 2.0 makes OwnRMM a complete RMM for the businesses, managed service providers (MSPs) and sysadmins that 1.0 does not yet serve. The owner chose every phase below, one decision at a time, on 2026-12-11 (D-27), from the research recorded in [docs/community-priorities.md](docs/community-priorities.md#beyond-10-the-road-to-20).

**How it works.** No step below starts before `v1.0.0`. Phases 7 to 16 are completed and shipped in order, each as a `1.x` release, before Phase 17 starts. Every step depends on the previous phase having shipped, even though its row does not say so. The dependencies a row lists are in addition to that. When a phase opens, recheck the sources it relies on and add the phase's safe waves.

**Session order within each step.** Each lettered subject on a step's `Sessions:` line is a separate session, and the sessions land in order. For example, P7.1a, P7.1b and P7.1c land in that order, all before P7.1's integration session. Record each session's result before moving on to the next. The first work writes the feature's rules and refusal fixtures in the spec the step names, and someone who did not write them reads them a second time. Then contracts, the database and their consumers land as [Parallel tracks](#parallel-execution-tracks) says. A subject that repeats is split into one session for each adapter, OS, tool, role or report. The last session runs the step's original integration checks and a cross-tenant refusal through the real interface. Every claim about an operating system needs a run on its native lab machine, plus CI where CI has that system. Each owner gate applies to its action even when that action falls in an earlier session.

**Out of scope, even for 2.0:** mobile device management for phones and tablets, a ticketing or billing system of OwnRMM's own (it connects to one instead, `P12.4`), a remote desktop of its own (D-19), a hosted service for other people's fleets, and any AI model hosted by OwnRMM.

### Phase 7 · Software and vulnerabilities

The [priorities](docs/community-priorities.md) explain why third-party patching leads Phase 7.

- [ ] **P7.1 · Packages and deployment** · Track P, D, S, A, W · Depends on: v1.0.0, P2.4, P4.6
  - Spec: TM-23, TM-38, TM-40, TM-49; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/software.md`. Touches: package store and targets.
  - Sessions, in this order: a. the package store and selections; b. deployment; c. desired state.
  - [ ] The spec documents how the agent finds WinGet and runs it as `SYSTEM`, from Microsoft's own documentation, with the date each page was read. A test, run from the agent's service session, shows whether WinGet is available there.
  - [ ] A package is either a WinGet identifier or a file in the tenant's own package store. It is pinned by its SHA-256 hash and, when it is signed, also by its signer. An operator installs, updates or removes a package on one device, on a site, or on the devices a saved filter selects.
  - [ ] The agent runs install, update and removal as `SYSTEM`. It judges success by reading the installed version back from the machine, never from an exit code alone. A failed or partial install reports why it failed.
  - [ ] Required and forbidden software are desired state. From its cached policy, whether connected to the server or not (`P2.4`), the agent installs required software that is missing and removes forbidden software that is present. It reports what it changed.
  - [ ] All of this is verified on Windows 10, Windows 11 and Windows Server lab machines. The test includes a package whose hash no longer matches, and that package is refused.
  - [ ] Selections over installed software, scoped to one tenant, are frozen in this step for use by packages. P10.2 later generalizes filters. For each processor architecture, record the package's source and its pinned installer. An install is refused when the installer's bytes have changed, when the device is offline and the installer is missing from its cache, or when its approval is stale.

- [ ] **P7.2 · Third-party patching** · Track P, D, S, A, W · Depends on: P3.3, P7.1, P3.2
  - Spec: TM-19, TM-23, TM-54; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/software.md`. Touches: catalog and app patch state.
  - Sessions, in this order: a. deferrals; b. applications that are running; c. evidence.
  - [ ] Application updates follow `P3.2`'s rings, approvals, holds and maintenance windows. A policy says what happens when an application is running: wait, close it after notifying the user (`P3.2`'s notice mode), or skip it until the next window.
  - [ ] Application patch state and patch latency appear in `P3.3`'s dashboard and exports, and they reconcile to the same device totals.
  - [ ] The applications OwnRMM can patch are listed plainly, each with how its updates are found. An application OwnRMM cannot patch is shown as one it cannot patch, never as up to date.
  - Note: before choosing the catalog, ask which packages, release channels and exceptions block a switch ([community priorities](docs/community-priorities.md#ranked-decisions), rank 6).
  - [ ] Tests cover each running-application policy, a missed window and a failed restart, and also a hold and a notice the user refuses. Each test compares the installed versions before and after.

- [ ] **P7.3 · Vulnerabilities** · Track P, D, S, W · Depends on: P7.1
  - Spec: TM-36, TM-38; MT-80, MT-95, MT-98; `docs/spec/software.md`. Touches: feed ingestion and findings.
  - Sessions, in this order: a. a snapshot of the feeds; b. matching; c. evidence of remediation.
  - [ ] OS builds and installed software are matched to published CVEs, and CISA's Known Exploited Vulnerabilities catalog is ranked first. The server fetches its feeds on a schedule, as an outbound request checked as `AGENTS.md` section 11 says. An instance with no internet access imports the feeds as a file.
  - [ ] A finding names the update or package that fixes it. The finding closes when the device reports the fixed version.
  - [ ] Tests run against a fixed snapshot of the feeds. A match that is unknown or ambiguous is shown as unknown, never as clean.
  - [ ] A test replays a versioned fixture that holds overlapping names, superseded fixes and a withdrawn advisory. When a feed is unavailable, the server keeps its last observation and shows how old it is.

- [ ] **P7.4 · Feature updates, drivers and firmware** · Track P, D, S, A, W · Depends on: P3.2, P1.6 · **Owner gate:** each physical test host (Q-52)
  - Spec: TM-14, TM-19, TM-54; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/software.md`. Touches: upgrade campaigns and vendor backends.
  - Sessions, in this order: a. the OS upgrade campaign; b. drivers; c. firmware, one vendor at a time.
  - [ ] Windows feature updates and the Windows 10 to 11 upgrade run as a campaign. A campaign has readiness from `P1.6`, a ring, a window, `P3.2`'s notice, a result for each device, and a pause that holds every device not yet started.
  - [ ] Driver and BIOS updates come through Windows Update's driver category, then through Dell's, HP's and Lenovo's own command-line tools where those are installed. Each make is verified on a physical lab machine of that make. The owner says which machines those are when the phase opens.
  - [ ] A failed upgrade leaves the device on its previous version and reports why. After the restart, verify the version that is actually running. If the hardware cannot guarantee this, the criterion stays open for the owner.
  - [ ] The campaign stops on a device whose readiness check fails or whose recovery cannot be verified. Component tests use a simulated interruption. A test verifies that a pause takes effect before the next device starts. Neither a test nor a campaign pause ever interrupts a firmware flash on real hardware. The criterion that needs physical machines waits until the owner designates a physical lab machine for that test (`AGENTS.md`, section 3; Q-52).

### Phase 8 · macOS and Linux

This phase brings broad platform support. It was moved out of 1.0 on 2026-12-11, and `P8.1` and `P8.2` were `P5.1` and `P5.2`. Their criteria are unchanged, except that they now depend on Phase 7 for applications.

- [ ] **P8.1 · The macOS agent** · Track P, D, S, A, W, O · Depends on: P7.1, P7.2, P7.3, P7.4, P1.5, v1.0.0 · **Owner gate:** an Apple Developer ID for signing and notarisation
  - Spec: TM-8, TM-16, TM-39, TM-45; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/platforms.md`. Touches: os/macos, pkg, CI.
  - Sessions, in this order: a. the daemon and the PTY (pseudo-terminal) shell; b. posture and patching; c. monitors; d. the package.
  - [ ] The agent runs as a `launchd` daemon on arm64 and x64. It collects inventory, runs `zsh`, `bash` and `osascript` scripts, and provides a POSIX PTY shell.
  - [ ] The agent reports compliance for FileVault, Gatekeeper, System Integrity Protection (SIP), XProtect and the firewall. It inventories and applies `softwareupdate` and Homebrew updates under the same ring model.
  - [ ] The agent monitors RustDesk, Duplicati and Time Machine. It ships as a signed, notarised `.pkg`.
  - Note (owner, 2026-12-10): the owner already has an Apple Developer ID and makes signing available when this step is reached (Q-37). Build and test unsigned until then.
  - [ ] Tests run both architectures on native, disposable macOS systems. They verify the agent's permissions across an upgrade, an unattended restart and removal. Nothing is notarised before the owner gate is passed.

- [ ] **P8.2 · The Linux agent** · Track P, D, S, A, W, O · Depends on: P7.1, P7.2, P7.3, P7.4, P1.5, v1.0.0
  - Spec: TM-8, TM-16, TM-39, TM-45; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/platforms.md`. Touches: os/linux, packaging, CI.
  - Sessions, in this order: a. the service and the PTY (pseudo-terminal) shell; b. updates and posture; c. monitors; d. packages.
  - [ ] The agent runs as a systemd service on x64 and arm64. It collects inventory, runs `bash`, `sh` and `python3` scripts, and provides a POSIX PTY shell.
  - [ ] The agent applies package updates through `apt`, `dnf`, `pacman` and `zypper`. It reports posture for the firewall (UFW, nftables), SSH and automatic updates.
  - [ ] The agent monitors RustDesk, Duplicati, restic and systemd units. CI builds a `.deb`, an `.rpm` and a tarball, and the distributions tested are listed in `docs/` (Q-18).
  - [ ] Tests run each distribution and architecture on native, disposable Linux systems. They exercise contention for the package manager's lock, a missing provider, a restart and removal.

- [ ] **P8.3 · Applications and vulnerabilities on macOS and Linux** · Track P, D, S, A, W · Depends on: P8.1, P8.2, P7.1, P7.3
  - Spec: TM-19, TM-38, TM-49; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/platforms.md`. Touches: native packages and feed mapping.
  - Sessions, in this order: a. packages; b. findings from vendor data.
  - [ ] Phase 7's package model works with Homebrew and `.pkg` installers, and with each distribution's own packages. It covers install, update, remove, required software and forbidden software.
  - [ ] Phase 7's vulnerability matching covers macOS builds and distribution packages. It uses each vendor's own security data, and the source of each is recorded.
  - [ ] For each backend, a test compares the version the package manager reports with a vendor advisory that covers a backported fix. A mapping that is unknown never implies that a device is vulnerable or that it is fixed.

### Phase 9 · Desired state beyond Defender

This phase applies the model of D-17 to more of the machine. Each setting is typed and versioned, and is set at the level of the cascade it belongs to. The agent enforces it offline from the cached policy, reads it back after every write, and never fights over it when something else owns it (R-4).

- Spec: `docs/spec/baselines.md`, one section for each family, with the interfaces used, what owns a setting when the agent cannot, and each source with its date. Like the Defender baseline, it is read twice before code is built from it.

- [ ] **P9.1 · BitLocker and recovery keys** · Track P, D, S, A, W · Depends on: P8.1, P2.1, P2.4
  - Spec: TM-23, TM-32, TM-34, TM-53; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/baselines.md`. Touches: volume escrow and recovery UI.
  - Sessions, in this order: a. escrow and recovery; b. enforcement; c. revealing a key; d. rotation; e. FileVault.
  - [ ] A policy can require BitLocker on the OS drive and on fixed data drives, with the encryption method and the protector the policy names. The agent turns BitLocker on and reads the result back. A drive that Group Policy or an MDM (mobile device management) system controls is reported as managed elsewhere.
  - [ ] The agent reads each recovery password on the device, and the password is stored sealed. When a key changes on the device, the new key replaces the stored one, and the previous key is kept for 90 days.
  - [ ] Revealing a key needs the role and a fresh step-up, and writes one audit entry that names the device and the volume. A policy can rotate the key after a reveal. An auditor sees that a key exists, but never the key itself.
  - [ ] On macOS, FileVault recovery keys are escrowed the same way once `P8.1` is done.
  - [ ] The threat model states what a server that holds every disk's key is worth to a thief, and what sealing and step-up leave to that thief.
  - Note: HHS's breach guidance treats encrypted data as secured only if the key is kept apart from the data ([HHS](https://www.hhs.gov/hipaa/for-professionals/breach-notification/guidance/index.html)). The recovery password is readable through WMI ([GetKeyProtectorNumericalPassword](https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectornumericalpassword-win32-encryptablevolume)).
  - [ ] The agent enables protection only after recoverability is confirmed. Tests verify that the volume can be recovered after an interrupted escrow and after a restore. A test rotates the key on the lab volume and opens the volume with the expected key, then tests the 90-day boundary. Q-46 also governs how a key is revealed.

- [ ] **P9.2 · Local administrator passwords** · Track P, D, S, A, W · Depends on: P9.1
  - Spec: TM-23, TM-34, TM-53; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/baselines.md`. Touches: local account rotation.
  - Sessions, in this order: a. rotation; b. the administrators allowlist; c. conflict with another password provider.
  - [ ] A policy names a local administrator account for each device. The agent sets a random password of the length the policy gives, rotates it on a schedule and after each reveal, and sends it to the server sealed. Revealing it works as it does for a BitLocker key.
  - [ ] Membership of the local Administrators group is desired state, with an allowlist. This extends D-20's alert on an unexpected administrator.
  - [ ] A device where Windows LAPS already backs up to Active Directory or Entra ID is reported and left alone, so that a password never has two managers.
  - Note: Windows LAPS backs up only to Active Directory or Entra ID ([LAPS CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/laps-csp)), so a workgroup PC has no Microsoft escrow at all.
  - [ ] A test loses the reply during a rotation. It proves that the device can recover locally, that there is one usable current credential, and that nobody is locked out. The agent never takes ownership of the account from another provider.

- [ ] **P9.3 · Hardening families** · Track P, D, S, A, W · Depends on: P2.1, P2.4
  - Spec: TM-18 to TM-20, TM-52; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/baselines.md`. Touches: hardening families and resource backends.
  - Sessions, in this order: a. one session for each hardening family; b. one session for each generic resource; c. conflicts.
  - [ ] Each of these is a typed family, which the agent enforces and repairs offline as it does Defender:
    - Windows Firewall on for each profile, with its default inbound action;
    - a screen lock after inactivity, and a lockout after failed sign-ins;
    - autorun off;
    - removable storage allowed, read-only or blocked;
    - SMBv1 off.
  - [ ] Generic resources are a service's start type and state, a registry value, and a scheduled task's presence. Each is declared, enforced and reported with the level of the cascade that set it.
  - [ ] A setting that Group Policy or an MDM (mobile device management) system owns is reported as managed elsewhere and never fought. The agent never writes Group Policy's own registry values (the reasoning of Q-28).
  - [ ] Each test run covers one resource. It demonstrates offline repair, a setting under external control, and that no second write happens. It shows there is no path to running unsigned code through a service or a scheduled task.

- [ ] **P9.4 · Baselines mapped to frameworks** · Track P, D, S, W · Depends on: P9.1, P9.2, P9.3
  - Spec: TM-24, TM-36; MT-80, MT-95, MT-98; `docs/spec/baselines.md`. Touches: baseline templates and mappings.
  - Sessions, in this order: a. the template; b. the mappings; c. the compliance matrix.
  - [ ] A baseline template is aligned to CIS Controls v8.1, Implementation Group 1. Each of its settings is mapped to Cyber Essentials and to the Essential Eight's maturity levels, and each source is recorded with its date.
  - [ ] The compliance matrix (`P2.5`) shows each family as it shows Defender. It supplies the mapped data that P13.2 must read and reconcile.
  - [ ] For each framework, create a dated mapping fixture and freeze it. Every row is reconciled to evidence or marked as a gap. This step produces the input for P13.2 now; the full export is tested in P13.2.

### Phase 10 · Technician tools, remote support and incident response

What a technician does every day without disturbing the person at the desk, and what they do when a machine looks compromised.

- [ ] **P10.1 · Background tools** · Track P, D, S, A, W · Depends on: P1.4
  - Spec: TM-16, TM-18, TM-23, TM-35, TM-40; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/tools.md`. Touches: tool frames and per-tool views.
  - Sessions, in this order: a. one session for each tool; b. the role matrix.
  - [ ] The tools:
    - files: browse, download, and upload, bounded in size;
    - processes: list and end;
    - services: start, stop, restart, and change start type;
    - event logs: query and filter;
    - the registry: read, and write with step-up.
  - [ ] Each tool is a row of the permission table, and each use of a tool writes one audit entry. Nothing a device returns is rendered as markup.
  - [ ] Each tool works while the user is signed in, without disturbing them. This is verified on Windows 10, 11 and Server, and on macOS and Linux where the tool applies.
  - [ ] Policy names each tool separately. Tests cover a permission lost while a tool is in use, a handle from another device (which is refused), a result that hits its bound, and cleanup. Each OS backend is exercised in its own lab.

- [ ] **P10.2 · Custom fields, saved filters and Wake-on-LAN** · Track P, D, S, A, W · Depends on: P7.1, P1.4, P2.7
  - Spec: TM-15, TM-23, TM-24; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/tools.md`. Touches: fields, filters and wake relay.
  - Sessions, in this order: a. custom fields; b. saved filters; c. the Wake-on-LAN relay.
  - [ ] Each tenant has its own custom fields, typed as text, number, date, choice or flag. Only a script's declared output or an operator writes a custom field. Custom fields are shown and filtered in the fleet table, and monitors can use them.
  - [ ] Saved filters (dynamic groups) over inventory, custom fields and state are targets for scripts, schedules, policy and reports, and are resolved when the action runs. A bulk action shows its device count first, and needs step-up above a size the tenant sets.
  - [ ] Wake-on-LAN is sent through another online agent on the same subnet, and each wake is audited.
  - [ ] Package filters are migrated to saved filters without adding any device to their membership. The target device IDs shown in a preview are frozen, and the action is refused if the membership drifts. Tests cover an offline relay and a cross-site request, which is refused.

- [ ] **P10.3 · Remote support, deeper** · Track P, D, S, A, W · Depends on: P4.1
  - Spec: TM-23, TM-34, TM-38; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/tools.md`. Touches: remote launch and evidence.
  - Sessions, in this order: a. consent; b. credentials; c. session evidence; d. templates.
  - [ ] Each tenant's policy sets whether attended access (the user accepts the session) and unattended access are allowed.
  - [ ] Where RustDesk supports it, a secret for one session is made on the device and shown to the technician once; the server never stores it. Before building this, check what RustDesk offers in its own documentation.
  - [ ] Session start and end are recorded from RustDesk's own records, not from the operator's click. This extends `P4.1`'s launch evidence.
  - [ ] A tenant may name another remote tool it already uses. OwnRMM opens it from a URL template with the device's identifier and audits the launch. D-19 stands: OwnRMM builds no remote desktop of its own.
  - [ ] The server refuses a target that is not in canonical form and a template that has been altered. Tests cover consent the user denies, evidence missing from the vendor's records, and an expired one-use credential, without storing that credential. Q-46 applies.

- [ ] **P10.4 · Incident response** · Track P, D, S, A, W · Depends on: P2.2, P10.1
  - Spec: TM-18, TM-23, TM-35, TM-52; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/tools.md`. Touches: containment and triage.
  - Sessions, in this order: a. containment; b. Defender actions; c. triage; d. one session for each monitor.
  - [ ] Isolating a device makes its firewall allow only OwnRMM's own connection until an operator lifts the isolation. Isolating needs step-up, and the isolation survives a reboot and a lost connection.
  - [ ] An operator can run Defender actions from the device page: a quick or full scan, a signature update, the threat history, and remediation.
  - [ ] The agent collects a triage bundle (processes, autoruns, recent event logs, network connections). The bundle is hashed and kept as script output is (Q-11).
  - [ ] The presence and health of common EDR (endpoint detection and response) agents are reported for each device: Microsoft Defender for Endpoint, Huntress, SentinelOne, CrowdStrike and others. Evidence packs can then say which machines have one. On insurers' forms, Defender Antivirus alone is antivirus, not EDR.
  - [ ] A test loses the management connection of an isolated, resettable VM. Before any wider use, it proves that an authorized person can recover the device locally, that the audit trail is kept, and that access to evidence stays bounded.

- [ ] **P10.5 · Asset lifecycle** · Track P, D, S, A, W · Depends on: P1.6
  - Spec: TM-6, TM-24, TM-38; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/tools.md`. Touches: asset history and warranty.
  - Sessions, in this order: a. battery; b. archiving; c. warranty, one vendor at a time.
  - [ ] Each laptop reports its battery's design capacity and full-charge capacity, and its cycle count where the battery reports one. A monitor alerts when health falls below a set level.
  - [ ] Archiving a retired device revokes its agent and keeps its history and audit trail. The device can still be found, and it can be restored.
  - [ ] Warranty dates come from Dell, HP and Lenovo. Each tenant opts in separately with its own API key, which is stored sealed. The dates are shown with the date they were read.
  - [ ] A test archives a connected lab device that has pending work. It shows that the history is kept and that reconnection is refused. It verifies that no vendor is queried without the tenant's opt-in, and that battery data the device does not report is shown as unknown.

### Phase 11 · Network, servers and backups

Monitoring past the machines that run an agent. Nearly every commercial RMM discovers and polls network devices; Level and Action1 are the exceptions.

- [ ] **P11.1 · Probes and discovery** · Track P, D, S, A, W · Depends on: P8.2, P1.6
  - Spec: TM-8, TM-9, TM-23, TM-38; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/monitoring.md`. Touches: site probe policy and results.
  - Sessions, in this order: a. the probe's scope; b. discovery; c. withdrawing the probe role.
  - [ ] An operator gives a Windows or Linux agent the probe role for a site, with step-up. The probe finds devices on the subnets its policy names, by ARP and ping, and lists unmanaged computers. It installs the agent on one of them only when an operator says so, with step-up.
  - [ ] A probe never listens, and sends nothing outside the networks its policy names.
  - [ ] Tests use only a closed, synthetic lab that the owner has authorized. They prove that withdrawing the policy stops the probe's activity, and that observation at the scope boundary shows zero requests outside the scope. TM-38 is resolved before any exception for a private destination.

- [ ] **P11.2 · SNMP and network checks** · Track P, D, S, A, W · Depends on: P11.1, P2.6
  - Spec: TM-34, TM-37, TM-38; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/monitoring.md`. Touches: check adapters and secrets.
  - Sessions, in this order: a. one session for each protocol; b. the proof of scope.
  - [ ] Switches, firewalls, printers, UPS units and NAS boxes are polled by SNMP v2c and v3 (authPriv), with interface, status and supply readings. SNMP credentials are stored sealed.
  - [ ] Ping, TCP port, HTTP and TLS certificate-expiry monitors run from a probe or from the server, with D-20's alert rules. The server's own checks cannot reach its own network (`AGENTS.md`, section 11).
  - [ ] Use synthetic fixtures per protocol. Prove wrong scope, missing secret and stale data cannot pass. A check run from the server reaches only destinations TM-38 permits; a check of a private address runs on an authorized site probe in its own scope. An operator-supplied destination never reaches the server's own network, and the server refuses a configuration where that separation cannot be verified.

- [ ] **P11.3 · Windows Server roles** · Track P, D, S, A, W · Depends on: P2.6
  - Spec: TM-24, TM-35, TM-37; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/monitoring.md`. Touches: Windows Server role monitors.
  - Sessions, in this order: a. one session for each role; b. the matrix of absent roles.
  - [ ] Monitors for:
    - Active Directory replication and services, DNS, and DHCP scope use;
    - Hyper-V virtual machines' state, checkpoint age and replication;
    - SQL Server services and last backup, and IIS application pools;
    - Storage Spaces, and RAID controller health where the vendor's tool is installed;
    - certificates in the machine store nearing expiry.
  - [ ] Each monitor is verified on a lab server that has the role installed, and is reported as not applicable everywhere else (D-9).
  - [ ] For each role, a test compares a healthy, a failed, an inaccessible and an absent installation. A missing permission is reported as distinct from an absent role.

- [ ] **P11.4 · More backup monitors** · Track P, D, S, A, W · Depends on: P4.2
  - Spec: TM-34, TM-37, TM-38; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/monitoring.md`. Touches: backup readers and restore evidence.
  - Sessions, in this order: a. one session for each adapter; b. the restore report.
  - [ ] For Veeam Agent, Veeam Backup & Replication, Windows Server Backup, restic, Borg, Kopia, Macrium, Synology Active Backup and Time Machine, the agent reads the last result, its age and any error on the machine. No backup secret is sent to the server.
  - [ ] A restore test is recorded: who, when, what was restored and whether it opened. A report can then tell "backed up" from "restore tested", for each device.
  - [ ] Each session covers one adapter. Tests compare a successful, a missed, a failed and a stale run. A claim that data can be recovered needs an independently recorded open of the restored fixture.

### Phase 12 · API, automation and connectors

Everything the console does becomes available to an operator's own scripts and tools, and OwnRMM connects to the systems an MSP already runs.

- [ ] **P12.1 · Service accounts and the public API** · Track P, D, S, W, O · Depends on: v1.0.0
  - Spec: TM-23, TM-24, TM-34, TM-51; MT-80, MT-95, MT-98; `docs/spec/integrations.md`. Touches: API scopes, generator, CLI and module.
  - Sessions: in order, (a) the tokens, (b) the generated contract, (c) the CLI, (d) the PowerShell module.
  - [ ] The server supports service accounts. Each has scoped tokens that expire, and the server stores each token only as a hash. Each token is bound to rows of the permission table and to tenants. A token cannot pass step-up, so it cannot perform a high-risk action alone. How a token passes the request guard is written in `docs/security.md` before it is built.
  - [ ] An OpenAPI document is generated from `ownrmm-proto`. It is versioned and comes with a written promise of compatibility. The console uses nothing that the document does not describe.
  - [ ] `ownrmm-cli` and a PowerShell module both work over the public API.
  - [ ] A test tries every permitted action with an expired token, a revoked scope, a foreign tenant and a step-up requirement. It shows that no unattended credential can stand in for a person's proof.

- [ ] **P12.2 · Policy as code and data export** · Track P, D, S, W · Depends on: P10.2, P12.1
  - Spec: TM-23, TM-34, TM-36; MT-80, MT-95, MT-98; `docs/spec/integrations.md`. Touches: policy import and tenant export.
  - Sessions: in order, (a) the diff, (b) the apply, (c) the export.
  - [ ] Policies, scripts, monitors and saved filters export to files, and apply from those files. Before an apply, the operator sees a diff. An apply writes one audit entry for each change.
  - [ ] A tenant's whole data (devices, inventory, history, policies, scripts, alerts and the audit chain) exports to a documented open format. `ownrmm-cli` verifies the audit chain in the export. Leaving OwnRMM is easy.
  - [ ] A test applies the same snapshot twice and shows that the second diff is empty. It shows that an apply is refused when it names another tenant's IDs, and when its preview is stale. It verifies the exported chains, and checks that credentials are left out of the export and that redactions hold.

- [ ] **P12.3 · An MCP server** · Track P, D, S, W · Depends on: P12.1
  - Spec: TM-23, TM-24, TM-51; MT-80, MT-95, MT-98; `docs/spec/integrations.md`. Touches: CLI integration and approval queue.
  - Sessions: in order, (a) the read path, (b) proposed writes, (c) approval.
  - [ ] `ownrmm-cli` serves the Model Context Protocol (MCP) over the public API with a service-account token. An operator's own AI tool can then read the fleet and propose actions.
  - [ ] A proposed change waits in the console until a person approves it, with step-up where the permission table's row needs it. The audit entry names the approver and marks the action as proposed by AI.
  - [ ] OwnRMM hosts no model, and makes no outside request of its own (no telemetry).
  - [ ] An approval is bound to an action, a target set and a deadline, none of which can change. A test changes each of the three after the preview and shows the approval no longer holds. It shows that a replayed approval is refused, and that a read-only token cannot submit a change.

- [ ] **P12.4 · Ticket and documentation connectors** · Track P, D, S, W · Depends on: P2.6, P12.1
  - Spec: TM-34, TM-37, TM-38; MT-80, MT-95, MT-98; `docs/spec/integrations.md`. Touches: connector delivery and mapping.
  - Sessions: (a) one connector per session, then (b) replay.
  - [ ] Ticket connectors open, update and close one ticket per incident, keyed by `P2.6`'s incident and event IDs. Zammad comes first, because the owner uses it, then HaloPSA, Autotask and ConnectWise PSA. A retried delivery never opens a second ticket.
  - [ ] OwnRMM keeps assets and their inventory in step with Hudu and IT Glue. Data flows one way, from OwnRMM.
  - [ ] Each connector's secret is sealed. The server checks each connector's destination as it checks any outbound request.
  - [ ] Each connector is tested against a fake receiver of its own. In the test, the receiver succeeds but its reply is lost, the connector retries, and the result is reconciled to one remote record. The test confirms that two tenants never share a mapping to an external identifier.

- [ ] **P12.5 · Alert channels and the event stream** · Track P, D, S, W · Depends on: P2.6
  - Spec: TM-32, TM-34, TM-37, TM-38; MT-80, MT-95, MT-98; `docs/spec/integrations.md`. Touches: channel adapters and event delivery.
  - Sessions: (a) one channel per session, then (b) signing, then (c) the SIEM stream.
  - [ ] Microsoft Teams joins `P2.6`'s alert channels through a Workflows webhook (Microsoft retired Office 365 connectors in 2026). Telegram, Matrix and Gotify join too.
  - [ ] The server signs every outgoing webhook with an HMAC over its body and a timestamp. Each route has a secret of its own.
  - [ ] The audit log and alert events stream to a security information and event management system (SIEM), over syslog with TLS and as JSON lines. Each streamed audit entry carries its chain hashes.
  - [ ] For each destination, tests cover the timestamp, the signature, suppression of duplicates, key overlap (two keys valid during a rotation), an outage, and replay in order. A test verifies the streamed audit hashes against the source.

- [ ] **P12.6 · Coming from another RMM** · Track P, D, S, W, O · Depends on: P12.1
  - Spec: TM-23, TM-34, TM-36; MT-80, MT-95, MT-98; `docs/spec/integrations.md`. Touches: importer, coexistence guide.
  - Sessions: (a) one importer per session, then (b) the guide.
  - [ ] An operator imports tenants, sites and the user's own scripts, with their parameters, from CSV and from the export files of the most common RMMs. A dry run comes first.
  - [ ] A published guide explains how to run OwnRMM beside the old tool, with one tool owning each setting, each update and each reboot. It draws on `P6.4`'s rehearsal.
  - [ ] The importer reads only exports of the user's own data. It reads no code of another product (D-1).
  - [ ] A test dry-runs a synthetic export, interrupts the import, resumes it and repeats it. It shows no duplicate record, no approval implied by the import, and no imported automation left enabled. It shows that the importer inspects only the permitted data formats.

- [ ] **P12.7 · The community script library** · Track P, D, S, A, W, O · Depends on: P1.4, P4.6
  - Spec: TM-17, TM-42, TM-46, TM-50; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/integrations.md`. Touches: script fixtures and signed catalog.
  - Sessions: (a) one review per script, then (b) the manifest, then (c) the import.
  - [ ] Scripts live in the repository under the MIT license. Each has typed parameters, a test on lab machines and a review by someone who did not write it. Each release lists every script's hash in a manifest. The manifest is signed as releases are (D-12), under a signature purpose of its own (PR-20).
  - [ ] A tenant imports a script by version and hash. When a newer version exists, it is offered to the tenant and never applied silently.
  - [ ] In signed-script mode, an imported script still needs a signature from one of the tenant's own operators (D-13).
  - [ ] Tests cover a substituted manifest, a revoked operator, a malicious change of version, and the refusal of an unsigned import. Signing stays offline and by the owner only, and every script is still reviewed on its own.

### Phase 13 · Reports, evidence and MSP features

What an MSP hands its clients, and what lets it run many clients from one instance.

- [ ] **P13.1 · Reports** · Track P, D, S, W · Depends on: P3.3
  - Spec: TM-24, TM-32, TM-36; MT-80, MT-95, MT-98; `docs/spec/reporting.md`. Touches: snapshot reporting.
  - Sessions: (a) one report per session, then (b) independent verification.
  - [ ] The server builds reports for each tenant on fleet health, patching and latency, Defender and posture, backups, alerts and changes. It builds them with no outside service, on a schedule, and emails them. Each carries the tenant's logo.
  - [ ] Each report states its scope, its time and its policy. It carries its own hash and the head of the audit chain, and `ownrmm-cli` verifies it.
  - [ ] A test generates a report twice against one snapshot and verifies the hashes independently. It shows that a grant that has gone stale is refused before the download. It shows that every device total adds up, including devices whose state is unknown.

- [ ] **P13.2 · Evidence packs** · Track P, D, S, W · Depends on: P13.6, P13.1, P9.4
  - Spec: TM-24, TM-36; MT-80, MT-95, MT-98; `docs/spec/reporting.md`. Touches: period evidence and mappings.
  - Sessions: (a) one framework per session, then (b) reconciling the period.
  - [ ] Evidence packs map to the HIPAA Security Rule, CIS Controls v8.1 IG1, Cyber Essentials, the Essential Eight and common cyber-insurance questions. Each pack says what OwnRMM can show and what it cannot: training, backup immutability, and MFA outside OwnRMM unless `P13.6` supplies it. Each pack names its sources with their dates.
  - [ ] A pack covers a stated period of up to 12 months, built from stored history and not only from today's state.
  - [ ] There is one pack per framework. Tests cover a policy change in the past, an incomplete period and missing outside evidence. A pack never applies something observed now to an earlier time.

- [ ] **P13.3 · Custom roles and SCIM** · Track P, D, S, W · Depends on: P1.2b
  - Spec: TM-22 to TM-24, TM-51; MT-80, MT-95, MT-98; `docs/spec/reporting.md`. Touches: provisioning and role model.
  - Sessions: in order, (a) roles, (b) SCIM, (c) deprovisioning.
  - [ ] An operator can make custom roles from rows of the permission table, beside the four built-in roles (D-7). A custom role can never hold a `super_admin` row, and the walk of MT-80 covers custom roles.
  - [ ] Operators are provisioned from an identity provider by SCIM 2.0. Each change is audited. When an operator is deprovisioned, their sessions end at once.
  - [ ] A test replays lifecycle events out of order. Tests show that a prohibited role escalation is refused, that an operator whose access is removed while a stream is open loses it at once, and that a usable local administrator remains.

- [ ] **P13.4 · Client portal and branding** · Track P, D, S, W · Depends on: P13.5, P13.1, P13.3
  - Spec: TM-24, TM-26, TM-36; MT-80, MT-95, MT-98; `docs/spec/reporting.md`. Touches: portal and branding.
  - Sessions: (a) the portal, then (b) branding, one surface per session.
  - [ ] A client's own users sign in to a portal. It shows their tenant's devices and reports, and lets them raise a request. They can change nothing. The portal is a role like any other.
  - [ ] Each tenant can brand the portal, the tray app and reports with its name, logo and colours. The agent's binary and its signature never change.
  - [ ] Tray support is built before the brand is applied to it. On every surface, tests cover switching tenants, stale downloads, untrusted logos and asset URLs that are refused.

- [ ] **P13.5 · The tray app** · Track P, D, S, A, W · Depends on: P7.1, P3.2, P12.4
  - Spec: TM-18, TM-23, TM-54; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/reporting.md`. Touches: notice mode, tray and tickets.
  - Sessions: in order, (a) the session lifecycle, (b) support, (c) self-service.
  - [ ] The tray app is built on `P3.2`'s notice mode. It is the same binary, runs in the user's session as the user, and holds no key.
  - [ ] "Get help" lets the user describe the problem. The request carries device facts and, only if the user agrees, a screenshot. It opens an incident or a ticket.
  - [ ] "About this computer" shows the device's name and address and the tenant's support contact. Self-service installs offer the applications the tenant approved (`P7.1`). A tenant can turn the tray app off.
  - [ ] Tests cover two local users, revocation, a tray app that is turned off and a ticket service that is unavailable. No privileged install follows a local request unless policy authorizes it.

- [ ] **P13.6 · Microsoft 365, read-only** · Track P, D, S, W · Depends on: P12.1
  - Spec: TM-24, TM-34, TM-38; MT-80, MT-95, MT-98; `docs/spec/reporting.md`. Touches: directory connector.
  - Sessions: in order, (a) consent, (b) directory reads, (c) device reads.
  - [ ] A tenant connects its Microsoft 365 tenant by granting an app read-only scopes. The app's secret is sealed.
  - [ ] The server reads users, MFA registration, licences, and each device's Entra join and Intune state on a schedule. It shows them beside the device, and the evidence packs use them.
  - [ ] OwnRMM changes nothing in Microsoft 365. Onboarding and offboarding users stay with the admin centre or a tool built for it.
  - [ ] Against a stub of Microsoft 365, tests verify the granted read scopes, the binding to the tenant, pagination, throttling and revoked consent. The stub records zero changes.

### Phase 14 · Mobile apps and languages

- [ ] **P14.1 · iOS and Android apps** · Track P, S, W, O · Depends on: P12.1, P1.8 · **Owner gate:** the store accounts and each publication
  - Spec: TM-22 to TM-27, TM-43; MT-80, MT-95, MT-98; `docs/spec/mobile.md`. Touches: mobile, CI and session API.
  - Sessions: in order, (a) builds from source, (b) sign-in, (c) triage, (d) publication, one operating system per session.
  - [ ] The apps are built with Tauri 2 from the console's own code, under `mobile/`. Like the fuzz harness, `mobile/` is outside the seven crates and has its own lockfile. Its packages are recorded in `licenses/`.
  - [ ] An operator signs in with a passkey. On a phone, an operator triages and acknowledges alerts, reads a device, runs an approved script and passes step-up.
  - [ ] The project runs no push service of its own. Alerts reach phones through ntfy or Pushover, as in 1.0, and the app opens an alert from their link.
  - [ ] The apps can be built and installed from source as well as from the stores.
  - [ ] Test one platform at a time, on real builds of that operating system. Tests cover deep links after sign-out, hostile origins, a session that expires in the background, step-up, and a clean install from source. The proof of store publication is recorded separately.

- [ ] **P14.2 · Languages** · Track A, W · Depends on: P13.5, P14.1, P1.8
  - Spec: TM-26; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/mobile.md`. Touches: message catalogs and UI tests.
  - Sessions: in order, (a) the message catalogs, (b) translation, one surface per session, (c) fallback.
  - [ ] The console, the tray app and the mobile apps can be translated. Dates, numbers and time zones follow the locale. They ship in English and in the languages that contributors maintain, and a native speaker checks each language.
  - [ ] A missing translation falls back to English. A test fails on any string that is not in the catalog.
  - [ ] Run a pseudo-locale with long strings on all three surfaces. Tests cover daylight-saving changes, fallback for a missing message, screen-reader labels, and the fixture that must fail on an untranslated string.

### Phase 15 · Hardening OwnRMM itself

The ideas the plan review parked until after 1.0, and the agent tamper protection operators ask for. Each is measured against the threat model.

- [ ] **P15.1 · Two-person approval** · Track P, D, S, W · Depends on: P10.2
  - Spec: TM-23, TM-24, TM-51; MT-80, MT-95, MT-98; `docs/spec/hardening.md`. Touches: approval queue and audit.
  - Sessions: (a) approval, then (b) execution by two parties.
  - [ ] An action on a whole tenant or fleet waits for a second operator's approval. Examples are a bulk script, a policy that weakens protection, and revoking many devices. Both the request and the approval are audited, and the approver cannot be the requester.
  - [ ] Tests race the approval against expiry, changes of membership and revocation. The action runs once, and only when the request is identical and two distinct principals (operators or accounts), both still authorized, have made and approved it.

- [ ] **P15.2 · Device keys in the TPM** · Track P, D, S, A · Depends on: P1.5
  - Spec: TM-1, TM-4, TM-6, TM-39; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/hardening.md`. Touches: device identity and migration.
  - Sessions: (a) TPM support, then (b) migration.
  - [ ] Where a machine has a TPM 2.0, the agent makes the device key in it, and the key cannot be exported. Elsewhere the key is a software key, as D-11 says. Each device reports which kind it has.
  - [ ] An enrolled device moves to a TPM key without enrolling again, by a proof that its old key signs.
  - [ ] Before migration is built, show on named TPM hardware that the key cannot be exported and that it is compatible with D-11. If the TPM lacks the algorithm, that claim cannot be made. Most TPM 2.0 chips cannot make an Ed25519 key, so this step does not start until the owner decides Q-54. Tests cover a TPM reset, an interrupted migration and a replay of the old key.

- [ ] **P15.3 · Commands signed by the operator's passkey** · Track P, D, S, A, W · Depends on: P1.2b, P4.6
  - Spec: TM-17, TM-18, TM-23; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/hardening.md`. Touches: assertion and trusted-key verification.
  - Sessions: (a) the assertion, then (b) validating the command.
  - [ ] A high-risk command carries a WebAuthn assertion made by the operator's own passkey over the command's bytes. The agent checks it against keys it trusts independently of the server. Step-up therefore holds even against a server that has been taken over.
  - [ ] Tests show the challenge is bound to the digest of the canonical command, the origin, the relying party (RP), the nonce, user verification, the expiry and the target. Each case changes one field. A written result shows what a compromised console can still misrepresent.

- [ ] **P15.4 · The second security review** · Track O, with fixes in every track · Depends on: Phases 7 to 14, P15.1, P15.2, P15.3, P15.5
  - Spec: TM-1 to TM-56; MT-80, MT-95, MT-98; `docs/spec/hardening.md`. Touches: docs/security-review.md.
  - Sessions: (a) one component per session, then (b) an independent retest.
  - [ ] An adversarial review covers everything 2.0 added. It is recorded in `docs/security-review.md` as `P6.2`'s was. Every finding is fixed or accepted by the owner.
  - [ ] The review applies P6.2 to each component added through Phase 15. P16.3 repeats the same review for later changes before 2.0 is complete.

- [ ] **P15.5 · Uninstall needs a code** · Track P, D, S, A, W · Depends on: P4.4
  - Spec: TM-23, TM-32, TM-39, TM-42; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/hardening.md`. Touches: uninstaller and approval API.
  - Sessions: in order, (a) issuing the code, (b) consuming it, (c) recovery.
  - [ ] Removing the agent needs a one-time code. An operator makes the code in the console with step-up, and it is audited. The MSI refuses to remove the agent without it. The threat model states what a local administrator can still do.
  - [ ] A code is consumed exactly once, on the device it was made for. Tests cover expiry, recovery while the device is offline, an interrupted repair and what a local administrator can still do. Nothing restricts recovery by an authorized owner.

### Phase 16 · Scale and availability

1.0 proves 2,500 agents on one shared host. 2.0 serves larger MSPs and companies, and survives one machine failing.

- [ ] **P16.1 · Several server instances** · Track P, D, S, O · Depends on: v1.0.0
  - Spec: TM-6, TM-15, TM-47, TM-56; PR-110, PR-145 to PR-149; MT-23, MT-40, MT-80, MT-95, MT-98; `docs/spec/availability.md`. Touches: connection registry and rollout.
  - Sessions: in order, (a) the connection registry, (b) dispatch, (c) rolling upgrade.
  - [ ] Several server instances share the agent connections behind the proxy. A job reaches its device whichever instance holds the device's connection.
  - [ ] An upgrade causes no downtime for operators. Agents reconnect by themselves.
  - [ ] Prove that each device has one active owning instance and one grant across a failover, including when a delayed old writer arrives. Record zero failed operator requests throughout a rolling upgrade.

- [ ] **P16.2 · A database that survives a machine** · Track P, D, S, O · Depends on: P16.1
  - Spec: TM-30, TM-33, TM-53, TM-56; PR-147 to PR-149; MT-23, MT-40, MT-80, MT-95, MT-98; `docs/spec/availability.md`. Touches: DB TLS and standby runbook.
  - Sessions: in order, (a) transport, (b) failover, (c) recovery.
  - [ ] PostgreSQL runs with a standby and failover. The server reaches a database on another machine over TLS. The TLS backend is pinned and recorded like any crate (Q-40 reopened).
  - [ ] The server refuses a database with the wrong certificate authority (CA) or hostname. The old primary is fenced before failover, and the audit heads, revocations and grants are compared across it. Dispatch freezes when the state is uncertain. Changes on other hosts need separate authorization.

- [ ] **P16.3 · The 25,000-agent proof** · Track O, S · Depends on: P15.4, P16.1, P16.2
  - Spec: TM-15, TM-41, TM-47, TM-56; PR-104, PR-145 to PR-149; MT-23, MT-40, MT-80, MT-95, MT-98; `docs/spec/availability.md`. Touches: load harness and security review.
  - Sessions: in order, (a) a baseline, (b) the 24-hour proof, (c) an independent review.
  - [ ] The test runs 25,000 agents for 24 hours, with a reconnect storm and one server instance killed mid-run. No job may be lost or duplicated. The run is measured and recorded in `docs/load-test.md` (D-25).
  - [ ] P6.1's accounting is extended over the whole run. The run verifies a real failover, latency, the draining of the backlog, and zero missing or duplicate IDs. The independent P15.4 addendum for Phase 16 is completed.

### Phase 17 · 2.0

- [ ] **P17.1 · `v2.0.0`** · Track O, W · Depends on: P16.3, Phases 7 to 16 · **Owner gate:** the tag and its release notes
  - Spec: TM-42, TM-43, TM-46; MT-80, MT-95, MT-98; `docs/security-review.md`. Touches: guides, site and release records.
  - Sessions: in order, (a) release evidence, (b) documentation, (c) the tag, (d) the notes.
  - [ ] Every step of Phases 7 to 16 is ticked and has shipped in a `1.x` release.
  - [ ] `README.md`, `CONTRIBUTING.md`, `docs/` and the site describe what shipped.
  - [ ] `v2.0.0` is tagged and its notes are published, with the owner's approval.
  - [ ] Reconcile the shipped hashes and the tags of each phase. Check both checklists again against the release candidate. Then verify, as separate checks, that the tag points at the approved target and that the notes are the approved ones.

## 2.0 release checklist

2.0 is feature-complete when each line holds (D-27). Each claim within it is still measured (D-25).

- [ ] Applications are deployed, patched and removed in rings with evidence, and vulnerabilities are matched and closed (Phase 7).
- [ ] macOS and Linux agents enroll, report, patch and run scripts over the same protocol (Phase 8).
- [ ] BitLocker, local administrator passwords and the hardening families are desired state, with keys and passwords escrowed behind step-up (Phase 9).
- [ ] Background tools, custom fields, saved filters, deeper RustDesk support, incident response and asset lifecycle are in the console (Phase 10).
- [ ] Probes discover and poll the network, and server roles and the major backup tools are monitored (Phase 11).
- [ ] Each Phase 12 proof passes on the release revision: the API, policy, connectors, the stream, importers and the community library, including the MCP approval flow.
- [ ] Every Phase 13 fixture passes on the release revision: reports, evidence packs, roles, SCIM, the portal, branding, the tray app and Microsoft 365.
- [ ] The iOS and Android apps are published with the owner's approval, and the interfaces are translatable (Phase 14).
- [ ] Two-person approval, TPM keys, passkey-signed commands and uninstall codes are in, and a second security review is closed (Phase 15).
- [ ] 25,000 agents run while a server instance is killed, and a measurement shows it (Phase 16).
- [ ] `v2.0.0` is tagged with the owner's approval (`P17.1`).

## Ideas not yet scheduled

Ideas that are not decisions. Each becomes a step only if the owner adds it. Everything that was here on 2026-12-10 is now a step on the road to 2.0: two-person approval (`P15.1`), TPM keys (`P15.2`), passkey-signed commands (`P15.3`), third-party patching (`P7.2`) and network monitoring (Phase 11).

- Running a script as the signed-in user, for per-user settings and installs. 1.0 runs every script as `SYSTEM` (`P1.6`). This would need the care that `P3.2`'s notice mode takes across sessions, and a row of the permission table of its own.

When you find work you are not doing now, add it here or as a step, never only in chat or a commit message.

---

## Handoff log

Newest first. Keep three entries (3–5 short bullets each) and move older ones to `docs/build-history.md`, at its marker line.

**2026-12-13 · `P1.2m` done: MT-95's lock order was read by a session of its own (prose only).**

- A session that neither wrote MT-95 nor was started by its author read the lock order against the code and the schema. Every case of the step holds: a request held past a limit, at a limit, or across a withdrawal is refused or seen, and nothing commits without authority.
- Nine corrections are in MT-95, OA-7 and OA-77, listed at the end of each spec. Those that change code are noted under their steps: a new operator's row goes in after the actor's rows (`create_operator` is refused there today), an address is changed last, issuing a setup token holds the operator's row, ceremonies are cleaned up with `SKIP LOCKED`, an archive takes devices in the flush's order, a change of the global policy takes place 1, and no lock is `FOR UPDATE` on a row that is pointed at.
- The bound behind Q-78 did not hold: the limit is 600 a minute for an address, not ten a second, and counts neither many addresses nor a tenant's devices. A stolen session used from many addresses can hold off its own sign-out and its operator's disabling for up to twelve hours. Q-79 asks the owner whether every change takes its own operator's row exclusively; Q-78 stands until then. `docs/security.md`, section 10, now says the same as MT-95.
- **Evidence** (owner's Mac, PostgreSQL 18.7, load 2.4 to 4.7): four connections showed sharers passing a waiting exclusive request and exclusive requests waiting in order; `cargo test -p ownrmm-server` passed 108 tests, the database required and none skipped. **Next:** `P1.8e` lands in this wave; then `P1.2d` (Tracks P and D), `P1.3a` and `P1.4a` on Track P.

**2026-12-13 · The owner's decisions on every open question (prose only).**

- The owner was asked about everything still open and answered it all. Q-42 and Q-55 to Q-78 are decided, each as the default it was built on, so no code changes; the rows, the notes under the steps, the three specs, `deploy/README.md` and `AGENTS.md` section 10 now say decided where they said default. Q-54 waits until before `P15.2`.
- Two choices the host preflight left: the sealing keys live in one root-only file outside `/etc` that the unit loads, with the recovery copy off the host (Q-48, `P1.9b` names the path); and the host's Caddy gets `caddy-dns/cloudflare` through its own `caddy-build` (Q-35). The owner approved that one rebuild, and `P1.9d` still shows the command and the tool's check of every site before it runs it.
- The plan changed in two places, both at the owner's word. `P1.2m` is added: a separate session reads MT-95's lock order, because `P1.2s`'s reader was started by the session that wrote the rule, and `P1.2o` waits for it. `P1.8e` (the real-server browser tests in CI) is taken early, and `P1.8b` waits for it (Q-70).
- Also decided: `p256` with `rsa` verifies passkey signatures, over `ring` (pinned by one dependency commit before the first verifier, the note under `P1.2i`); the workflow check keeps refusing a step that runs `docker`, `podman` or `nerdctl` itself (`P1.2p`); and the status colours of `/style` stay as `P1.8a` chose them (Q-72).
- **Next:** `P1.2m`, `P1.2d`, `P1.3a` and `P1.4a` on Track P, one at a time; `P1.8e` on Track O; `P1.5a` on Tracks A and O.

**2026-12-13 · `P1.2s` done: a request is judged again where it commits, after every wait.**

- MT-95 now holds the order of every row lock (fifteen places, shared and exclusive), when authority is judged (at the gate, under the locks, and against the clock after the last lock), and how a session is renewed. A fresh-context reader that did not write it read it before any code and found eleven things, among them two contradictions; all are in the rule, and the reading is recorded in the spec's last section.
- The server (`access.rs`, `session.rs`) and the database layer (`authority.rs`): a handler asks for its transaction, which locks the operator, the session, the tenant and the role, reads them again and the clock after them, and judges the limits once more before it commits. A sign-in rechecks the operator and the hash it verified. A read runs on one snapshot. `ownrmm-db` refuses a lock out of order before it sends it. No migration, no wire type and no dependency changed.
- Behaviour an operator would see: a session ends at exactly 60 minutes idle and 12 hours; a `GET` never renews one, and `POST /api/v1/session/activity` is the eleventh route, for a console to send when its operator acts (Q-77). A wait the database ends is `503`. A withdrawal can be made to wait by the changes it would stop, within bounds (Q-78).
- Found on the way: sqlx's macros refuse `concat!` (the manual said otherwise); a test database's web role has the host's 30-second limits; PostgreSQL lets a new shared lock pass a waiting exclusive one. All three are in `AGENTS.md`, section 9. Notes are under `P1.2d`, `P1.2o`, `P1.2k`, `P1.3b`, `P1.3c`, `P1.3f`, `P1.4c`, `P1.4f`, `P1.8b` and `P2.5a`.
- **Evidence** (owner's Mac, PostgreSQL 18.7, load 2.3 to 4.7, database required): the ten new socket tests failed against the unchanged server and pass now; the Rust gate passed with 240 tests and none skipped; `pnpm e2e:server --project chromium` passed 14. CI run `49131462487` passed on Linux, Windows and macOS; the database tests run on Linux alone. **Next:** `P1.2d` (Tracks P and D), then `P1.2o`.
