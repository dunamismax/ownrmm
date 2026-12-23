# OwnRMM build tracker

What is left to build for OwnRMM 1.0, and where it stands. OwnRMM is a self-hosted RMM for Windows sysadmins, built around one promise: **[hacked server, safe fleet](#why-somebody-would-choose-it)**. What comes after 1.0 is in [docs/road-to-2.0.md](docs/road-to-2.0.md). Read [AGENTS.md](AGENTS.md) first, then **Now**. The [phase overview](#phase-overview) gives the order, and every open step has acceptance criteria that can be checked.

**Finished work is not kept here.** Once a step or phase is done and its record is complete, move it word for word to `docs/build-history.md`, along with older handoffs. Agents do not read that file during normal work: what still applies lives here, in [AGENTS.md](AGENTS.md) and in `docs/` (see [How to keep this file](#how-to-keep-this-file)).

**Jump to:** [Now](#now) · [The 1.0 product](#the-10-product) · [How to keep this file](#how-to-keep-this-file) · [Settled decisions](#settled-decisions) · [Settled Q-n](docs/decisions.md) · [Known risks and fallbacks](#known-risks-and-fallbacks) · [Open questions](#open-questions) · [Phase overview](#phase-overview) · [Parallel tracks](#parallel-execution-tracks) · [Release checklist](#10-release-checklist) · [Phase 1](#phase-1--the-core-slice) · [Phase 3](#phase-3--windows-update) · [Phase 4](#phase-4--containment-signed-distribution-and-support) · [Phase 5](#phase-5--the-public-kit) · [Phase 6](#phase-6--proof-and-10) · [Road to 2.0](#road-to-20) · [Not planned](docs/road-to-2.0.md#not-planned) · [Handoff log](#handoff-log)

## Now

| | |
| --- | --- |
| **Current phase** | **Phase 3 · Windows Update,** with Phase 4 allowed beside it (Q-114, 2026-12-22). Phase 2 is closed. Phase 1 stays open for `P1.6h`/`P1.6`/`P1.9` (sleep and hibernate on a physical machine), `P1.2i`/`P1.2b` (Windows Hello) and `P1.10` (the walkthrough). |
| **Next step** | `P3.1 · The Windows Update Agent driver` (Track A), and beside it the containment work, which now comes first in Phase 4: `P4.6a` (signed intent, Track P) and `P4.4a` (protected provisioning, Track A). `P3.2c`, `P4.2a` and `P1.10` (the walkthrough, by a fresh session, Q-115) are ready too, and `P4.3b` (the terminal's processes) once `P3.1` has left Track A and the lab VMs. |
| **In progress** | `P3.1` is being proved on the lab VMs, with uncommitted work in the agent crates. |
| **Background run** | None. CI passed on `2b71f76` (run `51207210257`), which covers `P3.1c`: the Windows gate had 1,207 tests pass and none fail, and the shipped Windows programs hold none of the calls that install updates. The scheduled macOS run of 2026-12-22 (`51102059667`, on `f3e1603`) is marked failed but ran no test: GitHub never assigned it a runner. |
| **Direction** | Set by the owner on 2026-12-22 (D-29, Q-130 to Q-140): containment and Windows hardening first, for Windows sysadmins. macOS and Linux agents and most MSP features are [not planned](docs/road-to-2.0.md#not-planned). The [operator research](docs/community-priorities.md) has the comparison with Breeze. At the walkthrough (`P1.10`), record which task an evaluator could replace and where they stopped. Each outside invitation requires the owner's approval (Q-43). |
| **Waiting on the owner** | Nothing that stops the next steps. Before 1.0: a physical Windows machine for `P1.6h` criterion 2 and `P1.2i` criterion 3 (Q-116). Later gates include `P4.4c` (signing account, cost and design). |
| **Live site** | `ownrmm-server` `6a775dd`, deployed 2026-12-22 with migration `0019`, is live on `ubuntu-vm` behind Caddy, with a public agent origin and a tailnet-only operator origin. No rule exists on it. [ownrmm.com](https://ownrmm.com) serves `4feb88b`, deployed 2026-12-22 (from `4b603e5`), and names remote-access detection and rules as built. [Site runbook](deploy/site/README.md) · [server runbook](deploy/README.md) |
| **Host follow-up** | Nothing for OwnRMM. The host's daily backup covers the server and leaves out its sealing keys (Q-48, `deploy/check-backup-separation.sh`). `host-alert` checks every unit, site and the disk each minute, alerts the owner through ntfy, and pings an off-host check; it last reported `vane-nightly.service` (not OwnRMM) as failed. Any host address or DNS change remains an owner gate (Q-7). |
| **`main`** | Ahead of the live server by `P3.1b` and `P3.1c`: the `patch.v1` feature, new names in the patch report, and migration `0020`, which is additive and not deployed. The site's new text (the refocused plan) is not deployed either. |
| **Last updated** | 2026-12-23. The rules for the interactive shell are written (`P4.3a`), and nothing opens one yet. The plan was cut down and refocused on 2026-12-22. The agent can download and install updates, in lab builds only: nothing that ships can do it before `P3.2a` (`P3.1c`). See the [handoff](#handoff-log). |

## The 1.0 product

OwnRMM 1.0 is a remote monitoring and management platform for Windows that a sysadmin or a small IT team hosts itself: one **Rust** server (`ownrmm-server`), one small native **Rust** agent (`ownrmm-agent`) on every managed computer, a static **SvelteKit 3 + Svelte 5** console, and **PostgreSQL 18** as the only thing that holds state. It manages Windows 10, 11 and Server for several organizations at once, each with its own sites, devices, policies, operators and audit trail.

### Why somebody would choose it

An RMM server can run anything as `SYSTEM` on every PC it manages, which makes it the best target on the network. OwnRMM's answer comes first, and the rest of the plan follows from it (D-29).

| | What OwnRMM promises | Built by |
| --- | --- | --- |
| **1. Hacked server, safe fleet** | Somebody who takes over the server cannot run their own code on a PC, replace its agent or weaken its protection. Each PC checks for itself, against keys the server never has. | `P4.5`, `P4.6`, `P4.7` |
| **2. Hardening that holds** | Defender and its attack surface rules are enforced on the PC, and drift is repaired with the server unreachable. After 1.0 the same goes for BitLocker, administrator passwords and the firewall. | Phase 2 (done), Phase 9 |
| **3. Patching with proof** | Updates arrive in rings, with reboots that never surprise anybody. An update counts as installed when the PC shows it, never because a job said so. | Phase 3 |
| **4. Small enough to trust** | Two programs and one database, under the MIT License, with no paid edition and no telemetry. | D-1, D-2 |

**The promise has limits, and OwnRMM states them.** It holds for a tenant in signed-script mode, which is the default for a new tenant (D-13), while the signing keys, the signing tool and the PC itself are intact. A server that has been taken over can still read inventory and stored output, stop answering, and hold back alerts, updates and new policy. It can deliver work that was already signed, until that work expires. **Nobody claims the promise in public before the hostile-server tests of `P4.6` and `P4.7` pass.** See [residual risk](docs/spec/threat-model.md#6-what-remains).

**What earns a place in the plan.** A step must serve one of the four rows, or save a Windows sysadmin work the owner actually does. Another RMM having a feature is not a reason.

### What an operator does

An operator signs in with a passkey and sees every device of the tenants they may see, with what matters about each: inventory, disk and memory, pending reboots, patch state, Defender state, RustDesk and backups. They set policy once, at the level it belongs to (everyone, one tenant, one site, one ring, one device), and the agent holds each machine to it whether or not it can reach the server. An exclusion that policy did not allow raises an alert. To run a script, they read it in a small tool on their own PC and sign it there. One signature can cover a schedule until its end date. Every such action is in an append-only log.

1.0 is declared by proof, not by a feature count (D-23): a server made deliberately hostile that fails to harm a PC, 500 simulated agents held for at least 30 minutes on the host, a written security audit with every finding closed, and a 30 to 60 day run beside Datto RMM on the owner's real fleet through one Patch Tuesday, after which Datto RMM and Kaseya are cancelled.

**Not in 1.0:** single sign-on, patching of third-party applications, hardening beyond Defender, and everything else on the [road to 2.0](#road-to-20) (D-27). **Not planned at all:** macOS and Linux agents, mobile apps, a client portal and the rest of [this list](docs/road-to-2.0.md#not-planned). **Never in scope:** a remote desktop of its own (RustDesk does that, D-19), a ticketing or billing system of its own, mobile device management, a hosted service for other people's fleets, and an AI model hosted by OwnRMM.

**First usable milestone (end of Phase 1):** on a lab Windows 11 PC and a lab Windows 10 PC, run one install command, see both machines appear in the console with their inventory, run a script on each and watch its output arrive live, and read the audit entry it left.

The [1.0 release checklist](#10-release-checklist) defines "done" precisely.

## How to keep this file

1. **Orient.** Read [AGENTS.md](AGENTS.md), then **Now** (and any scoped `AGENTS.md` in a directory you edit). Run `git status --short --branch` and `git log -5 --oneline`. Preserve unrelated work in the tree. Check recent runs (`gh run list --limit 3`): a real failure is the session's first job before any new step.
2. **Choose.** The owner's current request comes first. Otherwise take the step the coordinating session assigned, or **Next step**, or the first unchecked step in the current phase whose dependencies are ticked and whose track is free ([Parallel tracks](#parallel-execution-tracks)).
3. **Claim without commit churn.** Do not make a separate commit or push just to claim a step. Note it under **In progress** locally, and commit the code, this file's record and any history move together when the step is finished.
4. **Build and verify.** Write tests with the code. Indented checkboxes under each step are its **Done when** criteria: verify every one through its real entry point (the server's API, the agent on a real operating system, the browser, or the live host) as well as with automated suites. Follow the two-tier local gate in [AGENTS.md](AGENTS.md#4-git).
5. **Record concisely.** Tick each verified criterion, then tick the step. Add a **1–2 sentence** `Evidence:` line (commit hash, test counts, key measured numbers, and for anything that ran on Windows, which machine). Longer tables and write-ups belong in `docs/`. For partial work, leave the step unchecked and add a crisp `Remaining:` line.
6. **Move finished work out immediately.** Once a ticked step is verified (and deployed, if it changes what is deployed), cut the whole step from here and paste it verbatim under the marker at the top of `docs/build-history.md`, in the same commit. Change only its relative links, which start from `docs/` there (`docs/spec/x.md` becomes `spec/x.md`, `AGENTS.md` becomes `../AGENTS.md`). Durable rules, pitfalls and invariants belong in `AGENTS.md` or `docs/`, never only in the history.
7. **Advance.** Keep each cell of **Now** to 2–4 crisp sentences. When a phase's steps are all ticked, tick the phase in [Phase overview](#phase-overview), move the closed phase section to `docs/build-history.md`, and advance **Current phase**.
8. **Hand off.** Prepend **3–5 short bullets** to the [Handoff log](#handoff-log) (keep the newest three entries here; move older ones to `docs/build-history.md`).

**Changing the plan.** You may split a step (`P2.2` → `P2.2a`, `P2.2b`), add a step discovered to be necessary, or reword a criterion that proved wrong; explain why in the handoff log. Never delete an unfinished step, lower acceptance criteria, reorder phases, alter a settled decision or weaken a security invariant without the owner's explicit approval: raise an open question instead. A finding that would harden behaviour already built, and that blocks no criterion of the step in hand, does not stop that step (Q-87): record it as an open question with a safe default and, if it needs building, as a step placed where it does not hold up the next feature step. Whoever asks the owner about one says what a "yes" costs in steps before asking. An authority hole, which is a path that commits without authority, is not such a finding: it is fixed first.

**Owner gates.** Each of these needs the owner's explicit approval, every time: any DNS change; any change on a host beyond OwnRMM's own resources on `ubuntu-vm`, which, with deploys of OwnRMM, have standing approval (Q-7); enrolling, or sending a command, policy or update to, a machine that is not a lab machine; anything that costs money or uses a real identity (code-signing accounts, domains, accounts with outside services); inviting anyone outside the owner's own team to try a build before 1.0 (Q-43); tagging a release or publishing release notes; and any step marked **Owner gate**. The production release signing key is never an agent's to touch: the owner creates it and signs with it (D-12, Q-9). Committing and pushing `main` once the gate passes needs no approval ([AGENTS.md](AGENTS.md#3-autonomy-and-owner-gates)).

**Step format.** `- [ ] **P<phase>.<step> · Title** · Track <letter> · Depends on: <step IDs or none>` optionally followed by `· **Owner gate:** <action>`. A `Spec:` line names the rules the step is built from and the code it touches ([Reading a step](#parallel-execution-tracks) explains it). Indented checkboxes list verification criteria; below them go `Evidence:`, `CI:`, `Deployed:`, and (if partial) `Remaining:`. A `Note` records what earlier work left for a step: what already exists in the code, and what is still to decide. Notes under a family's unsuffixed step (`P1.3`) apply to every step of that family (`P1.3a` to `P1.3f`): read them before starting any of its steps.

**Ticking.** Tick a box only when the work is committed, the tests pass, and the behaviour has been verified through its real entry point. Never delete a ticked item: move finished steps to `docs/build-history.md`.

## Settled decisions

Build on these; change one only with the owner's explicit approval, and record any change here. Every row comes from the owner's plan of 2026-12-10, except that the owner dropped Windows 7 the same day: D-1, D-9, D-10 and D-18 were reworded and D-26 added. On 2026-12-11 the owner moved the macOS and Linux agents out of 1.0 and decided the road to 2.0 (D-27): D-9 was reworded, and D-7, D-19 and D-23 each gained a sentence about 2.0. On 2026-12-22 the owner refocused the project (Q-130 to Q-140): D-29 was added, D-27 was rewritten, and D-1, D-7, D-9, D-13, D-14, D-19 and D-23 were reworded to match. Where the plan review suggested a refinement, it is an [open question](#open-questions) with a proposed default, not a change to a row here.

| ID | Decision |
| --- | --- |
| D-1 | **An MIT, clean-room RMM with one edition.** OwnRMM is written from scratch, with no code from any other RMM or remote-support product, and released under the MIT License. There is no open core and no paid tier: multi-tenancy, roles, single sign-on and the audit log are in the one edition. Its first goal is to replace Datto RMM and Kaseya on the owner's own fleet of Windows 10 and 11 machines. Its second is to be the RMM a Windows sysadmin can host, audit and trust (D-29). |
| D-2 | **Two binaries and one database.** One server (`ownrmm-server`), one agent (`ownrmm-agent`), a static web console, and PostgreSQL 18 as the only stateful dependency. No Redis, NATS, Celery or other broker, and no Node process in production. |
| D-3 | **The server is Rust, one binary:** axum, tokio, sqlx and rustls, in a Cargo workspace of seven small crates (`ownrmm-proto`, `ownrmm-policy`, `ownrmm-db`, `ownrmm-server`, `ownrmm-agent-core`, `ownrmm-agent`, `ownrmm-cli`), so that each crate is one session's track and the compiler enforces the boundaries. |
| D-4 | **PostgreSQL 18 alone, through sqlx.** Queries are checked against the schema at compile time, with the offline metadata committed. Migrations are forward-only and expand-and-contract. The database has separate owner, web and migration roles, with tables in schema `app`. Jobs are a queue in the database (`FOR UPDATE SKIP LOCKED`), woken by `LISTEN`/`NOTIFY`. |
| D-5 | **Multi-tenant from the first migration.** Tenant, then site, then device. Every tenant-owned table carries `tenant_id` and references its parents through composite `(tenant_id, id)` foreign keys, so the database itself refuses to link one tenant's device to another tenant's policy or script. Every operator request resolves to a `TenantScope`, or to an explicit super-admin view, before any query runs. |
| D-6 | **Policy cascades, with provenance.** Global default, then tenant, then site, then ring or tag, then one device. The server compiles the effective policy for each device as a versioned, deterministic document that records which level set each value, and sends that document to the agent. |
| D-7 | **Four roles.** `super_admin` (every tenant, the global library, server settings), `tenant_admin` (everything inside assigned tenants), `technician` (see devices, run approved scripts, approve patches, start RustDesk, and open a shell where allowed), and `auditor` (read-only: compliance, patch state, inventory and the audit log). A technician may also reboot a machine and run RustDesk's verified installer (Q-25), and an auditor does not read script output (Q-32). There are no custom roles (Q-138). |
| D-8 | **The console is static.** SvelteKit 3, Svelte 5, strict TypeScript 6 and Tailwind CSS 4, built with `@sveltejs/adapter-static`. Dark and light themes. A strict Content-Security-Policy (`script-src 'self'`, no inline script or style), no CDN, no third-party font and no analytics. WCAG 2.2 AA, checked by Playwright with axe-core. The public site in `site/` is prerendered and ships no JavaScript. |
| D-9 | **One agent codebase, with the operating system behind traits.** Windows 10, 11 and Server (D-26) are the only supported systems, and no macOS or Linux agent is planned (Q-138). The traits stay: they keep `unsafe` and Windows calls in one place, and let the simulated driver test the agent on the Mac and Linux machines OwnRMM is developed on. The agent reports what a machine can do (`conpty`, `defender_modern`, `security_center2`, `wua_com`, `ps_version`, `bitlocker`, `tpm`), and a policy that does not apply to a machine is marked not applicable, never an error. |
| D-10 | **The agent's transport is its own.** rustls with TLS 1.3 and root certificates compiled in, never the operating system's TLS stack or trust store, so the agent speaks the same TLS on every operating system and does not depend on what each machine's store holds. The server's key can be pinned. The channel is a WebSocket on port 443, outbound only: the agent never listens. It keeps a local cache so it can work offline. |
| D-11 | **Every device has its own identity, and agents share no secret.** An administrator creates a short-lived enrollment token bound to one tenant and site, single-use or with a quota. The agent generates an Ed25519 key pair on the machine, keeps the private key readable by `SYSTEM` alone and protected with DPAPI on Windows (`0600 root:root` elsewhere), and enrolls with its public key and the token. Every later connection is an Ed25519 challenge-response over TLS. A stolen token cannot impersonate an enrolled machine, and a machine can be revoked at once. |
| D-12 | **Agent updates are signed offline.** An Ed25519 release key that is kept off every server signs each release manifest (`version`, `target_triple`, `sha256`, `min_version`). The agent has the public key compiled in. Its updater installs nothing else: the server cannot use it to replace the agent's program or its trusted keys. A script still runs as `SYSTEM`, so in default mode a compromised server can run privileged code and change the machine's files, and every endpoint it reached is treated as compromised. |
| D-13 | **Signed-script mode, on by default.** Every script a PC runs carries an operator's Ed25519 signature, which the agent verifies before running it, against keys it trusts independently of the server. The signature covers the exact script, target, parameters, limits and expiry, and cannot be replayed. One signature can cover a schedule or a trigger until an end date (Q-135). Operators sign with a tool on their own PC that shows what they are signing (Q-134). Every other way to run code is signed the same way or refused, so the interactive shell does not open in this mode (Q-133). The agent also refuses policy that weakens protection unless an operator signed it (Q-132). A new tenant starts in this mode, and whoever creates a tenant can choose to create it without, with step-up and a plain warning (Q-131). The guarantee holds only while the signing keys, the signing software and the endpoint are intact, and a compromised server can still stop service. |
| D-14 | **Operator sign-in and step-up.** Passkeys (WebAuthn), Argon2id passwords with TOTP, and, after 1.0, OpenID Connect (Google, Microsoft Entra, Authentik, Keycloak; Q-136). A high-risk action needs a fresh WebAuthn or TOTP proof made in the last five minutes: an ad-hoc script, an interactive terminal, relaxing a Defender policy, uninstalling an agent, and creating an enrollment token. Step-up also covers the further actions of Q-26. |
| D-15 | **An append-only audit log.** Every sign-in, enrollment, policy change, script run (with the script's SHA-256, its parameters, the exit code and a hash of the bounded output), terminal session, reboot and RustDesk launch is written to `audit_events`, hash-chained (`prev_hash` into `entry_hash`), with `UPDATE` and `DELETE` revoked from the server's database role. A parameter that a script declares as secret is recorded by name only (Q-29). |
| D-16 | **Split origins.** Agents reach a public hostname that forwards only `/v1/agent/*`, with strict rate limits and no sign-in page or admin route. Operators use a separate hostname. On the owner's host that hostname answers only on the tailnet; in the public release it is protected by D-14. The project's own site, `ownrmm.com`, is separate again. |
| D-17 | **Defender is desired state, not a script.** A typed, versioned policy covers real-time, behaviour, IOAV and script scanning, network protection, PUA protection, cloud-delivered protection with its block level and timeout, and every attack surface reduction rule (disabled, audit, block or warn, with per-rule exclusions). The agent audits Tamper Protection, alerts when signatures are more than 48 hours old, compares local exclusions with the policy's allowlist and raises a high-severity alert on any other, and re-checks and repairs drift every 15 to 60 minutes from its cached policy, connected or not. Network protection and PUA protection start in `audit` (Q-30), per-rule exclusions are stored and not applied until a supported local way is verified (Q-28), and a Windows Server is left alone until its primary antivirus is declared (Q-31). |
| D-18 | **Windows Update through the Windows Update Agent's COM interface.** Rings: `Canary` (+0 days), `Standard` (+7) and `Critical` (+14, or manual approval). Controls by category, per-KB approve, decline and hold, maintenance windows in the device's local time, and reboot policy (suppress, notify with snooze, or only inside a window), with a fleet-wide pending-reboot view. |
| D-19 | **RustDesk and backups are integrated, not rebuilt.** OwnRMM discovers each machine's RustDesk ID, service state and relay, checks the relay against the tenant's own, and offers a one-click `rustdesk://<id>` connect. It monitors Duplicati jobs locally, with no backup passphrase stored on the server. It builds no remote desktop of its own. After 1.0 it can install or repair RustDesk from an installer whose SHA-256 and Authenticode signature it has verified (`P10.7`), and check a Backblaze B2 bucket for freshness (`P11.5`). |
| D-20 | **Inventory, metrics and alerts.** Hardware and OS inventory including SMART health, BitLocker, installed software, services, network adapters, uptime, pending reboot and local administrators (with an alert on an unexpected new one). A 60-second heartbeat with CPU, memory and disk figures, kept for a bounded time. Alerts are deduplicated, suppressed while flapping, acknowledged, and routed per tenant by SMTP, JSON webhook, Discord, Slack, ntfy or Pushover. |
| D-21 | **Hosting.** The owner's instance runs on `ubuntu-vm` under that host's web platform contract, which wins where this file differs: Caddy in front, a sandboxed systemd unit with hard memory and CPU limits, the host's PostgreSQL 18 cluster, immutable releases switched by a `current` symlink under the deploy lock, and a place in the host's nightly backup and restore drill. Everyone else gets a Docker Compose kit (`ownrmm-server`, `postgres:18`, Caddy) with a `doctor.sh` preflight. |
| D-22 | **Windows builds are code-signed before broad deployment.** The agent executable and its MSI are Authenticode-signed in CI. Unsigned or test-signed builds are for lab machines only (Q-3). |
| D-23 | **1.0 is proven.** A server made deliberately hostile that cannot run its own code on a PC, replace its agent or weaken its protection (D-29); a load test of 500 concurrent agents for at least 30 minutes on the host, inside the unit's limits, with no dropped job and a survived reconnect storm (Q-136); an adversarial security audit; and a 30 to 60 day shadow run beside Datto RMM across the owner's fleet through a full Patch Tuesday cycle. Then Datto RMM and Kaseya are cancelled and `v1.0.0` is tagged. 2.0 is declared differently, when every 2.0 phase is ticked (D-27). |
| D-24 | **House engineering process.** `main` only: no branches, worktrees, pull requests or force-pushes. `origin` pushes to GitHub and Codeberg. No AI attribution anywhere, ever. Exact pinned toolchains and lockfiles. A two-tier local test gate. Contracts and specs land before the code built on them. Finished work moves out of this file. Third-party licenses are recorded in `licenses/`. |
| D-25 | **Measured, not assumed.** A claim that OwnRMM works on a version of Windows, holds 500 agents, or resists an attack rests on a test or a recorded measurement, with its command, machine and conditions written down. |
| D-26 | **No Windows 7, and a floor for Windows.** Decided by the owner on 2026-12-10: Windows 7 is out of the project entirely, because no Windows 7 machine moves over from Datto and the wider community does not need it. The supported versions are Windows 10 version 1809 and later, Windows 11, and Windows Server 2019 and later, all of which have ConPTY. The agent is built for `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`, with no 32-bit Windows build; ARM64 is unsupported until it has been tested on a real machine. |
| D-27 | **The road to 2.0 is short.** Decided by the owner on 2026-12-22 (Q-138), replacing the longer plan of 2026-12-11. After `v1.0.0` six releases follow in this order: Windows hardening (Phase 9), applications and upgrades (Phase 7), sysadmin tools and incident response (Phase 10), servers and backups (Phase 11), PowerShell, the API and integrations (Phase 12), and hardening OwnRMM itself (Phase 15). 2.0 is declared when each is ticked: feature-complete, unlike D-23, with each claim within it still measured (D-25). Phases and steps keep their numbers, and withdrawn ones are never reused. AI is an MCP server over the public API, used with a model the operator brings; OwnRMM hosts none and calls none on its own. What was cut is listed under [Not planned](docs/road-to-2.0.md#not-planned). |
| D-28 | **The agent's TLS crypto provider is aws-lc-rs.** Decided by the owner on 2026-12-13, from `P1.5a`'s builds of the agent with `aws-lc-rs` and with `ring` on every target in CI (R-2). rustls does the agent's TLS (D-10) with `aws-lc-rs` for its cryptography: it is the provider rustls builds with by default and the one with post-quantum key exchange, rustls has deprecated its `ring` provider, and on Windows x86-64 it is assembled from source, where a build of `ring` links objects that ship already assembled. It costs about 1 MB of executable and about twice the build time. `licenses/agent-dependencies.md` has every measurement. |
| D-29 | **Hacked server, safe fleet.** Decided by the owner on 2026-12-22 (Q-130). OwnRMM is for Windows sysadmins, and its first promise is containment: whoever takes over the server cannot run their own code on a managed PC, replace its agent or weaken its protection. The agent enforces this itself, with keys the server never holds: releases are signed offline (D-12), scripts are signed by an operator, policy that weakens protection is signed too (D-13), and what is escrowed after 1.0 is encrypted to keys only operators hold (Q-140). When a feature and this promise conflict, the promise wins or the feature is refused in signed-script mode. The claim is made in public only after the hostile-server tests of `P4.6` and `P4.7` pass, and always with its limits. |

## Known risks and fallbacks

Each risk has a step that checks it and a fallback if the check fails.

| ID | Risk | Checked at | Fallback |
| --- | --- | --- | --- |
| R-1 | Retired. D-26 excludes Windows 7. | P0.3 | There is no Windows 7 build and no workaround. |
| R-2 | The statically linked C runtime (CRT) or the TLS crypto provider fails on a target. | P1.5a, P1.6 | Build and run the agent with each of the two pinned providers on both architectures. Keep only one provider, and it must pass both the link check and the runtime-import check. If neither passes, block shipping and record the imports that failed. In production, do not rely on `graviola`, which needs processors from the AVX2 era or later, or on an unaudited alpha provider such as `rustls-rustcrypto`. `P1.5a` did the first half on 2026-12-13: both providers built for both architectures and ran on both, both passed the link check and the runtime-import check, and `aws-lc-rs` was kept (D-28). What is left is `P1.6`: the same on Windows 10 and 11 lab machines. |
| R-3 | Microsoft Defender or SmartScreen blocks the agent's build. | P1.6, P4.4 | Stop distributing the build. Record its digest and the detection. Verify its signature and provenance. Arrange a review by the antivirus vendor, with the owner's authorization, and retest on clean VMs. The agent never adds an exclusion for itself (DF-4). |
| R-4 | An authority other than OwnRMM controls a setting. | P2.2 | The agent reads the setting back. It leaves in place the state that the other owner, or an unknown owner, set, and an operator is notified when that state changes. Follow DF-39 to DF-41 before writing the setting again. |
| R-5 | An update leaves the agent unable to connect. | P4.5 | Stop the update ring. The agent recovers the previous program it kept locally (its predecessor), as PR-151 requires, and reports the failure. Before the ring resumes, a replacement with a higher version is proven on canary machines. This recovery path is proven by shipping a deliberately broken build to lab agents. |
| R-6 | The control plane is compromised, including through a compromise of the shared host. | P4.6, P4.7, P6.3 | Assume the attacker could run privileged commands on devices in the default mode (signed-script mode off). Isolate both origins, freeze work, follow the tested incident runbook, and re-establish trust out of band. In signed-script mode the PCs refuse the server's own code and weaker policy (`P4.6`, `P4.7`). Verify that matrix independently. |
| R-7 | TLS inspection, a proxy or a wrong clock stops the agent's TLS connection. | P1.5b, P1.6h | The agent keeps its current policy and writes the PR-109 diagnostics to its local log. Correct the clock, or ask the network administrator for an exception for the agent hostname. Retest both pins before a certificate renewal. Never turn off certificate verification. |
| R-8 | The Windows Update Agent hangs or returns partial results. | P3.1c | Stop scheduling, request cancellation, record outcomes that are unknown, and keep heartbeats going. Wait for the operation to complete, reconcile the revisions by rescanning, and retry only the eligible revisions that are still missing. |
| R-9 | OwnRMM exceeds the shared host's limits. | P6.1 | Stop the load and check that the neighbouring sites are unharmed. Record the ceiling reached and the resource that limited it, tune within Q-4 and Q-15, and repeat. A missed target blocks the release. Escalate to the owner any change of host or of limits. |
| R-10 | The audit history is rewritten or truncated. | P1.9b, P6.3 | Compare the full set of chain heads and lengths with the independent snapshot. If they differ, keep the server offline, preserve both copies, and try the last backup that matches. Treat the entries after the last anchor as uncertain. |
| R-11 | **The project is too large.** | Every phase | Each phase ends in something that runs and is useful by itself. The Phase 1 slice already replaces the commonest daily use of an RMM. On 2026-12-22 the plan after 1.0 was cut from 45 steps to 30, and a new step must meet the test under [Why somebody would choose it](#why-somebody-would-choose-it). |
| R-12 | Agents already in the fleet cannot speak a new safety extension of the protocol. | P1.4a, P4.5 | Disable the affected operation, and keep the transport and policy those agents can use. Test the signed upgrade path from the oldest peer still deployed. If an agent cannot be reached that way, arrange an authorized local recovery. |
| R-13 | A sealing key is missing, or the revocation history is incomplete. | P1.9b, P5.3, P6.3 | Keep the listeners and workers disabled. Recover the matching keys separately. If the history is incomplete, invalidate the access it affects and reconcile work by hand before reopening. Never generate a replacement key over existing data. |
| R-14 | The sealing key or the release key is compromised. | P4.5, P6.3 | Freeze the rollout. Rotate the exposed underlying secrets, not only the wrapping keys. Treat as untrusted every endpoint that could have accepted an unauthorized release. Recover from known-good media under the owner's control. |
| R-15 | A migration fails, or the host runs short of disk space. | P1.9c, P2.6a | Stop before cutover. Verify the incumbent release (the one still serving) and the reserve. Preserve the dumps and the audit log. Recover space only through verified retention. Rehearse the forward repair on the failing snapshot first. |
| R-16 | A step is too large for one session. | Every phase | Keep the step's integration test. Split out, as its own step, the first dependency that can be verified independently, and record what remains before switching tracks. |
| R-17 | Signing every script is so much trouble that people turn signed-script mode off. | P4.6s, P1.10 | Time the whole path, from writing a script to its first result, with somebody who did not build it. Fix the signing tool before weakening the default. Any change to the default is the owner's (Q-131). |

## Open questions

When a new design or operational question comes up, add a row with a sensible default, marked as a default, and keep moving unless it is an **Owner gate**. Use each default until the owner decides otherwise.

The settled `Q-n` decisions are in [docs/decisions.md](docs/decisions.md). Each settled answer is a decision: change one only with the owner's explicit approval. Only questions that are still open remain below.

**None is open.** A new one takes the next free number, in a table with the columns ID, Question, Answer and Needed by.

## Phase overview

- [x] **Phase 0 · Foundations.** The workspace and pinned toolchains (`P0.1`), CI on Linux, Windows and macOS (`P0.2`), the threat model and the protocol, multi-tenancy and Defender specs (`P0.4`), the wire types and signatures (`P0.5`), the tenant schema and audit log (`P0.6`), and the project site, live at https://ownrmm.com (`P0.7`). Closed on 2026-12-11; its completed steps are in `docs/build-history.md`.
- [ ] **Phase 1 · The core slice.** The server and its security baseline (`P1.1`, done), operators, sessions, roles and step-up with a password and TOTP (`P1.2a`, done), passkeys and managing operators (`P1.2b`), enrollment and the agent channel (`P1.3`), jobs and script runs (`P1.4`), the agent core (`P1.5`), the Windows agent (`P1.6`), the console (`P1.8`, done), the first deploy (`P1.9`), the lab walkthrough (`P1.10`) and the fixes the owner scheduled on 2026-12-22 (`P1.11` to `P1.15`, done). **`P1.9` meets the first usable milestone.**
- [x] **Phase 2 · Defender and alerting.** The policy engine (`P2.1`), Defender on Windows 10 and 11 (`P2.2`), third-party antivirus and the Defender handover (`P2.3`), offline enforcement (`P2.4`), the compliance matrix (`P2.5`), metrics, monitors and alerts (`P2.6`), and schedules and triggered remediations (`P2.7`). Closed on 2026-12-22; its completed steps are in `docs/build-history.md`.
- [ ] **Phase 3 · Windows Update.** The Windows Update Agent driver (`P3.1`), rings, approvals, windows and reboots (`P3.2`), and patch compliance with exports (`P3.3`).
- [ ] **Phase 4 · Containment, signed distribution and support.** The installer and code signing (`P4.4`), signed self-update (`P4.5`), signed scripts (`P4.6`), the protection floor (`P4.7`), the interactive shell (`P4.3`), the RustDesk bridge (`P4.1`) and backup monitors (`P4.2`).
- [ ] **Phase 5 · The public kit.** The Docker Compose kit (`P5.3`) and the documentation site (`P5.5`). It is built while the owner's own PCs run beside Datto RMM (Q-137).
- [ ] **Phase 6 · Proof and 1.0.** The load and resilience proof (`P6.1`), the security audit (`P6.2`), backups, a restore drill and observability (`P6.3`), the shadow run (`P6.4`), and decommissioning the old tools and `v1.0.0` (`P6.5`).

Phases 3 and 4 may go ahead while Phase 1 is open (Q-114): a step there does not wait for `P1.6`, `P1.9` or `P1.10`, even where its `Depends on:` names one. Those checks must still pass before 1.0, and Phase 1 stays unchecked until they do. The other dependencies that steps name still apply. Phase 6 starts after Phases 1 to 4, and does not wait for Phase 5: the owner's own PCs come first (Q-137). Phase 5 starts once the shadow run has begun (`P6.4b`), and must be finished before `v1.0.0` (`P6.5b`).

**The [road to 2.0](#road-to-20)** (D-27) ships in this order after `v1.0.0`. The numbers are the old ones, so they are out of order.

- [ ] **1.1 · Phase 9 · Windows hardening.** escrow that the server cannot open (`P9.6`), BitLocker and recovery keys (`P9.1`), local administrator passwords (`P9.2`), firewall, screen lock, USB and SMBv1 (`P9.3`), a CIS baseline (`P9.4`) and evidence exports (`P9.5`).
- [ ] **1.2 · Phase 7 · Applications and upgrades.** Packages (`P7.1`), third-party patching (`P7.2`), vulnerabilities (`P7.3`) and Windows upgrades (`P7.4`).
- [ ] **1.3 · Phase 10 · Sysadmin tools and incident response.** Background tools (`P10.1`), custom fields and saved filters (`P10.2`), incident response (`P10.4`) and RustDesk repair (`P10.7`).
- [ ] **1.4 · Phase 11 · Servers and backups.** Windows Server roles (`P11.3`), more backup monitors (`P11.4`) and Backblaze B2 (`P11.5`).
- [ ] **1.5 · Phase 12 · PowerShell, API and integrations.** The API and PowerShell module (`P12.1`), the security event stream (`P12.5`), Zammad (`P12.4`), policy as code (`P12.2`), the script library (`P12.7`), an MCP server (`P12.3`) and single sign-on (`P5.4`).
- [ ] **1.6 · Phase 15 · Hardening OwnRMM itself.** Passkey-signed commands (`P15.3`), an uninstall that needs a code (`P15.5`) and the second security review (`P15.4`).
- [ ] **2.0 · Phase 17.** The 2,500-device proof (`P17.2`) and `v2.0.0` (`P17.1`).

## Parallel execution tracks

OwnRMM is built by **at most three sessions at once** (Q-14), in one checkout on `main`. Tracks are file ownership: while two sessions run, each stays inside its own paths. A session may hold more than one track, one after the other.

| Track | Owned paths | Work |
| --- | --- | --- |
| **Track P · Contracts and policy** | `crates/ownrmm-proto/`, `crates/ownrmm-policy/`, `docs/spec/`, `web/src/lib/api/` (generated) | The wire types, signatures, manifests, the policy cascade and diff, and the specs. **Single writer:** one session at a time. |
| **Track D · Data** | `crates/ownrmm-db/` (with its `migrations/`), `.sqlx/`, `docs/schema.md` | The schema, tenant-scoped queries and the audit log. **Single writer.** |
| **Track S · Server** | `crates/ownrmm-server/`, `crates/ownrmm-cli/`, `docs/security.md` | The HTTP API, the agent channel, sign-in, the scheduler, alerts, the operator tool and the signing tool. |
| **Track A · Agent** | `crates/ownrmm-agent-core/`, `crates/ownrmm-agent/`, `installer/` | The agent's loop, transport and cache, each operating system's backend, and the installers. |
| **Track W · Web** | `web/` except `web/src/lib/api/`, `site/`, `docs/design.md` and `docs/brand/` | The console, its design kit and browser tests, and the public site. |
| **Track O · Ops** | `deploy/`, `.github/`, `scripts/`, `licenses/`, the root manifests and lockfiles, other docs and runbooks | CI, deploy scripts, units, Caddy, the Docker kit, load tests and the license ledger. |

**Reading a step.** A step's `Spec:` line names the rules it is built from. `TM-n` are the numbered controls in the [threat model](docs/spec/threat-model.md)'s table, `PR-n` the rules of the [protocol](docs/spec/protocol.md), `MT-n` the rules of [multi-tenancy](docs/spec/multi-tenancy.md), `DF-n` the rules of the [Defender baseline](docs/spec/defender-baseline.md) and `OA-n` the rules of [operator accounts](docs/spec/operator-accounts.md); search for an identifier to find the rule and the test that proves it. Each rule a step cites brings with it the proof that the rule names. `Touches:` names the areas of code the step changes, including the tests beside them, and `Files:` names exact paths. Every step also inherits the checks below.

- A session works on one unchecked step. Steps come in families. A step whose ID ends in a letter (`P1.3a`, `P1.3b`) is a child: a piece that can be built and verified on its own. The step with the same ID and no letter (`P1.3`) is the family's integration step. It checks that the children work together, and it cannot be ticked until every child is ticked. At the start of each session, read **Now**, these track rules, the step you will work on and its integration step, the rules the step cites, and the existing tests in its scope. When a prerequisite closes, record its ID as closed in the next step that depends on it, so that nobody has to look it up in `docs/build-history.md`. The P1.2 family is the one exception to the naming: it has no unsuffixed `P1.2` step. `P1.2a` is already closed, and the rest of the family ends at `P1.2b`, which is its integration step. In every other family the unsuffixed ID is kept for the integration step. A criterion that lists a range or a checklist of cases stays unticked until every case passes.
- When a step names more than one track, or repeats a case (for example on several platforms), plan it as numbered sessions listed under the step in dependency order. Each session takes one contract, one persistence change, one consumer, one monitor, one platform or one lab cohort. The step's own proof still has to pass at the end. Each such session inherits its step's `Spec:` line, owner gates and prerequisites. An owner-gated action is approved on its own, when a session reaches it. Each session tests through the public entry point of the layer it changes, and includes a fixture that must be rejected. Merge the reviewed specifications and wire types first, then the schema, then the consumers. For a new table, one session reserves Tracks P and D together and lands the four required files in one commit ([database manual](crates/ownrmm-db/AGENTS.md#database-and-tenancy-invariants)). No consumer of the table starts in parallel until that commit lands.
- Every new route inherits TM-22 to TM-27, TM-32, TM-34, TM-51 and MT-64 to MT-80, MT-95 to MT-98, and a route for operators or their credentials also OA-70 to OA-77. Its tests go through real sockets, use the production roles, and include a request for a foreign tenant. Every table a step adds or changes inherits TM-29 to TM-32 and MT-9 to MT-13. Every change to the agent channel inherits TM-5, TM-10, TM-19, TM-52 and PR-10 to PR-26, PR-53, PR-120 to PR-124, PR-149. Its tests pair old and new peers in both directions: an old agent with a new server, and a new agent with an old server. Every launcher (code that starts a process) inherits TM-15 to TM-18, TM-39, TM-40, TM-45, TM-49, TM-50 and PR-135, PR-144, PR-147, PR-150, PR-152 where they apply, and joins `P4.6`'s list of execution paths: in signed-script mode it is signed or refused (D-29). Every dependency change inherits TM-43 to TM-45. If a rule a step needs is missing, add it to the spec first, as `AGENTS.md` section 8 says.
- **Windows lab + CI** means CI's Windows job plus disposable Windows 10, Windows 11 and Windows Server 2019 or later VMs for operating-system behaviour, unless a check is specific to one operating system. Log the build, the architecture, the commands, the expected and observed values, the snapshot reset and the test counts. A claim that Windows 10 1809 is supported (the oldest version) needs a run on a Windows 10 1809 client. Server 2019 is a separate system and does not stand in for it. ARM64 stays unsupported until there is evidence for D-26. A check of sleep or hardware that needs a native machine, when no suitable VM exists, stays unticked. Changes to any other host need their own approvals.
- Steps that change the console inherit P1.8's checks of accessibility, both themes, keyboard use, the Content-Security-Policy, and running against a real server. Tests of an external integration use receivers the test controls and synthetic fixtures. A test criterion never justifies contacting a real recipient, enrolling a device that is not a lab machine, or publishing anything.
- **Scheduling.** A session reserves every track its step names and releases them when its commit lands. Changes to manifests land one at a time, before the parallel sessions that use them start. Never run an integration step at the same time as any of its unfinished children. A step that checks the generated API types also reserves Track W, so that the check runs against a console checkout no other session is changing.

**Collision and hardware rules for simultaneous sessions:**

1. **Single-writer shared files.** Only one session at a time edits `crates/ownrmm-proto/`, `crates/ownrmm-db/migrations/`, the routing and wiring in `crates/ownrmm-server/src/`, the root `Cargo.toml` and `Cargo.lock`, or `web/package.json` and its lockfile. Before a parallel wave where multiple Rust tracks need new crates (such as Wave 3's `P0.5` and `P0.6`), the coordinating session lands one small dependency-pinning commit to `Cargo.toml`, `Cargo.lock` and `licenses/` first so parallel tracks do not contend on those files mid-wave.
2. **Explicit staging and a late `BUILD.md` edit.** Never run `git add -A` in the shared checkout. Edit `BUILD.md` only right before committing, and stage explicit paths (`git commit -- <paths>`). When parallel tracks are active, serialize commits to shared files (`BUILD.md`, manifests, lockfiles) and pushes through one session at a time (or the coordinating session).
3. **Safe sync before push, never force or autostash.** Never run `git stash` or `git pull --rebase --autostash` while another session is active: stashing hides another session's in-progress files from its compiler or test runner. Because `git pull --rebase` refuses a dirty tracked working tree even when `origin/main` has not moved, run `git fetch origin` first; if `git merge-base --is-ancestor origin/main HEAD` succeeds (the normal single-checkout case), run `git push origin main` directly without rebasing. If `origin/main` has diverged, wait for a clean working tree (at a wave boundary) before running `git pull --rebase origin main`. A conflict in a file outside your track means a track rule was broken: stop and report it.
4. **One heavy run at a time on this Mac.** Check `pgrep -fl 'playwright|cargo|rustc'` and the load average before starting Playwright, a release build of the whole workspace, or a load test.
5. **Generated files are regenerated, never hand-edited:** the API's TypeScript types and sqlx's offline metadata (`.sqlx/`).
6. **One lab machine, one session.** A session that is testing on a lab virtual machine says which under **In progress**, and resets it to its snapshot when done. The dedicated Windows 11 Enterprise build VM keeps its compiler and cache between native test runs (Q-21). Clean-machine proofs use the four compiler-free VMs.
7. **One deploy at a time,** by the coordinating session, inside the host deploy lock and within Q-7. Get separate approval for every action outside that grant.

---

## 1.0 release checklist

- [ ] A Windows 10, Windows 11 and Windows Server machine each enroll with one command, appear in the console with full inventory, and stay connected through reboots, sleep and a change of network (Phase 1).
- [ ] No two agents share a secret; an enrolled machine cannot be impersonated with a token; a revoked machine is cut off at once (`P1.3`, D-11).
- [ ] Tenant isolation is enforced by the database and proven by a test that tries every cross-tenant link and read; each of the four roles sees and does exactly what the permission table says (`P0.6`, `P1.2a`, D-5, D-7).
- [ ] Defender policy is enforced and its drift repaired with the server unreachable; an exclusion outside policy raises an alert; a setting owned by something else is reported and not fought (Phase 2, D-17).
- [ ] Windows updates install by ring, inside maintenance windows, with the reboot behaviour policy promises, on Windows 10, 11 and Server (Phase 3, D-18).
- [ ] Signed scripts run with live output, schedules and triggers; a shell opens on every supported system in a tenant without signed-script mode, and in no other; every high-risk action demands step-up on the server (`P1.4`, `P2.7`, `P4.3`, D-14).
- [ ] RustDesk connects in one click and is checked against the tenant's relay; Duplicati health is reported with no backup secret on the server (`P4.1`, `P4.2`, D-19).
- [ ] The agent and its installer are code-signed; an update is accepted only when the offline release key signed it, and a broken update rolls itself back (`P4.4`, `P4.5`, D-12, D-22).
- [ ] **A server that the tests have deliberately made malicious cannot run its own code on a PC, replace its agent, or weaken its Defender, update or reboot policy, in a tenant created with the defaults (`P4.5`, `P4.6`, `P4.7`, D-13, D-29).**
- [ ] Somebody who did not build it can create a tenant key, sign a script and see its result by following the guide (`P4.6s`, `P5.5`).
- [ ] The audit log is append-only, its chain verifies end to end after a restore, and its head is anchored off the host (`P0.6`, `P6.3`, D-15).
- [ ] The console passes WCAG 2.2 AA in both themes, enforces a strict Content-Security-Policy and makes no third-party request; the agent endpoint serves no operator route (`P1.1`, `P1.8`, D-8, D-16).
- [ ] The Docker Compose kit brings up a working instance on a clean machine, and the self-hosting guide matches it (`P5.3`).
- [ ] 500 agents are held for 30 minutes inside the unit's limits with no lost job, and a reconnect storm is survived, by measurement (`P6.1`, D-23, D-25).
- [ ] A security audit is on record with every finding fixed or accepted by the owner, and says plainly that no independent outside review was made unless one was (Q-139); backups are verified by a restore drill; `licenses/` matches what is shipped (`P6.2`, `P6.3`).
- [ ] The shadow run is complete, Datto RMM and Kaseya are cancelled, CI passes on `main`, and `v1.0.0` is tagged with the owner's approval (`P6.4`, `P6.5`).

---

## Phase 1 · The core slice

A machine enrolls, appears in the console, and runs a script while an operator watches. This phase ends at the first usable milestone. Everything is built. What is left needs a physical Windows PC (sleep, hibernate and Windows Hello) or somebody to follow the guide. The evidence and notes of the steps below were moved to `docs/build-history.md` on 2026-12-22, and `docs/security.md` states what the finished ones enforce.

- [ ] **P1.2i · Sign in and confirm with passkeys** · Track S · Depends on: P1.2k (closed), P1.2x (closed), P1.2g (closed)
  - Spec: TM-22 to TM-25; MT-64 to MT-80, MT-95, MT-98; OA-41 to OA-59, OA-83, OA-90, OA-92; [security](docs/security.md). Touches: signin, session, routes.
  - [x] An operator can register a passkey and sign in with it (WebAuthn), and the server requires user verification. A passkey signs in by itself: it is something the operator has and something they are or know.
  - [x] A WebAuthn proof made in the last five minutes and bound to the session is accepted for each high-risk action (D-14), beside a TOTP code, and nothing else is.
  - [ ] A passkey sign-in uses the same session, refusal and throttling paths as a TOTP sign-in. The server rejects a proof replayed in another tab or for another action, a swapped user handle, and a wrong relying party (RP) or origin. Test a discoverable passkey in a browser, and Windows Hello on a Windows lab machine.
  - Remaining: Windows Hello verification on a Windows lab machine (`OA-92`, recording `authenticatorAttachment`, `transports`-free step-up and any unasked extension outputs against `OA-54`). Live browser discoverable-passkey setup, confirmation, sign-in, cross-tab/cross-purpose replay refusal, and `transports`-free passkey step-up (`authenticatorAttachment: "platform"`, `clientExtensionResults: {}`) are now proved in Chromium and Mobile Chrome CDP against `ownrmm-server` via `P1.8b` (`web/e2e/auth-server.e2e.ts`), with real passkey options and `__Host-ownrmm_ceremony` cookie verification across Firefox, WebKit and Mobile Safari.

- [ ] **P1.2b · Passkeys and operator integration** · Track S · Depends on: P1.2i, P1.2p (closed)
  - Spec: TM-22 to TM-25; MT-64 to MT-80, MT-95, MT-98; OA-70, OA-75, OA-76, OA-87, OA-91; [security](docs/security.md). Touches: tests/permissions, authz, security.
  - [x] Every existing MT-80 case is kept unchanged. The table-driven walk is extended to every method and path this step adds, with valid resources and both outcomes of each condition: unauthenticated, stale, fresh, wrong-session, wrong-role and foreign-tenant requests, with the exact audit entries and state changes each makes. Every open path is checked against an exact allowlist and its own authentication tests. Each sign-in and step-up path is in the audit log.
  - [x] The existing cases of the walk stay unchanged: this step adds cases and changes or removes none. Also test the exact set of open routes, and valid request bodies for every case MT-98 lists (each conditional outcome, named resource, role and proof case). If a new case is incompatible with the existing walk, leave the incompatibility open for the owner.
  - Remaining: P1.2i criterion 3's Windows Hello check on a Windows lab machine (server-side MT-80/MT-98 proofs and P1.8b live browser discoverable-passkey checks are complete).

- [ ] **P1.6h · Install and reconnect** · Track A · Depends on: P1.6f (closed), P1.6g (closed)
  - Spec: TM-9, TM-16, TM-39 to TM-41, TM-45, TM-49; PR-65 to PR-81, PR-133 to PR-141, PR-150; MT-13, MT-95. Verified on Windows lab machines and in CI. Touches: installer, service configuration.
  - [x] A scripted install takes the server's address and an enrollment token, and the agent enrolls. (The MSI comes at `P4.4`.)
  - [ ] The install receives the token through protected input. Inspect the logs and the processes' arguments for it. Reboot, sleep, hibernate where the machine supports it, move to another network, and reconnect behind a proxy. Interrupt an enrollment and repeat PR-133's checks. Compare the agent's idle use with the baseline recorded in P1.5.
  - Remaining: native-hardware Windows ACPI sleep and hibernate reconnect only (Hyper-V guest firmware on the Windows 10, Windows 11, and Windows Server 2019 lab VMs reports S0/S1/S2/S3/Hibernate/Hybrid Sleep/Fast Startup unsupported via `powercfg /a`; Hyper-V `Save-VM`/`Start-VM` suspend-resume and automated `PR-64`/`PR-146` wake-ping reconnect tests passed).

- [ ] **P1.6 · The Windows agent** · Track A, O · Depends on: P1.6h
  - Spec: TM-9, TM-16, TM-39 to TM-41, TM-45, TM-49; PR-65 to PR-81, PR-133 to PR-141, PR-150; MT-13, MT-95. Verified on Windows lab machines and in CI. Touches: CI, PE checks, lab matrix.
  - [x] The release build links the C runtime statically (`+crt-static`), and a CI check of the PE import table fails on any C runtime DLL (`vcruntime*.dll`, `ucrtbase.dll`, `msvcr*.dll`) (R-2).
  - [x] The agent is verified on lab machines running Windows 10, Windows 11 and Windows Server 2019 or later, as well as on CI's Windows runners. What Defender said about the unsigned build is recorded (R-3).
  - [x] For each supported operating system, record the result of the build, the install, the inventory, one harmless script, its audit record, recovery and the uninstall. List every variant that was not tested on the step's `Remaining:` line.
  - Remaining: `P1.6h` criterion 2's native-hardware Windows ACPI sleep and hibernate reconnect (blocks ticking top-level `P1.6`); untested OS/architecture variants: Windows 10 `1809` client (Windows Server 2019 is a separate OS and does not stand in for Windows 10 `1809` client), Windows Server 2022 and Windows Server 2025 clean lab VMs (beyond CI's `windows-latest` Windows Server 2025 runner), and Windows ARM64 real hardware (beyond CI's `windows-11-arm` runner; unsupported until verified on real hardware per `D-26`).

- [ ] **P1.9 · The first deploy** · Track O · Depends on: P1.9e (closed), P1.6, P1.8 (closed) · **Owner gate:** the hostnames and their DNS records (Q-2, Q-19), and any change to a shared service on the host (Q-7)
  - Spec: TM-12, TM-13, TM-28, TM-33, TM-34, TM-47, TM-48, TM-53, TM-56; PR-1 to PR-4, PR-118; MT-23, MT-40; [security](docs/security.md). Touches: deploy smoke, lab log.
  - [x] A lab Windows 11 machine and a lab Windows 10 machine enroll against the live endpoint over the public internet. To close this milestone, use the `P1.6` Windows agent and the console to see each machine's inventory, watch live output from a harmless diagnostic on each, and find the matching audit records. No production machine enrolls before `P6.4`.
  - Remaining: ticking the step waits on its `P1.6` dependency (`P1.6h` native-hardware ACPI sleep/hibernate). The two lab devices stay in the `Lab Verification` tenant as offline records (not revoked).

- [ ] **P1.10 · The lab walkthrough** · Track O · Depends on: P1.10b (closed) · **Owner gate:** inviting anyone outside the owner's own team to follow it (Q-43)
  - Spec: TM-8, TM-15, TM-24; PR-27 to PR-39; MT-80, MT-88. Touches: docs/community-priorities.md.
  - [ ] A fresh session that did not write the guide follows it the way a person would, through the console and the Windows desktop with computer use (Q-115). It uses a lab-only account and never the owner's own. An outside evaluator may follow it too, once the owner has approved inviting one (Q-43). Record elapsed time to first inventory on completion, where they needed help or stopped, whether they found the result after reopening the console, and the one missing capability they name. Keep incomplete attempts in the [walkthrough findings](docs/community-priorities.md#what-could-change-the-ranking). This criterion blocks nothing in Phases 2 to 4.
  - Note (owner, 2026-12-10): this was one criterion of `P1.9`, split out so that the first deploy and the first usable milestone do not wait on a person's time. Since 2026-12-22 a session can finish `P1.10` too (Q-115). Only lab machines enroll against the owner's instance (`AGENTS.md`, section 10), so an outside evaluator needs an instance of their own, and the first supported way to install one is `P5.3`'s kit.

## Phase 3 · Windows Update

- [ ] **P3.1 · The Windows Update Agent driver** · Track A · Depends on: P3.1c (closed)
  - Spec: TM-19, TM-45, TM-52; PR-65, PR-146, PR-149; MT-59, `docs/spec/patching.md` (P3.1a). Verified on Windows lab machines and in CI. Touches: Windows update integration.
  - [ ] The driver is verified on Windows 10, Windows 11 and Windows Server lab machines, including a failed install and a reboot in the middle of one.
  - [ ] Compare each revision's own result with the installed state after the reboot. A successful status for the whole batch cannot, alone, close an update. Outcomes that stay unresolved are recorded separately.
  - Note (from `P3.1c`): most of this ran already: a failed install, a service killed and a power cut in the middle of one, each settled by a search after the boot ([the lab matrix](docs/windows-lab-matrix.md), section 9). Left to do: the outcomes `observed`, for what OwnRMM did not install (`WU-34`); a restart in the middle of an install on Windows 10 and 11, not only on Server 2019; and an install that Windows rolls back by itself. Only a build with `lab-install` can install (`WU-4`; [the agent manual](crates/ownrmm-agent/AGENTS.md)).

- [ ] **P3.2a · Calculate eligibility** · Track P · Depends on: P3.1, P2.1 (closed)
  - Spec: TM-19, TM-23, TM-52, TM-54; PR-92 to PR-96, PR-146, PR-149; MT-63, MT-69, MT-95, `docs/spec/patching.md` (P3.1a). Touches: policy, time fixtures, patching spec.
  - [ ] Rings `Canary` (+0 days), `Standard` (+7) and `Critical` (+14, or manual approval) defer an update from its release date. Categories can be included or excluded, and a KB can be approved, declined or held at any level of the cascade.
  - [ ] Maintenance windows are in the device's local time, and a test shows they survive a daylight-saving change. Nothing installs outside a window unless an operator says so.
  - Note (from `P3.1c`): this step opens the door. `PatchPermission::from_policy` in `crates/ownrmm-agent-core/src/patch/work.rs` answers "nothing" for every policy, and the calls that install are compiled only with the feature `lab-install` (`crates/ownrmm-agent/src/os/windows/wua_work.rs`). When the policy can be read, both change, and `scripts/agent-cannot-install.sh` with its CI step goes. Do that last, after eligibility, windows and the hold of `WU-16` are there. The attention `repeated_failure` must then also end with a new approval (`WU-36`).
  - [ ] Tests cover missing release evidence, a hold and an approval that conflict, supersedence, windows that cross midnight, local times that are skipped or repeated, a change of time zone, and resume. A slot whose local time does not exist is skipped, and a repeated occurrence is used once. When eligibility is unknown, the update is deferred. Scoped overrides are written to the audit log.

- [ ] **P3.2b · Approve and distribute** · Track P, D, S, W · Depends on: P3.2a, P2.4
  - Spec: TM-19, TM-23, TM-52, TM-54; PR-92 to PR-96, PR-146, PR-149; MT-63, MT-69, MT-95, `docs/spec/patching.md` (P3.1a). Touches: approval schema, policy API, web rings.
  - [ ] A test takes every approval, hold, exception and reboot action through its row of the permission table. After a concurrent change, the server requires a fresh preview. Verify that the intended device gets the effective version and that a foreign device gets none.
  - Note (from `P3.1c`): an outcome does not say which policy allowed the install, and the agent forgets it once the server has confirmed it. Add an optional `policy_sha256` to the outcome in the report and in `device_patch_outcomes` here, before any policy can install (`WU-100`). The jobs *install now* and *restart* (`WU-92`, `WU-93`) had no step: the first belongs here and the second to `P3.2d`.

- [ ] **P3.2c · Prove notice isolation** · Track P, A · Depends on: P3.1a (closed)
  - Spec: TM-19, TM-23, TM-52, TM-54; PR-92 to PR-96, PR-146, PR-149; MT-63, MT-69, MT-95, `docs/spec/patching.md` (P3.1a). Verified on Windows lab machines and in CI. Touches: patching spec, os/windows notice.
  - [ ] The notice reaches each signed-in user. The service starts `ownrmm-agent` in notice mode in that user's session, handing it one pipe handle and nothing else, and it shows the policy's message with Snooze (up to the policy's limit) and Restart now. There is no port, no named pipe and no second executable (D-2). The notice process runs as the user, holds no key, and can do nothing but report the user's choice. The service treats what arrives on the pipe as untrusted input from that user: a fixed set of bounded messages, none of which can make the service start anything. This is tested with two users signed in, with a locked session, with no one signed in, and with a notice process replaced by one that sends malformed and oversized messages.
  - [ ] Prove the cross-session handoff before anything relies on it. Windows [forbids cross-session handle inheritance](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw). So the service must transfer one restricted handle after the notice process has started, and verify the transfer. No service handle is inherited, and there is no listener and no named pipe. Defer on failure.

- [ ] **P3.2d · Enforce reboot policy** · Track A · Depends on: P3.2b, P3.2c
  - Spec: TM-19, TM-23, TM-52, TM-54; PR-92 to PR-96, PR-146, PR-149; MT-63, MT-69, MT-95, `docs/spec/patching.md` (P3.1a). Verified on Windows lab machines and in CI. Touches: Windows patch and notice scheduler.
  - [ ] Reboot policy is one of suppress, notify with snooze, or only inside a window. A test shows a signed-in user is never rebooted without the notice the policy promises.
  - [ ] A test disconnects the agent after it receives the policy. The agent enforces the cached approvals, window and reboot limits, including through a restart. While the time is uncertain, it starts no newly approved work (P2.4).
  - [ ] Prove that devices under P6.4's observation-only policy neither install updates nor start reboots. Immediately before an install and before a restart, the agent checks the policy, the user sessions and the window again. Snoozes survive a reboot. Tests cover conflicting replies, a locked user, a newly connected user, a stale reply and a lost notice. The agent never catches up a missed reboot, and never interrupts a Windows Update Agent operation in progress when the window closes.
  - Note (from `P3.1c`): this step also builds the hold on Windows' own automatic updating (`WU-16`, `Q-119`), with its record and its removal by the uninstaller, and the check for battery power (`Q-127`). In the lab Windows planned no restart after an install through this interface, with the hold and without it (`patching.md`, section 16, item 1). The hold is still needed against what Windows installs by itself.
  - Note (from `P4.3a`): an open terminal counts as a running script for WU-39 and WU-41 (RT-38). `patching.md` should say so in one sentence when it is next edited.

- [ ] **P3.2 · Rings, approvals, windows and reboots** · Track A, S, W · Depends on: P3.2d, P2.6 (closed)
  - Spec: TM-19, TM-23, TM-52, TM-54; PR-92 to PR-96, PR-146, PR-149; MT-63, MT-69, MT-95, `docs/spec/patching.md` (P3.1a). Verified on Windows lab machines and in CI. Touches: availability events, patch UI and lab.
  - [ ] Planned patch maintenance can silence expected reboot-related availability notifications for the selected devices until the window ends. Their event history is kept. A lab test verifies that an unrelated security alert is still delivered, and that a device still unavailable after the window alerts again.
  - [ ] In each ring, test a normal install and an offline install from the notice to the signed-in user through to the verified state after the reboot. Confirm that the `suppress` policy never reboots.
  - Note (owner, 2026-12-11): the criterion for a notice the person at the desk can see was added because the agent runs as `SYSTEM` with no window, and no step built anything the person at the desk can see. Write how the notice mode is started and what the pipe carries into `docs/spec/patching.md` first.

- [ ] **P3.3a · Store scan evidence** · Track P, D, S · Depends on: P3.2
  - Spec: TM-24, TM-35, TM-36; PR-149; MT-80, MT-95, `docs/spec/patching.md` (P3.1a). Touches: patch history, scope queries, servicing data.
  - [ ] Verify the Microsoft lifecycle sources, each versioned and dated, by edition, build, entitlement and time. For a full rolling year, store each update's revision, its release evidence, its install, and each exception's actor and reason. Anything whose date is unknown stays outside the verified targets and remains visible.
  - Note (from `P3.1b`): a feature update is recognised by the classification `upgrades` (`WU-8`). None was on offer in the lab, so the first machine that is offered one confirms it. The history can start from `device_patch_reports` and `device_patch_outcomes` (`MT-158`); `patch_status` is still empty. The cumulative update of Windows never names the one it replaces (`WU-51`, `WU-112`), so this step decides how a skipped month ends.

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

## Phase 4 · Containment, signed distribution and support

The order is the owner's (2026-12-22): what keeps D-29's promise comes first. `P4.4` and `P4.5` make the agent something only the owner can replace, `P4.6` makes scripts something only an operator can sign, and `P4.7` stops the server from lowering a PC's protection. The shell, RustDesk and backups can be built beside them by another session.

- [ ] **P4.4a · Prove protected provisioning** · Track A, O · Depends on: P1.6 (open, waived by Q-114), P2.6f (closed)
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

- [ ] **P4.5a · Specify swap and recovery** · Track P · Depends on: P4.4b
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

- [ ] **P4.5 · Signed self-update** · Track O, S · Depends on: P4.5d, P4.4 · **Owner gate:** owner alone creates and uses the two production keys (Q-9, Q-27)
  - Spec: TM-14, TM-40, TM-42, TM-46, TM-55; PR-97 to PR-103, PR-130, PR-142, PR-149, PR-151; MT-95. Touches: docs/release-signing.md, release verification.
  - [ ] The key's creation, storage, backup and use are written in `docs/release-signing.md` and carried out by the owner.
  - [ ] The owner verifies that the build comes from the reviewed revision, compares it with an independent build before signing, and checks the Authenticode signature and timestamp on the final bytes and the exact manifest digest. Verify that actual release builds hold the Q-27 public keys and refuse development signatures. No production private key material enters this process.
  - Note (from `P0.5`): `ownrmm_proto::manifest` signs and verifies a manifest already, with the checks of PR-100 in order. `RELEASE_PUBLIC_KEYS` there is empty, so a build accepts no update until this step adds the owner's public keys (one to three, Q-27); the development key is trusted only with the `dev-release-key` feature, and CI must check that a release build of the agent does not enable it (PR-98).
  - Note (from `P0.4`): the manifest and the agent's checks are PR-97 to PR-103, PR-130 and PR-142. Two things are this step's to settle: how the owner knows that the file whose hash he signs was built from the source he reviewed (threat model, TM-46), and how the two release keys the owner decided on are made and kept apart (Q-27).

- [ ] **P4.6a · Define signed intent** · Track P · Depends on: P1.4 (closed)
  - Spec: TM-17, TM-18, TM-50, TM-52; PR-143, PR-144, PR-149, PR-152; MT-89, MT-95. Touches: protocol, canonical vectors.
  - [ ] The spec defines a signed intent that binds Q-10's trust provisioning, the signer, the device, the immutable script, the full execution parameters, the limits, freshness and cancellation. Review how an intent could be replayed across machines, key lists, schedules and restores. Any execution path without a verified equivalent is denied.
  - Note (from `P1.2r`): PR-152 now names the one source of freshness that does not depend on the server (time passed on the clock of PR-53 since the agent last verified something the independent signer signed) and the rollback of an endpoint that defeats anti-replay state. Close that case or state it as what remains.
  - [ ] The spec covers what becomes of a tenant that exists before the mode is built, a PC enrolled before its tenant had a root key, and a tenant created without the mode that wants it later. A PC that is not in the mode is counted and shown as such, never assumed to be protected.
  - Note (owner, 2026-12-22): the mode is the default for a new tenant (Q-131), so it has to work for a sysadmin on an ordinary day. This step depends on no other open step and can start now.

- [ ] **P4.6s · The signing tool** · Track P, S · Depends on: P4.6a
  - Spec: TM-17, TM-18, TM-50, TM-52; PR-143, PR-144, PR-152; MT-89. Touches: `ownrmm-cli`, signing requests in the API, console.
  - [ ] The operator prepares a script and its targets in the console. The tool on their own PC fetches the request, shows the whole script, the parameters, the limits, the end date and the targets, and signs only what it showed. It makes the operator's key and the tenant root key on that PC, as Q-10 decides, and never sends either.
  - [ ] The tool believes nothing the server says about what it is signing. The spec states how it knows which PC a name stands for. A server that shows one script and sends another, swaps a target, hides a parameter or adds a PC is caught by the tool or refused by the agent. Each case is a test.
  - [ ] Text from the server cannot draw over what the tool shows: control characters, bidirectional text and very long lines are made visible.
  - [ ] It runs on Windows 10 and 11 with nothing else installed. Somebody who did not build it signs a script and sees its result by following the guide, and the time is recorded (R-17).
  - [ ] The guide says how to back up a key, add a second operator, replace a lost key, and what can no longer be done when the tenant root key is lost.

- [ ] **P4.6b · Provision and revoke trust** · Track A, S · Depends on: P4.6a, P4.6s, P4.4b
  - Spec: TM-17, TM-18, TM-50, TM-52; PR-143, PR-144, PR-149, PR-152; MT-89, MT-95. Verified on Windows lab machines and in CI. Touches: CLI, installer, agent trust store.
  - [ ] The mode is a one-way ratchet from the server's side (PR-143). Leaving it, or replacing the tenant root key, takes one of two things. One is a statement signed by the tenant root key under a purpose of its own, bound to that device and to a sequence number so it cannot be replayed. The other is an administrator's action on the machine itself. The root key and the mode are kept in the agent's configuration, writable only by `SYSTEM` and Administrators, with inherited permissions removed. Tested: a test server that sends every frame and policy it can still leaves the agent in the mode.
  - [ ] Trust is provisioned on the machine itself before its first contact with the server. Test an expired, a reordered and a revoked key list, a loss of trustworthy time, a reinstall and a stale cache. The agent rejects any rollback to a weaker configuration.
  - [ ] The signing tool, not the console, gives the operator the tenant root key's fingerprint for the install. An install that names neither a root key nor the choice to go without one stops and says so. A server that hands out an install command without the root key is caught.

- [ ] **P4.6c · Verify before spawn** · Track A, S · Depends on: P4.6b, P4.6s
  - Spec: TM-17, TM-18, TM-50, TM-52; PR-143, PR-144, PR-149, PR-152; MT-89, MT-95. Verified on Windows lab machines and in CI. Touches: agent dispatcher, CLI signer, scheduler.
  - [ ] A tenant can require that every script carry an operator's Ed25519 signature. The agent verifies it against keys it trusts independently of the server (Q-10) and refuses anything else, an ad-hoc script included.
  - [ ] With the mode on, a test server that tries to run an unsigned or altered script on an endpoint fails.
  - [ ] Alter each bound field on its own, one at a time. Test a repeat after a restart of the agent and after a restart of the server, stale trust, and automatic jobs.

- [ ] **P4.6d · Sign a schedule once** · Track P, S, A · Depends on: P4.6c, P2.7 (closed)
  - Spec: TM-17, TM-18, TM-50, TM-52; PR-143, PR-144, PR-149, PR-152; MT-89, MT-146 to MT-156. Verified on Windows lab machines and in CI. Touches: rules, agent dispatcher, signing tool.
  - [ ] One signature covers one version of one script, its parameters, its targets, its times or its trigger, how often it may run, and an end date (Q-135). The agent checks each run against it. A run outside those times, after the end date or more often than allowed is refused, whatever the server says.
  - [ ] The spec says what the agent can know by itself about a trigger. An alert or an enrollment is the server's word, so the signature's own limit on how often a script may run is what bounds a server that invents one.
  - [ ] The console warns before a signature ends, and a rule whose signature has ended stops and raises an alert. Tests cover daylight saving, a clock the agent does not trust, a PC that was off, and a rule changed after it was signed.

- [ ] **P4.6 · Signed scripts by default** · Track A, S, W · Depends on: P4.6c, P4.6d, P4.5
  - Spec: TM-17, TM-18, TM-50, TM-52; PR-143, PR-144, PR-149, PR-152; MT-89, MT-95. Verified on Windows lab machines and in CI. Touches: execution matrix, web, agent integration.
  - [ ] A new tenant is in the mode unless its creator chooses otherwise, with step-up, a plain warning and an audit entry. The console leads the first operator through making the tenant root key and signing a first script.
  - [ ] MT-156 changes from refusing rules in such a tenant to requiring `P4.6d`'s signature. What writes `signed_script_mode` holds the tenant's row exclusively. A test sets off each of the three triggers and counts the jobs made, and shows what becomes of unsigned jobs that were queued before the mode was set.
  - [ ] List every path by which the agent starts a process, including repair and terminal input. On each path, show that a hostile server is refused, that a correctly signed request runs, and that revocation is enforced. Count the processes actually launched. PR-152 bars a terminal that is authorized only when it opens.
  - [ ] The interactive shell is refused by the server and by the agent (Q-133). `P4.1`, `P4.3` and every later step that starts a process add their paths to this list when they land.

- [ ] **P4.7a · Specify the protection floor** · Track P · Depends on: P4.6a, P2.4 (closed)
  - Spec: TM-17 to TM-21, TM-52, TM-54; PR-92 to PR-96, PR-143, PR-146, PR-149, PR-152; DF-39 to DF-50; `docs/spec/patching.md`. Touches: protocol, threat model, Defender and patching specs.
  - [ ] The threat model says today that a server that has been taken over can still turn Defender off by policy, decline updates and reboot machines (section 6, item 3). The spec closes that for a tenant in signed-script mode (Q-132), and items 1 and 3 and the attacker table are rewritten to say what is left.
  - [ ] Every policy value the agent accepts is listed as one of three: it can weaken protection, it cannot, or it depends on what is in force. Turning a protection off, moving a rule from block to audit, adding an exclusion, switching to observation only, declining or holding an update, widening a reboot limit and removing the agent all weaken. A value nobody has classified counts as weakening.
  - [ ] The spec settles what a PC compares with when it has just enrolled, was off for months, lost its cache, moved to another site or ring, or was restored from a snapshot. It says how a signed exception ends, and that raising protection never needs a signature.
  - Note: the server can always withhold. Holding back a policy, an update or an approval is not something a signature can stop, and the spec says so. The console and the off-host check are what notice it.

- [ ] **P4.7b · Refuse unsigned weakening** · Track P, A · Depends on: P4.7a, P4.6c, P3.2d
  - Spec: as `P4.7a`. Verified on Windows lab machines and in CI. Touches: `ownrmm-policy`, agent policy cache, Defender and update drivers.
  - [ ] The agent keeps its floor where only `SYSTEM` and Administrators can write, and compares every policy with it before anything is applied. A policy that weakens protection without a valid signature is refused whole. The last good policy stays in force, online or offline, and the refusal is reported and written to the Windows event log.
  - [ ] Each value on `P4.7a`'s list is lowered on its own, through every level of the cascade, by a removed policy and by a move between sites and rings. Tests cover a replayed signature, one for another PC, an expired one, and a restart in the middle.

- [ ] **P4.7 · The protection floor** · Track S, W, A · Depends on: P4.7b, P4.6
  - Spec: as `P4.7a`. Verified on Windows lab machines and in CI. Touches: policy editor, signing tool, hostile test server.
  - [ ] When a change in the console weakens protection, the operator sees which PCs and which settings, and the signing tool asks for a signature before anything is sent. A change that only strengthens needs none.
  - [ ] **The hostile-server proof.** One test server, given the database, the server's keys and every frame type, tries on Windows 10, Windows 11 and Windows Server to run code, open a shell, replace the agent, turn off each protection, add an exclusion, decline an update, force a reboot and remove the agent. Every attempt fails and is reported. The result is a dated table in `docs/`, and `P6.2` repeats it.
  - [ ] Only after that do the README and the site state the promise of D-29, with its limits beside it.

- [ ] **P4.3b · Contain terminal processes** · Track A · Depends on: P4.3a (closed), P1.6 (open, waived by Q-114)
  - Spec: [terminal.md](docs/spec/terminal.md) (section 12 names each step's rules), PR-196 to PR-199, MT-159 to MT-162, TM-58, TM-59; TM-16 to TM-18, TM-23, TM-26, TM-27, TM-49, TM-51; PR-149, PR-152; MT-80, MT-95. Verified on Windows lab machines and in CI. Touches: PTY trait and os/windows.
  - [ ] The agent runs terminals through ConPTY on every supported Windows (D-26). ConPTY sits behind a trait, so that tests can stand in for it.
  - [ ] Test a disconnect under heavy output, a resize, a timeout, and a stop of the agent service. In each case, verify that the whole process tree in the job ends, its handles close, and input cannot reconnect to another session.
  - Note (from `P4.3a`): `terminal.md`, section 11, lists what the lab answers first. This step adds the `terminal.*` frames to `AgentFrame` and `ServerFrame` with the arms on both sides, because both match without a default arm, so it needs Tracks P, S and A in one commit. The agent may announce `terminal.v1`; the server must not before `P4.3c` (RT-45). The agent's loop waits up to 30 seconds for Defender today, which RT-30 does not allow while a terminal is open: plan that as a part of its own.

- [ ] **P4.3c · Enforce the session lease** · Track D, S · Depends on: P4.3b
  - Spec: [terminal.md](docs/spec/terminal.md) (section 12 names each step's rules), PR-196 to PR-199, MT-159 to MT-162, TM-58, TM-59; TM-16 to TM-18, TM-23, TM-26, TM-27, TM-49, TM-51; PR-149, PR-152; MT-80, MT-95. Touches: terminal routes, session and audit.
  - [ ] Opening a terminal session requires the role that allows it and a fresh step-up. A session has an idle timeout and a hard maximum length. It ends when the operator's sign-in session ends. It is recorded in the audit log as Q-11 decides.
  - [ ] Verify that terminals are off by default for technicians, and that turning them on in the tenant's settings requires proof and writes an audit entry. Test each way a session must end: terminals disabled, the operator's role lost, the device archived, sign-out, an abandoned browser tab, and a server restart. Count the open and end records in the audit log. Reject any reuse of an ended session, and deliver none of its buffered input or output.
  - Note (from `P4.3a`), still to build here: a tenant-owned table `terminals` (MT-160), one cross-tenant function (MT-161), an entry point of the access layer that judges input without the proof's age (MT-159, item 5), and the browser's frames of RT-43 in `api.rs`. `restore quarantine-db` and `restore release` each gain a line (MT-160, item 5).
  - Note (from `P4.3a`): **the switch for technicians' terminals is still to build.** No route writes it yet (MT-162).
  - Note (from `P4.3a`): **a server that regains its active role takes a new presence epoch** (MT-160, item 4). Today one that gets its fence back after another server took the epoch keeps its old one. This was read in the code and not tested.

- [ ] **P4.3 · The interactive shell** · Track W · Depends on: P4.3c, P1.8 (closed)
  - Spec: [terminal.md](docs/spec/terminal.md) (section 12 names each step's rules), PR-196 to PR-199, MT-159 to MT-162, TM-58, TM-59; TM-16 to TM-18, TM-23, TM-26, TM-27, TM-49, TM-51; PR-149, PR-152; MT-80, MT-95. Touches: web terminal, design and e2e.
  - [ ] The browser terminal works under the strict Content-Security-Policy (Q-13), and can be used by keyboard and with a screen reader.
  - [ ] Follow Q-13 first: try xterm.js under the policy before writing a terminal. Using the keyboard and a screen reader, enter and leave the terminal, send a command, and hear its output and a disconnection. The terminal ignores control sequences that ask it to navigate elsewhere or to use the clipboard. The tests include a live Windows lab machine as the endpoint.
  - Note (from `P0.4`): in a tenant with signed-script mode, a terminal the server opens is code the server runs. The shell is refused there, by the server and by the agent (Q-133, RT-4).
  - Note (owner, 2026-12-22, Q-133): signed-script mode is now the default, so this shell opens only in a tenant that was created without it. The console says why and points to a signed script or RustDesk. No signed shell is planned.

- [ ] **P4.1a · Observe the relay** · Track P, A, S · Depends on: P1.6 (open, waived by Q-114), P2.6 (closed)
  - Spec: TM-18, TM-23, TM-24, TM-38; PR-149, PR-152; MT-69, MT-95. Verified on Windows lab machines and in CI. Touches: Windows inventory, relay monitor.
  - [ ] The agent reports the RustDesk ID, the state and version of the RustDesk service, and the relay server RustDesk is configured to use, with that server's public key. A monitor fails when the configured server or its key differs from the tenant's own relay.
  - [ ] The monitor never accepts a relay whose identity is unknown, a stale observation, or a mismatch in either field (the server or its key). The tests reuse the fixtures of P2.6.
  - Note (from `P2.6`): the lab proved the relay check with a hand-written `RustDesk2.toml` and never installed RustDesk. Verify this step against the real, installed product. A portable RustDesk run once leaves a user profile file that reads as `ambiguous` beside the service's and withholds trust (`PR-190.5`).

- [ ] **P4.1b · Audit connect** · Track S, W · Depends on: P4.1a
  - Spec: TM-18, TM-23, TM-24, TM-38; PR-149, PR-152; MT-69, MT-95. Touches: launch API and device UI.
  - [ ] Every device row and every device page in the console has a Connect action. It opens `rustdesk://<id>` and writes an audit entry. The server stores no RustDesk password and no permanent credential.
  - [ ] Before connecting, the console shows the technician the last reported state of the RustDesk service and of the relay. Try this in the lab with a healthy device, a device whose service is stopped, and a device whose relay does not match. For the stopped service and the relay mismatch, the console explains what needs attention. The audit entry records a request to launch. It records a completed connection only if there is independent evidence that a session took place.
  - [ ] Only a RustDesk ID in its canonical form is parsed. No launch happens when permission is denied, when the URI has unexpected components, or when the audit write fails. Nothing treats a click on Connect as proof that a connection was made.

- [ ] **P4.1 · The RustDesk bridge** · Track A, S, W · Depends on: P4.1b
  - Spec: TM-18, TM-23, TM-24, TM-38; PR-149, PR-152; MT-69, MT-95. Verified on Windows lab machines and in CI. Touches: device page and lab.
  - [ ] With the real, installed product on Windows 10, Windows 11 and Windows Server lab machines, an operator goes from the device page to an open RustDesk session, and the relay check passes and fails as it should.
  - [ ] OwnRMM contains no RustDesk code and redistributes no RustDesk binary ([AGENTS.md](AGENTS.md#12-repository-boundaries)).
  - Note (owner, 2026-12-22, Q-136): installing and repairing RustDesk moved to `P10.7`, after 1.0.

- [ ] **P4.2a · Read backup results** · Track P, A, S · Depends on: P2.6 (closed)
  - Spec: TM-24, TM-34, TM-37, TM-38; PR-149; MT-80, MT-95. Verified on Windows lab machines and in CI. Touches: Windows monitors, observations.
  - [ ] The agent reads each Duplicati backup job's last run, result, duration and last error on the machine itself. No backup passphrase or storage key ever reaches the server.
  - [ ] The agent sends only fields on an allowlist, and redacts diagnostic strings before it sends them. A test inspects synthetic raw frames and the logs for the secrets in its fixtures, and finds none.

- [ ] **P4.2 · Backup monitors** · Track S, W · Depends on: P4.2a, P3.3
  - Spec: TM-24, TM-34, TM-37, TM-38; PR-149; MT-80, MT-95. Touches: backup API, device page, alerts.
  - [ ] The console shows backup state beside patch and Defender state, and backup state feeds the same alerts.
  - [ ] The console shows the source and time of the last Duplicati result. Tests cover a failed job, a job that succeeded but is overdue, and a device that has sent no report. A backup monitor labels recovery as untested unless a restore has actually been verified.
  - Note (owner, 2026-12-22, Q-136): the Backblaze B2 check, once `P4.2b`, is `P11.5`, after 1.0.

## Phase 5 · The public kit

What makes v1.0.0 something anyone can install and read about. It is built while the shadow run of `P6.4` is under way, so that the owner's own PCs do not wait for it (Q-137). `P5.1` and `P5.2` were the macOS and Linux agents, which are not planned. Single sign-on (`P5.4`) comes after 1.0 (Q-136).

- [ ] **P5.3a · Package the stack** · Track O · Depends on: P1.9, P6.4b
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
  - [ ] On an isolated lab host, follow the public guide to upgrade an instance and restore its backup into a fresh instance. Verify tenant visibility, and compare the restored audit head with the off-host anchor for that backup. Before reopening the listener, reapply a lab revocation made since the backup, and verify the device stays revoked (threat model, section 6, item 12). Record the elapsed time and the prerequisites. Show that core sign-in and inventory work while services the project operates are unreachable, and without a project account. The guide leads a new user through making the tenant root key and signing a first script (`P4.6s`).
  - [ ] Isolate the restore as P1.9b does. Also test missing history, a wrong key, a previously dispatched job and a failed migration. No public listener opens, no outbound delivery happens and no scheduler runs until reconciliation succeeds.
  - Note (from `P1.2a`): the kit must make `OWNRMM_SEALING_KEYS` on first start, keep it out of the database's volume, and tell the operator to back it up; `doctor.sh` checks that it is set and well formed. The first operator is `ownrmm-cli bootstrap`, run inside the server's container.
  - Note (from `P1.1`): the server refuses to start unless both listen addresses are loopback (TM-47), which two containers cannot give it. This step adds an explicit setting for a listener on the kit's private network, keeps the proxy's marks required there, and says in `docs/security.md` what then stands between the network and the listeners. (Since 2026-12-12 `P5.3a` first tries one network namespace shared by Caddy and the server, which keeps loopback. The private-network listener is the fallback only if that cannot work, and loosening TM-47 that way needs the owner's approval.)
  - Note (from `P0.6`): the kit must provision the three roles, schema `app` and the owner's default privileges as the host does; `crates/ownrmm-db/provision/` is that recipe, written for test databases with throwaway passwords. The migrations rely on the role names being `<database>_owner`, `_web` and `_migration` (MT-18). The server reaches PostgreSQL without TLS (Q-40), so the kit keeps the database on its private network.

- [ ] **P5.5a · Reconcile shipped documentation** · Track W, O · Depends on: P0.7 (closed), P5.3, P4.5, P4.7
  - Spec: TM-26, TM-42, TM-46. Touches: site, README, CONTRIBUTING and guides.
  - [ ] `ownrmm.com` carries the Windows install guide, the signing guide, the self-hosting guide, the architecture and the security document, generated from `docs/` so that there is one copy.
  - [ ] No tracker and no third-party request. If a demo is shown, its data is synthetic and says so.
  - [ ] Check the README's phase order and status against **Now**, each claim against the evidence it names, the signing instructions against a known-good file and a changed file, and the platform labels against D-26. The documents keep unsigned lab builds, release artifacts and unverified options apart.

- [ ] **P5.5 · The documentation site** · Track W, O · Depends on: P5.5a
  - Spec: TM-26, TM-42, TM-46. Touches: site/e2e, deploy/site and guides.
  - [ ] An evaluator can find the supported releases and platforms, instructions to verify a signed release, the public security advisories, the private reporting channel, and a way to contribute a redacted lab reproduction. Verify each of these paths from the published guide.
  - [ ] The check is made by a fresh evaluator who follows only public links; any invitation follows Q-43. Check the deployed revision, the navigation, the Content-Security-Policy, and that no third-party request is made.

## Phase 6 · Proof and 1.0

- [ ] **P6.1a · Calibrate load and failure checks** · Track O, S · Depends on: P4.1, P4.2, P4.3, P4.7, P3.3, P2.7 (closed)
  - Spec: TM-10, TM-11, TM-13, TM-15, TM-41, TM-47, TM-56; PR-104, PR-118, PR-145, PR-149; MT-23, MT-40, MT-84. Touches: load harness, staging and docs/load-test.md.
  - [ ] Phases 1 to 4 must be complete. Use an isolated staging tenant, and change no real address. Record the distribution of client addresses, the rate limits, connection churn, output sizes, and the release and resource caps. Write down the predicted reconnect bound before testing. Show that the harness detects a synthetic receipt that was deliberately left out or duplicated. Before the baseline, have the authorized operator shut down the Q-21 lab VMs.

- [ ] **P6.1b · Measure steady load** · Track O, S · Depends on: P6.1a
  - Spec: TM-10, TM-11, TM-13, TM-15, TM-41, TM-47, TM-56; PR-104, PR-118, PR-145, PR-149; MT-23, MT-40, MT-84. Touches: deploy/load-test.sh and report.
  - [ ] A load generator speaks the real protocol as 500 agents (real handshakes, heartbeats, inventory, and jobs with output) against a staging instance on the host for at least 30 minutes.
  - [ ] `docs/load-test.md` records the command, the host's load and the unit's limits, and the results: p99 heartbeat and job-dispatch latency, zero lost or duplicated jobs, and memory and CPU inside the limits (D-25).
  - [ ] Also record the database pool and listener use, queue age, the growth of disk and of the write-ahead log (WAL), the headroom under each cap, and the health of neighboring sites on the host. On contention, or any impact on a neighbor, abort the run and discard the baseline.

- [ ] **P6.1 · The load and resilience proof** · Track O, S · Depends on: P6.1b
  - Spec: TM-10, TM-11, TM-13, TM-15, TM-41, TM-47, TM-56; PR-104, PR-118, PR-145, PR-149, PR-195; MT-23, MT-40, MT-84. Touches: staging recovery and report.
  - [ ] A reconnect storm: every agent is dropped at once and the server's address changes, as it does when the host's dynamic DNS moves. All reconnect within a stated time and the server stays up.
  - [ ] A server restart in the middle of the run loses no job. If the host cannot reach the target, the measured ceiling is recorded and the owner decides (R-9).
  - [ ] Make the address change in isolation, with the real rate limits. Match every issued ID to its grant, execution, result and hash. Include the oldest peer and a stalled database. After any tuning, test the whole bound again.
  - Note (from `P1.2g`): the stage sizes are unmeasured (Q-63). Count the `stage_full` lines during the reconnect storm: any for the agent listener means real connections gave way, and decides Q-62 and Q-63.
  - Note (owner, 2026-12-22, Q-136): the target was 2,500 agents, which is now `P17.2`. Build the harness so that the number is a setting, and record how far it goes beyond 500 without harm to the host.
  - Note (from `P1.11`): measure an outage in which every agent runs a script, since each then tries again every 30 to 60 seconds (PR-195). A simulation of 2,500 gives about 3,300 attempts a minute, and 76 in the busiest second when the server is back. Measure many agents behind one address too: section 16 allows 600 channel attempts a minute for each, which about 450 such agents reach. The rest get `429` and come later (2,500 took about 6.5 minutes in the simulation). The limit is unchanged, and the owner knows of it.

- [ ] **P6.2a · Trace every threat control** · Track O · Depends on: P6.3, P6.1
  - Spec: TM-1 to TM-56; PR-145 to PR-152; MT-95 to MT-98. Touches: docs/security-review.md.
  - [ ] All of Phases 1 to 4 must be complete. Give each of TM-1 to TM-56 one row naming the file that enforces it, the step that owns it, its positive and refusal test names, the exact command, the environment, the revision and the observed result. A control with missing evidence stays open. Include the actual signed builds and the latest deployed configuration.

- [ ] **P6.2b · Review one component per session** · Track O · Depends on: P6.2a
  - Spec: TM-1 to TM-56; PR-145 to PR-152; MT-95 to MT-98. Touches: review evidence and affected tracks.
  - [ ] An adversarial review, made by sessions other than the ones that built each part, covers signed scripts, the signing tool and the protection floor, tenant isolation, enrollment abuse, command and argument injection, the Windows service's files and permissions, WebSocket authentication, sessions and step-up, the update path, the Content-Security-Policy, the CI pipeline and a dependency audit.
  - [ ] Record how each reviewer is independent. Reproduce each finding in an isolated fixture, assign its fix to the owning track, and have the fixed revision retested independently.

- [ ] **P6.2 · The security audit** · Track O · Depends on: P6.2b
  - Spec: TM-1 to TM-56; PR-145 to PR-152; MT-95 to MT-98. Touches: review report, licenses.
  - [ ] `docs/security-review.md` lists every finding as fixed, or as accepted by the owner with the reason. Record the revision, scope, review methods, relationship of reviewers to the project, and evidence for each fix. Identify any independent third-party assessment separately so operators can judge the assurance for themselves. None is required (Q-139): without one, the report, the README and the site say so. The threat model's table is re-checked line by line against the code.
  - [ ] Reconcile the dependency trees and binaries that ship against the ledger in `licenses/`. After every later change to the release, repeat the checks it affects. No acceptance by the owner can waive a release criterion.

- [ ] **P6.3a · Rotate sealing keys and bound stale data** · Track P, D, S · Depends on: P4.6
  - Spec: TM-6, TM-32 to TM-35, TM-53, TM-56; PR-110, PR-144, PR-147; MT-45, MT-95, MT-97; [security](docs/security.md). Touches: CLI, session and sealed-column migrations.
  - [ ] List every sealed column. Interrupt and resume resealing while other writes go on. Verify an old backup and a current backup, each under its own set of keys. Refuse to retire a key early. Purge expired sessions in bounded batches, with an explicit, reviewed solution for the rows of `sa_view_uses` that reference them, for grants and for audit evidence.
  - Note (from `P1.2m`): the sweep that deletes sessions long past their end (the note from `P1.2a` under `P6.3`) takes them with `FOR UPDATE SKIP LOCKED` in a transaction of its own (MT-95, "Statements that are stronger by themselves").
  - Note (from `P1.2d`): `ceremonies` points at `sessions`, so the sweep that deletes sessions long past their end deletes their ceremonies first. `ceremonies.pending_seed_sealed` is a fourth sealed column for a key rotation to know of; its rows live ten minutes. The web role cannot delete a row of `operator_setup_tokens`: bounding that table is the migration role's, or a new grant.

- [ ] **P6.3b · Detect service failure externally** · Track O, S · Depends on: P1.9, P6.3a
  - Spec: TM-6, TM-32 to TM-35, TM-53, TM-56; PR-110, PR-144, PR-147; MT-45, MT-95, MT-97; [security](docs/security.md). Touches: unit, metrics, independent probe.
  - [ ] Structured logs, metrics on loopback, and an alert when the service is down that travels by a path OwnRMM itself is not part of.
  - Note (from `P1.9e`): the owner chose ntfy (`ntfy.sh`, iPhone app) for delivery and a Healthchecks.io heartbeat for off-host detection. The host's `host-alert` (`ubuntu-vm-backup` docs, SERVER.md Monitoring) already checks `ownrmm-server`, operator `/healthz` (status and database) and the agent origin; build this step's loopback checks into that path rather than a second channel. An outside inbound website probe is not set up yet.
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
  - [ ] In the lab, use an observer that was explicitly provisioned as one. Record which tool owns each setting, each patch action and each reboot. There are no competing writes before, during or after a disconnect or a reboot. Prove that a transfer of authority requires approval, an audit entry and a fresh policy that applies. The lab tenant is in signed-script mode, as the owner's own tenants will be. If the implementation changes after P6.2 is ticked and before the shadow run starts, repeat the checks of P6.2 that the change affects (P6.2's second criterion) and record them here. This step closes when no such change is left unchecked.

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

- [ ] **P6.5b · Confirm cancellation and release readiness** · Track O, W · Depends on: P6.5a, P5.5 · **Owner gate:** each cancellation by owner
  - Spec: TM-19 to TM-21, TM-42, TM-46; PR-151; MT-96; DF-45, DF-60. Touches: release checklist, docs and site.
  - [ ] The owner removes the old agents and cancels the subscriptions.
  - [ ] Phase 5 was built after the audit of `P6.2`. Review the kit and every other change since that audit in the same way, and repeat the hostile-server proof of `P4.7` on the release candidate.
  - [ ] Before any announcement, record Q-20 with the owner. Verify every non-release item on the release checklist, the updated security evidence, and CI for the exact candidate, Rust and web jobs included. Record the two cancellations separately. Leave the tag and the publication unchecked.

- [ ] **P6.5 · Decommission and `v1.0.0`** · Track O · Depends on: P6.5b · **Owner gate:** cancelling Datto RMM and Kaseya, the tag and the release notes
  - Spec: TM-19 to TM-21, TM-42, TM-46; PR-151; MT-96; DF-45, DF-60. Touches: release checklist and records.
  - [ ] `README.md`, `CONTRIBUTING.md` and `docs/` describe what shipped, the [release checklist](#10-release-checklist) is fully ticked, and `v1.0.0` is tagged and its notes published with the owner's approval.
  - [ ] Get the owner's approval for the tag and, separately, for publication. Before closing the last checklist item, verify the commit the tag points to and the notes as published.

## Road to 2.0

What comes after 1.0, in six releases, and what is not planned, is in **[docs/road-to-2.0.md](docs/road-to-2.0.md)** (D-27). No step there starts before `v1.0.0`; the [Phase overview](#phase-overview) above lists them in order.

## Ideas not yet scheduled

Ideas that are not decisions. Each becomes a step only if the owner adds it. Before adding one, check it against the [not planned](docs/road-to-2.0.md#not-planned) list and the test under [Why somebody would choose it](#why-somebody-would-choose-it).

- **A database test that depends on the machine's locale** (found in `P3.1a`). `mt_155_rules_names_and_runs_are_the_tenants_own_and_come_in_order` expects a rule named `~ the last` to come last and compares names byte by byte. PostgreSQL sorts them by the database's locale, so the test passes in CI and fails on a Mac whose cluster uses `en_US.UTF-8`. Give the fixture a name that is last everywhere, and compare the pages with the whole list.

- **Native tests over SSH need somebody signed in** (found in `P3.1b`). Since `P1.15` the build VM restarts to its sign-in screen, and seven DPAPI tests of `lab-windows.sh test` then fail with `PermissionDenied`, because an SSH logon with a key has no DPAPI key of its own. Running the test executable as `SYSTEM` through a one-shot task passes them, and fails two others that make a standard user from their own token. The script could run both ways and join the results. CI's runner passes them all.

- **The lab script still trusts GitHub's filtered list of runs** (found in `P1.14`). `scripts/lab-windows.sh:216` picks the agent build to download from the runs GitHub filters by `status`, the list that once named an older run (`Q-80`). A stale list could fetch an older build; `--run <id>` avoids it. `scripts/ci-filter.sh --last-pass` shows how to read the unfiltered list.

- **Code and specs still speak of macOS and Linux agents as coming in Phase 8** (found in the plan review of 2026-12-22): `crates/ownrmm-agent/src/os/mod.rs` (two messages a user can see), `crates/ownrmm-proto/src/encoding.rs` and `uninstall.rs`, `docs/spec/protocol.md` and `docs/spec/multi-tenancy.md` (which also names `P16.1`). `crates/ownrmm-server/src/outbound.rs` calls the B2 check `P4.2b`; it is `P11.5`. Correct each the next time its file is edited. The wire values stay.

When you find work you are not doing now, add it here or as a step, never only in chat or a commit message.

---

## Handoff log

Newest first. Keep three entries (3–5 short bullets each) and move older ones to `docs/build-history.md`, at its marker line.

**2026-12-23 · Track P · Closed `P4.3a · Specify terminal lifecycle`.**

- `docs/spec/terminal.md` has RT-1 to RT-50. The frames are PR-196 to PR-199, the route, its record and the technicians' switch MT-159 to MT-162, and TM-58 and TM-59 are new controls. The types are in `ownrmm_proto::terminal`. No frame is sent yet, and `types.ts` did not change.
- A terminal is one browser connection, one agent connection and one process tree, and ends with any of them, so there is nothing to join and no credential to steal. A 30-second lease ends it on the agent when nobody can reach it.
- One independent reader read it twice, and another read the last corrections three times. They found 8 critical and about 40 major problems, all corrected. The worst: input approved before a sign-out could still be typed after it, a line typed ahead could run after a night's sleep, and a terminal's record could stay open with nobody to end it.
- 13 facts that Microsoft's pages leave open wait for the lab (section 11). The first to settle is whether a pseudoconsole works for a service and leaves no console host behind.
- Raised `Q-128` (the limits of time and number) and `Q-129` (one proof covers a terminal until it ends). The owner kept both defaults on 2026-12-22. No terminal opens in signed-script mode, and no signed one is planned (`Q-133`). Not deployed (`Deploy: N/A`). **Next:** `P4.6a`; `P4.3b` when Track A is free.

**2026-12-22 · Track O, W · Refocused the plan on containment and Windows.**

- The owner went through the plan one question at a time (Q-130 to Q-139). OwnRMM is for Windows sysadmins, and its first promise is **hacked server, safe fleet** (D-29). Signed scripts are on by default (D-13), and a PC refuses policy that weakens its protection without a signature.
- **Added to 1.0:** `P4.6s` (the signing tool), `P4.6d` (sign a schedule once), and `P4.7a`, `P4.7b` and `P4.7` (the protection floor and the hostile-server proof). **Moved out of 1.0:** single sign-on, the B2 check, RustDesk install and repair, and the 2,500-device target, now 500.
- **Reordered:** containment comes first in Phase 4, `P4.6a` can start now, and the owner's own PCs no longer wait for the public kit. After 1.0 there are 30 steps instead of 45, and the rest is under [Not planned](docs/road-to-2.0.md#not-planned).
- **Not done here:** the threat model, protocol, multi-tenancy and terminal specs still describe the old default. They had another session's uncommitted edits. `P4.6a` and `P4.7a` change them before any code. The owner decided `Q-140` the same day: a server cannot open escrowed keys and passwords, which adds `P9.6` after 1.0.

**2026-12-22 · Track A, P · Closed `P3.1c · Download and install`.**

- The agent can download and install Windows updates, one at a time, with every check made again immediately before, the intent on disk first, and a search afterwards that decides what really happened. **No agent that ships can do it yet:** the calls are compiled only with the feature `lab-install`, no policy gives permission before `P3.2a`, and CI reads each finished program for those calls.
- Two fresh-context readers found 3 critical and 26 major problems, one in the rules before the code and one in the code after the lab. All are corrected or placed in a later step (`patching.md`, section 20). The last corrections were read by nobody but their author.
- The lab answered items 1, 5, 6, 9 and 12 of section 16 on Windows 10, 11 and Server 2019. Windows planned no restart after an install through this interface, with `AUOptions` 2 and without, for up to an hour. Windows 11 says that it is not busy in the middle of an install, and twice called an install a success that had changed nothing.
- Proven on real machines: good installs, a failed one, the service killed and the power cut in the middle of one, a busy Windows, a metered connection, low disk space and a cancelled download ([the lab matrix](docs/windows-lab-matrix.md), section 9). Only simulated: licence terms, an update that asks the user, partial success in one operation, and an end after the time limit.
- Raised `Q-126` (a pause in Settings counts) and `Q-127` (no install by policy on battery). The owner kept both defaults on 2026-12-22. Not deployed (`Deploy: N/A`): no server code changed. **Next:** `P3.1`.
