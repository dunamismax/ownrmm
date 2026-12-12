# OwnRMM build tracker

What is left to build for OwnRMM 1.0 and on the road to 2.0, and where it stands. Read [AGENTS.md](AGENTS.md) first, then **Now**. The [phase overview](#phase-overview) gives the order, and every open step has acceptance criteria that can be checked.

**Finished work is not kept here.** Once a step or phase is done and its record is complete, move it word for word to `docs/build-history.md`, along with older handoffs. Agents do not read that file during normal work: what still applies lives here, in [AGENTS.md](AGENTS.md) and in `docs/` (see [How to keep this file](#how-to-keep-this-file)).

**Jump to:** [Now](#now) · [The 1.0 product](#the-10-product) · [How to keep this file](#how-to-keep-this-file) · [Settled decisions](#settled-decisions) · [Known risks and fallbacks](#known-risks-and-fallbacks) · [Open questions](#open-questions) · [Phase overview](#phase-overview) · [Parallel tracks](#parallel-execution-tracks) · [Release checklist](#10-release-checklist) · [Phase 1](#phase-1--the-core-slice) · [Phase 2](#phase-2--defender-and-alerting) · [Phase 3](#phase-3--windows-update) · [Phase 4](#phase-4--remote-support-backups-and-signed-distribution) · [Phase 5](#phase-5--the-public-kit) · [Phase 6](#phase-6--proof-and-10) · [Road to 2.0](#road-to-20) · [2.0 checklist](#20-release-checklist) · [Handoff log](#handoff-log)

## Now

| | |
| --- | --- |
| **Current phase** | **Phase 1 · The core slice**, in progress: `P1.1` (the server's security baseline) and `P1.2a` (operators, sessions, roles and step-up, with a password and a TOTP code) are built. Follow-up tests for freshness and request bounds remain open. `P1.2` was split: passkeys and the routes that manage operators are `P1.2b`. Phase 0 closed on 2026-12-11, when `P0.7` put the site live at https://ownrmm.com. |
| **Next step** | `P1.2t` fixes the reproduced HTTP Date boundary failure in TM-25. A different reader can take `P1.2r` alongside it and Track O can take `P1.2f`. Land contract changes before consumers. |
| **In progress** | No active step. No lab is reserved. |
| **Background run** | Local checks finished. Check CI on arrival. |
| **Community priorities** | The [operator research](docs/community-priorities.md) compares existing offerings and traces seven priorities to practitioner accounts and published evidence. At the Windows lab walkthrough (`P1.10`), record which task an evaluator could replace and where they stopped or needed help. Each outside invitation requires the owner's approval (Q-43). |
| **Waiting on the owner** | Phase 1 can proceed. Before lab work confirm Q-21 aliases, snapshots and host permissions privately. P1.9 needs Q-34 hostnames, the owner-staged zone credential, separate DNS approvals, the place for sealing keys under Q-48, and the Q-42 choice. P4.4c brings the CI signing design back to the owner (Q-49). |
| **Live site** | [ownrmm.com](https://ownrmm.com) and the host's current symlink both identify `917f96f` (checked 2026-12-12). The server is undeployed. [Site runbook](deploy/site/README.md) |
| **Host follow-up** | The host's backup of 2026-12-12 restored ownrmm.com's files; its failures were in other projects, which are outside this repository. A host address or DNS change can strand the site, and is an owner gate (Q-7). |
| **`main`** | The protocol and manifest checks, PostgreSQL tenant isolation, job queue and audit chains are built. The server has two guarded loopback listeners, with health and ten operator API routes covering sign-in, sessions, step-up, password changes, tenants, roles and audit logs. The CLI can bootstrap the first operator and verify the audit chains. The agent, policy engine and operator console are placeholders, and the static public site is live. |
| **Last updated** | 2026-12-12, review against `5d8b880`. Five incoming runs passed, newest filter only. PostgreSQL 18.7 Rust gate passed on repeat. A timed TM-25 rerun isolated the Date difference. |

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

**Step format.** `- [ ] **P<phase>.<step> · Title** · Track <letter> · Depends on: <step IDs or none>` optionally followed by `· **Owner gate:** <action>`. A `Spec:` line names the document the step is built from. Indented checkboxes list verification criteria; below them go `Evidence:`, `CI:`, `Deployed:`, and (if partial) `Remaining:`. A `Note` records what earlier work left for a step: what already exists in the code, and what is still to decide. Notes under a family's unsuffixed step (`P1.3`) apply to every step of that family (`P1.3a` to `P1.3f`): read them before starting any of its steps.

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
| R-1 | Retired. Windows 7 excluded by D-26. | P0.3 | No build or workaround. |
| R-2 | Static CRT or TLS provider fails a target. | P1.5a, P1.6 | Run both pinned providers on both architectures. Keep only one passing the link and runtime-import checks. If neither passes, block shipment and record failing imports. Do not rely on `graviola`, which needs AVX2-era processors, or on unaudited alpha providers such as `rustls-rustcrypto`, in production. |
| R-3 | Defender or SmartScreen blocks the build. | P1.6, P4.4 | Halt distribution. Record digest and detection, verify signature and provenance, arrange owner-authorized vendor review and retest on clean VMs. No self-exclusion (DF-4). |
| R-4 | Another authority controls a setting. | P2.2 | Read back. Preserve the owner or unknown state and notify on transitions. Follow DF-39–41 before any further write. |
| R-5 | Update loses connectivity. | P4.5 | Stop the ring. Recover the local predecessor under PR-151, report failure, prove the higher replacement on canaries before resuming. The path is proven by shipping a deliberately broken build to lab agents. |
| R-6 | Compromised control plane, including shared-host compromise. | P4.6, P6.3 | Assume privileged execution in default mode. Isolate both origins, freeze work, invoke the tested incident runbook and re-establish trust out of band. Verify the signed-mode matrix independently. |
| R-7 | Inspection, proxy or bad time prevents TLS. | P1.5b, P1.6h | Preserve policy. Report PR-109 diagnostics locally, correct time or request an agent-host exception through the network administrator. Retest both pins before renewal. Never disable verification. |
| R-8 | WUA blocks or gives partial results. | P3.1c | Stop scheduling, request cancellation, record unknown outcomes and keep heartbeats live. Wait for completion, reconcile revisions by rescan and retry only eligible missing ones. |
| R-9 | Shared-host limits exceeded. | P6.1 | Stop load, verify neighbors, record ceiling and limiting resource, tune within Q-4 and Q-15 and repeat. A miss blocks release. Escalate any change of host or limits. |
| R-10 | Audit history rewritten or truncated. | P1.9b, P6.3 | Compare the full set of heads and lengths with the independent snapshot. On mismatch keep offline, preserve both copies and try the last matching backup. Treat the unanchored tail as uncertain. |
| R-11 | **The project is too large.** | Every phase | Each phase ends in something that runs and is useful by itself. The Phase 1 slice already replaces the commonest daily use of an RMM. |
| R-12 | Old fleet cannot speak a new safety extension. | P1.4a, P4.5 | Disable the affected operation, keep compatible transport and policy, test the signed upgrade path from the oldest deployed peer. If unreachable arrange authorized local recovery. |
| R-13 | Missing seal or incomplete revocation history. | P1.9b, P5.3, P6.3 | Keep listeners and workers disabled. Recover matching keys separately. If history is incomplete invalidate affected access and reconcile work manually before reopening. Never generate a replacement key over existing data. |
| R-14 | Sealing or release key compromised. | P4.5, P6.3 | Freeze rollout. Rotate exposed underlying secrets as well as wrapping keys. Treat endpoints that could have accepted an unauthorized release as untrusted. Recover from known-good media under owner control. |
| R-15 | Failed migration or disk pressure. | P1.9c, P2.6a | Stop before cutover, verify incumbent and reserve, preserve dumps and audit, recover space through verified retention alone. Rehearse the forward repair on the failing snapshot first. |
| R-16 | A step exceeds a session. | Every phase | Preserve the integration test, extract the first independently verifiable dependency and record the remainder before switching tracks. |

## Open questions

When a new design or operational question comes up, add a row with a sensible default, marked as a default, and keep moving unless it is an **Owner gate**. Use each default until the owner decides otherwise.

Q-1 to Q-4 are the plan's own questions and Q-5 to Q-20 came out of the plan review. **The owner answered all of them on 2026-12-10,** and Q-21 to Q-24 record what the owner said about the fleet the same day. Each of those answers is now a decision: change one only with the owner's approval.

**Q-25 to Q-29 came out of the specs (`P0.4`), and the owner answered them on 2026-12-10.** Q-30 to Q-38 record what else the owner decided that day, when asked about everything still open. Each answer is now a decision: change one only with the owner's approval.

**Q-39 came out of `P0.5`, Q-40 and Q-41 out of `P0.6`, Q-42 out of `P1.1`, and Q-44 and Q-45 out of `P1.2a`; Q-46 to Q-53 came out of the plan review of 2026-12-12.** The owner decided all of them on 2026-12-12 except Q-42, whose default the work uses until `P1.9` brings it back. Q-43 is decided.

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
| Q-39 | **May a schedule or a triggered remediation run a script that has a secret parameter?** The server must erase a secret parameter's value once the job is delivered (Q-29), and a schedule would have to keep it between runs. | **Decided (2026-12-12), as the default proposed:** no. In 1.0 only a job that an operator starts directly may carry a secret parameter; the server refuses a schedule or trigger whose script declares one (`docs/spec/protocol.md`, PR-144, item 6). The alternative is to keep the value, encrypted, for as long as the schedule lives, which Q-29's answer rules out as written. | P2.7 |
| Q-40 | **Does the server ever reach PostgreSQL on another machine?** `ownrmm-db` is built with no TLS backend for its database connection. | **Decided (2026-12-12), as the default proposed:** no. On the owner's host the cluster is on loopback with SCRAM, and in the Docker Compose kit it is on the kit's private network, so nothing crosses a network that others share. A database on another machine is not supported in 1.0; supporting one means adding a TLS backend to `sqlx`, pinned and recorded like any crate. `P16.2` adds that support for 2.0 (D-27). | P5.3, P16.2 |
| Q-41 | **Does Q-12's retention for metrics stand at 2,500 devices?** Measured at `P0.6`: 60-second samples for 14 days and hourly rollups for 13 months are about 23 GB on disk at that size (`docs/schema.md`, section 8), on a host that other sites share (R-9). | **Decided (2026-12-12), as the default proposed:** preserve retention and MT-84. About 23 GB is a projection from sample rows (docs/schema.md section 8). Compare a scratch composite-key layout including indexes and write cost. No assumed halving. Bring any rule or retention change to the owner. | P2.6a |
| Q-42 | **How does the reverse proxy prove itself to the server: a secret header on loopback ports, or a Unix socket?** TM-48 allows either. `P1.1` built the first, as the step's words ask: two loopback ports, and a secret mark for each that Caddy adds. A local account that is not the proxy then cannot get a request served, but it can still hold connections open and delay real ones (`docs/security.md`, section 10). A Unix socket that only Caddy's account may open closes that too, and needs the host's contract to allow a site that listens on no port. | **Default, not yet decided:** the marks on two loopback ports, as built. `P1.9` reads the host's contract first; if a socket fits it with no change to a shared service, that session proposes the change before the first deploy, and the owner decides. | P1.9 |
| Q-43 | **May people outside the owner's own team be invited to try OwnRMM before 1.0?** The lab walkthrough and the research note look to voluntary outside evaluations. Until `P4.4` and `P6.2` the agent is unsigned and unaudited, and it runs as `SYSTEM`. | **Decided (2026-12-10):** each invitation is an owner gate. Until the owner approves one, the walkthrough is followed by a fresh session and by the owner. An evaluator runs an instance of their own on disposable machines with synthetic data, never the owner's instance (`AGENTS.md`, section 10), and is told plainly that the build is unsigned and has had no security audit. | P1.10 |
| Q-44 | **Does signing in count as the proof of a second factor for the next five minutes?** D-14 asks for "a fresh WebAuthn or TOTP proof made in the last five minutes" before a high-risk action. A sign-in with a password and a TOTP code is such a proof, made then, by that session. | **Decided (2026-12-12), as the default proposed:** as built for local TOTP only, extend only to verified local WebAuthn. Measure from proof time. A stolen fresh session inherits the remaining window. Never credit OIDC. Test the exact five-minute boundary after lock waits. | P1.2s, P1.2b, P5.4 |
| Q-45 | **How long does an operator's session last?** D-14 does not say. | **Decided (2026-12-12), as the default proposed:** retain 12 hours absolute and 60 minutes idle. Deny at equality. Today polling can keep it alive. Count deliberate user activity only for renewal, bound streams by both deadlines and test a fleet tab left untouched. | P1.2s, P1.8 |
| Q-46 | How can setup and enrollment show secrets once under AGENTS sections 8 and 11? | **Decided (2026-12-12):** the server generates the token or TOTP secret from its own random source, so it can guarantee its strength, and returns it once, in the response to the request that created it. It is stored only hashed or sealed, never returned again, and never placed in a URL, a log or browser storage. The console shows it once and keeps no copy. AGENTS section 8 and TM-34 say the same. | P1.2c, P1.3a |
| Q-47 | What happens on uncertain time, roaming or a metered network? | **Decided (2026-12-12), as the default proposed:** preserve protection, bounded heartbeats and results. Refresh time before new work, defer bulk transfers and installs on metered links, never authenticate to a captive portal. Report the deferral. | P1.5b, P3.2 |
| Q-48 | Where are sealing keys and revocation evidence kept? | **Decided (2026-12-12), as the default proposed:** separately recoverable under independent access, outside the DB backup and its configuration archive. Test actual archive coverage before deployment. If host integration needs a shared change, wait for specific approval. Keep each version through the last dependent backup. | P1.9b, P6.3 |
| Q-49 | What if MSI properties or CI signing violate current controls? | **Decided (2026-12-12):** block the affected distribution step rather than relax a control. The MSI takes a protected one-time enrollment input, never the token (P4.4b). The workflow check keeps refusing every secret: a narrowly constrained CI signing design is brought to the owner at P4.4c, with its negative tests, and nothing changes before that approval. | P4.4 |
| Q-50 | What makes a report current? | **Decided (2026-12-12), as the default proposed:** expire after two missed scheduled observations, including bounded jitter, using server receipt and known observation age. Older, missing, ambiguous or offline-buffered records cannot establish current compliance. Publish thresholds by signal. | P2.5, P3.3 |
| Q-51 | What is safe after signing key theft? | **Decided (2026-12-12), as the default proposed:** two trusted keys give availability, not a guaranteed race win against a thief. Stop updates, verify installed digests and trust independently. Use local recovery if proof is incomplete. Only the owner handles release keys. | P4.5, P6.3 |
| Q-52 | Can the lab matrix be proved? | **Decided (2026-12-12), as the default proposed:** Q-21 describes planned machines. Confirm access and reset permissions for each host before changes. Leave unsupported hardware and missing OS evidence open. Never substitute production or assume physical machines meet the VM definition. | P1.6, P7.4 |
| Q-53 | When can an automatic job run in signed mode? | **Decided (2026-12-12), as the default proposed:** deny until an independent signature covers that execution, target, parameters, expiry and anti-replay state. No secret schedules under Q-39. | P2.7, P4.6 |

The later owner limit in Q-15 supersedes 20. Use a pool of **at most 10** and count the listener and any candidate within the role limit of 12. Q-42 marks authenticate the proxy. They cannot prevent local socket exhaustion. Q-3 prices and Q-21 availability are dated observations to recheck at use.

## Phase overview

- [x] **Phase 0 · Foundations.** The workspace and pinned toolchains (`P0.1`), CI on Linux, Windows and macOS (`P0.2`), the threat model and the protocol, multi-tenancy and Defender specs (`P0.4`), the wire types and signatures (`P0.5`), the tenant schema and audit log (`P0.6`), and the project site, live at https://ownrmm.com (`P0.7`). Closed on 2026-12-11; its completed steps are in `docs/build-history.md`.
- [ ] **Phase 1 · The core slice.** The server and its security baseline (`P1.1`, done), operators, sessions, roles and step-up with a password and TOTP (`P1.2a`, done), passkeys and managing operators (`P1.2b`), enrollment and the agent channel (`P1.3`), jobs and script runs (`P1.4`), the agent core (`P1.5`), the Windows agent (`P1.6`), the console (`P1.8`), the first deploy (`P1.9`) and the lab walkthrough (`P1.10`). **`P1.9` meets the first usable milestone.**
- [ ] **Phase 2 · Defender and alerting.** The policy engine (`P2.1`), Defender on Windows 10 and 11 (`P2.2`), third-party antivirus and the Defender handover (`P2.3`), offline enforcement (`P2.4`), the compliance matrix (`P2.5`), metrics, monitors and alerts (`P2.6`), and schedules and triggered remediations (`P2.7`).
- [ ] **Phase 3 · Windows Update.** The Windows Update Agent driver (`P3.1`), rings, approvals, windows and reboots (`P3.2`), and patch compliance with exports (`P3.3`).
- [ ] **Phase 4 · Remote support, backups and signed distribution.** The RustDesk bridge (`P4.1`), backup monitors (`P4.2`), the interactive shell (`P4.3`), the installer and code signing (`P4.4`), signed self-update (`P4.5`) and signed-script mode (`P4.6`).
- [ ] **Phase 5 · The public kit.** The Docker Compose kit (`P5.3`), OpenID Connect sign-in (`P5.4`) and the documentation site (`P5.5`). The macOS and Linux agents, once `P5.1` and `P5.2`, are `P8.1` and `P8.2` on the road to 2.0.
- [ ] **Phase 6 · Proof and 1.0.** The load and resilience proof (`P6.1`), the security audit (`P6.2`), backups, a restore drill and observability (`P6.3`), the shadow run (`P6.4`), and decommissioning the old tools and `v1.0.0` (`P6.5`).

Phases 2, 3 and 4 require Phase 1. The sole exception is the outstanding person in P1.10, which permits Phase 2 after P1.10b. Record both statuses and keep Phase 1 open. Cross-phase dependencies below are additional. Phase 5 follows 1–4 and Phase 6 follows 5.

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

**Reading a step.** `Files:` uses the path keys above followed by the modules or artifacts to change, including adjacent tests. [TM] means the numbered controls in the threat table, [PR] the protocol, [MT] tenancy and [DF] Defender. Each reference includes its named proof. All steps also inherit the following checks.

[TM]: docs/spec/threat-model.md
[PR]: docs/spec/protocol.md
[MT]: docs/spec/multi-tenancy.md
[DF]: docs/spec/defender-baseline.md

- Work one unchecked step per session. A suffix is an independently verifiable step. The original ID is the integration check and requires all its children. For each session read Now, the track rules, the target row and its parent, the cited rules and the tests for that scope. Record closed prerequisite IDs in the next dependent step so no history lookup is needed. P1.2a is already closed. Later P1.2 work ends at P1.2b. Reserve the unsuffixed ID for integration elsewhere. Ranges and checklists remain open until every case passes.
- For rows with multiple tracks or repeated cases, record numbered sessions under the step in dependency order, one contract, persistence change, consumer, monitor, platform or lab cohort per session. Retain the parent proof. Each such session inherits its row’s Spec, gates and prerequisites. Gate specific actions individually when reached. Use the public entry point of that layer and a rejection fixture. Merge reviewed specifications and wire types first, then the schema, then consumers. For a new table reserve P and D together for the four required files in one commit (AGENTS section 8). No parallel consumer until it lands.
- Every new route inherits TM-22–27,32,34,51 and MT-64–80,95–98. Exercise real sockets with the production roles and a foreign tenant. Every table inherits TM-29–32 and MT-9–13. Every channel change inherits TM-5,10,19,52 and PR-10–26,53,120–124,149. Use old and new peers both ways. Every launcher inherits TM-15–18,39,40,45,49,50 and PR-135,144,147,150,152 where applicable. Every dependency change inherits TM-43–45. Resolve missing rules through AGENTS section 8 first.
- **Windows lab + CI** means CI's Windows job plus disposable Windows 10, 11 and Server 2019 or later VMs for OS behavior, unless a check is OS-specific. Log build, architecture, commands, expected and observed values, reset and test counts. Require a Windows 10 1809 client for that floor claim. Server 2019 is distinct. ARM64 remains unsupported pending D-26 evidence. Native sleep and hardware checks lacking a suitable VM stay open. Other host changes need their own approvals.
- UI steps inherit P1.8 accessibility, theme, keyboard, CSP and real-server checks. Use controlled receivers and synthetic fixtures for external integrations. Never contact a real recipient, enroll a non-lab device or publish on the strength of a test criterion.
- **First independent assignments** are P1.2t (S), P1.2r (P) and P1.2f (O). P1.8a (W), P1.5a (A+O) and P1.9a (O, read-only) can start early on free tracks. Reserve all named tracks, release on landing and serialize manifest changes before parallel consumers. Do not schedule a parent alongside unfinished children. Reserve W for generated-type checks against a stable console checkout.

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
- [ ] RustDesk connects in one click and is checked against the tenant's relay; backup health is reported with no backup secret on the server (`P4.1`, `P4.2`, D-19). Verify separate sealed read-only B2 monitoring credentials.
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

- [ ] **P1.2t · Make the sign-in comparison deterministic** · Track S · Depends on: P1.2a
  - Spec: [sign-in](docs/security.md#11-sign-in), [TM-25](docs/spec/threat-model.md). Files: `crates/ownrmm-server/src/tests/{signin,permissions,client}.rs`.
  - [ ] Exercise all six refusals across a real HTTP second boundary and under concurrency. Control transport time only in the fixture and retain byte equality for all headers and the body, identical status, one hash per attempt and audit reasons. Verify the running server still emits a valid Date. Test a deliberately changed header still fails. Check the analogous MT-87 comparison.
  - Remaining: The initial gate failed at `signin.rs:235`. After 60 isolated passes and eight passing server reruns, timed trial 24 reproduced it with only `Date` different (16:58:01 vs 16:58:02 GMT). Run `cargo test -p ownrmm-server --lib --locked tm_25_sign_in_answers_the_same` with the test DB required across a second boundary.

- [ ] **P1.2r · Independent spec reading** · Track P · Depends on: P1.2a
  - Spec: [review rule](AGENTS.md#8-conventions-and-invariants). Files: [protocol](docs/spec/protocol.md), [tenancy](docs/spec/multi-tenancy.md), [threat model](docs/spec/threat-model.md).
  - [ ] A reader other than the author walks the 2026-12-12 diffs and PR-145–152, MT-95–98 and TM-51–56 against the earlier rules. Trace lost replies, same-ID restores, cancellation, server restart, credential races, clock changes and key retirement. Record corrections at each spec's end and resolve pending labels before dependent code. New contracts still require their own independent pass.

- [ ] **P1.2f · Run Rust checks for embedded files** · Track O · Depends on: P0.2
  - Spec: [CI](AGENTS.md#ci), [TM-43](docs/spec/threat-model.md). Files: `scripts/{ci-filter,test-ci-filter}.sh`.
  - [ ] First prove that a lone `docs/spec/multi-tenancy.md` change misses `authz.rs` and changes to `web/src/lib/api/types.ts` and `web/scripts/lib/security-headers.js` miss `api.rs` and `headers.rs`. Require Rust for all three, retaining web for both web inputs. Compare every embedded tracked file with filter output. Inject a diff failure and require all jobs or a failed filter.

- [ ] **P1.2p · Verify reproducible CI inputs** · Track O · Depends on: P1.2f
  - Spec: [TM] 43, [CI](AGENTS.md#ci). Files: `.github/workflows/ci.yml`, `scripts/{check-workflows,test-check-workflows}.sh`.
  - [ ] First prove a mutable service image such as the current `postgres:18` passes the checker. Pin the official 18 image by reviewed digest, record the tested server version and make an unpinned service fail. Keep action and permission checks intact.

- [ ] **P1.2s · Close authority races** · Track P, D, S · Depends on: P1.2t, P1.2r
  - Spec: [TM] 22–25 [MT] 64–80,95,98, [security](docs/security.md). Files: PDS / authz, access, session, account, signin, platform.
  - [ ] First hold a body or transaction lock past the five-minute proof, 60-minute idle and 12-hour limits and concurrently rotate a password, demote, disable or sign out. Prove exact boundaries deny, stale password verification cannot create a session and a late touch cannot revive one. Recheck after waits (MT-95). Test that polling alone never renews a session (Q-45).

- [ ] **P1.2g · Bound request lifetime** · Track S · Depends on: P1.2t
  - Spec: [TM] 22–25 [MT] 64–80,95,98, [security](docs/security.md). Files: S / listener, guard, password, security.
  - [ ] Hold headers, body and upgrade separately on both listeners. Set and test finite deadlines and concurrency bounds, including chunked input. Disconnect during hashing and count actual blocking workers against the permit limit until completion. A fresh health request must still succeed.

- [ ] **P1.2c · Specify operator setup and passkeys** · Track P · Depends on: P1.2r
  - Spec: [TM] 22–25 [MT] 64–80,95,98, [security](docs/security.md). Files: P / operator API and MT-71,98.
  - [ ] Publish fixtures against [WebAuthn](https://www.w3.org/TR/webauthn-3/) for ES256 and RS256, RP ID, exact origin, purpose, user presence and verification, credential ownership, challenge lifetime and recovery. Review license and verifier before selection. Reject unsupported algorithms and extensions safely.

- [ ] **P1.2d · Persist ceremonies** · Track P, D · Depends on: P1.2c
  - Spec: [TM] 22–25 [MT] 64–80,95,98, [security](docs/security.md). Files: PD / platform migrations, passkeys, setup.
  - [ ] Two consumers race the same bounded challenge and setup digest. Exactly one can commit, expired or replaced tokens fail. Bind the browser, action, account where known and session where present. No cleartext secret in storage.

- [ ] **P1.2o · Manage operators** · Track S · Depends on: P1.2d, P1.2s
  - Spec: [TM] 22–25 [MT] 64–80,95,98, [security](docs/security.md). Files: S / routes, platform handlers, CLI.
  - [ ] A `super_admin` creates, disables and changes an operator and makes a `super_admin`, each with step-up (MT-71) and each one audit entry in the platform's chain. A new operator sets their own credentials through a single-use, short-lived setup token whose hash alone is stored; no operator ever chooses or sees another's secret.
  - [ ] Race two last-admin demotions. Preserve one usable administrator, invalidate affected sessions and reject use of a disabled account or abandoned setup. Test Q-46 with two users.

- [ ] **P1.2k · Register and rotate factors** · Track S · Depends on: P1.2o
  - Spec: [TM] 22–25 [MT] 64–80,95,98, [security](docs/security.md). Files: S / account, routes, step-up.
  - [ ] An operator adds and removes their own passkeys and replaces their own TOTP seed, each with step-up (MT-71) and each one audit entry. Replacing a seed does not lock out an operator who abandons it half-way.
  - [ ] Require proof of possession before replacing the old factor. Pending setups expire and cannot sign in. Concurrent removals cannot eliminate the final usable method.

- [ ] **P1.2i · Sign in and confirm with passkeys** · Track S · Depends on: P1.2k, P1.2g
  - Spec: [TM] 22–25 [MT] 64–80,95,98, [security](docs/security.md). Files: S / signin, session, routes.
  - [ ] Passkey registration and sign-in (WebAuthn), with user verification required. A passkey signs in by itself: it is something the operator has and something they are or know.
  - [ ] A WebAuthn proof made in the last five minutes and bound to the session is accepted for each high-risk action (D-14), beside a TOTP code, and nothing else is.
  - [ ] Use the same session, refusal and throttling paths as TOTP. Reject replay across tabs or actions, swapped user handles and wrong RP or origin. Test a discoverable passkey in a browser and Windows Hello in a Windows lab.

- [ ] **P1.2b · Passkeys and operator integration** · Track S · Depends on: P1.2i, P1.2p
  - Spec: [TM] 22–25 [MT] 64–80,95,98, [security](docs/security.md). Files: S / tests/permissions, authz, security.
  - [ ] Every existing MT-80 case is kept unchanged. The table-driven walk is extended to every method and path this step adds, with valid resources and both outcomes of each condition: unauthenticated, stale, fresh, wrong-session, wrong-role and foreign-tenant requests, with the exact audit entries and state changes each makes. Every open path is checked against an exact allowlist and its own authentication tests. Each sign-in and step-up path is in the audit log.
  - [ ] Retain the existing walk unchanged. Also test the exact open-route set and valid bodies per MT-98. Any incompatibility with the existing walk stays open for the owner.
  - Note (why this step exists): `P1.2` was split on 2026-12-10. `P1.2a` built everything that does not need WebAuthn: its sub-steps carry what was left: the halves of `P1.2`'s first and fourth criteria, and the permission table's rows for an operator's own passkeys and TOTP and for managing operators, which `P1.2`'s criteria built neither of, so an instance had a first operator and no way to add another. The handoff log of 2026-12-10 says why.
  - Note (from `P1.2a`, what exists): sessions, the cookie, the limits and the audit entries of sign-in are in `signin.rs` and `session.rs`, and a passkey sign-in joins them: it creates the session the same way (`open_session`), is limited by client address, and fails with the same `401`. `NewSession::step_up_ms` is where a sign-in says whether it proved a second factor (Q-44). `PlatformTx::mark_step_up` is the proof for step-up, whatever made it. The row "Add or remove their own passkey, change their password or TOTP" and the row "Create, disable or change an operator; make a `super_admin`" are in `authz.rs` already; a route names one and the walk covers it. `PlatformTx::create_operator` and `disable_operator` exist and no route calls them. `operator_passkeys` exists with no function that writes it; the setup token needs a new platform table (the three places of `AGENTS.md`, section 8).
  - Note (from `P1.2a`, to decide here): the WebAuthn crate. `webauthn-rs` is MPL-2.0 and links OpenSSL, and `AGENTS.md` section 12 lets nothing under a copyleft license into the server, so the choice is between a permissively licensed crate and verifying an assertion here: ES256 (`-7`) with `p256` and RS256 (`-257`) for RSA-backed TPMs (many Windows Hello devices default to RS256, so accepting both avoids locking out Windows operators), a CBOR reader for the credential's key, and the checks of the WebAuthn specification written down first, as a spec is. Discoverable credentials let the sign-in page ask for no address, so it reveals nothing about accounts (TM-25). Which further algorithms to accept beside ES256 and RS256 is a question for the owner only if a device the owner uses needs another.
  - Note (from `P0.4`): `docs/security.md` names GitHub's private vulnerability reporting, and `P1.2a` turned the repository setting on (Q-36).

- [ ] **P1.3a · Tenant lifecycle and site contracts** · Track P · Depends on: P1.2r
  - Spec: [TM] 1–7,10–13 [PR] 27–53 [MT] 38–40,95,97. Files: P / api, tenancy, protocol.
  - [ ] Specify site, enrollment, revocation, archive, device-list and fleet permissions, paths, limits, pagination and audit deltas. Include the open routes and duplicate-key event. Resolve Q-46 before returning any secret.

- [ ] **P1.3b · Site storage and admission locks** · Track P, D · Depends on: P1.3a
  - Spec: [TM] 1–7,10–13 [PR] 27–53 [MT] 38–40,95,97. Files: PD / sites, devices, cross_tenant, migrations.
  - [ ] Race final use, revoked device, audit failure and archive against PR-35–37. Verify one spend or none, exact tenant, site and chain. Preserve token digests needed for PR-35. Bound storage per tenant and measure retained rows including refusals. Store the duplicate-key alert durably before notification.

- [ ] **P1.3c · Site and token API** · Track S · Depends on: P1.3b, P1.2s, P1.2g
  - Spec: [TM] 1–7,10–13 [PR] 27–53 [MT] 38–40,95,97. Files: S / routes, tenant handlers, CLI.
  - [ ] An operator with the right role and a fresh step-up creates an enrollment token bound to one tenant and site, with an expiry and a use count. Only its hash is stored, and it is shown once.
  - [ ] Create and list a site, revoke a token and repeat as every role. Test unknown and foreign sites. Bind site only from the token. Prove extra site fields cannot alter that binding (PR-12). Confirm CreatesToken only for issue. Test default and maximum TTL and use count and PR-125 audit aggregation. See Q-46.

- [ ] **P1.3d · Admit a new device** · Track S · Depends on: P1.3c
  - Spec: [TM] 1–7,10–13 [PR] 27–53 [MT] 38–40,95,97. Files: S / agent_routes, limits, state.
  - [ ] `POST /v1/agent/enroll` takes a token and a signed proof containing the public key, creates the device and spends one use. For new keys, spent, expired and revoked tokens yield the same PR-39 refusal. A key already registered via another site's token cannot move sites. The only repeat exception is PR-35.
  - [ ] Lose the answer after commit. The identical active key and original token still return the same ID after exhaustion, expiry or token revocation. No new audit or spend. Exercise PR-32 before reading the body and test ten full minutes of refusal after the tenth failure near a window edge. Correct docs/security.md section 5 in that commit.

- [ ] **P1.3e · Authenticate and bound the channel** · Track S · Depends on: P1.3d
  - Spec: [TM] 1–7,10–13 [PR] 27–53 [MT] 38–40,95,97. Files: S / agent_routes, handshake, limits.
  - [ ] The agent's WebSocket is authenticated by challenge-response against the device's stored key before any other frame is read. A revoked device is disconnected at once and cannot reconnect. One device holds one live connection.
  - [ ] Every frame is bounded in size and rate, a silent connection is closed on a timer, and each connection's queues have a stated capacity and a defined behaviour when full.
  - [ ] Race revoke against registration. Replace a connection, close the old one late, assert one live mapping and the PR-51 alert. Test pre-auth resource limits, wrong signatures, PR-149 version pairs, shutdown bye and close 1012.

- [ ] **P1.3f · Revoke and archive** · Track P, D, S · Depends on: P1.3e
  - Spec: [TM] 6,23,24,32 [PR] 110–112,139,144 [MT] 7,71,95,97,98. Files: PDS / tenant routes, revocation, archive and channel tests.
  - [ ] Use the operator API to revoke one device and archive one of two tenants. Refuse missing proof, race an in-flight enrollment and verify immediate close, denied reconnect, retained read-only history and no effect on the other tenant. Repeat after P1.4c with live and queued work before P1.4 closes.

- [ ] **P1.3 · Enrollment and the agent channel** · Track D, S · Depends on: P1.3f
  - Spec: [TM] 1–7,10–13 [PR] 27–53 [MT] 38–40,95,97. Files: DS / presence, fleet, schema.
  - [ ] Presence is kept in memory and written to the database in batches, so 2,500 heartbeats a minute are not 2,500 writes.
  - [ ] A flush writes only what changed. A connect or a disconnect goes in the next batch; a connected device's last-seen time is written at most once per interval, which is a field of `Bounds`. The churn this leaves on `devices`, the table the fleet view reads, is measured at 2,500 devices: dead rows and growth over an hour, recorded in `docs/schema.md`. If HOT updates do not absorb it, presence moves to a narrow table of its own before `P1.9` (MT-40 still describes what is kept).
  - [ ] Replay an old epoch after restart. Check stale flushes change no row and the fleet endpoint reflects the latest state.
  - Note (from `P1.2a`): the route that creates a token names `Action::ManageEnrollmentTokens` and confirms with `Facts::none().holds(Condition::CreatesToken)`, which is what asks for step-up; the one that revokes confirms with `rules_out(Condition::CreatesToken)`. The gate has already opened the tenant the path names (`cleared.scope()`), and the audit entry goes in that `TenantTx`. A random token is `entropy::random_bytes`, shown once and stored as its SHA-256, as a session's is (`session.rs`). An agent route's access is `Open`: it authenticates a device in its own way, and `mt_64_every_route_names_what_it_asks_and_a_tenants_action_names_its_tenant` holds every agent route to that.
  - Note (from `P1.1`): the agent's routes go in `agent_routes`, under `/v1/agent/`. The limiter and the four address rules of the protocol's section 16 exist (`Rule::ENROLL_REQUESTS`, `ENROLL_REFUSALS`, `CHANNEL_UPGRADES`, `HANDSHAKE_FAILURES`, with `Limiter::check` to count and `peek` to ask): this step adds a limiter for each to `AppState` and applies it on its route, the enrollment limit before the body is read (PR-32). The agent listener already refuses a declared body over 8 KiB, answers every refusal as `{"error": ...}` through `Refusal`, and serves each connection with upgrades allowed, ending it gracefully on shutdown; the channel must send `bye` and close with `1012` there (PR-118). axum is built without its `ws` feature: choose the WebSocket crate and pin it first.
  - Note (from `P0.6`): already in `ownrmm-db`: `TenantScope::for_enrollment_token` and `for_device` (MT-38, MT-39), `TenantTx::insert_device`, which returns `false` without aborting the transaction when a key is taken, and `cross_tenant::presence_flush` with `take_presence_epoch`. Still to add there: locking a token's row and the checks of PR-35 to PR-37 in their order, spending a use, revoking a device, and what `hello` stores.

- [ ] **P1.4a · Freeze the job contract** · Track P · Depends on: P1.2r
  - Spec: [TM] 15,35,50 [PR] 69–90,129,139,144–150 [MT] 23,88,91,93,95. Files: P / protocol, api, job, fixtures.
  - [ ] Specify and review PR-147 wire states, deadlines and cancellation ordering. Fail first on expiry equality and a delayed job with original lifetime over 30 days. Replace the permissive equality expectation with rejection, retain last-instant success and test overflow.

- [ ] **P1.4b · Size output and design retention** · Track P, D · Depends on: P1.4a
  - Spec: [TM] 15,35,50 [PR] 69–90,129,139,144–150 [MT] 23,88,91,93,95. Files: PD / job_output, schema, migrations.
  - [ ] The size of `job_output` at 2,500 devices, at a stated job rate with 90 days kept (Q-11), is worked out in `docs/schema.md` as the metrics' was. If deleting expired output would cost the host more vacuum work than dropping a partition, the table is partitioned by month and retention drops partitions, as it does for metrics (MT-84). Decide this before the table holds data.
  - [ ] Run purge twice against aged active and archived rows, preserving hashes and chains. Verify 90-day boundaries even within the oldest remaining partition. Test restored data before reopening access.

- [ ] **P1.4c · Persist job transitions** · Track P, D · Depends on: P1.4b, P1.3b
  - Spec: [TM] 15,35,50 [PR] 69–90,129,139,144–150 [MT] 23,88,91,93,95. Files: PD / jobs, library, migrations.
  - [ ] Race claims across two transactions with more than four jobs. Prove the total slot limit, materialized claim, one durable grant, all PR-139 transitions and PR-148 late correction and expiry including secret erasure under audit failure.

- [ ] **P1.4d · Library and run API** · Track S · Depends on: P1.4c, P1.3
  - Spec: [TM] 15,35,50 [PR] 69–90,129,139,144–150 [MT] 23,88,91,93,95. Files: S / routes, library, job handlers.
  - [ ] Reject nonapproved technician runs, invalid OS, ranges and conflicting environment names. Pin the version and seal secrets. Refuse canonical audit payloads above 65,536 bytes before queueing. Never truncate an audit event. Test boundary sizes.

- [ ] **P1.4l · Approve library versions** · Track P, D, S · Depends on: P1.4d
  - Spec: [TM] 23,24,32,50 [PR] 135,144 [MT] 70,71,88,95,98. Files: PDS / global and tenant libraries, approval routes and audit tests.
  - [ ] Exercise both libraries through the API. Edits create unapproved versions. A technician may read and run only the approved version. Withdrawing approval blocks future runs. Verify global scope, tenant isolation, step-up on every edit and the correct chains.

- [ ] **P1.4e · Dispatch and recover** · Track S · Depends on: P1.4l
  - Spec: [TM] 15,35,50 [PR] 69–90,129,139,144–150 [MT] 23,88,91,93,95. Files: S / channel, scheduler, registry.
  - [ ] A wakeup is only a hint. The server's one listening connection (MT-23) wakes the channel of the job's device in memory, through a map with one entry for each connected device, removed when it disconnects. A lost notification never strands a job. When the listening connection is re-established, and every 30 seconds whatever happens, the server offers each connected device the eligible queued jobs it has not yet been offered (PR-75). A test drops the listening connection while jobs are queued. With free slots each job is offered within the interval. Saturate all four, release one and verify retry within 30 seconds. Follow PR-145.
  - [ ] Lose acknowledgments, race cancel with grant and restart during replay across authentic sockets. Confirm one grant, no leaked slots and no rerouting between devices.

- [ ] **P1.4f · Bound and stream output** · Track D, S · Depends on: P1.4e
  - Spec: [TM] 15,35,50 [PR] 69–90,129,139,144–150 [MT] 23,88,91,93,95. Files: DS / output, stream routes.
  - [ ] Output streams to the operator as it arrives and is stored up to the cap (Q-11). Flow control is decoupled between the two legs: the agent drains child output smoothly into the server's bounded buffer (up to the cap), and backpressure or drop-to-catchup applies only on the server-to-browser leg so a slow, backgrounded or disconnected browser tab can never stall an endpoint script.
  - [ ] Test slow and revoked subscribers, holes, duplicates, cap, empty output, restart and final hash through both sockets. Late authentic results correct only eligible jobs. Refuse auditor access even to replay.

- [ ] **P1.4 · Jobs and script runs** · Track S · Depends on: P1.4f, P1.5d
  - Spec: [TM] 15,35,50 [PR] 69–90,129,139,144–150 [MT] 23,88,91,93,95. Files: S / job integration tests.
  - [ ] A script library with versions, typed parameters, operating-system filters, a timeout and an output cap. A run is a job row that moves through queued, sent, acknowledged, running and finished, each change recorded with its time.
  - [ ] A job for an offline device waits and is delivered on reconnect until it expires. No job runs twice, proven by a test that drops the connection at every stage.
  - [ ] An ad-hoc script needs step-up. The audit entry holds the script's SHA-256, public parameters and secret names only (Q-29), the target, the exit code and the hash of the stored output.
  - [ ] Use a simulated process counter over the real server. At every fault point count exactly one successful normal launch and at most one on interrupted runs. Repeat P1.3f with live jobs and streams. Verify TM-50 before and after cancellation, expiry and purge.
  - Note (from `P1.2a`): the rows this step's routes name are in `authz.rs`: `RunApprovedScript`, `RunAdHocScript`, `CancelJob`, `SeeJobs`, `ReadJobOutput`, `ReadScriptText` and `EditTenantLibrary`. Three of their cells depend on the request, and the handler states each as a fact: `JobATechnicianCouldStart`, `ScriptApprovedForTechnicians`. A secret parameter is sealed with `SealingKeys::seal(SealedPlace::JobSecretEnv, <the job's id>, ...)`, which exists; the server's keys are in its state.
  - Note (from `P1.1`): a request to upgrade on the operator API must carry the operator origin, or the guard refuses it (TM-27), so a browser's live-output socket is already safe from another site's page. Whatever streams to the browser is a route in `operator_routes` like any other.
  - Note (from `P0.6`): `jobs` and `job_output` exist with every state of PR-77 and PR-139, and `TenantTx` can queue a job, claim a device's queued jobs four at a time, and expire one; `cross_tenant::due_job_expiry` is the sweep. Still to add: the library's functions, every other state change, storing output, and sealing a secret parameter into `secret_env_sealed`. A claim is written as a materialized CTE (MT-93): keep it so.
  - Note (from `P0.4`): on Windows a script's parameters reach PowerShell and `cmd` through the environment only, never the command line (PR-135), so the library's typed parameters are named as environment variables. The job states the server keeps are PR-139, and the hash in the audit entry is the server's own (PR-129). A parameter that a script declares as secret is recorded in the audit entry by name only, with no value and no hash (Q-29, TM-50). How a job marks one is PR-144 (`secret_env`), which also says when the server erases the value: when the job is acknowledged, when any frame about it is accepted, or when it reaches a final state, with expiry recorded within 5 minutes. PR-139 gained a server-side `cancelled` state for a job cancelled before it was acknowledged, and PR-75 now defines *acknowledged*.

- [ ] **P1.5a · Prove the TLS provider and import checks** · Track A, O · Depends on: P0.5
  - Spec: [TM] 1,8,15,19,41,52 [PR] 1–26,53,104,133,141,144–150. Files: AO / agent manifests, CI, scripts, licenses.
  - [ ] The TLS crypto provider (`aws-lc-rs` or `ring`) is chosen by building the agent with each for every target in CI, with the C runtime linked statically on Windows, and the choice and its reasons are recorded as a settled decision (R-2).
  - [ ] Record both target matrices and a failing runtime-import fixture. Submit the measured choice for owner approval before adding a D-row. Keep the provider change isolated from other manifest edits.

- [ ] **P1.5b · Transport and retry** · Track A · Depends on: P1.5a, P1.2r
  - Spec: [TM] 1,8,15,19,41,52 [PR] 1–26,53,104,133,141,144–150. Files: A / core transport, clock, retry.
  - [ ] Transport: rustls, TLS 1.3 only, compiled-in roots, an optional pinned server key and an optional HTTP proxy. The machine's trust store is never consulted. The local log distinguishes validity dates, issuer, name and pin failures (PR-109). Test wrong clock, inspection and wrong pin without claiming an unproven cause (R-7).
  - [ ] Reconnection uses jittered exponential backoff with a cap and survives the server's address changing. A test with a thousand simulated agents shows a server restart does not bring them all back in the same second.
  - [ ] Simulate skew, wall-clock jumps, long suspend, stale DNS, metered changes, captive HTML and a proxy demanding credentials. No credential forwarding, redirects, trust fallback or reconnect loop. Check Q-47 and PR-146.

- [ ] **P1.5c · Loop and durable cache** · Track A · Depends on: P1.5b
  - Spec: [TM] 1,8,15,19,41,52 [PR] 1–26,53,104,133,141,144–150. Files: A / core traits, driver, store.
  - [ ] `ownrmm-agent-core` holds the agent's loop with every operating-system call behind a trait, and a simulated driver, so the whole loop is tested on any machine without privilege.
  - [ ] An offline cache, written atomically, holds the last policy and any unsent results. A power cut in the middle of a write leaves the previous file intact.
  - [ ] Inject a short write, full disk, invalid integrity tag and interrupted replace at each boundary. Bound spool bytes and entries. Reject new work before discarding unacknowledged results. Retain the last verified policy.

- [ ] **P1.5d · Journal and start grant** · Track A · Depends on: P1.5c, P1.4a
  - Spec: [TM] 1,8,15,19,41,52 [PR] 1–26,53,104,133,141,144–150. Files: A / core journal, process simulation.
  - [ ] Run TM-15 with an empty, corrupt and rewound same-ID journal. Kill between writes and process events. Exercise missing parameter file, stale grants, cancellation and lost acknowledgments. Disconnect after grant and before spawn. Assert zero offline starts and at most one launch across the resumed and delayed original grants. No duplicate or ungranted process.

- [ ] **P1.5 · The agent core** · Track A · Depends on: P1.5d, P1.4
  - Spec: [TM] 1,8,15,19,41,52 [PR] 1–26,53,104,133,141,144–150. Files: A / core integration tests, resource budget.
  - [ ] Identity: the key is generated on first run and never leaves the machine. Enrollment, the handshake and re-enrollment after revocation are tested against a real server.
  - [ ] The agent's memory and CPU at idle are measured and recorded, and a budget is set from the measurement.
  - [ ] Record simulated idle baseline, build, duration, CPU and peak memory. Repeat on Windows in P1.6. A revoked credential cannot resume work.
  - Note (from `P0.5`): the frames, the handshake and the limits are in `ownrmm-proto`; `SigningKey::from_seed` takes 32 bytes that this crate draws from the operating system's random source, since the pure crates reach none. PR-144, item 4, says where an accepted job's parameters are kept until it starts (one file in the job's directory, durable before the journal write, deleted when the process is created) and that a job without that file ends `failed_to_start`.
  - Note (from `P0.4`): the journal and its rules are what make a job run at most once (PR-73 to PR-81, PR-136, PR-137, PR-141); the threat model's TM-15 says what the tests must kill and lose to prove it. The agent's own time limits are PR-127 and PR-131.

- [ ] **P1.6a · Define inventory** · Track P · Depends on: P1.3a
  - Spec: [TM] 9,16,39–41,45,49 [PR] 65–81,133–141,150 [MT] 13,95. Files: P / protocol, api, inventory fixtures.
  - [ ] Specify sections, bounded chunks, acknowledgments, canonical hashes, source time, privacy, capability and unknown states for every field below. Replay missing and out-of-order changes against PR-149 peers.

- [ ] **P1.6b · Store and serve inventory** · Track P, D, S · Depends on: P1.6a, P1.3
  - Spec: [TM] 9,16,39–41,45,49 [PR] 65–81,133–141,150 [MT] 13,95. Files: PDS / inventory migrations, queries, routes.
  - [ ] Test duplicate sections, old generations, a dropped chunk and a device without inventory. Verify tenant-scoped history, installed-version search and the last offline observation using API requests.

- [ ] **P1.6c · Windows service and custody** · Track A · Depends on: P1.5
  - Spec: [TM] 9,16,39–41,45,49 [PR] 65–81,133–141,150 [MT] 13,95 · Windows lab + CI. Files: A / os/windows service, identity, cache.
  - [ ] A Windows service under `LocalSystem` with install, start, stop, uninstall and restart-on-failure. Its program, configuration and key are writable only by `SYSTEM` and Administrators; the key is readable by `SYSTEM` alone and protected with DPAPI; the service path is quoted; nothing is loaded from a directory a standard user can write.
  - [ ] Exercise boot before network, SCM stop during work, restart throttling, crash recovery, pending deletion, invalid ACL and reparse points. Check handles, non-admin denial, no listener and durable DPAPI identity after restart.

- [ ] **P1.6d · Collect inventory** · Track A · Depends on: P1.6c, P1.6a
  - Spec: [TM] 9,16,39–41,45,49 [PR] 65–81,133–141,150 [MT] 13,95 · Windows lab + CI. Files: A / os/windows inventory.
  - [ ] Inventory: hostname, manufacturer, model and serial number, BIOS version and date, OS edition, build and activation, CPU, memory, disks with SMART health, BitLocker state, TPM version, Secure Boot, domain, Entra or workgroup join, the signed-in and last signed-in user, network adapters and addresses, installed software, services, local administrators, uptime and pending reboot, with the capability flags of D-9.
  - [ ] Compare each field with a dated independent OS observation, including per-user software and unloaded profiles. Record unavailable and access-denied data explicitly. Separate hardware, OS, network, software and account collectors into five sessions.

- [ ] **P1.6e · Verify readiness** · Track P, A · Depends on: P1.6d
  - Spec: [TM] 9,16,39–41,45,49 [PR] 65–81,133–141,150 [MT] 13,95 · Windows lab + CI. Files: PA / inventory spec and Windows licensing.
  - [ ] A Windows 10 device reports whether it meets Windows 11's hardware requirements (TPM 2.0, UEFI with Secure Boot, a supported processor, memory and storage), and which ones it fails. On Windows 10 the agent reports which Extended Security Updates licence year is activated, if any, read from Windows' own licence record; on every machine it reports whether the 2023 Secure Boot certificates are present. Sources are recorded in the spec with their date. [Windows 11 requirements](https://learn.microsoft.com/en-us/windows/whats-new/windows-11-requirements) · [ESU activation](https://learn.microsoft.com/en-us/windows/whats-new/enable-extended-security-updates) · [Secure Boot certificate expiry](https://support.microsoft.com/help/5062710)
  - [ ] Exercise activated, expired, absent and unreadable records. Firmware capability and certificate presence are separate. Never infer installed updates from entitlement.

- [ ] **P1.6f · Deliver inventory** · Track A, D, S · Depends on: P1.6b, P1.6e
  - Spec: [TM] 9,16,39–41,45,49 [PR] 65–81,133–141,150 [MT] 13,95 · Windows lab + CI. Files: ADS / inventory sender, storage, API.
  - [ ] The agent sends an inventory section only when its hash has changed, and in full after enrollment and once a day. The server keeps each section's current state and a history of its changes (Q-12), and a section that arrives unchanged writes nothing. The tables go in the four places of `AGENTS.md`, section 8, with their size at 2,500 devices worked out in `docs/schema.md`.
  - [ ] Lose a receipt and change a section twice offline. On reconnect compare the newest complete report to the console API, with no duplicate history.

- [ ] **P1.6g · Run scripts in Session 0** · Track A · Depends on: P1.6c, P1.4
  - Spec: [TM] 9,16,39–41,45,49 [PR] 65–81,133–141,150 [MT] 13,95 · Windows lab + CI. Files: A / os/windows process and pipes.
  - [ ] Scripts: PowerShell and CMD, with a timeout that ends the whole process tree, an output cap (continuing to drain stdout/stderr past the cap while discarding excess bytes so a chatty child process never deadlocks on a full Windows pipe), the exit code and live streaming. Parameters are passed as data and never spliced into a command line. Every script runs as `SYSTEM` in session 0. Nothing in 1.0 runs a script as the signed-in user, and the only process the agent starts in a user's session is `P3.2`'s notice mode, which runs no code from the server.
  - [ ] Use fixed absolute interpreters and a controlled environment. Test Unicode, empty values, metacharacters, both pipes flooded, descendant holding a pipe, stop and timeout. Verify no surviving process and no unexpected inherited handle.

- [ ] **P1.6h · Install and reconnect** · Track A · Depends on: P1.6f, P1.6g
  - Spec: [TM] 9,16,39–41,45,49 [PR] 65–81,133–141,150 [MT] 13,95 · Windows lab + CI. Files: A / installer, service configuration.
  - [ ] A scripted install takes the server address and an enrollment token and enrolls. (The MSI comes at `P4.4`.)
  - [ ] Deliver the token by protected input. Inspect logs and process arguments. Reboot, sleep, hibernate where supported, roam, reconnect behind a proxy and repeat PR-133 after interruption. Compare idle to P1.5.

- [ ] **P1.6 · The Windows agent** · Track A, O · Depends on: P1.6h
  - Spec: [TM] 9,16,39–41,45,49 [PR] 65–81,133–141,150 [MT] 13,95 · Windows lab + CI. Files: AO / CI, PE checks, lab matrix.
  - [ ] The release build links the C runtime statically (`+crt-static`), and a CI check of the PE import table fails on any C runtime DLL (`vcruntime*.dll`, `ucrtbase.dll`, `msvcr*.dll`) (R-2).
  - [ ] Verified on Windows 10, Windows 11 and Windows Server 2019 or later lab machines as well as CI's Windows runners, with what Defender said about the unsigned build recorded (R-3).
  - [ ] For each supported OS record build, install, inventory, one harmless script, audit, recovery and uninstall. Record untested variants under Remaining.
  - Note (owner, 2026-12-11): the extended inventory criterion and its longer list were added at the owner's request when the road to 2.0 was planned. Every item is read-only and adds no new risk. Windows 10's commercial ESU Year 1 ended on 2026-10-13, so the licence year decides whether a Windows 10 device is patched at all (`P3.3`).
  - Note (from `P0.2`): CI already builds both Windows targets and reads each executable's processor with `scripts/pe-machine.sh`. That script reads the header only; the import-table check needs a real PE reader, for example `llvm-readobj` from the pinned toolchain's `llvm-tools` component. `windows-latest` is Windows Server 2025 (2026-12-10).

- [ ] **P1.8a · Serve a same-origin development console** · Track W · Depends on: P1.2a
  - Spec: [TM] 22–27,35,50 [MT] 64–80,88,95,98. Files: W / web/scripts, e2e, design.
  - [ ] Dark and light themes from one set of tokens, documented in `docs/design.md` and shown on a `/style` page for the owner to review.
  - [ ] A strict Content-Security-Policy with no inline script or style, checked by the build, and no request to any other origin.
  - [ ] Serve the built console and proxy the API and health with both overwritten headers. Verify Secure host cookies on all five browser projects. Use trusted development TLS if needed. No cookie downgrade.

- [ ] **P1.8b · Exercise sign-in and operator setup** · Track W · Depends on: P1.8a, P1.2b
  - Spec: [TM] 22–27,35,50 [MT] 64–80,88,95,98. Files: W / web auth, operators, roles.
  - [ ] A step-up prompt appears wherever the server demands one, and an operator is never shown a control their role cannot use.
  - [ ] Walk bootstrap through second operator, passkey and TOTP, abandoned rotation, disable, sign-out and exact timeout. Challenge only on step_up_required and prevent duplicate submissions or replay after a tenant switch.

- [ ] **P1.8c · Enroll and browse devices** · Track W · Depends on: P1.8b, P1.6b
  - Spec: [TM] 22–27,35,50 [MT] 64–80,88,95,98. Files: W / web sites, tokens, fleet, devices.
  - [ ] Search a tenant's reported software by name and installed version. Results show device, site and inventory time. A two-tenant fixture includes identical product names, two versions and a device awaiting its first inventory. The device view also shows last-observed services while the device is offline.
  - [ ] Create, revoke and use a lab token, switch tenants with a pending response and verify no stale row crosses scope. Check live disconnect and archive.

- [ ] **P1.8d · Run and review jobs** · Track W · Depends on: P1.8c, P1.4
  - Spec: [TM] 22–27,35,50 [MT] 64–80,88,95,98. Files: W / web library, job, audit.
  - [ ] An authorized operator can close the browser after starting a read-only library diagnostic and return to its version, target, status and permitted output. Exercise an offline queue, a completed run, a failed or expired run, and a lost result (PR-139). An auditor sees the audit record with the output hash where available and cannot read output (MT-88).
  - [ ] Anything that came from an endpoint (a hostname, a software name, script output) is rendered as text and can never become markup.
  - [ ] Exercise cancellation and live catch-up. Verify secret names only in audit and warn before entering parameters (Q-29).

- [ ] **P1.8 · The operator console** · Track W · Depends on: P1.8d, P1.6
  - Spec: [TM] 22–27,35,50 [MT] 64–80,88,95,98. Files: W / web/e2e, design.
  - [ ] Sign-in with a passkey, or a password and TOTP; a tenant and site switcher; a live fleet table; a device page; the script library with a run and its live output; and the audit log.
  - [ ] Every page passes `@axe-core/playwright` at WCAG 2.2 AA in both themes and works by keyboard alone. Browser tests cover each flow and fail on any console error.
  - [ ] Use real API responses and one Windows lab run. Record manual AA checks for keyboard focus, zoom, contrast, errors and live status announcements.
  - Note (from `P1.2a`): the API's types are in `web/src/lib/api/types.ts`: `SignInRequest`, `SessionInfo` (who is signed in, their tenants and roles, and until when a step-up holds), `StepUpRequest`, `TenantInfo`, `SetTenantRoleRequest`, `AuditEvent` and `Page`. `docs/security.md`, section 14, lists the routes. A `401 unauthenticated` means sign in; a `403 step_up_required` means ask for a code and send the request again; a `403 permission_denied` means the control should not have been shown. A TOTP code is accepted once, so a step-up straight after signing in needs the authenticator's next code: say so in the prompt. The session cookie is always `Secure` and `__Host-`: check early what each of the five test browsers does with it on `http://localhost`, and if any refuses it, serve the local origin over TLS with a development certificate; the server has no switch that weakens the cookie and should get none. A session lasts 12 hours and ends after 60 minutes without a request (Q-45).
  - Note (from `P1.1`): the server does not serve the console's files, and answers nothing without the proxy's two headers. A developer's browser therefore needs one local origin that serves `web/build` (or Vite) and forwards `/api/*` and `/healthz` to the operator listener with `x-ownrmm-proxy` and `x-ownrmm-client-address` added: extend `web/scripts/serve-build.js` or Vite's proxy to do it, and set `OWNRMM_OPERATOR_ORIGIN` to that origin (`http://localhost:<port>` is accepted). The console's policy is `connect-src 'self'`, so the API must be same-origin in every setting.

- [ ] **P1.9a · Read-only host preflight** · Track O · Depends on: P1.1
  - Spec: [TM] 12,13,28,33,34,47,48,53,56 [PR] 1–4,118 [MT] 23,40, [security](docs/security.md). Files: O / deploy runbook.
  - [ ] The host's platform contract is re-read first and wins where this step differs. The release path, the configuration directory and the ports come from the contract and from what `ss -ltn` and `/etc/caddy/sites` show free. (The plan guessed `4330` and `4331`; `4330` was already in use on 2026-12-09.)
  - [ ] Record Q-35 module, ports, free space, contract, certificate renewal and pin overlap, cluster limits and backup scope. Record blockers privately. No DNS, shared configuration or service change.

- [ ] **P1.9b · Prepare isolated recovery** · Track O, S · Depends on: P1.9a, P1.4
  - Spec: [TM] 12,13,28,33,34,47,48,53,56 [PR] 1–4,118 [MT] 23,40, [security](docs/security.md). Files: OS / deploy backup checks, CLI, runbook.
  - [ ] Before live secrets, demonstrate separate sealing-key custody and restore on disposable data, an independently retained head per chain from the same [dump snapshot](https://www.postgresql.org/docs/18/app-pgdump.html), and TM-53 quarantine. Q-48 applies.

- [ ] **P1.9c · Rehearse upgrade and candidate** · Track O, S · Depends on: P1.9b, P1.8
  - Spec: [TM] 12,13,28,33,34,47,48,53,56 [PR] 1–4,118 [MT] 23,40, [security](docs/security.md). Files: OS / deploy/update.sh, unit, server startup.
  - [ ] Rehearse every supported old schema to current, repeat, concurrent migrate, lock timeout, insufficient space and failed candidate. On a clean install rehearse the same checks against an empty DB. Keep the serving version compatible through expansion. No destructive change while old code reads it. Candidate cannot take presence epoch, dispatch, sweep or accept clients. Fence the old process before activation. Fix forward after migration.

- [ ] **P1.9d · Provision and restrict access** · Track O · Depends on: P1.9c · **Owner gate:** each hostname and DNS record, each shared host change
  - Spec: [TM] 12,13,28,33,34,47,48,53,56 [PR] 1–4,118 [MT] 23,40, [security](docs/security.md). Files: O / deploy, unit, Caddy fragment.
  - [ ] The database is provisioned by the host's own tool with owner, web and migration roles, and migrations run as the migration role.
  - [ ] `ownrmm-server` runs as a sandboxed systemd unit with hard memory and CPU limits (Q-15), listening on loopback only.
  - [ ] In Caddy, the agent hostname forwards `/v1/agent/*` and nothing else, with its own rate-limit zones. The operator hostname answers only from the tailnet, checked from an address outside it. Both send the security headers on `200` and `304` responses alike.
  - [ ] Stop if Q-35 fails. Keep the web and migration roles separate. Test both marks, replaced address headers, proxy and server limits, no agent access to operator paths, anonymous local refusal and public tailnet denial. Count active, candidate and LISTEN against Q-15. Owner runs bootstrap privately. Record host hash timing.

- [ ] **P1.9e · Cut over and prove recovery** · Track O, S · Depends on: P1.9d
  - Spec: [TM] 12,13,28,33,34,47,48,53,56 [PR] 1–4,118 [MT] 23,40, [security](docs/security.md). Files: OS / deploy/update.sh, smoke, backup.
  - [ ] `deploy/update.sh` follows the contract's flow, fix-forward with no rollback: build outside the deploy lock, then stage, dump the database, migrate, run a candidate, switch, verify that `/healthz` reports the commit, and record. Connected agents reconnect by themselves after the restart.
  - [ ] The instance is entered in the host's backup and its restore check passes, and every other site on the host is confirmed healthy afterwards.
  - [ ] Check candidate revision on proxy-marked health and agent 404, all unrelated sites, independent down alert, connection drain and deploy lock. Compare recovered audit heads and test decryption without printing secrets.

- [ ] **P1.9 · The first deploy** · Track O · Depends on: P1.9e, P1.6, P1.8 · **Owner gate:** the hostnames and their DNS records (Q-2, Q-19), and any change to a shared service on the host (Q-7)
  - Spec: [TM] 12,13,28,33,34,47,48,53,56 [PR] 1–4,118 [MT] 23,40, [security](docs/security.md). Files: O / deploy smoke, lab log.
  - [ ] A lab Windows 11 machine and a lab Windows 10 machine enroll against the live endpoint over the public internet. To close this milestone, use the `P1.6` Windows agent and the console to see each machine's inventory, watch live output from a harmless diagnostic on each, and find the matching audit records. No production machine enrolls before `P6.4`.
  - Note (from `P1.2a`): the server also needs `OWNRMM_SEALING_KEYS` (`1:` and 64 hexadecimal characters from the host's own random source, made once). Without it no TOTP seed can be read. Where it lives and where its copy is kept follow Q-48: never in the database's backup or the configuration archive the host backs up, and the restore check of `P6.3` needs it. The first operator is created on the host by `ownrmm-cli bootstrap <email> <name>`, run once with that file's variables; it prints a password and a TOTP secret to the terminal, which the owner takes down then and nobody pastes anywhere. Measure one password hash on the host and put the number beside the Mac's in `docs/security.md`, section 15.
  - Note (from `P1.1`): what the server needs from the host is in `docs/security.md`, section 9, and `AGENTS.md`, section 10. The unit's root-only environment file holds `OWNRMM_DATABASE_URL`, the two listen addresses, `OWNRMM_OPERATOR_ORIGIN` and two proxy secrets that Caddy must also read without other accounts being able to. Caddy sets `x-ownrmm-proxy` and `x-ownrmm-client-address` on what it forwards, replacing a client's own, and closes idle connections to the server in under 60 seconds. `/healthz` exists on the operator listener only, so the candidate check asks that port with the two headers, and proves the agent listener is up by its `404`. Build with `OWNRMM_REVISION` set to the commit, and migrate with `ownrmm-server migrate` and `OWNRMM_MIGRATION_DATABASE_URL`. Decide Q-42 (marks or a Unix socket) from the contract before the first deploy.
  - Note (from `P0.4`): TM-48 (`P1.1` built the server's side: a request without the proxy's mark is refused) is proved here, from another unprivileged account on the host. A pinned server key is safe only if the proxy keeps its key across renewals and agents carry two pins (threat model, section 6, item 13); check what the host's Caddy does before any agent is given a pin.
  - Note (owner, 2026-12-10): the hostnames are `rmm-agent.<business domain>` and `rmm.<business domain>` (Q-34), and the pool is 10 or fewer (Q-15). If the host's Caddy lacks the Cloudflare DNS module, change nothing on Caddy and stop for the owner (Q-35).

- [ ] **P1.10a · Write the lab guide** · Track O · Depends on: P1.9
  - Spec: [TM] 8,15,24 [PR] 27–39 [MT] 80,88. Files: O / docs walkthrough.
  - [ ] A lab-only guide under `docs/`, using synthetic tenants and disposable VMs, goes from setup to first inventory, a harmless diagnostic and its audit entry, and then uninstalls the test agent. It gives a specific diagnosis for one deliberately mismatched TLS hostname.

- [ ] **P1.10b · Test the guide cold** · Track O · Depends on: P1.10a
  - Spec: [TM] 8,15,24 [PR] 27–39 [MT] 80,88. Files: O / docs walkthrough and findings.
  - [ ] A session that did not write the guide, started fresh with the guide and the lab's access details and nothing else, follows it from start to finish on lab VMs reset to their checkpoints. Its time to first inventory and every place it had to guess are recorded, and the guide is corrected for each.

- [ ] **P1.10 · The lab walkthrough** · Track O · Depends on: P1.10b · **Owner gate:** inviting anyone outside the owner's own team to follow it (Q-43)
  - Spec: [TM] 8,15,24 [PR] 27–39 [MT] 80,88. Files: O / docs/community-priorities.md.
  - [ ] A person who did not write the guide follows it the same way: the owner, or an outside evaluator once the owner has approved inviting one (Q-43). Record elapsed time to first inventory on completion, where they needed help or stopped, whether they found the result after reopening the console, and the one missing capability they name. Keep incomplete attempts in the [walkthrough findings](docs/community-priorities.md#what-could-change-the-ranking). This criterion waits on a person: it keeps the step open and blocks nothing in Phase 2.
  - Note (owner, 2026-12-10): this was one criterion of `P1.9`, split out so that the first deploy and the first usable milestone do not wait on a person's time. `P1.10a` and `P1.10b` are a session's to finish; `P1.10` itself is not. Only lab machines enroll against the owner's instance (`AGENTS.md`, section 10), so an outside evaluator needs an instance of their own, and the first supported way to install one is `P5.3`'s kit.

## Phase 2 · Defender and alerting

Prove Defender coverage, enforcement and reporting. Use P2.4b to rehearse observer-only operation before transferring control.

- [ ] **P2.1a · Compile Defender policy** · Track P · Depends on: P1.6, P1.9, P1.10b
  - Spec: [TM] 19,20 [PR] 92–96 [MT] 53–63,81,85,96 [DF] 61. Files: P / policy fold and protocol fixtures.
  - [ ] The compiled document is versioned and reproducible byte for byte, so its hash identifies it.
  - [ ] Unit and property tests cover every merge rule in the spec, including lists that add up across levels (exclusions) and values a lower level may not weaken.
  - [ ] Permute equivalent input and compare canonical bytes, locks, winning values and provenance. Test conflict at every level.

- [ ] **P2.1 · `ownrmm-policy`: the cascade and the diff** · Track P · Depends on: P2.1a
  - Spec: [TM] 19,20 [PR] 92–96 [MT] 53–63,81,85,96 [DF] 61. Files: P / policy diff and property tests.
  - [ ] A pure crate. Given the policies at each level it compiles one device's effective policy, with the level that set each value. Given desired and actual state it returns a typed diff.
  - [ ] Vary capabilities alone. The compiled bytes stay identical (MT-59). Evaluation on agent and server returns not applicable with the reason for an unsupported setting, never an error.
  - [ ] Test every weakening with and without changes to the effective value, including same-value explicit overrides of a built-in floor, moving a device and assignment to an empty tag.
  - Note (from `P0.4`): the merge is defined as a fold in MT-85, and its tests are MT-81. The compiled document always carries every setting's value; "not applicable" is judged by the server for display and by the agent for enforcement, and never changes the document (MT-59). The Defender family's settings, kinds and built-in values are section 4 of the baseline.

- [ ] **P2.2a · Resolve Defender interface gaps** · Track P, A · Depends on: P2.1, P1.6
  - Spec: [TM] 19–21,52 [PR] 92–96 [MT] 59,96 [DF] 1–63 · Windows lab + CI. Files: PA / defender-baseline section 11, Windows probes.
  - [ ] Resolve all thirteen open checks before depending on their results. One session per related group. Record dated Microsoft sources, OS, platform version, policy owner and readback. Never write a GPO value to simulate support (Q-28).

- [ ] **P2.2b · Observe protection** · Track A · Depends on: P2.2a
  - Spec: [TM] 19–21,52 [PR] 92–96 [MT] 59,96 [DF] 1–63 · Windows lab + CI. Files: A / os/windows Defender reads.
  - [ ] Reads Tamper Protection and never tries to change it. Reports signature age and alerts past 48 hours. Reports the exclusions present and flags any that policy does not allow.
  - [ ] Exercise every DF-56 state, signature age equal to and over 48 hours, and exclusions with and without visibility. Produce local findings and verify their delivery again in P2.6. An unreadable list cannot prove compliance.

- [ ] **P2.2c · Apply and check baseline** · Track A · Depends on: P2.2b
  - Spec: [TM] 19–21,52 [PR] 92–96 [MT] 59,96 [DF] 1–63 · Windows lab + CI. Files: A / os/windows Defender writes.
  - [ ] Reads and writes every setting in the baseline through the interface the spec names for it: real-time, behaviour, IOAV and script scanning; network protection; PUA protection; cloud protection with its block level and timeout; and every attack surface reduction rule in each of its modes. Per-rule exclusions are stored, validated and shown with their scope, and applied only through an interface verified on lab machines; otherwise each is reported not applicable with the reason, never broadened to a global exclusion and never written as Group Policy's registry value (Q-28).
  - [ ] After every write it reads the value back. A value that will not hold because Tamper Protection, Group Policy, an MDM or another antivirus owns it is reported once as managed elsewhere, with what owns it, and is not retried in a loop (R-4).
  - [ ] Run one family per session. Prove every supported mode by readback even after [apparent success](https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview). Test rule and action alignment, unavailable dependencies, stricter local state and no writes on undeclared Server. Keep unproven per-rule application open under Q-28.

- [ ] **P2.2 · Defender on Windows 10, 11 and Server** · Track A · Depends on: P2.2c
  - Spec: [TM] 19–21,52 [PR] 92–96 [MT] 59,96 [DF] 1–63 · Windows lab + CI. Files: A / Windows integration tests.
  - [ ] Verified on Windows 10, Windows 11 and Windows Server lab machines, including one with Tamper Protection on and one with a conflicting Group Policy.
  - [ ] Verify DF-41 suppression across restarts and after a policy change. Check DF-63 never removes an exclusion added independently.
  - Note (from `P0.4`): Microsoft's documentation leaves thirteen things open, listed in section 11 of the spec. Establish each on the lab machines and record it in the spec before writing the code that depends on it, starting with which settings the WMI `Set` method accepts (DF-7). Per-rule exclusions are stored and not applied in 1.0 unless this step verifies a supported local way (Q-28). Network protection and PUA protection start in `audit` (Q-30), and a server is left alone until its primary antivirus is declared (Q-31).

- [ ] **P2.3a · Detect antivirus ownership** · Track A · Depends on: P2.2
  - Spec: [TM] 19–21 [PR] 92–96 [MT] 96 [DF] 45,60 · Windows lab + CI. Files: A / os/windows AV state.
  - [ ] The agent reports every antivirus registered with Windows Security Center and its state, and whether Defender is active, passive or off. While another antivirus owns protection, Defender policy is reported as `docs/spec/defender-baseline.md` says, never as drift.
  - [ ] On Server require explicit declaration. Test absent provider, unavailable Security Center, stale registration, passive and no protection. Report unknown or unprotected separately and exercise DF-49.

- [ ] **P2.3 · Third-party antivirus and the Defender handover** · Track A · Depends on: P2.3a, P2.4
  - Spec: [TM] 19–21 [PR] 92–96 [MT] 96 [DF] 45,60 · Windows lab + CI. Files: A / Windows handover tests.
  - [ ] When that antivirus is removed and Defender becomes active, the agent applies the cached Defender policy within one drift interval and reports the change. Tested on a lab machine by installing and then removing a third-party antivirus (Q-22).
  - [ ] Disconnect across removal and reboot. Time the worst jitter case. Recheck all settings on transition, retain evidence for upload and stop rollout if protection fails to activate.
  - Note (from `P0.4`): the spec leaves a Windows Server alone until an operator declares which antivirus is primary there (`server_primary_antivirus`, DF-60), because the agent cannot see another product on a server. The handover is DF-45 to DF-49.

- [ ] **P2.4a · Persist and deliver policy** · Track P, D, S · Depends on: P2.1
  - Spec: [TM] 19,20,39,40,52 [PR] 92–96,146,149 [MT] 59,95,96 [DF] 41,61. Files: PDS / policy storage, channel, report API.
  - [ ] Specify report and acknowledgement first. First prove the existing six-value compliance constraint rejects DF-56 states such as not_enforced and drift. Add a forward migration and round-trip all nine DF-56 states. Preserve historical values explicitly. Test compile on assignment, changed hash, incompatible family, stale acknowledgement and reconnect through real channel.

- [ ] **P2.4b · Enforce offline** · Track A · Depends on: P2.4a, P2.2
  - Spec: [TM] 19,20,39,40,52 [PR] 92–96,146,149 [MT] 59,95,96 [DF] 41,61 · Windows lab + CI. Files: A / core policy cache and cycle.
  - [ ] The agent stores the compiled policy, checks for drift on the schedule the policy sets (15 to 60 minutes), and repairs it with no connection to the server. Results queue and upload on reconnect.
  - [ ] The cached policy is protected like the device key. A cache that fails its integrity check is discarded and reported, never applied.
  - [ ] Include an explicit observation-only policy for P6.4 with no local writes across reboot. A change of ownership must satisfy MT-96. Use a monotonic cycle deadline. Bound jitter by the handover limit, trigger a check on resume, persist DF-55 across crash and never replace good state with a corrupt incoming document.

- [ ] **P2.4 · Offline enforcement** · Track A, S · Depends on: P2.4b
  - Spec: [TM] 19,20,39,40,52 [PR] 92–96,146,149 [MT] 59,95,96 [DF] 41,61 · Windows lab + CI. Files: AS / offline lab tests and report ingest.
  - [ ] A test cuts the network, changes a setting by hand, and sees it restored and later reported.
  - [ ] Disconnect during report, restart after repair and replay. Exactly one transition per change, no repeated action on duplicate policy. Test wrong-device and 180-day stale peers.

- [ ] **P2.5a · Authorize policy changes** · Track P, D, S · Depends on: P2.4a
  - Spec: [TM] 20,21,23,24 [PR] 92–96 [MT] 63,80,95,96 [DF] 56,61. Files: PDS / policy API and assignments.
  - [ ] Exercise create, preview, edit, delete, assignment and moves across site, ring and tags via MT-98. Race two previews. Reject stale base and re-evaluate weakening inside commit. A refused move changes no target.

- [ ] **P2.5g · Recompile across tenants** · Track P, D, S · Depends on: P2.5a
  - Spec: [TM] 20,23,24 [PR] 92–96 [MT] 41,62,63,86,96 [DF] 61. Files: PDS / global policy, tenant sweep and channel.
  - [ ] Change global policy and built-ins separately. Resume a stopped sweep over two tenants with simultaneous local edits. Verify each affected hash reaches its device, no stale version wins and the super-admin proof and platform audit are required for weakening.

- [ ] **P2.5b · Edit and preview** · Track W · Depends on: P2.5g, P2.4
  - Spec: [TM] 20,21,23,24 [PR] 92–96 [MT] 63,80,95,96 [DF] 56,61. Files: W / web policy forms and e2e.
  - [ ] Operators edit policy at each level, see any device's effective policy with where each value came from, and preview what a change will alter before saving it. Weakening a Defender setting needs step-up (D-14).
  - [ ] Reconcile preview and committed version and per-setting provenance. Include empty scope and a conflict that requires a new preview.

- [ ] **P2.5 · Policy editing and the compliance matrix** · Track S, W · Depends on: P2.5b, P2.3
  - Spec: [TM] 20,21,23,24 [PR] 92–96 [MT] 63,80,95,96 [DF] 56,61. Files: SW / matrix API, web/e2e.
  - [ ] One screen shows every authorized tenant, site and device with counts for compliant, drifting, failing, not applicable, stale and unknown, with the desired and actual value of each field that differs. It stays responsive at 2,500 devices (measured).
  - [ ] Show the time of the last Defender observation and which authority controls a setting when known. Document when a report becomes stale. A fixture that resumes heartbeats without a fresh Defender report stays visibly stale and is excluded from the current compliant count.
  - [ ] Drill into every DF-56 state. Report unknown and stale separately. For 2,500 devices record host, dataset and p95 filter-to-visible over 30 changes in both themes. Require ≤1 second on the recorded test machine.

- [ ] **P2.6a · Bound metric growth** · Track P, D, S · Depends on: P1.6, P1.9, P1.10b
  - Spec: [TM] 21,34,37,38 [PR] 59,110,149 [MT] 23,84,95 [DF] 41,56. Files: PDS / heartbeat, partitions, scheduler, schema.
  - [ ] Replay 14 days of minute samples and 13 months of hourly data. Verify startup and daily partition creation, idempotent rollups before expiry, missed runs and late arrivals. Include indexes, WAL, backup space and disk alert threshold (Q-41).

- [ ] **P2.6b · Ingest metrics** · Track A, S · Depends on: P2.6a
  - Spec: [TM] 21,34,37,38 [PR] 59,110,149 [MT] 23,84,95 [DF] 41,56 · Windows lab + CI. Files: AS / Windows metrics and heartbeat ingest.
  - [ ] A 60-second heartbeat carries CPU, memory and disk figures. Storage is partitioned by time and old partitions are dropped on schedule (Q-12), with the table's size at 2,500 devices worked out in `docs/schema.md`.
  - [ ] Test missing disks and discontinuous counters, duplicate heartbeat and stalled database. Keep liveness independent of metric freshness.

- [ ] **P2.6c · Track one incident** · Track P, D, S, W · Depends on: P2.6b, P2.4a
  - Spec: [TM] 21,34,37,38 [PR] 59,110,149 [MT] 23,84,95 [DF] 41,56. Files: PDSW / alert migrations, API, monitor worker, web.
  - [ ] Monitors (disk space, a service's state, event log matches, an unexpected local administrator, signature age, pending reboot, missing 2023 Secure Boot certificates) raise alerts that are deduplicated, suppressed while flapping, and acknowledged by an operator.
  - [ ] Group simultaneous device-offline notifications within one tenant and site. A test drops ten monitored devices, checks one site notification with all ten devices still inspectable, then restores nine and verifies the remaining device stays visible. Describe the observed connectivity loss without guessing its cause.
  - [ ] One monitor per session. Test at the exact threshold and one sample either side. Pin debounce, flap, recovery and stale thresholds in fixtures. Race acknowledgment with recovery. Reopen and replay after restart with stable event IDs. Include duplicate-key and unauthorized exclusion findings.

- [ ] **P2.6d · Constrain outbound delivery** · Track S · Depends on: P2.6c
  - Spec: [TM] 21,34,37,38 [PR] 59,110,149 [MT] 23,84,95 [DF] 41,56. Files: S / destinations, delivery worker.
  - [ ] Exercise test and delivery against TM-38 for every resolved address, IPv6, redirects, DNS change, timeout, payload ceiling and TLS failure. Connect only to checked addresses. No implicit proxy or credentials in diagnostics. Bound queue, rate, retries and expose permanent failure.

- [ ] **P2.6e · Deliver notifications** · Track S, W · Depends on: P2.6d
  - Spec: [TM] 21,34,37,38 [PR] 59,110,149 [MT] 23,84,95 [DF] 41,56. Files: SW / channel adapters, web alert settings.
  - [ ] Alerts route per tenant to SMTP, JSON webhooks, Discord, Slack, ntfy and Pushover. Each channel has a test button, its secrets are stored encrypted, and a webhook cannot be pointed at the server's own network.
  - [ ] Document a versioned webhook payload with tenant scope, incident ID, event ID and state. A test receiver opens one synthetic ticket and closes it on recovery, including a retried delivery of each event. The same outage at a second tenant has its own incident.
  - [ ] One adapter and controlled receiver per session. Exercise markup, mentions, failed send, duplicate delivery and delayed recovery. No real recipient or account by default. Verify DF-41 notifications and high-severity exclusion alerts on lab reports.

- [ ] **P2.6f · Report uninstall** · Track P, A, S · Depends on: P2.6c
  - Spec: [TM] 21,34,37,38 [PR] 59,110,149 [MT] 23,84,95 [DF] 41,56 · Windows lab + CI. Files: PAS / protocol, Windows uninstaller, routes and alerts.
  - [ ] An agent that is uninstalled sends a final frame first, and the device shows "agent removed" (with who removed it, where Windows records that) apart from "offline", with an alert of its own. A device that falls silent without that frame stays "offline".
  - [ ] Add the step-up protected uninstall route and test local removal separately. Also test missing receipt, sudden power loss and an unauthenticated removal report. Persist confirmed history, with unknown actor if attribution is unavailable. Recheck with MSI in P4.4.

- [ ] **P2.6 · Metrics, monitors and alerts** · Track P, A, S, W · Depends on: P2.6e, P2.6f, P2.3
  - Spec: [TM] 21,34,37,38 [PR] 59,110,149 [MT] 23,84,95 [DF] 41,56 · Windows lab + CI. Files: PASW / Windows observations, catalog, relay identity, alerts.
  - [ ] A monitor raises a high-severity alert when a remote-access product that is not on the tenant's allowlist appears in a device's installed software, services or running processes. The list of products is kept in the repository with its sources and date, and RustDesk pointed at the tenant's own relay is allowed by default (D-19).
  - [ ] Test each evidence source alone. Unknown or mismatched relay never inherits the trusted exception. Use the same identity check again in P4.1.
  - Note (from `P0.6`): `metric_samples` and `metric_rollups` exist, partitioned by day and by month, and `cross_tenant::roll_partitions` makes and drops their partitions; the server must call it when it starts and once a day. Measured: about 23 GB at 2,500 devices, over half of it keys (`docs/schema.md`, section 8). Decide the tables' key by measurement before storing a sample (Q-41, `P2.6a`); MT-84 stands unless the owner rewords it. `alerts`, `alert_routes` and the delivery sweep (`cross_tenant::due_alert_delivery`) exist in their smallest form.
  - Note (owner, 2026-12-11): two criteria of this family were added from the research of that day. An alert on agent removal is among the most requested features on Atera's public board (1,505 votes), and Huntress reports a 277% rise in 2025 in attackers' abuse of legitimate remote-access tools ([Huntress 2026 threat report](https://www.huntress.com/resources/2026-cyber-threat-report)). An uninstall that needs a code from the console is `P15.5`.

- [ ] **P2.7a · Persist rules safely** · Track P, D · Depends on: P1.4, P2.6
  - Spec: [TM] 15,23,50 [PR] 139,144–148 [MT] 89,95,97. Files: PD / tenancy, rule schema, jobs, sweep.
  - [ ] Specify app.x_due_schedules, rule FK and unique occurrence before implementation. Concurrent workers and a restart create one job per occurrence. Test missed times, DST fold, cooldown and automatic loop cutoff. Reject secret parameters (Q-39).

- [ ] **P2.7b · Evaluate triggers** · Track S · Depends on: P2.7a
  - Spec: [TM] 15,23,50 [PR] 139,144–148 [MT] 89,95,97. Files: S / scheduler, incidents, enrollment.
  - [ ] Every automatic run is attributed in the audit log to its rule and to the operator who created the rule.
  - [ ] Recheck creator, permissions, immutable version, scope and approval before each dispatch. Archive, demotion or withdrawn approval stops pending triggers and raises the MT-89 alert. Onboarding fires once despite PR-35. Audit refusals.

- [ ] **P2.7 · Schedules and triggered remediations** · Track S, W · Depends on: P2.7b
  - Spec: [TM] 15,23,50 [PR] 139,144–148 [MT] 89,95,97. Files: SW / rule routes and web/e2e.
  - [ ] A library script runs on a schedule, on enrollment (an onboarding bundle), or when a monitor fails, with a limit on how often a trigger may fire so that a remediation cannot loop.
  - [ ] Set each trigger through the console, provoke twice, verify cooldown, disable and check the next occurrence did not run. Bind signed tenants to P4.6 before enablement.
  - Note (from `P0.6`): the table of rules does not exist yet. This step creates it (tenant-owned: the three places `AGENTS.md` section 8 names), adds the foreign key from `jobs.rule_id`, and adds its sweep, `app.x_due_schedules`, to the spec's section 7 first (MT-36, MT-93).
  - Note (from `P0.5`): a schedule or trigger cannot carry a secret parameter in 1.0 unless the owner decides otherwise (Q-39; PR-144, item 6).

## Phase 3 · Windows Update

- [ ] **P3.1a · Write patch rules first** · Track P · Depends on: P1.6, P1.9, P1.10b
  - Spec: [TM] 19,45,52 [PR] 65,146,149 [MT] 59, `docs/spec/patching.md` (P3.1a). Files: P / docs/spec/patching.md, protocol, api.
  - [ ] Number rules and require a second reading. Define UpdateID plus revision, multiple or absent KBs, source, release evidence, supersedence, policy, approvals, notice and restart state machines. Include [async completion](https://learn.microsoft.com/en-us/windows/win32/wua_sdk/guidelines-for-asynchronous-wua-operations) and [partial results](https://learn.microsoft.com/en-us/windows/win32/api/wuapi/ne-wuapi-operationresultcode) with tests.

- [ ] **P3.1b · Scan and report** · Track A · Depends on: P3.1a
  - Spec: [TM] 19,45,52 [PR] 65,146,149 [MT] 59, `docs/spec/patching.md` (P3.1a) · Windows lab + CI. Files: A / os/windows WUA scan.
  - [ ] Reports each update's KB, title, categories, severity, size and state, and whether a reboot is pending. Reports where updates come from (Microsoft Update or WSUS) and does not fight a WSUS or Group Policy configuration.
  - [ ] Exercise offline, WSUS unavailable, externally managed, empty scan and changed revision. Keep the last successful scan distinct from the failed attempt. Never change the configured source.

- [ ] **P3.1c · Download and install** · Track A · Depends on: P3.1b
  - Spec: [TM] 19,45,52 [PR] 65,146,149 [MT] 59, `docs/spec/patching.md` (P3.1a) · Windows lab + CI. Files: A / os/windows WUA worker.
  - [ ] Search, download and install through the WUA COM interfaces (`IUpdateSession`, `IUpdateSearcher`, `IUpdateDownloader`, `IUpdateInstaller`) on a dedicated COM thread, with timeouts and cancellation, never blocking the agent's loop (R-8).
  - [ ] Test per-item HRESULTs, partial success, busy agent, pending reboot, declined terms, attention required, low disk, metered pause, cancellation and late callback. Persist intent before starting. No overlapping mutation. Rescan after uncertain completion before retry.

- [ ] **P3.1 · The Windows Update Agent driver** · Track A · Depends on: P3.1c
  - Spec: [TM] 19,45,52 [PR] 65,146,149 [MT] 59, `docs/spec/patching.md` (P3.1a) · Windows lab + CI. Files: A / Windows update integration.
  - [ ] Verified on Windows 10, Windows 11 and Windows Server lab machines, including a failed install and a reboot in the middle of one.
  - [ ] Compare individual revision results with post-reboot installed state. Successful batch status alone cannot close an update. Record unresolved outcomes separately.

- [ ] **P3.2a · Calculate eligibility** · Track P · Depends on: P3.1, P2.1
  - Spec: [TM] 19,23,52,54 [PR] 92–96,146,149 [MT] 63,69,95, `docs/spec/patching.md` (P3.1a). Files: P / policy, time fixtures, patching spec.
  - [ ] Rings `Canary` (+0 days), `Standard` (+7) and `Critical` (+14, or manual approval) defer an update from its release date. Categories can be included or excluded, and a KB can be approved, declined or held at any level of the cascade.
  - [ ] Maintenance windows are in the device's local time and survive a daylight-saving change (tested). Nothing installs outside a window unless an operator says so.
  - [ ] Test missing release evidence, conflicting hold and approval, supersedence, cross-midnight windows, skipped and repeated local times, zone change and resume. Skip nonexistent slots, consume repeated occurrences once. Unknown eligibility defers. Audit scoped overrides.

- [ ] **P3.2b · Approve and distribute** · Track P, D, S, W · Depends on: P3.2a, P2.4
  - Spec: [TM] 19,23,52,54 [PR] 92–96,146,149 [MT] 63,69,95, `docs/spec/patching.md` (P3.1a). Files: PDSW / approval schema, policy API, web rings.
  - [ ] Walk every approval, hold, exception and reboot action through its permission row. Require fresh preview after concurrent change. Verify the effective version on the intended device and none on a foreign one.

- [ ] **P3.2c · Prove notice isolation** · Track P, A · Depends on: P3.1a
  - Spec: [TM] 19,23,52,54 [PR] 92–96,146,149 [MT] 63,69,95, `docs/spec/patching.md` (P3.1a) · Windows lab + CI. Files: PA / patching spec, os/windows notice.
  - [ ] The notice reaches each signed-in user. The service starts `ownrmm-agent` in notice mode in that user's session, handing it one pipe handle and nothing else, and it shows the policy's message with Snooze (up to the policy's limit) and Restart now. No port, no named pipe and no second executable (D-2); the notice process runs as the user, holds no key, and can do nothing but report the user's choice. The service treats what arrives on the pipe as untrusted input from that user: a fixed set of bounded messages, none of which can make the service start anything. Tested with two users signed in, a locked session and none, and with a notice process replaced by one that sends malformed and oversized messages.
  - [ ] Prove the cross-session handoff before relying on it. Windows [forbids cross-session handle inheritance](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw). Require a verified post-start transfer of one restricted handle. No inherited service handles, listener or named pipe. Defer on failure.

- [ ] **P3.2d · Enforce reboot policy** · Track A · Depends on: P3.2b, P3.2c
  - Spec: [TM] 19,23,52,54 [PR] 92–96,146,149 [MT] 63,69,95, `docs/spec/patching.md` (P3.1a) · Windows lab + CI. Files: A / Windows patch and notice scheduler.
  - [ ] Reboot policy is one of suppress, notify with snooze, or only inside a window. A test shows a signed-in user is never rebooted without the notice the policy promises.
  - [ ] Disconnect after policy receipt. Enforce the cached approvals, window and reboot limits through restart. No newly approved work on uncertain time (P2.4).
  - [ ] Prove P6.4 observation-only devices neither install nor initiate reboots. Recheck policy, user sessions and window immediately before install and restart. Persist snoozes through reboot. Test conflicting replies, locked or newly connected users, stale reply and lost notice. Never catch up a missed reboot or interrupt an in-progress WUA operation at window close.

- [ ] **P3.2 · Rings, approvals, windows and reboots** · Track A, S, W · Depends on: P3.2d, P2.6
  - Spec: [TM] 19,23,52,54 [PR] 92–96,146,149 [MT] 63,69,95, `docs/spec/patching.md` (P3.1a) · Windows lab + CI. Files: ASW / availability events, patch UI and lab.
  - [ ] Planned patch maintenance can silence expected reboot-related availability notifications for the selected devices until the window ends. Keep their event history. A lab test verifies that an unrelated security alert is still delivered and a device still unavailable after the window alerts again.
  - [ ] Exercise normal and offline install through signed-in user notice to verified post-reboot state in each ring. Confirm suppress never reboots.
  - Note (owner, 2026-12-11): the criterion for a notice the person at the desk can see was added because the agent runs as `SYSTEM` with no window, and no step built anything the person at the desk can see. Write how the notice mode is started and what the pipe carries into `docs/spec/patching.md` first; it is also the base for 2.0's end-user tray app.

- [ ] **P3.3a · Store scan evidence** · Track P, D, S · Depends on: P3.2
  - Spec: [TM] 24,35,36 [PR] 149 [MT] 80,95, `docs/spec/patching.md` (P3.1a). Files: PDS / patch history, scope queries, servicing data.
  - [ ] Verify versioned dated lifecycle sources by edition, build, entitlement and time. Persist revision, release evidence, install, exception actor and reason for a full rolling year. Unknown dates stay outside verified targets and remain visible.

- [ ] **P3.3b · Browse compliance** · Track S, W · Depends on: P3.3a
  - Spec: [TM] 24,35,36 [PR] 149 [MT] 80,95, `docs/spec/patching.md` (P3.1a). Files: SW / patch dashboard, API.
  - [ ] A dashboard of patch state by tenant, site, ring and device, a fleet-wide pending-reboot view, and each device's history.
  - [ ] Compare every rollup and drilldown to a fixed two-tenant dataset with missing observations. A failed scan cannot turn the last result green.

- [ ] **P3.3c · Export one frozen scope** · Track S · Depends on: P3.3b
  - Spec: [TM] 24,35,36 [PR] 149 [MT] 80,95, `docs/spec/patching.md` (P3.1a). Files: S / export routes and rendering.
  - [ ] CSV and PDF exports for an insurer or an auditor, generated on the server with no outside service, stating the date, the scope and the policy in force.
  - [ ] Exercise inventory and compliance exports as well as patch state, including cross-tenant and auditor cases. Test both formats against concurrent updates, revoked role, foreign IDs, formula prefixes after whitespace, embedded newlines and external PDF resources. Open both offline and count rows.

- [ ] **P3.3 · Patch compliance and exports** · Track S, W · Depends on: P3.3c
  - Spec: [TM] 24,35,36 [PR] 149 [MT] 80,95, `docs/spec/patching.md` (P3.1a). Files: SW / patch UI and export reconciliation.
  - [ ] Show the last successful Windows scan, latest attempt and reason, effective ring and next eligible window where known. Test a verified installation, failed scan, pending reboot, missed window and a stale or never-scanned laptop. The dashboard and both exports reconcile to the same scoped device total for the same snapshot, with stale and unknown devices counted separately from verified compliance.
  - [ ] A device past the end of applicable Microsoft servicing is labelled out of servicing and never shown as fully patched. Test Windows 10 cases for an out-of-service edition, a still-serviced LTSC edition, and a release with confirmed or unknown ESU coverage. A Windows 10 device is labelled ESU-covered only when the licence year it reports (`P1.6`) covers the current ESU year. A successful scan with zero offered updates cannot establish coverage. The dashboard and both exports preserve the distinction.
  - [ ] Patch latency. Each tenant sets a target in days for each severity (default 14 for critical, 30 for important). The dashboard and both exports show, per device and severity, the days from an update's release to its verified install, the share of updates that met the target over the last 12 months, and each exception with who recorded it and why. Tested with a fixture that misses one target and records one exception. [Cyber Essentials v3.3](https://www.ncsc.gov.uk/files/cyber-essentials-requirements-for-it-infrastructure-v3-3.pdf) · [HIPAA Security Rule proposal, 2025](https://www.govinfo.gov/content/pkg/FR-2025-01-06/html/2024-30983.htm)
  - Note (owner, 2026-12-11): the latency criterion was added because cyber-insurance applications now ask for days to patch against a target over twelve months, not only for the state today. The 2025 HIPAA proposal (critical within 15 days, high within 30) was not final when this was written. [Microsoft servicing tables](https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client) · [Windows 10 ESU](https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates)

## Phase 4 · Remote support, backups and signed distribution

- [ ] **P4.1a · Observe the relay** · Track P, A, S · Depends on: P1.6, P2.6
  - Spec: [TM] 18,23,24,38 [PR] 149,152 [MT] 69,95 · Windows lab + CI. Files: PAS / Windows inventory, relay monitor.
  - [ ] The agent reports the RustDesk ID, service state and version, and the configured server and its public key. A monitor fails when they differ from the tenant's own relay.
  - [ ] Reject unknown identity, stale observations and mismatch in either field. Reuse P2.6 fixtures.

- [ ] **P4.1b · Audit connect** · Track S, W · Depends on: P4.1a
  - Spec: [TM] 18,23,24,38 [PR] 149,152 [MT] 69,95. Files: SW / launch API and device UI.
  - [ ] Every device row and page has a Connect action that opens `rustdesk://<id>` and writes an audit entry. No RustDesk password or permanent credential is stored on the server.
  - [ ] In the lab, show a technician the last reported service and relay state before connecting. Exercise a healthy device, a stopped service and a relay mismatch. The latter two explain what needs attention. The audit entry identifies a launch request and only reports a completed connection if there is independent session evidence.
  - [ ] Parse only a canonical ID. Denied permission, unexpected URI components or failed audit produce no launch. Never infer a connection from a click.

- [ ] **P4.1 · The RustDesk bridge** · Track A, S, W · Depends on: P4.1b
  - Spec: [TM] 18,23,24,38 [PR] 149,152 [MT] 69,95 · Windows lab + CI. Files: ASW / Windows repair, tenant configuration, web.
  - [ ] Deploy or repair downloads the installer from the source the tenant configures and installs it only after its SHA-256, its Authenticode signature and its signer match pinned values.
  - [ ] OwnRMM contains no RustDesk code and redistributes no RustDesk binary ([AGENTS.md](AGENTS.md#12-repository-boundaries)).
  - [ ] Refuse changed bytes, wrong signer, old pin and changed destination. Recheck the artifact at execution and the service after repair. Include all repair paths in P4.6.

- [ ] **P4.2a · Read backup results** · Track P, A, S · Depends on: P2.6
  - Spec: [TM] 24,34,37,38 [PR] 149 [MT] 80,95 · Windows lab + CI. Files: PAS / Windows monitors, observations.
  - [ ] Duplicati: each job's last run, result, duration and last error, read on the machine. No passphrase or storage key ever reaches the server.
  - [ ] Allowlist fields and redact diagnostic strings before transmission. Inspect synthetic raw frames and logs for fixture secrets.

- [ ] **P4.2b · Check bucket freshness** · Track D, S · Depends on: P2.6d
  - Spec: [TM] 24,34,37,38 [PR] 149 [MT] 80,95. Files: DS / bucket config and outbound worker.
  - [ ] An optional Backblaze B2 freshness check, using a read-only key scoped to one bucket and stored encrypted.
  - [ ] Verify bucket scope with a test service, paginated results, stale object, failed authentication and forbidden destinations. No write, deletion or backup decryption permission.

- [ ] **P4.2 · Backup monitors** · Track S, W · Depends on: P4.2a, P4.2b, P3.3
  - Spec: [TM] 24,34,37,38 [PR] 149 [MT] 80,95. Files: SW / backup API, device page, alerts.
  - [ ] Backup state appears beside patch and Defender state and feeds the same alerts.
  - [ ] Show the source and time of the last Duplicati result and of the optional B2 observation separately. Test a failed job with a recent object, a successful but overdue job, and a device with no report. A backup monitor labels recovery as untested unless a restore has actually been verified.

- [ ] **P4.3a · Specify terminal lifecycle** · Track P · Depends on: P1.4
  - Spec: [TM] 16–18,23,26,27,49,51 [PR] 149,152 [MT] 80,95. Files: P / protocol and API.
  - [ ] Specify bounded frames and rates, resize, idle and hard limits, authorization loss, teardown on either disconnect and crash audit. No input, transcript or replayable join credential in logs.

- [ ] **P4.3b · Contain terminal processes** · Track A · Depends on: P4.3a, P1.6
  - Spec: [TM] 16–18,23,26,27,49,51 [PR] 149,152 [MT] 80,95 · Windows lab + CI. Files: A / PTY trait and os/windows.
  - [ ] ConPTY on every supported Windows (D-26), behind a trait that a POSIX PTY implements in Phase 8.
  - [ ] Disconnect under output pressure, resize, timeout and stop service. Verify the job tree ends, handles close and input cannot reconnect to another session.

- [ ] **P4.3c · Enforce the session lease** · Track D, S · Depends on: P4.3b
  - Spec: [TM] 16–18,23,26,27,49,51 [PR] 149,152 [MT] 80,95. Files: DS / terminal routes, session and audit.
  - [ ] Opening a session needs the role and a fresh step-up. A session has an idle timeout and a hard maximum, ends when the operator's session ends, and is recorded in the audit log as Q-11 decides.
  - [ ] Verify terminals default off for technicians and enabling them through tenant settings requires proof and audit. Exercise disable, role loss, archive, logout, abandoned tab and server restart. Count open and end records, reject reuse and prevent delivery of buffered content.

- [ ] **P4.3 · The interactive shell** · Track W · Depends on: P4.3c, P1.8
  - Spec: [TM] 16–18,23,26,27,49,51 [PR] 149,152 [MT] 80,95. Files: W / web terminal, design and e2e.
  - [ ] The browser terminal works under the strict policy (Q-13), and by keyboard and screen reader.
  - [ ] Try Q-13 first. With keyboard and a screen reader, enter and leave the terminal, send a command and hear output and disconnection. Ignore control sequences requesting external navigation or clipboard access. Include a live Windows lab endpoint.
  - Note (from `P0.4`): in a tenant with signed-script mode, a terminal the server opens is code the server runs. The threat model's TM-18 requires that it be refused there unless it carries an operator's signature, or signed-script mode protects nothing. Design the terminal's opening frame with `P4.6` in mind.

- [ ] **P4.4a · Prove protected provisioning** · Track A, O · Depends on: P1.6, P2.6f
  - Spec: [TM] 2,39,40,42–46 [PR] 27–39,133 [MT] 69,95 · Windows lab + CI. Files: AO / installer, CI fixtures.
  - [ ] Before using real credentials test synthetic markers with [Windows Installer logging](https://learn.microsoft.com/en-us/windows/win32/msi/securing-the-installation), verbose and failure modes, process arguments, event logs, registry, transforms and transcripts. If properties cannot meet every rule, stop at Q-49.

- [ ] **P4.4b · Exercise MSI lifecycle** · Track A · Depends on: P4.4a
  - Spec: [TM] 2,39,40,42–46 [PR] 27–39,133 [MT] 69,95 · Windows lab + CI. Files: A / installer and service.
  - [ ] One signed WiX MSI installs silently, upgrades in place and uninstalls cleanly. It takes the server address and a reference to a protected one-time enrollment input (for example a file that only `SYSTEM` and Administrators can read), never the token itself. Only the installing service consumes the input and removes it. No raw token reaches the command line, an MSI property, a transform, the registry, deployment history, a transcript or a log. Success, failure, interruption and cleanup are verified on all three delivery paths.
  - [ ] Repair, cancel mid-upgrade, retry, restart pending, uninstall offline and reinstall. Preserve device and trust across upgrades. Reject unauthorized downgrade. Verify cleanup and final removal semantics. One generic binary and MSI per target across two hosts.

- [ ] **P4.4c · Isolate signing** · Track O · Depends on: P4.4b · **Owner gate:** signing account, cost and any change to the workflow security check separately
  - Spec: [TM] 2,39,40,42–46 [PR] 27–39,133 [MT] 69,95. Files: O / CI, scripts/check-workflows.sh and tests.
  - [ ] The agent and the MSI are Authenticode-signed and timestamped in CI through the owner's signing account. The workflow can sign only from `main`, and its credentials can do nothing but sign.
  - [ ] No exception by default. Prove forks, pull requests, other refs, untrusted artifacts and every other job receive no signing authority. Verify identity, timestamp and digest on each architecture. Separate Authenticode and Q-9.

- [ ] **P4.4 · The installer and code signing** · Track A, O · Depends on: P4.4c · **Owner gate:** the signing account and its cost (Q-3)
  - Spec: [TM] 2,39,40,42–46 [PR] 27–39,133 [MT] 69,95 · Windows lab + CI. Files: AO / installer and deployment guide.
  - [ ] A fresh Windows 10 and a fresh Windows 11 machine install it with Defender and SmartScreen on, and what each says is recorded (R-3).
  - [ ] Mass deployment, documented and tried on lab machines: the signed MSI run by the outgoing RMM's own job (Datto RMM, for the owner's fleet), a Group Policy software installation, and a one-line PowerShell install for a single machine. Each takes a site's enrollment token, and none leaves the token in a log, a PowerShell transcript or the registry.
  - [ ] Use a separate lab session per distribution path. Require owner authorization for any outside account. Test failed enroll and replacement token with the same inspection as P4.4a.
  - Note (owner, 2026-12-11): the mass-deployment criterion was added because `P6.4` enrolls the owner's fleet and no step said how the agent reaches it.
  - Note (from `P0.2`): `scripts/check-workflows.sh` refuses every secret in a workflow. The signing job would be the one exception. Its design goes to the owner first (Q-49, `P4.4c`); only after that approval is it named in that check (that job only, and only on `main`), in the commit that adds it, with a test.
  - Note (self-hosting distribution): because the server address and the enrollment input are given at install time (the address as an MSI property, the token through a protected one-time input, `P4.4b`) rather than compiled into the binary, each Windows target's signed agent and MSI work for every self-hosted instance with no per-server rebuild or signing subscription. `P4.5`'s `docs/release-signing.md` also documents how an operator who wants full build sovereignty compiles and signs with their own release keys.

- [ ] **P4.5a · Specify swap and recovery** · Track P · Depends on: P4.4
  - Spec: [TM] 14,40,42,46,55 [PR] 97–103,130,142,149,151 [MT] 95. Files: P / protocol and release fixtures.
  - [ ] The spec says how PR-130's `previously_failed` treats a rollback during which the server could not be reached at all, so that a network outage cannot bar a good release for good, and a release that breaks its own connection is not retried for ever.
  - [ ] Fix exact health deadline, transaction states, compatible cache and service recovery before coding. PR-151 uses a higher verified replacement even after outage. Never re-offer a rolled-back version to test connectivity.

- [ ] **P4.5b · Verify manifests offline** · Track P, A, S · Depends on: P4.5a
  - Spec: [TM] 14,40,42,46,55 [PR] 97–103,130,142,149,151 [MT] 95 · Windows lab + CI. Files: PAS / manifest, CLI, agent verifier.
  - [ ] `ownrmm-cli` signs a release manifest with no database and no network, because it runs on the offline machine. The agent accepts an update only if the manifest verifies against its compiled-in key, names its target, is newer than what is installed, and the download matches the manifest's SHA-256.
  - [ ] A server that offers a manifest signed by any other key, or a genuine old one, is refused, and the refusal is reported. This is tested against a test server made deliberately malicious.
  - [ ] Use development fixtures only. Verify no network or DB needed and reject malformed, wrong target, minimum version gap, equal version and changed file. Exercise two public roots and retirement, including a stale peer.

- [ ] **P4.5s · Serve verified releases** · Track S · Depends on: P4.5b
  - Spec: [TM] 10,12,14,46 [PR] 7–9,98–103,131,142,151 [MT] 95. Files: S / agent routes, immutable release storage and tests.
  - [ ] Serve the exact content-addressed bytes through the agent listener. Test unknown hash, wrong size, changed content, truncation, timeout, redirect, wrong origin, a blocked old client and a verified intermediate upgrade. Never expose the admin origin or take a file path from a request.

- [ ] **P4.5c · Recover on Windows** · Track A · Depends on: P4.5b
  - Spec: [TM] 14,40,42,46,55 [PR] 97–103,130,142,149,151 [MT] 95 · Windows lab + CI. Files: A / Windows updater and service.
  - [ ] The rollback does not depend on the new program. Before the swap, the agent writes a record of the update where only `SYSTEM` and Administrators can write. The old program, or a helper copy of it, holds the deadline: if the new version has not completed its handshake with the server within a deadline the spec sets (90 seconds by default), the old program is put back and started. A reboot in the middle of the swap resumes or reverses it from that record. Tested with a build that exits at start, a build that starts and never connects, and a power cut at each step of the swap. How Windows lets the running program be replaced is recorded in the spec, from Microsoft's documentation and a lab test.
  - [ ] Also test full disk, denied rename, helper crash, corrupt record, reboot after swap and handshake without heartbeat receipt. Prove exactly one healthy service, intact journal, mode and trust. Quarantine if neither image verifies.

- [ ] **P4.5d · Gate each ring** · Track P, D, S, A · Depends on: P4.5c, P4.5s
  - Spec: [TM] 14,40,42,46,55 [PR] 97–103,130,142,149,151 [MT] 95 · Windows lab + CI. Files: PDSA / rollout storage, server and lab.
  - [ ] Updates roll out by ring (Q-16). The new version must check in healthy before the old one is removed; if it does not, the agent goes back to the old version by itself. A test ships a build that cannot connect, and every test agent recovers (R-5).
  - [ ] Freeze membership per wave and record every target. One stale, failing, missing or rolled-back observation blocks promotion. Resume after restart without redispatching failed versions.

- [ ] **P4.5 · Signed self-update** · Track O, S · Depends on: P4.5d · **Owner gate:** owner alone creates and uses the two production keys (Q-9, Q-27)
  - Spec: [TM] 14,40,42,46,55 [PR] 97–103,130,142,149,151 [MT] 95. Files: OS / docs/release-signing.md, release verification.
  - [ ] The key's creation, storage, backup and use are written in `docs/release-signing.md` and carried out by the owner.
  - [ ] Owner verifies reviewed revision, independent build comparison before signing, Authenticode and timestamp on the final bytes and the exact manifest digest. Verify Q-27 public roots in actual release builds and refusal of development signatures. No production private material enters this process.
  - Note (from `P0.5`): `ownrmm_proto::manifest` signs and verifies a manifest already, with the checks of PR-100 in order. `RELEASE_PUBLIC_KEYS` there is empty, so a build accepts no update until this step adds the owner's public keys (one to three, Q-27); the development key is trusted only with the `dev-release-key` feature, and CI must check that a release build of the agent does not enable it (PR-98).
  - Note (from `P0.4`): the manifest and the agent's checks are PR-97 to PR-103, PR-130 and PR-142. Two things are this step's to settle: how the owner knows that the file whose hash he signs was built from the source he reviewed (threat model, TM-46), and how the two release keys the owner decided on are made and kept apart (Q-27).

- [ ] **P4.6a · Define signed intent** · Track P · Depends on: P1.4, P4.5
  - Spec: [TM] 17,18,50,52 [PR] 143,144,149,152 [MT] 89,95. Files: P / protocol, canonical vectors.
  - [ ] Bind Q-10 trust provisioning, signer, device, immutable script, full execution parameters, limits, freshness and cancellation. Review replay across machines, lists, schedules and restores. Deny any execution path without a verified equivalent.

- [ ] **P4.6b · Provision and revoke trust** · Track A, S · Depends on: P4.6a
  - Spec: [TM] 17,18,50,52 [PR] 143,144,149,152 [MT] 89,95 · Windows lab + CI. Files: AS / CLI, installer, agent trust store.
  - [ ] The mode is a one-way ratchet from the server's side (PR-143). Leaving it, or replacing the tenant root key, takes one of two things. One is a statement signed by the tenant root key under a purpose of its own, bound to that device and to a sequence number so it cannot be replayed. The other is an administrator's action on the machine itself. The root key and the mode are kept in the agent's configuration, writable only by `SYSTEM` and Administrators, with inherited permissions removed. Tested: a test server that sends every frame and policy it can still leaves the agent in the mode.
  - [ ] Provision locally before first contact. Test expired, reordered and revoked lists, loss of trustworthy time, reinstall and stale cache. Reject rollback to a weaker configuration.

- [ ] **P4.6c · Verify before spawn** · Track A, S · Depends on: P4.6b
  - Spec: [TM] 17,18,50,52 [PR] 143,144,149,152 [MT] 89,95 · Windows lab + CI. Files: AS / agent dispatcher, CLI signer, scheduler.
  - [ ] A tenant can require that every script carry an operator's Ed25519 signature. The agent verifies it against keys it trusts independently of the server (Q-10) and refuses anything else, an ad-hoc script included.
  - [ ] With the mode on, a test server that tries to run an unsigned or altered script on an endpoint fails.
  - [ ] Alter each bound field singly. Test repeat after restart, stale trust and automatic jobs. Signed schedules lacking per-run authorization do not fire.

- [ ] **P4.6 · Signed-script mode** · Track A, S, W · Depends on: P4.6c, P4.1, P4.3, P2.7
  - Spec: [TM] 17,18,50,52 [PR] 143,144,149,152 [MT] 89,95 · Windows lab + CI. Files: ASW / execution matrix, web, agent integration.
  - [ ] Enumerate every process-start path including repair and terminal input. Exercise hostile-server refusal on each, signed positive and revocation cases. Count actual launches. PR-152 bars a terminal authorized only at open.

## Phase 5 · The public kit

What makes v1.0.0 something anyone can install, sign in to and read about. The macOS and Linux agents were `P5.1` and `P5.2` until 2026-12-11, when the owner moved them to the road to 2.0 (`P8.1`, `P8.2`): 1.0 is Windows 10, 11 and Server. The remaining steps keep their numbers, since other documents name them.

- [ ] **P5.3a · Package the stack** · Track O · Depends on: P1.9
  - Spec: [TM] 12,13,22,33,34,47,48,53 [PR] 1–4 [MT] 13,23, [security](docs/security.md). Files: O / deploy/docker, provision scripts.
  - [ ] Pin images by digest. Use shared Caddy/server network namespace to retain loopback and proxy marks. Expose only Caddy. Test direct reachability from a sibling. Provision all three DB roles with correct default privileges. Migration credentials stay outside the service.

- [ ] **P5.3b · Bootstrap and diagnose** · Track O, S · Depends on: P5.3a
  - Spec: [TM] 12,13,22,33,34,47,48,53 [PR] 1–4 [MT] 13,23, [security](docs/security.md). Files: OS / doctor.sh, CLI and configuration.
  - [ ] `./doctor.sh` checks ports, DNS, certificates, the database and the clock, before and after.
  - [ ] Outside a private network the admin origin is public, so the kit's defaults are passkeys, or a password with TOTP, sign-in rate limits, and no default credential of any kind.
  - [ ] Generate sealing keys once, outside database storage. Fail on missing or mismatched versions with existing rows. Re-run without regenerating. Check each failed prerequisite yields a specific diagnosis and nonzero exit without printing secrets.

- [ ] **P5.3c · Time clean installs** · Track O · Depends on: P5.3b
  - Spec: [TM] 12,13,22,33,34,47,48,53 [PR] 1–4 [MT] 13,23, [security](docs/security.md). Files: O / deploy/docker, docs/self-hosting.md.
  - [ ] `deploy/docker/` brings up `ownrmm-server`, `postgres:18` and Caddy with one command from a copied `.env.example`. Time first sign-in on a clean machine and record the result.
  - [ ] `docs/self-hosting.md` covers Docker and bare-metal systemd with Caddy, upgrades, backups and a restore.
  - [ ] Time from the copied example to authenticated console on a named clean host with prerequisites recorded, including image pulls. Record cold and warm times separately. Target ≤60 seconds cold. Test both documented paths.

- [ ] **P5.3 · The self-hosting kit** · Track O · Depends on: P5.3c
  - Spec: [TM] 12,13,22,33,34,47,48,53 [PR] 1–4 [MT] 13,23, [security](docs/security.md). Files: O / self-hosting guide and isolated restore.
  - [ ] On an isolated lab host, follow the public guide to upgrade an instance and restore its backup into a fresh instance. Verify tenant visibility and compare the restored audit head with the off-host anchor for that backup. Reapply a lab revocation made since the backup before reopening the listener and verify the device stays revoked (threat model, section 6, item 12). Record elapsed time and prerequisites. Exercise core sign-in and inventory with project-operated services unreachable and without a project account.
  - [ ] Use P1.9b isolation. Also test missing history, wrong key, a previously dispatched job and failed migration. Require no public listener, outbound delivery or scheduler until reconciliation succeeds.
  - Note (from `P1.2a`): the kit must make `OWNRMM_SEALING_KEYS` on first start, keep it out of the database's volume, and tell the operator to back it up; `doctor.sh` checks that it is set and well formed. The first operator is `ownrmm-cli bootstrap`, run inside the server's container.
  - Note (from `P1.1`): the server refuses to start unless both listen addresses are loopback (TM-47), which two containers cannot give it. This step adds an explicit setting for a listener on the kit's private network, keeps the proxy's marks required there, and says in `docs/security.md` what then stands between the network and the listeners.
  - Note (from `P0.6`): the kit must provision the three roles, schema `app` and the owner's default privileges as the host does; `crates/ownrmm-db/provision/` is that recipe, written for test databases with throwaway passwords. The migrations rely on the role names being `<database>_owner`, `_web` and `_migration` (MT-18). The server reaches PostgreSQL without TLS (Q-40), so the kit keeps the database on its private network.

- [ ] **P5.4a · Bind external identities** · Track P, D, S · Depends on: P1.2b, P2.6d
  - Spec: [TM] 22–25,27,38,51 [MT] 80,95,98, [security](docs/security.md). Files: PDS / operator API, identity migration, callbacks.
  - [ ] Use [issuer and subject](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) only. Require explicit step-up linking. No email auto-link or implicit role creation. Test duplicate link, disabled account, same email across issuers and last-admin recovery.

- [ ] **P5.4b · Validate the authorization response** · Track S · Depends on: P5.4a
  - Spec: [TM] 22–25,27,38,51 [MT] 80,95,98, [security](docs/security.md). Files: S / signin, discovery, key cache.
  - [ ] The authorisation-code flow with PKCE (`S256`), signed `state`, `nonce`, and signature verification against the provider's keys, tested against a local stub and documented for Google, Microsoft Entra, Authentik and Keycloak.
  - [ ] Bind state to one browser and attempt. Reject replay, issuer mix-up, wrong audience, redirect, algorithm, time and nonce. Test rotation and provider timeout under outbound limits. Preserve local recovery.

- [ ] **P5.4 · OpenID Connect sign-in** · Track S, W · Depends on: P5.4b, P1.8
  - Spec: [TM] 22–25,27,38,51 [MT] 80,95,98, [security](docs/security.md). Files: SW / session, web sign-in, permission tests.
  - [ ] A high-risk action still needs a local step-up after an OpenID Connect sign-in.
  - [ ] Test changing sign-in settings as each role through the API with and without local proof, including the last usable administrator. Pass no local proof into the new session. Walk every high-risk action before and after fresh local verification with a stub identity provider.
  - Note (from `P1.2a`): a session says whether signing in proved a second factor in `NewSession::step_up_ms`. An OpenID Connect sign-in passes `None` there, and the criterion above follows; `mt_80_every_row_is_enforced_for_every_role_and_an_outsider_is_told_nothing` already walks the table with such a session.

- [ ] **P5.5a · Reconcile shipped documentation** · Track W, O · Depends on: P0.7, P5.3, P5.4, P4.5, P4.6
  - Spec: [TM] 26,42,46. Files: WO / site, README, CONTRIBUTING and guides.
  - [ ] `ownrmm.com` carries the install guide for each operating system, the self-hosting guide, the architecture and the security document, generated from `docs/` so that there is one copy.
  - [ ] No tracker and no third-party request. If a demo is shown, its data is synthetic and says so.
  - [ ] Check README phase order and status against Now, claims against named evidence, signing instructions against known good and changed files and platform labels against D-26. Distinguish unsigned labs, release artifacts and unverified options.

- [ ] **P5.5 · The documentation site** · Track W, O · Depends on: P5.5a
  - Spec: [TM] 26,42,46. Files: WO / site/e2e, deploy/site and guides.
  - [ ] An evaluator can find the supported releases and platforms, instructions to verify a signed release, the public security advisories, private reporting channel and a way to contribute a redacted lab reproduction. Verify each path from the published guide.
  - [ ] Use a fresh evaluator following only public links, Q-43 for invitations. Check the deployed revision, navigation, CSP and absence of third-party requests.

## Phase 6 · Proof and 1.0

- [ ] **P6.1a · Calibrate load and failure checks** · Track O, S · Depends on: P5.5, P4.2, P3.3, P2.7
  - Spec: [TM] 10,11,13,15,41,47,56 [PR] 104,118,145,149 [MT] 23,40,84. Files: OS / load harness, staging and docs/load-test.md.
  - [ ] Require Phases 1–4 complete. Use an isolated staging tenant and no real address change. Record address distribution, rate limits, churn, output sizes, release and resource caps. Predict the reconnect bound before testing. Detect a deliberately omitted or duplicate synthetic receipt. Shut down Q-21 VMs through the authorized operator before baseline.

- [ ] **P6.1b · Measure steady load** · Track O, S · Depends on: P6.1a
  - Spec: [TM] 10,11,13,15,41,47,56 [PR] 104,118,145,149 [MT] 23,40,84. Files: OS / deploy/load-test.sh and report.
  - [ ] A load generator speaks the real protocol as 2,500 agents (real handshakes, heartbeats, inventory, and jobs with output) against a staging instance on the host for at least 30 minutes.
  - [ ] `docs/load-test.md` records the command, the host's load and the unit's limits, and the results: p99 heartbeat and job-dispatch latency, zero lost or duplicated jobs, and memory and CPU inside the limits (D-25).
  - [ ] Record pool and listener use, queue age, disk and WAL growth, cap headroom and neighbor health. Abort on contention or impact and discard the baseline.

- [ ] **P6.1 · The load and resilience proof** · Track O, S · Depends on: P6.1b
  - Spec: [TM] 10,11,13,15,41,47,56 [PR] 104,118,145,149 [MT] 23,40,84. Files: OS / staging recovery and report.
  - [ ] A reconnect storm: every agent is dropped at once and the server's address changes, as it does when the host's dynamic DNS moves. All reconnect within a stated time and the server stays up.
  - [ ] A server restart in the middle of the run loses no job. If the host cannot reach the target, the measured ceiling is recorded and the owner decides (R-9).
  - [ ] Use an isolated address change with real rate limits. Match issued IDs to grants, executions, results and hashes. Include oldest peer and stalled database. Retest the whole bound after tuning.

- [ ] **P6.2a · Trace every threat control** · Track O · Depends on: P6.3, P6.1, P5.5
  - Spec: [TM] 1–56 [PR] 145–152 [MT] 95–98. Files: O / docs/security-review.md.
  - [ ] Require all of Phases 1–5. Give each TM-1 through TM-56 one row with enforcing file, owning step, positive and refusal test names, exact command, environment, revision and observed result. Missing evidence stays open. Include actual signed builds and the latest deployed configuration.

- [ ] **P6.2b · Review one component per session** · Track O · Depends on: P6.2a
  - Spec: [TM] 1–56 [PR] 145–152 [MT] 95–98. Files: O / review evidence and affected tracks.
  - [ ] An adversarial review, made by sessions other than the ones that built each part, covers tenant isolation, enrollment abuse, command and argument injection, the Windows service's files and permissions, WebSocket authentication, sessions and step-up, the update path, the Content-Security-Policy, the CI pipeline and a dependency audit.
  - [ ] Record reviewer independence. Reproduce each finding in an isolated fixture, assign fixes to the owning track and independently retest the fixed revision.

- [ ] **P6.2 · The security audit** · Track O · Depends on: P6.2b
  - Spec: [TM] 1–56 [PR] 145–152 [MT] 95–98. Files: O / review report, licenses.
  - [ ] `docs/security-review.md` lists every finding as fixed, or as accepted by the owner with the reason. Record the revision, scope, review methods, relationship of reviewers to the project, and evidence for each fix. Identify any independent third-party assessment separately so operators can judge the assurance for themselves. The threat model's table is re-checked line by line against the code.
  - [ ] Reconcile shipped dependency trees and binaries against the ledger. Repeat affected checks for every subsequent release change. No owner acceptance can waive a release criterion.

- [ ] **P6.3a · Rotate sealing keys and bound stale data** · Track P, D, S · Depends on: P5.3, P5.4
  - Spec: [TM] 6,32–35,53,56 [PR] 110,144,147 [MT] 45,95,97, [security](docs/security.md). Files: PDS / CLI, session and sealed-column migrations.
  - [ ] Inventory every sealed column. Interrupt and resume resealing under concurrent writes. Verify old and current backups under their own key sets. Refuse early key retirement. Purge expired sessions in bounded batches with an explicit reviewed solution for sa_view_uses references, grants and audit evidence.

- [ ] **P6.3b · Detect service failure externally** · Track O, S · Depends on: P1.9, P6.3a
  - Spec: [TM] 6,32–35,53,56 [PR] 110,144,147 [MT] 45,95,97, [security](docs/security.md). Files: OS / unit, metrics, independent probe.
  - [ ] Structured logs, metrics on loopback, and an alert when the service is down that travels by a path OwnRMM itself is not part of.
  - [ ] Stop a test instance, stall DB, delay a partition task and fill a queue. Confirm externally received down and recovery within documented thresholds. Verify loopback checks for queue age, connection budget, disk, certificate and last backup age. No endpoint identifiers or secrets as labels.

- [ ] **P6.3c · Restore from off-host storage** · Track O, S · Depends on: P6.3b
  - Spec: [TM] 6,32–35,53,56 [PR] 110,144,147 [MT] 45,95,97, [security](docs/security.md). Files: OS / restore tool, runbook and CLI.
  - [ ] Nightly backups through the host's system, and a restore drill into a scratch database that verifies the audit chain end to end, with its time recorded. The chain's head is anchored off the host (Q-17).
  - [ ] Verify tenant and platform heads at the identical backup snapshot. Fail on a missing chain, key, stale anchor or gap since capture. Restore in isolation with outbound work disabled and verify a synthetic sealed value. Record actual loss interval and time to safe service.

- [ ] **P6.3 · Backups, a restore drill and observability** · Track O, S · Depends on: P6.3c, P4.5, P4.6
  - Spec: [TM] 6,32–35,53,56 [PR] 110,144,147 [MT] 45,95,97, [security](docs/security.md). Files: OS / incident runbook and drill.
  - [ ] A written runbook for the worst day, a compromised server: how to revoke every device, rotate what can be rotated, and re-enroll the fleet.
  - [ ] Rehearse on lab copies. Freeze dispatch and ingress, rebuild from trusted artifacts, invalidate sessions, grants and tokens, rotate DB, proxy, integration and sealing material. Reconcile revocations since backup, quarantine uncertain jobs and require clean recovery for untrusted devices. Exercise Q-27 separately without production keys.
  - Note (from `P1.2a`): two things were left for this step. An ended session's row stays in `sessions` for good: add the sweep that deletes rows long past their expiry, minding that `sa_view_uses` references them. And nothing re-seals a value under a newer sealing key: a key can be added and the old one must be kept until a command that re-seals exists (`docs/security.md`, section 15). The restore drill needs the sealing keys as well as the database.
  - Note (from `P0.6`): `ownrmm-cli audit verify` verifies every chain as the migration role and prints each chain's head, which is what the anchor of Q-17 is compared with. It reads its connection string from `OWNRMM_MIGRATION_DATABASE_URL`; the host's `migration.env` calls the same value `DATABASE_URL`.

- [ ] **P6.4o · Verify observation-only operation** · Track O · Depends on: P6.1, P6.2, P6.3
  - Spec: [TM] 19,20,52,54 [PR] 92–96,149 [MT] 95,96 [DF] 45–50. Files: O / Windows lab evidence in `docs/shadow-run.md` against P2.4b and P3.2d.
  - [ ] Use an explicitly provisioned observer in a lab. Record the owner of each setting, patch action and reboot. No competing writes before, during or after a disconnect or reboot. Prove authority transfer requires approval, audit and a fresh applicable policy. Re-run P6.2 on any implementation change before the shadow run.

- [ ] **P6.4a · Rehearse ownership transfer** · Track O · Depends on: P6.4o, P4.4, P4.5
  - Spec: [TM] 19–21,52,54 [PR] 149 [MT] 95 [DF] 45,60. Files: O / docs/shadow-run.md and Windows lab.
  - [ ] Rehearse coexistence on lab machines first. Name one tool responsible for changing each Defender setting, installing updates and initiating reboots in each ring. Verify the observing tool leaves those actions alone through a disconnect and reconnect before transferring responsibility on a canary.
  - [ ] Record rollback of management responsibility, stop signals, reset and evidence by ring. If no tested observation-only path exists, leave production closed.

- [ ] **P6.4b · Begin shadow observation** · Track O · Depends on: P6.4a · **Owner gate:** each production enrollment, command, policy and update
  - Spec: [TM] 19–21,52,54 [PR] 149 [MT] 95 [DF] 45,60. Files: O / shadow run register.
  - [ ] Record authorized targets privately, dates, reference counts, tooling owners and the full Patch Tuesday cycle. Stop expansion on a missing agent, protection loss or unauthorized action.

- [ ] **P6.4c · Compare one week per session** · Track O · Depends on: P6.4b
  - Spec: [TM] 19–21,52,54 [PR] 149 [MT] 95 [DF] 45,60. Files: O / docs/shadow-run.md.
  - [ ] Each week compare patch state, Defender state, RustDesk and backup checks with Datto RMM. Resolve discrepancies with timestamped evidence from the endpoint or backup destination. Record the responsible tool, how late each observation was, and the explanation for every difference in `docs/shadow-run.md`, using aggregate counts and synthetic examples.
  - [ ] Track each weekly interval separately. Leave the series open until the required duration and all discrepancies are resolved.

- [ ] **P6.4 · The shadow run** · Track O · Depends on: P6.4c · **Owner gate:** enrolling production machines
  - Spec: [TM] 19–21,52,54 [PR] 149 [MT] 95 [DF] 45,60. Files: O / shadow evidence.
  - [ ] OwnRMM is deployed beside Datto RMM across the owner's real fleet, canary ring first, for 30 to 60 days that include a full Patch Tuesday cycle.
  - [ ] No machine lost its agent, was rebooted against policy, or was left less protected than before.
  - [ ] Compare the complete starting and ending population, including offline devices. Missing evidence stays open. Recheck every owner authorization per action. Obtain approval before any scheduled policy, command or update affects production.

- [ ] **P6.5a · Verify antivirus transition by cohort** · Track O · Depends on: P6.4 · **Owner gate:** each production change and old-agent removal by owner
  - Spec: [TM] 19–21,42,46 [PR] 151 [MT] 96 [DF] 45,60. Files: O / cutover register.
  - [ ] Every machine that ran Datto's antivirus shows Defender active and compliant with its policy within one drift interval of that antivirus being removed (Q-22).
  - [ ] Reconcile every affected device including offline exceptions. Pause on the first failure, restore protection under the approved plan and verify again before cancellation.

- [ ] **P6.5b · Confirm cancellation and release readiness** · Track O, W · Depends on: P6.5a · **Owner gate:** each cancellation by owner
  - Spec: [TM] 19–21,42,46 [PR] 151 [MT] 96 [DF] 45,60. Files: OW / release checklist, docs and site.
  - [ ] The owner removes the old agents and cancels the subscriptions.
  - [ ] Record Q-20 with the owner before any announcement. Verify every non-release item, updated security evidence and CI for the exact candidate including Rust and web jobs. Record both cancellations separately. Leave tag and publication unchecked.

- [ ] **P6.5 · Decommission and `v1.0.0`** · Track O · Depends on: P6.5b · **Owner gate:** cancelling Datto RMM and Kaseya, the tag and the release notes
  - Spec: [TM] 19–21,42,46 [PR] 151 [MT] 96 [DF] 45,60. Files: O / release checklist and records.
  - [ ] `README.md`, `CONTRIBUTING.md` and `docs/` describe what shipped, the [release checklist](#10-release-checklist) is fully ticked, and `v1.0.0` is tagged and its notes published with the owner's approval.
  - [ ] Obtain separate tag and publication approvals. Verify tag target and published notes before closing the final checklist item.

## Road to 2.0

1.0 replaces Datto RMM and Kaseya on the owner's Windows fleet. 2.0 makes OwnRMM a complete RMM for the businesses, MSPs and sysadmins that 1.0 does not yet serve. The owner chose every phase below, one decision at a time, on 2026-12-11 (D-27), from the research recorded in [docs/community-priorities.md](docs/community-priorities.md#beyond-10-the-road-to-20).

**How it works.** Start only after `v1.0.0`. Complete and ship Phases 7–16 in order, each as a `1.x` release, before Phase 17. Prior phase shipment is an implicit prerequisite on every row. Additional dependencies are listed explicitly. Recheck sources and add the phase’s safe waves when it opens.

**Session order within each step.** The lettered subjects below are separate sessions. For example P7.1a, P7.1b and P7.1c must land in order before P7.1 integration. Record each result before moving on. First write the feature rules and refusal fixtures in the named spec, with an independent second reading. Then land contracts, database and consumers per [Parallel tracks](#parallel-execution-tracks). Split repeated subjects by adapter, OS, tool, role or report. Finish with the original integration checks and a cross-tenant refusal through the real interface. Every OS claim requires its native lab plus available CI. Each owner gate applies to the action even if it falls in an earlier session.

**Out of scope, even for 2.0:** mobile device management for phones and tablets, a ticketing or billing system of OwnRMM's own (it connects to one instead, `P12.4`), a remote desktop of its own (D-19), a hosted service for other people's fleets, and any AI model hosted by OwnRMM.

### Phase 7 · Software and vulnerabilities

The [priorities](docs/community-priorities.md) explain why third-party patching leads Phase 7.

- [ ] **P7.1 · Packages and deployment** · Track P, D, S, A, W · Depends on: v1.0.0, P2.4, P4.6
  - Spec: [TM] 23,38,40,49 [MT] 80,95,98 [PR] 149,152 · `docs/spec/software.md`. Files: PDSAW / package store and targets.
  - Sessions: a. store and selection → b. deployment → c. desired state.
  - [ ] Document WinGet discovery and execution as `SYSTEM` from dated Microsoft sources. Test availability from the service session.
  - [ ] A package is a WinGet identifier or a file in the tenant's own package store, pinned by SHA-256 and, where it is signed, by its signer. An operator installs, updates or removes it on a device, a site or a saved filter's devices.
  - [ ] Install, update and removal run as `SYSTEM`, and success is read back from the machine as the installed version, never from an exit code alone. A failed or partial install says why.
  - [ ] Required and forbidden software is desired state. The agent installs what is missing and removes what is forbidden from its cached policy, connected or not (`P2.4`), and reports what it changed.
  - [ ] Verified on Windows 10, 11 and Server lab machines, including a package whose hash no longer matches, which is refused.
  - [ ] Freeze tenant-scoped selections over installed software for package use here. P10.2 later generalizes filters. Record source and pinned installer for each architecture. Reject changed bytes, missing cache offline and stale approvals.

- [ ] **P7.2 · Third-party patching** · Track P, D, S, A, W · Depends on: P3.3, P7.1, P3.2
  - Spec: [TM] 19,23,54 [MT] 80,95,98 [PR] 149,152 · `docs/spec/software.md`. Files: PDSAW / catalog and app patch state.
  - Sessions: a. deferrals → b. running apps → c. evidence.
  - [ ] Application updates follow `P3.2`'s rings, approvals, holds and maintenance windows. A policy says what happens to an application that is running: wait, close it after the user's notice (`P3.2`'s notice mode), or skip until the next window.
  - [ ] Application patch state and latency join `P3.3`'s dashboard and exports, and reconcile to the same device totals.
  - [ ] The applications OwnRMM can patch are listed plainly, with how each one's updates are found. An application it cannot patch is shown as such, never as up to date.
  - Note: before choosing the catalog, ask which packages, release channels and exceptions block a switch ([community priorities](docs/community-priorities.md#ranked-decisions), rank 6).
  - [ ] Test each running-app policy, missed window and failed restart. Compare installed versions before and after, including a hold and a refused notice.

- [ ] **P7.3 · Vulnerabilities** · Track P, D, S, W · Depends on: P7.1
  - Spec: [TM] 36,38 [MT] 80,95,98 · `docs/spec/software.md`. Files: PDSW / feed ingestion and findings.
  - Sessions: a. feed snapshot → b. matching → c. remediation evidence.
  - [ ] OS builds and installed software are matched to published CVEs, with CISA's Known Exploited Vulnerabilities catalog ranked first. The server fetches its feeds on a schedule, as an outbound request checked as `AGENTS.md` section 11 says. An instance with no internet imports them as a file.
  - [ ] A finding names the update or package that fixes it, and closes when the device reports the fixed version.
  - [ ] Tested against a fixed snapshot of the feeds. An unknown or ambiguous match is shown as unknown, never as clean.
  - [ ] Replay a versioned fixture with overlapping names, superseded fixes and a withdrawn advisory. An unavailable feed preserves last observation with age.

- [ ] **P7.4 · Feature updates, drivers and firmware** · Track P, D, S, A, W · Depends on: P3.2, P1.6 · **Owner gate:** each physical test host (Q-52)
  - Spec: [TM] 14,19,54 [MT] 80,95,98 [PR] 149,152 · `docs/spec/software.md`. Files: PDSAW / upgrade campaigns and vendor backends.
  - Sessions: a. OS campaign → b. drivers → c. firmware by vendor.
  - [ ] Windows feature updates and the Windows 10 to 11 upgrade run as a campaign: readiness from `P1.6`, a ring, a window, `P3.2`'s notice, a result for each device, and a pause that holds every device not yet started.
  - [ ] Driver and BIOS updates come through Windows Update's driver category, then through Dell's, HP's and Lenovo's own command-line tools where they are installed. Each make is verified on a physical lab machine of that make, and which machines those are is the owner's to say when the phase opens.
  - [ ] A failed upgrade leaves the device on its previous version and reports why. Verify the running version after restart. If the hardware cannot guarantee this, keep the criterion open for the owner.
  - [ ] Stop on failed readiness or unverifiable recovery. Use a simulated interruption for component tests. Verify pause before the next device. Never interrupt a firmware flash on hardware. The physical-machine criterion stays blocked by Q-52 pending an owner decision.

### Phase 8 · macOS and Linux

Broad platform support, moved out of 1.0 on 2026-12-11. `P8.1` and `P8.2` were `P5.1` and `P5.2`. Their criteria are unchanged, apart from depending on Phase 7 for applications.

- [ ] **P8.1 · The macOS agent** · Track P, D, S, A, W, O · Depends on: P7.1, P7.2, P7.3, P7.4, P1.5, v1.0.0 · **Owner gate:** an Apple Developer ID for signing and notarisation
  - Spec: [TM] 8,16,39,45 [MT] 80,95,98 [PR] 149,152 · `docs/spec/platforms.md`. Files: PDSAWO / os/macos, pkg, CI.
  - Sessions: a. daemon and PTY → b. posture and patching → c. monitors → d. package.
  - [ ] A `launchd` daemon for arm64 and x64, with inventory, `zsh`, `bash` and `osascript` scripts, and a POSIX PTY shell.
  - [ ] Compliance for FileVault, Gatekeeper, SIP, XProtect and the firewall; `softwareupdate` and Homebrew inventory and updates under the same ring model.
  - [ ] RustDesk, Duplicati and Time Machine monitors, and a signed, notarised `.pkg`.
  - Note (owner, 2026-12-10): the owner already has an Apple Developer ID and makes signing available when this step is reached (Q-37). Build and test unsigned until then.
  - [ ] Test both architectures on native disposable macOS systems. Verify permissions across upgrade, unattended restart and removal. No notarization before the gate.

- [ ] **P8.2 · The Linux agent** · Track P, D, S, A, W, O · Depends on: P7.1, P7.2, P7.3, P7.4, P1.5, v1.0.0
  - Spec: [TM] 8,16,39,45 [MT] 80,95,98 [PR] 149,152 · `docs/spec/platforms.md`. Files: PDSAWO / os/linux, packaging, CI.
  - Sessions: a. service and PTY → b. updates and posture → c. monitors → d. packages.
  - [ ] A systemd service for x64 and arm64, with inventory, `bash`, `sh` and `python3` scripts, and a POSIX PTY shell.
  - [ ] Package updates through `apt`, `dnf`, `pacman` and `zypper`, and posture for the firewall (UFW, nftables), SSH and automatic updates.
  - [ ] RustDesk, Duplicati, restic and systemd-unit monitors; a `.deb`, an `.rpm` and a tarball built in CI, with the distributions tested listed in `docs/` (Q-18).
  - [ ] Test each distribution and architecture on native disposable Linux systems. Exercise package lock contention, missing provider, restart and removal.

- [ ] **P8.3 · Applications and vulnerabilities on macOS and Linux** · Track P, D, S, A, W · Depends on: P8.1, P8.2, P7.1, P7.3
  - Spec: [TM] 19,38,49 [MT] 80,95,98 [PR] 149,152 · `docs/spec/platforms.md`. Files: PDSAW / native packages and feed mapping.
  - Sessions: a. packages → b. vendor findings.
  - [ ] Phase 7's package model on Homebrew and `.pkg` installers, and on each distribution's own packages: install, update, remove, required and forbidden.
  - [ ] Phase 7's vulnerability matching for macOS builds and distribution packages, using each vendor's own security data, with the source of each recorded.
  - [ ] For each backend compare package-manager readback with a vendor advisory covering a backport. Unknown mapping never implies a vulnerability or a fix.

### Phase 9 · Desired state beyond Defender

The model of D-17, applied to more of the machine. A setting is typed and versioned, set at the level of the cascade it belongs to, enforced offline from the cached policy, read back after every write, and never fought when something else owns it (R-4).

- Spec: `docs/spec/baselines.md`, one section for each family, with the interfaces used, what owns a setting when the agent cannot, and each source with its date. Like the Defender baseline, it is read twice before code is built from it.

- [ ] **P9.1 · BitLocker and recovery keys** · Track P, D, S, A, W · Depends on: P8.1, P2.1, P2.4
  - Spec: [TM] 23,32,34,53 [MT] 80,95,98 [PR] 149,152 · `docs/spec/baselines.md`. Files: PDSAW / volume escrow and recovery UI.
  - Sessions: a. escrow and recovery → b. enforcement → c. reveal → d. rotation → e. FileVault.
  - [ ] Policy can require BitLocker on the OS drive and on fixed data drives, with the encryption method and protector it names. The agent turns it on and reads it back. A drive that Group Policy or an MDM controls is reported as managed elsewhere.
  - [ ] Each recovery password is read on the device and stored sealed. A key that changes on the device replaces the stored one, and the previous key is kept for 90 days.
  - [ ] Revealing a key needs the role, a fresh step-up and writes one audit entry naming the device and volume. Policy can rotate the key after a reveal. An auditor sees that a key exists, never the key.
  - [ ] FileVault recovery keys on macOS are escrowed the same way once `P8.1` is done.
  - [ ] The threat model states what the server holding every disk's key is worth to a thief, and what sealing and step-up leave.
  - Note: HHS's breach guidance treats encrypted data as secured only if the key is kept apart from the data ([HHS](https://www.hhs.gov/hipaa/for-professionals/breach-notification/guidance/index.html)). The recovery password is readable through WMI ([GetKeyProtectorNumericalPassword](https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectornumericalpassword-win32-encryptablevolume)).
  - [ ] Before enabling protection, verify recoverability after interrupted escrow and restore. Rotate and open the lab volume with the expected key, then test the 90-day boundary. Q-46 also governs reveal.

- [ ] **P9.2 · Local administrator passwords** · Track P, D, S, A, W · Depends on: P9.1
  - Spec: [TM] 23,34,53 [MT] 80,95,98 [PR] 149,152 · `docs/spec/baselines.md`. Files: PDSAW / local account rotation.
  - Sessions: a. rotation → b. allowlist → c. provider conflict.
  - [ ] Policy names a local administrator account for each device. The agent sets a random password of the policy's length, rotates it on a schedule and after each reveal, and sends it sealed. A reveal works as for a BitLocker key.
  - [ ] Membership of the local Administrators group is desired state with an allowlist. This extends D-20's alert on an unexpected administrator.
  - [ ] A device where Windows LAPS already backs up to Active Directory or Entra ID is reported and left alone, so that a password never has two managers.
  - Note: Windows LAPS backs up only to Active Directory or Entra ID ([LAPS CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/laps-csp)), so a workgroup PC has no Microsoft escrow at all.
  - [ ] Lose the reply during rotation. Prove local recovery, one usable current credential and no lockout. Do not take ownership from another provider.

- [ ] **P9.3 · Hardening families** · Track P, D, S, A, W · Depends on: P2.1, P2.4
  - Spec: [TM] 18–20,52 [MT] 80,95,98 [PR] 149,152 · `docs/spec/baselines.md`. Files: PDSAW / hardening families and resource backends.
  - Sessions: a. each hardening family → b. each generic resource → c. conflicts.
  - [ ] Each of these is a typed family, enforced and repaired offline as Defender is:
    - Windows Firewall on for each profile, with its default inbound action;
    - a screen lock after inactivity, and a lockout after failed sign-ins;
    - autorun off;
    - removable storage allowed, read-only or blocked;
    - SMBv1 off.
  - [ ] Generic resources: a service's start type and state, a registry value, and a scheduled task's presence, each declared, enforced and reported with the level that set it.
  - [ ] A setting that Group Policy or an MDM owns is reported as managed elsewhere and never fought. The agent never writes Group Policy's own registry values (the reasoning of Q-28).
  - [ ] One resource per run. Demonstrate offline repair and external control, no second write and no path to unsigned execution via a service or task.

- [ ] **P9.4 · Baselines mapped to frameworks** · Track P, D, S, W · Depends on: P9.1, P9.2, P9.3
  - Spec: [TM] 24,36 [MT] 80,95,98 · `docs/spec/baselines.md`. Files: PDSW / baseline templates and mappings.
  - Sessions: a. template → b. mappings → c. compliance matrix.
  - [ ] A baseline template aligned to CIS Controls v8.1, Implementation Group 1. Each of its settings is mapped to Cyber Essentials and to the Essential Eight's maturity levels, and each source is recorded with its date.
  - [ ] The compliance matrix (`P2.5`) shows each family as it shows Defender, and supplies the mapped data that P13.2 must read and reconcile.
  - [ ] Freeze a dated mapping fixture per framework. Reconcile every row to evidence or mark a gap. Produce the input for P13.2 now and test the full export there.

### Phase 10 · Technician tools, remote support and incident response

What a technician does every day without disturbing the person at the desk, and what they do when a machine looks compromised.

- [ ] **P10.1 · Background tools** · Track P, D, S, A, W · Depends on: P1.4
  - Spec: [TM] 16,18,23,35,40 [MT] 80,95,98 [PR] 149,152 · `docs/spec/tools.md`. Files: PDSAW / tool frames and per-tool views.
  - Sessions: a. one tool per session → b. role matrix.
  - [ ] The tools:
    - files: browse, download, and upload, bounded in size;
    - processes: list and end;
    - services: start, stop, restart, and change start type;
    - event logs: query and filter;
    - the registry: read, and write with step-up.
  - [ ] Each tool is a row of the permission table, and each use writes one audit entry. Nothing a device returns is rendered as markup.
  - [ ] Each works while the user is signed in and undisturbed, verified on Windows 10, 11 and Server, and on macOS and Linux where the tool applies.
  - [ ] Name each tool separately in policy. Test a permission loss mid-use, denied cross-device handle, bounded result and cleanup. Exercise each OS backend in its own lab.

- [ ] **P10.2 · Custom fields, saved filters and Wake-on-LAN** · Track P, D, S, A, W · Depends on: P7.1, P1.4, P2.7
  - Spec: [TM] 15,23,24 [MT] 80,95,98 [PR] 149,152 · `docs/spec/tools.md`. Files: PDSAW / fields, filters and wake relay.
  - Sessions: a. fields → b. filters → c. wake relay.
  - [ ] Custom fields per tenant, typed as text, number, date, choice or flag. Only a script's declared output or an operator writes one. They are shown and filtered in the fleet table, and monitors can use them.
  - [ ] Saved filters (dynamic groups) over inventory, custom fields and state are targets for scripts, schedules, policy and reports, resolved when they run. A bulk action shows its device count first, and needs step-up above a size the tenant sets.
  - [ ] Wake-on-LAN through another online agent on the same subnet, audited.
  - [ ] Migrate package filters without expanding membership. Freeze previewed target IDs, reject drift and test an offline relay and cross-site refusal.

- [ ] **P10.3 · Remote support, deeper** · Track P, D, S, A, W · Depends on: P4.1
  - Spec: [TM] 23,34,38 [MT] 80,95,98 [PR] 149,152 · `docs/spec/tools.md`. Files: PDSAW / remote launch and evidence.
  - Sessions: a. consent → b. credentials → c. session evidence → d. templates.
  - [ ] Attended access, where the user accepts, and unattended access are policy for each tenant.
  - [ ] Where RustDesk supports it, a secret for one session is made on the device and shown to the technician once; the server never stores it. Check what RustDesk offers in its own documentation first.
  - [ ] Session start and end are recorded from RustDesk's own records, not from the click (`P4.1`'s launch evidence, extended).
  - [ ] A tenant may name another remote tool it already uses. OwnRMM opens it from a URL template with the device's identifier and audits the launch. D-19 stands: OwnRMM builds no remote desktop of its own.
  - [ ] Reject noncanonical targets and altered templates. Exercise denied consent, missing vendor evidence and an expired one-use credential without storing it. Apply Q-46.

- [ ] **P10.4 · Incident response** · Track P, D, S, A, W · Depends on: P2.2, P10.1
  - Spec: [TM] 18,23,35,52 [MT] 80,95,98 [PR] 149,152 · `docs/spec/tools.md`. Files: PDSAW / containment and triage.
  - Sessions: a. containment → b. Defender actions → c. triage → d. each monitor.
  - [ ] Isolating a device makes its firewall allow only OwnRMM's own connection until an operator lifts it. It needs step-up, and it survives a reboot and a lost connection.
  - [ ] Defender actions from the device page: a quick or full scan, a signature update, the threat history, and remediation.
  - [ ] A triage bundle (processes, autoruns, recent event logs, network connections), hashed and kept as script output is (Q-11).
  - [ ] The presence and health of common EDR agents (Microsoft Defender for Endpoint, Huntress, SentinelOne, CrowdStrike and others) are reported per device, so that evidence packs can say which machines have one. Defender Antivirus alone is antivirus, not EDR, on insurers' forms.
  - [ ] Test loss of management connectivity on an isolated resettable VM. Prove authorized local recovery, retained audit and bounded evidence access before any wider use.

- [ ] **P10.5 · Asset lifecycle** · Track P, D, S, A, W · Depends on: P1.6
  - Spec: [TM] 6,24,38 [MT] 80,95,98 [PR] 149,152 · `docs/spec/tools.md`. Files: PDSAW / asset history and warranty.
  - Sessions: a. battery → b. archive → c. warranty by vendor.
  - [ ] Each laptop reports its battery's design and full-charge capacity, and its cycle count where reported. A monitor alerts below a set health.
  - [ ] Archiving a retired device revokes its agent and keeps its history and audit trail. The device can still be found, and restored.
  - [ ] Warranty dates from Dell, HP and Lenovo, opt-in for each tenant with the tenant's own API key (sealed), shown with the date they were read.
  - [ ] Archive a connected lab device with pending work. Keep its history, deny reconnection, verify no vendor query without opt-in and show unknown battery data.

### Phase 11 · Network, servers and backups

Monitoring past the machines that run an agent. Nearly every commercial RMM discovers and polls network devices; Level and Action1 are the exceptions.

- [ ] **P11.1 · Probes and discovery** · Track P, D, S, A, W · Depends on: P8.2, P1.6
  - Spec: [TM] 8,9,23,38 [MT] 80,95,98 [PR] 149,152 · `docs/spec/monitoring.md`. Files: PDSAW / site probe policy and results.
  - Sessions: a. probe scope → b. discovery → c. withdrawal.
  - [ ] An operator gives a Windows or Linux agent the probe role for a site, with step-up. The probe finds devices on the subnets its policy names (ARP, ping) and lists unmanaged computers. It installs the agent on one only when an operator says so, with step-up.
  - [ ] A probe never listens, and sends nothing outside the networks its policy names.
  - [ ] Use only a closed, owner-authorized synthetic lab. Prove policy withdrawal stops activity and observation at the scope boundary shows zero out-of-scope requests. Resolve TM-38 before any private-destination exception.

- [ ] **P11.2 · SNMP and network checks** · Track P, D, S, A, W · Depends on: P11.1, P2.6
  - Spec: [TM] 34,37,38 [MT] 80,95,98 [PR] 149,152 · `docs/spec/monitoring.md`. Files: PDSAW / check adapters and secrets.
  - Sessions: a. one protocol per session → b. scope proof.
  - [ ] SNMP v2c and v3 (authPriv) polling of switches, firewalls, printers, UPS units and NAS boxes, with interface, status and supply readings. Credentials are sealed.
  - [ ] Ping, TCP port, HTTP and TLS certificate-expiry monitors run from a probe or from the server, with D-20's alert rules. The server's own checks cannot reach its own network (`AGENTS.md`, section 11).
  - [ ] Use synthetic fixtures per protocol. Prove wrong scope, missing secret and stale data cannot pass. A check run from the server reaches only destinations TM-38 permits; a check of a private address runs on an authorized site probe in its own scope. An operator-supplied destination never reaches the server's own network, and the server refuses a configuration where that separation cannot be verified.

- [ ] **P11.3 · Windows Server roles** · Track P, D, S, A, W · Depends on: P2.6
  - Spec: [TM] 24,35,37 [MT] 80,95,98 [PR] 149,152 · `docs/spec/monitoring.md`. Files: PDSAW / Windows Server role monitors.
  - Sessions: a. one role per session → b. absence matrix.
  - [ ] Monitors for:
    - Active Directory replication and services, DNS, and DHCP scope use;
    - Hyper-V virtual machines' state, checkpoint age and replication;
    - SQL Server services and last backup, and IIS application pools;
    - Storage Spaces, and RAID controller health where the vendor's tool is installed;
    - certificates in the machine store nearing expiry.
  - [ ] Each is verified on a lab server with the role installed, and reported as not applicable elsewhere (D-9).
  - [ ] Per role compare a healthy, failed, inaccessible and absent installation. Missing permission is distinct from absence.

- [ ] **P11.4 · More backup monitors** · Track P, D, S, A, W · Depends on: P4.2
  - Spec: [TM] 34,37,38 [MT] 80,95,98 [PR] 149,152 · `docs/spec/monitoring.md`. Files: PDSAW / backup readers and restore evidence.
  - Sessions: a. one adapter per session → b. restore report.
  - [ ] Veeam Agent and Backup & Replication, Windows Server Backup, restic, Borg, Kopia, Macrium, Synology Active Backup and Time Machine: the last result, its age and any error, read on the machine with no backup secret sent to the server.
  - [ ] A restore test is recorded: who, when, what was restored and whether it opened. A report can then tell "backed up" from "restore tested", for each device.
  - [ ] One adapter per session. Compare success, missed, failed and stale runs. Require an independently recorded open of the restored fixture for recovery claims.

### Phase 12 · API, automation and connectors

Everything the console does becomes available to an operator's own scripts and tools, and OwnRMM connects to the systems an MSP already runs.

- [ ] **P12.1 · Service accounts and the public API** · Track P, D, S, W, O · Depends on: v1.0.0
  - Spec: [TM] 23,24,34,51 [MT] 80,95,98 · `docs/spec/integrations.md`. Files: PDSWO / API scopes, generator, CLI and module.
  - Sessions: a. tokens → b. generated contract → c. CLI → d. PowerShell.
  - [ ] Service accounts with scoped, expiring tokens, stored as hashes. Each token is bound to rows of the permission table and to tenants. A token cannot pass step-up, so it cannot perform a high-risk action alone. How a token passes the request guard is written in `docs/security.md` before it is built.
  - [ ] An OpenAPI document generated from `ownrmm-proto`, versioned, with a written promise of compatibility. The console uses nothing the document does not describe.
  - [ ] `ownrmm-cli` and a PowerShell module over the public API.
  - [ ] Test every permitted action against expiry, revoked scope, foreign tenant and a step-up requirement. No unattended credential can substitute for human proof.

- [ ] **P12.2 · Policy as code and data export** · Track P, D, S, W · Depends on: P10.2, P12.1
  - Spec: [TM] 23,34,36 [MT] 80,95,98 · `docs/spec/integrations.md`. Files: PDSW / policy import and tenant export.
  - Sessions: a. diff → b. apply → c. export.
  - [ ] Policies, scripts, monitors and saved filters export to files and apply from them, with a diff first. An apply writes one audit entry for each change.
  - [ ] A tenant's whole data (devices, inventory, history, policies, scripts, alerts and the audit chain) exports to a documented open format, and the chain in the export verifies with `ownrmm-cli`. Leaving OwnRMM is easy.
  - [ ] Reapply the same snapshot twice. Second diff is empty. Reject cross-tenant IDs and stale previews. Verify exported chains, omitted credentials and redactions.

- [ ] **P12.3 · An MCP server** · Track P, D, S, W · Depends on: P12.1
  - Spec: [TM] 23,24,51 [MT] 80,95,98 · `docs/spec/integrations.md`. Files: PDSW / CLI integration and approval queue.
  - Sessions: a. read path → b. proposed writes → c. approval.
  - [ ] `ownrmm-cli` serves MCP over the public API with a service-account token, so an operator's own AI tool can read the fleet and propose actions.
  - [ ] A proposed change waits in the console for a person's approval, with step-up where the row needs it. The audit entry names the approver and marks the action as AI-proposed.
  - [ ] OwnRMM hosts no model and makes no outside request of its own (no telemetry).
  - [ ] Bind approval to an immutable action, target set and deadline. Change each after preview. Refuse replay and check a read-only token cannot submit a change.

- [ ] **P12.4 · Ticket and documentation connectors** · Track P, D, S, W · Depends on: P2.6, P12.1
  - Spec: [TM] 34,37,38 [MT] 80,95,98 · `docs/spec/integrations.md`. Files: PDSW / connector delivery and mapping.
  - Sessions: a. one connector per session → b. replay.
  - [ ] Ticket connectors open, update and close one ticket per incident (`P2.6`'s incident and event IDs): Zammad first, which the owner uses, then HaloPSA, Autotask and ConnectWise PSA. A retried delivery never opens a second ticket.
  - [ ] Assets and their inventory are kept in step with Hudu and IT Glue, one way, from OwnRMM.
  - [ ] Each connector's secret is sealed, and its destination is checked as any outbound request is.
  - [ ] One fake receiver per connector. Lose a successful reply, retry and reconcile one remote record. Confirm two tenants never share an external identifier mapping.

- [ ] **P12.5 · Alert channels and the event stream** · Track P, D, S, W · Depends on: P2.6
  - Spec: [TM] 32,34,37,38 [MT] 80,95,98 · `docs/spec/integrations.md`. Files: PDSW / channel adapters and event delivery.
  - Sessions: a. one channel per session → b. signing → c. SIEM.
  - [ ] Microsoft Teams joins `P2.6`'s channels through a Workflows webhook (Microsoft retired Office 365 connectors in 2026), along with Telegram, Matrix and Gotify.
  - [ ] Every outgoing webhook is signed with an HMAC over its body and a timestamp, with a secret for each route.
  - [ ] The audit log and alert events stream to a SIEM, over syslog with TLS and as JSON lines. Each audit entry carries its chain hashes.
  - [ ] Test timestamp, signature, duplicate suppression, key overlap, outage and ordered replay per destination. Verify streamed audit hashes against the source.

- [ ] **P12.6 · Coming from another RMM** · Track P, D, S, W, O · Depends on: P12.1
  - Spec: [TM] 23,34,36 [MT] 80,95,98 · `docs/spec/integrations.md`. Files: PDSWO / importer, coexistence guide.
  - Sessions: a. one importer per session → b. guide.
  - [ ] Import tenants, sites and the user's own scripts, with their parameters, from CSV and from the export files of the most common RMMs, with a dry run first.
  - [ ] A published guide to running OwnRMM beside the old tool, where one tool owns each setting, update and reboot (from `P6.4`'s rehearsal).
  - [ ] Only exports of the user's own data are read; no code of another product is (D-1).
  - [ ] Dry-run a synthetic export, interrupt, resume and repeat. No duplicate, implicit approval or enabled imported automation. Inspect only permitted data formats.

- [ ] **P12.7 · The community script library** · Track P, D, S, A, W, O · Depends on: P1.4, P4.6
  - Spec: [TM] 17,42,46,50 [MT] 80,95,98 [PR] 149,152 · `docs/spec/integrations.md`. Files: PDSAWO / script fixtures and signed catalog.
  - Sessions: a. per-script review → b. manifest → c. import.
  - [ ] Scripts in the repository, MIT-licensed, each with typed parameters, a test on lab machines and a review by someone who did not write it. Each release lists every script's hash in a manifest signed as releases are (D-12), under a purpose of its own (PR-20).
  - [ ] A tenant imports a script by version and hash. A newer version is offered, never applied silently.
  - [ ] In signed-script mode, an imported script still needs a signature from one of the tenant's own operators (D-13).
  - [ ] Test manifest substitution, revoked operator, malicious version change and unsigned import refusal. Preserve offline owner-only signing and per-script review.

### Phase 13 · Reports, evidence and MSP features

What an MSP hands its clients, and what lets it run many clients from one instance.

- [ ] **P13.1 · Reports** · Track P, D, S, W · Depends on: P3.3
  - Spec: [TM] 24,32,36 [MT] 80,95,98 · `docs/spec/reporting.md`. Files: PDSW / snapshot reporting.
  - Sessions: a. one report per session → b. independent verification.
  - [ ] Reports for each tenant on fleet health, patching and latency, Defender and posture, backups, alerts and changes. They are built on the server with no outside service, scheduled and emailed, and carry the tenant's logo.
  - [ ] Each states its scope, time and policy, carries its own hash and the audit chain's head, and verifies with `ownrmm-cli`.
  - [ ] Generate twice against one snapshot, verify hashes independently and deny a stale grant before download. Reconcile all device totals including unknowns.

- [ ] **P13.2 · Evidence packs** · Track P, D, S, W · Depends on: P13.6, P13.1, P9.4
  - Spec: [TM] 24,36 [MT] 80,95,98 · `docs/spec/reporting.md`. Files: PDSW / period evidence and mappings.
  - Sessions: a. one framework per session → b. period reconciliation.
  - [ ] Packs mapped to the HIPAA Security Rule, CIS Controls v8.1 IG1, Cyber Essentials, the Essential Eight and common cyber-insurance questions. Each says what OwnRMM can show and what it cannot (training, backup immutability, MFA outside OwnRMM unless `P13.6` supplies it), and names its sources with their dates.
  - [ ] A pack covers a stated period of up to 12 months from stored history, not only today's state.
  - [ ] One pack per framework. Verify a historical policy change, incomplete period and missing external evidence. Never extrapolate a present observation backwards.

- [ ] **P13.3 · Custom roles and SCIM** · Track P, D, S, W · Depends on: P1.2b
  - Spec: [TM] 22–24,51 [MT] 80,95,98 · `docs/spec/reporting.md`. Files: PDSW / provisioning and role model.
  - Sessions: a. roles → b. SCIM → c. deprovisioning.
  - [ ] Custom roles made from rows of the permission table, beside the four built-in roles (D-7). A custom role can never hold a `super_admin` row, and the walk of MT-80 covers custom roles.
  - [ ] SCIM 2.0 provisioning of operators from an identity provider. Each change is audited, and a deprovisioned operator's sessions end at once.
  - [ ] Replay lifecycle events out of order. Test prohibited role escalation, loss of access during a stream and retention of a usable local administrator.

- [ ] **P13.4 · Client portal and branding** · Track P, D, S, W · Depends on: P13.5, P13.1, P13.3
  - Spec: [TM] 24,26,36 [MT] 80,95,98 · `docs/spec/reporting.md`. Files: PDSW / portal and branding.
  - Sessions: a. portal → b. branding per surface.
  - [ ] A client's own users sign in to a portal that shows their tenant's devices and reports and lets them raise a request. They can change nothing, and the portal is a role like any other.
  - [ ] Per-tenant branding (name, logo, colours) of the portal, the tray app and reports. The agent's binary and its signature never change.
  - [ ] Build tray support before applying the brand. Test tenant switching, stale downloads, untrusted logos and denied asset URLs in every surface.

- [ ] **P13.5 · The tray app** · Track P, D, S, A, W · Depends on: P7.1, P3.2, P12.4
  - Spec: [TM] 18,23,54 [MT] 80,95,98 [PR] 149,152 · `docs/spec/reporting.md`. Files: PDSAW / notice mode, tray and tickets.
  - Sessions: a. session lifecycle → b. support → c. self-service.
  - [ ] Built on `P3.2`'s notice mode: the same binary, running in the user's session as the user, holding no key.
  - [ ] "Get help": the user describes the problem, and the request carries device facts and, only if the user agrees, a screenshot. It opens an incident or a ticket.
  - [ ] "About this computer" shows the device's name and address and the tenant's support contact. Self-service installs offer the applications the tenant approved (`P7.1`). A tenant can turn the tray app off.
  - [ ] Test two local users, revocation, disabled tray and unavailable ticket service. No privileged install follows a local request without policy authorization.

- [ ] **P13.6 · Microsoft 365, read-only** · Track P, D, S, W · Depends on: P12.1
  - Spec: [TM] 24,34,38 [MT] 80,95,98 · `docs/spec/reporting.md`. Files: PDSW / directory connector.
  - Sessions: a. consent → b. directory reads → c. device reads.
  - [ ] A tenant connects its Microsoft 365 tenant by granting an app read-only scopes. The secret is sealed.
  - [ ] Users, MFA registration, licences, and each device's Entra join and Intune state are read on a schedule, shown beside the device, and used by the evidence packs.
  - [ ] Nothing is changed in Microsoft 365. User onboarding and offboarding stay with the admin centre or a tool built for it.
  - [ ] Verify granted read scopes, tenant binding, pagination, throttling and revoked consent against a stub with zero mutations.

### Phase 14 · Mobile apps and languages

- [ ] **P14.1 · iOS and Android apps** · Track P, S, W, O · Depends on: P12.1, P1.8 · **Owner gate:** the store accounts and each publication
  - Spec: [TM] 22–27,43 [MT] 80,95,98 · `docs/spec/mobile.md`. Files: PSWO / mobile, CI and session API.
  - Sessions: a. source builds → b. sign-in → c. triage → d. publication per OS.
  - [ ] Built with Tauri 2 from the console's own code, under `mobile/`. Like the fuzz harness, it is outside the seven crates, with its own lockfile, and its packages are recorded in `licenses/`.
  - [ ] Sign-in with a passkey. On a phone an operator triages and acknowledges alerts, reads a device, runs an approved script and passes step-up.
  - [ ] No push service of the project's own: alerts reach phones through ntfy or Pushover, as in 1.0, and the app opens an alert from their link.
  - [ ] The apps can be built and installed from source as well as from the stores.
  - [ ] One platform at a time on actual OS builds. Test deep links after sign-out, hostile origins, background expiry, step-up and clean source install. Record store proof separately.

- [ ] **P14.2 · Languages** · Track A, W · Depends on: P13.5, P14.1, P1.8
  - Spec: [TM] 26 [MT] 80,95,98 [PR] 149,152 · `docs/spec/mobile.md`. Files: AW / message catalogs and UI tests.
  - Sessions: a. catalogs → b. translation per surface → c. fallback.
  - [ ] The console, the tray app and the mobile apps are translatable, with dates, numbers and time zones that follow the locale. They ship in English and in the languages contributors maintain, each checked by a native speaker.
  - [ ] A missing translation falls back to English, and a test fails on any string that is not in the catalog.
  - [ ] Run a long pseudo-locale on all three surfaces. Test DST and missing message fallback, screen reader labels and the untranslated-string failure fixture.

### Phase 15 · Hardening OwnRMM itself

The ideas the plan review parked until after 1.0, and the agent tamper protection operators ask for. Each is measured against the threat model.

- [ ] **P15.1 · Two-person approval** · Track P, D, S, W · Depends on: P10.2
  - Spec: [TM] 23,24,51 [MT] 80,95,98 · `docs/spec/hardening.md`. Files: PDSW / approval queue and audit.
  - Sessions: a. approval → b. two-party execution.
  - [ ] An action on a whole tenant or fleet (a bulk script, a policy that weakens protection, revoking many devices) waits for a second operator's approval. Both are audited, and the approver cannot be the requester.
  - [ ] Race approval, expiry, membership changes and revocation. Permit one execution only on the identical request with two distinct still-authorized principals.

- [ ] **P15.2 · Device keys in the TPM** · Track P, D, S, A · Depends on: P1.5
  - Spec: [TM] 1,4,6,39 [MT] 80,95,98 [PR] 149,152 · `docs/spec/hardening.md`. Files: PDSA / device identity and migration.
  - Sessions: a. TPM support → b. migration.
  - [ ] Where a machine has a TPM 2.0, the device key is made in it and cannot be exported; elsewhere it is a software key as D-11 says. Each device reports which.
  - [ ] An enrolled device moves to a TPM key without re-enrolling, by a proof that its old key signs.
  - [ ] Prove non-exportability and D-11 compatibility on named TPM hardware before migration. Missing algorithm support blocks that claim. Test reset, interrupted migration and old-key replay.

- [ ] **P15.3 · Commands signed by the operator's passkey** · Track P, D, S, A, W · Depends on: P1.2b, P4.6
  - Spec: [TM] 17,18,23 [MT] 80,95,98 [PR] 149,152 · `docs/spec/hardening.md`. Files: PDSAW / assertion and trusted-key verification.
  - Sessions: a. assertion → b. command validation.
  - [ ] A high-risk command carries a WebAuthn assertion made by the operator's own passkey over the command's bytes. The agent checks it against keys it trusts independently of the server, so step-up holds even against a server that has been taken over.
  - [ ] Test challenge bound to canonical command digest, origin, RP, nonce, verification, expiry and target. Mutate one field per case. Show what a compromised console can still misrepresent.

- [ ] **P15.4 · The second security review** · Track O, with fixes in every track · Depends on: Phases 7 to 14, P15.1, P15.2, P15.3, P15.5
  - Spec: [TM] 1–56 [MT] 80,95,98 · `docs/spec/hardening.md`. Files: O / docs/security-review.md.
  - Sessions: a. per-component review → b. independent retest.
  - [ ] An adversarial review of everything 2.0 added, recorded in `docs/security-review.md` as `P6.2`'s was, with every finding fixed or accepted by the owner.
  - [ ] Apply P6.2 to each component added through Phase 15. P16.3 repeats the same review for later changes before completion of 2.0.

- [ ] **P15.5 · Uninstall needs a code** · Track P, D, S, A, W · Depends on: P4.4
  - Spec: [TM] 23,32,39,42 [MT] 80,95,98 [PR] 149,152 · `docs/spec/hardening.md`. Files: PDSAW / uninstaller and approval API.
  - Sessions: a. issue → b. consume → c. recovery.
  - [ ] Removing the agent needs a one-time code, made in the console with step-up and audited, and the MSI refuses to remove the agent without it. The threat model states what a local administrator can still do.
  - [ ] Consume exactly once on the intended device. Test expiry, offline recovery, interrupted repair and local administrator limitations. No restriction on authorized owner recovery.

### Phase 16 · Scale and availability

1.0 proves 2,500 agents on one shared host. 2.0 serves larger MSPs and companies, and survives one machine failing.

- [ ] **P16.1 · Several server instances** · Track P, D, S, O · Depends on: v1.0.0
  - Spec: [TM] 6,15,47,56 [PR] 110,145–149 [MT] 23,40,80,95,98 · `docs/spec/availability.md`. Files: PDSO / connection registry and rollout.
  - Sessions: a. registry → b. dispatch → c. rolling upgrade.
  - [ ] Several instances share the agent connections behind the proxy, and a job reaches its device whichever instance holds its connection.
  - [ ] Upgrades with no downtime for operators. Agents reconnect by themselves.
  - [ ] Prove one active device owner and grant across failover, including a delayed old writer. Record zero failed operator requests throughout a rolling upgrade.

- [ ] **P16.2 · A database that survives a machine** · Track P, D, S, O · Depends on: P16.1
  - Spec: [TM] 30,33,53,56 [PR] 147–149 [MT] 23,40,80,95,98 · `docs/spec/availability.md`. Files: PDSO / DB TLS and standby runbook.
  - Sessions: a. transport → b. failover → c. recovery.
  - [ ] PostgreSQL with a standby and failover. The server reaches a database on another machine over TLS, with the TLS backend pinned and recorded like any crate (Q-40 reopened).
  - [ ] Reject wrong CA and hostname. Fence old primary before failover and compare audit heads, revocations and grants. Freeze dispatch on uncertainty. Cross-host changes need separate authorization.

- [ ] **P16.3 · The 25,000-agent proof** · Track O, S · Depends on: P15.4, P16.1, P16.2
  - Spec: [TM] 15,41,47,56 [PR] 104,145–149 [MT] 23,40,80,95,98 · `docs/spec/availability.md`. Files: OS / load harness and security review.
  - Sessions: a. baseline → b. 24-hour proof → c. independent review.
  - [ ] The test runs 25,000 agents for 24 hours, with a reconnect storm and one server instance killed mid-run. No job may be lost or duplicated, and the run is measured and recorded in `docs/load-test.md` (D-25).
  - [ ] Extend P6.1 accounting over the full run. Verify real failover, latency, backlog drain and zero missing or duplicate IDs. Complete the independent P15.4 addendum for Phase 16.

### Phase 17 · 2.0

- [ ] **P17.1 · `v2.0.0`** · Track O, W · Depends on: P16.3, Phases 7 to 16 · **Owner gate:** the tag and its release notes
  - Spec: [TM] 42,43,46 [MT] 80,95,98 · `docs/security-review.md`. Files: OW / guides, site and release records.
  - Sessions: a. release evidence → b. documentation → c. tag → d. notes.
  - [ ] Every step of Phases 7 to 16 is ticked and has shipped in a `1.x` release.
  - [ ] `README.md`, `CONTRIBUTING.md`, `docs/` and the site describe what shipped.
  - [ ] `v2.0.0` is tagged and its notes published with the owner's approval.
  - [ ] Reconcile shipped hashes and per-phase tags, recheck both checklists against the candidate, then verify approved tag target and notes separately.

## 2.0 release checklist

2.0 is feature-complete when each line holds (D-27). Each claim within it is still measured (D-25).

- [ ] Applications are deployed, patched and removed in rings with evidence, and vulnerabilities are matched and closed (Phase 7).
- [ ] macOS and Linux agents enroll, report, patch and run scripts over the same protocol (Phase 8).
- [ ] BitLocker, local administrator passwords and the hardening families are desired state, with keys and passwords escrowed behind step-up (Phase 9).
- [ ] Background tools, custom fields, saved filters, deeper RustDesk support, incident response and asset lifecycle are in the console (Phase 10).
- [ ] Probes discover and poll the network, and server roles and the major backup tools are monitored (Phase 11).
- [ ] Each Phase 12 API, policy, connector, stream, importer and community library proof passes on the release revision, including the MCP approval flow.
- [ ] Every Phase 13 report, evidence pack, role, SCIM, portal, branding, tray and Microsoft 365 fixture passes on the release revision.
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

**2026-12-12 · The owner's decisions on the plan review, and a check of it (prose only).**

- Checked the review against the code: findings 7 to 10 reproduce (job expiry at equality, Defender's six states against DF-56's nine, CI's filter missing three files Rust embeds, the `Date` header in TM-25's comparison). No D row, owner answer, step or criterion was lost or weakened.
- The owner approved proposals A, B, D, E, H and I: D-12 and D-13 now state what a compromised server can still do, MT-80's walk may grow, the MSI never carries the token, a physical lab machine may be designated per test, and server-side monitors keep TM-38. P2.2c follows Q-28 as decided.
- Decided: Q-46 (a secret is returned once, in the response that creates it; AGENTS section 8 and TM-34 match), Q-49 (CI signing comes back at P4.4c), and the defaults of Q-39 to Q-41, Q-44, Q-45, Q-47, Q-48 and Q-50 to Q-53. Q-42 stays with P1.9. The Phase 2 exception after P1.10b and the reworded audit invariant are confirmed.
- Restored 43 step notes the review had dropped (what earlier steps left in the code), adjusted five to the new decisions, gave R-11 back its meaning (the new risk is R-16), and removed another project's name from **Now**.
- **Next:** P1.2t, with P1.2r and P1.2f beside it.

**2026-12-12 · Plan and spec review against `5d8b880` (prose only).**

- Split implementation from integration and native proof. `42b9ce5` covers 1.0 and `e00ed99` the later phases. No settled decision changed.
- `3855da5` tightened authority, same-journal recovery and restore rules. Test enrollment repeats and disconnect before spawn. P1.2r requires a different reader before implementation.
- **Evidence:** PostgreSQL 18.7 on the Mac, 200 Rust tests passed on repeat, one ignored. Only HTTP Date differed on the reproduced TM-25 failure.
- **Next:** P1.2t, with P1.2r and P1.2f on independent tracks. Keep secret issuance, signing, host and hardware decisions gated.

**2026-12-11 · The public site, the console placeholder and the brand artwork redesigned (`917f96f`, live on ownrmm.com).**

- The homepage separates what is built from the Windows roadmap, and the road to 2.0 opens in a `<details>` element with no JavaScript. The old section links still land, and the console placeholder shows the new wordmark and stays disconnected.
- `docs/brand/draw.mjs` draws the new three-facet mark, the wordmarks and the server illustration in both schemes. Run again in a scratch copy, it reproduced every file except the social card's font-rendered text. No dependency changed.
- Review fixes before commit: the tracker link is a literal (the site's lint refused a computed external `href`), headings are tracked less tightly, the security band is darker and edged in the dark scheme, and the illustration's alt text names all four managed computers.
- **Evidence** (owner's Mac): both web gates passed, with Vitest at 32 site and 22 console tests. Playwright passed in all five projects, with 41 site tests passed, 4 skipped by design, and 20 console tests passed; the axe WCAG 2.2 AA checks ran in both schemes.
- **Next:** unchanged, `P1.2b` or `P1.3`, with `P1.5` beside either.
