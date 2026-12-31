<div align="center">

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/banner-dark.svg">
  <img src="docs/brand/banner-light.svg" alt="OwnRMM" width="100%">
</picture>
</h1>

**Remote monitoring and management for Windows, hosted by you and built for the
day somebody breaks into the server: one Rust server, one small Rust agent and
one PostgreSQL database. MIT licensed, with no paid tier.**

[What it does](#what-it-does) &middot;
[Security model](#security-model) &middot;
[Platforms](#platforms) &middot;
[Roadmap](#roadmap) &middot;
[Build tracker](BUILD.md)

In development &middot; Open source (MIT) &middot; Self-hosted &middot; No paid tier &middot; No telemetry

</div>

> **In development. There is no release to install yet.** The server, the
> Windows agent and the console work together on lab machines running
> Windows 10, Windows 11 and Windows Server 2019. The builds are unsigned and
> for disposable lab machines only. The [roadmap](#roadmap) says what is left,
> and the [build tracker](BUILD.md) has every step.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/console-dark.png">
  <img src="docs/brand/console-light.png" alt="The OwnRMM Devices page lists eight made-up Windows machines at two sites. Seven are online. Each row shows the Windows and agent versions, update ring and last contact. The menu includes Updates and Agent rollouts." width="100%">
</picture>

## What OwnRMM is

An RMM is the tool an IT team uses to see, patch, secure and fix every computer
it looks after. OwnRMM is one being built in the open, for a real fleet first: a
mix of Windows 10 and Windows 11 workstations that Datto RMM and
Kaseya manage today. It is for Windows sysadmins and small IT teams.

An RMM server can run anything on every PC it manages, which makes it the best
target on the network. **OwnRMM's first promise is hacked server, safe fleet
(D-29):** in signed-script mode (the default for every new tenant), someone who
takes over the server cannot run their own code on a managed PC, open a shell,
replace its agent, weaken Microsoft Defender, add Defender exclusions, decline
or hold Windows updates, weaken the Windows Update plan, or remove the agent
remotely. Each PC verifies scripts, agent updates, weaker security policy, and
remote removals against keys the server never holds. A standalone hostile server
holding the live PostgreSQL 18 database and server TLS key failed all 64/64
attacks on Windows 10, Windows 11, and Windows Server 2019
([hostile-server proof](docs/hostile-server-proof.md)).

**Limits.** This promise holds for tenants in signed-script mode while the
offline release keys, tenant root key, operator signing keys, signing tool, and
managed PCs remain intact. A compromised server can still read inventory and
stored output, stop answering, withhold alerts, updates, and newer signed lists,
deliver already-signed work until it expires, raise protection settings without
a signature, and request restarts (bounded to 4 per 24 hours; restarting a PC
needs no signature). See [residual risk](docs/spec/threat-model.md#6-what-remains).

Four choices shape it:

- **Two programs and one database.** One server (`ownrmm-server`), one agent
  (`ownrmm-agent`) and a static web console, with PostgreSQL 18 as the only
  thing that holds state. No Redis, no message broker, no task queue service
  and no Node process in production.
- **Tenants from the first migration.** Organisations contain sites, sites
  contain devices, and the database itself refuses to link one tenant's device
  to another tenant's policy or script. Nothing is bolted on later, and nothing
  is held back for a paid edition, because there is none.
- **Desired state, not nightly scripts.** Microsoft Defender hardening and
  Windows Update are typed policies that the agent holds each machine to,
  online or offline, and reports drift from. They are not scripts that are
  pushed and hoped for.
- **The server is not trusted with everything.** An RMM runs commands as
  `SYSTEM` on every machine it manages, so the design asks what each compromise
  is worth to an attacker and makes the answer as small as it can.

## What it does

Version 1.0 is for Windows 10, 11 and Server. This section separates what is
built today from what 1.0 still needs. What comes after 1.0 is under
[After 1.0](#after-10-the-road-to-20).

### Built

These work in development builds. The agent parts are tested on Windows lab
machines.

- **See the fleet.** Hardware and serial numbers, operating system, disks and
  their health, disk encryption, installed software, services, network
  addresses, signed-in users, uptime, pending reboots and local administrators.
  Each Windows 10 machine shows whether it can take Windows 11, which
  requirements it fails, and whether Extended Security Updates still cover it.
- **Harden Microsoft Defender and keep it hardened.** Real-time, behaviour and
  script scanning, network protection, cloud protection and the attack surface
  reduction rules, set as policy. The agent checks for drift every 15 to 60
  minutes and repairs it without needing the server. A setting that Group
  Policy or another tool controls is reported, not fought over. One screen
  shows every device as compliant, drifting or failing, setting by setting.
- **Run scripts.** A versioned library of PowerShell and CMD scripts with typed
  parameters, timeouts and live output. Running anything ad hoc needs a second
  proof of identity.
- **Open a shell.** PowerShell or CMD on a machine, in the browser. It needs a
  second proof of identity, and the audit log records who opened it and when,
  never what was typed. What is typed cannot be signed, so it opens only for an
  organization that chose to go without signed scripts, and there only for
  administrators unless they allow technicians.
- **Let approved scripts run by themselves.** A rule runs an approved script at
  set times, when a machine enrolls, or when an alert opens. Each rule has a
  cooldown, and one that keeps running on the same machine is stopped and
  raises an alert, so a repair cannot loop. A rule also stops when the person
  who saved it may no longer run scripts.
- **Alert without noise.** Monitors watch disk space, services, the event log,
  local administrators, Defender, pending reboots and lost contact. A Defender
  exclusion that policy does not allow raises a high-severity alert. So does a
  remote-access tool the tenant has not approved, found in installed software,
  services or running processes. Without that approval, RustDesk passes only
  while it points at the tenant's own relay. Confirmed local or remote agent
  removals record who removed the agent, separate "agent removed" from
  "offline", and open an alert of their own. Alerts are deduplicated, held back
  while a check is flapping, and acknowledged by a person. Each tenant routes
  them to SMTP, a webhook, Discord, Slack, ntfy or Pushover.
- **Keep a record nobody can quietly edit.** Sign-ins, enrollments, policy
  changes and script runs go into an append-only, hash-chained audit log.
- **Survive a hacked server (signed-script mode and protection floor).** New
  tenants start in signed-script mode by default. Operators verify each target
  PC's code from `ownrmm-agent trust show` and sign scripts, scheduled rules,
  protection-weakening policy exceptions, and remote agent removals locally with
  `ownrmm-cli`. Each PC verifies signatures and enforces its own protection
  floor before acting, refuses weakening whole, and logs refusals to the Windows
  Event Log (Event ID `150`). Agent updates accept only manifests signed by the
  offline release keys. Proven against a live hostile server on Windows 10,
  Windows 11, and Windows Server 2019
  ([hostile-server proof](docs/hostile-server-proof.md)).
- **[Self-host on Linux](docs/self-hosting.md).** The local Compose and native
  systemd examples build from source with PostgreSQL 18 and Caddy. Both reached
  a signed-in console on fresh machines. [Cold installs](docs/self-hosting.md#clean-install-times)
  took 244.187 seconds for Compose and 247.546 seconds for systemd. Both missed
  the 60-second target. The [isolated Compose rehearsal](docs/self-hosting.md#upgrade-and-recovery-times)
  verified an upgrade and a fresh restore with synthetic data and simulated peers.
  The [shared restore drill](docs/restore-drill.md#synthetic-permission-regression-p53d)
  matched source permissions on disposable PostgreSQL 18 with synthetic data.
  An independent local check confirmed that both documented restore paths
  reject a missing grant on future sequences even when the inventories match.
  No release image has been published.

### Still to build for 1.0

- **Patch Windows in rings.** Updates go through the Windows Update Agent in
  stages: canary machines at once, standard workstations a week later, critical
  machines two weeks later or by hand. Individual updates can be approved,
  declined or held. Installs keep to maintenance windows in the device's own
  time. The person at the desk is warned before a reboot and can snooze it.
  Reports show how many days each update took to install against the target a
  tenant sets, the evidence insurers now ask for.
- **Complete signed self-update lab rollouts and remaining 1.0 proofs.** Live
  signed upgrade/rollback proofs on Windows lab VMs, RustDesk launch UI lab
  verification, and backup monitoring UI.
- **Ship it.** Finish the public documentation, re-audit Phase 5 and complete
  the 30–60 day shadow run.

## Platforms

OwnRMM manages Windows 10, Windows 11 and Windows Server. No macOS or Linux
agent is planned. The server runs on Linux.

| | Windows 10, 11 and Server |
| --- | --- |
| **Runs as** | A Windows service |
| **Connection** | TLS 1.3 from the agent's own TLS stack, outbound only |
| **Endpoint security** | Microsoft Defender as policy, with drift repair; another antivirus is reported |
| **Updates** | Windows Update Agent, rings, windows, reboot control (in progress) |
| **Scripts** | PowerShell, CMD |
| **Shell** | ConPTY |

A capability a machine does not have is reported as not applicable, never as an
error.

**Windows targets.** The x64 agent targets Windows 10 version 1809
and later, Windows 11, and Windows Server 2019 and later. ARM64 builds require
real-hardware verification before support. Windows 7 and 32-bit Windows are
outside the plan. Agent compatibility and eligibility for Microsoft security
updates are separate questions. Windows 10 coverage depends on the edition,
servicing channel and, where applicable, Extended Security Updates (ESU) enrollment. [Microsoft servicing tables](https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client) · [Windows 10 ESU](https://learn.microsoft.com/en-us/windows/whats-new/extended-security-updates)

## Security model

Each control answers one question: if an attacker gets this, what do they have?

| If an attacker gets | They have | Because |
| --- | --- | --- |
| An enrollment token | The chance to add machines to one site, until the token expires or runs out | Tokens are short-lived, bound to one tenant and site, and limited in uses. They cannot impersonate a machine that is already enrolled |
| One managed machine | That machine's identity, and nothing else | Each agent makes its own Ed25519 key on the machine. There is no secret shared between agents, and a machine can be revoked at once |
| An operator's password | Nothing yet | Sign-in needs a passkey, or a password with a one-time code, and every high-risk action needs a fresh proof within five minutes |
| The server | In signed-script mode (default for new tenants): read inventory and stored output, stop answering, withhold alerts/updates/lists, raise protection, deliver already-signed work until expiry, and request restarts (up to 4 per 24 hours). Outside signed-script mode: run commands as `SYSTEM` | Each PC checks scripts, weaker Defender/Windows Update policy, and remote removals against operator keys the server never holds, refuses interactive shells, and accepts agent updates only from the offline release keys. Proven on Windows 10, 11, and Server 2019 ([hostile-server proof](docs/hostile-server-proof.md)) |
| The server's database role | Write access to operational data within its permissions, including the job queue, and the ability to append audit entries | Existing audit entries are hash-chained and protected from edits and deletion by that role |
| The database owner | The ability to rewrite a whole chain and make it internally consistent | The planned daily off-host anchor lets an operator detect changes to the history it covers. The current verifier checks the chain's internal consistency, and compares it with an anchor it is given |

Around that:

- **The admin console and the agent endpoint are separate origins.** Agents
  reach one hostname that serves enrollment and the agent channel and nothing
  else: no sign-in page, no admin route. Operators use another, which can sit
  on a private network and never face the internet at all.
- **Agents only dial out,** on port 443, and never listen.
- **The console loads nothing from anywhere else.** A strict
  Content-Security-Policy with no inline script or style, no CDN, no web fonts
  from a third party and no analytics.
- **Windows builds are not code-signed.** One agent and one installer package
  for each Windows target work with every self-hosted instance.
  The operator supplies the server address and enrollment token at install time.
  Self-hosters can use the project build without a signing subscription or
  build and sign their own.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

Containment is built and verified against a live hostile server on Windows 10,
Windows 11, and Windows Server 2019
([hostile-server proof](docs/hostile-server-proof.md)), and still has explicit
limits. The project has completed its written internal security audit with every
finding fixed and independently retested ([security audit](docs/security-review.md)),
and the threat model explains every residual risk and assumption. **No
independent third-party security review has been made** (`Q-139`).
[Threat model](docs/spec/threat-model.md#6-what-remains) · [Security audit](docs/security-review.md)

## How it fits together

```text
 Managed endpoints                    Caddy: TLS, rate limits
 ─────────────────                    ───────────────────────
 Windows 10 / 11          ─┐
 Windows Server           ─┤          agent.<your-domain>
                           └────────▶ /v1/agent/* and nothing else ──┐
                                      public                         │
   outbound TLS 1.3 on 443                                           ├──▶ ownrmm-server ──▶ PostgreSQL 18
   no listening port                  app.<your-domain>              │    one Rust binary   the only state
                                      console and operator API ──────┘    loopback only
 Operator's browser ────────────────▶ private network, or passkeys
        │
        └── rustdesk://<id> ────────▶ your own RustDesk server, a separate program
```

| Hostname | Who uses it | What it serves |
| --- | --- | --- |
| `agent.<your-domain>` | Managed machines | Enrollment and the authenticated agent channel under `/v1/agent/`, rate limited. Nothing an operator would use |
| `app.<your-domain>` | Technicians and administrators | The web console and its API. Kept on a private network where there is one; otherwise protected by passkeys, or a password with a one-time code |
| `ownrmm.com` | Everyone | This project's site, [live](https://ownrmm.com); the documentation joins it in Phase 5 |

## Stack

| Layer | What runs |
| --- | --- |
| Server | Rust: axum, tokio, sqlx and rustls, as one binary (`ownrmm-server`) |
| Agent | Rust (`ownrmm-agent`), with its own TLS stack compiled in |
| Database | PostgreSQL 18 alone: the tenant-keyed schema, the job queue and the audit log |
| Console | SvelteKit 3, Svelte 5, strict TypeScript and Tailwind CSS 4, built to static files |
| Edge | Caddy for HTTPS, rate limits and the split between the two hostnames |
| Self-hosting | A systemd unit behind Caddy, or a Docker Compose kit with the server, PostgreSQL and Caddy |

## Roadmap

[BUILD.md](BUILD.md) is the tracker: every step, its acceptance criteria, the
settled decisions and the questions still open. The operator research explains
why containment, Windows hardening and patch evidence come first.
[Community priorities](docs/community-priorities.md)

| Phase | What | Status |
| --- | --- | --- |
| 0 | Foundations: the workspace, CI, the threat model and protocol specs, the wire types and the tenant schema | Done: the workspace skeleton, CI, the first four specs, the wire types and the tenant schema are in, and the project site is live at [ownrmm.com](https://ownrmm.com) |
| 1 | The core slice: server, Windows agent, console, inventory, scripts with live output, audit log | Built and running in the lab. Three checks are left, and they need a physical Windows machine, Windows Hello and somebody who did not write the guide to follow it. See [Phase 1](BUILD.md#phase-1--the-core-slice) |
| 2 | Microsoft Defender as policy, the compliance matrix, metrics, monitors and alerts | Done: Defender policy, compliance, metrics, monitors, incidents, alert delivery, uninstall reporting, remote-access detection, and scheduled and triggered scripts |
| 3 | Windows Update: rings, approvals, maintenance windows, reboot control, compliance exports | Started: the agent scans and reports, and operators set rings and maintenance windows and approve, hold or decline updates in the console. Nothing installs yet |
| 4 | Containment: the installer, updates signed offline, signed scripts and the protection floor. Beside it, the interactive shell, RustDesk and backup monitoring | Core containment proven on Windows 10, 11, and Server 2019: signed scripts by default, target-PC verification, the protection floor, and the 64-attack hostile-server proof all passed ([proof](docs/hostile-server-proof.md)). The MSI installer and production release signing keys are in place; live signed self-update rollouts, RustDesk lab launch, backup UI, and a few pre-1.0 Windows proofs remain |
| 5 | The public kit: the Docker Compose kit and the documentation site | In progress. The [self-hosting guide](docs/self-hosting.md) covers both timed local installations. The Compose upgrade and recovery rehearsal passed. The kit and [shared recovery procedures](docs/restore-drill.md#synthetic-permission-regression-p53d) passed independent local checks on synthetic data. The documentation site and Phase 5 re-audit remain. |
| 6 | Proof: a hostile server, 500 simulated agents, a security audit, and a 30 to 60 day run beside the tools it replaces, then `v1.0.0` | In progress: the 500-agent load and resilience proof (`P6.1`, [load test](docs/load-test.md)), internal security audit (`P6.2`, [security audit](docs/security-review.md); no independent third-party review), and backups, off-host restore drill, observability, and incident runbook (`P6.3`) are complete. The 30 to 60 day shadow run beside Datto RMM (`P6.4`) and `v1.0.0` (`P6.5`) remain |
| After 1.0 | [The road to 2.0](#after-10-the-road-to-20), six `1.x` releases | After `v1.0.0` |

### After 1.0: the road to 2.0

1.0 replaces the owner's own RMMs on a Windows fleet. Six releases follow, in
this order, and 2.0 is declared when all of them are done.
[The road to 2.0](docs/road-to-2.0.md) has every step and what it must prove.

| Release | What |
| --- | --- |
| 1.1 | Windows hardening: BitLocker and recovery keys, rotated local administrator passwords, firewall, screen lock and USB storage as policy, a CIS baseline, and evidence for auditors and insurers |
| 1.2 | Applications deployed and patched in the same rings as Windows updates, installed software matched to known vulnerabilities, and Windows 11 upgrade campaigns |
| 1.3 | Files, processes, services, event logs and the registry without disturbing the user; custom fields and saved filters; cutting a compromised machine off |
| 1.4 | Windows Server roles, and more backup tools with a record of restore tests |
| 1.5 | A PowerShell module and public API, a SIEM stream, Zammad tickets, policy as code, a reviewed script library, an MCP server for the AI tool you choose, and single sign-on |
| 1.6 | Commands each machine checks against the operator's own passkey, an uninstall that needs a code, and a second security review |
| 2.0 | 2,500 agents by measurement |

macOS and Linux agents, mobile apps, a client portal and more are
[not planned](docs/road-to-2.0.md#not-planned), so that the rest can be good.

## Repository layout

```text
ownrmm/
├── AGENTS.md, BUILD.md, README.md   How work is done, where it stands, what this is
├── CONTRIBUTING.md, SECURITY.md     Setting up and running every check; reporting a vulnerability
├── LICENSE                          The MIT License
├── crates/
│   ├── ownrmm-proto/                Wire types, device signatures, release manifests
│   ├── ownrmm-policy/               The policy cascade and the desired-against-actual diff
│   ├── ownrmm-db/                   Migrations, tenant-scoped queries, the audit log
│   ├── ownrmm-server/               The server: API, agent channel, scheduler, alerts
│   ├── ownrmm-agent-core/           The agent's loop, transport and offline cache
│   ├── ownrmm-agent/                The agent binary and its Windows backend
│   └── ownrmm-cli/                  Host tool: first operator, account recovery, audit checks, restores; signs scripts and releases
├── web/                             The operator console
├── site/                            The public site, ownrmm.com
├── installer/                       The agent's Windows Installer package (MSI), not code-signed, and its scripts
├── deploy/                          systemd units, Caddy configuration, deploy and backup scripts
├── docs/                            Specs, threat model, schema, security and design notes
├── scripts/                         Repository checks, such as the dependency walls between crates
├── .github/                         CI for every push, filtered by what changed
└── licenses/                        Every third-party crate and package, with its license
```

## Working on OwnRMM

- [BUILD.md](BUILD.md) says what to build next and records what is done.
- [AGENTS.md](AGENTS.md) is the working manual for anyone changing the code,
  people and coding agents alike: the workflow, the invariants that must not be
  weakened, and the commands.
- [CONTRIBUTING.md](CONTRIBUTING.md) says how to set up a machine and run every
  check.
- [docs/lab-walkthrough.md](docs/lab-walkthrough.md) is the lab-only Windows
  walkthrough for disposable VMs and synthetic data (pre-1.0, unsigned).

The source is on [GitHub](https://github.com/dunamismax/ownrmm) and
[Codeberg](https://codeberg.org/dunamismax/ownrmm).

## What it is not

- **Not open core.** There is one edition, and every feature is in it.
- **Not for macOS or Linux machines.** It manages Windows, and aims to do that
  well.
- **Not a hosted service.** You run it on your own server. `ownrmm.com` will
  hold documentation, not your fleet.
- **Not a remote desktop tool.** It opens RustDesk for that, and builds no
  screen-sharing of its own.
- **Not an antivirus.** It configures Microsoft Defender and proves the
  configuration held. It detects no malware itself.
- **Not a backup tool.** It reports whether your backups ran.
- **Not a ticketing system or a phone manager.** It leaves tickets to
  the system you already use, and phones and tablets to an MDM.
- **No telemetry.** OwnRMM sends nothing to this project or to anyone else.

## Names

OwnRMM is written from scratch and contains no code from any other RMM or
remote-support product. RustDesk is a separate program under its own license:
OwnRMM starts it and reads its status, and ships none of its code.

Windows, Microsoft Defender, Datto, Kaseya, RustDesk, Duplicati, Backblaze and
the names of other products mentioned in this repository belong to their
owners. They are named only to say what OwnRMM works with or replaces. OwnRMM
is not affiliated with or endorsed by any of them.

## License

OwnRMM is released under the [MIT License](LICENSE). Every third-party crate and
package it is built with is recorded, with its license, in [licenses/](licenses/).
