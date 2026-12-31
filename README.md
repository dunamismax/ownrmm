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

> **In development. Disposable labs only.** There is no supported public
> release. [The Windows guide](docs/deploying.md#windows-platforms-and-builds)
> distinguishes unsigned CI artifacts, two owner-signed lab versions and
> the unreleased 1.0 milestone.

[Self-host a lab](docs/self-hosting.md) · [Install on Windows](docs/deploying.md) ·
[Verify a signed release](docs/deploying.md#verify-a-signed-release) · [Sign a script](docs/signing.md) ·
[Architecture](docs/architecture.md) · [Security](docs/security.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/console-dark.png">
  <img src="docs/brand/console-light.png" alt="The OwnRMM Devices page lists eight made-up Windows machines at two sites. Seven are online. Each row shows the Windows and agent versions, update ring and last contact. The menu includes Updates and Agent rollouts." width="100%">
</picture>

*The console screenshot uses synthetic data.*

## What OwnRMM is

OwnRMM is a self-hosted project for Windows administrators and small IT teams.
The goal for 1.0 is to replace existing management tools after a measured
shadow run. The [build tracker](BUILD.md#now) records the remaining checks.

## What it does

### Built

These features are available in development builds. The [Windows lab
matrix](docs/windows-lab-matrix.md) records the exact systems and conditions.

- **Inventory and alerts.** Review [device inventory](docs/spec/inventory.md)
  and [monitor incidents](docs/spec/alerting.md) across tenants and sites.
  Configured delivery channels include SMTP, webhooks, Discord, Slack, ntfy
  and Pushover.
- **Microsoft Defender.** Assign [policy](docs/spec/defender-baseline.md),
  inspect drift and compare devices in the [compliance matrix](docs/compliance-matrix-benchmark.md).
- **Windows Update.** [Patch management](docs/spec/patching.md) includes
  rings, approvals, maintenance windows, reboot notices and compliance exports.
  The agent defaults to observation. Enforcing policy enables downloads and
  installation. The Windows matrix (§§35, 41, 44, 46–47) records patch and
  restart tests, metered connections and observation-only checks.
- **Scripts and support.** Run a library or ad-hoc script, sign a scheduled
  or triggered [rule](docs/signing.md#sign-a-rule) and inspect job output.
  The [interactive terminal](docs/spec/terminal.md) is available only outside
  signed-script mode, subject to authorization and step-up. The console can
  launch a separate RustDesk client and show [Duplicati backup results](docs/spec/backup-monitoring.md)
  (Windows matrix §42).
- **Agent installation and updates.** The [Windows guide](docs/deploying.md)
  covers PowerShell, a management job and Group Policy. The Windows matrix
  (§§26, 45) records the stand-in deployment job, the owner-signed
  `0.1.0` to `0.2.0` upgrade on three Windows systems and automatic rollback
  on Windows 11. Both versions predate security fixes. [CI passed](https://github.com/dunamismax/ownrmm/actions/runs/52961550690)
  for `0.3.0` at `58dac86`. The [lab report](docs/windows-lab-matrix.md#48-datto-rmm-policy-check)
  records successful signature checks and nine files matching the x64 CI copies.
- **Self-hosting.** Local Linux source builds reached first sign-in in
  [244.187 seconds for Compose and 247.546 seconds for native systemd](docs/self-hosting.md#clean-install-times).
  Both cold runs missed the 60-second target. The [isolated Compose rehearsal](docs/self-hosting.md#upgrade-and-recovery-times)
  covered upgrade and restore with synthetic data and simulated peers.
  [Source permissions and fresh objects](docs/restore-drill.md#synthetic-permission-regression-p53d)
  were checked separately. Keep recovery closed without matching independent
  evidence. No release image has been published.

### Still to verify for 1.0

See the [roadmap](#roadmap) for the Windows hardware checks, walkthrough,
deployment and shadow-run evidence, security review and release decisions
still outstanding.

## Platforms

The server runs on Linux. The Windows agent targets **x64 Windows 10 version
1809 and later, Windows 11 and Windows Server 2019 and later**. The Windows 10
1809 client and clean Server 2022 and 2025 lab runs remain unverified.
Server 2019 does not establish Windows 10 client coverage. **ARM64 is
unsupported** pending real hardware and enrollment with the same agent
and MSI against two different servers. Windows 7 and 32-bit Windows are
outside the plan. See [build status and evidence](docs/deploying.md#windows-platforms-and-builds).
Agent compatibility is separate from [Microsoft servicing eligibility](https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client).

## Security model

New tenants default to signed-script mode. With a trusted installation,
intact endpoints, keys and signing software, the server alone cannot authorize
arbitrary scripts, open a shell, weaken the [protection floor](docs/spec/protection-floor.md)
or remove the agent remotely. The updater verifies a separate offline release
signature. Outside signed-script mode a compromised server can run code as
`SYSTEM`. Windows packages and programs have no Authenticode signature.
[Verify the signed file list](docs/deploying.md#verify-a-signed-release) before
installing a signed distribution.

The [hostile-server test](docs/hostile-server-proof.md) at `45349ea` recorded
64 refusals on each of Windows 10, Windows 11 and Server 2019 (192 total).
A compromised server can still read stored data, delay updates, suppress
alerts, deliver valid signed work and request restarts. See the [limits](docs/spec/threat-model.md#6-what-remains).
The [internal audit](docs/security-review.md) had **no independent third-party
security review**. Review of Phase 5 and other subsequent changes and a
release-candidate repeat of the hostile-server test are pending.

[Public advisories](https://github.com/dunamismax/ownrmm/security/advisories) ·
[Report privately](SECURITY.md#reporting-a-vulnerability) ·
[Contribute a redacted lab reproduction](CONTRIBUTING.md#feedback-from-operators)

## How it fits together

The [architecture overview](docs/architecture.md) follows one request from
enrollment through authorization and execution. It explains the two HTTPS
origins, local trust decisions, audit chains and recovery requirements.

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

[Phase 6](BUILD.md#phase-6--proof-and-10) is active. The phase numbers
describe scope. Phase 6 began before Phase 5, and work on the public kit
started ahead of the production shadow run (`Q-137`, `Q-311`). See the
[phase overview](BUILD.md#phase-overview) for evidence and follow-ups.

| Phase | Scope | Status |
| --- | --- | --- |
| 0 | Foundations | Closed. Workspace, CI, protocol and schema foundations, and the public site. |
| 1 | Core | Lab system running. Windows Hello, physical sleep and hibernate, and the [timed walkthrough](docs/lab-walkthrough.md) remain open. |
| 2 | Defender and alerts | Closed. The tracker retains service-monitor and delivery handover follow-ups. |
| 3 | Windows Update | Closed. Cumulative update and restart checks on Windows 10 and Server 2019 and physical laptop battery, Fast Startup and sleep cases remain before 1.0. |
| 4 | Containment and support | Signed updates and scripts, protection floor, terminal, RustDesk and backup monitoring complete. A [Datto RMM diagnostic](docs/deploying.md#datto-rmm) stopped at PowerShell policy. Installation and enrollment remain untested. |
| 5 | Public kit | Closed. License notices and the local self-hosting kit are complete. A fresh evaluator followed public links to find release and platform information, signature checks, advisories, private reporting and the lab reproduction guide. |
| 6 | Proof and release | [500 simulated agents](docs/load-test.md), internal audit, recovery and observability work complete at their recorded revisions. Observation and handover rehearsals passed in the lab. The 30–60 day production shadow run including a full Patch Tuesday cycle, cutover, re-audit, candidate proof, cancellations, tag and publication remain open. |

The [release checklist](BUILD.md#10-release-checklist) governs 1.0. The
nightly backup integration is installed. Automatic off-site retrieval
verification is pending. A live off-site drill requires separate approval.

### After 1.0: the road to 2.0

Six releases are planned after 1.0, in the order below.
[The road to 2.0](docs/road-to-2.0.md) has every step and what it must prove.

| Release | What |
| --- | --- |
| 1.1 | Windows hardening: BitLocker and recovery keys, rotated local administrator passwords, firewall, screen lock and USB storage as policy, a CIS baseline, and evidence for auditors and insurers |
| 1.2 | Applications deployed and patched in the same rings as Windows updates, installed software matched to known vulnerabilities, and Windows 11 upgrade campaigns |
| 1.3 | Files, processes, services, event logs and the registry without disturbing the user; custom fields and saved filters; cutting a compromised machine off |
| 1.4 | Windows Server roles, and more backup tools with a record of restore tests |
| 1.5 | A PowerShell module and public API, a SIEM stream, Zammad tickets, policy as code, a reviewed script library, an MCP server, and single sign-on |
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
- **Not a hosted service.** You run it on your own server. The public project site hosts no fleet data.
- **Not a remote desktop tool.** It opens RustDesk for that, and builds no
  screen-sharing of its own.
- **Not an antivirus.** It configures Microsoft Defender and reports observed
  policy drift. It detects no malware itself.
- **Not a backup tool.** It reports whether your backups ran.
- **Not a ticketing system or a phone manager.** It leaves tickets to
  the system you already use, and phones and tablets to an MDM.
- **No telemetry.** OwnRMM sends no analytics to this project. Configured alert channels deliver messages to the destinations you choose.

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
