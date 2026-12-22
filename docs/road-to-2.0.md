# OwnRMM — Road to 2.0

Phases 7 through 17 and the 2.0 release checklist, moved from [BUILD.md](../BUILD.md) so `BUILD.md` stays focused on 1.0 execution. See [BUILD.md](../BUILD.md#phase-overview) for the phase overview and [Settled decisions](../BUILD.md#settled-decisions) (D-27).

## Road to 2.0

1.0 replaces Datto RMM and Kaseya on the owner's Windows fleet. 2.0 makes OwnRMM a complete RMM for the businesses, managed service providers (MSPs) and sysadmins that 1.0 does not yet serve. The owner chose every phase below, one decision at a time, on 2026-12-11 (D-27), from the research recorded in [docs/community-priorities.md](community-priorities.md#beyond-10-the-road-to-20).

**How it works.** No step below starts before `v1.0.0`. Phases 7 to 16 are completed and shipped in order, each as a `1.x` release, before Phase 17 starts. Every step depends on the previous phase having shipped, even though its row does not say so. The dependencies a row lists are in addition to that. When a phase opens, recheck the sources it relies on and add the phase's safe waves.

**Session order within each step.** Each lettered subject on a step's `Sessions:` line is a separate session, and the sessions land in order. For example, P7.1a, P7.1b and P7.1c land in that order, all before P7.1's integration session. Record each session's result before moving on to the next. The first work writes the feature's rules and refusal fixtures in the spec the step names, and someone who did not write them reads them a second time. Then contracts, the database and their consumers land as [Parallel tracks](../BUILD.md#parallel-execution-tracks) says. A subject that repeats is split into one session for each adapter, OS, tool, role or report. The last session runs the step's original integration checks and a cross-tenant refusal through the real interface. Every claim about an operating system needs a run on its native lab machine, plus CI where CI has that system. Each owner gate applies to its action even when that action falls in an earlier session.

**Out of scope, even for 2.0:** mobile device management for phones and tablets, a ticketing or billing system of OwnRMM's own (it connects to one instead, `P12.4`), a remote desktop of its own (D-19), a hosted service for other people's fleets, and any AI model hosted by OwnRMM.

### Phase 7 · Software and vulnerabilities

The [priorities](community-priorities.md) explain why third-party patching leads Phase 7.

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
  - Note: before choosing the catalog, ask which packages, release channels and exceptions block a switch ([community priorities](community-priorities.md#ranked-decisions), rank 6).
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

- [ ] **P10.6 · Scripts as the signed-in user** · Track P, D, S, A, W · Depends on: P1.4, P3.2, P4.6
  - Spec: TM-15 to TM-18, TM-23, TM-50; MT-80, MT-89, MT-95, MT-98; PR-144 to PR-148, PR-152; `docs/spec/tools.md`. Touches: job options, Windows sessions, the permission table.
  - [ ] An operator can choose to run a script as the user signed in at the device, for per-user settings and installs. It has a row of its own in the permission table. A script runs as `SYSTEM` unless this is chosen.
  - [ ] The job names the session it ran in. With nobody signed in, or several users, it follows a rule written first and never falls back to `SYSTEM`. It passes the user no secret and no handle of the agent, as `P3.2`'s notice mode already ensures across sessions.
  - [ ] Tests on Windows cover no user, a locked session, fast user switching, a remote desktop session, a standard user and an administrator, and a sign-out while the script runs.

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
- [ ] Background tools, custom fields, saved filters, deeper RustDesk support, incident response, asset lifecycle and scripts as the signed-in user are in the console (Phase 10).
- [ ] Probes discover and poll the network, and server roles and the major backup tools are monitored (Phase 11).
- [ ] Each Phase 12 proof passes on the release revision: the API, policy, connectors, the stream, importers and the community library, including the MCP approval flow.
- [ ] Every Phase 13 fixture passes on the release revision: reports, evidence packs, roles, SCIM, the portal, branding, the tray app and Microsoft 365.
- [ ] The iOS and Android apps are published with the owner's approval, and the interfaces are translatable (Phase 14).
- [ ] Two-person approval, TPM keys, passkey-signed commands and uninstall codes are in, and a second security review is closed (Phase 15).
- [ ] 25,000 agents run while a server instance is killed, and a measurement shows it (Phase 16).
- [ ] `v2.0.0` is tagged with the owner's approval (`P17.1`).

