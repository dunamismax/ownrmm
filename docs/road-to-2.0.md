# OwnRMM — Road to 2.0

What comes after `v1.0.0`, and what does not. [BUILD.md](../BUILD.md) holds 1.0. The owner cut this plan down on 2026-12-22 (D-27, Q-138, Q-140): OwnRMM is for Windows sysadmins, and it wins on containment and on Windows hardening, not on the number of features.

## Road to 2.0

Six releases, then 2.0. They ship in this order, each as a `1.x`.

| Release | Phase | What a sysadmin gets |
| --- | --- | --- |
| 1.1 | [Phase 9 · Windows hardening](#phase-9--windows-hardening) | BitLocker with recovery keys, rotated local administrator passwords, firewall, screen lock, USB and SMBv1 as policy, a CIS baseline and evidence for an insurer |
| 1.2 | [Phase 7 · Applications and upgrades](#phase-7--applications-and-upgrades) | Third-party patching in the same rings as Windows, known vulnerabilities matched to installed software, and Windows 11 upgrade campaigns |
| 1.3 | [Phase 10 · Sysadmin tools and incident response](#phase-10--sysadmin-tools-and-incident-response) | Files, processes, services, event logs and the registry in the background; saved filters; cutting a compromised PC off |
| 1.4 | [Phase 11 · Servers and backups](#phase-11--servers-and-backups) | Active Directory, DNS, DHCP, Hyper-V, SQL Server and IIS monitors, more backup tools and restore records |
| 1.5 | [Phase 12 · PowerShell, API and integrations](#phase-12--powershell-api-and-integrations) | A PowerShell module, a public API, a SIEM stream, Zammad, policy as code, a reviewed script library, an MCP server and single sign-on |
| 1.6 | [Phase 15 · Hardening OwnRMM itself](#phase-15--hardening-ownrmm-itself) | Commands the PC checks against the operator's own passkey, an uninstall that needs a code, and a second security review |
| 2.0 | [Phase 17 · 2.0](#phase-17--20) | The 2,500-device proof and the tag |

Phases and steps keep the numbers they had, because specs, code and history name them. That is why the numbers are out of order and some are missing.

**How it works.** No step below starts before `v1.0.0`, and a phase starts when the one above it has shipped. A step's row lists only its other dependencies. When a phase opens, recheck the sources it relies on and add the phase's safe waves.

**Every step keeps the promise (D-29).** Each step below that adds a way to run code, change a setting or read a secret adds it to `P4.6`'s list of execution paths or `P4.7`'s protection floor. In signed-script mode the agent refuses it without a signature. The step repeats the hostile-server test for what it added.

**What earns a place here.** A new step must make a Windows fleet harder to attack, or save a Windows sysadmin work the owner actually does. Another RMM having it is not a reason.

**Session order within each step.** Each lettered subject on a step's `Sessions:` line is a separate session, and the sessions land in order, all before the step's integration session. Record each session's result before moving on to the next. The first work writes the feature's rules and refusal fixtures in the spec the step names, and someone who did not write them reads them a second time. Then contracts, the database and their consumers land as [Parallel tracks](../BUILD.md#parallel-execution-tracks) says. A subject that repeats is split into one session for each adapter, tool or role. The last session runs the step's integration checks and a cross-tenant refusal through the real interface. Every claim about Windows needs a run on a lab machine as well as CI. Each owner gate applies to its action even when that action falls in an earlier session.

### Phase 9 · Windows hardening

*Release 1.1.* This phase applies the model of D-17 to more of the machine. Each setting is typed and versioned, and is set at the level of the cascade it belongs to. The agent enforces it offline from the cached policy, reads it back after every write, and never fights over it when something else owns it (R-4).

- Spec: `docs/spec/baselines.md`, one section for each family, with the interfaces used, what owns a setting when the agent cannot, and each source with its date. Like the Defender baseline, it is read twice before code is built from it.

- [ ] **P9.6 · Escrow that the server cannot open** · Track P, D, S, A · Depends on: v1.0.0, P4.6
  - Spec: TM-6, TM-23, TM-32, TM-34, TM-53; PR-143, PR-144, PR-149, PR-152; MT-80, MT-95, MT-98; `docs/spec/baselines.md`. Touches: signing tool, agent, sealed columns, threat model.
  - Sessions, in this order: a. the spec and its keys; b. the agent; c. the signing tool; d. adding and removing an operator.
  - [ ] In signed-script mode the agent encrypts each secret on the PC, before it is sent, to keys that only operators hold. The server stores what it cannot open. An operator reads a secret with the signing tool on their own PC (Q-140). A tenant without the mode keeps the sealed column and the reveal in the browser, and the console says which of the two applies.
  - [ ] The agent takes the operators' encryption keys only from the list that the tenant root key signs (Q-10). A server that adds a key of its own, replaces one or replays an old list is refused. These keys are separate from the keys that sign.
  - [ ] Losing one key does not lock anybody out. The tool can make a recovery key that is kept offline, and the console warns while a tenant has only one key that can open its secrets. The guide says plainly that when every key is lost, OwnRMM cannot recover what is stored.
  - [ ] An operator who is added can read what is already stored only after one who could read it encrypts it again for them. Removing an operator rotates every secret they could open, and the console shows what is still waiting for a PC to come online.
  - [ ] The server records who fetched which secret. The spec says what that proves, since the secret is opened on the operator's PC and not on the server.
  - [ ] The hostile-server test, given the database, the server's keys and every frame type, gets no secret it can open. It cannot make the agent or the tool send one in the clear.
  - Note (from `P4.6a`): a key list may hold keys with a use that older agents skip whole ([signed-intent.md](spec/signed-intent.md), SI-12), so escrow keys need no list of their own.

- [ ] **P9.1 · BitLocker and recovery keys** · Track P, D, S, A, W · Depends on: P9.6, P2.1 (closed), P2.4 (closed), P4.7
  - Spec: TM-23, TM-32, TM-34, TM-53; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/baselines.md`. Touches: volume escrow and recovery UI.
  - Sessions, in this order: a. escrow and recovery; b. enforcement; c. revealing a key; d. rotation.
  - [ ] A policy can require BitLocker on the OS drive and on fixed data drives, with the encryption method and the protector the policy names. The agent turns BitLocker on and reads the result back. A drive that Group Policy or an MDM (mobile device management) system controls is reported as managed elsewhere.
  - [ ] The agent reads each recovery password on the device, and the password is stored as `P9.6` says. When a key changes on the device, the new key replaces the stored one, and the previous key is kept for 90 days.
  - [ ] Revealing a key needs the role and a fresh step-up, and writes one audit entry that names the device and the volume. A policy can rotate the key after a reveal. An auditor sees that a key exists, but never the key itself.
  - [ ] The threat model states what a server that holds every disk's key is worth to a thief, and what sealing and step-up leave to that thief.
  - [ ] In signed-script mode a server that has been taken over cannot read a recovery key (`P9.6`). The hostile-server test asks for every stored key and gets none it can open.
  - Note: HHS's breach guidance treats encrypted data as secured only if the key is kept apart from the data ([HHS](https://www.hhs.gov/hipaa/for-professionals/breach-notification/guidance/index.html)). The recovery password is readable through WMI ([GetKeyProtectorNumericalPassword](https://learn.microsoft.com/en-us/windows/win32/secprov/getkeyprotectornumericalpassword-win32-encryptablevolume)).
  - [ ] The agent enables protection only after recoverability is confirmed. Tests verify that the volume can be recovered after an interrupted escrow and after a restore. A test rotates the key on the lab volume and opens the volume with the expected key, then tests the 90-day boundary. Q-46 also governs how a key is revealed.

- [ ] **P9.2 · Local administrator passwords** · Track P, D, S, A, W · Depends on: P9.1
  - Spec: TM-23, TM-34, TM-53; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/baselines.md`. Touches: local account rotation.
  - Sessions, in this order: a. rotation; b. the administrators allowlist; c. conflict with another password provider.
  - [ ] A policy names a local administrator account for each device. The agent sets a random password of the length the policy gives, rotates it on a schedule and after each reveal, and sends it to the server as `P9.6` says. Revealing it works as it does for a BitLocker key.
  - [ ] Membership of the local Administrators group is desired state, with an allowlist. This extends D-20's alert on an unexpected administrator.
  - [ ] A device where Windows LAPS already backs up to Active Directory or Entra ID is reported and left alone, so that a password never has two managers.
  - [ ] In signed-script mode a server that has been taken over cannot read a password (`P9.6`). The hostile-server test covers it.
  - Note: Windows LAPS backs up only to Active Directory or Entra ID ([LAPS CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/laps-csp)), so a workgroup PC has no Microsoft escrow at all.
  - [ ] A test loses the reply during a rotation. It proves that the device can recover locally, that there is one usable current credential, and that nobody is locked out. The agent never takes ownership of the account from another provider.

- [ ] **P9.3 · Hardening families** · Track P, D, S, A, W · Depends on: P2.1 (closed), P2.4 (closed), P4.7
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
  - [ ] Every new setting joins `P4.7`'s protection floor. Turning a firewall profile off, unblocking USB storage or changing a service in a way that lowers protection needs a signature in signed-script mode.
  - [ ] Each test run covers one resource. It demonstrates offline repair, a setting under external control, and that no second write happens. It shows there is no path to running unsigned code through a service or a scheduled task.

- [ ] **P9.4 · The CIS baseline** · Track P, D, S, W · Depends on: P9.1, P9.2, P9.3
  - Spec: TM-24, TM-36; MT-80, MT-95, MT-98; `docs/spec/baselines.md`. Touches: baseline template and mapping.
  - Sessions, in this order: a. the template; b. the mapping; c. the compliance matrix.
  - [ ] One baseline template is aligned to CIS Controls v8.1, Implementation Group 1. Each of its settings names the safeguard it supports, and each source is recorded with its date.
  - [ ] The compliance matrix (`P2.5`) shows each family as it shows Defender.
  - [ ] A dated mapping fixture is frozen. Every row is reconciled to evidence or marked as a gap.

- [ ] **P9.5 · Evidence export** · Track P, D, S, W · Depends on: P9.4, P3.3
  - Spec: TM-24, TM-36; MT-80, MT-95, MT-98; `docs/spec/baselines.md`. Touches: period evidence and exports.
  - Sessions, in this order: a. CIS; b. insurers' questions; c. reconciling the period.
  - [ ] Two exports, built on `P3.3`'s: one for CIS Controls v8.1 IG1, and one that answers the questions cyber insurers commonly ask. Each says what OwnRMM can show and what it cannot, such as training, backup immutability and MFA outside OwnRMM. Each names its sources with their dates.
  - [ ] An export covers a stated period of up to 12 months, built from stored history and not only from today's state. It carries its own hash and the head of the audit chain, and `ownrmm-cli` verifies it.
  - [ ] Tests cover a policy change in the past, an incomplete period and missing evidence. An export never applies something observed now to an earlier time.
  - Note: this replaces `P13.2`, which mapped five frameworks (owner, 2026-12-22, Q-138).

### Phase 7 · Applications and upgrades

*Release 1.2.* The [priorities](community-priorities.md) explain why third-party patching leads this phase.

- [ ] **P7.1 · Packages and deployment** · Track P, D, S, A, W · Depends on: v1.0.0, P2.4 (closed), P4.6
  - Spec: TM-23, TM-38, TM-40, TM-49; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/software.md`. Touches: package store and targets.
  - Sessions, in this order: a. the package store and selections; b. deployment; c. desired state.
  - [ ] The spec documents how the agent finds WinGet and runs it as `SYSTEM`, from Microsoft's own documentation, with the date each page was read. A test, run from the agent's service session, shows whether WinGet is available there.
  - [ ] A package is either a WinGet identifier or a file in the tenant's own package store. It is pinned by its SHA-256 hash and, when it is signed, also by its signer. An operator installs, updates or removes a package on one device, on a site, or on the devices a saved filter selects.
  - [ ] The agent runs install, update and removal as `SYSTEM`. It judges success by reading the installed version back from the machine, never from an exit code alone. A failed or partial install reports why it failed.
  - [ ] Required and forbidden software are desired state. From its cached policy, whether connected to the server or not (`P2.4`), the agent installs required software that is missing and removes forbidden software that is present. It reports what it changed.
  - [ ] An installer runs code as `SYSTEM`. In signed-script mode the agent installs a package only under a signature over its hash, its arguments and its targets, and a hostile server that names another package is refused (`P4.6`).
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

- [ ] **P7.4 · Windows upgrades** · Track P, D, S, A, W · Depends on: P3.2, P1.6
  - Spec: TM-14, TM-19, TM-54; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/software.md`. Touches: upgrade campaigns.
  - Sessions, in this order: a. the campaign; b. the Windows 10 to 11 upgrade; c. recovery.
  - [ ] Windows feature updates and the Windows 10 to 11 upgrade run as a campaign. A campaign has readiness from `P1.6`, a ring, a window, `P3.2`'s notice, a result for each device, and a pause that holds every device not yet started.
  - [ ] A failed upgrade leaves the device on its previous version and reports why. After the restart, the version that is actually running is verified.
  - [ ] The campaign stops on a device whose readiness check fails or whose recovery cannot be verified. A test verifies that a pause takes effect before the next device starts.
  - Note: driver and firmware updates were part of this step and are [not planned](#not-planned) (Q-138).
  - Note (from `P3.2d2`): a feature update needs `IUpdateInstaller4::Commit` before the restart. Microsoft requires it there and warns against calling it twice. It can take 10 minutes, so it belongs before the notice ends, and nothing may install after it before the next boot (`WU-82`).

### Phase 10 · Sysadmin tools and incident response

*Release 1.3.* What a sysadmin does every day without disturbing the person at the desk, and what they do when a machine looks compromised.

- [ ] **P10.1 · Background tools** · Track P, D, S, A, W · Depends on: P1.4 (closed), P4.6, P4.7
  - Spec: TM-16, TM-18, TM-23, TM-35, TM-40; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/tools.md`. Touches: tool frames and per-tool views.
  - Sessions, in this order: a. one session for each tool; b. the role matrix.
  - [ ] The tools:
    - files: browse, download, and upload, bounded in size;
    - processes: list and end;
    - services: start, stop, restart, and change start type;
    - event logs: query and filter;
    - the registry: read, and write with step-up.
  - [ ] Each tool is a row of the permission table, and each use of a tool writes one audit entry. Nothing a device returns is rendered as markup.
  - [ ] Each tool works while the user is signed in, without disturbing them. This is verified on Windows 10, 11 and Server.
  - [ ] Several of these can run code: an uploaded file, a service's program, a registry value. The spec lists each one. In signed-script mode each is signed like a script or refused, and the hostile-server test tries every one.
  - [ ] Policy names each tool separately. Tests cover a permission lost while a tool is in use, a handle from another device (which is refused), a result that hits its bound, and cleanup.

- [ ] **P10.2 · Custom fields, saved filters and Wake-on-LAN** · Track P, D, S, A, W · Depends on: P7.1, P1.4 (closed), P2.7 (closed)
  - Spec: TM-15, TM-23, TM-24; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/tools.md`. Touches: fields, filters and wake relay.
  - Sessions, in this order: a. custom fields; b. saved filters; c. the Wake-on-LAN relay.
  - [ ] Each tenant has its own custom fields, typed as text, number, date, choice or flag. Only a script's declared output or an operator writes a custom field. Custom fields are shown and filtered in the fleet table, and monitors can use them.
  - [ ] Saved filters (dynamic groups) over inventory, custom fields and state are targets for scripts, schedules, policy and reports, and are resolved when the action runs. A bulk action shows its device count first, and needs step-up above a size the tenant sets.
  - [ ] Wake-on-LAN is sent through another online agent on the same subnet, and each wake is audited.
  - [ ] Package filters are migrated to saved filters without adding any device to their membership. The target device IDs shown in a preview are frozen, and the action is refused if the membership drifts. Tests cover an offline relay and a cross-site request, which is refused.

- [ ] **P10.4 · Incident response** · Track P, D, S, A, W · Depends on: P2.2 (closed), P10.1, P9.3
  - Spec: TM-18, TM-23, TM-35, TM-52; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/tools.md`. Touches: containment and triage.
  - Sessions, in this order: a. containment; b. Defender actions; c. triage; d. one session for each monitor.
  - [ ] Isolating a device makes its firewall allow only OwnRMM's own connection until an operator lifts the isolation. Isolating needs step-up, and the isolation survives a reboot and a lost connection.
  - [ ] A server that has been taken over cannot cut off a whole fleet: in signed-script mode, isolating needs a signature, and so does lifting it.
  - [ ] An operator can run Defender actions from the device page: a quick or full scan, a signature update, the threat history, and remediation.
  - [ ] The agent collects a triage bundle (processes, autoruns, recent event logs, network connections). The bundle is hashed and kept as script output is (Q-11).
  - [ ] The presence and health of common EDR (endpoint detection and response) agents are reported for each device: Microsoft Defender for Endpoint, Huntress, SentinelOne, CrowdStrike and others. `P9.5`'s exports can then say which machines have one. On insurers' forms, Defender Antivirus alone is antivirus, not EDR.
  - [ ] A test loses the management connection of an isolated, resettable VM. Before any wider use, it proves that an authorized person can recover the device locally, that the audit trail is kept, and that access to evidence stays bounded.

- [ ] **P10.7 · Install and repair RustDesk** · Track P, S, A, W · Depends on: P4.1, P4.6
  - Spec: TM-18, TM-23, TM-24, TM-38; PR-149, PR-152; MT-69, MT-95. Verified on Windows lab machines and in CI. Touches: Windows repair, tenant configuration, web.
  - [ ] To deploy or repair RustDesk, the agent downloads the installer from the source the tenant configures. It installs it only after the installer's SHA-256 hash, its Authenticode signature and its signer all match pinned values.
  - [ ] Tests show that the agent refuses an installer whose bytes changed, one with the wrong signer, one that matches only an old pin, and a changed destination. The agent checks the installer again at the moment it runs it, and checks the RustDesk service again after a repair. Every repair path is included in `P4.6`'s list of process-start paths.
  - Note: these criteria were `P4.1`'s until 2026-12-22 (Q-136).

- [ ] **P10.8 · Who planned a restart** · Track P, A, W · Depends on: P3.2
  - Spec: WU-180, PR-304. Touches: the agent's event log reader, the PC's page.
  - The PC's page says which restart was OwnRMM's (`P3.2d5`), and of any other only that OwnRMM did not ask Windows for it. Windows writes down which program planned a restart, for whom and why. *Why it is worth a step:* a person who presses "Check for updates" makes Windows install and restart by itself (lab, 2026-12-26), and then somebody asks who restarted this PC.
  - [ ] For the last start of a PC the page names the program that planned the restart and the reason, as Windows' own event says it, and says it plainly when there is no such event, as after a power cut. A user's name is shown only to whoever may see the PC's accounts.
  - [ ] What the event says is the PC's own word. It is shown as text, with a bound on its length.

### Phase 11 · Servers and backups

*Release 1.4.*

- [ ] **P11.3 · Windows Server roles** · Track P, D, S, A, W · Depends on: v1.0.0, P2.6 (closed)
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
  - [ ] For Veeam Agent, Veeam Backup & Replication, Windows Server Backup, Macrium and Synology Active Backup, the agent reads the last result, its age and any error on the machine. No backup secret is sent to the server.
  - [ ] A restore test is recorded: who, when, what was restored and whether it opened. A report can then tell "backed up" from "restore tested", for each device.
  - [ ] Each session covers one adapter. Tests compare a successful, a missed, a failed and a stale run. A claim that data can be recovered needs an independently recorded open of the restored fixture.

- [ ] **P11.5 · Backblaze B2 freshness** · Track D, S · Depends on: P4.2, P2.6d (closed)
  - Spec: TM-24, TM-34, TM-37, TM-38; PR-149; MT-80, MT-95. Touches: bucket config and outbound worker.
  - [ ] The server offers an optional freshness check on a Backblaze B2 bucket. It uses a read-only key scoped to one bucket, and stores that key encrypted.
  - [ ] Test against a stand-in B2 service: the key's scope to one bucket, results that span several pages, a stale object, failed authentication, and destinations the outbound worker must refuse. The key has no permission to write, to delete or to decrypt a backup.
  - [ ] The console shows the source and time of the B2 observation apart from the last Duplicati result. A test covers a failed job whose bucket still has a recent object. The key is separate from the backup's own.
  - Note: this was `P4.2b` until 2026-12-22 (Q-136).

### Phase 12 · PowerShell, API and integrations

*Release 1.5.* Everything the console does becomes available to an operator's own scripts and tools.

- [ ] **P12.1 · Service accounts and the public API** · Track P, D, S, W, O · Depends on: v1.0.0
  - Spec: TM-23, TM-24, TM-34, TM-51; MT-80, MT-95, MT-98; `docs/spec/integrations.md`. Touches: API scopes, generator, CLI and module.
  - Sessions: in order, (a) the tokens, (b) the generated contract, (c) the CLI, (d) the PowerShell module.
  - [ ] The server supports service accounts. Each has scoped tokens that expire, and the server stores each token only as a hash. Each token is bound to rows of the permission table and to tenants. A token cannot pass step-up, so it cannot perform a high-risk action alone. How a token passes the request guard is written in `docs/security.md` before it is built.
  - [ ] An OpenAPI document is generated from `ownrmm-proto`. It is versioned and comes with a written promise of compatibility. The console uses nothing that the document does not describe.
  - [ ] `ownrmm-cli` and a PowerShell module both work over the public API.
  - [ ] A test tries every permitted action with an expired token, a revoked scope, a foreign tenant and a step-up requirement. It shows that no unattended credential can stand in for a person's proof.

- [ ] **P12.5 · The security event stream** · Track P, D, S, W · Depends on: P2.6 (closed)
  - Spec: TM-32, TM-34, TM-37, TM-38; MT-80, MT-95, MT-98; `docs/spec/integrations.md`. Touches: channel adapters and event delivery.
  - Sessions, in this order: a. signed webhooks; b. the SIEM stream; c. Microsoft Teams.
  - [ ] Microsoft Teams joins `P2.6`'s alert channels through a Workflows webhook (Microsoft retired Office 365 connectors in 2026).
  - [ ] The server signs every outgoing webhook with an HMAC over its body and a timestamp. Each route has a secret of its own.
  - [ ] The audit log and alert events stream to a security information and event management system (SIEM), over syslog with TLS and as JSON lines. Each streamed audit entry carries its chain hashes.
  - [ ] For each destination, tests cover the timestamp, the signature, suppression of duplicates, key overlap (two keys valid during a rotation), an outage, and replay in order. A test verifies the streamed audit hashes against the source.

- [ ] **P12.4 · Zammad tickets** · Track P, D, S, W · Depends on: P2.6 (closed), P12.1
  - Spec: TM-34, TM-37, TM-38; MT-80, MT-95, MT-98; `docs/spec/integrations.md`. Touches: connector delivery and mapping.
  - Sessions, in this order: a. the connector; b. replay.
  - [ ] The connector opens, updates and closes one Zammad ticket per incident, keyed by `P2.6`'s incident and event IDs. A retried delivery never opens a second ticket.
  - [ ] The connector's secret is sealed. The server checks its destination as it checks any outbound request.
  - [ ] It is tested against a fake receiver. In the test, the receiver succeeds but its reply is lost, the connector retries, and the result is reconciled to one ticket. Two tenants never share a mapping to a ticket.

- [ ] **P12.2 · Policy as code and data export** · Track P, D, S, W · Depends on: P10.2, P12.1
  - Spec: TM-23, TM-34, TM-36; MT-80, MT-95, MT-98; `docs/spec/integrations.md`. Touches: policy import and tenant export.
  - Sessions: in order, (a) the diff, (b) the apply, (c) the export.
  - [ ] Policies, scripts, monitors and saved filters export to files, and apply from those files. Before an apply, the operator sees a diff. An apply writes one audit entry for each change.
  - [ ] A tenant's whole data (devices, inventory, history, policies, scripts, alerts and the audit chain) exports to a documented open format. `ownrmm-cli` verifies the audit chain in the export. Leaving OwnRMM is easy.
  - [ ] A test applies the same snapshot twice and shows that the second diff is empty. It shows that an apply is refused when it names another tenant's IDs, and when its preview is stale. It verifies the exported chains, and checks that credentials are left out of the export and that redactions hold.

- [ ] **P12.7 · The reviewed script library** · Track P, D, S, A, W, O · Depends on: P1.4 (closed), P4.6
  - Spec: TM-17, TM-42, TM-46, TM-50; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/integrations.md`. Touches: script fixtures and signed catalog.
  - Sessions: (a) one review per script, then (b) the manifest, then (c) the import.
  - [ ] Scripts live in the repository under the MIT license. Each has typed parameters, a test on lab machines and a review by someone who did not write it. Each release lists every script's hash in a manifest. The manifest is signed as releases are (D-12), under a signature purpose of its own (PR-20).
  - [ ] It starts small: the Windows jobs a sysadmin repeats most, chosen by the owner.
  - [ ] A tenant imports a script by version and hash. When a newer version exists, it is offered to the tenant and never applied silently.
  - [ ] In signed-script mode, an imported script still needs a signature from one of the tenant's own operators (D-13).
  - [ ] Tests cover a substituted manifest, a revoked operator, a malicious change of version, and the refusal of an unsigned import. Signing stays offline and by the owner only, and every script is still reviewed on its own.

- [ ] **P12.3 · An MCP server** · Track P, D, S, W · Depends on: P12.1
  - Spec: TM-23, TM-24, TM-51; MT-80, MT-95, MT-98; `docs/spec/integrations.md`. Touches: CLI integration and approval queue.
  - Sessions: in order, (a) the read path, (b) proposed writes, (c) approval.
  - [ ] `ownrmm-cli` serves the Model Context Protocol (MCP) over the public API with a service-account token. An operator's own AI tool can then read the fleet and propose actions.
  - [ ] A proposed change waits in the console until a person approves it, with step-up where the permission table's row needs it. The audit entry names the approver and marks the action as proposed by AI.
  - [ ] OwnRMM hosts no model, and makes no outside request of its own (no telemetry).
  - [ ] An approval is bound to an action, a target set and a deadline, none of which can change. A test changes each of the three after the preview and shows the approval no longer holds. It shows that a replayed approval is refused, and that a read-only token cannot submit a change.

Single sign-on was 1.0's until 2026-12-22 (Q-136). Its steps keep their numbers.

- [ ] **P5.4a · Bind external identities** · Track P, D, S · Depends on: v1.0.0, P1.2b, P2.6d (closed)
  - Spec: TM-22 to TM-25, TM-27, TM-38, TM-51; MT-80, MT-95, MT-98; [security](security.md). Touches: operator API, identity migration, callbacks.
  - [ ] An external identity is matched by its [issuer and subject](https://openid.net/specs/openid-connect-core-1_0.html#ClaimStability) only. Linking one to an operator is an explicit action that requires step-up. Nothing links by email address, and no role is created implicitly. Test a duplicate link, a disabled account, the same email address at two issuers, and recovery of the last administrator.

- [ ] **P5.4b · Validate the authorization response** · Track S · Depends on: P5.4a
  - Spec: TM-22 to TM-25, TM-27, TM-38, TM-51; MT-80, MT-95, MT-98; [security](security.md). Touches: signin, discovery, key cache.
  - [ ] The authorisation-code flow with PKCE (`S256`), signed `state`, `nonce`, and signature verification against the provider's keys, tested against a local stub and documented for Google, Microsoft Entra, Authentik and Keycloak.
  - [ ] The `state` is bound to one browser and one attempt. The server rejects a replay, an issuer mix-up, and a wrong audience, redirect, algorithm, time or nonce. Test a rotation of the provider's keys and a provider timeout under the outbound limits. Local recovery keeps working.

- [ ] **P5.4 · OpenID Connect sign-in** · Track S, W · Depends on: P5.4b, P1.8 (closed)
  - Spec: TM-22 to TM-25, TM-27, TM-38, TM-51; MT-80, MT-95, MT-98; [security](security.md). Touches: session, web sign-in, permission tests.
  - [ ] A high-risk action still needs a local step-up after an OpenID Connect sign-in.
  - [ ] Through the API, try to change the sign-in settings as each role, with and without local proof, including as the last usable administrator. The new session gets no local proof from the sign-in. With a stub identity provider, try every high-risk action before and after a fresh local verification.
  - Note (from `P1.2a`): a session says whether signing in proved a second factor in `NewSession::step_up_ms`. An OpenID Connect sign-in passes `None` there, and the criterion above follows; `mt_80_every_row_is_enforced_for_every_role_and_an_outsider_is_told_nothing` already walks the table with such a session.

### Phase 15 · Hardening OwnRMM itself

*Release 1.6.* Each step is measured against the threat model.

- [ ] **P15.3 · Commands signed by the operator's passkey** · Track P, D, S, A, W · Depends on: P1.2b, P4.6
  - Spec: TM-17, TM-18, TM-23; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/hardening.md`. Touches: assertion and trusted-key verification.
  - Sessions: (a) the assertion, then (b) validating the command.
  - [ ] A high-risk command carries a WebAuthn assertion made by the operator's own passkey over the command's bytes. The agent checks it against keys it trusts independently of the server. Step-up therefore holds even against a server that has been taken over.
  - [ ] It adds to `P4.6s1`'s signing tool and does not replace it. The page that asks for the passkey comes from the server, so the operator is shown what a taken-over console could still disguise, and a tenant can require the signing tool instead (Q-134).
  - [ ] Tests show the challenge is bound to the digest of the canonical command, the origin, the relying party (RP), the nonce, user verification, the expiry and the target. Each case changes one field. A written result shows what a compromised console can still misrepresent.

- [ ] **P15.5 · Uninstall needs a code** · Track P, D, S, A, W · Depends on: P4.4
  - Spec: TM-23, TM-32, TM-39, TM-42; MT-80, MT-95, MT-98; PR-149, PR-152; `docs/spec/hardening.md`. Touches: uninstaller and approval API.
  - Sessions: in order, (a) issuing the code, (b) consuming it, (c) recovery.
  - [ ] Removing the agent needs a one-time code. An operator makes the code in the console with step-up, and it is audited. The MSI refuses to remove the agent without it. The threat model states what a local administrator can still do.
  - [ ] A code is consumed exactly once, on the device it was made for. Tests cover expiry, recovery while the device is offline, an interrupted repair and what a local administrator can still do. Nothing restricts recovery by an authorized owner.

- [ ] **P15.4 · The second security review** · Track O, with fixes in every track · Depends on: Phases 7 and 9 to 12, P15.3, P15.5
  - Spec: TM-1 to TM-59; MT-80, MT-95, MT-98; `docs/spec/hardening.md`. Touches: docs/security-review.md.
  - Sessions: (a) one component per session, then (b) an independent retest.
  - [ ] An adversarial review covers everything added since 1.0. It is recorded in `docs/security-review.md` as `P6.2`'s was. Every finding is fixed or accepted by the owner.
  - [ ] The review applies P6.2 to each component added through Phase 15. A change made after the review and before 2.0 is reviewed the same way.

### Phase 17 · 2.0

- [ ] **P17.2 · The 2,500-device proof** · Track O, S · Depends on: P15.4
  - Spec: TM-10, TM-11, TM-13, TM-15, TM-41, TM-47, TM-56; PR-104, PR-118, PR-145, PR-149, PR-195; MT-23, MT-40, MT-84. Touches: load harness and docs/load-test.md.
  - [ ] `P6.1`'s harness holds 2,500 agents for at least 30 minutes, with a reconnect storm and a server restart. No job is lost or duplicated, and memory and CPU stay inside the limits. The run is recorded in `docs/load-test.md` (D-25).
  - Note: this was 1.0's target until 2026-12-22 (Q-136). The simulation of `P1.11` and the open sizes of Q-62 and Q-63 are in `P6.1`'s notes.

- [ ] **P17.1 · `v2.0.0`** · Track O, W · Depends on: P17.2, every phase above · **Owner gate:** the tag and its release notes
  - Spec: TM-42, TM-43, TM-46; MT-80, MT-95, MT-98; `docs/security-review.md`. Touches: guides, site and release records.
  - Sessions, in this order: a. release evidence; b. documentation; c. the tag; d. the notes.
  - [ ] Every step above is ticked and has shipped in a `1.x` release.
  - [ ] `README.md`, `CONTRIBUTING.md`, `docs/` and the site describe what shipped.
  - [ ] `v2.0.0` is tagged and its notes are published, with the owner's approval.
  - [ ] Reconcile the shipped hashes and the tags of each phase. Check both checklists again against the release candidate. Then verify, as separate checks, that the tag points at the approved target and that the notes are the approved ones.

## Not planned

The owner cut these on 2026-12-22 (Q-138). Do not propose one again unless the owner raises it. The withdrawn numbers are never reused, and the full text of each step is in this file's Git history before that date.

| Not planned | Was | Why |
| --- | --- | --- |
| macOS and Linux agents | Phase 8 | OwnRMM is for Windows. The workspace still builds and tests on macOS and Linux, because that is where it is developed and where the server runs |
| iOS and Android apps, translations | Phase 14 | The console works on a phone, and alerts reach one through ntfy or Pushover |
| Several server instances, a standby database, 25,000 devices | Phase 16 | Far beyond the fleets it is for. Agents keep enforcing policy while the server is down |
| Client portal, branding, client reports, end-user tray app | `P13.1`, `P13.4`, `P13.5` | Features for selling IT services. `P3.3` and `P9.5` export the evidence |
| Custom roles, SCIM | `P13.3` | The four built-in roles are enough |
| Microsoft 365 | `P13.6` | The admin centre does it |
| Network discovery and SNMP | `P11.1`, `P11.2` | A separate product's worth of work |
| Drivers and firmware | part of `P7.4` | High effort and risk, and every make needs its own hardware |
| Battery health, warranty dates, archiving a device | `P10.5` | Useful, not essential. Revoking a device already cuts it off |
| Scripts as the signed-in user | `P10.6` | Dropped with this review |
| Deeper RustDesk support | `P10.3` | One-click connect and `P10.7` cover it |
| Two-person approval | `P15.1` | Small teams often have one administrator. Signatures and step-up carry the weight |
| Device keys in the TPM | `P15.2` | Most TPMs cannot make the key D-11 needs (Q-54) |
| Importers from other RMMs | `P12.6` | `P6.4` and `P5.5` document running beside an old tool |
| HaloPSA, Autotask, ConnectWise, Hudu, IT Glue, Telegram, Matrix, Gotify | parts of `P12.4`, `P12.5` | The API and signed webhooks reach them |

**Never in scope:** managing phones and tablets, a ticketing or billing system of its own, a remote desktop of its own (D-19), a hosted service for other people's fleets, and any AI model hosted by OwnRMM.

## 2.0 release checklist

2.0 is feature-complete when each line holds (D-27). Each claim within it is still measured (D-25).

- [ ] BitLocker, local administrator passwords and the hardening families are desired state, enforced offline. A server that has been taken over can neither lower them nor read what is escrowed (Phase 9).
- [ ] Applications are deployed, patched and removed in rings with evidence, vulnerabilities are matched and closed, and a Windows 11 campaign has run (Phase 7).
- [ ] Background tools, custom fields, saved filters, incident response and RustDesk repair are in the console (Phase 10).
- [ ] Windows Server roles and the listed backup tools are monitored, and restore tests are recorded (Phase 11).
- [ ] Each Phase 12 proof passes on the release revision: the API and PowerShell module, the event stream, Zammad, policy as code, the script library, the MCP approval flow and single sign-on.
- [ ] Passkey-signed commands and uninstall codes are in, and a second security review is closed (Phase 15).
- [ ] The hostile-server test covers every execution path and every protected setting added since 1.0, and passes (D-29).
- [ ] 2,500 agents are held, by measurement (`P17.2`).
- [ ] `v2.0.0` is tagged with the owner's approval (`P17.1`).
