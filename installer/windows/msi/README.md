# The agent's Windows Installer package

One package for each processor (x64, ARM64) installs, upgrades, repairs and removes the agent (`P4.4b1`). It works with any OwnRMM server, because the server's address is given at install time. The rules it keeps are in `docs/spec/installer.md` (`PK-n`).

**[How to deploy it](../../../docs/deploying.md)** is a guide of its own: on one PC, with another management tool, how to check the package first, and what to do when Windows blocks it. This page has the package itself, and Group Policy.

**Packages are not code-signed** (D-22), so Windows names no publisher, and SmartScreen or Smart App Control can warn or block. Use them on lab machines only.

## Install

`install-agent.ps1` does it all in one line and says whether the server has accepted the PC ([the guide](../../../docs/deploying.md#one-pc)). By hand, as an administrator, in this order:

```powershell
# 1. Put the enrollment token and the tenant's trust line where only SYSTEM and Administrators can read
#    them. It asks for the token, or takes it from standard input.
.\write-input.ps1 -TrustLine ownrmm-trust-v1.<the rest of the line>
# 2. Install.
msiexec /i ownrmm-agent-x64.msi /qn SERVERHOST=agent.example.com
```

| Property | Value |
| --- | --- |
| `SERVERHOST` | The server's agent host name, in lower case, without `https://` and without a port. A first install needs it |
| `ENROLLFILE` | The input's full path, if it is not `C:\ProgramData\OwnRMM\enroll.input`. It has to be on the drive Windows is on, readable by `SYSTEM` and Administrators only, in a folder that nobody else can change. Make that folder new: one that is already there, in a place where users can make folders, may be open to whoever made it |
| `SERVERPROXY` | `host:port` of a proxy without a password |
| `SERVERPINS` | Up to 4 SHA-256 pins of the server's key, separated by commas |

**Say whether the PC runs only signed scripts.** A PC that is not enrolled yet needs one of the two:

- `-TrustLine` puts it in **signed-script mode**: it runs only what an operator has signed. The line comes from whoever holds the tenant's root key ([docs/signing.md](../../../docs/signing.md)), and **never from the server**. Whoever gives you that line decides who can run code on the PC.
- `-AllowUnsignedScripts` goes without. Whoever controls the server can then run anything on the PC.

> **A PC in signed-script mode is not yet safe from a server that was taken over.** It runs only signed scripts, but other ways in are still open ([where this stands](../../../docs/signing.md)). Use this package on lab machines only.

**Never put the token on the command line or in a property.** Windows Installer writes properties to its files ([the proof](../provisioning-proof/README.md)).

- **The same command works on every PC.** One that is enrolled already keeps its identity. Where the same package is installed, the command is a full repair: it takes no settings, and it uses or erases the input as always.
- **It also brings enrolled PCs into signed-script mode.** Write the trust line with an empty token, and run the command. A PC that is in the mode stays in it, whatever the input says. If it trusts another root key, the command is refused (event 124).
- **The input is used once** and erased when the install succeeds. After a failure it stays for the next try. A job that gives up has to delete it (`write-input.ps1 -Remove`; `install-agent.ps1` does so by itself).
- **Start it from an administrator's own prompt.** The settings are not passed on from a double-click or a prompt without administrator rights, because a standard user could then choose the server.

## Native deployment job and recovery

The local `install-msi` command is for an explicitly permitted LocalSystem job on x64 Windows ([PK-39 through PK-46](../../../docs/spec/installer.md#4d-a-native-windows-job-for-the-same-msi)). **Native proof and release verification are still pending.** Do not use it on a fleet. A policy refusal ends the affected operation. Never use this entry to attempt refused content.

Before supplying a token, verify independent permission for the job, launcher, MSI and installed code. Exclude all other provisioning tools. Verify both staged files against the independently authenticated release and protect them from replacement through confirmed completion, including after launcher death. Use a protected local directory on `C:` outside the installed program and state trees, with trusted owners and protected ancestors. Use ordinary ASCII path components without aliases, percent signs, trailing dots or trailing spaces. Keep the package path under 260 characters. The launcher can check the adjacent package. It cannot authenticate itself.

The staged `ownrmm-agent.exe` takes exactly these options, with no extra paths or properties.

```text
install-msi --server-host <lower-case DNS host> --sha256 <64 hex digits> --trust <complete independent SI-6 text> --token-variable OwnRMMToken
```

Only the masked, site-specific process variable `OwnRMMToken` supplies the one-use token. Never substitute its value in the command. The adjacent file must be `ownrmm-agent-x64.msi`. Keep a protected, independent dispatch record before submission. Record no secrets. Require the actual launcher result, confirmed Windows Installer completion and `cleanup=clear`. A denied start has no launcher result. Exit 1 means refusal, failure or uncertainty. After MSI success, 0 means authenticated, 2 means explicit enrollment refusal and 3 means no reliable verdict. Never send a replacement token based on 3. A required restart is reported separately.

### If a job stops or its result is missing

The launcher creates one protected file, `C:\ProgramData\OwnRMM-install.pending`, with no sharing. It holds that file by handle and never takes over a prior entry. This file sits outside the agent folders so an ordinary repair, removal, rollback or restart cannot discard it. A failed transaction, uncertain result, evidence mismatch or broken result stream can leave the reservation in place. Only the independent dispatch record can detect a result lost after the launcher wrote it. A missing record, a missing result, `cleanup=unconfirmed`, a request to reconcile or any remaining reservation blocks acceptance and further dispatch regardless of exit code.

1. Stop and preserve the evidence and staging directory. Revoke a potentially exposed token. Do not infer transaction completion from the client process ending. Confirm completion or rollback separately, then verify registered product and sources, installed image, service instance, both removal markers, protected configuration, identity, trust and the waiting token's state.
2. Check the proved state folder and both `enroll.input.native.tmp` and `enroll.input`. Leave the service's separate waiting copy alone. Follow PK-8, PK-9, PK-14 and PK-42, including the trust exception. Never delete by filename. A prior name, ACL or matching contents cannot establish which job created a file.
3. **The launcher emits no file identifiers.** Recovery in place needs independent protected evidence from the time of creation that binds this job to each remaining file's volume and file ID. Without that evidence, keep the machine on hold. A disposable guest may instead return to an approved clean snapshot only after any evidence hold has been released. The designated Datto guest requires separate owner approval for reset.
4. Only after reconciliation, an authorized administrator can check the reservation through an exclusive no-follow handle. Require no active launcher, the original volume and file ID, exact local path and trusted ancestors, a single regular file without links, Administrators owner, protected DACL for SYSTEM and Administrators only, and exactly `OwnRMM install-msi v1` followed by CRLF. On any uncertainty or unrelated object, preserve it and stop. Remove only the proven reservation through that same handle. Confirm absence separately from access failure before considering another job.

## Group Policy

Group Policy can install the package on the PCs of a domain. It has no command line and nobody on the PC, so the settings come in a **transform**, and a **startup script** brings the token.

**Who can read the token.** Until it expires, everything that uses the computer's account on one of the PCs meant can read it from the share: an administrator, `SYSTEM`, and also services that run as `NetworkService` or under a virtual account, such as an IIS application pool. So give the token a use count of the number of PCs and a site of its own, and leave out servers that run such services. **Never put it in the policy, in a transform or in a script:** every user of the domain can read those.

**How long it has to live.** Until every PC meant has been restarted twice. A PC whose token runs out between the two starts installs the agent and cannot enroll, and Group Policy does not repair that. The cure is on the PC: [`install-agent.ps1`](../../../docs/deploying.md#one-pc) with a new token and a copy of the package under its old name.

**1. Two shares.** Set the rights on the shares and on their folders, without inheritance, before anything is in them. Use the server's full name in every path. The domain's name leads only to DFS folders.

| Share | Read | Change | What is in it |
| --- | --- | --- | --- |
| `deploy` | Domain Computers | Administrators only. Whoever can change it runs programs as `SYSTEM` on every PC | The package and the transform |
| `ownrmm-input$` | A group with the computer accounts meant, and nobody else | Administrators only | `token.txt`: the enrollment token, one line |

```powershell
New-SmbShare -Name 'ownrmm-input$' -Path D:\ownrmm-input -ReadAccess 'EXAMPLE\OwnRMM enroll' -FullAccess 'BUILTIN\Administrators' -EncryptData $true
```

- `-EncryptData` keeps the token from being read on the network.
- Make `token.txt` with Notepad in that folder, not with a command: PowerShell keeps a history of what you type. Check that it is not called `token.txt.txt`.
- A PC sees that it is in the group after its next restart.

**2. The transform.** It names the server:

```powershell
.\make-transform.ps1 -Package ownrmm-agent-x64.msi -ServerHost agent.example.com -Out ownrmm-server.mst
```

**3. The policy.** Make one for the PCs meant, and edit its **Computer Configuration**:

- *Policies, Administrative Templates, Network, Network Provider, Hardened UNC Paths:* `\\*\deploy` with `RequireMutualAuthentication=1, RequireIntegrity=1`, and `\\*\ownrmm-input$` with `RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1`. Add `\\*\SYSVOL` and `\\*\NETLOGON` like the first, if no other policy has them. Without this, somebody on the network could pretend to be the server and hand the PC another package.
- *Policies, Administrative Templates, System, Logon, Always wait for the network at computer startup and logon:* enabled.
- *Policies, Windows Settings, Scripts, Startup, PowerShell Scripts:* put `write-input.ps1` in the policy's folder (**Show Files**) and add it with the parameters `-TrustLine ownrmm-trust-v1.<the rest of the line> -TokenFile \\server.example.com\ownrmm-input$\token.txt`.
- *Policies, Software Settings, Software installation:* **New, Package**, name the package by its network path, choose **Advanced**, and add the transform under **Modifications** before the first OK. It cannot be added later.

**4. Restart the PCs twice.** Windows installs software before it runs startup scripts, so the first start brings the input and the second installs. A PC that has just joined the domain, or that waits for the network at its start anyway, tries the package at the first start without the input. It is refused with event 113, changes nothing, and installs at the second. **Use Restart, not Shut down:** with fast startup, a PC that was shut down does not go through a full start.

After a failure or a power cut there is nothing to do: the input stays, and the next start tries again.

**5. When the PCs are enrolled,** in this order:

1. In the policy: **All Tasks, Remove, Allow users to continue to use the software, but prevent new installations.** The agents stay.
2. Delete `token.txt`, and revoke the token. Every PC without the agent gets the token again at each start as long as the file is there, also one whose agent was just removed.
3. Leave the script in the policy until every PC has been restarted once more. It deletes an input that it wrote and nobody used. Then remove it.

To go on with PCs that come later, leave the policy as it is and put a new token in the file well before the old one runs out. The old one has to stay good until every PC that has it was restarted: such a PC installs with it.

**To remove the agent,** delete `token.txt` first, then use **All Tasks, Remove, Immediately uninstall**. It happens at the next restart. After step 5 the policy no longer has the package: use the console, or `msiexec /x` on the PC.

**Where to look.** The System log has event 1130 for a startup script that failed and 102 for a package that failed (source `Application Management Group Policy`). The Application log has the reasons. For the package they are [below](#when-it-fails), and for the script:

```powershell
Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='Application'] and (EventID=140 or EventID=141)]]" -MaxEvents 5 |
    ForEach-Object { "$($_.TimeCreated)  $($_.Id)  $($_.Properties.Value)" }
```

140 is a failure. 141 says that there is no file of that name: the deployment is over, or the name in the policy is wrong.

- **Group Policy does not bring an agent back** that was removed on the PC or from the console. Neither `gpupdate /force` nor **Redeploy application** changes that. Install it by hand. Meanwhile the script puts the token on that PC at each start, as long as `token.txt` is there.
- **The script brings no PC into signed-script mode that has the agent already.** It does nothing there.
- If a policy lets only signed scripts run, `write-input.ps1` does not run, because it is not signed (D-22).
- This was tried in a domain of two lab machines ([the lab matrix](../../../docs/windows-lab-matrix.md#22-group-policy-p44b2)), later with a real enrollment, an upgrade and a token that ran out between the two starts ([section 26](../../../docs/windows-lab-matrix.md#26-mass-deployment-p44)). Never replace the package's file on the share: Windows does not notice.

**A newer version.** Put its package beside the old one, under a name of its own. In the same policy: **New, Package**, its network path, **Advanced**, and the same transform under **Modifications**. The editor finds the old one by itself and enters it under **Upgrades** as a required upgrade: check that before OK. Leave the old entry in the policy. Each PC is upgraded at its next restart, stays the same device, and needs no token. The agent's own updates (`P4.5`) will make this rare.

## Upgrade, repair, remove

```powershell
msiexec /i ownrmm-agent-x64.msi /qn          # a newer version: settings and identity stay
msiexec /fvomus ownrmm-agent-x64.msi /qn     # repair
msiexec /x ownrmm-agent-x64.msi /qn          # remove, and tell the server
```

- **A repair needs the package, and the `v` in `/fvomus`.** Windows would otherwise look for the package in a folder from its records, where somebody could have put another one. The agent has taken that folder out of the records (`PK-38`), so `msiexec /f` with a product code and `/fomus` end with error 1706 and change nothing. If Windows asks you in a window where the package is, name only a place where nobody else can write. The file needs its old name.
- An older version is refused. To go back, remove the agent first. **What counts is the version that has worked here,** and not the one in Windows' list of programs: the agent can have replaced its own program since (event 125).
- A package that is installed while the agent replaces its own program wins. One that is refused or cancelled then leaves the old agent, because it has interrupted the new one.
- **When the agent's service is disabled and event 140 speaks of its damaged program,** install a package again, also the one that was there before.
- An upgrade that fails or is cancelled ends with the old agent running. There is one exception, which event 104 reports: something kept the new program open, as a rule for more than 20 seconds, and let nobody delete it. Then the new one stays in place until the PC restarts, and Windows puts the old one back at that restart. An upgrade that succeeds puts it right too. After a first install over an agent of the unsigned scripts there is no event.
- After a power cut in the middle, the agent may not run until the same command has run again. That one command is enough.
- A removal deletes the program, the service and all of `C:\ProgramData\OwnRMM`: identity, keys, settings and logs. It works offline too; without a confirming receipt from the server, check the console to see whether the server recorded the removal.
- If the PC's clock is set back by a few seconds during a removal, Windows skips the last steps and still answers 0. Then `C:\ProgramData\OwnRMM` is left, with its protection, and the server is not told. Look for event 102 or 103. If there is none, delete the folder and the registry key `HKLM\SOFTWARE\OwnRMM Folders`.
- **Other programs may have the agent's files open,** as a virus scanner or a backup does. Setup tries again for up to 20 seconds, so a step can take longer. Only what a program has open all that time, and lets nobody delete, is left behind.
- `msiexec` answers 0 for success, and 3010 when Windows could not replace or delete a file at once. After a removal that can be one file, held open by another program, which goes at the next restart. The package never restarts the PC.

## When it fails

`msiexec` answers 1603 and shows only "error 1722". The reason is in the Application log:

```powershell
Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='OwnRMM']]]" -MaxEvents 5 |
    ForEach-Object { "$($_.TimeCreated)  $($_.Id)  $($_.Properties.Value)" }
```

| Event | Meaning |
| --- | --- |
| 100, 101 | Configured: the PC will enroll, or it kept its identity. Both say whether the PC is in signed-script mode |
| 102, 103 | Removed cleanly: event 102 when the server confirmed removal or the PC had never enrolled; event 103 when cleanup finished without a confirming receipt from the server (check the console to see whether the server recorded the removal). If cleanup was incomplete, only event 131 is written |
| 104 | A warning: a failed upgrade or repair was taken back, but its program stays in place until the next restart, because another program kept it open. Restart the PC, or install again |
| 110 | Options that setup does not take, for example a quotation mark in a property |
| 111 | The program on the disk is not the one in the package, mostly because another program holds the file open |
| 112 | `C:\ProgramData\OwnRMM` was not made by OwnRMM, or somebody else can change it. The service writes this too, when it does not start for that reason. Let `write-input.ps1` make the folder |
| 113 | No token, and the PC is not enrolled |
| 114, 115 | The input can be read by others or is in a wrong place, or it is not a token |
| 117, 118 | No server, or a setting that is not valid |
| 119 | The PC is enrolled with another server |
| 120, 121 | The state folder could not be read, written or cleared, or the service is not registered as it has to be |
| 122 | The new agent did not start. What was there before is back, unless event 104 follows |
| 123 | The input does not say whether the PC runs only signed scripts |
| 124 | The PC is in signed-script mode under another root key, or cannot read what it trusts. `ownrmm-agent trust new-record` on the PC is the way |
| 125 | The agent has replaced its own program with a newer version than the package holds. The text names the version that is needed. To go back, remove the agent first |
| 126 | The record of which version has worked here is damaged. `ownrmm-agent updates new-record` on the PC is the way |
| 127 | An update that the agent makes itself is not over, and either the PC was to join signed-script mode or the disk is full. `ownrmm-agent updates show` says when it is over |
| 130, 131 | A warning: the input, or something in the state folder, could not be deleted. Where something could not be deleted, 120 and 131 also say whether another program had it open or Windows refused for another reason |

An older version, `REMOVE` together with `REINSTALL`, rollback that is turned off and a Windows before version 1809 are refused by Windows Installer itself. Those reasons are in the same log under `MsiInstaller`.

## Build

On Windows, with what Windows has. There is no installer toolset, no download and no licence to accept (Q-148).

```powershell
cargo build --release --locked -p ownrmm-agent
.\build.ps1 -Exe ..\..\..\target\release\ownrmm-agent.exe -Architecture x64 -Version 0.1.0 -Out ownrmm-agent-x64.msi
.\check.ps1 -Package ownrmm-agent-x64.msi -Exe ..\..\..\target\release\ownrmm-agent.exe -Architecture x64 -Version 0.1.0 -SelfTest -Microsoft
```

- **It repeats.** The same program, version and processor give the same file, byte for byte.
- **To sign with a certificate of your own:** sign the program, build, then sign the package. Both signatures were tried with a throwaway certificate in the lab. The project does not sign (D-22).
- `check.ps1` reads the finished package and names everything that may run as `LocalSystem`. It shares no list with `build.ps1`, so a change to what runs has to be made in both. `-SelfTest` breaks copies of the package and fails unless each fault is found. `-Microsoft` runs the 104 consistency rules (ICE) of the Windows SDK, if one is installed. Five findings are meant, and the script says why.

## Test

`lifecycle.ps1` takes a package and a newer one through 92 cases on this machine: refusals, installs, repairs, upgrades, interruptions and removals. The `update-*` cases replace the installed agent the way it replaces itself, and take a bad one back ([self-update.md](../../../docs/spec/self-update.md)). The `*-of-an-update` cases bring a package, a removal or the scripts into the middle of that. `busy-pc` takes all processor time for two to four minutes. **Run it only on a disposable machine.**

```powershell
$env:OWNRMM_PROOF_MACHINE = '1'
.\lifecycle.ps1 -Package ownrmm-agent-x64.msi -Newer newer.msi          # all, about 15 minutes
.\lifecycle.ps1 -Package ownrmm-agent-x64.msi -Newer newer.msi -Only 'upgrade*'
```

CI builds the package for both processors and runs these cases on Windows Server and Windows 11 on ARM. What needs a server or a power switch was done in the lab ([section 12](../../../docs/windows-lab-matrix.md#12-the-installer-package-p44b1)).

| File | Purpose |
| --- | --- |
| `build.ps1` | The package's tables, and the build |
| `check.ps1` | The checks of a finished package |
| `lifecycle.ps1` | The cases |
| `install-agent.ps1` | Checks the package's SHA-256, writes the input, installs, and says whether the server has accepted the PC. For one PC, and as a job of another management tool |
| `write-input.ps1` | Puts a token, and the trust line or the choice to go without, in their protected place. By hand, from a job, or as a startup script |
| `make-transform.ps1` | Writes the transform that gives the package its settings under Group Policy |
| `old-scripts/` | The unsigned scripts that installed the agent before the package. For tests only: `lifecycle.ps1` makes PCs with such an agent, and the package takes them over |
| `Msi.cs` | Reads and writes packages with Windows' own `msi.dll` |

The actions themselves are in the agent: `crates/ownrmm-agent/src/os/msi_setup.rs` decides, and `os/windows/msi.rs` does.
