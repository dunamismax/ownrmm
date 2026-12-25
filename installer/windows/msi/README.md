# The agent's Windows Installer package

One package for each processor (x64, ARM64) installs, upgrades, repairs and removes the agent (`P4.4b1`). It works with any OwnRMM server, because the server's address is given at install time. The rules it keeps are in `docs/spec/installer.md` (`PK-n`).

**Packages are not signed yet** (`P4.4c`). Use them on lab machines only.

## Install

As an administrator, in this order:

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
- **The input is used once** and erased when the install succeeds. After a failure it stays for the next try. A job that gives up has to delete it.
- **Start it from an administrator's own prompt.** The settings are not passed on from a double-click or a prompt without administrator rights, because a standard user could then choose the server.

## Upgrade, repair, remove

```powershell
msiexec /i ownrmm-agent-x64.msi /qn          # a newer version: settings and identity stay
msiexec /fomus ownrmm-agent-x64.msi /qn      # repair
msiexec /x ownrmm-agent-x64.msi /qn          # remove, and tell the server
```

- An older version is refused. To go back, remove the agent first.
- An upgrade that fails or is cancelled ends with the old agent running.
- After a power cut in the middle, the agent may not run until the same command has run again. That one command is enough.
- A removal deletes the program, the service and all of `C:\ProgramData\OwnRMM`: identity, keys, settings and logs. It works offline too. The server then shows the PC as offline instead of removed.
- If the PC's clock is set back by a few seconds during a removal, Windows skips the last steps and still answers 0. Then `C:\ProgramData\OwnRMM` is left, with its protection, and the server is not told. Look for event 102 or 103. If there is none, delete the folder and the registry key `HKLM\SOFTWARE\OwnRMM Folders`.
- **Other programs may have the agent's files open,** as a virus scanner or a backup does. Setup tries again for up to 20 seconds, so a step can take longer. Only what a program has open all that time, and lets nobody delete, is left behind.
- `msiexec` answers 0 for success, and 3010 when Windows could not replace or delete a file at once. After a removal that can be one file, held open by another program, which goes at the next restart. The package never restarts the PC.

## When it fails

`msiexec` answers 1603 and shows only "error 1722". The reason is in the Application log:

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'OwnRMM' } -MaxEvents 5 | Format-List TimeCreated, Id, Message
```

| Event | Meaning |
| --- | --- |
| 100, 101 | Configured: the PC will enroll, or it kept its identity. Both say whether the PC is in signed-script mode |
| 102, 103 | Removed: the server knows, or it could not be reached |
| 110 | Options that setup does not take, for example a quotation mark in a property |
| 111 | The program on the disk is not the one in the package, mostly because another program holds the file open |
| 112 | `C:\ProgramData\OwnRMM` was not made by OwnRMM, or somebody else can change it. The service writes this too, when it does not start for that reason. Let `write-input.ps1` make the folder |
| 113 | No token, and the PC is not enrolled |
| 114, 115 | The input can be read by others or is in a wrong place, or it is not a token |
| 117, 118 | No server, or a setting that is not valid |
| 119 | The PC is enrolled with another server |
| 120, 121 | The state folder could not be read, written or cleared, or the service is not registered as it has to be |
| 122 | The new agent did not start. What was there before is back |
| 123 | The input does not say whether the PC runs only signed scripts |
| 124 | The PC is in signed-script mode under another root key, or cannot read what it trusts. `ownrmm-agent trust new-record` on the PC is the way |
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
- **To sign:** sign the program, build, then sign the package. Both signatures were tried with a throwaway certificate in the lab.
- `check.ps1` reads the finished package and names everything that may run as `LocalSystem`. It shares no list with `build.ps1`, so a change to what runs has to be made in both. `-SelfTest` breaks copies of the package and fails unless each fault is found. `-Microsoft` runs the 104 consistency rules (ICE) of the Windows SDK, if one is installed. Five findings are meant, and the script says why.

## Test

`lifecycle.ps1` takes a package and a newer one through 64 cases on this machine: refusals, installs, repairs, upgrades, interruptions and removals. `busy-pc` takes all processor time for two to four minutes. **Run it only on a disposable machine.**

```powershell
$env:OWNRMM_PROOF_MACHINE = '1'
.\lifecycle.ps1 -Package ownrmm-agent-x64.msi -Newer newer.msi          # all, about 10 minutes
.\lifecycle.ps1 -Package ownrmm-agent-x64.msi -Newer newer.msi -Only 'upgrade*'
```

CI builds the package for both processors and runs these cases on Windows Server and Windows 11 on ARM. What needs a server or a power switch was done in the lab ([section 12](../../../docs/windows-lab-matrix.md#12-the-installer-package-p44b1)).

| File | Purpose |
| --- | --- |
| `build.ps1` | The package's tables, and the build |
| `check.ps1` | The checks of a finished package |
| `lifecycle.ps1` | The cases |
| `write-input.ps1` | Puts a token, and the trust line or the choice to go without, in their protected place |
| `Msi.cs` | Reads and writes packages with Windows' own `msi.dll` |

The actions themselves are in the agent: `crates/ownrmm-agent/src/os/msi_setup.rs` decides, and `os/windows/msi.rs` does.
