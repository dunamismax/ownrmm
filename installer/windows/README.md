# OwnRMM Windows Scripted Installer

PowerShell 5.1-compatible install and uninstall scripts for `ownrmm-agent.exe` (`P1.6h`).

**The Windows Installer package in [msi/](msi/README.md) is what replaces them** (`P4.4b1`). They stay until the package is signed and tried in mass deployment (`P4.4`), for lab machines and for the walkthrough. The package takes over a PC that the scripts installed, and it stays the same device. `uninstall.ps1` refuses to touch an agent that the package installed, because Windows would go on listing it.

## Security invariants

- **Protected enrollment token input only (`PR-8`, `PR-133`, `TM-39`).** `install.ps1` never accepts a plaintext `-Token` string parameter and never passes the token in child process command-line arguments, environment variables, registry values, or log output.
- **Supported token input paths:**
  1. **Standard input pipe (`-TokenStdin`)** for automated deployments:
     ```powershell
     # Pipe the token from a protected secret store:
     Get-Secret -Name OwnRMMEnrollToken -AsPlainText | .\install.ps1 -Origin agent.example.com -TokenStdin -TrustLine $trustLine
     ```
  2. **PowerShell `SecureString` (`-EnrollmentToken`)** from an in-memory secret.
  3. **Protected local file (`-TokenFile <path> [-DeleteTokenFile]`)** whose DACL is protected (`SE_DACL_PROTECTED`) and readable only by `SYSTEM` and `Administrators` (reparse points and user-readable files are refused).
  4. **Interactive prompt** (`Read-Host -AsSecureString`) when no token switch is given.
- **Signed-script mode (`PK-24`, `SI-59`).** `-TrustLine <the trust line of the tenant>` makes the PC run only what an operator has signed, and `-AllowUnsignedScripts` goes without. One of the two has to be there. Until `P4.6c` the agent cannot check a signature, so a PC in the mode runs no script at all.
- **Custody (`TM-39`, `TM-40`, `D-11`).** Installs into `C:\Program Files\OwnRMM` with a protected DACL (`SYSTEM` + `Administrators` full control, `Users` read+execute only), delegates protected `C:\ProgramData\OwnRMM` (`SYSTEM` + `Administrators`), `keys\` (`SYSTEM`-only DPAPI), `config.json`, `enroll.token`, and quoted SCM registration with crash recovery to `ownrmm-agent.exe install --enroll-token-stdin`, then starts the service and runs `ownrmm-agent.exe verify-custody`.
- **TLS (`D-10`, `PR-1`, `PR-3`).** Release builds of `ownrmm-agent.exe` trust only compiled-in Mozilla roots on port 443 and refuse `-Port`, `-DevCaPath`, and `-ConnectAddr`.

## What the package may do with the token (`P4.4a`)

[provisioning-proof/](provisioning-proof/README.md) shows, on a disposable machine and in CI, where Windows Installer writes what it is given. An installer property cannot carry the token, however well it is hidden. The name of a protected file can. The results per Windows version are in [docs/windows-lab-matrix.md, section 11](../../docs/windows-lab-matrix.md#11-what-windows-installer-writes-down-p44a).

## Uninstall

```powershell
.\uninstall.ps1
```

Before stopping and deleting the service, `uninstall.ps1` invokes `ownrmm-agent.exe uninstall --mechanism script`, which captures the invoking Windows account (falling back to `unknown` if unavailable), delivers an authenticated `agent.uninstall_report` over TLS 1.3 using the device's `LocalSystem`-protected Ed25519 key (`PR-182` to `PR-185`, `D-11`), and waits up to 10 seconds (`-ReceiptTimeoutMs <1000..30000>`) for `agent.uninstall_ack`. If the server is unreachable, does not support `uninstall.v1`, or drops before receipt, removal still completes cleanly without hanging.

Pass `-KeepState` to remove the service and program binary while keeping `C:\ProgramData\OwnRMM`, or `-SkipReport` to skip pre-removal reporting.

## Deliberate local identity reset (`PR-133`, `Q-55`)

If a server backup restore forgets an enrolled device (handshake `4401`), an enrolled agent does not re-enroll on a new token alone. A local administrator resets identity explicitly by piping a replacement token to `reset-identity`:

```powershell
# Stages a protected reset-identity.request + new enroll.token and restarts the service so LocalSystem
# erases its SYSTEM-only DPAPI keys and enrolls fresh as a new device:
<protected-token-pipe> | & 'C:\Program Files\OwnRMM\ownrmm-agent.exe' reset-identity --enroll-token-stdin --restart
```
