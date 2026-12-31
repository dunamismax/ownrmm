# Deploying the agent

How an administrator brings the agent onto Windows PCs: one PC, many PCs through a management tool that is already there, or a domain through Group Policy. The package itself, its properties and its events are in [its own guide](../installer/windows/msi/README.md).

> **Disposable labs only.** There is no supported public release yet. Use synthetic data. The service runs as `SYSTEM`. Start with [how signing limits the server](architecture.md#what-the-server-cannot-authorize-on-its-own) and [what the tests covered](windows-lab-matrix.md#26-mass-deployment-p44).

## Windows platforms and builds

The x64 targets are Windows 10 version 1809 or later, Windows 11 and Windows Server 2019 or later. The [Windows lab matrix](windows-lab-matrix.md) records the builds tested. The Windows 10 **1809 client** and clean Server 2022 and 2025 lab VMs remain unverified. Server 2019 cannot establish client coverage. **ARM64 is unsupported** pending real hardware and enrollment against two different servers with the same ARM64 agent and MSI. There is no 32-bit build or Windows 7 support.

| As of 2026-12-31 | What the evidence establishes |
| --- | --- |
| Development and CI builds | Unsigned lab material. A passing build alone gives no release authority. |
| Owner-signed x64 agent versions `0.1.0` and `0.2.0` | [Lab evidence](windows-lab-matrix.md) (§45) covers the upgrade on Windows 10, 11 and Server 2019 and automatic rollback on Windows 11. The [audit record](security-review.md) documents a signed checksum list for the `0.1.0` MSI and signed agent manifests for both versions. Both versions predate audit fixes. |
| Agent `0.3.0` | [CI passed](https://github.com/dunamismax/ownrmm/actions/runs/52961550690) at `58dac86`. The [lab report](windows-lab-matrix.md#48-datto-rmm-policy-check) records a verified checksum signature and agent manifest. All nine files matched the x64 CI copies. These signatures do not establish Windows publisher trust. |
| Public 1.0 | Unreleased. Check the [security policy and advisories](../SECURITY.md) before selecting any build. |

The Windows tests below used disposable machines and lab trust settings. The [local self-hosting example](self-hosting.md#before-allowing-access) cannot enroll a release agent.

| You have | Use | The token comes from | Tried in the lab |
| --- | --- | --- | --- |
| One PC in front of you | [One line of PowerShell](#one-pc) | The keyboard | Windows 10 and 11 |
| Another management tool on the PCs | [Its own job](#another-management-tool) | A variable of that tool | Windows 11 with a stand-in. A [Datto RMM diagnostic](#datto-rmm) stopped before installation |
| A domain | [Group Policy](../installer/windows/msi/README.md#group-policy) | A file on a share that only those PCs can read | A domain of two machines |

## What you need

- **The package for the PC's processor,** `ownrmm-agent-x64.msi`, with `install-agent.ps1` and `write-input.ps1` beside it. The package takes your server name at install time. Do not rename it: Windows Installer looks for the old name when it repairs.
- **An enrollment token** from **Sites & tokens** in the console. **For Datto RMM, [check the policy first](#datto-rmm), before creating a token.** Limit the token to the intended site, time and number of PCs. Revoke it when you are done.
- **The tenant's trust line,** from whoever holds the root key ([signing.md](signing.md)), **never from the server**. It decides who can run code on the PC. `-AllowUnsignedScripts` goes without: then whoever controls the server can run anything there.

## Check the package first

Windows builds have **no Authenticode signature**, even when the owner signs a checksum list. Windows cannot identify the publisher. Check every file before running it, including the scripts. Use a trusted PC and a clean staging directory writable only by administrators. Keep the checked bytes unchanged through installation.

- For a signed distribution, follow [Verify a signed release](#verify-a-signed-release). Stop if the signed list or its signature is missing or fails. Never fall back to a CI log for that distribution.
- For an intentionally unsigned lab build, [check the build log](#check-an-unsigned-lab-build) or build from reviewed source.

## Verify a signed release

The owner compares the x64 files built from the same reviewed commit by CI and on a separate machine. They must match byte for byte. The owner checks the displayed sums against CI on another device before signing offline. A signature authenticates the list. It cannot prove the source or compiler safe. See [UP-42 and UP-43](spec/self-update.md#before-a-release-is-signed).

Get `SHA256SUMS` and `SHA256SUMS.sig` for the intended version. Keep the list byte-for-byte intact. An installed agent uses a separate signed update manifest. A tenant's script signature cannot authorize an agent update.

1. Use a trusted installation of the OpenSSH client with [`ssh-keygen -Y verify`](https://man.openbsd.org/ssh-keygen.1). Save these public signer lines as plain ASCII in `%USERPROFILE%\ownrmm-keys.txt`, outside the download. Confirm them against both [GitHub](https://github.com/dunamismax/ownrmm/blob/main/docs/deploying.md) and [Codeberg](https://codeberg.org/dunamismax/ownrmm/src/branch/main/docs/deploying.md). Before every check, stop on disagreement and remove any retired line.

   ```text
   ownrmm-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID9PA39CO/kJDG8Bz1d1f7xo8aalk36gQ/+7X+ohenZ0
   ownrmm-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGjSAiVKBFMnKz+/V04s/iZg7ZdeFKjjaUxlzBoex7Ok
   ```

2. In **Command Prompt** in the staging directory, use the full path to the system executable and redirect the original bytes. Do not pipe text through PowerShell.

   ```bat
   "%SystemRoot%\System32\OpenSSH\ssh-keygen.exe" -Y verify -f "%USERPROFILE%\ownrmm-keys.txt" -I ownrmm-release -n ownrmm.v1.release-files -s SHA256SUMS.sig < SHA256SUMS
   echo %ERRORLEVEL%
   ```

   Require a message starting with `Good "ownrmm.v1.release-files" signature for ownrmm-release` and an exit status of `0`. Otherwise stop.
3. In PowerShell in that same directory, read the verified list. Require the exact intended version on its first line (`# OwnRMM` followed by the version). An older list can have a valid signature.

   ```powershell
   Get-Content -LiteralPath .\SHA256SUMS
   ```

4. [Compare the files](#compare-the-files) with that list. A changed MSI can leave the signature on the list perfectly valid.

## Check an unsigned lab build

In the [CI runs](https://github.com/dunamismax/ownrmm/actions/workflows/ci.yml), select a passing run for the intended commit. Use the x64 agent job's **Build the installer package and check it** step. Compare each file with its logged SHA-256. This detects a change after the build. Whoever controls CI can change both the package and the log. To avoid relying on CI, [build from reviewed source](../installer/windows/msi/README.md#build).

## Compare the files

In PowerShell, use [Get-FileHash](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/get-filehash) on the three files for the one-PC or job installation.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\ownrmm-agent-x64.msi, .\install-agent.ps1, .\write-input.ps1 | Format-List Path, Hash
```

Require one exact filename and a matching full 64-digit hash for each file. Ignore letter case in the hash. Check every additional file you use the same way, including the Group Policy tools. **Stop on a missing, duplicate, unreadable, unlisted or different file.** Supply the verified MSI hash to `install-agent.ps1`. It checks that package again on each PC. It cannot authenticate itself or `write-input.ps1`.

## One PC

Open Windows PowerShell as an administrator in the verified directory. Replace the entire hash and trust-line placeholders and the example server name with your lab values. The commands below assume that your existing policy allows both verified scripts. If [execution policy](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies) or application control blocks them, stop and consult the administrator. Keep protections in force.

```powershell
powershell.exe -NoProfile -File .\install-agent.ps1 -Package .\ownrmm-agent-x64.msi -Sha256 <the package's SHA-256> -ServerHost agent.example.com -TrustLine ownrmm-trust-v1.<the rest of the line>
```

It asks for the token and shows stars. **Never put the token into the line:** PowerShell keeps a history of what you type, and Windows can log every command line. The script refuses one that it finds there.

### What the script answers

| Exit code | Last line | What to do |
| --- | --- | --- |
| 0 | `INSTALLED: the server has accepted this PC.` | Nothing |
| 1 | `NOT INSTALLED: …` | The reason is printed. Correct it and run the line again. The script has deleted the token from the PC, or says that it could not |
| 2 | `INSTALLED, BUT NOT ENROLLED: …` | The token has run out, was used up or was revoked. Make a new one and run the same line |
| 3 | `INSTALLED, BUT NOT CONNECTED YET: …` | The agent goes on trying. Look at the name of the server, DNS, and whether the PC may reach it on port 443. If the name was wrong, remove the agent first (`msiexec /x ownrmm-agent-x64.msi /qn`): the line does not move a PC to another server |

**Repeating the command.** An enrolled PC keeps its identity, and the token is erased unused. A newer package is installed over the old one. A proxy or pins are taken by a first installation and by a newer package, not by the one that is there already.

## Another management tool

**Using Datto RMM?** Start with the [check without a token](#datto-rmm). Skip the generic job below.

This is how a fleet moves from the tool it has today. The tool runs a job on each PC, and the job runs `install-agent.ps1` as `SYSTEM`. The lab stand-in tested both 32-bit and 64-bit jobs with nobody signed in. Check how your tool handles secrets before using it.

1. Give the job three files: the package, `install-agent.ps1` and `write-input.ps1`.
2. Give the token to the tool as **a variable that its jobs get as an environment variable,** marked as secret or masked if the tool can do that. If your OwnRMM sites differ, use a variable for each site.
3. The job is one line. It names the variable, and does not contain the token:

   ```bat
   powershell.exe -NoProfile -NonInteractive -File install-agent.ps1 -Package .\ownrmm-agent-x64.msi -Sha256 <the package's SHA-256> -ServerHost agent.example.com -TrustLine ownrmm-trust-v1.<the rest of the line> -TokenVariable OwnRMMToken
   ```

   **Never write `%OwnRMMToken%` or `$env:OwnRMMToken` into the job.** The first would put the token on a command line.
4. Let the job end with the script's exit code. Give it at least 10 minutes: if another installation is running on the PC, the script waits up to 5 for it.
5. Try it on one PC, then on a few, then on all. Run it again with a new token for every PC that answers 2.
6. When all are there: revoke the token in the console, and delete the variable in the tool.

**What this does not hide.** The tool knows the token, and whoever administers the tool can read it. So can an administrator of the PC while the job runs. Some tools write the variables of a job into a log when you turn on their detailed logging: leave that off while you deploy. The token's short life and its number of uses are what limits all this.

### Datto RMM

**Check without a token.** On 2026-12-31, a [Quick Job on one Windows 11 Pro lab VM](windows-lab-matrix.md#48-datto-rmm-policy-check) ran as LocalSystem. Windows PowerShell refused to load the verified script under [Restricted](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1). No MSI ran. Datto installation, enrollment and token handling remain unverified.

1. Confirm one recoverable lab PC and a protected attachment directory. Keep [extended logging off](https://rmm.datto.com/help/en/Content/Troubleshooting/Agent/KB360021830471.htm) throughout. It can expose even masked variables.
2. Create a separate **Scripts** component in **Batch** with a 900-second timeout. Attach only the verified `install-agent.ps1`. Supply no credentials, MSI or input. Select no global, site or component variables.
3. Check the account, effective policy and attached file in the [job's working directory](https://rmm.datto.com/help/en/Content/3NEWUI/Automation/Components/Scripting.htm). Run this as a Quick Job on that PC. An interactive administrator's policy can differ.

   ```bat
   whoami /user
   powershell.exe -NoProfile -NonInteractive -Command "Get-ExecutionPolicy"
   powershell.exe -NoProfile -NonInteractive -Command "Get-FileHash -Algorithm SHA256 -LiteralPath .\install-agent.ps1 | Format-List Hash"
   ```

4. **Stop without creating a token** on any error, missing output, an account other than LocalSystem (`S-1-5-18`), a hash different from the verified list, or any policy or application control that blocks the files. **Restricted permits the policy query but blocks script files.** Leave protections in force. Do not use the policy override in the `0.3.0` script help.
5. Only where policy permits the verified scripts, run the following probe in the same component after confirming the attachment is unchanged. Keep all variables unselected.

   ```bat
   powershell.exe -NoProfile -NonInteractive -File install-agent.ps1
   exit %ERRORLEVEL%
   ```

Expect a failed job with `NOT INSTALLED: -ServerHost is a host name in lower case, without https:// and without a port.` This shows that the script reached argument validation before writing input. Stop on any other result. A failed job alone proves nothing about enrollment. Exit 2 requires an installation and a server refusal.

**Installation job for an approved lab test only.** Keep the diagnostic separate. Before the owner creates a short-lived, one-use site token, complete the [lab checks](windows-lab-matrix.md#48-datto-rmm-policy-check) for recovery, automation exclusions and logging. Verify all files and confirm that both scripts, the MSI and the agent are allowed. Check the destination and independent trust line. Rule out a global variable named `OwnRMMToken`.

1. Have the owner set the [site variable](https://rmm.datto.com/help/en/Content/3NEWUI/Sites/CreateASite.htm) `OwnRMMToken` on the isolated lab site and tick **Masked**.
2. Make a [component](https://rmm.datto.com/help/en/Content/3NEWUI/Automation/Components/CreateAComponent.htm) of the category **Scripts**, language **Batch**, add the three files to it, and select `OwnRMMToken` under **Variables: Global & Site**. Only variables that are selected there reach the PC.
3. The script is two lines, because Datto runs it [in the folder with the attached files](https://rmm.datto.com/help/en/Content/3NEWUI/Automation/Components/Scripting.htm):

   ```bat
   powershell.exe -NoProfile -NonInteractive -File install-agent.ps1 -Package .\ownrmm-agent-x64.msi -Sha256 <the package's SHA-256> -ServerHost agent.example.com -TrustLine ownrmm-trust-v1.<the rest of the line> -TokenVariable OwnRMMToken
   exit %ERRORLEVEL%
   ```

4. Set the component's timeout to 900 seconds. A post-condition for the text `INSTALLED, BUT` in **StdErr** marks the PCs that are not connected.
5. Run as **LocalSystem** on that one PC only. First use a deliberately expired or revoked token. Require installation, explicit refusal, no identity and exit 2 before the owner supplies a fresh token for the same job. Require exit 0 and verify the identity, connection and trust. Check both runs for disclosure. Stop on any disclosure and preserve the evidence.
6. Confirm exhaustion or revocation of each token and remove the temporary variable. Leave the Datto agent in place.

## A domain

[Group Policy](../installer/windows/msi/README.md#group-policy) has the steps. In the lab the client enrolled after two restarts. An upgrade through the policy took one.

## A token that has run out

A PC that was installed with a token that no longer counts has the agent, which runs and is refused. Nothing repairs that by itself. The cure is the same line again, with a new token, on that PC or as a job. Group Policy does not do it for you (Q-175).

## When Windows or an antivirus blocks it

These are [observations from 2026-12-25](windows-lab-matrix.md#26-mass-deployment-p44) with an unsigned Windows package. Reputation and policy can change.

| Who | What it says | When |
| --- | --- | --- |
| Microsoft Edge | "ownrmm-agent-x64.msi isn't commonly downloaded", then "Microsoft Defender SmartScreen couldn't verify if this file is safe", with "Publisher: Unknown" | During the lab download |
| SmartScreen | "Windows protected your PC", with "Publisher: Unknown publisher" | When somebody double-clicks a file that was downloaded. A job, Group Policy and the line above do not ask it |
| Microsoft Defender Antivirus | Nothing, on Windows 10 and 11 on 2026-12-25 | |
| Smart App Control (Windows 11) | Nothing about this build when it was turned on. It asks Microsoft about each program, and where Microsoft does not know, it wants a signature. **It can block the next build** | When a program starts |

Do not install by double-click. It names no server, so setup refuses it.

An unknown publisher warning cannot establish safety. Check the signed list or lab build evidence again and follow your organization’s policy. Stop if a protection blocks the file.

**If something says that the file is harmful, or removes it, stop:**

1. Install it nowhere else, and stop the job or the policy.
2. Write down the SHA-256, the exact name of the detection, the product with its version, and the time. For Defender: `Get-MpThreatDetection` and `Get-MpThreat`.
3. Compare the SHA-256. **If it is not the right one, treat it as an attack,** on every PC that has the file: somebody has changed it on its way.
4. If it is the right one, report it to the project ([SECURITY.md](../SECURITY.md)), and to the antivirus vendor for investigation. A matching hash alone cannot establish a false positive. Microsoft takes files [here](https://learn.microsoft.com/en-us/defender-xdr/submission-guide), from somebody who signs in. Submit only an unmodified public file you are authorized to share. Never send enrollment input, private builds or logs.
5. Wait for their answer, or for another build. Try that one on a PC that does not matter first.

**Turn no protection off, and make no exclusion for OwnRMM,** neither for the file, nor for its folder, nor for its process. The agent never does so itself (DF-4). An exclusion would cover whatever somebody else puts there later, and the agent runs as `SYSTEM`.

- **Smart App Control has no exception for a single program** ([Microsoft](https://support.microsoft.com/en-us/windows/smart-app-control-frequently-asked-questions-285ea03d-fa88-4d56-882e-6698afdb7003)). If it blocks the agent on a PC, OwnRMM does not run there. It can also block an update alone: then the agent keeps its version, goes on working, and reports `not_allowed`. An App Control policy or AppLocker can do the same, and there an administrator can allow the new version.
- **If your organisation allows programs by a list** (App Control for Business, AppLocker), a rule for this package's and this program's SHA-256 is the narrow way. Each new version needs a new one. There is no publisher that a rule could name.
