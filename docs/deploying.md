# Deploying the agent

How an administrator brings the agent onto Windows PCs: one PC, many PCs through a management tool that is already there, or a domain through Group Policy. The package itself, its properties and its events are in [its own guide](../installer/windows/msi/README.md).

> **Lab machines only.** There is no release yet. A PC in signed-script mode runs only what an operator has signed, but it is [not yet safe from a server that was taken over](signing.md).

| You have | Use | The token comes from | Tried in the lab |
| --- | --- | --- | --- |
| One PC in front of you | [One line of PowerShell](#one-pc) | The keyboard | Windows 10 and 11 |
| Another management tool on the PCs | [Its own job](#another-management-tool) | A variable of that tool | Windows 10 and 11, with a stand-in for the tool |
| A domain | [Group Policy](../installer/windows/msi/README.md#group-policy) | A file on a share that only those PCs can read | A domain of two machines |

## What you need

- **The package for the PC's processor,** `ownrmm-agent-x64.msi`, with `install-agent.ps1` and `write-input.ps1` beside it. The same package works with every OwnRMM server. Do not rename it: Windows Installer looks for the old name when it repairs.
- **An enrollment token** of the site the PCs belong to, from **Sites & tokens** in the console. It is the only secret here. Give it a short life and as many uses as there are PCs. Revoke it when you are done.
- **The tenant's trust line,** from whoever holds the root key ([signing.md](signing.md)), **never from the server**. It decides who can run code on the PC. `-AllowUnsignedScripts` goes without: then whoever controls the server can run anything there.

## Check the package first

**The package is not code-signed,** and neither is the program in it (D-22). Windows cannot tell you who made it. Its SHA-256 is all you have, so check it once, before the first PC, on a PC you trust:

```powershell
Get-FileHash .\ownrmm-agent-x64.msi, .\install-agent.ps1, .\write-input.ps1
```

**Compare it with a sum from another place than the file.** A list that lies beside the package proves nothing by itself, because whoever changed one could change the other. What counts is who has signed the list.

### From the first release on: a signed list

Beside the files lie `SHA256SUMS`, the list of their sums, and `SHA256SUMS.sig`. The owner of the project signs the list with an Ed25519 release key kept off every server, CI runner and repository ([how](release-signing.md)). `ssh-keygen` checks it. That program comes with Windows 10, 11 and Server 2019 and is signed by Microsoft, so you need nothing of ours for this. It has to be of version 8.1 or later (`ssh -V`); the PCs that we tried with current updates had 9.5. If it is missing, it is Windows' optional feature **OpenSSH Client**. One check on one PC is enough for all.

1. Write the project's keys into the file `ownrmm-keys.txt` in your own user folder (`%USERPROFILE%`), once, and keep it. **Not into the folder with the download:** what lies there comes from whoever made the download. One line is one key:

   ```text
   ownrmm-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID9PA39CO/kJDG8Bz1d1f7xo8aalk36gQ/+7X+ohenZ0
   ownrmm-release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGjSAiVKBFMnKz+/V04s/iZg7ZdeFKjjaUxlzBoex7Ok
   ```

   Take these lines from this page at GitHub, not from a file beside the package, and compare them with another place where the project shows them (such as the Codeberg mirror). **Look at this page again before each check,** and take out any key that it no longer shows: whoever has stolen a key can sign a false list, and your file would still call it good.
2. In the folder with the files, in PowerShell. Type the first line as it stands, with the whole path: a download can bring a false `ssh-keygen` of its own, and `cmd` would take that one. It is a line for `cmd` because PowerShell changes the bytes of what it hands on:

   ```powershell
   cmd /c "%SystemRoot%\System32\OpenSSH\ssh-keygen.exe -Y verify -f ""%USERPROFILE%\ownrmm-keys.txt"" -I ownrmm-release -n ownrmm.v1.release-files -s SHA256SUMS.sig < SHA256SUMS"
   Get-Content SHA256SUMS -TotalCount 1
   Get-Content SHA256SUMS | Select-Object -Skip 1 | ForEach-Object { $sum, $name = $_ -split '  '; if (-not (Test-Path $name)) { "not here   $name" } elseif ((Get-FileHash $name).Hash -eq $sum) { "same       $name" } else { "DIFFERENT  $name" } }
   ```

3. **All three have to be right:**
   - The first line of the answer is `Good "ownrmm.v1.release-files" signature for ownrmm-release`. If it says anything else, such as `Could not verify signature`, or nothing, stop. Install nothing.
   - The second line has the version that you want, like `# OwnRMM 1.4.0`. An old list with old packages is genuine too.
   - The package and both scripts are `same`. A file that you did not download is `not here`. **What the list does not name was signed by nobody.**

### Until then: the log of the build

Take the sums from the log of the CI run that built the package, step **Build the installer package and check it**, on the project's page at GitHub. Take a run that passed as a whole, and look at its commit.

**That shows a change after the build, and no more.** Whoever controls the project's CI or its account at GitHub controls the package and the log. If you do not want to trust them, [build the package yourself](../installer/windows/msi/README.md#build) from the source that you have read.

`install-agent.ps1` then compares the package again on every PC with the sum you give it, and installs nothing else. It cannot check itself or `write-input.ps1`. So only administrators may be able to change the place where the three files are. That holds for every way on this page, and for the folder that you download into.

## One PC

In Windows PowerShell **as an administrator,** in the folder with the files:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\install-agent.ps1 -Package .\ownrmm-agent-x64.msi -Sha256 <the package's SHA-256> -ServerHost agent.example.com -TrustLine ownrmm-trust-v1.<the rest of the line>
```

It asks for the token and shows stars. **Never put the token into the line:** PowerShell keeps a history of what you type, and Windows can log every command line. The script refuses one that it finds there.

`-ExecutionPolicy Bypass` counts for this one process. Without it Windows does not start a script that was downloaded. Microsoft calls the execution policy [no security boundary](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies). One that your domain sets is stronger than this switch and stays in force. If yours allows only signed scripts, sign the two scripts with your own organisation's certificate after you have read them.

### What the script answers

| Exit code | Last line | What to do |
| --- | --- | --- |
| 0 | `INSTALLED: the server has accepted this PC.` | Nothing |
| 1 | `NOT INSTALLED: …` | The reason is printed. Correct it and run the line again. The script has deleted the token from the PC, or says that it could not |
| 2 | `INSTALLED, BUT NOT ENROLLED: …` | The token has run out, was used up or was revoked. Make a new one and run the same line |
| 3 | `INSTALLED, BUT NOT CONNECTED YET: …` | The agent goes on trying. Look at the name of the server, DNS, and whether the PC may reach it on port 443. If the name was wrong, remove the agent first (`msiexec /x ownrmm-agent-x64.msi /qn`): the line does not move a PC to another server |

**The same line works on every PC.** One that is enrolled keeps its identity, and the token is erased unused. A newer package is installed over the old one. A proxy or pins are taken by a first installation and by a newer package, not by the one that is there already.

## Another management tool

This is how a fleet moves from the tool it has today. The tool runs a job on each PC, and the job runs `install-agent.ps1` as `SYSTEM`. It does not matter whether the tool is 32-bit, whether anybody is signed in, or whether the tool keeps the output: the token is never in it.

1. Give the job three files: the package, `install-agent.ps1` and `write-input.ps1`.
2. Give the token to the tool as **a variable that its jobs get as an environment variable,** marked as secret or masked if the tool can do that. If your OwnRMM sites differ, use a variable for each site.
3. The job is one line. It names the variable, and does not contain the token:

   ```bat
   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File install-agent.ps1 -Package .\ownrmm-agent-x64.msi -Sha256 <the package's SHA-256> -ServerHost agent.example.com -TrustLine ownrmm-trust-v1.<the rest of the line> -TokenVariable OwnRMMToken
   ```

   **Never write `%OwnRMMToken%` or `$env:OwnRMMToken` into the job.** The first would put the token on a command line.
4. Let the job end with the script's exit code. Give it at least 10 minutes: if another installation is running on the PC, the script waits up to 5 for it.
5. Try it on one PC, then on a few, then on all. Run it again with a new token for every PC that answers 2.
6. When all are there: revoke the token in the console, and delete the variable in the tool.

**What this does not hide.** The tool knows the token, and whoever administers the tool can read it. So can an administrator of the PC while the job runs. Some tools write the variables of a job into a log when you turn on their detailed logging: leave that off while you deploy. The token's short life and its number of uses are what limits all this.

### Datto RMM

**Not tried yet.** These steps are from Datto's public help, read on 2026-12-25. Only the stand-in was tried, which does what those pages describe.

1. Make the token a [site variable](https://rmm.datto.com/help/en/Content/3NEWUI/Sites/CreateASite.htm) named `OwnRMMToken` on each Datto site that you move, and tick **Masked**. The job on a PC gets the value of its own site. Make no global variable of that name. A PC of a site without it gets no token then, and the script stops with 1.
2. Make a [component](https://rmm.datto.com/help/en/Content/3NEWUI/Automation/Components/CreateAComponent.htm) of the category **Scripts**, language **Batch**, add the three files to it, and select `OwnRMMToken` under **Variables: Global & Site**. Only variables that are selected there reach the PC.
3. The script is two lines, because Datto runs it [in the folder with the attached files](https://rmm.datto.com/help/en/Content/3NEWUI/Automation/Components/Scripting.htm):

   ```bat
   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File install-agent.ps1 -Package .\ownrmm-agent-x64.msi -Sha256 <the package's SHA-256> -ServerHost agent.example.com -TrustLine ownrmm-trust-v1.<the rest of the line> -TokenVariable OwnRMMToken
   exit %ERRORLEVEL%
   ```

4. Set the component's timeout to 900 seconds. A post-condition for the text `INSTALLED, BUT` in **StdErr** marks the PCs that are not connected.
5. Run it as a job in the **LocalSystem** account, which is Datto's default.
6. **Leave Datto's extended logging off.** Datto writes that masked variables then stand in clear text [in the log file](https://rmm.datto.com/help/en/Content/Troubleshooting/Agent/KB360021830471.htm).

Leave Datto's agent on the PCs until OwnRMM shows them all as online.

## A domain

[Group Policy](../installer/windows/msi/README.md#group-policy) has the steps. A PC has the agent after two restarts. A newer version goes out through the policy's own list of upgrades, and takes one.

## A token that has run out

A PC that was installed with a token that no longer counts has the agent, which runs and is refused. Nothing repairs that by itself. The cure is the same line again, with a new token, on that PC or as a job. Group Policy does not do it for you (Q-175).

## When Windows or an antivirus blocks it

**What to expect,** because nobody has signed these files:

| Who | What it says | When |
| --- | --- | --- |
| Microsoft Edge | "ownrmm-agent-x64.msi isn't commonly downloaded", then "Microsoft Defender SmartScreen couldn't verify if this file is safe", with "Publisher: Unknown" | At every download |
| SmartScreen | "Windows protected your PC", with "Publisher: Unknown publisher" | When somebody double-clicks a file that was downloaded. A job, Group Policy and the line above do not ask it |
| Microsoft Defender Antivirus | Nothing, on Windows 10 and 11 on 2026-12-25 | |
| Smart App Control (Windows 11) | Nothing about this build when it was turned on. It asks Microsoft about each program, and where Microsoft does not know, it wants a signature. **It can block the next build** | When a program starts |

Do not install by double-click. It names no server, so setup refuses it.

A warning that the file is unknown is true: it says nothing about good or bad. **Compare the SHA-256 again, and go on only if it is the right one.** In Edge that is **Keep**, then the arrow beside **Delete**, then **Keep anyway**.

**If something says that the file is harmful, or removes it, stop:**

1. Install it nowhere else, and stop the job or the policy.
2. Write down the SHA-256, the exact name of the detection, the product with its version, and the time. For Defender: `Get-MpThreatDetection` and `Get-MpThreat`.
3. Compare the SHA-256. **If it is not the right one, treat it as an attack,** on every PC that has the file: somebody has changed it on its way.
4. If it is the right one, report it to the project ([SECURITY.md](../SECURITY.md)), and to the maker of the antivirus as a wrong detection. Microsoft takes files [here](https://learn.microsoft.com/en-us/defender-xdr/submission-guide), from somebody who signs in. The file holds no secret of yours: neither the server's name nor the token is in it.
5. Wait for their answer, or for another build. Try that one on a PC that does not matter first.

**Turn no protection off, and make no exclusion for OwnRMM,** neither for the file, nor for its folder, nor for its process. The agent never does so itself (DF-4). An exclusion would cover whatever somebody else puts there later, and the agent runs as `SYSTEM`.

- **Smart App Control has no exception for a single program** ([Microsoft](https://support.microsoft.com/en-us/windows/smart-app-control-frequently-asked-questions-285ea03d-fa88-4d56-882e-6698afdb7003)). If it blocks the agent on a PC, OwnRMM does not run there. It can also block an update alone: then the agent keeps its version, goes on working, and reports `not_allowed`. An App Control policy or AppLocker can do the same, and there an administrator can allow the new version.
- **If your organisation allows programs by a list** (App Control for Business, AppLocker), a rule for this package's and this program's SHA-256 is the narrow way. Each new version needs a new one. There is no publisher that a rule could name.
