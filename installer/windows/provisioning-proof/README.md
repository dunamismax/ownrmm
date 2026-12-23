# Proof: what Windows Installer writes down

Shows whether a Windows Installer package can be given an enrollment input without exposing it (`P4.4a`, Q-49). It uses random markers, never a token, and enrolls nothing.

`prove.ps1` builds small packages, installs each in one way, and searches the machine for that case's marker while the installation is held open, after it ends, after a repair and after removal. Then it compares what it found with what the case must show. It exits with 1 if anything differs, or if there was something it could not read.

| Kind of case | What must be true |
| --- | --- |
| `control-*` | The package leaks on purpose, and the search finds the marker in every place the case names. Otherwise a clean result means nothing. |
| `property-*` | The input is an installer property, hidden as well as Windows Installer allows. The case names the places where it still shows. |
| `product-*` | With `-Package` only: the real package of [../msi](../msi/README.md), with a marker inside a token that is well formed and unknown to every server. The same rule as in the next row. |
| `reference-*`, `fixed-*` | The installer gets the name of a protected file, or nothing at all. The marker is only in that file and in the installing service's own protected copy, and standard users can read neither. |

## Run it

It turns on command-line auditing, PowerShell logging and transcripts, and installer logging, turns Windows Update off, and installs packages as `LocalSystem`. **Run it only on a disposable machine**, as an administrator, in Windows PowerShell 5.1:

```powershell
$env:OWNRMM_PROOF_MACHINE = '1'
.\prove.ps1
```

`-Package path-to.msi` adds the ten cases with the agent's own package. `-WholeVolume` adds a last search of every file on the system volume, from a shadow copy. It checks the change journal's list, which the rest of the search depends on. It takes much longer, because Defender scans each file as it is opened, so CI leaves it out. `-Only` takes names or patterns: for work on the proof itself, and for CI's agent builds, which run a few cases with the package they have just made. Results go to `C:\OwnRMMProof\results.json`, which names places and never holds a marker.

`property-dialog` and `reference-window` need a signed-in user's session, because Windows Installer shows no window in session 0. Without one they are reported as not run.

## What it searches

- **Files.** The change journal lists every file touched since the case began, and each one that still exists is read: installer logs, `C:\Windows\Installer`, `C:\Config.Msi`, temporary directories, transcripts and everything else. A file that a program holds open is read from a shadow copy. Compound files (packages, transforms, install scripts) are also read stream by stream.
- **The registry.** Every key under `HKLM` and `HKU` written since the case began, and all of them at the end.
- **Event logs.** Every log that can be read, including the Security log with command-line auditing on.
- **Process arguments,** while the installation is held open.

It looks for the marker as single-byte text, UTF-16 and Base64 of either, in upper and lower case. It tests itself on each encoding before it starts.

**It does not see** text inside compressed data (a compressed cabinet, a crash dump), free space on the disk, the page file (it holds memory, also the proof's own), or a file that was made and deleted between two searches.

## Files

| File | Purpose |
| --- | --- |
| `prove.ps1` | The cases, the packages' tables and the verdicts |
| `Packages.cs` | Writes a package or a transform with Windows' own `msi.dll`, and runs an installation |
| `Search.cs` | The search |
| `Payload.cs` | The program the packages run as `LocalSystem`. It stands in for the agent |
| `write-input.ps1` | Writes the protected file from standard input, without a trace in PowerShell's own logs |

No installer toolset is used, so nothing needs a licence or its terms accepted.
