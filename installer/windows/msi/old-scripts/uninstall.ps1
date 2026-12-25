#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Stops and cleanly removes the OwnRMM Windows agent service, program files, and state directory.

.DESCRIPTION
    KEPT FOR TESTS ONLY. It installed and removed the agent until the package took over (P4.4). lifecycle.ps1 uses it to
    make a PC that has such an agent, because the package has to take one over. It refuses to run without
    OWNRMM_PROOF_MACHINE=1. Install with the package: ../README.md.

    Captures the invoking Windows user account, reports the authenticated pre-removal frame to the
    OwnRMM server with a bounded receipt wait (handling offline or missing-receipt cases cleanly
    without hanging removal), stops and deletes the OwnRMMAgent Windows service, waits for the
    service process to exit, and removes C:\Program Files\OwnRMM and (unless -KeepState is
    specified) C:\ProgramData\OwnRMM including the SYSTEM-only DPAPI keys directory without
    following reparse points.

    Compatible with Windows PowerShell 5.1 (does not require PowerShell 7).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$InstallDir = 'C:\Program Files\OwnRMM',

    [Parameter(Mandatory = $false)]
    [string]$StateDir = 'C:\ProgramData\OwnRMM',

    [Parameter(Mandatory = $false)]
    [string]$ServiceName = 'OwnRMMAgent',

    [Parameter(Mandatory = $false)]
    [ValidateRange(1000, 30000)]
    [int]$ReceiptTimeoutMs = 10000,

    [Parameter(Mandatory = $false)]
    [switch]$SkipReport,

    [Parameter(Mandatory = $false)]
    [switch]$KeepState
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:OWNRMM_PROOF_MACHINE -ne '1') { throw 'This script is kept for tests only. Install, repair and remove the agent with its package (msiexec).' }

if ($ServiceName -notmatch '^[A-Za-z0-9_-]{1,64}$') {
    throw 'ServiceName must be 1..64 ASCII letters, digits, underscore, or hyphen.'
}

# The agent may be replacing its own program. Its recovery service would take what happens here for a failed update (PK-26).
# An entry without its program is only waiting for its deletion.
$recovery = if ($ServiceName -eq 'OwnRMMAgent') { 'OwnRMMRecovery' } else { "${ServiceName}Recovery" }
if ($null -ne (Get-Service -Name $recovery -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath "$($InstallDir.TrimEnd('\')) Update\recovery.exe")) {
    throw "An update of the agent is not over ('$recovery' is there). Wait until 'ownrmm-agent.exe updates show' names no open update, and try again. In a quarantine, install the agent's package (msiexec /i)."
}

# Windows would go on listing a package whose files this script has deleted.
$installer = New-Object -ComObject WindowsInstaller.Installer
$packages = @($installer.GetType().InvokeMember('RelatedProducts', 'GetProperty', $null, $installer, @('{870CF0AA-9599-4626-90F3-B62EA66927A6}')))
if ($packages.Count) {
    throw "This agent was installed by the OwnRMM package. Remove it with: msiexec /x $($packages[0]) /qn"
}

function Test-IsReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Remove-TreeSafe {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return
    }
    if (Test-IsReparsePoint -Path $Path) {
        throw "Refusing to remove reparse point: $Path"
    }

    # Check immediate children for reparse points before reclaiming ownership/ACLs.
    try {
        foreach ($child in Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue) {
            if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing to traverse reparse point inside $Path : $($child.FullName)"
            }
        }
    } catch [System.UnauthorizedAccessException] {
        # Expected for SYSTEM-only keys\ directory before ownership reclamation below.
    }

    # The folder of the keys lets only SYSTEM in. Nothing but that one folder gets another owner or list: with /R and /T,
    # takeown and icacls would follow a link, and change a file that also has a name somewhere else.
    $keysDir = Join-Path -Path $Path -ChildPath 'keys'
    if (Test-Path -LiteralPath $keysDir) {
        if (Test-IsReparsePoint -Path $keysDir) {
            throw "Refusing to touch reparse point: $keysDir"
        }
        # In Windows PowerShell 5.1 a program's error output would end the script otherwise.
        $ErrorActionPreference = 'Continue'
        $sys32 = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::System)
        # Use well-known SID *S-1-5-32-544 (BUILTIN\Administrators) so this works on all OS locales.
        & (Join-Path -Path $sys32 -ChildPath 'takeown.exe') /F $keysDir /A 2>&1 | Out-Null
        & (Join-Path -Path $sys32 -ChildPath 'icacls.exe') $keysDir /grant '*S-1-5-32-544:(OI)(CI)F' /Q 2>&1 | Out-Null
        $ErrorActionPreference = 'Stop'
    }

    # Only SYSTEM can open the keys, and the script of a job that was cut off. Whoever has full control of a folder may
    # delete the files in it all the same, but Remove-Item opens them first and is refused. A test over SSH does not show
    # it: Windows turns on the privilege to restore files there, and not in an administrator's prompt.
    $folders = @($keysDir) + @(Get-ChildItem -LiteralPath (Join-Path -Path $Path -ChildPath 'jobs') -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    foreach ($folder in $folders) {
        if ((-not (Test-Path -LiteralPath $folder)) -or (Test-IsReparsePoint -Path $folder)) {
            continue
        }
        foreach ($file in Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction SilentlyContinue) {
            # What cannot be deleted here is reported below.
            try { [System.IO.File]::Delete($file.FullName) } catch { $null = $_ }
        }
    }

    $removed = $false
    $why = ''
    for ($attempt = 0; $attempt -lt 10; $attempt++) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            $removed = $true
            break
        } catch {
            $why = $_.Exception.Message
            Start-Sleep -Milliseconds 300
        }
    }
    if (-not $removed -and (Test-Path -LiteralPath $Path)) {
        throw "Failed to remove directory cleanly: $Path ($why)"
    }
}

$exePath = Join-Path -Path $InstallDir -ChildPath 'ownrmm-agent.exe'
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$reportStatus = 'skipped'

if ($null -ne $svc) {
    $handledByExe = $false
    if ((Test-Path -LiteralPath $exePath -PathType Leaf) -and (-not (Test-IsReparsePoint -Path $exePath))) {
        $uninstallArgs = @(
            'uninstall',
            '--service-name', $ServiceName,
            '--state-dir', $StateDir,
            '--mechanism', 'script',
            '--receipt-timeout-ms', $ReceiptTimeoutMs.ToString()
        )
        if ($SkipReport.IsPresent) {
            $uninstallArgs += '--skip-report'
        }
        try {
            $exeOutput = & $exePath @uninstallArgs 2>$null
            if ($LASTEXITCODE -eq 0) {
                $handledByExe = $true
                $statusLine = ($exeOutput | Select-Object -Last 1)
                if ($null -ne $statusLine -and (-not [string]::IsNullOrWhiteSpace([string]$statusLine))) {
                    $reportStatus = ([string]$statusLine).Trim()
                }
            }
        } catch {
            # Fall back to direct SCM stop/delete below so offline or broken installs still remove cleanly.
        }
    }

    if (-not $handledByExe) {
        if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            try {
                Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            } catch {}
        }
        $sys32 = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::System)
        $scExe = Join-Path -Path $sys32 -ChildPath 'sc.exe'
        & $scExe delete $ServiceName 2>&1 | Out-Null
    }

    # Wait up to 15 seconds for SCM and the agent executable process to release handles.
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    while ([DateTime]::UtcNow -lt $deadline) {
        $still = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        $procs = Get-Process -Name 'ownrmm-agent' -ErrorAction SilentlyContinue
        if ($null -eq $still -and $null -eq $procs) {
            break
        }
        Start-Sleep -Milliseconds 250
    }
}

Remove-TreeSafe -Path $InstallDir
# What the agent's last update has left (PK-27).
Remove-TreeSafe -Path "$($InstallDir.TrimEnd('\')) Update"
if (-not $KeepState.IsPresent) {
    # Any user can make a folder of that name once ours is gone, and deleting in it could delete anything (PK-9). A folder
    # of ours has a value whose hash is in the registry.
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $key = $machine.OpenSubKey('SOFTWARE\OwnRMM Folders', $true)
    $name = $StateDir.TrimEnd('\').ToLowerInvariant()
    $record = if ($null -ne $key) { $key.GetValue($name) } else { $null }
    $aside = $null
    if (Test-Path -LiteralPath $StateDir) {
        if ($null -eq $record) {
            throw "$StateDir was not made by OwnRMM, or by an agent from before it kept a record. Nothing in it was deleted. Check what is in it, and delete it."
        }
        # The record goes first, so that it never fits a folder that lies about under another name.
        $key.DeleteValue($name, $false)
        # It is moved to a name that nobody can guess, and looked at there. So nobody can change it for a link to something
        # else between the look and the end. It cannot be moved while something has a file in it open.
        $aside = "$StateDir.$([Guid]::NewGuid().ToString('N'))"
        for ($attempt = 0; (Test-Path -LiteralPath $StateDir) -and -not (Test-Path -LiteralPath $aside); $attempt++) {
            try { [System.IO.Directory]::Move($StateDir, $aside) } catch {
                if ($attempt -ge 25) {
                    $key.SetValue($name, $record)
                    throw "$StateDir is in use. Wait a minute and run this again."
                }
                Start-Sleep -Milliseconds 300
            }
        }
        if (Test-Path -LiteralPath $aside) {
            $proof = Join-Path -Path $aside -ChildPath 'folder.id'
            $ours = (-not (Test-IsReparsePoint -Path $aside)) -and (Test-Path -LiteralPath $proof -PathType Leaf) -and ((Get-FileHash -LiteralPath $proof -Algorithm SHA256).Hash -eq $record)
            if (-not $ours) {
                [System.IO.Directory]::Move($aside, $StateDir)
                throw "$StateDir was not made by OwnRMM, so nothing in it was deleted. Check what is in it, and delete it."
            }
        }
    }
    if ($null -ne $key) {
        $key.DeleteValue($name, $false)
        $left = $key.ValueCount
        $key.Dispose()
        if ($left -eq 0) { $machine.DeleteSubKey('SOFTWARE\OwnRMM Folders', $false) }
    }
    if ($aside) { Remove-TreeSafe -Path $aside }
}

Write-Output "OwnRMM agent uninstalled cleanly (service=$ServiceName, report=$reportStatus)."
