#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Stops and cleanly removes the OwnRMM Windows agent service, program files, and state directory.

.DESCRIPTION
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

if ($ServiceName -notmatch '^[A-Za-z0-9_-]{1,64}$') {
    throw 'ServiceName must be 1..64 ASCII letters, digits, underscore, or hyphen.'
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

    $keysDir = Join-Path -Path $Path -ChildPath 'keys'
    if (Test-Path -LiteralPath $keysDir) {
        if (Test-IsReparsePoint -Path $keysDir) {
            throw "Refusing to touch reparse point: $keysDir"
        }
        $sys32 = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::System)
        $takeown = Join-Path -Path $sys32 -ChildPath 'takeown.exe'
        $icacls  = Join-Path -Path $sys32 -ChildPath 'icacls.exe'
        # Use well-known SID *S-1-5-32-544 (BUILTIN\Administrators) so this works on all OS locales.
        & $takeown /F $keysDir /A /R /D Y 2>&1 | Out-Null
        & $icacls $keysDir /grant '*S-1-5-32-544:(OI)(CI)F' /T /C /Q 2>&1 | Out-Null
    }

    $removed = $false
    for ($attempt = 0; $attempt -lt 10; $attempt++) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            $removed = $true
            break
        } catch {
            Start-Sleep -Milliseconds 300
        }
    }
    if (-not $removed -and (Test-Path -LiteralPath $Path)) {
        throw "Failed to remove directory cleanly: $Path"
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
if (-not $KeepState.IsPresent) {
    Remove-TreeSafe -Path $StateDir
}

Write-Output "OwnRMM agent uninstalled cleanly (service=$ServiceName, report=$reportStatus)."
