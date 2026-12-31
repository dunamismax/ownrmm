#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs the agent's package on this PC and says whether the server has accepted it: for one PC, or as a job of
    another management tool on many (PK-33 to PK-37).

.DESCRIPTION
    Before supplying a token, verify this script, write-input.ps1 and the MSI against the independently authenticated
    release list. Confirm that existing policy permits both scripts, the package and the agent. Stop on a block or
    uncertainty. Do not change policy or retry refused content another way.

    Checks the package's SHA-256, writes the protected input with write-input.ps1, which lies beside this script, and runs
    Windows Installer. The same command works on every PC: one that is enrolled keeps its identity, and one whose token had
    run out is repaired with the new one. It does not move a PC to another server. It works in 32-bit Windows PowerShell too, and as LocalSystem.

    It asks for the enrollment token, or takes one line from standard input. A job names the environment variable that has
    it. The token is never an argument.

    Exit codes: 0 installed, and the server has accepted this PC. 1 not installed; the reason is printed, and the input is
    deleted again. 2 installed, but the server refused the token: run it again with a new one. 3 installed, but there is
    no connection to the server yet. The agent goes on trying.

.PARAMETER Package
    The package, for this PC's processor.

.PARAMETER Sha256
    The SHA-256 of this package from the verified release list.

.PARAMETER ServerHost
    The server's agent host name, in lower case, without https:// and without a port.

.PARAMETER TrustLine
    See write-input.ps1. This or -AllowUnsignedScripts has to be there.

.PARAMETER TokenVariable
    The name of the environment variable with the token, for a job.

.EXAMPLE
    powershell.exe -NoProfile -File .\install-agent.ps1 -Package .\ownrmm-agent-x64.msi -Sha256 <64 characters> -ServerHost agent.example.com -TrustLine ownrmm-trust-v1.<the rest of the line>
#>
param(
    [string]$Package, [string]$Sha256, [string]$ServerHost,
    [string]$TrustLine, [switch]$AllowUnsignedScripts,
    [string]$TokenVariable, [string]$ServerProxy, [string]$ServerPins,
    [ValidateRange(0, 600)][int]$WaitSeconds = 60
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$installed = $false
trap {
    if ($installed) { [Console]::Error.WriteLine("INSTALLED, BUT NOT CONNECTED YET, as far as this script can tell: $($_.Exception.Message)"); exit 3 }
    [Console]::Error.WriteLine("NOT INSTALLED: $($_.Exception.Message)"); exit 1
}

foreach ($given in @($PSBoundParameters.Values) + $args) {
    if ("$given" -match 'ownrmm-enroll-v1') { throw 'An argument has an enrollment token in it. Command lines are written to logs: revoke that token and make a new one. Nothing was done.' }
}
# It is not repeated: it could be a secret.
if ($args.Count) { throw 'There is an argument that this script does not know. Nothing was done.' }
if ($ServerHost -cnotmatch '\A[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\z') { throw '-ServerHost is a host name in lower case, without https:// and without a port.' }
if ($Sha256 -notmatch '\A[0-9A-Fa-f]{64}\z') { throw '-Sha256 is the SHA-256 of the package: 64 characters, 0 to 9 and a to f.' }
foreach ($v in $Package, $ServerProxy, $ServerPins) { if ($v -match '["\r\n]') { throw 'A setting cannot have a quotation mark or a line break in it.' } }
if (-not $Package) { throw '-Package is missing.' }
$Package = (Resolve-Path -LiteralPath $Package).ProviderPath
$writeInput = "$PSScriptRoot\write-input.ps1"
if (-not [System.IO.File]::Exists($writeInput)) { throw 'write-input.ps1 has to lie beside this script.' }

function Get-Reason([DateTime]$Since, [bool]$Failed) {
    # What the agent's setup and Windows Installer say. Neither ever holds the token (PK-23). After a failure only errors and
    # warnings count: setup may have said that it was done before a later step failed.
    $when = $Since.ToUniversalTime().ToString('o')
    $bad = ' and (Level = 1 or Level = 2 or Level = 3)'
    try {
        foreach ($source in 'OwnRMM', 'MsiInstaller') {
            $query = "*[System[Provider[@Name='$source'] and TimeCreated[@SystemTime >= '$when']$(if ($Failed -or $source -eq 'MsiInstaller') { $bad })]]"
            foreach ($e in @(Get-WinEvent -LogName Application -FilterXPath $query -Oldest -ErrorAction SilentlyContinue)) {
                "  $source, event $($e.Id): $(if ($e.Message) { $e.Message.Trim() } else { @($e.Properties | ForEach-Object { $_.Value }) -join ' ' })"
            }
        }
    } catch { '  The event log could not be read. Look into the Application log, sources OwnRMM and MsiInstaller.' }
}

$state = [Environment]::GetFolderPath('CommonApplicationData') + '\OwnRMM'
$log = "$state\logs\agent.log"
# A package that is installed already takes no settings (PK-11). So the token would go to the server of the first time, and
# this script would call that one's answer a success.
# Windows' own list of the products with this package's upgrade code: also true if only the service is missing.
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
$there = $machine.OpenSubKey('SYSTEM\CurrentControlSet\Services\OwnRMMAgent') -or $machine.OpenSubKey('SOFTWARE\Classes\Installer\UpgradeCodes\AA0FC07899596264093F6BE26A96726A')
if ($there -and [System.IO.File]::Exists("$state\config.json")) {
    $is = [regex]::Match([System.IO.File]::ReadAllText("$state\config.json"), '"origin_host":"([a-z0-9.-]{1,253})"').Groups[1].Value
    if ($is -cne $ServerHost) { throw "The agent on this PC is set up for another server ($is). Remove it first (msiexec /x with the package), then run this again." }
}

# Held open, so that nobody can change, move or replace what was compared until Windows Installer has ended (PK-34).
$held = [System.IO.FileStream]::new($Package, 'Open', 'Read', 'Read')
try {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $is = [BitConverter]::ToString($sha.ComputeHash($held)).Replace('-', '') } finally { $sha.Dispose() }
    if ($is -ne $Sha256) { throw "The package is not the one that was named. Its SHA-256 is $($is.ToLowerInvariant()). Do not install it before you know why." }
    'The package has the SHA-256 that was named.'

    $choice = @{ Replace = $true }
    if ($AllowUnsignedScripts) { $choice.AllowUnsignedScripts = $true }
    if ($TrustLine) { $choice.TrustLine = $TrustLine }
    if ($TokenVariable) { $choice.TokenVariable = $TokenVariable }
    $line = "/i ""$Package"" /qn SERVERHOST=$ServerHost"
    if ($ServerProxy) { $line += " SERVERPROXY=""$ServerProxy""" }
    if ($ServerPins) { $line += " SERVERPINS=""$ServerPins""" }
    $code = $null
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        & $writeInput @choice
        while ($true) {
            $start = [System.Diagnostics.ProcessStartInfo]::new("$env:SystemRoot\System32\msiexec.exe", $line)
            $start.UseShellExecute = $false
            $began = [DateTime]::UtcNow
            $length = $(if ([System.IO.File]::Exists($log)) { [System.IO.FileInfo]::new($log).Length } else { 0 })
            $run = [System.Diagnostics.Process]::Start($start)
            try { $run.WaitForExit(); $code = $run.ExitCode } finally { $run.Dispose() }
            # 1618: another installation is running.
            if ($code -ne 1618 -or $clock.Elapsed.TotalMinutes -ge 5) { break }
            [System.Threading.Thread]::Sleep(10000)
        }
    } finally {
        # Nobody comes back for the input of a job that has failed or was stopped (PK-35).
        if ($code -ne 0 -and $code -ne 3010) {
            try { & $writeInput -Remove } catch { [Console]::Error.WriteLine("THE TOKEN IS STILL ON THIS PC: $($_.Exception.Message) Delete the file, or revoke the token.") }
        }
    }
} finally { $held.Dispose() }
$installed = $code -eq 0 -or $code -eq 3010
"Windows Installer answered $code."
Get-Reason $began (-not $installed)
if (-not $installed) { [Console]::Error.WriteLine('NOT INSTALLED: the reason is above.'); exit 1 }

# What the agent has written down since its last start in this installation. Only the names of its events are looked at.
# What an older one wrote before setup stopped it does not count.
$clock = [System.Diagnostics.Stopwatch]::StartNew()
while ($true) {
    $saw = @{}
    $started = $false
    try {
        $stream = [System.IO.FileStream]::new($log, 'Open', 'Read', 'ReadWrite, Delete')
        try {
            # A shorter file is a new one.
            if ($stream.Length -ge $length) { [void]$stream.Seek($length, 'Begin') }
            $reader = [System.IO.StreamReader]::new($stream)
            while ($null -ne ($text = $reader.ReadLine())) {
                $m = [regex]::Match($text, '\A\{"ts_ms":\d{1,16},"event":"([a-z_]{1,40})"(?:,"cause":"([a-z_]{1,40})")?')
                if (-not $m.Success) { continue }
                if ($m.Groups[1].Value -eq 'store_loaded') { $started = $true; $saw.Clear() }
                if ($started) { $saw[$m.Groups[1].Value] = $m.Groups[2].Value }
            }
        } finally { $stream.Dispose() }
    } catch { $null = $_ }
    if ($saw.ContainsKey('channel_authenticated')) { 'INSTALLED: the server has accepted this PC.'; exit 0 }
    if ($saw.ContainsKey('enrollment_refused')) { [Console]::Error.WriteLine('INSTALLED, BUT NOT ENROLLED: the server refused the enrollment token. It has run out, was used up or was revoked. Make a new one and run this again.'); exit 2 }
    if ($clock.Elapsed.TotalSeconds -ge $WaitSeconds) { break }
    [System.Threading.Thread]::Sleep(500)
}
[Console]::Error.WriteLine("INSTALLED, BUT NOT CONNECTED YET: the agent goes on trying.$(if ($saw.ContainsKey('tls_failure')) { " Its last TLS error is $($saw['tls_failure'])." })")
exit 3
