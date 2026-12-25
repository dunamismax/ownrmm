#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Searches a machine for the markers of a Group Policy trial, which goes over several restarts and two machines (P4.4b2).

.DESCRIPTION
    prove.ps1 holds an installation and searches in one run. Group Policy installs while the PC starts, so here each search
    is a run of its own. README.md, "Group Policy", has the whole trial.

    -Start turns up what the machine records, as prove.ps1 does, and remembers where the change journal is. The markers
    come on standard input, one "name marker" on each line, so that no log has them. The
    token's is named "token", and those of the planted leaks "control-...". They are kept encrypted for this
    machine. After that every run searches what has changed since the start: files, registry and process arguments. -Events
    adds the event logs, and -WholeVolume every file of the system volume.

    It prints each place with a marker, and never a marker. It ends with 1 if the marker named "token" is anywhere but in
    the input, in the service's copy or in -TokenFile, if a standard user may read it there, if something could not be read,
    or if -Events finds no trace of a marker named "control-...".

.PARAMETER TokenFile
    On the server: the file that has the token by design.

.PARAMETER Stage
    A name for this search, for the output.
#>
param([switch]$Start, [string]$Stage = 'now', [switch]$Events, [switch]$WholeVolume, [string]$TokenFile, [string]$Work = 'C:\OwnRMMProof')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:OWNRMM_PROOF_MACHINE -ne '1') { throw 'This changes the machine. Set OWNRMM_PROOF_MACHINE=1 on a disposable machine to go on.' }
$parameters = New-Object System.CodeDom.Compiler.CompilerParameters
$parameters.CompilerOptions = '/unsafe /optimize'
$parameters.GenerateInMemory = $true
$parameters.ReferencedAssemblies.AddRange(@('System.dll', 'System.Core.dll', 'System.Management.dll'))
Add-Type -CompilerParameters $parameters -Path "$PSScriptRoot\Search.cs"
Add-Type -AssemblyName System.Security

if ($Start) {
    if (Test-Path -LiteralPath $Work) { throw "$Work is there already. Start from a clean machine." }
    $null = New-Item -ItemType Directory -Path $Work, "$Work\source", "$Work\transcripts"
    $lines = @([Console]::In.ReadToEnd() -split '\r?\n' | Where-Object { $_ })
    # The verdict goes by these names.
    if (-not ($lines -match '^token ') -or -not ($lines -match '^control-\S+ ')) { throw 'Standard input needs one marker named token and at least one named control-...' }
    $secret = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::ASCII.GetBytes($lines -join "`n"), $null, 'LocalMachine')
    function Set-Policy([string]$Key, [string]$Name, $Value, [string]$Type = 'DWord') {
        if (-not (Test-Path -LiteralPath $Key)) { $null = New-Item -Path $Key -Force }
        Set-ItemProperty -LiteralPath $Key -Name $Name -Value $Value -Type $Type
    }
    # {0CCE922B-69AE-11D9-BED3-505054503030} is "Process Creation" in every language of Windows.
    auditpol.exe /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
    if ($LASTEXITCODE) { throw 'auditpol failed.' }
    $policies = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows'
    Set-Policy 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
    Set-Policy "$policies\Installer" 'Logging' 'voicewarmupx' 'String'
    Set-Policy "$policies\PowerShell\Transcription" 'EnableTranscripting' 1
    Set-Policy "$policies\PowerShell\Transcription" 'EnableInvocationHeader' 1
    Set-Policy "$policies\PowerShell\Transcription" 'OutputDirectory' "$Work\transcripts" 'String'
    Set-Policy "$policies\PowerShell\ScriptBlockLogging" 'EnableScriptBlockLogging' 1
    Set-Policy "$policies\PowerShell\ModuleLogging" 'EnableModuleLogging' 1
    Set-Policy "$policies\PowerShell\ModuleLogging\ModuleNames" '*' '*' 'String'
    # What the parts of Group Policy write down, turned up too: gpsvc.log and appmgmt.log in C:\Windows\debug\usermode.
    $null = New-Item -ItemType Directory -Path "$env:SystemRoot\debug\usermode" -Force
    Set-Policy 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Diagnostics' 'GPSvcDebugLevel' 0x30002
    Set-Policy 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Diagnostics' 'AppMgmtDebugLevel' 0x9b
    foreach ($service in 'wuauserv', 'UsoSvc') {
        Set-Service -Name $service -StartupType Disabled -ErrorAction SilentlyContinue
        Stop-Service -Name $service -Force -NoWait -ErrorAction SilentlyContinue
    }
    [OwnRMMProof.Search]::Prepare()
    [OwnRMMProof.Search]::StartJournal()
    [OwnRMMProof.Search]::SelfTest("$Work\source")
    $state = @{ position = [OwnRMMProof.Search]::JournalPosition(); since = [DateTime]::UtcNow.ToString('o'); markers = [Convert]::ToBase64String($secret) }
    [IO.File]::WriteAllText("$Work\source\state.json", ($state | ConvertTo-Json))
    "Started with $($lines.Count) markers. The search finds them in every encoding."
    exit 0
}

$state = Get-Content -LiteralPath "$Work\source\state.json" -Raw | ConvertFrom-Json
$plain = [Text.Encoding]::ASCII.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($state.markers), $null, 'LocalMachine'))
foreach ($line in $plain -split "`n") { $name, $marker = $line -split ' '; [OwnRMMProof.Markers]::Adopt($name, $marker) }
[OwnRMMProof.Search]::Prepare()
$since = [DateTime]::Parse($state.since, [Globalization.CultureInfo]::InvariantCulture, 'RoundtripKind')
$found = @([OwnRMMProof.Search]::Arguments())
$found += @([OwnRMMProof.Search]::Files([OwnRMMProof.Search]::ChangedSince($state.position)))
$found += @([OwnRMMProof.Search]::Registry($(if ($Events) { [DateTime]::MinValue } else { $since })))
if ($Events) { $found += @([OwnRMMProof.Search]::Events($since)) }
if ($WholeVolume) { $found += @([OwnRMMProof.Search]::Volume()) }
$places = @($found | ForEach-Object { "$($_.Case) | $($_.Kind) | $($_.Where)$(if ($_.UserReadable) { ' | standard users may read it' })" } | Sort-Object -Unique)
$unread = @([OwnRMMProof.Search]::Unread | Select-Object -Unique)
Write-Output "== $Stage, ${env:COMPUTERNAME}: $($places.Count) places, $([OwnRMMProof.Search]::FilesRead) files, $([OwnRMMProof.Search]::ValuesRead) values, $([OwnRMMProof.Search]::EventsRead) events in $([OwnRMMProof.Search]::LogsRead) logs, $([OwnRMMProof.Search]::VolumeFiles) files of the volume"
$places
foreach ($u in $unread) { "NOT READ: $u" }
$product = "$env:ProgramData\OwnRMM"
$meant = @("$product\enroll.input", "$product\enroll.token", "$product\setup-undo\enroll.token") + @($TokenFile | Where-Object { $_ })
$wrong = @($found | Where-Object { $_.Case -eq 'token' -and ($_.Kind -ne 'file' -or $_.Where -notin $meant -or $_.UserReadable) }).Count + $unread.Count
if ($Events) { foreach ($line in $plain -split "`n") { $name = ($line -split ' ')[0]; if ($name -like 'control-*' -and $name -notin $found.Case) { "NOT CAUGHT: $name"; $wrong++ } } }
"== $Stage, ${env:COMPUTERNAME}: $(if ($wrong) { "$wrong WRONG" } else { 'ok' })"
if ($wrong) { exit 1 }
