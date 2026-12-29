#Requires -Version 5.1
<#
.SYNOPSIS
    Checks a finished package of build.ps1 against the rules it has to keep (P4.4b1, PK-1 to PK-19).

.DESCRIPTION
    Reads the package as it is and shares no list with build.ps1. A table, an action or a property that is not named here
    is a failure, so that nothing is added to what runs as LocalSystem without a change in two places.

.PARAMETER Exe
    The program that must be in the package.

.PARAMETER SelfTest
    Also changes copies of the package, one fault in each, and fails unless every fault is found.

.PARAMETER Microsoft
    Also runs Microsoft's own consistency rules (ICE) from the Windows SDK that is installed. Fails if there is none.
#>
param(
    [Parameter(Mandatory = $true)][string]$Package,
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][ValidateSet('x64', 'arm64')][string]$Architecture,
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Notices = '',
    [switch]$SelfTest,
    [switch]$Microsoft
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not ('OwnRMMSetup.Database' -as [type])) { Add-Type -Path "$PSScriptRoot\Msi.cs" }
$Package = (Resolve-Path -LiteralPath $Package).ProviderPath
$Exe = (Resolve-Path -LiteralPath $Exe).ProviderPath
if ([string]::IsNullOrWhiteSpace($Notices)) {
    $Notices = Join-Path (Split-Path $Exe) 'ownrmm-agent.THIRD-PARTY-NOTICES.txt'
}
$Notices = (Resolve-Path -LiteralPath $Notices).ProviderPath
$work = Join-Path ([System.IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
$image = (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash.ToLowerInvariant()
$noticesHash = (Get-FileHash -LiteralPath $Notices -Algorithm SHA256).Hash.ToLowerInvariant()

$tables = '_Validation AdvtExecuteSequence AppSearch Component CustomAction Directory Feature FeatureComponents File InstallExecuteSequence InstallUISequence LaunchCondition Media MsiFileHash Property RegLocator Registry ServiceControl ServiceInstall Signature Upgrade'
$removing = 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE'
$repairing = 'Installed AND REMOVE<>"ALL"'
$ours = "--image $image --version $Version"
# Name | type | source | target | condition. What may run as LocalSystem, and with which words.
$actions = @(
    'NeverRestart|51|REBOOT|ReallySuppress|'
    'KeepRollback|51|PROMPTROLLBACKCOST|F|'
    'ForgetOlder|51|OLDERFOUND|[Nothing]|'
    'ForgetNewer|51|NEWERFOUND|[Nothing]|'
    'AlwaysReplace|51|REINSTALLMODE|amus|'
    'AllAgain|51|REINSTALL|ALL|Installed AND NOT REINSTALL AND NOT REMOVE'
    'StopBoth|19||*|REMOVE AND REINSTALL'
    'StopNoRollback|19||*|RollbackDisabled'
    'StopNewer|19||*|NEWERFOUND'
    "SetRemovalProgram|51|RemovalProgram|[ProgramFiles64Folder]OwnRMM\removal\ownrmm-agent.exe|$removing"
    "SetCommandProgram|51|CommandProgram|[System64Folder]cmd.exe|$removing"
    'UndoRemoval|3346|agent|msi undo-removal --before-stop 1|Installed'
    "PrepareRemoval|3154|agent|msi prepare-removal|$removing"
    "MakeRoomEarly|3346|agent|msi make-room --image $image|OLDERFOUND"
    "DropRepairSchedule|3346|agent|msi drop-repair-schedule --image $image|$repairing"
    "MakeRoom|3346|agent|msi make-room --image $image|OLDERFOUND OR ($repairing)"
    "UndoConfigure|3346|agent|msi undo --stop 1 --older ""[OLDERFOUND]"" --image $image|NOT Installed"
    "UndoRepair|3346|agent|msi undo --stop 0 --older """" --image $image|$repairing"
    'Start|3090|agent|msi start|REMOVE<>"ALL"'
    "Configure|3090|agent|msi configure --repair 0 --older ""[OLDERFOUND]"" --server ""[SERVERHOST]"" --proxy ""[SERVERPROXY]"" --pins ""[SERVERPINS]"" --input ""[ENROLLFILE]"" $ours|NOT Installed"
    "ConfigureRepair|3090|agent|msi configure --repair 1 --older """" --server """" --proxy """" --pins """" --input """" $ours|$repairing"
    'Commit|3666|agent|msi commit --input "[ENROLLFILE]"|NOT Installed'
    "CommitRepair|3666|agent|msi commit --input """"|$repairing"
    "FinishRemoval|3698|RemovalProgram|msi finish-removal --user ""[UserSID]""|$removing"
    ('DeleteRemovalProgram|3698|CommandProgram|/d /e:on /c cd /d "[ProgramFiles64Folder]" && for /l %i in (1,1,15) do @(for /l %j in (1,1,60) do @if exist OwnRMM\removal del /f /q OwnRMM\removal\ownrmm-agent.exe & rd OwnRMM\removal) & rd OwnRMM & if exist OwnRMM [System64Folder]ping.exe -n 2 127.0.0.1|' + $removing)
)
# Each has to come before the next.
$order = 'NeverRestart KeepRollback ForgetOlder ForgetNewer AlwaysReplace AllAgain StopBoth CostInitialize CostFinalize InstallValidate StopNoRollback SetRemovalProgram SetCommandProgram InstallInitialize FindRelatedProducts StopNewer RemoveExistingProducts StopServices UndoRemoval PrepareRemoval DeleteServices RemoveFiles MakeRoomEarly DropRepairSchedule InstallFiles MakeRoom InstallServices UndoConfigure UndoRepair Configure ConfigureRepair PublishProduct Start Commit CommitRepair FinishRemoval DeleteRemovalProgram InstallFinalize'

function Find-Faults([string]$Path) {
    $faults = New-Object System.Collections.Generic.List[string]
    function Want($Got, $Expected, [string]$What) { if ("$Got" -cne "$Expected") { $faults.Add("${What}: '$Got', not '$Expected'") } }
    $db = New-Object OwnRMMSetup.Database $Path, ([OwnRMMSetup.Database]::ReadOnly)
    try {
        # One array for each row, so that one row is not taken for a list of values.
        function Get-Rows([string]$Sql) { foreach ($row in $db.Rows($Sql)) { , $row } }
        Want ((Get-Rows 'SELECT `Name` FROM `_Tables`' | ForEach-Object { $_[0] } | Sort-Object) -join ' ') (($tables.Split(' ') | Sort-Object) -join ' ') 'tables'

        $p = @{}
        foreach ($r in @(Get-Rows 'SELECT `Property`, `Value` FROM `Property`')) { $p[$r[0]] = $r[1] }
        Want (($p.Keys | Sort-Object) -join ' ') 'ALLUSERS ARPNOMODIFY ARPURLINFOABOUT Manufacturer MSIRESTARTMANAGERCONTROL ProductCode ProductLanguage ProductName ProductVersion SecureCustomProperties UpgradeCode' 'properties'
        Want $p.UpgradeCode '{870CF0AA-9599-4626-90F3-B62EA66927A6}' 'upgrade code'
        Want $p.ProductVersion $Version 'product version'
        Want $p.ALLUSERS '1' 'ALLUSERS'
        Want $p.MSIRESTARTMANAGERCONTROL 'DisableShutdown' 'restart manager'
        Want $p.SecureCustomProperties 'WINDOWSBUILDNUMBER' 'properties a user may pass on'

        # What runs, and when.
        $sequence = @{}; $condition = @{}
        foreach ($r in @(Get-Rows 'SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence`')) { $sequence[$r[0]] = [int]$r[2]; $condition[$r[0]] = $r[1] }
        $wanted = @{}
        foreach ($a in $actions) { $wanted[$a.Split('|')[0]] = $a }
        $found = @(Get-Rows 'SELECT `Action`, `Type`, `Source`, `Target` FROM `CustomAction`')
        Want (($found | ForEach-Object { $_[0] } | Sort-Object) -join ' ') (($wanted.Keys | Sort-Object) -join ' ') 'actions'
        foreach ($r in $found) {
            if (-not $wanted.ContainsKey($r[0])) { continue }
            $w = $wanted[$r[0]].Split('|')
            for ($i = 1; $i -lt 4; $i++) { if ($w[$i] -ne '*') { Want $r[$i] $w[$i] "action $($r[0])" } }
            Want $condition[$r[0]] $w[4] "condition of $($r[0])"
        }
        Want $condition.DeleteServices 'NOT UPGRADINGPRODUCTCODE' 'condition of DeleteServices'
        foreach ($name in $sequence.Keys) {
            if ($condition[$name] -and $name -ne 'DeleteServices' -and -not $wanted.ContainsKey($name)) { $faults.Add("$name has a condition") }
        }
        $last = 0
        foreach ($name in $order.Split(' ')) {
            if (-not $sequence.ContainsKey($name) -or $sequence[$name] -le $last) { $faults.Add("$name is missing or out of order") } else { $last = $sequence[$name] }
        }
        foreach ($table in 'InstallUISequence', 'AdvtExecuteSequence') {
            foreach ($r in @(Get-Rows "SELECT ``Action`` FROM ``$table``")) { if ($wanted.ContainsKey($r[0])) { $faults.Add("$table runs $($r[0])") } }
        }

        # Two files (agent + notices), one place, one service.
        $wantFiles = "agent|Agent|OWNRMM~1.EXE|ownrmm-agent.exe|$((Get-Item -LiteralPath $Exe).Length)|512;notices|Notices|THIRD-~1.TXT|THIRD-PARTY-NOTICES.txt|$((Get-Item -LiteralPath $Notices).Length)|512"
        Want ((Get-Rows 'SELECT `File`, `Component_`, `FileName`, `FileSize`, `Attributes` FROM `File`' | ForEach-Object { $_ -join '|' } | Sort-Object) -join ';') $wantFiles 'files'
        Want ((Get-Rows 'SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`' | ForEach-Object { $_ -join '|' } | Sort-Object) -join ';') 'InstallDir|ProgramFiles64Folder|OwnRMM;ProgramFiles64Folder|TARGETDIR|.;TARGETDIR||SourceDir' 'directories'
        $wantComponents = 'Agent|{EA3A3C9F-0BA6-48A6-9326-3D8DB3FD7DD5}|InstallDir|256||agent;Notices|{4E9B6C1D-7F2A-4D83-A1C5-8B2E94F0D3A7}|InstallDir|256||notices'
        Want ((Get-Rows 'SELECT `Component`, `ComponentId`, `Directory_`, `Attributes`, `Condition`, `KeyPath` FROM `Component`' | ForEach-Object { $_ -join '|' } | Sort-Object) -join ';') $wantComponents 'components'
        $wantHashes = "agent $([OwnRMMSetup.Database]::HashOf($Exe) -join ' ');notices $([OwnRMMSetup.Database]::HashOf($Notices) -join ' ')"
        Want ((Get-Rows 'SELECT `File_`, `HashPart1`, `HashPart2`, `HashPart3`, `HashPart4` FROM `MsiFileHash`' | ForEach-Object { $_ -join ' ' } | Sort-Object) -join ';') $wantHashes 'file hash'
        Want ((Get-Rows 'SELECT `DiskId`, `LastSequence`, `Cabinet` FROM `Media`' | ForEach-Object { $_ -join '|' }) -join ';') '1|2|#agent.cab' 'media'
        Want ((Get-Rows 'SELECT `Name`, `ServiceType`, `StartType`, `ErrorControl`, `Dependencies`, `StartName`, `Password`, `Arguments` FROM `ServiceInstall`' | ForEach-Object { $_ -join '|' }) -join ';') 'OwnRMMAgent|16|2|32769||||service' 'service'
        Want ((Get-Rows 'SELECT `Name`, `Event`, `Arguments`, `Wait` FROM `ServiceControl`' | ForEach-Object { $_ -join '|' }) -join ';') 'OwnRMMAgent|162||1' 'service control'
        foreach ($r in @(Get-Rows 'SELECT `Root`, `Key` FROM `Registry`')) { Want ($r -join '|') '2|SYSTEM\CurrentControlSet\Services\EventLog\Application\OwnRMM' 'registry key' }
        Want ((Get-Rows 'SELECT `UpgradeCode`, `VersionMin`, `VersionMax`, `Attributes`, `Remove`, `ActionProperty` FROM `Upgrade`' | ForEach-Object { $_ -join '|' } | Sort-Object) -join ';') "$($p.UpgradeCode)|0.0.0|$Version|768||OLDERFOUND;$($p.UpgradeCode)|$Version||2||NEWERFOUND" 'upgrades'

        # No table names the input, and nothing could have put a token into the package.
        foreach ($table in $tables.Split(' ')) {
            foreach ($r in @(Get-Rows "SELECT * FROM ``$table``")) {
                $line = $r -join '|'
                if ($line -match 'ownrmm-(enroll|trust)-v1') { $faults.Add("$table holds a token or a trust text") }
                if ($line -match 'enroll\.input') { $faults.Add("$table names the input") }
            }
        }

        # Every row that names a row of another table finds it.
        foreach ($r in @(Get-Rows 'SELECT `Table`, `Column`, `KeyTable` FROM `_Validation`')) {
            if (-not $r[2] -or $r[0] -eq '_Validation') { continue }
            $known = @()
            foreach ($t in $r[2].Split(';')) { $known += @(Get-Rows "SELECT * FROM ``$t``" | ForEach-Object { $_[0] }) }
            foreach ($v in @(Get-Rows "SELECT ``$($r[1])`` FROM ``$($r[0])``")) { if ($v[0] -and $known -cnotcontains $v[0]) { $faults.Add("$($r[0]).$($r[1]) names $($v[0]), which is nowhere") } }
        }

        Want $db.Summary(7) "$(@{ x64 = 'x64'; arm64 = 'Arm64' }[$Architecture]);1033" 'platform'
        Want $db.Summary(14) '500' 'Windows Installer version'
        Want $db.Summary(15) '2' 'source type'
        Want ("$($db.Summary(11))$($db.Summary(12))$($db.Summary(13))") '' 'times'

        # The program and notices inside are the ones that were given.
        Want ((Get-Rows 'SELECT `Name` FROM `_Streams`' | ForEach-Object { $_[0] } | Where-Object { $_ -notmatch 'SummaryInformation$|DigitalSignature' }) -join ' ') 'agent.cab' 'streams'
        $cab = Join-Path $work "$([Guid]::NewGuid().ToString('N')).cab"
        $cabinet = $db.Stream('SELECT `Data` FROM `_Streams` WHERE `Name` = ''agent.cab''')
        # [MS-CAB] 2.1: the number of files in the cabinet is at offset 28.
        Want "$([BitConverter]::ToUInt16($cabinet, 28))" '2' 'cabinet file count'
        [System.IO.File]::WriteAllBytes($cab, $cabinet)
        $null = New-Item -ItemType Directory -Path "$cab.d"
        & "$env:SystemRoot\System32\expand.exe" $cab '-F:*' "$cab.d" | Out-Null
        $inside = @(Get-ChildItem -LiteralPath "$cab.d" -Force | Sort-Object Name)
        Want (($inside | ForEach-Object { $_.Name }) -join ' ') 'agent notices' 'cabinet entries'
        if ($inside.Count -eq 2) {
            Want (Get-FileHash -LiteralPath (Join-Path "$cab.d" 'agent')).Hash.ToLowerInvariant() $image 'program in the cabinet'
            Want (Get-FileHash -LiteralPath (Join-Path "$cab.d" 'notices')).Hash.ToLowerInvariant() $noticesHash 'notices in the cabinet'
        }
    } catch { $faults.Add("it could not be read: $($_.Exception.Message)") } finally { $db.Dispose() }
    return , $faults.ToArray()
}

try {
    $faults = Find-Faults $Package
    foreach ($f in $faults) { Write-Output "FAULT: $f" }
    $failed = $faults.Count -gt 0
    if (-not $failed) { Write-Output "The package keeps its rules: $Version, $Architecture, program $image." }

    if ($SelfTest -and -not $failed) {
        $mutations = [ordered]@{
            'an action that runs something else' = 'UPDATE `CustomAction` SET `Target` = ''service'' WHERE `Action` = ''Configure'''
            'a repair that takes a property' = 'UPDATE `CustomAction` SET `Target` = ''msi commit --input "[ENROLLFILE]"'' WHERE `Action` = ''CommitRepair'''
            'a start that a user can skip' = 'UPDATE `InstallExecuteSequence` SET `Condition` = ''NOT REMOVE'' WHERE `Action` = ''Start'''
            'a removal that is a reinstall as well' = 'DELETE FROM `InstallExecuteSequence` WHERE `Action` = ''StopBoth'''
            'a commit action that can fail' = 'UPDATE `CustomAction` SET `Type` = 3602 WHERE `Action` = ''Commit'''
            'one more action' = 'INSERT INTO `CustomAction` (`Action`, `Type`, `Source`, `Target`) VALUES (''More'', 3090, ''agent'', ''probe'')'
            'a rollback that comes too late' = 'UPDATE `InstallExecuteSequence` SET `Sequence` = 5825 WHERE `Action` = ''UndoConfigure'''
            'an undo-removal that runs after StopServices rollback' = 'UPDATE `InstallExecuteSequence` SET `Sequence` = 1850 WHERE `Action` = ''UndoRemoval'''
            'an undo-removal that runs before DeleteServices rollback' = 'UPDATE `InstallExecuteSequence` SET `Sequence` = 2050 WHERE `Action` = ''UndoRemoval'''
            'a repair schedule drop missing' = 'DELETE FROM `InstallExecuteSequence` WHERE `Action` = ''DropRepairSchedule'''
            'a repair schedule drop that runs after InstallFiles' = 'UPDATE `InstallExecuteSequence` SET `Sequence` = 4002 WHERE `Action` = ''DropRepairSchedule'''
            'a way back that is not made free' = 'UPDATE `InstallExecuteSequence` SET `Sequence` = 3997 WHERE `Action` = ''MakeRoom'''
            'a start that comes too early' = 'UPDATE `InstallExecuteSequence` SET `Sequence` = 5900 WHERE `Action` = ''Start'''
            'a removal that also runs in an upgrade' = 'UPDATE `InstallExecuteSequence` SET `Condition` = ''REMOVE="ALL"'' WHERE `Action` = ''FinishRemoval'''
            'a service that an upgrade deletes' = 'UPDATE `InstallExecuteSequence` SET `Condition` = '''' WHERE `Action` = ''DeleteServices'''
            'a table that deletes files' = 'CREATE TABLE `RemoveFile` (`FileKey` CHAR(72) NOT NULL PRIMARY KEY `FileKey`)'
            'a server that is built in' = 'INSERT INTO `Property` (`Property`, `Value`) VALUES (''SERVERHOST'', ''agent.example.com'')'
            'a token that is built in' = 'UPDATE `Property` SET `Value` = ''ownrmm-enroll-v1.x'' WHERE `Property` = ''ProductName'''
            'another account for the service' = 'UPDATE `ServiceInstall` SET `StartName` = ''.\user'''
            'another folder' = 'UPDATE `Directory` SET `DefaultDir` = ''Other'' WHERE `Directory` = ''InstallDir'''
            'a downgrade that is let through' = 'DELETE FROM `Upgrade` WHERE `ActionProperty` = ''NEWERFOUND'''
            'an install without rollback' = 'DELETE FROM `InstallExecuteSequence` WHERE `Action` = ''StopNoRollback'''
            'a user who chooses the server' = 'UPDATE `Property` SET `Value` = ''SERVERHOST;WINDOWSBUILDNUMBER'' WHERE `Property` = ''SecureCustomProperties'''
            'a removal that runs what is in ProgramData' = 'UPDATE `CustomAction` SET `Target` = ''[CommonAppDataFolder]OwnRMM\removal\ownrmm-agent.exe'' WHERE `Action` = ''SetRemovalProgram'''
            'a row that names nothing' = 'UPDATE `Component` SET `KeyPath` = ''gone'''
            'missing third-party notices file' = 'DELETE FROM `File` WHERE `File` = ''notices'''
        }
        foreach ($name in $mutations.Keys) {
            $copy = Join-Path $work "$([Guid]::NewGuid().ToString('N')).msi"
            Copy-Item -LiteralPath $Package -Destination $copy
            $db = New-Object OwnRMMSetup.Database $copy, ([OwnRMMSetup.Database]::Change)
            try { $db.Run($mutations[$name], @()); $db.Commit() } finally { $db.Dispose() }
            if ((Find-Faults $copy).Count -eq 0) { $failed = $true; Write-Output "FAULT: the check does not see $name" }
        }
        $origExe = $Exe; $right = $image
        $Exe = "$env:SystemRoot\System32\cmd.exe"; $image = (Get-FileHash -LiteralPath $Exe).Hash.ToLowerInvariant()
        if ((Find-Faults $Package) -notcontains "program in the cabinet: '$right', not '$image'") { $failed = $true; Write-Output 'FAULT: the check does not see another program' }
        $Exe = $origExe; $image = $right
        $origNotices = $Notices; $rightNotices = $noticesHash
        $Notices = "$env:SystemRoot\System32\cmd.exe"; $noticesHash = (Get-FileHash -LiteralPath $Notices).Hash.ToLowerInvariant()
        if ((Find-Faults $Package) -notcontains "notices in the cabinet: '$rightNotices', not '$noticesHash'") { $failed = $true; Write-Output 'FAULT: the check does not see another notices file' }
        $Notices = $origNotices; $noticesHash = $rightNotices
        Write-Output "Self-test: $($mutations.Count + 2) faults tried."
    }

    if ($Microsoft) {
        # The SDK's own validation package. Unpacking it installs nothing.
        $kit = @(Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x86\MsiVal2-x86_en-us.msi" -ErrorAction SilentlyContinue | Sort-Object { [version]$_.Directory.Parent.Name })
        if (-not $kit) { throw 'No Windows SDK with MsiVal2 is installed.' }
        $p = Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList '/a', "`"$($kit[-1].FullName)`"", '/qn', "TARGETDIR=`"$work\ice`"" -Wait -PassThru
        if ($p.ExitCode) { throw "Unpacking MsiVal2 ended with $($p.ExitCode)." }
        $cub = (Get-ChildItem "$work\ice" -Recurse -Filter darice.cub)[0].FullName
        Copy-Item -LiteralPath $Package -Destination "$work\ice.msi"
        $ran = $null
        $said = [OwnRMMSetup.Database]::Validate("$work\ice.msi", $cub, [ref]$ran)
        # Findings that are meant, word for word, so that the same rule still finds anything else.
        $meant = @(
            # A rebuilt package of the same version replaces the one that is there (PK-17).
            , @('ICE61', 'This product should remove only older versions of itself*')
            # That list is what a standard user may pass on. The package looks for other versions itself, in the sequence
            # that runs elevated, and wants no answer from outside (PK-6).
            , @('ICE61', 'Upgrade.ActionProperty OLDERFOUND must be added to the SecureCustomProperties property.')
            , @('ICE61', 'Upgrade.ActionProperty NEWERFOUND must be added to the SecureCustomProperties property.')
            # InstallInitialize undoes an installation that was cut off and may bring an old product back. So the search
            # comes after it, which Microsoft's page on RemoveExistingProducts allows (PK-17).
            , @('ICE27', '''FindRelatedProducts'' Action in InstallExecuteSequence table in wrong place*')
            , @('ICE63', 'Some action falls between InstallInitialize and RemoveExistingProducts.')
        )
        $count = 0
        foreach ($line in $said) {
            $rule, $type, $text = $line.Split("`t")[0..2]
            if ($type -eq '3') { continue }
            if ($meant | Where-Object { $_[0] -eq $rule -and $text -like $_[1] }) { Write-Output "  meant: $rule $text"; continue }
            $count++; Write-Output "FAULT: $rule ($(@{ '0' = 'did not run'; '1' = 'error'; '2' = 'warning' }[$type])) $text"
        }
        # The same rules have to see a fault, or silence means nothing.
        $broken = "$work\broken.msi"
        Copy-Item -LiteralPath $Package -Destination $broken
        $db = New-Object OwnRMMSetup.Database $broken, ([OwnRMMSetup.Database]::Change)
        try { $db.Run('UPDATE `Component` SET `KeyPath` = ''gone''', @()); $db.Commit() } finally { $db.Dispose() }
        $seen = @([OwnRMMSetup.Database]::Validate($broken, $cub, [ref]$null) | Where-Object { $_ -match '^ICE\d+\t1\t' })
        if (-not $seen -or $ran.Count -lt 100) { $count++; Write-Output "FAULT: the rules did not see a fault ($($ran.Count) ran)" }
        Write-Output "Microsoft's rules: $($ran.Count) ran, $count findings."
        if ($count) { $failed = $true }
    }
} finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
if ($failed) { exit 1 }
