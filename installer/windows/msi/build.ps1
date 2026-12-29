#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the OwnRMM agent's Windows Installer package from a finished ownrmm-agent.exe (P4.4b1, PK-1, PK-2).

.DESCRIPTION
    Uses only what Windows has: msi.dll and makecab.exe. The same program, version and architecture give the same package.
    Run check.ps1 on the result. To sign, sign the program first, then build, then sign the package.

.PARAMETER Exe
    The program for the package's architecture.

.PARAMETER Version
    The program's own version, three numbers. The program refuses to be installed from a package that says otherwise.

.PARAMETER Out
    Where to write the package. Must not exist.
#>
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [Parameter(Mandatory = $true)][ValidateSet('x64', 'arm64')][string]$Architecture,
    [Parameter(Mandatory = $true)][ValidatePattern('^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,4})$')][string]$Version,
    [Parameter(Mandatory = $true)][string]$Out,
    [string]$Notices = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$number = [version]$Version
if ($number.Major -gt 255 -or $number.Minor -gt 255 -or $number.Build -gt 65535) { throw 'Windows Installer compares versions up to 255.255.65535.' }
$Exe = (Resolve-Path -LiteralPath $Exe).ProviderPath
if ([string]::IsNullOrWhiteSpace($Notices)) {
    $Notices = Join-Path (Split-Path $Exe) 'ownrmm-agent.THIRD-PARTY-NOTICES.txt'
}
$Notices = (Resolve-Path -LiteralPath $Notices).ProviderPath
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
if (Test-Path -LiteralPath $Out) { throw "$Out is there already." }

# The processor the program is built for, from its own header.
$bytes = [System.IO.File]::ReadAllBytes($Exe)
$noticesBytes = [System.IO.File]::ReadAllBytes($Notices)
if ($noticesBytes.Length -eq 0) { throw "The notices file $Notices is empty." }
$machine = [BitConverter]::ToUInt16($bytes, [BitConverter]::ToInt32($bytes, 0x3C) + 4)
if ($machine -ne @{ x64 = 0x8664; arm64 = 0xAA64 }[$Architecture]) { throw "$Exe is not built for $Architecture." }
if (-not ('OwnRMMSetup.Database' -as [type])) { Add-Type -Path "$PSScriptRoot\Msi.cs" }

# ---- Tables ----

# One line for each column: type, name, category, then what else the _Validation table says. The types are those of
# Microsoft's own table files: s text, l text that can be translated, i a number of 2 or 4 bytes; a capital letter may be
# empty. * marks the key. https://learn.microsoft.com/en-us/windows/win32/msi/column-definition-format
$schema = [ordered]@{
    _Validation = '*s32 Table Identifier', '*s32 Column Identifier', 's4 Nullable - set=Y;N;@', 'I4 MinValue -', 'I4 MaxValue -', 'S255 KeyTable Identifier', 'I2 KeyColumn - 1..32',
    'S32 Category - set=Text;Formatted;Template;Condition;Guid;Path;Version;Language;Identifier;Binary;UpperCase;LowerCase;Filename;Paths;AnyPath;WildCardFilename;RegPath;CustomSource;Property;Cabinet;Shortcut;FormattedSDDLText;Integer;DoubleInteger;TimeDate;DefaultDir', 'S255 Set Text', 'S255 Description Text'
    AdvtExecuteSequence = '*s72 Action Identifier', 'S255 Condition Condition', 'I2 Sequence - -4..32767'
    AppSearch = '*s72 Property Identifier', '*s72 Signature_ Identifier key=RegLocator'
    Component = '*s72 Component Identifier', 'S38 ComponentId Guid', 's72 Directory_ Identifier key=Directory', 'i2 Attributes -', 'S255 Condition Condition', 'S72 KeyPath Identifier key=File;Registry'
    CustomAction = '*s72 Action Identifier', 'i2 Type - 1..32767', 'S72 Source CustomSource', 'S255 Target Formatted'
    Directory = '*s72 Directory Identifier', 'S72 Directory_Parent Identifier key=Directory', 'l255 DefaultDir DefaultDir'
    Feature = '*s38 Feature Identifier', 'S38 Feature_Parent Identifier key=Feature', 'L64 Title Text', 'L255 Description Text', 'I2 Display - 0..32767', 'i2 Level - 0..32767', 'S72 Directory_ UpperCase key=Directory', 'i2 Attributes - set=0;1;2;4;5;6;8;9;10;16;17;18;20;21;22;24;25;26;32;33;34;36;37;38;48;49;50;52;53;54'
    FeatureComponents = '*s38 Feature_ Identifier key=Feature', '*s72 Component_ Identifier key=Component'
    File = '*s72 File Identifier', 's72 Component_ Identifier key=Component', 'l255 FileName Filename', 'i4 FileSize - 0..2147483647', 'S72 Version Version key=File', 'S20 Language Language', 'I2 Attributes - 0..32767', 'i2 Sequence - 1..32767'
    InstallExecuteSequence = '*s72 Action Identifier', 'S255 Condition Condition', 'I2 Sequence - -4..32767'
    InstallUISequence = '*s72 Action Identifier', 'S255 Condition Condition', 'I2 Sequence - -4..32767'
    LaunchCondition = '*s255 Condition Condition', 'l255 Description Formatted'
    Media = '*i2 DiskId - 1..32767', 'i2 LastSequence - 0..32767', 'L64 DiskPrompt Text', 'S255 Cabinet Cabinet', 'S32 VolumeLabel Text', 'S72 Source Property'
    MsiFileHash = '*s72 File_ Identifier key=File', 'i2 Options - 0..32767', 'i4 HashPart1 -', 'i4 HashPart2 -', 'i4 HashPart3 -', 'i4 HashPart4 -'
    Property = '*s72 Property Identifier', 'l0 Value Text'
    RegLocator = '*s72 Signature_ Identifier', 'i2 Root - 0..3', 's255 Key RegPath', 'S255 Name Formatted', 'I2 Type - 0..18'
    Registry = '*s72 Registry Identifier', 'i2 Root - -1..3', 'l255 Key RegPath', 'L255 Name Formatted', 'L0 Value Formatted', 's72 Component_ Identifier key=Component'
    ServiceControl = '*s72 ServiceControl Identifier', 'l255 Name Formatted', 'i2 Event - 0..187', 'S255 Arguments Formatted', 'I2 Wait - 0..1', 's72 Component_ Identifier key=Component'
    ServiceInstall = '*s72 ServiceInstall Identifier', 's255 Name Formatted', 'L255 DisplayName Formatted', 'i4 ServiceType - -2147483647..2147483647', 'i4 StartType - 0..4', 'i4 ErrorControl - -2147483647..2147483647', 'S255 LoadOrderGroup Formatted',
    'S255 Dependencies Formatted', 'S255 StartName Formatted', 'S255 Password Formatted', 'S255 Arguments Formatted', 's72 Component_ Identifier key=Component', 'L255 Description Formatted'
    Signature = '*s72 Signature Identifier', 's255 FileName Filename', 'S20 MinVersion Text', 'S20 MaxVersion Text', 'I4 MinSize - 0..2147483647', 'I4 MaxSize - 0..2147483647', 'I4 MinDate - 0..2147483647', 'I4 MaxDate - 0..2147483647', 'S255 Languages Language'
    Upgrade = '*s38 UpgradeCode Guid', '*S20 VersionMin Text', '*S20 VersionMax Text', '*S255 Language Language', '*i4 Attributes - 0..2147483647', 'S255 Remove Formatted', 's72 ActionProperty UpperCase'
}

# ---- Rows ----

$rows = New-Object System.Collections.Generic.List[object]
function Add([string]$Table, [object[]]$Values) { $rows.Add([PSCustomObject]@{ Table = $Table; Values = $Values }) }

$image = (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash.ToLowerInvariant()
$noticesHash = (Get-FileHash -LiteralPath $Notices -Algorithm SHA256).Hash.ToLowerInvariant()
# 870CF0AA-... never changes: it is how one version finds another. Both architectures share it, so that either replaces
# the other. The agent's own removal (crates/ownrmm-agent/src/os/uninstall_actor.rs) looks for it too.
$upgrade = '{870CF0AA-9599-4626-90F3-B62EA66927A6}'
$properties = [ordered]@{
    ALLUSERS = '1'
    ARPNOMODIFY = '1'
    ARPURLINFOABOUT = 'https://ownrmm.com'
    Manufacturer = 'OwnRMM'
    # Windows reads this before any action runs, so only the table can set it.
    MSIRESTARTMANAGERCONTROL = 'DisableShutdown'
    ProductLanguage = '1033'
    ProductName = 'OwnRMM Agent'
    ProductVersion = $Version
    # What Windows passes on for a user who is not an administrator. SERVERHOST and the others are left out on purpose: a
    # user may start the installation of a package that Group Policy has announced, and must not choose the server (PK-6).
    # OLDERFOUND and NEWERFOUND are left out too: a user could name any product there, and it would be removed.
    SecureCustomProperties = 'WINDOWSBUILDNUMBER'
    UpgradeCode = $upgrade
}
foreach ($name in $properties.Keys) { Add Property @($name, $properties[$name]) }

# InstallDir is in mixed case, so that no command line can set it (PK-3).
Add Directory @('TARGETDIR', $null, 'SourceDir')
Add Directory @('ProgramFiles64Folder', 'TARGETDIR', '.')
Add Directory @('InstallDir', 'ProgramFiles64Folder', 'OwnRMM')
Add Component @('Agent', '{EA3A3C9F-0BA6-48A6-9326-3D8DB3FD7DD5}', 'InstallDir', 256, $null, 'agent')
Add Component @('Notices', '{4E9B6C1D-7F2A-4D83-A1C5-8B2E94F0D3A7}', 'InstallDir', 256, $null, 'notices')
Add Feature @('Agent', $null, 'OwnRMM Agent', 'The agent and its service', 1, 1, $null, 8)
Add FeatureComponents @('Agent', 'Agent')
Add FeatureComponents @('Agent', 'Notices')
Add File @('agent', 'Agent', 'OWNRMM~1.EXE|ownrmm-agent.exe', $bytes.Length, $null, $null, 512, 1)
Add File @('notices', 'Notices', 'THIRD-~1.TXT|THIRD-PARTY-NOTICES.txt', $noticesBytes.Length, $null, $null, 512, 2)
Add MsiFileHash (@('agent', 0) + [OwnRMMSetup.Database]::HashOf($Exe))
Add MsiFileHash (@('notices', 0) + [OwnRMMSetup.Database]::HashOf($Notices))
Add Media @(1, 2, $null, '#agent.cab', $null, $null)

# Stopped for an installation and a removal, and deleted by a removal (162). The action Start starts it. An upgrade does
# not run DeleteServices, so the service stays registered throughout (PK-17). ErrorControl: a failure to register the
# service fails the installation (32768).
Add ServiceInstall @('Agent', 'OwnRMMAgent', 'OwnRMM Agent', 16, 2, 32769, $null, $null, $null, $null, 'service', 'Agent', 'OwnRMM remote monitoring and management agent')
Add ServiceControl @('Agent', 'OwnRMMAgent', 162, $null, 1, 'Agent')
# Windows' own EventCreate.exe holds the message text "%1" for the numbers 1 to 1000 (PK-23).
$source = 'SYSTEM\CurrentControlSet\Services\EventLog\Application\OwnRMM'
Add Registry @('EventFile', 2, $source, 'EventMessageFile', '#%%SystemRoot%\System32\EventCreate.exe', 'Agent')
Add Registry @('EventTypes', 2, $source, 'TypesSupported', '#7', 'Agent')

# Windows Installer reports Windows 8.1 on everything later, so the build number comes from the registry.
Add AppSearch @('WINDOWSBUILDNUMBER', 'WindowsBuild')
Add RegLocator @('WindowsBuild', 2, 'SOFTWARE\Microsoft\Windows NT\CurrentVersion', 'CurrentBuildNumber', 18)
Add LaunchCondition @('Installed OR WINDOWSBUILDNUMBER >= 17763', 'The OwnRMM agent needs Windows 10 version 1809, Windows Server 2019 or later.')
Add LaunchCondition @('Installed OR ALLUSERS = 1', 'The OwnRMM agent is installed for the whole PC, by an administrator. Leave ALLUSERS out.')

# 768: both ends count, so a rebuilt package of the same version replaces the one that is there. 2: only look.
Add Upgrade @($upgrade, '0.0.0', $Version, $null, 768, $null, 'OLDERFOUND')
Add Upgrade @($upgrade, $Version, $null, $null, 2, $null, 'NEWERFOUND')

# ---- Actions ----

# 18 runs the installed program and 50 the program that a property names. 1024 puts the action into the script and 2048
# runs it as LocalSystem. 256 runs it only in a rollback, 512 only after success, 64 ignores how it ends: a commit action
# that fails would start a rollback of what is done (PK-14).
$system = 1024 + 2048
$inPlace = 18 + $system
$rollback = $inPlace + 256
$commit = $inPlace + 512 + 64
$afterwards = 50 + $system + 512 + 64
$program = '[ProgramFiles64Folder]OwnRMM'
$first = 'NOT Installed'
# Also when the same package is installed again: a job may have brought a new input (PK-13).
$repair = 'Installed AND REMOVE<>"ALL"'
$removal = 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE'
$identity = "--image $image --version $Version"
$actions = @(
    # Name, type, source, target, condition, place
    # The command line cannot ask for a restart (PK-4), and a full disk stops the installation instead of turning rollback
    # off (PK-5).
    , @('NeverRestart', 51, 'REBOOT', 'ReallySuppress', $null, 10)
    , @('KeepRollback', 51, 'PROMPTROLLBACKCOST', 'F', $null, 12)
    # What the command line says about older products counts for nothing.
    , @('ForgetOlder', 51, 'OLDERFOUND', '[Nothing]', $null, 13)
    , @('ForgetNewer', 51, 'NEWERFOUND', '[Nothing]', $null, 14)
    # The program is always written again. By itself Windows keeps a file that somebody changed, also in an upgrade that
    # removes that very file a moment later (PK-17).
    , @('AlwaysReplace', 51, 'REINSTALLMODE', 'amus', $null, 15)
    # The same package again: by itself Windows would find it installed and do nothing for the program and the service,
    # which a console's removal may have deleted meanwhile (PK-13).
    , @('AllAgain', 51, 'REINSTALL', 'ALL', 'Installed AND NOT REINSTALL AND NOT REMOVE', 16)
    # Windows would install again and still say REMOVE, so the actions of a removal would erase the identity (PK-19).
    , @('StopBoth', 19, $null, 'REMOVE and REINSTALL do not go together. Remove the agent, then install it.', 'REMOVE AND REINSTALL', 17)
    , @('StopNoRollback', 19, $null, 'Rollback is turned off on this PC (DISABLEROLLBACK, or the DisableRollback policy). Setup needs it to protect the enrollment token and the agent. Turn it on and try again.', 'RollbackDisabled', 1410)
    , @('StopNewer', 19, $null, 'A newer version of the OwnRMM agent is installed. To go back to an older one, remove the agent first.', 'NEWERFOUND', 1504)
    # After InstallValidate, which turns the removal of the only feature into REMOVE="ALL".
    , @('SetRemovalProgram', 51, 'RemovalProgram', "$program\removal\ownrmm-agent.exe", $removal, 1420)
    , @('SetCommandProgram', 51, 'CommandProgram', '[System64Folder]cmd.exe', $removal, 1430)
    # After a cancelled removal, upgrade or repair, when the service and the program are back. Sequenced after
    # StopServices and before PrepareRemoval and DeleteServices so on rollback it runs after files and service
    # registration are restored and before StopServices starts the service (PK-17, PK-18, Q-246).
    , @('UndoRemoval', $rollback, 'agent', 'msi undo-removal --before-stop 1', 'Installed', 1950)
    # 64: a package whose program is gone can still be removed (PK-19).
    , @('PrepareRemoval', ($inPlace + 64), 'agent', 'msi prepare-removal', $removal, 1960)
    # Before Windows puts the old program back: something may have the new one open. Without an old package nothing would
    # delete what this moves aside. An upgrade also has it before its files, for one that is stopped while it writes them.
    # A repair instead drops any package-owned pending rename right after InstallFiles rolls back without moving the program
    # away, and UndoRemoval then restores the waiting pre-repair program in place or via ownrmm-agent.rollback.exe (PK-18).
    , @('MakeRoomEarly', $rollback, 'agent', "msi make-room --image $image", 'OLDERFOUND', 3990)
    , @('DropRepairSchedule', $rollback, 'agent', "msi drop-repair-schedule --image $image", $repair, 3995)
    , @('MakeRoom', $rollback, 'agent', "msi make-room --image $image", "OLDERFOUND OR ($repair)", 4005)
    , @('UndoConfigure', $rollback, 'agent', "msi undo --stop 1 --older ""[OLDERFOUND]"" --image $image", $first, 5810)
    , @('UndoRepair', $rollback, 'agent', "msi undo --stop 0 --older """" --image $image", $repair, 5815)
    # Every option, always, in this order (PK-10). A repair takes nothing from its command line (PK-11).
    , @('Configure', $inPlace, 'agent', "msi configure --repair 0 --older ""[OLDERFOUND]"" --server ""[SERVERHOST]"" --proxy ""[SERVERPROXY]"" --pins ""[SERVERPINS]"" --input ""[ENROLLFILE]"" $identity", $first, 5820)
    , @('ConfigureRepair', $inPlace, 'agent', "msi configure --repair 1 --older """" --server """" --proxy """" --pins """" --input """" $identity", $repair, 5830)
    # Last of what can fail, and not Windows Installer's own action, which goes on for minutes when the agent ends (PK-16).
    , @('Start', $inPlace, 'agent', 'msi start', 'REMOVE<>"ALL"', 6500)
    , @('Commit', $commit, 'agent', 'msi commit --input "[ENROLLFILE]"', $first, 6510)
    , @('CommitRepair', $commit, 'agent', 'msi commit --input ""', $repair, 6520)
    , @('FinishRemoval', $afterwards, 'RemovalProgram', 'msi finish-removal --user "[UserSID]"', $removal, 6530)
    # The copy cannot delete itself. Three fixed names, one at a time, and nothing that is not empty. Fifteen
    # times 60 tries in a row and a second's rest, which is about 15 seconds, because a virus scanner may have the copy open and
    # may leave only a moment in between (PK-28).
    , @('DeleteRemovalProgram', $afterwards, 'CommandProgram', '/d /e:on /c cd /d "[ProgramFiles64Folder]" && for /l %i in (1,1,15) do @(for /l %j in (1,1,60) do @if exist OwnRMM\removal del /f /q OwnRMM\removal\ownrmm-agent.exe & rd OwnRMM\removal) & rd OwnRMM & if exist OwnRMM [System64Folder]ping.exe -n 2 127.0.0.1', $removal, 6540)
)
foreach ($a in $actions) {
    Add CustomAction @($a[0], $a[1], $a[2], $a[3])
    Add InstallExecuteSequence @($a[0], $a[4], $a[5])
}
# InstallInitialize first undoes an installation that was cut off, which may bring an old product back. So related products
# are looked for after it (PK-17).
$standard = [ordered]@{
    AppSearch = 50; LaunchConditions = 100; CostInitialize = 800; FileCost = 900; CostFinalize = 1000; InstallValidate = 1400
    InstallInitialize = 1500; FindRelatedProducts = 1502; RemoveExistingProducts = 1510; ProcessComponents = 1600; UnpublishFeatures = 1800; StopServices = 1900; DeleteServices = 2000
    RemoveRegistryValues = 2600; RemoveFiles = 3500; InstallFiles = 4000; WriteRegistryValues = 5000; InstallServices = 5800; RegisterUser = 6000
    RegisterProduct = 6100; PublishFeatures = 6300; PublishProduct = 6400; InstallFinalize = 6600
}
foreach ($name in $standard.Keys) {
    Add InstallExecuteSequence @($name, $(if ($name -eq 'DeleteServices') { 'NOT UPGRADINGPRODUCTCODE' }), $standard[$name])
}
foreach ($name in 'CostInitialize', 'FileCost', 'CostFinalize') { Add InstallUISequence @($name, $null, $standard[$name]) }
Add InstallUISequence @('ExecuteAction', $null, 1300)
# What Group Policy runs to announce a package.
foreach ($name in 'CostInitialize', 'CostFinalize', 'InstallValidate', 'InstallInitialize', 'PublishFeatures', 'PublishProduct', 'InstallFinalize') {
    Add AdvtExecuteSequence @($name, $null, $standard[$name])
}

# ---- Codes that follow from the contents ----

function Get-Code([string]$Purpose, [string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("ownrmm.v1.msi.$Purpose`n$Text"))
    $sha.Dispose()
    # Marked as a name-based code of our own kind (version 8 of RFC 9562).
    $hash[7] = ($hash[7] -band 0x0F) -bor 0x80
    $hash[8] = ($hash[8] -band 0x3F) -bor 0x80
    return (New-Object Guid (, [byte[]]$hash[0..15])).ToString('B').ToUpperInvariant()
}
$contents = ($rows | ForEach-Object { "$($_.Table)`t$($_.Values -join "`t")" }) -join "`n"
$contents = "$Architecture`n$image`n$noticesHash`n$contents"
Add Property @('ProductCode', (Get-Code 'product' $contents))

# ---- Writing ----

$work = Join-Path ([System.IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work
try {
    # A cabinet names each file by its File table key, and keeps its date. Use relative names inside $work so no
    # temporary folder path enters the cabinet (UP-43).
    Copy-Item -LiteralPath $Exe -Destination "$work\agent"
    Copy-Item -LiteralPath $Notices -Destination "$work\notices"
    foreach ($staged in "$work\agent", "$work\notices") {
        Set-ItemProperty -LiteralPath $staged -Name IsReadOnly -Value $false
        [System.IO.File]::SetLastWriteTime($staged, [DateTime]'2026-01-01T00:00:00')
    }
    $ddf = @(
        '.OPTION EXPLICIT'
        '.Set CabinetNameTemplate=agent.cab'
        '.Set DiskDirectoryTemplate=.'
        '.Set Cabinet=on'
        '.Set Compress=on'
        '.Set CompressionType=LZX'
        '.Set CompressionMemory=21'
        '.Set MaxDiskSize=0'
        '.Set InfFileName=NUL'
        '.Set RptFileName=NUL'
        '"agent"'
        '"notices"'
    ) -join "`r`n"
    [System.IO.File]::WriteAllText("$work\agent.ddf", "$ddf`r`n", [System.Text.Encoding]::ASCII)
    Push-Location -LiteralPath $work
    try {
        & "$env:SystemRoot\System32\makecab.exe" /V1 /F 'agent.ddf' | Out-Null
        if ($LASTEXITCODE) { throw 'makecab failed.' }
    } finally { Pop-Location }

    $db = New-Object OwnRMMSetup.Database "$work\package.msi", ([OwnRMMSetup.Database]::Create)
    try {
        foreach ($table in $schema.Keys) {
            $columns = @(); $keys = @(); $checks = @()
            foreach ($line in $schema[$table]) {
                if ($line -notmatch '^(\*?)([sSlLiI])(\d+) (\S+) (\S+)(?: (.+))?$') { throw "Not a column: $line" }
                $key, $kind, $size, $name, $category, $rest = $Matches[1], $Matches[2], [int]$Matches[3], $Matches[4], $Matches[5], $(if ($Matches.Count -gt 6) { $Matches[6] })
                $type = if ($kind -eq 'i') { @{ 2 = 'SHORT'; 4 = 'LONG' }[$size] } elseif ($size) { "CHAR($size)" } else { 'LONGCHAR' }
                $needed = $kind -cmatch '[sli]'
                $columns += "``$name`` $type$(if ($needed) { ' NOT NULL' })$(if ($kind -eq 'l') { ' LOCALIZABLE' })"
                if ($key) { $keys += "``$name``" }
                $low = $high = $keyTable = $set = $null
                if ($rest -match '^(-?\d+)\.\.(\d+)$') { $low = [int]$Matches[1]; $high = [int]$Matches[2] }
                if ($rest -match '^key=(.+)$') { $keyTable = $Matches[1] }
                if ($rest -match '^set=(.+)$') { $set = $Matches[1] }
                $checks += , @($table, $name, $(if ($needed) { 'N' } else { 'Y' }), $low, $high, $keyTable, $(if ($keyTable) { 1 }), $(if ($category -ne '-') { $category }), $set, "$table.$name")
            }
            $db.Run("CREATE TABLE ``$table`` ($($columns -join ', ') PRIMARY KEY $($keys -join ', '))", @())
            foreach ($c in $checks) { Add _Validation $c }
        }
        foreach ($row in $rows) {
            $names = @($schema[$row.Table] | ForEach-Object { "``$($_.Split(' ')[1])``" })
            if ($names.Count -ne $row.Values.Count) { throw "$($row.Table) has $($names.Count) columns, not $($row.Values.Count)." }
            $db.Run("INSERT INTO ``$($row.Table)`` ($($names -join ', ')) VALUES ($(($names | ForEach-Object { '?' }) -join ', '))", $row.Values)
        }
        $db.Run('INSERT INTO `_Streams` (`Name`, `Data`) VALUES (?, ?)', @('agent.cab', "@$work\agent.cab"))
        # 14: Windows Installer 5, which ARM64 needs. 15: a compressed package with long file names that needs an administrator.
        $db.SetSummary([ordered]@{
                1 = 1252; 2 = 'Installation Database'; 3 = "OwnRMM Agent $Version"; 4 = 'OwnRMM'; 5 = 'Installer'
                6 = 'Installs the OwnRMM agent. See https://ownrmm.com'; 7 = "$(@{ x64 = 'x64'; arm64 = 'Arm64' }[$Architecture]);1033"
                9 = (Get-Code 'package' $contents); 14 = 500; 15 = 2; 18 = 'OwnRMM installer/windows/msi/build.ps1'; 19 = 2
            })
        $db.Commit()
    } finally { $db.Dispose() }
    # The file format keeps the time of the last change to the whole, in the first entry of its directory. Without it two
    # builds are the same byte for byte. [MS-CFB] 2.2 and 2.6.1: sector size at 30, first directory sector at 48.
    $file = [System.IO.File]::ReadAllBytes("$work\package.msi")
    $sector = 1 -shl [BitConverter]::ToUInt16($file, 30)
    $root = ([BitConverter]::ToInt32($file, 48) + 1) * $sector
    if ([System.Text.Encoding]::Unicode.GetString($file, $root, 20) -ne 'Root Entry') { throw 'The package is not laid out as expected.' }
    for ($i = 100; $i -lt 116; $i++) { $file[$root + $i] = 0 }
    [System.IO.File]::WriteAllBytes("$work\package.msi", $file)
    Move-Item -LiteralPath "$work\package.msi" -Destination $Out
} finally { Remove-Item -LiteralPath $work -Recurse -Force }
Write-Output "$Out $((Get-FileHash -LiteralPath $Out -Algorithm SHA256).Hash.ToLowerInvariant())"
