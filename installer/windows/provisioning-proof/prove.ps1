#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Proves where Windows Installer writes an installation's input, with made-up markers instead of tokens (P4.4a).

.DESCRIPTION
    Builds small packages with Windows' own msi.dll, installs them in several ways, and searches the machine for a random
    marker after each: installer logs, process arguments, event logs, the registry, cached packages and transforms,
    temporary and rollback files, and PowerShell transcripts. Controls leak the marker on purpose, and each must be caught.

    It turns on command-line auditing, PowerShell logging and installer logging, turns Windows Update off, and installs
    packages as LocalSystem. Run it only on a machine that is thrown away or restored afterwards. It refuses to start
    unless OWNRMM_PROOF_MACHINE is 1.

.PARAMETER WholeVolume
    Ends with a search of every file on the system volume, not only of the files that changed.

.PARAMETER Package
    A package of ../msi/build.ps1. Adds the product-* cases, which install the real agent with a marker inside a token that
    is well formed and unknown to every server.

.PARAMETER Only
    Runs only the cases whose names match. Without the controls such a run proves nothing by itself.
#>
param([string]$Work = 'C:\OwnRMMProof', [switch]$WholeVolume, [string]$Package, [string[]]$Only)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:OWNRMM_PROOF_MACHINE -ne '1') { throw 'This changes the machine. Set OWNRMM_PROOF_MACHINE=1 on a disposable machine to go on.' }
if (Test-Path -LiteralPath $Work) { throw "$Work is there already. Start from a clean machine." }

# ---- Tools ----

$null = New-Item -ItemType Directory -Path $Work, "$Work\logs", "$Work\source", "$Work\transcripts"
$parameters = New-Object System.CodeDom.Compiler.CompilerParameters
$parameters.CompilerOptions = '/unsafe /optimize'
$parameters.GenerateInMemory = $true
$parameters.ReferencedAssemblies.AddRange(@('System.dll', 'System.Core.dll', 'System.Management.dll'))
Add-Type -CompilerParameters $parameters -Path "$PSScriptRoot\Search.cs", "$PSScriptRoot\Packages.cs"
Add-Type -Path "$PSScriptRoot\Payload.cs" -OutputAssembly "$Work\source\payload.exe" -OutputType ConsoleApplication

# ---- What the machine records, turned up as far as an administrator might ----

$installerPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'
$powershellPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
function Set-Policy([string]$Key, [string]$Name, $Value, [string]$Type = 'DWord') {
    if (-not (Test-Path -LiteralPath $Key)) { $null = New-Item -Path $Key -Force }
    Set-ItemProperty -LiteralPath $Key -Name $Name -Value $Value -Type $Type
}
# {0CCE922B-69AE-11D9-BED3-505054503030} is "Process Creation" in every language of Windows.
auditpol.exe /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
if ($LASTEXITCODE) { throw 'auditpol failed.' }
Set-Policy 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
Set-Policy $installerPolicy 'Logging' 'voicewarmupx' 'String'
Set-Policy "$powershellPolicy\Transcription" 'EnableTranscripting' 1
Set-Policy "$powershellPolicy\Transcription" 'EnableInvocationHeader' 1
Set-Policy "$powershellPolicy\Transcription" 'OutputDirectory' "$Work\transcripts" 'String'
Set-Policy "$powershellPolicy\ScriptBlockLogging" 'EnableScriptBlockLogging' 1
Set-Policy "$powershellPolicy\ModuleLogging" 'EnableModuleLogging' 1
Set-Policy "$powershellPolicy\ModuleLogging\ModuleNames" '*' '*' 'String'
# The search reads every file that changes, and Windows Update would change gigabytes in the middle of a run.
foreach ($service in 'wuauserv', 'UsoSvc') {
    Set-Service -Name $service -StartupType Disabled -ErrorAction SilentlyContinue
    Stop-Service -Name $service -Force -NoWait -ErrorAction SilentlyContinue
}
function Set-InstallerDebug([bool]$On) {
    if ($On) { Set-Policy $installerPolicy 'Debug' 7 } else { Remove-ItemProperty -LiteralPath $installerPolicy -Name 'Debug' -ErrorAction SilentlyContinue }
}

[OwnRMMProof.Search]::Prepare()
[OwnRMMProof.Search]::StartJournal()
[OwnRMMProof.Search]::SelfTest("$Work\source")
$runStart = [DateTime]::UtcNow
$runPosition = [OwnRMMProof.Search]::JournalPosition()

# ---- Packages ----

$protectedDirectory = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$protectedFile = 'O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)'
$inputs = "$env:ProgramData\OwnRMM Proof Input"
$states = "$env:ProgramData\OwnRMM Proof State"
$product = "$env:ProgramData\OwnRMM"
if ($Package) {
    $Package = (Resolve-Path -LiteralPath $Package).ProviderPath
    if (Test-Path -LiteralPath $product) { throw "$product is there already. Start from a clean machine." }
}
$directoryAcl = New-Object System.Security.AccessControl.DirectorySecurity
$directoryAcl.SetSecurityDescriptorSddlForm($protectedDirectory)
$null = [System.IO.Directory]::CreateDirectory($inputs, $directoryAcl)

# A cabinet names its file by the key of the File table.
Copy-Item "$Work\source\payload.exe" "$Work\source\payload"
makecab.exe /V1 "$Work\source\payload" "$Work\source\payload.cab" | Out-Null
if ($LASTEXITCODE) { throw 'makecab failed.' }

$tables = @(
    'CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)'
    'CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)'
    'CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)'
    'CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)'
    'CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)'
    'CREATE TABLE `File` (`File` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) NOT NULL LOCALIZABLE, `FileSize` LONG NOT NULL, `Version` CHAR(72), `Language` CHAR(20), `Attributes` SHORT, `Sequence` SHORT NOT NULL PRIMARY KEY `File`)'
    'CREATE TABLE `Media` (`DiskId` SHORT NOT NULL, `LastSequence` SHORT NOT NULL, `DiskPrompt` CHAR(64) LOCALIZABLE, `Cabinet` CHAR(255), `VolumeLabel` CHAR(32), `Source` CHAR(72) PRIMARY KEY `DiskId`)'
    'CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` LONGCHAR PRIMARY KEY `Action`)'
    'CREATE TABLE `Registry` (`Registry` CHAR(72) NOT NULL, `Root` SHORT NOT NULL, `Key` CHAR(255) NOT NULL LOCALIZABLE, `Name` CHAR(255) LOCALIZABLE, `Value` LONGCHAR LOCALIZABLE, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Registry`)'
    'CREATE TABLE `RemoveFile` (`FileKey` CHAR(72) NOT NULL, `Component_` CHAR(72) NOT NULL, `FileName` CHAR(255) LOCALIZABLE, `DirProperty` CHAR(72) NOT NULL, `InstallMode` SHORT NOT NULL PRIMARY KEY `FileKey`)'
    'CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT NOT NULL PRIMARY KEY `Name`)'
    'CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)'
    'CREATE TABLE `InstallUISequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)'
    'CREATE TABLE `TextStyle` (`TextStyle` CHAR(72) NOT NULL, `FaceName` CHAR(32) NOT NULL, `Size` SHORT NOT NULL, `Color` LONG, `StyleBits` SHORT PRIMARY KEY `TextStyle`)'
    'CREATE TABLE `Dialog` (`Dialog` CHAR(72) NOT NULL, `HCentering` SHORT NOT NULL, `VCentering` SHORT NOT NULL, `Width` SHORT NOT NULL, `Height` SHORT NOT NULL, `Attributes` LONG, `Title` CHAR(128) LOCALIZABLE, `Control_First` CHAR(50) NOT NULL, `Control_Default` CHAR(50), `Control_Cancel` CHAR(50) PRIMARY KEY `Dialog`)'
    'CREATE TABLE `Control` (`Dialog_` CHAR(72) NOT NULL, `Control` CHAR(50) NOT NULL, `Type` CHAR(20) NOT NULL, `X` SHORT NOT NULL, `Y` SHORT NOT NULL, `Width` SHORT NOT NULL, `Height` SHORT NOT NULL, `Attributes` LONG, `Property` CHAR(50), `Text` LONGCHAR LOCALIZABLE, `Control_Next` CHAR(50), `Help` CHAR(50) LOCALIZABLE PRIMARY KEY `Dialog_`, `Control`)'
    'CREATE TABLE `ControlEvent` (`Dialog_` CHAR(72) NOT NULL, `Control_` CHAR(50) NOT NULL, `Event` CHAR(50) NOT NULL, `Argument` CHAR(255) NOT NULL, `Condition` CHAR(255), `Ordering` SHORT PRIMARY KEY `Dialog_`, `Control_`, `Event`, `Argument`, `Condition`)'
)
$sequence = [ordered]@{
    CostInitialize = 800; FileCost = 900; CostFinalize = 1000; InstallValidate = 1400; InstallInitialize = 1500; ProcessComponents = 1600
    UnpublishFeatures = 1800; RemoveRegistryValues = 2600; RemoveFiles = 3500; InstallFiles = 4000; WriteRegistryValues = 5000
    RegisterUser = 6000; RegisterProduct = 6100; PublishFeatures = 6300; PublishProduct = 6400; InstallFinalize = 6600
}
# A deferred action that runs as LocalSystem: the program the package installed (18), in the script (1024), without
# impersonation (2048). Rollback and commit actions add 256 and 512, a hidden target 8192.
$asSystem = 3090

# The real package, with one more action that holds it, and one that fails if the case says so.
function New-ProductPackage($Case) {
    $signal = "$Work\source\$($Case.name)"
    $null = New-Item -ItemType Directory -Path $signal
    $then = $(if ($Case.end -eq 'fail') { ' & exit 9' })
    [OwnRMMProof.Package]::AddAction($Package, "$signal\proof.msi", "[System64Folder]cmd.exe /c """"$Work\source\payload.exe"" hold --signal ""$signal""$then""", 5825)
    $i = New-Object -ComObject WindowsInstaller.Installer
    $db = $i.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $i, @("$signal\proof.msi", 0))
    $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @('SELECT `Value` FROM `Property` WHERE `Property` = ''ProductCode'''))
    $null = $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
    $row = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
    $code = $row.GetType().InvokeMember('StringData', 'GetProperty', $null, $row, @(1))
    foreach ($o in $row, $view, $db, $i) { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) }
    return $code
}

function New-Package($Case) {
    if ($Case.kind -eq 'product') { return New-ProductPackage $Case }
    $name = $Case.name
    $state = "$states\$name"
    $signal = "$Work\source\$name"
    $null = New-Item -ItemType Directory -Path $signal
    $p = New-Object OwnRMMProof.Package $name
    foreach ($t in $tables) { $p.Table($t) }
    $properties = @{
        ProductCode = $p.ProductCode; ProductName = 'OwnRMM provisioning proof'; ProductVersion = '1.0.0'; ProductLanguage = '1033'
        Manufacturer = 'OwnRMM'; UpgradeCode = [Guid]::NewGuid().ToString('B').ToUpperInvariant(); ALLUSERS = '1'
        SecureCustomProperties = 'TOKEN;ENROLLFILE'; DefaultUIFont = 'plain'
    }
    if ($Case.hidden) { $properties.MsiHiddenProperties = 'TOKEN;Consume' }
    if ($Case.embed -eq 'property') { $properties.TOKEN = '{marker}' }
    foreach ($k in $properties.Keys) { $p.Row('Property', 'Property,Value', @($k, $properties[$k])) }
    $p.Row('TextStyle', 'TextStyle,FaceName,Size', @('plain', 'Tahoma', 8))
    $p.Row('Directory', 'Directory,Directory_Parent,DefaultDir', @('TARGETDIR', $null, 'SourceDir'))
    $p.Row('Directory', 'Directory,Directory_Parent,DefaultDir', @('ProgramFiles64Folder', 'TARGETDIR', '.'))
    $p.Row('Directory', 'Directory,Directory_Parent,DefaultDir', @('INSTALLDIR', 'ProgramFiles64Folder', 'OWNPROOF|OwnRMM Proof'))
    $p.Row('Component', 'Component,ComponentId,Directory_,Attributes,KeyPath', @('Main', [Guid]::NewGuid().ToString('B').ToUpperInvariant(), 'INSTALLDIR', 256, 'payload'))
    $p.Row('Feature', 'Feature,Title,Display,Level,Attributes', @('Main', 'Main', 1, 1, 0))
    $p.Row('FeatureComponents', 'Feature_,Component_', @('Main', 'Main'))
    $size = (Get-Item "$Work\source\payload.exe").Length
    $p.Row('File', 'File,Component_,FileName,FileSize,Attributes,Sequence', @('payload', 'Main', 'payload.exe', $size, 512, 1))
    $p.Row('Media', 'DiskId,LastSequence,Cabinet', @(1, 1, '#payload.cab'))
    $p.Row('_Streams', 'Name,Data', @('payload.cab', "@$Work\source\payload.cab"))
    foreach ($a in $sequence.Keys) { $p.Row('InstallExecuteSequence', 'Action,Sequence', @($a, $sequence[$a])) }
    foreach ($a in 'CostInitialize', 'FileCost', 'CostFinalize') { $p.Row('InstallUISequence', 'Action,Sequence', @($a, $sequence[$a])) }
    $p.Row('InstallUISequence', 'Action,Sequence', @('ExecuteAction', 1300))

    function Add-Action([string]$Action, [int]$Type, [string]$Source, [string]$Target, [int]$At, [string]$Condition = 'NOT Installed') {
        $p.Row('CustomAction', 'Action,Type,Source,Target', @($Action, $Type, $(if ($Source) { $Source } else { $null }), $Target))
        $p.Row('InstallExecuteSequence', 'Action,Condition,Sequence', @($Action, $Condition, $At))
    }
    Add-Action 'Clean' $asSystem 'payload' "clean --state ""$state""" 3400 'REMOVE="ALL"'
    Add-Action 'Undo' ($asSystem + 256) 'payload' "undo --state ""$state""" 4100
    switch ($Case.consume) {
        'reference' {
            Add-Action 'Consume' $asSystem 'payload' "stage --input ""[ENROLLFILE]"" --state ""$state""" 4120
            Add-Action 'Finish' ($asSystem + 512) 'payload' "finish --input ""[ENROLLFILE]""" 4130
        }
        'fixed' {
            Add-Action 'Consume' $asSystem 'payload' "stage --input ""$inputs\$name.input"" --state ""$state""" 4120
            Add-Action 'Finish' ($asSystem + 512) 'payload' "finish --input ""$inputs\$name.input""" 4130
        }
        # The best a property can do: hidden, and given to code inside the installer instead of to a program's arguments.
        'property' {
            Add-Action 'Prepare' $asSystem 'payload' "prepare --state ""$state""" 4110
            Add-Action 'SetConsume' 51 'Consume' '[TOKEN]' 4111
            $script = 'With CreateObject("Scripting.FileSystemObject").CreateTextFile("' + "$state\enroll.staged" + '", True) : .Write Session.Property("CustomActionData") : .Close : End With'
            Add-Action 'Consume' (3072 + 38 + 8192) '' $script 4120
        }
        'argument' { Add-Action 'Consume' ($asSystem + 8192) 'payload' 'ignore --value "[TOKEN]"' 4120 }
    }
    if ($Case.embed -eq 'binary') {
        [OwnRMMProof.Run]::AppendTo($name, "$Work\source\payload.exe", "$signal\embedded.exe")
        $p.Row('Binary', 'Name,Data', @('embedded', "@$signal\embedded.exe"))
        Add-Action 'Hold' (3072 + 2) 'embedded' "hold --signal ""$signal""" 4200
    } else {
        Add-Action 'Hold' $asSystem 'payload' "hold --signal ""$signal""" 4200
    }
    if ($Case.write) {
        $p.Row('Registry', 'Registry,Root,Key,Name,Value,Component_', @('leak', 2, 'SOFTWARE\OwnRMM Proof', $name, '[TOKEN]', 'Main'))
    }
    if ($Case.removeFile) {
        $p.Row('CustomAction', 'Action,Type,Source,Target', @('SetInputs', 51, 'INPUTS', $inputs))
        $p.Row('InstallExecuteSequence', 'Action,Sequence', @('SetInputs', 700))
        $p.Row('RemoveFile', 'FileKey,Component_,FileName,DirProperty,InstallMode', @('input', 'Main', "INPUT|$name.input", 'INPUTS', 1))
    }
    if ($Case.end -eq 'fail') { Add-Action 'Fail' $asSystem 'payload' 'fail' 4300 }
    if ($Case.end -eq 'say') { Add-Action 'Fail' 19 '' 'The input [TOKEN] was refused.' 4090 }
    if ($Case.how -eq 'dialog') {
        $p.Row('Dialog', 'Dialog,HCentering,VCentering,Width,Height,Attributes,Title,Control_First,Control_Default,Control_Cancel', @('Ask', 50, 50, 260, 90, 3, "OwnRMM proof $name", 'Token', 'Next', 'Next'))
        $p.Row('Control', 'Dialog_,Control,Type,X,Y,Width,Height,Attributes,Property,Text,Control_Next', @('Ask', 'Token', 'Edit', 10, 10, 240, 18, 2097155, 'TOKEN', '{80}', 'Next'))
        $p.Row('Control', 'Dialog_,Control,Type,X,Y,Width,Height,Attributes,Property,Text,Control_Next', @('Ask', 'Next', 'PushButton', 180, 60, 60, 18, 3, $null, 'Install', 'Token'))
        $p.Row('ControlEvent', 'Dialog_,Control_,Event,Argument,Condition,Ordering', @('Ask', 'Next', 'EndDialog', 'Return', '1', 1))
        $p.Row('InstallUISequence', 'Action,Condition,Sequence', @('Ask', 'NOT Installed', 1100))
    }
    $p.Write("$signal\proof.msi")
    if ($Case.how -eq 'transform') { $p.WriteTransform("$signal\proof.msi", "$signal\proof.mst", 'TOKEN', '{marker}') }
    return $p.ProductCode
}

# ---- Searching ----

$hits = New-Object System.Collections.Generic.List[object]
$windows = $env:SystemRoot
function Get-Place($Hit) {
    $w = $Hit.Where
    if ($Hit.Kind -eq 'arguments') { return "arguments of $($w.ToLowerInvariant())" }
    if ($Hit.Kind -eq 'event') { return "event log: $w" }
    if ($Hit.Kind -eq 'registry') { return 'registry' }
    switch -Wildcard ($w) {
        "$inputs\*" { return 'input' }
        "$states\*" { return 'staged' }
        "$product\enroll.input" { return 'input' }
        "$product\enroll.token*" { return 'staged' }
        "$product\setup-undo\enroll.token*" { return 'staged' }
        "$Work\source\*" { return 'source' }
        "$Work\logs\*" { return 'installer log' }
        "$Work\transcripts\*" { return 'transcript' }
        '*\MSI*.LOG' { return 'installer log' }
        "$windows\Installer\*.msi" { return 'cached package' }
        "$windows\Installer\*.ipi" { return 'install script' }
        "$windows\Installer\MSI*.tmp" { return 'temporary file' }
        "$windows\Installer\*" { return 'cached transform' }
        '?:\Config.Msi\*.rbs' { return 'rollback script' }
        '?:\Config.Msi\*' { return 'rollback copy' }
        '*\Temp\*' { return 'temporary file' }
        "$windows\SystemTemp\*" { return 'temporary file' }
        "$windows\System32\winevt\*" { return 'event log file' }
        "$windows\System32\config\*" { return 'registry file' }
        '*\NTUSER.DAT*' { return 'registry file' }
        default { return "other file: $w" }
    }
}

# Event logs only grow, and every case has its own marker, so they are read once, at the end.
function Search-Machine([string]$Case, [string]$Stage, [long]$Position, $Registry) {
    $found = @([OwnRMMProof.Search]::Arguments())
    $found += @([OwnRMMProof.Search]::Files([OwnRMMProof.Search]::ChangedSince($Position)))
    if ($null -ne $Registry) { $found += @([OwnRMMProof.Search]::Registry($Registry)) }
    if ($Stage -eq 'end') { $found += @([OwnRMMProof.Search]::Events($runStart)) }
    foreach ($h in $found) {
        $hits.Add([PSCustomObject]@{ case = $h.Case; at = "$Case/$Stage"; stage = $Stage; place = Get-Place $h; where = $h.Where; users = $h.UserReadable; inUse = $h.InUse })
    }
}

# ---- Cases ----

# kind   control:   leaks on purpose. Each place in `must` has to be caught, or the search proves nothing.
#        property:  gives the input to an installer property. `must` lists the rules it breaks.
#        product:   the same rule for the real package (../msi).
#        reference: gives the installer a protected file's name, or nothing. The marker may be nowhere but in the two
#                   protected files.
# how    command, transform, api, powershell, piped, system, and window and dialog, which need a signed-in user's session
# end    '' (success), fail, say, cancel, kill, refuse
function New-Case([string]$Name, [string]$Kind, [hashtable]$Set) {
    $c = @{ name = $Name; kind = $Kind; how = 'command'; ui = '/qn'; hidden = $true; consume = 'reference'; embed = ''; write = $false
        removeFile = $false; end = ''; debug = $false; loose = $false; must = @(); line = '' }
    foreach ($k in $Set.Keys) { $c[$k] = $Set[$k] }
    return $c
}
$security = 'event log: Security, event 4688'
$cases = @(
    New-Case 'control-property' 'control' @{ hidden = $false; consume = ''; write = $true; line = 'TOKEN={marker} ARPCOMMENTS={marker}'
        must = 'arguments of msiexec.exe', $security, 'installer log', 'registry' }
    New-Case 'control-property-failed' 'control' @{ hidden = $false; consume = ''; end = 'say'; line = 'TOKEN={marker}'
        must = $security, 'installer log', 'event log: Application, event 1013' }
    New-Case 'control-transform' 'control' @{ how = 'transform'; consume = ''; must = 'cached transform' }
    New-Case 'control-embedded' 'control' @{ embed = 'property'; consume = ''; must = 'cached package' }
    New-Case 'control-binary' 'control' @{ embed = 'binary'; consume = ''; must = 'temporary file', 'cached package' }
    New-Case 'control-argument' 'control' @{ consume = 'argument'; line = 'TOKEN={marker}'; must = 'install script', $security }
    New-Case 'control-remove-file' 'control' @{ consume = ''; removeFile = $true; must = 'rollback copy' }
    New-Case 'control-powershell' 'control' @{ how = 'powershell'; consume = 'property'
        must = 'transcript', 'event log: Microsoft-Windows-PowerShell/Operational, event 4103', 'event log: Microsoft-Windows-PowerShell/Operational, event 4104' }
    New-Case 'property-command' 'property' @{ consume = 'property'; line = 'TOKEN={marker}'; must = 'arguments of msiexec.exe', $security }
    New-Case 'property-command-debug' 'property' @{ consume = 'property'; line = 'TOKEN={marker}'; debug = $true; must = 'installer log' }
    New-Case 'property-api' 'property' @{ how = 'api'; consume = 'property'; line = 'TOKEN={marker}'; must = 'install script' }
    New-Case 'property-api-failed' 'property' @{ how = 'api'; consume = 'property'; line = 'TOKEN={marker}'; end = 'fail'; must = 'install script' }
    New-Case 'property-killed' 'property' @{ consume = 'property'; line = 'TOKEN={marker}'; end = 'kill'; must = 'install script', $security }
    New-Case 'property-dialog' 'property' @{ how = 'dialog'; ui = '/qf'; consume = 'property'; must = 'install script' }
    New-Case 'reference-command' 'reference' @{ line = 'ENROLLFILE="{input}"' }
    New-Case 'reference-debug' 'reference' @{ line = 'ENROLLFILE="{input}"'; debug = $true }
    New-Case 'reference-window' 'reference' @{ how = 'window'; line = 'ENROLLFILE="{input}"'; ui = '/qb' }
    New-Case 'reference-failed' 'reference' @{ line = 'ENROLLFILE="{input}"'; end = 'fail' }
    New-Case 'reference-cancelled' 'reference' @{ how = 'api'; line = 'ENROLLFILE="{input}"'; end = 'cancel' }
    New-Case 'reference-killed' 'reference' @{ line = 'ENROLLFILE="{input}"'; end = 'kill' }
    New-Case 'reference-refused' 'reference' @{ line = 'ENROLLFILE="{input}"'; end = 'refuse'; loose = $true }
    New-Case 'fixed-command' 'reference' @{ consume = 'fixed' }
    New-Case 'fixed-failed' 'reference' @{ consume = 'fixed'; end = 'fail' }
    New-Case 'fixed-system' 'reference' @{ consume = 'fixed'; how = 'system' }
    New-Case 'fixed-powershell' 'reference' @{ consume = 'fixed'; how = 'piped' }
)
if ($Package) {
    $line = 'SERVERHOST=agent.proof.invalid'
    $cases += @(
        New-Case 'product-named' 'product' @{ line = "$line ENROLLFILE=""{input}""" }
        New-Case 'product-fixed' 'product' @{ consume = 'fixed'; line = $line }
        New-Case 'product-debug' 'product' @{ consume = 'fixed'; line = $line; debug = $true }
        New-Case 'product-system' 'product' @{ consume = 'fixed'; line = $line; how = 'system' }
        New-Case 'product-window' 'product' @{ consume = 'fixed'; line = $line; how = 'window'; ui = '/qb' }
        New-Case 'product-powershell' 'product' @{ consume = 'fixed'; line = $line; how = 'piped' }
        New-Case 'product-failed' 'product' @{ consume = 'fixed'; line = $line; end = 'fail' }
        New-Case 'product-cancelled' 'product' @{ consume = 'fixed'; line = $line; how = 'api'; end = 'cancel' }
        New-Case 'product-killed' 'product' @{ consume = 'fixed'; line = $line; end = 'kill' }
        New-Case 'product-refused' 'product' @{ line = "$line ENROLLFILE=""{input}"""; end = 'refuse'; loose = $true }
    )
}
if ($Only) { $cases = @($cases | Where-Object { $name = $_.name; $Only | Where-Object { $name -like $_ } }) }

$msiexec = "$windows\System32\msiexec.exe"
$powershell = "$windows\System32\WindowsPowerShell\v1.0\powershell.exe"

function Start-Case($Case, [string]$Log) {
    $name = $Case.name
    $msi = "$Work\source\$name\proof.msi"
    $line = $Case.line.Replace('{input}', "$inputs\$name.input")
    $install = "/i ""$msi"" $($Case.ui) /norestart /l*vx ""$Log"" $line"
    switch ($Case.how) {
        'command' { return [OwnRMMProof.Run]::Start($name, $msiexec, $install) }
        'window' { return Start-InSession $name $msiexec $install }
        'dialog' {
            return Start-InSession $name "$Work\source\payload.exe" "ask --input ""$inputs\$name.input"" --title ""OwnRMM proof $name"" --run ""$msiexec"" --with ""$($install.Replace('"', "'"))"""
        }
        'piped' { return [OwnRMMProof.Run]::Start($name, $msiexec, $install) }
        'transform' { return [OwnRMMProof.Run]::Start($name, $msiexec, "$install TRANSFORMS=""$Work\source\$name\proof.mst""") }
        'api' { return [OwnRMMProof.Run]::StartApi($name, $msi, $line, $Log) }
        'powershell' {
            $script = "Write-Output -InputObject 'Enrolling with {marker}'`r`n`$p = Start-Process -FilePath '$msiexec' -ArgumentList '/i ""$msi"" /qn /norestart /l*vx ""$Log"" TOKEN={marker}' -Wait -PassThru`r`nexit `$p.ExitCode"
            [OwnRMMProof.Run]::WriteScript($name, "$Work\source\$name\deploy.ps1", $script)
            return [OwnRMMProof.Run]::Start($name, $powershell, "-NoProfile -ExecutionPolicy Bypass -File ""$Work\source\$name\deploy.ps1""")
        }
        # Another management tool's job: LocalSystem starts the installation.
        'system' { return Start-Task $name $msiexec $install (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -RunLevel Highest) }
    }
}

function Start-Task([string]$Name, [string]$Program, [string]$Arguments, $Principal) {
    $action = New-ScheduledTaskAction -Execute $Program -Argument $Arguments
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $null = Register-ScheduledTask -TaskName "OwnRMM proof $Name" -Action $action -Principal $Principal -Settings $settings
    Start-ScheduledTask -TaskName "OwnRMM proof $Name"
    return $null
}

# Windows Installer shows no window in session 0, where services and SSH run.
$explorer = @(Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe'") | Select-Object -First 1
$person = $(if ($explorer) { $o = Invoke-CimMethod -InputObject $explorer -MethodName GetOwner; "$($o.Domain)\$($o.User)" })
function Start-InSession([string]$Name, [string]$Program, [string]$Arguments) {
    if ([System.Diagnostics.Process]::GetCurrentProcess().SessionId -ne 0) { return [OwnRMMProof.Run]::Start($Name, $Program, $Arguments) }
    return Start-Task $Name $Program $Arguments (New-ScheduledTaskPrincipal -UserId $person -LogonType Interactive -RunLevel Highest)
}

function Wait-For([scriptblock]$Condition, [int]$Seconds, [string]$What) {
    $until = [DateTime]::UtcNow.AddSeconds($Seconds)
    while (-not (& $Condition)) {
        if ([DateTime]::UtcNow -gt $until) { throw "Waited $Seconds s for $What." }
        Start-Sleep -Milliseconds 200
    }
}

function Invoke-Msiexec([string]$Case, [string]$Arguments) {
    return [OwnRMMProof.Run]::Start($Case, $msiexec, $Arguments).Wait(600)
}

$results = New-Object System.Collections.Generic.List[object]
foreach ($case in $cases) {
    $name = $case.name
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    if ($case.how -in 'window', 'dialog' -and -not $person) {
        $results.Add(@{ case = $case; wrong = @(); skipped = $true })
        Write-Output ("{0,-26} not run: nobody is signed in" -f $name)
        continue
    }
    # The service keeps the policy it read when it started.
    Stop-Service -Name msiserver -Force -ErrorAction SilentlyContinue
    Set-InstallerDebug $case.debug
    $wrong = @()
    try {
        $since = [DateTime]::UtcNow
        $position = [OwnRMMProof.Search]::JournalPosition()
        $productCode = New-Package $case
        $inputFile = "$inputs\$name.input"
        $signal = "$Work\source\$name"
        $staged = "$states\$name\enroll.staged"
        $text = '{marker}'
        if ($case.kind -eq 'product') {
            $staged = "$product\enroll.token"
            $text = 'ownrmm-enroll-v1.{marker}AAAAAAAAAAA'
            if ($case.consume -eq 'fixed') {
                $inputFile = "$product\enroll.input"
                # The case before may have ended with its input still there, as it should.
                if (Test-Path -LiteralPath $inputFile) { Remove-Item -LiteralPath $inputFile -Force }
                if ($case.how -ne 'piped' -and -not (Test-Path -LiteralPath $product)) {
                    # As write-input.ps1 and the agent make it, with the proof that it is ours (PK-9).
                    $null = [System.IO.Directory]::CreateDirectory($product, $directoryAcl)
                    [System.IO.File]::WriteAllText("$product\folder.id", [Guid]::NewGuid().ToString('N') + [Guid]::NewGuid().ToString('N'))
                    $null = New-Item -Path 'HKLM:\SOFTWARE\OwnRMM Folders' -Force
                    Set-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\OwnRMM Folders' -Name $product.ToLowerInvariant() -Value (Get-FileHash -LiteralPath "$product\folder.id").Hash.ToLowerInvariant()
                }
            }
        }
        $log = "$Work\logs\$name.log"
        if ($case.how -eq 'piped') {
            $writer = $(if ($case.kind -eq 'product') { "-File ""$PSScriptRoot\..\msi\write-input.ps1"" -AllowUnsignedScripts" } else { "-File ""$PSScriptRoot\write-input.ps1"" -Path ""$inputFile""" })
            $code = [OwnRMMProof.Run]::Pipe($name, $powershell, "-NoProfile -ExecutionPolicy Bypass $writer", $text)
            if ($code -ne 0) { throw "write-input.ps1 ended with $code." }
        } elseif ($case.kind -in 'reference', 'product' -or $case.removeFile -or $case.how -eq 'dialog') {
            # The real agent also wants to know whether the PC runs only signed scripts (PK-24). The helper above says it itself.
            if ($case.kind -eq 'product') { $text = "$text`r`nownrmm-allow-unsigned-scripts" }
            [OwnRMMProof.Run]::WriteInput($name, $inputFile, $(if ($case.loose) { 'O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)' } else { $protectedFile }), $text)
        }

        $run = Start-Case $case $log
        if ($case.end -notin 'say', 'refuse') {
            Wait-For { (Test-Path "$signal\held") -or ($run -and $run.HasExited) } 180 "$name to reach its hold"
            if (-not (Test-Path "$signal\held")) { throw "$name ended with $($run.Wait(1)) before its hold." }
            Search-Machine $name 'during' $position $null
        }
        if ($case.end -eq 'cancel') { $run.Cancel() }
        if ($case.end -eq 'kill') { Stop-Process -Name msiexec, payload -Force -ErrorAction SilentlyContinue }
        $null = New-Item -ItemType File -Path "$signal\go"
        if ($null -eq $run) {
            Wait-For { (Get-ScheduledTask -TaskName "OwnRMM proof $name").State -eq 'Ready' } 600 'the task'
            $code = (Get-ScheduledTaskInfo -TaskName "OwnRMM proof $name").LastTaskResult
            Unregister-ScheduledTask -TaskName "OwnRMM proof $name" -Confirm:$false
        } else { $code = $run.Wait(600) }
        $want = switch ($case.end) { 'cancel' { 1602 } 'kill' { $code } '' { 0 } default { 1603 } }
        if ($code -ne $want) { throw "$name ended with $code, not $want." }
        $stage = switch ($case.end) { '' { 'installed' } 'say' { 'failed' } 'fail' { 'failed' } 'refuse' { 'refused' } 'cancel' { 'cancelled' } 'kill' { 'killed' } }
        Search-Machine $name $stage $position $since

        if ($case.kind -in 'reference', 'product') {
            # The input is one-time: gone after success. After a failure it is still there for another try, and no copy is.
            $there = [OwnRMMProof.Run]::Holds($name, $inputFile)
            $copy = Test-Path -LiteralPath $staged
            if ($case.end -eq '' -and ($there -or -not [OwnRMMProof.Run]::Holds($name, $staged))) { $wrong += 'after success the input was not moved to the protected copy' }
            if ($case.end -in 'fail', 'cancel', 'refuse' -and (-not $there -or $copy)) { $wrong += 'after a failure the input was lost or a copy was left' }
        } elseif ($case.consume -eq 'property' -and $case.end -eq '' -and -not [OwnRMMProof.Run]::Holds($name, $staged)) { $wrong += 'the property did not reach the consumer' }

        if ($case.end -eq 'kill') {
            $again = $(if ($case.kind -in 'reference', 'product') { $case.line.Replace('{input}', $inputFile) } else { '' })
            $code = Invoke-Msiexec $name "/i ""$signal\proof.msi"" /qn /norestart /l*vx ""$Work\logs\$name-retry.log"" $again"
            if ($code -ne 0) { $wrong += "the retry ended with $code" }
            Search-Machine $name 'retried' $position $since
            if ($case.kind -in 'reference', 'product' -and ((Test-Path -LiteralPath $inputFile) -or -not (Test-Path -LiteralPath $staged))) { $wrong += 'the retry did not use the input' }
        }
        if ($case.end -in '', 'kill') {
            # The agent's package can be repaired only with a package at hand (PK-38).
            $what = $(if ($case.kind -eq 'product') { "/fvomus ""$signal\proof.msi""" } else { "/fomus $productCode" })
            $code = Invoke-Msiexec $name "$what /qn /norestart /l*vx ""$Work\logs\$name-repair.log"""
            if ($code -ne 0) { $wrong += "the repair ended with $code" }
            Search-Machine $name 'repaired' $position $since
            $code = Invoke-Msiexec $name "/x $productCode /qn /norestart /l*vx ""$Work\logs\$name-remove.log"""
            if ($code -ne 0) { $wrong += "the removal ended with $code" }
            Search-Machine $name 'removed' $position $null
            if (Test-Path -LiteralPath $staged) { $wrong += 'the removal left the protected copy' }
        }
    } catch {
        # One case that goes wrong fails the run, and does not hide what the others show.
        $wrong += "stopped: $($_.Exception.Message)"
        Stop-Process -Name msiexec, payload -Force -ErrorAction SilentlyContinue
    }
    $results.Add(@{ case = $case; wrong = $wrong; skipped = $false })
    Write-Output ("{0,-26} {1,5:n0} s" -f $name, $clock.Elapsed.TotalSeconds)
}
Set-InstallerDebug $false

# ---- One last search of everything, for what was written late or outside a case ----

Search-Machine 'end' 'end' $runPosition ([DateTime]::MinValue)
if ($WholeVolume) {
    foreach ($h in [OwnRMMProof.Search]::Volume()) {
        $hits.Add([PSCustomObject]@{ case = $h.Case; at = 'end/volume'; stage = 'volume'; place = Get-Place $h; where = $h.Where; users = $h.UserReadable; inUse = $h.InUse })
    }
}

# ---- Verdicts ----

$failed = 0
$report = foreach ($r in $results) {
    $case = $r.case
    # The packages, transforms and scripts the proof wrote for a control hold the marker by design.
    $mine = @($hits | Where-Object { $_.case -eq $case.name -and $_.place -ne 'source' })
    $places = @($mine | Group-Object place | ForEach-Object {
            [ordered]@{ place = $_.Name; where = @($_.Group.where | Select-Object -Unique | Select-Object -First 4); stages = @($_.Group.stage | Select-Object -Unique); users = [bool]($_.Group.users -contains $true); inUse = -not ($_.Group.inUse -contains $false) } })
    $wrong = @($r.wrong)
    if ($case.kind -in 'reference', 'product') {
        foreach ($p in $places) {
            if ($p.place -notin 'input', 'staged') { $wrong += "leaked: $($p.place) ($($p.stages -join ', '))" }
            elseif ($p.users -and -not $case.loose) { $wrong += "$($p.place) can be read by standard users" }
        }
    } elseif (-not $r.skipped) {
        foreach ($m in $case.must) { if ($m -notin $places.place) { $wrong += "not caught: $m" } }
    }
    if ($wrong) { $failed++ }
    [ordered]@{ case = $case.name; kind = $case.kind; ran = -not $r.skipped; ok = -not $wrong; wrong = $wrong; places = $places }
}
# What could not be read could hold a marker, so it is a failure too.
$unread = @([OwnRMMProof.Search]::Unread | Select-Object -Unique)
if ($unread) { $failed++ }
if ($WholeVolume -and [OwnRMMProof.Search]::VolumeFiles -lt 10000) { $failed++; $unread += 'the volume: too few files were found on it' }
$strays = @($hits | Where-Object { $_.case -notin $cases.name -and $_.place -ne 'source' } | ForEach-Object { "$($_.case): $($_.where)" })
if ($strays) { $failed++ }
$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
# The registry still says Windows 10 on Windows 11.
$edition = (Get-CimInstance Win32_OperatingSystem).Caption
$summary = [ordered]@{
    windows = "$edition $($os.CurrentBuildNumber).$($os.UBR)"; installer = (Get-Item "$windows\System32\msi.dll").VersionInfo.ProductVersion
    complete = -not $Only; wholeVolume = [bool]$WholeVolume; failed = $failed; strays = $strays
    read = [ordered]@{ files = [OwnRMMProof.Search]::FilesRead; bytes = [OwnRMMProof.Search]::BytesRead; values = [OwnRMMProof.Search]::ValuesRead
        logs = [OwnRMMProof.Search]::LogsRead; events = [OwnRMMProof.Search]::EventsRead; volumeFiles = [OwnRMMProof.Search]::VolumeFiles; gone = [OwnRMMProof.Search]::Gone; unread = $unread }
    seconds = [OwnRMMProof.Search]::Seconds; cases = @($report)
}
[System.IO.File]::WriteAllText("$Work\results.json", ($summary | ConvertTo-Json -Depth 8))
foreach ($r in $report) {
    Write-Output ("{0} {1}" -f $(if (-not $r.ran) { 'none' } elseif ($r.ok) { 'ok  ' } else { 'FAIL' }), $r.case)
    foreach ($p in $r.places) { Write-Output ("       {0} [{1}]{2}" -f $p.place, ($p.stages -join ', '), $(if ($p.users) { ' standard users may read it' } else { '' }) + $(if ($p.inUse) { ', held open' } else { '' })) }
    foreach ($w in $r.wrong) { Write-Output "       WRONG: $w" }
}
foreach ($u in $unread) { Write-Output "WRONG: not read: $u" }
foreach ($s in $strays) { Write-Output "WRONG: found outside every case: $s" }
Write-Output "$(@($report).Count) cases, $(@($report | Where-Object { -not $_.ran }).Count) not run, $failed failed. $($summary.windows)."
Write-Output "Seconds: $((@([OwnRMMProof.Search]::Seconds.GetEnumerator()) | ForEach-Object { "$($_.Key) $([int]$_.Value)" }) -join ', ')."
if ($failed) { exit 1 }
