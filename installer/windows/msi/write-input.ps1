#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Puts an enrollment token, and whether this PC runs only signed scripts, where the agent's package looks for them, so
    that only SYSTEM and Administrators can read and change them.

.DESCRIPTION
    Reads one token from standard input, or asks for it at the keyboard. It writes C:\ProgramData\OwnRMM\enroll.input and
    makes that folder if it is missing. It never takes the token as an argument, and hands it to no cmdlet: with module
    logging on, Windows PowerShell writes every cmdlet's parameters to its event log (P4.4a).

    It refuses a folder that somebody else made, as the package does (PK-9), and never overwrites an input. Owner and
    access list do not show who made a folder: a user can move one there that Administrators own. So a folder of ours has
    a random value in it, and the registry, where only administrators can write, has the hash of that value.

.PARAMETER TrustLine
    The tenant's trust line, which starts with ownrmm-trust-v1. It puts the PC in signed-script mode: it runs only what an
    operator has signed. Take the line from whoever holds the root key, never from the server. It is no secret. A PC that is
    enrolled already needs no token to join: press Enter instead, or give an empty line.

.PARAMETER AllowUnsignedScripts
    The PC goes without signed-script mode. Whoever controls the server can then run anything on it. This changes nothing on
    a PC that is in the mode already.

.PARAMETER TokenFile
    For a startup script of Group Policy (README.md, "Group Policy"). Takes the token from this file, which may be on a
    share, instead of asking for it. It does nothing where the agent is installed. It replaces an input that is there,
    because the policy says what the PC gets. If the file is gone from its folder, the deployment is over: an input that an
    earlier start wrote is deleted, and one that an administrator wrote stays. An input that this wrote belongs to SYSTEM,
    and one that was written by hand to Administrators.

.PARAMETER TokenVariable
    For a job of another management tool, which gives a script its secrets as environment variables. The name of the
    variable with the token, never the token itself. The variable is removed from this process at once, so that nothing
    started later inherits it (PK-33).

.PARAMETER Replace
    Replaces an input that is there. An earlier job may have been cut off and have left one.

.PARAMETER Remove
    Deletes the input and writes nothing: for a job that gives up. A folder that is not ours is left alone.

.EXAMPLE
    .\write-input.ps1 -TrustLine ownrmm-trust-v1.<the rest of the line>
    msiexec /i ownrmm-agent.msi /qn SERVERHOST=agent.example.com
#>
param([string]$TrustLine, [switch]$AllowUnsignedScripts, [string]$TokenFile, [string]$TokenVariable, [switch]$Replace, [switch]$Remove)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Group Policy logs only that a startup script failed (event 1130), so this says why. The source is one that Windows has.
function Write-Reason([string]$Text, [string]$Kind, [int]$Id) { try { [System.Diagnostics.EventLog]::WriteEntry('Application', "OwnRMM, write-input.ps1: $Text", $Kind, $Id) } catch { } }
trap { if ($TokenFile) { Write-Reason $_.Exception.Message 'Error' 140 }; break }
$line = $null
if ($args.Count) { throw 'There is an argument that this script does not know. If it was a token, revoke it: a command line is written to logs. Nothing was written.' }
if ($TokenVariable) {
    # Neither message repeats the name: somebody may have given the token itself.
    if (-not [regex]::IsMatch($TokenVariable, '\A[A-Za-z_][A-Za-z0-9_]{0,63}\z')) { throw '-TokenVariable takes the name of an environment variable. If that was a token, revoke it: a command line is written to logs. Nothing was written.' }
    $line = [Environment]::GetEnvironmentVariable($TokenVariable, 'Process')
    [Environment]::SetEnvironmentVariable($TokenVariable, $null, 'Process')
    if ([string]::IsNullOrWhiteSpace($line)) { throw 'The environment variable that -TokenVariable names is not set, or is empty. Nothing was written.' }
    if ($TokenFile) { throw 'The token comes from -TokenFile or from -TokenVariable, not from both. Nothing was written.' }
}
$folder = [Environment]::GetFolderPath('CommonApplicationData') + '\OwnRMM'
$folderList = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

if (-not $Remove -and [string]::IsNullOrWhiteSpace($TrustLine) -ne $AllowUnsignedScripts.IsPresent) {
    throw 'Say one of the two: -TrustLine <the tenant''s trust line>, or -AllowUnsignedScripts. Nothing was written.'
}
if (-not $AllowUnsignedScripts -and -not $Remove) {
    $TrustLine = $TrustLine.Trim()
    # Setup checks it in full. This finds a line that was cut off or mixed up with a token.
    if (-not [regex]::IsMatch($TrustLine, '\Aownrmm-trust-v1\.[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}\.[0-9]{1,16}\.[0-9a-f]{8}\z')) { throw 'That is not a trust line. Nothing was written.' }
}

$target = "$folder\enroll.input"
$withdrawn = $false
if ($Remove -or $TokenVariable) { } elseif ($TokenFile) {
    # The same start of the PC may have installed the agent just before this script ran.
    if ([Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\OwnRMMAgent')) { 'The agent is installed. Nothing to do.'; exit 0 }
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw '-TokenFile is for a startup script, which runs as SYSTEM.' }
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        try {
            $source = [System.IO.FileStream]::new($TokenFile, 'Open', 'Read', 'Read')
            try {
                $raw = [byte[]]::new(1025); $length = 0
                while (($read = $source.Read($raw, $length, $raw.Length - $length)) -gt 0) { $length += $read }
            } finally { $source.Dispose() }
            if ($length -gt 1024) { throw [System.IO.InvalidDataException]::new('The token file is too large.') }
            # UTF-8, or whatever its first bytes say: Windows PowerShell writes UTF-16.
            $line = [System.IO.StreamReader]::new([System.IO.MemoryStream]::new($raw, 0, $length), [System.Text.Encoding]::UTF8, $true).ReadToEnd(); [Array]::Clear($raw, 0, $raw.Length)
            break
        } catch {
            $why = $_.Exception.GetBaseException()
            if ($why -is [System.IO.FileNotFoundException]) { $withdrawn = $true; break }
            # The network may need a moment after a start. No right to read is an answer. One try can take half a minute.
            if ($why -is [System.UnauthorizedAccessException] -or $why -is [System.IO.InvalidDataException] -or $clock.Elapsed.TotalSeconds -ge 30) { throw "The token file could not be read: $($why.Message)" }
            [System.Threading.Thread]::Sleep(2000)
        }
    }
} elseif ([Console]::IsInputRedirected) { $line = [Console]::In.ReadLine() } else {
    $typed = Read-Host -Prompt 'Enrollment token' -AsSecureString
    $text = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($typed)
    try { $line = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($text) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($text) }
}
if ($withdrawn -or $Remove) { $line = '' }
if ($null -eq $line) { throw 'There was no token on standard input.' }
$line = $line.Trim([char]0xFEFF, ' ', "`t", "`r", "`n")
$none = $line.Length -eq 0 -and -not $AllowUnsignedScripts -and -not $TokenFile
if (-not $none -and -not $withdrawn -and -not $Remove -and -not [regex]::IsMatch($line, '\Aownrmm-enroll-v1\.[A-Za-z0-9_-]{43}\z')) { throw 'That is not an enrollment token. Nothing was written.' }

# The same place for 32-bit PowerShell, which other management tools use.
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
$record = 'SOFTWARE\OwnRMM Folders'
$name = $folder.ToLowerInvariant()
function Get-Hash([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}
function Test-Ours {
    $key = $machine.OpenSubKey($record)
    if ($null -eq $key -or -not [System.IO.File]::Exists("$folder\folder.id")) { return $false }
    try {
        for ($try = 0; ; $try++) {
            # Something may have it open for a moment.
            try { return (Get-Hash ([System.IO.File]::ReadAllBytes("$folder\folder.id"))) -ceq $key.GetValue($name) } catch { if ($try -ge 20) { return $false } }
            [System.Threading.Thread]::Sleep(50)
        }
    } finally { $key.Dispose() }
}
function Test-Written {
    # Whether an earlier start wrote the input that is there. Looked at only in a folder that is ours.
    if (-not [System.IO.File]::Exists($target)) { return $false }
    return [System.IO.File]::GetAccessControl($target, 'Owner').GetOwner([System.Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-18'
}
function Remove-Input {
    # Something may have it open for a moment. As long as setup tries (PK-28).
    for ($try = 0; ; $try++) {
        try { $old = [System.IO.FileStream]::new($target, 'Open', 'Write', 'None', 4096, 'WriteThrough'); break } catch { if ($try -ge 100) { throw } }
        [System.Threading.Thread]::Sleep(50)
    }
    try { $zero = [byte[]]::new($old.Length); $old.Write($zero, 0, $zero.Length); $old.Flush($true) } finally { $old.Dispose() }
    [System.IO.File]::Delete($target)
}
if ($Remove) {
    if (-not [System.IO.File]::Exists($target)) { 'There is no enrollment input.'; exit 0 }
    if (-not (Test-Ours)) { throw "$target is in a folder that was not made by OwnRMM, so it was left alone. Look at what it is. If it holds a token, revoke that." }
    Remove-Input; 'The enrollment input was deleted.'
    exit 0
}
if ($withdrawn) {
    $said = "There is no file $TokenFile. If the deployment is not over, its name is wrong."
    if ((Test-Ours) -and (Test-Written)) { Remove-Input; $said += ' The input that an earlier start wrote was deleted.' }
    Write-Reason $said 'Warning' 141
    $said; exit 0
}
$advice = "$folder was not made by OwnRMM, or somebody other than SYSTEM and Administrators can change it. Check what is in it, delete it, and run this again."
if ([System.IO.Directory]::Exists($folder) -and -not (Test-Ours)) {
    # An empty one is of use to nobody. One with something in it stays.
    if ([System.IO.File]::GetAttributes($folder) -band [System.IO.FileAttributes]::ReparsePoint) { throw $advice }
    # Not even a lone folder.id is deleted here: a user who made the folder could lead that through a link.
    try { [System.IO.Directory]::Delete($folder) } catch { throw $advice }
}
if (-not [System.IO.Directory]::Exists($folder)) {
    # It is made under a name that nobody can guess, moved, which fails if somebody was faster, and recorded last. So there
    # is never one with half a proof, or a second one that the record would fit.
    $new = "$folder.$([Guid]::NewGuid().ToString('N'))"
    $acl = [System.Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm($folderList)
    [void][System.IO.Directory]::CreateDirectory($new, $acl)
    try {
        $random = [byte[]]::new(32)
        $source = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $source.GetBytes($random) } finally { $source.Dispose() }
        $proof = [System.Text.Encoding]::ASCII.GetBytes([BitConverter]::ToString($random).Replace('-', '').ToLowerInvariant())
        $file = [System.IO.FileStream]::new("$new\folder.id", [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::WriteThrough)
        try { $file.Write($proof, 0, $proof.Length); $file.Flush($true) } finally { $file.Dispose() }
        # It cannot be moved while a virus scanner reads the file in it.
        for ($try = 0; ; $try++) {
            try { [System.IO.Directory]::Move($new, $folder); break } catch { if ($try -ge 20 -or [System.IO.Directory]::Exists($folder)) { throw } }
            [System.Threading.Thread]::Sleep(50)
        }
    } catch { [System.IO.Directory]::Delete($new, $true); throw }
    # An installation that runs at the same time may have made its own by now.
    if ((Get-Hash ([System.IO.File]::ReadAllBytes("$folder\folder.id"))) -cne (Get-Hash $proof)) { throw 'Another installation is running. Run this again when it has ended.' }
    $key = $machine.CreateSubKey($record)
    try { $key.SetValue($name, (Get-Hash $proof)); $key.Flush() } finally { $key.Dispose() }
}
$there = [System.IO.DirectoryInfo]::new($folder)
$has = $there.GetAccessControl()
$owner = $has.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
$trusted = 'S-1-5-18', 'S-1-5-32-544'
$others = @($has.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -notin $trusted })
if (($there.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -or $owner -notin $trusted -or -not $has.AreAccessRulesProtected -or $others.Count -or -not (Test-Ours)) { throw $advice }

$list = [System.Security.AccessControl.FileSecurity]::new()
$list.SetSecurityDescriptorSddlForm("O:$(if ($TokenFile) { 'SY' } else { 'BA' })G:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)")
$choice = if ($AllowUnsignedScripts) { 'ownrmm-allow-unsigned-scripts' } else { $TrustLine }
$bytes = [System.Text.Encoding]::ASCII.GetBytes($(if ($none) { $choice } else { "$line`r`n$choice" }))
if (($TokenFile -or $Replace) -and [System.IO.File]::Exists($target)) { Remove-Input }
$file = [System.IO.FileStream]::new($target, 'CreateNew', 'Write', 'None', 4096, 'WriteThrough', $list)
try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose(); [Array]::Clear($bytes, 0, $bytes.Length) }
if ($none) { 'The trust line is in its protected place. There is no token, so only a PC that is enrolled already can use it.' }
elseif ($AllowUnsignedScripts) { 'The enrollment token is in its protected place. This PC will run whatever its server sends.' }
else { 'The enrollment token and the trust line are in their protected place.' }
