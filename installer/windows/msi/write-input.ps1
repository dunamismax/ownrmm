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

.EXAMPLE
    .\write-input.ps1 -TrustLine ownrmm-trust-v1.<the rest of the line>
    msiexec /i ownrmm-agent.msi /qn SERVERHOST=agent.example.com
#>
param([string]$TrustLine, [switch]$AllowUnsignedScripts)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$folder = [Environment]::GetFolderPath('CommonApplicationData') + '\OwnRMM'
$folderList = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

if ([string]::IsNullOrWhiteSpace($TrustLine) -ne $AllowUnsignedScripts.IsPresent) {
    throw 'Say one of the two: -TrustLine <the tenant''s trust line>, or -AllowUnsignedScripts. Nothing was written.'
}
if (-not $AllowUnsignedScripts) {
    $TrustLine = $TrustLine.Trim()
    # Setup checks it in full. This finds a line that was cut off or mixed up with a token.
    if (-not [regex]::IsMatch($TrustLine, '\Aownrmm-trust-v1\.[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}\.[0-9]{1,16}\.[0-9a-f]{8}\z')) { throw 'That is not a trust line. Nothing was written.' }
}

$line = $null
if ([Console]::IsInputRedirected) { $line = [Console]::In.ReadLine() } else {
    $typed = Read-Host -Prompt 'Enrollment token' -AsSecureString
    $text = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($typed)
    try { $line = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($text) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($text) }
}
if ($null -eq $line) { throw 'There was no token on standard input.' }
$line = $line.Trim([char]0xFEFF, ' ', "`t", "`r")
$none = $line.Length -eq 0 -and -not $AllowUnsignedScripts
if (-not $none -and -not [regex]::IsMatch($line, '\Aownrmm-enroll-v1\.[A-Za-z0-9_-]{43}\z')) { throw 'That is not an enrollment token. Nothing was written.' }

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
$advice = "$folder was not made by OwnRMM, or somebody other than SYSTEM and Administrators can change it. Check what is in it, delete it, and run this again."
if ([System.IO.Directory]::Exists($folder) -and -not (Test-Ours)) {
    # An empty one is of use to nobody. One with something in it stays.
    if ([System.IO.File]::GetAttributes($folder) -band [System.IO.FileAttributes]::ReparsePoint) { throw $advice }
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
$list.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)')
$choice = if ($AllowUnsignedScripts) { 'ownrmm-allow-unsigned-scripts' } else { $TrustLine }
$bytes = [System.Text.Encoding]::ASCII.GetBytes($(if ($none) { $choice } else { "$line`r`n$choice" }))
$file = [System.IO.FileStream]::new("$folder\enroll.input", 'CreateNew', 'Write', 'None', 4096, 'WriteThrough', $list)
try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose(); [Array]::Clear($bytes, 0, $bytes.Length) }
if ($none) { 'The trust line is in its protected place. There is no token, so only a PC that is enrolled already can use it.' }
elseif ($AllowUnsignedScripts) { 'The enrollment token is in its protected place. This PC will run whatever its server sends.' }
else { 'The enrollment token and the trust line are in their protected place.' }
