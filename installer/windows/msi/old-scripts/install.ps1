#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs and configures the OwnRMM Windows agent service with protected enrollment token input.

.DESCRIPTION
    KEPT FOR TESTS ONLY. It installed and removed the agent until the package took over (P4.4). lifecycle.ps1 uses it to
    make a PC that has such an agent, because the package has to take one over. It refuses to run without
    OWNRMM_PROOF_MACHINE=1. Install with the package: ../README.md.

    Installs ownrmm-agent.exe into a protected program directory (SE_DACL_PROTECTED, SYSTEM and
    Administrators writable only), writes service configuration, stages the enrollment token strictly
    through standard input (never command-line arguments, environment variables, registry values, or
    logs), registers the OwnRMMAgent LocalSystem service with crash recovery, starts the service, and
    verifies custody.

    Compatible with Windows PowerShell 5.1 (does not require PowerShell 7).

.PARAMETER Origin
    Lowercase DNS hostname of the OwnRMM agent endpoint (e.g. agent.example.com).

.PARAMETER EnrollmentToken
    Enrollment token as a SecureString (cannot be passed as a plaintext command-line string).

.PARAMETER TokenStdin
    Read the enrollment token from standard input (for automated scripted deployments).

.PARAMETER TokenFile
    Read the enrollment token from an administrator-protected local file (reparse points and
    non-administrator-readable files are refused).

.PARAMETER DeleteTokenFile
    Overwrite with zeroes and remove -TokenFile after staging the token.

.PARAMETER TrustLine
    The tenant's trust line (ownrmm-trust-v1...), which puts the PC in signed-script mode: it runs only what an operator has
    signed. Take it from whoever holds the root key, never from the server. It is no secret.

.PARAMETER AllowUnsignedScripts
    Go without signed-script mode. Whoever controls the server can then run anything on this PC.
    One of the two has to be there (PK-24).

.PARAMETER Proxy
    Optional unauthenticated HTTP CONNECT proxy formatted as <host>:<port> (no credentials, PR-6).

.PARAMETER Pin
    Optional list of 1 to 4 leaf SPKI SHA-256 pins (64 lowercase hex characters each, PR-4).

.PARAMETER AgentExe
    Path to ownrmm-agent.exe. Defaults to ownrmm-agent.exe beside this script.

.PARAMETER InstallDir
    Protected program directory. Defaults to C:\Program Files\OwnRMM.

.PARAMETER StateDir
    Protected state directory. Defaults to C:\ProgramData\OwnRMM.

.PARAMETER ServiceName
    Windows service name. Defaults to OwnRMMAgent.

.PARAMETER NoStart
    Install and verify custody without starting the service.
#>
# Note: Intentionally omits [CmdletBinding()] and [Parameter(...)] attributes so Windows PowerShell 5.1
# accepts redirected standard input and pipeline objects via $input without raising InputObjectNotBound
# (which would otherwise echo piped token text to stderr). Unknown arguments are rejected via $args below.
param(
    [string]$Origin,
    [System.Security.SecureString]$EnrollmentToken,
    [switch]$TokenStdin,
    [string]$TokenFile,
    [switch]$DeleteTokenFile,
    [string]$TrustLine,
    [switch]$AllowUnsignedScripts,
    [string]$Proxy,
    [string[]]$Pin,
    [string]$AgentExe,
    [string]$InstallDir = 'C:\Program Files\OwnRMM',
    [string]$StateDir = 'C:\ProgramData\OwnRMM',
    [string]$ServiceName = 'OwnRMMAgent',
    [switch]$NoStart,
    # Lab dev-ca build options only; release builds of ownrmm-agent refuse these flags (PR-1, PR-3).
    [int]$Port = 0,
    [string]$DevCaPath,
    [string]$ConnectAddr
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($env:OWNRMM_PROOF_MACHINE -ne '1') { throw 'This script is kept for tests only. Install, repair and remove the agent with its package (msiexec).' }

# Reject any unrecognized positional or named arguments without echoing them (PR-8: never echo secrets).
if ($args.Count -gt 0) {
    throw 'Unrecognized argument supplied. Pass enrollment tokens only via -TokenStdin, -EnrollmentToken, -TokenFile, or the interactive prompt.'
}
if ([string]::IsNullOrWhiteSpace($Origin)) {
    throw 'Missing required -Origin <hostname> parameter.'
}
if ([string]::IsNullOrWhiteSpace($TrustLine) -ne $AllowUnsignedScripts.IsPresent) {
    throw 'Say one of the two: -TrustLine <the trust line of the tenant>, or -AllowUnsignedScripts.'
}

$ProgramDirSddl  = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)'
$ProgramFileSddl = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)'

function Assert-NotReparsePoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing reparse point (symlink or junction): $Path"
        }
    }
}

function Assert-ProtectedTokenFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Token file not found: $Path"
    }
    Assert-NotReparsePoint -Path $Path
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected) {
        throw "Refusing token file without protected DACL (SE_DACL_PROTECTED required): $Path"
    }
    $allowedSids = @('S-1-5-18', 'S-1-5-32-544') # SYSTEM, BUILTIN\Administrators
    foreach ($rule in $acl.Access) {
        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        if ($allowedSids -notcontains $sid) {
            throw "Refusing token file accessible to non-administrator principal ($sid): $Path"
        }
    }
}

function Remove-FileSecurely {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return
    }
    Assert-NotReparsePoint -Path $Path
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $len = [int][Math]::Min([Math]::Max($fs.Length, 1024L), 65536L)
        $zeros = New-Object byte[] $len
        $fs.Position = 0
        $fs.Write($zeros, 0, $zeros.Length)
        $fs.Flush($true)
    } finally {
        if ($null -ne $fs) {
            $fs.Dispose()
        }
    }
    Remove-Item -LiteralPath $Path -Force
}

function Read-TokenBytesFromProtectedInput {
    param([Parameter(Mandatory = $false)][object[]]$PipelineItems)
    $sourceCount = 0
    if ($null -ne $EnrollmentToken) { $sourceCount++ }
    if ($TokenStdin.IsPresent) { $sourceCount++ }
    if (-not [string]::IsNullOrWhiteSpace($TokenFile)) { $sourceCount++ }
    if ($sourceCount -gt 1) {
        throw 'Specify at most one token input method: -EnrollmentToken, -TokenStdin, or -TokenFile.'
    }

    if ($TokenStdin.IsPresent) {
        $line = $null
        if ($null -ne $PipelineItems -and $PipelineItems.Count -gt 0) {
            $first = $PipelineItems[0]
            if ($first -is [System.Security.SecureString]) {
                $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($first)
                try {
                    $line = [System.Runtime.InteropServices.Marshal]::PtrToStringUni($bstr)
                } finally {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                }
            } elseif ($null -ne $first) {
                $line = [string]$first
            }
        } elseif ([Console]::IsInputRedirected) {
            $line = [Console]::In.ReadLine()
        } else {
            throw 'Standard input is not redirected and no pipeline token was supplied for -TokenStdin.'
        }
        if ($null -eq $line) {
            throw 'Standard input was empty; expected one OwnRMM enrollment token.'
        }
        $trimmed = $line.Trim()
        if ($trimmed.Length -gt 0 -and [int]$trimmed[0] -eq 0xFEFF) {
            $trimmed = $trimmed.Substring(1).Trim()
        }
        return [System.Text.Encoding]::ASCII.GetBytes($trimmed)
    }

    if (-not [string]::IsNullOrWhiteSpace($TokenFile)) {
        Assert-ProtectedTokenFile -Path $TokenFile
        $raw = [System.IO.File]::ReadAllBytes($TokenFile)
        try {
            if ($raw.Length -eq 0 -or $raw.Length -gt 1024) {
                throw 'Token file size must be between 1 and 1024 bytes.'
            }
            $text = [System.Text.Encoding]::UTF8.GetString($raw).Trim()
            if ($text.Length -gt 0 -and [int]$text[0] -eq 0xFEFF) {
                $text = $text.Substring(1).Trim()
            }
            return [System.Text.Encoding]::ASCII.GetBytes($text)
        } finally {
            [Array]::Clear($raw, 0, $raw.Length)
        }
    }

    $sec = $EnrollmentToken
    if ($null -eq $sec) {
        $sec = Read-Host -Prompt 'OwnRMM enrollment token' -AsSecureString
    }
    if ($null -eq $sec -or $sec.Length -eq 0) {
        throw 'Enrollment token cannot be empty.'
    }
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringUni($bstr)
        if ($null -eq $plain) {
            throw 'Failed to read SecureString enrollment token.'
        }
        return [System.Text.Encoding]::ASCII.GetBytes($plain.Trim())
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Assert-ValidEnrollmentTokenBytes {
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)
    # PR-27: ownrmm-enroll-v1.<43 base64url chars> = 60 ASCII bytes.
    if ($Bytes.Length -ne 60) {
        throw 'Enrollment token failed format validation (expected ownrmm-enroll-v1.<43 base64url chars>).'
    }
    $prefix = [System.Text.Encoding]::ASCII.GetBytes('ownrmm-enroll-v1.')
    for ($i = 0; $i -lt $prefix.Length; $i++) {
        if ($Bytes[$i] -ne $prefix[$i]) {
            throw 'Enrollment token failed format validation (invalid prefix).'
        }
    }
    for ($i = $prefix.Length; $i -lt $Bytes.Length; $i++) {
        $b = $Bytes[$i]
        $ok = ($b -ge 48 -and $b -le 57) -or ($b -ge 65 -and $b -le 90) -or ($b -ge 97 -and $b -le 122) -or ($b -eq 45) -or ($b -eq 95)
        if (-not $ok) {
            throw 'Enrollment token failed format validation (invalid base64url character).'
        }
    }
}

function Invoke-AgentProcess {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList,
        [Parameter(Mandatory = $false)][byte[]]$StdinBytes
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = ($null -ne $StdinBytes)

    $quotedArgs = New-Object System.Collections.Generic.List[string]
    foreach ($arg in $ArgumentList) {
        if ($arg -match '[\s"]') {
            $escaped = $arg -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1'
            $quotedArgs.Add('"' + $escaped + '"')
        } else {
            $quotedArgs.Add($arg)
        }
    }
    $psi.Arguments = [string]::Join(' ', $quotedArgs.ToArray())

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        if (-not $proc.Start()) {
            throw "Failed to start $ExePath"
        }
        if ($null -ne $StdinBytes) {
            try {
                $proc.StandardInput.BaseStream.Write($StdinBytes, 0, $StdinBytes.Length)
                $nl = [byte[]]@(10)
                $proc.StandardInput.BaseStream.Write($nl, 0, 1)
                $proc.StandardInput.BaseStream.Flush()
            } finally {
                $proc.StandardInput.Close()
            }
        }
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $stdout = $proc.StandardOutput.ReadToEnd()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        $proc.WaitForExit()
        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            StdOut   = $stdout.Trim()
            StdErr   = $stderr.Trim()
        }
    } finally {
        $proc.Dispose()
    }
}

# Validate arguments before touching disk or SCM.
if ($ServiceName -notmatch '^[A-Za-z0-9_-]{1,64}$') {
    throw 'ServiceName must be 1..64 ASCII letters, digits, underscore, or hyphen.'
}
if ($Origin -cmatch '[A-Z]' -or $Origin -match '[:/@?#\s]' -or $Origin.Length -gt 253) {
    throw 'Origin must be a valid lowercase DNS hostname (without scheme or port).'
}
# The agent may be replacing its own program. Its recovery service would take what happens here for a failed update (PK-26).
# An entry without its program is only waiting for its deletion.
$recovery = if ($ServiceName -eq 'OwnRMMAgent') { 'OwnRMMRecovery' } else { "${ServiceName}Recovery" }
if ($null -ne (Get-Service -Name $recovery -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath "$($InstallDir.TrimEnd('\')) Update\recovery.exe")) {
    throw "An update of the agent is not over ('$recovery' is there). Wait until 'ownrmm-agent.exe updates show' names no open update, and try again. In a quarantine, install the agent's package (msiexec /i)."
}
if ($null -ne (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
    throw "Windows service '$ServiceName' is already installed. Run uninstall.ps1 first before reinstalling."
}

if ([string]::IsNullOrWhiteSpace($AgentExe)) {
    $AgentExe = Join-Path -Path $PSScriptRoot -ChildPath 'ownrmm-agent.exe'
}
if (-not (Test-Path -LiteralPath $AgentExe -PathType Leaf)) {
    throw "Agent executable not found: $AgentExe"
}
Assert-NotReparsePoint -Path $AgentExe

$pipelineItems = @($input)
$tokenBytes = Read-TokenBytesFromProtectedInput -PipelineItems $pipelineItems
try {
    Assert-ValidEnrollmentTokenBytes -Bytes $tokenBytes

    # An agent that the console removed is still being deleted, by the program that would be replaced below (PK-22).
    if (Test-Path -LiteralPath (Join-Path -Path $StateDir -ChildPath 'removal.pending')) {
        throw 'An earlier agent is still being removed from this PC. Wait a minute and try again. If it stays like this, run uninstall.ps1 first.'
    }

    # 1. Create and lock down C:\Program Files\OwnRMM (SE_DACL_PROTECTED, TM-39).
    Assert-NotReparsePoint -Path $InstallDir
    if (-not (Test-Path -LiteralPath $InstallDir -PathType Container)) {
        $null = New-Item -Path $InstallDir -ItemType Directory -Force
    }
    Assert-NotReparsePoint -Path $InstallDir
    $dirAcl = New-Object System.Security.AccessControl.DirectorySecurity
    $dirAcl.SetSecurityDescriptorSddlForm($ProgramDirSddl)
    Set-Acl -LiteralPath $InstallDir -AclObject $dirAcl

    $targetExe = Join-Path -Path $InstallDir -ChildPath 'ownrmm-agent.exe'
    Assert-NotReparsePoint -Path $targetExe
    $srcFull = [System.IO.Path]::GetFullPath($AgentExe)
    $dstFull = [System.IO.Path]::GetFullPath($targetExe)
    if (-not [string]::Equals($srcFull, $dstFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        Copy-Item -LiteralPath $srcFull -Destination $dstFull -Force
    }
    Assert-NotReparsePoint -Path $dstFull
    $fileAcl = New-Object System.Security.AccessControl.FileSecurity
    $fileAcl.SetSecurityDescriptorSddlForm($ProgramFileSddl)
    Set-Acl -LiteralPath $dstFull -AclObject $fileAcl

    # 2. Build install argument list (token is NEVER in argv or environment, only piped to stdin).
    $installArgs = New-Object System.Collections.Generic.List[string]
    $installArgs.Add('install')
    $installArgs.Add('--origin')
    $installArgs.Add($Origin)
    $installArgs.Add('--state-dir')
    $installArgs.Add($StateDir)
    $installArgs.Add('--service-name')
    $installArgs.Add($ServiceName)
    $installArgs.Add('--exe')
    $installArgs.Add($dstFull)
    $installArgs.Add('--enroll-token-stdin')
    if ($AllowUnsignedScripts.IsPresent) {
        $installArgs.Add('--allow-unsigned-scripts')
    } else {
        $installArgs.Add('--trust')
        $installArgs.Add($TrustLine.Trim())
    }

    if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
        $installArgs.Add('--proxy')
        $installArgs.Add($Proxy)
    }
    if ($null -ne $Pin) {
        foreach ($p in $Pin) {
            if (-not [string]::IsNullOrWhiteSpace($p)) {
                $installArgs.Add('--pin')
                $installArgs.Add($p)
            }
        }
    }
    if ($Port -gt 0) {
        $installArgs.Add('--port')
        $installArgs.Add([string]$Port)
    }
    if (-not [string]::IsNullOrWhiteSpace($DevCaPath)) {
        $installArgs.Add('--dev-ca')
        $installArgs.Add($DevCaPath)
    }
    if (-not [string]::IsNullOrWhiteSpace($ConnectAddr)) {
        $installArgs.Add('--connect')
        $installArgs.Add($ConnectAddr)
    }

    $res = Invoke-AgentProcess -ExePath $dstFull -ArgumentList $installArgs.ToArray() -StdinBytes $tokenBytes
    if ($res.ExitCode -ne 0) {
        throw "ownrmm-agent install failed (exit $($res.ExitCode)): $($res.StdErr)"
    }
} finally {
    if ($null -ne $tokenBytes) {
        [Array]::Clear($tokenBytes, 0, $tokenBytes.Length)
    }
    if ($DeleteTokenFile.IsPresent -and -not [string]::IsNullOrWhiteSpace($TokenFile)) {
        Remove-FileSecurely -Path $TokenFile
    }
}

# 3. Start the Windows service unless -NoStart was requested.
if (-not $NoStart.IsPresent) {
    $startRes = Invoke-AgentProcess -ExePath $dstFull -ArgumentList @('start', '--service-name', $ServiceName)
    if ($startRes.ExitCode -ne 0) {
        throw "ownrmm-agent start failed (exit $($startRes.ExitCode)): $($startRes.StdErr)"
    }
}

# 4. Verify custody (quoted SCM path, protected ACLs, crash recovery, zero listening ports).
$verifyRes = Invoke-AgentProcess -ExePath $dstFull -ArgumentList @(
    'verify-custody',
    '--service-name', $ServiceName,
    '--state-dir', $StateDir,
    '--exe', $dstFull
)
if ($verifyRes.ExitCode -ne 0) {
    throw "ownrmm-agent verify-custody failed (exit $($verifyRes.ExitCode)): $($verifyRes.StdErr)"
}

Write-Output "OwnRMM agent installed successfully (service=$ServiceName, exe=$dstFull, state=$StateDir)."
if (-not [string]::IsNullOrWhiteSpace($verifyRes.StdOut)) {
    Write-Output $verifyRes.StdOut
}
