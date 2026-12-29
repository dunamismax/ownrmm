#Requires -Version 5.1
<#
.SYNOPSIS
    Builds a program of OwnRMM for release, so that another machine gets the same bytes from the same source.

.DESCRIPTION
    CI builds with this script, and so does whoever compares CI's build with their own (docs/release-signing.md, TM-46).
    Three things made two builds of one source differ, and this and .cargo/config.toml take each away:

    - The time of the build, which the linker writes. /Brepro in .cargo/config.toml puts a hash there.
    - The compiler. A runner's image brings a new one every few weeks. This script takes one exact MSVC toolset, Windows SDK
      and, for x64, NASM, and fails where they are not installed.
    - The folder of the crates, which carries the name of whoever builds. The compilers write it into messages. This script
      has them write "crates" in its place.

    The folders of the source and of the build make no difference.

.PARAMETER Package
    ownrmm-agent or ownrmm-cli.
.PARAMETER Target
    The target triple.
.PARAMETER TargetDir
    Cargo's folder for the build.
#>
param(
    [ValidateSet('ownrmm-agent', 'ownrmm-cli')][string]$Package = 'ownrmm-agent',
    [ValidateSet('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc')][string]$Target = 'x86_64-pc-windows-msvc',
    [string]$TargetDir = 'target'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)

# The toolset that Visual Studio 2022 ended with. GitHub's images have it beside their newer one.
$toolset = '14.44.35207'
$sdk = '10.0.26100.0'
$assembler = '2.16.01'

# An environment that sets RUSTFLAGS would replace the flags of .cargo/config.toml, without a word.
foreach ($name in 'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS') {
    if (Test-Path "Env:$name") { throw "$name is set. It would replace the flags of .cargo/config.toml." }
}
# Inside a developer's command prompt the compilers come from its PATH and not from the version below.
if (Test-Path Env:VCINSTALLDIR) { throw 'Run this outside a Visual Studio command prompt, which chooses its own compiler.' }

$kits = (Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Microsoft SDKs\Windows\v10.0').InstallationFolder
if (-not (Test-Path -LiteralPath (Join-Path $kits "Lib\$sdk\um\x64\kernel32.lib"))) { throw "Windows SDK $sdk is not installed." }
$tools = Get-ChildItem -Path "${env:ProgramFiles(x86)}\Microsoft Visual Studio\*\*", "$env:ProgramFiles\Microsoft Visual Studio\*\*" `
    -Directory -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName "VC\Tools\MSVC\$toolset" } |
    Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $tools) { throw "The MSVC toolset $toolset is not installed." }
# Only the x64 build of aws-lc-sys assembles with it (Q-92). Two packagers' builds of this version gave the same program.
$nasm = Get-Command nasm.exe -ErrorAction SilentlyContinue | Select-Object -First 1
if ($Target -like 'x86_64-*') {
    $found = if ($nasm) { "$(& $nasm.Source -v)" } else { 'none' }
    if ($found -notmatch "^NASM version $([regex]::Escape($assembler))( |$)") { throw "NASM $assembler has to be on the PATH, and there is: $found" }
}
$env:VCToolsVersion = $toolset
$env:WindowsSdkDir = $kits
$env:WindowsSDKVersion = "$sdk\"

function Invoke-Cargo {
    # Cargo reports its progress on standard error, which is no error here: its exit code is what counts.
    $ErrorActionPreference = 'Continue'
    & cargo @args 2>&1 | ForEach-Object { "$_" } | Out-Host
    if ($LASTEXITCODE) { throw "cargo $($args[0]) failed." }
}

function Invoke-CargoCaptureJson {
    param([string]$OutFile, [string[]]$CargoArgs)
    $ErrorActionPreference = 'Continue'
    $lines = New-Object System.Collections.Generic.List[string]
    & cargo @CargoArgs 2>&1 | ForEach-Object {
        if ($_ -is [System.Management.Automation.ErrorRecord]) {
            "$($_.Exception.Message)" | Out-Host
        } else {
            $lines.Add("$_")
        }
    }
    if ($LASTEXITCODE) { throw "cargo $($CargoArgs[0]) failed." }
    [System.IO.File]::WriteAllLines($OutFile, $lines, (New-Object System.Text.UTF8Encoding $false))
}

function Invoke-Tool {
    param([string]$ExePath, [string[]]$ToolArgs)
    $ErrorActionPreference = 'Continue'
    & $ExePath @ToolArgs 2>&1 | ForEach-Object { "$_" } | Out-Host
    if ($LASTEXITCODE) { throw "$ExePath failed." }
}

# The crates have to be there before their folders can be named.
Invoke-Cargo fetch --locked --target $Target
$cargoHome = if (Test-Path Env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
$index = @(Get-ChildItem -LiteralPath (Join-Path $cargoHome 'registry\src') -Directory -Filter 'index.crates.io-*')
if ($index.Count -ne 1) { throw "There are $($index.Count) folders of crates.io in $cargoHome, and not one." }
$index = $index[0].FullName

# aws-lc-sys gives its files to the C compiler under the short names of their folders, where the drive has any.
$locked = [regex]::Match([IO.File]::ReadAllText("$PWD\Cargo.lock"), '(?m)^name = "aws-lc-sys"\r?\nversion = "([^"]+)"').Groups[1].Value
$crate = Join-Path $index "aws-lc-sys-$locked"
if (-not (Test-Path -LiteralPath $crate)) { throw "The crate aws-lc-sys $locked is not in $index." }
if ($crate -match '\s') { throw "The folder $crate has a space in its name, and the C compiler's flags cannot carry one. Build as a user, or in a folder, without." }
$short = (New-Object -ComObject Scripting.FileSystemObject).GetFolder($crate).ShortPath
# x64 is compiled by Microsoft's compiler and ARM64 by clang-cl. Each has a word of its own for this.
$env:AWS_LC_SYS_CFLAGS = (@($crate, $short) | Select-Object -Unique | ForEach-Object {
        if ($Target -like 'aarch64-*') { "-fmacro-prefix-map=$_\=" } else { "/d1trimfile:$_\" }
    }) -join ' '

$noticesWork = Join-Path ([System.IO.Path]::GetTempPath()) ("ownrmm-notices-" + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $noticesWork
try {
    $buildLog = Join-Path $noticesWork 'build.jsonl'
    Invoke-CargoCaptureJson -OutFile $buildLog -CargoArgs @(
        'build', '--release', '--locked', '-p', $Package, '--target', $Target, '--target-dir', $TargetDir,
        '--message-format=json-render-diagnostics',
        '--config', "target.$Target.rustflags=['--remap-path-prefix=$index=crates']"
    )

    $noticesExe = Join-Path $noticesWork 'third-party-notices.exe'
    $noticesOut = Join-Path $TargetDir "$Target\release\$Package.THIRD-PARTY-NOTICES.txt"
    Invoke-Tool -ExePath 'rustc' -ToolArgs @('--edition', '2024', '-O', '-D', 'warnings', 'scripts\third-party-notices.rs', '-o', $noticesExe)
    Invoke-Tool -ExePath $noticesExe -ToolArgs @(
        '--build-log', $buildLog,
        '--target', $Target,
        '--program', $Package,
        '--out', $noticesOut
    )
} finally {
    Remove-Item -LiteralPath $noticesWork -Recurse -Force -ErrorAction SilentlyContinue
}

# If two builds differ all the same, these sums say whether the tools did: a later repair of the same toolset or SDK comes
# into a folder of the same name.
$cpu = if ($Target -like 'aarch64-*') { 'arm64' } else { 'x64' }
"tool $((& rustc --version))"
foreach ($file in $(if ($nasm) { $nasm.Source }), "$tools\bin\Hostx64\x64\cl.exe", "$tools\bin\Hostx64\$cpu\link.exe", "$tools\lib\$cpu\libcmt.lib",
    "$tools\lib\$cpu\libvcruntime.lib", "${kits}Lib\$sdk\ucrt\$cpu\libucrt.lib", "${kits}Lib\$sdk\um\$cpu\kernel32.lib") {
    if ($file -and (Test-Path -LiteralPath $file)) {
        "tool $((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant())  $(Split-Path $file -Leaf)"
    }
}
$built = Join-Path $TargetDir "$Target\release\$Package.exe"
$notices = Join-Path $TargetDir "$Target\release\$Package.THIRD-PARTY-NOTICES.txt"
"built $((Get-FileHash -LiteralPath $built -Algorithm SHA256).Hash.ToLowerInvariant())  $built"
"built $((Get-FileHash -LiteralPath $notices -Algorithm SHA256).Hash.ToLowerInvariant())  $notices"
