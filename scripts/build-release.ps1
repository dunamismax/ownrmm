#Requires -Version 5.1
<#
.SYNOPSIS
    Builds all files of a release for x64 from this folder's source, and says what they are.

.DESCRIPTION
    This is the second build that somebody makes on a PC of their own before they sign a release (docs/release-signing.md,
    TM-46). scripts/compare-release.sh runs it there and compares each file with CI's.

    It takes nothing that an earlier build left: the crates are fetched again, and Cargo checks each against Cargo.lock.

.PARAMETER Out
    A folder that is not there yet. The files are put into it.
#>
param([Parameter(Mandatory = $true)][string]$Out)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
if (Test-Path -LiteralPath $Out) { throw "$Out is there already." }
$work = "$Out.work"
if (Test-Path -LiteralPath $work) { throw "$work is there already." }
$env:CARGO_HOME = New-Item -ItemType Directory -Path "$work\cargo" | ForEach-Object FullName
$Out = New-Item -ItemType Directory -Path $Out | ForEach-Object FullName

foreach ($package in 'ownrmm-agent', 'ownrmm-cli') {
    & "$PSScriptRoot\agent-build.ps1" -Package $package -TargetDir "$work\target"
    if ($LASTEXITCODE -ne 0) { throw "agent-build.ps1 failed for $package (exit $LASTEXITCODE)." }
    Copy-Item -LiteralPath "$work\target\x86_64-pc-windows-msvc\release\$package.exe" -Destination $Out
    Copy-Item -LiteralPath "$work\target\x86_64-pc-windows-msvc\release\$package.THIRD-PARTY-NOTICES.txt" -Destination $Out
}
$exe = Join-Path $Out 'ownrmm-agent.exe'
$notices = Join-Path $Out 'ownrmm-agent.THIRD-PARTY-NOTICES.txt'
$helpOut = @(& $exe --help)
if ($LASTEXITCODE -ne 0) { throw "ownrmm-agent.exe --help failed (exit $LASTEXITCODE)." }
$version = [regex]::Match(($helpOut | Select-Object -First 1), '\d+\.\d+\.\d+').Value
if (-not $version) { throw 'The program does not say its version.' }
$msi = Join-Path $root 'installer\windows\msi'
& "$msi\build.ps1" -Exe $exe -Notices $notices -Architecture x64 -Version $version -Out (Join-Path $Out 'ownrmm-agent-x64.msi') | Out-Null
if ($LASTEXITCODE -ne 0) { throw "msi build.ps1 failed (exit $LASTEXITCODE)." }
foreach ($name in 'install-agent.ps1', 'write-input.ps1', 'make-transform.ps1', 'Msi.cs') {
    Copy-Item -LiteralPath (Join-Path $msi $name) -Destination $Out
}

$keysOut = @(& $exe updates keys)
if ($LASTEXITCODE -ne 0) { throw "ownrmm-agent.exe updates keys failed (exit $LASTEXITCODE)." }

"release version $version"
"release $($keysOut -join ' ')"
Get-ChildItem -LiteralPath $Out -File | Sort-Object Name | ForEach-Object {
    "release file $((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)"
}
Remove-Item -LiteralPath $work -Recurse -Force
