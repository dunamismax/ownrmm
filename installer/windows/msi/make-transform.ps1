#Requires -Version 5.1
<#
.SYNOPSIS
    Writes the transform that tells the agent's package its settings when Group Policy installs it.

.DESCRIPTION
    A Group Policy software installation takes no command line. It takes transforms. This one holds the server's name and
    where the protected input is if it is not in its fixed place, and never a token: every user of the domain can read it (PK-6, PK-29).

    One transform fits every later version of the package too.

.EXAMPLE
    .\make-transform.ps1 -Package ownrmm-agent-x64.msi -ServerHost agent.example.com -Out ownrmm-server.mst
#>
param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$ServerHost,
    [Parameter(Mandatory)][string]$Out,
    [string]$ServerProxy, [string]$ServerPins,
    [string]$EnrollFile
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($ServerHost -cnotmatch '\A[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?\z') { throw 'The server is a host name in lower case, without https:// and without a port.' }
foreach ($v in $ServerProxy, $ServerPins, $EnrollFile) {
    if ($v -match '["\r\n]') { throw 'A setting cannot have a quotation mark in it.' }
    # The package takes a token in no property (PK-6). In a transform it would lie on a share for everybody.
    if ($v -match 'ownrmm-enroll-v1') { throw 'That is a token. It belongs into the input and never into a transform.' }
}
if (-not ('OwnRMMSetup.Database' -as [type])) { Add-Type -Path "$PSScriptRoot\Msi.cs" }
$Package = (Resolve-Path -LiteralPath $Package).ProviderPath
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
if (Test-Path -LiteralPath $Out) { throw "$Out is there already." }
$settings = [ordered]@{ SERVERHOST = $ServerHost; SERVERPROXY = $ServerProxy; SERVERPINS = $ServerPins; ENROLLFILE = $EnrollFile }
$copy = [System.IO.Path]::GetTempFileName()
try {
    [System.IO.File]::Copy($Package, $copy, $true)
    $old = New-Object OwnRMMSetup.Database $Package, 0
    $new = New-Object OwnRMMSetup.Database $copy, 1
    try {
        foreach ($k in $settings.Keys) { if ($settings[$k]) { $new.Run('INSERT INTO `Property` (`Property`, `Value`) VALUES (?, ?)', @($k, $settings[$k])) } }
        $new.Commit()
        $new.WriteTransform($old, $Out)
    } finally { $new.Dispose(); $old.Dispose() }
} finally { [System.IO.File]::Delete($copy) }
"$Out holds " + (($settings.Keys | Where-Object { $settings[$_] } | ForEach-Object { "$_=$($settings[$_])" }) -join ' ')
