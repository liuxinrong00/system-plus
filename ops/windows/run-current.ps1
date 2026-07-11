[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ConfigPath,
    [string]$NodePath = "node.exe"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "common.ps1")

$installRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$release = Get-SystemPlusCurrentRelease -InstallRoot $installRoot
$configuration = Resolve-SystemPlusPath -Path $ConfigPath -Name "Configuration path"
Invoke-SystemPlusConfigCheck -NodePath $NodePath -ReleasePath $release -ConfigPath $configuration
$serverEntry = Get-SystemPlusServerEntry -ReleasePath $release

$env:SYSTEM_PLUS_CONFIG = $configuration
try {
    & $NodePath $serverEntry
    exit $LASTEXITCODE
}
finally {
    Remove-Item Env:SYSTEM_PLUS_CONFIG -ErrorAction SilentlyContinue
}
