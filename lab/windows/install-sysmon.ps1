<#
.SYNOPSIS
    Install or update Sysmon on a lab host with the ADLAB configuration.

.DESCRIPTION
    Expects the official Sysmon zip from https://learn.microsoft.com/sysinternals/downloads/sysmon
    extracted (or extractable) at -ZipPath. Run as Administrator on DC01 and WS01.
    No files are downloaded by this script.

.EXAMPLE
    .\install-sysmon.ps1 -ZipPath C:\Tools\Sysmon.zip
    .\install-sysmon.ps1 -ZipPath C:\Tools\Sysmon.zip -ConfigPath ..\sysmon\sysmonconfig.xml -Update
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ZipPath,
    [string]$ConfigPath = (Join-Path $PSScriptRoot '..\sysmon\sysmonconfig.xml'),
    [switch]$Update,
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell session on the lab host.'
}
if (-not (Test-Path $ZipPath)) { throw "Sysmon zip not found: $ZipPath" }
if (-not (Test-Path $ConfigPath)) { throw "Sysmon config not found: $ConfigPath" }

$config = (Resolve-Path $ConfigPath).Path

# Validate the XML before touching the service.
try {
    [xml]$xml = Get-Content -Path $config -Raw
    Write-Host "[ok] config parses (schemaversion $($xml.Sysmon.schemaversion))"
} catch {
    throw "Sysmon config is not valid XML: $($_.Exception.Message)"
}

if ($WhatIf) {
    Write-Host "[whatif] Sysmon64.exe -accepteula -i `"$config`"   (or -c for -Update)"
    return
}

$work = Join-Path $env:TEMP 'adlab-sysmon'
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Path $work | Out-Null
Expand-Archive -Path $ZipPath -DestinationPath $work -Force

$sysmon = Get-ChildItem -Path $work -Recurse -Filter 'Sysmon64.exe' | Select-Object -First 1
if (-not $sysmon) { throw 'Sysmon64.exe was not found inside the zip.' }

if ($Update) {
    & $sysmon.FullName -accepteula -c $config
} else {
    & $sysmon.FullName -accepteula -i $config
}
if ($LASTEXITCODE -ne 0) { throw "Sysmon exited with code $LASTEXITCODE" }

& $sysmon.FullName -c
