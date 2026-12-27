<#
.SYNOPSIS
    Enable PowerShell script block / module logging and grow the log sizes used by ADLAB.

.DESCRIPTION
    Run as Administrator on DC01 and WS01. Writes the same registry values a domain GPO
    would set (Computer Configuration > Administrative Templates > Windows Components >
    Windows PowerShell), so it works in a workgroup lab too.

      ScriptBlockLogging  -> event 4104 (amsi_bypass_scriptblock reads ScriptBlockText)
      ModuleLogging       -> event 4103
      Transcription       -> optional plain-text transcripts (off unless -TranscriptDir is given)

.EXAMPLE
    .\powershell-logging.ps1
    .\powershell-logging.ps1 -TranscriptDir C:\Transcripts
#>
[CmdletBinding()]
param(
    [string]$TranscriptDir,
    [int]$SecurityLogBytes = 1073741824,   # 1 GB
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell session on the lab host.'
}

function Set-RegValue {
    param([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord')
    if ($WhatIf) {
        Write-Host "[whatif] $Path\$Name = $Value ($Type)"
        return
    }
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -PropertyType $Type -Value $Value -Force | Out-Null
    Write-Host "[ok] $Path\$Name = $Value"
}

$psBase = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'

# 4104 - ScriptBlock logging (required by the amsi_bypass_scriptblock rule)
Set-RegValue "$psBase\ScriptBlockLogging" 'EnableScriptBlockLogging' 1
# Keep invocation logging off: it doubles the event volume in a small lab.
Set-RegValue "$psBase\ScriptBlockLogging" 'EnableScriptBlockInvocationLogging' 0

# 4103 - Module logging
Set-RegValue "$psBase\ModuleLogging" 'EnableModuleLogging' 1
Set-RegValue "$psBase\ModuleLogging" 'ModuleNames' @('*') 'MultiString'

if ($TranscriptDir) {
    if (-not $WhatIf -and -not (Test-Path $TranscriptDir)) {
        New-Item -ItemType Directory -Path $TranscriptDir -Force | Out-Null
    }
    Set-RegValue "$psBase\Transcription" 'EnableTranscripting' 1
    Set-RegValue "$psBase\Transcription" 'OutputDirectory' $TranscriptDir 'String'
    Set-RegValue "$psBase\Transcription" 'EnableInvocationHeader' 1
}

# Larger logs for the lab so a playbook run does not roll events out of the window.
if (-not $WhatIf) {
    & wevtutil.exe sl Security /ms:$SecurityLogBytes
    & wevtutil.exe sl 'Microsoft-Windows-PowerShell/Operational' /ms:268435456
    & wevtutil.exe sl 'Microsoft-Windows-Sysmon/Operational' /ms:268435456
    Write-Host "[ok] Security log max size = $([math]::Round($SecurityLogBytes / 1MB)) MB; PowerShell/Sysmon Operational = 256 MB"
}

Write-Host ''
Write-Host 'Script block logging applies to new PowerShell processes. Open a new PowerShell session before testing.'
Write-Host 'Query the events with:'
Write-Host "  Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -FilterXPath '*[System[EventID=4104]]' -MaxEvents 5"
