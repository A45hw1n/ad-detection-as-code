<#
.SYNOPSIS
    Enable the Windows advanced audit subcategories required by the ADLAB rule set.

.DESCRIPTION
    Run as Administrator on DC01 and WS01. Uses the built-in auditpol.exe so no
    download is required. Subcategory names are the English names; on non-English
    Windows builds use the GUID form (auditpol /list /subcategory:* /v) instead.

    Subcategories and the events they enable for the rule set:
      Kerberos Authentication Service   4768 (AS-REQ / AS-REP roasting)
      Kerberos Service Ticket Operations 4769 (Kerberoasting / silver tickets)
      Logon                             4624, 4625 (pass-the-hash, pass-the-ticket, brute force)
      Account Lockout                   4740 (account_lockout_bruteforce)
      Special Logon                     4672 (privileged logons, context only)
      User Account Management           4720, 4738 (new_domain_account_created)
      Security Group Management         4728, 4732 (privileged_group_member_added)
      Computer Account Management       4741 (context only)
      Directory Service Access          4662 (dcsync_directory_replication)
      Directory Service Changes         5136 (domain_acl_modification, gpo_modification)
      File Share                        5140 (smb_admin_share_access)
      Audit Policy Change               4719, 1102 on older builds
      Audit Log Management              1102 on Windows 10 1903+ / Server 2022+
      Process Creation                  4688 (optional, command-line auditing)

.EXAMPLE
    .\audit-policy.ps1
#>
[CmdletBinding()]
param(
    [switch]$WhatIf
)

$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell session on the lab host.'
}

$subcategories = @(
    'Kerberos Authentication Service',
    'Kerberos Service Ticket Operations',
    'Logon',
    'Account Lockout',
    'Special Logon',
    'User Account Management',
    'Security Group Management',
    'Computer Account Management',
    'Directory Service Access',
    'Directory Service Changes',
    'File Share',
    'Audit Policy Change',
    'Audit Log Management',
    'Process Creation'
)

foreach ($sub in $subcategories) {
    if ($WhatIf) {
        Write-Host "[whatif] auditpol /set /subcategory:`"$sub`" /success:enable /failure:enable"
        continue
    }
    $output = & auditpol.exe /set /subcategory:"$sub" /success:enable /failure:enable 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[ok]   $sub"
    } else {
        # A missing subcategory is expected on older builds (for example Audit Log
        # Management before Windows 10 1903) and is not fatal.
        Write-Warning "[skip] $sub -> $($output -join ' ')"
    }
}

# Command-line auditing for 4688 (Process Creation). Sysmon event 1 is still the
# primary source for the process_creation rules; 4688 is a second, native source.
$regPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
if ($WhatIf) {
    Write-Host "[whatif] set $regPath ProcessCreationIncludeCmdLine_Enabled = 1"
} else {
    if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
    New-ItemProperty -Path $regPath -Name 'ProcessCreationIncludeCmdLine_Enabled' -PropertyType DWord -Value 1 -Force | Out-Null
    Write-Host "[ok]   ProcessCreationIncludeCmdLine_Enabled = 1"
    Write-Host ''
    Write-Host 'Effective audit policy:'
    & auditpol.exe /get /category:* | Select-String -Pattern 'Kerberos|Logon|Lockout|Account Management|Group Management|Directory Service|File Share|Policy Change|Log Management|Process Creation'
}

Write-Host ''
Write-Host 'Note: 5140 (network share access) and 4624/4769/4768 details require the lab GPO'
Write-Host '      "Audit: Force audit policy subcategory settings" = Enabled (default on modern Windows).'
