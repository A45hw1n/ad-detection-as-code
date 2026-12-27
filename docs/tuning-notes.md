# Tuning notes

These notes record what the rules are tuned for, what will make them noisy in a real
estate, and what to change before production use. The rules are written for an AD lab
with a small number of users and servers; real environments need the adjustments below.

## Per-rule tuning table

| Rule | Likely noise / false positives | Tuning guidance |
| --- | --- | --- |
| `kerberoasting_rc4_tgs` | Legacy applications requesting RC4 tickets for service accounts; machine accounts filtered (`*$`, `krbtgt`) | Alert on user accounts only (already applied). Baseline which accounts legitimately use RC4; consider a threshold of distinct services per account per 10 minutes in the SIEM correlation layer |
| `asrep_roasting_preauth_disabled` | User accounts with pre-auth disabled for legacy integration (rare, but exists) | Keep an allow-list of accounts documented as pre-auth-disabled; review any addition with the AD owner |
| `dcsync_directory_replication` | Only services that legitimately replicate: domain controllers (machine accounts filtered). Azure AD Connect / backup tooling accounts also replicate | Add the known replication accounts (for example the MSOL/Azure AD Connect service account) to an exclusion list after confirming with the team that owns directory replication |
| `lsass_memory_access` | EDR, backup, and monitoring agents open LSASS with `0x1010`/`0x1410`/`0x1fffff` (Defender, `MsSense.exe`, `vmtoolsd.exe`, `wininit.exe` are already excluded) | Extend the `SourceImage` exclusion list with the paths of any endpoint agent that still triggers, after validating its signature and hash. Do not exclude by publisher only |
| `account_lockout_bruteforce` | Service accounts with stale cached credentials cause chains of lockouts | Low-severity triage rule. Correlate 4740 with preceding 4625 counts from a single source; exclude known stale-credential service accounts at the search level, not in the rule |
| `pass_the_hash_ntlm_logon` | NTLM network logons with no session key can come from legitimate non-domain or workgroup hosts | Scope the rule to admin shares / target servers that should never receive NTLM logons. Review alongside `smb_admin_share_access` |
| `pass_the_ticket_seclogo_logon` | `seclogo` logons occur with `runas /netonly`, `Enter-PSSession -Credential`, and some admin tools | Correlate with `winrm_lateral_movement_wsmprovhost` or 4624 type 9 from unexpected source hosts. Reduce severity until baselined |
| `smb_admin_share_access` | Backup and vulnerability-scanning service accounts read `ADMIN$`/`C$` routinely | Exclude documented backup and scanner accounts. Combine with 7045 (service install) or 5145 (file access) before escalating |
| `winrm_lateral_movement_wsmprovhost` | PowerShell remoting is a normal admin tool; `wsmprovhost` spawning `powershell.exe` happens on most WinRM sessions | Restrict detection to source workstations that should not initiate WinRM, or pair it with an alert on `wsmprovhost` spawning shells from unusual parent hosts |
| `psexec_service_installation` | PsExec is still used by IT for remote administration; some vendors ship `PSEXESVC` | Remove or tightly scope the vendor exclusion; alert on `ADMIN$`/`C$` image paths from unexpected source hosts |
| `suspicious_service_creation_user_writable_path` | Some legitimate installers/updaters place services in `C:\Windows\Temp` or `ProgramData` | Exclude signed vendor paths. The rule already ignores `Program Files`; add your software distribution paths if they live elsewhere |
| `scheduled_task_creation_schtasks` | Logon scripts and software deployment use `schtasks /create` | Exclude tasks created by the management/SCCM service account, or require the task action to point to a user-writable path |
| `domain_acl_modification` | Domain object ACL changes happen during AD migrations and delegation changes | Correlate with change tickets. Alerting on `nTSecurityDescriptor` changes on the domain head is high value; do not suppress broadly |
| `new_domain_account_created` | Helpdesk and HR provisioning create accounts constantly; machine accounts filtered | Low-severity context rule. Use it to enrich other alerts (for example a new account followed by privileged group addition) |
| `web_shell_drop_in_web_root` | Web application deployments write `.aspx`/`.php`/`.jsp` files under web roots | Exclude the CI/deployment service account and deployment windows, or monitor only files created by a web worker process (`w3wp.exe`, `php-cgi.exe`) |
| `privileged_group_member_added` | Legitimate admin changes to Domain Admins/Enterprise Admins/Administrators | High value, keep as-is. Route to a ticket/approval workflow; `krbtgt` is the only excluded member |
| `gpo_modification` | Group Policy administration is normal; every GPO edit increments `versionNumber` | Correlate with the admin's change window or restrict to GPOs linked to sensitive OUs. The rule monitors `groupPolicyContainer` `versionNumber` changes |
| `powershell_encoded_command` | Patch management, SCCM, and some installers run encoded commands | Exclude known management parent processes (for example `CcmExec.exe`), not `powershell.exe` itself. Consider limiting to `-EncodedCommand` from Office/browser parents at high severity |
| `amsi_bypass_scriptblock` | Security testing tools and some hardening scripts legitimately touch `AmsiUtils` | Should be rare. If a sanctioned script triggers it, exclude its script block hash or path at the SIEM level |
| `defender_exclusion_added` | Endpoint admins and some installers add legitimate exclusions | Exclude changes by the endpoint management service account; treat additions by standard users or from user-writable paths as high risk |
| `remote_thread_from_user_writable_path` | Some injectors used by accessibility tools/debuggers run from Temp; JIT and game anti-cheat aside, this is uncommon on servers | High value on DCs and member servers. Exclude specific signed binaries only after validation |
| `event_log_cleared` | Rare outside of audits and log maintenance; 1102 is also generated by some backup scripts | High value, near-zero noise. Route to on-call. Ensure log forwarding is confirmed before someone clears the log |
| `office_spawns_shell` | Macros in business-critical legacy workbooks, add-ins that launch `cmd`, and Office telemetry utilities | Start with `cmd.exe`, `powershell.exe`, `wscript.exe`, `mshta.exe` only (already the case). Coordinate with the business before alerting on Excel add-ins |
| `wmic_remote_process_creation` | Some legacy inventory tools still call `/node:... process call create` | Baseline and exclude the inventory service account. WMIC is deprecated and removable on modern Windows |
| `certutil_download_or_decode` | Software deployment occasionally uses `certutil -urlcache`; some installers use `certutil -decode` to unpack base64 payloads | Keep the `-urlcache` branch as-is. If a sanctioned installer uses `-decode`, scope it by parent process or file path. The rule already ignores `-dump` and certificate-store operations |
| `cobalt_strike_named_pipe` | Named pipes matching `msagent_`, `postex_`, `msse-`, `status_` are default Cobalt Strike values; legitimate software rarely uses them | High value. Some EDR/VMware tools create `\msagent_*` style pipes? Validate in your estate; extend the pipe list as new C2 profiles appear |
| `bloodhound_collection` | Authorised AD security assessments run SharpHound from admin workstations | Exclude the assessment host / service account, or correlate with an approved engagement window. Attackers often rename the binary, so also alert on the .NET assembly load or the zip creation pattern |
| `domain_account_discovery_net` | `net group "Domain Admins" /domain` and `net user /domain` are common admin commands | Low severity; useful as a precursor signal. Restrict to non-admin users or combine with credential-access alerts from the same host |
| `shadow_copy_deletion` | Backup software occasionally deletes old shadow copies (`vssadmin delete shadows /for=C: /oldest` is not matched; `/all` is) | High value. Confirm backup products do not use `/all`; if they do, alert only when the parent process is not the backup service |

## KQL scope: why 17 rules are SPL-only

The Kusto backend conversion is applied only to rules whose logsource is
`service: security` (12 rules) because those events map cleanly to the Sentinel
`SecurityEvent` table. The remaining 17 rules use:

| Logsource category / service | Rules | Sentinel path (not generated yet) |
| --- | --- | --- |
| `category: process_creation` | 10 | `SecurityEvent` (4688 with command line) or `DeviceProcessEvents` via Defender XDR / ASIM `imProcessCreate` |
| `category: process_access`, `create_remote_thread`, `file_event`, `pipe_created` | 4 | `DeviceEvents` (Defender XDR) or ASIM `imProcessCreate`/`imFileEvent`/`imNetworkSession`; Sysmon `EventID` tables via AMA DCR |
| `service: system` | 2 (7045) | `Event` table (`EventLog == "System"`), or `DeviceEvents` `ServiceInstalled` |
| `service: powershell` | 1 | `Event` table (`EventLog == "Windows PowerShell"` / 4104), or `DeviceEvents` `PowerShellCommand` |

Enabling KQL for these requires adding a product/table-mapping layer to
`convert_rules.py` (`KUSTO_TABLE_BY_SERVICE`/category) and validating field names
against the chosen table. That is tracked as roadmap work rather than shipped as
untested KQL.

## Wazuh and Snort coverage

- **Wazuh** has no official pySigma backend. `lab/wazuh/local_rules.xml` contains ten
  hand-written rules that mirror a subset of the Sigma logic for teams that run Wazuh.
  They are reference configuration, not generated or validated in CI. Field names
  (`win.eventdata.*`) follow the Wazuh 4.x Windows eventchannel decoder; verify them
  with `wazuh-logtest` on your manager version.
- **Snort** rules in `lab/snort/local.rules` cover network-visible C2 indicators for
  the command-and-control playbook (Cobalt Strike default HTTP beacon URI/cookie,
  long DNS labels, certutil user agent). They are complementary to the Sigma rules and
  are not generated from them.

## Roll-out checklist for a real estate

1. Import `savedsearches.conf` and keep every search **disabled**.
2. Run the corresponding playbook in a non-production lab or pilot OU and confirm the
   search fires on the expected event.
3. Apply the tuning guidance above for the accounts and paths in your environment.
4. Attach a schedule (for example every 15 minutes with a 20-minute lookback window)
   and a notable/alert action.
5. Enable in audit mode first, review a week of results, then raise severity and
   enable response actions.
6. Track tuning changes in the rule YAML (`falsepositives`, description) and in this
   document so the next engineer knows why a filter exists.
