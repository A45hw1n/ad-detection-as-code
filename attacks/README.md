# attacks/ - attack simulation playbooks

Seventeen lab-only playbooks, one or more per detection, covering all 29 Sigma rules.
Each playbook is data (YAML): technique, tool, commands, expected telemetry, the
detections it should fire, cleanup and references. `docs/attack-simulations.md` is
generated from these files.

| ID | Playbook | Technique | Detections exercised | Destructive |
| --- | --- | --- | --- | --- |
| ADLAB-001 | Kerberoasting and AS-REP Roasting | T1558.003 / T1558.004 | `kerberoasting_rc4_tgs`, `asrep_roasting_preauth_disabled` | no |
| ADLAB-002 | DCSync and LSASS Credential Dump | T1003.006 / T1003.001 | `dcsync_directory_replication`, `lsass_memory_access` | **yes** |
| ADLAB-003 | Password Guessing Leading to Account Lockout | T1110.001 | `account_lockout_bruteforce` | no |
| ADLAB-004 | Pass-the-Hash with Impacket PsExec | T1550.002 / T1021.002 | `pass_the_hash_ntlm_logon`, `smb_admin_share_access`, `psexec_service_installation` | no |
| ADLAB-005 | WinRM Lateral Movement and Pass-the-Ticket | T1021.006 / T1550.003 | `winrm_lateral_movement_wsmprovhost`, `pass_the_ticket_seclogo_logon` | no |
| ADLAB-006 | Persistence via Scheduled Task and Service | T1053.005 / T1543.003 | `scheduled_task_creation_schtasks`, `suspicious_service_creation_user_writable_path` | no |
| ADLAB-007 | Backdoor Account and Privileged Group Addition | T1136.002 / T1098 | `new_domain_account_created`, `privileged_group_member_added` | no |
| ADLAB-008 | Domain ACL Abuse and GPO Modification | T1098 / T1484.001 | `domain_acl_modification`, `gpo_modification` | no |
| ADLAB-009 | Encoded PowerShell and AMSI Bypass | T1059.001 / T1685 | `powershell_encoded_command`, `amsi_bypass_scriptblock` | no |
| ADLAB-010 | Defender Exclusion and Event Log Cleared | T1685 / T1685.005 | `defender_exclusion_added`, `event_log_cleared` | **yes** |
| ADLAB-011 | Remote Thread Injection from User-Writable Path | T1055 | `remote_thread_from_user_writable_path` | no |
| ADLAB-012 | Malicious Document Spawns a Shell | T1204.002 | `office_spawns_shell` | no |
| ADLAB-013 | WMI Remote Process Creation | T1047 | `wmic_remote_process_creation` | no |
| ADLAB-014 | Certutil Download and Cobalt Strike Named Pipe | T1105 / T1071.001 | `certutil_download_or_decode`, `cobalt_strike_named_pipe` | no |
| ADLAB-015 | BloodHound Collection and Net Domain Discovery | T1087.002 | `bloodhound_collection`, `domain_account_discovery_net` | no |
| ADLAB-016 | Web Shell Dropped in a Web Root | T1505.003 | `web_shell_drop_in_web_root` | no |
| ADLAB-017 | Shadow Copies Deleted (Inhibit System Recovery) | T1490 | `shadow_copy_deletion` | **yes** |

## Runner

```bash
python scripts/run_playbook.py --list          # list playbooks
python scripts/run_playbook.py ADLAB-004       # dry-run preview (default)
python scripts/run_playbook.py ADLAB-004 --json  # machine-readable preview
python scripts/run_playbook.py ADLAB-004 --execute               # lab host only
python scripts/run_playbook.py ADLAB-017 --execute --allow-destructive
```

- Without `--execute` nothing is run; the runner validates the playbook and prints
  the plan. CI dry-runs every playbook on each push.
- With `--execute`, only commands whose `runner` matches the local shell run
  (`powershell` on Windows, `bash` elsewhere; override with `--runner`).
- Playbooks with `destructive: true` (ADLAB-002, ADLAB-010, ADLAB-017) refuse to run
  unless `--allow-destructive` is also passed.
- The runner does not verify that detections fired; that is checked in the SIEM after
  the run, then the cleanup steps are performed.

## Rules of engagement

- Lab only: use the disposable AD range in `docs/lab-setup.md`, never production.
- Take checkpoints of DC01 and WS01 before a run and restore after destructive ones.
- Tools named in the playbooks (Rubeus, Mimikatz, Impacket, NetExec, SharpHound, Cobalt
  Strike, Sliver) are not included in this repository. Use them only where you are
  authorised and licensed.
