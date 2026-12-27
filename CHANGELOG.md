# Changelog

All notable changes to this repository are recorded here. Versions follow
[Semantic Versioning](https://semver.org/); rule content changes are listed by category.

## [0.1.0] - 2026-12-28

Initial release.

### Added

- **Sigma rule set (29 rules, 25 ATT&CK techniques, 10 tactics covered / 15 tracked)**
  - credential-access (5): `kerberoasting_rc4_tgs`, `asrep_roasting_preauth_disabled`,
    `dcsync_directory_replication`, `lsass_memory_access`, `account_lockout_bruteforce`
  - lateral-movement (5): `pass_the_hash_ntlm_logon`, `pass_the_ticket_seclogo_logon`,
    `smb_admin_share_access`, `winrm_lateral_movement_wsmprovhost`,
    `psexec_service_installation`
  - persistence (5): `suspicious_service_creation_user_writable_path`,
    `scheduled_task_creation_schtasks`, `domain_acl_modification`,
    `new_domain_account_created`, `web_shell_drop_in_web_root`
  - privilege-escalation (2): `privileged_group_member_added`, `gpo_modification`
  - defense-impairment (3): `amsi_bypass_scriptblock`, `defender_exclusion_added`,
    `event_log_cleared`
  - stealth (1): `remote_thread_from_user_writable_path`
  - execution (3): `office_spawns_shell`, `powershell_encoded_command`,
    `wmic_remote_process_creation`
  - discovery (2): `bloodhound_collection`, `domain_account_discovery_net`
  - command-and-control (2): `certutil_download_or_decode`, `cobalt_strike_named_pipe`
  - impact (1): `shadow_copy_deletion`
- **ATT&CK scope** (`data/attack_techniques.yml`): 25 covered + 18 backlog techniques on
  the ATT&CK Enterprise v19 tactic set; coverage 25/43 (58.1%).
- **Tooling**: `scripts/ruleset.py`, `validate_rules.py`, `convert_rules.py`,
  `generate_coverage.py`, `sigma_match.py`, `run_playbook.py`.
- **Generated detections**: 29 Splunk SPL queries + `savedsearches.conf`; 12 Microsoft
  Sentinel KQL queries for Windows Security log rules (`SecurityEvent`).
- **Generated docs**: `docs/coverage.md`, `docs/detection-catalog.md`,
  `docs/attack-simulations.md`, `detections/coverage.json`.
- **Tests (133)**: rule policy/schema, 101 detection-logic fixture cases (44 positive,
  57 negative), coverage/output consistency, playbook runner safety.
- **Attack simulation playbooks**: ADLAB-001 to ADLAB-017 (all 29 rules exercised; 3
  destructive playbooks gated by `--allow-destructive`).
- **Lab configuration**: Sysmon 4.50+ config, audit policy and PowerShell logging
  scripts, Sysmon installer helper, Splunk inputs, Wazuh rules/agent snippet, Snort 3
  rules and port scan snippet.
- **CI** (`.github/workflows/ci.yml`): `validate` job (validator, `sigma check`, pytest,
  Splunk conversion, coverage regeneration, stale-output check, playbook dry-runs) and
  `sentinel-kql` job (pySigma 1.x Kusto conversion + stale-output check).
- **Docs**: README, `docs/architecture.md`, `docs/tuning-notes.md`, `docs/lab-setup.md`,
  `detections/README.md`, `attacks/README.md`, `lab/README.md`, `SECURITY.md`, `LICENSE`.

### Known limitations

- KQL is generated only for the 12 `service: security` rules; 17 rules are SPL-only.
- Wazuh and Snort configuration is hand-written reference config, not CI-validated.
- The two pySigma backends need separate environments (pySigma 2.x vs 1.x).
- The lab procedures were not executed in CI; fixtures are synthetic events.
