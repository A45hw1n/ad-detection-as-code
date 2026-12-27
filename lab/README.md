# lab/ - configuration for the AD test range

Reference configuration for the two-host AD lab described in
[`../docs/lab-setup.md`](../docs/lab-setup.md). The playbooks in `attacks/playbooks/`
assume this telemetry is in place.

| File | Applies to | Purpose |
| --- | --- | --- |
| `sysmon/sysmonconfig.xml` | DC01, WS01 | Sysmon 4.50+ config logging the event IDs used by the category-based Sigma rules (1, 3, 8, 10, 11, 13, 17, 18, 22) with light noise exclusions |
| `windows/audit-policy.ps1` | DC01, WS01 | Enables advanced audit subcategories: Kerberos, Logon, Lockout, Account/Group Management, Directory Service Access/Changes, File Share, Audit Log Management, Process Creation (4688 command line) |
| `windows/powershell-logging.ps1` | DC01, WS01 | Script block logging (4104), module logging (4103), optional transcription, larger Security/PowerShell/Sysmon logs |
| `windows/install-sysmon.ps1` | DC01, WS01 | Installs or updates Sysmon with `sysmonconfig.xml` from a local Sysmon zip (no download) |
| `splunk/inputs.conf` | Splunk UF or indexer | Windows Event Log inputs for Security, System, Sysmon Operational and PowerShell Operational into the `adlab` index, plus `props.conf` notes |
| `wazuh/local_rules.xml` | Wazuh manager | Ten hand-written Wazuh rules mirroring a subset of the Sigma rules |
| `wazuh/ossec-windows-agent.conf` | Wazuh agent | `localfile` eventchannel blocks for the four Windows logs |
| `snort/local.rules` | Snort 3 sensor | Four network rules for C2 indicators (Cobalt Strike default beacon URI/cookie, long DNS labels, certutil user agent) |
| `snort/snort-portscan.lua` | Snort 3 sensor | Snippet enabling the `port_scan` preprocessor for Nmap/RustScan sweeps |

## Honest scope of what is validated

| Artifact | Checked by CI? | How it is checked |
| --- | --- | --- |
| Sigma rules | yes | `validate_rules.py`, `sigma check rules`, `pytest` (schema + 101 event fixtures) |
| Splunk SPL and `savedsearches.conf` | yes | `convert_rules.py --backend splunk` + stale-output check |
| Sentinel KQL (12 rules) | yes | `convert_rules.py --backend kusto` + stale-output check |
| Sysmon / Wazuh XML | XML well-formedness only | Parsed as XML during development; not executed in CI |
| Audit policy / PowerShell logging scripts | no | PowerShell syntax reviewed only; designed to run on a real host with `-WhatIf` |
| Wazuh rules | no | Hand-written reference; validate with `wazuh-logtest` |
| Snort rules | no | Hand-written Snort 3 reference; validate with `snort -T` |

The lab configuration has been written against the documented event schemas, but no
Windows lab was executed in this repository's CI. Treat it as a reviewed starting
point: run `-WhatIf`, `snort -T`, `wazuh-logtest`, and one benign playbook before
relying on it.
