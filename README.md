# AD Detection-as-Code Lab

[![detection-ci](https://github.com/A45hw1n/ad-detection-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/A45hw1n/ad-detection-as-code/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-informational.svg)](LICENSE)
[![Sigma](https://img.shields.io/badge/rules-Sigma%20%7C%2029-6b7280)](rules/)
[![ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-25%20techniques%20%7C%2010%20tactics-c8102e)](docs/coverage.md)

A detection engineering repository for **Active Directory attack detection**: 29 Sigma
rules mapped to MITRE ATT&CK, compiled to Splunk SPL and Microsoft Sentinel KQL, tested
against synthetic event fixtures in CI, and paired with lab-only attack simulation
playbooks and lab configuration (Sysmon, audit policy, PowerShell logging, Splunk,
Wazuh, Snort).

Sigma YAML is the only hand-edited detection artifact. Splunk SPL, Sentinel KQL,
`savedsearches.conf`, the ATT&CK coverage report, the detection catalog and the
attack-simulation matrix are all generated and diff-checked by CI.

## At a glance

| Metric | Value |
| --- | ---: |
| Sigma rules | **29** |
| ATT&CK techniques covered | **25** |
| ATT&CK tactics with at least one detection | **10** (15 tracked) |
| In-scope technique coverage | **25 / 43 (58.1%)** - 18 backlog techniques listed |
| Splunk SPL queries | **29** + `savedsearches.conf` |
| Microsoft Sentinel KQL queries | **12** (Security-log rules, `SecurityEvent` table) |
| Attack simulation playbooks | **17** (all 29 rules exercised; 3 destructive, opt-in) |
| Event fixtures | **101** (44 positive / 57 negative) |
| Tests | **133** (schema 8, detection logic 106 incl. 101 parametrised fixtures, coverage 9, playbooks 10) |
| CI jobs | **2** - Splunk toolchain (pySigma 2.x) + Sentinel KQL toolchain (pySigma 1.x) |

Every number above is produced by the scripts in this repository and checked by the
test suite; nothing is hand-counted.

## Architecture

```
 rules/<tactic>/*.yml  (Sigma, 29 rules)
        |
        +--> validate_rules.py ..... metadata + ATT&CK policy (29/29 pass)
        +--> sigma check rules ..... Sigma CLI (0 errors, 0 condition errors)
        +--> pytest ................ 101 event fixtures via scripts/sigma_match.py
        |
        +--> convert_rules.py --backend splunk --> detections/splunk/<tactic>/*.spl
        |                                          detections/splunk/savedsearches.conf
        +--> convert_rules.py --backend kusto  --> detections/sentinel/<tactic>/*.kql
        |
        +--> generate_coverage.py --> detections/coverage.json
                                      docs/coverage.md
                                      docs/detection-catalog.md
                                      docs/attack-simulations.md
                                              ^
 attacks/playbooks/ADLAB-*.yml  ---------------+
        |
        +--> run_playbook.py (dry-run default) --> lab (DC01 + WS01) --> Splunk / Sentinel / Wazuh
```

More detail: [`docs/architecture.md`](docs/architecture.md).

## Quickstart

```bash
git clone https://github.com/A45hw1n/ad-detection-as-code.git
cd ad-detection-as-code

python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python scripts/validate_rules.py                  # detection-as-code policy + ATT&CK tags
python -m pytest -q                               # 133 tests
python scripts/convert_rules.py --backend splunk  # regenerate SPL + savedsearches.conf
python scripts/generate_coverage.py               # regenerate coverage.json + docs

sigma check rules                                 # optional: Sigma CLI validation
python scripts/run_playbook.py --list             # 17 playbooks
python scripts/run_playbook.py ADLAB-004          # dry-run preview (default)
```

Microsoft Sentinel KQL needs the pySigma 1.x toolchain in its own environment:

```bash
python -m venv kusto-venv && . kusto-venv/bin/activate
pip install -r requirements-kql.txt
python scripts/convert_rules.py --backend kusto   # 12 Security-log rules -> detections/sentinel/
```

## Detection coverage

Coverage is computed from ATT&CK technique tags on the rules and the in-scope technique
list in [`data/attack_techniques.yml`](data/attack_techniques.yml). The full tables
(per technique, per rule, backlog) are in [`docs/coverage.md`](docs/coverage.md).

Rules are grouped by their primary tactic folder (`rules/<tactic>/`); `docs/coverage.md`
also counts rules that map to a tactic through a secondary technique (for example
`scheduled_task_creation_schtasks` under execution).

| Tactic | Rules (primary) | Key detections |
| --- | ---: | --- |
| credential-access | 5 | Kerberoasting (RC4 TGS), AS-REP roasting, DCSync, LSASS access, account lockout |
| lateral-movement | 5 | Pass-the-Hash (NTLM type 3, no session key), Pass-the-Ticket (`seclogo`), admin share access, WinRM `wsmprovhost`, PsExec service install |
| persistence | 5 | Service in user-writable path, `schtasks /create`, domain ACL modification, new domain account, web shell in web root |
| privilege-escalation | 2 | Privileged group member added, GPO modification |
| defense-impairment | 3 | AMSI bypass script block, Defender exclusion added, Security log cleared |
| stealth | 1 | Remote thread from a user-writable path |
| execution | 3 | Office spawns shell, encoded PowerShell, WMIC remote process creation |
| discovery | 2 | BloodHound / SharpHound collection, `net group/user /domain` enumeration |
| command-and-control | 2 | Certutil download/decode, Cobalt Strike default named pipes |
| impact | 1 | Shadow copy deletion / recovery disabled |

**Not covered yet (18 backlog techniques, tracked in the scope file):** phishing and
public-facing exploitation (initial access), password spraying, NTDS/Golden/Silver
ticket/private keys (credential access), RDP, DCOM (lateral movement), Rundll32, Mshta
(stealth), `at`, WMI event subscriptions (persistence/priv-esc), firewall tampering
(defense-impairment), archive via utility (collection), exfiltration over C2,
data encryption for impact, and others listed in `docs/coverage.md`.

### ATT&CK version note

The rule tags and `data/attack_techniques.yml` follow the **ATT&CK Enterprise v19
(2026) tactic set**, where the former *defense-evasion* tactic was split into
**stealth** and **defense-impairment**, and `T1562.001` / `T1070.001` became `T1685` /
`T1685.005`. The `sigma check rules` validator in CI confirms the tags resolve.

## Repository layout

```text
rules/<tactic>/*.yml             29 Sigma rules, grouped by ATT&CK tactic (source of truth)
data/attack_techniques.yml       ATT&CK scope: 15 tactics, 25 covered + 18 backlog techniques
scripts/ruleset.py               shared loaders + coverage computation
scripts/validate_rules.py        detection-as-code policy validator
scripts/convert_rules.py         pySigma -> Splunk SPL / Sentinel KQL (--check for CI)
scripts/generate_coverage.py     coverage.json + docs/coverage.md + catalog + simulations
scripts/sigma_match.py           minimal Sigma evaluator for the detection-logic tests
scripts/run_playbook.py          playbook dry-run / opt-in lab execution
detections/splunk/               generated: 29 .spl + savedsearches.conf
detections/sentinel/             generated: 12 .kql (Security log rules)
detections/coverage.json         generated: machine-readable rule catalog + stats
tests/fixtures/events.yml        101 positive/negative event fixtures
tests/                           133 pytest tests
attacks/playbooks/ADLAB-001..017.yml  lab-only attack simulations
lab/                             Sysmon XML, audit policy, PowerShell logging, Splunk/Wazuh/Snort config
docs/                            architecture, coverage, detection catalog, attack simulations, lab setup, tuning notes
.github/workflows/ci.yml         validate (Splunk) + sentinel-kql jobs
```

## Detections

The rule catalog with descriptions, ATT&CK mapping, logsource, false positives and
links to the generated SPL/KQL is generated to
[`docs/detection-catalog.md`](docs/detection-catalog.md). Examples:

| Rule | Level | ATT&CK | Logsource |
| --- | --- | --- | --- |
| `kerberoasting_rc4_tgs` | medium | T1558.003 | Windows Security 4769, RC4, user SPN only |
| `dcsync_directory_replication` | high | T1003.006 | Windows Security 4662, replication GUIDs, non-machine accounts |
| `lsass_memory_access` | high | T1003.001 | Sysmon 10, `lsass.exe`, suspicious granted access, EDR exclusions |
| `pass_the_hash_ntlm_logon` | medium | T1550.002 | Windows Security 4624 type 3, NTLM, `KeyLength 0` |
| `psexec_service_installation` | high | T1021.002 | Windows System 7045, `PSEXESVC` / `ADMIN$` / `C$` image path |
| `remote_thread_from_user_writable_path` | high | T1055 | Sysmon 8 from `Users\Public`, `AppData`, `Temp`, `ProgramData` |
| `amsi_bypass_scriptblock` | high | T1685 | PowerShell Operational 4104, AMSI internals |
| `cobalt_strike_named_pipe` | high | T1071.001 | Sysmon 17, default Cobalt Strike pipe names |
| `shadow_copy_deletion` | high | T1490 | Sysmon 1, `vssadmin delete shadows /all`, `wmic shadowcopy delete`, `bcdedit recoveryenabled no` |

Each rule is tested with at least one positive and one negative event. The negatives
pin the important exclusions (for example machine accounts `*$` and `krbtgt` in the
Kerberos rules, Defender's own LSASS access, local `net share` vs. `net group /domain`,
`schtasks /query` vs. `/create`).

## Testing

`scripts/sigma_match.py` implements the Sigma subset the rules use (field modifiers
`contains`, `startswith`, `endswith`, `re`, `all`, plus `and`/`or`/`not` conditions with
`1 of`/`all of`). It is a test harness, not a SIEM: real-world validation is the
generated SPL/KQL plus `sigma check`.

```text
tests/test_rules_schema.py      rule files exist, unique ids/titles/stems, policy passes,
                                every rule has a description + false positives, scope tags resolve
tests/test_detection_logic.py   101 parametrised fixture cases + every rule has pos and neg cases
tests/test_coverage.py          coverage floor, SPL/KQL presence and content, savedsearches.conf,
                                coverage.json matches computed stats, docs generated, playbooks valid
tests/test_playbooks.py         runner listing, dry-run default, destructive refusal, JSON mode
```

## Attack simulations

17 playbooks cover every rule, aligned to credential access, lateral movement,
persistence, privilege escalation, defense impairment, stealth, execution, discovery,
C2 and impact. See [`attacks/README.md`](attacks/README.md) and the generated
[`docs/attack-simulations.md`](docs/attack-simulations.md).

The runner is dry-run by default:

```bash
python scripts/run_playbook.py ADLAB-005          # print the plan, execute nothing
python scripts/run_playbook.py ADLAB-005 --execute  # lab host only
```

Destructive playbooks (ADLAB-002 DCSync/LSASS dump, ADLAB-010 log clearing, ADLAB-017
shadow copy deletion) refuse to execute without `--allow-destructive`.

## Lab

[`docs/lab-setup.md`](docs/lab-setup.md) describes the two-host range (DC01, WS01, Kali
attacker, Splunk/Sentinel) and [`lab/`](lab/) contains the configuration:

- Sysmon 4.50+ config for the event IDs the rules need
- PowerShell scripts for audit subcategories and script block logging (`-WhatIf` supported)
- Splunk forwarder `inputs.conf` and `props.conf` notes
- Wazuh manager rules + agent `ossec.conf` snippet (hand-written subset, no pySigma backend)
- Snort 3 network rules for C2 indicators and a port scan preprocessor snippet

## Honest scope

- **KQL is generated for 12 of 29 rules.** Only `service: security` rules map cleanly
  to Sentinel's `SecurityEvent` table today. The other 17 rules (Sysmon, System,
  PowerShell) ship as Splunk SPL. See `docs/tuning-notes.md` for the table mapping
  required to change that.
- **Wazuh and Snort configuration is hand-written reference config**, not generated from
  Sigma and not validated in CI. Only XML well-formedness and rule logic were reviewed.
- **The lab was not executed as part of this repository's CI.** The playbooks and lab
  config encode the documented event schemas and procedures; running them requires the
  lab described in `docs/lab-setup.md`. Fixtures in `tests/fixtures/events.yml` are
  synthetic test events, not captured incidents.
- **pySigma is split across two environments** (2.x for Splunk, 1.x for Kusto) because
  the backends currently require different major versions.
- Rules are written for an AD lab; `docs/tuning-notes.md` lists the per-rule noise
  sources and tuning guidance before production use.

## Roadmap

- [ ] KQL table mapping for Sysmon (`DeviceEvents` / ASIM), System (`Event` 7045) and
      PowerShell 4104 rules, generated in the `sentinel-kql` CI job
- [ ] Wazuh ruleset as a first-class backend once a maintained pySigma backend exists
- [ ] Sentinel analytics rule YAML wrappers (`sentinel/analytics-rules/`) around the KQL
- [ ] Sigma correlation rules for multi-event chains (for example new account -> privileged
      group -> Kerberoasting from the same host)
- [ ] Hour-of-day / first-seen anomaly logic as SIEM-side correlation for the low-severity
      context rules
- [ ] Close backlog techniques: password spraying, NTDS dump, golden/silver ticket, RDP,
      Mshta/Rundll32, WMI event subscription, firewall tampering

## References

- [SigmaHQ](https://github.com/SigmaHQ/sigma) and [pySigma](https://github.com/SigmaHQ/pySigma)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/)
- [Splunk Windows add-on field extractions](https://docs.splunk.com/Documentation/AddOns/latest/Windows/About)
- [Microsoft Sentinel SecurityEvent table](https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityevent)
- [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)

## Author

**Aashwin Sharma** - [GitHub](https://github.com/A45hw1n) -
[LinkedIn](https://www.linkedin.com/in/aashwin-sharma-a20158231) -
[Crimson Grid blog](https://a45hw1n.github.io/)

## License

[MIT](LICENSE) (c) 2026 Aashwin Sharma. See [`SECURITY.md`](SECURITY.md) for the lab-only
use policy for the attack playbooks.
