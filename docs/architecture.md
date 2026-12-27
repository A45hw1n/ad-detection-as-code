# Architecture

AD Detection-as-Code Lab is a single-source-of-truth detection pipeline for an Active
Directory lab. Sigma rules are the only hand-edited detection artifact; everything a
SIEM consumes, and every number in this repository, is generated from them and checked
in CI.

## Pipeline

```
                    +-------------------------------+
   edit / PR  --->  |  rules/<tactic>/<rule>.yml   |   Sigma (29 rules, 25 ATT&CK techniques)
                    +---------------+---------------+
                                    |
        +---------------------------+----------------------------+
        |                           |                            |
        v                           v                            v
  scripts/validate_rules.py   scripts/convert_rules.py     scripts/generate_coverage.py
  policy + ATT&CK tags +      pySigma -> Splunk SPL        ATT&CK coverage, catalog,
  condition identifiers       (29 rules + savedsearches)   attack-simulation matrix
        |                     pySigma -> Sentinel KQL
        |                     (12 Security-log rules)
        v                           v                            v
  pytest (133 tests)          detections/splunk/**         docs/coverage.md
   - rule schema (8)           detections/sentinel/**      docs/detection-catalog.md
   - detection logic (106)     (generated, committed)      docs/attack-simulations.md
   - coverage (9), playbooks (10)                            detections/coverage.json
                                    |
                                    v
                    +-------------------------------+
                    |  .github/workflows/ci.yml    |
                    |  validate  |  sentinel-kql    |
                    +-------------------------------+

  attacks/playbooks/ADLAB-0xx.yml  --(scripts/run_playbook.py, dry-run default)--> lab host
                                                                    |
                                                                    v
                                               DC01 / WS01 telemetry (Sysmon, Security,
                                               System, PowerShell) -> Splunk / Sentinel / Wazuh
                                                                    |
                                                                    v
                                               detection fires -> coverage evidence
```

## Components

| Component | Path | Responsibility |
| --- | --- | --- |
| Sigma rules | `rules/` | One YAML file per detection, grouped by ATT&CK tactic folder |
| ATT&CK scope | `data/attack_techniques.yml` | In-scope techniques (25 covered + 18 backlog) and the 15 tactics the project tracks |
| Rule library | `scripts/ruleset.py` | Loads rules, playbooks and scope; computes coverage; shared by all scripts and tests |
| Policy validator | `scripts/validate_rules.py` | Metadata, UUID, date, ATT&CK tag/technique consistency, logsource allow-list, condition/selection reachability, folder check |
| Converter | `scripts/convert_rules.py` | pySigma -> Splunk SPL (all rules) and Sentinel KQL (Security log rules) |
| Coverage generator | `scripts/generate_coverage.py` | Regenerates `detections/coverage.json` and the three generated docs |
| Sigma matcher | `scripts/sigma_match.py` | Small dependency-free evaluator for the Sigma subset used by the rules; powers the detection-logic tests |
| Fixtures | `tests/fixtures/events.yml` | 101 synthetic events (44 positive, 57 negative) covering every rule |
| Playbook runner | `scripts/run_playbook.py` | Validates and renders playbooks; executes only with `--execute` (and `--allow-destructive` for destructive ones) |
| Lab config | `lab/` | Sysmon XML, audit policy and PowerShell logging scripts, Splunk inputs, Wazuh rules, Snort rules |

## Design decisions

**Sigma is the source of truth.** SPL and KQL under `detections/` are build artifacts.
CI regenerates them and fails if the committed files differ, so a rule change and its
SIEM output can never drift apart.

**Two conversion environments.** The Splunk backend requires pySigma 2.x and the Kusto
backend requires pySigma 1.x. They are pinned in `requirements.txt` and
`requirements-kql.txt` and run as two CI jobs instead of forcing one environment to
downgrade.

**Only rules that can be converted honestly are converted.** Splunk receives all 29
rules because the `splunk_windows` + `splunk_sysmon_acceleration` pipelines know how to
map both `service` and `category` logsources. The Kusto backend has no equivalent
field mapping for Sysmon/System/PowerShell tables, so only `service: security` rules
(target `SecurityEvent`) are generated for Sentinel. The other 17 ship as SPL only.

**Detection logic is tested without a SIEM.** `scripts/sigma_match.py` evaluates the
same field/modifier/condition grammar the rules use, and `tests/fixtures/events.yml`
pins at least one positive and one negative event per rule. The matcher is a test
harness, not a replacement for `sigma check` or backend conversion.

**Playbooks are data, not scripts.** Each YAML playbook declares technique, commands,
expected telemetry, affected detections and cleanup. `run_playbook.py` is a dry-run
renderer by default and gates destructive playbooks behind an explicit flag.

## Generated file map

| Generated file | Command |
| --- | --- |
| `detections/splunk/<tactic>/*.spl`, `detections/splunk/savedsearches.conf` | `python scripts/convert_rules.py --backend splunk` |
| `detections/sentinel/<tactic>/*.kql` | `python scripts/convert_rules.py --backend kusto` |
| `detections/coverage.json`, `docs/coverage.md`, `docs/detection-catalog.md`, `docs/attack-simulations.md` | `python scripts/generate_coverage.py` |
