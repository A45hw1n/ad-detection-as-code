# Lab setup

The playbooks and lab configuration target a small, disposable Active Directory lab.
Nothing here needs to be exposed to the internet. The goal is a domain controller and
one member server that forward the telemetry the rules depend on to a SIEM.

## Topology

| Host | Role | OS (lab) | IP | Telemetry |
| --- | --- | --- | --- | --- |
| `DC01` | Domain controller, DNS, `adlab.local` | Windows Server 2022 | `10.10.10.10` | Security, System, Sysmon Operational, PowerShell Operational |
| `WS01` | Member server / workstation target | Windows 10/11 or Server 2022 | `10.10.10.20` | Security, System, Sysmon Operational, PowerShell Operational |
| `ATTACK` | Kali Linux attacker | Kali rolling | `10.10.10.50` | none (tools: Impacket, NetExec, Rubeus, Mimikatz, SharpHound, Cobalt Strike/Sliver as licensed) |
| `SIEM` | Splunk (indexer/search head) or Microsoft Sentinel | Linux / Azure | `10.10.10.30` | receives `adlab` index or `SecurityEvent` |

On a single laptop, Hyper-V or VMware with an internal virtual switch for
`10.10.10.0/24` is enough. Never bridge the lab network to a production or home LAN.

## 1. Base directory

1. Create a new forest `adlab.local` (functional level Windows Server 2016+) on DC01.
2. Create a few disposable lab users, for example `labuser` (plain domain user) and a
   service account with an SPN registered (`setspn -A MSSQLSvc/sql01.adlab.local:1433
   svc-sql`), plus one user with `-DoesNotRequirePreAuth` set for the AS-REP test.
3. Join WS01 to the domain.
4. Take a clean checkpoint/snapshot of both hosts **before** running any playbook.

> The usernames and paths in `attacks/playbooks/` (`adlab.local`, `labuser`,
> `LabPassword123!`, `10.10.10.10/20/50`) are placeholders for this topology. Change
> them to match your lab; nothing in the playbooks is executed automatically.

## 2. Endpoint telemetry (DC01 and WS01)

Run from an elevated PowerShell prompt with the repository checked out on the host:

```powershell
# 1. Windows audit subcategories (4768, 4769, 4740, 4662, 5136, 5140, ...)
.\lab\windows\audit-policy.ps1

# 2. PowerShell script block logging (4104) and larger logs
.\lab\windows\powershell-logging.ps1

# 3. Sysmon with the ADLAB config
.\lab\windows\install-sysmon.ps1 -ZipPath C:\Tools\Sysmon.zip
```

All three scripts accept `-WhatIf` and print what they changed.

## 3. Forward the logs

### Option A - Splunk

Install a Splunk Universal Forwarder on DC01 and WS01, deploy
`lab/splunk/inputs.conf` into `$SPLUNK_HOME\etc\system\local\inputs.conf`, create the
`adlab` index on the indexer, and restart the forwarder. On a single-host lab where
Splunk reads the logs directly, put the same `[WinEventLog://...]` stanzas on the
Splunk instance itself.

Quick checks on the search head:

```spl
index=adlab source="WinEventLog:Security" EventCode=4769 | head 5
index=adlab source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 | head 5
```

Then import `detections/splunk/savedsearches.conf` (see `detections/README.md`) and keep
the searches disabled until a playbook run confirms they fire.

### Option B - Microsoft Sentinel

Onboard DC01 and WS01 with Azure Arc / Azure Monitor Agent and collect the **Windows
Security Events** via AMA (or the legacy Security Events connector). That populates the
`SecurityEvent` table used by the 12 generated KQL rules in `detections/sentinel/`.
Sysmon/System/PowerShell rules are SPL-only; see `docs/tuning-notes.md` for the mapping
needed before adding KQL for them.

### Option C - Wazuh

Install the Wazuh agent on both hosts, merge `lab/wazuh/ossec-windows-agent.conf` into
`ossec.conf`, copy `lab/wazuh/local_rules.xml` to `/var/ossec/etc/rules/` on the
manager and restart the manager. Ten mirrored rules fire as `ADLAB:` alerts.

## 4. Network visibility (optional)

- **Snort 3**: merge `lab/snort/snort-portscan.lua` into `snort.lua`, copy
  `lab/snort/local.rules` next to it, then validate with
  `snort -T -c snort.lua -R local.rules`. Mirror the lab virtual switch to the Snort
  interface.
- **Wireshark** on the attacker host is useful for confirming what is (and is not)
  visible on the wire for the Kerberos and SMB playbooks.

## 5. Run a playbook and verify

From the ATTACK host (bash runner) or a lab Windows admin host (PowerShell runner):

```bash
# Preview only - the default
python scripts/run_playbook.py ADLAB-004

# Execute against the lab (non-destructive playbooks)
python scripts/run_playbook.py ADLAB-004 --execute

# Destructive playbooks require both flags
python scripts/run_playbook.py ADLAB-017 --execute --allow-destructive
```

Then search the SIEM for the detection listed under "Detections that should fire",
confirm the expected event IDs from "Expected telemetry", and complete the cleanup
steps. A playbook run is only successful when the detection fires **and** the cleanup
is done.

## 6. Reset the lab

Restore the DC01 and WS01 checkpoints after destructive playbooks (ADLAB-002,
ADLAB-010, ADLAB-017) or after credential-dumping tests. Change any lab passwords that
were dumped, even in a lab.

## Safety notes

- The lab network is host-only/internal. No port forwarding, no cloud egress for C2
  tooling unless your cloud lab policy allows it.
- Cobalt Strike and other commercial tooling require a valid license; Sliver,
  Impacket, NetExec, Mimikatz, Rubeus and SharpHound are open source.
- `scripts/run_playbook.py` is the only script that executes commands, and only with
  `--execute`. Review the playbook YAML first. The author is not responsible for use
  outside an authorised lab.
