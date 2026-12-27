# Security policy

## Scope

This repository contains **detection logic and lab-only attack simulation playbooks**
for Active Directory environments. It is defensive engineering material, not an
offensive toolkit.

- The playbooks in `attacks/playbooks/` are documented, authorised test procedures for
  the disposable lab described in `docs/lab-setup.md`. They must only be run against
  systems you own or have explicit written permission to test.
- Several playbooks are marked `destructive: true` and the runner refuses to execute
  them without `--allow-destructive`.
- Command examples reference commonly abused Microsoft binaries and public tooling
  (Rubeus, Impacket, Mimikatz, SharpHound, Cobalt Strike) at a procedure level. They
  are not malware, and no tool binaries, payloads or credentials are distributed here.

## Reporting a problem

Security issues in this project include:

- a Sigma rule that produces a **false negative** on the technique it claims to detect
  (please include the event fields you expected to match);
- a conversion bug where the generated SPL / KQL does not express the Sigma logic;
- a playbook that is unsafe to run in the lab (missing cleanup, wider blast radius than
  documented).

Use GitHub's private vulnerability reporting on this repository, or contact the
maintainer at `aashwin7.work@gmail.com`. Please do not open a public issue for
anything that could put someone's lab or production environment at risk.

## Production use

The rules are tuned for an AD lab and have not been validated against your estate.
Before enabling them in production, follow `docs/tuning-notes.md` (false-positive
review, exclusions, baseline, and roll-out as disabled searches first).
