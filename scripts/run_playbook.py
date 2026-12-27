#!/usr/bin/env python3
"""Dry-run or execute an attack-simulation playbook against an authorised lab host.

The default is a DRY RUN: the playbook is validated, rendered, and printed, but no
command is executed. Execution requires ``--execute`` and only runs commands whose
runner matches the local shell (``powershell`` on Windows, ``bash`` elsewhere).

Destructive playbooks (``destructive: true``) refuse to execute unless
``--allow-destructive`` is also passed. Only run these playbooks against the
disposable AD lab described in lab/README.md.

Usage:
    python scripts/run_playbook.py --list
    python scripts/run_playbook.py ADLAB-001
    python scripts/run_playbook.py ADLAB-001 --execute            # lab host only
    python scripts/run_playbook.py ADLAB-017 --execute --allow-destructive
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ruleset import load_playbooks, load_rules  # noqa: E402

RUNNER_BY_PLATFORM = {"win32": "powershell", "posix": "bash"}


def find_playbook(playbooks: list[dict[str, Any]], key: str) -> dict[str, Any] | None:
    """Resolve a playbook by id (ADLAB-001) or by file name / stem."""
    key_low = key.lower()
    for pb in playbooks:
        path = Path(pb["_path"])
        if key_low in {str(pb.get("id", "")).lower(), path.stem.lower(), path.name.lower()}:
            return pb
    return None


def validate_playbook(pb: dict[str, Any], rule_stems: set[str]) -> list[str]:
    errors: list[str] = []
    for field in ("id", "name", "technique", "tactic", "tool", "objective", "commands", "expected_telemetry", "detections"):
        if not pb.get(field):
            errors.append(f"missing field '{field}'")
    if not isinstance(pb.get("destructive", False), bool):
        errors.append("'destructive' must be true or false")
    unknown = [s for s in (pb.get("detections") or []) if s not in rule_stems]
    if unknown:
        errors.append(f"references unknown detections: {', '.join(unknown)}")
    for step in pb.get("commands") or []:
        if not isinstance(step, dict) or step.get("runner") not in {"powershell", "bash"} or not step.get("command"):
            errors.append(f"invalid command entry: {step!r}")
    return errors


def render(pb: dict[str, Any]) -> str:
    path = Path(pb["_path"])
    lines = [
        f"{pb.get('id')} - {pb.get('name')}",
        f"  file:          attacks/playbooks/{path.name}",
        f"  technique:     {str(pb.get('technique', '')).upper()}"
        + (
            ", " + ", ".join(str(t).upper() for t in pb["secondary_techniques"])
            if pb.get("secondary_techniques")
            else ""
        ),
        f"  tactic:        {pb.get('tactic')}",
        f"  tool:          {pb.get('tool')}",
        f"  destructive:   {'YES - needs --allow-destructive to execute' if pb.get('destructive') else 'no'}",
        f"  objective:     {pb.get('objective')}",
        "",
        "  Commands:",
    ]
    for i, step in enumerate(pb.get("commands") or [], start=1):
        lines.append(f"    {i}. [{step['runner']}] {step['command']}")
    lines += ["", "  Expected telemetry:"]
    for t in pb.get("expected_telemetry") or []:
        if isinstance(t, dict):
            lines.append(f"    - {t.get('source', '')} Event ID {t.get('event_id', '')}: {t.get('notes', '')}")
        else:
            lines.append(f"    - {t}")
    lines += ["", "  Detections that should fire:"]
    for stem in pb.get("detections") or []:
        lines.append(f"    - {stem}")
    cleanup = pb.get("cleanup") or []
    lines += ["", "  Cleanup:"]
    lines += [f"    - {c}" for c in cleanup] or ["    - (none required)"]
    return "\n".join(lines)


def execute_commands(pb: dict[str, Any], runner: str, timeout: int) -> int:
    """Run commands that match the local runner. Returns the number of failures."""
    failures = 0
    for i, step in enumerate(pb.get("commands") or [], start=1):
        if step["runner"] != runner:
            print(f"[skip {i}] command is for the '{step['runner']}' runner; running on '{runner}'")
            continue
        command = step["command"]
        print(f"[run {i}] [{runner}] {command}")
        if runner == "powershell":
            argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command]
        else:
            argv = ["bash", "-c", command]
        proc = subprocess.run(argv, timeout=timeout, check=False)
        print(f"[exit {i}] rc={proc.returncode}")
        if proc.returncode != 0:
            failures += 1
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run an ADLAB attack-simulation playbook (dry-run by default).")
    parser.add_argument("playbook", nargs="?", help="playbook id, e.g. ADLAB-001")
    parser.add_argument("--list", action="store_true", help="list playbooks and exit")
    parser.add_argument("--execute", action="store_true", help="execute commands for the local shell (lab host only)")
    parser.add_argument(
        "--allow-destructive",
        action="store_true",
        help="permit execution of playbooks marked destructive: true",
    )
    parser.add_argument("--runner", choices=["powershell", "bash"], help="override the local shell runner")
    parser.add_argument("--timeout", type=int, default=120, help="per-command timeout in seconds")
    parser.add_argument("--json", action="store_true", help="print the playbook as JSON instead of text")
    args = parser.parse_args(argv)

    playbooks, errors = load_playbooks()
    if errors:
        for path, msg in errors:
            print(f"PLAYBOOK LOAD ERROR {path}: {msg}", file=sys.stderr)
        return 1
    rules, _ = load_rules()
    stems = {r.stem for r in rules}

    if args.list or not args.playbook:
        print(f"{len(playbooks)} playbooks (run with a playbook id to preview):")
        for pb in playbooks:
            flag = " [destructive]" if pb.get("destructive") else ""
            print(f"  {pb.get('id'):<10} {str(pb.get('technique', '')).upper():<10} {pb.get('name')}{flag}")
        return 0 if args.list else 2

    pb = find_playbook(playbooks, args.playbook)
    if pb is None:
        print(f"ERROR: no playbook matches {args.playbook!r}. Use --list.", file=sys.stderr)
        return 2
    problems = validate_playbook(pb, stems)
    if problems:
        for problem in problems:
            print(f"INVALID PLAYBOOK: {problem}", file=sys.stderr)
        return 1

    if args.json:
        public = {k: v for k, v in pb.items() if not k.startswith("_")}
        print(json.dumps(public, indent=2))
    else:
        print(render(pb))

    if not args.execute:
        print("\n[dry-run] No commands were executed. Re-run with --execute inside the lab to run them.")
        return 0

    if pb.get("destructive") and not args.allow_destructive:
        print(
            "\nREFUSED: this playbook is destructive. Pass --allow-destructive to confirm you are on a "
            "disposable lab host.",
            file=sys.stderr,
        )
        return 3

    runner = args.runner or RUNNER_BY_PLATFORM.get(sys.platform)
    if runner is None:
        print(f"ERROR: unsupported platform {sys.platform}; pass --runner powershell|bash", file=sys.stderr)
        return 2
    print(f"\n[execute] runner={runner} host={os.environ.get('COMPUTERNAME') or os.environ.get('HOSTNAME') or '?'}")
    failures = execute_commands(pb, runner, args.timeout)
    if failures:
        print(f"\n{failures} command(s) failed. Check the lab setup and the output above.")
        return 1
    print("\nCommands finished. Verify the listed detections in Splunk/Sentinel, then perform the cleanup steps.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
