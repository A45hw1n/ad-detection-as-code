"""Playbook runner tests: listing, dry-run output, and destructive opt-in safety."""

from __future__ import annotations

from ruleset import load_playbooks, load_rules
from run_playbook import find_playbook, main, render, validate_playbook

PLAYBOOKS, _ = load_playbooks()
RULES, _ = load_rules()
STEMS = {r.stem for r in RULES}


def test_list_exits_zero(capsys):
    assert main(["--list"]) == 0
    out = capsys.readouterr().out
    for pb in PLAYBOOKS:
        assert pb["id"] in out


def test_no_arguments_prints_usage_and_nonzero_exit():
    assert main([]) == 2


def test_unknown_playbook_returns_error(capsys):
    assert main(["ADLAB-999"]) == 2
    assert "no playbook matches" in capsys.readouterr().err


def test_dry_run_is_default_and_prints_plan(capsys):
    pb = PLAYBOOKS[0]
    assert main([pb["id"]]) == 0
    out = capsys.readouterr().out
    assert "[dry-run]" in out
    assert pb["name"] in out
    assert "Detections that should fire" in out
    for stem in pb["detections"]:
        assert stem in out


def test_playbook_lookup_by_stem_and_id():
    pb = PLAYBOOKS[0]
    assert find_playbook(PLAYBOOKS, pb["id"].lower()) is pb
    assert find_playbook(PLAYBOOKS, pb["_path"].replace("\\", "/").split("/")[-1]) is pb
    assert find_playbook(PLAYBOOKS, "does-not-exist") is None


def test_validate_playbook_accepts_all_repo_playbooks():
    for pb in PLAYBOOKS:
        assert validate_playbook(pb, STEMS) == [], pb.get("id")


def test_validate_playbook_reports_problems():
    broken = {
        "id": "ADLAB-999",
        "name": "Broken",
        "technique": "T0000",
        "commands": [{"runner": "cmd", "command": "whoami"}],
        "expected_telemetry": [],
        "detections": ["not_a_rule"],
    }
    problems = validate_playbook(broken, STEMS)
    joined = "\n".join(problems)
    assert "references unknown detections" in joined
    assert "invalid command entry" in joined
    assert "missing field 'tactic'" in joined


def test_destructive_playbook_refuses_execution_without_flag(capsys):
    destructive = [pb for pb in PLAYBOOKS if pb.get("destructive")]
    assert destructive, "expected at least one destructive playbook for opt-in testing"
    assert main([destructive[0]["id"], "--execute"]) == 3
    combined = capsys.readouterr()
    assert "REFUSED" in combined.err


def test_render_marks_destructive_playbooks(capsys):
    destructive = [pb for pb in PLAYBOOKS if pb.get("destructive")][0]
    assert "needs --allow-destructive" in render(destructive)


def test_json_mode_outputs_public_fields(capsys):
    import json

    pb = PLAYBOOKS[0]
    assert main([pb["id"], "--json"]) == 0
    out = capsys.readouterr().out
    payload = json.loads(out.split("\n[dry-run]")[0])
    assert payload["id"] == pb["id"]
    assert not any(k.startswith("_") for k in payload)
