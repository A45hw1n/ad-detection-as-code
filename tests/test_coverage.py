"""Coverage, playbook and generated-query consistency tests."""

from __future__ import annotations

import json
from pathlib import Path

from ruleset import ROOT, coverage_summary, load_playbooks, load_rules, load_techniques

RULES, _ = load_rules()
TECHNIQUES = load_techniques()
SUMMARY = coverage_summary(RULES, TECHNIQUES)
RULES_BY_STEM = {r.stem: r for r in RULES}


def test_coverage_meets_project_floor():
    assert SUMMARY["rule_count"] == len(RULES)
    assert SUMMARY["technique_count"] >= 20
    assert len(SUMMARY["tactics_covered"]) >= 8
    assert SUMMARY["scope_total"] == len(SUMMARY["covered_scope"]) + len(SUMMARY["backlog_scope"])
    assert SUMMARY["coverage_percent"] >= 50.0
    assert SUMMARY["missing_scope"] == []
    assert SUMMARY["untagged_techniques"] == []


def test_kql_is_generated_for_security_log_rules_only():
    security_rules = [r for r in RULES if r.logsource.get("service") == "security"]
    assert SUMMARY["kql_rule_count"] == len(security_rules)
    assert len(security_rules) >= 10


def test_every_rule_has_generated_splunk_query():
    for rule in RULES:
        path = ROOT / "detections" / "splunk" / rule.category / f"{rule.stem}.spl"
        assert path.is_file(), f"missing generated SPL for {rule.rel}"
        text = path.read_text(encoding="utf-8").strip()
        assert text, f"empty SPL for {rule.rel}"
        assert "{{" not in text and "}}" not in text, f"unrendered template in {path.name}"
        assert "\n" not in text, f"SPL for {rule.rel} should be a single line"


def test_security_rules_have_generated_kql_targeting_securityevent():
    for rule in RULES:
        kql_path = ROOT / "detections" / "sentinel" / rule.category / f"{rule.stem}.kql"
        if rule.logsource.get("service") == "security":
            assert kql_path.is_file(), f"missing KQL for {rule.rel}"
            text = kql_path.read_text(encoding="utf-8")
            assert "SecurityEvent" in text
            assert "| where " in text
            assert "{{" not in text
        else:
            assert not kql_path.exists(), f"unexpected KQL for non-Security rule {rule.rel}"


def test_savedsearches_conf_lists_every_rule():
    text = (ROOT / "detections" / "splunk" / "savedsearches.conf").read_text(encoding="utf-8")
    for rule in RULES:
        assert f"[ADLAB - {rule.title}]" in text, f"missing saved search for {rule.rel}"
        assert rule.id in text
    assert text.count("disabled = 1") == len(RULES)


def test_coverage_json_matches_computed_summary():
    data = json.loads((ROOT / "detections" / "coverage.json").read_text(encoding="utf-8"))
    assert data["stats"]["rules"] == SUMMARY["rule_count"]
    assert data["stats"]["techniques_covered"] == SUMMARY["technique_count"]
    assert data["stats"]["techniques_in_scope"] == SUMMARY["scope_total"]
    assert data["stats"]["coverage_percent"] == SUMMARY["coverage_percent"]
    assert data["stats"]["sentinel_kql_queries"] == SUMMARY["kql_rule_count"]
    assert data["stats"]["splunk_queries"] == SUMMARY["rule_count"]
    assert set(data["covered_techniques"]) == set(SUMMARY["covered_scope"])
    assert set(data["backlog_techniques"]) == set(SUMMARY["backlog_scope"])
    assert len(data["rules"]) == len(RULES)
    for item in data["rules"]:
        assert item["stem"] in RULES_BY_STEM
        assert (ROOT / item["source"]).is_file()
        assert (ROOT / item["queries"]["splunk"]).is_file()
        if item["queries"]["sentinel"]:
            assert (ROOT / item["queries"]["sentinel"]).is_file()


def test_generated_docs_exist():
    for name in ("coverage.md", "detection-catalog.md", "attack-simulations.md"):
        path = ROOT / "docs" / name
        assert path.is_file(), f"missing docs/{name}"
        assert path.read_text(encoding="utf-8").strip()
    catalog = (ROOT / "docs" / "detection-catalog.md").read_text(encoding="utf-8")
    for rule in RULES:
        assert rule.id in catalog, f"{rule.rel} missing from detection catalog"


def test_playbooks_are_valid_and_cover_every_rule():
    playbooks, errors = load_playbooks()
    assert errors == []
    assert len(playbooks) >= 10

    ids = [pb.get("id") for pb in playbooks]
    assert len(ids) == len(set(ids)), "duplicate playbook ids"

    referenced = set()
    for pb in playbooks:
        assert pb.get("name") and pb.get("technique") and pb.get("tool"), pb.get("id")
        technique = str(pb["technique"]).upper()
        assert technique in TECHNIQUES["techniques"], f"{pb['id']}: unknown technique {technique}"
        assert pb.get("commands"), f"{pb['id']}: no commands"
        assert pb.get("expected_telemetry"), f"{pb['id']}: no expected telemetry"
        assert isinstance(pb.get("destructive"), bool), f"{pb['id']}: destructive must be boolean"
        for stem in pb.get("detections") or []:
            assert stem in RULES_BY_STEM, f"{pb['id']}: unknown detection {stem}"
            referenced.add(stem)

    uncovered = sorted(set(RULES_BY_STEM) - referenced)
    assert uncovered == [], f"rules without an attack simulation playbook: {uncovered}"


def test_playbook_primary_techniques_match_their_rules():
    playbooks, _ = load_playbooks()
    for pb in playbooks:
        technique = str(pb["technique"]).upper()
        rule_techniques = {
            t for stem in (pb.get("detections") or []) for t in RULES_BY_STEM[stem].techniques
        }
        secondary = {str(t).upper() for t in (pb.get("secondary_techniques") or [])}
        assert technique in rule_techniques | secondary, (
            f"{pb['id']}: technique {technique} is not covered by any referenced detection"
        )
