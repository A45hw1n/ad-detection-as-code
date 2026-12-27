"""Rule metadata / schema tests (the detection-as-code policy)."""

from __future__ import annotations

from collections import Counter

from ruleset import load_rules, load_techniques
from validate_rules import validate_rule


def _rules():
    rules, errors = load_rules()
    assert errors == [], f"rule load errors: {errors}"
    return rules, load_techniques()


def test_rule_files_exist():
    rules, _ = _rules()
    assert len(rules) >= 25, "expected at least 25 Sigma rules"


def test_every_rule_passes_policy():
    rules, techniques = _rules()
    problems = {}
    for rule in rules:
        errs = validate_rule(rule, techniques)
        if errs:
            problems[rule.rel] = errs
    assert problems == {}, f"policy violations: {problems}"


def test_rule_ids_are_unique():
    rules, _ = _rules()
    ids = [r.id for r in rules]
    duplicates = [rid for rid, count in Counter(ids).items() if count > 1]
    assert duplicates == []


def test_rule_titles_are_unique():
    rules, _ = _rules()
    titles = [r.title for r in rules]
    duplicates = [t for t, count in Counter(titles).items() if count > 1]
    assert duplicates == []


def test_rule_file_names_are_unique():
    rules, _ = _rules()
    stems = [r.stem for r in rules]
    assert len(stems) == len(set(stems))


def test_levels_and_status_are_valid():
    rules, _ = _rules()
    assert {r.level for r in rules} <= {"informational", "low", "medium", "high", "critical"}
    assert {r.status for r in rules} <= {"stable", "test", "experimental", "deprecated", "unsupported"}


def test_every_rule_has_a_description_and_false_positives():
    rules, _ = _rules()
    for rule in rules:
        assert len(rule.description) >= 40, f"{rule.rel}: description too short"
        fps = rule.data.get("falsepositives")
        assert isinstance(fps, list) and fps, f"{rule.rel}: falsepositives missing"


def test_attack_scope_has_no_unknown_or_missing_techniques():
    rules, techniques = _rules()
    from ruleset import coverage_summary

    summary = coverage_summary(rules, techniques)
    assert summary["untagged_techniques"] == [], "rule tags a technique missing from data file"
    assert summary["missing_scope"] == [], "in-scope technique has no rule and is not marked backlog"
