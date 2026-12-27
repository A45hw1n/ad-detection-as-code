"""Detection-logic tests: every rule is exercised by positive and negative event fixtures."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

import pytest
import yaml

from ruleset import load_rules
from sigma_match import rule_matches

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "events.yml"

RULES, LOAD_ERRORS = load_rules()
RULES_BY_STEM = {r.stem: r for r in RULES}
CASES = yaml.safe_load(FIXTURES.read_text(encoding="utf-8"))["cases"]


def test_fixture_file_has_cases():
    assert len(CASES) >= 50


def test_rule_load_errors_are_empty():
    assert LOAD_ERRORS == []


def test_case_names_and_rule_references_are_valid():
    names = [c["name"] for c in CASES]
    assert len(names) == len(set(names)), "duplicate fixture case names"
    missing = sorted({c["rule"] for c in CASES if c["rule"] not in RULES_BY_STEM})
    assert missing == [], f"fixtures reference unknown rules: {missing}"
    for case in CASES:
        assert case["expected"] in {"match", "no_match"}, case["name"]
        assert isinstance(case["event"], dict) and case["event"], case["name"]


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_detection_logic(case):
    rule = RULES_BY_STEM[case["rule"]]
    actual = rule_matches(rule.data, case["event"])
    expected = case["expected"] == "match"
    assert actual is expected, (
        f"{case['name']}: rule {case['rule']} returned {actual}, expected {expected} "
        f"for event {case['event']}"
    )


def test_every_rule_has_positive_and_negative_fixtures():
    outcomes = defaultdict(set)
    for case in CASES:
        outcomes[case["rule"]].add(case["expected"])
    incomplete = sorted(
        stem for stem in RULES_BY_STEM if outcomes.get(stem) != {"match", "no_match"}
    )
    assert incomplete == [], f"rules without both positive and negative fixtures: {incomplete}"


def test_expected_case_distribution():
    positives = sum(1 for c in CASES if c["expected"] == "match")
    negatives = sum(1 for c in CASES if c["expected"] == "no_match")
    assert positives >= len(RULES_BY_STEM), "need at least one positive case per rule"
    assert negatives >= len(RULES_BY_STEM), "need at least one negative case per rule"
