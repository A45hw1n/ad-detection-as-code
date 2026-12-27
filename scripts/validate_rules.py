#!/usr/bin/env python3
"""Validate the Sigma rule set against the project's detection-as-code policy.

Checks performed (in addition to `sigma check` in CI):
  * required metadata fields and accepted values (id, status, level, date, ...)
  * duplicate rule ids / titles
  * ATT&CK tags: technique exists in data/attack_techniques.yml, tactic tag is valid and
    consistent with the technique's tactic(s)
  * logsource category / service is in the supported set
  * detection block has a condition and at least one selection item, and every identifier
    referenced by the condition resolves to a detection item
  * rule folder is a valid ATT&CK tactic name

Run:
    python scripts/validate_rules.py
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ruleset import (  # noqa: E402
    DATE_RE,
    LEVELS,
    LOGSOURCE_CATEGORIES,
    LOGSOURCE_SERVICES,
    REQUIRED_FIELDS,
    STATUSES,
    UUID_RE,
    Rule,
    load_rules,
    load_techniques,
)

CONDITION_KEYWORDS = {"and", "or", "not", "of", "all", "any"}
CONDITION_PATTERN_RE = re.compile(r"^[A-Za-z0-9_*]+$")


def _identifier_tokens(condition: str) -> list[str]:
    """Extract selection identifiers referenced by a Sigma condition string."""
    tokens = re.findall(r"[A-Za-z0-9_*]+", condition)
    return [
        tok
        for tok in tokens
        if tok.lower() not in CONDITION_KEYWORDS and not tok.isdigit()
    ]


def _matches_pattern(name: str, pattern: str) -> bool:
    if "*" not in pattern:
        return name == pattern
    regex = "^" + re.escape(pattern).replace(r"\*", ".*") + "$"
    return re.match(regex, name) is not None


def validate_rule(rule: Rule, techniques: dict) -> list[str]:
    errors: list[str] = []
    data = rule.data

    # --- required metadata ------------------------------------------------------------
    for field in REQUIRED_FIELDS:
        if field not in data or data[field] in (None, "", [], {}):
            errors.append(f"missing required field '{field}'")

    title = data.get("title")
    if title is not None:
        if not isinstance(title, str) or not title.strip():
            errors.append("title must be a non-empty string")
        elif len(title) > 120:
            errors.append(f"title is too long ({len(title)} > 120 characters)")

    rule_id = data.get("id")
    if rule_id is not None and not UUID_RE.match(str(rule_id)):
        errors.append(f"id is not a lowercase UUID: {rule_id!r}")

    status = data.get("status")
    if status is not None and status not in STATUSES:
        errors.append(f"status {status!r} not in {sorted(STATUSES)}")

    level = data.get("level")
    if level is not None and level not in LEVELS:
        errors.append(f"level {level!r} not in {sorted(LEVELS)}")

    date = data.get("date")
    if date is not None and not DATE_RE.match(str(date)):
        errors.append(f"date must be YYYY-MM-DD, got {date!r}")

    description = data.get("description")
    if description is not None:
        if not isinstance(description, str) or len(description.strip()) < 20:
            errors.append("description must be a meaningful sentence (>= 20 characters)")
        elif not description.strip().endswith("."):
            errors.append("description should end with a period")

    references = data.get("references")
    if references is not None:
        if not isinstance(references, list) or not references:
            errors.append("references must be a non-empty list")
        else:
            for ref in references:
                if not str(ref).startswith(("https://", "http://")):
                    errors.append(f"reference is not a URL: {ref!r}")

    falsepositives = data.get("falsepositives")
    if falsepositives is not None and (not isinstance(falsepositives, list) or not falsepositives):
        errors.append("falsepositives must be a non-empty list")

    # --- ATT&CK tags ------------------------------------------------------------------
    techniques_in_tags = rule.techniques
    tactics = rule.tactics
    valid_tactics = set(techniques["tactics"])
    scope = techniques["techniques"]

    if data.get("tags") is not None:
        if not techniques_in_tags:
            errors.append("tags must contain at least one ATT&CK technique (attack.tXXXX[.YYY])")
        if not tactics:
            errors.append("tags must contain at least one ATT&CK tactic (attack.<tactic>)")
        for tech in techniques_in_tags:
            if tech not in scope:
                errors.append(f"technique {tech} is not defined in data/attack_techniques.yml")
        for tactic in tactics:
            if tactic not in valid_tactics:
                errors.append(f"unknown tactic tag 'attack.{tactic}'")
        if techniques_in_tags and tactics:
            technique_tactics = {
                t for tech in techniques_in_tags for t in scope.get(tech, {}).get("tactics", [])
            }
            if technique_tactics and not (technique_tactics & set(tactics)):
                errors.append(
                    "tactic tag(s) "
                    + ", ".join(sorted(tactics))
                    + " do not match the technique tactic(s): "
                    + ", ".join(sorted(technique_tactics))
                )

    # --- logsource --------------------------------------------------------------------
    logsource = rule.logsource
    if data.get("logsource") is not None:
        if not logsource:
            errors.append("logsource must be a mapping")
        else:
            category = logsource.get("category")
            service = logsource.get("service")
            product = logsource.get("product")
            if product != "windows":
                errors.append(f"logsource.product must be 'windows', got {product!r}")
            if category is None and service is None:
                errors.append("logsource needs a category or a service")
            if category is not None and category not in LOGSOURCE_CATEGORIES:
                errors.append(f"unsupported logsource category {category!r}")
            if service is not None and service not in LOGSOURCE_SERVICES:
                errors.append(f"unsupported logsource service {service!r}")
            if category is not None and service is not None:
                errors.append("logsource should not define both category and service")

    # --- detection --------------------------------------------------------------------
    detection = data.get("detection")
    if data.get("detection") is not None:
        if not isinstance(detection, dict):
            errors.append("detection must be a mapping")
        else:
            condition = detection.get("condition")
            selection_names = [k for k in detection if k != "condition" and not str(k).startswith("timeframe")]
            if not selection_names:
                errors.append("detection has no selection items")
            if not isinstance(condition, str) or not condition.strip():
                errors.append("detection.condition is missing")
            else:
                for token in _identifier_tokens(condition):
                    if not CONDITION_PATTERN_RE.match(token):
                        errors.append(f"condition token {token!r} is not a valid selection identifier")
                        continue
                    if not any(_matches_pattern(name, token) for name in selection_names):
                        errors.append(f"condition references unknown selection '{token}'")
                # every selection should be reachable from the condition
                for name in selection_names:
                    if not any(
                        _matches_pattern(name, tok) or name == tok
                        for tok in _identifier_tokens(condition)
                    ):
                        errors.append(f"selection '{name}' is never referenced by the condition")
            for name in selection_names:
                item = detection[name]
                if not isinstance(item, dict) or not item:
                    errors.append(f"selection '{name}' must be a non-empty mapping")
                    continue
                for field, value in item.items():
                    if not str(field).split("|")[0].strip():
                        errors.append(f"selection '{name}' has an empty field name")
                    if value in (None, "", []):
                        errors.append(f"selection '{name}' field '{field}' has an empty value")
                    values = value if isinstance(value, list) else [value]
                    if any(v is None or str(v) == "" for v in values):
                        errors.append(f"selection '{name}' field '{field}' contains an empty list value")

    # --- folder / category ------------------------------------------------------------
    if rule.category not in valid_tactics:
        errors.append(f"folder 'rules/{rule.category}/' is not an ATT&CK tactic name")

    return errors


def main() -> int:
    rules, load_errors = load_rules()
    techniques = load_techniques()

    problems: list[str] = []
    for path, msg in load_errors:
        problems.append(f"{path}: {msg}")

    seen_ids: dict[str, str] = {}
    seen_titles: dict[str, str] = {}
    failed = 0
    for rule in rules:
        errs = validate_rule(rule, techniques)
        rid = rule.id.lower()
        if rid and rid in seen_ids:
            errs.append(f"duplicate rule id (also used by {seen_ids[rid]})")
        elif rid:
            seen_ids[rid] = rule.rel
        if rule.title and rule.title in seen_titles:
            errs.append(f"duplicate rule title (also used by {seen_titles[rule.title]})")
        elif rule.title:
            seen_titles[rule.title] = rule.rel

        if errs:
            failed += 1
            print(f"FAIL  {rule.rel}")
            for err in errs:
                print(f"      - {err}")
            problems.extend(f"{rule.rel}: {e}" for e in errs)
        else:
            techs = ", ".join(rule.techniques)
            print(f"OK    {rule.rel:<72} [{rule.level:<7}] {techs}")

    print()
    print(f"Rules validated : {len(rules)}")
    print(f"Rules failed    : {failed}")
    if rules:
        levels = Counter(r.level for r in rules)
        print("By level        : " + ", ".join(f"{k}={v}" for k, v in sorted(levels.items())))
        tactics = Counter(t for r in rules for t in r.tactics)
        print("By tactic       : " + ", ".join(f"{k}={v}" for k, v in sorted(tactics.items())))
    print(f"Load errors     : {len(load_errors)}")

    if problems:
        print("\nValidation failed.")
        return 1
    print("\nAll rules passed the detection-as-code policy.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
