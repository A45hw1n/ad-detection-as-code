#!/usr/bin/env python3
"""Minimal Sigma detection evaluator used to unit-test rules against JSON events.

It implements the subset of the Sigma specification used by this repository's rules:

  * detection items: mapping of ``field|modifier`` -> value (scalar or list); a list is OR
    unless the ``all`` modifier is present
  * modifiers: contains, startswith, endswith, re, all (case-insensitive by default)
  * conditions: and / or / not, parentheses, ``1 of pattern``, ``all of pattern``,
    ``1 of (a, b)``

It is intentionally small and dependency-free (PyYAML only). It is *not* a full Sigma
engine; the compiled SPL/KQL/backend conversions in CI verify the rules in real tooling.
"""

from __future__ import annotations

import fnmatch
import re
from typing import Any

KEYWORDS = {"and", "or", "not", "of", "all", "any"}
TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


class ConditionError(ValueError):
    """Raised when a rule condition cannot be parsed."""


# --------------------------------------------------------------------------------------
# field / selection matching
# --------------------------------------------------------------------------------------
def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _match_value(actual: Any, expected: Any, modifier: str | None) -> bool:
    actual_s = _as_text(actual).casefold()
    expected_s = _as_text(expected).casefold()
    if modifier == "contains":
        return expected_s in actual_s
    if modifier == "startswith":
        return actual_s.startswith(expected_s)
    if modifier == "endswith":
        return actual_s.endswith(expected_s)
    if modifier == "re":
        return re.search(_as_text(expected), _as_text(actual), re.IGNORECASE) is not None
    return actual_s == expected_s


def match_item(item: dict[str, Any], event: dict[str, Any]) -> bool:
    """Return True when every field expression in a selection item matches the event."""
    for raw_key, expected in item.items():
        parts = str(raw_key).split("|")
        field = parts[0]
        modifiers = [m.lower() for m in parts[1:]]
        if field not in event:
            return False
        actual = event[field]

        operator = next(
            (m for m in modifiers if m in {"contains", "startswith", "endswith", "re"}),
            None,
        )
        require_all = "all" in modifiers
        expected_values = expected if isinstance(expected, list) else [expected]
        if not expected_values:
            return False
        results = [_match_value(actual, value, operator) for value in expected_values]
        if require_all:
            if not all(results):
                return False
        elif not any(results):
            return False
    return True


# --------------------------------------------------------------------------------------
# condition parsing / evaluation
# --------------------------------------------------------------------------------------
class _Condition:
    def __init__(self, condition: str, selections: dict[str, dict[str, Any]], event: dict[str, Any]):
        self.tokens = TOKEN_RE.findall(condition)
        self.pos = 0
        self.selections = selections
        self.event = event

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise ConditionError("unexpected end of condition")
        self.pos += 1
        return tok

    def parse(self) -> bool:
        value = self._or()
        if self.peek() is not None:
            raise ConditionError(f"unexpected token {self.peek()!r}")
        return value

    def _or(self) -> bool:
        value = self._and()
        while (self.peek() or "").lower() == "or":
            self.take()
            rhs = self._and()
            value = value or rhs
        return value

    def _and(self) -> bool:
        value = self._not()
        while (self.peek() or "").lower() == "and":
            self.take()
            rhs = self._not()
            value = value and rhs
        return value

    def _not(self) -> bool:
        if (self.peek() or "").lower() == "not":
            self.take()
            return not self._not()
        return self._primary()

    def _primary(self) -> bool:
        tok = self.take()
        low = tok.lower()
        if tok == "(":
            value = self._or()
            closing = self.take()
            if closing != ")":
                raise ConditionError("missing closing parenthesis")
            return value
        if low in {"1", "any", "all"}:
            of = self.take().lower()
            if of != "of":
                raise ConditionError(f"expected 'of' after quantifier {tok!r}")
            patterns = self._patterns()
            matches = [
                name
                for name in self.selections
                if any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)
            ]
            if not matches:
                return False
            results = [match_item(self.selections[name], self.event) for name in matches]
            return all(results) if low == "all" else any(results)
        if low in KEYWORDS:
            raise ConditionError(f"unexpected keyword {tok!r}")
        if tok not in self.selections:
            raise ConditionError(f"unknown selection {tok!r}")
        return match_item(self.selections[tok], self.event)

    def _patterns(self) -> list[str]:
        tok = self.take()
        if tok == "(":
            patterns = []
            while True:
                patterns.append(self.take())
                sep = self.take()
                if sep == ")":
                    break
                if sep != ",":
                    raise ConditionError("expected ',' or ')' in pattern list")
            return patterns
        return [tok]


def rule_matches(rule_data: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate a parsed Sigma rule (mapping) against a single event (mapping)."""
    detection = rule_data.get("detection") or {}
    condition = detection.get("condition")
    if not isinstance(condition, str):
        raise ConditionError("rule has no condition")
    selections = {k: v for k, v in detection.items() if k != "condition"}
    return _Condition(condition, selections, event).parse()
