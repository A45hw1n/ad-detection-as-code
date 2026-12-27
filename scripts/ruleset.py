"""Shared helpers for loading Sigma rules and ATT&CK scope data.

Used by validate_rules.py, convert_rules.py, generate_coverage.py and the test suite.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
PLAYBOOKS_DIR = ROOT / "attacks" / "playbooks"
DATA_FILE = ROOT / "data" / "attack_techniques.yml"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
TECHNIQUE_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
TACTIC_TAG_RE = re.compile(r"^attack\.([a-z][a-z_-]*)$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
LOGSOURCE_CATEGORIES = {
    "process_creation",
    "process_access",
    "create_remote_thread",
    "file_event",
    "pipe_created",
    "network_connection",
    "registry_set",
    "image_load",
    "dns_query",
}
LOGSOURCE_SERVICES = {"security", "system", "powershell", "sysmon", "application"}
REQUIRED_FIELDS = (
    "title",
    "id",
    "status",
    "description",
    "references",
    "author",
    "date",
    "tags",
    "logsource",
    "detection",
    "falsepositives",
    "level",
)


@dataclass
class Rule:
    """A single Sigma rule file."""

    path: Path
    rel: str
    stem: str
    category: str
    data: dict[str, Any]

    @property
    def id(self) -> str:
        return str(self.data.get("id", ""))

    @property
    def title(self) -> str:
        return str(self.data.get("title", ""))

    @property
    def level(self) -> str:
        return str(self.data.get("level", ""))

    @property
    def status(self) -> str:
        return str(self.data.get("status", ""))

    @property
    def description(self) -> str:
        return " ".join(str(self.data.get("description", "")).split())

    @property
    def tags(self) -> list[str]:
        tags = self.data.get("tags") or []
        return [str(t) for t in tags] if isinstance(tags, list) else []

    @property
    def attack_tags(self) -> list[str]:
        return [t for t in self.tags if t.startswith("attack.")]

    @property
    def techniques(self) -> list[str]:
        out = []
        for tag in self.tags:
            m = TECHNIQUE_TAG_RE.match(tag)
            if m:
                out.append(m.group(1).upper())
        return out

    @property
    def tactics(self) -> list[str]:
        out = []
        for tag in self.tags:
            if TECHNIQUE_TAG_RE.match(tag):
                continue
            m = TACTIC_TAG_RE.match(tag)
            if m:
                # Older Sigma rules use underscores in tactic tags (attack.defense_evasion);
                # ATT&CK and this project's data file use hyphens (defense-evasion), so
                # normalise either form here.
                out.append(m.group(1).replace("_", "-"))
        return out

    @property
    def logsource(self) -> dict[str, Any]:
        ls = self.data.get("logsource") or {}
        return ls if isinstance(ls, dict) else {}


def load_techniques(path: Path = DATA_FILE) -> dict[str, Any]:
    """Load the ATT&CK scope file (tactics list + techniques mapping)."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    tactics = list(data.get("tactics") or [])
    techniques: dict[str, dict[str, Any]] = {}
    for key, value in (data.get("techniques") or {}).items():
        value = dict(value or {})
        value["tactics"] = list(value.get("tactics") or [])
        value["backlog"] = bool(value.get("backlog", False))
        techniques[str(key).upper()] = value
    return {"tactics": tactics, "techniques": techniques}


def iter_rule_files(rules_dir: Path = RULES_DIR) -> list[Path]:
    """Return every .yml rule file below rules/, sorted for deterministic output."""
    return sorted(p for p in Path(rules_dir).rglob("*.yml") if p.is_file())


def load_rules(rules_dir: Path = RULES_DIR) -> tuple[list[Rule], list[tuple[Path, str]]]:
    """Load all rules. Returns (rules, load_errors) instead of raising on bad YAML."""
    rules: list[Rule] = []
    errors: list[tuple[Path, str]] = []
    for path in iter_rule_files(rules_dir):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append((path, f"YAML parse error: {exc}".replace("\n", " ")))
            continue
        if not isinstance(data, dict):
            errors.append((path, "rule is not a YAML mapping"))
            continue
        rel = path.relative_to(rules_dir).as_posix()
        rules.append(Rule(path=path, rel=rel, stem=path.stem, category=path.parent.name, data=data))
    return rules, errors


def load_playbooks(playbooks_dir: Path = PLAYBOOKS_DIR) -> tuple[list[dict[str, Any]], list[tuple[Path, str]]]:
    """Load attack simulation playbooks. Returns (playbooks, load_errors)."""
    playbooks: list[dict[str, Any]] = []
    errors: list[tuple[Path, str]] = []
    for path in sorted(Path(playbooks_dir).glob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append((path, f"YAML parse error: {exc}".replace("\n", " ")))
            continue
        if not isinstance(data, dict):
            errors.append((path, "playbook is not a YAML mapping"))
            continue
        data["_path"] = str(path)
        playbooks.append(data)
    return playbooks, errors


def coverage_summary(rules: list[Rule], techniques: dict[str, Any]) -> dict[str, Any]:
    """Compute ATT&CK coverage from rule tags and the scope file."""
    scope = techniques["techniques"]
    by_technique: dict[str, list[Rule]] = {}
    for rule in rules:
        for tech in rule.techniques:
            by_technique.setdefault(tech, []).append(rule)

    covered_scope = [t for t in scope if not scope[t]["backlog"] and t in by_technique]
    backlog_scope = [t for t in scope if scope[t]["backlog"] and t not in by_technique]
    missing_scope = [t for t in scope if not scope[t]["backlog"] and t not in by_technique]
    untagged = [t for t in by_technique if t not in scope]
    total_scope = len(covered_scope) + len(backlog_scope) + len(missing_scope)

    return {
        "rule_count": len(rules),
        "kql_rule_count": sum(1 for r in rules if r.logsource.get("service") == "security"),
        "technique_count": len(by_technique),
        "scope_total": total_scope,
        "scope_covered": len(covered_scope),
        "scope_backlog": len(backlog_scope),
        "coverage_percent": round(100.0 * len(covered_scope) / total_scope, 1) if total_scope else 0.0,
        "tactics_covered": sorted({t for tech in by_technique for t in scope.get(tech, {}).get("tactics", [])}),
        "covered_scope": covered_scope,
        "backlog_scope": backlog_scope,
        "missing_scope": missing_scope,
        "untagged_techniques": untagged,
        "by_technique": by_technique,
    }
