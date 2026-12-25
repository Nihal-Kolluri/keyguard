"""Rule loading and configuration management for KeyGuard."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

Severity = Literal["High", "Medium", "Low"]
RuleKind = Literal["secret", "private_key"]

_VALID_SEVERITIES = {"High", "Medium", "Low"}
_VALID_KINDS = {"secret", "private_key"}
_DEFAULT_RULES_PATH = Path(__file__).with_name("rules.toml")


@dataclass(frozen=True, slots=True)
class DetectionRule:
    """A single secret detection rule loaded from rules.toml."""

    id: str
    name: str
    severity: Severity
    kind: RuleKind
    pattern: re.Pattern[str]
    secret_group: int
    dashboard: str
    env_var: str
    steps: tuple[str, ...]


def load_rules(rules_path: Path | None = None) -> tuple[DetectionRule, ...]:
    """Load and compile detection rules from a TOML configuration file."""
    path = rules_path or _DEFAULT_RULES_PATH
    with path.open("rb") as handle:
        data = tomllib.load(handle)

    raw_rules = data.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise ValueError(f"No rules defined in {path}")

    compiled: list[DetectionRule] = []
    for entry in raw_rules:
        severity = entry["severity"]
        if severity not in _VALID_SEVERITIES:
            raise ValueError(f"Invalid severity {severity!r} in rule {entry.get('id')!r}")

        kind = entry.get("kind", "secret")
        if kind not in _VALID_KINDS:
            raise ValueError(f"Invalid kind {kind!r} in rule {entry.get('id')!r}")

        steps = tuple(str(step) for step in entry.get("steps", ()))
        if not steps:
            raise ValueError(f"Rule {entry.get('id')!r} must define rotation steps")

        compiled.append(
            DetectionRule(
                id=str(entry["id"]),
                name=str(entry["name"]),
                severity=severity,
                kind=kind,
                pattern=re.compile(str(entry["pattern"])),
                secret_group=int(entry.get("secret_group", 0)),
                dashboard=str(entry.get("dashboard", "the provider dashboard")),
                env_var=str(entry.get("env_var", "SECRET_VALUE")),
                steps=steps,
            )
        )
    return tuple(compiled)
