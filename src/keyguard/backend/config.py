"""Rule loading, ignore matching, and configuration management for KeyGuard."""

from __future__ import annotations

import fnmatch
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

Severity = Literal["High", "Medium", "Low"]
RuleKind = Literal["secret", "private_key"]

_VALID_SEVERITIES = {"High", "Medium", "Low"}
_VALID_KINDS = {"secret", "private_key"}
_DEFAULT_RULES_PATH = Path(__file__).with_name("rules.toml")
_INLINE_IGNORE_RE = re.compile(r"\bkeyguard:ignore\b", re.IGNORECASE)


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


@dataclass(frozen=True, slots=True)
class EntropyConfig:
    """Configuration for high-entropy unknown secret detection."""

    id: str
    name: str
    severity: Severity
    default_threshold: float
    min_length: int
    dashboard: str
    env_var: str
    steps: tuple[str, ...]


def load_entropy_config(rules_path: Path | None = None) -> EntropyConfig:
    """Load entropy detection settings and rotation steps from rules.toml."""
    path = rules_path or _DEFAULT_RULES_PATH
    with path.open("rb") as handle:
        data = tomllib.load(handle)

    entry = data.get("entropy") or {}
    severity = str(entry.get("severity", "Low"))
    if severity not in _VALID_SEVERITIES:
        raise ValueError(f"Invalid entropy severity {severity!r} in {path}")

    steps = tuple(
        str(step)
        for step in entry.get(
            "steps",
            (
                "Revoke the credential in the service that issued it.",
                "Create a replacement secret or API key.",
                "Load it from an environment variable instead of committing it to files.",
                "Check the service's usage and access logs for unauthorized activity.",
            ),
        )
    )
    return EntropyConfig(
        id=str(entry.get("id", "high-entropy-string")),
        name=str(entry.get("name", "High-entropy string")),
        severity=severity,  # type: ignore[arg-type]
        default_threshold=float(entry.get("default_threshold", 4.1)),
        min_length=int(entry.get("min_length", 20)),
        dashboard=str(entry.get("dashboard", "the service that issued it")),
        env_var=str(entry.get("env_var", "SECRET_VALUE")),
        steps=steps,
    )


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


@dataclass(frozen=True, slots=True)
class IgnoreSpec:
    """Matcher for `.keyguardignore` glob patterns."""

    patterns: tuple[str, ...] = ()

    @classmethod
    def from_root(cls, root: Path) -> IgnoreSpec:
        """Load `.keyguardignore` from target root (or its parent if target is a file)."""
        base = root.parent if root.is_file() else root
        ignore_file = base / ".keyguardignore"
        if not ignore_file.is_file():
            return cls()

        patterns: list[str] = []
        for raw_line in ignore_file.read_text(encoding="utf-8-sig").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            patterns.append(line.replace("\\", "/"))
        return cls(patterns=tuple(patterns))

    def is_ignored(self, relative_posix_path: str) -> bool:
        """Return True if a relative POSIX path matches any ignore pattern."""
        norm = relative_posix_path.lstrip("./")
        if not norm or not self.patterns:
            return False

        posix_path = PurePosixPath(norm)
        parts = posix_path.parts
        name = posix_path.name

        for raw_pattern in self.patterns:
            anchored = raw_pattern.startswith("/")
            pattern = raw_pattern.lstrip("/")
            if not pattern:
                continue

            if pattern.endswith("/"):
                dir_pat = pattern.rstrip("/")
                if anchored:
                    if norm == dir_pat or norm.startswith(dir_pat + "/"):
                        return True
                elif "/" in dir_pat:
                    if norm == dir_pat or norm.startswith(dir_pat + "/"):
                        return True
                else:
                    if any(fnmatch.fnmatch(part, dir_pat) for part in parts[:-1]) or fnmatch.fnmatch(
                        name, dir_pat
                    ):
                        return True
                continue

            if anchored or "/" in pattern:
                if fnmatch.fnmatch(norm, pattern):
                    return True
            else:
                if fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(norm, pattern):
                    return True
        return False


def has_inline_ignore(line_text: str) -> bool:
    """Return True if the line contains an inline `keyguard:ignore` directive."""
    return bool(_INLINE_IGNORE_RE.search(line_text))
