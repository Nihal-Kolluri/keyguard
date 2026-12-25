"""Offline file and line scanner for KeyGuard."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from keyguard.backend.config import DetectionRule, Severity, load_rules
from keyguard.backend.masking import mask_secret

SKIP_DIRS = frozenset({".git", "node_modules"})
_BINARY_SAMPLE_BYTES = 8192
_SEVERITY_RANK = {"High": 0, "Medium": 1, "Low": 2}


@dataclass(frozen=True, slots=True)
class Finding:
    """Represents one masked secret finding.

    Raw secret values are never stored on Finding instances.
    """

    file: str
    line: int
    rule_id: str
    secret_type: str
    severity: Severity
    masked_value: str
    steps: tuple[str, ...]
    dashboard: str
    env_var: str


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Aggregated result of scanning a target file or directory."""

    target: str
    files_scanned: int
    files_skipped: int
    findings: tuple[Finding, ...]


def is_binary_file(path: Path) -> bool:
    """Return True if a file appears to be binary (contains null bytes or invalid UTF-8)."""
    try:
        with path.open("rb") as handle:
            sample = handle.read(_BINARY_SAMPLE_BYTES)
    except OSError:
        return True

    if not sample:
        return False
    if b"\x00" in sample:
        return True
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.reason == "unexpected end of data" and exc.start >= len(sample) - 4:
            return False
        return True
    return False


def _iter_scannable_files(target: Path) -> list[Path]:
    """Collect files under target while skipping .git and node_modules directories."""
    if target.is_file():
        return [target]

    files: list[Path] = []
    for root, dirs, filenames in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        root_path = Path(root)
        for filename in sorted(filenames):
            files.append(root_path / filename)
    return files


def _format_display_path(file_path: Path, target: Path) -> str:
    """Format a clean relative path for directory scans or filename for single-file scans."""
    if target.is_file():
        return file_path.name
    return file_path.relative_to(target).as_posix()


def scan_line(
    line_text: str,
    line_number: int,
    display_path: str,
    rules: tuple[DetectionRule, ...],
) -> list[Finding]:
    """Scan a single line of text against all compiled detection rules."""
    findings: list[Finding] = []
    seen_spans: set[tuple[int, int, str]] = set()

    for rule in rules:
        for match in rule.pattern.finditer(line_text):
            group_idx = rule.secret_group
            raw_secret = match.group(group_idx)
            span = match.span(group_idx)
            dedup_key = (span[0], span[1], rule.id)
            if dedup_key in seen_spans:
                continue
            seen_spans.add(dedup_key)

            findings.append(
                Finding(
                    file=display_path,
                    line=line_number,
                    rule_id=rule.id,
                    secret_type=rule.name,
                    severity=rule.severity,
                    masked_value=mask_secret(raw_secret, kind=rule.kind),
                    steps=rule.steps,
                    dashboard=rule.dashboard,
                    env_var=rule.env_var,
                )
            )
    return findings


def scan_path(target: Path, rules: tuple[DetectionRule, ...] | None = None) -> ScanResult:
    """Scan a file or directory for exposed secrets.

    Raises FileNotFoundError or OSError if the target cannot be accessed.
    """
    resolved = target.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    active_rules = rules if rules is not None else load_rules()
    candidate_files = _iter_scannable_files(resolved)

    files_scanned = 0
    files_skipped = 0
    all_findings: list[Finding] = []

    for file_path in candidate_files:
        if is_binary_file(file_path):
            files_skipped += 1
            continue

        try:
            content = file_path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            files_skipped += 1
            continue

        files_scanned += 1
        display_path = _format_display_path(file_path, resolved)
        for line_number, line_text in enumerate(content.splitlines(), start=1):
            all_findings.extend(scan_line(line_text, line_number, display_path, active_rules))

    all_findings.sort(key=lambda item: (_SEVERITY_RANK[item.severity], item.file, item.line))
    return ScanResult(
        target=str(resolved),
        files_scanned=files_scanned,
        files_skipped=files_skipped,
        findings=tuple(all_findings),
    )
