"""Offline file, entropy, and Git history scanner for KeyGuard."""

from __future__ import annotations

import math
import os
import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from keyguard.backend.config import (
    DetectionRule,
    EntropyConfig,
    IgnoreSpec,
    Severity,
    has_inline_ignore,
    load_entropy_config,
    load_rules,
)
from keyguard.backend.masking import mask_secret
from keyguard.backend.store import DISMISSALS_FILENAME, compute_finding_id

SKIP_DIRS = frozenset({".git", "node_modules"})
SKIP_FILES = frozenset({DISMISSALS_FILENAME})
_BINARY_SAMPLE_BYTES = 8192
_SEVERITY_RANK = {"High": 0, "Medium": 1, "Low": 2}

_QUOTED_TOKEN_RE = re.compile(r"""["']([A-Za-z0-9_/+=-]{20,})["']""")
_ASSIGN_TOKEN_RE = re.compile(r"""(?:=|:)\s*([A-Za-z0-9_/+=-]{20,})(?=\s|$|[#;,])""")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_REPEATED_CHAR_RE = re.compile(r"(.)\1{4,}")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_PLACEHOLDER_WORDS = ("placeholder", "example", "changeme", "your_api_key", "insert_key", "dummy")
_FILE_EXT_RE = re.compile(
    r"\.(?:py|js|ts|tsx|jsx|json|toml|yaml|yml|md|txt|html|css|svg|png|jpg|jpeg|woff2?)$",
    re.IGNORECASE,
)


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
    commit: str | None = None

    @property
    def display_file(self) -> str:
        """Include commit hash when finding came from Git history."""
        if self.commit:
            return f"history {self.commit} \u00b7 {self.file}"
        return self.file

    @property
    def id(self) -> str:
        """Return a stable, secret-free identifier for persistence and UI selection."""
        return compute_finding_id(
            commit=self.commit,
            file=self.file,
            line=self.line,
            rule_id=self.rule_id,
            masked_value=self.masked_value,
        )


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Aggregated result of scanning a target file, directory, and optional Git history."""

    target: str
    files_scanned: int
    files_skipped: int
    findings: tuple[Finding, ...]
    commits_scanned: int = 0


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _looks_like_non_secret(token: str) -> bool:
    """Filter obvious non-secret high-entropy strings (UUIDs, file paths, placeholders)."""
    lower = token.lower()
    if any(word in lower for word in _PLACEHOLDER_WORDS):
        return True
    if _UUID_RE.match(token):
        return True
    if _REPEATED_CHAR_RE.search(token):
        return True
    if _FILE_EXT_RE.search(token):
        return True
    if token.count("/") >= 2 and "=" not in token and "+" not in token:
        return True

    has_alpha = any(ch.isalpha() for ch in token)
    has_digit = any(ch.isdigit() for ch in token)
    if not (has_alpha and has_digit):
        return True
    return False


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


def _iter_scannable_files(target: Path, ignore_spec: IgnoreSpec) -> list[Path]:
    """Collect files under target while skipping .git, node_modules, and ignored paths."""
    if target.is_file():
        if target.name in SKIP_FILES or ignore_spec.is_ignored(target.name):
            return []
        return [target]

    files: list[Path] = []
    for root, dirs, filenames in os.walk(target):
        root_path = Path(root)
        kept_dirs: list[str] = []
        for dirname in sorted(dirs):
            if dirname in SKIP_DIRS:
                continue
            rel_dir = (root_path / dirname).relative_to(target).as_posix()
            if ignore_spec.is_ignored(rel_dir + "/"):
                continue
            kept_dirs.append(dirname)
        dirs[:] = kept_dirs

        for filename in sorted(filenames):
            if filename in SKIP_FILES:
                continue
            file_path = root_path / filename
            rel_file = file_path.relative_to(target).as_posix()
            if ignore_spec.is_ignored(rel_file):
                continue
            files.append(file_path)
    return files


def _format_display_path(file_path: Path, target: Path) -> str:
    """Format a clean relative path for directory scans or filename for single-file scans."""
    if target.is_file():
        return file_path.name
    return file_path.relative_to(target).as_posix()


def _spans_overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def scan_line(
    line_text: str,
    line_number: int,
    display_path: str,
    rules: tuple[DetectionRule, ...],
    *,
    entropy_config: EntropyConfig | None = None,
    entropy_threshold: float | None = None,
    commit: str | None = None,
) -> list[Finding]:
    """Scan a single line of text against detection rules and optional entropy detection."""
    if has_inline_ignore(line_text):
        return []

    findings: list[Finding] = []
    seen_spans: set[tuple[int, int, str]] = set()
    matched_ranges: list[tuple[int, int]] = []

    for rule in rules:
        for match in rule.pattern.finditer(line_text):
            group_idx = rule.secret_group
            raw_secret = match.group(group_idx)
            span = match.span(group_idx)
            dedup_key = (span[0], span[1], rule.id)
            if dedup_key in seen_spans:
                continue
            seen_spans.add(dedup_key)
            matched_ranges.append(span)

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
                    commit=commit,
                )
            )

    if entropy_config is not None:
        threshold = (
            entropy_threshold
            if entropy_threshold is not None
            else entropy_config.default_threshold
        )
        if threshold > 0:
            entropy_spans: set[tuple[int, int]] = set()
            for regex in (_QUOTED_TOKEN_RE, _ASSIGN_TOKEN_RE):
                for match in regex.finditer(line_text):
                    token = match.group(1)
                    span = match.span(1)
                    if span in entropy_spans:
                        continue
                    if len(token) < entropy_config.min_length:
                        continue
                    if any(_spans_overlap(span, existing) for existing in matched_ranges):
                        continue
                    if _looks_like_non_secret(token):
                        continue
                    if shannon_entropy(token) < threshold:
                        continue

                    entropy_spans.add(span)
                    matched_ranges.append(span)
                    findings.append(
                        Finding(
                            file=display_path,
                            line=line_number,
                            rule_id=entropy_config.id,
                            secret_type=entropy_config.name,
                            severity=entropy_config.severity,
                            masked_value=mask_secret(token, kind="secret"),
                            steps=entropy_config.steps,
                            dashboard=entropy_config.dashboard,
                            env_var=entropy_config.env_var,
                            commit=commit,
                        )
                    )

    return findings


def _is_git_ignored_path(rel_path: str) -> bool:
    parts = rel_path.split("/")
    return any(part in SKIP_DIRS for part in parts)


def _scan_git_history(
    target: Path,
    rules: tuple[DetectionRule, ...],
    ignore_spec: IgnoreSpec,
    entropy_config: EntropyConfig | None,
    entropy_threshold: float | None,
) -> tuple[int, list[Finding]]:
    """Scan all Git commits (including deleted lines) under target."""
    git_dir = target.parent if target.is_file() else target
    top_proc = subprocess.run(
        ["git", "-C", str(git_dir), "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if top_proc.returncode != 0:
        raise ValueError(f"Not a Git repository: {target}")

    repo_root = Path(top_proc.stdout.strip()).resolve()
    count_proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-list", "--count", "--all"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if count_proc.returncode != 0 or count_proc.stdout.strip() == "0":
        return 0, []

    cmd = [
        "git",
        "-C",
        str(repo_root),
        "log",
        "--all",
        "-p",
        "-U0",
        "--no-color",
        "--format=commit:%H",
    ]
    if target != repo_root:
        rel_target = target.relative_to(repo_root).as_posix()
        cmd.extend(["--", rel_target])

    log_proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if log_proc.returncode != 0:
        raise RuntimeError(f"Failed to read Git history: {log_proc.stderr.strip()}")

    commits_scanned = 0
    findings: list[Finding] = []
    seen_history: set[tuple[str, str, int, str, str]] = set()

    current_commit: str | None = None
    old_file: str | None = None
    new_file: str | None = None
    current_file: str | None = None
    old_line = 0
    new_line = 0
    skip_current_file = False

    for raw_line in log_proc.stdout.splitlines():
        if raw_line.startswith("commit:"):
            current_commit = raw_line[7:].strip()[:7]
            commits_scanned += 1
            current_file = None
            old_file = None
            new_file = None
            skip_current_file = False
            continue

        if raw_line.startswith("diff --git "):
            current_file = None
            old_file = None
            new_file = None
            skip_current_file = False
            continue

        if raw_line.startswith("--- "):
            path_part = raw_line[4:].strip()
            old_file = path_part[2:] if path_part.startswith("a/") else None
            continue

        if raw_line.startswith("+++ "):
            path_part = raw_line[4:].strip()
            new_file = path_part[2:] if path_part.startswith("b/") else None
            current_file = new_file or old_file
            if current_file:
                skip_current_file = _is_git_ignored_path(current_file) or ignore_spec.is_ignored(
                    current_file
                )
            else:
                skip_current_file = True
            continue

        if raw_line.startswith("Binary files "):
            skip_current_file = True
            continue

        hunk_match = _HUNK_RE.match(raw_line)
        if hunk_match:
            old_line = int(hunk_match.group(1))
            new_line = int(hunk_match.group(2))
            continue

        if skip_current_file or not current_file or not current_commit:
            continue

        if raw_line.startswith("+"):
            line_content = raw_line[1:]
            line_no = new_line
            new_line += 1
        elif raw_line.startswith("-"):
            line_content = raw_line[1:]
            line_no = old_line
            old_line += 1
        else:
            continue

        line_findings = scan_line(
            line_content,
            line_no,
            current_file,
            rules,
            entropy_config=entropy_config,
            entropy_threshold=entropy_threshold,
            commit=current_commit,
        )
        for finding in line_findings:
            key = (
                finding.commit or "",
                finding.file,
                finding.line,
                finding.rule_id,
                finding.masked_value,
            )
            if key not in seen_history:
                seen_history.add(key)
                findings.append(finding)

    return commits_scanned, findings


def scan_path(
    target: Path,
    rules: tuple[DetectionRule, ...] | None = None,
    *,
    history: bool = False,
    entropy_threshold: float | None = None,
    entropy_config: EntropyConfig | None = None,
    progress_callback: Callable[[int], None] | None = None,
) -> ScanResult:
    """Scan a file or directory for exposed secrets.

    Raises FileNotFoundError, ValueError, or OSError on invalid input or Git errors.
    """
    resolved = target.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    active_rules = rules if rules is not None else load_rules()
    active_entropy = entropy_config if entropy_config is not None else load_entropy_config()
    ignore_spec = IgnoreSpec.from_root(resolved)
    candidate_files = _iter_scannable_files(resolved, ignore_spec)

    files_scanned = 0
    files_skipped = 0
    all_findings: list[Finding] = []
    total_files = len(candidate_files)
    file_pct_cap = 85 if history else 100

    if progress_callback is not None:
        progress_callback(0)

    for index, file_path in enumerate(candidate_files, start=1):
        if is_binary_file(file_path):
            files_skipped += 1
        else:
            try:
                content = file_path.read_text(encoding="utf-8-sig")
            except (OSError, UnicodeDecodeError):
                files_skipped += 1
            else:
                files_scanned += 1
                display_path = _format_display_path(file_path, resolved)
                for line_number, line_text in enumerate(content.splitlines(), start=1):
                    all_findings.extend(
                        scan_line(
                            line_text,
                            line_number,
                            display_path,
                            active_rules,
                            entropy_config=active_entropy,
                            entropy_threshold=entropy_threshold,
                        )
                    )

        if progress_callback is not None and total_files > 0:
            progress_callback(int((index / total_files) * file_pct_cap))

    commits_scanned = 0
    if history:
        commits_scanned, history_findings = _scan_git_history(
            resolved,
            active_rules,
            ignore_spec,
            active_entropy,
            entropy_threshold,
        )
        all_findings.extend(history_findings)

    if progress_callback is not None:
        progress_callback(100)

    all_findings.sort(
        key=lambda item: (
            _SEVERITY_RANK[item.severity],
            item.commit or "",
            item.file,
            item.line,
        )
    )
    return ScanResult(
        target=str(resolved),
        files_scanned=files_scanned,
        files_skipped=files_skipped,
        commits_scanned=commits_scanned,
        findings=tuple(all_findings),
    )


def scan_paths(
    targets: list[Path] | tuple[Path, ...],
    rules: tuple[DetectionRule, ...] | None = None,
    *,
    history: bool = False,
    entropy_threshold: float | None = None,
    entropy_config: EntropyConfig | None = None,
) -> ScanResult:
    """Scan one or more files or directories and merge results."""
    if not targets:
        raise ValueError("At least one target path is required.")
    if len(targets) == 1:
        return scan_path(
            targets[0],
            rules=rules,
            history=history,
            entropy_threshold=entropy_threshold,
            entropy_config=entropy_config,
        )

    active_rules = rules if rules is not None else load_rules()
    active_entropy = entropy_config if entropy_config is not None else load_entropy_config()

    total_scanned = 0
    total_skipped = 0
    total_commits = 0
    merged_findings: list[Finding] = []
    seen_keys: set[tuple[str, int, str, str, str]] = set()

    for target in targets:
        res = scan_path(
            target,
            rules=active_rules,
            history=history,
            entropy_threshold=entropy_threshold,
            entropy_config=active_entropy,
        )
        total_scanned += res.files_scanned
        total_skipped += res.files_skipped
        total_commits += res.commits_scanned
        for finding in res.findings:
            key = (
                finding.commit or "",
                finding.file,
                finding.line,
                finding.rule_id,
                finding.masked_value,
            )
            if key not in seen_keys:
                seen_keys.add(key)
                merged_findings.append(finding)

    merged_findings.sort(
        key=lambda item: (
            _SEVERITY_RANK[item.severity],
            item.commit or "",
            item.file,
            item.line,
        )
    )
    return ScanResult(
        target=", ".join(str(p) for p in targets),
        files_scanned=total_scanned,
        files_skipped=total_skipped,
        commits_scanned=total_commits,
        findings=tuple(merged_findings),
    )
