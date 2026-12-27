"""Beginner-friendly secret rotation guidance for KeyGuard findings."""

from __future__ import annotations

from dataclasses import dataclass

from keyguard.backend.scanner import Finding

HISTORY_WARNING = (
    "Deleting the line is not enough. Revoke the secret immediately, "
    "as it may already be copied, cached, or saved in Git history."
)


@dataclass(frozen=True, slots=True)
class RemediationPlan:
    """Structured rotation instructions for a detected secret type."""

    rule_id: str
    secret_type: str
    dashboard: str
    env_var: str
    warning: str
    steps: tuple[str, ...]
    env_example: str


def _build_env_example(env_var: str, rule_id: str) -> str:
    if rule_id == "private-key":
        return f'import os\nkey_path = os.environ["{env_var}"]'
    return f'import os\napi_key = os.environ["{env_var}"]'


def build_remediation(finding: Finding) -> RemediationPlan:
    """Build a beginner-friendly remediation plan from a Finding."""
    return RemediationPlan(
        rule_id=finding.rule_id,
        secret_type=finding.secret_type,
        dashboard=finding.dashboard,
        env_var=finding.env_var,
        warning=HISTORY_WARNING,
        steps=finding.steps,
        env_example=_build_env_example(finding.env_var, finding.rule_id),
    )


def group_remediations(findings: tuple[Finding, ...] | list[Finding]) -> tuple[RemediationPlan, ...]:
    """Return deduplicated remediation plans ordered by first appearance in findings."""
    seen: set[str] = set()
    plans: list[RemediationPlan] = []
    for finding in findings:
        if finding.rule_id in seen:
            continue
        seen.add(finding.rule_id)
        plans.append(build_remediation(finding))
    return tuple(plans)
