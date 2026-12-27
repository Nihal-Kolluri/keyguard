"""Phase 3 tests for remediation guidance, pre-commit hook, and GitHub Action."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from keyguard.backend.cli import app
from keyguard.backend.config import load_entropy_config, load_rules
from keyguard.backend.remediation import HISTORY_WARNING, build_remediation, group_remediations
from keyguard.backend.scanner import Finding
from tests.conftest import FakeSecretFactory

runner = CliRunner()
REPO_ROOT = Path(__file__).resolve().parent.parent


def test_every_rule_has_complete_rotation_steps() -> None:
    rules = load_rules()
    entropy = load_entropy_config()

    for rule in rules:
        finding = Finding(
            file=".env",
            line=1,
            rule_id=rule.id,
            secret_type=rule.name,
            severity=rule.severity,
            masked_value="abcd••••••••••••",
            steps=rule.steps,
            dashboard=rule.dashboard,
            env_var=rule.env_var,
        )
        plan = build_remediation(finding)
        joined = " ".join(plan.steps).lower()
        assert "deleting the line is not enough" in plan.warning.lower()
        assert len(plan.steps) == 4
        assert any(word in joined for word in ("revoke", "deactivate", "remove"))
        assert any(word in joined for word in ("replace", "new", "fresh", "generate"))
        assert "environment variable" in joined or "secrets" in joined
        assert "log" in joined

    entropy_finding = Finding(
        file="config.py",
        line=10,
        rule_id=entropy.id,
        secret_type=entropy.name,
        severity=entropy.severity,
        masked_value="q8Zt••••••••••••",
        steps=entropy.steps,
        dashboard=entropy.dashboard,
        env_var=entropy.env_var,
    )
    entropy_plan = build_remediation(entropy_finding)
    assert len(entropy_plan.steps) == 4
    assert "environment variable" in " ".join(entropy_plan.steps).lower()


def test_group_remediations_deduplicates_by_rule_id() -> None:
    rules = load_rules()
    first = rules[0]
    f1 = Finding("a.py", 1, first.id, first.name, first.severity, "sk-p••••", first.steps, first.dashboard, first.env_var)
    f2 = Finding("b.py", 5, first.id, first.name, first.severity, "sk-p••••", first.steps, first.dashboard, first.env_var)
    plans = group_remediations([f1, f2])
    assert len(plans) == 1


def test_cli_shows_remediation_and_multi_file_precommit_scan(
    tmp_path: Path, fake_secrets: FakeSecretFactory
) -> None:
    clean_file = tmp_path / "clean.py"
    clean_file.write_text("print('ok')\n", encoding="utf-8")

    dirty_file = tmp_path / ".env"
    secret = fake_secrets.openai_project_key()
    dirty_file.write_text(f"OPENAI_API_KEY={secret}\n", encoding="utf-8")

    # Pre-commit passes multiple staged file paths
    clean_res = runner.invoke(app, ["scan", str(clean_file)])
    assert clean_res.exit_code == 0

    dirty_res = runner.invoke(app, ["scan", str(clean_file), str(dirty_file)])
    assert dirty_res.exit_code == 1
    assert "Deleting the line is not enough" in dirty_res.stdout
    assert "How to fix: OpenAI API key" in dirty_res.stdout
    assert "OPENAI_API_KEY" in dirty_res.stdout
    assert secret not in dirty_res.stdout

    json_res = runner.invoke(app, ["scan", str(clean_file), str(dirty_file), "--json"])
    assert json_res.exit_code == 1
    payload = json.loads(json_res.stdout)
    assert payload["findings_count"] == 1
    remediation = payload["findings"][0]["remediation"]
    assert remediation["warning"] == HISTORY_WARNING
    assert remediation["env_var"] == "OPENAI_API_KEY"
    assert len(remediation["steps"]) == 4


def test_pre_commit_hook_and_github_action_configs() -> None:
    hook_file = REPO_ROOT / ".pre-commit-hooks.yaml"
    assert hook_file.is_file()
    hook_text = hook_file.read_text(encoding="utf-8")
    assert "id: keyguard" in hook_text
    assert "entry: keyguard scan" in hook_text
    assert "language: python" in hook_text

    action_file = REPO_ROOT / "action.yml"
    assert action_file.is_file()
    action_text = action_file.read_text(encoding="utf-8")
    assert 'using: "composite"' in action_text
    assert "keyguard scan" in action_text
    assert 'exit "$rc"' in action_text
