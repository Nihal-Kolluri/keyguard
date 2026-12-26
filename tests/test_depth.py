"""Phase 2 tests for Git history scanning, entropy detection, ignores, and JSON output."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from keyguard.backend.cli import app
from keyguard.backend.scanner import scan_path
from tests.conftest import FakeSecretFactory

runner = CliRunner()


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo: Path) -> None:
    _git(repo, "init")
    _git(repo, "config", "user.name", "KeyGuard Test")
    _git(repo, "config", "user.email", "test@example.com")


def test_git_history_scans_deleted_lines(
    tmp_path: Path, fake_secrets: FakeSecretFactory
) -> None:
    _init_git_repo(tmp_path)
    leaked_key = fake_secrets.openai_project_key()
    env_file = tmp_path / ".env"
    env_file.write_text(f"OPENAI_API_KEY={leaked_key}\n", encoding="utf-8")
    _git(tmp_path, "add", ".env")
    _git(tmp_path, "commit", "-m", "Add secret accidentally")
    leak_sha = _git(tmp_path, "rev-parse", "--short=7", "HEAD")

    # Remove the secret in a later commit so working tree is clean
    env_file.write_text("OPENAI_API_KEY=\n", encoding="utf-8")
    _git(tmp_path, "add", ".env")
    _git(tmp_path, "commit", "-m", "Remove secret line")
    remove_sha = _git(tmp_path, "rev-parse", "--short=7", "HEAD")

    clean_wt = scan_path(tmp_path, history=False)
    assert clean_wt.findings == ()

    with_history = scan_path(tmp_path, history=True)
    assert with_history.commits_scanned == 2
    assert len(with_history.findings) == 2
    commits_found = {f.commit for f in with_history.findings}
    assert commits_found == {leak_sha, remove_sha}
    for finding in with_history.findings:
        assert finding.file == ".env"
        assert finding.secret_type == "OpenAI API key"
        assert finding.masked_value.startswith(leaked_key[:4])
        assert leaked_key not in finding.masked_value

    cli_res = runner.invoke(app, ["scan", str(tmp_path), "--history"])
    assert cli_res.exit_code == 1
    assert f"history {leak_sha}" in cli_res.stdout
    assert leaked_key not in cli_res.stdout


def test_history_on_non_git_dir_exits_with_error(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    res = runner.invoke(app, ["scan", str(tmp_path), "--history"])
    assert res.exit_code == 2


def test_entropy_detection_and_tunable_threshold(
    tmp_path: Path, fake_secrets: FakeSecretFactory
) -> None:
    unknown_token = fake_secrets.unknown_high_entropy_token(32)
    known_key = fake_secrets.github_pat()

    config_py = tmp_path / "config.py"
    config_py.write_text(
        "\n".join(
            [
                f'CUSTOM_WEBHOOK_SECRET = "{unknown_token}"',
                f'GITHUB_TOKEN = "{known_key}"',
                'REQUEST_ID = "123e4567-e89b-12d3-a456-426614174000"',
                'PLACEHOLDER_KEY = "your_api_key_placeholder_value_123"',
                'LONG_CLASS_NAME = "MyVeryLongConfigurationManagerService"',
                'STATIC_ASSET = "assets/images/dashboard_header_banner.png"',
            ]
        ),
        encoding="utf-8",
    )

    default_res = scan_path(tmp_path)
    types = [f.secret_type for f in default_res.findings]
    assert "GitHub personal access token" in types
    assert types.count("High-entropy string") == 1
    entropy_finding = [f for f in default_res.findings if f.secret_type == "High-entropy string"][0]
    assert entropy_finding.severity == "Low"
    assert entropy_finding.masked_value.startswith(unknown_token[:4])
    assert unknown_token not in entropy_finding.masked_value

    # Raising threshold above the token's entropy suppresses it
    strict_res = scan_path(tmp_path, entropy_threshold=5.8)
    assert all(f.secret_type != "High-entropy string" for f in strict_res.findings)

    # Setting threshold to 0 disables entropy detection
    disabled_res = scan_path(tmp_path, entropy_threshold=0.0)
    assert all(f.secret_type != "High-entropy string" for f in disabled_res.findings)


def test_keyguardignore_and_inline_ignore(
    tmp_path: Path, fake_secrets: FakeSecretFactory
) -> None:
    ignored_secret = fake_secrets.openai_project_key()
    glob_secret = fake_secrets.anthropic_key()
    inline_secret = fake_secrets.aws_access_key()
    inline_entropy = fake_secrets.unknown_high_entropy_token(32)
    real_secret = fake_secrets.github_pat()

    (tmp_path / ".keyguardignore").write_text(
        "\n".join(
            [
                "# Ignore fixtures and local scratch files",
                "fixtures/",
                "*.local.env",
                "config/ignored.txt",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "mock.py").write_text(f'KEY = "{ignored_secret}"\n', encoding="utf-8")
    (tmp_path / "dev.local.env").write_text(f"CLAUDE_KEY={glob_secret}\n", encoding="utf-8")

    cfg = tmp_path / "config"
    cfg.mkdir()
    (cfg / "ignored.txt").write_text(f"TOKEN={ignored_secret}\n", encoding="utf-8")

    (tmp_path / "app.py").write_text(
        "\n".join(
            [
                f'AWS_KEY = "{inline_secret}"  # keyguard:ignore',
                f'CUSTOM = "{inline_entropy}"  # KEYGUARD:IGNORE',
                f'ACTIVE_GH = "{real_secret}"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    res = scan_path(tmp_path)
    assert len(res.findings) == 1
    assert res.findings[0].file == "app.py"
    assert res.findings[0].line == 3
    assert res.findings[0].secret_type == "GitHub personal access token"


def test_json_output_is_valid_and_masked(
    tmp_path: Path, fake_secrets: FakeSecretFactory
) -> None:
    secret = fake_secrets.anthropic_key()
    (tmp_path / "mcp.json").write_text(
        json.dumps({"env": {"ANTHROPIC_API_KEY": secret}}),
        encoding="utf-8",
    )

    res = runner.invoke(app, ["scan", str(tmp_path), "--json"])
    assert res.exit_code == 1
    assert secret not in res.stdout

    payload = json.loads(res.stdout)
    assert payload["findings_count"] == 1
    assert payload["files_scanned"] == 1
    item = payload["findings"][0]
    assert item["file"] == "mcp.json"
    assert item["type"] == "Anthropic API key"
    assert item["severity"] == "High"
    assert item["masked_value"].startswith(secret[:4])
    assert secret not in item["masked_value"]
