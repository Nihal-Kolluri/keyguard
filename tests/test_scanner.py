"""Phase 1 tests for KeyGuard core scanner, rules, masking, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from keyguard.backend.cli import app
from keyguard.backend.config import load_rules
from keyguard.backend.masking import mask_secret
from keyguard.backend.scanner import scan_path
from tests.conftest import FakeSecretFactory

runner = CliRunner()


def test_rules_config_has_required_fields() -> None:
    rules = load_rules()
    assert len(rules) >= 8
    for rule in rules:
        assert rule.severity in {"High", "Medium", "Low"}
        assert len(rule.steps) >= 4


def test_masking_never_exposes_more_than_four_chars(fake_secrets: FakeSecretFactory) -> None:
    openai_key = fake_secrets.openai_project_key()
    masked = mask_secret(openai_key, kind="secret")
    assert masked.startswith(openai_key[:4])
    assert openai_key[4:] not in masked
    assert len(masked) == 16  # 4 chars + 12 mask bullets

    pem = fake_secrets.pem_private_key("OPENSSH PRIVATE KEY")
    masked_pem = mask_secret(pem.splitlines()[0], kind="private_key")
    assert masked_pem == "OPENSSH PRIVATE KEY"
    assert "BEGIN" not in masked_pem


def test_detects_all_supported_secret_types(
    tmp_path: Path, fake_secrets: FakeSecretFactory
) -> None:
    openai_proj = fake_secrets.openai_project_key()
    openai_legacy = fake_secrets.openai_legacy_key()
    anthropic = fake_secrets.anthropic_key()
    gh_pat = fake_secrets.github_pat()
    gh_fine = fake_secrets.github_fine_grained_pat()
    gh_oauth = fake_secrets.github_oauth_token()
    aws_id = fake_secrets.aws_access_key()
    aws_temp = fake_secrets.aws_temp_key()
    aws_secret = fake_secrets.aws_secret_key()
    pem_text = fake_secrets.pem_private_key("RSA PRIVATE KEY")

    (tmp_path / ".env").write_text(
        "\n".join(
            [
                f"OPENAI_API_KEY={openai_proj}",
                f"LEGACY_OPENAI={openai_legacy}",
                f"GITHUB_TOKEN={gh_pat}",
                f"GH_FINE={gh_fine}",
                f"GH_OAUTH={gh_oauth}",
                f"AWS_ACCESS_KEY_ID={aws_id}",
                f"AWS_TEMP_KEY={aws_temp}",
                f"AWS_SECRET_ACCESS_KEY={aws_secret}",
            ]
        ),
        encoding="utf-8",
    )

    mcp_payload = {
        "mcpServers": {
            "claude": {
                "env": {
                    "ANTHROPIC_API_KEY": anthropic,
                }
            }
        }
    }
    (tmp_path / "mcp.json").write_text(json.dumps(mcp_payload, indent=2), encoding="utf-8")
    (tmp_path / "server.pem").write_text(pem_text, encoding="utf-8")

    result = scan_path(tmp_path)
    assert result.files_scanned == 3
    found_types = {f.secret_type for f in result.findings}

    assert "OpenAI API key" in found_types
    assert "OpenAI legacy API key" in found_types
    assert "Anthropic API key" in found_types
    assert "GitHub personal access token" in found_types
    assert "GitHub OAuth or App token" in found_types
    assert "AWS access key" in found_types
    assert "AWS temporary access key" in found_types
    assert "AWS secret access key" in found_types
    assert "Private key" in found_types

    all_secrets = [
        openai_proj,
        openai_legacy,
        anthropic,
        gh_pat,
        gh_fine,
        gh_oauth,
        aws_id,
        aws_temp,
        aws_secret,
    ]
    for finding in result.findings:
        for secret in all_secrets:
            assert secret not in finding.masked_value
        if finding.secret_type == "Private key":
            assert finding.masked_value == "RSA PRIVATE KEY"
        else:
            assert len(finding.masked_value) == 16


def test_skips_binaries_node_modules_and_git(
    tmp_path: Path, fake_secrets: FakeSecretFactory
) -> None:
    secret_in_git = fake_secrets.openai_project_key()
    secret_in_nm = fake_secrets.anthropic_key()
    secret_in_bin = fake_secrets.github_pat()

    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text(f"token = {secret_in_git}\n", encoding="utf-8")

    nm_dir = tmp_path / "node_modules" / "pkg"
    nm_dir.mkdir(parents=True)
    (nm_dir / "index.js").write_text(f"const k = '{secret_in_nm}';\n", encoding="utf-8")

    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00" + secret_in_bin.encode())
    (tmp_path / "app.py").write_text("print('hello world')\n", encoding="utf-8")

    result = scan_path(tmp_path)
    assert result.files_scanned == 1
    assert result.files_skipped == 1
    assert result.findings == ()


def test_cli_exit_codes_and_masked_output(
    tmp_path: Path, fake_secrets: FakeSecretFactory
) -> None:
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "main.py").write_text("x = 1\n", encoding="utf-8")

    clean_res = runner.invoke(app, ["scan", str(clean_dir)])
    assert clean_res.exit_code == 0
    assert "Clean" in clean_res.stdout

    dirty_dir = tmp_path / "dirty"
    dirty_dir.mkdir()
    secret = fake_secrets.anthropic_key()
    (dirty_dir / ".env").write_text(f"ANTHROPIC_API_KEY={secret}\n", encoding="utf-8")

    dirty_res = runner.invoke(app, ["scan", str(dirty_dir)])
    assert dirty_res.exit_code == 1
    assert ".env" in dirty_res.stdout
    assert "Anthropic API key" in dirty_res.stdout
    assert "High" in dirty_res.stdout
    assert secret[:4] in dirty_res.stdout
    assert secret not in dirty_res.stdout

    err_res = runner.invoke(app, ["scan", str(tmp_path / "does_not_exist")])
    assert err_res.exit_code == 2
