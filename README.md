# KeyGuard

**KeyGuard** is an offline Python CLI, GitHub Action, and local dashboard that finds exposed API keys and secrets in AI projects and walks beginners through fixing them safely.

## Key Principles

- **100% offline:** Never sends file contents or secrets over the network.
- **Safe masking:** Never prints, logs, or stores full secrets (shows only the first 4 characters, or only the key type for private keys).
- **Beginner-friendly remediation:** Explains why deleting the line is not enough and gives step-by-step rotation instructions (revoke, replace, move to environment variables, check usage logs).

## Features Implemented (Phases 1–4)

- **Secret detection:** Scans source files, `.env*` files, and MCP configs (`mcp.json`, etc.) for OpenAI, Anthropic, GitHub, AWS keys, and PEM private keys using rules configured in `src/keyguard/backend/rules.toml`.
- **Smart exclusions:** Skips binary files, `.git`, and `node_modules` automatically, plus custom patterns in `.keyguardignore` and inline `keyguard:ignore` comments.
- **Git history scanning (`--history`):** Scans all Git commits, including deleted lines, to catch secrets removed in later commits.
- **Entropy detection (`--entropy-threshold`):** Flags high-entropy unknown secrets with a tunable Shannon entropy threshold (default `4.1`; pass `0` to disable).
- **Actionable fix steps:** Prints per-secret rotation steps, environment variable examples, and a Git-history warning right in the CLI (and in `--json` output).
- **Pre-commit & GitHub Action:** Includes `.pre-commit-hooks.yaml` to block commits containing secrets and `action.yml` to fail CI builds on findings.
- **Quality benchmark:** Includes `scripts/benchmark.py` to measure precision and recall on a runtime-generated labelled corpus of fake secrets and harmless lookalikes.
- **Exit codes:** `0` (clean), `1` (secrets found), `2` (error).

## Quick Start

```bash
pip install -e .

# Scan a project directory
keyguard scan /path/to/your/project

# Include full Git commit history (including deleted lines)
keyguard scan /path/to/your/project --history

# Tune entropy detection and output JSON
keyguard scan /path/to/your/project --entropy-threshold 4.2 --json

# Run the precision/recall benchmark (runtime-generated fake secrets)
python scripts/benchmark.py
```

### Latest Benchmark Results

Evaluated against 52 runtime-generated cases (28 fake secrets, 24 harmless lookalikes):

- **Precision:** 96.55% (28 TP, 1 FP on a `sk-proj-` placeholder lookalike)
- **Recall:** 100.00% (0 FN)
- **F1 Score:** 98.25%

### Pre-commit Hook

Add to your project's `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/Nihal-Kolluri/keyguard
    rev: main
    hooks:
      - id: keyguard
```

### GitHub Action

Add to `.github/workflows/keyguard.yml`:

```yaml
- uses: Nihal-Kolluri/keyguard@main
  with:
    path: "."
    history: "true"
```
