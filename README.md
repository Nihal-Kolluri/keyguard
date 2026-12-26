# KeyGuard

**KeyGuard** is an offline Python CLI, GitHub Action, and local dashboard that finds exposed API keys and secrets in AI projects and walks beginners through fixing them safely.

## Key Principles

- **100% offline:** Never sends file contents or secrets over the network.
- **Safe masking:** Never prints, logs, or stores full secrets (shows only the first 4 characters, or only the key type for private keys).
- **Beginner-friendly remediation:** Explains how to revoke, replace, move to environment variables, and audit usage logs.

## Features Implemented (Phases 1–2)

- **Secret detection:** Scans source files, `.env*` files, and MCP configs (`mcp.json`, etc.) for OpenAI, Anthropic, GitHub, AWS keys, and PEM private keys using rules configured in `src/keyguard/backend/rules.toml`.
- **Smart exclusions:** Skips binary files, `.git`, and `node_modules` automatically, plus custom patterns in `.keyguardignore` and inline `keyguard:ignore` comments.
- **Git history scanning (`--history`):** Scans all Git commits, including deleted lines, to catch secrets removed in later commits.
- **Entropy detection (`--entropy-threshold`):** Flags high-entropy unknown secrets with a tunable Shannon entropy threshold (default `4.1`; pass `0` to disable).
- **JSON output (`--json`):** Emits machine-readable JSON containing only masked values.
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
```
