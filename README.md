# KeyGuard

**KeyGuard** is an offline Python CLI, GitHub Action, and local dashboard that finds exposed API keys and secrets in AI projects and walks beginners through fixing them safely.

## Key Principles

- **100% offline:** Never sends file contents or secrets over the network.
- **Safe masking:** Never prints, logs, or stores full secrets (shows only the first 4 characters, or only the key type for private keys).
- **Beginner-friendly remediation:** Explains how to revoke, replace, move to environment variables, and audit usage logs.

## Current Status (Phase 1)

- `keyguard scan <path>` scans source files, `.env*` files, and MCP configs (`mcp.json`, etc.) while skipping binaries, `.git`, and `node_modules`.
- Detects OpenAI, Anthropic, GitHub, AWS keys, and PEM private keys using rules configured in `src/keyguard/backend/rules.toml`.
- Exit codes: `0` (clean), `1` (secrets found), `2` (error).

## Quick Start

```bash
pip install -e .
keyguard scan /path/to/your/project
```
