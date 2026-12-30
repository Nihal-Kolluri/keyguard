"""Precision and recall benchmark for KeyGuard.

Generates a labelled dataset of synthetic fake secrets and harmless lookalikes
at runtime so no key-like string is ever stored in the repository.
"""

from __future__ import annotations

import argparse
import json
import random
import string
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from rich.console import Console
from rich.table import Table

from keyguard.backend.scanner import scan_path

_ALNUM = string.ascii_letters + string.digits
_URLSAFE = _ALNUM + "_-"
_UPPER_ALNUM = string.ascii_uppercase + string.digits
_B64 = _ALNUM + "/+"
_HEX = "0123456789abcdef"


def _rand(rng: random.Random, alphabet: str, length: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


@dataclass(frozen=True, slots=True)
class BenchmarkCase:
    """One labelled file in the synthetic evaluation corpus."""

    case_id: str
    filename: str
    category: str
    expected_positive: bool
    content: str


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """Real precision, recall, and confusion-matrix counts from running KeyGuard."""

    total_cases: int
    positives: int
    negatives: int
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    f1: float
    false_positives: tuple[str, ...]
    false_negatives: tuple[str, ...]


def build_labelled_dataset(seed: int = 20261229) -> list[BenchmarkCase]:
    """Build a balanced runtime dataset of fake secrets and harmless lookalikes."""
    rng = random.Random(seed)
    cases: list[BenchmarkCase] = []
    idx = 0

    def add(filename_ext: str, category: str, expected_positive: bool, content: str) -> None:
        nonlocal idx
        idx += 1
        cases.append(
            BenchmarkCase(
                case_id=f"case_{idx:03d}",
                filename=f"case_{idx:03d}{filename_ext}",
                category=category,
                expected_positive=expected_positive,
                content=content,
            )
        )

    # --- Positive cases: synthetic secrets generated at runtime ---
    for _ in range(3):
        key = "-".join(["sk", "proj", _rand(rng, _URLSAFE, 64)])
        add(".env", "OpenAI", True, f"OPENAI_API_KEY={key}\n")

    add(".py", "OpenAI", True, f'OPENAI_KEY = "{"-".join(["sk", "svcacct", _rand(rng, _URLSAFE, 64)])}"\n')
    add(".json", "OpenAI", True, json.dumps({"env": {"OPENAI_ADMIN_KEY": "-".join(["sk", "admin", _rand(rng, _URLSAFE, 56)])}}))
    add(".env", "OpenAI", True, f"LEGACY_OPENAI={'sk-' + _rand(rng, _ALNUM, 48)}\n")

    for _ in range(3):
        key = "-".join(["sk", "ant", "api03", _rand(rng, _URLSAFE, 95)])
        add(".json", "Anthropic", True, json.dumps({"mcpServers": {"claude": {"env": {"ANTHROPIC_API_KEY": key}}}}))

    add(".env", "Anthropic", True, f"CLAUDE_OAUTH={'-'.join(['sk', 'ant', 'oat01', _rand(rng, _URLSAFE, 64)])}\n")
    add(".py", "Anthropic", True, f'ADMIN_KEY = "{"-".join(["sk", "ant", "admin01", _rand(rng, _URLSAFE, 64)])}"\n')

    for _ in range(2):
        ghp = "".join(["gh", "p_"]) + _rand(rng, _ALNUM, 36)
        add(".yml", "GitHub", True, f"token: {ghp}\n")

    fine_gh = "".join(["git", "hub_pat_"]) + _rand(rng, _ALNUM, 22) + "_" + _rand(rng, _ALNUM, 59)
    add(".env", "GitHub", True, f"GITHUB_TOKEN={fine_gh}\n")
    gho = "".join(["gh", "o_"]) + _rand(rng, _ALNUM, 36)
    add(".ts", "GitHub", True, f'const ghToken = "{gho}";\n')
    ghs = "".join(["gh", "s_"]) + _rand(rng, _ALNUM, 36)
    add(".py", "GitHub", True, f'APP_TOKEN = "{ghs}"\n')

    for _ in range(2):
        akia = "".join(["AK", "IA"]) + _rand(rng, _UPPER_ALNUM, 16)
        add(".py", "AWS", True, f'AWS_ACCESS_KEY_ID = "{akia}"\n')

    asia = "".join(["AS", "IA"]) + _rand(rng, _UPPER_ALNUM, 16)
    add(".env", "AWS", True, f"AWS_ACCESS_KEY_ID={asia}\n")
    aws_sec_1 = _rand(rng, _B64, 40)
    add(".env", "AWS", True, f"AWS_SECRET_ACCESS_KEY={aws_sec_1}\n")
    aws_sec_2 = _rand(rng, _B64, 40)
    add(".json", "AWS", True, json.dumps({"secretAccessKey": aws_sec_2}))

    dashes = "-" * 5
    for key_type in ("RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "EC PRIVATE KEY"):
        pem = f"{dashes}BEGIN {key_type}{dashes}\n{_rand(rng, _B64, 64)}\n{dashes}END {key_type}{dashes}\n"
        add(".pem", "Private Key", True, pem)

    for var_name in ("WEBHOOK_SIGNING_SECRET", "CUSTOM_VECTOR_DB_TOKEN", "INTERNAL_PROXY_AUTH", "MODEL_GATEWAY_KEY"):
        pool = list(_ALNUM)
        chars = [rng.choice(string.digits), rng.choice(string.ascii_letters)]
        chars.extend(rng.choice(pool) for _ in range(30))
        rng.shuffle(chars)
        add(".py", "High-entropy", True, f'{var_name} = "{"".join(chars)}"\n')

    # --- Negative cases: harmless lookalikes ---
    masked_sample = "sk-p" + ("\u2022" * 12)
    ant_example = "-".join(["sk", "ant", "api03", "example"])
    proj_placeholder = "-".join(["sk", "proj", "placeholder_not_real_key"])
    prefix_doc = f"Keys start with sk-{'proj-'} or {'gh' + 'p_'} or {'AK' + 'IA'}"

    add(".env", "Lookalike (placeholder)", False, "OPENAI_API_KEY=your_openai_api_key_here\n")
    add(".env", "Lookalike (placeholder)", False, f"ANTHROPIC_API_KEY={ant_example}\n")
    add(".py", "Lookalike (placeholder)", False, f'OPENAI_KEY = "{proj_placeholder}"\n')
    add(".py", "Lookalike (placeholder)", False, 'AWS_SECRET_ACCESS_KEY = "example_secret_access_key_placeholder"\n')
    add(".py", "Lookalike (masked)", False, f'LOGGED_MASK = "{masked_sample}"\n')
    add(".py", "Lookalike (short prefix)", False, f'PREFIX_DOC = "{prefix_doc}"\n')
    add(".json", "Lookalike (UUID)", False, json.dumps({"trace_id": "550e8400-e29b-41d4-a716-446655440000"}))
    add(".py", "Lookalike (UUID)", False, 'SESSION_UUID = "123e4567-e89b-12d3-a456-426614174000"\n')
    add(".json", "Lookalike (SHA256 hex)", False, json.dumps({"sha256": _rand(rng, _HEX, 64)}))
    add(".py", "Lookalike (Git SHA hex)", False, f'COMMIT_SHA = "{_rand(rng, _HEX, 40)}"\n')
    add(".py", "Lookalike (MD5 hex)", False, f'CHECKSUM_MD5 = "{_rand(rng, _HEX, 32)}"\n')
    add(".py", "Lookalike (URL)", False, 'API_BASE = "https://api.openai.com/v1/chat/completions"\n')
    add(".json", "Lookalike (URL)", False, json.dumps({"docs": "https://docs.anthropic.com/en/api/messages"}))
    add(".py", "Lookalike (file path)", False, 'ASSET_PATH = "src/keyguard/frontend/fonts/ibm-plex-mono.woff2"\n')
    add(".py", "Lookalike (identifier)", False, 'PIPELINE_CLASS = "AutonomousMultiAgentOrchestratorService"\n')
    add(".env", "Lookalike (snake_case)", False, "MODEL_NAME=claude_sonnet_enterprise_preview_edition\n")
    add(".py", "Lookalike (repeated)", False, 'DIVIDER = "========================================"\n')
    add(".py", "Lookalike (repeated)", False, 'DUMMY_FILL = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"\n')
    add(".pem", "Lookalike (public cert)", False, f"{dashes}BEGIN CERTIFICATE{dashes}\n{_rand(rng, _B64, 64)}\n{dashes}END CERTIFICATE{dashes}\n")
    add(".ts", "Lookalike (version/build)", False, 'const BUILD_TAG = "release-2026-12-29-production-build";\n')
    add(".yml", "Lookalike (empty env)", False, "OPENAI_API_KEY: ${OPENAI_API_KEY}\n")
    add(".py", "Lookalike (regex pattern)", False, r'PATTERN = r"(?<![A-Za-z0-9_])AKIA[0-9A-Z]{16}"' + "\n")
    add(".py", "Lookalike (B64 CSS font)", False, 'FONT_STACK = "IBM_Plex_Sans_Medium_Regular_Fallback"\n')
    add(".json", "Lookalike (MCP schema)", False, json.dumps({"mcpServers": {"local": {"command": "python", "args": ["-m", "mcp_server"]}}}))

    return cases


def evaluate_dataset(
    cases: list[BenchmarkCase], *, entropy_threshold: float | None = None
) -> BenchmarkReport:
    """Write cases to a temporary directory, run KeyGuard, and compute real metrics."""
    with tempfile.TemporaryDirectory(prefix="keyguard_bench_") as tmp_dir:
        root = Path(tmp_dir)
        for case in cases:
            (root / case.filename).write_text(case.content, encoding="utf-8")

        result = scan_path(root, entropy_threshold=entropy_threshold)
        detected_files = {finding.file for finding in result.findings}

    tp = fp = fn = tn = 0
    false_positives: list[str] = []
    false_negatives: list[str] = []

    for case in cases:
        predicted = case.filename in detected_files
        if case.expected_positive and predicted:
            tp += 1
        elif not case.expected_positive and predicted:
            fp += 1
            false_positives.append(f"{case.case_id} ({case.category})")
        elif case.expected_positive and not predicted:
            fn += 1
            false_negatives.append(f"{case.case_id} ({case.category})")
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return BenchmarkReport(
        total_cases=len(cases),
        positives=sum(1 for c in cases if c.expected_positive),
        negatives=sum(1 for c in cases if not c.expected_positive),
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positives=tuple(false_positives),
        false_negatives=tuple(false_negatives),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run KeyGuard precision/recall benchmark.")
    parser.add_argument("--seed", type=int, default=20261229, help="Random seed for runtime key generation.")
    parser.add_argument("--entropy-threshold", type=float, default=None, help="Optional entropy threshold override.")
    parser.add_argument("--json", action="store_true", help="Output benchmark metrics as JSON.")
    args = parser.parse_args()

    cases = build_labelled_dataset(seed=args.seed)
    report = evaluate_dataset(cases, entropy_threshold=args.entropy_threshold)

    if args.json:
        print(json.dumps(asdict(report), indent=2))
        return

    console = Console()
    table = Table(title="KeyGuard Quality Benchmark")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", justify="right", style="bold white")

    table.add_row("Total labelled cases", str(report.total_cases))
    table.add_row("Expected positives (fake secrets)", str(report.positives))
    table.add_row("Expected negatives (lookalikes)", str(report.negatives))
    table.add_row("True positives (TP)", str(report.tp))
    table.add_row("False positives (FP)", str(report.fp))
    table.add_row("False negatives (FN)", str(report.fn))
    table.add_row("True negatives (TN)", str(report.tn))
    table.add_row("Precision", f"{report.precision:.4f} ({report.precision * 100:.2f}%)")
    table.add_row("Recall", f"{report.recall:.4f} ({report.recall * 100:.2f}%)")
    table.add_row("F1 score", f"{report.f1:.4f} ({report.f1 * 100:.2f}%)")
    console.print(table)

    if report.false_positives:
        console.print(f"[yellow]False positives:[/yellow] {', '.join(report.false_positives)}")
    if report.false_negatives:
        console.print(f"[red]False negatives:[/red] {', '.join(report.false_negatives)}")


if __name__ == "__main__":
    main()
