"""Phase 4 tests for the labelled runtime dataset and precision/recall benchmark."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from scripts.benchmark import build_labelled_dataset, evaluate_dataset

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_labelled_dataset_has_positives_and_negatives() -> None:
    cases = build_labelled_dataset(seed=20261229)
    positives = [c for c in cases if c.expected_positive]
    negatives = [c for c in cases if not c.expected_positive]

    assert len(positives) >= 25
    assert len(negatives) >= 20
    categories = {c.category for c in positives}
    assert {"OpenAI", "Anthropic", "GitHub", "AWS", "Private Key", "High-entropy"} <= categories


def test_benchmark_metrics_and_cli_script() -> None:
    cases = build_labelled_dataset(seed=20261229)
    report = evaluate_dataset(cases)

    assert report.total_cases == len(cases)
    assert report.tp + report.fn == report.positives
    assert report.fp + report.tn == report.negatives
    assert report.precision >= 0.90
    assert report.recall >= 0.95

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "benchmark.py"), "--json"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(proc.stdout)
    assert payload["tp"] == report.tp
    assert payload["fp"] == report.fp
    assert payload["fn"] == report.fn
    assert payload["tn"] == report.tn
    assert payload["precision"] == report.precision
    assert payload["recall"] == report.recall
