"""Typer + Rich CLI for KeyGuard."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from keyguard.backend.remediation import HISTORY_WARNING, group_remediations
from keyguard.backend.scanner import ScanResult, scan_paths

app = typer.Typer(
    name="keyguard",
    help="Offline secret scanner and remediation guide for AI projects.",
    no_args_is_help=True,
)

console = Console()
error_console = Console(stderr=True)

_SEVERITY_STYLES = {
    "High": "bold red",
    "Medium": "bold yellow",
    "Low": "bold cyan",
}


@app.callback()
def main() -> None:
    """KeyGuard offline secret scanner."""


def _result_to_dict(result: ScanResult) -> dict[str, object]:
    """Serialize ScanResult to a JSON-safe dictionary containing only masked values."""
    return {
        "target": result.target,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "commits_scanned": result.commits_scanned,
        "findings_count": len(result.findings),
        "findings": [
            {
                "file": finding.file,
                "line": finding.line,
                "commit": finding.commit,
                "rule_id": finding.rule_id,
                "type": finding.secret_type,
                "severity": finding.severity,
                "masked_value": finding.masked_value,
                "remediation": {
                    "warning": HISTORY_WARNING,
                    "dashboard": finding.dashboard,
                    "env_var": finding.env_var,
                    "steps": list(finding.steps),
                },
            }
            for finding in result.findings
        ],
    }


def _render_remediation(result: ScanResult) -> None:
    """Print beginner-friendly rotation steps for each secret type found."""
    plans = group_remediations(result.findings)
    if not plans:
        return

    console.print()
    console.print(f"[bold yellow]Important:[/bold yellow] {HISTORY_WARNING}")
    for plan in plans:
        lines = [f"{idx}. {step}" for idx, step in enumerate(plan.steps, start=1)]
        lines.append("")
        lines.append(f"[dim]Load via environment variable ({plan.env_var}):[/dim]")
        lines.append(plan.env_example)
        console.print(
            Panel(
                "\n".join(lines),
                title=f"How to fix: {plan.secret_type}",
                border_style="magenta",
                expand=False,
            )
        )


def _render_scan_result(
    result: ScanResult, *, history: bool = False, show_fixes: bool = True
) -> None:
    """Print scan findings as a Rich table without ever exposing full secrets."""
    history_note = f", {result.commits_scanned} commit(s)" if history else ""
    if not result.findings:
        console.print(
            f"[bold green]Clean:[/bold green] no secrets found across "
            f"{result.files_scanned} file(s){history_note} ({result.files_skipped} skipped)."
        )
        return

    table = Table(title="KeyGuard Findings", show_lines=False)
    table.add_column("File", style="cyan", no_wrap=False)
    table.add_column("Line", justify="right", style="dim")
    table.add_column("Type", style="white")
    table.add_column("Severity")
    table.add_column("Masked Value", style="magenta")

    for finding in result.findings:
        sev_style = _SEVERITY_STYLES.get(finding.severity, "white")
        table.add_row(
            finding.display_file,
            str(finding.line),
            finding.secret_type,
            f"[{sev_style}]{finding.severity}[/{sev_style}]",
            finding.masked_value,
        )

    console.print(table)
    console.print(
        f"[bold red]{len(result.findings)} finding(s)[/bold red] in "
        f"{result.files_scanned} scanned file(s){history_note} ({result.files_skipped} skipped)."
    )
    if show_fixes:
        _render_remediation(result)


@app.command()
def scan(
    paths: list[Path] = typer.Argument(
        ...,
        help="One or more file or directory paths to scan for exposed secrets.",
    ),
    history: bool = typer.Option(
        False,
        "--history",
        help="Also scan all Git commits, including deleted lines.",
    ),
    entropy_threshold: Optional[float] = typer.Option(
        None,
        "--entropy-threshold",
        help="Minimum Shannon entropy for unknown-secret detection (0 disables).",
    ),
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Print scan results as JSON (masked values only).",
    ),
    fixes: bool = typer.Option(
        True,
        "--fixes/--no-fixes",
        help="Show beginner-friendly rotation steps when findings are detected.",
    ),
) -> None:
    """Scan one or more files or project directories for exposed secrets."""
    try:
        result = scan_paths(
            paths,
            history=history,
            entropy_threshold=entropy_threshold,
        )
    except (FileNotFoundError, OSError, ValueError, RuntimeError) as exc:
        if json_output:
            error_console.print(json.dumps({"error": str(exc)}))
        else:
            error_console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    if json_output:
        typer.echo(json.dumps(_result_to_dict(result), indent=2))
    else:
        _render_scan_result(result, history=history, show_fixes=fixes)

    if result.findings:
        raise typer.Exit(code=1)
    raise typer.Exit(code=0)
