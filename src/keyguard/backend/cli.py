"""Typer + Rich CLI for KeyGuard."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from keyguard.backend.scanner import ScanResult, scan_path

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


def _render_scan_result(result: ScanResult) -> None:
    """Print scan findings as a Rich table without ever exposing full secrets."""
    if not result.findings:
        console.print(
            f"[bold green]Clean:[/bold green] no secrets found across "
            f"{result.files_scanned} file(s) ({result.files_skipped} skipped)."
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
            finding.file,
            str(finding.line),
            finding.secret_type,
            f"[{sev_style}]{finding.severity}[/{sev_style}]",
            finding.masked_value,
        )

    console.print(table)
    console.print(
        f"[bold red]{len(result.findings)} finding(s)[/bold red] in "
        f"{result.files_scanned} scanned file(s) ({result.files_skipped} skipped)."
    )


@app.command()
def scan(
    path: Path = typer.Argument(
        ...,
        help="File or directory path to scan for exposed secrets.",
    ),
) -> None:
    """Scan a project directory or file for exposed secrets."""
    try:
        result = scan_path(path)
    except (FileNotFoundError, OSError, ValueError) as exc:
        error_console.print(f"[bold red]Error:[/bold red] {exc}")
        raise typer.Exit(code=2) from exc

    _render_scan_result(result)
    if result.findings:
        raise typer.Exit(code=1)
    raise typer.Exit(code=0)
