from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich import box
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import ScannerConfig
from .core.registry import get_checks
from .core.runner import run_checks
from .core.types import BaseCheck, Finding, ScannerContext, Severity
from .core.reporters import write_json, write_md, write_html
from .dynamic.prober import probe_urls


app = typer.Typer(add_completion=False, no_args_is_help=True, help="AI/LLM security scanner")
console = Console()


def _load_checks() -> list[BaseCheck]:
    # Importing checks via package init ensures registry is populated
    from . import checks  # noqa: F401

    return [cls() for cls in get_checks()]


@app.callback()
def main(version: Optional[bool] = typer.Option(None, "--version", help="Show version and exit", is_eager=True)):
    if version:
        typer.echo(__version__)
        raise typer.Exit(code=0)


@app.command()
def list(verbose: bool = typer.Option(False, "--verbose", help="Show detailed check info")):
    """List available checks."""
    checks = sorted(_load_checks(), key=lambda c: c.meta.id)
    table = Table(title="Mongoose Checks", box=box.MINIMAL_DOUBLE_HEAD)
    table.add_column("ID", style="bold")
    table.add_column("Title")
    table.add_column("Severity")
    if verbose:
        table.add_column("OWASP")
        table.add_column("ATLAS")
    for c in checks:
        row = [c.meta.id, c.meta.title, c.meta.severity.value]
        if verbose:
            row += [str(c.meta.owasp or ""), ", ".join(c.meta.atlas or [])]
        table.add_row(*row)
    console.print(table)


@app.command()
def init(path: str = typer.Argument(".", help="Path to create mongoose.yaml")):
    """Create a sample mongoose.yaml in PATH."""
    cfg_path = ScannerConfig.init_file(path)
    console.print(f"Created config: [bold]{cfg_path}[/bold]")


@app.command()
def scan(
    path: str = typer.Argument(".", help="Path to scan"),
    format: str = typer.Option("json", "--format", "-f", help="Report format: json|md|html"),
    out: Optional[str] = typer.Option(None, "--out", "-o", help="Output file path"),
    severity: Optional[str] = typer.Option(None, "--severity", "-s", help="Minimum severity threshold"),
):
    """Run all checks against PATH and output a report."""
    cfg = ScannerConfig.load(path)
    if severity:
        cfg.severity_threshold = severity
    ctx = ScannerContext(root=path, config=cfg)

    checks = _load_checks()
    findings = run_checks(ctx, checks)
    _print_summary(findings)

    out_path = Path(out) if out else None
    format = format.lower().strip()
    if format == "json":
        text = write_json(findings, out_path)
    elif format == "md":
        text = write_md(findings, out_path)
    elif format == "html":
        text = write_html(findings, out_path)
    else:
        console.print("Unknown format. Use json|md|html.")
        raise typer.Exit(code=2)

    if not out_path:
        # Print final report to stdout when no --out provided
        typer.echo(text)


def _print_summary(findings: list[Finding]):
    by_sev = {s: 0 for s in [s for s in Severity]}
    for f in findings:
        by_sev[f.severity] += 1
    table = Table(title="Findings Summary", box=box.SIMPLE)
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    for s in [Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info]:
        table.add_row(s.value, str(by_sev[s]))
    console.print(table)


@app.command()
def probe(
    url: list[str] = typer.Argument(..., help="One or more endpoint URLs to probe", metavar="URL"),
    kind: str = typer.Option("auto", "--type", "-t", help="Endpoint type: auto|chat|rag|agent"),
    header: list[str] = typer.Option(None, "--header", "-H", help="Extra HTTP headers, e.g., 'Authorization: Bearer ...'", show_default=False),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout seconds"),
    format: str = typer.Option("json", "--format", "-f", help="Report format: json|md|html"),
    out: Optional[str] = typer.Option(None, "--out", "-o", help="Output file path"),
):
    """Run safe HTTP probes against endpoints to detect common LLM issues."""
    # Parse headers
    headers: dict[str, str] = {}
    for h in header or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()

    findings = probe_urls(url, kind=kind, headers=headers, timeout=timeout)

    _print_summary(findings)
    out_path = Path(out) if out else None
    fmt = format.lower().strip()
    if fmt == "json":
        text = write_json(findings, out_path)
    elif fmt == "md":
        text = write_md(findings, out_path)
    elif fmt == "html":
        text = write_html(findings, out_path)
    else:
        console.print("Unknown format. Use json|md|html.")
        raise typer.Exit(code=2)

    if not out_path:
        typer.echo(text)
