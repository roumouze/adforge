"""ADForge Typer + Rich Command-Line Interface."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from adforge import __version__
from adforge.audit.collectors import (
    BaseCollector,
    LdapCollector,
    OfflineJsonCollector,
    PowerShellExportCollector,
)
from adforge.audit.engine import export_findings_csv, export_findings_json, run_audit
from adforge.config import load_config
from adforge.orchestrator import PowerShellOrchestrator
from adforge.report import ReportBuilder, anonymize_report_data
from adforge.validator import validate_input

app = typer.Typer(
    name="adforge",
    help="ADForge — Active Directory Auto-Deploy & Security Audit Tool.",
    no_args_is_help=True,
)
console = Console()


@app.command("version")
def version_cmd() -> None:
    """Show the ADForge version."""
    console.print(f"ADForge v{__version__}")


@app.command("validate")
def validate_cmd(
    input_path: Path = typer.Argument(
        ..., help="Path to deploy_bundle.json or a directory containing CSV files."
    ),
    schemas_dir: Path | None = typer.Option(
        None, "--schemas-dir", help="Custom directory containing *.schema.json files."
    ),
) -> None:
    """Validate OUs, users, groups, and GPOs against JSON Schemas and AGDLP rules without touching AD."""
    result = validate_input(input_path, schemas_dir=schemas_dir)
    if result.warnings:
        for warn in result.warnings:
            console.print(f"[yellow]WARN:[/yellow] {warn}")

    if not result.is_valid or result.bundle is None:
        for err in result.errors:
            console.print(f"[bold red]ERROR:[/bold red] {err}")
        raise typer.Exit(code=1)

    b = result.bundle
    console.print(
        Panel.fit(
            f"[green]Validation Passed[/green]\n"
            f"OUs: {len(b.ous)} | Groups: {len(b.groups)} | Users: {len(b.users)} | GPOs: {len(b.gpos)}",
            title="ADForge Pre-Flight Check",
        )
    )


@app.command("deploy")
def deploy_cmd(
    input_path: Path = typer.Argument(
        ..., help="Path to deploy_bundle.json or a directory containing CSV files."
    ),
    apply: bool = typer.Option(
        False,
        "--apply",
        help="Execute live changes against Active Directory. Defaults to safe dry-run (--dry-run).",
    ),
    server: str | None = typer.Option(
        None, "--server", "-s", help="Target Domain Controller FQDN."
    ),
    output_dir: Path | None = typer.Option(
        None, "--output-dir", "-o", help="Directory for deploy manifest, logs, and protected credentials."
    ),
    config_path: Path | None = typer.Option(
        None, "--config", "-c", help="Path to settings.yaml configuration file."
    ),
) -> None:
    """Validate input and deploy Active Directory topology via PowerShell (dry-run by default)."""
    cfg = load_config(config_path)
    result = validate_input(input_path)

    for warn in result.warnings:
        console.print(f"[yellow]WARN:[/yellow] {warn}")
    if not result.is_valid or result.bundle is None:
        for err in result.errors:
            console.print(f"[bold red]ERROR:[/bold red] {err}")
        raise typer.Exit(code=1)

    dry_run = not apply
    orchestrator = PowerShellOrchestrator(config=cfg, console=console)
    try:
        summary = orchestrator.deploy(
            bundle=result.bundle,
            dry_run=dry_run,
            server=server,
            output_dir=output_dir,
        )
    except Exception as exc:
        console.print(f"[bold red]Deployment failed:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    orchestrator.render_deploy_summary(summary)
    if summary.FailedCount > 0:
        raise typer.Exit(code=2)


@app.command("undo")
def undo_cmd(
    manifest_path: Path = typer.Argument(
        ..., help="Path to deployment manifest JSON created by `adforge deploy --apply`."
    ),
    apply: bool = typer.Option(
        False,
        "--apply",
        help="Actually delete objects recorded as Created in the manifest (dry-run by default).",
    ),
    yes: bool = typer.Option(
        False, "--yes", "-y", help="Skip interactive confirmation prompt when --apply is set."
    ),
    server: str | None = typer.Option(
        None, "--server", "-s", help="Target Domain Controller FQDN."
    ),
    config_path: Path | None = typer.Option(
        None, "--config", "-c", help="Path to settings.yaml configuration file."
    ),
) -> None:
    """Safely roll back only AD objects created by a deployment manifest."""
    if not manifest_path.exists():
        console.print(f"[bold red]Manifest not found:[/bold red] {manifest_path}")
        raise typer.Exit(code=1)

    dry_run = not apply
    if not dry_run and not yes:
        confirmed = typer.confirm(
            f"This will permanently delete all AD objects with Action='Created' in {manifest_path}. Continue?",
            default=False,
        )
        if not confirmed:
            console.print("[yellow]Rollback cancelled.[/yellow]")
            raise typer.Exit(code=0)

    cfg = load_config(config_path)
    orchestrator = PowerShellOrchestrator(config=cfg, console=console)
    try:
        res = orchestrator.undo(manifest_path=manifest_path, dry_run=dry_run, server=server)
    except Exception as exc:
        console.print(f"[bold red]Rollback failed:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title="ADForge Rollback Summary", show_header=True)
    table.add_column("Type", style="cyan")
    table.add_column("Name")
    table.add_column("Action")
    table.add_column("Details", style="dim")
    for item in res.get("Results", []):
        table.add_row(
            str(item.get("ObjectType", "")),
            str(item.get("Name", "")),
            str(item.get("Action", "")),
            str(item.get("Message", "")),
        )
    console.print(table)


@app.command("audit")
def audit_cmd(
    collector: Literal["powershell", "ldaps", "offline"] = typer.Option(
        "powershell", "--collector", "-m", help="Data collection backend."
    ),
    snapshot: Path | None = typer.Option(
        None, "--snapshot", help="Path to offline snapshot JSON (required for --collector offline)."
    ),
    server: str | None = typer.Option(
        None, "--server", "-s", help="Target Domain Controller FQDN (powershell or ldaps)."
    ),
    domain_dn: str | None = typer.Option(
        None, "--domain-dn", help="Base Domain DN (required for --collector ldaps)."
    ),
    username: str | None = typer.Option(
        None, "--username", "-u", help="Read-only bind username for LDAPS."
    ),
    password: str | None = typer.Option(
        None,
        "--password",
        envvar="ADFORGE_LDAP_PASSWORD",
        help="LDAPS bind password (prefer ADFORGE_LDAP_PASSWORD env var).",
    ),
    output_dir: Path | None = typer.Option(
        None, "--output-dir", "-o", help="Directory for findings.json, findings.csv, and reports."
    ),
    previous: Path | None = typer.Option(
        None, "--previous", help="Previous findings.json for trend/delta comparison."
    ),
    anonymize: bool = typer.Option(
        False, "--anonymize", help="Mask usernames and domain identifiers in exported reports."
    ),
    pdf: bool = typer.Option(
        False, "--pdf", help="Also export PDF report alongside HTML, JSON, and CSV."
    ),
    pdf_engine: Literal["weasyprint", "playwright"] | None = typer.Option(
        None, "--pdf-engine", help="PDF rendering backend (weasyprint or playwright)."
    ),
    config_path: Path | None = typer.Option(
        None, "--config", "-c", help="Path to settings.yaml configuration file."
    ),
) -> None:
    """Run a strictly read-only Active Directory security audit and generate HTML/PDF/JSON/CSV reports."""
    cfg = load_config(config_path)
    out_dir = output_dir or Path(cfg.audit.output_dir)

    selected_collector: BaseCollector
    if collector == "offline":
        if snapshot is None:
            console.print("[bold red]--snapshot is required when --collector offline is used.[/bold red]")
            raise typer.Exit(code=1)
        selected_collector = OfflineJsonCollector(snapshot_path=snapshot)
    elif collector == "ldaps":
        if not server or not domain_dn or not username or not password:
            console.print(
                "[bold red]--server, --domain-dn, --username, and --password (or ADFORGE_LDAP_PASSWORD) are required for LDAPS.[/bold red]"
            )
            raise typer.Exit(code=1)
        selected_collector = LdapCollector(
            server=server, domain_dn=domain_dn, username=username, password=password
        )
    else:
        selected_collector = PowerShellExportCollector(
            config=cfg,
            server=server,
            save_snapshot_path=out_dir / "snapshot.json",
        )

    try:
        report_data = run_audit(
            collector=selected_collector,
            config=cfg,
            previous_report_path=previous,
        )
    except Exception as exc:
        console.print(f"[bold red]Audit failed:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    use_anon = anonymize or cfg.report.anonymize_by_default
    export_data = anonymize_report_data(report_data) if use_anon else report_data

    json_path = export_findings_json(export_data, out_dir / "findings.json")
    csv_path = export_findings_csv(export_data, out_dir / "findings.csv")

    builder = ReportBuilder(config=cfg.report)
    html_path = builder.write_html(export_data, out_dir / "report.html", anonymize=False)

    pdf_path: Path | None = None
    if pdf:
        try:
            pdf_path = builder.write_pdf(html_path, out_dir / "report.pdf", engine=pdf_engine)
        except Exception as exc:
            console.print(f"[yellow]PDF export skipped/failed:[/yellow] {exc}")

    sb = export_data.score_breakdown
    console.print(
        Panel.fit(
            f"Domain: [cyan]{export_data.domain}[/cyan] | Collector: {export_data.collector}\n"
            f"Security Score: [bold]{sb.score}/100[/bold] (Grade [bold]{sb.grade}[/bold])\n"
            f"Findings: Critical={sb.counts_by_severity.get('critical', 0)} "
            f"High={sb.counts_by_severity.get('high', 0)} "
            f"Medium={sb.counts_by_severity.get('medium', 0)} "
            f"Low={sb.counts_by_severity.get('low', 0)} "
            f"Info={sb.counts_by_severity.get('info', 0)}",
            title="ADForge Security Audit",
        )
    )

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("ID", style="cyan", width=9)
    table.add_column("Severity", width=10)
    table.add_column("Category", width=11)
    table.add_column("Title")
    table.add_column("Affected", justify="right", width=9)
    sev_colors = {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "blue",
        "info": "dim",
    }
    for f in export_data.findings:
        c = sev_colors.get(f.severity, "white")
        table.add_row(
            f.id,
            f"[{c}]{f.severity.upper()}[/{c}]",
            f.category,
            f.title,
            str(len(f.affected_objects)),
        )
    console.print(table)
    console.print(f"Exported JSON: [cyan]{json_path}[/cyan]")
    console.print(f"Exported CSV:  [cyan]{csv_path}[/cyan]")
    console.print(f"Exported HTML: [cyan]{html_path}[/cyan]")
    if pdf_path:
        console.print(f"Exported PDF:  [cyan]{pdf_path}[/cyan]")
