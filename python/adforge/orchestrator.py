"""PowerShell orchestrator bridging validated Python models to ADForge.psm1."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from adforge.config import ADForgeConfig, get_repo_root
from adforge.models import DeployBundle, DeploySummary


def _find_powershell() -> str:
    """Locate Windows PowerShell 5.1 or PowerShell 7 executable."""
    for candidate in ("powershell.exe", "powershell", "pwsh"):
        found = shutil.which(candidate)
        if found:
            return found
    raise FileNotFoundError(
        "No PowerShell executable found on PATH (expected powershell.exe or pwsh)."
    )


def _extract_json_payload(stdout: str) -> dict[str, Any]:
    """Extract the trailing JSON object from PowerShell output (ignoring WhatIf lines)."""
    start = stdout.find("{")
    end = stdout.rfind("}")
    if start == -1 or end == -1 or end < start:
        raise ValueError(f"PowerShell output did not contain a valid JSON object:\n{stdout}")
    return json.loads(stdout[start : end + 1])  # type: ignore[no-any-return]


class PowerShellOrchestrator:
    """Safely invokes ADForge PowerShell cmdlets via environment-bound parameters."""

    def __init__(
        self,
        config: ADForgeConfig,
        module_path: Path | None = None,
        console: Console | None = None,
    ) -> None:
        self.config = config
        self.module_path = module_path or (get_repo_root() / "powershell" / "ADForge.psd1")
        self.console = console or Console()

    def _run_ps_script(self, script_body: str, extra_env: dict[str, str]) -> str:
        if not self.module_path.exists():
            raise FileNotFoundError(f"ADForge PowerShell module not found: {self.module_path}")

        ps_exe = _find_powershell()
        env = os.environ.copy()
        env["ADFORGE_MODULE_PATH"] = str(self.module_path)
        env.update(extra_env)

        proc = subprocess.run(
            [ps_exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script_body],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            stderr = proc.stderr.strip() or proc.stdout.strip()
            raise RuntimeError(f"PowerShell execution failed (exit {proc.returncode}): {stderr}")
        return proc.stdout

    def deploy(
        self,
        bundle: DeployBundle,
        dry_run: bool = True,
        server: str | None = None,
        output_dir: Path | None = None,
    ) -> DeploySummary:
        """Execute Invoke-ADForgeDeploy with a validated DeployBundle."""
        resolved_out = str(output_dir or Path(self.config.deploy.output_dir))

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False
        ) as tmp:
            tmp.write(bundle.model_dump_json(indent=2))
            tmp_path = Path(tmp.name)

        try:
            ps_script = (
                "$ErrorActionPreference = 'Stop'; "
                "Import-Module -Name $env:ADFORGE_MODULE_PATH -Force; "
                "$pwPolicy = $env:ADFORGE_PW_POLICY | ConvertFrom-Json; "
                "$pwHash = @{}; "
                "foreach ($p in $pwPolicy.PSObject.Properties) { $pwHash[$p.Name] = $p.Value }; "
                "$invokeParams = @{ "
                "InputPath = $env:ADFORGE_INPUT_PATH; "
                "OutputDir = $env:ADFORGE_OUTPUT_DIR; "
                "PasswordPolicy = $pwHash; "
                "ExportCredentials = ($env:ADFORGE_EXPORT_CREDS -eq '1'); "
                "JsonOutput = $true "
                "}; "
                "if ($env:ADFORGE_SERVER) { $invokeParams['Server'] = $env:ADFORGE_SERVER }; "
                "if ($env:ADFORGE_WHATIF -eq '1') { $invokeParams['WhatIf'] = $true }; "
                "Invoke-ADForgeDeploy @invokeParams"
            )
            pw = self.config.deploy.password_policy
            pw_json = json.dumps(
                {
                    "Length": pw.length,
                    "MinUpper": pw.min_upper,
                    "MinLower": pw.min_lower,
                    "MinDigits": pw.min_digits,
                    "MinSpecial": pw.min_special,
                    "SpecialChars": pw.special_chars,
                }
            )
            stdout = self._run_ps_script(
                ps_script,
                {
                    "ADFORGE_INPUT_PATH": str(tmp_path),
                    "ADFORGE_OUTPUT_DIR": resolved_out,
                    "ADFORGE_SERVER": server or "",
                    "ADFORGE_WHATIF": "1" if dry_run else "0",
                    "ADFORGE_EXPORT_CREDS": "1" if pw.export_credentials_file else "0",
                    "ADFORGE_PW_POLICY": pw_json,
                },
            )
            payload = _extract_json_payload(stdout)
            return DeploySummary.model_validate(payload)
        finally:
            if tmp_path.exists():
                tmp_path.unlink()

    def undo(
        self,
        manifest_path: Path,
        dry_run: bool = True,
        server: str | None = None,
    ) -> dict[str, Any]:
        """Execute Undo-ADForgeDeploy against an existing deployment manifest."""
        ps_script = (
            "$ErrorActionPreference = 'Stop'; "
            "Import-Module -Name $env:ADFORGE_MODULE_PATH -Force; "
            "$undoParams = @{ ManifestPath = $env:ADFORGE_MANIFEST_PATH; Confirm = $false; JsonOutput = $true }; "
            "if ($env:ADFORGE_SERVER) { $undoParams['Server'] = $env:ADFORGE_SERVER }; "
            "if ($env:ADFORGE_WHATIF -eq '1') { $undoParams['WhatIf'] = $true }; "
            "Undo-ADForgeDeploy @undoParams"
        )
        stdout = self._run_ps_script(
            ps_script,
            {
                "ADFORGE_MANIFEST_PATH": str(manifest_path),
                "ADFORGE_SERVER": server or "",
                "ADFORGE_WHATIF": "1" if dry_run else "0",
            },
        )
        return _extract_json_payload(stdout)

    def export_snapshot(self, output_path: Path, server: str | None = None) -> Path:
        """Execute read-only Export-ADForgeSnapshot and return the written JSON path."""
        ps_script = (
            "$ErrorActionPreference = 'Stop'; "
            "Import-Module -Name $env:ADFORGE_MODULE_PATH -Force; "
            "$expParams = @{ OutputPath = $env:ADFORGE_SNAPSHOT_OUT }; "
            "if ($env:ADFORGE_SERVER) { $expParams['Server'] = $env:ADFORGE_SERVER }; "
            "Export-ADForgeSnapshot @expParams"
        )
        self._run_ps_script(
            ps_script,
            {
                "ADFORGE_SNAPSHOT_OUT": str(output_path),
                "ADFORGE_SERVER": server or "",
            },
        )
        return output_path

    def render_deploy_summary(self, summary: DeploySummary) -> None:
        """Print a clean Rich summary table for deployment results."""
        mode = "[yellow]DRY-RUN (WhatIf)[/yellow]" if summary.DryRun else "[green]APPLIED[/green]"
        self.console.print(
            f"\n[bold]ADForge Deployment Summary[/bold] — Run [cyan]{summary.RunId}[/cyan] | Domain: [cyan]{summary.DomainDNSRoot}[/cyan] | Mode: {mode}"
        )

        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Type", style="cyan", width=8)
        table.add_column("Target", style="white")
        table.add_column("Action", width=13)
        table.add_column("Details", style="dim")

        action_styles = {
            "Created": "green",
            "Updated": "blue",
            "Skipped": "dim",
            "WouldCreate": "yellow",
            "WouldUpdate": "yellow",
            "Failed": "bold red",
        }
        for item in summary.Results:
            target = item.RelativePath or item.SamAccountName or item.Name or item.DistinguishedName or "-"
            style = action_styles.get(item.Action, "white")
            table.add_row(item.ObjectType, target, f"[{style}]{item.Action}[/{style}]", item.Message)

        self.console.print(table)
        self.console.print(
            f"Totals: Created=[green]{summary.CreatedCount}[/green] "
            f"Updated=[blue]{summary.UpdatedCount}[/blue] "
            f"Skipped={summary.SkippedCount} "
            f"WouldChange=[yellow]{summary.WouldChangeCount}[/yellow] "
            f"Failed=[red]{summary.FailedCount}[/red]"
        )
        if summary.ManifestPath:
            self.console.print(f"Manifest: [cyan]{summary.ManifestPath}[/cyan]")
        if summary.CredentialsFile:
            self.console.print(
                f"Initial Credentials (Restricted ACL): [yellow]{summary.CredentialsFile}[/yellow]"
            )
