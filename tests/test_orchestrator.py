"""Tests for PowerShellOrchestrator and Typer CLI commands."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

from typer.testing import CliRunner

from adforge.cli import app
from adforge.config import load_config
from adforge.orchestrator import PowerShellOrchestrator, _extract_json_payload
from adforge.validator import validate_input


def test_extract_json_payload_ignores_whatif_banner() -> None:
    raw = (
        'What if: Performing the operation "Create Organizational Unit".\n'
        '{"RunId":"20261202T120000Z","DryRun":true,"DomainDNSRoot":"meridian.lab","Results":[]}\n'
    )
    parsed = _extract_json_payload(raw)
    assert parsed["RunId"] == "20261202T120000Z"
    assert parsed["DryRun"] is True


def test_orchestrator_deploy_invokes_powershell_safely(
    monkeypatch, sample_json_path: Path
) -> None:
    res = validate_input(sample_json_path)
    assert res.bundle is not None

    fake_stdout = json.dumps(
        {
            "RunId": "20261202T120000Z",
            "DryRun": True,
            "DomainDNSRoot": "meridian.lab",
            "ManifestPath": "",
            "CredentialsFile": "",
            "LogPath": "",
            "CreatedCount": 0,
            "UpdatedCount": 0,
            "SkippedCount": 0,
            "FailedCount": 0,
            "WouldChangeCount": 33,
            "Results": [
                {
                    "ObjectType": "OU",
                    "Name": "Meridian",
                    "RelativePath": "Meridian",
                    "DistinguishedName": "OU=Meridian,DC=meridian,DC=lab",
                    "Action": "WouldCreate",
                    "Message": "Dry-run: would create OU",
                }
            ],
        }
    )

    mock_run = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["powershell.exe"], returncode=0, stdout=fake_stdout, stderr=""
        )
    )
    monkeypatch.setattr("adforge.orchestrator.subprocess.run", mock_run)
    monkeypatch.setattr("adforge.orchestrator._find_powershell", lambda: "powershell.exe")

    cfg = load_config()
    orch = PowerShellOrchestrator(config=cfg)
    summary = orch.deploy(bundle=res.bundle, dry_run=True, server="dc01.meridian.lab")

    assert summary.DryRun is True
    assert summary.WouldChangeCount == 33
    assert mock_run.called
    call_kwargs = mock_run.call_args.kwargs
    assert call_kwargs["env"]["ADFORGE_WHATIF"] == "1"
    assert call_kwargs["env"]["ADFORGE_SERVER"] == "dc01.meridian.lab"
    assert Path(call_kwargs["env"]["ADFORGE_INPUT_PATH"]).name.endswith(".json")


def test_cli_validate_and_dry_run_deploy(monkeypatch, sample_json_path: Path) -> None:
    runner = CliRunner()
    val_result = runner.invoke(app, ["validate", str(sample_json_path)])
    assert val_result.exit_code == 0
    assert "Validation Passed" in val_result.stdout

    fake_summary_json = json.dumps(
        {
            "RunId": "20261202T120000Z",
            "DryRun": True,
            "DomainDNSRoot": "meridian.lab",
            "ManifestPath": "",
            "CredentialsFile": "",
            "LogPath": "",
            "CreatedCount": 0,
            "UpdatedCount": 0,
            "SkippedCount": 0,
            "FailedCount": 0,
            "WouldChangeCount": 1,
            "Results": [
                {
                    "ObjectType": "OU",
                    "RelativePath": "Meridian",
                    "Action": "WouldCreate",
                    "Message": "Dry-run",
                }
            ],
        }
    )
    monkeypatch.setattr(
        "adforge.orchestrator.subprocess.run",
        lambda *a, **kw: subprocess.CompletedProcess(
            args=["powershell.exe"], returncode=0, stdout=fake_summary_json, stderr=""
        ),
    )
    monkeypatch.setattr("adforge.orchestrator._find_powershell", lambda: "powershell.exe")

    dep_result = runner.invoke(app, ["deploy", str(sample_json_path)])
    assert dep_result.exit_code == 0
    assert "DRY-RUN" in dep_result.stdout
