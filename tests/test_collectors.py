"""Tests for audit snapshot collectors (Offline JSON, PowerShell Export, LDAPS)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from adforge.audit.collectors.ldap_collector import _filetime_to_dt
from adforge.audit.collectors.offline_json import OfflineJsonCollector
from adforge.audit.collectors.powershell_export import PowerShellExportCollector
from adforge.config import load_config


def test_offline_json_collector_reads_snapshot(tmp_path: Path) -> None:
    snap_data = {
        "metadata": {
            "collected_at": "2026-12-01T12:00:00Z",
            "collector": "offline_json",
            "domain_dns_root": "meridian.lab",
            "domain_dn": "DC=meridian,DC=lab",
        },
        "users": [{"sam_account_name": "alice.chen", "enabled": True}],
        "groups": [],
        "computers": [],
        "ous": [],
        "gpos": [],
    }
    p = tmp_path / "snap.json"
    p.write_text(json.dumps(snap_data), encoding="utf-8")

    snap = OfflineJsonCollector(p).collect()
    assert snap.metadata.domain_dns_root == "meridian.lab"
    assert len(snap.users) == 1
    assert snap.users[0].sam_account_name == "alice.chen"


def test_powershell_export_collector_uses_orchestrator(tmp_path: Path) -> None:
    snap_data = {
        "metadata": {
            "collected_at": "2026-12-01T12:00:00Z",
            "collector": "powershell_export",
            "domain_dns_root": "meridian.lab",
            "domain_dn": "DC=meridian,DC=lab",
        }
    }
    out_file = tmp_path / "out_snap.json"

    def fake_export(output_path: Path, server: str | None = None) -> Path:
        output_path.write_text(json.dumps(snap_data), encoding="utf-8")
        return output_path

    mock_orch = MagicMock()
    mock_orch.export_snapshot.side_effect = fake_export

    collector = PowerShellExportCollector(
        config=load_config(),
        server="dc01.meridian.lab",
        save_snapshot_path=out_file,
        orchestrator=mock_orch,
    )
    snap = collector.collect()
    assert snap.metadata.collector == "powershell_export"
    assert mock_orch.export_snapshot.called


def test_filetime_conversion() -> None:
    assert _filetime_to_dt(0) is None
    assert _filetime_to_dt(9223372036854775807) is None
    # 2026-01-01T00:00:00Z in Windows FILETIME
    ft = int((datetime(2026, 1, 1, tzinfo=timezone.utc) - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)
    dt = _filetime_to_dt(ft)
    assert dt is not None
    assert dt.year == 2026
    assert dt.month == 1
