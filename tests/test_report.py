"""Tests for offline HTML/PDF report builder, SVG charts, anonymizer, and CLI audit export."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import ModuleType
from unittest.mock import MagicMock

from typer.testing import CliRunner

from adforge.audit.collectors.offline_json import OfflineJsonCollector
from adforge.audit.engine import run_audit
from adforge.cli import app
from adforge.config import load_config
from adforge.report import ReportBuilder, anonymize_report_data


def test_offline_html_report_generation_and_no_cdn(tmp_path: Path) -> None:
    snap = {
        "metadata": {
            "collected_at": "2026-12-01T10:00:00Z",
            "collector": "offline_json",
            "domain_dns_root": "meridian.lab",
            "domain_dn": "DC=meridian,DC=lab",
        },
        "password_policy": {
            "min_password_length": 8,
            "complexity_enabled": False,
            "password_history_count": 5,
            "lockout_threshold": 0,
        },
        "users": [
            {
                "sam_account_name": "alice.chen",
                "enabled": True,
                "does_not_require_preauth": True,
                "service_principal_names": ["HTTP/intranet.meridian.lab"],
                "last_logon_timestamp": "2026-01-01T10:00:00Z",
                "pwd_last_set": "2025-01-01T10:00:00Z",
            }
        ],
        "groups": [
            {
                "name": "Domain Admins",
                "sam_account_name": "Domain Admins",
                "members": [{"sam_account_name": "alice.chen", "object_class": "user"}],
            }
        ],
    }
    snap_path = tmp_path / "snap.json"
    snap_path.write_text(json.dumps(snap), encoding="utf-8")

    cfg = load_config()
    report = run_audit(
        collector=OfflineJsonCollector(snap_path),
        config=cfg,
        reference_time=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
    )

    builder = ReportBuilder(config=cfg.report)
    html_out = builder.write_html(report, tmp_path / "report.html")
    content = html_out.read_text(encoding="utf-8")

    assert "CONFIDENTIAL" in content
    assert "meridian.lab" in content
    assert "<svg" in content
    assert "filterFindings()" in content
    # Ensure 100% offline: zero external HTTP/HTTPS resource links
    assert "https://" not in content
    assert "http://" not in content


def test_anonymizer_masks_domain_and_usernames(tmp_path: Path) -> None:
    snap = {
        "metadata": {
            "collected_at": "2026-12-01T10:00:00Z",
            "collector": "offline_json",
            "domain_dns_root": "secretcorp.internal",
            "domain_dn": "DC=secretcorp,DC=internal",
        },
        "users": [
            {
                "sam_account_name": "j.secretuser",
                "enabled": True,
                "does_not_require_preauth": True,
            }
        ],
    }
    snap_path = tmp_path / "snap.json"
    snap_path.write_text(json.dumps(snap), encoding="utf-8")

    cfg = load_config()
    report = run_audit(OfflineJsonCollector(snap_path), cfg)
    masked = anonymize_report_data(report)

    assert masked.anonymized is True
    assert masked.domain == "corp.anonymized.local"
    serialized = masked.model_dump_json()
    assert "j.secretuser" not in serialized
    assert "secretcorp.internal" not in serialized


def test_pdf_export_uses_weasyprint_engine(monkeypatch, tmp_path: Path) -> None:
    html_file = tmp_path / "report.html"
    html_file.write_text("<html><body><h1>Test</h1></body></html>", encoding="utf-8")
    pdf_file = tmp_path / "report.pdf"

    fake_html_cls = MagicMock()
    fake_weasy = ModuleType("weasyprint")
    fake_weasy.HTML = fake_html_cls  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "weasyprint", fake_weasy)

    builder = ReportBuilder()
    out = builder.write_pdf(html_file, pdf_file, engine="weasyprint")
    assert out == pdf_file
    fake_html_cls.assert_called_once_with(filename=str(html_file))
    fake_html_cls.return_value.write_pdf.assert_called_once_with(str(pdf_file))


def test_cli_audit_offline_with_anonymize_creates_all_artifacts(tmp_path: Path) -> None:
    snap = {
        "metadata": {
            "collected_at": "2026-12-01T10:00:00Z",
            "collector": "offline_json",
            "domain_dns_root": "meridian.lab",
            "domain_dn": "DC=meridian,DC=lab",
        },
        "users": [
            {
                "sam_account_name": "real.user",
                "enabled": True,
                "does_not_require_preauth": True,
            }
        ],
    }
    snap_path = tmp_path / "snap.json"
    snap_path.write_text(json.dumps(snap), encoding="utf-8")
    out_dir = tmp_path / "audit_out"

    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "audit",
            "--collector",
            "offline",
            "--snapshot",
            str(snap_path),
            "--output-dir",
            str(out_dir),
            "--anonymize",
        ],
    )
    assert res.exit_code == 0
    assert (out_dir / "findings.json").exists()
    assert (out_dir / "findings.csv").exists()
    assert (out_dir / "report.html").exists()
    html_text = (out_dir / "report.html").read_text(encoding="utf-8")
    assert "real.user" not in html_text
    assert "ANONYMIZED" in html_text
