"""Tests for risk scoring, grade mapping, and audit engine integration."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from adforge.audit.collectors.offline_json import OfflineJsonCollector
from adforge.audit.engine import export_findings_csv, export_findings_json, run_audit
from adforge.audit.models import Finding
from adforge.audit.scoring import score_findings
from adforge.config import ScoringConfig, load_config


def test_scoring_weights_and_grade_thresholds() -> None:
    findings = [
        Finding(
            id="CRIT-1",
            title="Critical",
            category="Kerberos",
            severity="critical",
            description="d",
            why_it_matters="w",
            affected_objects=["a", "b", "c"],
            remediation="r",
            remediation_ps="ps",
            mitre_attack="T1558",
            compliance_ref="CIS",
        ),
        Finding(
            id="LOW-1",
            title="Low",
            category="Hygiene",
            severity="low",
            description="d",
            why_it_matters="w",
            affected_objects=["x"],
            remediation="r",
            remediation_ps="ps",
            mitre_attack="T1087",
            compliance_ref="CIS",
        ),
    ]
    sorted_f, breakdown = score_findings(findings, ScoringConfig())
    assert sorted_f[0].id == "CRIT-1"
    # Critical: 18 * (1 + 0.15*2) = 23.4; Low: 2.0 => 100 - 25.4 = 74.6 -> 75 -> B
    assert breakdown.score == 75
    assert breakdown.grade == "B"
    assert breakdown.counts_by_severity["critical"] == 1


def test_audit_engine_end_to_end_and_trend_delta(tmp_path: Path) -> None:
    snap = {
        "metadata": {
            "collected_at": "2026-12-01T10:00:00Z",
            "collector": "offline_json",
            "domain_dns_root": "meridian.lab",
            "domain_dn": "DC=meridian,DC=lab",
        },
        "password_policy": {
            "min_password_length": 14,
            "complexity_enabled": True,
            "password_history_count": 24,
            "lockout_threshold": 5,
        },
        "users": [
            {
                "sam_account_name": "asrep.user",
                "enabled": True,
                "does_not_require_preauth": True,
                "last_logon_timestamp": "2026-11-28T10:00:00Z",
                "pwd_last_set": "2026-11-28T10:00:00Z",
            }
        ],
        "security_settings": {"laps_schema_present": True},
    }
    snap_path = tmp_path / "snap.json"
    snap_path.write_text(json.dumps(snap), encoding="utf-8")

    prev_report = {
        "scan_started_at": "2026-11-01T10:00:00Z",
        "score_breakdown": {"score": 60},
        "findings": [{"id": "KER-002"}, {"id": "OLD-RESOLVED"}],
    }
    prev_path = tmp_path / "prev.json"
    prev_path.write_text(json.dumps(prev_report), encoding="utf-8")

    cfg = load_config()
    report = run_audit(
        collector=OfflineJsonCollector(snap_path),
        config=cfg,
        previous_report_path=prev_path,
        reference_time=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
    )

    assert report.trend is not None
    assert "OLD-RESOLVED" in report.trend.resolved_finding_ids
    assert report.score_breakdown.score == 82
    assert report.score_breakdown.grade == "B"
    assert report.trend.score_delta == 22

    json_out = export_findings_json(report, tmp_path / "findings.json")
    csv_out = export_findings_csv(report, tmp_path / "findings.csv")
    assert json_out.exists()
    assert csv_out.exists()
