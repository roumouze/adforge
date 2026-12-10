"""Audit execution engine: runs checks, computes KPIs/trend, and exports JSON/CSV."""

from __future__ import annotations

import csv
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from adforge import __version__
from adforge.audit.checks.base import CheckContext, days_since, run_all_checks
from adforge.audit.checks.privileges import _resolve_transitive_members
from adforge.audit.collectors.base import BaseCollector
from adforge.audit.models import (
    ADGroupSnapshot,
    ADSnapshot,
    AuditKPIs,
    AuditReportData,
    AuditTrendDelta,
    Finding,
)
from adforge.audit.scoring import score_findings
from adforge.config import ADForgeConfig


def _compute_kpis(
    snapshot: ADSnapshot,
    config: ADForgeConfig,
    reference_time: datetime,
) -> AuditKPIs:
    th = config.audit.thresholds
    groups_by_key: dict[str, ADGroupSnapshot] = {}
    for g in snapshot.groups:
        groups_by_key[g.name.lower()] = g
        groups_by_key[g.sam_account_name.lower()] = g

    priv_users: set[str] = set()
    for pg in th.privileged_groups:
        if pg.lower() in groups_by_key:
            users, _ = _resolve_transitive_members(pg, groups_by_key)
            priv_users.update(users)

    enabled_users = [u for u in snapshot.users if u.enabled]
    inactive_count = 0
    for u in enabled_users:
        if u.sam_account_name.lower() == "krbtgt":
            continue
        age = days_since(u.last_logon_timestamp, reference_time)
        if age is not None and age > th.inactive_user_days:
            inactive_count += 1

    kerb_count = sum(
        1
        for u in enabled_users
        if u.service_principal_names and u.sam_account_name.lower() != "krbtgt"
    )
    asrep_count = sum(1 for u in enabled_users if u.does_not_require_preauth)

    return AuditKPIs(
        total_users=len(snapshot.users),
        enabled_users=len(enabled_users),
        inactive_users=inactive_count,
        total_computers=len(snapshot.computers),
        total_groups=len(snapshot.groups),
        total_gpos=len(snapshot.gpos),
        privileged_accounts_count=len(priv_users),
        kerberoastable_count=kerb_count,
        asrep_roastable_count=asrep_count,
    )


def _compute_trend(
    current_score: int,
    current_findings: list[Finding],
    previous_json_path: Path | None,
) -> AuditTrendDelta | None:
    if previous_json_path is None or not previous_json_path.exists():
        return None
    prev_raw: dict[str, Any] = json.loads(previous_json_path.read_text(encoding="utf-8"))
    prev_score = int(prev_raw.get("score_breakdown", {}).get("score", current_score))
    prev_ids = {f["id"] for f in prev_raw.get("findings", []) if "id" in f}
    curr_ids = {f.id for f in current_findings}

    return AuditTrendDelta(
        previous_scan_at=str(prev_raw.get("scan_started_at", "unknown")),
        previous_score=prev_score,
        score_delta=current_score - prev_score,
        new_finding_ids=sorted(curr_ids - prev_ids),
        resolved_finding_ids=sorted(prev_ids - curr_ids),
    )


def _build_snapshot_stats(
    snapshot: ADSnapshot, reference_time: datetime
) -> dict[str, Any]:
    """Compute summary distributions for SVG charts (account age buckets, privilege breakdown)."""
    age_buckets = {"0-30d": 0, "31-90d": 0, "91-180d": 0, ">180d": 0, "Never": 0}
    for u in snapshot.users:
        if not u.enabled or u.sam_account_name.lower() == "krbtgt":
            continue
        age = days_since(u.last_logon_timestamp, reference_time)
        if age is None:
            age_buckets["Never"] += 1
        elif age <= 30:
            age_buckets["0-30d"] += 1
        elif age <= 90:
            age_buckets["31-90d"] += 1
        elif age <= 180:
            age_buckets["91-180d"] += 1
        else:
            age_buckets[">180d"] += 1

    priv_group_counts: dict[str, int] = {}
    for g in snapshot.groups:
        if g.name in {
            "Domain Admins",
            "Enterprise Admins",
            "Schema Admins",
            "Administrators",
            "Backup Operators",
            "Account Operators",
            "DnsAdmins",
        }:
            priv_group_counts[g.name] = len(g.members)

    return {
        "account_age_distribution": age_buckets,
        "privileged_group_counts": priv_group_counts,
    }


def run_audit(
    collector: BaseCollector,
    config: ADForgeConfig,
    previous_report_path: Path | None = None,
    reference_time: datetime | None = None,
) -> AuditReportData:
    """Execute read-only collection, security checks, scoring, and trend comparison."""
    t0 = time.perf_counter()
    started = datetime.now(timezone.utc)
    snapshot = collector.collect()
    ref_time = reference_time or snapshot.metadata.collected_at

    ctx = CheckContext(
        snapshot=snapshot,
        thresholds=config.audit.thresholds,
        reference_time=ref_time,
    )
    raw_findings = run_all_checks(ctx)
    sorted_findings, score_breakdown = score_findings(raw_findings, config.audit.scoring)
    kpis = _compute_kpis(snapshot, config, ref_time)
    trend = _compute_trend(score_breakdown.score, sorted_findings, previous_report_path)
    stats = _build_snapshot_stats(snapshot, ref_time)

    duration = round(time.perf_counter() - t0, 3)
    return AuditReportData(
        domain=snapshot.metadata.domain_dns_root,
        domain_dn=snapshot.metadata.domain_dn,
        collector=snapshot.metadata.collector,
        scan_started_at=started,
        scan_duration_seconds=duration,
        tool_version=__version__,
        anonymized=False,
        score_breakdown=score_breakdown,
        kpis=kpis,
        findings=sorted_findings,
        trend=trend,
        snapshot_stats=stats,
    )


def export_findings_json(report: AuditReportData, output_path: Path) -> Path:
    """Export complete audit report data to JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return output_path


def export_findings_csv(report: AuditReportData, output_path: Path) -> Path:
    """Export flattened findings table to CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "id",
                "severity",
                "category",
                "title",
                "risk_deduction",
                "affected_count",
                "affected_objects",
                "mitre_attack",
                "compliance_ref",
                "remediation",
                "remediation_ps",
            ]
        )
        for f in report.findings:
            writer.writerow(
                [
                    f.id,
                    f.severity,
                    f.category,
                    f.title,
                    f.risk_deduction,
                    len(f.affected_objects),
                    "; ".join(f.affected_objects),
                    f.mitre_attack,
                    f.compliance_ref,
                    f.remediation,
                    f.remediation_ps,
                ]
            )
    return output_path
