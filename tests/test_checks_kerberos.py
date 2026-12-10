"""Tests for Kerberos and delegation audit checks."""

from __future__ import annotations

from datetime import datetime, timezone

from adforge.audit.checks.base import CheckContext
from adforge.audit.checks.kerberos import check_kerberos
from adforge.audit.models import (
    ADComputerSnapshot,
    ADSnapshot,
    ADUserSnapshot,
    SnapshotMetadata,
)
from adforge.config import AuditThresholdsConfig


def test_kerberos_checks_detect_roasting_and_delegation() -> None:
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    snap = ADSnapshot(
        metadata=SnapshotMetadata(
            collected_at=now, domain_dns_root="meridian.lab", domain_dn="DC=meridian,DC=lab"
        ),
        users=[
            ADUserSnapshot(
                sam_account_name="svc_sql",
                enabled=True,
                service_principal_names=["MSSQLSvc/sql01.meridian.lab:1433"],
            ),
            ADUserSnapshot(
                sam_account_name="asrep.user",
                enabled=True,
                does_not_require_preauth=True,
            ),
        ],
        computers=[
            ADComputerSnapshot(
                sam_account_name="APP01$",
                enabled=True,
                trusted_for_delegation=True,
                trusted_to_auth_for_delegation=True,
                is_dc=False,
            ),
            ADComputerSnapshot(
                sam_account_name="DC01$",
                enabled=True,
                trusted_for_delegation=True,
                is_dc=True,
            ),
        ],
    )
    ctx = CheckContext(snapshot=snap, thresholds=AuditThresholdsConfig(), reference_time=now)
    findings = check_kerberos(ctx)
    ids = {f.id for f in findings}
    assert ids == {"KER-001", "KER-002", "KER-003", "KER-004"}
    # Ensure DC01$ is NOT flagged for KER-003 unconstrained delegation
    ker003 = next(f for f in findings if f.id == "KER-003")
    assert all("DC01$" not in obj for obj in ker003.affected_objects)
