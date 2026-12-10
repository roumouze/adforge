"""Tests for account lifecycle security checks."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from adforge.audit.checks.accounts import check_accounts
from adforge.audit.checks.base import CheckContext
from adforge.audit.models import (
    ADComputerSnapshot,
    ADGroupMemberSnapshot,
    ADGroupSnapshot,
    ADSnapshot,
    ADUserSnapshot,
    SnapshotMetadata,
)
from adforge.config import AuditThresholdsConfig


def test_accounts_checks_detect_all_findings() -> None:
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    snap = ADSnapshot(
        metadata=SnapshotMetadata(
            collected_at=now, domain_dns_root="meridian.lab", domain_dn="DC=meridian,DC=lab"
        ),
        users=[
            ADUserSnapshot(
                sam_account_name="stale.user",
                enabled=True,
                last_logon_timestamp=now - timedelta(days=120),
            ),
            ADUserSnapshot(
                sam_account_name="never.logged",
                enabled=True,
                last_logon_timestamp=None,
                when_created=now - timedelta(days=30),
            ),
            ADUserSnapshot(
                sam_account_name="disabled.admin",
                enabled=False,
            ),
        ],
        computers=[
            ADComputerSnapshot(
                sam_account_name="OLD-WKS01$",
                enabled=True,
                last_logon_timestamp=now - timedelta(days=90),
            )
        ],
        groups=[
            ADGroupSnapshot(
                name="Domain Admins",
                sam_account_name="Domain Admins",
                members=[ADGroupMemberSnapshot(sam_account_name="disabled.admin", object_class="user")],
            )
        ],
    )
    ctx = CheckContext(snapshot=snap, thresholds=AuditThresholdsConfig(), reference_time=now)
    findings = check_accounts(ctx)
    ids = {f.id for f in findings}
    assert ids == {"ACC-001", "ACC-002", "ACC-003", "ACC-004"}
