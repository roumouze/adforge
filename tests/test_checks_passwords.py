"""Tests for password hygiene and domain password policy checks."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from adforge.audit.checks.base import CheckContext
from adforge.audit.checks.passwords import check_passwords
from adforge.audit.models import (
    ADSnapshot,
    ADUserSnapshot,
    PasswordPolicySnapshot,
    SnapshotMetadata,
)
from adforge.config import AuditThresholdsConfig


def test_passwords_checks_detect_weaknesses() -> None:
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    snap = ADSnapshot(
        metadata=SnapshotMetadata(
            collected_at=now, domain_dns_root="meridian.lab", domain_dn="DC=meridian,DC=lab"
        ),
        password_policy=PasswordPolicySnapshot(
            min_password_length=7,
            complexity_enabled=False,
            password_history_count=5,
            reversible_encryption=True,
            lockout_threshold=0,
        ),
        users=[
            ADUserSnapshot(
                sam_account_name="krbtgt",
                enabled=False,
                pwd_last_set=now - timedelta(days=400),
            ),
            ADUserSnapshot(
                sam_account_name="Administrator",
                sid="S-1-5-21-100-200-300-500",
                enabled=True,
                pwd_last_set=now - timedelta(days=300),
            ),
            ADUserSnapshot(
                sam_account_name="weak.user",
                enabled=True,
                pwd_last_set=now - timedelta(days=250),
                password_never_expires=True,
                password_not_required=True,
                reversible_encryption=True,
            ),
        ],
    )
    ctx = CheckContext(snapshot=snap, thresholds=AuditThresholdsConfig(), reference_time=now)
    findings = check_passwords(ctx)
    ids = {f.id for f in findings}
    assert ids == {"PWD-001", "PWD-002", "PWD-003", "PWD-004", "PWD-005", "PWD-006", "PWD-007"}
