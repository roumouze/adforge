"""Tests for privilege escalation, AdminCount, and Tier-0 separation checks."""

from __future__ import annotations

from datetime import datetime, timezone

from adforge.audit.checks.base import CheckContext
from adforge.audit.checks.privileges import check_privileges
from adforge.audit.models import (
    ADGroupMemberSnapshot,
    ADGroupSnapshot,
    ADSnapshot,
    ADUserSnapshot,
    SnapshotMetadata,
)
from adforge.config import AuditThresholdsConfig


def test_privileges_checks_detect_sprawl_nesting_service_orphan_and_daily_admin() -> None:
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    snap = ADSnapshot(
        metadata=SnapshotMetadata(
            collected_at=now, domain_dns_root="meridian.lab", domain_dn="DC=meridian,DC=lab"
        ),
        users=[
            ADUserSnapshot(
                sam_account_name="john.doe",
                distinguished_name="CN=John Doe,OU=Users,DC=meridian,DC=lab",
                email="john.doe@meridian.lab",
                admin_count=1,
            ),
            ADUserSnapshot(
                sam_account_name="svc_backup",
                distinguished_name="CN=svc_backup,OU=ServiceAccounts,DC=meridian,DC=lab",
                admin_count=1,
            ),
            ADUserSnapshot(
                sam_account_name="former.admin",
                distinguished_name="CN=Former Admin,OU=Users,DC=meridian,DC=lab",
                admin_count=1,
            ),
            ADUserSnapshot(sam_account_name="adm.one", admin_count=1),
            ADUserSnapshot(sam_account_name="adm.two", admin_count=1),
            ADUserSnapshot(sam_account_name="adm.three", admin_count=1),
        ],
        groups=[
            ADGroupSnapshot(
                name="GG_Helpdesk",
                sam_account_name="GG_Helpdesk",
                members=[ADGroupMemberSnapshot(sam_account_name="john.doe", object_class="user")],
            ),
            ADGroupSnapshot(
                name="Domain Admins",
                sam_account_name="Domain Admins",
                members=[
                    ADGroupMemberSnapshot(sam_account_name="GG_Helpdesk", object_class="group"),
                    ADGroupMemberSnapshot(sam_account_name="svc_backup", object_class="user"),
                    ADGroupMemberSnapshot(sam_account_name="adm.one", object_class="user"),
                    ADGroupMemberSnapshot(sam_account_name="adm.two", object_class="user"),
                    ADGroupMemberSnapshot(sam_account_name="adm.three", object_class="user"),
                    ADGroupMemberSnapshot(sam_account_name="adm.four", object_class="user"),
                ],
            ),
        ],
    )
    ctx = CheckContext(snapshot=snap, thresholds=AuditThresholdsConfig(), reference_time=now)
    findings = check_privileges(ctx)
    ids = {f.id for f in findings}
    assert ids == {"PRV-001", "PRV-002", "PRV-003", "PRV-004", "PRV-005"}
