"""Tests for AD hygiene, GPO, LAPS, and protocol hardening checks."""

from __future__ import annotations

from datetime import datetime, timezone

from adforge.audit.checks.base import CheckContext
from adforge.audit.checks.hygiene import check_hygiene
from adforge.audit.models import (
    ADGPOSnapshot,
    ADGroupSnapshot,
    ADSnapshot,
    ADUserSnapshot,
    SecuritySettingsSnapshot,
    SnapshotMetadata,
)
from adforge.config import AuditThresholdsConfig


def test_hygiene_checks_detect_all_issues() -> None:
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    snap = ADSnapshot(
        metadata=SnapshotMetadata(
            collected_at=now, domain_dns_root="meridian.lab", domain_dn="DC=meridian,DC=lab"
        ),
        users=[
            ADUserSnapshot(sam_account_name="stray.user", in_default_users_container=True),
        ],
        groups=[
            ADGroupSnapshot(name="Unused_Group", sam_account_name="Unused_Group", members=[]),
        ],
        gpos=[
            ADGPOSnapshot(name="GPO-Unlinked-Empty", links=[], has_settings=False),
        ],
        security_settings=SecuritySettingsSnapshot(
            laps_schema_present=False,
            smb_signing_required=False,
            ldap_server_integrity=1,
            lm_compatibility_level=3,
        ),
    )
    ctx = CheckContext(snapshot=snap, thresholds=AuditThresholdsConfig(), reference_time=now)
    findings = check_hygiene(ctx)
    ids = {f.id for f in findings}
    assert ids == {"HYG-001", "HYG-002", "HYG-003", "HYG-004", "HYG-005", "HYG-006"}
