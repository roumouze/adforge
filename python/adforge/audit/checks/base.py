"""Base abstractions and shared helpers for ADForge audit checks."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from adforge.audit.models import ADSnapshot, Finding
from adforge.config import AuditThresholdsConfig


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalize a datetime to UTC-aware."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def days_since(dt: datetime | None, reference: datetime) -> int | None:
    """Return whole days elapsed since dt relative to reference UTC time."""
    norm = ensure_utc(dt)
    if norm is None:
        return None
    delta = ensure_utc(reference) - norm  # type: ignore[operator]
    return max(0, delta.days)


@dataclass(frozen=True)
class CheckContext:
    """Immutable context passed to all audit check modules."""

    snapshot: ADSnapshot
    thresholds: AuditThresholdsConfig
    reference_time: datetime


def run_all_checks(ctx: CheckContext) -> list[Finding]:
    """Execute all registered audit check families."""
    from adforge.audit.checks.accounts import check_accounts
    from adforge.audit.checks.hygiene import check_hygiene
    from adforge.audit.checks.kerberos import check_kerberos
    from adforge.audit.checks.passwords import check_passwords
    from adforge.audit.checks.privileges import check_privileges

    findings: list[Finding] = []
    for check_fn in (
        check_accounts,
        check_passwords,
        check_privileges,
        check_kerberos,
        check_hygiene,
    ):
        findings.extend(check_fn(ctx))
    return findings
