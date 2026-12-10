"""Account lifecycle and hygiene audit checks."""

from __future__ import annotations

from adforge.audit.checks.base import CheckContext, days_since
from adforge.audit.models import Finding


def check_accounts(ctx: CheckContext) -> list[Finding]:
    """Run account inactivity, never-logged-on, and stale privileged account checks."""
    findings: list[Finding] = []
    snap = ctx.snapshot
    th = ctx.thresholds
    ref = ctx.reference_time

    # Build set of members in privileged groups
    priv_group_names = {g.lower() for g in th.privileged_groups}
    priv_members: set[str] = set()
    for grp in snap.groups:
        if grp.name.lower() in priv_group_names or grp.sam_account_name.lower() in priv_group_names:
            for m in grp.members:
                priv_members.add(m.sam_account_name.lower())

    # ACC-001: Inactive enabled user accounts (> N days using lastLogonTimestamp)
    inactive_users: list[str] = []
    for u in snap.users:
        if not u.enabled or u.sam_account_name.lower() == "krbtgt":
            continue
        age = days_since(u.last_logon_timestamp, ref)
        if age is not None and age > th.inactive_user_days:
            inactive_users.append(f"{u.sam_account_name} ({age}d inactive)")

    if inactive_users:
        findings.append(
            Finding(
                id="ACC-001",
                title=f"Inactive Enabled User Accounts (>{th.inactive_user_days} days)",
                category="Accounts",
                severity="medium",
                description=(
                    f"Found {len(inactive_users)} enabled user account(s) whose replicated "
                    f"lastLogonTimestamp is older than {th.inactive_user_days} days."
                ),
                why_it_matters=(
                    "Dormant enabled accounts widen the attack surface for password spraying, "
                    "credential stuffing, or undetected persistence by former staff or contractors."
                ),
                affected_objects=inactive_users,
                remediation="Review account owners and disable or deprovision stale user accounts.",
                remediation_ps=(
                    f"$cutoff = (Get-Date).AddDays(-{th.inactive_user_days}); "
                    "Search-ADAccount -AccountInactive -DateTime $cutoff -UsersOnly | "
                    "Where-Object { $_.Enabled } | Disable-ADAccount -WhatIf"
                ),
                mitre_attack="T1078.002 - Valid Accounts: Domain Accounts",
                compliance_ref="CIS Microsoft Windows Server Benchmark / ANSSI AD R34",
            )
        )

    # ACC-002: Enabled accounts that have never logged on
    never_logged_on: list[str] = []
    for u in snap.users:
        if not u.enabled or u.sam_account_name.lower() in {"krbtgt", "guest"}:
            continue
        if u.last_logon_timestamp is None:
            created_age = days_since(u.when_created, ref)
            suffix = f"created {created_age}d ago" if created_age is not None else "never logged on"
            never_logged_on.append(f"{u.sam_account_name} ({suffix})")

    if never_logged_on:
        findings.append(
            Finding(
                id="ACC-002",
                title="Enabled User Accounts Never Logged On",
                category="Accounts",
                severity="low",
                description=(
                    f"Found {len(never_logged_on)} enabled user account(s) with no recorded "
                    "lastLogonTimestamp."
                ),
                why_it_matters=(
                    "Pre-provisioned accounts sitting unused with initial passwords are prime targets "
                    "for guessing or default-credential abuse."
                ),
                affected_objects=never_logged_on,
                remediation="Verify onboarding status and disable unused accounts until start date.",
                remediation_ps=(
                    "Get-ADUser -Filter { Enabled -eq $true -and lastLogonTimestamp -notlike '*' } "
                    "-Properties whenCreated | Select-Object SamAccountName, whenCreated"
                ),
                mitre_attack="T1078.002 - Valid Accounts: Domain Accounts",
                compliance_ref="ANSSI AD R34 - Lifecycle of Accounts",
            )
        )

    # ACC-003: Inactive enabled computer accounts
    inactive_computers: list[str] = []
    for c in snap.computers:
        if not c.enabled or c.is_dc:
            continue
        age = days_since(c.last_logon_timestamp, ref)
        if age is not None and age > th.inactive_computer_days:
            inactive_computers.append(f"{c.sam_account_name} ({age}d inactive)")

    if inactive_computers:
        findings.append(
            Finding(
                id="ACC-003",
                title=f"Inactive Enabled Computer Accounts (>{th.inactive_computer_days} days)",
                category="Accounts",
                severity="low",
                description=(
                    f"Found {len(inactive_computers)} enabled computer object(s) inactive for "
                    f"more than {th.inactive_computer_days} days."
                ),
                why_it_matters=(
                    "Stale computer accounts retain valid machine credentials in AD and can be "
                    "abused for rogue domain joins or RBCD/delegation attacks if compromised."
                ),
                affected_objects=inactive_computers,
                remediation="Disable stale workstation/server objects after verifying asset retirement.",
                remediation_ps=(
                    f"$cutoff = (Get-Date).AddDays(-{th.inactive_computer_days}); "
                    "Search-ADAccount -AccountInactive -DateTime $cutoff -ComputersOnly | "
                    "Where-Object { $_.Enabled } | Disable-ADAccount -WhatIf"
                ),
                mitre_attack="T1078.002 - Valid Accounts: Domain Accounts",
                compliance_ref="CIS Controls v8 5.3",
            )
        )

    # ACC-004: Disabled accounts still in privileged groups
    disabled_priv: list[str] = []
    for u in snap.users:
        if not u.enabled and u.sam_account_name.lower() in priv_members:
            disabled_priv.append(u.sam_account_name)

    if disabled_priv:
        findings.append(
            Finding(
                id="ACC-004",
                title="Disabled Accounts Still Members of Privileged Groups",
                category="Accounts",
                severity="high",
                description=(
                    f"Found {len(disabled_priv)} disabled user account(s) retaining membership in "
                    "Tier-0 or privileged groups."
                ),
                why_it_matters=(
                    "If a disabled privileged account is accidentally re-enabled, it immediately "
                    "inherits full administrative control without review."
                ),
                affected_objects=disabled_priv,
                remediation="Strip all privileged group memberships immediately upon account disablement.",
                remediation_ps=(
                    "$privGroups = @('Domain Admins','Enterprise Admins','Schema Admins','Administrators'); "
                    "foreach ($g in $privGroups) { Get-ADGroupMember $g | Where-Object { $_.objectClass -eq 'user' } | "
                    "Get-ADUser | Where-Object { -not $_.Enabled } | ForEach-Object { Remove-ADGroupMember -Identity $g -Members $_ -WhatIf } }"
                ),
                mitre_attack="T1098 - Account Manipulation",
                compliance_ref="ANSSI AD R35 / CIS Benchmark",
            )
        )

    return findings
