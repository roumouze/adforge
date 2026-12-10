"""Privileged access, nested escalation, AdminCount, and Tier-0 separation checks."""

from __future__ import annotations

import re

from adforge.audit.checks.base import CheckContext
from adforge.audit.models import ADGroupSnapshot, Finding


def _resolve_transitive_members(
    group_name: str,
    groups_by_key: dict[str, ADGroupSnapshot],
) -> tuple[set[str], set[str]]:
    """Return (transitive_user_sams, nested_group_names) for a starting group."""
    users: set[str] = set()
    nested_groups: set[str] = set()
    visited: set[str] = set()
    queue = [group_name.lower()]

    while queue:
        curr_key = queue.pop(0)
        if curr_key in visited:
            continue
        visited.add(curr_key)
        grp = groups_by_key.get(curr_key)
        if grp is None:
            continue
        for member in grp.members:
            m_key = member.sam_account_name.lower()
            if member.object_class.lower() == "group" or m_key in groups_by_key:
                nested_groups.add(member.sam_account_name)
                if m_key not in visited:
                    queue.append(m_key)
            else:
                users.add(member.sam_account_name)
    return users, nested_groups


def check_privileges(ctx: CheckContext) -> list[Finding]:
    """Run privileged group sprawl, service-in-admin, nesting, AdminCount, and Tier-0 checks."""
    findings: list[Finding] = []
    snap = ctx.snapshot
    th = ctx.thresholds

    groups_by_key: dict[str, ADGroupSnapshot] = {}
    for grp in snap.groups:
        groups_by_key[grp.name.lower()] = grp
        groups_by_key[grp.sam_account_name.lower()] = grp

    users_by_sam = {u.sam_account_name.lower(): u for u in snap.users}
    priv_group_set = {g.lower() for g in th.privileged_groups}

    all_priv_users: set[str] = set()
    sprawl_details: list[str] = []
    nested_escalations: list[str] = []
    service_in_admin: list[str] = []

    service_patterns = [re.compile(pat, re.IGNORECASE) for pat in th.service_account_patterns]

    group_limits = {
        "domain admins": th.max_domain_admins,
        "enterprise admins": th.max_enterprise_admins,
        "schema admins": th.max_schema_admins,
    }

    for priv_name in th.privileged_groups:
        key = priv_name.lower()
        if key not in groups_by_key:
            continue
        t_users, t_nested = _resolve_transitive_members(priv_name, groups_by_key)
        all_priv_users.update(t_users)

        limit = group_limits.get(key)
        if limit is not None and len(t_users) > limit:
            sprawl_details.append(
                f"{priv_name}: {len(t_users)} effective member(s) (max {limit}): "
                + ", ".join(sorted(t_users))
            )

        # Nested non-built-in groups inside privileged groups
        for ng in sorted(t_nested):
            if ng.lower() not in priv_group_set:
                nested_escalations.append(f"{ng} -> {priv_name}")

        # Service accounts inside privileged groups
        for sam in sorted(t_users):
            if any(p.search(sam) for p in service_patterns):
                service_in_admin.append(f"{sam} (via {priv_name})")

    if len(all_priv_users) > th.max_privileged_total and not sprawl_details:
        sprawl_details.append(
            f"Total unique privileged users={len(all_priv_users)} (max {th.max_privileged_total})"
        )

    # PRV-001: Excessive privileged accounts
    if sprawl_details:
        findings.append(
            Finding(
                id="PRV-001",
                title="Excessive Membership in High-Privilege Groups",
                category="Privileges",
                severity="high",
                description="One or more Tier-0 / privileged groups exceed configured membership limits.",
                why_it_matters=(
                    "Every additional Domain/Enterprise Admin increases the blast radius of endpoint "
                    "compromise and lateral movement paths to Domain Controllers."
                ),
                affected_objects=sprawl_details,
                remediation="Enforce Tier-0 least privilege, remove unnecessary admins, and adopt JIT/PAM.",
                remediation_ps=(
                    "Get-ADGroupMember -Identity 'Domain Admins' -Recursive | "
                    "Select-Object Name, SamAccountName, objectClass"
                ),
                mitre_attack="T1078.002 - Valid Accounts: Domain Accounts",
                compliance_ref="ANSSI AD R21 / Microsoft Tiering Model",
            )
        )

    # PRV-002: Service accounts in admin groups
    if service_in_admin:
        findings.append(
            Finding(
                id="PRV-002",
                title="Service Accounts Placed in Privileged Admin Groups",
                category="Privileges",
                severity="critical",
                description=(
                    f"Found {len(service_in_admin)} service account(s) holding privileged AD group membership."
                ),
                why_it_matters=(
                    "Service accounts frequently run on Tier-1/Tier-2 servers or carry SPNs (Kerberoastable). "
                    "Compromising that server immediately yields Domain Admin."
                ),
                affected_objects=sorted(set(service_in_admin)),
                remediation="Remove service accounts from Tier-0 groups and delegate minimal permissions instead.",
                remediation_ps=(
                    "Remove-ADGroupMember -Identity 'Domain Admins' -Members '<svc_account>' -WhatIf"
                ),
                mitre_attack="T1068 / T1078 - Privilege Escalation via Service Account",
                compliance_ref="ANSSI AD R24 / CIS Benchmark",
            )
        )

    # PRV-003: Nested group privilege escalation
    if nested_escalations:
        findings.append(
            Finding(
                id="PRV-003",
                title="Indirect Privilege Escalation via Nested Groups",
                category="Privileges",
                severity="high",
                description=(
                    "Standard or custom groups are nested inside built-in privileged groups, "
                    "creating opaque privilege escalation paths."
                ),
                why_it_matters=(
                    "Delegated managers of a nested non-privileged group can silently add themselves "
                    "to gain Domain Admin rights."
                ),
                affected_objects=sorted(set(nested_escalations)),
                remediation="Remove non-Tier-0 groups from built-in privileged groups.",
                remediation_ps=(
                    "Get-ADGroupMember -Identity 'Domain Admins' | "
                    "Where-Object { $_.objectClass -eq 'group' }"
                ),
                mitre_attack="T1484.002 - Domain Policy Modification",
                compliance_ref="ANSSI AD R22",
            )
        )

    # PRV-004: Orphaned AdminCount=1
    priv_user_lower = {u.lower() for u in all_priv_users}
    orphaned_admincount: list[str] = []
    for u in snap.users:
        if (
            u.admin_count == 1
            and u.sam_account_name.lower() not in priv_user_lower
            and u.sam_account_name.lower() != "krbtgt"
        ):
            orphaned_admincount.append(u.sam_account_name)

    if orphaned_admincount:
        findings.append(
            Finding(
                id="PRV-004",
                title="Orphaned AdminCount=1 Accounts (SDProp Remnants)",
                category="Privileges",
                severity="medium",
                description=(
                    f"Found {len(orphaned_admincount)} account(s) with AdminCount=1 that are no longer "
                    "members of any protected privileged group."
                ),
                why_it_matters=(
                    "Orphaned AdminCount=1 accounts retain restrictive AdminSDHolder ACLs with inheritance "
                    "disabled, breaking standard helpdesk delegation and masking former privilege history."
                ),
                affected_objects=orphaned_admincount,
                remediation="Verify former admin status, reset AdminCount=0, and re-enable ACL inheritance.",
                remediation_ps=(
                    "Set-ADUser -Identity '<sam>' -Clear adminCount; "
                    "# Re-enable ACL inheritance on the user object via ADUC or dsacls"
                ),
                mitre_attack="T1098 - Account Manipulation",
                compliance_ref="ANSSI AD R36",
            )
        )

    # PRV-005: Domain Admin / Enterprise Admin rights used on daily user accounts
    tier0_groups = ["Domain Admins", "Enterprise Admins", "Schema Admins"]
    daily_admins: list[str] = []
    for tg in tier0_groups:
        t_users, _ = _resolve_transitive_members(tg, groups_by_key)
        for sam in t_users:
            u = users_by_sam.get(sam.lower())
            if u is None or sam.lower() == "administrator":
                continue
            looks_dedicated = bool(
                re.match(r"^(adm|admin|t0|tier0)[._-]", sam, re.IGNORECASE)
            )
            has_daily_signals = bool(u.email) or ("users" in u.distinguished_name.lower() and "tier0" not in u.distinguished_name.lower())
            if not looks_dedicated and has_daily_signals:
                daily_admins.append(f"{sam} (in {tg})")

    if daily_admins:
        findings.append(
            Finding(
                id="PRV-005",
                title="Daily/Standard Accounts Holding Tier-0 Domain Admin Rights",
                category="Privileges",
                severity="critical",
                description=(
                    "Accounts showing signs of daily corporate usage (mail attribute or standard user OU) "
                    "hold Domain/Enterprise/Schema Admin privileges."
                ),
                why_it_matters=(
                    "Using a Tier-0 account for email, web browsing, or workstation logins exposes Domain "
                    "Admin credentials to phishing and workstation credential-dumping malware."
                ),
                affected_objects=sorted(set(daily_admins)),
                remediation="Provision dedicated Tier-0 admin accounts (e.g., adm.<user>) restricted to PAWs/DCs.",
                remediation_ps=(
                    "Get-ADGroupMember 'Domain Admins' | Get-ADUser -Properties Mail | "
                    "Where-Object { $_.Mail } | Select-Object SamAccountName, Mail, DistinguishedName"
                ),
                mitre_attack="T1078.002 - Valid Accounts: Domain Accounts",
                compliance_ref="ANSSI AD Tiering Model / Microsoft ESAE",
            )
        )

    return findings
