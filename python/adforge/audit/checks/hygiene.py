"""Active Directory hygiene, GPO, LAPS, and protocol hardening checks."""

from __future__ import annotations

from adforge.audit.checks.base import CheckContext
from adforge.audit.models import Finding


def check_hygiene(ctx: CheckContext) -> list[Finding]:
    """Run checks for empty groups, unlinked/empty GPOs, CN=Users objects, LAPS, and signing."""
    findings: list[Finding] = []
    snap = ctx.snapshot

    # HYG-001: Empty groups (excluding built-in special groups with dynamic primary group membership)
    ignored_empty = {"domain users", "domain computers", "domain guests", "enterprise read-only domain controllers"}
    empty_groups = [
        g.name
        for g in snap.groups
        if len(g.members) == 0 and g.name.lower() not in ignored_empty
    ]
    if empty_groups:
        findings.append(
            Finding(
                id="HYG-001",
                title="Empty Security or Distribution Groups",
                category="Hygiene",
                severity="info",
                description=f"Found {len(empty_groups)} group(s) with zero direct members.",
                why_it_matters=(
                    "Unused empty groups clutter ACLs and can accidentally re-grant permissions "
                    "if repurposed later without reviewing legacy share/NTFS permissions."
                ),
                affected_objects=empty_groups,
                remediation="Audit ACL references for empty groups and decommission obsolete groups.",
                remediation_ps=(
                    "Get-ADGroup -Filter * -Properties Members | "
                    "Where-Object { $_.Members.Count -eq 0 } | Select-Object Name, GroupScope, DistinguishedName"
                ),
                mitre_attack="T1069.002 - Permission Groups Discovery: Domain Groups",
                compliance_ref="CIS Controls v8 6.8",
            )
        )

    # HYG-002: Unlinked GPOs
    unlinked_gpos = [g.name for g in snap.gpos if len(g.links) == 0]
    if unlinked_gpos:
        findings.append(
            Finding(
                id="HYG-002",
                title="Unlinked Group Policy Objects",
                category="Hygiene",
                severity="low",
                description=f"Found {len(unlinked_gpos)} GPO(s) not linked to any OU, site, or domain.",
                why_it_matters=(
                    "Unlinked GPOs increase SYSVOL bloat and cause confusion during incident response "
                    "or security baseline verification."
                ),
                affected_objects=unlinked_gpos,
                remediation="Link intended GPOs to target OUs or back up and remove obsolete GPOs.",
                remediation_ps=(
                    "Get-GPO -All | Where-Object { ([xml](Get-GPOReport -Guid $_.Id -ReportType Xml)).GPO.LinksTo -eq $null } | "
                    "Select-Object DisplayName, Id"
                ),
                mitre_attack="T1484.001 - Domain Policy Modification: Group Policy Modification",
                compliance_ref="ANSSI AD R42",
            )
        )

    # HYG-003: Empty GPOs (no settings configured)
    empty_gpos = [g.name for g in snap.gpos if not g.has_settings]
    if empty_gpos:
        findings.append(
            Finding(
                id="HYG-003",
                title="GPOs Without Configured Computer or User Settings",
                category="Hygiene",
                severity="low",
                description=f"Found {len(empty_gpos)} GPO(s) containing neither Computer nor User settings.",
                why_it_matters=(
                    "Empty GPOs slow down client Group Policy processing without enforcing controls."
                ),
                affected_objects=empty_gpos,
                remediation="Remove unused empty GPOs or apply the intended policy templates.",
                remediation_ps="Get-GPO -All | Select-Object DisplayName, GpoStatus, ModificationTime",
                mitre_attack="T1484.001 - Domain Policy Modification",
                compliance_ref="AD Operational Hygiene",
            )
        )

    # HYG-004: Users in default CN=Users container
    default_container_users = [
        u.sam_account_name
        for u in snap.users
        if u.in_default_users_container
        and u.sam_account_name.lower() not in {"administrator", "guest", "krbtgt"}
    ]
    if default_container_users:
        findings.append(
            Finding(
                id="HYG-004",
                title="User Accounts Placed in Default CN=Users Container",
                category="Hygiene",
                severity="medium",
                description=(
                    f"Found {len(default_container_users)} non-built-in user(s) inside the default "
                    "CN=Users container."
                ),
                why_it_matters=(
                    "CN=Users is a container rather than an Organizational Unit, so targeted GPOs cannot "
                    "be linked directly to it, bypassing role-based user hardening policies."
                ),
                affected_objects=default_container_users,
                remediation="Move accounts into structured departmental OUs governed by GPOs.",
                remediation_ps=(
                    "$usersCn = 'CN=Users,' + (Get-ADDomain).DistinguishedName; "
                    "Get-ADUser -Filter * -SearchBase $usersCn | Select-Object SamAccountName, DistinguishedName"
                ),
                mitre_attack="T1078.002 - Valid Accounts: Domain Accounts",
                compliance_ref="Microsoft AD Best Practices / ANSSI AD",
            )
        )

    # HYG-005: LAPS presence
    if not snap.security_settings.laps_schema_present:
        findings.append(
            Finding(
                id="HYG-005",
                title="Local Administrator Password Solution (LAPS) Not Deployed",
                category="Hygiene",
                severity="high",
                description="Neither Windows LAPS (msLAPS-Password) nor Legacy LAPS (ms-Mcs-AdmPwd) schema attributes were detected.",
                why_it_matters=(
                    "Without LAPS, workstations and member servers frequently share an identical local "
                    "Administrator password, enabling trivial lateral movement via Pass-the-Hash."
                ),
                affected_objects=[snap.metadata.domain_dns_root],
                remediation="Deploy Windows LAPS (built into Server 2019/2022 updates) and rotate local admin passwords.",
                remediation_ps="Update-LapsADSchema -WhatIf",
                mitre_attack="T1550.002 - Use Alternate Authentication Material: Pass the Hash",
                compliance_ref="CIS Controls v8 5.2 / ANSSI AD R28",
            )
        )

    # HYG-006: SMB signing / LDAP signing / NTLM level
    sec = snap.security_settings
    proto_issues: list[str] = []
    if sec.smb_signing_required is False:
        proto_issues.append("SMB Server RequireSecuritySignature=False (NTLM relay risk)")
    if sec.ldap_server_integrity is not None and sec.ldap_server_integrity < 2:
        proto_issues.append(f"LDAPServerIntegrity={sec.ldap_server_integrity} (expected 2 = Require Signing)")
    if sec.lm_compatibility_level is not None and sec.lm_compatibility_level < 5:
        proto_issues.append(f"LmCompatibilityLevel={sec.lm_compatibility_level} (expected 5 = NTLMv2 only, refuse LM/NTLM)")

    if proto_issues:
        findings.append(
            Finding(
                id="HYG-006",
                title="Weak Protocol Signing / NTLM Hardening Settings",
                category="Hygiene",
                severity="high",
                description="Domain Controller protocol settings allow unsigned SMB/LDAP traffic or legacy NTLM.",
                why_it_matters=(
                    "Unsigned SMB and LDAP enable NTLM relay attacks to create computer accounts, modify ACLs, "
                    "or achieve instant privilege escalation (e.g., PetitPotam / Shadow Credentials)."
                ),
                affected_objects=proto_issues,
                remediation="Require SMB signing, enforce LDAPServerIntegrity=2, and set LmCompatibilityLevel=5.",
                remediation_ps=(
                    "Set-SmbServerConfiguration -RequireSecuritySignature $true -Confirm:$false; "
                    "# Also enforce 'Domain controller: LDAP server signing requirements' = Require signing via GPO"
                ),
                mitre_attack="T1557.001 - Adversary-in-the-Middle: LLMNR/NBT-NS & NTLM Relay",
                compliance_ref="CIS Benchmark 2.3.x / ANSSI AD R44",
            )
        )

    return findings
