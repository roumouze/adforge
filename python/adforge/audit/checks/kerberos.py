"""Kerberos and delegation security audit checks."""

from __future__ import annotations

from adforge.audit.checks.base import CheckContext
from adforge.audit.models import Finding


def check_kerberos(ctx: CheckContext) -> list[Finding]:
    """Run Kerberoasting, AS-REP Roasting, and delegation checks."""
    findings: list[Finding] = []
    snap = ctx.snapshot

    # KER-001: Kerberoastable user accounts (SPN set on enabled non-krbtgt user)
    kerberoastable: list[str] = []
    for u in snap.users:
        if u.enabled and u.service_principal_names and u.sam_account_name.lower() != "krbtgt":
            kerberoastable.append(f"{u.sam_account_name} (SPNs: {len(u.service_principal_names)})")

    if kerberoastable:
        findings.append(
            Finding(
                id="KER-001",
                title="Kerberoastable User Accounts (User Accounts with SPNs)",
                category="Kerberos",
                severity="high",
                description=(
                    f"Found {len(kerberoastable)} enabled user account(s) with ServicePrincipalName (SPN) "
                    "attributes registered."
                ),
                why_it_matters=(
                    "Any authenticated domain user can request a TGS ticket encrypted with the account's "
                    "password hash and crack it offline without touching the target service."
                ),
                affected_objects=kerberoastable,
                remediation="Migrate services to Group Managed Service Accounts (gMSA) or enforce >=25-char AES-only passwords.",
                remediation_ps=(
                    "Get-ADUser -Filter { ServicePrincipalName -ne '$null' -and Enabled -eq $true } "
                    "-Properties ServicePrincipalName | Select-Object SamAccountName, ServicePrincipalName"
                ),
                mitre_attack="T1558.003 - Steal or Forge Kerberos Tickets: Kerberoasting",
                compliance_ref="ANSSI AD R37 / CIS Benchmark",
            )
        )

    # KER-002: AS-REP Roastable accounts (DONT_REQ_PREAUTH)
    asrep_users = [
        u.sam_account_name
        for u in snap.users
        if u.enabled and u.does_not_require_preauth
    ]
    if asrep_users:
        findings.append(
            Finding(
                id="KER-002",
                title="AS-REP Roastable Accounts (Kerberos Pre-Authentication Disabled)",
                category="Kerberos",
                severity="critical",
                description=(
                    f"Found {len(asrep_users)} enabled user account(s) with 'Do not require Kerberos "
                    "preauthentication' enabled."
                ),
                why_it_matters=(
                    "Attackers can request AS-REP encrypted material for these accounts without knowing "
                    "any domain credentials and crack the password offline."
                ),
                affected_objects=asrep_users,
                remediation="Enable Kerberos pre-authentication immediately on all listed accounts.",
                remediation_ps=(
                    "Get-ADUser -Filter { DoesNotRequirePreAuth -eq $true } | "
                    "Set-ADAccountControl -DoesNotRequirePreAuth $false -WhatIf"
                ),
                mitre_attack="T1558.004 - Steal or Forge Kerberos Tickets: AS-REP Roasting",
                compliance_ref="ANSSI AD R38 / CIS Benchmark",
            )
        )

    # KER-003: Unconstrained Delegation (non-DC computers or user accounts)
    unconstrained: list[str] = []
    for u in snap.users:
        if u.enabled and u.trusted_for_delegation:
            unconstrained.append(f"User:{u.sam_account_name}")
    for c in snap.computers:
        if c.enabled and c.trusted_for_delegation and not c.is_dc:
            unconstrained.append(f"Computer:{c.sam_account_name}")

    if unconstrained:
        findings.append(
            Finding(
                id="KER-003",
                title="Unconstrained Kerberos Delegation on Non-DC Objects",
                category="Kerberos",
                severity="critical",
                description=(
                    f"Found {len(unconstrained)} non-DC account(s) configured for Unconstrained Delegation "
                    "(TRUSTED_FOR_DELEGATION)."
                ),
                why_it_matters=(
                    "Any user (including Domain Admins) authenticating to a host with unconstrained delegation "
                    "leaves a forwardable TGT in LSASS memory, enabling instant domain compromise."
                ),
                affected_objects=unconstrained,
                remediation="Disable unconstrained delegation and migrate to Constrained Delegation or RBCD.",
                remediation_ps=(
                    "Get-ADComputer -Filter { TrustedForDelegation -eq $true -and PrimaryGroupID -ne 516 } | "
                    "Set-ADAccountControl -TrustedForDelegation $false -WhatIf"
                ),
                mitre_attack="T1558 / T1187 - Forced Authentication & TGT Theft",
                compliance_ref="ANSSI AD R39 / Microsoft Kerberos Delegation Hardening",
            )
        )

    # KER-004: Constrained delegation with protocol transition (T2A4D)
    t2a4d: list[str] = []
    for u in snap.users:
        if u.enabled and u.trusted_to_auth_for_delegation:
            t2a4d.append(f"User:{u.sam_account_name}")
    for c in snap.computers:
        if c.enabled and c.trusted_to_auth_for_delegation:
            t2a4d.append(f"Computer:{c.sam_account_name}")

    if t2a4d:
        findings.append(
            Finding(
                id="KER-004",
                title="Constrained Delegation with Protocol Transition (S4U2Self)",
                category="Kerberos",
                severity="medium",
                description=(
                    f"Found {len(t2a4d)} account(s) with TRUSTED_TO_AUTH_FOR_DELEGATION enabled."
                ),
                why_it_matters=(
                    "Protocol transition lets a compromised service impersonate any non-protected user "
                    "to its allowed backend SPNs without receiving a user Kerberos ticket first."
                ),
                affected_objects=t2a4d,
                remediation="Verify business need, restrict allowed SPNs, and mark Tier-0 accounts 'Sensitive and cannot be delegated'.",
                remediation_ps=(
                    "Get-ADObject -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=16777216)' "
                    "-Properties msDS-AllowedToDelegateTo"
                ),
                mitre_attack="T1558 - Steal or Forge Kerberos Tickets",
                compliance_ref="ANSSI AD R39",
            )
        )

    return findings
