"""Password hygiene and domain password policy audit checks."""

from __future__ import annotations

from adforge.audit.checks.base import CheckContext, days_since
from adforge.audit.models import Finding


def check_passwords(ctx: CheckContext) -> list[Finding]:
    """Run checks for stale passwords, risky UAC password flags, krbtgt/RID-500 age, and policy."""
    findings: list[Finding] = []
    snap = ctx.snapshot
    th = ctx.thresholds
    ref = ctx.reference_time

    # PWD-001: Stale passwords (> N days)
    stale_pwd: list[str] = []
    for u in snap.users:
        if not u.enabled or u.sam_account_name.lower() == "krbtgt":
            continue
        age = days_since(u.pwd_last_set, ref)
        if age is not None and age > th.stale_password_days:
            stale_pwd.append(f"{u.sam_account_name} ({age}d old)")

    if stale_pwd:
        findings.append(
            Finding(
                id="PWD-001",
                title=f"User Accounts with Stale Passwords (>{th.stale_password_days} days)",
                category="Passwords",
                severity="medium",
                description=(
                    f"Found {len(stale_pwd)} enabled user(s) whose password has not been rotated "
                    f"in over {th.stale_password_days} days."
                ),
                why_it_matters=(
                    "Long-lived passwords increase the window of exposure if an NT hash or credential "
                    "was previously leaked or cracked offline."
                ),
                affected_objects=stale_pwd,
                remediation="Enforce password rotation for affected accounts, especially privileged or service users.",
                remediation_ps=(
                    f"$cutoff = (Get-Date).AddDays(-{th.stale_password_days}); "
                    "Get-ADUser -Filter { Enabled -eq $true -and PasswordLastSet -lt $cutoff } "
                    "-Properties PasswordLastSet | Select-Object SamAccountName, PasswordLastSet"
                ),
                mitre_attack="T1110 - Brute Force / Credential Reuse",
                compliance_ref="CIS Benchmark 1.1.1 / ANSSI AD",
            )
        )

    # PWD-002: PasswordNeverExpires
    never_expires = [
        u.sam_account_name
        for u in snap.users
        if u.enabled and u.password_never_expires and u.sam_account_name.lower() != "krbtgt"
    ]
    if never_expires:
        findings.append(
            Finding(
                id="PWD-002",
                title="Enabled Accounts with PasswordNeverExpires",
                category="Passwords",
                severity="medium",
                description=f"Found {len(never_expires)} enabled account(s) flagged DONT_EXPIRE_PASSWD.",
                why_it_matters=(
                    "Accounts exempt from expiration often retain weak legacy credentials for years; "
                    "service accounts should migrate to gMSA instead."
                ),
                affected_objects=never_expires,
                remediation="Clear PasswordNeverExpires on human accounts and migrate service accounts to gMSA.",
                remediation_ps=(
                    "Get-ADUser -Filter { Enabled -eq $true -and PasswordNeverExpires -eq $true } | "
                    "Set-ADUser -PasswordNeverExpires $false -WhatIf"
                ),
                mitre_attack="T1078.002 - Valid Accounts: Domain Accounts",
                compliance_ref="ANSSI AD R33",
            )
        )

    # PWD-003: PasswordNotRequired (PASSWD_NOTREQD)
    not_required = [u.sam_account_name for u in snap.users if u.password_not_required]
    if not_required:
        findings.append(
            Finding(
                id="PWD-003",
                title="Accounts with PASSWD_NOTREQD (Password Not Required)",
                category="Passwords",
                severity="critical",
                description=(
                    f"Found {len(not_required)} user account(s) with userAccountControl flag "
                    "PASSWD_NOTREQD (0x0020) set."
                ),
                why_it_matters=(
                    "PASSWD_NOTREQD bypasses the domain password length and complexity policy, "
                    "allowing empty or single-character passwords."
                ),
                affected_objects=not_required,
                remediation="Immediately clear PasswordNotRequired and force a password reset.",
                remediation_ps=(
                    "Get-ADUser -Filter { PasswordNotRequired -eq $true } | "
                    "Set-ADUser -PasswordNotRequired $false -ChangePasswordAtLogon $true -WhatIf"
                ),
                mitre_attack="T1078 - Valid Accounts",
                compliance_ref="CIS Benchmark / ANSSI AD R33",
            )
        )

    # PWD-004: Reversible encryption
    rev_enc = [u.sam_account_name for u in snap.users if u.reversible_encryption]
    if rev_enc:
        findings.append(
            Finding(
                id="PWD-004",
                title="Accounts Storing Passwords with Reversible Encryption",
                category="Passwords",
                severity="critical",
                description=f"Found {len(rev_enc)} account(s) with AllowReversiblePasswordEncryption enabled.",
                why_it_matters=(
                    "Reversible encryption is equivalent to storing cleartext passwords in NTDS.dit; "
                    "any DCSync or backup compromise exposes exact plaintext passwords."
                ),
                affected_objects=rev_enc,
                remediation="Disable reversible password encryption and rotate affected passwords.",
                remediation_ps=(
                    "Get-ADUser -Filter { AllowReversiblePasswordEncryption -eq $true } | "
                    "Set-ADUser -AllowReversiblePasswordEncryption $false -WhatIf"
                ),
                mitre_attack="T1003.006 - OS Credential Dumping: DCSync",
                compliance_ref="CIS Benchmark 1.1.6",
            )
        )

    # PWD-005: krbtgt password age
    krbtgt_users = [u for u in snap.users if u.sam_account_name.lower() == "krbtgt"]
    for krbtgt in krbtgt_users:
        age = days_since(krbtgt.pwd_last_set, ref)
        if age is None or age > th.krbtgt_max_age_days:
            age_desc = f"{age} days" if age is not None else "unknown"
            findings.append(
                Finding(
                    id="PWD-005",
                    title=f"krbtgt Password Age Exceeds {th.krbtgt_max_age_days} Days",
                    category="Passwords",
                    severity="high",
                    description=f"The krbtgt account password was last rotated {age_desc} ago.",
                    why_it_matters=(
                        "If an attacker ever extracted the krbtgt hash, they can forge Golden Tickets "
                        "indefinitely until krbtgt is rotated twice."
                    ),
                    affected_objects=[f"krbtgt ({age_desc})"],
                    remediation="Perform a controlled double rotation of krbtgt (wait >=10h between rotations).",
                    remediation_ps="# Use Microsoft Reset-KdsKey / KrbtgtReset script (rotate twice >10h apart)",
                    mitre_attack="T1558.001 - Steal or Forge Kerberos Tickets: Golden Ticket",
                    compliance_ref="ANSSI AD R15 / Microsoft Tier-0 Guidance",
                )
            )

    # PWD-006: Built-in Administrator (RID -500) password age
    builtin_admins = [
        u
        for u in snap.users
        if u.sid.endswith("-500") or u.sam_account_name.lower() == "administrator"
    ]
    for adm in builtin_admins:
        age = days_since(adm.pwd_last_set, ref)
        if age is None or age > th.builtin_admin_max_age_days:
            age_desc = f"{age} days" if age is not None else "unknown"
            findings.append(
                Finding(
                    id="PWD-006",
                    title=f"Built-in Administrator (RID -500) Password Age > {th.builtin_admin_max_age_days} Days",
                    category="Passwords",
                    severity="high",
                    description=f"Built-in Administrator ({adm.sam_account_name}) password age is {age_desc}.",
                    why_it_matters=(
                        "The RID -500 account cannot be locked out by default and provides unrestricted "
                        "forest/domain control if compromised."
                    ),
                    affected_objects=[f"{adm.sam_account_name} ({age_desc})"],
                    remediation="Rotate the built-in Administrator password regularly and store it in a break-glass vault.",
                    remediation_ps=(
                        "Get-ADUser -Filter 'SID -like \"*-500\"' -Properties PasswordLastSet | "
                        "Select-Object SamAccountName, PasswordLastSet"
                    ),
                    mitre_attack="T1078.003 - Valid Accounts: Local Accounts",
                    compliance_ref="ANSSI AD R14",
                )
            )

    # PWD-007: Weak domain password & lockout policy
    pp = snap.password_policy
    policy_issues: list[str] = []
    if pp.min_password_length < th.min_password_length:
        policy_issues.append(
            f"MinPasswordLength={pp.min_password_length} (< {th.min_password_length})"
        )
    if not pp.complexity_enabled:
        policy_issues.append("ComplexityEnabled=False")
    if pp.password_history_count < th.min_password_history:
        policy_issues.append(
            f"PasswordHistoryCount={pp.password_history_count} (< {th.min_password_history})"
        )
    if pp.reversible_encryption:
        policy_issues.append("ReversibleEncryptionEnabled=True")
    if pp.lockout_threshold == 0 or pp.lockout_threshold > th.max_lockout_threshold:
        policy_issues.append(
            f"LockoutThreshold={pp.lockout_threshold} (expected 1..{th.max_lockout_threshold})"
        )

    if policy_issues:
        findings.append(
            Finding(
                id="PWD-007",
                title="Weak Default Domain Password / Account Lockout Policy",
                category="Passwords",
                severity="high",
                description="Default Domain Policy does not meet recommended password or lockout baselines.",
                why_it_matters=(
                    "Weak minimum length, disabled lockout, or missing complexity makes the entire domain "
                    "vulnerable to online password spraying and offline cracking."
                ),
                affected_objects=policy_issues,
                remediation="Harden the Default Domain Policy password length, history, complexity, and lockout threshold.",
                remediation_ps=(
                    f"Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DistinguishedName "
                    f"-MinPasswordLength {th.min_password_length} -ComplexityEnabled $true "
                    f"-PasswordHistoryCount {th.min_password_history} "
                    f"-LockoutThreshold {th.max_lockout_threshold} "
                    "-LockoutDuration (New-TimeSpan -Minutes 15) "
                    "-LockoutObservationWindow (New-TimeSpan -Minutes 15) -WhatIf"
                ),
                mitre_attack="T1110.003 - Brute Force: Password Spraying",
                compliance_ref="CIS Benchmark 1.1.x & 1.2.x",
            )
        )

    return findings
