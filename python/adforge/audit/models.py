"""Normalized Active Directory snapshot and security audit finding models."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]


class SnapshotMetadata(BaseModel):
    """Metadata describing how and when an AD snapshot was collected."""

    snapshot_version: str = "1.0"
    collected_at: datetime
    collector: str = "offline_json"
    domain_dns_root: str
    domain_dn: str
    domain_controller: str = ""
    domain_functional_level: str = ""
    forest_functional_level: str = ""


class PasswordPolicySnapshot(BaseModel):
    """Domain default password and lockout policy settings."""

    min_password_length: int = 0
    complexity_enabled: bool = False
    max_password_age_days: int = 0
    min_password_age_days: int = 0
    password_history_count: int = 0
    reversible_encryption: bool = False
    lockout_threshold: int = 0
    lockout_duration_minutes: int = 0
    lockout_observation_window_minutes: int = 0


class FineGrainedPolicySnapshot(BaseModel):
    """Fine-Grained Password Policy (PSO) entry."""

    name: str
    precedence: int = 0
    min_password_length: int = 0
    max_password_age_days: int = 0
    applies_to: list[str] = Field(default_factory=list)


class ADUserSnapshot(BaseModel):
    """Normalized user account attributes for audit checks."""

    sam_account_name: str
    display_name: str = ""
    distinguished_name: str = ""
    enabled: bool = True
    last_logon_timestamp: datetime | None = None
    pwd_last_set: datetime | None = None
    password_never_expires: bool = False
    password_not_required: bool = False
    reversible_encryption: bool = False
    does_not_require_preauth: bool = False
    trusted_for_delegation: bool = False
    trusted_to_auth_for_delegation: bool = False
    service_principal_names: list[str] = Field(default_factory=list)
    admin_count: int = 0
    member_of: list[str] = Field(default_factory=list)
    sid: str = ""
    when_created: datetime | None = None
    in_default_users_container: bool = False
    email: str | None = None


class ADComputerSnapshot(BaseModel):
    """Normalized computer account attributes."""

    sam_account_name: str
    dns_host_name: str = ""
    operating_system: str = ""
    enabled: bool = True
    last_logon_timestamp: datetime | None = None
    trusted_for_delegation: bool = False
    trusted_to_auth_for_delegation: bool = False
    distinguished_name: str = ""
    is_dc: bool = False


class ADGroupMemberSnapshot(BaseModel):
    """Member reference inside an AD group."""

    sam_account_name: str
    object_class: str = "user"
    distinguished_name: str = ""


class ADGroupSnapshot(BaseModel):
    """Normalized AD group object."""

    name: str
    sam_account_name: str
    scope: str = "Global"
    category: str = "Security"
    distinguished_name: str = ""
    admin_count: int = 0
    members: list[ADGroupMemberSnapshot] = Field(default_factory=list)


class ADOUSnapshot(BaseModel):
    """Normalized AD Organizational Unit object."""

    name: str
    distinguished_name: str = ""
    protected_from_accidental_deletion: bool = True
    linked_gpos: list[str] = Field(default_factory=list)


class ADGPOLinkSnapshot(BaseModel):
    """GPO link target and state."""

    target: str
    enabled: bool = True
    enforced: bool = False


class ADGPOSnapshot(BaseModel):
    """Normalized Group Policy Object."""

    id: str = ""
    name: str
    gpo_status: str = "AllSettingsEnabled"
    links: list[ADGPOLinkSnapshot] = Field(default_factory=list)
    has_settings: bool = True


class SecuritySettingsSnapshot(BaseModel):
    """Domain security posture indicators (LAPS, SMB/LDAP signing, NTLM)."""

    laps_schema_present: bool = False
    laps_attribute: str | None = None
    smb_signing_required: bool | None = None
    ldap_server_integrity: int | None = None
    lm_compatibility_level: int | None = None


class ADSnapshot(BaseModel):
    """Complete read-only Active Directory snapshot."""

    metadata: SnapshotMetadata
    password_policy: PasswordPolicySnapshot = Field(default_factory=PasswordPolicySnapshot)
    fine_grained_policies: list[FineGrainedPolicySnapshot] = Field(default_factory=list)
    users: list[ADUserSnapshot] = Field(default_factory=list)
    computers: list[ADComputerSnapshot] = Field(default_factory=list)
    groups: list[ADGroupSnapshot] = Field(default_factory=list)
    ous: list[ADOUSnapshot] = Field(default_factory=list)
    gpos: list[ADGPOSnapshot] = Field(default_factory=list)
    security_settings: SecuritySettingsSnapshot = Field(default_factory=SecuritySettingsSnapshot)


class Finding(BaseModel):
    """A single security audit finding with compliance, MITRE, and PowerShell remediation."""

    id: str
    title: str
    category: Literal["Accounts", "Passwords", "Privileges", "Kerberos", "Hygiene"]
    severity: Severity
    description: str
    why_it_matters: str
    affected_objects: list[str] = Field(default_factory=list)
    remediation: str
    remediation_ps: str
    mitre_attack: str
    compliance_ref: str
    risk_deduction: float = 0.0
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScoreBreakdown(BaseModel):
    """Domain risk score (0-100) and letter grade summary."""

    score: int
    grade: Literal["A", "B", "C", "D", "F"]
    total_deduction: float
    counts_by_severity: dict[str, int] = Field(default_factory=dict)


class AuditTrendDelta(BaseModel):
    """Comparison against a previous audit JSON report."""

    previous_scan_at: str
    previous_score: int
    score_delta: int
    new_finding_ids: list[str] = Field(default_factory=list)
    resolved_finding_ids: list[str] = Field(default_factory=list)


class AuditKPIs(BaseModel):
    """Executive KPI metrics derived from the domain snapshot."""

    total_users: int = 0
    enabled_users: int = 0
    inactive_users: int = 0
    total_computers: int = 0
    total_groups: int = 0
    total_gpos: int = 0
    privileged_accounts_count: int = 0
    kerberoastable_count: int = 0
    asrep_roastable_count: int = 0


class AuditReportData(BaseModel):
    """Complete audit engine output consumed by CLI exports and HTML/PDF report builder."""

    domain: str
    domain_dn: str
    collector: str
    scan_started_at: datetime
    scan_duration_seconds: float
    tool_version: str
    anonymized: bool = False
    score_breakdown: ScoreBreakdown
    kpis: AuditKPIs
    findings: list[Finding] = Field(default_factory=list)
    trend: AuditTrendDelta | None = None
    snapshot_stats: dict[str, Any] = Field(default_factory=dict)
