"""Pydantic models for ADForge deployment inputs, validation, and orchestration results."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9 _.-]+$")
SAFE_SAM_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SAFE_REL_PATH_RE = re.compile(r"^([A-Za-z0-9 _.-]+(/[A-Za-z0-9 _.-]+)*)?$")
SAFE_LINK_OU_RE = re.compile(r"^(__DOMAIN_ROOT__|[A-Za-z0-9 _.-]+(/[A-Za-z0-9 _.-]+)*)$")
SAFE_DISPLAY_RE = re.compile(r'^[^"`$;|&<>\\]+$')
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
UPN_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
UNC_RE = re.compile(r"^\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9 $_.\\\\-]+$")


def _check_regex(value: str, pattern: re.Pattern[str], field: str) -> str:
    if not pattern.match(value):
        raise ValueError(f"Invalid characters or format in {field}: {value!r}")
    return value


class OUDefinition(BaseModel):
    """Organizational Unit definition."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64)
    parent_path: str | None = Field(default="", max_length=512)
    description: str | None = Field(default="", max_length=1024)
    protect_from_accidental_deletion: bool = True

    @field_validator("name")
    @classmethod
    def _val_name(cls, v: str) -> str:
        return _check_regex(v, SAFE_NAME_RE, "ou.name")

    @field_validator("parent_path")
    @classmethod
    def _val_parent(cls, v: str | None) -> str:
        val = (v or "").strip("/")
        if val:
            _check_regex(val, SAFE_REL_PATH_RE, "ou.parent_path")
        return val

    @property
    def full_path(self) -> str:
        """Canonical slash-separated relative path."""
        return f"{self.parent_path}/{self.name}" if self.parent_path else self.name

    @property
    def depth(self) -> int:
        """Hierarchy depth for topological sorting."""
        return 0 if not self.parent_path else len(self.parent_path.split("/"))


class UserDefinition(BaseModel):
    """Active Directory user definition."""

    model_config = ConfigDict(extra="forbid")

    sam_account_name: str = Field(min_length=1, max_length=20)
    given_name: str = Field(min_length=1, max_length=64)
    surname: str = Field(min_length=1, max_length=64)
    display_name: str = Field(min_length=1, max_length=256)
    upn: str | None = None
    email: str | None = None
    department: str | None = Field(default=None, max_length=64)
    title: str | None = Field(default=None, max_length=128)
    manager: str | None = Field(default=None, max_length=20)
    ou: str = Field(min_length=1, max_length=512)
    groups: list[str] = Field(default_factory=list)
    enabled: bool = True
    must_change_password_at_logon: bool = True
    account_expires: str | None = None

    @field_validator("sam_account_name")
    @classmethod
    def _val_sam(cls, v: str) -> str:
        return _check_regex(v, SAFE_SAM_RE, "user.sam_account_name")

    @field_validator("display_name")
    @classmethod
    def _val_display(cls, v: str) -> str:
        return _check_regex(v, SAFE_DISPLAY_RE, "user.display_name")

    @field_validator("ou")
    @classmethod
    def _val_ou(cls, v: str) -> str:
        cleaned = v.strip("/")
        if not cleaned:
            raise ValueError("user.ou cannot be empty")
        return _check_regex(cleaned, SAFE_REL_PATH_RE, "user.ou")

    @field_validator("manager")
    @classmethod
    def _val_mgr(cls, v: str | None) -> str | None:
        if v:
            return _check_regex(v, SAFE_SAM_RE, "user.manager")
        return None

    @field_validator("upn")
    @classmethod
    def _val_upn(cls, v: str | None) -> str | None:
        if v:
            return _check_regex(v, UPN_RE, "user.upn")
        return None

    @field_validator("email")
    @classmethod
    def _val_email(cls, v: str | None) -> str | None:
        if v:
            return _check_regex(v, EMAIL_RE, "user.email")
        return None

    @field_validator("account_expires")
    @classmethod
    def _val_expires(cls, v: str | None) -> str | None:
        if v:
            return _check_regex(v, ISO_DATE_RE, "user.account_expires")
        return None

    @field_validator("groups")
    @classmethod
    def _val_groups(cls, vals: list[str]) -> list[str]:
        return [_check_regex(g, SAFE_NAME_RE, "user.groups[]") for g in vals]


class GroupDefinition(BaseModel):
    """Active Directory group definition (AGDLP-aware)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64)
    scope: Literal["DomainLocal", "Global", "Universal"]
    category: Literal["Security", "Distribution"] = "Security"
    ou: str = Field(min_length=1, max_length=512)
    members: list[str] = Field(default_factory=list)
    description: str | None = Field(default="", max_length=1024)
    agdlp_role: Literal["Role_Global", "Resource_DomainLocal", "CrossDomain_Universal"] | None = None

    @field_validator("name")
    @classmethod
    def _val_name(cls, v: str) -> str:
        return _check_regex(v, SAFE_NAME_RE, "group.name")

    @field_validator("ou")
    @classmethod
    def _val_ou(cls, v: str) -> str:
        cleaned = v.strip("/")
        if not cleaned:
            raise ValueError("group.ou cannot be empty")
        return _check_regex(cleaned, SAFE_REL_PATH_RE, "group.ou")

    @field_validator("members")
    @classmethod
    def _val_members(cls, vals: list[str]) -> list[str]:
        return [_check_regex(m, SAFE_NAME_RE, "group.members[]") for m in vals]


class PasswordPolicySettings(BaseModel):
    """Domain default password policy or Fine-Grained PSO settings."""

    model_config = ConfigDict(extra="forbid")

    min_length: int | None = Field(default=None, ge=8, le=128)
    complexity_enabled: bool | None = None
    max_password_age_days: int | None = Field(default=None, ge=0, le=999)
    min_password_age_days: int | None = Field(default=None, ge=0, le=998)
    password_history_count: int | None = Field(default=None, ge=0, le=24)
    reversible_encryption: bool = False
    apply_as_pso: bool = False
    pso_name: str | None = None
    pso_precedence: int | None = Field(default=None, ge=1, le=1000)
    pso_targets: list[str] = Field(default_factory=list)


class AccountLockoutSettings(BaseModel):
    """Account lockout policy settings."""

    model_config = ConfigDict(extra="forbid")

    threshold: int | None = Field(default=None, ge=0, le=999)
    duration_minutes: int | None = Field(default=None, ge=0, le=99999)
    observation_window_minutes: int | None = Field(default=None, ge=1, le=99999)


class LegalLogonBanner(BaseModel):
    """Legal logon banner caption and text."""

    model_config = ConfigDict(extra="forbid")

    caption: str = Field(min_length=1, max_length=256)
    text: str = Field(min_length=1, max_length=2048)


class WindowsUpdateSettings(BaseModel):
    """Windows Update policy settings."""

    model_config = ConfigDict(extra="forbid")

    au_options: Literal[2, 3, 4, 5] | None = None
    scheduled_install_day: int | None = Field(default=None, ge=0, le=7)
    scheduled_install_time: int | None = Field(default=None, ge=0, le=23)
    no_auto_reboot_with_logged_on_users: bool | None = None


class DriveMappingSetting(BaseModel):
    """Group Policy Preferences network drive mapping."""

    model_config = ConfigDict(extra="forbid")

    letter: str
    unc_path: str
    label: str | None = Field(default=None, max_length=64)
    action: Literal["Create", "Replace", "Update", "Delete"] = "Update"
    target_group: str | None = None

    @field_validator("letter")
    @classmethod
    def _val_letter(cls, v: str) -> str:
        if not re.match(r"^[D-Zd-z]$", v):
            raise ValueError(f"Invalid drive letter {v!r}; must be D-Z")
        return v.upper()

    @field_validator("unc_path")
    @classmethod
    def _val_unc(cls, v: str) -> str:
        return _check_regex(v, UNC_RE, "drive_mapping.unc_path")


class GPOSettings(BaseModel):
    """Supported GPO baseline configuration blocks."""

    model_config = ConfigDict(extra="forbid")

    password_policy: PasswordPolicySettings | None = None
    account_lockout: AccountLockoutSettings | None = None
    screen_lock_timeout_seconds: int | None = Field(default=None, ge=60, le=86400)
    block_usb_storage: bool | None = None
    restrict_control_panel: bool | None = None
    legal_logon_banner: LegalLogonBanner | None = None
    windows_update: WindowsUpdateSettings | None = None
    audit_policy: dict[
        str, Literal["Success", "Failure", "Success and Failure", "No Auditing"]
    ] | None = None
    drive_mappings: list[DriveMappingSetting] = Field(default_factory=list)


class GPOBackupImport(BaseModel):
    """Optional GPO backup import specification."""

    model_config = ConfigDict(extra="forbid")

    backup_path: str = Field(min_length=1)
    backup_gpo_name: str | None = None
    backup_id: str | None = None


class GPODefinition(BaseModel):
    """Group Policy Object definition."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    comment: str | None = Field(default=None, max_length=1024)
    linked_ous: list[str] = Field(default_factory=list)
    link_order: int = Field(default=1, ge=1, le=100)
    enforced: bool = False
    security_filtering: list[str] = Field(default_factory=lambda: ["Authenticated Users"])
    backup_import: GPOBackupImport | None = None
    settings: GPOSettings = Field(default_factory=GPOSettings)

    @field_validator("name")
    @classmethod
    def _val_name(cls, v: str) -> str:
        return _check_regex(v, SAFE_NAME_RE, "gpo.name")

    @field_validator("linked_ous")
    @classmethod
    def _val_links(cls, vals: list[str]) -> list[str]:
        return [_check_regex(x, SAFE_LINK_OU_RE, "gpo.linked_ous[]") for x in vals]


class BundleMetadata(BaseModel):
    """Optional deployment bundle metadata."""

    model_config = ConfigDict(extra="forbid")

    description: str | None = None
    environment: Literal["lab", "staging", "production"] = "lab"
    author: str | None = None


class DeployBundle(BaseModel):
    """Validated deployment bundle passed to PowerShell execution plane."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    metadata: BundleMetadata = Field(default_factory=BundleMetadata)
    ous: list[OUDefinition] = Field(default_factory=list)
    groups: list[GroupDefinition] = Field(default_factory=list)
    users: list[UserDefinition] = Field(default_factory=list)
    gpos: list[GPODefinition] = Field(default_factory=list)


class ValidationResult(BaseModel):
    """Pre-flight validation result with errors, warnings, and normalized bundle."""

    is_valid: bool
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    bundle: DeployBundle | None = None


class DeployObjectResult(BaseModel):
    """Per-object outcome returned by PowerShell deploy/undo."""

    ObjectType: str
    Name: str | None = None
    SamAccountName: str | None = None
    RelativePath: str | None = None
    DistinguishedName: str | None = None
    Action: str
    Message: str = ""


class DeploySummary(BaseModel):
    """Aggregated PowerShell deployment result."""

    RunId: str
    DryRun: bool
    DomainDNSRoot: str
    ManifestPath: str = ""
    CredentialsFile: str = ""
    LogPath: str = ""
    CreatedCount: int = 0
    UpdatedCount: int = 0
    SkippedCount: int = 0
    FailedCount: int = 0
    WouldChangeCount: int = 0
    Results: list[DeployObjectResult] = Field(default_factory=list)
