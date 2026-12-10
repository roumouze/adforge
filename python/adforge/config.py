"""Configuration loader for ADForge."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field


def get_repo_root() -> Path:
    """Resolve the ADForge repository root directory."""
    # python/adforge/config.py -> repo root is 2 levels above `python/`
    return Path(__file__).resolve().parents[2]


class PasswordPolicyConfig(BaseModel):
    """Password generation policy configuration."""

    length: int = Field(default=18, ge=12, le=128)
    min_upper: int = Field(default=3, ge=1, le=32)
    min_lower: int = Field(default=3, ge=1, le=32)
    min_digits: int = Field(default=3, ge=1, le=32)
    min_special: int = Field(default=3, ge=0, le=32)
    special_chars: str = "!@#$%^&*-_=+"
    export_credentials_file: bool = True
    credentials_filename: str = "initial-credentials.csv"


class DeployConfig(BaseModel):
    """Deployment execution defaults."""

    dry_run_by_default: bool = True
    output_dir: str = "./output/deploy"
    password_policy: PasswordPolicyConfig = Field(default_factory=PasswordPolicyConfig)
    enforce_agdlp_warnings: bool = True
    auto_order_ous: bool = True


class AuditThresholdsConfig(BaseModel):
    """Configurable security audit check thresholds."""

    inactive_user_days: int = Field(default=90, ge=1)
    inactive_computer_days: int = Field(default=60, ge=1)
    stale_password_days: int = Field(default=180, ge=1)
    krbtgt_max_age_days: int = Field(default=180, ge=1)
    builtin_admin_max_age_days: int = Field(default=180, ge=1)
    min_password_length: int = Field(default=12, ge=1)
    min_password_history: int = Field(default=24, ge=0)
    max_lockout_threshold: int = Field(default=5, ge=1)
    max_domain_admins: int = Field(default=5, ge=1)
    max_enterprise_admins: int = Field(default=2, ge=1)
    max_schema_admins: int = Field(default=1, ge=1)
    max_privileged_total: int = Field(default=15, ge=1)
    service_account_patterns: list[str] = Field(
        default_factory=lambda: [r"^svc[-_]", r"^sa[-_]", r"service$"]
    )
    privileged_groups: list[str] = Field(
        default_factory=lambda: [
            "Domain Admins",
            "Enterprise Admins",
            "Schema Admins",
            "Administrators",
            "Account Operators",
            "Backup Operators",
            "Server Operators",
            "Print Operators",
            "DnsAdmins",
            "Group Policy Creator Owners",
        ]
    )


class ScoringConfig(BaseModel):
    """Risk scoring weights and grade thresholds."""

    base_score: int = Field(default=100, ge=1)
    severity_weights: dict[str, int] = Field(
        default_factory=lambda: {
            "critical": 18,
            "high": 10,
            "medium": 5,
            "low": 2,
            "info": 0,
        }
    )
    per_object_penalty_factor: float = Field(default=0.15, ge=0.0)
    max_finding_penalty_multiplier: float = Field(default=2.0, ge=1.0)
    grade_thresholds: dict[str, int] = Field(
        default_factory=lambda: {"A": 90, "B": 75, "C": 60, "D": 40, "F": 0}
    )


class AuditConfig(BaseModel):
    """Audit collector and scoring defaults."""

    default_collector: Literal["powershell", "ldaps", "offline"] = "powershell"
    output_dir: str = "./output/audit"
    thresholds: AuditThresholdsConfig = Field(default_factory=AuditThresholdsConfig)
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)


class ReportConfig(BaseModel):
    """Report rendering defaults."""

    title: str = "Active Directory Security Audit Report"
    classification: str = "CONFIDENTIAL"
    organization_placeholder: str = "Target Enterprise Domain"
    anonymize_by_default: bool = False
    pdf_engine: Literal["weasyprint", "playwright"] = "weasyprint"
    max_objects_inline: int = Field(default=25, ge=1)


class ADForgeConfig(BaseModel):
    """Root ADForge configuration model."""

    deploy: DeployConfig = Field(default_factory=DeployConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)


def load_config(config_path: Path | None = None) -> ADForgeConfig:
    """Load configuration from YAML, falling back to default repo settings.yaml."""
    target = config_path or (get_repo_root() / "config" / "settings.yaml")
    if not target.exists():
        return ADForgeConfig()
    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    return ADForgeConfig.model_validate(
        {
            "deploy": raw.get("deploy", {}),
            "audit": raw.get("audit", {}),
            "report": raw.get("report", {}),
        }
    )
