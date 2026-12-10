"""Deterministic anonymizer for masking usernames and domain identifiers in audit reports."""

from __future__ import annotations

import hashlib
import re

from adforge.audit.models import AuditReportData, Finding


def _mask_token(value: str, prefix: str = "acct") -> str:
    digest = hashlib.sha256(value.lower().encode("utf-8")).hexdigest()[:6]
    return f"{prefix}_{digest}"


def _anonymize_affected_entry(entry: str, domain: str) -> str:
    # Preserve trailing parenthetical context such as " (140d inactive)" or " (SPNs: 2)"
    suffix = ""
    core = entry
    match = re.match(r"^(.*?)(\s*\([^)]+\))$", entry)
    if match:
        core = match.group(1).strip()
        suffix = match.group(2)

    if core.lower() == domain.lower():
        return f"domain.anon{suffix}"

    # Handle "User:alice" or "Computer:APP01$" or "Group -> Domain Admins"
    if ":" in core and not core.startswith("CN="):
        kind, ident = core.split(":", 1)
        return f"{kind}:{_mask_token(ident.strip(), kind.lower())}{suffix}"

    if " -> " in core:
        left, right = core.split(" -> ", 1)
        return f"{_mask_token(left.strip(), 'grp')} -> {right.strip()}{suffix}"

    # Keep policy/protocol diagnostic strings untouched (e.g. MinPasswordLength=7)
    if "=" in core or core.startswith("Total "):
        return entry

    # Keep well-known built-ins readable while masking regular accounts
    lower_core = core.lower()
    if lower_core in {"krbtgt", "administrator"} or lower_core.startswith(
        ("domain admins:", "enterprise admins:", "schema admins:")
    ):
        if ":" in core:
            grp_part, rest = core.split(":", 1)
            return f"{grp_part}: [REDACTED]{suffix}"
        return f"{core}{suffix}"

    return f"{_mask_token(core, 'acct')}{suffix}"


def anonymize_report_data(report: AuditReportData) -> AuditReportData:
    """Return a copy of AuditReportData with domain and usernames deterministically masked."""
    masked_domain = "corp.anonymized.local"
    masked_dn = "DC=corp,DC=anonymized,DC=local"

    masked_findings: list[Finding] = []
    for f in report.findings:
        masked_objs = [_anonymize_affected_entry(obj, report.domain) for obj in f.affected_objects]
        masked_findings.append(f.model_copy(update={"affected_objects": masked_objs}))

    return report.model_copy(
        update={
            "domain": masked_domain,
            "domain_dn": masked_dn,
            "anonymized": True,
            "findings": masked_findings,
        }
    )
