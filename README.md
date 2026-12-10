# ADForge — Active Directory Auto-Deploy & Security Audit Tool

> **Production-grade, idempotent Active Directory provisioning and read-only security auditing for Windows Server 2019/2022.**

ADForge bridges **SysAdmin automation** and **DevSecOps security auditing**:
1. **Deploy Mode**: Validates CSV or JSON topology definitions against JSON Schemas + Pydantic + AGDLP rules before touching AD, then provisions OUs, users, AGDLP groups, and baseline GPOs/PSOs idempotently via PowerShell 5.1+ with dry-run defaults, CSPRNG passwords, restricted-ACL credential exports, and manifest-scoped rollback.
2. **Audit Mode**: Collects domain posture strictly read-only (PowerShell Export, LDAPS via `ldap3`, or Offline JSON), evaluates 26 security checks mapped to MITRE ATT&CK and CIS/ANSSI benchmarks, scores domain risk (`0–100`, Grade `A–F`), and renders a **100% offline HTML + PDF report** with inline SVG charts and copy-ready PowerShell remediation.

---

## Key Features

- **Idempotent Multi-Pass Provisioning**: Re-running `deploy` never duplicates objects; reports `Created`, `Updated`, `Skipped`, `WouldCreate`, or `Failed` per object.
- **Safe by Default**: Both `deploy` and `undo` default to dry-run (`-WhatIf`); live writes require `--apply`. Audit mode is strictly read-only.
- **Zero Plaintext Secret Leakage**: Passwords are generated via `RandomNumberGenerator` into `SecureString`, never logged, and exported only to a restricted-ACL CSV (`CurrentUser` + `SYSTEM` only).
- **Injection-Safe Execution**: Inputs are allowlist-validated in Python and PowerShell; LDAP queries use RFC 4514/4515 escaping and environment-bound parameters—never string concatenation.
- **26 Security Audit Checks**: Covers inactive accounts (`lastLogonTimestamp`), `krbtgt`/RID `-500` age, `PASSWD_NOTREQD`, reversible encryption, Tier-0 sprawl, nested group escalation, orphaned `AdminCount=1`, Kerberoasting, AS-REP Roasting, unconstrained delegation, LAPS, and SMB/LDAP signing.
- **100% Offline Reporting**: Self-contained HTML (zero CDNs, inline SVG charts, sortable/filterable vanilla JS, print CSS) + PDF export (WeasyPrint or Playwright) + `findings.json` / `findings.csv` + `--anonymize` mode.

---

## Architecture

```mermaid
flowchart LR
    CSV["CSV / JSON Inputs"] --> VAL["Python Validator<br/>(JSON Schema + Pydantic + AGDLP)"]
    VAL --> ORCH["PowerShell Orchestrator"]
    ORCH -->|Env-Bound JSON| PS["ADForge.psm1<br/>(PS 5.1+ / SupportsShouldProcess)"]
    PS --> AD["Active Directory & GPO"]
    AD -->|Read-Only Export| COL["Collectors<br/>(PowerShell / LDAPS / Offline JSON)"]
    COL --> CHK["26 Security Checks<br/>(MITRE + CIS/ANSSI)"]
    CHK --> SCR["Risk Scoring (0-100 / A-F)"]
    SCR --> RPT["Offline HTML + PDF + JSON/CSV"]
```

See [docs/architecture.md](docs/architecture.md) for the full design overview.

---

## Quick Start

### 1. Install
```powershell
git clone <your-repo-url> adforge
cd adforge
python -m pip install -e .\python
# Optional extras:
# python -m pip install -e ".\python[pdf,ldap,dev]"
```

### 2. Try Audit Mode Immediately (No Domain Controller Required)
```powershell
adforge audit --collector offline --snapshot .\samples\audit_snapshot_demo.json --output-dir .\output\demo-audit
```
Open `output\demo-audit\report.html` in any browser to inspect the interactive offline report.

### 3. Validate & Dry-Run Deploy
```powershell
adforge validate .\samples\deploy_bundle.json
adforge validate .\samples\csv
adforge deploy .\samples\deploy_bundle.json          # Dry-run (-WhatIf) by default
adforge deploy .\samples\deploy_bundle.json --apply  # Apply to lab DC
```

### 4. Roll Back Only ADForge-Created Objects
```powershell
adforge undo .\output\deploy\manifest-<run_id>.json           # Dry-run preview
adforge undo .\output\deploy\manifest-<run_id>.json --apply   # Confirmed rollback
```

---

## Lab Setup

Stand up an isolated Windows Server 2019/2022 DC + Windows 10/11 client in VirtualBox or Hyper-V using [`lab/00-Lab-Bootstrap.ps1`](lab/00-Lab-Bootstrap.ps1) and [`docs/lab-setup.md`](docs/lab-setup.md).

---

## Screenshots (Placeholders)

| Report Overview & Score Gauge | Detailed Finding & PowerShell Remediation |
|---|---|
| `docs/screenshots/report-overview.png` | `docs/screenshots/finding-detail.png` |

---

## Limitations & Roadmap

- **Limitations**: GPO registry/audit/drive-mapping settings require SYSVOL access from a domain-joined host with RSAT `GroupPolicy` installed; LDAPS collector does not inspect GPO SYSVOL XML permissions (use PowerShell collector for full GPO link/empty-GPO inspection).
- **Roadmap**:
  - BloodHound-compatible ACL attack-path graph ingestion (`WriteDacl` / `GenericAll` / `DCSync` rights checks)
  - ADCS (Active Directory Certificate Services) ESC1–ESC8 template checks
  - Scheduled delta email/Teams webhook alerts for score regressions

---

## License

MIT License — see [LICENSE](LICENSE).
