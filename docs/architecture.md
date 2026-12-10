# ADForge Architecture

## Design Goals

1. **Safe by Default**: Write operations default to dry-run (`-WhatIf` / `--dry-run`) unless explicitly applied (`--apply`). Audit mode is strictly read-only.
2. **Idempotent Provisioning**: Every deployment run can be safely re-executed against an existing domain, reporting per-object outcomes (`Created`, `Skipped`, `Updated`, `Failed`) without breaking existing state.
3. **Zero Hard-Coded Environment Data**: Domain DNs, OU paths, thresholds, and credentials are resolved dynamically at runtime from configuration, CLI flags, or target AD context.
4. **Injection-Safe Execution**: Inputs are validated against JSON Schemas + Pydantic models before invoking PowerShell; PowerShell cmdlets receive structured parameters via JSON files and splatted hashtables rather than string concatenation.
5. **Offline-First Reporting**: Audit reports render 100% offline with inline SVG charts, zero CDN dependencies, print-ready CSS for PDF export, and optional `--anonymize` masking.

## System Architecture

```mermaid
flowchart LR
    subgraph Inputs["Inputs & Config"]
        CSV["CSV Files<br/>(ous, users, groups, gpos)"]
        JSON["JSON Bundle<br/>(deploy_bundle.json)"]
        CFG["config/settings.yaml"]
        SCH["config/schemas/*.schema.json"]
    end

    subgraph PyCore["Python Control Plane (adforge)"]
        CLI["Typer + Rich CLI"]
        VAL["Schema & Pydantic Validator<br/>(AGDLP + Referential Checks)"]
        ORCH["PowerShell Orchestrator"]
        subgraph AuditPipe["Audit Pipeline"]
            COL1["PowerShell Export Collector"]
            COL2["LDAPS Collector (ldap3)"]
            COL3["Offline JSON Collector"]
            CHK["Check Engine<br/>(Accounts, Passwords, Privs, Kerberos, Hygiene)"]
            SCR["Risk Scoring Engine (0-100 / A-F)"]
            RPT["Jinja2 HTML + Inline SVG + PDF Builder"]
        end
    end

    subgraph PSExec["PowerShell Execution Plane (PS 5.1+)"]
        MOD["ADForge.psm1"]
        PUB["Public Cmdlets<br/>(Deploy, OU, User, Group, GPO, Snapshot, Undo)"]
        PRIV["Private Helpers<br/>(Log, Validate, CSPRNG Password, Identity)"]
        MAN["Deployment Manifest + Restricted ACL Credentials"]
    end

    subgraph TargetAD["Target Active Directory"]
        AD["AD DS + Group Policy"]
    end

    CSV --> VAL
    JSON --> VAL
    SCH --> VAL
    CFG --> CLI
    CLI --> VAL
    VAL --> ORCH
    ORCH -->|Structured JSON Input| MOD
    MOD --> PUB --> PRIV --> AD
    PUB --> MAN
    AD -->|Read-Only Export| COL1
    AD -->|Read-Only LDAPS| COL2
    COL1 --> CHK
    COL2 --> CHK
    COL3 --> CHK
    CHK --> SCR --> RPT
```

## Key Architectural Decisions & Assumptions

- **Canonical Relative OU Paths**: Inputs specify slash-separated relative paths (e.g. `Meridian/Users/IT`) instead of distinguished names (`OU=IT,OU=Users,DC=corp,DC=local`). At runtime, PowerShell resolves the domain root DN dynamically (`Get-ADDomain`) and translates relative paths into escaped DNs. This makes sample topologies portable across any lab or target domain.
- **Multi-Pass Provisioning Order**:
  1. **OUs** sorted topologically by path depth (`parent_path` before child)
  2. **Users** created with CSPRNG passwords (restricted-ACL output file + optional `ChangePasswordAtLogon`)
  3. **User Managers** linked in a second pass so declaration order does not matter
  4. **Groups** created first, then **Memberships** populated (Users -> Global -> DomainLocal per AGDLP)
  5. **GPOs** created/imported, configured (Security Policy, Registry/Admin Templates, Audit Policy, Drive Mappings, PSO), linked, and security-filtered
- **Rollback Boundary**: `Invoke-ADForgeDeploy` records every newly created object GUID/DN in a timestamped JSON manifest. `Undo-ADForgeDeploy` only removes objects present in that manifest (leaving pre-existing objects untouched) and requires `-Confirm` / `--apply`.
- **CSV Nested Settings**: Because GPOs carry nested structures (password policy, audit subcategories, drive mappings), `gpos.csv` supports a `settings_json` column validated against `gpos.schema.json` after CSV parsing.
