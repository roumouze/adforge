# ADForge Lab Setup Guide (Hyper-V / VirtualBox)

This guide walks through standing up an isolated 2-VM Active Directory lab (`DC01` + `WKS01`) to test ADForge Deploy Mode and Audit Mode safely.

## 1. Lab Topology

| VM | OS | Role | vCPU / RAM | Network |
|----|----|------|------------|---------|
| `DC01` | Windows Server 2019 or 2022 Evaluation | Domain Controller + DNS + SYSVOL | 2 vCPU / 4 GB | Host-Only / Internal Switch (`10.10.20.10/24`) |
| `WKS01` | Windows 10/11 Enterprise | Domain-joined workstation + Management host | 2 vCPU / 4 GB | Same Internal Switch (`10.10.20.20/24`, DNS=`10.10.20.10`) |

> **Isolation Rule**: Never attach your lab Internal Switch directly to a corporate network. Keep a NAT adapter disabled or separated if you only need offline testing.

## 2. Promote the Domain Controller (`DC01`)

1. Assign a static IP (`10.10.20.10/24`, DNS `127.0.0.1`) on `DC01`.
2. Copy the `adforge/` repository to `C:\Tools\adforge` on `DC01`.
3. Open an **elevated PowerShell 5.1** console and run a dry-run first:
   ```powershell
   $dsrm = Read-Host "DSRM Password" -AsSecureString
   .\lab\00-Lab-Bootstrap.ps1 -DomainName "lab.internal" -NetBIOSName "LAB" -SafeModeAdministratorPassword $dsrm -WhatIf
   ```
4. Apply the promotion (the server will reboot automatically):
   ```powershell
   .\lab\00-Lab-Bootstrap.ps1 -DomainName "lab.internal" -NetBIOSName "LAB" -SafeModeAdministratorPassword $dsrm -Confirm:$false
   ```

## 3. Install ADForge on Management Host / DC

```powershell
cd C:\Tools\adforge
python -m pip install -e .\python
```

For PDF export (`--pdf`), install either WeasyPrint (`pip install -e ".\python[pdf]"`) or Playwright (`pip install -e ".\python[playwright]"` and `playwright install chromium`).

## 4. Minimum Delegated Rights (Least Privilege)

- **Audit Mode**: Requires only a **standard domain user** (read-only access to AD DS + read access to GPOs via `Authenticated Users` / `GpoRead`). Never use `Domain Admins` for routine audits.
- **Deploy Mode**:
  - Creating OUs, users, and groups in a scoped root OU requires delegated **Create/Delete OrganizationalUnit, User, Group** permissions on that target OU (no `Domain Admins` needed for OU-scoped provisioning).
  - Creating/linking GPOs requires membership in **Group Policy Creator Owners** plus delegated **Link GPO** permissions on target OUs.
  - Modifying **Default Domain Password Policy** or creating **Fine-Grained PSOs** requires Domain Admin or explicit delegation on `CN=Password Settings Container,CN=System,<DomainDN>`.

## 5. Run Deploy & Audit in the Lab

```powershell
# 1. Validate inputs before touching AD
adforge validate .\samples\deploy_bundle.json

# 2. Dry-run deployment (-WhatIf)
adforge deploy .\samples\deploy_bundle.json

# 3. Apply deployment (generates manifest + restricted-ACL initial-credentials CSV)
adforge deploy .\samples\deploy_bundle.json --apply

# 4. Re-run to verify idempotency (all objects report Skipped)
adforge deploy .\samples\deploy_bundle.json --apply

# 5. Run read-only audit & generate HTML report
adforge audit --collector powershell --output-dir .\output\audit

# 6. Roll back only ADForge-created objects when finished testing
adforge undo .\output\deploy\manifest-<run_id>.json --apply
```
