# ADForge Audit Checks Reference

Every ADForge audit check is strictly **read-only** and maps to a severity weight, MITRE ATT&CK technique, compliance reference (CIS / ANSSI), and copy-ready PowerShell remediation.

## Accounts (`ACC-*`)

| ID | Severity | Check | Why It Matters | MITRE ATT&CK | Compliance |
|----|----------|-------|----------------|--------------|------------|
| `ACC-001` | Medium | Inactive enabled user accounts (`lastLogonTimestamp > 90d`) | Dormant enabled accounts widen password-spraying and unauthorized access windows. | `T1078.002` | CIS / ANSSI AD R34 |
| `ACC-002` | Low | Enabled user accounts never logged on | Unused pre-provisioned accounts may retain guessable initial credentials. | `T1078.002` | ANSSI AD R34 |
| `ACC-003` | Low | Inactive enabled computer accounts (`> 60d`) | Stale machine accounts hold valid AD secrets and can be abused for spoofing/RBCD. | `T1078.002` | CIS Controls v8 5.3 |
| `ACC-004` | High | Disabled accounts still in privileged groups | Re-enabling a disabled admin account restores Tier-0 rights immediately. | `T1098` | ANSSI AD R35 |

## Passwords (`PWD-*`)

| ID | Severity | Check | Why It Matters | MITRE ATT&CK | Compliance |
|----|----------|-------|----------------|--------------|------------|
| `PWD-001` | Medium | Stale passwords (`pwdLastSet > 180d`) | Increases exposure window if NT hashes were leaked or cracked offline. | `T1110` | CIS 1.1.1 |
| `PWD-002` | Medium | Accounts with `PasswordNeverExpires` | Exempt accounts often keep weak legacy passwords indefinitely. | `T1078.002` | ANSSI AD R33 |
| `PWD-003` | Critical | Accounts with `PASSWD_NOTREQD` (`0x0020`) | Bypasses domain length & complexity rules, allowing blank passwords. | `T1078` | CIS / ANSSI AD R33 |
| `PWD-004` | Critical | Reversible password encryption enabled | Equivalent to storing cleartext passwords in `NTDS.dit`. | `T1003.006` | CIS 1.1.6 |
| `PWD-005` | High | `krbtgt` password age exceeds threshold (`> 180d`) | Stale `krbtgt` keys allow indefinite Golden Ticket persistence. | `T1558.001` | ANSSI AD R15 |
| `PWD-006` | High | Built-in `Administrator` (RID `-500`) password age | RID `-500` cannot lock out and provides full domain control. | `T1078.003` | ANSSI AD R14 |
| `PWD-007` | High | Weak domain password or lockout policy | Weak length/complexity or `LockoutThreshold=0` invites password spraying. | `T1110.003` | CIS 1.1.x & 1.2.x |

## Privileges (`PRV-*`)

| ID | Severity | Check | Why It Matters | MITRE ATT&CK | Compliance |
|----|----------|-------|----------------|--------------|------------|
| `PRV-001` | High | Excessive membership in Tier-0 / privileged groups | Expands blast radius of credential theft across endpoints. | `T1078.002` | ANSSI AD R21 |
| `PRV-002` | Critical | Service accounts in privileged admin groups | Service hosts become direct pivot points to Domain Admin. | `T1068` / `T1078` | ANSSI AD R24 |
| `PRV-003` | High | Nested non-privileged groups inside privileged groups | Creates opaque privilege escalation paths via group managers. | `T1484.002` | ANSSI AD R22 |
| `PRV-004` | Medium | Orphaned `AdminCount=1` accounts | Retains broken ACL inheritance from `AdminSDHolder`. | `T1098` | ANSSI AD R36 |
| `PRV-005` | Critical | Daily user accounts holding Tier-0 Domain Admin rights | Exposes Tier-0 credentials to workstation phishing and malware. | `T1078.002` | ANSSI Tiering / ESAE |

## Kerberos & Delegation (`KER-*`)

| ID | Severity | Check | Why It Matters | MITRE ATT&CK | Compliance |
|----|----------|-------|----------------|--------------|------------|
| `KER-001` | High | Kerberoastable user accounts (non-empty SPNs) | Any domain user can request TGS tickets for offline cracking. | `T1558.003` | ANSSI AD R37 |
| `KER-002` | Critical | AS-REP Roastable accounts (`DONT_REQ_PREAUTH`) | Allows unauthenticated offline password cracking via `AS-REP`. | `T1558.004` | ANSSI AD R38 |
| `KER-003` | Critical | Unconstrained delegation on non-DC hosts/users | Captures forwardable TGTs (including Tier-0) in LSASS memory. | `T1558` / `T1187` | ANSSI AD R39 |
| `KER-004` | Medium | Constrained delegation with protocol transition | Allows impersonation (`S4U2Self`) of arbitrary non-protected users. | `T1558` | ANSSI AD R39 |

## Hygiene, GPO & Protocol Hardening (`HYG-*`)

| ID | Severity | Check | Why It Matters | MITRE ATT&CK | Compliance |
|----|----------|-------|----------------|--------------|------------|
| `HYG-001` | Info | Empty security/distribution groups | Clutters ACLs and creates risk if reused later. | `T1069.002` | CIS v8 6.8 |
| `HYG-002` | Low | Unlinked GPOs | Causes SYSVOL clutter and policy governance confusion. | `T1484.001` | ANSSI AD R42 |
| `HYG-003` | Low | GPOs without Computer/User settings | Adds GPO processing overhead without enforcing controls. | `T1484.001` | AD Hygiene |
| `HYG-004` | Medium | Users in default `CN=Users` container | `CN=Users` cannot receive direct GPO links. | `T1078.002` | Microsoft AD Best Practices |
| `HYG-005` | High | LAPS schema not deployed | Shared local admin passwords enable trivial Pass-the-Hash lateral movement. | `T1550.002` | CIS v8 5.2 / ANSSI AD R28 |
| `HYG-006` | High | Weak SMB/LDAP signing or NTLM compatibility | Enables NTLM relay attacks against Domain Controllers. | `T1557.001` | CIS 2.3.x / ANSSI AD R44 |
