"""Generate a 100% synthetic 200-user AD snapshot with deliberate weaknesses for demo/audit."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path


def build_demo_snapshot() -> dict:
    ref = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    iso = lambda dt: dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    first_names = [
        "Alice", "Bob", "Claire", "David", "Elena", "Frank", "Grace", "Henry",
        "Iris", "Julian", "Klara", "Liam", "Maya", "Noah", "Olivia", "Paul",
        "Quinn", "Rachel", "Samuel", "Tara",
    ]
    last_names = [
        "Martin", "Bernard", "Dubois", "Moreau", "Laurent",
        "Simon", "Michel", "Lefebvre", "Roux", "Fournier",
    ]
    depts = ["IT", "Finance", "HR", "Sales", "Engineering", "Operations"]

    users: list[dict] = [
        {
            "sam_account_name": "Administrator",
            "display_name": "Built-in Administrator",
            "distinguished_name": "CN=Administrator,CN=Users,DC=meridian,DC=example",
            "enabled": True,
            "last_logon_timestamp": iso(ref - timedelta(days=5)),
            "pwd_last_set": iso(ref - timedelta(days=420)),
            "password_never_expires": True,
            "admin_count": 1,
            "sid": "S-1-5-21-100000-200000-300000-500",
            "when_created": iso(ref - timedelta(days=900)),
            "in_default_users_container": True,
        },
        {
            "sam_account_name": "krbtgt",
            "display_name": "krbtgt",
            "distinguished_name": "CN=krbtgt,CN=Users,DC=meridian,DC=example",
            "enabled": False,
            "last_logon_timestamp": None,
            "pwd_last_set": iso(ref - timedelta(days=610)),
            "admin_count": 1,
            "sid": "S-1-5-21-100000-200000-300000-502",
            "when_created": iso(ref - timedelta(days=900)),
            "in_default_users_container": True,
        },
        {
            "sam_account_name": "svc_sqlprod",
            "display_name": "SQL Production Service",
            "distinguished_name": "CN=svc_sqlprod,OU=ServiceAccounts,OU=Meridian,DC=meridian,DC=example",
            "enabled": True,
            "last_logon_timestamp": iso(ref - timedelta(days=2)),
            "pwd_last_set": iso(ref - timedelta(days=510)),
            "password_never_expires": True,
            "service_principal_names": ["MSSQLSvc/sql01.meridian.example:1433"],
            "admin_count": 1,
            "sid": "S-1-5-21-100000-200000-300000-1101",
            "when_created": iso(ref - timedelta(days=600)),
            "in_default_users_container": False,
        },
        {
            "sam_account_name": "svc_backup",
            "display_name": "Backup Agent Service",
            "distinguished_name": "CN=svc_backup,OU=ServiceAccounts,OU=Meridian,DC=meridian,DC=example",
            "enabled": True,
            "last_logon_timestamp": iso(ref - timedelta(days=1)),
            "pwd_last_set": iso(ref - timedelta(days=380)),
            "password_never_expires": True,
            "does_not_require_preauth": True,
            "service_principal_names": ["BackupSvc/bkp01.meridian.example"],
            "admin_count": 1,
            "sid": "S-1-5-21-100000-200000-300000-1102",
            "when_created": iso(ref - timedelta(days=500)),
            "in_default_users_container": False,
        },
        {
            "sam_account_name": "legacy.contractor",
            "display_name": "Legacy Contractor",
            "distinguished_name": "CN=Legacy Contractor,CN=Users,DC=meridian,DC=example",
            "enabled": True,
            "last_logon_timestamp": iso(ref - timedelta(days=240)),
            "pwd_last_set": iso(ref - timedelta(days=300)),
            "password_not_required": True,
            "reversible_encryption": True,
            "sid": "S-1-5-21-100000-200000-300000-1103",
            "when_created": iso(ref - timedelta(days=400)),
            "in_default_users_container": True,
        },
        {
            "sam_account_name": "disabled.exadmin",
            "display_name": "Disabled Ex-Admin",
            "distinguished_name": "CN=Disabled Ex-Admin,OU=Tier0,OU=Meridian,DC=meridian,DC=example",
            "enabled": False,
            "last_logon_timestamp": iso(ref - timedelta(days=210)),
            "pwd_last_set": iso(ref - timedelta(days=260)),
            "admin_count": 1,
            "sid": "S-1-5-21-100000-200000-300000-1104",
            "when_created": iso(ref - timedelta(days=450)),
            "in_default_users_container": False,
        },
    ]

    # Generate remaining 194 synthetic employee/admin accounts -> total 200 users
    for idx in range(194):
        fn = first_names[idx % len(first_names)]
        ln = last_names[(idx // len(first_names)) % len(last_names)]
        dept = depts[idx % len(depts)]
        suffix_num = "" if idx < 100 else str(idx - 99)
        sam = f"{fn.lower()}.{ln.lower()}{suffix_num}"[:20]

        if idx < 130:
            last_logon = iso(ref - timedelta(days=(idx % 28) + 1))
        elif idx < 155:
            last_logon = iso(ref - timedelta(days=45 + (idx % 40)))
        elif idx < 175:
            last_logon = iso(ref - timedelta(days=110 + (idx % 65)))
        elif idx < 188:
            last_logon = iso(ref - timedelta(days=200 + (idx % 90)))
        else:
            last_logon = None

        pwd_age_days = 220 + (idx % 120) if idx % 11 == 0 else 20 + (idx % 120)
        is_orphaned_admin = idx in {10, 22, 35}
        in_default_cn = idx in {5, 18}

        users.append(
            {
                "sam_account_name": sam,
                "display_name": f"{fn} {ln}",
                "distinguished_name": (
                    f"CN={fn} {ln},CN=Users,DC=meridian,DC=example"
                    if in_default_cn
                    else f"CN={fn} {ln},OU={dept},OU=Users,OU=Meridian,DC=meridian,DC=example"
                ),
                "enabled": True,
                "last_logon_timestamp": last_logon,
                "pwd_last_set": iso(ref - timedelta(days=pwd_age_days)),
                "password_never_expires": (idx in {14, 29, 44}),
                "password_not_required": False,
                "reversible_encryption": False,
                "does_not_require_preauth": (idx == 77),
                "trusted_for_delegation": False,
                "trusted_to_auth_for_delegation": False,
                "service_principal_names": [],
                "admin_count": 1 if (is_orphaned_admin or idx in {0, 1, 2}) else 0,
                "sid": f"S-1-5-21-100000-200000-300000-{1200 + idx}",
                "when_created": iso(ref - timedelta(days=365)),
                "in_default_users_container": in_default_cn,
                "email": f"{sam}@meridian.example",
            }
        )

    computers = [
        {
            "sam_account_name": "DC01$",
            "dns_host_name": "dc01.meridian.example",
            "operating_system": "Windows Server 2022 Standard",
            "enabled": True,
            "last_logon_timestamp": iso(ref - timedelta(days=1)),
            "trusted_for_delegation": True,
            "is_dc": True,
        },
        {
            "sam_account_name": "APP-WEB01$",
            "dns_host_name": "app-web01.meridian.example",
            "operating_system": "Windows Server 2019 Standard",
            "enabled": True,
            "last_logon_timestamp": iso(ref - timedelta(days=2)),
            "trusted_for_delegation": True,
            "trusted_to_auth_for_delegation": True,
            "is_dc": False,
        },
        {
            "sam_account_name": "WKS-LEGACY09$",
            "dns_host_name": "wks-legacy09.meridian.example",
            "operating_system": "Windows 10 Enterprise",
            "enabled": True,
            "last_logon_timestamp": iso(ref - timedelta(days=130)),
            "is_dc": False,
        },
    ]

    groups = [
        {
            "name": "GG_Helpdesk_L2",
            "sam_account_name": "GG_Helpdesk_L2",
            "scope": "Global",
            "category": "Security",
            "members": [
                {"sam_account_name": users[6]["sam_account_name"], "object_class": "user"},
                {"sam_account_name": users[7]["sam_account_name"], "object_class": "user"},
            ],
        },
        {
            "name": "Domain Admins",
            "sam_account_name": "Domain Admins",
            "scope": "Global",
            "category": "Security",
            "admin_count": 1,
            "members": [
                {"sam_account_name": "Administrator", "object_class": "user"},
                {"sam_account_name": "svc_backup", "object_class": "user"},
                {"sam_account_name": "disabled.exadmin", "object_class": "user"},
                {"sam_account_name": users[8]["sam_account_name"], "object_class": "user"},
                {"sam_account_name": "GG_Helpdesk_L2", "object_class": "group"},
            ],
        },
        {
            "name": "Enterprise Admins",
            "sam_account_name": "Enterprise Admins",
            "scope": "Universal",
            "category": "Security",
            "admin_count": 1,
            "members": [
                {"sam_account_name": "Administrator", "object_class": "user"},
                {"sam_account_name": users[8]["sam_account_name"], "object_class": "user"},
                {"sam_account_name": "svc_sqlprod", "object_class": "user"},
            ],
        },
        {
            "name": "DL_Legacy_Unused_Share",
            "sam_account_name": "DL_Legacy_Unused_Share",
            "scope": "DomainLocal",
            "category": "Security",
            "members": [],
        },
    ]

    gpos = [
        {
            "id": "31b2f340-016d-11d2-945f-00c04fb984f9",
            "name": "Default Domain Policy",
            "gpo_status": "AllSettingsEnabled",
            "links": [{"target": "meridian.example", "enabled": True, "enforced": False}],
            "has_settings": True,
        },
        {
            "id": "a1111111-2222-3333-4444-555555555555",
            "name": "GPO-Draft-Firewall-Test",
            "gpo_status": "AllSettingsEnabled",
            "links": [],
            "has_settings": False,
        },
    ]

    return {
        "metadata": {
            "snapshot_version": "1.0",
            "collected_at": iso(ref),
            "collector": "offline_json",
            "domain_dns_root": "meridian.example",
            "domain_dn": "DC=meridian,DC=example",
            "domain_controller": "dc01.meridian.example",
            "domain_functional_level": "Windows2016Domain",
            "forest_functional_level": "Windows2016Forest",
        },
        "password_policy": {
            "min_password_length": 8,
            "complexity_enabled": True,
            "max_password_age_days": 0,
            "min_password_age_days": 0,
            "password_history_count": 12,
            "reversible_encryption": False,
            "lockout_threshold": 0,
            "lockout_duration_minutes": 0,
            "lockout_observation_window_minutes": 0,
        },
        "fine_grained_policies": [],
        "users": users,
        "computers": computers,
        "groups": groups,
        "ous": [],
        "gpos": gpos,
        "security_settings": {
            "laps_schema_present": False,
            "laps_attribute": None,
            "smb_signing_required": False,
            "ldap_server_integrity": 1,
            "lm_compatibility_level": 3,
        },
    }


if __name__ == "__main__":
    out_path = Path(__file__).resolve().parent / "audit_snapshot_demo.json"
    out_path.write_text(json.dumps(build_demo_snapshot(), indent=2), encoding="utf-8")
    print(f"Wrote demo snapshot to {out_path}")
