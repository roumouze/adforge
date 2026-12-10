"""Alternative read-only LDAPS collector using ldap3."""

from __future__ import annotations

import ssl
from datetime import datetime, timedelta, timezone
from typing import Any

from adforge.audit.collectors.base import BaseCollector
from adforge.audit.models import (
    ADComputerSnapshot,
    ADGroupMemberSnapshot,
    ADGroupSnapshot,
    ADOUSnapshot,
    ADSnapshot,
    ADUserSnapshot,
    PasswordPolicySnapshot,
    SecuritySettingsSnapshot,
    SnapshotMetadata,
)

# Active Directory userAccountControl bitflags
UAC_ACCOUNTDISABLE = 0x0002
UAC_PASSWD_NOTREQD = 0x0020
UAC_ENCRYPTED_TEXT_PASSWORD_ALLOWED = 0x0080
UAC_DONT_EXPIRE_PASSWD = 0x10000
UAC_TRUSTED_FOR_DELEGATION = 0x80000
UAC_DONT_REQ_PREAUTH = 0x400000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000

# Active Directory groupType bitflags
GROUP_TYPE_SECURITY = 0x80000000
GROUP_TYPE_GLOBAL = 0x00000002
GROUP_TYPE_DOMAIN_LOCAL = 0x00000004
GROUP_TYPE_UNIVERSAL = 0x00000008

FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _filetime_to_dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        raw = int(value)
        if raw <= 0 or raw >= 9223372036854775807:
            return None
        return FILETIME_EPOCH + timedelta(microseconds=raw // 10)
    except (ValueError, TypeError):
        return None


def _neg_interval_to_days(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, timedelta):
        return abs(int(value.total_seconds() // 86400))
    try:
        ticks = abs(int(value))
        return int(ticks // (10_000_000 * 86400))
    except (ValueError, TypeError):
        return 0


def _neg_interval_to_minutes(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, timedelta):
        return abs(int(value.total_seconds() // 60))
    try:
        ticks = abs(int(value))
        return int(ticks // (10_000_000 * 60))
    except (ValueError, TypeError):
        return 0


class LdapCollector(BaseCollector):
    """Read-only Active Directory collector over LDAPS (port 636)."""

    def __init__(
        self,
        server: str,
        domain_dn: str,
        username: str,
        password: str,
        port: int = 636,
        use_ssl: bool = True,
        ca_cert_file: str | None = None,
        validate_cert: bool = True,
    ) -> None:
        self.server_host = server
        self.domain_dn = domain_dn
        self.username = username
        self.password = password
        self.port = port
        self.use_ssl = use_ssl
        self.ca_cert_file = ca_cert_file
        self.validate_cert = validate_cert

    def _connect(self) -> Any:
        try:
            import ldap3
        except ImportError as exc:
            raise RuntimeError(
                "ldap3 is required for the LDAPS collector. Install with `pip install adforge[ldap]`."
            ) from exc

        tls = ldap3.Tls(
            validate=ssl.CERT_REQUIRED if self.validate_cert else ssl.CERT_NONE,
            ca_certs_file=self.ca_cert_file,
        )
        srv = ldap3.Server(
            self.server_host,
            port=self.port,
            use_ssl=self.use_ssl,
            tls=tls,
            get_info=ldap3.ALL,
        )
        conn = ldap3.Connection(
            srv,
            user=self.username,
            password=self.password,
            auto_bind=True,
            read_only=True,
        )
        return conn

    def collect(self) -> ADSnapshot:
        """Query AD objects read-only over LDAPS and normalize into ADSnapshot."""
        conn = self._connect()
        try:
            domain_dns = ".".join(
                part.split("=", 1)[1]
                for part in self.domain_dn.split(",")
                if part.strip().upper().startswith("DC=")
            )
            default_users_parent = f"CN=Users,{self.domain_dn}".lower()

            # Domain password policy
            conn.search(
                search_base=self.domain_dn,
                search_filter="(objectClass=domainDNS)",
                search_scope="BASE",
                attributes=[
                    "minPwdLength",
                    "pwdProperties",
                    "maxPwdAge",
                    "minPwdAge",
                    "pwdHistoryLength",
                    "lockoutThreshold",
                    "lockoutDuration",
                    "lockOutObservationWindow",
                ],
            )
            pw_policy = PasswordPolicySnapshot()
            if conn.entries:
                e = conn.entries[0]
                pwd_props = int(e.pwdProperties.value or 0) if "pwdProperties" in e else 0
                pw_policy = PasswordPolicySnapshot(
                    min_password_length=int(e.minPwdLength.value or 0) if "minPwdLength" in e else 0,
                    complexity_enabled=bool(pwd_props & 0x1),
                    max_password_age_days=_neg_interval_to_days(
                        e.maxPwdAge.value if "maxPwdAge" in e else None
                    ),
                    min_password_age_days=_neg_interval_to_days(
                        e.minPwdAge.value if "minPwdAge" in e else None
                    ),
                    password_history_count=int(e.pwdHistoryLength.value or 0)
                    if "pwdHistoryLength" in e
                    else 0,
                    reversible_encryption=bool(pwd_props & 0x10),
                    lockout_threshold=int(e.lockoutThreshold.value or 0)
                    if "lockoutThreshold" in e
                    else 0,
                    lockout_duration_minutes=_neg_interval_to_minutes(
                        e.lockoutDuration.value if "lockoutDuration" in e else None
                    ),
                    lockout_observation_window_minutes=_neg_interval_to_minutes(
                        e.lockOutObservationWindow.value if "lockOutObservationWindow" in e else None
                    ),
                )

            # Users
            users: list[ADUserSnapshot] = []
            dn_to_sam: dict[str, tuple[str, str]] = {}
            user_entries = conn.extend.standard.paged_search(
                search_base=self.domain_dn,
                search_filter="(&(objectCategory=person)(objectClass=user))",
                attributes=[
                    "sAMAccountName",
                    "displayName",
                    "distinguishedName",
                    "userAccountControl",
                    "lastLogonTimestamp",
                    "pwdLastSet",
                    "servicePrincipalName",
                    "adminCount",
                    "memberOf",
                    "whenCreated",
                    "mail",
                ],
                paged_size=500,
                generator=True,
            )
            for item in user_entries:
                if item.get("type") != "searchResEntry":
                    continue
                attrs = item.get("attributes", {})
                sam = str(attrs.get("sAMAccountName") or "")
                dn = str(attrs.get("distinguishedName") or "")
                if not sam:
                    continue
                dn_to_sam[dn.lower()] = (sam, "user")
                uac = int(attrs.get("userAccountControl") or 0)
                parent_dn = dn.split(",", 1)[1].lower() if "," in dn else ""
                spns = attrs.get("servicePrincipalName") or []
                if isinstance(spns, str):
                    spns = [spns]
                member_of = attrs.get("memberOf") or []
                if isinstance(member_of, str):
                    member_of = [member_of]
                users.append(
                    ADUserSnapshot(
                        sam_account_name=sam,
                        display_name=str(attrs.get("displayName") or sam),
                        distinguished_name=dn,
                        enabled=not bool(uac & UAC_ACCOUNTDISABLE),
                        last_logon_timestamp=_filetime_to_dt(attrs.get("lastLogonTimestamp")),
                        pwd_last_set=_filetime_to_dt(attrs.get("pwdLastSet")),
                        password_never_expires=bool(uac & UAC_DONT_EXPIRE_PASSWD),
                        password_not_required=bool(uac & UAC_PASSWD_NOTREQD),
                        reversible_encryption=bool(uac & UAC_ENCRYPTED_TEXT_PASSWORD_ALLOWED),
                        does_not_require_preauth=bool(uac & UAC_DONT_REQ_PREAUTH),
                        trusted_for_delegation=bool(uac & UAC_TRUSTED_FOR_DELEGATION),
                        trusted_to_auth_for_delegation=bool(
                            uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION
                        ),
                        service_principal_names=list(spns),
                        admin_count=int(attrs.get("adminCount") or 0),
                        member_of=list(member_of),
                        when_created=_filetime_to_dt(attrs.get("whenCreated")),
                        in_default_users_container=(parent_dn == default_users_parent),
                        email=str(attrs.get("mail")) if attrs.get("mail") else None,
                    )
                )

            # Computers
            computers: list[ADComputerSnapshot] = []
            comp_entries = conn.extend.standard.paged_search(
                search_base=self.domain_dn,
                search_filter="(objectClass=computer)",
                attributes=[
                    "sAMAccountName",
                    "dNSHostName",
                    "operatingSystem",
                    "userAccountControl",
                    "lastLogonTimestamp",
                    "distinguishedName",
                    "primaryGroupID",
                ],
                paged_size=500,
                generator=True,
            )
            for item in comp_entries:
                if item.get("type") != "searchResEntry":
                    continue
                attrs = item.get("attributes", {})
                sam = str(attrs.get("sAMAccountName") or "")
                dn = str(attrs.get("distinguishedName") or "")
                uac = int(attrs.get("userAccountControl") or 0)
                computers.append(
                    ADComputerSnapshot(
                        sam_account_name=sam,
                        dns_host_name=str(attrs.get("dNSHostName") or ""),
                        operating_system=str(attrs.get("operatingSystem") or ""),
                        enabled=not bool(uac & UAC_ACCOUNTDISABLE),
                        last_logon_timestamp=_filetime_to_dt(attrs.get("lastLogonTimestamp")),
                        trusted_for_delegation=bool(uac & UAC_TRUSTED_FOR_DELEGATION),
                        trusted_to_auth_for_delegation=bool(
                            uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION
                        ),
                        distinguished_name=dn,
                        is_dc=(int(attrs.get("primaryGroupID") or 0) == 516),
                    )
                )

            # Groups (collect raw first, then map member DNs)
            raw_groups: list[dict[str, Any]] = []
            grp_entries = conn.extend.standard.paged_search(
                search_base=self.domain_dn,
                search_filter="(objectClass=group)",
                attributes=[
                    "name",
                    "sAMAccountName",
                    "groupType",
                    "distinguishedName",
                    "adminCount",
                    "member",
                ],
                paged_size=500,
                generator=True,
            )
            for item in grp_entries:
                if item.get("type") != "searchResEntry":
                    continue
                attrs = item.get("attributes", {})
                sam = str(attrs.get("sAMAccountName") or attrs.get("name") or "")
                dn = str(attrs.get("distinguishedName") or "")
                dn_to_sam[dn.lower()] = (sam, "group")
                raw_groups.append(attrs)

            groups: list[ADGroupSnapshot] = []
            for attrs in raw_groups:
                gtype = int(attrs.get("groupType") or 0)
                scope = "Global"
                if gtype & GROUP_TYPE_DOMAIN_LOCAL:
                    scope = "DomainLocal"
                elif gtype & GROUP_TYPE_UNIVERSAL:
                    scope = "Universal"
                category = "Security" if (gtype & GROUP_TYPE_SECURITY) else "Distribution"
                raw_members = attrs.get("member") or []
                if isinstance(raw_members, str):
                    raw_members = [raw_members]
                members: list[ADGroupMemberSnapshot] = []
                for m_dn in raw_members:
                    m_sam, m_cls = dn_to_sam.get(
                        str(m_dn).lower(), (str(m_dn).split(",")[0].replace("CN=", ""), "unknown")
                    )
                    members.append(
                        ADGroupMemberSnapshot(
                            sam_account_name=m_sam,
                            object_class=m_cls,
                            distinguished_name=str(m_dn),
                        )
                    )
                groups.append(
                    ADGroupSnapshot(
                        name=str(attrs.get("name") or attrs.get("sAMAccountName") or ""),
                        sam_account_name=str(attrs.get("sAMAccountName") or ""),
                        scope=scope,
                        category=category,
                        distinguished_name=str(attrs.get("distinguishedName") or ""),
                        admin_count=int(attrs.get("adminCount") or 0),
                        members=members,
                    )
                )

            # OUs
            ous: list[ADOUSnapshot] = []
            ou_entries = conn.extend.standard.paged_search(
                search_base=self.domain_dn,
                search_filter="(objectClass=organizationalUnit)",
                attributes=["ou", "distinguishedName", "gPLink"],
                paged_size=500,
                generator=True,
            )
            for item in ou_entries:
                if item.get("type") != "searchResEntry":
                    continue
                attrs = item.get("attributes", {})
                gplink = str(attrs.get("gPLink") or "")
                ous.append(
                    ADOUSnapshot(
                        name=str(attrs.get("ou") or ""),
                        distinguished_name=str(attrs.get("distinguishedName") or ""),
                        linked_gpos=[gplink] if gplink else [],
                    )
                )

            # LAPS schema check
            laps_present = False
            laps_attr: str | None = None
            schema_dn = f"CN=Schema,CN=Configuration,{self.domain_dn}"
            conn.search(
                search_base=schema_dn,
                search_filter="(|(lDAPDisplayName=msLAPS-Password)(lDAPDisplayName=ms-Mcs-AdmPwd))",
                attributes=["lDAPDisplayName"],
            )
            if conn.entries:
                laps_present = True
                laps_attr = str(conn.entries[0].lDAPDisplayName.value)

            return ADSnapshot(
                metadata=SnapshotMetadata(
                    collected_at=datetime.now(timezone.utc),
                    collector="ldaps",
                    domain_dns_root=domain_dns,
                    domain_dn=self.domain_dn,
                    domain_controller=self.server_host,
                ),
                password_policy=pw_policy,
                users=users,
                computers=computers,
                groups=groups,
                ous=ous,
                gpos=[],
                security_settings=SecuritySettingsSnapshot(
                    laps_schema_present=laps_present,
                    laps_attribute=laps_attr,
                ),
            )
        finally:
            conn.unbind()
