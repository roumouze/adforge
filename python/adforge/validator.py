"""Input loader and multi-layer validator (JSON Schema + Pydantic + AGDLP/Referential)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from pydantic import ValidationError
from referencing import Registry, Resource

from adforge.config import get_repo_root
from adforge.models import DeployBundle, ValidationResult


def _parse_bool(raw: str | None, default: bool = True) -> bool:
    if raw is None or raw.strip() == "":
        return default
    norm = raw.strip().lower()
    if norm in {"true", "1", "yes", "y"}:
        return True
    if norm in {"false", "0", "no", "n"}:
        return False
    raise ValueError(f"Invalid boolean value: {raw!r}")


def _parse_list(raw: str | None) -> list[str]:
    if not raw or not raw.strip():
        return []
    return [item.strip() for item in raw.split(";") if item.strip()]


def _load_csv_directory(directory: Path) -> dict[str, Any]:
    """Load ous.csv, users.csv, groups.csv, and optional gpos.csv into a bundle dict."""
    ous_file = directory / "ous.csv"
    users_file = directory / "users.csv"
    groups_file = directory / "groups.csv"
    gpos_file = directory / "gpos.csv"

    ous: list[dict[str, Any]] = []
    if ous_file.exists():
        with ous_file.open(encoding="utf-8-sig", newline="") as fh:
            for row in csv.DictReader(fh):
                ous.append(
                    {
                        "name": (row.get("name") or "").strip(),
                        "parent_path": (row.get("parent_path") or "").strip(),
                        "description": (row.get("description") or "").strip(),
                        "protect_from_accidental_deletion": _parse_bool(
                            row.get("protect_from_accidental_deletion"), True
                        ),
                    }
                )

    users: list[dict[str, Any]] = []
    if users_file.exists():
        with users_file.open(encoding="utf-8-sig", newline="") as fh:
            for row in csv.DictReader(fh):
                users.append(
                    {
                        "sam_account_name": (row.get("sam_account_name") or "").strip(),
                        "given_name": (row.get("given_name") or "").strip(),
                        "surname": (row.get("surname") or "").strip(),
                        "display_name": (row.get("display_name") or "").strip(),
                        "upn": (row.get("upn") or "").strip() or None,
                        "email": (row.get("email") or "").strip() or None,
                        "department": (row.get("department") or "").strip() or None,
                        "title": (row.get("title") or "").strip() or None,
                        "manager": (row.get("manager") or "").strip() or None,
                        "ou": (row.get("ou") or "").strip(),
                        "groups": _parse_list(row.get("groups")),
                        "enabled": _parse_bool(row.get("enabled"), True),
                        "must_change_password_at_logon": _parse_bool(
                            row.get("must_change_password_at_logon"), True
                        ),
                        "account_expires": (row.get("account_expires") or "").strip() or None,
                    }
                )

    groups: list[dict[str, Any]] = []
    if groups_file.exists():
        with groups_file.open(encoding="utf-8-sig", newline="") as fh:
            for row in csv.DictReader(fh):
                groups.append(
                    {
                        "name": (row.get("name") or "").strip(),
                        "scope": (row.get("scope") or "").strip(),
                        "category": (row.get("category") or "Security").strip(),
                        "ou": (row.get("ou") or "").strip(),
                        "members": _parse_list(row.get("members")),
                        "description": (row.get("description") or "").strip(),
                        "agdlp_role": (row.get("agdlp_role") or "").strip() or None,
                    }
                )

    gpos: list[dict[str, Any]] = []
    if gpos_file.exists():
        with gpos_file.open(encoding="utf-8-sig", newline="") as fh:
            for row in csv.DictReader(fh):
                settings_raw = (row.get("settings_json") or "").strip()
                settings_obj = json.loads(settings_raw) if settings_raw else {}
                backup_raw = (row.get("backup_import_json") or "").strip()
                backup_obj = json.loads(backup_raw) if backup_raw else None
                link_order_raw = (row.get("link_order") or "1").strip()
                gpos.append(
                    {
                        "name": (row.get("name") or "").strip(),
                        "comment": (row.get("comment") or "").strip() or None,
                        "linked_ous": _parse_list(row.get("linked_ous")),
                        "link_order": int(link_order_raw),
                        "enforced": _parse_bool(row.get("enforced"), False),
                        "security_filtering": _parse_list(row.get("security_filtering"))
                        or ["Authenticated Users"],
                        "backup_import": backup_obj,
                        "settings": settings_obj,
                    }
                )

    return {
        "schema_version": "1.0",
        "ous": ous,
        "groups": groups,
        "users": users,
        "gpos": gpos,
    }


def _build_schema_validator(schemas_dir: Path) -> Draft202012Validator:
    """Load JSON Schemas with local $ref registry."""
    resources: list[tuple[str, Resource[Any]]] = []
    root_schema: dict[str, Any] | None = None
    for schema_file in schemas_dir.glob("*.schema.json"):
        data = json.loads(schema_file.read_text(encoding="utf-8"))
        schema_id = data.get("$id", schema_file.name)
        resource = Resource.from_contents(data)
        resources.append((schema_id, resource))
        resources.append((schema_file.name, resource))
        if schema_file.name == "deploy_bundle.schema.json":
            root_schema = data

    if root_schema is None:
        raise FileNotFoundError(f"deploy_bundle.schema.json not found in {schemas_dir}")

    registry: Registry[Any] = Registry().with_resources(resources)
    return Draft202012Validator(root_schema, registry=registry)


def validate_input(input_path: Path, schemas_dir: Path | None = None) -> ValidationResult:
    """Load, schema-validate, model-validate, and cross-check an ADForge deployment input."""
    errors: list[str] = []
    warnings: list[str] = []

    if not input_path.exists():
        return ValidationResult(is_valid=False, errors=[f"Input path not found: {input_path}"])

    try:
        if input_path.is_dir():
            if not any(
                (input_path / fname).exists()
                for fname in ("ous.csv", "users.csv", "groups.csv", "gpos.csv")
            ):
                return ValidationResult(
                    is_valid=False,
                    errors=[
                        f"Directory {input_path} contains none of ous.csv, users.csv, groups.csv, gpos.csv"
                    ],
                )
            raw_data = _load_csv_directory(input_path)
        elif input_path.suffix.lower() == ".json":
            raw_data = json.loads(input_path.read_text(encoding="utf-8"))
        else:
            return ValidationResult(
                is_valid=False,
                errors=[f"Unsupported input format {input_path.suffix!r}; pass a .json bundle or CSV directory."],
            )
    except Exception as exc:
        return ValidationResult(is_valid=False, errors=[f"Failed to parse input: {exc}"])

    # Layer 1: JSON Schema validation
    resolved_schemas = schemas_dir or (get_repo_root() / "config" / "schemas")
    try:
        schema_validator = _build_schema_validator(resolved_schemas)
        for err in sorted(schema_validator.iter_errors(raw_data), key=lambda e: list(e.path)):
            loc = ".".join(str(p) for p in err.path) or "<root>"
            errors.append(f"Schema error at {loc}: {err.message}")
    except Exception as exc:
        errors.append(f"Schema loader error: {exc}")

    if errors:
        return ValidationResult(is_valid=False, errors=errors, warnings=warnings)

    # Layer 2: Pydantic validation
    try:
        bundle = DeployBundle.model_validate(raw_data)
    except ValidationError as exc:
        for item in exc.errors():
            loc = ".".join(str(x) for x in item["loc"])
            errors.append(f"Validation error at {loc}: {item['msg']}")
        return ValidationResult(is_valid=False, errors=errors, warnings=warnings)

    # Layer 3: Cross-object referential integrity & AGDLP checks
    ou_paths: set[str] = set()
    for ou in bundle.ous:
        fp = ou.full_path
        if fp in ou_paths:
            errors.append(f"Duplicate OU path: {fp!r}")
        ou_paths.add(fp)

    for ou in bundle.ous:
        if ou.parent_path and ou.parent_path not in ou_paths:
            errors.append(
                f"OU {ou.name!r} references missing parent_path {ou.parent_path!r}"
            )

    user_sams: set[str] = set()
    for user in bundle.users:
        if user.sam_account_name in user_sams:
            errors.append(f"Duplicate user sam_account_name: {user.sam_account_name!r}")
        user_sams.add(user.sam_account_name)
        if ou_paths and user.ou not in ou_paths:
            errors.append(f"User {user.sam_account_name!r} references undeclared OU {user.ou!r}")

    for user in bundle.users:
        if user.manager and user.manager not in user_sams:
            warnings.append(
                f"User {user.sam_account_name!r} manager {user.manager!r} is not in bundle (must pre-exist in AD)."
            )

    group_map = {}
    for grp in bundle.groups:
        if grp.name in group_map:
            errors.append(f"Duplicate group name: {grp.name!r}")
        group_map[grp.name] = grp
        if ou_paths and grp.ou not in ou_paths:
            errors.append(f"Group {grp.name!r} references undeclared OU {grp.ou!r}")

    # Synchronize user.groups into group.members view for AGDLP validation
    for user in bundle.users:
        for gname in user.groups:
            if gname not in group_map:
                warnings.append(
                    f"User {user.sam_account_name!r} references group {gname!r} not declared in bundle."
                )
            elif user.sam_account_name not in group_map[gname].members:
                group_map[gname].members.append(user.sam_account_name)

    for grp in bundle.groups:
        for member in grp.members:
            if grp.scope == "DomainLocal" and member in user_sams:
                warnings.append(
                    f"AGDLP warning: User {member!r} directly in DomainLocal group {grp.name!r}; prefer Accounts -> Global -> DomainLocal."
                )
            if grp.scope == "Global" and member in group_map:
                nested = group_map[member]
                if nested.scope == "DomainLocal":
                    errors.append(
                        f"Invalid AD nesting: DomainLocal group {member!r} cannot be nested into Global group {grp.name!r}."
                    )
            if member not in user_sams and member not in group_map:
                warnings.append(
                    f"Group {grp.name!r} member {member!r} is not declared in bundle (must pre-exist in AD)."
                )

    for gpo in bundle.gpos:
        for linked in gpo.linked_ous:
            if linked != "__DOMAIN_ROOT__" and ou_paths and linked not in ou_paths:
                errors.append(f"GPO {gpo.name!r} links to undeclared OU {linked!r}")

    # Topologically sort OUs so parents always precede children
    bundle.ous.sort(key=lambda o: (o.depth, o.full_path))

    return ValidationResult(
        is_valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        bundle=bundle if len(errors) == 0 else None,
    )
