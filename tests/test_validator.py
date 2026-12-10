"""Tests for input loading, JSON Schema validation, Pydantic models, and AGDLP checks."""

from __future__ import annotations

import json
from pathlib import Path

from adforge.validator import validate_input


def test_validate_sample_json_bundle(sample_json_path: Path) -> None:
    res = validate_input(sample_json_path)
    assert res.is_valid is True
    assert res.errors == []
    assert res.bundle is not None
    assert len(res.bundle.ous) == 11
    assert len(res.bundle.groups) == 9
    assert len(res.bundle.users) == 9
    assert len(res.bundle.gpos) == 4
    # Verify topological OU ordering (parents precede children)
    seen: set[str] = set()
    for ou in res.bundle.ous:
        if ou.parent_path:
            assert ou.parent_path in seen
        seen.add(ou.full_path)


def test_validate_sample_csv_directory(sample_csv_dir: Path) -> None:
    res = validate_input(sample_csv_dir)
    assert res.is_valid is True
    assert res.errors == []
    assert res.bundle is not None
    assert len(res.bundle.ous) == 11
    assert len(res.bundle.groups) == 9
    assert len(res.bundle.users) == 9
    assert len(res.bundle.gpos) == 4


def test_validate_rejects_injection_characters(tmp_path: Path) -> None:
    bad_bundle = {
        "schema_version": "1.0",
        "ous": [{"name": "Users;Remove-ADUser", "parent_path": ""}],
        "groups": [],
        "users": [],
        "gpos": [],
    }
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(bad_bundle), encoding="utf-8")
    res = validate_input(p)
    assert res.is_valid is False
    assert any("Schema error" in e or "Validation error" in e for e in res.errors)


def test_validate_detects_missing_parent_ou(tmp_path: Path) -> None:
    bad_bundle = {
        "schema_version": "1.0",
        "ous": [{"name": "IT", "parent_path": "NonExistent"}],
        "groups": [],
        "users": [],
        "gpos": [],
    }
    p = tmp_path / "missing_parent.json"
    p.write_text(json.dumps(bad_bundle), encoding="utf-8")
    res = validate_input(p)
    assert res.is_valid is False
    assert any("missing parent_path" in e for e in res.errors)


def test_validate_agdlp_warning_and_invalid_nesting(tmp_path: Path) -> None:
    bundle = {
        "schema_version": "1.0",
        "ous": [{"name": "Corp", "parent_path": ""}],
        "groups": [
            {
                "name": "DL_Res",
                "scope": "DomainLocal",
                "category": "Security",
                "ou": "Corp",
                "members": ["alice.test"],
            },
            {
                "name": "GG_Role",
                "scope": "Global",
                "category": "Security",
                "ou": "Corp",
                "members": ["DL_Res"],
            },
        ],
        "users": [
            {
                "sam_account_name": "alice.test",
                "given_name": "Alice",
                "surname": "Test",
                "display_name": "Alice Test",
                "ou": "Corp",
            }
        ],
        "gpos": [],
    }
    p = tmp_path / "agdlp.json"
    p.write_text(json.dumps(bundle), encoding="utf-8")
    res = validate_input(p)
    assert res.is_valid is False
    assert any("Invalid AD nesting" in e for e in res.errors)
    assert any("AGDLP warning" in w for w in res.warnings)
