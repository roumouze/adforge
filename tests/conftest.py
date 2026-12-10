"""Shared pytest fixtures for ADForge test suite."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PYTHON_SRC = REPO_ROOT / "python"
if str(PYTHON_SRC) not in sys.path:
    sys.path.insert(0, str(PYTHON_SRC))


@pytest.fixture(scope="session")
def repo_root() -> Path:
    """Return the ADForge repository root path."""
    return REPO_ROOT


@pytest.fixture(scope="session")
def sample_json_path(repo_root: Path) -> Path:
    """Return the path to samples/deploy_bundle.json."""
    return repo_root / "samples" / "deploy_bundle.json"


@pytest.fixture(scope="session")
def sample_csv_dir(repo_root: Path) -> Path:
    """Return the path to samples/csv directory."""
    return repo_root / "samples" / "csv"
