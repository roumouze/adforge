"""Offline JSON snapshot collector for DC-free demos and CI verification."""

from __future__ import annotations

import json
from pathlib import Path

from adforge.audit.collectors.base import BaseCollector
from adforge.audit.models import ADSnapshot


class OfflineJsonCollector(BaseCollector):
    """Load an ADSnapshot directly from an exported JSON file."""

    def __init__(self, snapshot_path: Path) -> None:
        self.snapshot_path = snapshot_path

    def collect(self) -> ADSnapshot:
        """Read and validate the snapshot JSON file."""
        if not self.snapshot_path.exists():
            raise FileNotFoundError(f"Offline snapshot JSON not found: {self.snapshot_path}")
        raw = json.loads(self.snapshot_path.read_text(encoding="utf-8-sig"))
        return ADSnapshot.model_validate(raw)
