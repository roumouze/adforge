"""Primary collector invoking read-only PowerShell Export-ADForgeSnapshot."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from adforge.audit.collectors.base import BaseCollector
from adforge.audit.models import ADSnapshot
from adforge.config import ADForgeConfig
from adforge.orchestrator import PowerShellOrchestrator


class PowerShellExportCollector(BaseCollector):
    """Collect AD snapshot by executing Export-ADForgeSnapshot via PowerShell."""

    def __init__(
        self,
        config: ADForgeConfig,
        server: str | None = None,
        save_snapshot_path: Path | None = None,
        orchestrator: PowerShellOrchestrator | None = None,
    ) -> None:
        self.config = config
        self.server = server
        self.save_snapshot_path = save_snapshot_path
        self.orchestrator = orchestrator or PowerShellOrchestrator(config=config)

    def collect(self) -> ADSnapshot:
        """Export AD state via read-only PowerShell cmdlets and parse into ADSnapshot."""
        if self.save_snapshot_path is not None:
            self.save_snapshot_path.parent.mkdir(parents=True, exist_ok=True)
            out_path = self.orchestrator.export_snapshot(
                output_path=self.save_snapshot_path, server=self.server
            )
            raw = json.loads(out_path.read_text(encoding="utf-8-sig"))
            return ADSnapshot.model_validate(raw)

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            self.orchestrator.export_snapshot(output_path=tmp_path, server=self.server)
            raw = json.loads(tmp_path.read_text(encoding="utf-8-sig"))
            return ADSnapshot.model_validate(raw)
        finally:
            if tmp_path.exists():
                tmp_path.unlink()
