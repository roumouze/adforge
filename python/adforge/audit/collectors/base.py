"""Base interface for ADForge read-only audit collectors."""

from __future__ import annotations

from abc import ABC, abstractmethod

from adforge.audit.models import ADSnapshot


class BaseCollector(ABC):
    """Abstract base class for Active Directory snapshot collectors."""

    @abstractmethod
    def collect(self) -> ADSnapshot:
        """Collect read-only Active Directory data and return an ADSnapshot."""
