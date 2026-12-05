"""Replaceable storage interface for SENTINEL incident records."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional

from sentinel.schemas.incident import IncidentAnalysisResult


class IncidentRepository(ABC):
    """Abstract repository interface (in-memory in Phase 2; PostgreSQL in later phase)."""

    @abstractmethod
    async def save(self, result: IncidentAnalysisResult) -> None:
        """Persist or update an IncidentAnalysisResult."""

    @abstractmethod
    async def get(self, incident_id: str) -> Optional[IncidentAnalysisResult]:
        """Retrieve an incident analysis by incident_id."""

    @abstractmethod
    async def list_all(self, limit: int = 100) -> list[IncidentAnalysisResult]:
        """List stored incidents ordered newest-first."""
