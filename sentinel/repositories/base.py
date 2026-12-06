"""Replaceable storage interface for SENTINEL incident records."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Optional

from sentinel.schemas.incident import IncidentAnalysisResult


class IncidentRepository(ABC):
    """Abstract repository interface (in-memory in tests; PostgreSQL/Supabase in runtime)."""

    @abstractmethod
    async def save(
        self,
        result: IncidentAnalysisResult,
        *,
        workspace_id: Optional[str] = None,
        application_id: Optional[str] = None,
        environment: str = "UNKNOWN",
        lifecycle_status: str = "DETECTED",
        dedup_key: Optional[str] = None,
        trigger_run_id: Optional[str] = None,
        test_correlation_id: Optional[str] = None,
        is_controlled_test: bool = False,
    ) -> None:
        """Persist or update an IncidentAnalysisResult."""

    @abstractmethod
    async def get(self, incident_id: str) -> Optional[IncidentAnalysisResult]:
        """Retrieve an incident analysis by incident_id."""

    @abstractmethod
    async def list_all(
        self,
        limit: int = 100,
        *,
        workspace_id: Optional[str] = None,
        include_simulated: bool = True,
        include_controlled_tests: bool = True,
    ) -> list[IncidentAnalysisResult]:
        """List stored incidents ordered newest-first."""
