"""Thread-safe / asyncio-safe in-memory incident repository for Phase 2."""

from __future__ import annotations

import asyncio
from typing import Optional

from sentinel.repositories.base import IncidentRepository
from sentinel.schemas.incident import IncidentAnalysisResult


class InMemoryIncidentRepository(IncidentRepository):
    """In-memory IncidentRepository implementation."""

    def __init__(self) -> None:
        self._store: dict[str, IncidentAnalysisResult] = {}
        self._order: list[str] = []
        self._lock = asyncio.Lock()

    async def save(self, result: IncidentAnalysisResult) -> None:
        async with self._lock:
            if result.incident_id not in self._store:
                self._order.append(result.incident_id)
            self._store[result.incident_id] = result

    async def get(self, incident_id: str) -> Optional[IncidentAnalysisResult]:
        async with self._lock:
            return self._store.get(incident_id)

    async def list_all(self, limit: int = 100) -> list[IncidentAnalysisResult]:
        async with self._lock:
            ids = list(reversed(self._order))[:limit]
            return [self._store[iid] for iid in ids if iid in self._store]
