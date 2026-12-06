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
        self._meta: dict[str, dict[str, Optional[str]]] = {}
        self._order: list[str] = []
        self._lock = asyncio.Lock()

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
        async with self._lock:
            eff_controlled = bool(is_controlled_test or result.is_controlled_test)
            eff_trigger_id = trigger_run_id or result.trigger_run_id
            eff_corr_id = test_correlation_id or result.test_correlation_id
            if eff_controlled != result.is_controlled_test or eff_trigger_id != result.trigger_run_id or eff_corr_id != result.test_correlation_id:
                result = result.model_copy(
                    update={
                        "is_controlled_test": eff_controlled,
                        "trigger_run_id": eff_trigger_id,
                        "test_correlation_id": eff_corr_id,
                    }
                )
            if result.incident_id not in self._store:
                self._order.append(result.incident_id)
            self._store[result.incident_id] = result
            self._meta[result.incident_id] = {
                "workspace_id": workspace_id,
                "application_id": application_id,
                "environment": environment,
                "lifecycle_status": lifecycle_status,
                "dedup_key": dedup_key,
                "trigger_run_id": eff_trigger_id,
                "test_correlation_id": eff_corr_id,
            }

    async def get(self, incident_id: str) -> Optional[IncidentAnalysisResult]:
        async with self._lock:
            return self._store.get(incident_id)

    async def list_all(
        self,
        limit: int = 100,
        *,
        workspace_id: Optional[str] = None,
        include_simulated: bool = True,
        include_controlled_tests: bool = True,
    ) -> list[IncidentAnalysisResult]:
        async with self._lock:
            ids = list(reversed(self._order))
            results: list[IncidentAnalysisResult] = []
            for iid in ids:
                rec = self._store.get(iid)
                if rec is None:
                    continue
                if not include_simulated and rec.simulated_telemetry:
                    continue
                if not include_controlled_tests and rec.is_controlled_test:
                    continue
                if workspace_id is not None:
                    rec_ws = self._meta.get(iid, {}).get("workspace_id")
                    if rec_ws is not None and rec_ws != workspace_id:
                        continue
                results.append(rec)
                if len(results) >= limit:
                    break
            return results
