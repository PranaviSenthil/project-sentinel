"""Async background job manager and real-time SSE event bus."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Optional

from sentinel.database.repositories import PlatformStore
from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.schemas.telemetry import NormalizedTelemetry

logger = logging.getLogger("sentinel.jobs")


class RealtimeEventBus:
    """In-process pub/sub event bus powering Server-Sent Events (SSE) for live UI updates."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[Optional[str]]] = set()
        self._closed = False

    async def close(self) -> None:
        """Signal all active SSE subscribers to exit cleanly on shutdown/reload."""
        self._closed = True
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(None)
            except asyncio.QueueFull:
                pass

    async def publish(self, event_type: str, data: dict[str, Any]) -> None:
        if self._closed:
            return
        payload = json.dumps(
            {
                "event": event_type,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "data": data,
            },
            default=str,
        )
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            await q.put(payload)

    async def subscribe(self) -> AsyncIterator[str]:
        if self._closed:
            return
        q: asyncio.Queue[Optional[str]] = asyncio.Queue(maxsize=100)
        self._subscribers.add(q)
        try:
            yield f"data: {json.dumps({'event': 'connected'})}\n\n"
            while not self._closed:
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=10.0)
                    if msg is None:
                        break
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            self._subscribers.discard(q)


class BackgroundJobManager:
    """Tracks asynchronous AI investigation jobs without blocking FastAPI routes."""

    def __init__(self, store: PlatformStore, bus: RealtimeEventBus) -> None:
        self._store = store
        self._bus = bus
        self._tasks: dict[str, asyncio.Task[Any]] = {}

    async def submit_investigation(
        self,
        *,
        workspace_id: Optional[str],
        orchestrator: IncidentOrchestrator,
        telemetry: NormalizedTelemetry,
        application_id: Optional[str] = None,
        dedup_key: Optional[str] = None,
        extra_graph_context: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        job_id = str(uuid.uuid4())
        job_row = await self._store.save_job(
            workspace_id,
            {
                "id": job_id,
                "job_type": "INCIDENT_INVESTIGATION",
                "status": "QUEUED",
                "progress_stage": "QUEUED",
                "progress_detail": f"Queued investigation for {telemetry.service_name}",
                "payload": {"service_id": telemetry.service_id, "resource_id": telemetry.resource_id},
            },
        )
        await self._bus.publish("job.queued", {"job_id": job_id, "service_name": telemetry.service_name})

        async def _runner() -> None:
            started_at = datetime.now(timezone.utc)
            await self._store.save_job(
                workspace_id,
                {
                    "id": job_id,
                    "job_type": "INCIDENT_INVESTIGATION",
                    "status": "RUNNING",
                    "progress_stage": "INVESTIGATING",
                    "progress_detail": "Running Adaption multi-agent pipeline",
                    "started_at": started_at,
                },
            )
            await self._bus.publish("job.running", {"job_id": job_id})
            try:
                result = await orchestrator.analyze(
                    telemetry,
                    workspace_id=workspace_id,
                    application_id=application_id,
                    dedup_key=dedup_key,
                    extra_graph_context=extra_graph_context,
                )
                if workspace_id:
                    await self._store.append_audit_log(
                        workspace_id,
                        {
                            "actor": "sentinel-orchestrator",
                            "actor_role": "system",
                            "action": "INCIDENT_ANALYZED",
                            "target_type": "incident",
                            "target_id": result.incident_id,
                            "outcome": result.pipeline_status,
                            "incident_id": result.incident_id,
                            "correlation_id": result.execution_id,
                            "details": {
                                "incident_type": result.incident_type.value,
                                "simulated": result.simulated_telemetry,
                            },
                        },
                    )
                    if result.incident_detected:
                        await self._store.create_notification(
                            workspace_id,
                            {
                                "incident_id": result.incident_id,
                                "category": "INCIDENT",
                                "severity": result.severity_assessment.severity.value,
                                "title": f"Incident {result.incident_type.value} on {result.service_name}",
                                "message": (
                                    result.detector_output.detection_summary
                                    if result.detector_output
                                    else "Incident detected."
                                ),
                            },
                        )

                await self._store.save_job(
                    workspace_id,
                    {
                        "id": job_id,
                        "job_type": "INCIDENT_INVESTIGATION",
                        "status": "SUCCEEDED",
                        "progress_stage": "COMPLETED",
                        "progress_detail": f"Incident {result.incident_id} ({result.pipeline_status})",
                        "result": result.model_dump(mode="json"),
                        "completed_at": datetime.now(timezone.utc),
                    },
                )
                await self._bus.publish(
                    "incident.completed",
                    {
                        "job_id": job_id,
                        "incident_id": result.incident_id,
                        "incident_type": result.incident_type.value,
                        "pipeline_status": result.pipeline_status,
                    },
                )
            except asyncio.CancelledError:
                await self._store.save_job(
                    workspace_id,
                    {
                        "id": job_id,
                        "job_type": "INCIDENT_INVESTIGATION",
                        "status": "CANCELLED",
                        "progress_stage": "CANCELLED",
                        "completed_at": datetime.now(timezone.utc),
                    },
                )
                raise
            except Exception as exc:
                logger.exception("Background job %s failed", job_id)
                await self._store.save_job(
                    workspace_id,
                    {
                        "id": job_id,
                        "job_type": "INCIDENT_INVESTIGATION",
                        "status": "FAILED",
                        "progress_stage": "FAILED",
                        "error": str(exc),
                        "completed_at": datetime.now(timezone.utc),
                    },
                )
                await self._bus.publish("job.failed", {"job_id": job_id, "error": str(exc)})
            finally:
                self._tasks.pop(job_id, None)

        task = asyncio.create_task(_runner())
        self._tasks[job_id] = task
        return job_row

    async def cancel_job(self, job_id: str) -> bool:
        task = self._tasks.get(job_id)
        if task and not task.done():
            task.cancel()
            return True
        return False
