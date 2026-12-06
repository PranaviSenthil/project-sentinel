"""Standalone headless background monitoring & autonomous orchestration worker process.

Run continuously (24/7 even when browser clients close):
    python -m sentinel.worker
"""

from __future__ import annotations

import asyncio
import logging
import signal
import sys

from sentinel.config import load_settings
from sentinel.database.connection import DatabaseManager
from sentinel.database.repositories import PlatformStore, PostgresIncidentRepository
from sentinel.logging_utils import configure_logging
from sentinel.monitoring.service import ContinuousMonitoringService
from sentinel.notifications.dispatcher import NotificationDispatcher
from sentinel.orchestration.autonomous import AutonomousIncidentEngine
from sentinel.orchestration.jobs import BackgroundJobManager, RealtimeEventBus
from sentinel.recovery.engine import RecoveryExecutionEngine
from sentinel.repositories.memory import InMemoryIncidentRepository
from sentinel.verification.verifier import RecoveryVerificationEngine

logger = logging.getLogger("sentinel.worker")


async def run_worker() -> None:
    settings = load_settings()
    configure_logging(settings.log_level)

    db_manager = DatabaseManager()
    use_pg = db_manager.is_db_configured
    incident_repo = PostgresIncidentRepository(db_manager) if use_pg else InMemoryIncidentRepository()
    store = PlatformStore(db=db_manager if use_pg else None)
    event_bus = RealtimeEventBus()
    job_manager = BackgroundJobManager(store, event_bus)
    notifications = NotificationDispatcher(store=store, bus=event_bus)
    recovery_engine = RecoveryExecutionEngine(store=store, incident_repo=incident_repo)
    verification_engine = RecoveryVerificationEngine(store=store)

    autonomous_engine = AutonomousIncidentEngine(
        settings=settings,
        store=store,
        incident_repo=incident_repo,
        recovery_engine=recovery_engine,
        verification_engine=verification_engine,
        notifications=notifications,
        bus=event_bus,
    )
    monitoring_service = ContinuousMonitoringService(
        settings=settings,
        store=store,
        incident_repo=incident_repo,
        job_manager=job_manager,
        bus=event_bus,
        autonomous_engine=autonomous_engine,
        notifications=notifications,
    )

    if use_pg:
        reconciled = await autonomous_engine.resume_pending_workflows()
        replayed = await store.flush_telemetry_buffer(limit=500)
        logger.info(
            "Worker startup reconciliation complete: workflows_reconciled=%s buffered_replayed=%s",
            reconciled,
            replayed,
        )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    monitoring_service.start()
    logger.info("SENTINEL autonomous monitoring worker running (mode=%s).", settings.inference_mode)

    try:
        while not stop_event.is_set():
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=30.0)
            except asyncio.TimeoutError:
                pass
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        logger.info("Shutting down SENTINEL worker gracefully...")
        await monitoring_service.stop()
        await event_bus.close()
        db_manager.close_pool()


def main() -> None:
    try:
        asyncio.run(run_worker())
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
