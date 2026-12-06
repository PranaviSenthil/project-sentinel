"""FastAPI application factory for PROJECT SENTINEL."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from sentinel.agents.assistant import SentinelOperationalAssistant
from sentinel.api.routes import router as legacy_router
from sentinel.api.routes_ai import router as ai_router
from sentinel.api.routes_ops import router as ops_router
from sentinel.api.routes_platform import router as platform_router
from sentinel.api.routes_triggers import router as triggers_router
from sentinel.auth.security import InMemoryRateLimiter
from sentinel.config import SentinelSettings, load_settings
from sentinel.database.connection import DatabaseManager
from sentinel.database.repositories import PlatformStore, PostgresIncidentRepository
from sentinel.learning.engine import AdaptiveLearningService
from sentinel.logging_utils import configure_logging
from sentinel.monitoring.service import ContinuousMonitoringService
from sentinel.notifications.dispatcher import NotificationDispatcher
from sentinel.orchestration.autonomous import AutonomousIncidentEngine
from sentinel.orchestration.jobs import BackgroundJobManager, RealtimeEventBus
from sentinel.providers.base import IntelligenceProvider
from sentinel.recovery.engine import RecoveryExecutionEngine
from sentinel.repositories.base import IncidentRepository
from sentinel.repositories.memory import InMemoryIncidentRepository
from sentinel.schemas.incident import ErrorResponse
from sentinel.triggers import ControlledFailureFixture, LiveTriggerService
from sentinel.verification.verifier import RecoveryVerificationEngine


def create_app(
    settings: Optional[SentinelSettings] = None,
    repository: Optional[IncidentRepository] = None,
    mock_provider_override: Optional[IntelligenceProvider] = None,
    live_provider_override: Optional[IntelligenceProvider] = None,
    db_manager_override: Optional[DatabaseManager] = None,
    enable_monitoring_loop: Optional[bool] = None,
) -> FastAPI:
    """Create and configure the complete PROJECT SENTINEL FastAPI application."""
    resolved_settings = settings or load_settings()
    configure_logging(resolved_settings.log_level)

    db_manager = db_manager_override or DatabaseManager()
    use_pg_repo = repository is None and db_manager.is_db_configured and (
        os.getenv("PYTEST_CURRENT_TEST") is None
    )
    resolved_repo: IncidentRepository = (
        PostgresIncidentRepository(db_manager)
        if use_pg_repo
        else (repository or InMemoryIncidentRepository())
    )
    platform_store = PlatformStore(db=db_manager if use_pg_repo else None)
    event_bus = RealtimeEventBus()
    job_manager = BackgroundJobManager(platform_store, event_bus)
    notification_dispatcher = NotificationDispatcher(store=platform_store, bus=event_bus)
    recovery_engine = RecoveryExecutionEngine(
        store=platform_store,
        incident_repo=resolved_repo,
    )
    verification_engine = RecoveryVerificationEngine(store=platform_store)
    autonomous_engine = AutonomousIncidentEngine(
        settings=resolved_settings,
        store=platform_store,
        incident_repo=resolved_repo,
        recovery_engine=recovery_engine,
        verification_engine=verification_engine,
        notifications=notification_dispatcher,
        bus=event_bus,
        settings_getter=lambda: app.state.settings,
    )
    autonomous_engine.set_provider_overrides(
        live=live_provider_override,
        mock=mock_provider_override,
    )
    monitoring_service = ContinuousMonitoringService(
        settings=resolved_settings,
        store=platform_store,
        incident_repo=resolved_repo,
        job_manager=job_manager,
        bus=event_bus,
        settings_getter=lambda: app.state.settings,
        autonomous_engine=autonomous_engine,
        notifications=notification_dispatcher,
    )
    learning_service = AdaptiveLearningService(
        store=platform_store,
        incident_repo=resolved_repo,
    )
    assistant = SentinelOperationalAssistant(
        settings=resolved_settings,
        store=platform_store,
        incident_repo=resolved_repo,
    )
    failure_fixture = ControlledFailureFixture()
    trigger_service = LiveTriggerService(
        settings=resolved_settings,
        store=platform_store,
        incident_repo=resolved_repo,
        bus=event_bus,
        fixture=failure_fixture,
        settings_getter=lambda: app.state.settings,
    )
    trigger_service.set_provider_overrides(
        live=live_provider_override,
        mock=mock_provider_override,
    )
    trigger_service.set_autonomous_engine(autonomous_engine)

    should_start_monitor = (
        enable_monitoring_loop
        if enable_monitoring_loop is not None
        else (
            os.getenv("SENTINEL_ENABLE_BACKGROUND_MONITORING", "true").lower() == "true"
            and os.getenv("PYTEST_CURRENT_TEST") is None
        )
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if use_pg_repo:
            await autonomous_engine.resume_pending_workflows()
        if should_start_monitor:
            monitoring_service.start()
        try:
            yield
        finally:
            await trigger_service.shutdown()
            await event_bus.close()
            await monitoring_service.stop()
            db_manager.close_pool()

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        description=(
            "Universal, evidence-grounded multi-agent cloud operations and self-healing "
            "platform powered by Adaption Labs and Supabase."
        ),
        lifespan=lifespan,
    )

    cors_raw = os.getenv(
        "SENTINEL_CORS_ORIGINS",
        "http://127.0.0.1:5173,http://localhost:5173,http://127.0.0.1:4173,http://localhost:4173",
    )
    cors_origins = [o.strip() for o in cors_raw.split(",") if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Workspace-Id"],
    )

    app.state.settings = resolved_settings
    app.state.repository = resolved_repo
    app.state.mock_provider_override = mock_provider_override
    app.state.live_provider_override = live_provider_override
    app.state.db_manager = db_manager
    app.state.platform_store = platform_store
    app.state.event_bus = event_bus
    app.state.job_manager = job_manager
    app.state.notification_dispatcher = notification_dispatcher
    app.state.autonomous_engine = autonomous_engine
    app.state.monitoring_service = monitoring_service
    app.state.recovery_engine = recovery_engine
    app.state.verification_engine = verification_engine
    app.state.learning_service = learning_service
    app.state.assistant = assistant
    app.state.failure_fixture = failure_fixture
    app.state.trigger_service = trigger_service
    app.state.rate_limiter = InMemoryRateLimiter(max_requests=240, window_seconds=60)

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next):
        client_host = request.client.host if request.client else "unknown"
        if request.url.path.startswith("/api/"):
            try:
                app.state.rate_limiter.check(client_host)
            except HTTPException as exc:
                return JSONResponse(
                    status_code=exc.status_code,
                    content={
                        "error_code": "RATE_LIMIT_EXCEEDED",
                        "message": "Rate limit exceeded.",
                    },
                )
        return await call_next(request)

    @app.exception_handler(HTTPException)
    async def http_exception_handler(
        _request: Request, exc: HTTPException
    ) -> JSONResponse:
        if isinstance(exc.detail, dict) and "error_code" in exc.detail:
            err = ErrorResponse(
                error_code=str(exc.detail["error_code"]),
                message=str(exc.detail.get("message", "HTTP error")),
                details=exc.detail.get("details"),
            )
        else:
            err = ErrorResponse(
                error_code=f"HTTP_{exc.status_code}",
                message=str(exc.detail),
            )
        return JSONResponse(status_code=exc.status_code, content=err.model_dump())

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        err = ErrorResponse(
            error_code="VALIDATION_ERROR",
            message="Request payload failed Pydantic schema validation.",
            details={"errors": jsonable_encoder(exc.errors())},
        )
        return JSONResponse(status_code=422, content=err.model_dump())

    app.include_router(legacy_router)
    app.include_router(platform_router)
    app.include_router(ops_router)
    app.include_router(ai_router)
    app.include_router(triggers_router)
    return app


app = create_app()
