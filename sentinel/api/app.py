"""FastAPI application factory for PROJECT SENTINEL."""

from __future__ import annotations

from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from sentinel.api.routes import router
from sentinel.config import SentinelSettings, load_settings
from sentinel.logging_utils import configure_logging
from sentinel.providers.base import IntelligenceProvider
from sentinel.repositories.base import IncidentRepository
from sentinel.repositories.memory import InMemoryIncidentRepository
from sentinel.schemas.incident import ErrorResponse


def create_app(
    settings: Optional[SentinelSettings] = None,
    repository: Optional[IncidentRepository] = None,
    mock_provider_override: Optional[IntelligenceProvider] = None,
    live_provider_override: Optional[IntelligenceProvider] = None,
) -> FastAPI:
    """Create and configure the PROJECT SENTINEL FastAPI application."""
    resolved_settings = settings or load_settings()
    configure_logging(resolved_settings.log_level)

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.app_version,
        description=(
            "Universal, evidence-grounded multi-agent cloud operations and self-healing "
            "intelligence engine powered by Adaption Labs."
        ),
    )

    app.state.settings = resolved_settings
    app.state.repository = repository or InMemoryIncidentRepository()
    app.state.mock_provider_override = mock_provider_override
    app.state.live_provider_override = live_provider_override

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
            details={"errors": exc.errors()},
        )
        return JSONResponse(status_code=422, content=err.model_dump())

    app.include_router(router)
    return app


app = create_app()
