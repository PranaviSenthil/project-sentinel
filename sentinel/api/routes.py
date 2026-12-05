"""FastAPI REST endpoints for PROJECT SENTINEL Phase 2."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status

from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.providers.adaption_labs_future import AdaptionLabsCapabilityMap
from sentinel.providers.adaption_provider import AdaptionProvider
from sentinel.providers.base import IntelligenceProvider, ProviderAuthenticationError
from sentinel.providers.mock_provider import MockIntelligenceProvider
from sentinel.repositories.base import IncidentRepository
from sentinel.scenarios.catalog import DEMO_SCENARIOS
from sentinel.schemas.incident import (
    AnalyzeIncidentRequest,
    IncidentAnalysisResult,
    IncidentSummaryItem,
    IncidentTimelineResponse,
    RunDemoRequest,
)
from sentinel.schemas.taxonomy import ActionId, IncidentType, InferenceMode, RiskDecision

router = APIRouter()


def get_settings(request: Request):
    return request.app.state.settings


def get_repository(request: Request) -> IncidentRepository:
    return request.app.state.repository


def resolve_provider(
    request: Request,
    requested_mode: Optional[InferenceMode],
) -> IntelligenceProvider:
    settings = get_settings(request)
    mode = requested_mode or InferenceMode(settings.inference_mode)
    if mode == InferenceMode.MOCK:
        override = getattr(request.app.state, "mock_provider_override", None)
        return override or MockIntelligenceProvider(model_id=f"mock-{settings.adaption_model}")

    # Live Adaption mode: never silently fall back to mock
    override_live = getattr(request.app.state, "live_provider_override", None)
    if override_live is not None:
        return override_live
    try:
        return AdaptionProvider(settings=settings)
    except ProviderAuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error_code": "ADAPTION_AUTH_UNAVAILABLE",
                "message": str(exc),
                "details": {"inference_mode": "live"},
            },
        ) from exc


@router.get("/health", tags=["System"])
async def health_check(request: Request) -> dict:
    """Service liveness and configuration status (never exposes secrets)."""
    settings = get_settings(request)
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "default_inference_mode": settings.inference_mode,
        "adaption_model": settings.adaption_model,
        "adaption_api_key_configured": settings.adaption_api_key_present,
        "execution_enabled": False,
    }


@router.get("/api/v1/capabilities", tags=["Capabilities"])
async def get_capabilities(request: Request) -> dict:
    """Expose supported incident taxonomy, actions, risk decisions, demo scenarios, and Adaption Labs roadmap."""
    settings = get_settings(request)
    cap_map = AdaptionLabsCapabilityMap()
    return {
        "engine_version": settings.app_version,
        "agents": [
            "detector_agent",
            "hypothesis_agent",
            "validator_agent",
            "planner_agent",
        ],
        "incident_types": [t.value for t in IncidentType],
        "standardized_actions": [a.value for a in ActionId],
        "risk_decisions": [d.value for d in RiskDecision],
        "inference_modes": [m.value for m in InferenceMode],
        "demo_scenarios": [
            {
                "scenario_id": s.scenario_id,
                "title": s.title,
                "expected_incident_type": s.expected_incident_type.value,
                "simulated": s.telemetry.simulated,
            }
            for s in DEMO_SCENARIOS.values()
        ],
        "adaption_labs_integration": {
            "active_model": settings.adaption_model,
            "active_features": list(cap_map.phase2_active_features),
            "planned_phase3_features": list(cap_map.phase3_planned_features),
        },
        "safety_guarantees": {
            "execution_performed": False,
            "ai_only_authorization": False,
            "deterministic_risk_policy": True,
        },
    }


@router.post(
    "/api/v1/incidents/analyze",
    response_model=IncidentAnalysisResult,
    status_code=status.HTTP_200_OK,
    tags=["Incidents"],
)
async def analyze_incident(
    payload: AnalyzeIncidentRequest,
    request: Request,
    repository: IncidentRepository = Depends(get_repository),
) -> IncidentAnalysisResult:
    """Run the 4-agent + deterministic risk policy pipeline on normalized telemetry."""
    settings = get_settings(request)
    provider = resolve_provider(request, payload.inference_mode)
    orchestrator = IncidentOrchestrator(
        settings=settings,
        provider=provider,
        repository=repository,
    )
    return await orchestrator.analyze(payload.telemetry)


@router.get(
    "/api/v1/incidents",
    response_model=list[IncidentSummaryItem],
    tags=["Incidents"],
)
async def list_incidents(
    limit: int = 50,
    repository: IncidentRepository = Depends(get_repository),
) -> list[IncidentSummaryItem]:
    """List analyzed incidents stored in the repository (newest first)."""
    records = await repository.list_all(limit=max(1, min(limit, 500)))
    return [
        IncidentSummaryItem(
            incident_id=r.incident_id,
            execution_id=r.execution_id,
            created_at=r.created_at,
            service_name=r.service_name,
            resource_id=r.resource_id,
            incident_detected=r.incident_detected,
            incident_type=r.incident_type,
            severity=r.severity_assessment.severity,
            validation_status=(
                r.validator_output.validation_status if r.validator_output else None
            ),
            overall_risk_decision=(
                r.risk_policy.overall_decision if r.risk_policy else None
            ),
            pipeline_status=r.pipeline_status,
            inference_mode=r.inference_mode,
            simulated_telemetry=r.simulated_telemetry,
        )
        for r in records
    ]


@router.get(
    "/api/v1/incidents/{incident_id}",
    response_model=IncidentAnalysisResult,
    tags=["Incidents"],
)
async def get_incident(
    incident_id: str,
    repository: IncidentRepository = Depends(get_repository),
) -> IncidentAnalysisResult:
    """Retrieve full structured incident analysis, validation, and risk policy verdict."""
    record = await repository.get(incident_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "INCIDENT_NOT_FOUND",
                "message": f"Incident '{incident_id}' was not found.",
            },
        )
    return record


@router.get(
    "/api/v1/incidents/{incident_id}/timeline",
    response_model=IncidentTimelineResponse,
    tags=["Incidents"],
)
async def get_incident_timeline(
    incident_id: str,
    repository: IncidentRepository = Depends(get_repository),
) -> IncidentTimelineResponse:
    """Retrieve chronological execution timeline and per-agent audit records."""
    record = await repository.get(incident_id)
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "INCIDENT_NOT_FOUND",
                "message": f"Incident '{incident_id}' was not found.",
            },
        )
    return IncidentTimelineResponse(
        incident_id=record.incident_id,
        execution_id=record.execution_id,
        pipeline_status=record.pipeline_status,
        inference_mode=record.inference_mode,
        timeline=record.timeline,
        audit_records=record.audit_records,
    )


@router.post(
    "/api/v1/demo/{scenario_id}",
    response_model=IncidentAnalysisResult,
    status_code=status.HTTP_200_OK,
    tags=["Demo Scenarios"],
)
async def run_demo_scenario(
    scenario_id: str,
    request: Request,
    body: Optional[RunDemoRequest] = None,
    repository: IncidentRepository = Depends(get_repository),
) -> IncidentAnalysisResult:
    """Execute the SENTINEL intelligence pipeline on a named simulated scenario."""
    scenario = DEMO_SCENARIOS.get(scenario_id)
    if scenario is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "error_code": "DEMO_SCENARIO_NOT_FOUND",
                "message": f"Unknown demo scenario '{scenario_id}'.",
                "details": {"available_scenarios": sorted(DEMO_SCENARIOS.keys())},
            },
        )
    settings = get_settings(request)
    requested_mode = body.inference_mode if body else None
    provider = resolve_provider(request, requested_mode)
    orchestrator = IncidentOrchestrator(
        settings=settings,
        provider=provider,
        repository=repository,
    )
    return await orchestrator.analyze(scenario.telemetry)
