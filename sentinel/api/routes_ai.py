"""AI Intelligence, Model Routing, Adaptive Learning, Demo Lab, and Operational Assistant routes."""

from __future__ import annotations

import asyncio
import dataclasses
import os
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status

from sentinel.api.routes import resolve_provider
from sentinel.auth.security import require_role, verify_supabase_token
from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.scenarios.catalog import DEMO_SCENARIOS
from sentinel.schemas.platform import (
    AgentSettingsUpdateRequest,
    AssistantQueryRequest,
    AuthenticatedUser,
    BaselineCompareRequest,
    DatasetCreateRequest,
    FeedbackSubmitRequest,
    RecoveryExecutionMode,
    UserRole,
)
from sentinel.schemas.taxonomy import InferenceMode

router = APIRouter(prefix="/api/v1", tags=["AI & Learning"])


@router.get("/agents/status")
async def get_agents_status(
    request: Request,
    include_simulated: bool = False,
    include_controlled_tests: bool = False,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    settings = request.app.state.settings
    all_ws_incidents = await request.app.state.repository.list_all(
        limit=200, workspace_id=user.workspace_id, include_simulated=True, include_controlled_tests=True
    )
    incidents = [
        i
        for i in all_ws_incidents
        if (include_simulated or not i.simulated_telemetry)
        and (include_controlled_tests or not i.is_controlled_test)
    ]
    stats: dict[str, dict[str, Any]] = {
        name: {
            "agent_name": name,
            "configured_model": settings.agent_inference.model_for(name, settings.adaption_model),
            "reasoning_effort": settings.agent_inference.reasoning_effort_for(name),
            "invocations": 0,
            "live_adaption_calls": 0,
            "succeeded": 0,
            "failed": 0,
            "skipped": 0,
            "avg_duration_ms": None,
            "total_tokens": 0,
            "durations": [],
        }
        for name in ("detector_agent", "hypothesis_agent", "validator_agent", "planner_agent")
    }
    recent_invocations: list[dict[str, Any]] = []

    for inc in incidents:
        for rec in inc.audit_records:
            bucket = stats.get(rec.agent_name.value)
            if not bucket:
                continue
            if rec.status.value == "SKIPPED":
                bucket["skipped"] += 1
                continue
            calls = max(1, rec.api_call_count or 1)
            bucket["invocations"] += calls
            if rec.inference_mode == InferenceMode.LIVE_ADAPTION:
                bucket["live_adaption_calls"] += calls
            if rec.status.value == "SUCCEEDED":
                bucket["succeeded"] += 1
            else:
                bucket["failed"] += 1
            bucket["durations"].append(rec.duration_ms)
            toks = (
                rec.token_usage.total_tokens
                if (rec.token_usage and rec.token_usage.total_tokens is not None)
                else 0
            )
            bucket["total_tokens"] += toks
            if len(recent_invocations) < 25:
                recent_invocations.append(
                    {
                        "incident_id": rec.incident_id,
                        "agent_name": rec.agent_name.value,
                        "model_id": rec.model_id,
                        "inference_mode": rec.inference_mode.value,
                        "status": rec.status.value,
                        "validation_outcome": rec.validation_outcome.value if rec.validation_outcome else None,
                        "duration_ms": rec.duration_ms,
                        "input_tokens": rec.token_usage.input_tokens if rec.token_usage else None,
                        "output_tokens": rec.token_usage.output_tokens if rec.token_usage else None,
                        "total_tokens": toks,
                        "provider_request_id": rec.provider_request_id,
                        "provider_status": rec.provider_status,
                        "simulated": inc.simulated_telemetry,
                        "is_controlled_test": inc.is_controlled_test,
                        "trigger_run_id": inc.trigger_run_id,
                        "error": rec.error,
                        "started_at": rec.started_at.isoformat(),
                    }
                )

    for bucket in stats.values():
        durs = bucket.pop("durations")
        bucket["avg_duration_ms"] = round(sum(durs) / len(durs), 1) if durs else None

    return {
        "inference_mode": settings.inference_mode,
        "default_model": settings.adaption_model,
        "adaption_api_key_configured": settings.adaption_api_key_present,
        "use_chat_completions": settings.agent_inference.use_chat_completions,
        "include_simulated": include_simulated,
        "include_controlled_tests": include_controlled_tests,
        "live_incident_count": sum(1 for i in all_ws_incidents if not i.simulated_telemetry and not i.is_controlled_test),
        "controlled_test_incident_count": sum(1 for i in all_ws_incidents if i.is_controlled_test),
        "simulated_incident_count": sum(1 for i in all_ws_incidents if i.simulated_telemetry),
        "agents": list(stats.values()),
        "recent_invocations": recent_invocations,
    }


@router.get("/settings/inference")
async def get_inference_settings(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    s = request.app.state.settings
    return {
        "inference_mode": s.inference_mode,
        "default_model": s.adaption_model,
        "use_chat_completions": s.agent_inference.use_chat_completions,
        "enforce_json_object_format": s.agent_inference.enforce_json_object_format,
        "detector_model": s.agent_inference.detector_model,
        "hypothesis_model": s.agent_inference.hypothesis_model,
        "validator_model": s.agent_inference.validator_model,
        "planner_model": s.agent_inference.planner_model,
        "detector_reasoning_effort": s.agent_inference.detector_reasoning_effort,
        "hypothesis_reasoning_effort": s.agent_inference.hypothesis_reasoning_effort,
        "validator_reasoning_effort": s.agent_inference.validator_reasoning_effort,
        "planner_reasoning_effort": s.agent_inference.planner_reasoning_effort,
    }


@router.patch("/settings/inference")
async def update_inference_settings(
    body: AgentSettingsUpdateRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
) -> dict[str, Any]:
    s = request.app.state.settings
    ai = s.agent_inference
    new_ai = dataclasses.replace(
        ai,
        detector_model=body.detector_model or ai.detector_model,
        hypothesis_model=body.hypothesis_model or ai.hypothesis_model,
        validator_model=body.validator_model or ai.validator_model,
        planner_model=body.planner_model or ai.planner_model,
        detector_reasoning_effort=body.detector_reasoning_effort or ai.detector_reasoning_effort,
        hypothesis_reasoning_effort=body.hypothesis_reasoning_effort or ai.hypothesis_reasoning_effort,
        validator_reasoning_effort=body.validator_reasoning_effort or ai.validator_reasoning_effort,
        planner_reasoning_effort=body.planner_reasoning_effort or ai.planner_reasoning_effort,
    )
    request.app.state.settings = dataclasses.replace(
        s,
        inference_mode=body.inference_mode or s.inference_mode,
        agent_inference=new_ai,
    )
    await request.app.state.platform_store.append_audit_log(
        user.workspace_id,
        {
            "actor": user.email,
            "actor_role": user.role.value,
            "action": "MODEL_CONFIGURATION_UPDATED",
            "target_type": "settings",
            "target_id": user.workspace_id,
            "outcome": "UPDATED",
            "details": body.model_dump(exclude_none=True),
        },
    )
    return await get_inference_settings(request, user)


@router.get("/adaption/models")
async def list_adaption_models(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    api_key = os.getenv("ADAPTION_API_KEY", "").strip()
    if not api_key:
        return {"available": False, "models": [], "message": "ADAPTION_API_KEY not set"}
    try:
        from adaption import Adaption

        models = await asyncio.to_thread(
            lambda: [
                {"id": m.id, "owned_by": m.owned_by, "display_name": m.display_name}
                for m in Adaption(api_key=api_key, timeout=15.0).models.list(type="hosted").data
            ]
        )
        return {"available": True, "models": models}
    except Exception as exc:
        return {"available": False, "models": [], "message": str(exc)[:180]}


# --- Adaptive Learning ---
@router.get("/learning/capabilities")
async def learning_capabilities(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    return await asyncio.to_thread(
        request.app.state.learning_service.get_adaption_sdk_capabilities
    )


@router.get("/learning/datasets")
async def list_datasets(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_datasets(user.workspace_id)


@router.post("/learning/datasets", status_code=status.HTTP_201_CREATED)
async def create_dataset(
    body: DatasetCreateRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    return await request.app.state.learning_service.curate_dataset(
        workspace_id=user.workspace_id,
        name=body.name,
        description=body.description,
        source_type=body.source_type,
        incident_ids=body.incident_ids,
        include_synthetic_scenarios=body.include_synthetic_scenarios,
    )


@router.post("/learning/datasets/{dataset_id}/upload-adaption")
async def upload_dataset_to_adaption(
    dataset_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    try:
        return await request.app.state.learning_service.upload_dataset_to_adaption(
            user.workspace_id, dataset_id, user.email
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail={"error_code": "DATASET_INVALID", "message": str(exc)}) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail={"error_code": "ADAPTION_UPLOAD_FAILED", "message": str(exc)}) from exc


@router.post("/learning/evaluate", status_code=status.HTTP_201_CREATED)
async def run_baseline_comparison(
    body: BaselineCompareRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    return await request.app.state.learning_service.run_baseline_comparison(
        workspace_id=user.workspace_id,
        actor=user.email,
        settings=request.app.state.settings,
        baseline_model=body.baseline_model,
        candidate_model=body.candidate_model,
        inference_mode=body.inference_mode,
        scenario_ids=body.scenario_ids,
    )


@router.get("/learning/records")
async def list_learning_records(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_learning_records(user.workspace_id)


@router.get("/learning/metrics")
async def get_learning_metrics(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    return await request.app.state.learning_service.compute_learning_metrics(user.workspace_id)


@router.post("/learning/feedback", status_code=status.HTTP_201_CREATED)
async def submit_learning_feedback(
    body: FeedbackSubmitRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR, UserRole.APPROVER)),
) -> dict[str, Any]:
    return await request.app.state.learning_service.submit_feedback(
        workspace_id=user.workspace_id,
        submitted_by=user.email,
        incident_id=body.incident_id,
        confirmed_root_cause=body.confirmed_root_cause,
        effective_action_id=body.effective_action_id,
        recovery_effective=body.recovery_effective,
        notes=body.notes,
    )


@router.get("/learning/evaluations")
async def list_evaluation_runs(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_evaluation_runs(user.workspace_id)


# --- Demo Lab ---
@router.get("/demo/scenarios")
async def list_demo_scenarios() -> list[dict[str, Any]]:
    return [
        {
            "scenario_id": s.scenario_id,
            "title": s.title,
            "description": s.description,
            "service_name": s.telemetry.service_name,
            "service_domain": s.telemetry.service_domain,
            "provider": s.telemetry.provider.value,
            "environment": s.telemetry.environment.value,
            "expected_incident_type": s.expected_incident_type.value,
            "expected_policy_decisions": [p.value for p in s.expected_policy_decisions],
            "simulated": s.telemetry.simulated,
        }
        for s in DEMO_SCENARIOS.values()
    ]


@router.post("/demo/{scenario_id}/simulate-full")
async def simulate_full_demo_workflow(
    scenario_id: str,
    request: Request,
    inference_mode: Optional[InferenceMode] = None,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    """Run full simulated pipeline + simulated recovery/verification (zero real infra mutated)."""
    scenario = DEMO_SCENARIOS.get(scenario_id)
    if scenario is None:
        raise HTTPException(status_code=404, detail={"error_code": "DEMO_SCENARIO_NOT_FOUND", "message": "Unknown scenario."})
    settings = request.app.state.settings
    provider = resolve_provider(request, inference_mode)
    orchestrator = IncidentOrchestrator(
        settings=settings,
        provider=provider,
        repository=request.app.state.repository,
    )
    analysis = await orchestrator.analyze(
        scenario.telemetry,
        workspace_id=user.workspace_id,
    )

    simulated_recovery = None
    simulated_verification = None
    if (
        analysis.incident_detected
        and analysis.planner_output
        and analysis.planner_output.proposed_actions
        and analysis.risk_policy
        and analysis.risk_policy.overall_decision.value in {"ELIGIBLE_FOR_AUTO_EXECUTION", "HUMAN_APPROVAL_REQUIRED"}
    ):
        action = next(
            (a for a in analysis.planner_output.proposed_actions if not a.is_read_only_diagnostic),
            analysis.planner_output.proposed_actions[0],
        )
        simulated_recovery = await request.app.state.recovery_engine.execute_action(
            workspace_id=user.workspace_id,
            actor=f"demo-lab ({user.email})",
            incident_id=analysis.incident_id,
            proposal_id=action.proposal_id,
            action_id=action.action_id.value,
            target_resource_id=action.target_resource_id,
            mode=RecoveryExecutionMode.SIMULATED,
        )
        if simulated_recovery.get("status") == "RECOVERED":
            simulated_verification = await request.app.state.verification_engine.verify_execution(
                workspace_id=user.workspace_id,
                recovery_execution=simulated_recovery,
            )

    return {
        "simulated_telemetry": True,
        "simulated_recovery": simulated_recovery,
        "simulated_verification": simulated_verification,
        "analysis": analysis.model_dump(mode="json"),
    }


# --- Natural-Language Operational Assistant ---
@router.post("/assistant/query")
async def query_assistant(
    body: AssistantQueryRequest,
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    return await request.app.state.assistant.answer_question(
        workspace_id=user.workspace_id,
        question=body.question,
        application_id=body.application_id,
    )
