"""Operations routes: Async jobs, Incident lifecycle, Policies, Approvals, Recovery, Verification, Audit, Analytics."""

from __future__ import annotations

import os
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status

from sentinel.api.routes import resolve_provider
from sentinel.auth.security import require_role, verify_supabase_token
from sentinel.notifications.dispatcher import NotificationDispatcher
from sentinel.recovery.engine import get_recovery_catalog
from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.schemas.incident import AnalyzeIncidentRequest
from sentinel.schemas.platform import (
    ApprovalDecisionRequest,
    AuthenticatedUser,
    AutomationPolicyCreate,
    IncidentAcknowledgeRequest,
    IncidentLifecycleUpdateRequest,
    RecoveryExecuteRequest,
    UserRole,
)

router = APIRouter(prefix="/api/v1", tags=["Operations"])


# --- Async AI Investigations & Background Jobs ---
@router.post("/incidents/analyze/async", status_code=status.HTTP_202_ACCEPTED)
async def analyze_incident_async(
    payload: AnalyzeIncidentRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    settings = request.app.state.settings
    provider = resolve_provider(request, payload.inference_mode)
    orchestrator = IncidentOrchestrator(
        settings=settings,
        provider=provider,
        repository=request.app.state.repository,
    )
    return await request.app.state.job_manager.submit_investigation(
        workspace_id=user.workspace_id,
        orchestrator=orchestrator,
        telemetry=payload.telemetry,
    )


@router.get("/jobs")
async def list_jobs(
    request: Request,
    limit: int = 50,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_jobs(
        user.workspace_id, limit=max(1, min(limit, 200))
    )


@router.get("/jobs/{job_id}")
async def get_job_status(
    job_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    job = await request.app.state.platform_store.get_job(user.workspace_id, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail={"error_code": "JOB_NOT_FOUND", "message": "Job not found."})
    return job


@router.post("/jobs/{job_id}/cancel")
async def cancel_job(
    job_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    cancelled = await request.app.state.job_manager.cancel_job(job_id)
    return {"job_id": job_id, "cancelled": cancelled}


# --- Incident Lifecycle ---
@router.post("/incidents/{incident_id}/acknowledge")
async def acknowledge_incident(
    incident_id: str,
    body: IncidentAcknowledgeRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR, UserRole.APPROVER)),
) -> dict[str, Any]:
    store = request.app.state.platform_store
    updated = await store.update_incident_lifecycle(
        incident_id,
        assigned_to=body.assigned_to or user.email,
        acknowledged_by=user.email,
        operator_notes=body.note,
    )
    await store.append_audit_log(
        user.workspace_id,
        {
            "actor": user.email,
            "actor_role": user.role.value,
            "action": "INCIDENT_ACKNOWLEDGED",
            "target_type": "incident",
            "target_id": incident_id,
            "outcome": "ACKNOWLEDGED",
            "incident_id": incident_id,
        },
    )
    return updated


@router.patch("/incidents/{incident_id}/lifecycle")
async def update_incident_lifecycle(
    incident_id: str,
    body: IncidentLifecycleUpdateRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR, UserRole.APPROVER)),
) -> dict[str, Any]:
    store = request.app.state.platform_store
    updated = await store.update_incident_lifecycle(
        incident_id,
        lifecycle_status=body.lifecycle_status.value,
        operator_notes=body.note,
        resolution_summary=body.resolution_summary,
    )
    await store.append_audit_log(
        user.workspace_id,
        {
            "actor": user.email,
            "actor_role": user.role.value,
            "action": "INCIDENT_LIFECYCLE_UPDATED",
            "target_type": "incident",
            "target_id": incident_id,
            "outcome": body.lifecycle_status.value,
            "incident_id": incident_id,
        },
    )
    return updated


@router.post("/incidents/{incident_id}/ai-resolve")
@router.post("/incidents/{incident_id}/start-automation")
async def ai_resolve_incident_endpoint(
    incident_id: str,
    request: Request,
    sf_session_cookie: Optional[str] = None,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    inc = await request.app.state.repository.get(incident_id)
    if inc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "INCIDENT_NOT_FOUND", "message": f"Incident '{incident_id}' not found."},
        )
    if inc.trigger_run_id and getattr(request.app.state, "trigger_service", None) is not None:
        try:
            return await request.app.state.trigger_service.start_automation_for_run(
                workspace_id=user.workspace_id,
                user=user,
                run_id=inc.trigger_run_id,
                rerun_agents=False,
                sf_session_cookie=sf_session_cookie,
            )
        except LookupError:
            pass
        except PermissionError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"error_code": "AI_RESOLVE_BLOCKED", "message": str(exc)},
            ) from exc
        except RuntimeError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"error_code": "AI_RESOLVE_FAILED", "message": str(exc)},
            ) from exc

    engine = getattr(request.app.state, "autonomous_engine", None)
    if engine is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error_code": "AUTONOMOUS_ENGINE_UNAVAILABLE", "message": "Autonomous engine not initialized."},
        )
    try:
        return await engine.ai_resolve_incident(
            workspace_id=user.workspace_id,
            incident_id=incident_id,
            actor=user.email,
            sf_session_cookie=sf_session_cookie,
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "INCIDENT_NOT_FOUND", "message": str(exc)},
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error_code": "AI_RESOLVE_BLOCKED", "message": str(exc)},
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error_code": "AI_RESOLVE_FAILED", "message": str(exc)},
        ) from exc


# --- Automation Policies ---
@router.get("/policies")
async def list_policies(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_policies(user.workspace_id)


@router.post("/policies", status_code=status.HTTP_201_CREATED)
async def create_policy(
    body: AutomationPolicyCreate,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
) -> dict[str, Any]:
    store = request.app.state.platform_store
    pol = await store.create_policy(user.workspace_id, body.model_dump())
    await store.append_audit_log(
        user.workspace_id,
        {
            "actor": user.email,
            "actor_role": user.role.value,
            "action": "POLICY_CREATED",
            "target_type": "policy",
            "target_id": pol["id"],
            "outcome": "SUCCEEDED",
            "details": {"name": body.name, "live_execution_enabled": body.live_execution_enabled},
        },
    )
    return pol


# --- Approvals ---
@router.get("/approvals")
async def list_approvals(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_approvals(user.workspace_id)


@router.post("/approvals/request/{incident_id}", status_code=status.HTTP_201_CREATED)
async def request_approval_for_incident(
    incident_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    inc = await request.app.state.repository.get(incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail={"error_code": "INCIDENT_NOT_FOUND", "message": "Incident not found."})
    action = None
    if inc.planner_output and inc.planner_output.proposed_actions:
        action = next(
            (a for a in inc.planner_output.proposed_actions if not a.is_read_only_diagnostic),
            inc.planner_output.proposed_actions[0],
        )
    if action is None:
        raise HTTPException(status_code=400, detail={"error_code": "NO_PROPOSED_ACTION", "message": "Incident has no proposed actions."})

    req_row = await request.app.state.platform_store.create_approval_request(
        user.workspace_id,
        {
            "incident_id": incident_id,
            "proposal_id": action.proposal_id,
            "action_id": action.action_id.value,
            "target_resource_id": action.target_resource_id,
            "environment": "PRODUCTION",
            "risk_decision": inc.risk_policy.overall_decision.value if inc.risk_policy else "HUMAN_APPROVAL_REQUIRED",
            "requested_by": user.email,
        },
    )
    await request.app.state.platform_store.create_notification(
        user.workspace_id,
        {
            "incident_id": incident_id,
            "category": "APPROVAL",
            "severity": "HIGH",
            "title": f"Approval Required: {action.action_id.value}",
            "message": f"Operator {user.email} requested approval for {action.target_resource_id}.",
        },
    )
    return req_row


@router.post("/approvals/{approval_id}/decide")
async def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.APPROVER)),
) -> dict[str, Any]:
    store = request.app.state.platform_store
    decided = await store.decide_approval(
        user.workspace_id,
        approval_id,
        decision=body.decision,
        decided_by=user.email,
        reason=body.reason,
    )
    if decided is None:
        raise HTTPException(status_code=404, detail={"error_code": "APPROVAL_NOT_FOUND", "message": "Approval request not found."})
    await store.append_audit_log(
        user.workspace_id,
        {
            "actor": user.email,
            "actor_role": user.role.value,
            "action": f"APPROVAL_{body.decision}",
            "target_type": "approval_request",
            "target_id": approval_id,
            "outcome": body.decision,
            "incident_id": decided["incident_id"],
            "details": {"reason": body.reason},
        },
    )
    await request.app.state.event_bus.publish("approval.decided", decided)
    autonomous_resume: Optional[dict[str, Any]] = None
    if body.decision == "APPROVED" and getattr(request.app.state, "autonomous_engine", None) is not None:
        autonomous_resume = await request.app.state.autonomous_engine.resume_after_approval(
            workspace_id=user.workspace_id,
            approval=decided,
            decided_by=user.email,
        )
    return {**decided, "autonomous_resume": autonomous_resume}


# --- Recovery Execution & Independent Verification ---
@router.post("/recovery/execute")
async def execute_recovery(
    body: RecoveryExecuteRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    rec = await request.app.state.recovery_engine.execute_action(
        workspace_id=user.workspace_id,
        actor=user.email,
        incident_id=body.incident_id,
        proposal_id=body.proposal_id,
        action_id=body.action_id,
        target_resource_id=body.target_resource_id,
        mode=body.mode,
        approval_request_id=body.approval_request_id,
        idempotency_key=body.idempotency_key,
        parameters=body.parameters,
    )
    await request.app.state.event_bus.publish("recovery.updated", rec)
    return rec


@router.get("/recovery/executions")
async def list_recovery_executions(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_recovery_executions(user.workspace_id)


@router.get("/recovery/catalog")
async def list_recovery_catalog(
    _user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return get_recovery_catalog()


@router.get("/recovery/verifications")
async def list_recovery_verifications(
    request: Request,
    limit: int = 50,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_verifications_for_workspace(
        user.workspace_id, limit=max(1, min(limit, 200))
    )


@router.post("/recovery/executions/{execution_id}/verify")
async def verify_recovery_execution(
    execution_id: str,
    request: Request,
    provider_key: Optional[str] = None,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    execs = await request.app.state.platform_store.list_recovery_executions(user.workspace_id)
    target = next((e for e in execs if e["id"] == execution_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail={"error_code": "EXECUTION_NOT_FOUND", "message": "Recovery execution not found."})
    return await request.app.state.verification_engine.verify_execution(
        workspace_id=user.workspace_id,
        recovery_execution=target,
        provider_key=provider_key,
    )


# --- Notifications, Audit Logs & Analytics ---
@router.get("/notifications")
async def list_notifications(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_notifications(user.workspace_id)


@router.post("/notifications/read-all")
async def mark_all_notifications_read(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, str]:
    await request.app.state.platform_store.mark_notifications_read(user.workspace_id)
    return {"status": "ok"}


@router.get("/audit-logs")
async def list_audit_logs(
    request: Request,
    limit: int = 200,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_audit_logs(
        user.workspace_id, limit=max(1, min(limit, 500))
    )


@router.get("/analytics/overview")
async def get_analytics_overview(
    request: Request,
    include_simulated: bool = False,
    include_controlled_tests: bool = False,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    store = request.app.state.platform_store
    apps = await store.list_applications(user.workspace_id)
    resources = await store.list_resources(user.workspace_id)
    integrations = await store.list_integrations(user.workspace_id)
    all_ws_incidents = await request.app.state.repository.list_all(
        limit=250, workspace_id=user.workspace_id, include_simulated=True, include_controlled_tests=True
    )
    incidents = [
        i
        for i in all_ws_incidents
        if (include_simulated or not i.simulated_telemetry)
        and (include_controlled_tests or not i.is_controlled_test)
    ]
    simulated_count = sum(1 for i in all_ws_incidents if i.simulated_telemetry)
    controlled_test_count = sum(1 for i in all_ws_incidents if i.is_controlled_test)
    trigger_runs = await store.list_trigger_runs(user.workspace_id, limit=100)
    executions = await store.list_recovery_executions(user.workspace_id)
    live_executions = [
        e for e in executions if str(e.get("mode", "")).upper() != "SIMULATED"
    ]
    approvals = await store.list_approvals(user.workspace_id)
    meta_map = await store.get_incident_meta_map(user.workspace_id)
    ssm_execs = await store.list_ssm_command_executions(user.workspace_id, limit=50)

    docker_res = [r for r in resources if r.get("resource_type") == "DOCKER_CONTAINER"]
    docker_healthy = sum(1 for r in docker_res if r.get("monitoring_status") == "HEALTHY")

    healthy_res = sum(1 for r in resources if r.get("health_status") in {"RUNNING", "HEALTHY"})
    warning_res = sum(1 for r in resources if r.get("health_status") == "DEGRADED")
    critical_res = sum(1 for r in resources if r.get("health_status") in {"UNHEALTHY", "EXITED", "STOPPED", "CRASH_LOOP"})

    active_incidents = [
        i
        for i in incidents
        if i.incident_detected
        and meta_map.get(i.incident_id, {}).get("lifecycle_status", "DETECTED") not in {"RESOLVED", "CLOSED"}
    ]
    resolved_incidents = [
        i
        for i in incidents
        if meta_map.get(i.incident_id, {}).get("lifecycle_status") in {"RESOLVED", "CLOSED"}
    ]

    by_type: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    latencies: list[float] = []
    tokens_total = 0
    api_calls_total = 0

    for i in incidents:
        t_val = i.incident_type.value
        s_val = i.severity_assessment.severity.value
        by_type[t_val] = by_type.get(t_val, 0) + 1
        by_severity[s_val] = by_severity.get(s_val, 0) + 1
        latencies.append(i.total_duration_ms)
        tokens_total += i.total_tokens_used
        api_calls_total += i.total_api_calls

    jobs = await store.list_jobs(user.workspace_id, limit=100)
    det_lats = [float(j["result"]["detection_latency_ms"]) for j in jobs if isinstance(j.get("result"), dict) and j["result"].get("detection_latency_ms") is not None]
    rec_lats = [float(j["result"]["recovery_duration_ms"]) for j in jobs if isinstance(j.get("result"), dict) and j["result"].get("recovery_duration_ms") is not None]
    tot_lats = [float(j["result"]["total_resolution_ms"]) for j in jobs if isinstance(j.get("result"), dict) and j["result"].get("total_resolution_ms") is not None]
    escalated_count = sum(1 for i in incidents if meta_map.get(i.incident_id, {}).get("lifecycle_status") == "ESCALATED")
    false_positives = sum(1 for i in incidents if not i.incident_detected)
    live_rec_ok = sum(1 for e in live_executions if e.get("status") == "RECOVERED")

    return {
        "applications_count": len(apps),
        "resources_total": len(resources),
        "resources_healthy": healthy_res,
        "resources_warning": warning_res,
        "resources_critical": critical_res,
        "integrations_connected": sum(1 for it in integrations if it.get("status") == "CONNECTED_AND_VERIFIED"),
        "integrations_total": len(integrations),
        "incidents_total": len(incidents),
        "simulated_incidents_total": simulated_count,
        "controlled_test_incidents_total": controlled_test_count,
        "controlled_test_runs_total": len(trigger_runs),
        "active_incidents": len(active_incidents),
        "resolved_incidents": len(resolved_incidents),
        "escalated_incidents": escalated_count,
        "false_positive_incidents": false_positives,
        "recoveries_total": len(live_executions),
        "recoveries_succeeded": live_rec_ok,
        "recovery_success_rate_pct": round((live_rec_ok / len(live_executions)) * 100.0, 1) if live_executions else None,
        "simulated_recoveries_total": len(executions) - len(live_executions),
        "pending_approvals": sum(1 for a in approvals if a.get("status") == "PENDING"),
        "avg_investigation_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
        "mttd_ms": round(sum(det_lats) / len(det_lats), 1) if det_lats else None,
        "mtti_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
        "mttr_ms": round(sum(rec_lats) / len(rec_lats), 1) if rec_lats else None,
        "mttr_resolve_ms": round(sum(tot_lats) / len(tot_lats), 1) if tot_lats else None,
        "total_tokens_used": tokens_total,
        "total_api_calls": api_calls_total,
        "incidents_by_type": by_type,
        "incidents_by_severity": by_severity,
        "docker_containers_total": len(docker_res),
        "docker_containers_healthy": docker_healthy,
        "ssm_executions_total": len(ssm_execs),
        "ssm_executions_succeeded": sum(1 for s in ssm_execs if s.get("status") == "Success"),
        "latest_ssm_execution": ssm_execs[0] if ssm_execs else None,
    }


@router.get("/system/persistence")
async def get_system_persistence(
    request: Request,
    _user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    pers = await request.app.state.platform_store.get_persistence_status()
    approved = [
        c.strip()
        for c in os.getenv("SENTINEL_APPROVED_RECOVERY_CONTAINERS", "").split(",")
        if c.strip()
    ]
    limits = request.app.state.settings.policy_limits
    return {
        "persistence": pers,
        "notification_channels": NotificationDispatcher.get_channel_status(),
        "ssm_live_recovery_enabled": os.getenv("SENTINEL_SSM_LIVE_RECOVERY_ENABLED", "false").lower() == "true",
        "auto_live_recovery_enabled": os.getenv("SENTINEL_AUTO_LIVE_RECOVERY", "false").lower() == "true",
        "fault_injection_enabled": os.getenv("SENTINEL_FAULT_INJECTION_ENABLED", "false").lower() == "true",
        "ssm_recovery_document": os.getenv("SENTINEL_SSM_RECOVERY_DOCUMENT", "SentinelRestrictedDockerRecovery"),
        "fault_injection_document": os.getenv("SENTINEL_FAULT_INJECTION_DOCUMENT", "SentinelControlledFaultInjection"),
        "approved_recovery_containers": approved,
        "policy_limits": {
            "default_max_retries": limits.default_max_retries,
            "default_cooldown_seconds": limits.default_cooldown_seconds,
        },
    }


@router.post("/system/persistence/replay")
async def replay_buffered_telemetry(
    request: Request,
    _user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    replayed = await request.app.state.platform_store.flush_telemetry_buffer(limit=500)
    pers = await request.app.state.platform_store.get_persistence_status()
    return {"replayed": replayed, "persistence": pers}
