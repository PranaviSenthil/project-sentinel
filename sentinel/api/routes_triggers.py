"""API routes for Live Request Trigger & Controlled AI Verification Center."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status

from sentinel.auth.security import require_role, verify_supabase_token
from sentinel.schemas.platform import (
    AuthenticatedUser,
    LiveDockerFailureRequest,
    ShopFlowSyncRequest,
    StartAutomationRequest,
    TriggerStartRequest,
    UserRole,
)

router = APIRouter(prefix="/api/v1/triggers", tags=["Live Trigger Center"])


@router.get("/capabilities")
async def get_trigger_capabilities(
    request: Request,
    application_id: Optional[str] = None,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    return await request.app.state.trigger_service.get_capabilities(
        user.workspace_id, application_id=application_id
    )


@router.post("/start", status_code=status.HTTP_202_ACCEPTED)
async def start_trigger_run(
    body: TriggerStartRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    svc = request.app.state.trigger_service
    try:
        return await svc.start_trigger(workspace_id=user.workspace_id, user=user, req=body)
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error_code": "TRIGGER_PREREQUISITE_OR_POLICY_BLOCKED", "message": str(exc)},
        ) from exc
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "TRIGGER_TARGET_NOT_FOUND", "message": str(exc)},
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"error_code": "TRIGGER_CONCURRENCY_LIMIT", "message": str(exc)},
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error_code": "INVALID_TRIGGER_REQUEST", "message": str(exc)},
        ) from exc


@router.post("/live-docker-failure", status_code=status.HTTP_202_ACCEPTED)
async def trigger_live_docker_failure(
    body: LiveDockerFailureRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    try:
        return await request.app.state.trigger_service.inject_live_docker_failure(
            workspace_id=user.workspace_id,
            user=user,
            target_container=body.target_container,
            confirm=body.confirm,
            application_id=body.application_id,
        )
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error_code": "FAULT_INJECTION_NOT_AUTHORIZED", "message": str(exc)},
        ) from exc
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "FAULT_INJECTION_TARGET_NOT_FOUND", "message": str(exc)},
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error_code": "FAULT_INJECTION_PRECONDITION_FAILED", "message": str(exc)},
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error_code": "INVALID_FAULT_INJECTION_REQUEST", "message": str(exc)},
        ) from exc


@router.get("")
async def list_trigger_runs(
    request: Request,
    application_id: Optional[str] = None,
    scenario: Optional[str] = None,
    execution_origin: Optional[str] = None,
    status_filter: Optional[str] = None,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    limit: int = 50,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_trigger_runs(
        user.workspace_id,
        application_id=application_id,
        scenario=scenario,
        execution_origin=execution_origin,
        status_filter=status_filter,
        start_date=start_date,
        end_date=end_date,
        limit=max(1, min(limit, 200)),
    )


@router.get("/{run_id}")
async def get_trigger_run_detail(
    run_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    store = request.app.state.platform_store
    run = await store.get_trigger_run(user.workspace_id, run_id)
    if run is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "TRIGGER_RUN_NOT_FOUND", "message": f"Trigger run '{run_id}' was not found."},
        )
    reqs = await store.list_trigger_requests(user.workspace_id, run_id, limit=200)
    tel = await store.list_telemetry_records(
        user.workspace_id, trigger_run_id=run_id, include_controlled_tests=True, limit=200
    )
    incident = None
    if run.get("incident_id"):
        inc_obj = await request.app.state.repository.get(run["incident_id"])
        incident = inc_obj.model_dump(mode="json") if inc_obj else None

    return {
        "run": run,
        "requests": reqs,
        "telemetry": tel,
        "incident": incident,
    }


@router.get("/shopflow/session")
async def get_synced_shopflow_session(
    request: Request,
    application_id: Optional[str] = None,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    return await request.app.state.trigger_service.get_shopflow_session(
        user.workspace_id, application_id=application_id
    )


@router.post("/shopflow/sync")
async def sync_shopflow_session(
    body: ShopFlowSyncRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    try:
        return await request.app.state.trigger_service.sync_shopflow_session(
            user.workspace_id,
            application_id=body.application_id,
            sf_session_cookie=body.shopflow_session_cookie,
            payment_session_ref=body.payment_session_ref,
            create_pending_if_missing=body.create_pending_if_missing,
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "SHOPFLOW_APP_NOT_FOUND", "message": str(exc)},
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"error_code": "SHOPFLOW_SYNC_FAILED", "message": str(exc)},
        ) from exc


@router.post("/{run_id}/start-automation")
async def start_automation_for_trigger_run(
    run_id: str,
    request: Request,
    body: Optional[StartAutomationRequest] = None,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    req_body = body or StartAutomationRequest()
    try:
        return await request.app.state.trigger_service.start_automation_for_run(
            workspace_id=user.workspace_id,
            user=user,
            run_id=run_id,
            rerun_agents=req_body.rerun_agents,
            sf_session_cookie=req_body.sf_session_cookie,
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "TRIGGER_RUN_NOT_FOUND", "message": str(exc)},
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error_code": "AUTOMATION_BLOCKED", "message": str(exc)},
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error_code": "AUTOMATION_FAILED", "message": str(exc)},
        ) from exc


@router.post("/{run_id}/stop")
async def stop_trigger_run(
    run_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    try:
        return await request.app.state.trigger_service.stop_trigger(
            workspace_id=user.workspace_id, user=user, run_id=run_id
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error_code": "TRIGGER_RUN_NOT_FOUND", "message": str(exc)},
        ) from exc
