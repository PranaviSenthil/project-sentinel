"""Platform API routes: Auth, Workspaces, Applications, Integrations, Resources, Telemetry, Graph, SSE."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse

from sentinel.auth.security import require_role, verify_supabase_token
from sentinel.integrations import CATALOG_BY_KEY, INTEGRATION_CATALOG, get_adapter
from sentinel.schemas.platform import (
    ApplicationCreate,
    ApplicationUpdate,
    AuthenticatedUser,
    EmergencyStopRequest,
    GraphEdgeCreate,
    IntegrationCapabilityState,
    IntegrationCreate,
    IntegrationTestRequest,
    RefreshTokenRequest,
    ResetPasswordRequest,
    SignInRequest,
    SignUpRequest,
    UserRole,
    WorkspaceCreate,
)

router = APIRouter(prefix="/api/v1", tags=["Platform"])


def _supabase_error_info(exc: Exception) -> tuple[str, str]:
    code = str(getattr(exc, "code", "") or "").strip().lower()
    msg = str(getattr(exc, "message", "") or str(exc)).strip()
    return code, msg


# --- Authentication & Profile ---
@router.post("/auth/signup")
async def auth_signup(body: SignUpRequest, request: Request) -> dict[str, Any]:
    db = request.app.state.db_manager
    store = request.app.state.platform_store
    if not db.is_supabase_configured:
        raise HTTPException(
            status_code=503,
            detail={"error_code": "AUTH_UNAVAILABLE", "message": "Supabase Auth not configured."},
        )

    sb = db.get_anon_supabase()
    user = None
    session = None

    if await store.email_exists_in_profiles(body.email):
        raise HTTPException(
            status_code=409,
            detail={
                "error_code": "EMAIL_ALREADY_REGISTERED",
                "message": "An account with this email already exists. Please sign in.",
            },
        )

    import os
    allow_admin_fallback = (
        os.getenv("SENTINEL_ALLOW_ADMIN_SIGNUP_FALLBACK", "true").strip().lower() == "true"
    )
    used_admin_fallback = False

    try:
        res = await asyncio.to_thread(
            sb.auth.sign_up,
            {
                "email": body.email,
                "password": body.password,
                "options": {"data": {"full_name": body.full_name}},
            },
        )
        user = getattr(res, "user", None)
        session = getattr(res, "session", None)
    except Exception as exc:
        err_code, err_msg = _supabase_error_info(exc)
        if err_code in {"user_already_exists", "email_exists"} or "already registered" in err_msg.lower():
            raise HTTPException(
                status_code=409,
                detail={
                    "error_code": "EMAIL_ALREADY_REGISTERED",
                    "message": "An account with this email already exists. Please sign in.",
                },
            ) from exc

        mailer_restricted = err_code in {
            "over_email_send_rate_limit",
            "email_address_invalid",
        } or "rate limit" in err_msg.lower()

        if mailer_restricted and allow_admin_fallback and getattr(db, "_supabase_service_key", ""):
            try:
                sb_admin = db.get_service_supabase()
                admin_res = await asyncio.to_thread(
                    sb_admin.auth.admin.create_user,
                    {
                        "email": body.email,
                        "password": body.password,
                        "email_confirm": True,
                        "user_metadata": {"full_name": body.full_name},
                    },
                )
                user = getattr(admin_res, "user", None)
                used_admin_fallback = True
            except Exception as admin_exc:
                a_code, a_msg = _supabase_error_info(admin_exc)
                if a_code in {"user_already_exists", "email_exists"} or "already" in a_msg.lower():
                    raise HTTPException(
                        status_code=409,
                        detail={
                            "error_code": "EMAIL_ALREADY_REGISTERED",
                            "message": "An account with this email already exists. Please sign in.",
                        },
                    ) from admin_exc
                raise HTTPException(
                    status_code=400,
                    detail={"error_code": a_code.upper() or "SIGNUP_FAILED", "message": a_msg},
                ) from admin_exc
        else:
            status_code = 429 if err_code == "over_email_send_rate_limit" else 400
            raise HTTPException(
                status_code=status_code,
                detail={"error_code": err_code.upper() or "SIGNUP_FAILED", "message": err_msg},
            ) from exc

    if user is None:
        raise HTTPException(
            status_code=400,
            detail={"error_code": "SIGNUP_FAILED", "message": "Signup did not return a user record."},
        )

    # Confirm newly created signup via Admin API only when fallback is enabled & no session was returned
    if session is None and allow_admin_fallback and getattr(db, "_supabase_service_key", ""):
        try:
            sb_admin = db.get_service_supabase()
            if not getattr(user, "email_confirmed_at", None):
                await asyncio.to_thread(
                    sb_admin.auth.admin.update_user_by_id,
                    str(user.id),
                    {"email_confirm": True},
                )
                used_admin_fallback = True
            signin_res = await asyncio.to_thread(
                sb.auth.sign_in_with_password,
                {"email": body.email, "password": body.password},
            )
            session = getattr(signin_res, "session", None)
            user = getattr(signin_res, "user", user) or user
        except Exception as exc:
            _, s_msg = _supabase_error_info(exc)
            raise HTTPException(
                status_code=400,
                detail={"error_code": "SIGNUP_SESSION_FAILED", "message": s_msg},
            ) from exc

    ws_info = await store.ensure_user_and_workspace(
        user_id=str(user.id),
        email=body.email,
        full_name=body.full_name,
        preferred_workspace_name=body.workspace_name,
    )
    await store.append_audit_log(
        ws_info["workspace_id"],
        {
            "actor": body.email,
            "actor_role": ws_info["role"],
            "action": "USER_SIGNUP_ADMIN_FALLBACK" if used_admin_fallback else "USER_SIGNUP",
            "target_type": "user",
            "target_id": str(user.id),
            "outcome": "SUCCEEDED",
            "details": {"admin_fallback": used_admin_fallback},
        },
    )
    return {
        "user": {
            "id": str(user.id),
            "email": body.email,
            "full_name": ws_info["full_name"] or body.full_name,
            "workspace_id": ws_info["workspace_id"],
            "role": ws_info["role"],
        },
        "workspace": ws_info,
        "access_token": getattr(session, "access_token", None) if session else None,
        "refresh_token": getattr(session, "refresh_token", None) if session else None,
        "expires_in": getattr(session, "expires_in", None) if session else None,
        "email_confirmation_required": session is None,
    }


@router.post("/auth/signin")
async def auth_signin(body: SignInRequest, request: Request) -> dict[str, Any]:
    db = request.app.state.db_manager
    store = request.app.state.platform_store
    if not db.is_supabase_configured:
        raise HTTPException(status_code=503, detail={"error_code": "AUTH_UNAVAILABLE", "message": "Supabase Auth not configured."})
    try:
        sb = db.get_anon_supabase()
        res = await asyncio.to_thread(
            sb.auth.sign_in_with_password,
            {"email": body.email, "password": body.password},
        )
        user = getattr(res, "user", None)
        session = getattr(res, "session", None)
        if user is None or session is None:
            raise ValueError("Invalid credentials")
        meta = getattr(user, "user_metadata", None) or {}
        ws_info = await store.ensure_user_and_workspace(
            user_id=str(user.id),
            email=getattr(user, "email", body.email) or body.email,
            full_name=str(meta.get("full_name", "")),
        )
        await store.append_audit_log(
            ws_info["workspace_id"],
            {
                "actor": body.email,
                "actor_role": ws_info["role"],
                "action": "USER_SIGNIN",
                "target_type": "user",
                "target_id": str(user.id),
                "outcome": "SUCCEEDED",
            },
        )
        return {
            "access_token": session.access_token,
            "refresh_token": session.refresh_token,
            "expires_in": session.expires_in,
            "user": {
                "id": str(user.id),
                "email": getattr(user, "email", body.email),
                "full_name": ws_info["full_name"],
                "workspace_id": ws_info["workspace_id"],
                "role": ws_info["role"],
            },
        }
    except Exception as exc:
        raise HTTPException(
            status_code=401,
            detail={"error_code": "SIGNIN_FAILED", "message": f"Sign in failed: {exc}"},
        ) from exc


@router.post("/auth/reset-password")
async def auth_reset_password(body: ResetPasswordRequest, request: Request) -> dict[str, str]:
    db = request.app.state.db_manager
    if not db.is_supabase_configured:
        raise HTTPException(status_code=503, detail={"error_code": "AUTH_UNAVAILABLE", "message": "Supabase Auth not configured."})
    sb = db.get_anon_supabase()
    await asyncio.to_thread(sb.auth.reset_password_email, body.email)
    return {"status": "ok", "message": "Password reset email requested if account exists."}


@router.post("/auth/refresh")
async def auth_refresh(body: RefreshTokenRequest, request: Request) -> dict[str, Any]:
    db = request.app.state.db_manager
    store = request.app.state.platform_store
    if not db.is_supabase_configured:
        raise HTTPException(status_code=503, detail={"error_code": "AUTH_UNAVAILABLE", "message": "Supabase Auth not configured."})
    try:
        sb = db.get_anon_supabase()
        res = await asyncio.to_thread(sb.auth.refresh_session, body.refresh_token)
        session = getattr(res, "session", None)
        user = getattr(res, "user", None)
        if session is None or user is None:
            raise ValueError("Invalid refresh token")
        ws_info = await store.ensure_user_and_workspace(
            user_id=str(user.id),
            email=getattr(user, "email", "") or "",
        )
        return {
            "access_token": session.access_token,
            "refresh_token": session.refresh_token,
            "expires_in": session.expires_in,
            "user": {
                "id": str(user.id),
                "email": getattr(user, "email", ""),
                "full_name": ws_info["full_name"],
                "workspace_id": ws_info["workspace_id"],
                "role": ws_info["role"],
            },
        }
    except Exception as exc:
        raise HTTPException(
            status_code=401,
            detail={"error_code": "REFRESH_FAILED", "message": f"Session refresh failed: {exc}"},
        ) from exc


@router.post("/auth/signout")
async def auth_signout(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, str]:
    await request.app.state.platform_store.append_audit_log(
        user.workspace_id,
        {
            "actor": user.email,
            "actor_role": user.role.value,
            "action": "USER_SIGNOUT",
            "target_type": "user",
            "target_id": user.user_id,
            "outcome": "SUCCEEDED",
        },
    )
    return {"status": "signed_out"}


@router.get("/auth/me")
async def auth_me(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    workspaces = await request.app.state.platform_store.list_workspaces(user.user_id)
    return {"user": user.model_dump(), "workspaces": workspaces}


# --- Workspaces & Emergency Stop ---
@router.get("/workspaces")
async def list_workspaces(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_workspaces(user.user_id)


@router.post("/workspaces")
async def create_workspace(
    body: WorkspaceCreate,
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    ws = await request.app.state.platform_store.create_workspace(
        user.user_id, body.name, body.description
    )
    await request.app.state.platform_store.append_audit_log(
        ws["id"],
        {
            "actor": user.email,
            "actor_role": "admin",
            "action": "WORKSPACE_CREATED",
            "target_type": "workspace",
            "target_id": ws["id"],
            "outcome": "SUCCEEDED",
        },
    )
    return ws


@router.get("/workspaces/emergency-stop")
async def get_emergency_stop(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    return await request.app.state.platform_store.get_emergency_stop(user.workspace_id)


@router.post("/workspaces/emergency-stop")
async def toggle_emergency_stop(
    body: EmergencyStopRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR, UserRole.APPROVER)),
) -> dict[str, Any]:
    store = request.app.state.platform_store
    res = await store.set_emergency_stop(user.workspace_id, user.user_id, body.active, body.reason)
    await store.append_audit_log(
        user.workspace_id,
        {
            "actor": user.email,
            "actor_role": user.role.value,
            "action": "EMERGENCY_STOP_TOGGLED",
            "target_type": "workspace",
            "target_id": user.workspace_id,
            "outcome": "ACTIVE" if body.active else "CLEARED",
            "details": {"reason": body.reason},
        },
    )
    await request.app.state.event_bus.publish("emergency_stop.changed", res)
    return res


# --- Applications ---
@router.get("/applications")
async def list_applications(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_applications(user.workspace_id)


@router.post("/applications", status_code=status.HTTP_201_CREATED)
async def create_application(
    body: ApplicationCreate,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    store = request.app.state.platform_store
    app_row = await store.create_application(user.workspace_id, body.model_dump())

    # Register HTTP endpoint and declared infrastructure identifiers into inventory & Knowledge Graph
    if body.health_endpoint:
        await store.upsert_resource(
            user.workspace_id,
            {
                "application_id": app_row["id"],
                "external_resource_id": body.health_endpoint,
                "name": f"{body.name} Health Endpoint",
                "resource_type": "HTTP_ENDPOINT",
                "provider": "HTTP",
                "region": body.region,
                "environment": body.environment,
                "health_status": "UNKNOWN",
                "monitoring_status": "HEALTHY",
                "permissions_verified": True,
                "metadata": {"health_url": body.health_endpoint},
            },
        )
        await store.add_graph_edge(
            user.workspace_id,
            {
                "source_node_id": app_row["id"],
                "source_type": "APPLICATION",
                "relationship_type": "DEPENDS_ON",
                "target_node_id": body.health_endpoint,
                "target_type": "HTTP_ENDPOINT",
                "provenance": "MANUAL",
                "evidence_id": f"ev-reg-{uuid.uuid4().hex[:6]}",
            },
        )

    provider_upper = body.cloud_provider.strip().upper()
    for rid in body.resource_identifiers:
        inferred_type = "INFRASTRUCTURE_RESOURCE"
        inferred_provider = provider_upper or "CUSTOM"
        if rid.startswith("i-"):
            inferred_type = "EC2_INSTANCE"
            inferred_provider = "AWS"
        elif provider_upper == "DOCKER":
            inferred_type = "DOCKER_CONTAINER"
        elif provider_upper in {"LOCAL", "LOCAL_HOST", "LINUX_HOST", "HOST"}:
            inferred_provider = "LINUX_HOST"

        await store.upsert_resource(
            user.workspace_id,
            {
                "application_id": app_row["id"],
                "external_resource_id": rid,
                "name": rid,
                "resource_type": inferred_type,
                "provider": inferred_provider,
                "region": body.region,
                "environment": body.environment,
                "health_status": "UNKNOWN",
                "monitoring_status": "HEALTHY",
                "metadata": {"registered_with": body.name},
            },
        )
        await store.add_graph_edge(
            user.workspace_id,
            {
                "source_node_id": app_row["id"],
                "source_type": "APPLICATION",
                "relationship_type": "RUNS_ON",
                "target_node_id": rid,
                "target_type": inferred_type,
                "provenance": "MANUAL",
                "evidence_id": f"ev-reg-{uuid.uuid4().hex[:6]}",
            },
        )

    # Persist initial manual dependencies in Knowledge Graph
    for dep in body.dependencies:
        if dep.get("target_node_id"):
            await store.add_graph_edge(
                user.workspace_id,
                {
                    "source_node_id": app_row["id"],
                    "source_type": "SERVICE",
                    "relationship_type": dep.get("relationship_type", "DEPENDS_ON"),
                    "target_node_id": dep["target_node_id"],
                    "target_type": dep.get("target_type", "INFRASTRUCTURE_RESOURCE"),
                    "provenance": "MANUAL",
                    "evidence_id": f"ev-manual-{uuid.uuid4().hex[:6]}",
                },
            )

    # Immediately run an initial non-AI telemetry collection probe so metrics appear right away
    initial_poll: dict[str, Any] = {"status": "SKIPPED", "samples_collected": 0, "records_stored": 0}
    try:
        initial_poll = await asyncio.wait_for(
            request.app.state.monitoring_service.poll_application_once(
                user.workspace_id,
                app_row,
                trigger_ai_on_anomaly=False,
            ),
            timeout=6.0,
        )
    except asyncio.TimeoutError:
        initial_poll = {
            "status": "POLL_TIMEOUT",
            "errors": ["Initial probe timed out; background worker will continue polling."],
            "samples_collected": 0,
            "records_stored": 0,
        }
    except Exception as exc:
        initial_poll = {"status": "POLL_ERROR", "errors": [str(exc)[:200]], "samples_collected": 0, "records_stored": 0}

    refreshed = await store.get_application(user.workspace_id, app_row["id"])
    if refreshed is not None:
        app_row = refreshed
    app_row["initial_poll"] = initial_poll

    await store.append_audit_log(
        user.workspace_id,
        {
            "actor": user.email,
            "actor_role": user.role.value,
            "action": "APPLICATION_REGISTERED",
            "target_type": "application",
            "target_id": app_row["id"],
            "outcome": "SUCCEEDED",
            "details": {
                "name": body.name,
                "environment": body.environment,
                "initial_poll_status": initial_poll.get("status"),
                "records_stored": initial_poll.get("records_stored", 0),
            },
        },
    )
    await request.app.state.event_bus.publish(
        "application.registered",
        {"workspace_id": user.workspace_id, "application_id": app_row["id"], "name": body.name},
    )
    return app_row


@router.patch("/applications/{app_id}")
async def update_application(
    app_id: str,
    body: ApplicationUpdate,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    updated = await request.app.state.platform_store.update_application(
        user.workspace_id, app_id, body.model_dump()
    )
    if updated is None:
        raise HTTPException(status_code=404, detail={"error_code": "APP_NOT_FOUND", "message": "Application not found."})
    return updated


@router.delete("/applications/{app_id}")
async def delete_application(
    app_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
) -> dict[str, str]:
    ok = await request.app.state.platform_store.delete_application(user.workspace_id, app_id)
    if not ok:
        raise HTTPException(status_code=404, detail={"error_code": "APP_NOT_FOUND", "message": "Application not found."})
    return {"status": "deleted", "application_id": app_id}


@router.post("/applications/{app_id}/poll")
async def poll_application_now(
    app_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    app_row = await request.app.state.platform_store.get_application(user.workspace_id, app_id)
    if app_row is None:
        raise HTTPException(status_code=404, detail={"error_code": "APP_NOT_FOUND", "message": "Application not found."})
    return await request.app.state.monitoring_service.poll_application_once(
        user.workspace_id, app_row
    )


# --- Universal Integration Center ---
@router.get("/integrations/catalog")
async def get_integration_catalog() -> list[dict[str, Any]]:
    return [
        {
            "provider_key": e.provider_key,
            "display_name": e.display_name,
            "category": e.category,
            "category_number": e.category_number,
            "description": e.description,
            "capability_state": e.capability_state.value,
            "implemented": e.implemented,
            "capabilities": list(e.capabilities),
            "required_config_fields": list(e.required_config_fields),
            "supported_actions": list(e.supported_actions),
        }
        for e in INTEGRATION_CATALOG
    ]


@router.get("/integrations")
async def list_integrations(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_integrations(user.workspace_id)


@router.post("/integrations", status_code=status.HTTP_201_CREATED)
async def create_integration(
    body: IntegrationCreate,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    cat_entry = CATALOG_BY_KEY.get(body.provider_key)
    data = body.model_dump()
    if cat_entry:
        data["capability_state"] = (
            IntegrationCapabilityState.CONFIGURED_UNVERIFIED.value
            if cat_entry.implemented
            else IntegrationCapabilityState.PLANNED.value
        )
        data["capabilities"] = list(cat_entry.capabilities)
    row = await request.app.state.platform_store.create_integration(user.workspace_id, data)
    await request.app.state.platform_store.append_audit_log(
        user.workspace_id,
        {
            "actor": user.email,
            "actor_role": user.role.value,
            "action": "INTEGRATION_CONFIGURED",
            "target_type": "integration",
            "target_id": row["id"],
            "outcome": "CONFIGURED_UNVERIFIED",
            "details": {"provider_key": body.provider_key},
        },
    )
    return row


@router.post("/integrations/{integration_id}/test")
async def test_integration(
    integration_id: str,
    body: IntegrationTestRequest,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    store = request.app.state.platform_store
    integ = await store.get_integration(user.workspace_id, integration_id)
    if integ is None:
        raise HTTPException(status_code=404, detail={"error_code": "INTEGRATION_NOT_FOUND", "message": "Integration not found."})

    adapter = get_adapter(integ["provider_key"])
    if adapter is None:
        updated = await store.update_integration_status(
            user.workspace_id,
            integration_id,
            status="PLANNED",
            capability_state=IntegrationCapabilityState.PLANNED.value,
            last_error="Provider adapter is planned and not yet implemented.",
            verified=False,
        )
        return {
            "connected": False,
            "message": "Adapter is in PLANNED catalog state; live verification unavailable.",
            "integration": updated,
            "discovered_resources": [],
        }

    result = await adapter.test_connection(integ.get("config", {}))
    discovered: list[dict[str, Any]] = []
    if result.connected and body.discover_resources:
        for res in await adapter.discover_resources(integ.get("config", {})):
            res["application_id"] = integ.get("application_id")
            res["integration_id"] = integration_id
            saved = await store.upsert_resource(user.workspace_id, res)
            discovered.append(saved)

        # Persist verified Knowledge Graph topology edges for discovered AWS resources
        if integ["provider_key"] == "aws_ec2" and result.details.get("account_suffix"):
            acct_node = f"aws-acct-***{result.details['account_suffix']}"
            region_node = f"aws-region-{result.details.get('region', 'ap-south-1')}"
            await store.add_graph_edge(
                user.workspace_id,
                {
                    "source_node_id": acct_node,
                    "source_type": "AWS_ACCOUNT",
                    "relationship_type": "CONTAINS",
                    "target_node_id": region_node,
                    "target_type": "AWS_REGION",
                    "provenance": "VERIFIED",
                    "evidence_id": f"ev-aws-reg-{uuid.uuid4().hex[:6]}",
                },
            )
            for res_row in discovered:
                rid = res_row["external_resource_id"]
                rtype = res_row["resource_type"]
                if rtype == "EC2_INSTANCE":
                    await store.add_graph_edge(
                        user.workspace_id,
                        {
                            "source_node_id": rid,
                            "source_type": "EC2_INSTANCE",
                            "relationship_type": "BELONGS_TO",
                            "target_node_id": acct_node,
                            "target_type": "AWS_ACCOUNT",
                            "provenance": "VERIFIED",
                            "evidence_id": f"ev-aws-ec2-{uuid.uuid4().hex[:6]}",
                        },
                    )
                    if integ.get("application_id"):
                        await store.add_graph_edge(
                            user.workspace_id,
                            {
                                "source_node_id": str(integ["application_id"]),
                                "source_type": "APPLICATION",
                                "relationship_type": "HOSTED_ON",
                                "target_node_id": rid,
                                "target_type": "EC2_INSTANCE",
                                "provenance": "VERIFIED",
                                "evidence_id": f"ev-aws-host-{uuid.uuid4().hex[:6]}",
                            },
                        )
                elif rtype == "HOST_DISK":
                    att_inst = (res_row.get("metadata") or {}).get("attached_instance_id")
                    if att_inst:
                        await store.add_graph_edge(
                            user.workspace_id,
                            {
                                "source_node_id": att_inst,
                                "source_type": "EC2_INSTANCE",
                                "relationship_type": "DEPENDS_ON",
                                "target_node_id": rid,
                                "target_type": "HOST_DISK",
                                "provenance": "VERIFIED",
                                "evidence_id": f"ev-aws-ebs-{uuid.uuid4().hex[:6]}",
                            },
                        )
            for ssm_inst in result.details.get("ssm_instances") or []:
                iid = ssm_inst.get("instance_id")
                if not iid:
                    continue
                ssm_ext = f"ssm:{iid}"
                os_ext = f"os:{iid}"
                await store.upsert_resource(
                    user.workspace_id,
                    {
                        "application_id": integ.get("application_id"),
                        "integration_id": integration_id,
                        "external_resource_id": ssm_ext,
                        "name": f"SSM Managed Agent ({iid})",
                        "resource_type": "SSM_MANAGED_INSTANCE",
                        "provider": "AWS_SSM",
                        "region": result.details.get("region", "ap-south-1"),
                        "environment": "TESTING",
                        "health_status": "HEALTHY" if ssm_inst.get("ping_status") == "Online" else "UNHEALTHY",
                        "monitoring_status": "HEALTHY" if ssm_inst.get("ping_status") == "Online" else "CRITICAL",
                        "permissions_verified": bool(result.details.get("ssm_document_ready")),
                        "metadata": ssm_inst,
                    },
                )
                await store.upsert_resource(
                    user.workspace_id,
                    {
                        "application_id": integ.get("application_id"),
                        "integration_id": integration_id,
                        "external_resource_id": os_ext,
                        "name": f"{ssm_inst.get('platform_name', 'Linux')} {ssm_inst.get('platform_version', '')} ({ssm_inst.get('computer_name', iid)})".strip(),
                        "resource_type": "OPERATING_SYSTEM",
                        "provider": "AWS_SSM",
                        "region": result.details.get("region", "ap-south-1"),
                        "environment": "TESTING",
                        "health_status": "HEALTHY",
                        "monitoring_status": "HEALTHY",
                        "permissions_verified": True,
                        "metadata": ssm_inst,
                    },
                )
                await store.add_graph_edge(
                    user.workspace_id,
                    {
                        "source_node_id": iid,
                        "source_type": "EC2_INSTANCE",
                        "relationship_type": "MANAGED_BY",
                        "target_node_id": ssm_ext,
                        "target_type": "SSM_MANAGED_INSTANCE",
                        "provenance": "VERIFIED",
                        "evidence_id": f"ev-aws-ssm-{uuid.uuid4().hex[:6]}",
                    },
                )
                await store.add_graph_edge(
                    user.workspace_id,
                    {
                        "source_node_id": iid,
                        "source_type": "EC2_INSTANCE",
                        "relationship_type": "RUNS",
                        "target_node_id": os_ext,
                        "target_type": "OPERATING_SYSTEM",
                        "provenance": "VERIFIED",
                        "evidence_id": f"ev-aws-os-{uuid.uuid4().hex[:6]}",
                    },
                )

    updated = await store.update_integration_status(
        user.workspace_id,
        integration_id,
        status=result.capability_state.value,
        capability_state=result.capability_state.value,
        capabilities=result.verified_permissions or None,
        last_error=None if result.connected else result.message,
        verified=result.connected,
        config_patch={"_verification": result.details} if result.details else None,
    )
    await store.append_audit_log(
        user.workspace_id,
        {
            "actor": user.email,
            "actor_role": user.role.value,
            "action": "INTEGRATION_TESTED",
            "target_type": "integration",
            "target_id": integration_id,
            "outcome": result.capability_state.value,
            "details": {"connected": result.connected, "discovered_count": len(discovered)},
        },
    )
    return {
        "connected": result.connected,
        "capability_state": result.capability_state.value,
        "message": result.message,
        "verified_permissions": result.verified_permissions,
        "details": result.details,
        "integration": updated,
        "discovered_resources": discovered,
    }


@router.post("/integrations/{integration_id}/sync-history")
async def sync_integration_history(
    integration_id: str,
    request: Request,
    hours: int = 24,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    store = request.app.state.platform_store
    integ = await store.get_integration(user.workspace_id, integration_id)
    if integ is None:
        raise HTTPException(status_code=404, detail={"error_code": "INTEGRATION_NOT_FOUND", "message": "Integration not found."})

    adapter = get_adapter(integ["provider_key"])
    if adapter is None or not hasattr(adapter, "collect_historical_telemetry"):
        raise HTTPException(
            status_code=400,
            detail={"error_code": "HISTORY_UNSUPPORTED", "message": "Historical CloudWatch sync is supported for aws_ec2 integrations."},
        )

    resources = [
        r
        for r in await store.list_resources(user.workspace_id)
        if r.get("resource_type") == "EC2_INSTANCE"
        and (
            r.get("integration_id") == integration_id
            or (integ.get("application_id") and r.get("application_id") == integ.get("application_id"))
        )
    ]
    if not resources and integ.get("config", {}).get("instance_id"):
        resources = [{"external_resource_id": integ["config"]["instance_id"], "environment": "TESTING"}]

    collected = 0
    inserted = 0
    synced_ids: list[str] = []
    for res in resources:
        rid = res["external_resource_id"]
        if not rid.startswith("i-"):
            continue
        rows = await adapter.collect_historical_telemetry(
            integ.get("config", {}),
            application_id=integ.get("application_id") or res.get("application_id"),
            resource_id=rid,
            environment=res.get("environment", "TESTING"),
            hours=max(1, min(hours, 720)),
        )
        collected += len(rows)
        inserted += await store.save_telemetry_records(
            user.workspace_id, rows, deduplicate_timestamps=True
        )
        synced_ids.append(rid)

    await store.update_integration_status(
        user.workspace_id,
        integration_id,
        status=integ["status"],
        capability_state=integ["capability_state"],
        verified=True,
        config_patch={"_last_history_sync_hours": hours, "_last_history_inserted": inserted},
    )
    await store.append_audit_log(
        user.workspace_id,
        {
            "actor": user.email,
            "actor_role": user.role.value,
            "action": "AWS_HISTORICAL_SYNC",
            "target_type": "integration",
            "target_id": integration_id,
            "outcome": "SUCCEEDED",
            "details": {"hours": hours, "collected": collected, "inserted": inserted, "resources": synced_ids},
        },
    )
    return {
        "integration_id": integration_id,
        "hours": hours,
        "resources_synced": synced_ids,
        "collected": collected,
        "inserted": inserted,
        "duplicates_skipped": max(0, collected - inserted),
    }


@router.delete("/integrations/{integration_id}")
async def delete_integration(
    integration_id: str,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
) -> dict[str, str]:
    ok = await request.app.state.platform_store.delete_integration(user.workspace_id, integration_id)
    if not ok:
        raise HTTPException(status_code=404, detail={"error_code": "INTEGRATION_NOT_FOUND", "message": "Integration not found."})
    return {"status": "disconnected", "integration_id": integration_id}


# --- Infrastructure Resources, Telemetry & Knowledge Graph ---
@router.get("/resources")
async def list_resources(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_resources(user.workspace_id)


@router.get("/telemetry")
async def list_telemetry(
    request: Request,
    application_id: Optional[str] = None,
    resource_id: Optional[str] = None,
    metric_name: Optional[str] = None,
    source: Optional[str] = None,
    trigger_run_id: Optional[str] = None,
    include_controlled_tests: bool = False,
    hours: Optional[int] = None,
    limit: int = 200,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_telemetry_records(
        user.workspace_id,
        application_id=application_id,
        resource_id=resource_id,
        metric_name=metric_name,
        source=source,
        trigger_run_id=trigger_run_id,
        include_controlled_tests=bool(include_controlled_tests or trigger_run_id),
        hours=hours,
        limit=max(1, min(limit, 2000)),
    )


@router.get("/monitoring/ssm-executions")
async def list_ssm_executions(
    request: Request,
    application_id: Optional[str] = None,
    instance_id: Optional[str] = None,
    limit: int = 50,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_ssm_command_executions(
        user.workspace_id,
        application_id=application_id,
        instance_id=instance_id,
        limit=limit,
    )


@router.get("/resources/transitions")
async def list_resource_transitions(
    request: Request,
    resource_id: Optional[str] = None,
    limit: int = 100,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> list[dict[str, Any]]:
    return await request.app.state.platform_store.list_resource_state_transitions(
        user.workspace_id,
        resource_id=resource_id,
        limit=limit,
    )


@router.get("/graph")
async def get_workspace_graph(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    store = request.app.state.platform_store
    apps = await store.list_applications(user.workspace_id)
    resources = await store.list_resources(user.workspace_id)
    edges = await store.list_graph_edges(user.workspace_id)

    nodes: list[dict[str, Any]] = []
    seen: set[str] = set()
    for a in apps:
        nid = str(a["id"])
        seen.add(nid)
        nodes.append(
            {
                "id": nid,
                "label": a["name"],
                "node_type": "APPLICATION",
                "environment": a["environment"],
                "health_status": a.get("monitoring_status", "UNKNOWN"),
            }
        )
    for r in resources:
        nid = r["external_resource_id"]
        if nid not in seen:
            seen.add(nid)
            nodes.append(
                {
                    "id": nid,
                    "label": r["name"],
                    "node_type": r["resource_type"],
                    "provider": r["provider"],
                    "environment": r["environment"],
                    "health_status": r.get("health_status", "UNKNOWN"),
                }
            )
    for e in edges:
        for col_id, col_type in (
            (e["source_node_id"], e["source_type"]),
            (e["target_node_id"], e["target_type"]),
        ):
            if col_id not in seen:
                seen.add(col_id)
                nodes.append(
                    {
                        "id": col_id,
                        "label": col_id,
                        "node_type": col_type,
                        "health_status": "UNKNOWN",
                    }
                )
    return {"nodes": nodes, "edges": edges}


@router.post("/graph/edges", status_code=status.HTTP_201_CREATED)
async def add_graph_edge(
    body: GraphEdgeCreate,
    request: Request,
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN, UserRole.OPERATOR)),
) -> dict[str, Any]:
    data = body.model_dump()
    data["evidence_id"] = f"ev-edge-{uuid.uuid4().hex[:6]}"
    return await request.app.state.platform_store.add_graph_edge(user.workspace_id, data)


@router.get("/monitoring/status")
async def monitoring_status(
    request: Request,
    user: AuthenticatedUser = Depends(verify_supabase_token),
) -> dict[str, Any]:
    svc = request.app.state.monitoring_service
    apps = await request.app.state.platform_store.list_applications(user.workspace_id)
    return svc.get_worker_status(apps)


@router.get("/stream/events")
async def stream_events(request: Request) -> StreamingResponse:
    return StreamingResponse(
        request.app.state.event_bus.subscribe(),
        media_type="text/event-stream",
    )
