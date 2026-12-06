"""Durable PostgreSQL/Supabase repositories for incidents and all SENTINEL platform entities."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sentinel.database.buffer import DurableTelemetryBuffer
from sentinel.database.connection import DatabaseManager
from sentinel.repositories.base import IncidentRepository
from sentinel.schemas.incident import IncidentAnalysisResult
from sentinel.schemas.platform import IncidentLifecycleStatus, UserRole


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class PostgresIncidentRepository(IncidentRepository):
    """Durable Supabase PostgreSQL implementation of IncidentRepository."""

    def __init__(self, db: DatabaseManager) -> None:
        self._db = db

    async def save(
        self,
        result: IncidentAnalysisResult,
        *,
        workspace_id: Optional[str] = None,
        application_id: Optional[str] = None,
        environment: str = "UNKNOWN",
        lifecycle_status: str = IncidentLifecycleStatus.DETECTED.value,
        dedup_key: Optional[str] = None,
        trigger_run_id: Optional[str] = None,
        test_correlation_id: Optional[str] = None,
        is_controlled_test: bool = False,
    ) -> None:
        eff_controlled = bool(is_controlled_test or result.is_controlled_test)
        eff_trigger_id = trigger_run_id or result.trigger_run_id
        eff_corr_id = test_correlation_id or result.test_correlation_id
        if (
            eff_controlled != result.is_controlled_test
            or eff_trigger_id != result.trigger_run_id
            or eff_corr_id != result.test_correlation_id
        ):
            result = result.model_copy(
                update={
                    "is_controlled_test": eff_controlled,
                    "trigger_run_id": eff_trigger_id,
                    "test_correlation_id": eff_corr_id,
                }
            )

        def _op() -> None:
            val_status = (
                result.validator_output.validation_status.value
                if result.validator_output
                else None
            )
            risk_decision = (
                result.risk_policy.overall_decision.value
                if result.risk_policy
                else None
            )
            payload_json = result.model_dump_json()
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.incidents (
                            incident_id, workspace_id, application_id, execution_id,
                            service_id, service_name, resource_id, environment,
                            lifecycle_status, pipeline_status, inference_mode,
                            simulated_telemetry, is_controlled_test, trigger_run_id,
                            test_correlation_id, incident_detected, incident_type,
                            severity, validation_status, overall_risk_decision,
                            dedup_key, total_api_calls, total_tokens_used,
                            total_cost, total_duration_ms, result_payload,
                            created_at, updated_at
                        )
                        VALUES (
                            %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, NOW()
                        )
                        ON CONFLICT (incident_id) DO UPDATE SET
                            pipeline_status = EXCLUDED.pipeline_status,
                            validation_status = EXCLUDED.validation_status,
                            overall_risk_decision = EXCLUDED.overall_risk_decision,
                            is_controlled_test = EXCLUDED.is_controlled_test,
                            trigger_run_id = COALESCE(EXCLUDED.trigger_run_id, public.incidents.trigger_run_id),
                            test_correlation_id = COALESCE(EXCLUDED.test_correlation_id, public.incidents.test_correlation_id),
                            result_payload = EXCLUDED.result_payload,
                            updated_at = NOW();
                        """,
                        (
                            result.incident_id,
                            workspace_id,
                            application_id,
                            result.execution_id,
                            result.service_id,
                            result.service_name,
                            result.resource_id,
                            environment,
                            lifecycle_status,
                            result.pipeline_status,
                            result.inference_mode.value,
                            result.simulated_telemetry,
                            eff_controlled,
                            eff_trigger_id,
                            eff_corr_id,
                            result.incident_detected,
                            result.incident_type.value,
                            result.severity_assessment.severity.value,
                            val_status,
                            risk_decision,
                            dedup_key,
                            result.total_api_calls,
                            result.total_tokens_used,
                            result.total_cost,
                            result.total_duration_ms,
                            payload_json,
                            result.created_at,
                        ),
                    )
                    # Persist per-agent audit executions cleanly
                    cur.execute(
                        "DELETE FROM public.agent_executions WHERE incident_id = %s;",
                        (result.incident_id,),
                    )
                    if result.audit_records:
                        cur.executemany(
                            """
                            INSERT INTO public.agent_executions (
                                incident_id, execution_id, agent_name, status, model_id,
                                inference_mode, duration_ms, input_tokens, output_tokens,
                                total_tokens, cost, api_call_count, output_payload,
                                error, started_at, completed_at
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s);
                            """,
                            [
                                (
                                    result.incident_id,
                                    rec.execution_id,
                                    rec.agent_name.value,
                                    rec.status.value,
                                    rec.model_id,
                                    rec.inference_mode.value,
                                    rec.duration_ms,
                                    rec.token_usage.input_tokens if rec.token_usage else None,
                                    rec.token_usage.output_tokens if rec.token_usage else None,
                                    rec.token_usage.total_tokens if rec.token_usage else None,
                                    rec.token_usage.cost if rec.token_usage else None,
                                    rec.api_call_count,
                                    json.dumps(rec.output, default=str) if rec.output is not None else None,
                                    rec.error,
                                    rec.started_at,
                                    rec.completed_at,
                                )
                                for rec in result.audit_records
                            ],
                        )
                    # Persist hypotheses, validator verdict, and recovery plans cleanly
                    cur.execute("DELETE FROM public.root_cause_hypotheses WHERE incident_id = %s;", (result.incident_id,))
                    if result.hypothesis_output and result.hypothesis_output.hypotheses:
                        cur.executemany(
                            """
                            INSERT INTO public.root_cause_hypotheses (
                                incident_id, hypothesis_id, rank, root_cause_statement,
                                model_confidence_estimate, supporting_evidence_ids,
                                contradictory_evidence_ids, missing_evidence
                            ) VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb);
                            """,
                            [
                                (
                                    result.incident_id,
                                    h.hypothesis_id,
                                    h.rank,
                                    h.root_cause_statement,
                                    h.model_confidence_estimate,
                                    json.dumps(h.supporting_evidence_ids),
                                    json.dumps(h.contradictory_evidence_ids),
                                    json.dumps(h.missing_evidence),
                                )
                                for h in result.hypothesis_output.hypotheses
                            ],
                        )
                    cur.execute("DELETE FROM public.validation_results WHERE incident_id = %s;", (result.incident_id,))
                    if result.validator_output is not None:
                        vo = result.validator_output
                        cur.execute(
                            """
                            INSERT INTO public.validation_results (
                                incident_id, validation_status, incident_confirmed,
                                incident_classification_supported, root_cause_confirmed,
                                remediation_justified, fabricated_evidence_detected, payload
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb);
                            """,
                            (
                                result.incident_id,
                                vo.validation_status.value,
                                vo.incident_confirmed,
                                vo.incident_classification_supported,
                                vo.root_cause_confirmed,
                                vo.remediation_justified,
                                bool(vo.fabricated_evidence_detected),
                                vo.model_dump_json(),
                            ),
                        )
                    cur.execute("DELETE FROM public.recovery_plans WHERE incident_id = %s;", (result.incident_id,))
                    if result.planner_output is not None:
                        po = result.planner_output
                        cur.execute(
                            """
                            INSERT INTO public.recovery_plans (
                                incident_id, diagnostic_only, plan_summary,
                                proposed_actions, verification_plan
                            ) VALUES (%s, %s, %s, %s::jsonb, %s::jsonb);
                            """,
                            (
                                result.incident_id,
                                po.diagnostic_only,
                                po.plan_summary,
                                json.dumps([a.model_dump(mode="json") for a in po.proposed_actions]),
                                json.dumps(po.verification_plan),
                            ),
                        )
                    # Persist structured incident_evidence child rows cleanly
                    cur.execute("DELETE FROM public.incident_evidence WHERE incident_id = %s;", (result.incident_id,))
                    ev_rows = list(result.evidence_snapshot or [])
                    if not ev_rows and result.detector_output:
                        for ev_id in result.detector_output.evidence_ids:
                            ev_rows.append(
                                {
                                    "evidence_id": ev_id,
                                    "evidence_type": "DETECTOR_REF",
                                    "summary": f"Verified detector reference {ev_id}",
                                    "verified": True,
                                    "payload": {"source": "detector_output"},
                                }
                            )
                    if ev_rows:
                        cur.executemany(
                            """
                            INSERT INTO public.incident_evidence (
                                incident_id, evidence_id, evidence_type, summary, verified, payload
                            ) VALUES (%s, %s, %s, %s, %s, %s::jsonb);
                            """,
                            [
                                (
                                    result.incident_id,
                                    str(ev.get("evidence_id") or "ev-unknown"),
                                    str(ev.get("evidence_type") or "OBSERVATION"),
                                    str(ev.get("summary") or "Evidence observation")[:500],
                                    bool(ev.get("verified", True)),
                                    json.dumps(ev.get("payload") or {}),
                                )
                                for ev in ev_rows
                            ],
                        )

        await asyncio.to_thread(_op)

    async def get(self, incident_id: str) -> Optional[IncidentAnalysisResult]:
        def _op() -> Optional[IncidentAnalysisResult]:
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT result_payload FROM public.incidents WHERE incident_id = %s;",
                        (incident_id,),
                    )
                    row = cur.fetchone()
                    if not row:
                        return None
                    return IncidentAnalysisResult.model_validate(row["result_payload"])

        return await asyncio.to_thread(_op)

    async def list_all(
        self,
        limit: int = 100,
        *,
        workspace_id: Optional[str] = None,
        include_simulated: bool = True,
        include_controlled_tests: bool = True,
    ) -> list[IncidentAnalysisResult]:
        def _op() -> list[IncidentAnalysisResult]:
            clauses: list[str] = []
            params: list[Any] = []
            if workspace_id is not None:
                clauses.append("workspace_id = %s")
                params.append(workspace_id)
            if not include_simulated:
                clauses.append("simulated_telemetry = FALSE")
            if not include_controlled_tests:
                clauses.append("is_controlled_test = FALSE")
            where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(limit)
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        f"SELECT result_payload FROM public.incidents {where_sql} ORDER BY created_at DESC LIMIT %s;",
                        params,
                    )
                    return [
                        IncidentAnalysisResult.model_validate(r["result_payload"])
                        for r in cur.fetchall()
                    ]

        return await asyncio.to_thread(_op)


class PlatformStore:
    """Durable workspace-scoped data access layer backed by Supabase PostgreSQL (or in-memory in isolated tests)."""

    def __init__(
        self,
        db: Optional[DatabaseManager] = None,
        buffer: Optional[DurableTelemetryBuffer] = None,
    ) -> None:
        self._db = db
        self._use_pg = bool(db and db.is_db_configured)
        self._buffer: Optional[DurableTelemetryBuffer] = buffer or (
            DurableTelemetryBuffer() if self._use_pg else None
        )
        self._last_telemetry_buffered: int = 0
        # In-memory fallback structures used ONLY when DATABASE_URL is absent (isolated unit tests)
        self._mem_profiles: dict[str, dict[str, Any]] = {}
        self._mem_workspaces: dict[str, dict[str, Any]] = {}
        self._mem_memberships: list[dict[str, Any]] = []
        self._mem_apps: dict[str, dict[str, Any]] = {}
        self._mem_integrations: dict[str, dict[str, Any]] = {}
        self._mem_resources: dict[str, dict[str, Any]] = {}
        self._mem_edges: list[dict[str, Any]] = []
        self._mem_telemetry: list[dict[str, Any]] = []
        self._mem_monitoring: dict[str, dict[str, Any]] = {}
        self._mem_policies: dict[str, dict[str, Any]] = {}
        self._mem_approvals: dict[str, dict[str, Any]] = {}
        self._mem_executions: dict[str, dict[str, Any]] = {}
        self._mem_verifications: list[dict[str, Any]] = []
        self._mem_notifications: list[dict[str, Any]] = []
        self._mem_audit_logs: list[dict[str, Any]] = []
        self._mem_jobs: dict[str, dict[str, Any]] = {}
        self._mem_datasets: dict[str, dict[str, Any]] = {}
        self._mem_evals: list[dict[str, Any]] = []
        self._mem_learning: list[dict[str, Any]] = []
        self._mem_incident_meta: dict[str, dict[str, Any]] = {}
        self._mem_trigger_runs: dict[str, dict[str, Any]] = {}
        self._mem_trigger_requests: dict[str, list[dict[str, Any]]] = {}
        self._mem_ssm_executions: list[dict[str, Any]] = []
        self._mem_transitions: list[dict[str, Any]] = []

    @property
    def durable_postgres_enabled(self) -> bool:
        return self._use_pg

    # --- Users & Workspaces ---
    async def email_exists_in_profiles(self, email: str) -> bool:
        if not self._use_pg:
            return any(p.get("email", "").lower() == email.lower() for p in self._mem_profiles.values())

        def _op() -> bool:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT 1 FROM public.user_profiles WHERE LOWER(email) = LOWER(%s) LIMIT 1;",
                        (email,),
                    )
                    return cur.fetchone() is not None

        return await asyncio.to_thread(_op)

    async def ensure_user_and_workspace(
        self,
        *,
        user_id: str,
        email: str,
        full_name: str = "",
        requested_workspace_id: Optional[str] = None,
        preferred_workspace_name: Optional[str] = None,
    ) -> dict[str, str]:
        if not self._use_pg:
            if user_id not in self._mem_profiles:
                self._mem_profiles[user_id] = {
                    "id": user_id,
                    "email": email,
                    "full_name": full_name,
                    "default_role": UserRole.ADMIN.value,
                }
            memberships = [m for m in self._mem_memberships if m["user_id"] == user_id]
            if requested_workspace_id:
                match = next(
                    (m for m in memberships if m["workspace_id"] == requested_workspace_id),
                    None,
                )
                if match:
                    return {
                        "workspace_id": match["workspace_id"],
                        "role": match["role"],
                        "full_name": self._mem_profiles[user_id]["full_name"],
                    }
                raise PermissionError("User is not a member of requested workspace")
            if not memberships:
                ws_id = str(uuid.uuid4())
                self._mem_workspaces[ws_id] = {
                    "id": ws_id,
                    "slug": f"ws-{ws_id[:8]}",
                    "name": preferred_workspace_name or "Default Workspace",
                    "description": "Primary SENTINEL workspace",
                    "emergency_stop_active": False,
                    "created_at": _utcnow_iso(),
                }
                m = {"workspace_id": ws_id, "user_id": user_id, "role": UserRole.ADMIN.value}
                self._mem_memberships.append(m)
                memberships = [m]
            return {
                "workspace_id": memberships[0]["workspace_id"],
                "role": memberships[0]["role"],
                "full_name": self._mem_profiles[user_id]["full_name"],
            }

        def _op() -> dict[str, str]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.user_profiles (id, email, full_name, default_role)
                        VALUES (%s, %s, %s, 'admin')
                        ON CONFLICT (id) DO UPDATE SET
                            email = EXCLUDED.email,
                            full_name = CASE WHEN EXCLUDED.full_name <> '' THEN EXCLUDED.full_name ELSE public.user_profiles.full_name END,
                            updated_at = NOW()
                        RETURNING full_name;
                        """,
                        (user_id, email, full_name),
                    )
                    prof = cur.fetchone()
                    resolved_name = prof["full_name"] if prof else full_name

                    cur.execute(
                        """
                        SELECT m.workspace_id::text, m.role
                        FROM public.workspace_memberships m
                        WHERE m.user_id = %s
                        ORDER BY m.created_at ASC;
                        """,
                        (user_id,),
                    )
                    rows = cur.fetchall()
                    if requested_workspace_id:
                        match = next(
                            (r for r in rows if r["workspace_id"] == requested_workspace_id),
                            None,
                        )
                        if not match:
                            raise PermissionError("Access denied to requested workspace.")
                        return {
                            "workspace_id": match["workspace_id"],
                            "role": match["role"],
                            "full_name": resolved_name,
                        }
                    if rows:
                        return {
                            "workspace_id": rows[0]["workspace_id"],
                            "role": rows[0]["role"],
                            "full_name": resolved_name,
                        }
                    ws_id = str(uuid.uuid4())
                    slug = f"sentinel-{ws_id[:8]}"
                    cur.execute(
                        """
                        INSERT INTO public.workspaces (id, slug, name, description)
                        VALUES (%s, %s, %s, 'Primary SENTINEL Workspace');
                        """,
                        (ws_id, slug, preferred_workspace_name or "Primary Workspace"),
                    )
                    cur.execute(
                        """
                        INSERT INTO public.workspace_memberships (workspace_id, user_id, role)
                        VALUES (%s, %s, 'admin');
                        """,
                        (ws_id, user_id),
                    )
                    return {
                        "workspace_id": ws_id,
                        "role": UserRole.ADMIN.value,
                        "full_name": resolved_name,
                    }

        return await asyncio.to_thread(_op)

    async def list_workspaces(self, user_id: str) -> list[dict[str, Any]]:
        if not self._use_pg:
            ws_ids = {m["workspace_id"] for m in self._mem_memberships if m["user_id"] == user_id}
            return [dict(self._mem_workspaces[w]) for w in ws_ids if w in self._mem_workspaces]

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT w.id::text, w.slug, w.name, w.description,
                               w.emergency_stop_active, w.emergency_stop_reason,
                               w.created_at, m.role
                        FROM public.workspaces w
                        JOIN public.workspace_memberships m ON m.workspace_id = w.id
                        WHERE m.user_id = %s
                        ORDER BY w.created_at ASC;
                        """,
                        (user_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def create_workspace(self, user_id: str, name: str, description: str) -> dict[str, Any]:
        ws_id = str(uuid.uuid4())
        slug = f"{name.lower().replace(' ', '-')[:24]}-{ws_id[:6]}"
        if not self._use_pg:
            row = {
                "id": ws_id,
                "slug": slug,
                "name": name,
                "description": description,
                "emergency_stop_active": False,
                "created_at": _utcnow_iso(),
            }
            self._mem_workspaces[ws_id] = row
            self._mem_memberships.append({"workspace_id": ws_id, "user_id": user_id, "role": "admin"})
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.workspaces (id, slug, name, description)
                        VALUES (%s, %s, %s, %s)
                        RETURNING id::text, slug, name, description, emergency_stop_active, created_at;
                        """,
                        (ws_id, slug, name, description),
                    )
                    ws = dict(cur.fetchone())
                    cur.execute(
                        "INSERT INTO public.workspace_memberships (workspace_id, user_id, role) VALUES (%s, %s, 'admin');",
                        (ws_id, user_id),
                    )
                    return ws

        return await asyncio.to_thread(_op)

    async def get_emergency_stop(self, workspace_id: str) -> dict[str, Any]:
        if not self._use_pg:
            ws = self._mem_workspaces.get(workspace_id, {})
            return {
                "active": bool(ws.get("emergency_stop_active", False)),
                "reason": ws.get("emergency_stop_reason"),
            }

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT emergency_stop_active, emergency_stop_reason, emergency_stop_at FROM public.workspaces WHERE id = %s;",
                        (workspace_id,),
                    )
                    row = cur.fetchone()
                    if not row:
                        return {"active": False, "reason": None, "updated_at": None}
                    return {
                        "active": bool(row["emergency_stop_active"]),
                        "reason": row["emergency_stop_reason"],
                        "updated_at": row["emergency_stop_at"],
                    }

        return await asyncio.to_thread(_op)

    async def set_emergency_stop(
        self, workspace_id: str, user_id: str, active: bool, reason: str
    ) -> dict[str, Any]:
        if not self._use_pg:
            if workspace_id in self._mem_workspaces:
                self._mem_workspaces[workspace_id]["emergency_stop_active"] = active
                self._mem_workspaces[workspace_id]["emergency_stop_reason"] = reason
            return {"active": active, "reason": reason}

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE public.workspaces
                        SET emergency_stop_active = %s,
                            emergency_stop_reason = %s,
                            emergency_stop_by = %s,
                            emergency_stop_at = NOW(),
                            updated_at = NOW()
                        WHERE id = %s
                        RETURNING emergency_stop_active AS active, emergency_stop_reason AS reason, emergency_stop_at AS updated_at;
                        """,
                        (active, reason, user_id, workspace_id),
                    )
                    return dict(cur.fetchone() or {"active": active, "reason": reason})

        return await asyncio.to_thread(_op)

    # --- Applications ---
    async def create_application(self, workspace_id: str, data: dict[str, Any]) -> dict[str, Any]:
        app_id = str(uuid.uuid4())
        if not self._use_pg:
            row = {
                "id": app_id,
                "workspace_id": workspace_id,
                "monitoring_status": "HEALTHY",
                "monitoring_paused": False,
                "last_checked_at": None,
                "created_at": _utcnow_iso(),
                **data,
            }
            self._mem_apps[app_id] = row
            self._mem_monitoring[app_id] = {
                "application_id": app_id,
                "workspace_id": workspace_id,
                "enabled": True,
                "polling_interval_seconds": data.get("monitoring_interval_seconds", 60),
                "cooldown_seconds": 300,
                "last_heartbeat_at": None,
                "last_status": "INITIALIZED",
            }
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.applications (
                            id, workspace_id, name, description, app_url, health_endpoint,
                            environment, application_type, cloud_provider, region,
                            criticality, monitoring_interval_seconds, resource_identifiers,
                            authorized_recovery_actions
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb)
                        RETURNING id::text, workspace_id::text, name, description, app_url, health_endpoint,
                                  environment, application_type, cloud_provider, region, criticality,
                                  monitoring_interval_seconds, monitoring_status, monitoring_paused,
                                  last_checked_at, resource_identifiers, authorized_recovery_actions, created_at;
                        """,
                        (
                            app_id,
                            workspace_id,
                            data["name"],
                            data.get("description", ""),
                            data.get("app_url"),
                            data.get("health_endpoint"),
                            data["environment"],
                            data.get("application_type", "microservice"),
                            data.get("cloud_provider", "AWS"),
                            data.get("region", "ap-south-1"),
                            data.get("criticality", "MEDIUM"),
                            data.get("monitoring_interval_seconds", 60),
                            json.dumps(data.get("resource_identifiers", [])),
                            json.dumps(data.get("authorized_recovery_actions", [])),
                        ),
                    )
                    app_row = dict(cur.fetchone())
                    cur.execute(
                        """
                        INSERT INTO public.monitoring_configs (workspace_id, application_id, polling_interval_seconds)
                        VALUES (%s, %s, %s)
                        ON CONFLICT (application_id) DO NOTHING;
                        """,
                        (workspace_id, app_id, data.get("monitoring_interval_seconds", 60)),
                    )
                    return app_row

        return await asyncio.to_thread(_op)

    async def list_applications(self, workspace_id: str) -> list[dict[str, Any]]:
        if not self._use_pg:
            return [
                dict(a) for a in self._mem_apps.values() if a["workspace_id"] == workspace_id
            ]

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, name, description, app_url, health_endpoint,
                               environment, application_type, cloud_provider, region, criticality,
                               monitoring_interval_seconds, monitoring_status, monitoring_paused,
                               last_checked_at, resource_identifiers, authorized_recovery_actions, created_at
                        FROM public.applications
                        WHERE workspace_id = %s
                        ORDER BY created_at DESC;
                        """,
                        (workspace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def get_application(self, workspace_id: str, app_id: str) -> Optional[dict[str, Any]]:
        if not self._use_pg:
            row = self._mem_apps.get(app_id)
            if row and row["workspace_id"] == workspace_id:
                return dict(row)
            return None

        def _op() -> Optional[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, name, description, app_url, health_endpoint,
                               environment, application_type, cloud_provider, region, criticality,
                               monitoring_interval_seconds, monitoring_status, monitoring_paused,
                               last_checked_at, resource_identifiers, authorized_recovery_actions, created_at
                        FROM public.applications
                        WHERE id = %s AND workspace_id = %s;
                        """,
                        (app_id, workspace_id),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None

        return await asyncio.to_thread(_op)

    async def update_application(
        self, workspace_id: str, app_id: str, patch: dict[str, Any]
    ) -> Optional[dict[str, Any]]:
        clean = {k: v for k, v in patch.items() if v is not None}
        if not clean:
            return await self.get_application(workspace_id, app_id)
        if not self._use_pg:
            row = self._mem_apps.get(app_id)
            if not row or row["workspace_id"] != workspace_id:
                return None
            row.update(clean)
            if "monitoring_paused" in clean and app_id in self._mem_monitoring:
                self._mem_monitoring[app_id]["enabled"] = not clean["monitoring_paused"]
            return dict(row)

        def _op() -> Optional[dict[str, Any]]:
            assert self._db is not None
            sets = []
            vals: list[Any] = []
            for k, v in clean.items():
                if k in {"resource_identifiers", "authorized_recovery_actions"}:
                    sets.append(f"{k} = %s::jsonb")
                    vals.append(json.dumps(v))
                else:
                    sets.append(f"{k} = %s")
                    vals.append(v)
            sets.append("updated_at = NOW()")
            vals.extend([app_id, workspace_id])
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        f"""
                        UPDATE public.applications
                        SET {', '.join(sets)}
                        WHERE id = %s AND workspace_id = %s
                        RETURNING id::text, workspace_id::text, name, description, app_url, health_endpoint,
                                  environment, application_type, cloud_provider, region, criticality,
                                  monitoring_interval_seconds, monitoring_status, monitoring_paused,
                                  last_checked_at, resource_identifiers, authorized_recovery_actions, created_at;
                        """,
                        vals,
                    )
                    row = cur.fetchone()
                    if row and "monitoring_paused" in clean:
                        cur.execute(
                            "UPDATE public.monitoring_configs SET enabled = %s, updated_at = NOW() WHERE application_id = %s;",
                            (not clean["monitoring_paused"], app_id),
                        )
                    return dict(row) if row else None

        return await asyncio.to_thread(_op)

    async def delete_application(self, workspace_id: str, app_id: str) -> bool:
        if not self._use_pg:
            row = self._mem_apps.get(app_id)
            if not row or row["workspace_id"] != workspace_id:
                return False
            del self._mem_apps[app_id]
            return True

        def _op() -> bool:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM public.applications WHERE id = %s AND workspace_id = %s RETURNING id;",
                        (app_id, workspace_id),
                    )
                    return cur.fetchone() is not None

        return await asyncio.to_thread(_op)

    # --- Integrations ---
    async def create_integration(self, workspace_id: str, data: dict[str, Any]) -> dict[str, Any]:
        int_id = str(uuid.uuid4())
        if not self._use_pg:
            row = {
                "id": int_id,
                "workspace_id": workspace_id,
                "status": "CONFIGURED_UNVERIFIED",
                "capability_state": data.get("capability_state", "MONITORING_ONLY"),
                "capabilities": data.get("capabilities", []),
                "last_verified_at": None,
                "last_sync_at": None,
                "last_error": None,
                "created_at": _utcnow_iso(),
                **data,
            }
            self._mem_integrations[int_id] = row
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.integrations (
                            id, workspace_id, application_id, category, provider_key,
                            display_name, status, capability_state, capabilities, config, secret_ref
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)
                        RETURNING id::text, workspace_id::text, application_id::text, category,
                                  provider_key, display_name, status, capability_state, capabilities,
                                  config, secret_ref, last_verified_at, last_sync_at, last_error, created_at;
                        """,
                        (
                            int_id,
                            workspace_id,
                            data.get("application_id"),
                            data["category"],
                            data["provider_key"],
                            data["display_name"],
                            data.get("status", "CONFIGURED_UNVERIFIED"),
                            data.get("capability_state", "MONITORING_ONLY"),
                            json.dumps(data.get("capabilities", [])),
                            json.dumps(data.get("config", {})),
                            data.get("secret_ref"),
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def list_integrations(self, workspace_id: str) -> list[dict[str, Any]]:
        if not self._use_pg:
            return [
                dict(i)
                for i in self._mem_integrations.values()
                if i["workspace_id"] == workspace_id
            ]

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, application_id::text, category,
                               provider_key, display_name, status, capability_state, capabilities,
                               config, secret_ref, last_verified_at, last_sync_at, last_error, created_at
                        FROM public.integrations
                        WHERE workspace_id = %s
                        ORDER BY created_at DESC;
                        """,
                        (workspace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def get_integration(self, workspace_id: str, integration_id: str) -> Optional[dict[str, Any]]:
        if not self._use_pg:
            row = self._mem_integrations.get(integration_id)
            if row and row["workspace_id"] == workspace_id:
                return dict(row)
            return None

        def _op() -> Optional[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, application_id::text, category,
                               provider_key, display_name, status, capability_state, capabilities,
                               config, secret_ref, last_verified_at, last_sync_at, last_error, created_at
                        FROM public.integrations
                        WHERE id = %s AND workspace_id = %s;
                        """,
                        (integration_id, workspace_id),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None

        return await asyncio.to_thread(_op)

    async def update_integration_status(
        self,
        workspace_id: str,
        integration_id: str,
        *,
        status: str,
        capability_state: str,
        capabilities: Optional[list[str]] = None,
        last_error: Optional[str] = None,
        verified: bool = False,
        config_patch: Optional[dict[str, Any]] = None,
    ) -> Optional[dict[str, Any]]:
        if not self._use_pg:
            row = self._mem_integrations.get(integration_id)
            if not row or row["workspace_id"] != workspace_id:
                return None
            row["status"] = status
            row["capability_state"] = capability_state
            if capabilities is not None:
                row["capabilities"] = capabilities
            if config_patch:
                row.setdefault("config", {}).update(config_patch)
            row["last_error"] = last_error
            if verified:
                row["last_verified_at"] = _utcnow_iso()
                row["last_sync_at"] = _utcnow_iso()
            return dict(row)

        def _op() -> Optional[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE public.integrations
                        SET status = %s,
                            capability_state = %s,
                            capabilities = COALESCE(%s::jsonb, capabilities),
                            config = COALESCE(config, '{}'::jsonb) || COALESCE(%s::jsonb, '{}'::jsonb),
                            last_error = %s,
                            last_verified_at = CASE WHEN %s THEN NOW() ELSE last_verified_at END,
                            last_sync_at = CASE WHEN %s THEN NOW() ELSE last_sync_at END,
                            updated_at = NOW()
                        WHERE id = %s AND workspace_id = %s
                        RETURNING id::text, workspace_id::text, application_id::text, category,
                                  provider_key, display_name, status, capability_state, capabilities,
                                  config, secret_ref, last_verified_at, last_sync_at, last_error, created_at;
                        """,
                        (
                            status,
                            capability_state,
                            json.dumps(capabilities) if capabilities is not None else None,
                            json.dumps(config_patch) if config_patch is not None else None,
                            last_error,
                            verified,
                            verified,
                            integration_id,
                            workspace_id,
                        ),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None

        return await asyncio.to_thread(_op)

    async def delete_integration(self, workspace_id: str, integration_id: str) -> bool:
        if not self._use_pg:
            row = self._mem_integrations.get(integration_id)
            if not row or row["workspace_id"] != workspace_id:
                return False
            del self._mem_integrations[integration_id]
            return True

        def _op() -> bool:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM public.integrations WHERE id = %s AND workspace_id = %s RETURNING id;",
                        (integration_id, workspace_id),
                    )
                    return cur.fetchone() is not None

        return await asyncio.to_thread(_op)

    # --- Resources & Knowledge Graph ---
    async def upsert_resource(self, workspace_id: str, data: dict[str, Any]) -> dict[str, Any]:
        ext_id = data["external_resource_id"]
        if not self._use_pg:
            key = f"{workspace_id}:{ext_id}"
            existing = self._mem_resources.get(key)
            new_health = data.get("health_status", "UNKNOWN")
            new_mon = data.get("monitoring_status", "HEALTHY")
            if existing and (
                existing.get("health_status") != new_health
                or existing.get("monitoring_status") != new_mon
            ):
                self._mem_transitions.append(
                    {
                        "id": str(uuid.uuid4()),
                        "workspace_id": workspace_id,
                        "application_id": data.get("application_id"),
                        "resource_id": ext_id,
                        "resource_type": data["resource_type"],
                        "previous_status": existing.get("monitoring_status"),
                        "new_status": new_mon,
                        "previous_health": existing.get("health_status"),
                        "new_health": new_health,
                        "source": data.get("provider", "UNKNOWN"),
                        "ssm_command_id": (data.get("metadata") or {}).get("ssm_command_id"),
                        "details": {"name": data.get("name")},
                        "transitioned_at": _utcnow_iso(),
                    }
                )
            row = {
                "id": existing["id"] if existing else str(uuid.uuid4()),
                "workspace_id": workspace_id,
                "last_collected_at": _utcnow_iso(),
                **data,
            }
            self._mem_resources[key] = row
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            res_id = str(uuid.uuid4())
            new_health = data.get("health_status", "UNKNOWN")
            new_mon = data.get("monitoring_status", "HEALTHY")
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT health_status, monitoring_status
                        FROM public.infrastructure_resources
                        WHERE workspace_id = %s AND external_resource_id = %s;
                        """,
                        (workspace_id, ext_id),
                    )
                    prev = cur.fetchone()
                    if prev and (
                        prev["health_status"] != new_health or prev["monitoring_status"] != new_mon
                    ):
                        cur.execute(
                            """
                            INSERT INTO public.resource_state_transitions (
                                workspace_id, application_id, resource_id, resource_type,
                                previous_status, new_status, previous_health, new_health,
                                source, ssm_command_id, details
                            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb);
                            """,
                            (
                                workspace_id,
                                data.get("application_id"),
                                ext_id,
                                data["resource_type"],
                                prev["monitoring_status"],
                                new_mon,
                                prev["health_status"],
                                new_health,
                                data.get("provider", "UNKNOWN"),
                                (data.get("metadata") or {}).get("ssm_command_id"),
                                json.dumps({"name": data.get("name")}),
                            ),
                        )
                    cur.execute(
                        """
                        INSERT INTO public.infrastructure_resources (
                            id, workspace_id, application_id, integration_id,
                            external_resource_id, name, resource_type, provider,
                            region, environment, health_status, monitoring_status,
                            allow_auto_restart, allow_auto_scale, permissions_verified,
                            last_collected_at, metadata
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW(), %s::jsonb)
                        ON CONFLICT (workspace_id, external_resource_id) DO UPDATE SET
                            name = EXCLUDED.name,
                            application_id = COALESCE(EXCLUDED.application_id, public.infrastructure_resources.application_id),
                            integration_id = COALESCE(EXCLUDED.integration_id, public.infrastructure_resources.integration_id),
                            health_status = EXCLUDED.health_status,
                            monitoring_status = EXCLUDED.monitoring_status,
                            permissions_verified = EXCLUDED.permissions_verified,
                            last_collected_at = NOW(),
                            metadata = EXCLUDED.metadata,
                            updated_at = NOW()
                        RETURNING id::text, workspace_id::text, application_id::text, integration_id::text,
                                  external_resource_id, name, resource_type, provider, region,
                                  environment, health_status, monitoring_status, allow_auto_restart,
                                  allow_auto_scale, permissions_verified, last_collected_at, metadata;
                        """,
                        (
                            res_id,
                            workspace_id,
                            data.get("application_id"),
                            data.get("integration_id"),
                            ext_id,
                            data["name"],
                            data["resource_type"],
                            data["provider"],
                            data.get("region"),
                            data.get("environment", "UNKNOWN"),
                            new_health,
                            new_mon,
                            bool(data.get("allow_auto_restart", False)),
                            bool(data.get("allow_auto_scale", False)),
                            bool(data.get("permissions_verified", False)),
                            json.dumps(data.get("metadata", {})),
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def list_resources(self, workspace_id: str) -> list[dict[str, Any]]:
        if not self._use_pg:
            return [
                dict(r) for r in self._mem_resources.values() if r["workspace_id"] == workspace_id
            ]

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, application_id::text, integration_id::text,
                               external_resource_id, name, resource_type, provider, region,
                               environment, health_status, monitoring_status, allow_auto_restart,
                               allow_auto_scale, permissions_verified, last_collected_at, metadata
                        FROM public.infrastructure_resources
                        WHERE workspace_id = %s
                        ORDER BY updated_at DESC;
                        """,
                        (workspace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def add_graph_edge(self, workspace_id: str, edge: dict[str, Any]) -> dict[str, Any]:
        if not self._use_pg:
            row = {"id": str(uuid.uuid4()), "workspace_id": workspace_id, **edge}
            self._mem_edges.append(row)
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.resource_relationships (
                            workspace_id, source_node_id, source_type, relationship_type,
                            target_node_id, target_type, provenance, evidence_id, metadata
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                        ON CONFLICT (workspace_id, source_node_id, relationship_type, target_node_id) DO UPDATE SET
                            provenance = EXCLUDED.provenance,
                            metadata = EXCLUDED.metadata
                        RETURNING id::text, source_node_id, source_type, relationship_type,
                                  target_node_id, target_type, provenance, evidence_id, metadata;
                        """,
                        (
                            workspace_id,
                            edge["source_node_id"],
                            edge["source_type"],
                            edge["relationship_type"],
                            edge["target_node_id"],
                            edge["target_type"],
                            edge.get("provenance", "MANUAL"),
                            edge.get("evidence_id"),
                            json.dumps(edge.get("metadata", {})),
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def list_graph_edges(self, workspace_id: str) -> list[dict[str, Any]]:
        if not self._use_pg:
            return [dict(e) for e in self._mem_edges if e["workspace_id"] == workspace_id]

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, source_node_id, source_type, relationship_type,
                               target_node_id, target_type, provenance, evidence_id, metadata
                        FROM public.resource_relationships
                        WHERE workspace_id = %s;
                        """,
                        (workspace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    # --- Telemetry & Monitoring ---
    async def save_telemetry_records(
        self,
        workspace_id: str,
        records: list[dict[str, Any]],
        *,
        deduplicate_timestamps: bool = False,
    ) -> int:
        if not records:
            return 0
        if not self._use_pg:
            inserted = 0
            for r in records:
                obs = r.get("observed_at") or _utcnow_iso()
                obs_str = obs.isoformat() if isinstance(obs, datetime) else str(obs)
                if deduplicate_timestamps and r.get("observed_at") is not None:
                    dup = any(
                        t["workspace_id"] == workspace_id
                        and t["resource_id"] == r["resource_id"]
                        and t.get("metric_name") == r.get("metric_name")
                        and t["source"] == r["source"]
                        and str(t.get("observed_at")) == obs_str
                        for t in self._mem_telemetry
                    )
                    if dup:
                        continue
                self._mem_telemetry.append(
                    {"id": str(uuid.uuid4()), "workspace_id": workspace_id, **r, "observed_at": obs_str}
                )
                inserted += 1
            self._mem_telemetry = self._mem_telemetry[-2500:]
            return inserted

        def _op_pg() -> int:
            assert self._db is not None
            inserted = 0
            to_insert = records
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    if deduplicate_timestamps:
                        dated = [r for r in records if r.get("observed_at") is not None]
                        if dated:
                            rids = list({r["resource_id"] for r in dated})
                            cur.execute(
                                """
                                SELECT resource_id, metric_name, source, observed_at
                                FROM public.telemetry_records
                                WHERE workspace_id = %s AND resource_id = ANY(%s);
                                """,
                                (workspace_id, rids),
                            )
                            existing_keys = {
                                (
                                    row["resource_id"],
                                    row["metric_name"],
                                    row["source"],
                                    row["observed_at"].astimezone(timezone.utc)
                                    if isinstance(row["observed_at"], datetime) and row["observed_at"].tzinfo
                                    else row["observed_at"],
                                )
                                for row in cur.fetchall()
                            }
                            filtered: list[dict[str, Any]] = []
                            for r in records:
                                obs_at = r.get("observed_at")
                                if obs_at is not None:
                                    norm_ts = (
                                        obs_at.astimezone(timezone.utc)
                                        if isinstance(obs_at, datetime) and obs_at.tzinfo
                                        else obs_at
                                    )
                                    key = (r["resource_id"], r.get("metric_name"), r["source"], norm_ts)
                                    if key in existing_keys:
                                        continue
                                    existing_keys.add(key)
                                filtered.append(r)
                            to_insert = filtered
                    if to_insert:
                        rows_params = [
                            (
                                workspace_id,
                                r.get("application_id"),
                                r["resource_id"],
                                r["evidence_id"],
                                r["observation_type"],
                                r.get("metric_name"),
                                r.get("numeric_value"),
                                r.get("unit"),
                                r.get("availability", "PRESENT"),
                                r.get("freshness_status", "FRESH"),
                                r["source"],
                                r.get("environment", "UNKNOWN"),
                                bool(r.get("simulated", False)),
                                r.get("trigger_run_id"),
                                r.get("test_correlation_id"),
                                bool(r.get("is_controlled_test", False)),
                                json.dumps(r.get("payload", {})),
                                r.get("observed_at"),
                            )
                            for r in to_insert
                        ]
                        cur.executemany(
                            """
                            INSERT INTO public.telemetry_records (
                                workspace_id, application_id, resource_id, evidence_id,
                                observation_type, metric_name, numeric_value, unit,
                                availability, freshness_status, source, environment,
                                simulated, trigger_run_id, test_correlation_id,
                                is_controlled_test, payload, observed_at
                            ) VALUES (
                                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                                %s, %s, %s, %s::jsonb, COALESCE(%s, NOW())
                            );
                            """,
                            rows_params,
                        )
                        inserted = len(rows_params)
            return inserted

        try:
            res = await asyncio.to_thread(_op_pg)
            return res
        except Exception:
            if self._buffer is not None:
                queued = await asyncio.to_thread(self._buffer.enqueue_telemetry, workspace_id, records)
                self._last_telemetry_buffered += queued
            raise

    async def list_telemetry_records(
        self,
        workspace_id: str,
        *,
        application_id: Optional[str] = None,
        resource_id: Optional[str] = None,
        metric_name: Optional[str] = None,
        source: Optional[str] = None,
        trigger_run_id: Optional[str] = None,
        include_controlled_tests: bool = True,
        hours: Optional[int] = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        if not self._use_pg:
            rows = [t for t in self._mem_telemetry if t["workspace_id"] == workspace_id]
            if application_id:
                rows = [t for t in rows if t.get("application_id") == application_id]
            if resource_id:
                rows = [t for t in rows if t.get("resource_id") == resource_id]
            if metric_name:
                rows = [t for t in rows if t.get("metric_name") == metric_name]
            if source:
                rows = [t for t in rows if t.get("source") == source]
            if trigger_run_id:
                rows = [t for t in rows if t.get("trigger_run_id") == trigger_run_id]
            if not include_controlled_tests:
                rows = [t for t in rows if not t.get("is_controlled_test", False)]
            return list(reversed(rows[-limit:]))

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            clauses = ["workspace_id = %s"]
            params: list[Any] = [workspace_id]
            if application_id:
                clauses.append("application_id = %s")
                params.append(application_id)
            if resource_id:
                clauses.append("resource_id = %s")
                params.append(resource_id)
            if metric_name:
                clauses.append("metric_name = %s")
                params.append(metric_name)
            if source:
                clauses.append("source = %s")
                params.append(source)
            if trigger_run_id:
                clauses.append("trigger_run_id = %s")
                params.append(trigger_run_id)
            if not include_controlled_tests:
                clauses.append("is_controlled_test = FALSE")
            if hours is not None and hours > 0:
                clauses.append("observed_at >= NOW() - (%s * INTERVAL '1 hour')")
                params.append(int(hours))
            params.append(limit)
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        f"""
                        SELECT id::text, application_id::text, resource_id, evidence_id,
                               observation_type, metric_name, numeric_value, unit,
                               availability, freshness_status, source, environment,
                               simulated, trigger_run_id::text, test_correlation_id,
                               is_controlled_test, payload, observed_at
                        FROM public.telemetry_records
                        WHERE {' AND '.join(clauses)}
                        ORDER BY observed_at DESC
                        LIMIT %s;
                        """,
                        params,
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def build_historical_context(
        self,
        workspace_id: str,
        application_id: Optional[str],
        resource_ids: list[str],
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        """Retrieve real PostgreSQL baselines, similar incidents, learning notes, and recovery outcomes."""
        if not self._use_pg:
            relevant = [
                t
                for t in self._mem_telemetry
                if t["workspace_id"] == workspace_id
                and (
                    (application_id and t.get("application_id") == application_id)
                    or t["resource_id"] in resource_ids
                )
                and t.get("numeric_value") is not None
            ]
            by_metric: dict[str, list[float]] = {}
            unit_map: dict[str, str] = {}
            for r in relevant:
                mn = r.get("metric_name")
                if mn:
                    by_metric.setdefault(mn, []).append(float(r["numeric_value"]))
                    if r.get("unit"):
                        unit_map[mn] = r["unit"]
            hist_obs = []
            for idx, (mn, vals) in enumerate(list(by_metric.items())[:8], start=1):
                avg_v = round(sum(vals) / len(vals), 2)
                hist_obs.append(
                    {
                        "evidence_id": f"ev-hist-base-{idx}",
                        "metric_name": mn,
                        "window_description": f"recorded history ({len(vals)} samples)",
                        "summary": f"Baseline avg={avg_v}, min={min(vals)}, max={max(vals)} {unit_map.get(mn, '')}".strip(),
                        "baseline_value": avg_v,
                        "unit": unit_map.get(mn),
                    }
                )
            return hist_obs, {"similar_incidents": [], "learning_records": [], "prior_recoveries": []}

        def _op() -> tuple[list[dict[str, Any]], dict[str, Any]]:
            assert self._db is not None
            hist_obs: list[dict[str, Any]] = []
            summary: dict[str, Any] = {
                "similar_incidents": [],
                "learning_records": [],
                "prior_recoveries": [],
            }
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT metric_name,
                               MAX(unit) AS unit,
                               COUNT(*) AS sample_count,
                               ROUND(AVG(numeric_value)::numeric, 2)::float AS avg_val,
                               ROUND(MIN(numeric_value)::numeric, 2)::float AS min_val,
                               ROUND(MAX(numeric_value)::numeric, 2)::float AS max_val
                        FROM public.telemetry_records
                        WHERE workspace_id = %s
                          AND simulated = FALSE
                          AND is_controlled_test = FALSE
                          AND observation_type = 'METRIC'
                          AND numeric_value IS NOT NULL
                          AND (application_id = %s OR resource_id = ANY(%s))
                          AND observed_at >= NOW() - INTERVAL '7 days'
                        GROUP BY metric_name
                        ORDER BY sample_count DESC
                        LIMIT 10;
                        """,
                        (workspace_id, application_id, resource_ids or ["__none__"]),
                    )
                    for idx, row in enumerate(cur.fetchall(), start=1):
                        hist_obs.append(
                            {
                                "evidence_id": f"ev-hist-pg-{idx}",
                                "metric_name": row["metric_name"],
                                "window_description": f"past 7d ({row['sample_count']} samples)",
                                "summary": (
                                    f"Baseline avg={row['avg_val']}, min={row['min_val']}, "
                                    f"max={row['max_val']} {row['unit'] or ''}".strip()
                                ),
                                "baseline_value": row["avg_val"],
                                "unit": row["unit"],
                            }
                        )

                    cur.execute(
                        """
                        SELECT incident_id, incident_type, severity, validation_status,
                               lifecycle_status, resolution_summary, created_at
                        FROM public.incidents
                        WHERE workspace_id = %s
                          AND simulated_telemetry = FALSE
                          AND is_controlled_test = FALSE
                          AND incident_detected = TRUE
                          AND (application_id = %s OR resource_id = ANY(%s))
                        ORDER BY created_at DESC
                        LIMIT 5;
                        """,
                        (workspace_id, application_id, resource_ids or ["__none__"]),
                    )
                    summary["similar_incidents"] = [dict(r) for r in cur.fetchall()]

                    cur.execute(
                        """
                        SELECT incident_id, incident_type, confirmed_root_cause,
                               effective_action_id, recovery_effective, created_at
                        FROM public.learning_records
                        WHERE workspace_id = %s
                        ORDER BY created_at DESC
                        LIMIT 5;
                        """,
                        (workspace_id,),
                    )
                    summary["learning_records"] = [dict(r) for r in cur.fetchall()]

                    cur.execute(
                        """
                        SELECT action_id, target_resource_id, mode, status, created_at
                        FROM public.recovery_executions
                        WHERE workspace_id = %s AND mode <> 'SIMULATED'
                        ORDER BY created_at DESC
                        LIMIT 5;
                        """,
                        (workspace_id,),
                    )
                    summary["prior_recoveries"] = [dict(r) for r in cur.fetchall()]
            return hist_obs, summary

        return await asyncio.to_thread(_op)

    async def update_monitoring_config(
        self,
        workspace_id: str,
        application_id: str,
        *,
        last_status: str,
        last_error: Optional[str] = None,
    ) -> None:
        if not self._use_pg:
            cfg = self._mem_monitoring.get(application_id)
            if cfg is not None:
                cfg["last_heartbeat_at"] = _utcnow_iso()
                cfg["last_status"] = last_status
                cfg["last_error"] = last_error
            return

        def _op() -> None:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.monitoring_configs (
                            workspace_id, application_id, last_heartbeat_at, last_status, last_error
                        ) VALUES (%s, %s, NOW(), %s, %s)
                        ON CONFLICT (application_id) DO UPDATE SET
                            last_heartbeat_at = NOW(),
                            last_status = EXCLUDED.last_status,
                            last_error = EXCLUDED.last_error,
                            updated_at = NOW();
                        """,
                        (workspace_id, application_id, last_status, last_error),
                    )

        await asyncio.to_thread(_op)

    # --- Policies, Approvals, Recovery Executions & Verification ---
    async def create_policy(self, workspace_id: str, data: dict[str, Any]) -> dict[str, Any]:
        pol_id = str(uuid.uuid4())
        if not self._use_pg:
            row = {"id": pol_id, "workspace_id": workspace_id, "created_at": _utcnow_iso(), **data}
            self._mem_policies[pol_id] = row
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.automation_policies (
                            id, workspace_id, application_id, name, environment, enabled,
                            allowed_actions, max_retries, cooldown_seconds, max_scale_step,
                            require_human_approval, live_execution_enabled
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s)
                        RETURNING id::text, workspace_id::text, application_id::text, name, environment,
                                  enabled, allowed_actions, max_retries, cooldown_seconds,
                                  max_scale_step, require_human_approval, live_execution_enabled, created_at;
                        """,
                        (
                            pol_id,
                            workspace_id,
                            data.get("application_id"),
                            data["name"],
                            data["environment"],
                            data.get("enabled", True),
                            json.dumps(data.get("allowed_actions", [])),
                            data.get("max_retries", 2),
                            data.get("cooldown_seconds", 300),
                            data.get("max_scale_step", 2),
                            data.get("require_human_approval", True),
                            data.get("live_execution_enabled", False),
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def list_policies(self, workspace_id: str) -> list[dict[str, Any]]:
        if not self._use_pg:
            return [dict(p) for p in self._mem_policies.values() if p["workspace_id"] == workspace_id]

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, application_id::text, name, environment,
                               enabled, allowed_actions, max_retries, cooldown_seconds,
                               max_scale_step, require_human_approval, live_execution_enabled, created_at
                        FROM public.automation_policies
                        WHERE workspace_id = %s
                        ORDER BY created_at DESC;
                        """,
                        (workspace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def create_approval_request(
        self, workspace_id: str, data: dict[str, Any]
    ) -> dict[str, Any]:
        req_id = str(uuid.uuid4())
        if not self._use_pg:
            row = {
                "id": req_id,
                "workspace_id": workspace_id,
                "status": "PENDING",
                "created_at": _utcnow_iso(),
                **data,
            }
            self._mem_approvals[req_id] = row
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.approval_requests (
                            id, workspace_id, incident_id, proposal_id, action_id,
                            target_resource_id, environment, risk_decision, requested_by
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        RETURNING id::text, workspace_id::text, incident_id, proposal_id, action_id,
                                  target_resource_id, environment, risk_decision, status,
                                  requested_by, decided_by, decision_reason, created_at, decided_at;
                        """,
                        (
                            req_id,
                            workspace_id,
                            data["incident_id"],
                            data["proposal_id"],
                            data["action_id"],
                            data["target_resource_id"],
                            data["environment"],
                            data["risk_decision"],
                            data["requested_by"],
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def decide_approval(
        self,
        workspace_id: str,
        approval_id: str,
        *,
        decision: str,
        decided_by: str,
        reason: str,
    ) -> Optional[dict[str, Any]]:
        if not self._use_pg:
            row = self._mem_approvals.get(approval_id)
            if not row or row["workspace_id"] != workspace_id:
                return None
            row["status"] = decision
            row["decided_by"] = decided_by
            row["decision_reason"] = reason
            row["decided_at"] = _utcnow_iso()
            return dict(row)

        def _op() -> Optional[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE public.approval_requests
                        SET status = %s, decided_by = %s, decision_reason = %s, decided_at = NOW()
                        WHERE id = %s AND workspace_id = %s
                        RETURNING id::text, workspace_id::text, incident_id, proposal_id, action_id,
                                  target_resource_id, environment, risk_decision, status,
                                  requested_by, decided_by, decision_reason, created_at, decided_at;
                        """,
                        (decision, decided_by, reason, approval_id, workspace_id),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None

        return await asyncio.to_thread(_op)

    async def list_approvals(self, workspace_id: str) -> list[dict[str, Any]]:
        if not self._use_pg:
            return [dict(a) for a in self._mem_approvals.values() if a["workspace_id"] == workspace_id]

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, incident_id, proposal_id, action_id,
                               target_resource_id, environment, risk_decision, status,
                               requested_by, decided_by, decision_reason, created_at, decided_at
                        FROM public.approval_requests
                        WHERE workspace_id = %s
                        ORDER BY created_at DESC;
                        """,
                        (workspace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def save_recovery_execution(
        self, workspace_id: str, data: dict[str, Any]
    ) -> dict[str, Any]:
        exec_id = data.get("id") or str(uuid.uuid4())
        if not self._use_pg:
            row = {"id": exec_id, "workspace_id": workspace_id, "created_at": _utcnow_iso(), **data}
            self._mem_executions[exec_id] = row
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.recovery_executions (
                            id, workspace_id, incident_id, approval_request_id,
                            idempotency_key, action_id, target_resource_id, mode,
                            status, pre_snapshot, execution_result, error,
                            started_at, completed_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s)
                        ON CONFLICT (idempotency_key) DO UPDATE SET
                            status = EXCLUDED.status,
                            execution_result = EXCLUDED.execution_result,
                            error = EXCLUDED.error,
                            completed_at = EXCLUDED.completed_at
                        RETURNING id::text, workspace_id::text, incident_id, approval_request_id::text,
                                  idempotency_key, action_id, target_resource_id, mode, status,
                                  pre_snapshot, execution_result, error, started_at, completed_at, created_at;
                        """,
                        (
                            exec_id,
                            workspace_id,
                            data["incident_id"],
                            data.get("approval_request_id"),
                            data["idempotency_key"],
                            data["action_id"],
                            data["target_resource_id"],
                            data["mode"],
                            data["status"],
                            json.dumps(data.get("pre_snapshot", {}), default=str),
                            json.dumps(data.get("execution_result", {}), default=str),
                            data.get("error"),
                            data.get("started_at"),
                            data.get("completed_at"),
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def get_execution_by_idempotency(
        self, workspace_id: str, idempotency_key: str
    ) -> Optional[dict[str, Any]]:
        if not self._use_pg:
            return next(
                (
                    dict(e)
                    for e in self._mem_executions.values()
                    if e["workspace_id"] == workspace_id and e["idempotency_key"] == idempotency_key
                ),
                None,
            )

        def _op() -> Optional[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, incident_id, approval_request_id::text,
                               idempotency_key, action_id, target_resource_id, mode, status,
                               pre_snapshot, execution_result, error, started_at, completed_at, created_at
                        FROM public.recovery_executions
                        WHERE workspace_id = %s AND idempotency_key = %s;
                        """,
                        (workspace_id, idempotency_key),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None

        return await asyncio.to_thread(_op)

    async def list_recovery_executions(self, workspace_id: str) -> list[dict[str, Any]]:
        if not self._use_pg:
            return [
                dict(e) for e in self._mem_executions.values() if e["workspace_id"] == workspace_id
            ]

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, incident_id, approval_request_id::text,
                               idempotency_key, action_id, target_resource_id, mode, status,
                               pre_snapshot, execution_result, error, started_at, completed_at, created_at
                        FROM public.recovery_executions
                        WHERE workspace_id = %s
                        ORDER BY created_at DESC;
                        """,
                        (workspace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def save_verification_result(self, data: dict[str, Any]) -> dict[str, Any]:
        vid = str(uuid.uuid4())
        if not self._use_pg:
            row = {"id": vid, "verified_at": _utcnow_iso(), **data}
            self._mem_verifications.append(row)
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.verification_results (
                            id, recovery_execution_id, incident_id, status,
                            consecutive_passes, required_passes, before_telemetry,
                            after_telemetry, checks, failed_checks
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb)
                        RETURNING id::text, recovery_execution_id::text, incident_id, status,
                                  consecutive_passes, required_passes, before_telemetry,
                                  after_telemetry, checks, failed_checks, verified_at;
                        """,
                        (
                            vid,
                            data["recovery_execution_id"],
                            data["incident_id"],
                            data["status"],
                            data["consecutive_passes"],
                            data["required_passes"],
                            json.dumps(data.get("before_telemetry", {}), default=str),
                            json.dumps(data.get("after_telemetry", {}), default=str),
                            json.dumps(data.get("checks", []), default=str),
                            json.dumps(data.get("failed_checks", []), default=str),
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    # --- Notifications & Audit Logs ---
    async def create_notification(
        self, workspace_id: str, data: dict[str, Any]
    ) -> dict[str, Any]:
        nid = str(uuid.uuid4())
        if not self._use_pg:
            row = {
                "id": nid,
                "workspace_id": workspace_id,
                "is_read": False,
                "created_at": _utcnow_iso(),
                **data,
            }
            self._mem_notifications.append(row)
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.notifications (
                            id, workspace_id, incident_id, category, severity, title, message, metadata
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                        RETURNING id::text, workspace_id::text, incident_id, category, severity,
                                  title, message, is_read, metadata, created_at;
                        """,
                        (
                            nid,
                            workspace_id,
                            data.get("incident_id"),
                            data["category"],
                            data.get("severity", "INFO"),
                            data["title"],
                            data["message"],
                            json.dumps(data.get("metadata", {})),
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def list_notifications(self, workspace_id: str) -> list[dict[str, Any]]:
        if not self._use_pg:
            return list(
                reversed(
                    [n for n in self._mem_notifications if n["workspace_id"] == workspace_id]
                )
            )

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, incident_id, category, severity,
                               title, message, is_read, metadata, created_at
                        FROM public.notifications
                        WHERE workspace_id = %s
                        ORDER BY created_at DESC LIMIT 100;
                        """,
                        (workspace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def mark_notifications_read(self, workspace_id: str) -> None:
        if not self._use_pg:
            for n in self._mem_notifications:
                if n["workspace_id"] == workspace_id:
                    n["is_read"] = True
            return

        def _op() -> None:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE public.notifications SET is_read = TRUE WHERE workspace_id = %s;",
                        (workspace_id,),
                    )

        await asyncio.to_thread(_op)

    async def append_audit_log(
        self, workspace_id: Optional[str], data: dict[str, Any]
    ) -> dict[str, Any]:
        aid = str(uuid.uuid4())
        if not self._use_pg:
            row = {
                "id": aid,
                "workspace_id": workspace_id,
                "created_at": _utcnow_iso(),
                **data,
            }
            self._mem_audit_logs.append(row)
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.audit_logs (
                            id, workspace_id, actor, actor_role, action, target_type,
                            target_id, outcome, incident_id, correlation_id, details
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                        RETURNING id::text, workspace_id::text, actor, actor_role, action,
                                  target_type, target_id, outcome, incident_id,
                                  correlation_id, details, created_at;
                        """,
                        (
                            aid,
                            workspace_id,
                            data["actor"],
                            data.get("actor_role"),
                            data["action"],
                            data["target_type"],
                            data["target_id"],
                            data["outcome"],
                            data.get("incident_id"),
                            data.get("correlation_id"),
                            json.dumps(data.get("details", {})),
                        ),
                    )
                    return dict(cur.fetchone())

        try:
            return await asyncio.to_thread(_op)
        except Exception:
            if self._buffer is not None:
                await asyncio.to_thread(
                    self._buffer.enqueue_workflow_event, "audit_log", workspace_id, {"id": aid, **data}
                )
            raise

    async def list_audit_logs(
        self, workspace_id: str, limit: int = 200
    ) -> list[dict[str, Any]]:
        if not self._use_pg:
            return list(
                reversed(
                    [
                        a
                        for a in self._mem_audit_logs
                        if a["workspace_id"] in {workspace_id, None}
                    ][-limit:]
                )
            )

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, actor, actor_role, action,
                               target_type, target_id, outcome, incident_id,
                               correlation_id, details, created_at
                        FROM public.audit_logs
                        WHERE workspace_id = %s OR workspace_id IS NULL
                        ORDER BY created_at DESC LIMIT %s;
                        """,
                        (workspace_id, limit),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    # --- Background Jobs ---
    async def save_job(self, workspace_id: Optional[str], data: dict[str, Any]) -> dict[str, Any]:
        jid = data.get("id") or str(uuid.uuid4())
        if not self._use_pg:
            row = {"id": jid, "workspace_id": workspace_id, "created_at": _utcnow_iso(), **data}
            self._mem_jobs[jid] = row
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.background_jobs (
                            id, workspace_id, job_type, status, progress_stage,
                            progress_detail, payload, result, error, started_at, completed_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s, %s)
                        ON CONFLICT (id) DO UPDATE SET
                            status = EXCLUDED.status,
                            progress_stage = EXCLUDED.progress_stage,
                            progress_detail = EXCLUDED.progress_detail,
                            result = EXCLUDED.result,
                            error = EXCLUDED.error,
                            started_at = COALESCE(public.background_jobs.started_at, EXCLUDED.started_at),
                            completed_at = EXCLUDED.completed_at
                        RETURNING id::text, workspace_id::text, job_type, status, progress_stage,
                                  progress_detail, result, error, created_at, started_at, completed_at;
                        """,
                        (
                            jid,
                            workspace_id,
                            data["job_type"],
                            data["status"],
                            data.get("progress_stage", "QUEUED"),
                            data.get("progress_detail"),
                            json.dumps(data.get("payload", {})),
                            json.dumps(data["result"]) if data.get("result") is not None else None,
                            data.get("error"),
                            data.get("started_at"),
                            data.get("completed_at"),
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def get_job(self, workspace_id: str, job_id: str) -> Optional[dict[str, Any]]:
        if not self._use_pg:
            row = self._mem_jobs.get(job_id)
            if row and row["workspace_id"] in {workspace_id, None}:
                return dict(row)
            return None

        def _op() -> Optional[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, job_type, status, progress_stage,
                               progress_detail, result, error, created_at, started_at, completed_at
                        FROM public.background_jobs
                        WHERE id = %s AND (workspace_id = %s OR workspace_id IS NULL);
                        """,
                        (job_id, workspace_id),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None

        return await asyncio.to_thread(_op)

    # --- Datasets, Evaluations & Learning ---
    async def save_dataset(self, workspace_id: str, data: dict[str, Any]) -> dict[str, Any]:
        did = str(uuid.uuid4())
        if not self._use_pg:
            row = {"id": did, "workspace_id": workspace_id, "created_at": _utcnow_iso(), **data}
            self._mem_datasets[did] = row
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.datasets (
                            id, workspace_id, name, description, source_type, version,
                            sample_count, adaption_dataset_id, samples
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                        RETURNING id::text, workspace_id::text, name, description, source_type,
                                  version, sample_count, adaption_dataset_id, created_at;
                        """,
                        (
                            did,
                            workspace_id,
                            data["name"],
                            data.get("description", ""),
                            data["source_type"],
                            data.get("version", 1),
                            data.get("sample_count", 0),
                            data.get("adaption_dataset_id"),
                            json.dumps(data.get("samples", [])),
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def list_datasets(self, workspace_id: str) -> list[dict[str, Any]]:
        if not self._use_pg:
            return [
                dict(d) for d in self._mem_datasets.values() if d["workspace_id"] == workspace_id
            ]

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, name, description, source_type,
                               version, sample_count, adaption_dataset_id, created_at
                        FROM public.datasets
                        WHERE workspace_id = %s
                        ORDER BY created_at DESC;
                        """,
                        (workspace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def get_dataset_with_samples(
        self, workspace_id: str, dataset_id: str
    ) -> Optional[dict[str, Any]]:
        if not self._use_pg:
            row = self._mem_datasets.get(dataset_id)
            if row and row["workspace_id"] == workspace_id:
                return dict(row)
            return None

        def _op() -> Optional[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, name, description, source_type,
                               version, sample_count, adaption_dataset_id, samples, created_at
                        FROM public.datasets
                        WHERE id = %s AND workspace_id = %s;
                        """,
                        (dataset_id, workspace_id),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None

        return await asyncio.to_thread(_op)

    async def update_dataset_adaption_id(
        self, workspace_id: str, dataset_id: str, adaption_dataset_id: str
    ) -> Optional[dict[str, Any]]:
        if not self._use_pg:
            row = self._mem_datasets.get(dataset_id)
            if row and row["workspace_id"] == workspace_id:
                row["adaption_dataset_id"] = adaption_dataset_id
                return dict(row)
            return None

        def _op() -> Optional[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE public.datasets
                        SET adaption_dataset_id = %s
                        WHERE id = %s AND workspace_id = %s
                        RETURNING id::text, workspace_id::text, name, description, source_type,
                                  version, sample_count, adaption_dataset_id, created_at;
                        """,
                        (adaption_dataset_id, dataset_id, workspace_id),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None

        return await asyncio.to_thread(_op)

    async def save_learning_record(
        self, workspace_id: str, data: dict[str, Any]
    ) -> dict[str, Any]:
        lid = str(uuid.uuid4())
        if not self._use_pg:
            row = {"id": lid, "workspace_id": workspace_id, "created_at": _utcnow_iso(), **data}
            self._mem_learning.append(row)
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.learning_records (
                            id, workspace_id, incident_id, incident_type, confirmed_root_cause,
                            effective_action_id, recovery_effective, operator_feedback,
                            evidence_pattern, submitted_by
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                        RETURNING id::text, workspace_id::text, incident_id, incident_type,
                                  confirmed_root_cause, effective_action_id, recovery_effective,
                                  operator_feedback, evidence_pattern, submitted_by, created_at;
                        """,
                        (
                            lid,
                            workspace_id,
                            data["incident_id"],
                            data["incident_type"],
                            data["confirmed_root_cause"],
                            data.get("effective_action_id"),
                            data.get("recovery_effective"),
                            data.get("operator_feedback"),
                            json.dumps(data.get("evidence_pattern", {})),
                            data["submitted_by"],
                        ),
                    )
                    return dict(cur.fetchone())

        try:
            return await asyncio.to_thread(_op)
        except Exception:
            if self._buffer is not None:
                await asyncio.to_thread(
                    self._buffer.enqueue_workflow_event, "learning_record", workspace_id, {"id": lid, **data}
                )
            raise

    async def list_learning_records(self, workspace_id: str) -> list[dict[str, Any]]:
        if not self._use_pg:
            return list(
                reversed([r for r in self._mem_learning if r["workspace_id"] == workspace_id])
            )

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, incident_id, incident_type,
                               confirmed_root_cause, effective_action_id, recovery_effective,
                               operator_feedback, evidence_pattern, submitted_by, created_at
                        FROM public.learning_records
                        WHERE workspace_id = %s
                        ORDER BY created_at DESC;
                        """,
                        (workspace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def save_evaluation_run(
        self, workspace_id: Optional[str], data: dict[str, Any]
    ) -> dict[str, Any]:
        eid = str(uuid.uuid4())
        if not self._use_pg:
            row = {"id": eid, "workspace_id": workspace_id, "created_at": _utcnow_iso(), **data}
            self._mem_evals.append(row)
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.evaluation_runs (
                            id, workspace_id, run_label, model_config_json, scenarios_executed,
                            scenarios_passed, total_api_calls, total_tokens, total_cost,
                            avg_latency_ms, report_payload
                        ) VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s, %s::jsonb)
                        RETURNING id::text, run_label, model_config_json, scenarios_executed,
                                  scenarios_passed, total_api_calls, total_tokens, total_cost,
                                  avg_latency_ms, created_at;
                        """,
                        (
                            eid,
                            workspace_id,
                            data["run_label"],
                            json.dumps(data.get("model_config_json", {})),
                            data.get("scenarios_executed", 0),
                            data.get("scenarios_passed", 0),
                            data.get("total_api_calls", 0),
                            data.get("total_tokens"),
                            data.get("total_cost"),
                            data.get("avg_latency_ms"),
                            json.dumps(data.get("report_payload", {})),
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def list_evaluation_runs(self, workspace_id: Optional[str]) -> list[dict[str, Any]]:
        if not self._use_pg:
            return list(reversed(self._mem_evals))

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, run_label, model_config_json, scenarios_executed,
                               scenarios_passed, total_api_calls, total_tokens, total_cost,
                               avg_latency_ms, created_at
                        FROM public.evaluation_runs
                        WHERE workspace_id = %s OR workspace_id IS NULL
                        ORDER BY created_at DESC LIMIT 50;
                        """,
                        (workspace_id,),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def update_incident_lifecycle(
        self,
        incident_id: str,
        *,
        lifecycle_status: Optional[str] = None,
        assigned_to: Optional[str] = None,
        acknowledged_by: Optional[str] = None,
        operator_notes: Optional[str] = None,
        resolution_summary: Optional[str] = None,
    ) -> dict[str, Any]:
        if not self._use_pg:
            meta = self._mem_incident_meta.setdefault(incident_id, {"incident_id": incident_id})
            if lifecycle_status:
                meta["lifecycle_status"] = lifecycle_status
            if assigned_to:
                meta["assigned_to"] = assigned_to
            if acknowledged_by:
                meta["acknowledged_by"] = acknowledged_by
                meta["acknowledged_at"] = _utcnow_iso()
            if operator_notes:
                meta["operator_notes"] = operator_notes
            if resolution_summary:
                meta["resolution_summary"] = resolution_summary
            return dict(meta)

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE public.incidents
                        SET lifecycle_status = COALESCE(%s, lifecycle_status),
                            assigned_to = COALESCE(%s, assigned_to),
                            acknowledged_by = COALESCE(%s, acknowledged_by),
                            acknowledged_at = CASE WHEN %s::text IS NOT NULL THEN NOW() ELSE acknowledged_at END,
                            operator_notes = COALESCE(%s, operator_notes),
                            resolution_summary = COALESCE(%s, resolution_summary),
                            resolved_at = CASE WHEN %s::text IN ('RESOLVED', 'CLOSED') THEN NOW() ELSE resolved_at END,
                            updated_at = NOW()
                        WHERE incident_id = %s
                        RETURNING incident_id, lifecycle_status, assigned_to, acknowledged_by,
                                  acknowledged_at, operator_notes, resolution_summary, resolved_at;
                        """,
                        (
                            lifecycle_status,
                            assigned_to,
                            acknowledged_by,
                            acknowledged_by,
                            operator_notes,
                            resolution_summary,
                            lifecycle_status,
                            incident_id,
                        ),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else {"incident_id": incident_id}

        return await asyncio.to_thread(_op)

    async def upsert_alert(
        self,
        workspace_id: str,
        *,
        application_id: Optional[str],
        resource_id: str,
        dedup_key: str,
        incident_type: str,
        severity: str,
        summary: str,
        incident_id: Optional[str] = None,
        status: str = "OPEN",
        suppressed: bool = False,
    ) -> dict[str, Any]:
        if not self._use_pg:
            return {
                "workspace_id": workspace_id,
                "dedup_key": dedup_key,
                "status": status,
                "incident_id": incident_id,
                "summary": summary,
            }

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, occurrence_count, incident_id
                        FROM public.alerts
                        WHERE workspace_id = %s AND dedup_key = %s AND status = 'OPEN'
                        ORDER BY first_seen_at DESC LIMIT 1;
                        """,
                        (workspace_id, dedup_key),
                    )
                    existing = cur.fetchone()
                    if existing:
                        cur.execute(
                            """
                            UPDATE public.alerts
                            SET last_seen_at = NOW(),
                                occurrence_count = occurrence_count + 1,
                                severity = %s,
                                summary = %s,
                                suppressed = %s,
                                status = %s,
                                incident_id = COALESCE(%s, incident_id)
                            WHERE id = %s
                            RETURNING id::text, workspace_id::text, application_id::text,
                                      resource_id, dedup_key, incident_type, severity,
                                      status, summary, suppressed, incident_id,
                                      first_seen_at, last_seen_at, occurrence_count;
                            """,
                            (severity, summary, suppressed, status, incident_id, existing["id"]),
                        )
                        return dict(cur.fetchone())
                    aid = str(uuid.uuid4())
                    cur.execute(
                        """
                        INSERT INTO public.alerts (
                            id, workspace_id, application_id, resource_id, dedup_key,
                            incident_type, severity, status, summary, suppressed, incident_id
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        RETURNING id::text, workspace_id::text, application_id::text,
                                  resource_id, dedup_key, incident_type, severity,
                                  status, summary, suppressed, incident_id,
                                  first_seen_at, last_seen_at, occurrence_count;
                        """,
                        (
                            aid,
                            workspace_id,
                            application_id,
                            resource_id,
                            dedup_key,
                            incident_type,
                            severity,
                            status,
                            summary,
                            suppressed,
                            incident_id,
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def has_open_live_incident(
        self, workspace_id: str, application_id: str, dedup_key: str
    ) -> Optional[str]:
        if not self._use_pg:
            return None

        def _op() -> Optional[str]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT incident_id FROM public.incidents
                        WHERE workspace_id = %s
                          AND (application_id = %s OR dedup_key = %s)
                          AND simulated_telemetry = FALSE
                          AND incident_detected = TRUE
                          AND lifecycle_status NOT IN ('RESOLVED', 'CLOSED')
                        ORDER BY created_at DESC LIMIT 1;
                        """,
                        (workspace_id, application_id, dedup_key),
                    )
                    row = cur.fetchone()
                    return str(row["incident_id"]) if row else None

        return await asyncio.to_thread(_op)

    async def resolve_live_incidents_for_app(
        self, workspace_id: str, application_id: str, *, resolution_summary: str
    ) -> list[str]:
        if not self._use_pg:
            resolved_ids: list[str] = []
            for iid, meta in self._mem_incident_meta.items():
                if (
                    meta.get("workspace_id") == workspace_id
                    and meta.get("application_id") == application_id
                    and meta.get("lifecycle_status") not in {"RESOLVED", "CLOSED"}
                ):
                    meta["lifecycle_status"] = "RESOLVED"
                    meta["resolution_summary"] = resolution_summary
                    resolved_ids.append(iid)
            return resolved_ids

        def _op() -> list[str]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        UPDATE public.incidents
                        SET lifecycle_status = 'RESOLVED',
                            resolution_summary = %s,
                            resolved_at = NOW(),
                            updated_at = NOW()
                        WHERE workspace_id = %s
                          AND application_id = %s
                          AND simulated_telemetry = FALSE
                          AND incident_detected = TRUE
                          AND lifecycle_status NOT IN ('RESOLVED', 'CLOSED')
                        RETURNING incident_id;
                        """,
                        (resolution_summary, workspace_id, application_id),
                    )
                    resolved_ids = [str(r["incident_id"]) for r in cur.fetchall()]
                    cur.execute(
                        """
                        UPDATE public.alerts
                        SET status = 'RESOLVED', last_seen_at = NOW()
                        WHERE workspace_id = %s AND application_id = %s AND status = 'OPEN';
                        """,
                        (workspace_id, application_id),
                    )
                    return resolved_ids

        return await asyncio.to_thread(_op)

    async def build_app_graph_context(self, workspace_id: str, app_id: str) -> dict[str, Any]:
        """Retrieve persisted Knowledge Graph dependencies & resources for an application."""
        resources = await self.list_resources(workspace_id)
        edges = await self.list_graph_edges(workspace_id)
        app_edges = [
            e
            for e in edges
            if e.get("source_node_id") == app_id
            or e.get("target_node_id") == app_id
            or any(r["external_resource_id"] in {e.get("source_node_id"), e.get("target_node_id")} and r.get("application_id") == app_id for r in resources)
        ]
        res_by_ext = {r["external_resource_id"]: r for r in resources}
        downstream = []
        upstream = []
        for e in app_edges:
            if e.get("source_node_id") == app_id:
                tid = e["target_node_id"]
                rinfo = res_by_ext.get(tid, {})
                downstream.append(
                    {
                        "node_id": tid,
                        "type": rinfo.get("resource_type") or e.get("target_type", "INFRASTRUCTURE_RESOURCE"),
                        "status": rinfo.get("health_status", "UNKNOWN"),
                        "provenance": e.get("provenance", "MANUAL"),
                    }
                )
            elif e.get("target_node_id") == app_id:
                upstream.append(e["source_node_id"])
        return {
            "root_id": app_id,
            "node_count": 1 + len(downstream) + len(upstream),
            "edge_count": len(app_edges),
            "downstream_dependencies": downstream,
            "upstream_dependents": sorted(set(upstream)),
            "edges": app_edges,
        }

    async def get_incident_meta_map(
        self, workspace_id: Optional[str] = None
    ) -> dict[str, dict[str, Any]]:
        if not self._use_pg:
            return dict(self._mem_incident_meta)

        def _op() -> dict[str, dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    if workspace_id is not None:
                        cur.execute(
                            """
                            SELECT incident_id, workspace_id::text, application_id::text,
                                   lifecycle_status, is_controlled_test, trigger_run_id::text,
                                   test_correlation_id, assigned_to, acknowledged_by,
                                   acknowledged_at, operator_notes, resolution_summary, resolved_at
                            FROM public.incidents
                            WHERE workspace_id = %s;
                            """,
                            (workspace_id,),
                        )
                    else:
                        cur.execute(
                            """
                            SELECT incident_id, workspace_id::text, application_id::text,
                                   lifecycle_status, is_controlled_test, trigger_run_id::text,
                                   test_correlation_id, assigned_to, acknowledged_by,
                                   acknowledged_at, operator_notes, resolution_summary, resolved_at
                            FROM public.incidents;
                            """
                        )
                    return {r["incident_id"]: dict(r) for r in cur.fetchall()}

        return await asyncio.to_thread(_op)

    # --- Live Trigger & AI Verification Center ---
    async def create_trigger_run(self, workspace_id: str, data: dict[str, Any]) -> dict[str, Any]:
        run_id = str(data.get("id") or uuid.uuid4())
        now = datetime.now(timezone.utc)
        rec = {
            "id": run_id,
            "workspace_id": workspace_id,
            "application_id": data.get("application_id"),
            "test_correlation_id": data["test_correlation_id"],
            "mode": data["mode"],
            "execution_origin": data["execution_origin"],
            "scenario": data["scenario"],
            "target_url": data["target_url"],
            "http_method": data.get("http_method", "GET"),
            "status": data.get("status", "QUEUED"),
            "initiated_by": data["initiated_by"],
            "request_config": data.get("request_config", {}),
            "stats": data.get("stats", {}),
            "agent_stages": data.get("agent_stages", []),
            "historical_context_summary": data.get("historical_context_summary", {}),
            "timeline": data.get("timeline", []),
            "incident_id": data.get("incident_id"),
            "recovery_execution_id": data.get("recovery_execution_id"),
            "verification_result_id": data.get("verification_result_id"),
            "error_message": data.get("error_message"),
            "started_at": now.isoformat(),
            "completed_at": None,
            "updated_at": now.isoformat(),
        }
        if not self._use_pg:
            self._mem_trigger_runs[run_id] = rec
            self._mem_trigger_requests.setdefault(run_id, [])
            return dict(rec)

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.trigger_runs (
                            id, workspace_id, application_id, test_correlation_id,
                            mode, execution_origin, scenario, target_url, http_method,
                            status, initiated_by, request_config, stats, agent_stages,
                            historical_context_summary, timeline, incident_id,
                            recovery_execution_id, verification_result_id, error_message,
                            started_at, updated_at
                        ) VALUES (
                            %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb,
                            %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s, %s, %s,
                            %s, %s
                        )
                        RETURNING id::text, workspace_id::text, application_id::text,
                                  test_correlation_id, mode, execution_origin, scenario,
                                  target_url, http_method, status, initiated_by,
                                  request_config, stats, agent_stages,
                                  historical_context_summary, timeline, incident_id,
                                  recovery_execution_id::text, verification_result_id::text,
                                  error_message, started_at, completed_at, updated_at;
                        """,
                        (
                            run_id,
                            workspace_id,
                            data.get("application_id"),
                            rec["test_correlation_id"],
                            rec["mode"],
                            rec["execution_origin"],
                            rec["scenario"],
                            rec["target_url"],
                            rec["http_method"],
                            rec["status"],
                            rec["initiated_by"],
                            json.dumps(rec["request_config"]),
                            json.dumps(rec["stats"]),
                            json.dumps(rec["agent_stages"]),
                            json.dumps(rec["historical_context_summary"]),
                            json.dumps(rec["timeline"]),
                            rec["incident_id"],
                            rec["recovery_execution_id"],
                            rec["verification_result_id"],
                            rec["error_message"],
                            now,
                            now,
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def update_trigger_run(self, trigger_run_id: str, updates: dict[str, Any]) -> Optional[dict[str, Any]]:
        if not self._use_pg:
            existing = self._mem_trigger_runs.get(trigger_run_id)
            if not existing:
                return None
            existing.update(updates)
            existing["updated_at"] = _utcnow_iso()
            return dict(existing)

        def _op() -> Optional[dict[str, Any]]:
            assert self._db is not None
            allowed_json = {"request_config", "stats", "agent_stages", "historical_context_summary", "timeline"}
            allowed_scalar = {
                "status",
                "incident_id",
                "recovery_execution_id",
                "verification_result_id",
                "error_message",
                "completed_at",
            }
            sets: list[str] = ["updated_at = NOW()"]
            params: list[Any] = []
            for k, v in updates.items():
                if k in allowed_json:
                    sets.append(f"{k} = %s::jsonb")
                    params.append(json.dumps(v, default=str))
                elif k in allowed_scalar:
                    sets.append(f"{k} = %s")
                    params.append(v)
            params.append(trigger_run_id)
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        f"""
                        UPDATE public.trigger_runs
                        SET {', '.join(sets)}
                        WHERE id = %s
                        RETURNING id::text, workspace_id::text, application_id::text,
                                  test_correlation_id, mode, execution_origin, scenario,
                                  target_url, http_method, status, initiated_by,
                                  request_config, stats, agent_stages,
                                  historical_context_summary, timeline, incident_id,
                                  recovery_execution_id::text, verification_result_id::text,
                                  error_message, started_at, completed_at, updated_at;
                        """,
                        params,
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None

        return await asyncio.to_thread(_op)

    async def get_trigger_run(self, workspace_id: str, trigger_run_id: str) -> Optional[dict[str, Any]]:
        if not self._use_pg:
            rec = self._mem_trigger_runs.get(trigger_run_id)
            if rec and rec.get("workspace_id") == workspace_id:
                return dict(rec)
            return None

        def _op() -> Optional[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, application_id::text,
                               test_correlation_id, mode, execution_origin, scenario,
                               target_url, http_method, status, initiated_by,
                               request_config, stats, agent_stages,
                               historical_context_summary, timeline, incident_id,
                               recovery_execution_id::text, verification_result_id::text,
                               error_message, started_at, completed_at, updated_at
                        FROM public.trigger_runs
                        WHERE id = %s AND workspace_id = %s;
                        """,
                        (trigger_run_id, workspace_id),
                    )
                    row = cur.fetchone()
                    return dict(row) if row else None

        return await asyncio.to_thread(_op)

    async def list_trigger_runs(
        self,
        workspace_id: str,
        *,
        application_id: Optional[str] = None,
        scenario: Optional[str] = None,
        execution_origin: Optional[str] = None,
        status_filter: Optional[str] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        if not self._use_pg:
            rows = [r for r in self._mem_trigger_runs.values() if r.get("workspace_id") == workspace_id]
            if application_id:
                rows = [r for r in rows if r.get("application_id") == application_id]
            if scenario:
                rows = [r for r in rows if r.get("scenario") == scenario]
            if execution_origin:
                rows = [r for r in rows if r.get("execution_origin") == execution_origin]
            if status_filter:
                rows = [r for r in rows if r.get("status") == status_filter]
            rows.sort(key=lambda x: str(x.get("started_at", "")), reverse=True)
            return [dict(r) for r in rows[:limit]]

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            clauses = ["workspace_id = %s"]
            params: list[Any] = [workspace_id]
            if application_id:
                clauses.append("application_id = %s")
                params.append(application_id)
            if scenario:
                clauses.append("scenario = %s")
                params.append(scenario)
            if execution_origin:
                clauses.append("execution_origin = %s")
                params.append(execution_origin)
            if status_filter:
                clauses.append("status = %s")
                params.append(status_filter)
            if start_date:
                clauses.append("started_at >= %s::timestamptz")
                params.append(start_date)
            if end_date:
                clauses.append("started_at <= %s::timestamptz")
                params.append(end_date)
            params.append(max(1, min(limit, 200)))
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        f"""
                        SELECT id::text, workspace_id::text, application_id::text,
                               test_correlation_id, mode, execution_origin, scenario,
                               target_url, http_method, status, initiated_by,
                               request_config, stats, agent_stages,
                               historical_context_summary, timeline, incident_id,
                               recovery_execution_id::text, verification_result_id::text,
                               error_message, started_at, completed_at, updated_at
                        FROM public.trigger_runs
                        WHERE {' AND '.join(clauses)}
                        ORDER BY started_at DESC
                        LIMIT %s;
                        """,
                        params,
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)



    async def count_active_trigger_runs(self, workspace_id: str) -> int:
        if not self._use_pg:
            return sum(
                1
                for r in self._mem_trigger_runs.values()
                if r.get("workspace_id") == workspace_id and r.get("status") in {"QUEUED", "RUNNING"}
            )

        def _op() -> int:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT COUNT(*)::int AS cnt
                        FROM public.trigger_runs
                        WHERE workspace_id = %s AND status IN ('QUEUED', 'RUNNING');
                        """,
                        (workspace_id,),
                    )
                    row = cur.fetchone()
                    return int(row["cnt"]) if row else 0

        return await asyncio.to_thread(_op)

    async def append_trigger_request(
        self, workspace_id: str, trigger_run_id: str, data: dict[str, Any]
    ) -> dict[str, Any]:
        req_id = str(uuid.uuid4())
        sent_at = data.get("sent_at") or datetime.now(timezone.utc)
        rec = {
            "id": req_id,
            "trigger_run_id": trigger_run_id,
            "workspace_id": workspace_id,
            "application_id": data.get("application_id"),
            "sequence_no": int(data["sequence_no"]),
            "method": data["method"],
            "target_url": data["target_url"],
            "status_code": data.get("status_code"),
            "latency_ms": float(data.get("latency_ms", 0.0)),
            "outcome": data["outcome"],
            "error_detail": data.get("error_detail"),
            "response_headers": data.get("response_headers", {}),
            "response_preview": data.get("response_preview"),
            "sent_at": sent_at.isoformat() if isinstance(sent_at, datetime) else str(sent_at),
        }
        if not self._use_pg:
            self._mem_trigger_requests.setdefault(trigger_run_id, []).append(rec)
            return dict(rec)

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.trigger_requests (
                            id, trigger_run_id, workspace_id, application_id,
                            sequence_no, method, target_url, status_code, latency_ms,
                            outcome, error_detail, response_headers, response_preview, sent_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                        RETURNING id::text, trigger_run_id::text, workspace_id::text,
                                  application_id::text, sequence_no, method, target_url,
                                  status_code, latency_ms, outcome, error_detail,
                                  response_headers, response_preview, sent_at;
                        """,
                        (
                            req_id,
                            trigger_run_id,
                            workspace_id,
                            data.get("application_id"),
                            rec["sequence_no"],
                            rec["method"],
                            rec["target_url"],
                            rec["status_code"],
                            rec["latency_ms"],
                            rec["outcome"],
                            rec["error_detail"],
                            json.dumps(rec["response_headers"]),
                            rec["response_preview"],
                            sent_at,
                        ),
                    )
                    return dict(cur.fetchone())

        return await asyncio.to_thread(_op)

    async def list_trigger_requests(
        self, workspace_id: str, trigger_run_id: str, *, limit: int = 200
    ) -> list[dict[str, Any]]:
        if not self._use_pg:
            rows = [
                r
                for r in self._mem_trigger_requests.get(trigger_run_id, [])
                if r.get("workspace_id") == workspace_id
            ]
            return rows[:limit]

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, trigger_run_id::text, workspace_id::text,
                               application_id::text, sequence_no, method, target_url,
                               status_code, latency_ms, outcome, error_detail,
                               response_headers, response_preview, sent_at
                        FROM public.trigger_requests
                        WHERE workspace_id = %s AND trigger_run_id = %s
                        ORDER BY sequence_no ASC
                        LIMIT %s;
                        """,
                        (workspace_id, trigger_run_id, max(1, min(limit, 500))),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)

    # --- Restricted AWS SSM Diagnostic Executions & Resource State Transitions ---
    async def save_ssm_command_execution(self, workspace_id: str, data: dict[str, Any]) -> dict[str, Any]:
        eid = str(uuid.uuid4())
        now_dt = data.get("executed_at") or datetime.now(timezone.utc)
        raw_text = str(data.get("raw_output_redacted") or "")[:8000] if data.get("raw_output_redacted") else None
        row = {
            "id": eid,
            "workspace_id": workspace_id,
            "application_id": data.get("application_id"),
            "integration_id": data.get("integration_id"),
            "instance_id": data["instance_id"],
            "document_name": data["document_name"],
            "ssm_command_id": data.get("ssm_command_id"),
            "status": data["status"],
            "response_code": data.get("response_code"),
            "execution_elapsed_ms": data.get("execution_elapsed_ms"),
            "hostname": data.get("hostname"),
            "containers_discovered": int(data.get("containers_discovered", 0)),
            "metrics_collected": int(data.get("metrics_collected", 0)),
            "raw_output_redacted": raw_text,
            "parsed_summary": data.get("parsed_summary", {}),
            "error_message": data.get("error_message"),
            "executed_at": now_dt.isoformat() if isinstance(now_dt, datetime) else str(now_dt),
        }
        if not self._use_pg:
            self._mem_ssm_executions.append(row)
            self._mem_ssm_executions = self._mem_ssm_executions[-500:]
            return row

        def _op() -> dict[str, Any]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO public.ssm_command_executions (
                            id, workspace_id, application_id, integration_id, instance_id,
                            document_name, ssm_command_id, status, response_code,
                            execution_elapsed_ms, hostname, containers_discovered,
                            metrics_collected, raw_output_redacted, parsed_summary,
                            error_message, executed_at
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                        RETURNING id::text, workspace_id::text, application_id::text, integration_id::text,
                                  instance_id, document_name, ssm_command_id, status, response_code,
                                  execution_elapsed_ms, hostname, containers_discovered,
                                  metrics_collected, raw_output_redacted, parsed_summary,
                                  error_message, executed_at, created_at;
                        """,
                        (
                            eid,
                            workspace_id,
                            data.get("application_id"),
                            data.get("integration_id"),
                            data["instance_id"],
                            data["document_name"],
                            data.get("ssm_command_id"),
                            data["status"],
                            data.get("response_code"),
                            data.get("execution_elapsed_ms"),
                            data.get("hostname"),
                            row["containers_discovered"],
                            row["metrics_collected"],
                            raw_text,
                            json.dumps(data.get("parsed_summary", {}), default=str),
                            data.get("error_message"),
                            now_dt,
                        ),
                    )
                    saved = dict(cur.fetchone())
                    # Enforce retention limit: strip older raw stdout beyond 250 recent runs per workspace
                    cur.execute(
                        """
                        UPDATE public.ssm_command_executions
                        SET raw_output_redacted = NULL
                        WHERE workspace_id = %s
                          AND raw_output_redacted IS NOT NULL
                          AND id NOT IN (
                              SELECT id FROM public.ssm_command_executions
                              WHERE workspace_id = %s
                              ORDER BY executed_at DESC
                              LIMIT 250
                          );
                        """,
                        (workspace_id, workspace_id),
                    )
                    return saved

        return await asyncio.to_thread(_op)

    async def list_ssm_command_executions(
        self,
        workspace_id: str,
        *,
        application_id: Optional[str] = None,
        instance_id: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        if not self._use_pg:
            rows = [r for r in self._mem_ssm_executions if r["workspace_id"] == workspace_id]
            if application_id:
                rows = [r for r in rows if r.get("application_id") == application_id]
            if instance_id:
                rows = [r for r in rows if r.get("instance_id") == instance_id]
            return list(reversed(rows[-limit:]))

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            clauses = ["workspace_id = %s"]
            params: list[Any] = [workspace_id]
            if application_id:
                clauses.append("application_id = %s")
                params.append(application_id)
            if instance_id:
                clauses.append("instance_id = %s")
                params.append(instance_id)
            params.append(max(1, min(limit, 200)))
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        f"""
                        SELECT id::text, workspace_id::text, application_id::text, integration_id::text,
                               instance_id, document_name, ssm_command_id, status, response_code,
                               execution_elapsed_ms, hostname, containers_discovered,
                               metrics_collected, raw_output_redacted, parsed_summary,
                               error_message, executed_at
                        FROM public.ssm_command_executions
                        WHERE {' AND '.join(clauses)}
                        ORDER BY executed_at DESC
                        LIMIT %s;
                        """,
                        params,
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)

    async def list_resource_state_transitions(
        self,
        workspace_id: str,
        *,
        resource_id: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if not self._use_pg:
            rows = [r for r in self._mem_transitions if r["workspace_id"] == workspace_id]
            if resource_id:
                rows = [r for r in rows if r.get("resource_id") == resource_id]
            return list(reversed(rows[-limit:]))

        def _op() -> list[dict[str, Any]]:
            assert self._db is not None
            clauses = ["workspace_id = %s"]
            params: list[Any] = [workspace_id]
            if resource_id:
                clauses.append("resource_id = %s")
                params.append(resource_id)
            params.append(max(1, min(limit, 300)))
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        f"""
                        SELECT id::text, workspace_id::text, application_id::text,
                               resource_id, resource_type, previous_status, new_status,
                               previous_health, new_health, source, ssm_command_id,
                               details, transitioned_at
                        FROM public.resource_state_transitions
                        WHERE {' AND '.join(clauses)}
                        ORDER BY transitioned_at DESC
                        LIMIT %s;
                        """,
                        params,
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op)

    # --- Persistence Health, Buffer Replay & Autonomous Workflow Queries ---
    async def flush_telemetry_buffer(self, *, limit: Optional[int] = None) -> int:
        if self._buffer is None or not self._use_pg:
            return 0
        total_replayed = 0
        remaining = limit if limit is not None else 1000
        while remaining > 0:
            batch = await asyncio.to_thread(self._buffer.peek_batch, min(remaining, 200))
            if not batch:
                break
            by_ws: dict[str, tuple[list[int], list[dict[str, Any]]]] = {}
            for rid, ws_id, rec in batch:
                entry = by_ws.setdefault(ws_id, ([], []))
                entry[0].append(rid)
                entry[1].append(rec)
            for ws_id, (ids, recs) in by_ws.items():
                inserted = await self.save_telemetry_records(
                    ws_id, recs, deduplicate_timestamps=True
                )
                await asyncio.to_thread(self._buffer.delete_ids, ids)
                total_replayed += inserted
            remaining -= len(batch)
            if len(batch) < 200:
                break

        wf_events = await asyncio.to_thread(self._buffer.peek_workflow_events, min(remaining or 200, 200))
        replayed_wf_ids: list[int] = []
        for row_id, kind, ws_id, payload in wf_events:
            try:
                if kind == "audit_log":
                    await self.append_audit_log(ws_id, payload)
                elif kind == "learning_record" and ws_id:
                    await self.save_learning_record(ws_id, payload)
                replayed_wf_ids.append(row_id)
                total_replayed += 1
            except Exception:
                break
        if replayed_wf_ids:
            await asyncio.to_thread(self._buffer.delete_workflow_event_ids, replayed_wf_ids)
        return total_replayed

    async def get_persistence_status(self) -> dict[str, Any]:
        pending = (
            await asyncio.to_thread(self._buffer.count_pending)
            if self._buffer is not None
            else 0
        )
        if not self._use_pg or self._db is None:
            return {
                "configured": False,
                "connected": True,
                "mode": "IN_MEMORY",
                "buffered_telemetry_count": pending,
                "buffered_pending": pending,
                "total_buffered_events": self._last_telemetry_buffered,
                "last_healthy_at": _utcnow_iso(),
                "consecutive_failures": 0,
                "error": None,
            }
        health = await asyncio.to_thread(self._db.check_health)
        health["buffered_telemetry_count"] = pending
        health["buffered_pending"] = pending
        health["total_buffered_events"] = self._last_telemetry_buffered
        if not health.get("connected") and pending > 0:
            health["mode"] = "BUFFERED_DEGRADED"
        return health

    async def list_jobs(self, workspace_id: str, *, limit: int = 50) -> list[dict[str, Any]]:
        if not self._use_pg:
            rows = [
                dict(j)
                for j in self._mem_jobs.values()
                if j.get("workspace_id") == workspace_id
            ]
            rows.sort(key=lambda x: str(x.get("started_at") or x.get("created_at") or ""), reverse=True)
            return rows[:limit]

        def _op_jobs() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, job_type, status, progress_stage,
                               progress_detail, payload, result, error, started_at, completed_at, created_at
                        FROM public.background_jobs
                        WHERE workspace_id = %s
                        ORDER BY created_at DESC
                        LIMIT %s;
                        """,
                        (workspace_id, max(1, min(limit, 200))),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op_jobs)

    async def list_resumable_jobs(self) -> list[dict[str, Any]]:
        if not self._use_pg:
            return [
                dict(j)
                for j in self._mem_jobs.values()
                if j.get("status") in {"QUEUED", "RUNNING"}
            ]

        def _op_resumable() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, workspace_id::text, job_type, status, progress_stage,
                               progress_detail, payload, result, error, started_at, created_at
                        FROM public.background_jobs
                        WHERE status IN ('QUEUED', 'RUNNING')
                        ORDER BY created_at ASC
                        LIMIT 50;
                        """
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op_resumable)

    async def list_verifications_for_workspace(
        self, workspace_id: str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        if not self._use_pg:
            return list(reversed(self._mem_verifications[-limit:]))

        def _op_ver() -> list[dict[str, Any]]:
            assert self._db is not None
            with self._db.connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT v.id::text, v.recovery_execution_id::text, v.incident_id,
                               v.status, v.consecutive_passes, v.required_passes,
                               v.before_telemetry, v.after_telemetry, v.checks,
                               v.failed_checks, v.verified_at
                        FROM public.verification_results v
                        JOIN public.incidents i ON i.incident_id = v.incident_id
                        WHERE i.workspace_id = %s
                        ORDER BY v.verified_at DESC
                        LIMIT %s;
                        """,
                        (workspace_id, max(1, min(limit, 200))),
                    )
                    return [dict(r) for r in cur.fetchall()]

        return await asyncio.to_thread(_op_ver)
