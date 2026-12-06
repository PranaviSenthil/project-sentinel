"""End-to-end Autonomous Incident Management and Self-Healing Orchestrator."""

from __future__ import annotations

import asyncio
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Optional

from sentinel.config import SentinelSettings
from sentinel.database.repositories import PlatformStore
from sentinel.notifications.dispatcher import NotificationDispatcher
from sentinel.orchestration.jobs import RealtimeEventBus
from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.providers.adaption_provider import AdaptionProvider
from sentinel.providers.mock_provider import MockIntelligenceProvider
from sentinel.recovery.engine import RecoveryExecutionEngine
from sentinel.repositories.base import IncidentRepository
from sentinel.schemas.incident import IncidentAnalysisResult
from sentinel.schemas.platform import RecoveryExecutionMode, RecoveryState, VerificationStatus
from sentinel.schemas.taxonomy import ActionId, RiskDecision
from sentinel.schemas.telemetry import HistoricalObservation, NormalizedTelemetry
from sentinel.verification.verifier import RecoveryVerificationEngine

logger = logging.getLogger("sentinel.autonomous")


class AutonomousIncidentEngine:
    """Executes the full closed-loop pipeline from anomaly detection through verified recovery and learning."""

    def __init__(
        self,
        *,
        settings: SentinelSettings,
        store: PlatformStore,
        incident_repo: IncidentRepository,
        recovery_engine: RecoveryExecutionEngine,
        verification_engine: RecoveryVerificationEngine,
        notifications: NotificationDispatcher,
        bus: RealtimeEventBus,
        settings_getter: Optional[Callable[[], SentinelSettings]] = None,
    ) -> None:
        self._settings = settings
        self._settings_getter = settings_getter
        self._store = store
        self._incident_repo = incident_repo
        self._recovery_engine = recovery_engine
        self._verification_engine = verification_engine
        self._notifications = notifications
        self._bus = bus
        self._live_provider_override: Any = None
        self._mock_provider_override: Any = None
        self._in_flight: set[str] = set()
        self._lock_guard = asyncio.Lock()
        self._key_locks: dict[str, asyncio.Lock] = {}
        self._active_tasks: dict[str, asyncio.Task[Any]] = {}

    def set_provider_overrides(self, *, live: Any = None, mock: Any = None) -> None:
        self._live_provider_override = live
        self._mock_provider_override = mock

    def _current_settings(self) -> SentinelSettings:
        return self._settings_getter() if self._settings_getter else self._settings

    def _resolve_provider(self, inference_mode_override: Optional[str] = None):
        s = self._current_settings()
        eff = (inference_mode_override or s.inference_mode).lower()
        if eff == "live":
            return self._live_provider_override or AdaptionProvider(settings=s)
        return self._mock_provider_override or MockIntelligenceProvider(model_id=f"mock-{s.adaption_model}")

    async def _get_key_lock(self, key: str) -> asyncio.Lock:
        async with self._lock_guard:
            if key not in self._key_locks:
                self._key_locks[key] = asyncio.Lock()
            return self._key_locks[key]

    async def submit_autonomous_incident(
        self,
        *,
        workspace_id: str,
        telemetry: NormalizedTelemetry,
        application_id: Optional[str] = None,
        dedup_key: Optional[str] = None,
        is_controlled_test: bool = False,
        trigger_run_id: Optional[str] = None,
        test_correlation_id: Optional[str] = None,
        stage_callback: Optional[Callable[[dict[str, Any]], Awaitable[None]]] = None,
        inference_mode_override: Optional[str] = None,
    ) -> dict[str, Any]:
        """Submit non-blocking autonomous workflow with idempotent deduplication."""
        eff_key = dedup_key or f"{workspace_id}:{application_id or 'ws'}:{telemetry.resource_id}"
        async with self._lock_guard:
            if eff_key in self._in_flight:
                return {"status": "DEDUP_IN_FLIGHT", "dedup_key": eff_key, "id": None}
            self._in_flight.add(eff_key)

        job_id = str(uuid.uuid4())
        await self._store.save_job(
            workspace_id,
            {
                "id": job_id,
                "job_type": "AUTONOMOUS_INCIDENT_LIFECYCLE",
                "status": "QUEUED",
                "progress_stage": "DETECTED",
                "progress_detail": f"Queued autonomous investigation for {telemetry.resource_id}",
                "payload": {
                    "application_id": application_id,
                    "resource_id": telemetry.resource_id,
                    "dedup_key": eff_key,
                    "is_controlled_test": is_controlled_test,
                    "trigger_run_id": trigger_run_id,
                },
            },
        )
        await self._bus.publish("job.queued", {"job_id": job_id, "resource_id": telemetry.resource_id})

        async def _runner() -> None:
            try:
                await self.run_autonomous_pipeline(
                    workspace_id=workspace_id,
                    telemetry=telemetry,
                    application_id=application_id,
                    dedup_key=eff_key,
                    job_id=job_id,
                    is_controlled_test=is_controlled_test,
                    trigger_run_id=trigger_run_id,
                    test_correlation_id=test_correlation_id,
                    stage_callback=stage_callback,
                    inference_mode_override=inference_mode_override,
                )
            finally:
                async with self._lock_guard:
                    self._in_flight.discard(eff_key)
                self._active_tasks.pop(job_id, None)

        task = asyncio.create_task(_runner())
        self._active_tasks[job_id] = task
        return {"id": job_id, "status": "QUEUED", "dedup_key": eff_key}

    async def run_autonomous_pipeline(
        self,
        *,
        workspace_id: str,
        telemetry: NormalizedTelemetry,
        application_id: Optional[str] = None,
        dedup_key: Optional[str] = None,
        job_id: Optional[str] = None,
        is_controlled_test: bool = False,
        trigger_run_id: Optional[str] = None,
        test_correlation_id: Optional[str] = None,
        stage_callback: Optional[Callable[[dict[str, Any]], Awaitable[None]]] = None,
        inference_mode_override: Optional[str] = None,
        extra_graph_context: Optional[dict[str, Any]] = None,
        recovery_callback: Optional[Callable[[IncidentAnalysisResult], Awaitable[dict[str, Any]]]] = None,
    ) -> dict[str, Any]:
        """Execute steps 4-17 synchronously in an async task with full DB persistence."""
        eff_key = dedup_key or f"{workspace_id}:{application_id or 'ws'}:{telemetry.resource_id}"
        lock = await self._get_key_lock(eff_key)
        job_id = job_id or str(uuid.uuid4())
        started_at = datetime.now(timezone.utc)

        async def _update_job(status: str, stage: str, detail: str, result_payload: Optional[dict[str, Any]] = None, err: Optional[str] = None) -> None:
            await self._store.save_job(
                workspace_id,
                {
                    "id": job_id,
                    "job_type": "AUTONOMOUS_INCIDENT_LIFECYCLE",
                    "status": status,
                    "progress_stage": stage,
                    "progress_detail": detail,
                    "started_at": started_at,
                    "completed_at": datetime.now(timezone.utc) if status in {"SUCCEEDED", "FAILED"} else None,
                    "result": result_payload,
                    "error": err,
                },
            )
            await self._bus.publish("workflow.updated", {"job_id": job_id, "status": status, "stage": stage, "detail": detail})

        async with lock:
            try:
                await _update_job("RUNNING", "GATHERING_EVIDENCE", f"Collecting historical & graph context for {telemetry.resource_id}")

                graph_ctx = dict(extra_graph_context or {})
                if application_id and not graph_ctx.get("downstream_dependencies"):
                    try:
                        app_g = await self._store.build_app_graph_context(workspace_id, application_id)
                        graph_ctx.update(app_g)
                    except Exception:
                        pass

                hist_obs_raw, hist_summary = await self._store.build_historical_context(
                    workspace_id, application_id, [telemetry.resource_id]
                )
                if hist_obs_raw and not telemetry.historical_observations:
                    telemetry.historical_observations = [HistoricalObservation(**h) for h in hist_obs_raw]
                    telemetry.historical_data_available = True
                if hist_summary:
                    graph_ctx["historical_intelligence"] = hist_summary

                await _update_job("RUNNING", "MULTI_AGENT_INVESTIGATION", "Executing Detector -> Hypothesis -> Validator -> Planner")
                ai_t0 = datetime.now(timezone.utc)
                provider = self._resolve_provider(inference_mode_override)
                orchestrator = IncidentOrchestrator(
                    settings=self._current_settings(),
                    provider=provider,
                    repository=self._incident_repo,
                )
                analysis = await orchestrator.analyze(
                    telemetry,
                    workspace_id=workspace_id,
                    application_id=application_id,
                    dedup_key=eff_key,
                    extra_graph_context=graph_ctx,
                    stage_callback=stage_callback,
                    is_controlled_test=is_controlled_test,
                    trigger_run_id=trigger_run_id,
                    test_correlation_id=test_correlation_id,
                )
                ai_duration_ms = round((datetime.now(timezone.utc) - ai_t0).total_seconds() * 1000.0, 1)

                await self._store.append_audit_log(
                    workspace_id,
                    {
                        "actor": "sentinel-autonomous",
                        "actor_role": "system",
                        "action": "AUTONOMOUS_INVESTIGATION_COMPLETED",
                        "target_type": "incident",
                        "target_id": analysis.incident_id,
                        "outcome": analysis.pipeline_status,
                        "incident_id": analysis.incident_id,
                        "correlation_id": analysis.execution_id,
                        "details": {
                            "incident_detected": analysis.incident_detected,
                            "incident_type": analysis.incident_type.value,
                            "is_controlled_test": is_controlled_test,
                        },
                    },
                )

                if not analysis.incident_detected:
                    await _update_job(
                        "SUCCEEDED",
                        "HEALTHY_TERMINATED",
                        f"Healthy verification ({analysis.incident_id}); no recovery required.",
                        result_payload={"incident_id": analysis.incident_id, "incident_detected": False},
                    )
                    return {"job_id": job_id, "analysis": analysis, "recovery_execution": None, "verification_result": None}

                await self._notifications.dispatch(
                    workspace_id,
                    category="INCIDENT_DETECTED",
                    severity=analysis.severity_assessment.severity.value,
                    title=f"Incident Detected: {analysis.incident_type.value}",
                    message=analysis.detector_output.detection_summary if analysis.detector_output else "Anomaly confirmed.",
                    incident_id=analysis.incident_id,
                    metadata={"is_controlled_test": is_controlled_test},
                )
                await self._notifications.dispatch(
                    workspace_id,
                    category="INVESTIGATION_COMPLETED",
                    severity=analysis.severity_assessment.severity.value,
                    title=f"Investigation Finished ({analysis.pipeline_status})",
                    message=(
                        f"Verdict: {analysis.validator_output.validation_status.value if analysis.validator_output else 'N/A'} | "
                        f"Policy: {analysis.risk_policy.overall_decision.value if analysis.risk_policy else 'BLOCKED'}"
                    ),
                    incident_id=analysis.incident_id,
                )

                # Step 10: Evaluate Deterministic Recovery Policy
                decision = analysis.risk_policy.overall_decision if analysis.risk_policy else RiskDecision.BLOCKED
                recovery_exec: Optional[dict[str, Any]] = None
                verification_res: Optional[dict[str, Any]] = None

                # Pick primary actionable proposal if any
                proposed = analysis.planner_output.proposed_actions if analysis.planner_output else []
                first_eval = next(
                    (
                        ev
                        for ev in (analysis.risk_policy.action_evaluations if analysis.risk_policy else [])
                        if ev.decision in {RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION, RiskDecision.HUMAN_APPROVAL_REQUIRED}
                    ),
                    None,
                )
                target_prop = (
                    next((p for p in proposed if first_eval and p.proposal_id == first_eval.proposal_id), None)
                    or (proposed[0] if proposed else None)
                )

                recovery_duration_ms: Optional[float] = None
                verification_duration_ms: Optional[float] = None
                if decision == RiskDecision.HUMAN_APPROVAL_REQUIRED and target_prop is not None:
                    appr = await self._store.create_approval_request(
                        workspace_id,
                        {
                            "incident_id": analysis.incident_id,
                            "proposal_id": target_prop.proposal_id,
                            "action_id": target_prop.action_id.value,
                            "target_resource_id": target_prop.target_resource_id,
                            "environment": telemetry.environment.value,
                            "risk_decision": decision.value,
                            "requested_by": "sentinel-autonomous",
                        },
                    )
                    await self._notifications.dispatch(
                        workspace_id,
                        category="APPROVAL_REQUIRED",
                        severity=analysis.severity_assessment.severity.value,
                        title=f"Human Approval Required: {target_prop.action_id.value}",
                        message=f"Target {target_prop.target_resource_id} requires operator approval before execution.",
                        incident_id=analysis.incident_id,
                        metadata={"approval_request_id": appr["id"]},
                    )
                    await _update_job(
                        "SUCCEEDED",
                        "AWAITING_APPROVAL",
                        f"Awaiting human approval ({appr['id']}) for {target_prop.action_id.value}",
                        result_payload={"incident_id": analysis.incident_id, "approval_request_id": appr["id"]},
                    )
                    return {"job_id": job_id, "analysis": analysis, "approval_request": appr, "recovery_execution": None, "verification_result": None}

                elif decision == RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION and target_prop is not None:
                    if recovery_callback is not None:
                        await _update_job("RUNNING", "EXECUTING_CONTROLLED_RECOVERY", f"Executing controlled verification recovery for {analysis.incident_id}")
                        cb_res = await recovery_callback(analysis)
                        recovery_exec = cb_res.get("recovery_execution")
                        verification_res = cb_res.get("verification_result")
                    else:
                        # Determine safe mode: LIVE only if explicitly armed & authorized; else DRY_RUN / SIMULATED
                        exec_mode = RecoveryExecutionMode.LIVE if (
                            not is_controlled_test
                            and os.getenv("SENTINEL_AUTO_LIVE_RECOVERY", "false").lower() == "true"
                        ) else (RecoveryExecutionMode.SIMULATED if is_controlled_test else RecoveryExecutionMode.DRY_RUN)

                        # Re-check whether the target already recovered naturally before live execution
                        already_healthy = False
                        provider_key = await self._infer_provider_key_for_resource(workspace_id, target_prop.target_resource_id)
                        integ_cfg = await self._get_integration_config(workspace_id, provider_key)
                        if exec_mode == RecoveryExecutionMode.LIVE and provider_key:
                            from sentinel.integrations import get_adapter
                            adp = get_adapter(provider_key)
                            if adp is not None and hasattr(adp, "verify_recovery"):
                                try:
                                    pre_probe = await adp.verify_recovery(integ_cfg, target_prop.target_resource_id)
                                    if pre_probe.get("verified"):
                                        already_healthy = True
                                        await self._store.append_audit_log(
                                            workspace_id,
                                            {
                                                "actor": "sentinel-autonomous",
                                                "actor_role": "system",
                                                "action": "NATURAL_RECOVERY_DETECTED",
                                                "target_type": "resource",
                                                "target_id": target_prop.target_resource_id,
                                                "outcome": "SKIPPED_MUTATION",
                                                "incident_id": analysis.incident_id,
                                                "details": pre_probe,
                                            },
                                        )
                                except Exception:
                                    pass

                        rec_t0 = datetime.now(timezone.utc)
                        if already_healthy:
                            recovery_exec = await self._store.save_recovery_execution(
                                workspace_id,
                                {
                                    "id": str(uuid.uuid4()),
                                    "incident_id": analysis.incident_id,
                                    "idempotency_key": f"{analysis.incident_id}:natural-recovery",
                                    "action_id": target_prop.action_id.value,
                                    "target_resource_id": target_prop.target_resource_id,
                                    "mode": exec_mode.value,
                                    "status": RecoveryState.VERIFYING.value,
                                    "pre_snapshot": {"natural_recovery_detected": True},
                                    "execution_result": {"skipped_mutation": True, "reason": "Resource already healthy prior to execution"},
                                    "started_at": rec_t0,
                                    "completed_at": datetime.now(timezone.utc),
                                },
                            )
                        else:
                            await _update_job("RUNNING", "EXECUTING_RECOVERY", f"Executing {target_prop.action_id.value} ({exec_mode.value}) on {target_prop.target_resource_id}")
                            await self._notifications.dispatch(
                                workspace_id,
                                category="RECOVERY_STARTED",
                                severity="INFO",
                                title=f"Recovery Started ({exec_mode.value}): {target_prop.action_id.value}",
                                message=f"Executing autonomous remediation on {target_prop.target_resource_id}.",
                                incident_id=analysis.incident_id,
                            )
                            rec_action_op = "start" if telemetry.resource_status.value in {"EXITED", "STOPPED"} else "restart"
                            recovery_exec = await self._recovery_engine.execute_action(
                                workspace_id=workspace_id,
                                actor="sentinel-autonomous",
                                incident_id=analysis.incident_id,
                                proposal_id=target_prop.proposal_id,
                                action_id=target_prop.action_id.value,
                                target_resource_id=target_prop.target_resource_id,
                                mode=exec_mode,
                                parameters={"recovery_action": rec_action_op},
                            )
                        recovery_duration_ms = round((datetime.now(timezone.utc) - rec_t0).total_seconds() * 1000.0, 1)

                        if recovery_exec.get("status") != RecoveryState.BLOCKED.value:
                            await _update_job("RUNNING", "VERIFYING_RECOVERY", f"Verifying recovery outcome for {target_prop.target_resource_id}")
                            ver_t0 = datetime.now(timezone.utc)
                            verification_res = await self._verification_engine.verify_execution(
                                workspace_id=workspace_id,
                                recovery_execution=recovery_exec,
                                required_passes=2 if exec_mode == RecoveryExecutionMode.LIVE else 1,
                                integration_config=integ_cfg,
                                provider_key=provider_key,
                            )
                            verification_duration_ms = round((datetime.now(timezone.utc) - ver_t0).total_seconds() * 1000.0, 1)
                            await self._finalize_post_verification(
                                workspace_id=workspace_id,
                                analysis=analysis,
                                target_prop=target_prop,
                                recovery_exec=recovery_exec,
                                verification_res=verification_res,
                                exec_mode=exec_mode,
                            )
                        else:
                            await self._store.update_incident_lifecycle(
                                analysis.incident_id,
                                lifecycle_status="ESCALATED",
                                operator_notes=f"Auto-recovery blocked safely: {recovery_exec.get('error')}",
                            )
                            await self._notifications.dispatch(
                                workspace_id,
                                category="INCIDENT_ESCALATED",
                                severity="HIGH",
                                title=f"Incident Escalated: {analysis.incident_id}",
                                message=f"Autonomous execution blocked fail-closed: {recovery_exec.get('error')}",
                                incident_id=analysis.incident_id,
                            )
                else:
                    # DIAGNOSTIC_ONLY or BLOCKED -> diagnostic update
                    await self._store.save_learning_record(
                        workspace_id,
                        {
                            "incident_id": analysis.incident_id,
                            "incident_type": analysis.incident_type.value,
                            "confirmed_root_cause": (
                                analysis.hypothesis_output.hypotheses[0].root_cause_statement
                                if (analysis.hypothesis_output and analysis.hypothesis_output.hypotheses)
                                else analysis.incident_type.value
                            ),
                            "effective_action_id": None,
                            "recovery_effective": None,
                            "operator_feedback": f"Policy verdict={decision.value}; diagnostic-only path taken.",
                            "submitted_by": "sentinel-autonomous",
                        },
                    )

                completed_dt = datetime.now(timezone.utc)
                total_resolution_ms = round((completed_dt - started_at).total_seconds() * 1000.0, 1)
                det_latency_ms = round((ai_t0 - started_at).total_seconds() * 1000.0, 1)
                await _update_job(
                    "SUCCEEDED",
                    "COMPLETED",
                    f"Autonomous pipeline finished ({analysis.incident_id})",
                    result_payload={
                        "incident_id": analysis.incident_id,
                        "recovery_execution_id": recovery_exec["id"] if recovery_exec else None,
                        "verification_result_id": verification_res["id"] if verification_res else None,
                        "policy_decision": decision.value,
                        "validation_status": analysis.validator_output.validation_status.value if analysis.validator_output else None,
                        "recovery_status": recovery_exec.get("status") if recovery_exec else None,
                        "verification_status": verification_res.get("status") if verification_res else None,
                        "detection_latency_ms": det_latency_ms,
                        "ai_duration_ms": ai_duration_ms,
                        "recovery_duration_ms": recovery_duration_ms,
                        "verification_duration_ms": verification_duration_ms,
                        "total_resolution_ms": total_resolution_ms,
                        "agent_stages": [
                            {
                                "agent_name": rec.agent_name.value,
                                "status": rec.status.value,
                                "duration_ms": rec.duration_ms,
                                "model_id": rec.model_id,
                            }
                            for rec in analysis.audit_records
                        ],
                    },
                )
                return {
                    "job_id": job_id,
                    "analysis": analysis,
                    "recovery_execution": recovery_exec,
                    "verification_result": verification_res,
                }
            except Exception as exc:
                logger.exception("Autonomous lifecycle failed for %s", eff_key)
                await _update_job("FAILED", "FAILED", str(exc)[:240], err=str(exc)[:400])
                raise

    async def resume_after_approval(
        self,
        *,
        workspace_id: str,
        approval: dict[str, Any],
        decided_by: str,
    ) -> dict[str, Any]:
        """Automatically execute + verify recovery when an operator approves a pending approval request."""
        # Check approval expiry
        expiry_min = max(1, int(os.getenv("SENTINEL_APPROVAL_EXPIRY_MINUTES", "60")))
        created_raw = approval.get("created_at")
        created_dt = None
        if isinstance(created_raw, datetime):
            created_dt = created_raw if created_raw.tzinfo else created_raw.replace(tzinfo=timezone.utc)
        elif isinstance(created_raw, str) and created_raw:
            try:
                created_dt = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
            except ValueError:
                created_dt = None
        if created_dt and ((datetime.now(timezone.utc) - created_dt).total_seconds() / 60.0) > expiry_min:
            await self._store.update_incident_lifecycle(
                approval["incident_id"],
                lifecycle_status="ESCALATED",
                operator_notes=f"Approval request {approval['id']} expired after {expiry_min}m; re-validation required.",
            )
            return {"recovery_execution": None, "verification_result": None, "expired": True}

        exec_mode = (
            RecoveryExecutionMode.LIVE
            if os.getenv("SENTINEL_SSM_LIVE_RECOVERY_ENABLED", "false").lower() == "true"
            else RecoveryExecutionMode.DRY_RUN
        )
        await self._notifications.dispatch(
            workspace_id,
            category="RECOVERY_STARTED",
            severity="INFO",
            title=f"Approved Recovery Started: {approval['action_id']}",
            message=f"Resumed automatically after approval by {decided_by} on {approval['target_resource_id']}.",
            incident_id=approval["incident_id"],
        )
        rec = await self._recovery_engine.execute_action(
            workspace_id=workspace_id,
            actor=decided_by,
            incident_id=approval["incident_id"],
            proposal_id=approval["proposal_id"],
            action_id=approval["action_id"],
            target_resource_id=approval["target_resource_id"],
            mode=exec_mode,
            approval_request_id=approval["id"],
        )
        ver = None
        if rec.get("status") != RecoveryState.BLOCKED.value:
            provider_key = await self._infer_provider_key_for_resource(workspace_id, approval["target_resource_id"])
            integ_cfg = await self._get_integration_config(workspace_id, provider_key)
            ver = await self._verification_engine.verify_execution(
                workspace_id=workspace_id,
                recovery_execution=rec,
                required_passes=2 if exec_mode == RecoveryExecutionMode.LIVE else 1,
                integration_config=integ_cfg,
                provider_key=provider_key,
            )
            inc = await self._incident_repo.get(approval["incident_id"])
            if ver.get("status") == VerificationStatus.PASSED.value:
                if exec_mode == RecoveryExecutionMode.LIVE:
                    await self._store.update_incident_lifecycle(
                        approval["incident_id"],
                        lifecycle_status="RESOLVED",
                        resolution_summary=f"Independently verified recovery after approval by {decided_by}.",
                    )
                await self._store.save_learning_record(
                    workspace_id,
                    {
                        "incident_id": approval["incident_id"],
                        "incident_type": inc.incident_type.value if inc else "UNKNOWN_INCIDENT",
                        "confirmed_root_cause": (
                            inc.hypothesis_output.hypotheses[0].root_cause_statement
                            if (inc and inc.hypothesis_output and inc.hypothesis_output.hypotheses)
                            else approval["action_id"]
                        ),
                        "effective_action_id": approval["action_id"],
                        "recovery_effective": True,
                        "operator_feedback": f"Verified after human approval ({exec_mode.value}).",
                        "submitted_by": decided_by,
                    },
                )
                await self._notifications.dispatch(
                    workspace_id,
                    category="RECOVERY_SUCCEEDED",
                    severity="INFO",
                    title=f"Recovery Verified: {approval['action_id']}",
                    message=f"Target {approval['target_resource_id']} passed post-recovery verification.",
                    incident_id=approval["incident_id"],
                )
            else:
                await self._store.update_incident_lifecycle(
                    approval["incident_id"],
                    lifecycle_status="ESCALATED",
                    operator_notes=f"Post-recovery verification {ver.get('status')}",
                )
                await self._notifications.dispatch(
                    workspace_id,
                    category="RECOVERY_FAILED",
                    severity="CRITICAL",
                    title=f"Post-Recovery Verification Failed: {approval['action_id']}",
                    message=f"Incident {approval['incident_id']} escalated after failed verification.",
                    incident_id=approval["incident_id"],
                )
        return {"recovery_execution": rec, "verification_result": ver}

    async def resume_pending_workflows(self) -> int:
        """Mark interrupted background jobs safely on restart and resume replayable DB buffers."""
        try:
            await self._store.flush_telemetry_buffer()
        except Exception:
            pass
        resumed = 0
        try:
            jobs = await self._store.list_resumable_jobs()
            for j in jobs:
                if j.get("status") == "RUNNING":
                    await self._store.save_job(
                        j.get("workspace_id"),
                        {
                            "id": j["id"],
                            "job_type": j.get("job_type", "AUTONOMOUS_INCIDENT_LIFECYCLE"),
                            "status": "FAILED",
                            "progress_stage": "INTERRUPTED_ON_RESTART",
                            "error": "Backend restarted while workflow was in flight; state preserved for audit.",
                            "completed_at": datetime.now(timezone.utc),
                        },
                    )
                    resumed += 1
        except Exception as exc:
            logger.warning("Startup job reconciliation skipped: %s", exc)

        # Reconcile any interrupted recovery executions holding an in-flight SSM command ID
        try:
            if hasattr(self._store, "_use_pg") and self._store._use_pg and self._store._db is not None:
                from sentinel.integrations import get_adapter

                def _find_pending_execs():
                    with self._store._db.connection() as conn:  # type: ignore[union-attr]
                        with conn.cursor() as cur:
                            cur.execute(
                                """
                                SELECT id::text, workspace_id::text, incident_id, target_resource_id, status, execution_result
                                FROM public.recovery_executions
                                WHERE status IN ('EXECUTING', 'VERIFYING') AND mode = 'LIVE'
                                ORDER BY started_at DESC LIMIT 10;
                                """
                            )
                            return [dict(r) for r in cur.fetchall()]

                pending_execs = await asyncio.to_thread(_find_pending_execs)
                for ex in pending_execs:
                    res_meta = ex.get("execution_result") or {}
                    cmd_id = res_meta.get("ssm_command_id")
                    inst_id = res_meta.get("instance_id")
                    if cmd_id and inst_id:
                        adp = get_adapter("docker")
                        if adp and hasattr(adp, "_build_ssm_client"):
                            try:
                                ssm = adp._build_ssm_client({})
                                inv = await asyncio.to_thread(ssm.get_command_invocation, CommandId=cmd_id, InstanceId=inst_id)
                                st = str(inv.get("Status") or "Unknown")
                                new_status = RecoveryState.RECOVERED.value if st == "Success" else RecoveryState.FAILED.value
                                def _upd(eid=ex["id"], nst=new_status, s_stat=st):
                                    with self._store._db.connection() as conn:  # type: ignore[union-attr]
                                        with conn.cursor() as cur:
                                            cur.execute(
                                                "UPDATE public.recovery_executions SET status = %s, error = %s WHERE id = %s;",
                                                (nst, None if nst == "RECOVERED" else f"Reconciled SSM status={s_stat}", eid),
                                            )
                                await asyncio.to_thread(_upd)
                                resumed += 1
                            except Exception:
                                pass
        except Exception as exc:
            logger.warning("Startup recovery reconciliation skipped: %s", exc)
        return resumed

    async def _finalize_post_verification(
        self,
        *,
        workspace_id: str,
        analysis: IncidentAnalysisResult,
        target_prop: Any,
        recovery_exec: dict[str, Any],
        verification_res: dict[str, Any],
        exec_mode: RecoveryExecutionMode,
    ) -> None:
        passed = verification_res.get("status") == VerificationStatus.PASSED.value
        if passed:
            if exec_mode == RecoveryExecutionMode.LIVE or analysis.is_controlled_test:
                await self._store.update_incident_lifecycle(
                    analysis.incident_id,
                    lifecycle_status="RESOLVED",
                    resolution_summary=f"Auto-verified recovery ({exec_mode.value}): {target_prop.action_id.value}",
                )
            await self._store.save_learning_record(
                workspace_id,
                {
                    "incident_id": analysis.incident_id,
                    "incident_type": analysis.incident_type.value,
                    "confirmed_root_cause": (
                        analysis.hypothesis_output.hypotheses[0].root_cause_statement
                        if (analysis.hypothesis_output and analysis.hypothesis_output.hypotheses)
                        else analysis.incident_type.value
                    ),
                    "effective_action_id": target_prop.action_id.value,
                    "recovery_effective": True,
                    "operator_feedback": f"Autonomous verification PASSED ({exec_mode.value}).",
                    "submitted_by": "sentinel-autonomous",
                },
            )
            await self._notifications.dispatch(
                workspace_id,
                category="RECOVERY_SUCCEEDED",
                severity="INFO",
                title=f"Autonomous Recovery Verified: {target_prop.action_id.value}",
                message=f"Target {target_prop.target_resource_id} stabilized after remediation.",
                incident_id=analysis.incident_id,
            )
            await self._bus.publish("incident.resolved", {"incident_id": analysis.incident_id})
        else:
            await self._store.update_incident_lifecycle(
                analysis.incident_id,
                lifecycle_status="ESCALATED",
                operator_notes="Post-recovery verification failed; escalated to operators.",
            )
            await self._store.save_learning_record(
                workspace_id,
                {
                    "incident_id": analysis.incident_id,
                    "incident_type": analysis.incident_type.value,
                    "confirmed_root_cause": analysis.incident_type.value,
                    "effective_action_id": target_prop.action_id.value,
                    "recovery_effective": False,
                    "operator_feedback": "Verification failed; escalated.",
                    "submitted_by": "sentinel-autonomous",
                },
            )
            await self._notifications.dispatch(
                workspace_id,
                category="RECOVERY_FAILED",
                severity="CRITICAL",
                title=f"Recovery Verification Failed: {target_prop.action_id.value}",
                message=f"Target {target_prop.target_resource_id} did not pass recovery verification.",
                incident_id=analysis.incident_id,
            )

    async def _infer_provider_key_for_resource(self, workspace_id: str, resource_id: str) -> Optional[str]:
        resources = await self._store.list_resources(workspace_id)
        match = next((r for r in resources if r.get("external_resource_id") == resource_id), None)
        if not match:
            return None
        p = str(match.get("provider") or "").upper()
        if p == "DOCKER":
            return "docker"
        if p == "AWS":
            return "aws_ec2"
        if p == "HTTP":
            return "http_endpoint"
        return None

    async def _get_integration_config(self, workspace_id: str, provider_key: Optional[str]) -> dict[str, Any]:
        if not provider_key:
            return {}
        integs = [i for i in await self._store.list_integrations(workspace_id) if i.get("status") == "CONNECTED_AND_VERIFIED"]
        match = next((i for i in integs if i.get("provider_key") == provider_key), None)
        if match:
            return dict(match.get("config", {}))
        if provider_key == "docker":
            aws_ssm_it = next(
                (
                    i
                    for i in integs
                    if i.get("provider_key") == "aws_ec2"
                    and (
                        (i.get("health_details") or {}).get("ssm_managed_count", 0) > 0
                        or i.get("config", {}).get("ec2_instance_id")
                        or i.get("config", {}).get("instance_id")
                        or "ssm:SendCommand" in (i.get("permissions_verified") or [])
                    )
                ),
                None,
            )
            if aws_ssm_it:
                aws_c = dict(aws_ssm_it.get("config", {}))
                hd = aws_ssm_it.get("health_details") or {}
                inst_id = (
                    aws_c.get("ec2_instance_id")
                    or aws_c.get("instance_id")
                    or (hd.get("instance_ids") or [None])[0]
                )
                if inst_id:
                    return {**aws_c, "mode": "aws_ssm", "instance_id": inst_id}
        return {}

    async def ai_resolve_incident(
        self,
        *,
        workspace_id: str,
        incident_id: str,
        actor: str,
        sf_session_cookie: Optional[str] = None,
    ) -> dict[str, Any]:
        """Execute real authorized remediation on click of 'AI Resolve', verify recovery, resolve & learn."""
        from sentinel.triggers.shopflow_bridge import ShopFlowClientBridge

        inc = await self._incident_repo.get(incident_id)
        if inc is None:
            raise LookupError(f"Incident '{incident_id}' not found.")

        stop_state = await self._store.get_emergency_stop(workspace_id)
        if stop_state.get("active"):
            raise PermissionError(f"Emergency stop is ACTIVE: {stop_state.get('reason')}")

        pers = await self._store.get_persistence_status()
        if hasattr(self._store, "durable_postgres_enabled") and self._store.durable_postgres_enabled and not pers.get("connected", True):
            raise RuntimeError("Database persistence unavailable; fail-closed blocking AI Resolve.")

        t0 = datetime.now(timezone.utc)
        # Check if linked to an actual SHOPFLOW demo payment session
        shopflow_meta: Optional[dict[str, Any]] = None
        linked_run: Optional[dict[str, Any]] = None
        if inc.trigger_run_id:
            linked_run = await self._store.get_trigger_run(workspace_id, inc.trigger_run_id)
            if linked_run:
                rc = linked_run.get("request_config") or {}
                st = linked_run.get("stats") or {}
                shopflow_meta = rc.get("shopflow_session") or st.get("shopflow_session")

        if not shopflow_meta:
            apps, sf_tel = await asyncio.gather(
                self._store.list_applications(workspace_id),
                self._store.list_telemetry_records(
                    workspace_id,
                    trigger_run_id=inc.trigger_run_id,
                    include_controlled_tests=True,
                    limit=50,
                )
                if inc.trigger_run_id
                else asyncio.sleep(0, result=[]),
            )
            for row in sf_tel:
                pl = row.get("payload") or {}
                if pl.get("payment_id"):
                    base_u = str((apps[0].get("health_endpoint") or apps[0].get("app_url") or inc.resource_id) if apps else inc.resource_id)
                    shopflow_meta = {"base_url": base_u, "payment_id": pl["payment_id"]}
                    break

        if shopflow_meta and shopflow_meta.get("payment_id"):
            base_url = str(shopflow_meta.get("base_url") or inc.resource_id)
            pay_id = str(shopflow_meta["payment_id"])
            bridge = ShopFlowClientBridge()
            start_notif_task = asyncio.create_task(
                self._notifications.dispatch(
                    workspace_id,
                    category="RECOVERY_STARTED",
                    severity="INFO",
                    title=f"Start Automation: SHOPFLOW Payment {pay_id}",
                    message=f"Rectifying isolated SHOPFLOW demo session payment {pay_id} on {base_url}.",
                    incident_id=incident_id,
                )
            )
            sf_rec = await bridge.rectify_and_verify_demo_payment(
                base_url,
                payment_id=pay_id,
                workspace_id=workspace_id,
                sf_session_cookie=sf_session_cookie,
            )
            await start_notif_task
            rec_exec = await self._store.save_recovery_execution(
                workspace_id,
                {
                    "id": str(uuid.uuid4()),
                    "incident_id": incident_id,
                    "idempotency_key": f"ai-resolve-{incident_id}-{pay_id}",
                    "action_id": "SHOPFLOW_DEMO_PAYMENT_RECTIFY",
                    "target_resource_id": base_url,
                    "mode": RecoveryExecutionMode.LIVE.value,
                    "status": RecoveryState.RECOVERED.value if sf_rec["verified"] else RecoveryState.FAILED.value,
                    "pre_snapshot": {"payment_id": pay_id, "prior_status": shopflow_meta.get("payment_status", "FAILED")},
                    "post_snapshot": {
                        "recovered_payment_id": sf_rec["recovered_payment_id"],
                        "payment_status": sf_rec["payment_status"],
                        "verified_passes": sf_rec["verified_passes"],
                    },
                    "execution_result": sf_rec,
                    "error": None if sf_rec["verified"] else "SHOPFLOW payment status did not verify as PAID/healthy.",
                    "started_at": t0,
                    "completed_at": datetime.now(timezone.utc),
                },
            )
            ver_res = await self._store.save_verification_result(
                {
                    "recovery_execution_id": rec_exec["id"],
                    "incident_id": incident_id,
                    "status": VerificationStatus.PASSED.value if sf_rec["verified"] else VerificationStatus.FAILED.value,
                    "consecutive_passes": sf_rec["verified_passes"],
                    "required_passes": 2,
                    "before_telemetry": {"payment_id": pay_id, "status": "FAILED"},
                    "after_telemetry": sf_rec,
                    "checks": [
                        f"SHOPFLOW demo payment {sf_rec['recovered_payment_id']} verified status={sf_rec['payment_status']} ({sf_rec['verified_passes']}/2 passes)"
                    ],
                    "failed_checks": [] if sf_rec["verified"] else ["Verification did not observe 2 consecutive healthy passes."],
                }
            )
            if sf_rec["verified"]:
                res_summary = (
                    f"Start Automation rectified SHOPFLOW demo payment {sf_rec['recovered_payment_id']} "
                    f"(status={sf_rec['payment_status']}, txRef={sf_rec.get('tx_ref')}) with 2/2 independent checks passing."
                )
                lr_coro = self._store.save_learning_record(
                    workspace_id,
                    {
                        "incident_id": incident_id,
                        "incident_type": inc.incident_type.value,
                        "confirmed_root_cause": (
                            inc.hypothesis_output.hypotheses[0].root_cause_statement
                            if (inc.hypothesis_output and inc.hypothesis_output.hypotheses)
                            else "SHOPFLOW isolated payment gateway failure"
                        ),
                        "effective_action_id": "SHOPFLOW_DEMO_PAYMENT_RECTIFY",
                        "recovery_effective": True,
                        "operator_feedback": res_summary,
                        "evidence_pattern": {"payment_id": pay_id, "latency_ms": sf_rec["latency_ms"]},
                        "submitted_by": actor,
                    },
                )
                post_tasks: list[Any] = [
                    self._store.update_incident_lifecycle(
                        incident_id,
                        lifecycle_status="RESOLVED",
                        resolution_summary=res_summary,
                    ),
                    lr_coro,
                    self._notifications.dispatch(
                        workspace_id,
                        category="RECOVERY_SUCCEEDED",
                        severity="INFO",
                        title="Start Automation Succeeded — SHOPFLOW Restored",
                        message=res_summary,
                        incident_id=incident_id,
                    ),
                    self._notifications.dispatch(
                        workspace_id,
                        category="LEARNING_RECORD_CREATED",
                        severity="INFO",
                        title="Adaptive Learning Record Stored",
                        message=f"Verified resolution saved for {inc.incident_type.value}.",
                        incident_id=incident_id,
                    ),
                ]
                if linked_run:
                    tl = list(linked_run.get("timeline") or [])
                    tl.append(
                        {
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "stage": "start_automation_verified",
                            "status": "VERIFIED",
                            "summary": res_summary,
                            "duration_ms": sf_rec["latency_ms"],
                        }
                    )
                    new_stats = dict(linked_run.get("stats") or {})
                    new_stats["shopflow_recovery"] = sf_rec
                    post_tasks.append(
                        self._store.update_trigger_run(
                            linked_run["id"],
                            {
                                "recovery_execution_id": rec_exec["id"],
                                "verification_result_id": ver_res["id"],
                                "stats": new_stats,
                                "timeline": tl,
                            },
                        )
                    )
                post_results = await asyncio.gather(*post_tasks)
                lr = post_results[1]
                await self._store.append_audit_log(
                    workspace_id,
                    {
                        "actor": actor,
                        "action": "AI_RESOLVE_SHOPFLOW_COMPLETED",
                        "target_type": "incident",
                        "target_id": incident_id,
                        "outcome": "RESOLVED",
                        "incident_id": incident_id,
                        "details": {"recovery_execution_id": rec_exec["id"], "verification_id": ver_res["id"], "learning_id": lr["id"]},
                    },
                )
                await self._bus.publish("incident.resolved", {"incident_id": incident_id, "recovery_execution_id": rec_exec["id"]})
                return {
                    "incident_id": incident_id,
                    "incident_status": "RESOLVED",
                    "recovery_execution": rec_exec,
                    "verification_result": ver_res,
                    "shopflow_recovery_proof": sf_rec,
                    "learning_record": lr,
                }
            await self._store.update_incident_lifecycle(
                incident_id,
                lifecycle_status="ESCALATED",
                operator_notes="AI Resolve SHOPFLOW verification failed; escalated.",
            )
            raise RuntimeError("SHOPFLOW recovery verification failed.")

        # Path B: Real Authorized Infrastructure Recovery (never fabricate or fake dry-run as real!)
        proposed = inc.planner_output.proposed_actions if inc.planner_output else []
        target_prop = next((p for p in proposed if not p.is_read_only_diagnostic), None)
        if target_prop is None:
            raise PermissionError("Incident has no actionable recovery proposal (DIAGNOSTIC_ONLY); manual review required.")
        rec_exec = await self._recovery_engine.execute_action(
            workspace_id=workspace_id,
            actor=actor,
            incident_id=incident_id,
            proposal_id=target_prop.proposal_id,
            action_id=target_prop.action_id.value,
            target_resource_id=target_prop.target_resource_id,
            mode=RecoveryExecutionMode.LIVE,
        )
        if rec_exec.get("status") == RecoveryState.BLOCKED.value:
            raise PermissionError(rec_exec.get("error") or "Live recovery blocked by deterministic policy/permissions.")
        provider_key = await self._infer_provider_key_for_resource(workspace_id, target_prop.target_resource_id)
        integ_cfg = await self._get_integration_config(workspace_id, provider_key)
        ver_res = await self._verification_engine.verify_execution(
            workspace_id=workspace_id,
            recovery_execution=rec_exec,
            required_passes=2,
            integration_config=integ_cfg,
            provider_key=provider_key,
        )
        await self._finalize_post_verification(
            workspace_id=workspace_id,
            analysis=inc,
            target_prop=target_prop,
            recovery_exec=rec_exec,
            verification_res=ver_res,
            exec_mode=RecoveryExecutionMode.LIVE,
        )
        return {
            "incident_id": incident_id,
            "incident_status": "RESOLVED" if ver_res.get("status") == VerificationStatus.PASSED.value else "ESCALATED",
            "recovery_execution": rec_exec,
            "verification_result": ver_res,
        }

