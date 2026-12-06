"""Controlled, allowlisted Self-Healing Recovery Execution Engine."""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sentinel.database.repositories import PlatformStore
from sentinel.integrations import get_adapter
from sentinel.repositories.base import IncidentRepository
from sentinel.schemas.platform import RecoveryExecutionMode, RecoveryState
from sentinel.schemas.taxonomy import ActionId, RiskDecision

SUPPORTED_RECOVERY_RUNBOOKS: dict[str, dict[str, Any]] = {
    ActionId.COLLECT_DIAGNOSTICS.value: {"read_only": True, "adapter": "any"},
    ActionId.COLLECT_LOGS.value: {"read_only": True, "adapter": "docker"},
    ActionId.INSPECT_METRICS.value: {"read_only": True, "adapter": "any"},
    ActionId.RESTART_DOCKER_CONTAINER.value: {"read_only": False, "adapter": "docker"},
    ActionId.RESTART_BACKGROUND_WORKER.value: {"read_only": False, "adapter": "docker"},
    ActionId.RESTART_KUBERNETES_POD.value: {"read_only": False, "adapter": "kubernetes"},
    ActionId.SCALE_ECS_SERVICE.value: {"read_only": False, "adapter": "aws_ecs"},
    ActionId.SCALE_EC2_AUTOSCALING.value: {"read_only": False, "adapter": "aws_ec2"},
    ActionId.REBOOT_EC2_INSTANCE.value: {"read_only": False, "adapter": "aws_ec2"},
    ActionId.ROLLBACK_DEPLOYMENT.value: {"read_only": False, "adapter": "kubernetes"},
    ActionId.CLEAR_DISK_TEMP_FILES.value: {"read_only": False, "adapter": "linux_host_psutil"},
    ActionId.DRAIN_AND_RECYCLE_DB_POOL.value: {"read_only": False, "adapter": "postgresql"},
    ActionId.SCALE_QUEUE_CONSUMERS.value: {"read_only": False, "adapter": "aws_sqs"},
}

RECOVERY_ACTION_CATALOG: list[dict[str, Any]] = [
    {"incident": "Unexpected Docker container exit", "action_id": ActionId.RESTART_DOCKER_CONTAINER.value, "operation": "start", "adapter": "docker (aws_ssm)", "execution_support": "LIVE_SSM_GATED", "requires_approval": False, "required_permissions": ["SentinelRestrictedDockerRecovery", "SENTINEL_SSM_LIVE_RECOVERY_ENABLED=true", "SENTINEL_APPROVED_RECOVERY_CONTAINERS"]},
    {"incident": "Unhealthy Docker container", "action_id": ActionId.RESTART_DOCKER_CONTAINER.value, "operation": "restart", "adapter": "docker (aws_ssm)", "execution_support": "LIVE_SSM_GATED", "requires_approval": False, "required_permissions": ["SentinelRestrictedDockerRecovery", "SENTINEL_APPROVED_RECOVERY_CONTAINERS"]},
    {"incident": "Background worker stopped", "action_id": ActionId.RESTART_BACKGROUND_WORKER.value, "operation": "start/restart", "adapter": "docker (aws_ssm)", "execution_support": "LIVE_SSM_GATED", "requires_approval": False, "required_permissions": ["SentinelRestrictedDockerRecovery"]},
    {"incident": "HTTP service unavailable", "action_id": ActionId.RESTART_DOCKER_CONTAINER.value, "operation": "recover_underlying_service", "adapter": "docker / aws_ecs", "execution_support": "DIAGNOSTIC_OR_GATED", "requires_approval": True, "required_permissions": ["Target must not be protected production core without explicit approval"]},
    {"incident": "Sustained EC2 CPU overload", "action_id": ActionId.SCALE_EC2_AUTOSCALING.value, "operation": "diagnose_and_propose_scaling", "adapter": "aws_ec2", "execution_support": "HUMAN_APPROVAL_OR_DIAGNOSTIC", "requires_approval": True, "required_permissions": ["autoscaling:SetDesiredCapacity"]},
    {"incident": "EC2 instance unhealthy", "action_id": ActionId.REBOOT_EC2_INSTANCE.value, "operation": "diagnose_and_propose_reboot", "adapter": "aws_ec2", "execution_support": "HUMAN_APPROVAL_OR_DIAGNOSTIC", "requires_approval": True, "required_permissions": ["ec2:RebootInstances"]},
    {"incident": "ECS service overload", "action_id": ActionId.SCALE_ECS_SERVICE.value, "operation": "bounded_service_scaling", "adapter": "aws_ecs", "execution_support": "HUMAN_APPROVAL_OR_DIAGNOSTIC", "requires_approval": True, "required_permissions": ["ecs:UpdateService"]},
    {"incident": "Kubernetes pod failure", "action_id": ActionId.RESTART_KUBERNETES_POD.value, "operation": "restart_approved_pod", "adapter": "kubernetes", "execution_support": "HUMAN_APPROVAL_OR_DIAGNOSTIC", "requires_approval": True, "required_permissions": ["kubeconfig pods/delete"]},
    {"incident": "Database connection exhaustion", "action_id": ActionId.DRAIN_AND_RECYCLE_DB_POOL.value, "operation": "diagnose_pool_pressure", "adapter": "postgresql", "execution_support": "HUMAN_APPROVAL_OR_DIAGNOSTIC", "requires_approval": True, "required_permissions": ["pg_terminate_backend (gated)"]},
    {"incident": "Disk capacity exhaustion", "action_id": ActionId.CLEAR_DISK_TEMP_FILES.value, "operation": "identify_consumers_safe_cleanup", "adapter": "linux_host_psutil", "execution_support": "HUMAN_APPROVAL_OR_DIAGNOSTIC", "requires_approval": True, "required_permissions": ["Host write cleanup doc"]},
    {"incident": "Queue backlog", "action_id": ActionId.SCALE_QUEUE_CONSUMERS.value, "operation": "diagnose_and_propose_scaling", "adapter": "aws_sqs", "execution_support": "HUMAN_APPROVAL_OR_DIAGNOSTIC", "requires_approval": True, "required_permissions": ["Worker scaler API"]},
    {"incident": "Bad deployment", "action_id": ActionId.ROLLBACK_DEPLOYMENT.value, "operation": "rollback_to_verified_release", "adapter": "kubernetes / deploy", "execution_support": "HUMAN_APPROVAL_OR_DIAGNOSTIC", "requires_approval": True, "required_permissions": ["Verified rollback target"]},
]


def get_recovery_catalog() -> list[dict[str, Any]]:
    return [dict(item) for item in RECOVERY_ACTION_CATALOG]


class RecoveryExecutionEngine:
    """Executes only deterministically authorized, allowlisted recovery actions with locks & idempotency."""

    def __init__(
        self,
        *,
        store: PlatformStore,
        incident_repo: IncidentRepository,
    ) -> None:
        self._store = store
        self._incident_repo = incident_repo
        self._resource_locks: dict[str, asyncio.Lock] = {}

    def _get_lock(self, resource_id: str) -> asyncio.Lock:
        if resource_id not in self._resource_locks:
            self._resource_locks[resource_id] = asyncio.Lock()
        return self._resource_locks[resource_id]

    async def execute_action(
        self,
        *,
        workspace_id: str,
        actor: str,
        incident_id: str,
        proposal_id: str,
        action_id: str,
        target_resource_id: str,
        mode: RecoveryExecutionMode,
        approval_request_id: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        parameters: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        idem_key = idempotency_key or f"{incident_id}:{proposal_id}:{action_id}:{mode.value}"
        existing = await self._store.get_execution_by_idempotency(workspace_id, idem_key)
        if existing:
            return existing

        # 0. Fail closed when PostgreSQL persistence is unavailable during LIVE execution
        if mode == RecoveryExecutionMode.LIVE and self._store.durable_postgres_enabled:
            db_status = await self._store.get_persistence_status()
            if not db_status.get("connected"):
                raise RuntimeError(
                    "Database persistence unavailable; fail-closed blocking LIVE recovery execution."
                )

        # 1. Check workspace emergency stop
        stop_state = await self._store.get_emergency_stop(workspace_id)
        if stop_state.get("active") and mode == RecoveryExecutionMode.LIVE:
            return await self._record_blocked(
                workspace_id=workspace_id,
                actor=actor,
                incident_id=incident_id,
                approval_request_id=approval_request_id,
                idem_key=idem_key,
                action_id=action_id,
                target_resource_id=target_resource_id,
                mode=mode,
                reason=f"Emergency stop is ACTIVE: {stop_state.get('reason')}",
            )

        # 2. Validate allowlist
        if action_id not in SUPPORTED_RECOVERY_RUNBOOKS:
            return await self._record_blocked(
                workspace_id=workspace_id,
                actor=actor,
                incident_id=incident_id,
                approval_request_id=approval_request_id,
                idem_key=idem_key,
                action_id=action_id,
                target_resource_id=target_resource_id,
                mode=mode,
                reason=f"Action {action_id} is not in the typed recovery allowlist.",
            )

        # 3. Validate incident & deterministic policy evaluation
        incident = await self._incident_repo.get(incident_id)
        if incident is None:
            return await self._record_blocked(
                workspace_id=workspace_id,
                actor=actor,
                incident_id=incident_id,
                approval_request_id=approval_request_id,
                idem_key=idem_key,
                action_id=action_id,
                target_resource_id=target_resource_id,
                mode=mode,
                reason=f"Incident {incident_id} not found.",
            )

        # 3b. Verify incident is still active before LIVE execution
        if mode == RecoveryExecutionMode.LIVE:
            meta_map = await self._store.get_incident_meta_map(workspace_id)
            lc = str((meta_map.get(incident_id) or {}).get("lifecycle_status") or "DETECTED")
            if lc in {"RESOLVED", "CLOSED"}:
                return await self._record_blocked(
                    workspace_id=workspace_id,
                    actor=actor,
                    incident_id=incident_id,
                    approval_request_id=approval_request_id,
                    idem_key=idem_key,
                    action_id=action_id,
                    target_resource_id=target_resource_id,
                    mode=mode,
                    reason=f"Incident {incident_id} is already {lc}; skipping recovery.",
                )

        policy_eval = None
        if incident.risk_policy:
            policy_eval = next(
                (
                    ev
                    for ev in incident.risk_policy.action_evaluations
                    if ev.proposal_id == proposal_id or ev.action_id.value == action_id
                ),
                None,
            )
        if policy_eval and policy_eval.decision == RiskDecision.BLOCKED:
            return await self._record_blocked(
                workspace_id=workspace_id,
                actor=actor,
                incident_id=incident_id,
                approval_request_id=approval_request_id,
                idem_key=idem_key,
                action_id=action_id,
                target_resource_id=target_resource_id,
                mode=mode,
                reason="Deterministic RiskPolicyEngine marked this action BLOCKED.",
            )

        if (
            policy_eval
            and policy_eval.decision == RiskDecision.HUMAN_APPROVAL_REQUIRED
            and mode == RecoveryExecutionMode.LIVE
        ):
            approvals = await self._store.list_approvals(workspace_id)
            approved = any(
                (a["id"] == approval_request_id or a["incident_id"] == incident_id)
                and a["action_id"] == action_id
                and a["status"] == "APPROVED"
                for a in approvals
            )
            if not approved:
                return await self._record_blocked(
                    workspace_id=workspace_id,
                    actor=actor,
                    incident_id=incident_id,
                    approval_request_id=approval_request_id,
                    idem_key=idem_key,
                    action_id=action_id,
                    target_resource_id=target_resource_id,
                    mode=mode,
                    reason="Human approval is required and has not been granted.",
                )

        # 4. Acquire per-resource lock and execute safely
        async with self._get_lock(target_resource_id):
            started_at = datetime.now(timezone.utc)
            if mode in {RecoveryExecutionMode.DRY_RUN, RecoveryExecutionMode.SIMULATED}:
                rec = await self._store.save_recovery_execution(
                    workspace_id,
                    {
                        "id": str(uuid.uuid4()),
                        "incident_id": incident_id,
                        "approval_request_id": approval_request_id,
                        "idempotency_key": idem_key,
                        "action_id": action_id,
                        "target_resource_id": target_resource_id,
                        "mode": mode.value,
                        "status": RecoveryState.RECOVERED.value if mode == RecoveryExecutionMode.SIMULATED else RecoveryState.AUTHORIZED.value,
                        "pre_snapshot": {"resource_id": target_resource_id, "incident_type": incident.incident_type.value},
                        "execution_result": {
                            "simulated": mode == RecoveryExecutionMode.SIMULATED,
                            "dry_run": mode == RecoveryExecutionMode.DRY_RUN,
                            "message": f"{mode.value} runbook validated for {action_id} on {target_resource_id}; no live infra altered.",
                        },
                        "started_at": started_at,
                        "completed_at": datetime.now(timezone.utc),
                    },
                )
                await self._store.append_audit_log(
                    workspace_id,
                    {
                        "actor": actor,
                        "action": f"RECOVERY_{mode.value}",
                        "target_type": "resource",
                        "target_id": target_resource_id,
                        "outcome": rec["status"],
                        "incident_id": incident_id,
                        "details": {"action_id": action_id, "execution_id": rec["id"]},
                    },
                )
                return rec

            # LIVE execution gate: requires explicitly registered resource with permissions_verified and automation policy live_execution_enabled=True
            resources = await self._store.list_resources(workspace_id)
            res = next(
                (r for r in resources if r["external_resource_id"] == target_resource_id),
                None,
            )
            policies = await self._store.list_policies(workspace_id)
            live_enabled = any(
                p.get("enabled")
                and p.get("live_execution_enabled")
                and action_id in (p.get("allowed_actions") or [])
                for p in policies
            )
            matching_policies = [
                p
                for p in policies
                if p.get("enabled")
                and p.get("live_execution_enabled")
                and action_id in (p.get("allowed_actions") or [])
            ]
            max_retries = max((int(p.get("max_retries") or 2) for p in matching_policies), default=2)
            cooldown_sec = max((int(p.get("cooldown_seconds") or 300) for p in matching_policies), default=300)

            protected_core = {"trivora-edge-1", "trivora-api-1", "trivora-web-1"}
            if target_resource_id in protected_core and os.getenv("SENTINEL_ALLOW_PROTECTED_RECOVERY", "false").lower() != "true":
                return await self._record_blocked(
                    workspace_id=workspace_id,
                    actor=actor,
                    incident_id=incident_id,
                    approval_request_id=approval_request_id,
                    idem_key=idem_key,
                    action_id=action_id,
                    target_resource_id=target_resource_id,
                    mode=mode,
                    reason=f"Target '{target_resource_id}' is a protected production/client core service; live mutation blocked.",
                )

            prior_execs = [
                ex
                for ex in await self._store.list_recovery_executions(workspace_id)
                if ex.get("target_resource_id") == target_resource_id and ex.get("mode") == "LIVE"
            ]
            same_inc_attempts = [ex for ex in prior_execs if ex.get("incident_id") == incident_id]
            if len(same_inc_attempts) >= max_retries:
                return await self._record_blocked(
                    workspace_id=workspace_id,
                    actor=actor,
                    incident_id=incident_id,
                    approval_request_id=approval_request_id,
                    idem_key=idem_key,
                    action_id=action_id,
                    target_resource_id=target_resource_id,
                    mode=mode,
                    reason=f"Retry limit reached ({len(same_inc_attempts)}/{max_retries}) for {incident_id}.",
                )
            if prior_execs:
                last_ts_raw = prior_execs[0].get("completed_at") or prior_execs[0].get("started_at")
                if isinstance(last_ts_raw, str) and last_ts_raw:
                    try:
                        last_dt = datetime.fromisoformat(last_ts_raw.replace("Z", "+00:00"))
                        elapsed = (datetime.now(timezone.utc) - last_dt).total_seconds()
                        if 0 <= elapsed < cooldown_sec:
                            return await self._record_blocked(
                                workspace_id=workspace_id,
                                actor=actor,
                                incident_id=incident_id,
                                approval_request_id=approval_request_id,
                                idem_key=idem_key,
                                action_id=action_id,
                                target_resource_id=target_resource_id,
                                mode=mode,
                                reason=f"Cooldown active for {target_resource_id} ({int(cooldown_sec - elapsed)}s remaining).",
                            )
                    except ValueError:
                        pass
            if res is None or not res.get("permissions_verified") or not live_enabled:
                return await self._record_blocked(
                    workspace_id=workspace_id,
                    actor=actor,
                    incident_id=incident_id,
                    approval_request_id=approval_request_id,
                    idem_key=idem_key,
                    action_id=action_id,
                    target_resource_id=target_resource_id,
                    mode=mode,
                    reason=(
                        "Live execution disabled fail-closed: target resource must be registered with "
                        "permissions_verified=True and an active policy with live_execution_enabled=True."
                    ),
                )

            # Execute authorized Docker container restart (supports local daemon OR remote AWS SSM)
            exec_result = {"message": f"Handler for {action_id} is gated or requires connected runtime."}
            status_val = RecoveryState.FAILED.value
            err_msg: Optional[str] = None
            if action_id in {
                ActionId.RESTART_DOCKER_CONTAINER.value,
                ActionId.RESTART_BACKGROUND_WORKER.value,
            }:
                adapter = get_adapter("docker")
                if adapter is not None:
                    try:
                        all_integrations = [
                            it
                            for it in await self._store.list_integrations(workspace_id)
                            if it.get("status") == "CONNECTED_AND_VERIFIED"
                        ]
                        docker_integrations = [
                            it for it in all_integrations if it.get("provider_key") == "docker"
                        ]
                        ssm_cfg = next(
                            (
                                it.get("config", {})
                                for it in docker_integrations
                                if str(it.get("config", {}).get("mode", "")).lower() == "aws_ssm"
                                or it.get("config", {}).get("instance_id")
                            ),
                            None,
                        )
                        if ssm_cfg is None:
                            aws_ssm_it = next(
                                (
                                    it
                                    for it in all_integrations
                                    if it.get("provider_key") == "aws_ec2"
                                    and (
                                        (it.get("health_details") or {}).get("ssm_managed_count", 0) > 0
                                        or it.get("config", {}).get("ec2_instance_id")
                                        or it.get("config", {}).get("instance_id")
                                        or "ssm:SendCommand" in (it.get("permissions_verified") or [])
                                    )
                                ),
                                None,
                            )
                            if aws_ssm_it:
                                aws_c = aws_ssm_it.get("config", {})
                                hd = aws_ssm_it.get("health_details") or {}
                                inst_id = (
                                    aws_c.get("ec2_instance_id")
                                    or aws_c.get("instance_id")
                                    or (hd.get("instance_ids") or [None])[0]
                                )
                                if inst_id:
                                    ssm_cfg = {**aws_c, "mode": "aws_ssm", "instance_id": inst_id}
                        if ssm_cfg is not None:
                            rec_doc = str(
                                ssm_cfg.get("recovery_document_name")
                                or os.getenv("SENTINEL_SSM_RECOVERY_DOCUMENT")
                                or ""
                            ).strip()
                            approved_targets = list(ssm_cfg.get("approved_recovery_containers") or [])
                            if not approved_targets:
                                approved_targets = [
                                    c.strip()
                                    for c in os.getenv("SENTINEL_APPROVED_RECOVERY_CONTAINERS", "").split(",")
                                    if c.strip()
                                ]
                            live_ssm_ok = (
                                os.getenv("SENTINEL_SSM_LIVE_RECOVERY_ENABLED", "false").lower() == "true"
                                and bool(rec_doc)
                                and rec_doc not in {"SentinelReadOnlyDiagnostics", "AWS-RunShellScript"}
                                and target_resource_id in approved_targets
                            )
                            if not live_ssm_ok:
                                return await self._record_blocked(
                                    workspace_id=workspace_id,
                                    actor=actor,
                                    incident_id=incident_id,
                                    approval_request_id=approval_request_id,
                                    idem_key=idem_key,
                                    action_id=action_id,
                                    target_resource_id=target_resource_id,
                                    mode=mode,
                                    reason=(
                                        "Live SSM recovery is disabled: current SSM document "
                                        "'SentinelReadOnlyDiagnostics' is strictly read-only. A separate restricted "
                                        "recovery document, write IAM permission, and target allowlist are required."
                                    ),
                                )
                            req_op = str((parameters or {}).get("recovery_action") or "restart").strip().lower()
                            if req_op not in {"start", "restart"}:
                                req_op = "restart"
                            exec_result = await adapter.execute_restricted_recovery(
                                ssm_cfg,
                                container_name=target_resource_id,
                                instance_id=str(ssm_cfg.get("instance_id") or ""),
                                document_name=rec_doc,
                                recovery_action=req_op,
                            )
                            if str(exec_result.get("status")) == "Success":
                                status_val = RecoveryState.VERIFYING.value
                            else:
                                err_msg = exec_result.get("stderr") or f"SSM recovery returned status={exec_result.get('status')}"
                                status_val = RecoveryState.FAILED.value
                        else:
                            import docker

                            def _restart() -> dict[str, Any]:
                                c = docker.from_env(timeout=10).containers.get(target_resource_id)
                                logs = c.logs(tail=30).decode("utf-8", errors="replace")
                                c.restart(timeout=15)
                                c.reload()
                                return {
                                    "transport": "local_docker",
                                    "container_status": c.status,
                                    "pre_restart_logs_bytes": len(logs),
                                }

                            exec_result = await asyncio.to_thread(_restart)
                            status_val = RecoveryState.VERIFYING.value
                    except Exception as exc:
                        err_msg = str(exc)
                        status_val = RecoveryState.FAILED.value
            else:
                err_msg = f"Live executor for {action_id} awaits configured runtime permissions."

            rec = await self._store.save_recovery_execution(
                workspace_id,
                {
                    "id": str(uuid.uuid4()),
                    "incident_id": incident_id,
                    "approval_request_id": approval_request_id,
                    "idempotency_key": idem_key,
                    "action_id": action_id,
                    "target_resource_id": target_resource_id,
                    "mode": mode.value,
                    "status": status_val,
                    "pre_snapshot": {"resource_id": target_resource_id},
                    "execution_result": exec_result,
                    "error": err_msg,
                    "started_at": started_at,
                    "completed_at": datetime.now(timezone.utc),
                },
            )
            await self._store.append_audit_log(
                workspace_id,
                {
                    "actor": actor,
                    "action": "RECOVERY_LIVE_ATTEMPT",
                    "target_type": "resource",
                    "target_id": target_resource_id,
                    "outcome": status_val,
                    "incident_id": incident_id,
                    "details": {"action_id": action_id, "error": err_msg},
                },
            )
            return rec

    async def _record_blocked(
        self,
        *,
        workspace_id: str,
        actor: str,
        incident_id: str,
        approval_request_id: Optional[str],
        idem_key: str,
        action_id: str,
        target_resource_id: str,
        mode: RecoveryExecutionMode,
        reason: str,
    ) -> dict[str, Any]:
        rec = await self._store.save_recovery_execution(
            workspace_id,
            {
                "id": str(uuid.uuid4()),
                "incident_id": incident_id,
                "approval_request_id": approval_request_id,
                "idempotency_key": idem_key,
                "action_id": action_id,
                "target_resource_id": target_resource_id,
                "mode": mode.value,
                "status": RecoveryState.BLOCKED.value,
                "execution_result": {"blocked_reason": reason},
                "error": reason,
                "completed_at": datetime.now(timezone.utc),
            },
        )
        await self._store.append_audit_log(
            workspace_id,
            {
                "actor": actor,
                "action": "RECOVERY_BLOCKED",
                "target_type": "resource",
                "target_id": target_resource_id,
                "outcome": "BLOCKED",
                "incident_id": incident_id,
                "details": {"action_id": action_id, "reason": reason},
            },
        )
        return rec
