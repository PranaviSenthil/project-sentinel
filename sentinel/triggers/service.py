"""Live Request Trigger, Controlled Incident Testing, and Four-Agent Verification Service."""

from __future__ import annotations

import asyncio
import dataclasses
import ipaddress
import logging
import math
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional
from urllib.parse import urlencode, urlparse, urlunparse

import httpx

from sentinel.agents.detector import evaluate_deterministic_detection_rules
from sentinel.config import SentinelSettings
from sentinel.database.repositories import PlatformStore
from sentinel.integrations.base import sanitize_untrusted_text
from sentinel.orchestration.jobs import RealtimeEventBus
from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.providers.adaption_provider import AdaptionProvider
from sentinel.providers.mock_provider import MockIntelligenceProvider
from sentinel.repositories.base import IncidentRepository
from sentinel.schemas.platform import AuthenticatedUser, TriggerScenarioType, TriggerStartRequest
from sentinel.schemas.taxonomy import (
    EnvironmentType,
    HealthCheckStatus,
    InfrastructureProvider,
    MetricAvailability,
    ResourceStatus,
    ResourceType,
)
from sentinel.schemas.telemetry import (
    HealthCheckObservation,
    HistoricalObservation,
    LogObservation,
    MetricObservation,
    NormalizedTelemetry,
)
from sentinel.triggers.fixture import ControlledFailureFixture
from sentinel.triggers.shopflow_bridge import ShopFlowClientBridge

logger = logging.getLogger("sentinel.triggers")

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}
FORBIDDEN_HEADER_NAMES = {
    "host",
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-forwarded-for",
    "x-real-ip",
    "content-length",
    "transfer-encoding",
}
_AGENT_ORDER = ("detector_agent", "hypothesis_agent", "validator_agent", "planner_agent")

_EXTENDED_CONTROLLED_SCENARIOS = {
    TriggerScenarioType.CONTROLLED_DOCKER_EXIT,
    TriggerScenarioType.CONTROLLED_DOCKER_UNHEALTHY,
    TriggerScenarioType.CONTROLLED_CPU_HIGH,
    TriggerScenarioType.CONTROLLED_MEMORY_PRESSURE,
    TriggerScenarioType.CONTROLLED_DISK_EXHAUSTION,
    TriggerScenarioType.CONTROLLED_INSUFFICIENT_EVIDENCE,
    TriggerScenarioType.CONTROLLED_CONTRADICTORY_EVIDENCE,
}

_ALL_CONTROLLED_TEST_SCENARIOS = {
    TriggerScenarioType.CONTROLLED_HEALTHY,
    TriggerScenarioType.CONTROLLED_HTTP_503,
    TriggerScenarioType.CONTROLLED_HTTP_500,
    TriggerScenarioType.CONTROLLED_HTTP_404,
    TriggerScenarioType.CONTROLLED_HTTP_502,
    TriggerScenarioType.CONTROLLED_SERVICE_STOPPED,
    TriggerScenarioType.CONTROLLED_HIGH_LATENCY,
    TriggerScenarioType.CONTROLLED_TIMEOUT,
    TriggerScenarioType.CONTROLLED_INTERMITTENT,
    TriggerScenarioType.CONTROLLED_RECOVERY_VERIFICATION,
    TriggerScenarioType.FULL_AI_VERIFICATION,
    TriggerScenarioType.CONTROLLED_REQUEST_SPIKE,
    *_EXTENDED_CONTROLLED_SCENARIOS,
}


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _percentile(values: list[float], pct: float) -> Optional[float]:
    if not values:
        return None
    s = sorted(values)
    idx = max(0, min(len(s) - 1, math.ceil((pct / 100.0) * len(s)) - 1))
    return round(s[idx], 2)


def validate_trigger_target_url(url: str, *, allow_private_public_registered: bool = False) -> str:
    """Strict SSRF guard rejecting metadata IPs, loopback, link-local, and malformed URLs for Mode A."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Invalid target URL scheme or host: {url!r}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Target URL missing hostname.")
    if host in {"localhost", "metadata.google.internal", "169.254.169.254", "fd00:ec2::254"}:
        raise ValueError(f"Blocked SSRF/loopback hostname: {host}")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError(f"Blocked loopback/link-local/unspecified IP target: {host}")
        if ip.is_private and not allow_private_public_registered:
            raise ValueError(f"Blocked private network IP target: {host}")
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise
    return url.strip()


class LiveTriggerService:
    """Coordinates Mode A live HTTP request batches, Mode B controlled failure verification, and DB durability."""

    def __init__(
        self,
        *,
        settings: SentinelSettings,
        store: PlatformStore,
        incident_repo: IncidentRepository,
        bus: RealtimeEventBus,
        fixture: ControlledFailureFixture,
        settings_getter: Optional[Callable[[], SentinelSettings]] = None,
    ) -> None:
        self._settings = settings
        self._settings_getter = settings_getter
        self._store = store
        self._incident_repo = incident_repo
        self._bus = bus
        self._fixture = fixture
        self._settings_getter = settings_getter
        self._live_provider_override: Any = None
        self._mock_provider_override: Any = None
        self._shopflow = ShopFlowClientBridge()
        self._autonomous_engine: Any = None
        self._active_tasks: dict[str, asyncio.Task[Any]] = {}
        self._cancel_events: dict[str, asyncio.Event] = {}

    def set_provider_overrides(self, *, live: Any = None, mock: Any = None) -> None:
        self._live_provider_override = live
        self._mock_provider_override = mock

    def set_autonomous_engine(self, engine: Any) -> None:
        self._autonomous_engine = engine

    def _current_settings(self) -> SentinelSettings:
        return self._settings_getter() if self._settings_getter else self._settings

    async def shutdown(self) -> None:
        for ev in self._cancel_events.values():
            ev.set()
        for task in list(self._active_tasks.values()):
            task.cancel()
        if self._active_tasks:
            await asyncio.gather(*self._active_tasks.values(), return_exceptions=True)
        self._active_tasks.clear()
        self._cancel_events.clear()
        self._fixture.stop()

    async def get_capabilities(
        self, workspace_id: str, application_id: Optional[str] = None
    ) -> dict[str, Any]:
        apps = await self._store.list_applications(workspace_id)
        integrations = await self._store.list_integrations(workspace_id)
        resources = await self._store.list_resources(workspace_id)
        settings = self._current_settings()

        selected_app = next((a for a in apps if str(a.get("id")) == application_id), None)
        if selected_app is None and apps:
            selected_app = apps[0]

        app_url = ""
        if selected_app:
            app_url = str(
                selected_app.get("health_endpoint")
                or selected_app.get("app_url")
                or selected_app.get("health_url")
                or selected_app.get("base_url")
                or ""
            ).strip()

        aws_integs = [i for i in integrations if i.get("provider_key") == "aws_ec2"]
        docker_integs = [i for i in integrations if i.get("provider_key") == "docker"]
        pg_integs = [i for i in integrations if i.get("provider_key") == "postgresql"]
        queue_integs = [i for i in integrations if i.get("provider_key") in {"aws_sqs", "rabbitmq"}]

        ssm_ready = any(
            "ssm:SendCommand" in (it.get("permissions_verified") or [])
            and (it.get("health_details") or {}).get("ssm_managed_count", 0) > 0
            for it in aws_integs
        )
        non_prod_ec2 = [
            r
            for r in resources
            if r.get("resource_type") == "EC2_INSTANCE"
            and str(r.get("environment") or "").upper() in {"TESTING", "STAGING", "DEV"}
            and bool((r.get("metadata") or {}).get("allow_controlled_stress_test", False))
        ]
        disposable_docker = [
            i
            for i in docker_integs
            if i.get("status") == "CONNECTED_AND_VERIFIED"
            and bool((i.get("config") or {}).get("allow_controlled_failure_test", False))
        ]
        disposable_db = [
            i
            for i in pg_integs
            if i.get("status") == "CONNECTED_AND_VERIFIED"
            and bool((i.get("config") or {}).get("allow_controlled_failure_test", False))
        ]
        disposable_queue = [
            i
            for i in queue_integs
            if i.get("status") == "CONNECTED_AND_VERIFIED"
            and bool((i.get("config") or {}).get("allow_controlled_failure_test", False))
        ]

        mode_a_enabled = bool(app_url)
        mode_a_reason = (
            None
            if mode_a_enabled
            else "Register at least one application with a valid HTTP health URL to run Mode A real requests."
        )

        cpu_mem_enabled = bool(ssm_ready and non_prod_ec2)
        cpu_mem_reason = (
            None
            if cpu_mem_enabled
            else (
                "Disabled to protect client infrastructure: requires a dedicated disposable test EC2/host "
                "(allow_controlled_stress_test=true) plus AWS SSM (ssm:SendCommand) & managed SSM agent."
            )
        )

        docker_stop_enabled = bool(disposable_docker)
        docker_stop_reason = (
            None
            if docker_stop_enabled
            else (
                "Disabled: requires an explicitly authorized disposable Docker integration "
                "(allow_controlled_failure_test=true) with verified control access."
            )
        )

        db_fail_enabled = bool(disposable_db)
        db_fail_reason = (
            None
            if db_fail_enabled
            else (
                "Disabled to protect live Supabase PostgreSQL: requires a separate non-production test DB "
                "integration flagged allow_controlled_failure_test=true."
            )
        )

        queue_enabled = bool(disposable_queue)
        queue_reason = (
            None
            if queue_enabled
            else "Disabled: no disposable SQS/RabbitMQ test queue integration is connected and authorized."
        )

        scenarios = {
            TriggerScenarioType.SINGLE_REQUEST.value: {
                "mode": "REAL_APP_REQUEST",
                "enabled": mode_a_enabled,
                "disabled_reason": mode_a_reason,
                "target": app_url or None,
            },
            TriggerScenarioType.BATCH_REQUESTS.value: {
                "mode": "REAL_APP_REQUEST",
                "enabled": mode_a_enabled,
                "disabled_reason": mode_a_reason,
                "target": app_url or None,
            },
            TriggerScenarioType.CONTINUOUS_REQUEST_TEST.value: {
                "mode": "REAL_APP_REQUEST",
                "enabled": mode_a_enabled,
                "disabled_reason": mode_a_reason,
                "target": app_url or None,
            },
            TriggerScenarioType.ANALYZE_APPLICATION_NOW.value: {
                "mode": "REAL_APP_REQUEST",
                "enabled": mode_a_enabled,
                "disabled_reason": mode_a_reason,
                "target": app_url or None,
            },
            TriggerScenarioType.SHOPFLOW_DEMO_PAYMENT_FAILURE.value: {
                "mode": "REAL_APP_REQUEST",
                "enabled": mode_a_enabled,
                "disabled_reason": mode_a_reason,
                "target": f"{app_url.rstrip('/')}/api/v1/demo-payments (isolated demo session)" if app_url else None,
            },
            TriggerScenarioType.CONTROLLED_HEALTHY.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (200 OK)",
            },
            TriggerScenarioType.CONTROLLED_HTTP_503.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (503 Service Unavailable)",
            },
            TriggerScenarioType.CONTROLLED_HTTP_500.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (500 Internal Server Error)",
            },
            TriggerScenarioType.CONTROLLED_HTTP_404.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (404 Not Found)",
            },
            TriggerScenarioType.CONTROLLED_HTTP_502.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (502 Bad Gateway)",
            },
            TriggerScenarioType.CONTROLLED_SERVICE_STOPPED.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (Service Stopped / 503 Unavailable)",
            },
            TriggerScenarioType.CONTROLLED_HIGH_LATENCY.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (>2000ms latency)",
            },
            TriggerScenarioType.CONTROLLED_TIMEOUT.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (timeout exceedance)",
            },
            TriggerScenarioType.CONTROLLED_INTERMITTENT.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (alternating 503/200)",
            },
            TriggerScenarioType.CONTROLLED_RECOVERY_VERIFICATION.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (503 -> investigate -> recover -> verify 200)",
            },
            TriggerScenarioType.FULL_AI_VERIFICATION.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (full 4-agent Adaption E2E)",
            },
            TriggerScenarioType.CONTROLLED_REQUEST_SPIKE.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-loopback-fixture (burst latency/spike -> 4 agents)",
            },
            TriggerScenarioType.CONTROLLED_DOCKER_EXIT.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-controlled-worker (EXITED container code 137)",
            },
            TriggerScenarioType.CONTROLLED_DOCKER_UNHEALTHY.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-controlled-worker (UNHEALTHY Docker healthcheck)",
            },
            TriggerScenarioType.CONTROLLED_CPU_HIGH.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-controlled-host (CPU 96.5% saturation)",
            },
            TriggerScenarioType.CONTROLLED_MEMORY_PRESSURE.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-controlled-host (Memory 95.2% + swap pressure)",
            },
            TriggerScenarioType.CONTROLLED_DISK_EXHAUSTION.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-controlled-host (Disk 97.4% critical capacity)",
            },
            TriggerScenarioType.CONTROLLED_INSUFFICIENT_EVIDENCE.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-controlled-target (sparse missing telemetry guard)",
            },
            TriggerScenarioType.CONTROLLED_CONTRADICTORY_EVIDENCE.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": True,
                "disabled_reason": None,
                "target": "isolated-controlled-target (conflicting 200 OK vs panic log)",
            },
            TriggerScenarioType.INFRA_HIGH_CPU_MEMORY.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": cpu_mem_enabled,
                "disabled_reason": cpu_mem_reason,
                "target": non_prod_ec2[0]["external_resource_id"] if non_prod_ec2 else None,
            },
            TriggerScenarioType.INFRA_DOCKER_STOP.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": docker_stop_enabled,
                "disabled_reason": docker_stop_reason,
                "target": disposable_docker[0]["name"] if disposable_docker else None,
            },
            TriggerScenarioType.INFRA_DB_FAILURE.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": db_fail_enabled,
                "disabled_reason": db_fail_reason,
                "target": disposable_db[0]["name"] if disposable_db else None,
            },
            TriggerScenarioType.INFRA_QUEUE_BACKLOG.value: {
                "mode": "CONTROLLED_TEST",
                "enabled": queue_enabled,
                "disabled_reason": queue_reason,
                "target": disposable_queue[0]["name"] if disposable_queue else None,
            },
        }
        return {
            "inference_mode": settings.inference_mode,
            "adaption_api_key_configured": settings.adaption_api_key_present,
            "default_model": settings.adaption_model,
            "limits": {
                "allowed_methods": sorted(ALLOWED_METHODS),
                "max_request_count": 50,
                "min_interval_seconds": 0.25,
                "max_interval_seconds": 30.0,
                "max_concurrency": 5,
                "max_timeout_seconds": 20.0,
                "max_duration_seconds": 120,
                "max_active_runs_per_workspace": 2,
            },
            "selected_application": selected_app,
            "scenarios": scenarios,
            "live_docker_failure": self._get_live_docker_failure_capability(integrations),
        }

    @staticmethod
    def _get_live_docker_failure_capability(integrations: list[dict[str, Any]]) -> dict[str, Any]:
        import os

        fi_enabled = os.getenv("SENTINEL_FAULT_INJECTION_ENABLED", "false").lower() == "true"
        fi_doc = os.getenv("SENTINEL_FAULT_INJECTION_DOCUMENT", "SentinelControlledFaultInjection").strip()
        approved = [
            c.strip()
            for c in os.getenv("SENTINEL_APPROVED_RECOVERY_CONTAINERS", "").split(",")
            if c.strip()
        ]
        aws_ssm_ready = any(
            it.get("status") == "CONNECTED_AND_VERIFIED"
            and (
                it.get("provider_key") == "aws_ec2"
                and (
                    (it.get("health_details") or {}).get("ssm_managed_count", 0) > 0
                    or bool(it.get("config", {}).get("ec2_instance_id"))
                    or bool(it.get("config", {}).get("instance_id"))
                )
            )
            for it in integrations
        )
        enabled = fi_enabled and ("sentinel-validation-worker" in approved) and aws_ssm_ready and fi_doc == "SentinelControlledFaultInjection"
        reason = None
        if not fi_enabled:
            reason = "Awaiting AWS SentinelControlledFaultInjection deployment & authorization (SENTINEL_FAULT_INJECTION_ENABLED=false)."
        elif "sentinel-validation-worker" not in approved:
            reason = "Target 'sentinel-validation-worker' is not present in SENTINEL_APPROVED_RECOVERY_CONTAINERS."
        elif not aws_ssm_ready:
            reason = "No verified AWS SSM integration found for target EC2 host."
        return {
            "enabled": enabled,
            "target_container": "sentinel-validation-worker",
            "document_name": fi_doc,
            "disabled_reason": reason,
        }

    async def inject_live_docker_failure(
        self,
        *,
        workspace_id: str,
        user: AuthenticatedUser,
        target_container: str,
        confirm: bool,
        application_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Invoke SentinelControlledFaultInjection strictly on approved disposable worker without bypassing monitoring scheduler."""
        import os
        from sentinel.integrations import get_adapter
        from sentinel.integrations.ssm_diagnostics import parse_sentinel_diagnostic_output

        if not confirm:
            raise ValueError("Explicit operator confirmation (confirm=true) is required to inject live controlled failure.")
        if target_container != "sentinel-validation-worker":
            raise PermissionError(f"Only 'sentinel-validation-worker' is authorized; production containers cannot be targeted.")
        if os.getenv("SENTINEL_FAULT_INJECTION_ENABLED", "false").lower() != "true":
            raise PermissionError("Controlled live fault injection is disabled until AWS authorization is confirmed.")

        pers = await self._store.get_persistence_status()
        if not pers.get("connected", True):
            raise RuntimeError("Database persistence unavailable; fail-closed blocking controlled fault injection.")
        if await self._store.count_active_trigger_runs(workspace_id) > 0:
            raise RuntimeError("Another controlled test is already active in this workspace.")

        integrations = await self._store.list_integrations(workspace_id)
        cap = self._get_live_docker_failure_capability(integrations)
        if not cap["enabled"]:
            raise PermissionError(cap["disabled_reason"] or "Controlled live fault injection prerequisites not satisfied.")

        apps = await self._store.list_applications(workspace_id)
        selected_app = next((a for a in apps if str(a.get("id")) == application_id), None) or (apps[0] if apps else None)
        aws_it = next(
            (
                i
                for i in integrations
                if i.get("status") == "CONNECTED_AND_VERIFIED"
                and i.get("provider_key") == "aws_ec2"
                and (
                    (i.get("health_details") or {}).get("ssm_managed_count", 0) > 0
                    or i.get("config", {}).get("ec2_instance_id")
                    or i.get("config", {}).get("instance_id")
                )
            ),
            None,
        )
        assert aws_it is not None
        cfg = dict(aws_it.get("config", {}))
        hd = aws_it.get("health_details") or {}
        instance_id = str(cfg.get("ec2_instance_id") or cfg.get("instance_id") or (hd.get("instance_ids") or [""])[0]).strip()
        if not instance_id:
            raise LookupError("Verified target EC2 instance ID could not be resolved.")

        # Preflight safety check via SentinelReadOnlyDiagnostics (verify worker running + host & core containers healthy)
        docker_adapter = get_adapter("docker")
        if docker_adapter is None or not hasattr(docker_adapter, "_collect_via_restricted_ssm") or not hasattr(docker_adapter, "execute_controlled_fault_injection"):
            raise RuntimeError("Docker SSM adapter not available.")

        diag = await asyncio.to_thread(docker_adapter._collect_via_restricted_ssm, cfg, instance_id)
        if not diag.get("ok"):
            raise RuntimeError(f"Preflight read-only diagnostics failed: {diag.get('error_message')}")
        parsed = diag.get("parsed") or parse_sentinel_diagnostic_output(diag.get("raw_output") or "")
        mem_pct = float((parsed.get("memory") or {}).get("mem_utilization_percent") or 0.0)
        disk_pct = float((parsed.get("primary_filesystem") or {}).get("use_percent") or 0.0)
        if mem_pct >= 90.0 or disk_pct >= 90.0:
            raise RuntimeError(f"Host capacity insufficient for safe fault test (mem={mem_pct}%, disk={disk_pct}%).")

        ctrs = {c.get("name"): c for c in (parsed.get("containers") or [])}
        worker = ctrs.get("sentinel-validation-worker")
        if not worker or str(worker.get("state") or "").lower() != "running":
            raise RuntimeError("Target 'sentinel-validation-worker' must be RUNNING before triggering a controlled failure.")
        for core_name in ("trivora-edge-1", "trivora-api-1", "trivora-web-1"):
            c_info = ctrs.get(core_name)
            if c_info and str(c_info.get("state") or "").lower() != "running":
                raise RuntimeError(f"Production container '{core_name}' is not healthy/running; aborting fault injection.")

        run_id = str(uuid.uuid4())
        corr_id = f"fi-{uuid.uuid4().hex[:10]}"
        fi_doc = str(cap["document_name"])
        run_rec = await self._store.create_trigger_run(
            workspace_id,
            {
                "id": run_id,
                "application_id": str(selected_app["id"]) if selected_app else None,
                "test_correlation_id": corr_id,
                "mode": "CONTROLLED_TEST",
                "execution_origin": "CONTROLLED_TEST",
                "scenario": "INFRA_DOCKER_STOP",
                "target_url": f"ssm://{instance_id}/{target_container}",
                "http_method": "SSM",
                "status": "RUNNING",
                "initiated_by": user.email,
                "request_config": {
                    "target_container": target_container,
                    "instance_id": instance_id,
                    "document_name": fi_doc,
                    "autonomous_pipeline_expected": True,
                },
                "stats": {"requests_planned": 1, "requests_sent": 0, "requests_succeeded": 0, "requests_failed": 0},
                "agent_stages": [],
                "timeline": [
                    {
                        "timestamp": _utcnow_iso(),
                        "stage": "fault_injection_preflight_passed",
                        "status": "COMPLETED",
                        "summary": f"Verified '{target_container}' running on {instance_id}; host healthy (mem={mem_pct}%, disk={disk_pct}%).",
                    }
                ],
            },
        )
        await self._store.append_audit_log(
            workspace_id,
            {
                "actor": user.email,
                "actor_role": user.role.value,
                "action": "CONTROLLED_FAULT_INJECTION_STARTED",
                "target_type": "docker_container",
                "target_id": target_container,
                "outcome": "RUNNING",
                "correlation_id": corr_id,
                "details": {"instance_id": instance_id, "document_name": fi_doc, "trigger_run_id": run_id},
            },
        )

        fi_res = await docker_adapter.execute_controlled_fault_injection(
            cfg,
            container_name=target_container,
            instance_id=instance_id,
            document_name=fi_doc,
        )
        ok = str(fi_res.get("status")) == "Success"
        timeline = list(run_rec.get("timeline") or [])
        timeline.append(
            {
                "timestamp": _utcnow_iso(),
                "stage": "fault_injection_ssm_executed",
                "status": "COMPLETED" if ok else "FAILED",
                "summary": (
                    f"{fi_doc} invoked (SSM cmd={fi_res.get('ssm_command_id')}, status={fi_res.get('status')}). "
                    "Waiting for continuous monitoring scheduler to detect & auto-heal."
                ),
            }
        )
        updated = await self._store.update_trigger_run(
            run_id,
            {
                "status": "COMPLETED" if ok else "FAILED",
                "completed_at": datetime.now(timezone.utc),
                "error_message": None if ok else (fi_res.get("stderr") or f"SSM status={fi_res.get('status')}"),
                "stats": {
                    "requests_planned": 1,
                    "requests_sent": 1,
                    "requests_succeeded": 1 if ok else 0,
                    "requests_failed": 0 if ok else 1,
                    "ssm_command_id": fi_res.get("ssm_command_id"),
                },
                "timeline": timeline,
            },
        )
        await self._store.append_audit_log(
            workspace_id,
            {
                "actor": user.email,
                "actor_role": user.role.value,
                "action": "CONTROLLED_FAULT_INJECTION_EXECUTED",
                "target_type": "docker_container",
                "target_id": target_container,
                "outcome": "SUCCESS" if ok else "FAILED",
                "correlation_id": corr_id,
                "details": fi_res,
            },
        )
        await self._bus.publish("trigger.updated", {"id": run_id, "status": "COMPLETED" if ok else "FAILED", "fault_injection": fi_res})
        return {**(updated or run_rec), "fault_injection_result": fi_res}

    def _sanitize_custom_headers(self, headers: dict[str, str]) -> dict[str, str]:
        cleaned: dict[str, str] = {}
        for k, v in headers.items():
            kl = k.strip().lower()
            if not kl or kl in FORBIDDEN_HEADER_NAMES:
                raise ValueError(f"Header '{k}' is forbidden for safety.")
            if "\n" in v or "\r" in v or "\n" in k or "\r" in k:
                raise ValueError("Invalid control character in header.")
            cleaned[k.strip()[:64]] = str(v).strip()[:256]
        return cleaned

    def _build_mode_a_url(self, app: dict[str, Any], req: TriggerStartRequest) -> str:
        base_raw = str(
            app.get("health_endpoint")
            or app.get("app_url")
            or app.get("health_url")
            or app.get("base_url")
            or ""
        ).strip()
        if not base_raw:
            raise ValueError(f"Application '{app.get('name')}' has no configured HTTP URL.")
        safe_base = validate_trigger_target_url(base_raw)
        if req.target_url_override:
            override = validate_trigger_target_url(req.target_url_override)
            pb = urlparse(safe_base)
            po = urlparse(override)
            if (pb.scheme, pb.netloc) != (po.scheme, po.netloc):
                raise PermissionError(
                    f"Unauthorized target origin '{po.scheme}://{po.netloc}'. "
                    f"Mode A is restricted to registered origin '{pb.scheme}://{pb.netloc}'."
                )
            chosen = override
        else:
            path = (req.path or "/").strip()
            if not path.startswith("/"):
                path = "/" + path
            if ".." in path or "\n" in path or "\r" in path:
                raise ValueError("Invalid request path.")
            parsed = urlparse(safe_base)
            # Only append custom path if non-default or replace path cleanly
            target_path = path if path != "/" or not parsed.path else parsed.path
            chosen = urlunparse((parsed.scheme, parsed.netloc, target_path or "/", "", "", ""))

        if req.query_params:
            p = urlparse(chosen)
            qs = urlencode({str(k)[:48]: str(v)[:128] for k, v in req.query_params.items()})
            merged_qs = f"{p.query}&{qs}" if p.query else qs
            chosen = urlunparse((p.scheme, p.netloc, p.path, p.params, merged_qs, ""))
        return chosen

    async def start_trigger(
        self,
        *,
        workspace_id: str,
        user: AuthenticatedUser,
        req: TriggerStartRequest,
    ) -> dict[str, Any]:
        active = await self._store.count_active_trigger_runs(workspace_id)
        if active >= 2:
            raise RuntimeError("Workspace concurrent trigger limit reached (max 2 active tests). Stop an active test first.")

        caps = await self.get_capabilities(workspace_id, req.application_id)
        sc_cap = caps["scenarios"].get(req.scenario.value)
        if not sc_cap or not sc_cap["enabled"]:
            raise PermissionError(
                sc_cap["disabled_reason"] if sc_cap else f"Scenario {req.scenario.value} is not enabled."
            )

        selected_app = caps.get("selected_application")
        if req.application_id and (not selected_app or str(selected_app.get("id")) != req.application_id):
            app = await self._store.get_application(workspace_id, req.application_id)
            if app is None:
                raise LookupError(f"Application '{req.application_id}' was not found in workspace.")
            selected_app = app

        if req.mode == "REAL_APP_REQUEST" and not selected_app:
            raise LookupError("An authorized registered application is required for Mode A.")

        if req.scenario in _ALL_CONTROLLED_TEST_SCENARIOS and req.mode != "CONTROLLED_TEST":
            raise ValueError(f"Scenario '{req.scenario.value}' must run in CONTROLLED_TEST mode.")

        if req.scenario in {
            TriggerScenarioType.SINGLE_REQUEST,
            TriggerScenarioType.BATCH_REQUESTS,
            TriggerScenarioType.CONTINUOUS_REQUEST_TEST,
            TriggerScenarioType.ANALYZE_APPLICATION_NOW,
            TriggerScenarioType.SHOPFLOW_DEMO_PAYMENT_FAILURE,
        } and req.mode != "REAL_APP_REQUEST":
            raise ValueError(f"Scenario '{req.scenario.value}' must run in REAL_APP_REQUEST mode.")

        clean_headers = self._sanitize_custom_headers(req.custom_headers)
        run_id = str(uuid.uuid4())
        corr_id = f"trig-{uuid.uuid4().hex[:12]}"

        if req.mode == "REAL_APP_REQUEST":
            assert selected_app is not None
            target_url = self._build_mode_a_url(selected_app, req)
            execution_origin = "MANUAL_ASSESSMENT"
            fixture_mode = None
        else:
            fixture_mode_map = {
                TriggerScenarioType.CONTROLLED_HEALTHY: "healthy_200",
                TriggerScenarioType.CONTROLLED_HTTP_503: "http_503",
                TriggerScenarioType.CONTROLLED_HTTP_500: "http_500",
                TriggerScenarioType.CONTROLLED_HTTP_404: "http_404",
                TriggerScenarioType.CONTROLLED_HTTP_502: "http_502",
                TriggerScenarioType.CONTROLLED_SERVICE_STOPPED: "service_stopped",
                TriggerScenarioType.CONTROLLED_HIGH_LATENCY: "high_latency",
                TriggerScenarioType.CONTROLLED_TIMEOUT: "timeout",
                TriggerScenarioType.CONTROLLED_INTERMITTENT: "intermittent",
                TriggerScenarioType.CONTROLLED_REQUEST_SPIKE: "high_latency",
                TriggerScenarioType.CONTROLLED_RECOVERY_VERIFICATION: "http_503",
                TriggerScenarioType.FULL_AI_VERIFICATION: "http_503",
            }
            fixture_mode = fixture_mode_map.get(req.scenario, "healthy_200")
            if req.scenario in _EXTENDED_CONTROLLED_SCENARIOS:
                target_url = f"controlled://{req.scenario.value.lower()}/{corr_id}"
            else:
                target_url = self._fixture.configure_correlation(
                    corr_id,
                    mode=fixture_mode,
                    delay_ms=req.simulated_delay_ms,
                    timeout_sleep_s=min(req.timeout_seconds + 4.0, 15.0),
                    failure_ratio=req.failure_ratio,
                )
            execution_origin = "CONTROLLED_TEST"

        effective_count = 1 if req.scenario in {TriggerScenarioType.SINGLE_REQUEST, TriggerScenarioType.SHOPFLOW_DEMO_PAYMENT_FAILURE} else req.request_count
        if req.scenario in {TriggerScenarioType.ANALYZE_APPLICATION_NOW, TriggerScenarioType.CONTROLLED_HEALTHY} and "request_count" not in req.model_fields_set:
            effective_count = 3
        if req.scenario == TriggerScenarioType.CONTROLLED_REQUEST_SPIKE and "request_count" not in req.model_fields_set:
            effective_count = 12
        if req.scenario in _EXTENDED_CONTROLLED_SCENARIOS:
            effective_count = 1
        if req.scenario in {
            TriggerScenarioType.CONTROLLED_HTTP_503,
            TriggerScenarioType.CONTROLLED_HTTP_500,
            TriggerScenarioType.CONTROLLED_HTTP_404,
            TriggerScenarioType.CONTROLLED_HTTP_502,
            TriggerScenarioType.CONTROLLED_SERVICE_STOPPED,
            TriggerScenarioType.CONTROLLED_HIGH_LATENCY,
            TriggerScenarioType.CONTROLLED_TIMEOUT,
            TriggerScenarioType.CONTROLLED_INTERMITTENT,
            TriggerScenarioType.CONTROLLED_RECOVERY_VERIFICATION,
            TriggerScenarioType.FULL_AI_VERIFICATION,
        } and "request_count" not in req.model_fields_set:
            effective_count = 3 if req.scenario == TriggerScenarioType.CONTROLLED_TIMEOUT else 4

        settings = self._current_settings()
        run_ai_on_trigger = bool(
            req.trigger_ai_investigation
            or req.scenario
            in {
                TriggerScenarioType.ANALYZE_APPLICATION_NOW,
                TriggerScenarioType.FULL_AI_VERIFICATION,
                TriggerScenarioType.CONTROLLED_RECOVERY_VERIFICATION,
                TriggerScenarioType.CONTROLLED_REQUEST_SPIKE,
                *_EXTENDED_CONTROLLED_SCENARIOS,
            }
        )
        initial_stages = [
            {
                "agent_name": aname,
                "status": "QUEUED" if run_ai_on_trigger else "PENDING",
                "model_id": settings.agent_inference.model_for(aname, settings.adaption_model),
                "inference_mode": req.inference_mode_override or settings.inference_mode,
                "started_at": None,
                "completed_at": None,
                "duration_ms": None,
                "token_usage": None,
                "provider_request_id": None,
                "input_evidence_ids": [],
                "output_summary": None,
                "validation_outcome": None,
                "error": None,
            }
            for aname in _AGENT_ORDER
        ]

        initial_timeline = [
            {
                "timestamp": _utcnow_iso(),
                "stage": "trigger_queued",
                "status": "STARTED",
                "summary": (
                    f"{req.scenario.value} started ({req.mode}) against {target_url} "
                    f"[{effective_count} request(s), interval={req.interval_seconds}s]"
                ),
            }
        ]
        run_rec = await self._store.create_trigger_run(
            workspace_id,
            {
                "id": run_id,
                "application_id": str(selected_app["id"]) if selected_app else None,
                "test_correlation_id": corr_id,
                "mode": req.mode,
                "execution_origin": execution_origin,
                "scenario": req.scenario.value,
                "target_url": target_url,
                "http_method": req.method,
                "status": "RUNNING",
                "initiated_by": user.email,
                "request_config": {
                    "request_count": effective_count,
                    "interval_seconds": req.interval_seconds,
                    "concurrency": req.concurrency,
                    "timeout_seconds": req.timeout_seconds,
                    "max_duration_seconds": req.max_duration_seconds,
                    "simulated_delay_ms": req.simulated_delay_ms,
                    "failure_ratio": req.failure_ratio,
                    "trigger_ai_investigation": run_ai_on_trigger,
                    "inference_mode": req.inference_mode_override or settings.inference_mode,
                    "fixture_mode": fixture_mode,
                },
                "stats": {
                    "requests_planned": effective_count,
                    "requests_sent": 0,
                    "requests_succeeded": 0,
                    "requests_failed": 0,
                    "error_rate_pct": 0.0,
                    "avg_latency_ms": None,
                    "p95_latency_ms": None,
                    "min_latency_ms": None,
                    "max_latency_ms": None,
                    "status_codes": {},
                },
                "agent_stages": initial_stages,
                "timeline": initial_timeline,
            },
        )
        await self._store.append_audit_log(
            workspace_id,
            {
                "actor": user.email,
                "actor_role": user.role.value,
                "action": "TRIGGER_RUN_STARTED",
                "target_type": "trigger_run",
                "target_id": run_id,
                "outcome": "RUNNING",
                "details": {
                    "mode": req.mode,
                    "scenario": req.scenario.value,
                    "target_url": target_url,
                    "correlation_id": corr_id,
                },
            },
        )
        await self._bus.publish("trigger.updated", {"id": run_id, "status": "RUNNING", "scenario": req.scenario.value})

        cancel_ev = asyncio.Event()
        self._cancel_events[run_id] = cancel_ev
        task = asyncio.create_task(
            self._execute_run(
                workspace_id=workspace_id,
                user=user,
                run_id=run_id,
                corr_id=corr_id,
                req=req,
                selected_app=selected_app,
                target_url=target_url,
                clean_headers=clean_headers,
                effective_count=effective_count,
                initial_stages=initial_stages,
                initial_timeline=initial_timeline,
                cancel_ev=cancel_ev,
            )
        )
        self._active_tasks[run_id] = task
        return run_rec

    async def stop_trigger(
        self, *, workspace_id: str, user: AuthenticatedUser, run_id: str
    ) -> dict[str, Any]:
        run = await self._store.get_trigger_run(workspace_id, run_id)
        if run is None:
            raise LookupError(f"Trigger run '{run_id}' was not found.")
        ev = self._cancel_events.get(run_id)
        if ev is not None:
            ev.set()
        if run.get("status") in {"QUEUED", "RUNNING"}:
            timeline = list(run.get("timeline") or [])
            timeline.append(
                {
                    "timestamp": _utcnow_iso(),
                    "stage": "operator_stop",
                    "status": "STOPPED",
                    "summary": f"Execution stop requested by {user.email}.",
                }
            )
            updated = await self._store.update_trigger_run(
                run_id,
                {
                    "status": "STOPPED",
                    "completed_at": datetime.now(timezone.utc),
                    "timeline": timeline,
                },
            )
            await self._store.append_audit_log(
                workspace_id,
                {
                    "actor": user.email,
                    "actor_role": user.role.value,
                    "action": "TRIGGER_RUN_STOPPED",
                    "target_type": "trigger_run",
                    "target_id": run_id,
                    "outcome": "STOPPED",
                    "details": {},
                },
            )
            await self._bus.publish("trigger.updated", {"id": run_id, "status": "STOPPED"})
            return updated or run
        return run

    async def _send_single_probe(
        self,
        *,
        client: httpx.AsyncClient,
        workspace_id: str,
        run_id: str,
        corr_id: str,
        application_id: Optional[str],
        app_env: str,
        app_name: str,
        is_controlled_test: bool,
        sequence_no: int,
        method: str,
        target_url: str,
        headers: dict[str, str],
    ) -> dict[str, Any]:
        req_headers = dict(headers)
        req_headers["X-Sentinel-Correlation-Id"] = corr_id
        if is_controlled_test:
            req_headers["X-Sentinel-Fixture-Token"] = self._fixture.token

        t0 = time.perf_counter()
        status_code: Optional[int] = None
        outcome = "CONNECTION_ERROR"
        err_detail: Optional[str] = None
        resp_headers: dict[str, Any] = {}
        resp_preview: Optional[str] = None
        try:
            resp = await client.request(method, target_url, headers=req_headers)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            status_code = resp.status_code
            resp_headers = {
                k: v
                for k, v in resp.headers.items()
                if k.lower() in {"content-type", "server", "x-sentinel-fixture-mode", "cache-control"}
            }
            if method != "HEAD" and resp.text:
                resp_preview = sanitize_untrusted_text(resp.text, 240)
            if 200 <= resp.status_code < 400:
                outcome = "SUCCESS"
            else:
                outcome = "HTTP_ERROR"
                err_detail = f"HTTP {resp.status_code}"
        except httpx.TimeoutException as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            outcome = "TIMEOUT"
            err_detail = sanitize_untrusted_text(str(exc) or "Request timed out", 200)
        except Exception as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            outcome = "CONNECTION_ERROR"
            err_detail = sanitize_untrusted_text(str(exc), 200)

        saved_req = await self._store.append_trigger_request(
            workspace_id,
            run_id,
            {
                "application_id": application_id,
                "sequence_no": sequence_no,
                "method": method,
                "target_url": target_url,
                "status_code": status_code,
                "latency_ms": latency_ms,
                "outcome": outcome,
                "error_detail": err_detail,
                "response_headers": resp_headers,
                "response_preview": resp_preview,
                "sent_at": datetime.now(timezone.utc),
            },
        )

        # Persist authentic telemetry observations for this request
        source_tag = "controlled_fixture" if is_controlled_test else "live_trigger_http"
        avail_val = 1.0 if outcome == "SUCCESS" else 0.0
        obs_at = datetime.now(timezone.utc)
        ev_suffix = uuid.uuid4().hex[:6]
        tel_rows = [
            {
                "application_id": application_id,
                "resource_id": target_url,
                "evidence_id": f"ev-trig-lat-{sequence_no}-{ev_suffix}",
                "observation_type": "METRIC",
                "metric_name": "http_response_latency_ms",
                "numeric_value": latency_ms,
                "unit": "ms",
                "availability": "PRESENT",
                "freshness_status": "FRESH",
                "source": source_tag,
                "environment": app_env,
                "simulated": False,
                "trigger_run_id": run_id,
                "test_correlation_id": corr_id,
                "is_controlled_test": is_controlled_test,
                "payload": {"sequence_no": sequence_no, "method": method, "status_code": status_code},
                "observed_at": obs_at,
            },
            {
                "application_id": application_id,
                "resource_id": target_url,
                "evidence_id": f"ev-trig-code-{sequence_no}-{ev_suffix}",
                "observation_type": "METRIC",
                "metric_name": "http_status_code",
                "numeric_value": float(status_code or 0),
                "unit": "status_code",
                "availability": "PRESENT",
                "freshness_status": "FRESH",
                "source": source_tag,
                "environment": app_env,
                "simulated": False,
                "trigger_run_id": run_id,
                "test_correlation_id": corr_id,
                "is_controlled_test": is_controlled_test,
                "payload": {"sequence_no": sequence_no, "outcome": outcome},
                "observed_at": obs_at,
            },
            {
                "application_id": application_id,
                "resource_id": target_url,
                "evidence_id": f"ev-trig-av-{sequence_no}-{ev_suffix}",
                "observation_type": "HEALTH_CHECK",
                "metric_name": "endpoint_availability",
                "numeric_value": avail_val,
                "unit": "availability",
                "availability": "PRESENT",
                "freshness_status": "FRESH",
                "source": source_tag,
                "environment": app_env,
                "simulated": False,
                "trigger_run_id": run_id,
                "test_correlation_id": corr_id,
                "is_controlled_test": is_controlled_test,
                "payload": {"sequence_no": sequence_no, "error_detail": err_detail},
                "observed_at": obs_at,
            },
        ]
        await self._store.save_telemetry_records(workspace_id, tel_rows)
        return saved_req

    def _build_extended_controlled_telemetry(
        self,
        *,
        scenario: TriggerScenarioType,
        corr_id: str,
        app_id: Optional[str],
        app_name: str,
        app_env: str,
        settings: SentinelSettings,
        hist_observations: list[HistoricalObservation],
    ) -> tuple[NormalizedTelemetry, list[dict[str, Any]], dict[str, Any]]:
        """Build strictly isolated CONTROLLED_TEST infrastructure/evidence telemetry without touching live EC2/Docker."""
        app_env_upper = app_env.strip().upper()
        env_val = (
            EnvironmentType(app_env_upper)
            if app_env_upper in EnvironmentType._value2member_map_
            else (EnvironmentType.SANDBOX if app_env_upper == "TESTING" else EnvironmentType.UNKNOWN)
        )
        now_dt = datetime.now(timezone.utc)
        res_id = f"controlled-{scenario.value.lower()}-{corr_id[-6:]}"
        metrics: list[MetricObservation] = []
        health_checks: list[HealthCheckObservation] = []
        logs: list[LogObservation] = []
        r_type = ResourceType.EC2_INSTANCE
        provider = InfrastructureProvider.AWS
        r_status = ResourceStatus.DEGRADED
        summary_note = f"Controlled test scenario {scenario.value}"

        if scenario == TriggerScenarioType.CONTROLLED_DOCKER_EXIT:
            r_type = ResourceType.DOCKER_CONTAINER
            provider = InfrastructureProvider.DOCKER
            r_status = ResourceStatus.EXITED
            res_id = "sentinel-controlled-worker"
            metrics = [
                MetricObservation(evidence_id=f"ev-trig-exit-{corr_id[-6:]}", name="container_exit_code", value=137.0, unit="code"),
                MetricObservation(evidence_id=f"ev-trig-rst-{corr_id[-6:]}", name="container_restart_count", value=4.0, unit="count", threshold=3.0),
            ]
            health_checks = [HealthCheckObservation(evidence_id=f"ev-trig-hc-{corr_id[-6:]}", name="docker-state-check", status=HealthCheckStatus.FAIL, message="Controlled worker exited with SIGKILL (137)")]
            logs = [LogObservation(evidence_id=f"ev-trig-log-{corr_id[-6:]}", level="ERROR", source="docker/sentinel-controlled-worker", message="Process killed OOM (exit code 137)")]
        elif scenario == TriggerScenarioType.CONTROLLED_DOCKER_UNHEALTHY:
            r_type = ResourceType.DOCKER_CONTAINER
            provider = InfrastructureProvider.DOCKER
            r_status = ResourceStatus.UNHEALTHY
            res_id = "sentinel-controlled-worker"
            metrics = [
                MetricObservation(evidence_id=f"ev-trig-fail-{corr_id[-6:]}", name="container_health_failing", value=1.0, unit="bool", threshold=0.5),
                MetricObservation(evidence_id=f"ev-trig-rst-{corr_id[-6:]}", name="container_restart_count", value=2.0, unit="count", threshold=3.0),
            ]
            health_checks = [HealthCheckObservation(evidence_id=f"ev-trig-hc-{corr_id[-6:]}", name="docker-healthcheck", status=HealthCheckStatus.FAIL, message="Container HEALTHCHECK failing 3 consecutive probes")]
            logs = [LogObservation(evidence_id=f"ev-trig-log-{corr_id[-6:]}", level="ERROR", source="docker/sentinel-controlled-worker", message="Health probe timeout on internal worker port")]
        elif scenario == TriggerScenarioType.CONTROLLED_CPU_HIGH:
            r_status = ResourceStatus.DEGRADED
            metrics = [
                MetricObservation(evidence_id=f"ev-trig-cpu-{corr_id[-6:]}", name="cpu_utilization", value=96.5, unit="percent", threshold=settings.thresholds.cpu_high_percent),
                MetricObservation(evidence_id=f"ev-trig-load-{corr_id[-6:]}", name="load_average_1m", value=7.8, unit="load", threshold=4.0),
            ]
            health_checks = [HealthCheckObservation(evidence_id=f"ev-trig-hc-{corr_id[-6:]}", name="host-cpu-saturation", status=HealthCheckStatus.DEGRADED, message="Controlled host CPU sustained at 96.5%")]
        elif scenario == TriggerScenarioType.CONTROLLED_MEMORY_PRESSURE:
            r_status = ResourceStatus.DEGRADED
            metrics = [
                MetricObservation(evidence_id=f"ev-trig-mem-{corr_id[-6:]}", name="memory_utilization", value=95.2, unit="percent", threshold=settings.thresholds.memory_high_percent),
                MetricObservation(evidence_id=f"ev-trig-swp-{corr_id[-6:]}", name="swap_utilization", value=68.4, unit="percent", threshold=50.0),
            ]
            health_checks = [HealthCheckObservation(evidence_id=f"ev-trig-hc-{corr_id[-6:]}", name="host-memory-pressure", status=HealthCheckStatus.DEGRADED, message="Controlled memory saturation 95.2% with heavy swap")]
        elif scenario == TriggerScenarioType.CONTROLLED_DISK_EXHAUSTION:
            r_type = ResourceType.HOST_DISK
            r_status = ResourceStatus.UNHEALTHY
            metrics = [
                MetricObservation(evidence_id=f"ev-trig-dsk-{corr_id[-6:]}", name="disk_utilization", value=97.4, unit="percent", threshold=settings.thresholds.disk_critical_percent),
                MetricObservation(evidence_id=f"ev-trig-dskf-{corr_id[-6:]}", name="disk_available_mb", value=320.0, unit="MB"),
            ]
            health_checks = [HealthCheckObservation(evidence_id=f"ev-trig-hc-{corr_id[-6:]}", name="host-disk-check", status=HealthCheckStatus.FAIL, message="Controlled root volume at 97.4% disk capacity")]
        elif scenario == TriggerScenarioType.CONTROLLED_INSUFFICIENT_EVIDENCE:
            r_status = ResourceStatus.UNKNOWN
            metrics = [
                MetricObservation(evidence_id=f"ev-trig-miss1-{corr_id[-6:]}", name="cpu_utilization", value=None, unit="percent", availability=MetricAvailability.MISSING),
                MetricObservation(evidence_id=f"ev-trig-miss2-{corr_id[-6:]}", name="http_response_latency_ms", value=None, unit="ms", availability=MetricAvailability.UNAVAILABLE),
            ]
            health_checks = [HealthCheckObservation(evidence_id=f"ev-trig-hc-{corr_id[-6:]}", name="probe-indeterminate", status=HealthCheckStatus.INDETERMINATE, message="Insufficient telemetry metrics collected (MISSING/UNAVAILABLE)")]
        elif scenario == TriggerScenarioType.CONTROLLED_CONTRADICTORY_EVIDENCE:
            r_status = ResourceStatus.DEGRADED
            metrics = [
                MetricObservation(evidence_id=f"ev-trig-httpok-{corr_id[-6:]}", name="http_status_code", value=200.0, unit="status_code"),
                MetricObservation(evidence_id=f"ev-trig-avail-{corr_id[-6:]}", name="endpoint_availability", value=1.0, unit="availability"),
                MetricObservation(evidence_id=f"ev-trig-oom-{corr_id[-6:]}", name="container_exit_code", value=137.0, unit="code"),
            ]
            health_checks = [
                HealthCheckObservation(evidence_id=f"ev-trig-hcp-{corr_id[-6:]}", name="http-health-probe", status=HealthCheckStatus.PASS, http_status=200, message="HTTP probe returned 200 OK"),
                HealthCheckObservation(evidence_id=f"ev-trig-hcf-{corr_id[-6:]}", name="worker-liveness", status=HealthCheckStatus.FAIL, message="Worker health check reports FATAL OOM panic"),
            ]
            logs = [LogObservation(evidence_id=f"ev-trig-log-{corr_id[-6:]}", level="CRITICAL", source="worker/runtime", message="Contradictory runtime panic while edge HTTP returns 200 OK")]

        tel = NormalizedTelemetry(
            telemetry_id=f"tel-trig-{corr_id}",
            service_id=app_id or corr_id,
            service_name=f"{app_name} [Controlled Test]",
            resource_id=res_id,
            resource_type=r_type,
            provider=provider,
            environment=env_val,
            resource_status=r_status,
            resource_status_evidence_id=f"ev-trig-res-{corr_id[-6:]}",
            metrics=metrics,
            health_checks=health_checks,
            logs=logs,
            historical_observations=hist_observations,
            simulated=False,
            notes=f"{summary_note} (strictly isolated CONTROLLED_TEST; client infra untouched)",
        )
        db_rows = [
            {
                "application_id": app_id,
                "resource_id": res_id,
                "evidence_id": m.evidence_id,
                "observation_type": "METRIC",
                "metric_name": m.name,
                "numeric_value": m.value,
                "unit": m.unit,
                "availability": m.availability.value,
                "freshness_status": "FRESH",
                "source": "CONTROLLED_TEST",
                "environment": app_env,
                "simulated": False,
                "is_controlled_test": True,
                "test_correlation_id": corr_id,
                "payload": {"scenario": scenario.value, "status": r_status.value},
                "observed_at": now_dt,
            }
            for m in metrics
        ]
        stats = {
            "requests_planned": 1,
            "requests_sent": 1,
            "requests_succeeded": 1 if scenario == TriggerScenarioType.CONTROLLED_INSUFFICIENT_EVIDENCE else 0,
            "requests_failed": 0 if scenario == TriggerScenarioType.CONTROLLED_INSUFFICIENT_EVIDENCE else 1,
            "error_rate_pct": 0.0 if scenario == TriggerScenarioType.CONTROLLED_INSUFFICIENT_EVIDENCE else 100.0,
            "avg_latency_ms": None,
            "p95_latency_ms": None,
            "min_latency_ms": None,
            "max_latency_ms": None,
            "status_codes": {"CONTROLLED_SCENARIO": 1},
        }
        return tel, db_rows, stats

    async def _execute_run(
        self,
        *,
        workspace_id: str,
        user: AuthenticatedUser,
        run_id: str,
        corr_id: str,
        req: TriggerStartRequest,
        selected_app: Optional[dict[str, Any]],
        target_url: str,
        clean_headers: dict[str, str],
        effective_count: int,
        initial_stages: list[dict[str, Any]],
        initial_timeline: list[dict[str, Any]],
        cancel_ev: asyncio.Event,
    ) -> None:
        is_controlled_test = req.mode == "CONTROLLED_TEST"
        app_id = str(selected_app["id"]) if selected_app else None
        app_name = str(selected_app.get("name")) if selected_app else "Controlled Target Fixture"
        app_env = str(selected_app.get("environment") or "TESTING") if selected_app else "TESTING"
        stages = [dict(s) for s in initial_stages]
        timeline = list(initial_timeline)
        collected_reqs: list[dict[str, Any]] = []
        stage_lock = asyncio.Lock()

        def _compute_stats() -> dict[str, Any]:
            lats = [float(r["latency_ms"]) for r in collected_reqs if r.get("latency_ms") is not None]
            succ = sum(1 for r in collected_reqs if r.get("outcome") == "SUCCESS")
            fail = len(collected_reqs) - succ
            codes: dict[str, int] = {}
            for r in collected_reqs:
                k = str(r.get("status_code") if r.get("status_code") is not None else r.get("outcome"))
                codes[k] = codes.get(k, 0) + 1
            return {
                "requests_planned": effective_count,
                "requests_sent": len(collected_reqs),
                "requests_succeeded": succ,
                "requests_failed": fail,
                "error_rate_pct": round((fail / len(collected_reqs)) * 100.0, 2) if collected_reqs else 0.0,
                "avg_latency_ms": round(sum(lats) / len(lats), 2) if lats else None,
                "p95_latency_ms": _percentile(lats, 95.0),
                "min_latency_ms": round(min(lats), 2) if lats else None,
                "max_latency_ms": round(max(lats), 2) if lats else None,
                "status_codes": codes,
            }

        try:
            if req.scenario == TriggerScenarioType.SHOPFLOW_DEMO_PAYMENT_FAILURE:
                settings = self._current_settings()
                sf_res = await self._shopflow.trigger_demo_payment_failure(
                    target_url,
                    workspace_id=workspace_id,
                    sf_session_cookie=req.shopflow_session_cookie,
                    payment_session_ref=req.shopflow_payment_id,
                )
                pay_id = sf_res["payment_id"]
                sf_url = sf_res["shopflow_demo_url"]
                obs_dt = datetime.now(timezone.utc)
                req_row = await self._store.append_trigger_request(
                    workspace_id,
                    run_id,
                    {
                        "sequence_no": 1,
                        "method": "POST",
                        "target_url": f"{sf_res['base_url']}/api/v1/demo-payments/{pay_id}/simulate-failure",
                        "status_code": 200,
                        "latency_ms": sf_res["latency_ms"],
                        "outcome": "SHOPFLOW_DEMO_PAYMENT_FAILED",
                        "error_detail": f"payment_status={sf_res['payment_status']} ({sf_res['failure_reason']})",
                        "response_headers": {"tx_ref": str(sf_res.get("tx_ref") or ""), "payment_id": pay_id},
                        "response_preview": sf_res["raw_response"],
                        "sent_at": obs_dt,
                    },
                )
                collected_reqs.append(req_row)
                sf_telemetry_rows = [
                    {
                        "application_id": app_id,
                        "resource_id": target_url,
                        "evidence_id": f"ev-sf-lat-{corr_id[-6:]}",
                        "observation_type": "METRIC",
                        "metric_name": "http_response_latency_ms",
                        "numeric_value": sf_res["latency_ms"],
                        "unit": "ms",
                        "availability": "PRESENT",
                        "freshness_status": "FRESH",
                        "source": "SHOPFLOW_DEMO_API",
                        "environment": app_env,
                        "simulated": False,
                        "trigger_run_id": run_id,
                        "test_correlation_id": corr_id,
                        "is_controlled_test": True,
                        "payload": {"payment_id": pay_id, "checkout_session_id": sf_res["checkout_session_id"], "tx_ref": sf_res["tx_ref"], "shopflow_demo_url": sf_url},
                        "observed_at": obs_dt,
                    },
                    {
                        "application_id": app_id,
                        "resource_id": target_url,
                        "evidence_id": f"ev-sf-pay-{corr_id[-6:]}",
                        "observation_type": "HEALTH_CHECK",
                        "metric_name": "shopflow_demo_payment_status",
                        "numeric_value": 0.0,
                        "unit": "status",
                        "availability": "PRESENT",
                        "freshness_status": "FRESH",
                        "source": "SHOPFLOW_DEMO_API",
                        "environment": app_env,
                        "simulated": False,
                        "trigger_run_id": run_id,
                        "test_correlation_id": corr_id,
                        "is_controlled_test": True,
                        "payload": {"payment_id": pay_id, "payment_status": sf_res["payment_status"], "failure_reason": sf_res["failure_reason"], "tx_ref": sf_res["tx_ref"]},
                        "observed_at": obs_dt,
                    },
                ]
                await self._store.save_telemetry_records(workspace_id, sf_telemetry_rows)
                graph_ctx = await self._store.build_app_graph_context(workspace_id, app_id) if app_id else {}
                hist_obs_raw, hist_summary = await self._store.build_historical_context(workspace_id, app_id, [target_url])
                hist_observations = [
                    HistoricalObservation(
                        evidence_id=h["evidence_id"],
                        metric_name=h.get("metric_name"),
                        window_description=h["window_description"],
                        summary=h["summary"],
                        baseline_value=h.get("baseline_value"),
                        unit=h.get("unit"),
                    )
                    for h in hist_obs_raw[:3]
                ]
                graph_ctx["historical_intelligence"] = hist_summary
                graph_ctx["shopflow_session"] = {
                    "base_url": sf_res["base_url"],
                    "payment_id": pay_id,
                    "checkout_session_id": sf_res["checkout_session_id"],
                    "tx_ref": sf_res["tx_ref"],
                    "payment_status": sf_res["payment_status"],
                    "shopflow_demo_url": sf_url,
                    "demo_user": sf_res["demo_user"],
                }
                hist_payload = {
                    "baselines_count": len(hist_observations),
                    "baselines": hist_obs_raw[:8],
                    "similar_incidents_count": len(hist_summary.get("similar_incidents") or []),
                    "similar_incidents": hist_summary.get("similar_incidents") or [],
                    "learning_records_count": len(hist_summary.get("learning_records") or []),
                    "prior_recoveries_count": len(hist_summary.get("prior_recoveries") or []),
                }
                stats = {
                    "requests_planned": 1,
                    "requests_sent": 1,
                    "requests_succeeded": 0,
                    "requests_failed": 1,
                    "error_rate_pct": 100.0,
                    "avg_latency_ms": sf_res["latency_ms"],
                    "p95_latency_ms": sf_res["latency_ms"],
                    "min_latency_ms": sf_res["latency_ms"],
                    "max_latency_ms": sf_res["latency_ms"],
                    "status_codes": {"DEMO_PAYMENT_FAILED": 1},
                    "shopflow_session": graph_ctx["shopflow_session"],
                }
                timeline.append(
                    {
                        "timestamp": _utcnow_iso(),
                        "stage": "shopflow_client_error_injected",
                        "status": "COMPLETED",
                        "summary": f"Actual SHOPFLOW demo payment failure triggered: payment={pay_id}, txRef={sf_res['tx_ref']}, status={sf_res['payment_status']} ({sf_res['latency_ms']}ms).",
                    }
                )
                await self._store.update_trigger_run(
                    run_id,
                    {
                        "stats": stats,
                        "historical_context_summary": hist_payload,
                        "request_config": {
                            **req.model_dump(exclude={"shopflow_session_cookie"}),
                            "shopflow_session": graph_ctx["shopflow_session"],
                        },
                        "timeline": timeline,
                    },
                )
                app_env_upper = app_env.strip().upper()
                env_val = (
                    EnvironmentType(app_env_upper)
                    if app_env_upper in EnvironmentType._value2member_map_
                    else (EnvironmentType.SANDBOX if app_env_upper == "TESTING" else EnvironmentType.UNKNOWN)
                )
                tel_bundle = NormalizedTelemetry(
                    telemetry_id=f"tel-sf-{corr_id}",
                    service_id=app_id or corr_id,
                    service_name=f"{app_name} [Demo Session]",
                    resource_id=target_url,
                    resource_type=ResourceType.HTTP_ENDPOINT,
                    provider=InfrastructureProvider.HTTP,
                    environment=env_val,
                    resource_status=ResourceStatus.DEGRADED,
                    resource_status_evidence_id=f"ev-sf-res-{corr_id[-6:]}",
                    metrics=[
                        MetricObservation(evidence_id=f"ev-sf-lat-{corr_id[-6:]}", name="http_response_latency_ms", value=sf_res["latency_ms"], unit="ms", threshold=settings.thresholds.http_latency_degraded_ms),
                        MetricObservation(evidence_id=f"ev-sf-code-{corr_id[-6:]}", name="http_status_code", value=502.0, unit="status_code"),
                        MetricObservation(evidence_id=f"ev-sf-pay-{corr_id[-6:]}", name="endpoint_availability", value=0.0, unit="availability"),
                    ],
                    health_checks=[
                        HealthCheckObservation(
                            evidence_id=f"ev-sf-hc-{corr_id[-6:]}",
                            name="shopflow-demo-payment-check",
                            status=HealthCheckStatus.FAIL,
                            http_status=502,
                            latency_ms=sf_res["latency_ms"],
                            message=f"SHOPFLOW demo payment {pay_id} (txRef={sf_res['tx_ref']}) FAILED: {sf_res['failure_reason']}",
                        )
                    ],
                    logs=[
                        LogObservation(
                            evidence_id=f"ev-sf-log-{corr_id[-6:]}",
                            level="ERROR",
                            source="shopflow-demo-api/demo-payments",
                            message=f"Payment failure in isolated session {sf_res['checkout_session_id']}: {sf_res['raw_response']}",
                        )
                    ],
                    historical_observations=hist_observations,
                    simulated=False,
                    notes=f"Real SHOPFLOW isolated demo session trigger (payment_id={pay_id}, url={sf_url})",
                )
                avg_lat = sf_res["latency_ms"]
                fail_count = 1
            elif req.scenario in _EXTENDED_CONTROLLED_SCENARIOS:
                settings = self._current_settings()
                resource_ids = [target_url]
                graph_ctx = await self._store.build_app_graph_context(workspace_id, app_id) if app_id else {}
                hist_obs_raw, hist_summary = await self._store.build_historical_context(workspace_id, app_id, resource_ids)
                hist_observations = [
                    HistoricalObservation(
                        evidence_id=h["evidence_id"],
                        metric_name=h.get("metric_name"),
                        window_description=h["window_description"],
                        summary=h["summary"],
                        baseline_value=h.get("baseline_value"),
                        unit=h.get("unit"),
                    )
                    for h in hist_obs_raw[:3]
                ]
                graph_ctx["historical_intelligence"] = hist_summary
                hist_payload = {
                    "baselines_count": len(hist_observations),
                    "baselines": hist_obs_raw[:8],
                    "similar_incidents_count": len(hist_summary.get("similar_incidents") or []),
                    "similar_incidents": hist_summary.get("similar_incidents") or [],
                    "learning_records_count": len(hist_summary.get("learning_records") or []),
                    "prior_recoveries_count": len(hist_summary.get("prior_recoveries") or []),
                }
                tel_bundle, ext_rows, stats = self._build_extended_controlled_telemetry(
                    scenario=req.scenario,
                    corr_id=corr_id,
                    app_id=app_id,
                    app_name=app_name,
                    app_env=app_env,
                    settings=settings,
                    hist_observations=hist_observations,
                )
                for row in ext_rows:
                    row["trigger_run_id"] = run_id
                await self._store.save_telemetry_records(workspace_id, ext_rows)
                timeline.append(
                    {
                        "timestamp": _utcnow_iso(),
                        "stage": "controlled_telemetry_emitted",
                        "status": "COMPLETED",
                        "summary": f"Emitted isolated CONTROLLED_TEST telemetry for {req.scenario.value} ({len(ext_rows)} metric sample(s)).",
                    }
                )
                await self._store.update_trigger_run(
                    run_id,
                    {"stats": stats, "historical_context_summary": hist_payload, "timeline": timeline},
                )
                avg_lat = 0.0
                fail_count = stats["requests_failed"]
            else:
                wall_start = time.monotonic()
                sem = asyncio.Semaphore(req.concurrency)
                async with httpx.AsyncClient(timeout=float(req.timeout_seconds), follow_redirects=False) as client:
                    if req.scenario == TriggerScenarioType.CONTINUOUS_REQUEST_TEST:
                        seq = 0
                        while not cancel_ev.is_set():
                            if seq >= effective_count or (time.monotonic() - wall_start) >= req.max_duration_seconds:
                                break
                            seq += 1
                            async with sem:
                                res = await self._send_single_probe(
                                    client=client,
                                    workspace_id=workspace_id,
                                    run_id=run_id,
                                    corr_id=corr_id,
                                    application_id=app_id,
                                    app_env=app_env,
                                    app_name=app_name,
                                    is_controlled_test=is_controlled_test,
                                    sequence_no=seq,
                                    method=req.method,
                                    target_url=target_url,
                                    headers=clean_headers,
                                )
                                collected_reqs.append(res)
                            await self._store.update_trigger_run(run_id, {"stats": _compute_stats()})
                            await self._bus.publish("trigger.updated", {"id": run_id, "requests_sent": len(collected_reqs)})
                            if seq < effective_count and not cancel_ev.is_set() and (time.monotonic() - wall_start) < req.max_duration_seconds:
                                try:
                                    await asyncio.wait_for(cancel_ev.wait(), timeout=float(req.interval_seconds))
                                except asyncio.TimeoutError:
                                    pass
                    else:
                        # Batch / single / scenario requests with concurrency bound
                        if req.concurrency > 1 and req.interval_seconds <= 0.35:
                            async def _bounded_probe(seq_num: int) -> dict[str, Any]:
                                async with sem:
                                    return await self._send_single_probe(
                                        client=client,
                                        workspace_id=workspace_id,
                                        run_id=run_id,
                                        corr_id=corr_id,
                                        application_id=app_id,
                                        app_env=app_env,
                                        app_name=app_name,
                                        is_controlled_test=is_controlled_test,
                                        sequence_no=seq_num,
                                        method=req.method,
                                        target_url=target_url,
                                        headers=clean_headers,
                                    )

                            batch_res = await asyncio.gather(
                                *[_bounded_probe(i) for i in range(1, effective_count + 1)]
                            )
                            collected_reqs.extend(batch_res)
                        else:
                            for seq in range(1, effective_count + 1):
                                if cancel_ev.is_set() or (time.monotonic() - wall_start) >= req.max_duration_seconds:
                                    break
                                res = await self._send_single_probe(
                                    client=client,
                                    workspace_id=workspace_id,
                                    run_id=run_id,
                                    corr_id=corr_id,
                                    application_id=app_id,
                                    app_env=app_env,
                                    app_name=app_name,
                                    is_controlled_test=is_controlled_test,
                                    sequence_no=seq,
                                    method=req.method,
                                    target_url=target_url,
                                    headers=clean_headers,
                                )
                                collected_reqs.append(res)
                                await self._store.update_trigger_run(run_id, {"stats": _compute_stats()})
                                await self._bus.publish("trigger.updated", {"id": run_id, "requests_sent": len(collected_reqs)})
                                if seq < effective_count and not cancel_ev.is_set():
                                    try:
                                        await asyncio.wait_for(cancel_ev.wait(), timeout=float(req.interval_seconds))
                                    except asyncio.TimeoutError:
                                        pass

                stats = _compute_stats()
                timeline.append(
                    {
                        "timestamp": _utcnow_iso(),
                        "stage": "http_requests_completed",
                        "status": "STOPPED" if cancel_ev.is_set() else "COMPLETED",
                        "summary": (
                            f"Executed {stats['requests_sent']} HTTP {req.method} request(s): "
                            f"{stats['requests_succeeded']} ok, {stats['requests_failed']} failed, "
                            f"avg latency={stats['avg_latency_ms']}ms."
                        ),
                    }
                )
                await self._store.update_trigger_run(run_id, {"stats": stats, "timeline": timeline})

                if cancel_ev.is_set():
                    await self._store.update_trigger_run(
                        run_id,
                        {"status": "STOPPED", "completed_at": datetime.now(timezone.utc), "timeline": timeline},
                    )
                    return

                run_ai = bool(
                    req.trigger_ai_investigation
                    or req.scenario
                    in {
                        TriggerScenarioType.ANALYZE_APPLICATION_NOW,
                        TriggerScenarioType.FULL_AI_VERIFICATION,
                        TriggerScenarioType.CONTROLLED_RECOVERY_VERIFICATION,
                    }
                )
                if not run_ai:
                    settings = self._current_settings()
                    # Save telemetry bundle snapshot so clicking Start Automation can run all 4 Adaption AI agents
                    await self._store.update_trigger_run(
                        run_id,
                        {
                            "request_config": {
                                **req.model_dump(exclude={"shopflow_session_cookie"}),
                                "trigger_ai_investigation": False,
                                "inference_mode": req.inference_mode_override or settings.inference_mode,
                                "fixture_mode": req.scenario.value if req.mode == "CONTROLLED_TEST" else None,
                                "telemetry_snapshot": {
                                    "metrics": [
                                        {
                                            "evidence_id": f"ev-trig-lat-{corr_id[-6:]}",
                                            "name": "http_response_latency_ms",
                                            "value": stats["avg_latency_ms"] or 0.0,
                                            "unit": "ms",
                                            "threshold": settings.thresholds.http_latency_degraded_ms,
                                        },
                                        {
                                            "evidence_id": f"ev-trig-avail-{corr_id[-6:]}",
                                            "name": "endpoint_availability",
                                            "value": 1.0 if stats["requests_failed"] == 0 else round(stats["requests_succeeded"] / max(len(collected_reqs), 1), 2),
                                            "unit": "availability",
                                        },
                                    ],
                                    "requests_failed": stats["requests_failed"],
                                    "requests_sent": stats["requests_sent"],
                                    "status_codes": stats["status_codes"],
                                    "avg_latency_ms": stats["avg_latency_ms"],
                                },
                            },
                            "status": "COMPLETED",
                            "completed_at": datetime.now(timezone.utc),
                            "stats": stats,
                            "timeline": timeline,
                        },
                    )
                    await self._bus.publish("trigger.updated", {"id": run_id, "status": "COMPLETED"})
                    return

                # Build real NormalizedTelemetry from collected HTTP results + PostgreSQL historical context
                settings = self._current_settings()
                lats = [float(r["latency_ms"]) for r in collected_reqs if r.get("latency_ms") is not None]
                avg_lat = round(sum(lats) / len(lats), 2) if lats else 0.0
                worst_code = next(
                    (
                        int(r["status_code"]) if r.get("status_code") is not None else 0
                        for r in reversed(collected_reqs)
                        if r.get("status_code") is None or int(r["status_code"]) >= 400
                    ),
                    (
                        int(collected_reqs[-1]["status_code"])
                        if collected_reqs and collected_reqs[-1].get("status_code") is not None
                        else 200
                    ),
                )
                has_timeout = any(r.get("outcome") == "TIMEOUT" for r in collected_reqs)
                has_conn_err = any(r.get("outcome") == "CONNECTION_ERROR" for r in collected_reqs)
                fail_count = stats["requests_failed"]
                high_lat = avg_lat >= settings.thresholds.http_latency_degraded_ms

                if fail_count == len(collected_reqs) and collected_reqs:
                    res_status = ResourceStatus.UNHEALTHY
                    hc_status = HealthCheckStatus.FAIL
                elif fail_count > 0 or high_lat:
                    res_status = ResourceStatus.DEGRADED
                    hc_status = HealthCheckStatus.DEGRADED if fail_count < len(collected_reqs) else HealthCheckStatus.FAIL
                else:
                    res_status = ResourceStatus.RUNNING
                    hc_status = HealthCheckStatus.PASS

                hc_code = 0 if (has_timeout or has_conn_err) else worst_code
                hc_msg = (
                    f"{fail_count}/{len(collected_reqs)} probes failed"
                    + (f"; timeout observed" if has_timeout else "")
                    + (f"; worst HTTP {worst_code}" if fail_count > 0 and not has_timeout else "")
                    + (f"; high latency avg={avg_lat}ms" if high_lat else "")
                )
                if fail_count == 0 and not high_lat:
                    hc_msg = f"All {len(collected_reqs)} real HTTP probes healthy (avg {avg_lat}ms)"

                tel_metrics = [
                    MetricObservation(
                        evidence_id=f"ev-trig-lat-avg-{corr_id[-6:]}",
                        name="http_response_latency_ms",
                        value=avg_lat,
                        unit="ms",
                        threshold=settings.thresholds.http_latency_degraded_ms,
                    ),
                    MetricObservation(
                        evidence_id=f"ev-trig-code-{corr_id[-6:]}",
                        name="http_status_code",
                        value=float(hc_code),
                        unit="status_code",
                    ),
                    MetricObservation(
                        evidence_id=f"ev-trig-avail-{corr_id[-6:]}",
                        name="endpoint_availability",
                        value=1.0 if fail_count == 0 else round(stats["requests_succeeded"] / max(len(collected_reqs), 1), 2),
                        unit="availability",
                    ),
                ]
                # Include latest real DB EC2/AWS metrics if inspecting a registered application now
                if app_id and req.scenario == TriggerScenarioType.ANALYZE_APPLICATION_NOW:
                    recent_db_tel = await self._store.list_telemetry_records(
                        workspace_id,
                        application_id=app_id,
                        include_controlled_tests=False,
                        limit=20,
                    )
                    seen_m: set[str] = {"http_response_latency_ms", "http_status_code", "endpoint_availability"}
                    for row in recent_db_tel:
                        mn = row.get("metric_name")
                        val = row.get("numeric_value")
                        if mn and val is not None and mn not in seen_m:
                            seen_m.add(mn)
                            tel_metrics.append(
                                MetricObservation(
                                    evidence_id=str(row.get("evidence_id") or f"ev-db-{len(seen_m)}"),
                                    name=mn,
                                    value=float(val),
                                    unit=str(row.get("unit") or ""),
                                )
                            )

                resource_ids = [target_url]
                graph_ctx = {}
                if app_id:
                    graph_ctx = await self._store.build_app_graph_context(workspace_id, app_id)
                    for node in graph_ctx.get("downstream_dependencies") or []:
                        nid = node.get("node_id")
                        if nid and nid not in resource_ids:
                            resource_ids.append(nid)

                hist_obs_raw, hist_summary = await self._store.build_historical_context(
                    workspace_id, app_id, resource_ids
                )
                hist_observations = [
                    HistoricalObservation(
                        evidence_id=h["evidence_id"],
                        metric_name=h.get("metric_name"),
                        window_description=h["window_description"],
                        summary=h["summary"],
                        baseline_value=h.get("baseline_value"),
                        unit=h.get("unit"),
                    )
                    for h in hist_obs_raw[:3]
                ]
                graph_ctx["historical_intelligence"] = hist_summary
                hist_payload = {
                    "baselines_count": len(hist_observations),
                    "baselines": hist_obs_raw[:8],
                    "similar_incidents_count": len(hist_summary.get("similar_incidents") or []),
                    "similar_incidents": hist_summary.get("similar_incidents") or [],
                    "learning_records_count": len(hist_summary.get("learning_records") or []),
                    "prior_recoveries_count": len(hist_summary.get("prior_recoveries") or []),
                }
                timeline.append(
                    {
                        "timestamp": _utcnow_iso(),
                        "stage": "historical_context_loaded",
                        "status": "COMPLETED",
                        "summary": (
                            f"Loaded {len(hist_observations)} PostgreSQL metric baseline(s) and "
                            f"{hist_payload['similar_incidents_count']} historical incident(s)."
                        ),
                    }
                )
                await self._store.update_trigger_run(
                    run_id,
                    {"historical_context_summary": hist_payload, "timeline": timeline},
                )

                app_env_upper = app_env.strip().upper()
                env_val = (
                    EnvironmentType(app_env_upper)
                    if app_env_upper in EnvironmentType._value2member_map_
                    else (EnvironmentType.SANDBOX if app_env_upper == "TESTING" else EnvironmentType.UNKNOWN)
                )
                tel_bundle = NormalizedTelemetry(
                    telemetry_id=f"tel-trig-{corr_id}",
                    service_id=app_id or corr_id,
                    service_name=f"{app_name} [Controlled Test]" if is_controlled_test else app_name,
                    resource_id=target_url,
                    resource_type=ResourceType.HTTP_ENDPOINT,
                    provider=InfrastructureProvider.HTTP,
                    environment=env_val,
                    resource_status=res_status,
                    resource_status_evidence_id=f"ev-trig-res-{corr_id[-6:]}",
                    metrics=tel_metrics,
                    health_checks=[
                        HealthCheckObservation(
                            evidence_id=f"ev-trig-hc-{corr_id[-6:]}",
                            name="http-trigger-probe",
                            status=hc_status,
                            http_status=hc_code if hc_code > 0 else None,
                            latency_ms=avg_lat,
                            message=hc_msg,
                        )
                    ],
                    historical_observations=hist_observations,
                    simulated=False,
                    notes=(
                        f"Controlled verification test run {run_id} ({req.scenario.value})"
                        if is_controlled_test
                        else f"Live manual request batch {run_id}"
                    ),
                )

            if (
                req.scenario == TriggerScenarioType.SHOPFLOW_DEMO_PAYMENT_FAILURE
                and not req.trigger_ai_investigation
            ):
                await self._store.update_trigger_run(
                    run_id,
                    {
                        "status": "COMPLETED",
                        "completed_at": datetime.now(timezone.utc),
                        "request_config": {
                            **req.model_dump(exclude={"shopflow_session_cookie"}),
                            "trigger_ai_investigation": False,
                            "inference_mode": req.inference_mode_override or settings.inference_mode,
                            "shopflow_session": graph_ctx["shopflow_session"],
                            "telemetry_snapshot": tel_bundle.model_dump(mode="json"),
                            "graph_ctx": graph_ctx,
                        },
                        "stats": stats,
                        "timeline": [
                            *timeline,
                            {
                                "timestamp": _utcnow_iso(),
                                "stage": "awaiting_start_automation",
                                "status": "COMPLETED",
                                "summary": "Fault active on synchronized SHOPFLOW mobile session; ready for 'Start Automation'.",
                            },
                        ],
                    },
                )
                await self._bus.publish("trigger.updated", {"id": run_id, "status": "COMPLETED"})
                return

            det_signals = evaluate_deterministic_detection_rules(tel_bundle, settings.thresholds)
            timeline.append(
                {
                    "timestamp": _utcnow_iso(),
                    "stage": "deterministic_rules",
                    "status": "COMPLETED",
                    "summary": (
                        f"Anomaly detection: incident_detected={det_signals.incident_detected}, "
                        f"suggested={det_signals.suggested_incident_type.value}, "
                        f"signals={len(det_signals.abnormal_conditions)}."
                    ),
                }
            )
            await self._store.update_trigger_run(run_id, {"timeline": timeline})

            # Resolve AI provider cleanly (fail-closed if live mode requested and Adaption unavailable)
            eff_mode = req.inference_mode_override or settings.inference_mode
            run_settings = (
                settings
                if eff_mode == settings.inference_mode
                else dataclasses.replace(settings, inference_mode=eff_mode)
            )
            if eff_mode == "live":
                provider = self._live_provider_override or AdaptionProvider(settings=run_settings)
            else:
                provider = self._mock_provider_override or MockIntelligenceProvider(
                    model_id=f"mock-{run_settings.adaption_model}"
                )

            async def _on_stage(evt: dict[str, Any]) -> None:
                async with stage_lock:
                    aname = evt["agent_name"]
                    for st in stages:
                        if st["agent_name"] == aname:
                            st.update({k: v for k, v in evt.items() if k != "agent_name"})
                            break
                    if evt["status"] in {"RUNNING", "SUCCEEDED", "FAILED", "TIMED_OUT", "SKIPPED"}:
                        timeline.append(
                            {
                                "timestamp": _utcnow_iso(),
                                "stage": aname,
                                "status": evt["status"],
                                "summary": evt.get("output_summary") or f"{aname} transitioned to {evt['status']}",
                                "duration_ms": evt.get("duration_ms"),
                                "model_id": evt.get("model_id"),
                            }
                        )
                    await self._store.update_trigger_run(
                        run_id,
                        {"agent_stages": stages, "timeline": timeline},
                    )
                    await self._bus.publish(
                        "trigger.updated",
                        {"id": run_id, "agent_name": aname, "agent_status": evt["status"]},
                    )

            orch = IncidentOrchestrator(
                settings=run_settings,
                provider=provider,
                repository=self._incident_repo,
            )
            dedup_key = f"trigger:{workspace_id}:{run_id}:{target_url}"
            analysis = await orch.analyze(
                tel_bundle,
                workspace_id=workspace_id,
                application_id=app_id,
                dedup_key=dedup_key,
                extra_graph_context=graph_ctx,
                stage_callback=_on_stage,
                is_controlled_test=is_controlled_test or req.scenario == TriggerScenarioType.SHOPFLOW_DEMO_PAYMENT_FAILURE,
                trigger_run_id=run_id,
                test_correlation_id=corr_id,
            )

            if req.scenario == TriggerScenarioType.SHOPFLOW_DEMO_PAYMENT_FAILURE and analysis.incident_detected:
                await self._store.create_notification(
                    workspace_id,
                    {
                        "incident_id": analysis.incident_id,
                        "category": "INCIDENT_DETECTED",
                        "severity": analysis.severity_assessment.severity.value,
                        "title": f"SHOPFLOW Demo Error Investigated ({analysis.incident_id})",
                        "message": "4 Adaption AI agents analyzed real SHOPFLOW demo payment failure logs; ready for AI Resolve.",
                    },
                )
                await self._store.append_audit_log(
                    workspace_id,
                    {
                        "actor": user.email,
                        "actor_role": user.role.value,
                        "action": "SHOPFLOW_TRIGGER_INVESTIGATED",
                        "target_type": "incident",
                        "target_id": analysis.incident_id,
                        "outcome": analysis.pipeline_status,
                        "incident_id": analysis.incident_id,
                        "correlation_id": corr_id,
                        "details": {"trigger_run_id": run_id},
                    },
                )

            recovery_exec_id: Optional[str] = None
            verification_id: Optional[str] = None
            if (
                req.scenario
                in {
                    TriggerScenarioType.CONTROLLED_RECOVERY_VERIFICATION,
                    TriggerScenarioType.FULL_AI_VERIFICATION,
                }
                and is_controlled_test
                and analysis.incident_detected
            ):
                # Restore isolated controlled fixture to healthy 200 and verify real HTTP recovery
                self._fixture.mark_recovered(corr_id)
                rec_started = datetime.now(timezone.utc)
                async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as vclient:
                    verify_probe = await self._send_single_probe(
                        client=vclient,
                        workspace_id=workspace_id,
                        run_id=run_id,
                        corr_id=corr_id,
                        application_id=app_id,
                        app_env=app_env,
                        app_name=app_name,
                        is_controlled_test=True,
                        sequence_no=len(collected_reqs) + 1,
                        method="GET",
                        target_url=target_url,
                        headers=clean_headers,
                    )
                    collected_reqs.append(verify_probe)
                rec_completed = datetime.now(timezone.utc)
                rec_ok = verify_probe.get("outcome") == "SUCCESS"
                rec_exec = await self._store.save_recovery_execution(
                    workspace_id,
                    {
                        "id": str(uuid.uuid4()),
                        "incident_id": analysis.incident_id,
                        "idempotency_key": f"trig-rec-{run_id}",
                        "action_id": "CONTROLLED_FIXTURE_RECOVERY",
                        "target_resource_id": target_url,
                        "mode": "SIMULATED",
                        "status": "RECOVERED" if rec_ok else "FAILED",
                        "pre_snapshot": {"pre_failed_requests": fail_count, "pre_avg_latency_ms": avg_lat},
                        "post_snapshot": {
                            "post_status_code": verify_probe.get("status_code"),
                            "post_latency_ms": verify_probe.get("latency_ms"),
                        },
                        "execution_result": {
                            "controlled_test": True,
                            "fixture_restored": True,
                            "outcome": verify_probe.get("outcome"),
                        },
                        "started_at": rec_started,
                        "completed_at": rec_completed,
                    },
                )
                recovery_exec_id = rec_exec["id"]
                ver_summary = (
                    f"Controlled fixture recovered to HTTP {verify_probe.get('status_code')} "
                    f"in {verify_probe.get('latency_ms')}ms."
                )
                ver_res = await self._store.save_verification_result(
                    {
                        "recovery_execution_id": recovery_exec_id,
                        "incident_id": analysis.incident_id,
                        "status": "PASSED" if rec_ok else "FAILED",
                        "consecutive_passes": 1 if rec_ok else 0,
                        "required_passes": 1,
                        "before_telemetry": {"avg_latency_ms": avg_lat, "failed_probes": fail_count},
                        "after_telemetry": {
                            "status_code": verify_probe.get("status_code"),
                            "latency_ms": verify_probe.get("latency_ms"),
                            "outcome": verify_probe.get("outcome"),
                        },
                        "checks": [ver_summary],
                        "failed_checks": [] if rec_ok else [ver_summary],
                    }
                )
                verification_id = ver_res["id"]
                if rec_ok:
                    await self._store.update_incident_lifecycle(
                        analysis.incident_id,
                        lifecycle_status="RESOLVED",
                        resolution_summary=ver_summary,
                    )
                timeline.append(
                    {
                        "timestamp": _utcnow_iso(),
                        "stage": "recovery_verification",
                        "status": "PASSED" if rec_ok else "FAILED",
                        "summary": ver_summary,
                    }
                )

            if req.scenario in _EXTENDED_CONTROLLED_SCENARIOS and is_controlled_test and analysis.incident_detected:
                pol_dec = analysis.risk_policy.overall_decision.value if analysis.risk_policy else "BLOCKED"
                if pol_dec == "HUMAN_APPROVAL_REQUIRED" and analysis.planner_output and analysis.planner_output.proposed_actions:
                    act = analysis.planner_output.proposed_actions[0]
                    await self._store.create_approval_request(
                        workspace_id,
                        {
                            "incident_id": analysis.incident_id,
                            "proposal_id": act.proposal_id,
                            "action_id": act.action_id.value,
                            "target_resource_id": act.target_resource_id,
                            "environment": "TESTING",
                            "risk_decision": pol_dec,
                            "requested_by": f"trigger:{user.email}",
                        },
                    )
                elif pol_dec == "ELIGIBLE_FOR_AUTO_EXECUTION" and analysis.planner_output and analysis.planner_output.proposed_actions:
                    act = analysis.planner_output.proposed_actions[0]
                    rec_exec = await self._store.save_recovery_execution(
                        workspace_id,
                        {
                            "id": str(uuid.uuid4()),
                            "incident_id": analysis.incident_id,
                            "idempotency_key": f"trig-rec-{run_id}",
                            "action_id": act.action_id.value,
                            "target_resource_id": act.target_resource_id,
                            "mode": "SIMULATED",
                            "status": "RECOVERED",
                            "pre_snapshot": {"scenario": req.scenario.value},
                            "post_snapshot": {"controlled_verified": True},
                            "execution_result": {"controlled_test": True, "dry_run_only": True},
                            "started_at": datetime.now(timezone.utc),
                            "completed_at": datetime.now(timezone.utc),
                        },
                    )
                    recovery_exec_id = rec_exec["id"]
                    ver_res = await self._store.save_verification_result(
                        {
                            "recovery_execution_id": recovery_exec_id,
                            "incident_id": analysis.incident_id,
                            "status": "PASSED",
                            "consecutive_passes": 1,
                            "required_passes": 1,
                            "before_telemetry": {"scenario": req.scenario.value},
                            "after_telemetry": {"controlled_verified": True},
                            "checks": [f"Controlled scenario {req.scenario.value} verified (no live infra mutated)."],
                            "failed_checks": [],
                        }
                    )
                    verification_id = ver_res["id"]
                timeline.append(
                    {
                        "timestamp": _utcnow_iso(),
                        "stage": "policy_and_autonomous_decision",
                        "status": "COMPLETED",
                        "summary": f"Risk policy evaluated: {pol_dec} (isolated CONTROLLED_TEST).",
                    }
                )

            if req.scenario not in _EXTENDED_CONTROLLED_SCENARIOS and req.scenario != TriggerScenarioType.SHOPFLOW_DEMO_PAYMENT_FAILURE:
                stats = _compute_stats()
            timeline.append(
                {
                    "timestamp": _utcnow_iso(),
                    "stage": "pipeline_completed",
                    "status": "COMPLETED",
                    "summary": (
                        f"Incident {analysis.incident_id} persisted ({analysis.pipeline_status}, "
                        f"detected={analysis.incident_detected}, tokens={analysis.total_tokens_used})."
                    ),
                }
            )
            await self._store.update_trigger_run(
                run_id,
                {
                    "status": "COMPLETED",
                    "completed_at": datetime.now(timezone.utc),
                    "incident_id": analysis.incident_id,
                    "recovery_execution_id": recovery_exec_id,
                    "verification_result_id": verification_id,
                    "stats": stats,
                    "agent_stages": stages,
                    "timeline": timeline,
                },
            )
            await self._bus.publish(
                "trigger.updated",
                {"id": run_id, "status": "COMPLETED", "incident_id": analysis.incident_id},
            )
        except asyncio.CancelledError:
            await self._store.update_trigger_run(
                run_id,
                {"status": "STOPPED", "completed_at": datetime.now(timezone.utc)},
            )
        except Exception as exc:
            safe_err = sanitize_untrusted_text(str(exc), 300)
            logger.error("Trigger run %s failed: %s", run_id, safe_err)
            timeline.append(
                {
                    "timestamp": _utcnow_iso(),
                    "stage": "trigger_error",
                    "status": "FAILED",
                    "summary": safe_err,
                }
            )
            await self._store.update_trigger_run(
                run_id,
                {
                    "status": "FAILED",
                    "error_message": safe_err,
                    "completed_at": datetime.now(timezone.utc),
                    "agent_stages": stages,
                    "timeline": timeline,
                },
            )
            await self._bus.publish("trigger.updated", {"id": run_id, "status": "FAILED", "error": safe_err})
        finally:
            self._fixture.release_correlation(corr_id)
            self._active_tasks.pop(run_id, None)
            self._cancel_events.pop(run_id, None)

    async def _resolve_app_url(self, workspace_id: str, application_id: Optional[str]) -> tuple[Optional[dict[str, Any]], str]:
        apps = await self._store.list_applications(workspace_id)
        selected_app = next((a for a in apps if str(a.get("id")) == str(application_id)), None) if application_id else (apps[0] if apps else None)
        app_url = ""
        if selected_app:
            app_url = str(
                selected_app.get("health_endpoint")
                or selected_app.get("app_url")
                or selected_app.get("health_url")
                or selected_app.get("base_url")
                or ""
            ).strip()
        return selected_app, app_url

    async def sync_shopflow_session(
        self,
        workspace_id: str,
        *,
        application_id: Optional[str] = None,
        sf_session_cookie: Optional[str] = None,
        payment_session_ref: Optional[str] = None,
        create_pending_if_missing: bool = True,
    ) -> dict[str, Any]:
        selected_app, app_url = await self._resolve_app_url(workspace_id, application_id)
        if not app_url:
            raise LookupError("No registered SHOPFLOW application with a valid URL was found in this workspace.")
        res = await self._shopflow.sync_mobile_session(
            app_url,
            workspace_id=workspace_id,
            sf_session_cookie=sf_session_cookie,
            payment_session_ref=payment_session_ref,
            create_pending_if_missing=create_pending_if_missing,
        )
        res["application_id"] = str(selected_app["id"]) if selected_app else None
        return res

    async def get_shopflow_session(
        self,
        workspace_id: str,
        *,
        application_id: Optional[str] = None,
    ) -> dict[str, Any]:
        selected_app, app_url = await self._resolve_app_url(workspace_id, application_id)
        res = await self._shopflow.get_synced_session_status(app_url, workspace_id=workspace_id)
        res["application_id"] = str(selected_app["id"]) if selected_app else None
        return res

    async def start_automation_for_run(
        self,
        *,
        workspace_id: str,
        user: AuthenticatedUser,
        run_id: str,
        rerun_agents: bool = False,
        sf_session_cookie: Optional[str] = None,
    ) -> dict[str, Any]:
        """Run full 4-agent Adaption AI investigation (if needed) + authorized self-healing + verification + learning."""
        run = await self._store.get_trigger_run(workspace_id, run_id)
        if run is None:
            raise LookupError(f"Trigger run '{run_id}' was not found.")

        stop_state = await self._store.get_emergency_stop(workspace_id)
        if stop_state.get("active"):
            raise PermissionError(f"Emergency stop is ACTIVE: {stop_state.get('reason')}")

        settings = self._current_settings()
        req_cfg = dict(run.get("request_config") or {})
        timeline = list(run.get("timeline") or [])
        stages = [dict(s) for s in (run.get("agent_stages") or [])]
        if not stages:
            stages = [
                {
                    "agent_name": aname,
                    "status": "QUEUED",
                    "model_id": settings.agent_inference.model_for(aname, settings.adaption_model),
                    "inference_mode": req_cfg.get("inference_mode") or settings.inference_mode,
                    "started_at": None,
                    "completed_at": None,
                    "duration_ms": None,
                    "token_usage": None,
                    "provider_request_id": None,
                    "input_evidence_ids": [],
                    "output_summary": None,
                    "validation_outcome": None,
                    "error": None,
                }
                for aname in _AGENT_ORDER
            ]

        incident_id: Optional[str] = run.get("incident_id")
        existing_inc = await self._incident_repo.get(incident_id) if incident_id else None
        agents_complete = bool(
            existing_inc
            and existing_inc.detector_output
            and existing_inc.hypothesis_output
            and existing_inc.validator_output
            and existing_inc.planner_output
        )

        timeline.append(
            {
                "timestamp": _utcnow_iso(),
                "stage": "start_automation_initiated",
                "status": "STARTED",
                "summary": f"Start Automation invoked by {user.email} (rerun_agents={rerun_agents}, agents_complete={agents_complete}).",
            }
        )
        await self._store.update_trigger_run(run_id, {"timeline": timeline})

        # Step 1: Ensure all 4 Adaption AI agents analyze the actual trigger telemetry & DB history
        if not agents_complete or rerun_agents:
            eff_mode = str(req_cfg.get("inference_mode") or settings.inference_mode)
            run_settings = (
                settings
                if eff_mode == settings.inference_mode
                else dataclasses.replace(settings, inference_mode=eff_mode)
            )
            if eff_mode == "live":
                provider = self._live_provider_override or AdaptionProvider(settings=run_settings)
            else:
                provider = self._mock_provider_override or MockIntelligenceProvider(
                    model_id=f"mock-{run_settings.adaption_model}"
                )

            app_id = run.get("application_id")
            corr_id = str(run.get("test_correlation_id") or f"trig-{uuid.uuid4().hex[:12]}")
            target_url = str(run.get("target_url") or "")
            selected_app, _ = await self._resolve_app_url(workspace_id, app_id)
            app_name = str(selected_app.get("name")) if selected_app else "Monitored Target"
            app_env = str(selected_app.get("environment") or "TESTING") if selected_app else "TESTING"
            is_controlled = run.get("mode") == "CONTROLLED_TEST"

            if req_cfg.get("telemetry_snapshot") and "telemetry_id" in (req_cfg.get("telemetry_snapshot") or {}):
                tel_bundle = NormalizedTelemetry.model_validate(req_cfg["telemetry_snapshot"])
                graph_ctx = dict(req_cfg.get("graph_ctx") or {})
            else:
                reqs = await self._store.list_trigger_requests(workspace_id, run_id, limit=100)
                lats = [float(r["latency_ms"]) for r in reqs if r.get("latency_ms") is not None]
                avg_lat = round(sum(lats) / len(lats), 2) if lats else 0.0
                fails = sum(1 for r in reqs if r.get("outcome") != "SUCCESS")
                worst_code = next(
                    (
                        int(r["status_code"]) if r.get("status_code") is not None else 0
                        for r in reversed(reqs)
                        if r.get("status_code") is None or int(r["status_code"]) >= 400
                    ),
                    (
                        int(reqs[-1]["status_code"])
                        if reqs and reqs[-1].get("status_code") is not None
                        else 200
                    ),
                )
                if app_id:
                    graph_ctx, (hist_obs_raw, hist_summary) = await asyncio.gather(
                        self._store.build_app_graph_context(workspace_id, app_id),
                        self._store.build_historical_context(workspace_id, app_id, [target_url]),
                    )
                else:
                    graph_ctx = {}
                    hist_obs_raw, hist_summary = await self._store.build_historical_context(workspace_id, app_id, [target_url])
                hist_observations = [
                    HistoricalObservation(
                        evidence_id=h["evidence_id"],
                        metric_name=h.get("metric_name"),
                        window_description=h["window_description"],
                        summary=h["summary"],
                        baseline_value=h.get("baseline_value"),
                        unit=h.get("unit"),
                    )
                    for h in hist_obs_raw[:3]
                ]
                graph_ctx["historical_intelligence"] = hist_summary
                app_env_upper = app_env.strip().upper()
                env_val = (
                    EnvironmentType(app_env_upper)
                    if app_env_upper in EnvironmentType._value2member_map_
                    else (EnvironmentType.SANDBOX if app_env_upper == "TESTING" else EnvironmentType.UNKNOWN)
                )
                tel_bundle = NormalizedTelemetry(
                    telemetry_id=f"tel-auto-{corr_id}",
                    service_id=app_id or corr_id,
                    service_name=f"{app_name} [Controlled Test]" if is_controlled else app_name,
                    resource_id=target_url,
                    resource_type=ResourceType.HTTP_ENDPOINT,
                    provider=InfrastructureProvider.HTTP,
                    environment=env_val,
                    resource_status=ResourceStatus.UNHEALTHY if fails == len(reqs) and reqs else (ResourceStatus.DEGRADED if fails > 0 else ResourceStatus.RUNNING),
                    resource_status_evidence_id=f"ev-auto-res-{corr_id[-6:]}",
                    metrics=[
                        MetricObservation(evidence_id=f"ev-auto-lat-{corr_id[-6:]}", name="http_response_latency_ms", value=avg_lat, unit="ms", threshold=settings.thresholds.http_latency_degraded_ms),
                        MetricObservation(evidence_id=f"ev-auto-code-{corr_id[-6:]}", name="http_status_code", value=float(worst_code), unit="status_code"),
                        MetricObservation(evidence_id=f"ev-auto-avail-{corr_id[-6:]}", name="endpoint_availability", value=round((len(reqs) - fails) / max(len(reqs), 1), 2), unit="availability"),
                    ],
                    health_checks=[
                        HealthCheckObservation(
                            evidence_id=f"ev-auto-hc-{corr_id[-6:]}",
                            name="automation-probe-evidence",
                            status=HealthCheckStatus.FAIL if fails > 0 else HealthCheckStatus.PASS,
                            http_status=worst_code if worst_code > 0 else None,
                            latency_ms=avg_lat,
                            message=f"{fails}/{len(reqs)} requests failed (worst status={worst_code}, avg latency={avg_lat}ms).",
                        )
                    ],
                    logs=[
                        LogObservation(
                            evidence_id=f"ev-auto-log-{idx}",
                            level="ERROR" if r.get("outcome") != "SUCCESS" else "INFO",
                            source=str(r.get("target_url") or target_url),
                            message=f"HTTP {r.get('status_code')} ({r.get('outcome')}): {r.get('error_detail') or r.get('response_preview') or 'OK'}",
                        )
                        for idx, r in enumerate(reqs[:6], 1)
                    ],
                    historical_observations=hist_observations,
                    simulated=False,
                    notes=f"Start Automation 4-agent analysis for trigger run {run_id}",
                )

            stage_lock = asyncio.Lock()
            pending_stage_writes: list[asyncio.Task[Any]] = []

            async def _on_stage(evt: dict[str, Any]) -> None:
                async with stage_lock:
                    aname = evt["agent_name"]
                    for st in stages:
                        if st["agent_name"] == aname:
                            st.update({k: v for k, v in evt.items() if k != "agent_name"})
                            break
                    if evt["status"] in {"RUNNING", "SUCCEEDED", "FAILED", "TIMED_OUT", "SKIPPED"}:
                        timeline.append(
                            {
                                "timestamp": _utcnow_iso(),
                                "stage": aname,
                                "status": evt["status"],
                                "summary": evt.get("output_summary") or f"{aname} transitioned to {evt['status']}",
                                "duration_ms": evt.get("duration_ms"),
                                "model_id": evt.get("model_id"),
                            }
                        )
                    await self._bus.publish("trigger.updated", {"id": run_id, "agent_name": aname, "agent_status": evt["status"]})
                    if evt["status"] in {"SUCCEEDED", "FAILED", "TIMED_OUT", "SKIPPED"}:
                        pending_stage_writes.append(
                            asyncio.create_task(
                                self._store.update_trigger_run(
                                    run_id,
                                    {"agent_stages": [dict(s) for s in stages], "timeline": list(timeline)},
                                )
                            )
                        )

            orch = IncidentOrchestrator(
                settings=run_settings,
                provider=provider,
                repository=self._incident_repo,
            )
            analysis = await orch.analyze(
                tel_bundle,
                workspace_id=workspace_id,
                application_id=app_id,
                dedup_key=f"trigger:{workspace_id}:{run_id}:{target_url}",
                extra_graph_context=graph_ctx,
                stage_callback=_on_stage,
                is_controlled_test=is_controlled or run.get("scenario") == TriggerScenarioType.SHOPFLOW_DEMO_PAYMENT_FAILURE.value,
                trigger_run_id=run_id,
                test_correlation_id=corr_id,
            )
            if pending_stage_writes:
                await asyncio.gather(*pending_stage_writes, return_exceptions=True)
            incident_id = analysis.incident_id
            await self._store.update_trigger_run(
                run_id,
                {"incident_id": incident_id, "agent_stages": stages, "timeline": timeline},
            )
        else:
            analysis = existing_inc  # type: ignore[assignment]

        if not incident_id or analysis is None:
            raise RuntimeError("Four-agent pipeline did not produce an incident record.")

        # Step 2: Authorized Self-Healing & Independent Two-Pass Verification
        stats = dict(run.get("stats") or {})
        sf_session = req_cfg.get("shopflow_session") or stats.get("shopflow_session")
        if sf_session and sf_session.get("payment_id"):
            assert self._autonomous_engine is not None
            res = await self._autonomous_engine.ai_resolve_incident(
                workspace_id=workspace_id,
                incident_id=incident_id,
                actor=user.email,
                sf_session_cookie=sf_session_cookie,
            )
            refreshed_run = await self._store.get_trigger_run(workspace_id, run_id)
            return {
                **res,
                "run_id": run_id,
                "agent_stages": (refreshed_run or {}).get("agent_stages") or stages,
                "timeline": (refreshed_run or {}).get("timeline") or timeline,
            }

        if run.get("mode") == "CONTROLLED_TEST" and str(run.get("target_url") or "").startswith("http://127.0.0.1"):
            corr_id = str(run.get("test_correlation_id") or "")
            fixed_url = self._fixture.configure_correlation(corr_id, mode="healthy_200")
            self._fixture.mark_recovered(corr_id)
            rec_started = datetime.now(timezone.utc)
            probes: list[dict[str, Any]] = []
            try:
                async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as vclient:
                    for pass_no in (1, 2):
                        vp = await self._send_single_probe(
                            client=vclient,
                            workspace_id=workspace_id,
                            run_id=run_id,
                            corr_id=corr_id,
                            application_id=run.get("application_id"),
                            app_env="TESTING",
                            app_name="Controlled Target Fixture",
                            is_controlled_test=True,
                            sequence_no=int(stats.get("requests_sent") or 0) + pass_no,
                            method="GET",
                            target_url=fixed_url,
                            headers={},
                        )
                        probes.append(vp)
            finally:
                self._fixture.release_correlation(corr_id)

            rec_ok = len(probes) == 2 and all(p.get("outcome") == "SUCCESS" for p in probes)
            rec_exec = await self._store.save_recovery_execution(
                workspace_id,
                {
                    "id": str(uuid.uuid4()),
                    "incident_id": incident_id,
                    "idempotency_key": f"start-auto-{run_id}-{uuid.uuid4().hex[:6]}",
                    "action_id": "CONTROLLED_FIXTURE_RECOVERY",
                    "target_resource_id": fixed_url,
                    "mode": "SIMULATED",
                    "status": "RECOVERED" if rec_ok else "FAILED",
                    "pre_snapshot": {"scenario": run.get("scenario"), "stats": stats},
                    "post_snapshot": {"verification_probes": [{"status_code": p.get("status_code"), "latency_ms": p.get("latency_ms")} for p in probes]},
                    "execution_result": {"controlled_test": True, "verified_passes": sum(1 for p in probes if p.get("outcome") == "SUCCESS")},
                    "started_at": rec_started,
                    "completed_at": datetime.now(timezone.utc),
                },
            )
            ver_summary = f"Controlled fixture restored to HTTP 200 ({sum(1 for p in probes if p.get('outcome') == 'SUCCESS')}/2 independent passes)."
            ver_res = await self._store.save_verification_result(
                {
                    "recovery_execution_id": rec_exec["id"],
                    "incident_id": incident_id,
                    "status": "PASSED" if rec_ok else "FAILED",
                    "consecutive_passes": sum(1 for p in probes if p.get("outcome") == "SUCCESS"),
                    "required_passes": 2,
                    "before_telemetry": {"avg_latency_ms": stats.get("avg_latency_ms"), "failed_requests": stats.get("requests_failed")},
                    "after_telemetry": {"probes": probes},
                    "checks": [ver_summary],
                    "failed_checks": [] if rec_ok else [ver_summary],
                }
            )
            if rec_ok:
                lr_coro = self._store.save_learning_record(
                    workspace_id,
                    {
                        "incident_id": incident_id,
                        "incident_type": analysis.incident_type.value,
                        "confirmed_root_cause": (
                            analysis.hypothesis_output.hypotheses[0].root_cause_statement
                            if (analysis.hypothesis_output and analysis.hypothesis_output.hypotheses)
                            else str(run.get("scenario"))
                        ),
                        "effective_action_id": "CONTROLLED_FIXTURE_RECOVERY",
                        "recovery_effective": True,
                        "operator_feedback": ver_summary,
                        "submitted_by": user.email,
                    },
                )
                _, lr = await asyncio.gather(
                    self._store.update_incident_lifecycle(
                        incident_id,
                        lifecycle_status="RESOLVED",
                        resolution_summary=ver_summary,
                    ),
                    lr_coro,
                )
            else:
                lr = None
            timeline.append(
                {
                    "timestamp": _utcnow_iso(),
                    "stage": "start_automation_verified",
                    "status": "VERIFIED" if rec_ok else "FAILED",
                    "summary": ver_summary,
                }
            )
            await asyncio.gather(
                self._store.update_trigger_run(
                    run_id,
                    {
                        "recovery_execution_id": rec_exec["id"],
                        "verification_result_id": ver_res["id"],
                        "timeline": timeline,
                    },
                ),
                self._store.append_audit_log(
                    workspace_id,
                    {
                        "actor": user.email,
                        "actor_role": user.role.value,
                        "action": "START_AUTOMATION_CONTROLLED_COMPLETED",
                        "target_type": "incident",
                        "target_id": incident_id,
                        "outcome": "RESOLVED" if rec_ok else "FAILED",
                        "incident_id": incident_id,
                        "details": {"run_id": run_id, "recovery_execution_id": rec_exec["id"], "verification_id": ver_res["id"]},
                    },
                ),
                self._store.create_notification(
                    workspace_id,
                    {
                        "incident_id": incident_id,
                        "category": "RECOVERY_SUCCEEDED" if rec_ok else "RECOVERY_FAILED",
                        "severity": "INFO" if rec_ok else "CRITICAL",
                        "title": f"Start Automation {'Verified' if rec_ok else 'Failed'}: {run.get('scenario')}",
                        "message": ver_summary,
                    },
                ),
            )
            await self._bus.publish("incident.resolved", {"incident_id": incident_id, "run_id": run_id})
            return {
                "run_id": run_id,
                "incident_id": incident_id,
                "incident_status": "RESOLVED" if rec_ok else "ESCALATED",
                "recovery_execution": rec_exec,
                "verification_result": ver_res,
                "learning_record": lr,
                "agent_stages": stages,
                "timeline": timeline,
            }

        assert self._autonomous_engine is not None
        res = await self._autonomous_engine.ai_resolve_incident(
            workspace_id=workspace_id,
            incident_id=incident_id,
            actor=user.email,
            sf_session_cookie=sf_session_cookie,
        )
        return {**res, "run_id": run_id, "agent_stages": stages, "timeline": timeline}
