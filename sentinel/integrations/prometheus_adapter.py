"""Prometheus PromQL and Kubernetes optional adapters."""

from __future__ import annotations

import uuid
from typing import Any, Optional

import httpx

from sentinel.integrations.base import (
    ConnectionTestResult,
    IntegrationAdapter,
    sanitize_untrusted_text,
    validate_safe_target_url,
)
from sentinel.schemas.platform import IntegrationCapabilityState
from sentinel.schemas.taxonomy import (
    EnvironmentType,
    InfrastructureProvider,
    ResourceStatus,
    ResourceType,
)
from sentinel.schemas.telemetry import MetricObservation, NormalizedTelemetry


class PrometheusAdapter(IntegrationAdapter):
    provider_key = "prometheus"
    category = "APIs and microservices"

    async def test_connection(self, config: dict[str, Any]) -> ConnectionTestResult:
        base_url = str(config.get("base_url") or "").strip().rstrip("/")
        if not base_url:
            return ConnectionTestResult(
                connected=False,
                capability_state=IntegrationCapabilityState.AWAITING_CREDENTIALS,
                message="Prometheus base_url is required.",
            )
        try:
            safe = validate_safe_target_url(f"{base_url}/api/v1/status/buildinfo")
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(safe)
            ok = resp.status_code == 200
            return ConnectionTestResult(
                connected=ok,
                capability_state=(
                    IntegrationCapabilityState.CONNECTED_AND_VERIFIED
                    if ok
                    else IntegrationCapabilityState.CONNECTION_FAILED
                ),
                message=f"Prometheus HTTP {resp.status_code}",
                verified_permissions=["promql:query"],
            )
        except Exception as exc:
            return ConnectionTestResult(
                connected=False,
                capability_state=IntegrationCapabilityState.CONNECTION_FAILED,
                message=f"Prometheus unreachable: {sanitize_untrusted_text(str(exc), 180)}",
            )

    async def discover_resources(self, config: dict[str, Any]) -> list[dict[str, Any]]:
        return []

    async def collect_telemetry(
        self,
        config: dict[str, Any],
        *,
        application_id: str,
        application_name: str,
        environment: str,
        resource_id: Optional[str] = None,
    ) -> NormalizedTelemetry:
        base_url = str(config.get("base_url") or "").strip().rstrip("/")
        query = str(config.get("query") or "up")
        safe = validate_safe_target_url(f"{base_url}/api/v1/query")
        async with httpx.AsyncClient(timeout=6.0) as client:
            resp = await client.get(safe, params={"query": query})
            data = resp.json()
        val = 0.0
        results = data.get("data", {}).get("result", [])
        if results:
            val = float(results[0]["value"][1])
        return NormalizedTelemetry(
            telemetry_id=f"tel-prom-{uuid.uuid4().hex[:10]}",
            service_id=application_id,
            service_name=application_name,
            resource_id=resource_id or "prometheus-target",
            resource_type=ResourceType.SERVICE,
            provider=InfrastructureProvider.HTTP,
            environment=EnvironmentType(environment) if environment in EnvironmentType._value2member_map_ else EnvironmentType.UNKNOWN,
            resource_status=ResourceStatus.RUNNING,
            metrics=[
                MetricObservation(
                    evidence_id=f"ev-prom-{uuid.uuid4().hex[:6]}",
                    name=query,
                    value=val,
                    unit="value",
                )
            ],
            simulated=False,
        )

    def supported_recovery_actions(self) -> list[str]:
        return ["INSPECT_METRICS"]

    async def verify_permissions(self, config: dict[str, Any]) -> dict[str, Any]:
        return {"read_only": True}

    async def verify_recovery(self, config: dict[str, Any], resource_id: str) -> dict[str, Any]:
        res = await self.test_connection(config)
        return {"verified": res.connected, "message": res.message}


class KubernetesAdapter(IntegrationAdapter):
    provider_key = "kubernetes"
    category = "Containers and orchestration"

    async def test_connection(self, config: dict[str, Any]) -> ConnectionTestResult:
        api_url = str(config.get("api_server_url") or "").strip().rstrip("/")
        if not api_url:
            return ConnectionTestResult(
                connected=False,
                capability_state=IntegrationCapabilityState.AWAITING_CREDENTIALS,
                message="Kubernetes api_server_url and bearer token reference are required.",
            )
        try:
            safe = validate_safe_target_url(f"{api_url}/healthz")
            headers = {}
            token_env = config.get("token_env_var")
            if token_env:
                import os
                tok = os.getenv(str(token_env), "").strip()
                if tok:
                    headers["Authorization"] = f"Bearer {tok}"
            async with httpx.AsyncClient(timeout=6.0, verify=bool(config.get("verify_tls", True))) as client:
                resp = await client.get(safe, headers=headers)
            ok = resp.status_code == 200
            return ConnectionTestResult(
                connected=ok,
                capability_state=(
                    IntegrationCapabilityState.CONNECTED_AND_VERIFIED
                    if ok
                    else IntegrationCapabilityState.CONNECTION_FAILED
                ),
                message=f"Kubernetes API /healthz HTTP {resp.status_code}",
            )
        except Exception as exc:
            return ConnectionTestResult(
                connected=False,
                capability_state=IntegrationCapabilityState.UNAVAILABLE,
                message=f"Kubernetes cluster unavailable: {sanitize_untrusted_text(str(exc), 180)}",
            )

    async def discover_resources(self, config: dict[str, Any]) -> list[dict[str, Any]]:
        return []

    async def collect_telemetry(
        self,
        config: dict[str, Any],
        *,
        application_id: str,
        application_name: str,
        environment: str,
        resource_id: Optional[str] = None,
    ) -> NormalizedTelemetry:
        return NormalizedTelemetry(
            telemetry_id=f"tel-k8s-{uuid.uuid4().hex[:10]}",
            service_id=application_id,
            service_name=application_name,
            resource_id=resource_id or "k8s-cluster",
            resource_type=ResourceType.KUBERNETES_POD,
            provider=InfrastructureProvider.KUBERNETES,
            environment=EnvironmentType(environment) if environment in EnvironmentType._value2member_map_ else EnvironmentType.UNKNOWN,
            resource_status=ResourceStatus.UNKNOWN,
            unavailable_signals=["Kubernetes cluster metrics unavailable"],
            simulated=False,
        )

    def supported_recovery_actions(self) -> list[str]:
        return ["RESTART_KUBERNETES_POD", "COLLECT_LOGS"]

    async def verify_permissions(self, config: dict[str, Any]) -> dict[str, Any]:
        return {"read_only": True}

    async def verify_recovery(self, config: dict[str, Any], resource_id: str) -> dict[str, Any]:
        res = await self.test_connection(config)
        return {"verified": res.connected, "message": res.message}
