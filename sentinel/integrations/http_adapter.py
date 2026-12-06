"""Real HTTP/HTTPS endpoint monitoring adapter with SSRF validation."""

from __future__ import annotations

import time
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
    HealthCheckStatus,
    InfrastructureProvider,
    ResourceStatus,
    ResourceType,
)
from sentinel.schemas.telemetry import (
    HealthCheckObservation,
    MetricObservation,
    NormalizedTelemetry,
)


class HttpEndpointAdapter(IntegrationAdapter):
    provider_key = "http_endpoint"
    category = "Websites and web applications"

    async def test_connection(self, config: dict[str, Any]) -> ConnectionTestResult:
        url = str(config.get("health_url") or config.get("url") or "").strip()
        if not url:
            return ConnectionTestResult(
                connected=False,
                capability_state=IntegrationCapabilityState.AWAITING_CREDENTIALS,
                message="health_url is required.",
            )
        try:
            safe_url = validate_safe_target_url(url)
            t0 = time.perf_counter()
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
                resp = await client.get(safe_url)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            ok = 200 <= resp.status_code < 400
            return ConnectionTestResult(
                connected=ok,
                capability_state=(
                    IntegrationCapabilityState.CONNECTED_AND_VERIFIED
                    if ok
                    else IntegrationCapabilityState.CONNECTION_FAILED
                ),
                message=f"HTTP {resp.status_code} from {safe_url} in {latency_ms}ms",
                verified_permissions=["http:get"],
                discovered_count=1,
                details={"status_code": resp.status_code, "latency_ms": latency_ms},
            )
        except Exception as exc:
            return ConnectionTestResult(
                connected=False,
                capability_state=IntegrationCapabilityState.CONNECTION_FAILED,
                message=f"HTTP probe failed: {sanitize_untrusted_text(str(exc), 200)}",
            )

    async def discover_resources(self, config: dict[str, Any]) -> list[dict[str, Any]]:
        url = str(config.get("health_url") or config.get("url") or "").strip()
        if not url:
            return []
        return [
            {
                "external_resource_id": url,
                "name": config.get("display_name") or url,
                "resource_type": ResourceType.HTTP_ENDPOINT.value,
                "provider": InfrastructureProvider.HTTP.value,
                "region": "global",
                "environment": config.get("environment", "STAGING"),
                "health_status": ResourceStatus.UNKNOWN.value,
                "monitoring_status": "HEALTHY",
                "permissions_verified": True,
                "metadata": {"health_url": url},
            }
        ]

    async def collect_telemetry(
        self,
        config: dict[str, Any],
        *,
        application_id: str,
        application_name: str,
        environment: str,
        resource_id: Optional[str] = None,
    ) -> NormalizedTelemetry:
        url = str(config.get("health_url") or config.get("url") or resource_id or "").strip()
        safe_url = validate_safe_target_url(url)
        t0 = time.perf_counter()
        status_code: Optional[int] = None
        hc_status = HealthCheckStatus.FAIL
        res_status = ResourceStatus.UNHEALTHY
        error_kind = "none"
        msg = ""
        try:
            async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
                resp = await client.get(safe_url)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            status_code = resp.status_code
            if 200 <= resp.status_code < 400:
                hc_status = HealthCheckStatus.PASS
                res_status = ResourceStatus.RUNNING
                msg = f"HTTP {resp.status_code} OK"
            elif 400 <= resp.status_code < 500:
                hc_status = HealthCheckStatus.DEGRADED
                res_status = ResourceStatus.DEGRADED
                error_kind = "http_4xx"
                msg = f"HTTP {resp.status_code} client/auth error"
            else:
                hc_status = HealthCheckStatus.FAIL
                res_status = ResourceStatus.UNHEALTHY
                error_kind = "http_5xx"
                msg = f"HTTP {resp.status_code} server failure"
        except httpx.TimeoutException as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            error_kind = "timeout"
            msg = f"Timeout error: {sanitize_untrusted_text(str(exc), 180)}"
        except Exception as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            error_kind = "connection_error"
            msg = f"Probe error: {sanitize_untrusted_text(str(exc), 180)}"

        availability_val = 1.0 if hc_status == HealthCheckStatus.PASS else 0.0
        return NormalizedTelemetry(
            telemetry_id=f"tel-http-{uuid.uuid4().hex[:10]}",
            service_id=application_id,
            service_name=application_name,
            resource_id=safe_url,
            resource_type=ResourceType.HTTP_ENDPOINT,
            provider=InfrastructureProvider.HTTP,
            environment=EnvironmentType(environment) if environment in EnvironmentType._value2member_map_ else EnvironmentType.UNKNOWN,
            resource_status=res_status,
            resource_status_evidence_id=f"ev-http-st-{uuid.uuid4().hex[:6]}",
            metrics=[
                MetricObservation(
                    evidence_id=f"ev-http-lat-{uuid.uuid4().hex[:6]}",
                    name="http_response_latency_ms",
                    value=latency_ms,
                    unit="ms",
                    threshold=2000.0,
                ),
                MetricObservation(
                    evidence_id=f"ev-http-code-{uuid.uuid4().hex[:6]}",
                    name="http_status_code",
                    value=float(status_code or 0),
                    unit="status_code",
                ),
                MetricObservation(
                    evidence_id=f"ev-http-avail-{uuid.uuid4().hex[:6]}",
                    name="endpoint_availability",
                    value=availability_val,
                    unit="availability",
                ),
            ],
            health_checks=[
                HealthCheckObservation(
                    evidence_id=f"ev-http-hc-{uuid.uuid4().hex[:6]}",
                    name="http-health-probe",
                    status=hc_status,
                    http_status=status_code,
                    latency_ms=latency_ms,
                    message=f"{msg} (error_kind={error_kind})" if error_kind != "none" else msg,
                )
            ],
            simulated=False,
        )

    def supported_recovery_actions(self) -> list[str]:
        return ["COLLECT_DIAGNOSTICS"]

    async def verify_permissions(self, config: dict[str, Any]) -> dict[str, Any]:
        return {"read_only": True, "http_probe": True}

    async def verify_recovery(self, config: dict[str, Any], resource_id: str) -> dict[str, Any]:
        res = await self.test_connection({"health_url": resource_id, **config})
        return {"verified": res.connected, "message": res.message, "details": res.details}
