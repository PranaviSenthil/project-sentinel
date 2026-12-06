"""Real local/host system telemetry adapter using psutil."""

from __future__ import annotations

import asyncio
import socket
import uuid
from typing import Any, Optional

import psutil

from sentinel.integrations.base import ConnectionTestResult, IntegrationAdapter
from sentinel.schemas.platform import IntegrationCapabilityState
from sentinel.schemas.taxonomy import (
    EnvironmentType,
    InfrastructureProvider,
    ResourceStatus,
    ResourceType,
)
from sentinel.schemas.telemetry import MetricObservation, NormalizedTelemetry


class SystemPsutilAdapter(IntegrationAdapter):
    provider_key = "linux_host_psutil"
    category = "Local computers and servers"

    async def test_connection(self, config: dict[str, Any]) -> ConnectionTestResult:
        cpu = await asyncio.to_thread(psutil.cpu_percent, 0.1)
        mem = psutil.virtual_memory()
        return ConnectionTestResult(
            connected=True,
            capability_state=IntegrationCapabilityState.CONNECTED_AND_VERIFIED,
            message=f"Local host telemetry active on {socket.gethostname()} (CPU {cpu}%, Mem {mem.percent}%).",
            verified_permissions=["read:cpu", "read:memory", "read:disk", "read:network"],
            discovered_count=1,
            details={"hostname": socket.gethostname(), "cpu_percent": cpu, "memory_percent": mem.percent},
        )

    async def discover_resources(self, config: dict[str, Any]) -> list[dict[str, Any]]:
        host = socket.gethostname()
        return [
            {
                "external_resource_id": f"host-{host}",
                "name": host,
                "resource_type": ResourceType.INFRASTRUCTURE_RESOURCE.value,
                "provider": InfrastructureProvider.LINUX_HOST.value,
                "region": "local",
                "environment": config.get("environment", "DEVELOPMENT"),
                "health_status": ResourceStatus.RUNNING.value,
                "monitoring_status": "HEALTHY",
                "permissions_verified": True,
                "metadata": {"cpu_count": psutil.cpu_count()},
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
        cpu = await asyncio.to_thread(psutil.cpu_percent, 0.2)
        mem = psutil.virtual_memory()
        disk_path = config.get("disk_path", "/")
        try:
            disk = psutil.disk_usage(disk_path)
            disk_pct = float(disk.percent)
        except Exception:
            disk = psutil.disk_usage("C:\\")
            disk_pct = float(disk.percent)

        host = resource_id or f"host-{socket.gethostname()}"
        return NormalizedTelemetry(
            telemetry_id=f"tel-host-{uuid.uuid4().hex[:10]}",
            service_id=application_id,
            service_name=application_name,
            resource_id=host,
            resource_type=ResourceType.HOST_DISK if disk_pct >= 90.0 else ResourceType.INFRASTRUCTURE_RESOURCE,
            provider=InfrastructureProvider.LINUX_HOST,
            environment=EnvironmentType(environment) if environment in EnvironmentType._value2member_map_ else EnvironmentType.UNKNOWN,
            resource_status=ResourceStatus.DEGRADED if (cpu >= 95.0 or disk_pct >= 90.0) else ResourceStatus.RUNNING,
            resource_status_evidence_id=f"ev-host-status-{uuid.uuid4().hex[:6]}",
            metrics=[
                MetricObservation(
                    evidence_id=f"ev-host-cpu-{uuid.uuid4().hex[:6]}",
                    name="cpu_utilization",
                    value=float(cpu),
                    unit="percent",
                    threshold=85.0,
                ),
                MetricObservation(
                    evidence_id=f"ev-host-mem-{uuid.uuid4().hex[:6]}",
                    name="memory_utilization",
                    value=float(mem.percent),
                    unit="percent",
                    threshold=90.0,
                ),
                MetricObservation(
                    evidence_id=f"ev-host-disk-{uuid.uuid4().hex[:6]}",
                    name="disk_usage_percent",
                    value=disk_pct,
                    unit="percent",
                    threshold=90.0,
                ),
            ],
            simulated=False,
        )

    def supported_recovery_actions(self) -> list[str]:
        return ["COLLECT_DIAGNOSTICS", "INSPECT_METRICS"]

    async def verify_permissions(self, config: dict[str, Any]) -> dict[str, Any]:
        return {"read_only": True, "recovery_enabled": False}

    async def verify_recovery(self, config: dict[str, Any], resource_id: str) -> dict[str, Any]:
        cpu = await asyncio.to_thread(psutil.cpu_percent, 0.2)
        return {"verified": cpu < 85.0, "cpu_percent": cpu, "resource_id": resource_id}
