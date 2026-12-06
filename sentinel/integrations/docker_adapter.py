"""Docker Engine adapter supporting local daemon and authorized remote EC2 via AWS SSM."""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from typing import Any, Optional

import boto3
import docker

from sentinel.integrations.base import (
    ConnectionTestResult,
    IntegrationAdapter,
    sanitize_untrusted_text,
)
from sentinel.schemas.platform import IntegrationCapabilityState
from sentinel.schemas.taxonomy import (
    EnvironmentType,
    InfrastructureProvider,
    ResourceStatus,
    ResourceType,
)
from sentinel.schemas.telemetry import (
    LogObservation,
    MetricObservation,
    NormalizedTelemetry,
)

_SAFE_CONTAINER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def _parse_pct(raw: Any) -> Optional[float]:
    if raw is None:
        return None
    s = str(raw).strip().rstrip("%")
    try:
        return round(float(s), 2)
    except ValueError:
        return None


class DockerAdapter(IntegrationAdapter):
    provider_key = "docker"
    category = "Containers and orchestration"

    @staticmethod
    def _is_ssm_mode(config: dict[str, Any]) -> bool:
        return (
            str(config.get("mode") or "").strip().lower() == "aws_ssm"
            or bool(str(config.get("instance_id") or "").strip())
        )

    def _build_ssm_client(self, config: dict[str, Any]):
        import os
        from sentinel.integrations.aws_adapter import AwsMultiServiceAdapter

        aws_helper = AwsMultiServiceAdapter()
        region = str(config.get("region") or os.getenv("SENTINEL_AWS_REGION") or "ap-south-1").strip()
        session = aws_helper._build_session({**config, "region": region})
        return session.client("ssm", region_name=region)

    def _collect_via_restricted_ssm(self, config: dict[str, Any], instance_id: str) -> dict[str, Any]:
        from sentinel.integrations.aws_adapter import AwsMultiServiceAdapter
        from sentinel.integrations.ssm_diagnostics import execute_restricted_ssm_diagnostics_sync

        if not instance_id:
            raise ValueError("EC2 instance_id is required for AWS SSM remote Docker monitoring.")
        aws_helper = AwsMultiServiceAdapter()
        region = str(config.get("region") or "ap-south-1").strip()
        session = aws_helper._build_session({**config, "region": region})
        return execute_restricted_ssm_diagnostics_sync(session, instance_id=instance_id, region=region)

    def _get_client(self, config: dict[str, Any]) -> docker.DockerClient:
        base_url = str(config.get("base_url") or "").strip()
        if base_url:
            raise ValueError(
                "Unauthenticated TCP Docker socket (base_url) is disabled for security; "
                "use mode='aws_ssm' with IAM/SSM or local Docker daemon."
            )
        return docker.from_env(timeout=6)

    async def test_connection(self, config: dict[str, Any]) -> ConnectionTestResult:
        if self._is_ssm_mode(config):
            instance_id = str(config.get("instance_id") or "").strip()
            if not instance_id:
                return ConnectionTestResult(
                    connected=False,
                    capability_state=IntegrationCapabilityState.AWAITING_CREDENTIALS,
                    message="Remote Docker monitoring requires EC2 instance_id, region, and IAM/SSM role configuration.",
                )

            def _op_ssm() -> ConnectionTestResult:
                diag = self._collect_via_restricted_ssm(config, instance_id)
                if not diag.get("ok"):
                    return ConnectionTestResult(
                        connected=False,
                        capability_state=IntegrationCapabilityState.AWAITING_CREDENTIALS
                        if diag.get("status") == "AccessDenied"
                        else IntegrationCapabilityState.CONNECTION_FAILED,
                        message=f"Restricted SSM diagnostics ({diag.get('status')}): {diag.get('error_message')}",
                    )
                ctrs = (diag.get("parsed") or {}).get("containers") or []
                return ConnectionTestResult(
                    connected=True,
                    capability_state=IntegrationCapabilityState.CONNECTED_AND_VERIFIED,
                    message=(
                        f"Remote Docker via restricted SentinelReadOnlyDiagnostics verified on {instance_id} "
                        f"({len(ctrs)} container(s) discovered)."
                    ),
                    verified_permissions=[
                        "ssm:SendCommand:SentinelReadOnlyDiagnostics",
                        "ssm:GetCommandInvocation",
                        "docker:ps",
                        "docker:stats",
                    ],
                    discovered_count=len(ctrs),
                    details={
                        "instance_id": instance_id,
                        "ssm_command_id": diag.get("ssm_command_id"),
                        "execution_elapsed_ms": diag.get("execution_elapsed_ms"),
                        "container_count": len(ctrs),
                        "containers": [c.get("name") for c in ctrs],
                    },
                )

            try:
                return await asyncio.to_thread(_op_ssm)
            except Exception as exc:
                return ConnectionTestResult(
                    connected=False,
                    capability_state=IntegrationCapabilityState.AWAITING_CREDENTIALS,
                    message=f"Remote AWS SSM Docker unavailable for {instance_id}: {sanitize_untrusted_text(str(exc), 200)}",
                )

        def _op() -> ConnectionTestResult:
            client = self._get_client(config)
            client.ping()
            containers = client.containers.list(all=True)
            return ConnectionTestResult(
                connected=True,
                capability_state=IntegrationCapabilityState.CONNECTED_AND_VERIFIED,
                message=f"Local Docker daemon reachable ({len(containers)} container(s)).",
                verified_permissions=["docker:ping", "docker:containers_list", "docker:logs"],
                discovered_count=len(containers),
                details={"container_count": len(containers)},
            )

        try:
            return await asyncio.to_thread(_op)
        except Exception as exc:
            return ConnectionTestResult(
                connected=False,
                capability_state=IntegrationCapabilityState.UNAVAILABLE,
                message=f"Docker daemon unavailable: {sanitize_untrusted_text(str(exc), 180)}",
            )

    async def discover_resources(self, config: dict[str, Any]) -> list[dict[str, Any]]:
        if self._is_ssm_mode(config):
            def _op_ssm() -> list[dict[str, Any]]:
                from sentinel.integrations.ssm_diagnostics import build_ssm_normalized_telemetry

                instance_id = str(config.get("instance_id") or "").strip()
                region = str(config.get("region") or "ap-south-1")
                diag = self._collect_via_restricted_ssm(config, instance_id)
                if not diag.get("ok"):
                    return []
                norm = build_ssm_normalized_telemetry(
                    diag,
                    instance_id=instance_id,
                    region=region,
                    application_id=str(config.get("application_id") or ""),
                    application_name="Docker",
                    environment=str(config.get("environment") or "TESTING"),
                )
                return norm["discovered_resources"]

            try:
                return await asyncio.to_thread(_op_ssm)
            except Exception:
                return []

        def _op() -> list[dict[str, Any]]:
            client = self._get_client(config)
            items = []
            for c in client.containers.list(all=True):
                st = str(c.status or "unknown").upper()
                mapped = (
                    ResourceStatus.RUNNING.value
                    if st == "RUNNING"
                    else (ResourceStatus.EXITED.value if st == "EXITED" else ResourceStatus.UNKNOWN.value)
                )
                items.append(
                    {
                        "external_resource_id": c.name,
                        "name": c.name,
                        "resource_type": ResourceType.DOCKER_CONTAINER.value,
                        "provider": InfrastructureProvider.DOCKER.value,
                        "region": "host",
                        "environment": config.get("environment", "STAGING"),
                        "health_status": mapped,
                        "monitoring_status": "HEALTHY" if st == "RUNNING" else "CRITICAL",
                        "permissions_verified": True,
                        "metadata": {"short_id": c.short_id, "image": c.image.tags[:1] if c.image else []},
                    }
                )
            return items

        try:
            return await asyncio.to_thread(_op)
        except Exception:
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
        target = str(resource_id or config.get("container_name") or "").strip()

        if self._is_ssm_mode(config):
            if target and not _SAFE_CONTAINER_NAME_RE.match(target):
                raise ValueError("Invalid container name characters.")

            def _op_ssm() -> NormalizedTelemetry:
                from sentinel.integrations.ssm_diagnostics import build_ssm_normalized_telemetry

                instance_id = str(config.get("instance_id") or "").strip()
                region = str(config.get("region") or "ap-south-1")
                diag = self._collect_via_restricted_ssm(config, instance_id)
                norm = build_ssm_normalized_telemetry(
                    diag,
                    instance_id=instance_id,
                    region=region,
                    application_id=application_id,
                    application_name=application_name,
                    environment=environment,
                )
                ctrs = norm["container_telemetries"]
                if target:
                    matched = next((t for t in ctrs if t.resource_id == target), None)
                    if matched is not None:
                        return matched
                return ctrs[0] if ctrs else norm["host_telemetry"]

            return await asyncio.to_thread(_op_ssm)

        def _op() -> NormalizedTelemetry:
            client = self._get_client(config)
            c = client.containers.get(target)
            st = str(c.status or "unknown").upper()
            attrs = getattr(c, "attrs", {}) or {}
            restart_count = int(attrs.get("RestartCount") or 0)
            exit_code = int((attrs.get("State") or {}).get("ExitCode") or 0)
            mapped = (
                ResourceStatus.RUNNING
                if st == "RUNNING"
                else (ResourceStatus.EXITED if st == "EXITED" else ResourceStatus.DEGRADED)
            )
            raw_logs = c.logs(tail=20).decode("utf-8", errors="replace")
            return NormalizedTelemetry(
                telemetry_id=f"tel-dock-{uuid.uuid4().hex[:10]}",
                service_id=application_id,
                service_name=application_name,
                resource_id=c.name,
                resource_type=ResourceType.DOCKER_CONTAINER,
                provider=InfrastructureProvider.DOCKER,
                environment=EnvironmentType(environment) if environment in EnvironmentType._value2member_map_ else EnvironmentType.UNKNOWN,
                resource_status=mapped,
                metrics=[
                    MetricObservation(
                        evidence_id=f"ev-dock-rc-{uuid.uuid4().hex[:6]}",
                        name="container_restart_count",
                        value=float(restart_count),
                        unit="count",
                        threshold=5.0,
                    ),
                    MetricObservation(
                        evidence_id=f"ev-dock-exit-{uuid.uuid4().hex[:6]}",
                        name="container_exit_code",
                        value=float(exit_code),
                        unit="code",
                    ),
                ],
                logs=[
                    LogObservation(
                        evidence_id=f"ev-dock-log-{uuid.uuid4().hex[:6]}",
                        level="ERROR" if mapped != ResourceStatus.RUNNING else "INFO",
                        source=f"docker/{c.name}",
                        message=sanitize_untrusted_text(raw_logs or "No logs captured", 500),
                    )
                ],
                simulated=False,
            )

        return await asyncio.to_thread(_op)

    def supported_recovery_actions(self) -> list[str]:
        return ["COLLECT_DIAGNOSTICS", "INSPECT_METRICS"]

    async def verify_permissions(self, config: dict[str, Any]) -> dict[str, Any]:
        res = await self.test_connection(config)
        return {"connected": res.connected, "permissions": res.verified_permissions}

    async def verify_recovery(self, config: dict[str, Any], resource_id: str) -> dict[str, Any]:
        if self._is_ssm_mode(config):
            if not _SAFE_CONTAINER_NAME_RE.match(resource_id):
                return {"verified": False, "error": "Invalid container name"}

            def _op_ssm() -> dict[str, Any]:
                instance_id = str(config.get("instance_id") or "").strip()
                diag = self._collect_via_restricted_ssm(config, instance_id)
                if not diag.get("ok"):
                    return {"verified": False, "error": diag.get("error_message"), "resource_id": resource_id}
                ctrs = (diag.get("parsed") or {}).get("containers") or []
                match = next((c for c in ctrs if c.get("name") == resource_id or c.get("container_id") == resource_id), None)
                if not match:
                    return {"verified": False, "container_status": "NOT_FOUND", "resource_id": resource_id}
                ok = str(match.get("state")).lower() == "running" and match.get("health_status") != "unhealthy"
                return {
                    "verified": ok,
                    "container_status": match.get("state"),
                    "health_status": match.get("health_status"),
                    "ssm_command_id": diag.get("ssm_command_id"),
                    "resource_id": resource_id,
                }

            return await asyncio.to_thread(_op_ssm)

        def _op() -> dict[str, Any]:
            client = self._get_client(config)
            c = client.containers.get(resource_id)
            c.reload()
            ok = str(c.status).lower() == "running"
            return {"verified": ok, "container_status": c.status, "resource_id": resource_id}

        return await asyncio.to_thread(_op)

    async def execute_restricted_recovery(
        self,
        config: dict[str, Any],
        *,
        container_name: str,
        instance_id: str,
        document_name: str,
        recovery_action: str = "restart",
    ) -> dict[str, Any]:
        """Execute an explicitly approved restricted SSM Docker recovery command (never AWS-RunShellScript)."""
        import os

        if not _SAFE_CONTAINER_NAME_RE.match(container_name):
            raise ValueError(f"Unsafe container name rejected: {container_name!r}")
        protected = {"trivora-edge-1", "trivora-api-1", "trivora-web-1"}
        if container_name in protected and os.getenv("SENTINEL_ALLOW_PROTECTED_RECOVERY", "false").lower() != "true":
            raise PermissionError(f"Protected core container '{container_name}' cannot be restarted via SSM.")
        if recovery_action not in {"restart", "start"}:
            raise ValueError(f"Unsupported recovery action: {recovery_action!r}")
        approved_env = [
            c.strip()
            for c in os.getenv("SENTINEL_APPROVED_RECOVERY_CONTAINERS", "").split(",")
            if c.strip()
        ]
        if approved_env and container_name not in approved_env:
            raise PermissionError(
                f"Container '{container_name}' is not in SENTINEL_APPROVED_RECOVERY_CONTAINERS ({approved_env})."
            )
        if not document_name or document_name in {"SentinelReadOnlyDiagnostics", "AWS-RunShellScript"}:
            raise PermissionError(f"Unauthorized SSM recovery document: {document_name!r}")

        def _op() -> dict[str, Any]:
            ssm = self._build_ssm_client(config)
            resp = ssm.send_command(
                InstanceIds=[instance_id],
                DocumentName=document_name,
                Parameters={
                    "ContainerName": [container_name],
                    "RecoveryAction": [recovery_action],
                },
                TimeoutSeconds=45,
                Comment=f"SENTINEL restricted container {recovery_action} for {container_name}",
            )
            cmd_id = str(resp["Command"]["CommandId"])
            deadline = time.monotonic() + 35.0
            last_inv: dict[str, Any] = {}
            while time.monotonic() < deadline:
                time.sleep(1.5)
                try:
                    last_inv = ssm.get_command_invocation(CommandId=cmd_id, InstanceId=instance_id)
                    st = str(last_inv.get("Status") or "")
                    if st in {"Success", "Failed", "Cancelled", "TimedOut", "DeliveryTimedOut", "ExecutionTimedOut"}:
                        break
                except ssm.exceptions.InvocationDoesNotExist:
                    continue
            st = str(last_inv.get("Status") or "Error")
            return {
                "transport": "aws_ssm_restricted",
                "document_name": document_name,
                "ssm_command_id": cmd_id,
                "instance_id": instance_id,
                "container_name": container_name,
                "recovery_action": recovery_action,
                "status": st,
                "response_code": last_inv.get("ResponseCode"),
                "stdout": sanitize_untrusted_text(str(last_inv.get("StandardOutputContent") or ""), 400),
                "stderr": sanitize_untrusted_text(str(last_inv.get("StandardErrorContent") or ""), 300),
            }

        return await asyncio.to_thread(_op)

    async def execute_controlled_fault_injection(
        self,
        config: dict[str, Any],
        *,
        container_name: str,
        instance_id: str,
        document_name: str = "SentinelControlledFaultInjection",
    ) -> dict[str, Any]:
        """Execute strictly scoped SentinelControlledFaultInjection (stop-only on approved disposable worker)."""
        import os

        if os.getenv("SENTINEL_FAULT_INJECTION_ENABLED", "false").lower() != "true":
            raise PermissionError("Controlled live fault injection is disabled (SENTINEL_FAULT_INJECTION_ENABLED!=true).")
        if container_name != "sentinel-validation-worker":
            raise PermissionError(f"Controlled fault injection restricted strictly to 'sentinel-validation-worker', got {container_name!r}.")
        if document_name != "SentinelControlledFaultInjection":
            raise PermissionError(f"Unauthorized fault-injection document rejected: {document_name!r}")

        fi_profile = os.getenv("SENTINEL_FAULT_INJECTION_AWS_PROFILE", "").strip()
        eff_cfg = {**config, **({"profile_name": fi_profile} if fi_profile else {})}

        def _op() -> dict[str, Any]:
            ssm = self._build_ssm_client(eff_cfg)
            resp = ssm.send_command(
                InstanceIds=[instance_id],
                DocumentName=document_name,
                Parameters={
                    "ContainerName": [container_name],
                    "FaultAction": ["stop"],
                },
                TimeoutSeconds=30,
                Comment=f"SENTINEL authorized controlled stop test on disposable container {container_name}",
            )
            cmd_id = str(resp["Command"]["CommandId"])
            deadline = time.monotonic() + 30.0
            last_inv: dict[str, Any] = {}
            while time.monotonic() < deadline:
                time.sleep(1.5)
                try:
                    last_inv = ssm.get_command_invocation(CommandId=cmd_id, InstanceId=instance_id)
                    st = str(last_inv.get("Status") or "")
                    if st in {"Success", "Failed", "Cancelled", "TimedOut", "DeliveryTimedOut", "ExecutionTimedOut"}:
                        break
                except ssm.exceptions.InvocationDoesNotExist:
                    continue
            st = str(last_inv.get("Status") or "Error")
            return {
                "transport": "aws_ssm_fault_injection",
                "document_name": document_name,
                "ssm_command_id": cmd_id,
                "instance_id": instance_id,
                "container_name": container_name,
                "fault_action": "stop",
                "status": st,
                "response_code": last_inv.get("ResponseCode"),
                "stdout": sanitize_untrusted_text(str(last_inv.get("StandardOutputContent") or ""), 400),
                "stderr": sanitize_untrusted_text(str(last_inv.get("StandardErrorContent") or ""), 300),
            }

        return await asyncio.to_thread(_op)
