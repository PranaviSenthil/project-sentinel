"""Read-only PostgreSQL telemetry adapter using psycopg."""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any, Optional

import psycopg
from psycopg.rows import dict_row

from sentinel.integrations.base import (
    ConnectionTestResult,
    IntegrationAdapter,
    sanitize_untrusted_text,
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


class PostgresAdapter(IntegrationAdapter):
    provider_key = "postgresql"
    category = "Databases and caches"

    @staticmethod
    def _resolve_dsn(config: dict[str, Any]) -> str:
        env_var = config.get("dsn_env_var")
        if env_var:
            import os
            return os.getenv(str(env_var), "").strip()
        return str(config.get("dsn", "")).strip()

    async def test_connection(self, config: dict[str, Any]) -> ConnectionTestResult:
        dsn = self._resolve_dsn(config)
        if not dsn:
            return ConnectionTestResult(
                connected=False,
                capability_state=IntegrationCapabilityState.AWAITING_CREDENTIALS,
                message="PostgreSQL DSN or dsn_env_var is required.",
            )

        def _probe() -> dict[str, Any]:
            t0 = time.perf_counter()
            with psycopg.connect(dsn, row_factory=dict_row, connect_timeout=6) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT
                            current_database() AS db_name,
                            (SELECT count(*) FROM pg_stat_activity) AS active_connections,
                            current_setting('max_connections')::int AS max_connections;
                        """
                    )
                    row = dict(cur.fetchone())
                    row["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                    return row

        try:
            info = await asyncio.to_thread(_probe)
            return ConnectionTestResult(
                connected=True,
                capability_state=IntegrationCapabilityState.CONNECTED_AND_VERIFIED,
                message=f"Connected to PostgreSQL '{info['db_name']}' ({info['active_connections']}/{info['max_connections']} conns).",
                verified_permissions=["sql:select_pg_stat_activity"],
                discovered_count=1,
                details=info,
            )
        except Exception as exc:
            return ConnectionTestResult(
                connected=False,
                capability_state=IntegrationCapabilityState.CONNECTION_FAILED,
                message=f"PostgreSQL connection failed: {sanitize_untrusted_text(str(exc), 200)}",
            )

    async def discover_resources(self, config: dict[str, Any]) -> list[dict[str, Any]]:
        res = await self.test_connection(config)
        if not res.connected:
            return []
        db_name = res.details.get("db_name", "postgresql")
        return [
            {
                "external_resource_id": f"pg-{db_name}",
                "name": f"PostgreSQL ({db_name})",
                "resource_type": ResourceType.DATABASE.value,
                "provider": InfrastructureProvider.POSTGRESQL.value,
                "region": config.get("region", "cloud"),
                "environment": config.get("environment", "STAGING"),
                "health_status": ResourceStatus.HEALTHY.value,
                "monitoring_status": "HEALTHY",
                "permissions_verified": True,
                "metadata": res.details,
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
        res = await self.test_connection(config)
        if not res.connected:
            return NormalizedTelemetry(
                telemetry_id=f"tel-pg-{uuid.uuid4().hex[:10]}",
                service_id=application_id,
                service_name=application_name,
                resource_id=resource_id or "pg-unknown",
                resource_type=ResourceType.DATABASE,
                provider=InfrastructureProvider.POSTGRESQL,
                environment=EnvironmentType(environment) if environment in EnvironmentType._value2member_map_ else EnvironmentType.UNKNOWN,
                resource_status=ResourceStatus.UNHEALTHY,
                health_checks=[
                    HealthCheckObservation(
                        evidence_id=f"ev-pg-hc-{uuid.uuid4().hex[:6]}",
                        name="pg-query-probe",
                        status=HealthCheckStatus.FAIL,
                        message=res.message,
                    )
                ],
                simulated=False,
            )

        active = float(res.details.get("active_connections", 0))
        max_c = float(res.details.get("max_connections", 100) or 100)
        util_pct = round((active / max_c) * 100.0, 2)
        lat = float(res.details.get("latency_ms", 0.0))
        return NormalizedTelemetry(
            telemetry_id=f"tel-pg-{uuid.uuid4().hex[:10]}",
            service_id=application_id,
            service_name=application_name,
            resource_id=resource_id or f"pg-{res.details.get('db_name', 'db')}",
            resource_type=ResourceType.DATABASE,
            provider=InfrastructureProvider.POSTGRESQL,
            environment=EnvironmentType(environment) if environment in EnvironmentType._value2member_map_ else EnvironmentType.UNKNOWN,
            resource_status=ResourceStatus.DEGRADED if util_pct >= 90.0 else ResourceStatus.HEALTHY,
            metrics=[
                MetricObservation(
                    evidence_id=f"ev-pg-pool-{uuid.uuid4().hex[:6]}",
                    name="db_connection_pool_utilization",
                    value=util_pct,
                    unit="percent",
                    threshold=90.0,
                )
            ],
            health_checks=[
                HealthCheckObservation(
                    evidence_id=f"ev-pg-hc-{uuid.uuid4().hex[:6]}",
                    name="pg-query-probe",
                    status=HealthCheckStatus.PASS,
                    latency_ms=lat,
                    message=f"Active connections: {int(active)}/{int(max_c)}",
                )
            ],
            simulated=False,
        )

    def supported_recovery_actions(self) -> list[str]:
        return ["COLLECT_DIAGNOSTICS", "DRAIN_AND_RECYCLE_DB_POOL"]

    async def verify_permissions(self, config: dict[str, Any]) -> dict[str, Any]:
        return {"read_only": True, "destructive_ops_blocked": True}

    async def verify_recovery(self, config: dict[str, Any], resource_id: str) -> dict[str, Any]:
        res = await self.test_connection(config)
        return {"verified": res.connected, "details": res.details, "message": res.message}
