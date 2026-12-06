"""Independent Post-Recovery Verification Engine."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Optional

import httpx

from sentinel.database.repositories import PlatformStore
from sentinel.integrations import get_adapter
from sentinel.schemas.platform import VerificationStatus


class RecoveryVerificationEngine:
    """Independently verifies post-recovery health using fresh telemetry probes."""

    def __init__(self, store: PlatformStore) -> None:
        self._store = store

    async def verify_execution(
        self,
        *,
        workspace_id: str,
        recovery_execution: dict[str, Any],
        required_passes: int = 2,
        integration_config: Optional[dict[str, Any]] = None,
        provider_key: Optional[str] = None,
    ) -> dict[str, Any]:
        mode = recovery_execution.get("mode", "DRY_RUN")
        target = recovery_execution["target_resource_id"]
        pre_snapshot = recovery_execution.get("pre_snapshot", {})
        checks: list[dict[str, Any]] = []
        failed_checks: list[str] = []
        after_telemetry: dict[str, Any] = {}

        if mode in {"DRY_RUN", "SIMULATED"}:
            checks = [
                {
                    "check": "pre_and_post_contract_check",
                    "passed": True,
                    "detail": f"Simulated/Dry-Run verification completed for {target} (no live infra mutated).",
                }
            ]
            status = VerificationStatus.PASSED.value
            consecutive = required_passes
        else:
            adapter = get_adapter(provider_key or "") if provider_key else None
            if adapter is None:
                status = VerificationStatus.INCONCLUSIVE.value
                consecutive = 0
                failed_checks.append("No verified live integration adapter configured for post-recovery verification.")
            else:
                consecutive = 0
                health_endpoint = str((integration_config or {}).get("health_endpoint") or "").strip()
                for idx in range(required_passes):
                    if idx > 0:
                        await asyncio.sleep(1.5)
                    probe = await adapter.verify_recovery(integration_config or {}, target)
                    ok = bool(probe.get("verified"))
                    http_check: Optional[dict[str, Any]] = None
                    if ok and health_endpoint.startswith(("http://", "https://")):
                        try:
                            async with httpx.AsyncClient(timeout=6.0, follow_redirects=True) as client:
                                resp = await client.get(health_endpoint)
                            http_ok = resp.status_code < 400
                            http_check = {
                                "health_endpoint": health_endpoint,
                                "status_code": resp.status_code,
                                "ok": http_ok,
                            }
                            if not http_ok:
                                ok = False
                        except Exception as exc:
                            http_check = {
                                "health_endpoint": health_endpoint,
                                "ok": False,
                                "error": str(exc)[:180],
                            }
                            ok = False
                    checks.append(
                        {
                            "probe_index": idx + 1,
                            "passed": ok,
                            "verified_at": datetime.now(timezone.utc).isoformat(),
                            **probe,
                            **({"http_check": http_check} if http_check else {}),
                        }
                    )
                    after_telemetry = {"adapter_probe": probe, **({"http_check": http_check} if http_check else {})}
                    if ok:
                        consecutive += 1
                    else:
                        failed_checks.append(f"Probe {idx + 1} failed: {probe}")
                        consecutive = 0
                status = (
                    VerificationStatus.PASSED.value
                    if consecutive >= required_passes
                    else VerificationStatus.FAILED.value
                )

        record = await self._store.save_verification_result(
            {
                "recovery_execution_id": recovery_execution["id"],
                "incident_id": recovery_execution["incident_id"],
                "status": status,
                "consecutive_passes": consecutive,
                "required_passes": required_passes,
                "before_telemetry": pre_snapshot,
                "after_telemetry": after_telemetry,
                "checks": checks,
                "failed_checks": failed_checks,
            }
        )
        await self._store.append_audit_log(
            workspace_id,
            {
                "actor": "sentinel-verifier",
                "actor_role": "system",
                "action": "RECOVERY_VERIFIED",
                "target_type": "recovery_execution",
                "target_id": recovery_execution["id"],
                "outcome": status,
                "incident_id": recovery_execution["incident_id"],
                "details": {"consecutive_passes": consecutive, "required_passes": required_passes},
            },
        )
        return record
