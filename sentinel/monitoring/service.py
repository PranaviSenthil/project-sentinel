"""Continuous background monitoring engine with exact per-app scheduling, anomaly detection, and AI trigger."""

from __future__ import annotations

import asyncio
import logging
import os
import time
import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable, Optional

from sentinel.agents.detector import evaluate_deterministic_detection_rules
from sentinel.config import SentinelSettings
from sentinel.database.repositories import PlatformStore
from sentinel.integrations import get_adapter
from sentinel.orchestration.jobs import BackgroundJobManager, RealtimeEventBus
from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.providers.adaption_provider import AdaptionProvider
from sentinel.providers.mock_provider import MockIntelligenceProvider
from sentinel.repositories.base import IncidentRepository
from sentinel.schemas.taxonomy import HealthCheckStatus, MetricAvailability
from sentinel.schemas.telemetry import (
    HistoricalObservation,
    MetricObservation,
    ResourceExecutionPolicyContext,
)

if TYPE_CHECKING:
    from sentinel.notifications.dispatcher import NotificationDispatcher
    from sentinel.orchestration.autonomous import AutonomousIncidentEngine

logger = logging.getLogger("sentinel.monitoring")


def _parse_iso_ts(value: Any) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    if isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            return dt.timestamp()
        except ValueError:
            return None
    return None


class ContinuousMonitoringService:
    """Runs independent, non-blocking per-application polling cycles with exact interval tracking."""

    def __init__(
        self,
        *,
        settings: SentinelSettings,
        store: PlatformStore,
        incident_repo: IncidentRepository,
        job_manager: BackgroundJobManager,
        bus: RealtimeEventBus,
        settings_getter: Optional[Callable[[], SentinelSettings]] = None,
        autonomous_engine: Optional["AutonomousIncidentEngine"] = None,
        notifications: Optional["NotificationDispatcher"] = None,
    ) -> None:
        self._settings = settings
        self._settings_getter = settings_getter
        self._store = store
        self._incident_repo = incident_repo
        self._job_manager = job_manager
        self._bus = bus
        self._autonomous_engine = autonomous_engine
        self._notifications = notifications
        self._task: Optional[asyncio.Task[Any]] = None
        self._running = False
        self._next_due_at: dict[str, float] = {}
        self._last_poll_wall: dict[str, str] = {}
        self._consecutive_failures: dict[str, int] = {}
        self._consecutive_passes: dict[str, int] = {}
        self._last_error: dict[str, Optional[str]] = {}
        self._recent_dedup: dict[str, float] = {}
        self._app_locks: dict[str, asyncio.Lock] = {}
        self._active_polls: set[str] = set()
        self._last_loop_at: Optional[str] = None
        self._last_successful_collection_at: Optional[str] = None
        self._last_db_write_at: Optional[str] = None
        self._last_collection_duration_ms: dict[str, float] = {}
        self._last_aws_poll: dict[str, float] = {}
        self._last_ssm_poll: dict[str, float] = {}
        self._last_ssm_result: dict[str, dict[str, Any]] = {}
        self._db_write_errors: int = 0
        self._total_records_persisted: int = 0
        self._failed_collection_attempts: int = 0
        self._db_outage_active: bool = False
        self._known_workspace_ids: list[str] = []
        self._disconnected_notified: set[str] = set()
        self._concurrency_sem = asyncio.Semaphore(6)

    def set_autonomous_engine(self, engine: "AutonomousIncidentEngine") -> None:
        self._autonomous_engine = engine

    def set_notifications(self, notifications: "NotificationDispatcher") -> None:
        self._notifications = notifications

    def _current_settings(self) -> SentinelSettings:
        if self._settings_getter is not None:
            return self._settings_getter()
        return self._settings

    def _get_app_lock(self, app_id: str) -> asyncio.Lock:
        if app_id not in self._app_locks:
            self._app_locks[app_id] = asyncio.Lock()
        return self._app_locks[app_id]

    @property
    def is_running(self) -> bool:
        return self._running

    def get_worker_status(self, apps: list[dict[str, Any]]) -> dict[str, Any]:
        now_wall = time.time()
        stale_count = 0
        per_app: list[dict[str, Any]] = []
        for app in apps:
            aid = str(app["id"])
            interval = float(app.get("monitoring_interval_seconds") or 60)
            last_ts = _parse_iso_ts(app.get("last_checked_at"))
            stale_threshold = max(3.0 * interval, 180.0)
            is_stale = (
                not app.get("monitoring_paused")
                and last_ts is not None
                and (now_wall - last_ts) > stale_threshold
            )
            if is_stale:
                stale_count += 1
            next_mono = self._next_due_at.get(aid)
            seconds_until_next = (
                round(max(0.0, next_mono - time.monotonic()), 1)
                if next_mono is not None and not app.get("monitoring_paused")
                else None
            )
            per_app.append(
                {
                    "application_id": aid,
                    "name": app.get("name"),
                    "interval_seconds": int(interval),
                    "monitoring_status": "STALE" if is_stale else app.get("monitoring_status"),
                    "paused": bool(app.get("monitoring_paused")),
                    "stale": is_stale,
                    "last_checked_at": app.get("last_checked_at"),
                    "seconds_until_next_poll": seconds_until_next,
                    "consecutive_failures": self._consecutive_failures.get(aid, 0),
                    "consecutive_passes": self._consecutive_passes.get(aid, 0),
                    "last_collection_duration_ms": self._last_collection_duration_ms.get(aid),
                    "last_ssm": self._last_ssm_result.get(aid),
                    "last_error": self._last_error.get(aid),
                }
            )
        return {
            "background_worker_running": self._running,
            "ssm_poll_interval_seconds": int(max(30.0, float(os.getenv("SENTINEL_SSM_POLL_INTERVAL_SECONDS", "60")))),
            "aws_cloudwatch_poll_interval_seconds": int(max(60.0, float(os.getenv("SENTINEL_AWS_POLL_INTERVAL_SECONDS", "180")))),
            "last_loop_at": self._last_loop_at,
            "last_successful_collection_at": self._last_successful_collection_at,
            "last_db_write_at": self._last_db_write_at,
            "total_records_persisted": self._total_records_persisted,
            "db_write_errors": self._db_write_errors,
            "failed_collection_attempts": self._failed_collection_attempts,
            "active_poll_count": len(self._active_polls),
            "monitored_applications": len(apps),
            "paused_applications": sum(1 for a in apps if a.get("monitoring_paused")),
            "stale_applications": stale_count,
            "applications": per_app,
        }

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._running = True
            self._task = asyncio.create_task(self._loop())
            logger.info("ContinuousMonitoringService started.")

    async def stop(self) -> None:
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        logger.info("ContinuousMonitoringService stopped.")

    async def _loop(self) -> None:
        while self._running:
            sleep_for = 3.0
            try:
                self._last_loop_at = datetime.now(timezone.utc).isoformat()
                sleep_for = await self._scheduler_tick()
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("Monitoring loop iteration failed")
                sleep_for = 5.0
            await asyncio.sleep(sleep_for)

    async def _list_workspace_ids(self) -> list[str]:
        if self._store.durable_postgres_enabled and self._store._db is not None:
            def _list_ws() -> list[str]:
                with self._store._db.connection() as conn:  # type: ignore[union-attr]
                    with conn.cursor() as cur:
                        cur.execute("SELECT id::text FROM public.workspaces;")
                        return [r["id"] for r in cur.fetchall()]

            try:
                rows = await asyncio.to_thread(_list_ws)
                if rows:
                    self._known_workspace_ids = rows
                return rows
            except Exception as exc:
                logger.warning("Workspace lookup degraded (using cached workspaces): %s", exc)
                if self._known_workspace_ids:
                    return list(self._known_workspace_ids)
                if self._store._mem_workspaces:
                    return list(self._store._mem_workspaces.keys())
                return []
        return list(self._store._mem_workspaces.keys())

    async def _reconcile_persistence(self, ws_ids: list[str]) -> None:
        if not self._store.durable_postgres_enabled or self._store._db is None:
            return
        try:
            pers = await self._store.get_persistence_status()
            connected = bool(pers.get("connected", False))
            pending = int(pers.get("buffered_pending", 0))
            if not connected and not self._db_outage_active:
                self._db_outage_active = True
                for wid in ws_ids:
                    if self._notifications:
                        await self._notifications.dispatch(
                            wid,
                            category="DATABASE_OUTAGE",
                            severity="CRITICAL",
                            title="PostgreSQL persistence degraded — buffering locally",
                            message=(
                                "Supabase PostgreSQL connection unavailable. Telemetry is buffered "
                                "in local durable SQLite queue and LIVE auto-recovery is fail-closed."
                            ),
                            metadata={"mode": pers.get("mode"), "last_error": pers.get("last_error")},
                        )
            elif connected and self._db_outage_active:
                self._db_outage_active = False
                replayed = await self._store.flush_telemetry_buffer(limit=250)
                for wid in ws_ids:
                    if self._notifications:
                        await self._notifications.dispatch(
                            wid,
                            category="DATABASE_RECOVERED",
                            severity="INFO",
                            title="PostgreSQL connectivity restored",
                            message=(
                                f"Reconnected via {pers.get('mode')}. "
                                f"Replayed {replayed} buffered telemetry record(s)."
                            ),
                            metadata={"mode": pers.get('mode'), "replayed_count": replayed},
                        )
            elif connected and pending > 0:
                await self._store.flush_telemetry_buffer(limit=250)
        except Exception:
            logger.debug("Persistence health reconciliation check skipped", exc_info=True)

    async def _scheduler_tick(self) -> float:
        ws_ids = await self._list_workspace_ids()
        await self._reconcile_persistence(ws_ids)
        now_mono = time.monotonic()
        now_wall = time.time()
        due_tasks: list[tuple[str, dict[str, Any]]] = []
        earliest_due: Optional[float] = None

        for wid in ws_ids:
            apps = await self._store.list_applications(wid)
            for app in apps:
                aid = str(app["id"])
                if app.get("monitoring_paused"):
                    self._next_due_at.pop(aid, None)
                    continue
                interval = max(15.0, float(app.get("monitoring_interval_seconds") or 60))

                if aid not in self._next_due_at:
                    last_wall = _parse_iso_ts(app.get("last_checked_at"))
                    if last_wall is not None:
                        elapsed = max(0.0, now_wall - last_wall)
                        remaining = max(0.0, interval - elapsed)
                        self._next_due_at[aid] = now_mono + remaining
                    else:
                        self._next_due_at[aid] = now_mono

                due_at = self._next_due_at[aid]
                if now_mono >= due_at and aid not in self._active_polls:
                    # Advance schedule from prior due timestamp to prevent systematic drift,
                    # clamping forward if process was paused longer than one interval.
                    next_target = due_at + interval
                    if next_target <= now_mono:
                        next_target = now_mono + interval
                    self._next_due_at[aid] = next_target
                    due_tasks.append((wid, app))
                    due_at = next_target

                if earliest_due is None or due_at < earliest_due:
                    earliest_due = due_at

        if due_tasks:
            async def _run_one(w_id: str, app_row: dict[str, Any]) -> None:
                async with self._concurrency_sem:
                    try:
                        await asyncio.wait_for(
                            self.poll_application_once(
                                w_id,
                                app_row,
                                trigger_ai_on_anomaly=True,
                                force_cloud_poll=False,
                            ),
                            timeout=48.0,
                        )
                    except Exception:
                        logger.exception("Scheduled poll failed for app %s", app_row.get("id"))

            await asyncio.gather(*(_run_one(w, a) for w, a in due_tasks))

        if earliest_due is None:
            return 3.0
        delay = max(0.5, earliest_due - time.monotonic())
        return min(3.0, delay)

    async def poll_application_once(
        self,
        workspace_id: str,
        app: dict[str, Any],
        *,
        trigger_ai_on_anomaly: bool = True,
        force_cloud_poll: bool = True,
    ) -> dict[str, Any]:
        """Collect live telemetry from configured adapters with per-app locking and anomaly detection."""
        app_id = str(app["id"])
        lock = self._get_app_lock(app_id)
        async with lock:
            self._active_polls.add(app_id)
            t0 = time.perf_counter()
            try:
                res = await self._poll_application_locked(
                    workspace_id,
                    app,
                    trigger_ai_on_anomaly=trigger_ai_on_anomaly,
                    force_cloud_poll=force_cloud_poll,
                )
                self._last_collection_duration_ms[app_id] = round((time.perf_counter() - t0) * 1000.0, 1)
                return res
            finally:
                self._active_polls.discard(app_id)

    async def _poll_application_locked(
        self,
        workspace_id: str,
        app: dict[str, Any],
        *,
        trigger_ai_on_anomaly: bool,
        force_cloud_poll: bool = True,
    ) -> dict[str, Any]:
        app_id = str(app["id"])
        app_name = app["name"]
        env = app.get("environment", "STAGING")
        settings = self._current_settings()
        integrations = [
            i
            for i in await self._store.list_integrations(workspace_id)
            if i.get("application_id") == app_id or i.get("application_id") is None
        ]

        telemetry_samples = []
        errors: list[str] = []
        ran_providers: set[str] = set()
        resource_ids = [str(r).strip() for r in (app.get("resource_identifiers") or []) if str(r).strip()]
        ec2_ids = [r for r in resource_ids if r.startswith("i-")]
        aws_interval = max(60.0, float(os.getenv("SENTINEL_AWS_POLL_INTERVAL_SECONDS", "180")))
        aws_due = force_cloud_poll or (time.monotonic() - self._last_aws_poll.get(app_id, 0.0)) >= aws_interval
        ssm_interval = max(30.0, float(os.getenv("SENTINEL_SSM_POLL_INTERVAL_SECONDS", "60")))
        ssm_due = force_cloud_poll or (time.monotonic() - self._last_ssm_poll.get(app_id, 0.0)) >= ssm_interval
        ssm_pre_db_records: list[dict[str, Any]] = []
        ssm_telemetry_ids: set[str] = set()
        ssm_upserted_ext_ids: set[str] = set()
        ssm_ec2_cfgs: list[tuple[str, dict[str, Any], Optional[str]]] = []

        # 1. Probe application health_endpoint directly if provided
        if app.get("health_endpoint"):
            http_adapter = get_adapter("http_endpoint")
            if http_adapter:
                try:
                    tel = await http_adapter.collect_telemetry(
                        {"health_url": app["health_endpoint"]},
                        application_id=app_id,
                        application_name=app_name,
                        environment=env,
                    )
                    telemetry_samples.append(tel)
                    ran_providers.add("http_endpoint")
                except Exception as exc:
                    errors.append(f"http_endpoint: {exc}")

        # 2. Collect from attached verified integrations (respecting AWS CloudWatch cadence)
        for integ in integrations:
            if integ.get("status") != "CONNECTED_AND_VERIFIED":
                continue
            pkey = integ["provider_key"]
            if pkey in {"aws_ec2", "aws_ecs", "aws_sqs"} and not aws_due:
                ran_providers.add(pkey)
                continue
            adapter = get_adapter(pkey)
            if not adapter:
                continue
            cfg = integ.get("config", {})
            if pkey == "aws_ec2":
                targets = ec2_ids or ([str(cfg["instance_id"])] if cfg.get("instance_id") else [])
                for tid in targets[:5]:
                    ssm_ec2_cfgs.append((tid, cfg, str(integ["id"])))
                    try:
                        tel = await adapter.collect_telemetry(
                            cfg,
                            application_id=app_id,
                            application_name=app_name,
                            environment=env,
                            resource_id=tid,
                        )
                        telemetry_samples.append(tel)
                        self._last_aws_poll[app_id] = time.monotonic()
                        ran_providers.add("aws_ec2")
                    except Exception as exc:
                        errors.append(f"aws_ec2({tid}): {exc}")
            else:
                try:
                    tel = await adapter.collect_telemetry(
                        cfg,
                        application_id=app_id,
                        application_name=app_name,
                        environment=env,
                    )
                    telemetry_samples.append(tel)
                    ran_providers.add(pkey)
                except Exception as exc:
                    errors.append(f"{pkey}: {exc}")

        # 3. Direct collector fallback ONLY for explicitly configured local hosts or verified client AWS profile
        cloud_provider = str(app.get("cloud_provider") or "").strip().upper()

        wants_local_host = (
            cloud_provider in {"LOCAL", "LOCAL_HOST", "LINUX_HOST", "HOST", "ON_PREM"}
            or str(app.get("application_type") or "").strip().lower() == "local_service"
            or any(r.lower() in {"local", "localhost", "host"} or r.lower().startswith("host-") for r in resource_ids)
        )
        if wants_local_host and "linux_host_psutil" not in ran_providers:
            host_adapter = get_adapter("linux_host_psutil")
            if host_adapter:
                try:
                    host_rid = next((r for r in resource_ids if r.lower().startswith("host-")), None)
                    tel = await host_adapter.collect_telemetry(
                        {},
                        application_id=app_id,
                        application_name=app_name,
                        environment=env,
                        resource_id=host_rid,
                    )
                    telemetry_samples.append(tel)
                    ran_providers.add("linux_host_psutil")
                except Exception as exc:
                    errors.append(f"linux_host_psutil: {exc}")

        client_profile = os.getenv("SENTINEL_AWS_PROFILE", "").strip() or settings.aws_client_profile
        if cloud_provider == "AWS" and ec2_ids and client_profile:
            for ec2_id in ec2_ids[:5]:
                if not any(t[0] == ec2_id for t in ssm_ec2_cfgs):
                    ssm_ec2_cfgs.append(
                        (
                            ec2_id,
                            {
                                "region": app.get("region") or settings.aws_client_region,
                                "aws_profile": client_profile,
                            },
                            None,
                        )
                    )
        if cloud_provider == "AWS" and ec2_ids and aws_due and client_profile and "aws_ec2" not in ran_providers:
            aws_adapter = get_adapter("aws_ec2")
            if aws_adapter:
                for ec2_id in ec2_ids[:5]:
                    try:
                        tel = await aws_adapter.collect_telemetry(
                            {
                                "region": app.get("region") or settings.aws_client_region,
                                "aws_profile": client_profile,
                            },
                            application_id=app_id,
                            application_name=app_name,
                            environment=env,
                            resource_id=ec2_id,
                        )
                        telemetry_samples.append(tel)
                        self._last_aws_poll[app_id] = time.monotonic()
                    except Exception as exc:
                        errors.append(f"aws_ec2({ec2_id}): {exc}")

        # 3b. Restricted Read-Only AWS SSM Diagnostics (SentinelReadOnlyDiagnostics) for Host + Docker
        if ssm_ec2_cfgs and ssm_due:
            aws_adapter = get_adapter("aws_ec2")
            if aws_adapter and hasattr(aws_adapter, "collect_ssm_diagnostics"):
                prior_res_list = await self._store.list_resources(workspace_id)
                prior_map = {r["external_resource_id"]: r for r in prior_res_list}
                for target_ec2, ssm_cfg, integ_id in ssm_ec2_cfgs[:2]:
                    try:
                        ssm_res = await aws_adapter.collect_ssm_diagnostics(
                            ssm_cfg,
                            instance_id=target_ec2,
                            application_id=app_id,
                            application_name=app_name,
                            environment=env,
                            memory_threshold_pct=settings.thresholds.memory_high_percent,
                            disk_threshold_pct=settings.thresholds.disk_critical_percent,
                            cpu_threshold_pct=settings.thresholds.cpu_high_percent,
                            prior_resources_by_ext_id=prior_map,
                        )
                        diag = ssm_res["diag"]
                        self._last_ssm_poll[app_id] = time.monotonic()
                        self._last_ssm_result[app_id] = {
                            "instance_id": target_ec2,
                            "document_name": ssm_res["document_name"],
                            "ssm_command_id": diag.get("ssm_command_id"),
                            "status": diag.get("status"),
                            "execution_elapsed_ms": diag.get("execution_elapsed_ms"),
                            "containers_discovered": len(ssm_res.get("discovered_resources") or []),
                            "collected_at": datetime.now(timezone.utc).isoformat(),
                            "error": diag.get("error_message"),
                        }
                        await self._store.save_ssm_command_execution(
                            workspace_id,
                            {
                                "application_id": app_id,
                                "integration_id": integ_id,
                                "instance_id": target_ec2,
                                "document_name": ssm_res["document_name"],
                                "ssm_command_id": diag.get("ssm_command_id"),
                                "status": diag.get("status", "Error"),
                                "response_code": diag.get("response_code"),
                                "execution_elapsed_ms": diag.get("execution_elapsed_ms"),
                                "hostname": (ssm_res.get("parsed_summary") or {}).get("hostname"),
                                "containers_discovered": len(ssm_res.get("discovered_resources") or []),
                                "metrics_collected": len(ssm_res.get("db_records") or []),
                                "raw_output_redacted": diag.get("raw_output"),
                                "parsed_summary": ssm_res.get("parsed_summary") or {},
                                "error_message": diag.get("error_message"),
                            },
                        )
                        ssm_pre_db_records.extend(ssm_res.get("db_records") or [])
                        host_tel = ssm_res["host_telemetry"]
                        telemetry_samples.append(host_tel)
                        ssm_telemetry_ids.add(host_tel.telemetry_id)
                        for ctel in ssm_res.get("container_telemetries") or []:
                            telemetry_samples.append(ctel)
                            ssm_telemetry_ids.add(ctel.telemetry_id)
                            ssm_upserted_ext_ids.add(ctel.resource_id)

                        if ssm_res["ok"]:
                            await self._persist_ssm_topology_and_resources(
                                workspace_id=workspace_id,
                                app=app,
                                instance_id=target_ec2,
                                integ_id=integ_id,
                                ssm_res=ssm_res,
                            )
                        else:
                            errors.append(f"ssm({target_ec2}): {diag.get('error_message') or diag.get('status')}")
                            await self._store.upsert_resource(
                                workspace_id,
                                {
                                    "application_id": app_id,
                                    "integration_id": integ_id,
                                    "external_resource_id": f"ssm:{target_ec2}",
                                    "name": f"SSM Agent ({target_ec2})",
                                    "resource_type": "SSM_MANAGED_INSTANCE",
                                    "provider": "AWS",
                                    "region": app.get("region") or settings.aws_client_region,
                                    "environment": env,
                                    "health_status": "UNHEALTHY",
                                    "monitoring_status": "CRITICAL",
                                    "permissions_verified": False,
                                    "metadata": {
                                        "ec2_instance_id": target_ec2,
                                        "last_status": diag.get("status"),
                                        "last_error": diag.get("error_message"),
                                    },
                                },
                            )
                    except Exception as exc:
                        errors.append(f"ssm({target_ec2}): {exc}")

        if cloud_provider == "DOCKER" and resource_ids and "docker" not in ran_providers:
            docker_adapter = get_adapter("docker")
            if docker_adapter:
                for ctr_id in resource_ids[:5]:
                    try:
                        tel = await docker_adapter.collect_telemetry(
                            {},
                            application_id=app_id,
                            application_name=app_name,
                            environment=env,
                            resource_id=ctr_id,
                        )
                        telemetry_samples.append(tel)
                    except Exception as exc:
                        errors.append(f"docker({ctr_id}): {exc}")

        if not telemetry_samples and errors:
            self._consecutive_failures[app_id] = self._consecutive_failures.get(app_id, 0) + 1
            self._consecutive_passes[app_id] = 0
            self._last_error[app_id] = "; ".join(errors)[:400]
            await self._store.update_application(
                workspace_id,
                app_id,
                {"monitoring_status": "UNREACHABLE"},
            )
            await self._store.update_monitoring_config(
                workspace_id,
                app_id,
                last_status="MONITORING_UNAVAILABLE",
                last_error=self._last_error[app_id],
            )
            return {
                "application_id": app_id,
                "status": "MONITORING_UNAVAILABLE",
                "errors": errors,
                "samples_collected": 0,
                "records_stored": 0,
                "consecutive_failures": self._consecutive_failures[app_id],
            }

        if not telemetry_samples:
            self._last_error[app_id] = None
            await self._store.update_monitoring_config(
                workspace_id,
                app_id,
                last_status="NO_CONFIGURED_COLLECTORS",
                last_error=None,
            )
            return {
                "application_id": app_id,
                "status": "NO_CONFIGURED_COLLECTORS",
                "errors": [],
                "samples_collected": 0,
                "records_stored": 0,
            }

        db_records: list[dict[str, Any]] = list(ssm_pre_db_records)
        anomalies: list[tuple[Any, Any]] = []
        worst_status = "HEALTHY"
        has_hard_failure = False

        for tel in telemetry_samples:
            skip_dup_db = tel.telemetry_id in ssm_telemetry_ids
            use_source_ts = tel.provider.value == "AWS"
            if not skip_dup_db:
                for m in tel.metrics:
                    db_records.append(
                        {
                            "application_id": app_id,
                            "resource_id": tel.resource_id,
                            "evidence_id": m.evidence_id,
                            "observation_type": "METRIC",
                            "metric_name": m.name,
                            "numeric_value": m.value,
                            "unit": m.unit,
                            "availability": m.availability.value,
                            "freshness_status": "FRESH",
                            "source": tel.provider.value,
                            "environment": env,
                            "simulated": tel.simulated,
                            "observed_at": m.timestamp if use_source_ts else None,
                            "payload": m.model_dump(mode="json"),
                        }
                    )
            for hc in tel.health_checks:
                if not skip_dup_db:
                    hc_num = (
                        1.0
                        if hc.status == HealthCheckStatus.PASS
                        else (0.5 if hc.status == HealthCheckStatus.DEGRADED else 0.0)
                    )
                    db_records.append(
                        {
                            "application_id": app_id,
                            "resource_id": tel.resource_id,
                            "evidence_id": hc.evidence_id,
                            "observation_type": "HEALTH_CHECK",
                            "metric_name": hc.name,
                            "numeric_value": hc_num,
                            "unit": "status",
                            "availability": "PRESENT",
                            "freshness_status": "FRESH",
                            "source": tel.provider.value,
                            "environment": env,
                            "simulated": tel.simulated,
                            "payload": hc.model_dump(mode="json"),
                        }
                    )
                if hc.status == HealthCheckStatus.FAIL:
                    worst_status = "CRITICAL"
                    has_hard_failure = True
                elif hc.status == HealthCheckStatus.DEGRADED and worst_status == "HEALTHY":
                    worst_status = "WARNING"

            det = evaluate_deterministic_detection_rules(tel, settings.thresholds)
            if det.incident_detected:
                if worst_status == "HEALTHY":
                    worst_status = "CRITICAL" if any("FAIL" in s or "status=" in s for s in det.abnormal_conditions) else "WARNING"
                anomalies.append((tel, det))

        if anomalies or has_hard_failure:
            prev_fail = self._consecutive_failures.get(app_id, 0)
            self._consecutive_failures[app_id] = prev_fail + 1
            self._consecutive_passes[app_id] = 0
        else:
            prev_fail = self._consecutive_failures.get(app_id, 0)
            self._consecutive_failures[app_id] = 0
            self._consecutive_passes[app_id] = self._consecutive_passes.get(app_id, 0) + 1

        # Store consecutive failure streak as an observable metric for charting/diagnostics
        if telemetry_samples:
            primary_tel = telemetry_samples[0]
            streak_val = float(self._consecutive_failures.get(app_id, 0))
            db_records.append(
                {
                    "application_id": app_id,
                    "resource_id": primary_tel.resource_id,
                    "evidence_id": f"ev-streak-{uuid.uuid4().hex[:6]}",
                    "observation_type": "METRIC",
                    "metric_name": "consecutive_failures",
                    "numeric_value": streak_val,
                    "unit": "count",
                    "availability": MetricAvailability.PRESENT.value,
                    "freshness_status": "FRESH",
                    "source": primary_tel.provider.value,
                    "environment": env,
                    "simulated": False,
                    "payload": {"name": "consecutive_failures", "value": streak_val, "unit": "count"},
                }
            )
            if has_hard_failure or anomalies:
                primary_tel.metrics.append(
                    MetricObservation(
                        evidence_id=f"ev-streak-{uuid.uuid4().hex[:6]}",
                        name="consecutive_failures",
                        value=streak_val,
                        unit="count",
                    )
                )

        try:
            inserted_count = await self._store.save_telemetry_records(
                workspace_id, db_records, deduplicate_timestamps=True
            )
            now_dt = datetime.now(timezone.utc)
            if db_records and inserted_count == 0 and self._store.durable_postgres_enabled:
                self._db_write_errors += 1
                if not self._db_outage_active:
                    self._db_outage_active = True
                    if self._notifications:
                        await self._notifications.dispatch(
                            workspace_id,
                            category="DATABASE_OUTAGE",
                            severity="CRITICAL",
                            title="Database write buffered locally (outage protection)",
                            message=(
                                f"Buffered {len(db_records)} telemetry sample(s) for {app_name} "
                                "in local SQLite queue; replay will occur automatically upon reconnect."
                            ),
                        )
            else:
                self._last_db_write_at = now_dt.isoformat()
                self._total_records_persisted += inserted_count
        except Exception as exc:
            self._db_write_errors += 1
            logger.exception("Failed persisting telemetry records for %s", app_id)
            errors.append(f"db_write: {exc}")
            inserted_count = 0
            now_dt = datetime.now(timezone.utc)
        self._last_successful_collection_at = now_dt.isoformat()
        self._last_poll_wall[app_id] = now_dt.isoformat()
        if errors:
            self._failed_collection_attempts += 1
            if worst_status == "MONITORING_UNAVAILABLE" and app_id not in self._disconnected_notified:
                self._disconnected_notified.add(app_id)
                if self._notifications:
                    await self._notifications.dispatch(
                        workspace_id,
                        category="MONITORING_DISCONNECTED",
                        severity="HIGH",
                        title=f"Monitoring disconnected for {app_name}",
                        message="; ".join(errors)[:300],
                        metadata={"application_id": app_id, "errors": errors[:5]},
                    )
        else:
            self._disconnected_notified.discard(app_id)

        for tel in telemetry_samples:
            if tel.resource_id in ssm_upserted_ext_ids:
                continue
            res_mon_status = "HEALTHY"
            if tel.resource_status.value in {"STOPPED", "EXITED", "UNHEALTHY", "CRASH_LOOP"}:
                res_mon_status = "CRITICAL"
            elif tel.resource_status.value == "DEGRADED":
                res_mon_status = "WARNING"
            await self._store.upsert_resource(
                workspace_id,
                {
                    "application_id": app_id,
                    "external_resource_id": tel.resource_id,
                    "name": tel.resource_id,
                    "resource_type": tel.resource_type.value,
                    "provider": tel.provider.value,
                    "region": app.get("region") or "local",
                    "environment": env,
                    "health_status": tel.resource_status.value,
                    "monitoring_status": res_mon_status,
                    "permissions_verified": True,
                    "metadata": {"service_name": app_name, "source": tel.provider.value},
                },
            )

        self._last_error[app_id] = "; ".join(errors)[:400] if errors else None
        await self._store.update_application(
            workspace_id,
            app_id,
            {
                "monitoring_status": worst_status,
                "last_checked_at": now_dt,
            },
        )
        await self._store.update_monitoring_config(
            workspace_id,
            app_id,
            last_status=worst_status,
            last_error=self._last_error[app_id],
        )
        await self._bus.publish(
            "telemetry.collected",
            {
                "workspace_id": workspace_id,
                "application_id": app_id,
                "status": worst_status,
                "records": len(db_records),
            },
        )

        # Auto-resolve previously opened real monitoring incidents only after verified consecutive healthy checks
        if worst_status == "HEALTHY" and not anomalies and self._consecutive_passes.get(app_id, 0) >= 2:
            resolved_ids = await self._store.resolve_live_incidents_for_app(
                workspace_id,
                app_id,
                resolution_summary=(
                    f"Independently verified recovery on {app_name}: "
                    f"{self._consecutive_passes[app_id]} consecutive healthy telemetry polls completed."
                ),
            )
            for rid in resolved_ids:
                await self._store.append_audit_log(
                    workspace_id,
                    {
                        "actor": "sentinel-verifier",
                        "actor_role": "system",
                        "action": "INCIDENT_AUTO_RESOLVED_VERIFIED",
                        "target_type": "incident",
                        "target_id": rid,
                        "outcome": "RESOLVED",
                        "incident_id": rid,
                        "details": {
                            "application_id": app_id,
                            "consecutive_passes": self._consecutive_passes[app_id],
                        },
                    },
                )
                await self._bus.publish(
                    "incident.resolved",
                    {"workspace_id": workspace_id, "application_id": app_id, "incident_id": rid},
                )

        # Anomaly trigger & deduplication
        triggered_jobs: list[str] = []
        fail_streak = self._consecutive_failures.get(app_id, 0)
        transient_threshold = max(1, int(os.getenv("SENTINEL_ANOMALY_CONSECUTIVE_FAILURES", "2")))
        should_trigger_ai = trigger_ai_on_anomaly and bool(anomalies) and (
            has_hard_failure or fail_streak >= transient_threshold
        )

        if should_trigger_ai:
            graph_ctx = await self._store.build_app_graph_context(workspace_id, app_id)
            hist_obs, hist_summary = await self._store.build_historical_context(
                workspace_id, app_id, [t.resource_id for t in telemetry_samples] + resource_ids
            )
            if hist_summary:
                graph_ctx["historical_intelligence"] = hist_summary

            ws_resources = await self._store.list_resources(workspace_id)
            res_map = {str(r.get("external_resource_id") or ""): r for r in ws_resources}
            ws_policies = await self._store.list_policies(workspace_id)
            prior_execs = await self._store.list_recovery_executions(workspace_id)
            approved_workers = {
                c.strip()
                for c in os.getenv("SENTINEL_APPROVED_RECOVERY_CONTAINERS", "").split(",")
                if c.strip()
            }
            live_ssm_armed = os.getenv("SENTINEL_SSM_LIVE_RECOVERY_ENABLED", "false").lower() == "true"
            protected_core = {"trivora-edge-1", "trivora-api-1", "trivora-web-1"}
            policy_allows_docker = any(
                p.get("enabled")
                and p.get("live_execution_enabled")
                and not p.get("require_human_approval")
                and "RESTART_DOCKER_CONTAINER" in (p.get("allowed_actions") or [])
                for p in ws_policies
            )

            for tel, det in anomalies:
                res_row = res_map.get(tel.resource_id)
                perms_ok = bool(res_row and res_row.get("permissions_verified"))
                is_approved_worker = (
                    tel.resource_id in approved_workers
                    and tel.resource_id not in protected_core
                )
                target_execs = [
                    ex
                    for ex in prior_execs
                    if ex.get("target_resource_id") == tel.resource_id and ex.get("mode") == "LIVE"
                ]
                secs_since: Optional[int] = None
                if target_execs:
                    ts_raw = target_execs[0].get("completed_at") or target_execs[0].get("started_at")
                    ts_wall = _parse_iso_ts(ts_raw)
                    if ts_wall is not None:
                        secs_since = max(0, int(time.time() - ts_wall))
                tel.policy_context = ResourceExecutionPolicyContext(
                    allow_auto_restart=bool(
                        live_ssm_armed
                        and is_approved_worker
                        and perms_ok
                        and policy_allows_docker
                    ),
                    allow_auto_scale=False,
                    recent_restart_count=len(target_execs),
                    seconds_since_last_action=secs_since,
                    blast_radius_scope="ISOLATED_WORKER" if is_approved_worker else "UNKNOWN",
                    permissions_verified=perms_ok,
                )
                graph_ctx["detection_timestamp"] = now_dt.isoformat()
                if hist_obs:
                    tel.historical_observations = [HistoricalObservation(**h) for h in hist_obs]
                    tel.historical_data_available = True
                dedup_key = f"{workspace_id}:{app_id}:{tel.resource_id}:{det.suggested_incident_type.value}"
                open_inc = await self._store.has_open_live_incident(workspace_id, app_id, dedup_key)
                now_mono = time.monotonic()
                in_cooldown = (now_mono - self._recent_dedup.get(dedup_key, 0.0)) < 300.0

                await self._store.upsert_alert(
                    workspace_id,
                    application_id=app_id,
                    resource_id=tel.resource_id,
                    dedup_key=dedup_key,
                    incident_type=det.suggested_incident_type.value,
                    severity=det.preliminary_severity.value,
                    summary="; ".join(det.abnormal_conditions)[:300] or "Anomaly detected",
                    incident_id=open_inc,
                    status="OPEN",
                    suppressed=bool(open_inc or in_cooldown),
                )

                if open_inc or in_cooldown:
                    continue
                self._recent_dedup[dedup_key] = now_mono

                if self._autonomous_engine is not None:
                    try:
                        job = await self._autonomous_engine.submit_autonomous_incident(
                            workspace_id=workspace_id,
                            telemetry=tel,
                            application_id=app_id,
                            dedup_key=dedup_key,
                            extra_graph_context=graph_ctx,
                            is_controlled_test=False,
                            simulate=False,
                        )
                        triggered_jobs.append(job["id"])
                    except Exception as exc:
                        if self._notifications:
                            await self._notifications.dispatch(
                                workspace_id,
                                category="AI_ERROR",
                                severity="CRITICAL",
                                title=f"Autonomous pipeline unavailable for {app_name}",
                                message=f"Fail-closed: autonomous investigation failed ({exc}).",
                            )
                        await self._store.append_audit_log(
                            workspace_id,
                            {
                                "actor": "sentinel-monitoring",
                                "actor_role": "system",
                                "action": "LIVE_ADAPTION_UNAVAILABLE",
                                "target_type": "application",
                                "target_id": app_id,
                                "outcome": "FAILED_CLOSED",
                                "details": {"error": str(exc)[:300]},
                            },
                        )
                    continue

                if settings.inference_mode == "live":
                    try:
                        provider = AdaptionProvider(settings=settings)
                    except Exception as exc:
                        await self._store.create_notification(
                            workspace_id,
                            {
                                "category": "AI_ERROR",
                                "severity": "CRITICAL",
                                "title": f"Live Adaption AI unavailable for {app_name}",
                                "message": f"Fail-closed: live inference failed ({exc}). Mock fallback disabled.",
                            },
                        )
                        await self._store.append_audit_log(
                            workspace_id,
                            {
                                "actor": "sentinel-monitoring",
                                "actor_role": "system",
                                "action": "LIVE_ADAPTION_UNAVAILABLE",
                                "target_type": "application",
                                "target_id": app_id,
                                "outcome": "FAILED_CLOSED",
                                "details": {"error": str(exc)[:300]},
                            },
                        )
                        continue
                else:
                    provider = MockIntelligenceProvider(model_id=f"mock-{settings.adaption_model}")

                orch = IncidentOrchestrator(
                    settings=settings,
                    provider=provider,
                    repository=self._incident_repo,
                )
                job = await self._job_manager.submit_investigation(
                    workspace_id=workspace_id,
                    orchestrator=orch,
                    telemetry=tel,
                    application_id=app_id,
                    dedup_key=dedup_key,
                    extra_graph_context=graph_ctx,
                )
                triggered_jobs.append(job["id"])

        return {
            "application_id": app_id,
            "status": worst_status,
            "samples_collected": len(telemetry_samples),
            "records_stored": len(db_records),
            "triggered_jobs": triggered_jobs,
            "consecutive_failures": self._consecutive_failures.get(app_id, 0),
            "errors": errors,
        }

    async def poll_workspace_apps(self, workspace_id: Optional[str]) -> list[dict[str, Any]]:
        """Poll applications on demand for a workspace (or all due apps if None)."""
        ws_ids = [workspace_id] if workspace_id else await self._list_workspace_ids()
        results: list[dict[str, Any]] = []
        for wid in ws_ids:
            for app in await self._store.list_applications(wid):
                if app.get("monitoring_paused"):
                    continue
                results.append(await self.poll_application_once(wid, app))
        return results

    async def _persist_ssm_topology_and_resources(
        self,
        *,
        workspace_id: str,
        app: dict[str, Any],
        instance_id: str,
        integ_id: Optional[str],
        ssm_res: dict[str, Any],
    ) -> None:
        app_id = str(app["id"])
        env = str(app.get("environment") or "TESTING")
        region = str(app.get("region") or "ap-south-1")
        parsed_summary = ssm_res.get("parsed_summary") or {}
        diag = ssm_res.get("diag") or {}
        cmd_id = diag.get("ssm_command_id")
        hostname = parsed_summary.get("hostname") or instance_id
        mem = parsed_summary.get("memory") or {}
        pfs = parsed_summary.get("primary_filesystem") or {}
        up = parsed_summary.get("uptime") or {}

        os_ext_id = f"os:{instance_id}"
        ssm_ext_id = f"ssm:{instance_id}"
        dock_ext_id = f"docker-engine:{instance_id}"

        await self._store.upsert_resource(
            workspace_id,
            {
                "application_id": app_id,
                "integration_id": integ_id,
                "external_resource_id": os_ext_id,
                "name": f"Ubuntu 24.04 Host ({hostname})",
                "resource_type": "OPERATING_SYSTEM",
                "provider": "AWS_SSM",
                "region": region,
                "environment": env,
                "health_status": "HEALTHY",
                "monitoring_status": "HEALTHY",
                "permissions_verified": True,
                "metadata": {
                    "ec2_instance_id": instance_id,
                    "hostname": hostname,
                    "os": "Ubuntu 24.04",
                    "uptime_text": up.get("uptime_text"),
                    "load_avg_1m": up.get("load_avg_1m"),
                    "mem_utilization_percent": mem.get("mem_utilization_percent"),
                    "disk_utilization_percent": pfs.get("use_percent"),
                    "ssm_command_id": cmd_id,
                },
            },
        )
        await self._store.upsert_resource(
            workspace_id,
            {
                "application_id": app_id,
                "integration_id": integ_id,
                "external_resource_id": ssm_ext_id,
                "name": f"SSM Managed Agent ({instance_id})",
                "resource_type": "SSM_MANAGED_INSTANCE",
                "provider": "AWS_SSM",
                "region": region,
                "environment": env,
                "health_status": "HEALTHY",
                "monitoring_status": "HEALTHY",
                "permissions_verified": True,
                "metadata": {
                    "ec2_instance_id": instance_id,
                    "document_name": ssm_res.get("document_name"),
                    "ssm_command_id": cmd_id,
                    "execution_elapsed_ms": diag.get("execution_elapsed_ms"),
                    "ping_status": "Online",
                },
            },
        )

        ctrs = ssm_res.get("discovered_resources") or []
        unhealthy_ctrs = [c for c in ctrs if c.get("monitoring_status") == "CRITICAL"]
        await self._store.upsert_resource(
            workspace_id,
            {
                "application_id": app_id,
                "integration_id": integ_id,
                "external_resource_id": dock_ext_id,
                "name": f"Docker Engine ({hostname})",
                "resource_type": "DOCKER_ENGINE",
                "provider": "DOCKER",
                "region": region,
                "environment": env,
                "health_status": "DEGRADED" if unhealthy_ctrs else "RUNNING",
                "monitoring_status": "CRITICAL" if unhealthy_ctrs else "HEALTHY",
                "permissions_verified": True,
                "metadata": {
                    "ec2_instance_id": instance_id,
                    "container_count": len(ctrs),
                    "ssm_command_id": cmd_id,
                },
            },
        )

        # Upsert all discovered Docker containers dynamically
        for ctr in ctrs:
            ctr["application_id"] = app_id
            ctr["integration_id"] = integ_id
            await self._store.upsert_resource(workspace_id, ctr)

        # Persist Verified Knowledge Graph topology edges
        ev_prefix = (cmd_id or uuid.uuid4().hex)[:8]
        verified_edges = [
            {
                "source_node_id": app_id,
                "source_type": "APPLICATION",
                "relationship_type": "HOSTED_ON",
                "target_node_id": instance_id,
                "target_type": "EC2_INSTANCE",
                "provenance": "VERIFIED",
                "evidence_id": f"ev-ssm-host-{ev_prefix}",
            },
            {
                "source_node_id": instance_id,
                "source_type": "EC2_INSTANCE",
                "relationship_type": "RUNS",
                "target_node_id": os_ext_id,
                "target_type": "OPERATING_SYSTEM",
                "provenance": "VERIFIED",
                "evidence_id": f"ev-ssm-os-{ev_prefix}",
            },
            {
                "source_node_id": instance_id,
                "source_type": "EC2_INSTANCE",
                "relationship_type": "MANAGED_BY",
                "target_node_id": ssm_ext_id,
                "target_type": "SSM_MANAGED_INSTANCE",
                "provenance": "VERIFIED",
                "evidence_id": f"ev-ssm-mgr-{ev_prefix}",
            },
            {
                "source_node_id": os_ext_id,
                "source_type": "OPERATING_SYSTEM",
                "relationship_type": "HOSTS",
                "target_node_id": dock_ext_id,
                "target_type": "DOCKER_ENGINE",
                "provenance": "VERIFIED",
                "evidence_id": f"ev-ssm-eng-{ev_prefix}",
            },
        ]
        if app.get("health_endpoint"):
            verified_edges.append(
                {
                    "source_node_id": app_id,
                    "source_type": "APPLICATION",
                    "relationship_type": "EXPOSES",
                    "target_node_id": str(app["health_endpoint"]),
                    "target_type": "HTTP_ENDPOINT",
                    "provenance": "VERIFIED",
                    "evidence_id": f"ev-app-ep-{ev_prefix}",
                }
            )
        for ctr in ctrs:
            verified_edges.append(
                {
                    "source_node_id": dock_ext_id,
                    "source_type": "DOCKER_ENGINE",
                    "relationship_type": "RUNS",
                    "target_node_id": ctr["external_resource_id"],
                    "target_type": "DOCKER_CONTAINER",
                    "provenance": "VERIFIED",
                    "evidence_id": f"ev-ssm-ctr-{ctr['external_resource_id'][:16]}-{ev_prefix}",
                }
            )

        # Inferred routing edges (until application internal config is separately verified)
        proxy_ctrs = [
            c for c in ctrs
            if (c.get("metadata") or {}).get("ports")
            or any(k in c["external_resource_id"].lower() for k in ("edge", "proxy", "nginx", "caddy", "traefik"))
        ]
        backend_ctrs = [
            c for c in ctrs
            if c not in proxy_ctrs and (c.get("metadata") or {}).get("lifecycle_kind") == "LONG_RUNNING_SERVICE"
        ]
        if app.get("health_endpoint") and proxy_ctrs:
            verified_edges.append(
                {
                    "source_node_id": str(app["health_endpoint"]),
                    "source_type": "HTTP_ENDPOINT",
                    "relationship_type": "ROUTES_TO",
                    "target_node_id": proxy_ctrs[0]["external_resource_id"],
                    "target_type": "DOCKER_CONTAINER",
                    "provenance": "INFERRED",
                    "evidence_id": f"ev-inf-ep-{ev_prefix}",
                }
            )
        for px in proxy_ctrs[:1]:
            for bk in backend_ctrs:
                verified_edges.append(
                    {
                        "source_node_id": px["external_resource_id"],
                        "source_type": "DOCKER_CONTAINER",
                        "relationship_type": "ROUTES_TO",
                        "target_node_id": bk["external_resource_id"],
                        "target_type": "DOCKER_CONTAINER",
                        "provenance": "INFERRED",
                        "evidence_id": f"ev-inf-svc-{bk['external_resource_id'][:14]}-{ev_prefix}",
                    }
                )

        await asyncio.gather(*(self._store.add_graph_edge(workspace_id, edge) for edge in verified_edges))
