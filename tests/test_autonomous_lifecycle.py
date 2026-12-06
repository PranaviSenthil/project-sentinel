"""Comprehensive tests for Autonomous Incident Lifecycle, DB Resilience, Approvals, Safeguards & Scenarios."""

from __future__ import annotations

import asyncio
import dataclasses
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel.api.app import create_app
from sentinel.auth.security import AuthenticatedUser, UserRole, verify_supabase_token
from sentinel.config import load_settings
from sentinel.database.buffer import DurableTelemetryBuffer
from sentinel.database.repositories import PlatformStore
from sentinel.integrations.docker_adapter import DockerAdapter
from sentinel.notifications.dispatcher import NotificationDispatcher
from sentinel.orchestration.autonomous import AutonomousIncidentEngine
from sentinel.orchestration.jobs import RealtimeEventBus
from sentinel.providers.mock_provider import MockIntelligenceProvider
from sentinel.recovery.engine import RecoveryExecutionEngine
from sentinel.repositories.memory import InMemoryIncidentRepository
from sentinel.schemas.platform import RecoveryExecutionMode, RecoveryState, TriggerScenarioType
from sentinel.schemas.taxonomy import (
    EnvironmentType,
    HealthCheckStatus,
    InfrastructureProvider,
    ResourceStatus,
    ResourceType,
)
from sentinel.schemas.telemetry import HealthCheckObservation, MetricObservation, NormalizedTelemetry
from sentinel.verification.verifier import RecoveryVerificationEngine


def _override_admin():
    async def _dep() -> AuthenticatedUser:
        return AuthenticatedUser(
            user_id="user-auto-test",
            email="admin@sentinel.local",
            full_name="Test Admin",
            workspace_id="ws-auto-test",
            role=UserRole.ADMIN,
        )

    return _dep


def test_durable_telemetry_buffer_dedup_and_replay(tmp_path: Path) -> None:
    """Test J (unit): SQLite durable buffer stores unique records across outages and clears on replay."""
    buf_path = str(tmp_path / "telemetry_buf.db")
    buf = DurableTelemetryBuffer(db_path=buf_path)
    ts = datetime(2026, 12, 6, 1, 0, 0, tzinfo=timezone.utc)
    rec = {
        "application_id": "app-1",
        "resource_id": "http://shopflow.test",
        "evidence_id": "ev-1",
        "metric_name": "http_response_latency_ms",
        "numeric_value": 142.0,
        "source": "HTTP",
        "observed_at": ts,
    }
    assert buf.enqueue_telemetry("ws-1", [rec, dict(rec)]) == 1
    assert buf.count_pending() == 1

    # Persists across fresh reader instance
    buf2 = DurableTelemetryBuffer(db_path=buf_path)
    batch = buf2.peek_batch(limit=10)
    assert len(batch) == 1
    row_id, ws_id, payload = batch[0]
    assert ws_id == "ws-1"
    assert payload["numeric_value"] == 142.0
    assert buf2.delete_ids([row_id]) == 1
    assert buf2.count_pending() == 0


@pytest.mark.asyncio
async def test_autonomous_healthy_early_termination_and_dedup() -> None:
    """Test A: Healthy telemetry terminates early with zero recovery actions or notifications."""
    settings = dataclasses.replace(load_settings(), inference_mode="mock")
    store = PlatformStore(db=None)
    repo = InMemoryIncidentRepository()
    bus = RealtimeEventBus()
    rec_engine = RecoveryExecutionEngine(store=store, incident_repo=repo)
    ver_engine = RecoveryVerificationEngine(store=store)
    notif = NotificationDispatcher(store=store, bus=bus)
    auto = AutonomousIncidentEngine(
        settings=settings,
        store=store,
        incident_repo=repo,
        recovery_engine=rec_engine,
        verification_engine=ver_engine,
        notifications=notif,
        bus=bus,
    )
    auto.set_provider_overrides(mock=MockIntelligenceProvider())

    healthy_tel = NormalizedTelemetry(
        telemetry_id="tel-healthy-1",
        service_id="app-healthy",
        service_name="shopflow",
        resource_id="http://65.1.100.96/",
        resource_type=ResourceType.HTTP_ENDPOINT,
        provider=InfrastructureProvider.HTTP,
        environment=EnvironmentType.SANDBOX,
        resource_status=ResourceStatus.RUNNING,
        metrics=[MetricObservation(evidence_id="ev-lat", name="http_response_latency_ms", value=45.0, unit="ms")],
        health_checks=[
            HealthCheckObservation(evidence_id="ev-hc", name="http", status=HealthCheckStatus.PASS, http_status=200, latency_ms=45.0)
        ],
    )
    job = await auto.submit_autonomous_incident(
        workspace_id="ws-healthy",
        telemetry=healthy_tel,
        application_id="app-healthy",
        dedup_key="ws-healthy:app-healthy:healthy",
    )
    await asyncio.sleep(0.3)
    saved_job = await store.get_job("ws-healthy", job["id"])
    assert saved_job is not None
    assert saved_job["progress_stage"] == "HEALTHY_TERMINATED"
    assert await store.list_recovery_executions("ws-healthy") == []
    await bus.close()


@pytest.mark.asyncio
async def test_autonomous_failure_to_learning_and_approval_resume() -> None:
    """Tests B, D, E, F, G, H: Anomalous telemetry triggers 4 agents -> policy -> approval -> auto-resume -> verify -> learning."""
    settings = dataclasses.replace(load_settings(), inference_mode="mock")
    store = PlatformStore(db=None)
    repo = InMemoryIncidentRepository()
    bus = RealtimeEventBus()
    rec_engine = RecoveryExecutionEngine(store=store, incident_repo=repo)
    ver_engine = RecoveryVerificationEngine(store=store)
    notif = NotificationDispatcher(store=store, bus=bus)
    auto = AutonomousIncidentEngine(
        settings=settings,
        store=store,
        incident_repo=repo,
        recovery_engine=rec_engine,
        verification_engine=ver_engine,
        notifications=notif,
        bus=bus,
    )
    auto.set_provider_overrides(mock=MockIntelligenceProvider())

    # Production DB failure forces HUMAN_APPROVAL_REQUIRED or auto-recovery branch cleanly
    prod_tel = NormalizedTelemetry(
        telemetry_id="tel-prod-outage",
        service_id="app-prod",
        service_name="checkout-prod",
        resource_id="postgres-primary",
        resource_type=ResourceType.DATABASE,
        provider=InfrastructureProvider.POSTGRESQL,
        environment=EnvironmentType.PRODUCTION,
        resource_status=ResourceStatus.UNHEALTHY,
        metrics=[
            MetricObservation(evidence_id="ev-pool", name="db_connection_utilization", value=99.0, unit="percent", threshold=85.0),
        ],
        health_checks=[
            HealthCheckObservation(evidence_id="ev-db", name="pg_ping", status=HealthCheckStatus.FAIL, message="Connection pool exhausted")
        ],
    )
    job = await auto.submit_autonomous_incident(
        workspace_id="ws-prod-auto",
        telemetry=prod_tel,
        application_id="app-prod",
        dedup_key="ws-prod-auto:app-prod:db",
    )
    for _ in range(30):
        saved_job = await store.get_job("ws-prod-auto", job["id"])
        if saved_job and saved_job["status"] in {"SUCCEEDED", "FAILED"}:
            break
        await asyncio.sleep(0.1)

    saved_job = await store.get_job("ws-prod-auto", job["id"])
    assert saved_job is not None
    assert saved_job["status"] == "SUCCEEDED"

    notifs = await store.list_notifications("ws-prod-auto")
    categories = {n["category"] for n in notifs}
    assert "INCIDENT_DETECTED" in categories
    assert "INVESTIGATION_COMPLETED" in categories

    approvals = await store.list_approvals("ws-prod-auto")
    if approvals:
        decided = await store.decide_approval(
            "ws-prod-auto",
            approvals[0]["id"],
            decision="APPROVED",
            decided_by="approver@sentinel.local",
            reason="Approved in automated test",
        )
        assert decided is not None
        res = await auto.resume_after_approval(
            workspace_id="ws-prod-auto",
            approval=decided,
            decided_by="approver@sentinel.local",
        )
        assert res["recovery_execution"] is not None
        assert res["verification_result"]["status"] == "PASSED"

    learning = await store.list_learning_records("ws-prod-auto")
    assert len(learning) >= 1
    await bus.close()


@pytest.mark.asyncio
async def test_safeguards_protected_core_and_ssm_block() -> None:
    """Test L & safeguards: Protected containers and unauthorized SSM commands are always blocked."""
    store = PlatformStore(db=None)
    repo = InMemoryIncidentRepository()
    settings = dataclasses.replace(load_settings(), inference_mode="mock")
    from sentinel.orchestration.orchestrator import IncidentOrchestrator

    orch = IncidentOrchestrator(settings=settings, provider=MockIntelligenceProvider(), repository=repo)
    tel = NormalizedTelemetry(
        telemetry_id="tel-exited",
        service_id="shopflow",
        service_name="shopflow",
        resource_id="trivora-api-1",
        resource_type=ResourceType.DOCKER_CONTAINER,
        provider=InfrastructureProvider.DOCKER,
        environment=EnvironmentType.SANDBOX,
        resource_status=ResourceStatus.EXITED,
        metrics=[MetricObservation(evidence_id="ev-ec", name="container_exit_code", value=137.0, unit="code")],
        health_checks=[HealthCheckObservation(evidence_id="ev-hc", name="docker", status=HealthCheckStatus.FAIL, message="Exited")],
    )
    inc = await orch.analyze(tel, workspace_id="ws-safe", application_id="shopflow")
    await store.create_policy(
        "ws-safe",
        {
            "name": "test-live",
            "environment": "TESTING",
            "enabled": True,
            "live_execution_enabled": True,
            "allowed_actions": ["RESTART_DOCKER_CONTAINER"],
        },
    )
    engine = RecoveryExecutionEngine(store=store, incident_repo=repo)
    blocked = await engine.execute_action(
        workspace_id="ws-safe",
        actor="tester",
        incident_id=inc.incident_id,
        proposal_id="prop-1",
        action_id="RESTART_DOCKER_CONTAINER",
        target_resource_id="trivora-api-1",
        mode=RecoveryExecutionMode.LIVE,
    )
    assert blocked["status"] == RecoveryState.BLOCKED.value

    adapter = DockerAdapter()
    with pytest.raises(PermissionError):
        await adapter.execute_restricted_recovery(
            {"mode": "aws_ssm", "instance_id": "i-075d06945aa099fba"},
            container_name="trivora-edge-1",
            instance_id="i-075d06945aa099fba",
            document_name="SentinelRestrictedDockerRecovery",
        )
    with pytest.raises(PermissionError):
        await adapter.execute_restricted_recovery(
            {"mode": "aws_ssm", "instance_id": "i-075d06945aa099fba"},
            container_name="sentinel-validation-worker",
            instance_id="i-075d06945aa099fba",
            document_name="AWS-RunShellScript",
        )


def test_extended_controlled_trigger_scenarios_and_system_persistence_endpoints() -> None:
    """Tests N & API routes: Extended controlled scenarios remain isolated and persistence endpoints respond."""
    settings = dataclasses.replace(load_settings(), inference_mode="mock")
    app = create_app(
        settings=settings,
        mock_provider_override=MockIntelligenceProvider(),
        enable_monitoring_loop=False,
    )
    app.dependency_overrides[verify_supabase_token] = _override_admin()

    with TestClient(app) as client:
        pers = client.get("/api/v1/system/persistence")
        assert pers.status_code == 200
        assert "persistence" in pers.json()
        assert "notification_channels" in pers.json()

        caps = client.get("/api/v1/triggers/capabilities")
        assert caps.status_code == 200
        scenarios = caps.json()["scenarios"]
        for req_sc in (
            TriggerScenarioType.CONTROLLED_DOCKER_EXIT.value,
            TriggerScenarioType.CONTROLLED_MEMORY_PRESSURE.value,
            TriggerScenarioType.CONTROLLED_DISK_EXHAUSTION.value,
            TriggerScenarioType.CONTROLLED_INSUFFICIENT_EVIDENCE.value,
            TriggerScenarioType.CONTROLLED_CONTRADICTORY_EVIDENCE.value,
        ):
            assert scenarios[req_sc]["enabled"] is True

        # Start CONTROLLED_DOCKER_EXIT and confirm completion + isolation
        start_resp = client.post(
            "/api/v1/triggers/start",
            json={
                "mode": "CONTROLLED_TEST",
                "scenario": TriggerScenarioType.CONTROLLED_DOCKER_EXIT.value,
                "inference_mode_override": "mock",
            },
        )
        assert start_resp.status_code == 202
        run_id = start_resp.json()["id"]

        detail = None
        for _ in range(30):
            r = client.get(f"/api/v1/triggers/{run_id}")
            detail = r.json()
            if detail["run"]["status"] in {"COMPLETED", "FAILED", "STOPPED"}:
                break
            time.sleep(0.1)

        assert detail is not None
        assert detail["run"]["status"] == "COMPLETED"
        assert detail["run"]["execution_origin"] == "CONTROLLED_TEST"
        assert detail["incident"]["is_controlled_test"] is True

        # Live operational incident filter excludes controlled test runs
        live_incs = client.get("/api/v1/incidents?include_controlled_tests=false&include_simulated=false").json()
        assert all(i["incident_id"] != detail["incident"]["incident_id"] for i in live_incs)

        # Jobs, verifications, recovery catalog, learning metrics, & fail-closed live fault injection guard
        assert client.get("/api/v1/jobs").status_code == 200
        assert client.get("/api/v1/recovery/verifications").status_code == 200
        cat_resp = client.get("/api/v1/recovery/catalog")
        assert cat_resp.status_code == 200
        assert len(cat_resp.json()) >= 12
        lm_resp = client.get("/api/v1/learning/metrics")
        assert lm_resp.status_code == 200
        assert "total_learning_records" in lm_resp.json()

        fi_blocked = client.post(
            "/api/v1/triggers/live-docker-failure",
            json={"target_container": "sentinel-validation-worker", "confirm": True},
        )
        assert fi_blocked.status_code == 403

        fi_core_blocked = client.post(
            "/api/v1/triggers/live-docker-failure",
            json={"target_container": "trivora-api-1", "confirm": True},
        )
        assert fi_core_blocked.status_code == 403


def test_phase1_aws_recovery_artifacts_and_worker_classification(monkeypatch, tmp_path: Path) -> None:
    """Phase 1 & 2 safety: verify hardened SSM document/IAM JSON and worker exit detection without flagging hello-world."""
    import json
    from sentinel.integrations.ssm_diagnostics import classify_docker_container

    doc = json.loads(Path("aws/SentinelRestrictedDockerRecovery.json").read_text(encoding="utf-8"))
    assert doc["parameters"]["ContainerName"]["allowedPattern"] == "^sentinel-validation-worker$"
    assert doc["parameters"]["RecoveryAction"]["allowedValues"] == ["restart", "start"]
    script = "\n".join(doc["mainSteps"][0]["inputs"]["runCommand"])
    assert 'TARGET" != "sentinel-validation-worker"' in script

    pol = json.loads(Path("aws/aws_recovery_iam_policy.json").read_text(encoding="utf-8"))
    sids = {st["Sid"]: st for st in pol["Statement"]}
    assert "arn:aws:ec2:ap-south-1:005216808267:instance/i-075d06945aa099fba" in sids["SentinelRestrictedDockerRecoveryCommand"]["Resource"]
    assert sids["SentinelRecoveryDenyDocumentModification"]["Effect"] == "Deny"
    assert sids["SentinelRecoveryDenyFaultInjectionAndShell"]["Effect"] == "Deny"

    fi_doc = json.loads(Path("aws/SentinelControlledFaultInjection.json").read_text(encoding="utf-8"))
    assert fi_doc["parameters"]["ContainerName"]["allowedPattern"] == "^sentinel-validation-worker$"
    assert fi_doc["parameters"]["FaultAction"]["allowedValues"] == ["stop"]
    fi_script = "\n".join(fi_doc["mainSteps"][0]["inputs"]["runCommand"])
    assert 'sentinel.validation' in fi_script
    assert 'sentinel.role' in fi_script

    fi_pol = json.loads(Path("aws/aws_fault_injection_iam_policy.json").read_text(encoding="utf-8"))
    fi_sids = {st["Sid"]: st for st in fi_pol["Statement"]}
    assert "arn:aws:ec2:ap-south-1:005216808267:instance/i-075d06945aa099fba" in fi_sids["SentinelControlledFaultInjectionCommand"]["Resource"]
    assert fi_sids["SentinelFaultInjectionDenyRecoveryAndShell"]["Effect"] == "Deny"
    assert fi_sids["SentinelFaultInjectionDenyDocumentModification"]["Effect"] == "Deny"

    # Before authorization, busybox exited(0) without prior running state stays non-alerting;
    # once SENTINEL_APPROVED_RECOVERY_CONTAINERS includes sentinel-validation-worker, its exit triggers anomaly while hello-world stays ignored
    monkeypatch.setenv("SENTINEL_APPROVED_RECOVERY_CONTAINERS", "sentinel-validation-worker")
    worker_cls = classify_docker_container(
        {"name": "sentinel-validation-worker", "image_name": "busybox", "state": "exited", "exit_code": 0, "command": "sh", "ports": []}
    )
    assert worker_cls["is_anomaly"] is True
    assert worker_cls["resource_status"] == ResourceStatus.EXITED.value

    oneshot_cls = classify_docker_container(
        {"name": "laughing_greider", "image_name": "hello-world", "state": "exited", "exit_code": 0, "command": "/hello", "ports": []}
    )
    assert oneshot_cls["is_anomaly"] is False
    assert oneshot_cls["lifecycle_kind"] == "ONE_SHOT_COMPLETED"

    # Durable workflow event buffering during DB outage
    buf = DurableTelemetryBuffer(db_path=str(tmp_path / "wf_buf.db"))
    assert buf.enqueue_workflow_event("learning_record", "ws-1", {"incident_id": "inc-1", "recovery_effective": True}) == 1
    assert buf.count_pending() == 1
    events = buf.peek_workflow_events(10)
    assert len(events) == 1
    assert buf.delete_workflow_event_ids([events[0][0]]) == 1
    assert buf.count_pending() == 0


def test_shopflow_bridge_and_ai_resolve_flow(monkeypatch) -> None:
    """Verify SHOPFLOW demo payment trigger -> 4-agent investigation -> AI Resolve -> verified recovery & learning."""
    from sentinel.triggers.shopflow_bridge import ShopFlowClientBridge

    async def _fake_trigger(self, app_url: str, *, sf_session_cookie=None, **_kwargs):
        return {
            "base_url": "http://65.1.100.96",
            "demo_user": {"id": "usr_aarav_demo", "email": "aarav@shopflow.demo", "name": "Aarav Demo"},
            "session_ref": "sf-sess-pay123",
            "product_id": "earbuds",
            "product_title": "AirBeat Earbuds",
            "checkout_session_id": "cs-test-123",
            "payment_id": "pay-test-123",
            "tx_ref": "DEMOFAIL123",
            "payment_status": "FAILED",
            "failure_reason": "DEMO_PAYMENT_FAILED",
            "amount_inr": 999,
            "latency_ms": 84.5,
            "shopflow_demo_url": "http://65.1.100.96/payment/demo?sessionId=pay-test-123",
            "raw_response": '{"payment":{"status":"FAILED"}}',
        }

    async def _fake_rectify(self, app_url: str, *, payment_id: str, sf_session_cookie=None, **_kwargs):
        return {
            "base_url": "http://65.1.100.96",
            "original_payment_id": payment_id,
            "recovered_payment_id": "pay-test-123-new",
            "tx_ref": "DEMOPASS999",
            "payment_status": "PAID",
            "order_id": "ord-123",
            "verified_passes": 2,
            "verified": True,
            "health_checks": [{"pass": 1, "payment_status": "PAID", "health_status_code": 200}, {"pass": 2, "payment_status": "PAID", "health_status_code": 200}],
            "latency_ms": 92.1,
            "shopflow_demo_url": "http://65.1.100.96/payment/demo?sessionId=pay-test-123-new",
        }

    monkeypatch.setattr(ShopFlowClientBridge, "trigger_demo_payment_failure", _fake_trigger)
    monkeypatch.setattr(ShopFlowClientBridge, "rectify_and_verify_demo_payment", _fake_rectify)

    settings = dataclasses.replace(load_settings(), inference_mode="mock")
    app = create_app(settings=settings, mock_provider_override=MockIntelligenceProvider(), enable_monitoring_loop=False)
    app.dependency_overrides[verify_supabase_token] = _override_admin()

    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/applications",
            json={"name": "shopflow", "cloud_provider": "AWS", "environment": "TESTING", "app_url": "http://65.1.100.96/", "region": "ap-south-1"},
        )
        assert reg.status_code == 201
        app_id = reg.json()["id"]

        trig = client.post(
            "/api/v1/triggers/start",
            json={
                "mode": "REAL_APP_REQUEST",
                "scenario": TriggerScenarioType.SHOPFLOW_DEMO_PAYMENT_FAILURE.value,
                "application_id": app_id,
                "inference_mode_override": "mock",
            },
        )
        assert trig.status_code == 202
        run_id = trig.json()["id"]

        detail = None
        for _ in range(30):
            detail = client.get(f"/api/v1/triggers/{run_id}").json()
            if detail["run"]["status"] in {"COMPLETED", "FAILED"}:
                break
            time.sleep(0.1)

        assert detail is not None
        assert detail["run"]["status"] == "COMPLETED"
        inc_id = detail["run"]["incident_id"]
        assert inc_id is not None

        res = client.post(f"/api/v1/incidents/{inc_id}/ai-resolve")
        assert res.status_code == 200
        body = res.json()
        assert body["incident_status"] == "RESOLVED"
        assert body["verification_result"]["status"] == "PASSED"
        assert body["shopflow_recovery_proof"]["payment_status"] == "PAID"

        lm = client.get("/api/v1/learning/metrics").json()
        assert lm["total_learning_records"] >= 1


def test_start_automation_and_new_controlled_faults(monkeypatch) -> None:
    """Verify Trigger (AI paused) -> Start Automation executes 4 agents + fixture recovery + 2-pass verification + learning, and SHOPFLOW sync."""
    from sentinel.triggers.shopflow_bridge import ShopFlowClientBridge

    async def _fake_sync(
        self,
        app_url: str,
        *,
        workspace_id: str,
        sf_session_cookie=None,
        payment_session_ref=None,
        create_pending_if_missing=True,
    ):
        return {
            "connected": True,
            "base_url": "http://65.1.100.96",
            "payment_id": "pay-synced-999",
            "payment_status": "PENDING",
            "shopflow_demo_url": "http://65.1.100.96/payment/demo?sessionId=pay-synced-999",
            "demo_user": {"id": "usr_aarav_demo", "email": "aarav@shopflow.demo", "name": "Aarav Demo"},
        }

    monkeypatch.setattr(ShopFlowClientBridge, "sync_mobile_session", _fake_sync)

    settings = dataclasses.replace(load_settings(), inference_mode="mock")
    app = create_app(settings=settings, mock_provider_override=MockIntelligenceProvider(), enable_monitoring_loop=False)
    app.dependency_overrides[verify_supabase_token] = _override_admin()

    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/applications",
            json={"name": "shopflow", "cloud_provider": "AWS", "environment": "TESTING", "app_url": "http://65.1.100.96/", "region": "ap-south-1"},
        )
        assert reg.status_code == 201
        app_id = reg.json()["id"]

        sync_r = client.post(
            "/api/v1/triggers/shopflow/sync",
            json={"application_id": app_id, "payment_session_ref": "http://65.1.100.96/payment/demo?sessionId=pay-synced-999"},
        )
        assert sync_r.status_code == 200
        assert sync_r.json()["payment_id"] == "pay-synced-999"

        # Trigger HTTP 404 controlled fault with AI deferred so Start Automation executes the full 4-agent + recovery loop
        trig = client.post(
            "/api/v1/triggers/start",
            json={
                "mode": "CONTROLLED_TEST",
                "scenario": TriggerScenarioType.CONTROLLED_HTTP_404.value,
                "application_id": app_id,
                "request_count": 2,
                "interval_seconds": 0.25,
                "trigger_ai_investigation": False,
                "inference_mode_override": "mock",
            },
        )
        assert trig.status_code == 202
        run_id = trig.json()["id"]

        detail = None
        for _ in range(30):
            detail = client.get(f"/api/v1/triggers/{run_id}").json()
            if detail["run"]["status"] in {"COMPLETED", "FAILED"}:
                break
            time.sleep(0.1)

        assert detail is not None
        assert detail["run"]["status"] == "COMPLETED"
        assert detail["run"]["stats"]["status_codes"].get("404") == 2
        assert detail["run"]["incident_id"] is None

        auto_r = client.post(f"/api/v1/triggers/{run_id}/start-automation", json={"rerun_agents": False})
        assert auto_r.status_code == 200
        auto_body = auto_r.json()
        assert auto_body["incident_status"] == "RESOLVED"
        assert auto_body["verification_result"]["status"] == "PASSED"
        assert auto_body["verification_result"]["consecutive_passes"] == 2
        assert len(auto_body["agent_stages"]) == 4
        assert all(s["status"] == "SUCCEEDED" for s in auto_body["agent_stages"])



