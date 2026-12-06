"""Unit tests for restricted SentinelReadOnlyDiagnostics parsing, container classification, and read-only safety."""

from __future__ import annotations

import pytest

from sentinel.agents.detector import evaluate_deterministic_detection_rules
from sentinel.config import ThresholdConfig
from sentinel.database.repositories import PlatformStore
from sentinel.integrations.docker_adapter import DockerAdapter
from sentinel.integrations.ssm_diagnostics import (
    AUTHORIZED_SSM_DOCUMENT,
    build_ssm_normalized_telemetry,
    classify_docker_container,
    parse_sentinel_diagnostic_output,
)
from sentinel.recovery.engine import RecoveryExecutionEngine
from sentinel.repositories.memory import InMemoryIncidentRepository
from sentinel.scenarios.catalog import DEMO_SCENARIOS
from sentinel.schemas.platform import RecoveryExecutionMode, RecoveryState
from sentinel.schemas.taxonomy import InferenceMode, MetricAvailability, ResourceStatus
from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.providers.mock_provider import MockIntelligenceProvider

_SAMPLE_RAW_STDOUT = """ip-172-31-6-43
 23:21:14 up  6:47,  2 users,  load average: 0.00, 0.03, 0.00
               total        used        free      shared  buff/cache   available
Mem:             909         679          60           3         285         229
Swap:              0           0           0
Filesystem       Size  Used Avail Use% Mounted on
/dev/root         24G  4.2G   19G  19% /
tmpfs            455M     0  455M   0% /dev/shm
CONTAINER ID   IMAGE                          COMMAND                  CREATED       STATUS                   PORTS                                                                         NAMES
7764b25610d5   caddy:2-alpine                 "caddy run --config …"   6 hours ago   Up 6 hours               80/tcp, 443/tcp, 2019/tcp, 443/udp, 0.0.0.0:80->8080/tcp, [::]:80->8080/tcp   trivora-edge-1
aa84e2accc4b   trivora-api:20261205T165848Z   "docker-entrypoint.s…"   6 hours ago   Up 6 hours (healthy)                                                                                   trivora-api-1
8cadb8760a7d   trivora-web:20261205T165848Z   "docker-entrypoint.s…"   6 hours ago   Up 6 hours (healthy)                                                                                   trivora-web-1
553246b3807d   hello-world                    "/hello"                 7 hours ago   Exited (0) 7 hours ago                                                                                 laughing_greider
CONTAINER ID   NAME             CPU %     MEM USAGE / LIMIT     MEM %     NET I/O           BLOCK I/O     PIDS
7764b25610d5   trivora-edge-1   0.00%     13.35MiB / 909.4MiB   1.47%     47.5MB / 47.6MB   58.9MB / 0B   9
aa84e2accc4b   trivora-api-1    0.00%     56.8MiB / 909.4MiB    6.25%     1.57MB / 1.03MB   104MB / 0B    15
8cadb8760a7d   trivora-web-1    0.00%     73.46MiB / 909.4MiB   8.08%     369kB / 46MB      45.5MB / 0B   11
"""


def test_parse_real_sentinel_diagnostics_and_classify_containers() -> None:
    from sentinel.integrations.base import sanitize_untrusted_text

    # Space-aligned multi-column free -m row must never be mistreated as a credit card number
    sanitized = sanitize_untrusted_text("Mem:             909         720          50           3         260         189", 500)
    assert "[REDACTED_CARD]" not in sanitized
    assert "909" in sanitized

    parsed = parse_sentinel_diagnostic_output(_SAMPLE_RAW_STDOUT)
    assert parsed["hostname"] == "ip-172-31-6-43"
    assert parsed["uptime"]["load_avg_5m"] == 0.03
    assert parsed["memory"]["mem_total_mb"] == 909.0
    assert parsed["memory"]["mem_used_mb"] == 679.0
    assert parsed["memory"]["mem_available_mb"] == 229.0
    assert parsed["memory"]["mem_utilization_percent"] == pytest.approx(74.7, abs=0.1)
    assert parsed["primary_filesystem"]["mounted_on"] == "/"
    assert parsed["primary_filesystem"]["use_percent"] == 19.0
    assert len(parsed["containers"]) == 4

    by_name = {c["name"]: c for c in parsed["containers"]}
    assert by_name["trivora-edge-1"]["image_name"] == "caddy"
    assert by_name["trivora-edge-1"]["image_version"] == "2-alpine"
    assert by_name["trivora-api-1"]["health_status"] == "healthy"
    assert by_name["trivora-web-1"]["mem_percent"] == 8.08
    assert by_name["trivora-edge-1"]["net_rx_bytes_cumulative"] == pytest.approx(47_500_000.0)
    assert by_name["laughing_greider"]["state"] == "exited"
    assert by_name["laughing_greider"]["exit_code"] == 0

    norm = build_ssm_normalized_telemetry(
        {
            "ok": True,
            "status": "Success",
            "ssm_command_id": "cmd-test-123",
            "execution_elapsed_ms": 2132.0,
            "parsed": parsed,
        },
        instance_id="i-075d06945aa099fba",
        region="ap-south-1",
        application_id="app-1",
        application_name="shopflow",
        environment="TESTING",
    )
    thresholds = ThresholdConfig()
    # Neither host nor any of the 4 containers (including exited(0) hello-world) should raise false incidents
    host_det = evaluate_deterministic_detection_rules(norm["host_telemetry"], thresholds)
    assert host_det.incident_detected is False
    for ctel in norm["container_telemetries"]:
        cdet = evaluate_deterministic_detection_rules(ctel, thresholds)
        assert cdet.incident_detected is False, f"Unexpected anomaly on {ctel.resource_id}: {cdet.abnormal_conditions}"


def test_unexpected_service_exit_is_flagged_while_oneshot_is_not() -> None:
    oneshot = classify_docker_container(
        {"name": "laughing_greider", "image_name": "hello-world", "command": '"/hello"', "state": "exited", "exit_code": 0, "ports": []}
    )
    assert oneshot["lifecycle_kind"] == "ONE_SHOT_COMPLETED"
    assert oneshot["is_anomaly"] is False

    unexpected_service_stop = classify_docker_container(
        {"name": "trivora-api-1", "image_name": "trivora-api", "command": '"node server.js"', "state": "exited", "exit_code": 0, "ports": []},
        prior_resource={"health_status": "RUNNING", "metadata": {"lifecycle_kind": "LONG_RUNNING_SERVICE"}},
    )
    assert unexpected_service_stop["is_anomaly"] is True
    assert unexpected_service_stop["resource_status"] == ResourceStatus.EXITED.value


def test_failed_ssm_collection_does_not_report_zero_utilization() -> None:
    norm = build_ssm_normalized_telemetry(
        {
            "ok": False,
            "status": "AccessDenied",
            "ssm_command_id": None,
            "error_message": "ssm:SendCommand denied",
            "parsed": None,
        },
        instance_id="i-075d06945aa099fba",
        region="ap-south-1",
        application_id="app-1",
        application_name="shopflow",
        environment="TESTING",
    )
    assert norm["ok"] is False
    for m in norm["host_telemetry"].metrics:
        assert m.availability == MetricAvailability.MISSING
        assert m.value is None


@pytest.mark.asyncio
async def test_read_only_ssm_keeps_live_docker_recovery_blocked() -> None:
    store = PlatformStore()
    repo = InMemoryIncidentRepository()
    await store.create_integration(
        "ws-ro",
        {
            "provider_key": "docker",
            "display_name": "Remote Docker SSM",
            "category": "Containers",
            "config": {"mode": "aws_ssm", "instance_id": "i-075d06945aa099fba"},
        },
    )
    integs = await store.list_integrations("ws-ro")
    await store.update_integration_status(
        "ws-ro",
        integs[0]["id"],
        status="CONNECTED_AND_VERIFIED",
        capability_state="CONNECTED_AND_VERIFIED",
        verified=True,
    )
    await store.upsert_resource(
        "ws-ro",
        {
            "external_resource_id": "trivora-api-1",
            "name": "trivora-api-1",
            "resource_type": "DOCKER_CONTAINER",
            "provider": "DOCKER",
            "environment": "TESTING",
            "permissions_verified": True,
        },
    )
    await store.create_policy(
        "ws-ro",
        {
            "name": "Live Enabled Policy",
            "environment": "TESTING",
            "live_execution_enabled": True,
            "allowed_actions": ["RESTART_DOCKER_CONTAINER"],
        },
    )
    from sentinel.config import load_settings
    orch = IncidentOrchestrator(settings=load_settings(), provider=MockIntelligenceProvider(), repository=repo)
    analysis = await orch.analyze(DEMO_SCENARIOS["docker_container_stopped"].telemetry, workspace_id="ws-ro")
    assert analysis.planner_output and analysis.planner_output.proposed_actions
    prop = analysis.planner_output.proposed_actions[0]
    await store.upsert_resource(
        "ws-ro",
        {
            "external_resource_id": prop.target_resource_id,
            "name": prop.target_resource_id,
            "resource_type": "DOCKER_CONTAINER",
            "provider": "DOCKER",
            "environment": "STAGING",
            "permissions_verified": True,
        },
    )
    await store.create_policy(
        "ws-ro",
        {
            "name": "Live Enabled Staging Policy",
            "environment": "STAGING",
            "enabled": True,
            "live_execution_enabled": True,
            "allowed_actions": ["RESTART_DOCKER_CONTAINER"],
        },
    )
    appr = await store.create_approval_request(
        "ws-ro",
        {
            "incident_id": analysis.incident_id,
            "proposal_id": prop.proposal_id,
            "action_id": prop.action_id.value,
            "target_resource_id": prop.target_resource_id,
            "environment": "TESTING",
            "risk_decision": "HUMAN_APPROVAL_REQUIRED",
            "requested_by": "admin@sentinel.local",
        },
    )
    await store.decide_approval("ws-ro", appr["id"], decision="APPROVED", decided_by="approver@sentinel.local", reason="Test gating")

    engine = RecoveryExecutionEngine(store=store, incident_repo=repo)
    assert DockerAdapter().supported_recovery_actions() == ["COLLECT_DIAGNOSTICS", "INSPECT_METRICS"]
    assert AUTHORIZED_SSM_DOCUMENT == "SentinelReadOnlyDiagnostics"

    rec = await engine.execute_action(
        workspace_id="ws-ro",
        actor="admin@sentinel.local",
        incident_id=analysis.incident_id,
        proposal_id=prop.proposal_id,
        action_id="RESTART_DOCKER_CONTAINER",
        target_resource_id=prop.target_resource_id,
        mode=RecoveryExecutionMode.LIVE,
        approval_request_id=appr["id"],
    )
    assert rec["status"] == RecoveryState.BLOCKED.value
    assert "SentinelReadOnlyDiagnostics" in (rec.get("error") or "")
