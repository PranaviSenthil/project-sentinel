"""Tests for FastAPI endpoints, error handling, audit timeline, and secret redaction."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentinel.api.app import create_app
from sentinel.logging_utils import redact_secrets


def test_secret_redaction_never_exposes_keys():
    raw = "ADAPTION_API_KEY=sk-secret-123456789 Bearer tok-abcdef123456"
    redacted = redact_secrets(raw)
    assert "sk-secret-123456789" not in redacted
    assert "tok-abcdef123456" not in redacted
    assert "[REDACTED]" in redacted


def test_fastapi_endpoints_lifecycle(settings):
    app = create_app(settings=settings)
    client = TestClient(app)

    # 1. GET /health
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["execution_enabled"] is False

    # 2. GET /api/v1/capabilities
    caps = client.get("/api/v1/capabilities")
    assert caps.status_code == 200
    assert len(caps.json()["demo_scenarios"]) == 14

    # 3. POST /api/v1/demo/{scenario_id}
    demo_resp = client.post("/api/v1/demo/bad_deployment")
    assert demo_resp.status_code == 200
    body = demo_resp.json()
    incident_id = body["incident_id"]
    assert body["incident_type"] == "BAD_DEPLOYMENT"
    assert body["risk_policy"]["execution_performed"] is False

    # 4. POST /api/v1/incidents/analyze
    analyze_resp = client.post(
        "/api/v1/incidents/analyze",
        json={
            "telemetry": {
                "telemetry_id": "tel-api-1",
                "service_id": "svc-api-test",
                "service_name": "API Test Service",
                "resource_id": "ctr-api-1",
                "resource_type": "DOCKER_CONTAINER",
                "provider": "DOCKER",
                "environment": "STAGING",
                "resource_status": "RUNNING",
            }
        },
    )
    assert analyze_resp.status_code == 200
    assert analyze_resp.json()["early_terminated"] is True

    # 5. GET /api/v1/incidents
    listed = client.get("/api/v1/incidents")
    assert listed.status_code == 200
    assert len(listed.json()) == 2

    # 6. GET /api/v1/incidents/{incident_id}
    fetched = client.get(f"/api/v1/incidents/{incident_id}")
    assert fetched.status_code == 200
    assert fetched.json()["incident_id"] == incident_id

    # 7. GET /api/v1/incidents/{incident_id}/timeline
    timeline = client.get(f"/api/v1/incidents/{incident_id}/timeline")
    assert timeline.status_code == 200
    assert len(timeline.json()["audit_records"]) == 4
    assert len(timeline.json()["timeline"]) >= 6

    # 8. Error handling: 404 unknown incident, 404 unknown scenario, 422 invalid telemetry
    assert client.get("/api/v1/incidents/inc-missing").status_code == 404
    assert client.post("/api/v1/demo/nonexistent").status_code == 404
    assert client.post("/api/v1/incidents/analyze", json={"telemetry": {}}).status_code == 422


def test_live_mode_fails_loudly_without_api_key(monkeypatch, settings):
    monkeypatch.delenv("ADAPTION_API_KEY", raising=False)
    app = create_app(settings=settings)
    client = TestClient(app)

    resp = client.post("/api/v1/demo/healthy", json={"inference_mode": "live"})
    assert resp.status_code == 503
    assert resp.json()["error_code"] == "ADAPTION_AUTH_UNAVAILABLE"
