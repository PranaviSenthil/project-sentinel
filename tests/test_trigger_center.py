"""Tests for Live Trigger Center, Controlled Failure Fixture, SSRF guards, and DB separation."""

from __future__ import annotations

import asyncio
import dataclasses
import time
import pytest
from fastapi.testclient import TestClient

from sentinel.api.app import create_app
from sentinel.auth.security import AuthenticatedUser, UserRole, verify_supabase_token
from sentinel.config import load_settings
from sentinel.integrations.aws_adapter import AwsMultiServiceAdapter
from sentinel.providers.mock_provider import MockIntelligenceProvider
from sentinel.triggers.fixture import ControlledFailureFixture
from sentinel.triggers.service import validate_trigger_target_url


def _override_user(role: UserRole = UserRole.ADMIN):
    async def _dep() -> AuthenticatedUser:
        return AuthenticatedUser(
            user_id="user-trigger-test",
            email="operator@sentinel.local",
            full_name="Test Operator",
            workspace_id="ws-trigger-test",
            role=role,
        )

    return _dep


def test_ssrf_guard_blocks_loopback_and_metadata_for_mode_a() -> None:
    for blocked in (
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal/",
        "http://127.0.0.1:8000/health",
        "http://localhost:5173/",
        "http://10.0.0.5/internal",
        "ftp://example.com/resource",
    ):
        with pytest.raises(ValueError):
            validate_trigger_target_url(blocked)

    assert validate_trigger_target_url("http://65.1.100.96/") == "http://65.1.100.96/"


def test_aws_sts_asia_requires_session_token() -> None:
    adapter = AwsMultiServiceAdapter()
    with pytest.raises(ValueError, match="aws_session_token"):
        adapter._build_session(
            {
                "aws_access_key_id": "ASIAQTESTTEMPKEY1234",
                "aws_secret_access_key": "dummy-secret",
                "region": "ap-south-1",
            }
        )


def test_controlled_failure_fixture_modes() -> None:
    import httpx

    fixture = ControlledFailureFixture()
    try:
        url_503 = fixture.configure_correlation("c-503", mode="http_503")
        with httpx.Client(timeout=5.0) as client:
            r_unauth = client.get(url_503)
            assert r_unauth.status_code == 401

            r_503 = client.get(
                url_503,
                headers={"X-Sentinel-Fixture-Token": fixture.token, "X-Sentinel-Correlation-Id": "c-503"},
            )
            assert r_503.status_code == 503

            fixture.mark_recovered("c-503")
            r_200 = client.get(
                url_503,
                headers={"X-Sentinel-Fixture-Token": fixture.token, "X-Sentinel-Correlation-Id": "c-503"},
            )
            assert r_200.status_code == 200
    finally:
        fixture.stop()


def test_trigger_api_validation_capabilities_and_controlled_e2e() -> None:
    settings = dataclasses.replace(load_settings(), inference_mode="mock")
    mock_prov = MockIntelligenceProvider()
    app = create_app(
        settings=settings,
        mock_provider_override=mock_prov,
        enable_monitoring_loop=False,
    )
    app.dependency_overrides[verify_supabase_token] = _override_user(UserRole.ADMIN)

    with TestClient(app) as client:
        # 1. Capabilities check shows HTTP scenarios enabled & infra stress gated
        caps = client.get("/api/v1/triggers/capabilities")
        assert caps.status_code == 200
        cap_json = caps.json()
        assert cap_json["scenarios"]["CONTROLLED_HTTP_503"]["enabled"] is True
        assert cap_json["scenarios"]["INFRA_DOCKER_STOP"]["enabled"] is False
        assert "disposable" in cap_json["scenarios"]["INFRA_DOCKER_STOP"]["disabled_reason"].lower()

        # 2. Invalid HTTP method rejected by Pydantic (422)
        bad_method = client.post(
            "/api/v1/triggers/start",
            json={
                "mode": "CONTROLLED_TEST",
                "scenario": "CONTROLLED_HTTP_503",
                "method": "DELETE",
            },
        )
        assert bad_method.status_code == 422

        # 3. Request count > 50 rejected by Pydantic (422)
        bad_count = client.post(
            "/api/v1/triggers/start",
            json={
                "mode": "CONTROLLED_TEST",
                "scenario": "CONTROLLED_HTTP_503",
                "request_count": 500,
            },
        )
        assert bad_count.status_code == 422

        # 4. Gated infra scenario rejected cleanly with 403
        blocked_infra = client.post(
            "/api/v1/triggers/start",
            json={
                "mode": "CONTROLLED_TEST",
                "scenario": "INFRA_DOCKER_STOP",
            },
        )
        assert blocked_infra.status_code == 403

        # 5. Start full controlled AI verification & wait for completion
        started = client.post(
            "/api/v1/triggers/start",
            json={
                "mode": "CONTROLLED_TEST",
                "scenario": "CONTROLLED_RECOVERY_VERIFICATION",
                "request_count": 2,
                "interval_seconds": 0.25,
                "trigger_ai_investigation": True,
                "inference_mode_override": "mock",
            },
        )
        assert started.status_code == 202
        run_id = started.json()["id"]

        detail = None
        for _ in range(40):
            r = client.get(f"/api/v1/triggers/{run_id}")
            assert r.status_code == 200
            detail = r.json()
            if detail["run"]["status"] in {"COMPLETED", "FAILED", "STOPPED"}:
                break
            time.sleep(0.15)

        assert detail is not None
        assert detail["run"]["status"] == "COMPLETED"
        assert detail["run"]["execution_origin"] == "CONTROLLED_TEST"
        assert detail["run"]["recovery_execution_id"] is not None
        assert detail["run"]["verification_result_id"] is not None
        assert len(detail["requests"]) == 3  # 2 initial 503 probes + 1 recovery verification 200 probe
        assert detail["incident"] is not None
        assert detail["incident"]["is_controlled_test"] is True

        # 6. Production analytics excludes controlled test by default
        ov = client.get("/api/v1/analytics/overview?include_simulated=false&include_controlled_tests=false")
        assert ov.status_code == 200
        assert ov.json()["incidents_total"] == 0
        assert ov.json()["controlled_test_incidents_total"] == 1
