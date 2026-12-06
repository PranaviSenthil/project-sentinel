"""Regression tests for Supabase signup/signin email normalization, mailer error handling, and favicon."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from sentinel.api.app import create_app
from sentinel.schemas.platform import SignInRequest, SignUpRequest


def test_email_normalization_and_validation():
    req = SignUpRequest(
        email="  ABC@Gmail.com  ",
        password="StrongPassword123!",
        full_name="  Jane Doe  ",
        workspace_name="  ",
    )
    assert req.email == "abc@gmail.com"
    assert req.full_name == "Jane Doe"
    assert req.workspace_name is None

    signin = SignInRequest(email="  Operator@Sentinel.IO ", password="secret")
    assert signin.email == "operator@sentinel.io"

    with pytest.raises(ValueError):
        SignUpRequest(email="invalid-email-format", password="StrongPassword123!")


def test_signup_handles_supabase_shared_mailer_rejection_via_admin_create_user(settings):
    app = create_app(settings=settings, enable_monitoring_loop=False)

    class MailerError(Exception):
        def __init__(self, code: str, message: str):
            super().__init__(message)
            self.code = code
            self.message = message

    fake_user = SimpleNamespace(
        id="11111111-1111-1111-1111-111111111111",
        email="abc@gmail.com",
        email_confirmed_at="2026-12-06T00:00:00Z",
        user_metadata={"full_name": "Alex"},
    )
    fake_session = SimpleNamespace(
        access_token="jwt-real-token",
        refresh_token="refresh-tok",
        expires_in=3600,
    )

    anon_client = SimpleNamespace(
        auth=SimpleNamespace(
            sign_up=MagicMock(
                side_effect=MailerError("email_address_invalid", 'Email address "abc@gmail.com" is invalid')
            ),
            sign_in_with_password=MagicMock(
                return_value=SimpleNamespace(user=fake_user, session=fake_session)
            ),
            get_user=MagicMock(return_value=SimpleNamespace(user=fake_user)),
        )
    )
    admin_create = MagicMock(return_value=SimpleNamespace(user=fake_user))
    svc_client = SimpleNamespace(
        auth=SimpleNamespace(admin=SimpleNamespace(create_user=admin_create))
    )

    fake_db = SimpleNamespace(
        is_supabase_configured=True,
        _supabase_service_key="sb_secret_test",
        get_anon_supabase=lambda: anon_client,
        get_service_supabase=lambda: svc_client,
    )
    app.state.db_manager = fake_db
    client = TestClient(app)

    resp = client.post(
        "/api/v1/auth/signup",
        json={
            "email": "  Abc@Gmail.com ",
            "password": "StrongPassword123!",
            "full_name": "Alex",
            "workspace_name": "SRE Team",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["access_token"] == "jwt-real-token"
    assert body["email_confirmation_required"] is False
    assert body["user"]["email"] == "abc@gmail.com"
    assert body["workspace"]["role"] == "admin"
    assert admin_create.call_count == 1
    assert admin_create.call_args[0][0]["email"] == "abc@gmail.com"

    # Verify /api/v1/auth/me validates Bearer token and returns workspace
    me_resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer jwt-real-token"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["user"]["email"] == "abc@gmail.com"
    assert len(me_resp.json()["workspaces"]) == 1


def test_signup_returns_409_on_duplicate_email(settings):
    app = create_app(settings=settings, enable_monitoring_loop=False)

    class DupError(Exception):
        code = "user_already_exists"
        message = "User already registered"

    anon_client = SimpleNamespace(
        auth=SimpleNamespace(sign_up=MagicMock(side_effect=DupError()))
    )
    app.state.db_manager = SimpleNamespace(
        is_supabase_configured=True,
        _supabase_service_key="sb_secret_test",
        get_anon_supabase=lambda: anon_client,
    )
    client = TestClient(app)
    resp = client.post(
        "/api/v1/auth/signup",
        json={"email": "abc@gmail.com", "password": "StrongPassword123!"},
    )
    assert resp.status_code == 409
    assert resp.json()["error_code"] == "EMAIL_ALREADY_REGISTERED"


def test_frontend_favicon_assets_exist():
    root = Path(__file__).resolve().parents[1]
    assert (root / "frontend" / "public" / "favicon.ico").exists()
    assert (root / "frontend" / "public" / "favicon.svg").exists()


def test_signup_invalid_email_returns_clean_422_json(settings):
    app = create_app(settings=settings, enable_monitoring_loop=False)
    client = TestClient(app)
    resp = client.post(
        "/api/v1/auth/signup",
        json={"email": "bad-email", "password": "StrongPassword123!"},
    )
    assert resp.status_code == 422
    assert resp.json()["error_code"] == "VALIDATION_ERROR"
