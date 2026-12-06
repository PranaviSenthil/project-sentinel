"""Supabase authentication, RBAC, workspace isolation, and rate limiting."""

from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict, deque
from typing import Callable, Optional

from fastapi import Depends, Header, HTTPException, Request, status

from sentinel.schemas.platform import AuthenticatedUser, UserRole

logger = logging.getLogger("sentinel.auth")

ROLE_HIERARCHY: dict[UserRole, int] = {
    UserRole.VIEWER: 1,
    UserRole.OPERATOR: 2,
    UserRole.APPROVER: 3,
    UserRole.ADMIN: 4,
}


class InMemoryRateLimiter:
    """Sliding-window per-client rate limiter for API protection."""

    def __init__(self, max_requests: int = 120, window_seconds: int = 60) -> None:
        self._max = max_requests
        self._window = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> None:
        now = time.monotonic()
        bucket = self._buckets[key]
        cutoff = now - self._window
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self._max:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "error_code": "RATE_LIMIT_EXCEEDED",
                    "message": "Too many requests. Please slow down.",
                },
            )
        bucket.append(now)


async def verify_supabase_token(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_workspace_id: Optional[str] = Header(default=None),
) -> AuthenticatedUser:
    """Verify Bearer JWT against Supabase Auth and resolve workspace role."""
    # Allow explicit test-harness dependency override via app.state.auth_verifier_override
    override = getattr(request.app.state, "auth_verifier_override", None)
    if override is not None:
        return await override(request, authorization, x_workspace_id)

    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "AUTHENTICATION_REQUIRED",
                "message": "Valid Bearer access token required.",
            },
        )

    token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_TOKEN",
                "message": "Empty authentication token.",
            },
        )

    db = getattr(request.app.state, "db_manager", None)
    platform_store = getattr(request.app.state, "platform_store", None)
    if db is None or not db.is_supabase_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error_code": "AUTH_SERVICE_UNAVAILABLE",
                "message": "Supabase authentication is not configured on the server.",
            },
        )

    try:
        client = db.get_anon_supabase()
        user_resp = await asyncio.to_thread(client.auth.get_user, token)
        sb_user = getattr(user_resp, "user", None)
        if sb_user is None:
            raise ValueError("Token rejected by Supabase Auth")
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error_code": "INVALID_OR_EXPIRED_TOKEN",
                "message": "Authentication token could not be verified.",
            },
        ) from exc

    user_id = str(sb_user.id)
    email = getattr(sb_user, "email", "") or ""
    meta = getattr(sb_user, "user_metadata", None) or {}
    full_name = str(meta.get("full_name", "") or "")

    if platform_store is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error_code": "STORE_UNAVAILABLE",
                "message": "Platform store is unavailable.",
            },
        )

    profile_ws = await platform_store.ensure_user_and_workspace(
        user_id=user_id,
        email=email,
        full_name=full_name,
        requested_workspace_id=x_workspace_id,
    )
    return AuthenticatedUser(
        user_id=user_id,
        email=email,
        full_name=profile_ws["full_name"],
        workspace_id=profile_ws["workspace_id"],
        role=UserRole(profile_ws["role"]),
    )


def require_role(*allowed_roles: UserRole) -> Callable:
    """FastAPI dependency enforcing RBAC roles on protected endpoints."""

    async def _guard(
        user: AuthenticatedUser = Depends(verify_supabase_token),
    ) -> AuthenticatedUser:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error_code": "INSUFFICIENT_PERMISSIONS",
                    "message": (
                        f"Role '{user.role.value}' is not authorized for this action. "
                        f"Required: {[r.value for r in allowed_roles]}"
                    ),
                },
            )
        return user

    return _guard


async def optional_authenticated_user(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_workspace_id: Optional[str] = Header(default=None),
) -> Optional[AuthenticatedUser]:
    """Resolve authenticated user when Bearer header is provided; None otherwise."""
    if not authorization:
        return None
    return await verify_supabase_token(request, authorization, x_workspace_id)
