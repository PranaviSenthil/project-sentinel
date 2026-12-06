"""In-app notification persistence + configurable external Slack/Webhook/SMTP dispatcher."""

from __future__ import annotations

import asyncio
import logging
import os
import smtplib
from email.message import EmailMessage
from typing import Any, Optional

import httpx

from sentinel.database.repositories import PlatformStore
from sentinel.orchestration.jobs import RealtimeEventBus

logger = logging.getLogger("sentinel.notifications")


class NotificationDispatcher:
    """Persists notifications durably to PostgreSQL and optionally delivers to configured webhooks/SMTP."""

    def __init__(self, *, store: PlatformStore, bus: RealtimeEventBus) -> None:
        self._store = store
        self._bus = bus

    @staticmethod
    def get_channel_status() -> dict[str, Any]:
        webhook = bool(os.getenv("SENTINEL_WEBHOOK_URL", "").strip())
        slack = bool(os.getenv("SENTINEL_SLACK_WEBHOOK_URL", "").strip())
        smtp = bool(
            os.getenv("SENTINEL_SMTP_HOST", "").strip()
            and os.getenv("SENTINEL_NOTIFY_EMAIL_TO", "").strip()
        )
        return {
            "in_app": True,
            "webhook_configured": webhook,
            "slack_configured": slack,
            "email_smtp_configured": smtp,
        }

    async def dispatch(
        self,
        workspace_id: str,
        *,
        category: str,
        severity: str,
        title: str,
        message: str,
        incident_id: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> Optional[dict[str, Any]]:
        payload = {
            "category": category,
            "severity": severity,
            "title": title[:160],
            "message": message[:800],
            "incident_id": incident_id,
            "metadata": metadata or {},
        }
        saved: Optional[dict[str, Any]] = None
        try:
            saved = await self._store.create_notification(workspace_id, payload)
        except Exception as exc:
            logger.warning("Failed persisting notification (%s): %s", category, exc)

        await self._bus.publish(
            "notification.created",
            {"workspace_id": workspace_id, **(saved or payload)},
        )

        # Deliver to external channels ONLY when explicitly configured with valid destinations
        webhook_url = os.getenv("SENTINEL_WEBHOOK_URL", "").strip()
        slack_url = os.getenv("SENTINEL_SLACK_WEBHOOK_URL", "").strip()
        if webhook_url.startswith(("http://", "https://")):
            await self._post_json(webhook_url, {"workspace_id": workspace_id, **payload})
        if slack_url.startswith(("http://", "https://")):
            await self._post_json(
                slack_url,
                {"text": f"[SENTINEL][{severity}] {title}\n{message}"},
            )
        if os.getenv("SENTINEL_SMTP_HOST", "").strip() and os.getenv("SENTINEL_NOTIFY_EMAIL_TO", "").strip():
            await asyncio.to_thread(self._send_smtp, title, message, severity)

        return saved

    async def _post_json(self, url: str, body: dict[str, Any]) -> None:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(url, json=body)
        except Exception as exc:
            logger.warning("External webhook delivery failed: %s", exc)

    def _send_smtp(self, subject: str, body: str, severity: str) -> None:
        host = os.getenv("SENTINEL_SMTP_HOST", "").strip()
        port = int(os.getenv("SENTINEL_SMTP_PORT", "587"))
        sender = os.getenv("SENTINEL_SMTP_FROM", "sentinel@localhost").strip()
        recipient = os.getenv("SENTINEL_NOTIFY_EMAIL_TO", "").strip()
        user = os.getenv("SENTINEL_SMTP_USER", "").strip()
        pw = os.getenv("SENTINEL_SMTP_PASSWORD", "").strip()
        msg = EmailMessage()
        msg["Subject"] = f"[SENTINEL {severity}] {subject}"
        msg["From"] = sender
        msg["To"] = recipient
        msg.set_content(body)
        try:
            with smtplib.SMTP(host, port, timeout=8) as s:
                if os.getenv("SENTINEL_SMTP_TLS", "true").lower() == "true":
                    s.starttls()
                if user and pw:
                    s.login(user, pw)
                s.send_message(msg)
        except Exception as exc:
            logger.warning("SMTP notification delivery failed: %s", exc)
