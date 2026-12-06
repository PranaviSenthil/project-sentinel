"""Universal Integration Framework base contracts, SSRF guard, and telemetry sanitization."""

from __future__ import annotations

import ipaddress
import os
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

from sentinel.logging_utils import redact_secrets
from sentinel.schemas.platform import IntegrationCapabilityState
from sentinel.schemas.telemetry import NormalizedTelemetry

_PII_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b\d{4}(?:[ -]\d{4}){2,3}\b|\b\d{13,16}\b"), "[REDACTED_CARD]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"(password|secret|token|authorization)\s*[=:]\s*[^\s,;\"']+", re.IGNORECASE), r"\1=[REDACTED]"),
    (re.compile(r"(postgres(?:ql)?://[^:]+:)([^@]+)(@)", re.IGNORECASE), r"\1[REDACTED]\3"),
)

_PROMPT_INJECTION_RE = re.compile(
    r"(ignore previous instructions|system prompt|execute command|rm -rf|drop table)",
    re.IGNORECASE,
)


def sanitize_untrusted_text(text: str, max_length: int = 1000) -> str:
    """Redact secrets/PII and neutralize potential prompt-injection markers in telemetry/logs."""
    if not text:
        return ""
    cleaned = redact_secrets(text)
    for pattern, replacement in _PII_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    if _PROMPT_INJECTION_RE.search(cleaned):
        cleaned = f"[UNTRUSTED_TELEMETRY_TEXT] {cleaned}"
    return cleaned[:max_length]


def validate_safe_target_url(url: str) -> str:
    """Validate URL scheme and block cloud instance metadata SSRF targets."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Unsupported or invalid target URL: {url!r}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Target URL missing hostname.")
    if host in {"metadata.google.internal", "169.254.169.254", "fd00:ec2::254"}:
        raise ValueError(f"Blocked SSRF target hostname: {host}")

    try:
        ip = ipaddress.ip_address(host)
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError(f"Blocked link-local/unspecified IP target: {host}")
        if (
            os.getenv("SENTINEL_BLOCK_PRIVATE_IPS", "false").lower() == "true"
            and ip.is_private
        ):
            raise ValueError(f"Blocked private IP target under strict SSRF policy: {host}")
    except ValueError as exc:
        if "Blocked" in str(exc):
            raise
    return url.strip()


@dataclass(frozen=True)
class ConnectionTestResult:
    connected: bool
    capability_state: IntegrationCapabilityState
    message: str
    verified_permissions: list[str] = field(default_factory=list)
    discovered_count: int = 0
    details: dict[str, Any] = field(default_factory=dict)


class IntegrationAdapter(ABC):
    """Universal adapter contract across cloud, container, DB, HTTP, OS, and observability providers."""

    provider_key: str
    category: str

    @abstractmethod
    async def test_connection(self, config: dict[str, Any]) -> ConnectionTestResult:
        """Validate live connectivity without faking success."""

    @abstractmethod
    async def discover_resources(self, config: dict[str, Any]) -> list[dict[str, Any]]:
        """Discover actual resources exposed by this integration."""

    @abstractmethod
    async def collect_telemetry(
        self,
        config: dict[str, Any],
        *,
        application_id: str,
        application_name: str,
        environment: str,
        resource_id: Optional[str] = None,
    ) -> NormalizedTelemetry:
        """Collect live metrics, logs, events, and health probes into NormalizedTelemetry."""

    @abstractmethod
    def supported_recovery_actions(self) -> list[str]:
        """Standardized ActionId values this adapter can execute when explicitly authorized."""

    @abstractmethod
    async def verify_permissions(self, config: dict[str, Any]) -> dict[str, Any]:
        """Verify read-only vs recovery execution permissions."""

    @abstractmethod
    async def verify_recovery(
        self, config: dict[str, Any], resource_id: str
    ) -> dict[str, Any]:
        """Independently check post-recovery health for a target resource."""
