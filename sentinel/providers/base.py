"""Abstract intelligence provider interface and standardized error/response models."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional

from sentinel.schemas.incident import TokenUsageMetrics
from sentinel.schemas.taxonomy import AgentName, InferenceMode


class ProviderError(Exception):
    """Base error raised by an intelligence provider with optional usage telemetry."""

    def __init__(
        self,
        message: str,
        *,
        token_usage: Optional[TokenUsageMetrics] = None,
        api_call_count: int = 0,
        failure_category: str = "PROVIDER_FAILURE",
    ) -> None:
        super().__init__(message)
        self.token_usage = token_usage
        self.api_call_count = api_call_count
        self.failure_category = failure_category


class ProviderAuthenticationError(ProviderError):
    """Raised when provider API credentials are missing or invalid."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        kwargs.setdefault("failure_category", "AUTHENTICATION_FAILURE")
        super().__init__(message, **kwargs)


class ProviderTimeoutError(ProviderError):
    """Raised when an inference request exceeds the configured timeout."""


class ProviderUnavailableError(ProviderError):
    """Raised on transient or upstream provider failures after bounded retries."""


class ProviderInvalidResponseError(ProviderError):
    """Raised when provider returns empty, incomplete, refused, or schema-invalid output."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        kwargs.setdefault("failure_category", "EMPTY_OR_INCOMPLETE_RESPONSE")
        super().__init__(message, **kwargs)


@dataclass(frozen=True)
class InferenceRequest:
    """Standardized input passed from an agent to an intelligence provider."""

    agent_name: AgentName
    instructions: str
    input_payload: str
    schema_name: str
    model: Optional[str] = None
    timeout_seconds: Optional[float] = None
    temperature: Optional[float] = None
    max_output_tokens: Optional[int] = None
    reasoning_effort: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class InferenceResponse:
    """Standardized response returned by an intelligence provider."""

    raw_text: str
    provider_name: str
    inference_mode: InferenceMode
    model_id: str
    latency_ms: float
    token_usage: Optional[TokenUsageMetrics] = None
    provider_response_id: Optional[str] = None
    api_call_count: int = 1
    response_status: Optional[str] = None


class IntelligenceProvider(ABC):
    """Abstract interface implemented by AdaptionProvider and MockIntelligenceProvider."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Human-readable provider identifier."""

    @property
    @abstractmethod
    def inference_mode(self) -> InferenceMode:
        """Whether this provider executes live Adaption API calls or offline mocks."""

    @abstractmethod
    async def generate(self, request: InferenceRequest) -> InferenceResponse:
        """Execute a single structured inference call and return InferenceResponse."""
