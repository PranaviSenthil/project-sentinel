"""Unit and regression tests for AdaptionProvider response extraction, sync/async bridge, and error handling."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from adaption import APITimeoutError, AuthenticationError, RateLimitError

from sentinel.config import AgentInferenceConfig, SentinelSettings
from sentinel.providers.adaption_provider import (
    AdaptionProvider,
    extract_response_text,
    extract_usage_metrics,
)
from sentinel.providers.base import (
    InferenceRequest,
    ProviderAuthenticationError,
    ProviderInvalidResponseError,
    ProviderTimeoutError,
    ProviderUnavailableError,
)
from sentinel.schemas.taxonomy import AgentName, InferenceMode


def _sample_request() -> InferenceRequest:
    return InferenceRequest(
        agent_name=AgentName.DETECTOR,
        instructions="Return JSON",
        input_payload='{"test": true}',
        schema_name="DetectorOutput",
    )


def test_adaption_provider_requires_api_key(monkeypatch):
    monkeypatch.delenv("ADAPTION_API_KEY", raising=False)
    settings = SentinelSettings(inference_mode="live")
    with pytest.raises(ProviderAuthenticationError):
        AdaptionProvider(settings=settings)


def test_extract_response_text_from_output_content_blocks():
    # Simulates SDK response where output_text is empty but message content block holds valid text
    resp = SimpleNamespace(
        status="completed",
        error=None,
        incomplete_details=None,
        output_text="",
        output=[
            SimpleNamespace(type="reasoning", summary=[{"type": "summary_text", "text": "hidden"}]),
            SimpleNamespace(
                type="message",
                role="assistant",
                content=[SimpleNamespace(type="output_text", text='{"ok": true}')],
            ),
        ],
        usage=SimpleNamespace(input_tokens=10, output_tokens=5, total_tokens=15, cost=0.0),
    )
    assert extract_response_text(resp) == '{"ok": true}'
    usage = extract_usage_metrics(resp)
    assert usage is not None
    assert usage.total_tokens == 15
    assert usage.cost == 0.0


def test_extract_response_text_rejects_empty_and_incomplete_responses():
    # Empty output_text with only reasoning item
    empty_resp = SimpleNamespace(
        status="incomplete",
        error=None,
        incomplete_details=SimpleNamespace(reason="max_output_tokens"),
        output_text="",
        output=[SimpleNamespace(type="reasoning", content=None)],
        usage=SimpleNamespace(input_tokens=500, output_tokens=2048, total_tokens=2548, cost=None),
    )
    with pytest.raises(ProviderInvalidResponseError, match="incomplete"):
        extract_response_text(empty_resp)

    # Incomplete even with partial text must still be rejected
    partial_incomplete = SimpleNamespace(
        status="incomplete",
        error=None,
        incomplete_details=SimpleNamespace(reason="max_output_tokens"),
        output_text='{"service_id": "svc-1"',
        output=[],
        usage=None,
    )
    with pytest.raises(ProviderInvalidResponseError, match="incomplete"):
        extract_response_text(partial_incomplete)

    # Completed but completely empty output
    completed_empty = SimpleNamespace(
        status="completed",
        error=None,
        incomplete_details=None,
        output_text="   ",
        output=[],
        usage=None,
    )
    with pytest.raises(ProviderInvalidResponseError, match="empty output text"):
        extract_response_text(completed_empty)


def test_extract_usage_distinguishes_none_from_zero():
    resp_none = SimpleNamespace(usage=None)
    assert extract_usage_metrics(resp_none) is None

    resp_zero = SimpleNamespace(
        usage=SimpleNamespace(input_tokens=0, output_tokens=0, total_tokens=0, cost=0.0)
    )
    usage_zero = extract_usage_metrics(resp_zero)
    assert usage_zero is not None
    assert usage_zero.total_tokens == 0


@pytest.mark.asyncio
async def test_adaption_provider_supports_sync_client_via_to_thread_without_token_cap():
    settings = SentinelSettings(
        inference_mode="live",
        adaption_model="qwen3.5-397b",
        max_retries=0,
        request_timeout_seconds=90.0,
    )
    fake_resp = SimpleNamespace(
        id="resp-sync-1",
        model="qwen3.5-397b",
        status="completed",
        error=None,
        incomplete_details=None,
        output_text='{"ok": true}',
        output=[],
        usage=None,
    )
    sync_create = MagicMock(return_value=fake_resp)
    fake_client = SimpleNamespace(responses=SimpleNamespace(create=sync_create))

    provider = AdaptionProvider(settings=settings, api_key="test-placeholder", client=fake_client)
    res = await provider.generate(_sample_request())

    assert res.raw_text == '{"ok": true}'
    assert res.token_usage is None
    assert res.response_status == "completed"
    # Verify max_output_tokens and temperature are omitted when None
    called_kwargs = sync_create.call_args.kwargs
    assert "max_output_tokens" not in called_kwargs
    assert "temperature" not in called_kwargs


@pytest.mark.asyncio
async def test_adaption_provider_preserves_usage_on_empty_incomplete_response():
    settings = SentinelSettings(inference_mode="live", max_retries=1)
    incomplete_resp = SimpleNamespace(
        id="resp-inc-1",
        model="qwen3.5-397b",
        status="incomplete",
        error=None,
        incomplete_details=SimpleNamespace(reason="max_output_tokens"),
        output_text="",
        output=[SimpleNamespace(type="reasoning", content=None)],
        usage=SimpleNamespace(input_tokens=400, output_tokens=2048, total_tokens=2448, cost=0.005),
    )
    create_mock = AsyncMock(return_value=incomplete_resp)
    fake_client = SimpleNamespace(responses=SimpleNamespace(create=create_mock))

    provider = AdaptionProvider(settings=settings, api_key="test-placeholder", client=fake_client)
    with pytest.raises(ProviderInvalidResponseError) as exc_info:
        await provider.generate(_sample_request())

    assert exc_info.value.token_usage is not None
    assert exc_info.value.token_usage.total_tokens == 2448
    assert exc_info.value.api_call_count == 1
    # Should not waste retries on max_output_tokens incomplete response
    assert create_mock.await_count == 1


@pytest.mark.asyncio
async def test_adaption_provider_extracts_usage_and_retries_transient_rate_limit():
    settings = SentinelSettings(
        inference_mode="live",
        adaption_model="qwen3.5-397b",
        max_retries=1,
        request_timeout_seconds=5.0,
    )
    fake_resp = SimpleNamespace(
        id="resp-123",
        model="qwen3.5-397b",
        status="completed",
        error=None,
        incomplete_details=None,
        output_text='{"ok": true}',
        output=[],
        usage=SimpleNamespace(
            input_tokens=120,
            output_tokens=45,
            total_tokens=165,
            cost=0.0012,
        ),
    )
    http_req = httpx.Request("POST", "https://api.adaption.ai/v1/responses")
    http_resp = httpx.Response(429, request=http_req)
    create_mock = AsyncMock(
        side_effect=[
            RateLimitError("rate limited", response=http_resp, body=None),
            fake_resp,
        ]
    )
    fake_client = SimpleNamespace(responses=SimpleNamespace(create=create_mock))

    provider = AdaptionProvider(settings=settings, api_key="test-placeholder", client=fake_client)
    res = await provider.generate(_sample_request())

    assert res.inference_mode == InferenceMode.LIVE_ADAPTION
    assert res.api_call_count == 2
    assert res.token_usage is not None
    assert res.token_usage.total_tokens == 165
    assert res.token_usage.cost == 0.0012
    assert res.provider_response_id == "resp-123"


@pytest.mark.asyncio
async def test_adaption_provider_raises_timeout_after_bounded_retries():
    settings = SentinelSettings(inference_mode="live", max_retries=1, request_timeout_seconds=1.0)
    http_req = httpx.Request("POST", "https://api.adaption.ai/v1/responses")
    create_mock = AsyncMock(side_effect=APITimeoutError(request=http_req))
    fake_client = SimpleNamespace(responses=SimpleNamespace(create=create_mock))

    provider = AdaptionProvider(settings=settings, api_key="test-placeholder", client=fake_client)
    with pytest.raises(ProviderTimeoutError):
        await provider.generate(_sample_request())
    assert create_mock.await_count == 2


@pytest.mark.asyncio
async def test_adaption_provider_does_not_retry_authentication_errors():
    settings = SentinelSettings(inference_mode="live", max_retries=2)
    http_req = httpx.Request("POST", "https://api.adaption.ai/v1/responses")
    http_resp = httpx.Response(401, request=http_req)
    create_mock = AsyncMock(
        side_effect=AuthenticationError("invalid key", response=http_resp, body=None)
    )
    fake_client = SimpleNamespace(responses=SimpleNamespace(create=create_mock))

    provider = AdaptionProvider(settings=settings, api_key="test-placeholder", client=fake_client)
    with pytest.raises(ProviderAuthenticationError):
        await provider.generate(_sample_request())
    assert create_mock.await_count == 1


@pytest.mark.asyncio
async def test_adaption_provider_raises_on_api_error_object():
    settings = SentinelSettings(inference_mode="live", max_retries=0)
    err_resp = SimpleNamespace(
        id="resp-err-1",
        model="qwen3.5-397b",
        status="failed",
        error=SimpleNamespace(code="server_error", message="Internal error"),
        incomplete_details=None,
        output_text="",
        output=[],
        usage=None,
    )
    create_mock = AsyncMock(return_value=err_resp)
    fake_client = SimpleNamespace(responses=SimpleNamespace(create=create_mock))

    provider = AdaptionProvider(settings=settings, api_key="test-placeholder", client=fake_client)
    with pytest.raises(ProviderUnavailableError, match="server_error"):
        await provider.generate(_sample_request())


@pytest.mark.asyncio
async def test_adaption_provider_uses_per_agent_model_and_chat_completions_controls():
    settings = SentinelSettings(
        inference_mode="live",
        adaption_model="qwen3.5-397b",
        max_retries=0,
        agent_inference=AgentInferenceConfig(
            detector_model="fast-adaption-model",
            detector_reasoning_effort="minimal",
            use_chat_completions=True,
            enforce_json_object_format=True,
        ),
    )
    fake_chat_resp = SimpleNamespace(
        id="chatcmpl-1",
        model="fast-adaption-model",
        choices=[
            SimpleNamespace(
                index=0,
                finish_reason="stop",
                message=SimpleNamespace(content='{"ok": true}', refusal=None),
            )
        ],
        usage=SimpleNamespace(prompt_tokens=80, completion_tokens=20, total_tokens=100),
    )
    chat_create = MagicMock(return_value=fake_chat_resp)
    fake_client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=chat_create)),
        responses=SimpleNamespace(create=MagicMock()),
    )

    provider = AdaptionProvider(settings=settings, api_key="test-placeholder", client=fake_client)
    res = await provider.generate(_sample_request())

    assert res.raw_text == '{"ok": true}'
    assert res.model_id == "fast-adaption-model"
    assert res.token_usage is not None
    assert res.token_usage.input_tokens == 80
    assert res.token_usage.output_tokens == 20
    assert res.token_usage.total_tokens == 100
    called_kwargs = chat_create.call_args.kwargs
    assert called_kwargs["model"] == "fast-adaption-model"
    assert called_kwargs["reasoning_effort"] == "minimal"
    assert called_kwargs["response_format"] == {"type": "json_object"}


def test_extract_response_text_rejects_truncated_chat_completion():
    truncated = SimpleNamespace(
        choices=[
            SimpleNamespace(
                index=0,
                finish_reason="length",
                message=SimpleNamespace(content='{"partial":', refusal=None),
            )
        ],
        usage=SimpleNamespace(prompt_tokens=50, completion_tokens=100, total_tokens=150),
    )
    with pytest.raises(ProviderInvalidResponseError, match="truncated"):
        extract_response_text(truncated)
