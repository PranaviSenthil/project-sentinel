"""Live Adaption Labs intelligence provider using the official Adaption Python SDK."""

from __future__ import annotations

import asyncio
import inspect
import logging
import os
import time
from typing import Any, Optional

from adaption import (
    APIConnectionError,
    APIError,
    APIStatusError,
    APITimeoutError,
    Adaption,
    AuthenticationError,
    PermissionDeniedError,
    RateLimitError,
)

from sentinel.config import SentinelSettings
from sentinel.logging_utils import redact_secrets
from sentinel.providers.base import (
    InferenceRequest,
    InferenceResponse,
    IntelligenceProvider,
    ProviderAuthenticationError,
    ProviderInvalidResponseError,
    ProviderTimeoutError,
    ProviderUnavailableError,
)
from sentinel.schemas.incident import TokenUsageMetrics
from sentinel.schemas.taxonomy import InferenceMode

logger = logging.getLogger("sentinel.providers.adaption")


def extract_usage_metrics(response: Any) -> Optional[TokenUsageMetrics]:
    """Extract token usage from either Responses API or Chat Completions API."""
    usage = getattr(response, "usage", None)
    if usage is None:
        return None
    # Responses API uses input_tokens / output_tokens; Chat Completions uses prompt_tokens / completion_tokens
    input_tokens = getattr(usage, "input_tokens", None)
    if input_tokens is None:
        input_tokens = getattr(usage, "prompt_tokens", None)
    output_tokens = getattr(usage, "output_tokens", None)
    if output_tokens is None:
        output_tokens = getattr(usage, "completion_tokens", None)
    return TokenUsageMetrics(
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=getattr(usage, "total_tokens", None),
        cost=getattr(usage, "cost", None),
    )


def extract_response_text(response: Any) -> str:
    """Extract user-facing assistant text from Responses API or Chat Completions API.

    Never exposes hidden reasoning blocks. Raises descriptive errors on API errors,
    refusals, incomplete/truncated generations, or empty outputs.
    """
    # --- Chat Completions API branch ---
    choices = getattr(response, "choices", None)
    if choices is not None:
        if not choices:
            raise ProviderInvalidResponseError(
                "Adaption chat completion returned zero choices.",
                token_usage=extract_usage_metrics(response),
                api_call_count=1,
                failure_category="EMPTY_OR_INCOMPLETE_RESPONSE",
            )
        choice = choices[0]
        finish_reason = getattr(choice, "finish_reason", None)
        msg = getattr(choice, "message", None)
        refusal = getattr(msg, "refusal", None) if msg is not None else None
        content = getattr(msg, "content", None) if msg is not None else None
        extracted = content.strip() if isinstance(content, str) else ""

        if isinstance(refusal, str) and refusal.strip() and not extracted:
            raise ProviderInvalidResponseError(
                f"Adaption chat completion refused request: {refusal.strip()}",
                token_usage=extract_usage_metrics(response),
                api_call_count=1,
                failure_category="EMPTY_OR_INCOMPLETE_RESPONSE",
            )
        if finish_reason == "length":
            raise ProviderInvalidResponseError(
                f"Adaption chat completion truncated (finish_reason=length, len={len(extracted)}).",
                token_usage=extract_usage_metrics(response),
                api_call_count=1,
                failure_category="EMPTY_OR_INCOMPLETE_RESPONSE",
            )
        if finish_reason == "content_filter" and not extracted:
            raise ProviderInvalidResponseError(
                "Adaption chat completion blocked by content_filter.",
                token_usage=extract_usage_metrics(response),
                api_call_count=1,
                failure_category="EMPTY_OR_INCOMPLETE_RESPONSE",
            )
        if not extracted:
            raise ProviderInvalidResponseError(
                f"Adaption chat completion returned empty content (finish_reason={finish_reason}).",
                token_usage=extract_usage_metrics(response),
                api_call_count=1,
                failure_category="EMPTY_OR_INCOMPLETE_RESPONSE",
            )
        return extracted

    # --- Responses API branch ---
    err = getattr(response, "error", None)
    if err is not None:
        code = getattr(err, "code", "unknown")
        msg = redact_secrets(str(getattr(err, "message", "Unknown API error")))
        raise ProviderUnavailableError(
            f"Adaption response error (code={code}): {msg}",
            token_usage=extract_usage_metrics(response),
            api_call_count=1,
        )

    status = getattr(response, "status", None)
    if status in {"failed", "cancelled"}:
        raise ProviderUnavailableError(
            f"Adaption response ended with status={status}",
            token_usage=extract_usage_metrics(response),
            api_call_count=1,
        )

    output_text = getattr(response, "output_text", None)
    extracted = output_text.strip() if isinstance(output_text, str) else ""

    output_items = getattr(response, "output", None) or []
    item_types = [getattr(item, "type", "unknown") for item in output_items]
    refusals: list[str] = []

    if not extracted:
        collected_parts: list[str] = []
        for item in output_items:
            if getattr(item, "type", None) != "message":
                continue
            for part in getattr(item, "content", None) or []:
                part_type = getattr(part, "type", None)
                if part_type == "output_text":
                    text_val = getattr(part, "text", None)
                    if isinstance(text_val, str) and text_val.strip():
                        collected_parts.append(text_val.strip())
                elif part_type == "refusal":
                    refusal_val = getattr(part, "refusal", None)
                    if isinstance(refusal_val, str) and refusal_val.strip():
                        refusals.append(refusal_val.strip())
        extracted = "\n".join(collected_parts).strip()

    incomplete = getattr(response, "incomplete_details", None)
    incomplete_reason = getattr(incomplete, "reason", None) if incomplete else None

    if refusals and not extracted:
        raise ProviderInvalidResponseError(
            f"Adaption model refused request: {'; '.join(refusals)}",
            token_usage=extract_usage_metrics(response),
            api_call_count=1,
            failure_category="EMPTY_OR_INCOMPLETE_RESPONSE",
        )

    if status == "incomplete" and not extracted:
        raise ProviderInvalidResponseError(
            f"Adaption response incomplete (reason={incomplete_reason}, output_types={item_types}) "
            "and produced no assistant message text.",
            token_usage=extract_usage_metrics(response),
            api_call_count=1,
            failure_category="EMPTY_OR_INCOMPLETE_RESPONSE",
        )

    if not extracted:
        raise ProviderInvalidResponseError(
            f"Adaption returned empty output text (status={status}, "
            f"incomplete_reason={incomplete_reason}, output_types={item_types}).",
            token_usage=extract_usage_metrics(response),
            api_call_count=1,
            failure_category="EMPTY_OR_INCOMPLETE_RESPONSE",
        )

    if status == "incomplete":
        raise ProviderInvalidResponseError(
            f"Adaption response marked incomplete (reason={incomplete_reason}, "
            f"extracted_len={len(extracted)}).",
            token_usage=extract_usage_metrics(response),
            api_call_count=1,
            failure_category="EMPTY_OR_INCOMPLETE_RESPONSE",
        )

    return extracted


class AdaptionProvider(IntelligenceProvider):
    """Centralized, fail-closed Adaption SDK provider with per-agent model & reasoning tuning."""

    def __init__(
        self,
        settings: SentinelSettings,
        api_key: Optional[str] = None,
        client: Optional[Any] = None,
        max_concurrency: int = 4,
    ) -> None:
        self._settings = settings
        resolved_key = (api_key or os.getenv("ADAPTION_API_KEY", "")).strip()
        if client is None and (
            not resolved_key or resolved_key == "your-adaption-api-key-placeholder"
        ):
            raise ProviderAuthenticationError(
                "ADAPTION_API_KEY is not configured in the environment. "
                "Set ADAPTION_API_KEY locally or run in mock inference mode."
            )

        self._client = client or Adaption(
            api_key=resolved_key,
            timeout=settings.request_timeout_seconds,
            max_retries=0,
        )
        self._semaphore = asyncio.Semaphore(max(1, max_concurrency))

    @property
    def provider_name(self) -> str:
        return "adaption-labs"

    @property
    def inference_mode(self) -> InferenceMode:
        return InferenceMode.LIVE_ADAPTION

    def _supports_chat_completions(self) -> bool:
        chat = getattr(self._client, "chat", None)
        completions = getattr(chat, "completions", None) if chat is not None else None
        return completions is not None and callable(getattr(completions, "create", None))

    async def _invoke_sdk(self, fn: Any, kwargs: dict[str, Any], timeout_seconds: float) -> Any:
        if inspect.iscoroutinefunction(fn):
            return await asyncio.wait_for(fn(**kwargs), timeout=timeout_seconds + 2.0)
        result = await asyncio.wait_for(
            asyncio.to_thread(fn, **kwargs),
            timeout=timeout_seconds + 2.0,
        )
        if inspect.isawaitable(result):
            return await asyncio.wait_for(result, timeout=timeout_seconds + 2.0)
        return result

    async def _call_api(
        self,
        request: InferenceRequest,
        model: str,
        timeout_seconds: float,
    ) -> Any:
        agent_cfg = self._settings.agent_inference
        use_chat = agent_cfg.use_chat_completions and self._supports_chat_completions()

        if use_chat:
            reasoning_effort = request.reasoning_effort or agent_cfg.reasoning_effort_for(
                request.agent_name.value
            )
            kwargs: dict[str, Any] = {
                "model": model,
                "messages": [
                    {"role": "system", "content": request.instructions},
                    {"role": "user", "content": request.input_payload},
                ],
                "timeout": timeout_seconds,
            }
            if agent_cfg.enforce_json_object_format:
                kwargs["response_format"] = {"type": "json_object"}
            if reasoning_effort is not None:
                kwargs["reasoning_effort"] = reasoning_effort
            if request.temperature is not None:
                kwargs["temperature"] = request.temperature
            if request.max_output_tokens is not None:
                kwargs["max_completion_tokens"] = request.max_output_tokens
            return await self._invoke_sdk(
                self._client.chat.completions.create,
                kwargs,
                timeout_seconds,
            )

        resp_kwargs: dict[str, Any] = {
            "model": model,
            "instructions": request.instructions,
            "input": request.input_payload,
            "timeout": timeout_seconds,
        }
        if request.temperature is not None:
            resp_kwargs["temperature"] = request.temperature
        if request.max_output_tokens is not None:
            resp_kwargs["max_output_tokens"] = request.max_output_tokens
        return await self._invoke_sdk(
            self._client.responses.create,
            resp_kwargs,
            timeout_seconds,
        )

    async def generate(self, request: InferenceRequest) -> InferenceResponse:
        """Execute Adaption inference with explicit timeout, bounded retries, and usage tracking."""
        model = request.model or self._settings.agent_inference.model_for(
            request.agent_name.value, self._settings.adaption_model
        )
        timeout_seconds = request.timeout_seconds or self._settings.request_timeout_seconds
        max_attempts = max(1, 1 + self._settings.max_retries)

        api_call_count = 0
        last_error: Optional[Exception] = None
        start_time = time.perf_counter()

        async with self._semaphore:
            for attempt in range(1, max_attempts + 1):
                api_call_count += 1
                try:
                    response = await self._call_api(request, model, timeout_seconds)
                    token_usage = extract_usage_metrics(response)

                    try:
                        extracted_text = extract_response_text(response)
                    except (ProviderInvalidResponseError, ProviderUnavailableError) as exc:
                        exc.api_call_count = api_call_count
                        exc.token_usage = token_usage
                        raise

                    latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
                    response_model = getattr(response, "model", None) or model
                    response_id = getattr(response, "id", None)
                    response_status = getattr(response, "status", None)
                    if response_status is None and getattr(response, "choices", None):
                        response_status = getattr(response.choices[0], "finish_reason", None)

                    logger.info(
                        "Adaption inference succeeded | agent=%s model=%s status=%s latency_ms=%.2f calls=%d total_tokens=%s",
                        request.agent_name.value,
                        response_model,
                        response_status,
                        latency_ms,
                        api_call_count,
                        token_usage.total_tokens if token_usage else "unavailable",
                    )

                    return InferenceResponse(
                        raw_text=extracted_text,
                        provider_name=self.provider_name,
                        inference_mode=self.inference_mode,
                        model_id=response_model,
                        latency_ms=latency_ms,
                        token_usage=token_usage,
                        provider_response_id=response_id,
                        api_call_count=api_call_count,
                        response_status=response_status,
                    )

                except (AuthenticationError, PermissionDeniedError) as exc:
                    msg = redact_secrets(str(exc))
                    raise ProviderAuthenticationError(
                        f"Adaption authentication failed: {msg}",
                        api_call_count=api_call_count,
                    ) from exc

                except ProviderInvalidResponseError:
                    raise

                except (APITimeoutError, asyncio.TimeoutError) as exc:
                    last_error = exc
                    logger.warning(
                        "Adaption timeout on attempt %d/%d for %s",
                        attempt,
                        max_attempts,
                        request.agent_name.value,
                    )
                    if attempt < max_attempts:
                        await asyncio.sleep(0.5 * attempt)
                        continue
                    raise ProviderTimeoutError(
                        f"Adaption request timed out after {attempt} attempt(s) "
                        f"(limit={timeout_seconds}s)",
                        api_call_count=api_call_count,
                    ) from exc

                except (APIConnectionError, RateLimitError) as exc:
                    last_error = exc
                    logger.warning(
                        "Transient Adaption error on attempt %d/%d for %s: %s",
                        attempt,
                        max_attempts,
                        request.agent_name.value,
                        redact_secrets(str(exc)),
                    )
                    if attempt < max_attempts:
                        await asyncio.sleep(0.75 * attempt)
                        continue
                    raise ProviderUnavailableError(
                        f"Adaption transient failure after {attempt} attempt(s): {redact_secrets(str(exc))}",
                        api_call_count=api_call_count,
                    ) from exc

                except APIStatusError as exc:
                    last_error = exc
                    status_code = getattr(exc, "status_code", 500)
                    if status_code >= 500 and attempt < max_attempts:
                        await asyncio.sleep(0.75 * attempt)
                        continue
                    raise ProviderUnavailableError(
                        f"Adaption API status {status_code}: {redact_secrets(str(exc))}",
                        api_call_count=api_call_count,
                    ) from exc

                except APIError as exc:
                    last_error = exc
                    raise ProviderUnavailableError(
                        f"Adaption API error: {redact_secrets(str(exc))}",
                        api_call_count=api_call_count,
                    ) from exc

        raise ProviderUnavailableError(
            f"Adaption inference failed: {redact_secrets(str(last_error))}",
            api_call_count=api_call_count,
        )
