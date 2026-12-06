"""Base agent utilities for JSON extraction, Pydantic validation, and execution timing."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Generic, Optional, TypeVar

from pydantic import BaseModel, ValidationError

from sentinel.providers.base import (
    InferenceRequest,
    InferenceResponse,
    IntelligenceProvider,
    ProviderInvalidResponseError,
)
from sentinel.schemas.taxonomy import AgentName

OutputT = TypeVar("OutputT", bound=BaseModel)

_CODE_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL | re.IGNORECASE)


def extract_json_payload(raw_text: str) -> str:
    """Strip optional markdown code fences while keeping strict JSON parsing intact."""
    stripped = raw_text.strip()
    match = _CODE_FENCE_RE.match(stripped)
    if match:
        return match.group(1).strip()
    return stripped


def compact_dependency_context(dep_ctx: dict) -> dict:
    """Distill graph edges and historical intelligence into a compact context for low-latency AI calls."""
    if not dep_ctx:
        return {}
    out: dict = {
        "root_id": dep_ctx.get("root_id"),
        "node_count": dep_ctx.get("node_count", 0),
        "edge_count": dep_ctx.get("edge_count", 0),
    }
    deps = dep_ctx.get("downstream_dependencies") or []
    if deps:
        out["downstream_dependencies"] = [
            {k: v for k, v in {"node_id": d.get("node_id"), "status": d.get("status"), "type": d.get("node_type")}.items() if v is not None}
            for d in deps[:6]
        ]
    edges = dep_ctx.get("edges") or []
    if edges:
        out["edges"] = [
            f"{e.get('source_node_id') or e.get('source')}->{e.get('relationship_type') or e.get('rel')}->{e.get('target_node_id') or e.get('target')}"
            for e in edges[:6]
        ]
    hi = dep_ctx.get("historical_intelligence")
    if isinstance(hi, dict):
        lr = hi.get("learning_records") or []
        pr = hi.get("prior_recoveries") or []
        si = hi.get("similar_incidents") or []
        out["historical_intelligence"] = {
            "similar_count": len(si),
            "prior_recoveries_count": len(pr),
            "recent_learnings": [
                f"{r.get('effective_action_id')}: {str(r.get('confirmed_root_cause') or '')[:90]}"
                for r in lr[:2]
            ],
        }
    return out


@dataclass(frozen=True)
class AgentExecutionOutcome(Generic[OutputT]):
    """Typed agent result bundled with provider execution metadata."""

    output: OutputT
    inference_response: InferenceResponse
    started_at: datetime
    completed_at: datetime
    duration_ms: float


class BaseSentinelAgent(Generic[OutputT]):
    """Base helper shared across the four specialized SENTINEL agents."""

    agent_name: AgentName
    output_model: type[OutputT]

    def __init__(self, provider: IntelligenceProvider) -> None:
        self._provider = provider

    async def _invoke_structured(
        self,
        *,
        instructions: str,
        payload: dict,
        temperature: Optional[float] = None,
        max_output_tokens: Optional[int] = None,
    ) -> AgentExecutionOutcome[OutputT]:
        started_at = datetime.now(timezone.utc)
        request = InferenceRequest(
            agent_name=self.agent_name,
            instructions=instructions,
            input_payload=json.dumps(payload, default=str, separators=(",", ":")),
            schema_name=self.output_model.__name__,
            temperature=temperature,
            max_output_tokens=max_output_tokens,
        )
        response = await self._provider.generate(request)
        completed_at = datetime.now(timezone.utc)
        duration_ms = round((completed_at - started_at).total_seconds() * 1000.0, 2)

        cleaned = extract_json_payload(response.raw_text)
        try:
            parsed = self.output_model.model_validate_json(cleaned)
        except ValidationError as exc:
            raise ProviderInvalidResponseError(
                f"{self.agent_name.value} failed schema validation for "
                f"{self.output_model.__name__}: {exc}",
                token_usage=response.token_usage,
                api_call_count=response.api_call_count,
                failure_category="SCHEMA_VALIDATION_FAILURE",
            ) from exc

        return AgentExecutionOutcome(
            output=parsed,
            inference_response=response,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
        )
