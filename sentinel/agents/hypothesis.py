"""Agent 2: Hypothesis Agent — generates ranked, evidence-grounded root cause hypotheses."""

from __future__ import annotations

import json

from sentinel.agents.base import AgentExecutionOutcome, BaseSentinelAgent
from sentinel.providers.base import IntelligenceProvider
from sentinel.schemas.agents import DetectorOutput, HypothesisOutput
from sentinel.schemas.taxonomy import AgentName
from sentinel.schemas.telemetry import NormalizedTelemetry


class HypothesisAgent(BaseSentinelAgent[HypothesisOutput]):
    """Agent 2: Generates and ranks root cause hypotheses without fabricating evidence."""

    agent_name = AgentName.HYPOTHESIS
    output_model = HypothesisOutput

    def __init__(self, provider: IntelligenceProvider) -> None:
        super().__init__(provider)

    async def run(
        self,
        telemetry: NormalizedTelemetry,
        detector_output: DetectorOutput,
        dependency_context: dict,
    ) -> AgentExecutionOutcome[HypothesisOutput]:
        evidence_index = telemetry.collect_evidence_index()

        instructions = """You are Agent 2 (Hypothesis Agent) of PROJECT SENTINEL.
Propose at most 2 concise, ranked root cause hypotheses grounded strictly in `evidence_index`. Keep each string <= 25 words.

Return ONLY valid JSON matching:
{
  "hypotheses": [
    {
      "hypothesis_id": "hyp-1",
      "rank": 1,
      "root_cause_statement": "concise statement",
      "supporting_evidence_ids": ["exact evidence_id from evidence_index"],
      "contradictory_evidence_ids": ["exact evidence_id from evidence_index"],
      "confirmed_observations": ["fact directly in evidence_index"],
      "inferred_explanations": ["inferred explanation"],
      "missing_evidence": ["missing signal"],
      "model_confidence_estimate": 0.75,
      "confidence_is_calibrated": false
    }
  ],
  "primary_hypothesis_id": "hyp-1",
  "global_missing_evidence": ["string"],
  "reasoning_notes": "concise 1-sentence note"
}

Rules:
- Cite ONLY exact keys from `evidence_index`. NEVER fabricate evidence.
- NEVER infer historical CPU, memory, or DB trends when `historical_data_available` is false.
- `model_confidence_estimate` is an uncalibrated estimate (0.0-1.0); `confidence_is_calibrated` MUST be `false`."""

        payload = {
            "context": {
                "service_id": telemetry.service_id,
                "resource_id": telemetry.resource_id,
                "resource_type": telemetry.resource_type.value,
                "historical_data_available": telemetry.historical_data_available,
                "unavailable_signals": telemetry.unavailable_signals,
            },
            "evidence_index": evidence_index,
            "detector_summary": {
                "incident_type": detector_output.incident_type.value,
                "abnormal_conditions": detector_output.abnormal_conditions,
                "supporting_evidence_ids": detector_output.supporting_evidence_ids,
            },
        }
        if dependency_context.get("edge_count", 0) > 0:
            payload["dependency_context"] = dependency_context

        return await self._invoke_structured(
            instructions=instructions,
            payload=payload,
        )
