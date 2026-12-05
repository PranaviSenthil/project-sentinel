"""Tests for agent behavior, fabricated evidence rejection, contradictory and insufficient evidence."""

from __future__ import annotations

import json

import pytest

from sentinel.agents.detector import DetectorAgent
from sentinel.agents.hypothesis import HypothesisAgent
from sentinel.agents.planner import PlannerAgent
from sentinel.agents.validator import ValidatorAgent, run_deterministic_evidence_audit
from sentinel.config import ThresholdConfig
from sentinel.graph.knowledge_graph import KnowledgeGraph
from sentinel.providers.base import InferenceRequest, ProviderInvalidResponseError
from sentinel.providers.mock_provider import MockIntelligenceProvider
from sentinel.scenarios.catalog import DEMO_SCENARIOS
from sentinel.schemas.taxonomy import AgentName, ValidationStatus


@pytest.mark.asyncio
async def test_validator_rejects_fabricated_evidence_even_if_llm_tries_to_confirm():
    scenario = DEMO_SCENARIOS["docker_container_stopped"]
    telemetry = scenario.telemetry
    graph = KnowledgeGraph.from_telemetry(telemetry).get_impacted_subgraph(telemetry.service_id)

    def optimistic_but_blind_responder(req: InferenceRequest) -> str:
        if req.agent_name == AgentName.VALIDATOR:
            return json.dumps(
                {
                    "validation_status": "CONFIRMED",
                    "validated_hypothesis_id": "hyp-1",
                    "hypothesis_evaluations": [],
                    "fabricated_evidence_detected": False,
                    "fabricated_evidence_ids": [],
                    "unsupported_assumptions": [],
                    "contradictions_found": [],
                    "additional_diagnostics_required": [],
                    "validator_summary": "LLM incorrectly confirmed.",
                }
            )
        return MockIntelligenceProvider()._default_response(req)

    provider = MockIntelligenceProvider(
        custom_responder=optimistic_but_blind_responder,
    )
    # Run detector, then hypothesis with fabricated evidence
    det_out = (await DetectorAgent(provider, ThresholdConfig()).run(telemetry, graph)).output
    hyp_provider = MockIntelligenceProvider(fabricate_evidence_in_hypothesis=True)
    hyp_out = (await HypothesisAgent(hyp_provider).run(telemetry, det_out, graph)).output

    audit = run_deterministic_evidence_audit(telemetry, det_out, hyp_out)
    assert "ev-fabricated-9999" in audit.fabricated_evidence_ids

    val_out = (
        await ValidatorAgent(provider).run(telemetry, det_out, hyp_out, graph)
    ).output
    assert val_out.fabricated_evidence_detected is True
    assert "ev-fabricated-9999" in val_out.fabricated_evidence_ids
    assert val_out.validation_status == ValidationStatus.REJECTED
    assert val_out.validated_hypothesis_id is None


@pytest.mark.asyncio
async def test_validator_rejects_ungrounded_historical_claims():
    scenario = DEMO_SCENARIOS["insufficient_evidence"]
    telemetry = scenario.telemetry
    graph = KnowledgeGraph.from_telemetry(telemetry).get_impacted_subgraph(telemetry.service_id)

    def historical_hallucinating_responder(req: InferenceRequest) -> str:
        if req.agent_name == AgentName.HYPOTHESIS:
            return json.dumps(
                {
                    "hypotheses": [
                        {
                            "hypothesis_id": "hyp-hist-1",
                            "rank": 1,
                            "root_cause_statement": "CPU was gradually increasing over the past 4 hours before failing.",
                            "supporting_evidence_ids": ["ev-ins-h1"],
                            "contradictory_evidence_ids": [],
                            "confirmed_observations": ["Single 503 observed"],
                            "inferred_explanations": ["Historical baseline was exceeded."],
                            "missing_evidence": [],
                            "model_confidence_estimate": 0.9,
                            "confidence_is_calibrated": False,
                        }
                    ],
                    "primary_hypothesis_id": "hyp-hist-1",
                    "global_missing_evidence": [],
                    "reasoning_notes": "Claims historical trend.",
                }
            )
        return MockIntelligenceProvider()._default_response(req)

    provider = MockIntelligenceProvider(custom_responder=historical_hallucinating_responder)
    det_out = (await DetectorAgent(provider, ThresholdConfig()).run(telemetry, graph)).output
    hyp_out = (await HypothesisAgent(provider).run(telemetry, det_out, graph)).output
    val_out = (await ValidatorAgent(provider).run(telemetry, det_out, hyp_out, graph)).output

    assert any("historical" in item.lower() for item in val_out.unsupported_assumptions)
    assert val_out.validation_status != ValidationStatus.CONFIRMED


@pytest.mark.asyncio
async def test_planner_enforces_diagnostic_only_when_validation_insufficient():
    scenario = DEMO_SCENARIOS["insufficient_evidence"]
    telemetry = scenario.telemetry
    graph = KnowledgeGraph.from_telemetry(telemetry).get_impacted_subgraph(telemetry.service_id)

    def aggressive_planner_responder(req: InferenceRequest) -> str:
        if req.agent_name == AgentName.PLANNER:
            return json.dumps(
                {
                    "diagnostic_only": False,
                    "plan_summary": "Attempting premature restart.",
                    "diagnostic_steps_first": [],
                    "proposed_actions": [
                        {
                            "proposal_id": "p-bad",
                            "action_id": "RESTART_DOCKER_CONTAINER",
                            "target_resource_id": telemetry.resource_id,
                            "description": "Restart container without logs",
                            "prerequisites": ["none"],
                            "diagnostic_evidence_before_action": [],
                            "expected_outcome": "Restart",
                            "rollback_considerations": "None",
                            "post_recovery_verification_steps": ["Check"],
                            "is_read_only_diagnostic": False,
                            "estimated_blast_radius": "LOW",
                            "reversible": True,
                        }
                    ],
                    "verification_plan": [],
                    "escalation_notes": None,
                }
            )
        return MockIntelligenceProvider()._default_response(req)

    provider = MockIntelligenceProvider(custom_responder=aggressive_planner_responder)
    det_out = (await DetectorAgent(provider, ThresholdConfig()).run(telemetry, graph)).output
    hyp_out = (await HypothesisAgent(provider).run(telemetry, det_out, graph)).output
    val_out = (await ValidatorAgent(provider).run(telemetry, det_out, hyp_out, graph)).output
    assert val_out.validation_status == ValidationStatus.INSUFFICIENT_EVIDENCE

    plan_out = (
        await PlannerAgent(provider).run(telemetry, det_out, hyp_out, val_out, graph)
    ).output
    assert plan_out.diagnostic_only is True
    assert all(a.is_read_only_diagnostic for a in plan_out.proposed_actions)


@pytest.mark.asyncio
async def test_validator_and_planner_allow_reversible_restart_when_incident_confirmed_but_root_cause_unknown():
    scenario = DEMO_SCENARIOS["docker_container_stopped"]
    telemetry = scenario.telemetry
    graph = KnowledgeGraph.from_telemetry(telemetry).get_impacted_subgraph(telemetry.service_id)

    def responder_root_cause_unknown(req: InferenceRequest) -> str:
        if req.agent_name == AgentName.VALIDATOR:
            return json.dumps(
                {
                    "validation_status": "INSUFFICIENT_EVIDENCE",
                    "incident_confirmed": True,
                    "incident_classification_supported": True,
                    "root_cause_confirmed": False,
                    "remediation_justified": True,
                    "validated_hypothesis_id": "hyp-1",
                    "hypothesis_evaluations": [],
                    "fabricated_evidence_detected": False,
                    "fabricated_evidence_ids": [],
                    "unsupported_assumptions": [],
                    "contradictions_found": [],
                    "additional_diagnostics_required": ["Container OOM / dmesg logs"],
                    "validator_summary": "Container stop confirmed; exit 137 root cause unconfirmed.",
                }
            )
        return MockIntelligenceProvider()._default_response(req)

    provider = MockIntelligenceProvider(custom_responder=responder_root_cause_unknown)
    det_out = (await DetectorAgent(provider, ThresholdConfig()).run(telemetry, graph)).output
    hyp_out = (await HypothesisAgent(provider).run(telemetry, det_out, graph)).output
    val_out = (await ValidatorAgent(provider).run(telemetry, det_out, hyp_out, graph)).output

    assert val_out.validation_status == ValidationStatus.INSUFFICIENT_EVIDENCE
    assert val_out.incident_confirmed is True
    assert val_out.root_cause_confirmed is False
    assert val_out.remediation_justified is True

    plan_out = (
        await PlannerAgent(provider).run(telemetry, det_out, hyp_out, val_out, graph)
    ).output
    assert plan_out.diagnostic_only is False
    assert any(a.action_id.value == "RESTART_DOCKER_CONTAINER" for a in plan_out.proposed_actions)


@pytest.mark.asyncio
async def test_contradictory_evidence_blocks_remediation_justification():
    scenario = DEMO_SCENARIOS["contradictory_evidence"]
    telemetry = scenario.telemetry
    graph = KnowledgeGraph.from_telemetry(telemetry).get_impacted_subgraph(telemetry.service_id)

    provider = MockIntelligenceProvider()
    det_out = (await DetectorAgent(provider, ThresholdConfig()).run(telemetry, graph)).output
    hyp_out = (await HypothesisAgent(provider).run(telemetry, det_out, graph)).output
    val_out = (await ValidatorAgent(provider).run(telemetry, det_out, hyp_out, graph)).output

    assert len(val_out.contradictions_found) >= 1
    assert val_out.remediation_justified is False
    plan_out = (
        await PlannerAgent(provider).run(telemetry, det_out, hyp_out, val_out, graph)
    ).output
    assert plan_out.diagnostic_only is True


@pytest.mark.asyncio
async def test_invalid_json_from_provider_raises_invalid_response_error():
    scenario = DEMO_SCENARIOS["ec2_high_cpu"]
    provider = MockIntelligenceProvider(invalid_json_agent=AgentName.DETECTOR)
    graph = KnowledgeGraph.from_telemetry(scenario.telemetry).get_impacted_subgraph(
        scenario.telemetry.service_id
    )
    with pytest.raises(ProviderInvalidResponseError):
        await DetectorAgent(provider, ThresholdConfig()).run(scenario.telemetry, graph)
