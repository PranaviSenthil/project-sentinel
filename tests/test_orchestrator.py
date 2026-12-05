"""Tests for Multi-Agent Orchestrator execution order, early termination, and fail-closed handling."""

from __future__ import annotations

import pytest

from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.providers.mock_provider import MockIntelligenceProvider
from sentinel.scenarios.catalog import DEMO_SCENARIOS
from sentinel.schemas.taxonomy import AgentName, AgentStatus, IncidentType, RiskDecision


@pytest.mark.asyncio
async def test_orchestrator_execution_order_and_audit_trail(settings, mock_provider, repository):
    orchestrator = IncidentOrchestrator(settings, mock_provider, repository)
    result = await orchestrator.analyze(DEMO_SCENARIOS["docker_container_stopped"].telemetry)

    assert result.pipeline_status == "COMPLETED"
    assert result.incident_detected is True
    assert result.incident_type == IncidentType.DOCKER_CONTAINER_STOPPED
    assert result.early_terminated is False
    assert [r.agent_name for r in result.audit_records] == [
        AgentName.DETECTOR,
        AgentName.HYPOTHESIS,
        AgentName.VALIDATOR,
        AgentName.PLANNER,
    ]
    assert all(r.status == AgentStatus.SUCCEEDED for r in result.audit_records)
    assert result.risk_policy is not None
    assert result.risk_policy.execution_performed is False
    assert result.risk_policy.overall_decision == RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION
    assert len(result.timeline) >= 6

    stored = await repository.get(result.incident_id)
    assert stored is not None
    assert stored.execution_id == result.execution_id


@pytest.mark.asyncio
async def test_orchestrator_early_terminates_on_healthy_telemetry(settings, mock_provider, repository):
    orchestrator = IncidentOrchestrator(settings, mock_provider, repository)
    result = await orchestrator.analyze(DEMO_SCENARIOS["healthy"].telemetry)

    assert result.pipeline_status == "COMPLETED_HEALTHY"
    assert result.incident_detected is False
    assert result.incident_type == IncidentType.HEALTHY
    assert result.early_terminated is True
    assert result.total_api_calls == 1
    assert result.hypothesis_output is None
    assert result.validator_output is None
    assert result.planner_output is None
    statuses = {r.agent_name: r.status for r in result.audit_records}
    assert statuses[AgentName.DETECTOR] == AgentStatus.SUCCEEDED
    assert statuses[AgentName.HYPOTHESIS] == AgentStatus.SKIPPED
    assert statuses[AgentName.VALIDATOR] == AgentStatus.SKIPPED
    assert statuses[AgentName.PLANNER] == AgentStatus.SKIPPED


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault_kwargs,failed_agent,expected_status",
    [
        ({"timeout_agent": AgentName.HYPOTHESIS}, AgentName.HYPOTHESIS, AgentStatus.TIMED_OUT),
        ({"fail_agent": AgentName.VALIDATOR}, AgentName.VALIDATOR, AgentStatus.FAILED),
        ({"invalid_json_agent": AgentName.PLANNER}, AgentName.PLANNER, AgentStatus.FAILED),
    ],
)
async def test_orchestrator_fail_closed_on_timeout_outage_or_invalid_json(
    settings,
    repository,
    fault_kwargs,
    failed_agent,
    expected_status,
):
    provider = MockIntelligenceProvider(**fault_kwargs)
    orchestrator = IncidentOrchestrator(settings, provider, repository)
    result = await orchestrator.analyze(DEMO_SCENARIOS["ec2_high_cpu"].telemetry)

    assert result.pipeline_status == "FAILED_CLOSED"
    assert result.early_terminated is True
    assert result.risk_policy is not None
    assert result.risk_policy.overall_decision == RiskDecision.BLOCKED
    assert result.risk_policy.execution_performed is False
    assert len(result.errors) >= 1

    rec_map = {r.agent_name: r for r in result.audit_records}
    assert rec_map[failed_agent].status == expected_status
