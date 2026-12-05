"""Tests covering all 14 demo scenarios through the offline mock pipeline."""

from __future__ import annotations

import pytest

from sentinel.orchestration.orchestrator import IncidentOrchestrator
from sentinel.scenarios.catalog import DEMO_SCENARIOS


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario_id", list(DEMO_SCENARIOS.keys()))
async def test_all_14_demo_scenarios_end_to_end_offline(
    scenario_id, settings, mock_provider, repository
):
    scenario = DEMO_SCENARIOS[scenario_id]
    orchestrator = IncidentOrchestrator(settings, mock_provider, repository)
    result = await orchestrator.analyze(scenario.telemetry)

    assert result.simulated_telemetry is True
    assert result.incident_detected is scenario.expected_incident_detected
    assert result.incident_type == scenario.expected_incident_type
    assert result.risk_policy is not None
    assert result.risk_policy.execution_performed is False
    assert result.risk_policy.overall_decision in scenario.expected_policy_decisions

    if scenario.expected_validation_statuses:
        assert result.validator_output is not None
        assert result.validator_output.validation_status in scenario.expected_validation_statuses
