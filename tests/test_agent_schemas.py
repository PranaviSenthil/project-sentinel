"""Tests for strict Pydantic v2 agent output schemas and JSON extraction."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sentinel.agents.base import extract_json_payload
from sentinel.schemas.agents import (
    DetectorOutput,
    HypothesisItem,
    HypothesisOutput,
    PlannerOutput,
    ProposedAction,
    ValidatorOutput,
)
from sentinel.schemas.taxonomy import (
    ActionId,
    IncidentType,
    SeverityLevel,
    ValidationStatus,
)


def test_extract_json_payload_handles_fences():
    fenced = '```json\n{"a": 1}\n```'
    assert extract_json_payload(fenced) == '{"a": 1}'
    assert extract_json_payload('{"a": 1}') == '{"a": 1}'


def test_detector_output_schema_strict():
    valid = DetectorOutput(
        service_id="svc-1",
        service_name="Order Service",
        incident_detected=True,
        incident_type=IncidentType.DOCKER_CONTAINER_STOPPED,
        preliminary_severity=SeverityLevel.HIGH,
        affected_services=["svc-1"],
        affected_resources=["ctr-1"],
        abnormal_conditions=["Container exited"],
        supporting_evidence_ids=["ev-1"],
        detection_summary="Container exited unexpectedly.",
    )
    assert valid.incident_type == IncidentType.DOCKER_CONTAINER_STOPPED

    with pytest.raises(ValidationError):
        DetectorOutput.model_validate(
            {
                **valid.model_dump(),
                "incident_type": "NON_EXISTENT_TYPE",
            }
        )

    with pytest.raises(ValidationError):
        DetectorOutput.model_validate(
            {
                **valid.model_dump(),
                "extra_key": "forbidden",
            }
        )


def test_hypothesis_confidence_must_not_be_calibrated():
    item = HypothesisItem(
        hypothesis_id="hyp-1",
        rank=1,
        root_cause_statement="Container OOMKilled",
        supporting_evidence_ids=["ev-1"],
        model_confidence_estimate=0.72,
        confidence_is_calibrated=False,
    )
    out = HypothesisOutput(
        hypotheses=[item],
        primary_hypothesis_id="hyp-1",
        reasoning_notes="Grounded in ev-1.",
    )
    assert out.hypotheses[0].confidence_is_calibrated is False

    with pytest.raises(ValidationError):
        HypothesisItem.model_validate(
            {
                **item.model_dump(),
                "confidence_is_calibrated": True,
            }
        )


def test_validator_and_planner_schemas_reject_invalid_enums():
    val = ValidatorOutput(
        validation_status=ValidationStatus.INSUFFICIENT_EVIDENCE,
        validator_summary="Logs missing.",
    )
    assert val.validation_status == ValidationStatus.INSUFFICIENT_EVIDENCE

    with pytest.raises(ValidationError):
        ValidatorOutput.model_validate(
            {"validation_status": "MAYBE", "validator_summary": "bad"}
        )

    action = ProposedAction(
        proposal_id="p-1",
        action_id=ActionId.COLLECT_DIAGNOSTICS,
        target_resource_id="res-1",
        description="Collect logs",
        expected_outcome="Get logs",
        rollback_considerations="None",
        is_read_only_diagnostic=True,
    )
    plan = PlannerOutput(
        diagnostic_only=True,
        plan_summary="Diagnostic only",
        proposed_actions=[action],
    )
    assert plan.diagnostic_only is True

    with pytest.raises(ValidationError):
        ProposedAction.model_validate(
            {**action.model_dump(), "action_id": "RUN_BASH_COMMAND"}
        )
