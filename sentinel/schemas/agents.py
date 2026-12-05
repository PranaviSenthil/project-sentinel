"""Strict Pydantic v2 input/output contracts for the four SENTINEL agents."""

from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, ConfigDict, Field

from sentinel.schemas.taxonomy import (
    ActionId,
    IncidentType,
    SeverityLevel,
    ValidationStatus,
)


class DetectorOutput(BaseModel):
    """Structured output contract for Agent 1: Detector Agent."""

    model_config = ConfigDict(extra="forbid")

    service_id: str = Field(min_length=1)
    service_name: str = Field(min_length=1)
    incident_detected: bool
    incident_type: IncidentType
    preliminary_severity: SeverityLevel
    affected_services: list[str] = Field(default_factory=list)
    affected_resources: list[str] = Field(default_factory=list)
    abnormal_conditions: list[str] = Field(default_factory=list)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    missing_signals: list[str] = Field(default_factory=list)
    detection_summary: str = Field(min_length=1)


class HypothesisItem(BaseModel):
    """Individual root cause hypothesis produced by Agent 2."""

    model_config = ConfigDict(extra="forbid")

    hypothesis_id: str = Field(min_length=1)
    rank: int = Field(ge=1)
    root_cause_statement: str = Field(min_length=1)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradictory_evidence_ids: list[str] = Field(default_factory=list)
    confirmed_observations: list[str] = Field(default_factory=list)
    inferred_explanations: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    model_confidence_estimate: float = Field(ge=0.0, le=1.0)
    confidence_is_calibrated: Literal[False] = False


class HypothesisOutput(BaseModel):
    """Structured output contract for Agent 2: Hypothesis Agent."""

    model_config = ConfigDict(extra="forbid")

    hypotheses: list[HypothesisItem] = Field(default_factory=list)
    primary_hypothesis_id: Optional[str] = None
    global_missing_evidence: list[str] = Field(default_factory=list)
    reasoning_notes: str = Field(min_length=1)


class HypothesisValidationDetail(BaseModel):
    """Per-hypothesis verification result produced by Agent 3."""

    model_config = ConfigDict(extra="forbid")

    hypothesis_id: str = Field(min_length=1)
    status: ValidationStatus
    verified_evidence_ids: list[str] = Field(default_factory=list)
    fabricated_evidence_ids: list[str] = Field(default_factory=list)
    unsupported_assumptions: list[str] = Field(default_factory=list)
    contradictions: list[str] = Field(default_factory=list)
    rationale: str = Field(min_length=1)


class ValidatorOutput(BaseModel):
    """Structured output contract for Agent 3: Validator Agent."""

    model_config = ConfigDict(extra="forbid")

    validation_status: ValidationStatus
    incident_confirmed: bool = False
    incident_classification_supported: bool = False
    root_cause_confirmed: bool = False
    remediation_justified: bool = False
    validated_hypothesis_id: Optional[str] = None
    hypothesis_evaluations: list[HypothesisValidationDetail] = Field(default_factory=list)
    fabricated_evidence_detected: bool = False
    fabricated_evidence_ids: list[str] = Field(default_factory=list)
    unsupported_assumptions: list[str] = Field(default_factory=list)
    contradictions_found: list[str] = Field(default_factory=list)
    additional_diagnostics_required: list[str] = Field(default_factory=list)
    validator_summary: str = Field(min_length=1)


class ProposedAction(BaseModel):
    """Standardized recovery or diagnostic proposal from Agent 4."""

    model_config = ConfigDict(extra="forbid")

    proposal_id: str = Field(min_length=1)
    action_id: ActionId
    raw_action_label: Optional[str] = None
    target_resource_id: str = Field(min_length=1)
    description: str = Field(min_length=1)
    prerequisites: list[str] = Field(default_factory=list)
    diagnostic_evidence_before_action: list[str] = Field(default_factory=list)
    expected_outcome: str = Field(min_length=1)
    rollback_considerations: str = Field(min_length=1)
    post_recovery_verification_steps: list[str] = Field(default_factory=list)
    is_read_only_diagnostic: bool = False
    estimated_blast_radius: Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"] = "UNKNOWN"
    reversible: bool = False
    requested_scale_delta: Optional[int] = None


class PlannerOutput(BaseModel):
    """Structured output contract for Agent 4: Planner Agent."""

    model_config = ConfigDict(extra="forbid")

    diagnostic_only: bool
    plan_summary: str = Field(min_length=1)
    diagnostic_steps_first: list[str] = Field(default_factory=list)
    proposed_actions: list[ProposedAction] = Field(default_factory=list)
    verification_plan: list[str] = Field(default_factory=list)
    escalation_notes: Optional[str] = None
