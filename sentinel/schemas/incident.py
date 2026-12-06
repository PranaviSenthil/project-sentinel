"""Incident analysis result, risk policy, audit trail, and FastAPI request/response models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional
from pydantic import BaseModel, ConfigDict, Field

from sentinel.schemas.agents import (
    DetectorOutput,
    HypothesisOutput,
    PlannerOutput,
    ValidatorOutput,
)
from sentinel.schemas.taxonomy import (
    ActionId,
    AgentName,
    AgentStatus,
    IncidentType,
    InferenceMode,
    RiskDecision,
    SeverityLevel,
    ValidationStatus,
)
from sentinel.schemas.telemetry import NormalizedTelemetry


class TokenUsageMetrics(BaseModel):
    """Token and cost metadata when exposed by the inference provider."""

    model_config = ConfigDict(extra="forbid")

    input_tokens: Optional[int] = None
    output_tokens: Optional[int] = None
    total_tokens: Optional[int] = None
    cost: Optional[float] = None


class AgentAuditRecord(BaseModel):
    """Structured execution record for a single agent stage."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1)
    execution_id: str = Field(min_length=1)
    agent_name: AgentName
    status: AgentStatus
    input_evidence_ids: list[str] = Field(default_factory=list)
    output: Optional[dict[str, Any]] = None
    started_at: datetime
    completed_at: datetime
    duration_ms: float = Field(ge=0.0)
    validation_outcome: Optional[ValidationStatus] = None
    risk_policy_decision: Optional[RiskDecision] = None
    error: Optional[str] = None
    inference_mode: InferenceMode
    provider_name: str = Field(min_length=1)
    model_id: str = Field(min_length=1)
    provider_request_id: Optional[str] = None
    provider_status: Optional[str] = None
    token_usage: Optional[TokenUsageMetrics] = None
    api_call_count: int = Field(default=0, ge=0)


class PolicyEvaluation(BaseModel):
    """Deterministic risk policy decision for one ProposedAction."""

    model_config = ConfigDict(extra="forbid")

    proposal_id: str = Field(min_length=1)
    action_id: ActionId
    raw_action_label: Optional[str] = None
    target_resource_id: str = Field(min_length=1)
    decision: RiskDecision
    reasons: list[str] = Field(default_factory=list)
    checks_passed: list[str] = Field(default_factory=list)
    checks_failed: list[str] = Field(default_factory=list)
    execution_performed: bool = False


class RiskPolicySummary(BaseModel):
    """Aggregate deterministic risk policy verdict for an incident."""

    model_config = ConfigDict(extra="forbid")

    overall_decision: RiskDecision
    action_evaluations: list[PolicyEvaluation] = Field(default_factory=list)
    execution_performed: bool = False
    policy_notes: list[str] = Field(default_factory=list)


class SeverityAssessment(BaseModel):
    """Deterministic severity assessment with explicit impact and rationale."""

    model_config = ConfigDict(extra="forbid")

    severity: SeverityLevel
    impact_confirmed: bool
    rationale: list[str] = Field(default_factory=list)
    triggered_thresholds: list[str] = Field(default_factory=list)


class TimelineEntry(BaseModel):
    """Dashboard-ready chronological timeline event for an incident execution."""

    model_config = ConfigDict(extra="forbid")

    sequence: int = Field(ge=1)
    timestamp: datetime
    stage: str = Field(min_length=1)
    status: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    duration_ms: Optional[float] = None
    inference_mode: Optional[InferenceMode] = None
    model_id: Optional[str] = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class IncidentAnalysisResult(BaseModel):
    """Complete structured output of the SENTINEL multi-agent pipeline."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1)
    execution_id: str = Field(min_length=1)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    total_duration_ms: float = Field(ge=0.0)
    pipeline_status: str = Field(min_length=1)
    inference_mode: InferenceMode
    simulated_telemetry: bool
    is_controlled_test: bool = False
    trigger_run_id: Optional[str] = None
    test_correlation_id: Optional[str] = None
    service_id: str = Field(min_length=1)
    service_name: str = Field(min_length=1)
    resource_id: str = Field(min_length=1)
    incident_detected: bool
    incident_type: IncidentType
    early_terminated: bool = False
    early_termination_reason: Optional[str] = None
    severity_assessment: SeverityAssessment
    detector_output: Optional[DetectorOutput] = None
    hypothesis_output: Optional[HypothesisOutput] = None
    validator_output: Optional[ValidatorOutput] = None
    planner_output: Optional[PlannerOutput] = None
    risk_policy: Optional[RiskPolicySummary] = None
    dependency_context: dict[str, Any] = Field(default_factory=dict)
    evidence_snapshot: list[dict[str, Any]] = Field(default_factory=list)
    audit_records: list[AgentAuditRecord] = Field(default_factory=list)
    timeline: list[TimelineEntry] = Field(default_factory=list)
    total_api_calls: int = Field(default=0, ge=0)
    total_tokens_used: int = Field(default=0, ge=0)
    total_cost: Optional[float] = None
    errors: list[str] = Field(default_factory=list)


class AnalyzeIncidentRequest(BaseModel):
    """Request payload for POST /api/v1/incidents/analyze."""

    model_config = ConfigDict(extra="forbid")

    telemetry: NormalizedTelemetry
    inference_mode: Optional[InferenceMode] = None


class RunDemoRequest(BaseModel):
    """Optional request body for POST /api/v1/demo/{scenario_id}."""

    model_config = ConfigDict(extra="forbid")

    inference_mode: Optional[InferenceMode] = None


class IncidentSummaryItem(BaseModel):
    """Compact summary for GET /api/v1/incidents."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    execution_id: str
    created_at: datetime
    service_name: str
    resource_id: str
    incident_detected: bool
    incident_type: IncidentType
    severity: SeverityLevel
    validation_status: Optional[ValidationStatus] = None
    overall_risk_decision: Optional[RiskDecision] = None
    pipeline_status: str
    lifecycle_status: Optional[str] = None
    inference_mode: InferenceMode
    simulated_telemetry: bool
    is_controlled_test: bool = False
    trigger_run_id: Optional[str] = None
    test_correlation_id: Optional[str] = None


class IncidentTimelineResponse(BaseModel):
    """Response for GET /api/v1/incidents/{incident_id}/timeline."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    execution_id: str
    pipeline_status: str
    inference_mode: InferenceMode
    timeline: list[TimelineEntry]
    audit_records: list[AgentAuditRecord]


class ErrorResponse(BaseModel):
    """Structured API error response."""

    model_config = ConfigDict(extra="forbid")

    error_code: str
    message: str
    details: Optional[dict[str, Any]] = None
