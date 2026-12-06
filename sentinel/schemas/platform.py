"""Pydantic v2 contracts for SENTINEL platform features (auth, apps, integrations, recovery, learning, analytics)."""

from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from typing import Any, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _normalize_email(value: str) -> str:
    cleaned = value.strip().lower()
    if not _EMAIL_RE.match(cleaned):
        raise ValueError("Please enter a valid email address (e.g. name@domain.com).")
    return cleaned


class UserRole(str, Enum):
    ADMIN = "admin"
    OPERATOR = "operator"
    APPROVER = "approver"
    VIEWER = "viewer"


class IncidentLifecycleStatus(str, Enum):
    DETECTED = "DETECTED"
    INVESTIGATING = "INVESTIGATING"
    VALIDATING = "VALIDATING"
    PLANNING_RECOVERY = "PLANNING_RECOVERY"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    RECOVERING = "RECOVERING"
    VERIFYING = "VERIFYING"
    RESOLVED = "RESOLVED"
    ESCALATED = "ESCALATED"
    CLOSED = "CLOSED"


class IntegrationCapabilityState(str, Enum):
    CONNECTED_AND_VERIFIED = "CONNECTED_AND_VERIFIED"
    CONFIGURED_UNVERIFIED = "CONFIGURED_UNVERIFIED"
    AWAITING_CREDENTIALS = "AWAITING_CREDENTIALS"
    CONNECTION_FAILED = "CONNECTION_FAILED"
    MONITORING_ONLY = "MONITORING_ONLY"
    MONITORING_AND_RECOVERY = "MONITORING_AND_RECOVERY"
    SIMULATED = "SIMULATED"
    PLANNED = "PLANNED"
    UNAVAILABLE = "UNAVAILABLE"


class RecoveryExecutionMode(str, Enum):
    DRY_RUN = "DRY_RUN"
    LIVE = "LIVE"
    SIMULATED = "SIMULATED"


class RecoveryState(str, Enum):
    PROPOSED = "PROPOSED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    AUTHORIZED = "AUTHORIZED"
    EXECUTING = "EXECUTING"
    VERIFYING = "VERIFYING"
    RECOVERED = "RECOVERED"
    FAILED = "FAILED"
    ROLLED_BACK = "ROLLED_BACK"
    ESCALATED = "ESCALATED"
    BLOCKED = "BLOCKED"


class VerificationStatus(str, Enum):
    PENDING = "PENDING"
    PASSED = "PASSED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"


class AuthenticatedUser(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str
    email: str
    full_name: str = ""
    workspace_id: str
    role: UserRole


class SignUpRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3)
    password: str = Field(min_length=8)
    full_name: str = ""
    workspace_name: Optional[str] = None

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _normalize_email(v)

    @field_validator("full_name")
    @classmethod
    def clean_full_name(cls, v: str) -> str:
        return v.strip()

    @field_validator("workspace_name")
    @classmethod
    def clean_workspace_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        stripped = v.strip()
        return stripped or None


class SignInRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3)
    password: str = Field(min_length=1)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _normalize_email(v)


class ResetPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=3)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _normalize_email(v)


class WorkspaceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=100)
    description: str = ""


class EmergencyStopRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    active: bool
    reason: str = Field(min_length=3)


def _normalize_optional_url(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if "://" not in cleaned:
        host_part = cleaned.split("/", 1)[0].split(":", 1)[0].lower()
        scheme = "http" if host_part in {"localhost", "127.0.0.1", "[::1]"} else "https"
        cleaned = f"{scheme}://{cleaned}"
    from urllib.parse import urlparse

    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("URL must be a valid http:// or https:// address.")
    return cleaned


class ApplicationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, max_length=120)
    description: str = ""
    app_url: Optional[str] = None
    health_endpoint: Optional[str] = None
    environment: Literal["DEVELOPMENT", "TESTING", "STAGING", "PRODUCTION", "UNKNOWN"] = "STAGING"
    application_type: str = "microservice"
    cloud_provider: str = "AWS"
    region: str = "ap-south-1"
    criticality: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] = "MEDIUM"
    monitoring_interval_seconds: int = Field(default=60, ge=15, le=3600)
    resource_identifiers: list[str] = Field(default_factory=list)
    authorized_recovery_actions: list[str] = Field(default_factory=list)
    dependencies: list[dict[str, Any]] = Field(default_factory=list)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Application name must be at least 2 characters.")
        return cleaned

    @field_validator("app_url", "health_endpoint")
    @classmethod
    def validate_urls(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_optional_url(v)

    @field_validator("resource_identifiers")
    @classmethod
    def validate_resource_ids(cls, v: list[str]) -> list[str]:
        seen: set[str] = set()
        out: list[str] = []
        for item in v:
            cleaned = str(item).strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                out.append(cleaned)
        return out


class ApplicationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Optional[str] = None
    description: Optional[str] = None
    app_url: Optional[str] = None
    health_endpoint: Optional[str] = None
    environment: Optional[Literal["DEVELOPMENT", "TESTING", "STAGING", "PRODUCTION", "UNKNOWN"]] = None
    criticality: Optional[Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]] = None
    monitoring_interval_seconds: Optional[int] = Field(default=None, ge=15, le=3600)
    monitoring_paused: Optional[bool] = None
    resource_identifiers: Optional[list[str]] = None
    authorized_recovery_actions: Optional[list[str]] = None

    @field_validator("app_url", "health_endpoint")
    @classmethod
    def validate_urls(cls, v: Optional[str]) -> Optional[str]:
        return _normalize_optional_url(v)


class IntegrationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: Optional[str] = None
    category: str = Field(min_length=2)
    provider_key: str = Field(min_length=2)
    display_name: str = Field(min_length=2)
    config: dict[str, Any] = Field(default_factory=dict)
    secret_ref: Optional[str] = None


class IntegrationTestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    discover_resources: bool = True


class GraphEdgeCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_node_id: str = Field(min_length=1)
    source_type: str = Field(min_length=1)
    relationship_type: str = Field(min_length=1)
    target_node_id: str = Field(min_length=1)
    target_type: str = Field(min_length=1)
    provenance: Literal["VERIFIED", "MANUAL", "INFERRED"] = "MANUAL"
    metadata: dict[str, Any] = Field(default_factory=dict)


class AutomationPolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: Optional[str] = None
    name: str = Field(min_length=2)
    environment: Literal["DEVELOPMENT", "TESTING", "STAGING", "PRODUCTION"] = "STAGING"
    enabled: bool = True
    allowed_actions: list[str] = Field(default_factory=list)
    max_retries: int = Field(default=2, ge=0, le=10)
    cooldown_seconds: int = Field(default=300, ge=30, le=86400)
    max_scale_step: int = Field(default=2, ge=1, le=10)
    require_human_approval: bool = True
    live_execution_enabled: bool = False


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["APPROVED", "REJECTED"]
    reason: str = Field(min_length=2)


class RecoveryExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1)
    proposal_id: str = Field(min_length=1)
    action_id: str = Field(min_length=1)
    target_resource_id: str = Field(min_length=1)
    mode: RecoveryExecutionMode = RecoveryExecutionMode.DRY_RUN
    approval_request_id: Optional[str] = None
    idempotency_key: Optional[str] = None
    parameters: dict[str, Any] = Field(default_factory=dict)


class IncidentAcknowledgeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assigned_to: Optional[str] = None
    note: Optional[str] = None


class IncidentLifecycleUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    lifecycle_status: IncidentLifecycleStatus
    note: Optional[str] = None
    resolution_summary: Optional[str] = None


class DatasetCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2)
    description: str = ""
    source_type: Literal["REAL_INCIDENT", "SYNTHETIC", "CURATED_MIXED"] = "CURATED_MIXED"
    incident_ids: list[str] = Field(default_factory=list)
    include_synthetic_scenarios: list[str] = Field(default_factory=list)


class RefreshTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    refresh_token: str = Field(min_length=10)


class BaselineCompareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    baseline_model: str = Field(min_length=2)
    candidate_model: str = Field(min_length=2)
    inference_mode: Literal["mock", "live"] = "mock"
    scenario_ids: list[str] = Field(default_factory=lambda: ["docker_container_stopped", "ec2_high_cpu", "healthy"])


class FeedbackSubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1)
    confirmed_root_cause: str = Field(min_length=3)
    effective_action_id: Optional[str] = None
    recovery_effective: Optional[bool] = None
    notes: Optional[str] = None


class AssistantQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=3, max_length=1000)
    application_id: Optional[str] = None


class AgentSettingsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detector_model: Optional[str] = None
    hypothesis_model: Optional[str] = None
    validator_model: Optional[str] = None
    planner_model: Optional[str] = None
    detector_reasoning_effort: Optional[Literal["none", "minimal", "low", "medium", "high"]] = None
    hypothesis_reasoning_effort: Optional[Literal["none", "minimal", "low", "medium", "high"]] = None
    validator_reasoning_effort: Optional[Literal["none", "minimal", "low", "medium", "high"]] = None
    planner_reasoning_effort: Optional[Literal["none", "minimal", "low", "medium", "high"]] = None
    inference_mode: Optional[Literal["live", "mock"]] = None


class TriggerScenarioType(str, Enum):
    SINGLE_REQUEST = "SINGLE_REQUEST"
    BATCH_REQUESTS = "BATCH_REQUESTS"
    CONTINUOUS_REQUEST_TEST = "CONTINUOUS_REQUEST_TEST"
    ANALYZE_APPLICATION_NOW = "ANALYZE_APPLICATION_NOW"
    CONTROLLED_HEALTHY = "CONTROLLED_HEALTHY"
    CONTROLLED_HTTP_503 = "CONTROLLED_HTTP_503"
    CONTROLLED_HTTP_500 = "CONTROLLED_HTTP_500"
    CONTROLLED_HTTP_404 = "CONTROLLED_HTTP_404"
    CONTROLLED_HTTP_502 = "CONTROLLED_HTTP_502"
    CONTROLLED_SERVICE_STOPPED = "CONTROLLED_SERVICE_STOPPED"
    CONTROLLED_HIGH_LATENCY = "CONTROLLED_HIGH_LATENCY"
    CONTROLLED_TIMEOUT = "CONTROLLED_TIMEOUT"
    CONTROLLED_INTERMITTENT = "CONTROLLED_INTERMITTENT"
    CONTROLLED_RECOVERY_VERIFICATION = "CONTROLLED_RECOVERY_VERIFICATION"
    FULL_AI_VERIFICATION = "FULL_AI_VERIFICATION"
    CONTROLLED_REQUEST_SPIKE = "CONTROLLED_REQUEST_SPIKE"
    CONTROLLED_DOCKER_EXIT = "CONTROLLED_DOCKER_EXIT"
    CONTROLLED_DOCKER_UNHEALTHY = "CONTROLLED_DOCKER_UNHEALTHY"
    CONTROLLED_CPU_HIGH = "CONTROLLED_CPU_HIGH"
    CONTROLLED_MEMORY_PRESSURE = "CONTROLLED_MEMORY_PRESSURE"
    CONTROLLED_DISK_EXHAUSTION = "CONTROLLED_DISK_EXHAUSTION"
    CONTROLLED_INSUFFICIENT_EVIDENCE = "CONTROLLED_INSUFFICIENT_EVIDENCE"
    CONTROLLED_CONTRADICTORY_EVIDENCE = "CONTROLLED_CONTRADICTORY_EVIDENCE"
    SHOPFLOW_DEMO_PAYMENT_FAILURE = "SHOPFLOW_DEMO_PAYMENT_FAILURE"
    INFRA_HIGH_CPU_MEMORY = "INFRA_HIGH_CPU_MEMORY"
    INFRA_DOCKER_STOP = "INFRA_DOCKER_STOP"
    INFRA_DB_FAILURE = "INFRA_DB_FAILURE"
    INFRA_QUEUE_BACKLOG = "INFRA_QUEUE_BACKLOG"


class TriggerStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["REAL_APP_REQUEST", "CONTROLLED_TEST"]
    scenario: TriggerScenarioType
    application_id: Optional[str] = None
    target_url_override: Optional[str] = None
    shopflow_session_cookie: Optional[str] = Field(default=None, max_length=256)
    shopflow_payment_id: Optional[str] = Field(default=None, max_length=256)
    method: Literal["GET", "HEAD", "OPTIONS"] = "GET"
    path: str = Field(default="/", max_length=200)
    request_count: int = Field(default=5, ge=1, le=50)
    interval_seconds: float = Field(default=1.0, ge=0.25, le=30.0)
    concurrency: int = Field(default=1, ge=1, le=5)
    timeout_seconds: float = Field(default=10.0, ge=1.0, le=20.0)
    max_duration_seconds: int = Field(default=30, ge=5, le=120)
    simulated_delay_ms: int = Field(default=2400, ge=100, le=5000)
    failure_ratio: float = Field(default=0.5, ge=0.1, le=1.0)
    trigger_ai_investigation: bool = True
    inference_mode_override: Optional[Literal["live", "mock"]] = None
    query_params: dict[str, str] = Field(default_factory=dict, max_length=8)
    custom_headers: dict[str, str] = Field(default_factory=dict, max_length=8)


class LiveDockerFailureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_container: str = Field(default="sentinel-validation-worker", min_length=1, max_length=64)
    application_id: Optional[str] = None
    confirm: bool = False


class ShopFlowSyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: Optional[str] = None
    shopflow_session_cookie: Optional[str] = Field(default=None, max_length=512)
    payment_session_ref: Optional[str] = Field(default=None, max_length=512)
    create_pending_if_missing: bool = True


class StartAutomationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rerun_agents: bool = False
    sf_session_cookie: Optional[str] = Field(default=None, max_length=512)

