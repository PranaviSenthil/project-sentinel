"""Universal provider-independent normalized telemetry contract."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Optional
from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel.schemas.taxonomy import (
    EnvironmentType,
    HealthCheckStatus,
    InfrastructureProvider,
    MetricAvailability,
    RelationshipType,
    ResourceStatus,
    ResourceType,
    ServiceCriticality,
)


class MetricObservation(BaseModel):
    """Normalized metric reading that distinguishes missing values from zero/healthy."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    value: Optional[float] = None
    unit: str = Field(min_length=1)
    availability: MetricAvailability = MetricAvailability.PRESENT
    threshold: Optional[float] = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    description: Optional[str] = None

    @model_validator(mode="after")
    def validate_availability_consistency(self) -> "MetricObservation":
        if self.availability == MetricAvailability.PRESENT and self.value is None:
            raise ValueError(
                "MetricObservation with availability=PRESENT must include a numeric value"
            )
        if self.availability == MetricAvailability.MISSING and self.value is not None:
            raise ValueError(
                "MetricObservation with availability=MISSING must have value=None"
            )
        return self


class LogObservation(BaseModel):
    """Normalized log entry or explicit log unavailability indicator."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    level: str = Field(default="INFO", min_length=1)
    message: str = Field(min_length=1)
    source: str = Field(min_length=1)
    available: bool = True


class EventObservation(BaseModel):
    """Normalized infrastructure or deployment event."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    event_type: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    severity: str = Field(default="INFO", min_length=1)
    source: str = Field(min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)


class HealthCheckObservation(BaseModel):
    """Normalized health check probe result."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    status: HealthCheckStatus
    http_status: Optional[int] = Field(default=None, ge=100, le=599)
    latency_ms: Optional[float] = Field(default=None, ge=0.0)
    message: str = Field(default="")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DependencyReference(BaseModel):
    """Explicitly supplied dependency edge between resources/services."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    source_type: ResourceType
    relationship: RelationshipType
    target_id: str = Field(min_length=1)
    target_type: ResourceType
    target_status: ResourceStatus = ResourceStatus.UNKNOWN
    metadata: dict[str, Any] = Field(default_factory=dict)


class HistoricalObservation(BaseModel):
    """Explicit historical observation window (never inferred from current values)."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=1)
    metric_name: str = Field(min_length=1)
    window_description: str = Field(min_length=1)
    summary: str = Field(min_length=1)
    baseline_value: Optional[float] = None
    unit: Optional[str] = None


class ResourceExecutionPolicyContext(BaseModel):
    """Operational safety context attached to the target resource for policy evaluation."""

    model_config = ConfigDict(extra="forbid")

    allow_auto_restart: bool = False
    allow_auto_scale: bool = False
    recent_restart_count: int = Field(default=0, ge=0)
    seconds_since_last_action: Optional[int] = Field(default=None, ge=0)
    current_replica_count: Optional[int] = Field(default=None, ge=0)
    max_replica_count: Optional[int] = Field(default=None, ge=1)
    blast_radius_scope: str = Field(default="UNKNOWN", min_length=1)
    permissions_verified: bool = False


class NormalizedTelemetry(BaseModel):
    """Provider-independent universal telemetry contract for PROJECT SENTINEL."""

    model_config = ConfigDict(extra="forbid")

    telemetry_id: str = Field(min_length=1)
    service_id: str = Field(min_length=1)
    service_name: str = Field(min_length=1)
    service_domain: str = Field(default="general", min_length=1)
    service_criticality: ServiceCriticality = ServiceCriticality.UNKNOWN
    resource_id: str = Field(min_length=1)
    resource_type: ResourceType
    provider: InfrastructureProvider = InfrastructureProvider.UNKNOWN
    environment: EnvironmentType = EnvironmentType.UNKNOWN
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    resource_status: ResourceStatus = ResourceStatus.UNKNOWN
    resource_status_evidence_id: str = Field(default="ev-status-001", min_length=1)
    metrics: list[MetricObservation] = Field(default_factory=list)
    logs: list[LogObservation] = Field(default_factory=list)
    events: list[EventObservation] = Field(default_factory=list)
    health_checks: list[HealthCheckObservation] = Field(default_factory=list)
    dependencies: list[DependencyReference] = Field(default_factory=list)
    historical_observations: list[HistoricalObservation] = Field(default_factory=list)
    historical_data_available: bool = False
    unavailable_signals: list[str] = Field(default_factory=list)
    policy_context: ResourceExecutionPolicyContext = Field(
        default_factory=ResourceExecutionPolicyContext
    )
    simulated: bool = True
    notes: Optional[str] = None

    def collect_evidence_index(self) -> dict[str, str]:
        """Build a deterministic map of every valid evidence_id to its observation text."""
        index: dict[str, str] = {
            self.resource_status_evidence_id: (
                f"Resource {self.resource_id} ({self.resource_type.value}) "
                f"status={self.resource_status.value}"
            )
        }
        for m in self.metrics:
            val_str = (
                f"{m.value} {m.unit}"
                if m.availability == MetricAvailability.PRESENT
                else f"MISSING ({m.unit})"
            )
            thresh_str = f" [threshold={m.threshold} {m.unit}]" if m.threshold is not None else ""
            index[m.evidence_id] = f"Metric {m.name}: {val_str}{thresh_str}"
        for log in self.logs:
            avail_str = "" if log.available else "[LOG_UNAVAILABLE] "
            index[log.evidence_id] = (
                f"Log ({log.source}/{log.level}): {avail_str}{log.message}"
            )
        for ev in self.events:
            index[ev.evidence_id] = (
                f"Event ({ev.source}/{ev.event_type}/{ev.severity}): {ev.summary}"
            )
        for hc in self.health_checks:
            http_str = f" http={hc.http_status}" if hc.http_status is not None else ""
            lat_str = f" latency={hc.latency_ms}ms" if hc.latency_ms is not None else ""
            index[hc.evidence_id] = (
                f"HealthCheck {hc.name}: status={hc.status.value}{http_str}{lat_str} {hc.message}".strip()
            )
        for dep in self.dependencies:
            index[dep.evidence_id] = (
                f"Dependency {dep.source_id} -[{dep.relationship.value}]-> "
                f"{dep.target_id} ({dep.target_type.value}, status={dep.target_status.value})"
            )
        for hist in self.historical_observations:
            index[hist.evidence_id] = (
                f"Historical {hist.metric_name} ({hist.window_description}): {hist.summary}"
            )
        return index

    def valid_evidence_ids(self) -> set[str]:
        """Return the exact set of verifiable evidence IDs present in this telemetry."""
        return set(self.collect_evidence_index().keys())


class TelemetryAdapter(ABC):
    """Extensible interface for future live infrastructure adapters (AWS, Docker, K8s, HTTP, PostgreSQL, OS)."""

    @property
    @abstractmethod
    def provider_name(self) -> InfrastructureProvider:
        """Infrastructure provider handled by this adapter."""

    @abstractmethod
    def normalize(self, raw_payload: dict[str, Any]) -> NormalizedTelemetry:
        """Convert provider-specific raw telemetry into NormalizedTelemetry."""
