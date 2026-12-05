"""Deterministic severity classification policy."""

from __future__ import annotations

from sentinel.config import ThresholdConfig
from sentinel.schemas.agents import DetectorOutput
from sentinel.schemas.incident import SeverityAssessment
from sentinel.schemas.taxonomy import (
    HealthCheckStatus,
    IncidentType,
    MetricAvailability,
    ResourceStatus,
    ServiceCriticality,
    SeverityLevel,
)
from sentinel.schemas.telemetry import NormalizedTelemetry


def assess_incident_severity(
    telemetry: NormalizedTelemetry,
    detector_output: DetectorOutput,
    thresholds: ThresholdConfig,
) -> SeverityAssessment:
    """Deterministically compute incident severity from criticality, impact, and thresholds."""
    if not detector_output.incident_detected or detector_output.incident_type == IncidentType.HEALTHY:
        return SeverityAssessment(
            severity=SeverityLevel.NONE,
            impact_confirmed=False,
            rationale=["No incident detected; telemetry indicates healthy operational state."],
            triggered_thresholds=[],
        )

    triggered: list[str] = []
    rationale: list[str] = []

    failing_health = any(
        hc.status == HealthCheckStatus.FAIL for hc in telemetry.health_checks
    )
    degraded_health = any(
        hc.status == HealthCheckStatus.DEGRADED for hc in telemetry.health_checks
    )
    resource_down = telemetry.resource_status in {
        ResourceStatus.STOPPED,
        ResourceStatus.EXITED,
        ResourceStatus.CRASH_LOOP,
        ResourceStatus.UNHEALTHY,
    }

    critical_metric_breach = False
    high_metric_breach = False
    for m in telemetry.metrics:
        if m.availability == MetricAvailability.MISSING or m.value is None:
            continue
        name = m.name.lower()
        if "cpu" in name:
            if m.value >= thresholds.cpu_critical_percent:
                critical_metric_breach = True
                triggered.append(f"{m.name}={m.value}{m.unit} >= {thresholds.cpu_critical_percent}")
            elif m.value >= thresholds.cpu_high_percent:
                high_metric_breach = True
                triggered.append(f"{m.name}={m.value}{m.unit} >= {thresholds.cpu_high_percent}")
        elif "disk" in name and m.value >= thresholds.disk_critical_percent:
            critical_metric_breach = True
            triggered.append(f"{m.name}={m.value}{m.unit} >= {thresholds.disk_critical_percent}")
        elif ("db_conn" in name or "connection_pool" in name) and (
            m.value >= thresholds.db_connection_utilization_critical_percent
        ):
            critical_metric_breach = True
            triggered.append(
                f"{m.name}={m.value}{m.unit} >= {thresholds.db_connection_utilization_critical_percent}"
            )
        elif ("queue_depth" in name or "queue_backlog" in name) and (
            m.value >= thresholds.queue_backlog_count_threshold
        ):
            high_metric_breach = True
            triggered.append(
                f"{m.name}={m.value}{m.unit} >= {thresholds.queue_backlog_count_threshold}"
            )

    impact_confirmed = bool(
        failing_health or resource_down or critical_metric_breach or high_metric_breach
        or detector_output.incident_type == IncidentType.BAD_DEPLOYMENT
    )

    if impact_confirmed:
        rationale.append("Confirmed operational impact observed in telemetry signals.")
    else:
        rationale.append("Operational impact is not directly confirmed from available signals.")

    crit = telemetry.service_criticality
    rationale.append(f"Service criticality={crit.value}, incident_type={detector_output.incident_type.value}.")

    if detector_output.incident_type == IncidentType.UNKNOWN_INCIDENT and not impact_confirmed:
        severity = SeverityLevel.UNKNOWN
    elif (
        (crit == ServiceCriticality.CRITICAL and (failing_health or resource_down or critical_metric_breach))
        or detector_output.incident_type in {
            IncidentType.DATABASE_CONNECTION_EXHAUSTION,
            IncidentType.DISK_USAGE_CRITICAL,
        }
        and critical_metric_breach
        and crit in {ServiceCriticality.CRITICAL, ServiceCriticality.HIGH}
    ):
        severity = SeverityLevel.CRITICAL
    elif (
        failing_health
        or resource_down
        or critical_metric_breach
        or crit in {ServiceCriticality.CRITICAL, ServiceCriticality.HIGH}
    ):
        severity = SeverityLevel.HIGH
    elif degraded_health or high_metric_breach or crit == ServiceCriticality.MEDIUM:
        severity = SeverityLevel.MEDIUM
    else:
        severity = SeverityLevel.LOW

    return SeverityAssessment(
        severity=severity,
        impact_confirmed=impact_confirmed,
        rationale=rationale,
        triggered_thresholds=triggered,
    )
