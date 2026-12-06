"""Agent 1: Detector Agent — deterministic rule pre-screening + Adaption contextual interpretation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from sentinel.agents.base import (
    AgentExecutionOutcome,
    BaseSentinelAgent,
    compact_dependency_context,
)
from sentinel.config import ThresholdConfig
from sentinel.providers.base import IntelligenceProvider
from sentinel.schemas.agents import DetectorOutput
from sentinel.schemas.taxonomy import (
    AgentName,
    HealthCheckStatus,
    IncidentType,
    MetricAvailability,
    ResourceStatus,
    ResourceType,
    SeverityLevel,
)
from sentinel.schemas.telemetry import NormalizedTelemetry


@dataclass(frozen=True)
class DeterministicDetectionSignals:
    """Deterministic pre-checks extracted from telemetry before AI reasoning."""

    incident_detected: bool
    suggested_incident_type: IncidentType
    preliminary_severity: SeverityLevel
    abnormal_conditions: list[str] = field(default_factory=list)
    triggered_evidence_ids: list[str] = field(default_factory=list)
    healthy_signals: list[str] = field(default_factory=list)


def evaluate_deterministic_detection_rules(
    telemetry: NormalizedTelemetry,
    thresholds: ThresholdConfig,
) -> DeterministicDetectionSignals:
    """Evaluate provider-independent deterministic rules without fabricating missing metrics."""
    abnormal: list[str] = []
    triggered_ids: list[str] = []
    healthy: list[str] = []
    candidate_types: list[IncidentType] = []

    # 1. Resource runtime status check
    if telemetry.resource_status in {
        ResourceStatus.STOPPED,
        ResourceStatus.EXITED,
        ResourceStatus.CRASH_LOOP,
        ResourceStatus.UNHEALTHY,
        ResourceStatus.DEGRADED,
    }:
        triggered_ids.append(telemetry.resource_status_evidence_id)
        abnormal.append(
            f"Resource {telemetry.resource_id} ({telemetry.resource_type.value}) "
            f"status is {telemetry.resource_status.value}"
        )
        if telemetry.resource_type == ResourceType.DOCKER_CONTAINER and telemetry.resource_status in {
            ResourceStatus.STOPPED,
            ResourceStatus.EXITED,
        }:
            candidate_types.append(IncidentType.DOCKER_CONTAINER_STOPPED)
        elif telemetry.resource_type == ResourceType.KUBERNETES_POD and telemetry.resource_status in {
            ResourceStatus.CRASH_LOOP,
            ResourceStatus.EXITED,
            ResourceStatus.UNHEALTHY,
        }:
            candidate_types.append(IncidentType.KUBERNETES_POD_CRASH)
        elif telemetry.resource_type == ResourceType.BACKGROUND_WORKER and telemetry.resource_status in {
            ResourceStatus.STOPPED,
            ResourceStatus.EXITED,
            ResourceStatus.UNHEALTHY,
        }:
            candidate_types.append(IncidentType.BACKGROUND_WORKER_STOPPED)
        elif telemetry.resource_type == ResourceType.EC2_INSTANCE and telemetry.resource_status in {
            ResourceStatus.UNHEALTHY,
            ResourceStatus.STOPPED,
        }:
            candidate_types.append(IncidentType.EC2_UNHEALTHY_INSTANCE)
    elif telemetry.resource_status in {ResourceStatus.RUNNING, ResourceStatus.HEALTHY}:
        healthy.append(f"Resource status is {telemetry.resource_status.value}")

    # 2. Events check (deployments, OOMs, crashes)
    for ev in telemetry.events:
        ev_type_upper = ev.event_type.upper()
        summary_upper = ev.summary.upper()
        if any(
            k in ev_type_upper or k in summary_upper
            for k in ("BAD_DEPLOYMENT", "DEPLOYMENT_FAILED", "ROLLOUT_FAILED", "CANARY_ERROR")
        ):
            triggered_ids.append(ev.evidence_id)
            abnormal.append(f"Deployment event: {ev.summary}")
            candidate_types.append(IncidentType.BAD_DEPLOYMENT)
        elif any(k in ev_type_upper or k in summary_upper for k in ("OOM", "CRASHLOOP", "POD_CRASH")):
            triggered_ids.append(ev.evidence_id)
            abnormal.append(f"Crash event: {ev.summary}")
            if telemetry.resource_type == ResourceType.KUBERNETES_POD:
                candidate_types.append(IncidentType.KUBERNETES_POD_CRASH)
        elif ev.severity.upper() in {"ERROR", "CRITICAL"}:
            triggered_ids.append(ev.evidence_id)
            abnormal.append(f"Critical event ({ev.event_type}): {ev.summary}")

    # 3. Metrics check (strictly skip MISSING metrics!)
    for m in telemetry.metrics:
        if m.availability == MetricAvailability.MISSING or m.value is None:
            continue
        name_lower = m.name.lower()
        unit_lower = (m.unit or "").lower()
        if "cpu" in name_lower and unit_lower == "percent" and m.value >= thresholds.cpu_high_percent:
            triggered_ids.append(m.evidence_id)
            abnormal.append(f"High CPU metric {m.name}={m.value}{m.unit}")
            if telemetry.resource_type == ResourceType.ECS_TASK:
                candidate_types.append(IncidentType.ECS_CPU_OVERLOAD)
            elif telemetry.resource_type == ResourceType.EC2_INSTANCE:
                candidate_types.append(IncidentType.EC2_HIGH_CPU)
            else:
                candidate_types.append(IncidentType.ECS_CPU_OVERLOAD)
        elif (
            "memory" in name_lower
            and unit_lower == "percent"
            and m.value >= thresholds.memory_high_percent
        ):
            triggered_ids.append(m.evidence_id)
            abnormal.append(f"High memory metric {m.name}={m.value}{m.unit}")
            candidate_types.append(
                IncidentType.EC2_UNHEALTHY_INSTANCE
                if telemetry.resource_type == ResourceType.EC2_INSTANCE
                else IncidentType.UNKNOWN_INCIDENT
            )
        elif "disk" in name_lower and unit_lower == "percent" and m.value >= thresholds.disk_critical_percent:
            triggered_ids.append(m.evidence_id)
            abnormal.append(f"Critical disk metric {m.name}={m.value}{m.unit}")
            candidate_types.append(IncidentType.DISK_USAGE_CRITICAL)
        elif name_lower == "http_status_code" and (m.value >= 500 or m.value == 0):
            triggered_ids.append(m.evidence_id)
            abnormal.append(f"HTTP endpoint failure status={int(m.value)}")
            candidate_types.append(IncidentType.HTTP_SERVICE_UNAVAILABLE)
        elif name_lower == "http_response_latency_ms" and m.value >= thresholds.http_latency_degraded_ms:
            triggered_ids.append(m.evidence_id)
            abnormal.append(f"Abnormal HTTP latency {m.value}ms >= {thresholds.http_latency_degraded_ms}ms")
            candidate_types.append(IncidentType.HTTP_SERVICE_UNAVAILABLE)
        elif ("db_conn" in name_lower or "connection_pool" in name_lower) and (
            m.value >= thresholds.db_connection_utilization_critical_percent
        ):
            triggered_ids.append(m.evidence_id)
            abnormal.append(f"Database connection saturation {m.name}={m.value}{m.unit}")
            candidate_types.append(IncidentType.DATABASE_CONNECTION_EXHAUSTION)
        elif ("queue_depth" in name_lower or "queue_backlog" in name_lower) and (
            m.value >= thresholds.queue_backlog_count_threshold
        ):
            triggered_ids.append(m.evidence_id)
            abnormal.append(f"Queue backlog {m.name}={m.value}{m.unit}")
            candidate_types.append(IncidentType.QUEUE_BACKLOG)
        elif m.threshold is not None and m.value >= m.threshold:
            triggered_ids.append(m.evidence_id)
            abnormal.append(f"Metric threshold breach {m.name}={m.value}{m.unit} >= {m.threshold}")

    # 4. Health checks
    for hc in telemetry.health_checks:
        if hc.status in {HealthCheckStatus.FAIL, HealthCheckStatus.DEGRADED}:
            triggered_ids.append(hc.evidence_id)
            abnormal.append(
                f"Health check {hc.name} is {hc.status.value}"
                + (f" (HTTP {hc.http_status})" if hc.http_status else "")
            )
            if hc.status == HealthCheckStatus.FAIL and (
                hc.http_status == 503
                or "http" in hc.name.lower()
                or telemetry.resource_type == ResourceType.HTTP_ENDPOINT
            ):
                candidate_types.append(IncidentType.HTTP_SERVICE_UNAVAILABLE)
            elif (
                hc.status == HealthCheckStatus.DEGRADED
                and hc.http_status == 503
                and len(telemetry.unavailable_signals) < 2
            ):
                candidate_types.append(IncidentType.HTTP_SERVICE_UNAVAILABLE)
        elif hc.status == HealthCheckStatus.PASS:
            healthy.append(f"Health check {hc.name} PASS")

    # 5. Logs check (only available logs)
    for log in telemetry.logs:
        if not log.available:
            continue
        msg_lower = log.message.lower()
        if log.level.upper() in {"ERROR", "CRITICAL", "FATAL"}:
            triggered_ids.append(log.evidence_id)
            abnormal.append(f"Error log ({log.source}): {log.message}")
            if "too many connections" in msg_lower or "connection pool exhausted" in msg_lower:
                candidate_types.append(IncidentType.DATABASE_CONNECTION_EXHAUSTION)
            elif "no space left on device" in msg_lower:
                candidate_types.append(IncidentType.DISK_USAGE_CRITICAL)

    # Deduplicate while preserving order
    unique_ids = list(dict.fromkeys(triggered_ids))
    unique_abnormal = list(dict.fromkeys(abnormal))

    # Choose most specific incident type
    priority_order = [
        IncidentType.BAD_DEPLOYMENT,
        IncidentType.DATABASE_CONNECTION_EXHAUSTION,
        IncidentType.DISK_USAGE_CRITICAL,
        IncidentType.DOCKER_CONTAINER_STOPPED,
        IncidentType.KUBERNETES_POD_CRASH,
        IncidentType.BACKGROUND_WORKER_STOPPED,
        IncidentType.EC2_UNHEALTHY_INSTANCE,
        IncidentType.ECS_CPU_OVERLOAD,
        IncidentType.EC2_HIGH_CPU,
        IncidentType.QUEUE_BACKLOG,
        IncidentType.HTTP_SERVICE_UNAVAILABLE,
    ]
    selected_type = IncidentType.HEALTHY
    incident_detected = bool(unique_abnormal)
    if incident_detected:
        selected_type = IncidentType.UNKNOWN_INCIDENT
        for p_type in priority_order:
            if p_type in candidate_types:
                selected_type = p_type
                break

    # Preliminary severity hint (final severity is computed deterministically by SeverityPolicy)
    if not incident_detected:
        prelim_sev = SeverityLevel.NONE
    elif selected_type in {
        IncidentType.DATABASE_CONNECTION_EXHAUSTION,
        IncidentType.DISK_USAGE_CRITICAL,
        IncidentType.EC2_UNHEALTHY_INSTANCE,
    }:
        prelim_sev = SeverityLevel.CRITICAL
    elif selected_type == IncidentType.UNKNOWN_INCIDENT:
        prelim_sev = SeverityLevel.MEDIUM
    else:
        prelim_sev = SeverityLevel.HIGH

    return DeterministicDetectionSignals(
        incident_detected=incident_detected,
        suggested_incident_type=selected_type,
        preliminary_severity=prelim_sev,
        abnormal_conditions=unique_abnormal,
        triggered_evidence_ids=unique_ids,
        healthy_signals=healthy,
    )


class DetectorAgent(BaseSentinelAgent[DetectorOutput]):
    """Agent 1: Detects abnormal infrastructure conditions and classifies incidents."""

    agent_name = AgentName.DETECTOR
    output_model = DetectorOutput

    def __init__(
        self,
        provider: IntelligenceProvider,
        thresholds: ThresholdConfig,
    ) -> None:
        super().__init__(provider)
        self._thresholds = thresholds

    @staticmethod
    def _compact_telemetry_summary(telemetry: NormalizedTelemetry) -> dict:
        return {
            "telemetry_id": telemetry.telemetry_id,
            "service_id": telemetry.service_id,
            "service_name": telemetry.service_name,
            "service_domain": telemetry.service_domain,
            "service_criticality": telemetry.service_criticality.value,
            "resource_id": telemetry.resource_id,
            "resource_type": telemetry.resource_type.value,
            "provider": telemetry.provider.value,
            "environment": telemetry.environment.value,
            "resource_status": telemetry.resource_status.value,
            "resource_status_evidence_id": telemetry.resource_status_evidence_id,
            "historical_data_available": telemetry.historical_data_available,
            "unavailable_signals": telemetry.unavailable_signals,
            "simulated": telemetry.simulated,
        }

    async def run(
        self,
        telemetry: NormalizedTelemetry,
        dependency_context: dict,
    ) -> AgentExecutionOutcome[DetectorOutput]:
        det_signals = evaluate_deterministic_detection_rules(telemetry, self._thresholds)
        evidence_index = telemetry.collect_evidence_index()
        incident_types = "|".join(t.value for t in IncidentType)
        severities = "|".join(s.value for s in SeverityLevel)

        instructions = f"""You are Agent 1 (Detector Agent) of PROJECT SENTINEL.
Detect whether an incident exists from telemetry, classify it, and cite ONLY exact keys from `evidence_index`. Keep text concise (<= 20 words per string).

Return ONLY valid JSON matching:
{{
  "service_id": "string",
  "service_name": "string",
  "incident_detected": true,
  "incident_type": "{incident_types}",
  "preliminary_severity": "{severities}",
  "affected_services": ["string"],
  "affected_resources": ["string"],
  "abnormal_conditions": ["concise condition"],
  "supporting_evidence_ids": ["exact evidence_id from evidence_index"],
  "missing_signals": ["string"],
  "detection_summary": "concise 1-sentence summary"
}}

Rules:
- Cite ONLY exact keys from `evidence_index`. Never invent IDs.
- Missing/unavailable telemetry is NOT healthy or zero.
- If healthy and `deterministic_rules.incident_detected` is false: `incident_detected: false`, `incident_type: "HEALTHY"`, `preliminary_severity: "NONE"`.
- If signals are ambiguous/insufficient to classify reliably, use `incident_type: "UNKNOWN_INCIDENT"`."""

        payload = {
            "telemetry": self._compact_telemetry_summary(telemetry),
            "evidence_index": evidence_index,
            "deterministic_rules": {
                "incident_detected": det_signals.incident_detected,
                "suggested_incident_type": det_signals.suggested_incident_type.value,
                "preliminary_severity": det_signals.preliminary_severity.value,
                "abnormal_conditions": det_signals.abnormal_conditions,
                "triggered_evidence_ids": det_signals.triggered_evidence_ids,
            },
        }
        if dependency_context.get("edge_count", 0) > 0:
            payload["dependency_context"] = compact_dependency_context(dependency_context)

        outcome = await self._invoke_structured(
            instructions=instructions,
            payload=payload,
        )

        # Filter out any unverified evidence IDs to guarantee grounded propagation
        valid_ids = telemetry.valid_evidence_ids()
        cleaned_ids = [
            eid for eid in outcome.output.supporting_evidence_ids if eid in valid_ids
        ]
        if not cleaned_ids and det_signals.triggered_evidence_ids:
            cleaned_ids = list(det_signals.triggered_evidence_ids)
        outcome.output.supporting_evidence_ids = cleaned_ids

        # Guard against missing healthy consistency if deterministic signals observed severe failure
        if det_signals.incident_detected and not outcome.output.incident_detected:
            outcome.output.incident_detected = True
            if outcome.output.incident_type == IncidentType.HEALTHY:
                outcome.output.incident_type = det_signals.suggested_incident_type

        return outcome
