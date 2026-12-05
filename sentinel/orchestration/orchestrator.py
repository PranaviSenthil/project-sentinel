"""Multi-agent orchestrator executing the fail-closed SENTINEL analysis pipeline."""

from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Optional

from sentinel.agents.base import AgentExecutionOutcome
from sentinel.agents.detector import DetectorAgent
from sentinel.agents.hypothesis import HypothesisAgent
from sentinel.agents.planner import PlannerAgent
from sentinel.agents.validator import ValidatorAgent
from sentinel.config import SentinelSettings
from sentinel.graph.knowledge_graph import KnowledgeGraph
from sentinel.logging_utils import redact_secrets
from sentinel.policy.risk_engine import RiskPolicyEngine
from sentinel.policy.severity import assess_incident_severity
from sentinel.providers.base import (
    IntelligenceProvider,
    ProviderError,
    ProviderTimeoutError,
)
from sentinel.repositories.base import IncidentRepository
from sentinel.schemas.agents import (
    DetectorOutput,
    HypothesisOutput,
    PlannerOutput,
    ValidatorOutput,
)
from sentinel.schemas.incident import (
    AgentAuditRecord,
    IncidentAnalysisResult,
    RiskPolicySummary,
    SeverityAssessment,
    TimelineEntry,
)
from sentinel.schemas.taxonomy import (
    AgentName,
    AgentStatus,
    IncidentType,
    RiskDecision,
    SeverityLevel,
    ValidationStatus,
)
from sentinel.schemas.telemetry import NormalizedTelemetry

logger = logging.getLogger("sentinel.orchestrator")


class IncidentOrchestrator:
    """Coordinates Telemetry -> Detector -> Hypothesis -> Validator -> Planner -> RiskPolicy."""

    def __init__(
        self,
        settings: SentinelSettings,
        provider: IntelligenceProvider,
        repository: IncidentRepository,
    ) -> None:
        self._settings = settings
        self._provider = provider
        self._repository = repository
        self._detector = DetectorAgent(provider, settings.thresholds)
        self._hypothesis = HypothesisAgent(provider)
        self._validator = ValidatorAgent(provider)
        self._planner = PlannerAgent(provider)
        self._risk_engine = RiskPolicyEngine(settings.policy_limits)

    async def analyze(self, telemetry: NormalizedTelemetry) -> IncidentAnalysisResult:
        """Execute the full fail-closed multi-agent pipeline and persist the audit trail."""
        created_at = datetime.now(timezone.utc)
        wall_start = time.perf_counter()
        incident_id = f"inc-{uuid.uuid4().hex[:12]}"
        execution_id = f"exec-{uuid.uuid4().hex[:12]}"

        graph = KnowledgeGraph.from_telemetry(telemetry)
        dependency_context = graph.get_impacted_subgraph(telemetry.service_id)
        input_evidence_ids = sorted(telemetry.valid_evidence_ids())

        audit_records: list[AgentAuditRecord] = []
        timeline: list[TimelineEntry] = []
        errors: list[str] = []

        def add_timeline(
            stage: str,
            status: str,
            summary: str,
            *,
            duration_ms: Optional[float] = None,
            model_id: Optional[str] = None,
            metadata: Optional[dict] = None,
        ) -> None:
            timeline.append(
                TimelineEntry(
                    sequence=len(timeline) + 1,
                    timestamp=datetime.now(timezone.utc),
                    stage=stage,
                    status=status,
                    summary=summary,
                    duration_ms=duration_ms,
                    inference_mode=self._provider.inference_mode,
                    model_id=model_id,
                    metadata=metadata or {},
                )
            )

        add_timeline(
            "telemetry_ingested",
            "COMPLETED",
            f"Ingested telemetry for {telemetry.service_name} ({telemetry.resource_id}) with {len(input_evidence_ids)} evidence IDs.",
            metadata={
                "simulated": telemetry.simulated,
                "graph_nodes": dependency_context["node_count"],
                "graph_edges": dependency_context["edge_count"],
            },
        )

        detector_output: Optional[DetectorOutput] = None
        hypothesis_output: Optional[HypothesisOutput] = None
        validator_output: Optional[ValidatorOutput] = None
        planner_output: Optional[PlannerOutput] = None
        risk_policy: Optional[RiskPolicySummary] = None
        severity_assessment = SeverityAssessment(
            severity=SeverityLevel.UNKNOWN,
            impact_confirmed=False,
            rationale=["Pipeline did not complete severity assessment."],
        )

        # --- Stage 1: Detector Agent ---
        stage_start = datetime.now(timezone.utc)
        try:
            det_outcome = await self._detector.run(telemetry, dependency_context)
            detector_output = det_outcome.output
            audit_records.append(
                self._build_audit_record(
                    incident_id=incident_id,
                    execution_id=execution_id,
                    agent_name=AgentName.DETECTOR,
                    status=AgentStatus.SUCCEEDED,
                    input_evidence_ids=input_evidence_ids,
                    outcome=det_outcome,
                )
            )
            add_timeline(
                AgentName.DETECTOR.value,
                AgentStatus.SUCCEEDED.value,
                detector_output.detection_summary,
                duration_ms=det_outcome.duration_ms,
                model_id=det_outcome.inference_response.model_id,
                metadata={
                    "incident_detected": detector_output.incident_detected,
                    "incident_type": detector_output.incident_type.value,
                },
            )
        except Exception as exc:
            return await self._fail_closed(
                incident_id=incident_id,
                execution_id=execution_id,
                created_at=created_at,
                wall_start=wall_start,
                telemetry=telemetry,
                dependency_context=dependency_context,
                failed_agent=AgentName.DETECTOR,
                stage_start=stage_start,
                exc=exc,
                skipped_agents=[AgentName.HYPOTHESIS, AgentName.VALIDATOR, AgentName.PLANNER],
                input_evidence_ids=input_evidence_ids,
                audit_records=audit_records,
                timeline=timeline,
                errors=errors,
                severity_assessment=severity_assessment,
            )

        severity_assessment = assess_incident_severity(
            telemetry, detector_output, self._settings.thresholds
        )
        add_timeline(
            "severity_policy",
            "COMPLETED",
            f"Deterministic severity={severity_assessment.severity.value} (impact_confirmed={severity_assessment.impact_confirmed}).",
        )

        # --- Early Termination on Healthy Telemetry ---
        if not detector_output.incident_detected or detector_output.incident_type == IncidentType.HEALTHY:
            now = datetime.now(timezone.utc)
            for skipped_agent in (AgentName.HYPOTHESIS, AgentName.VALIDATOR, AgentName.PLANNER):
                audit_records.append(
                    AgentAuditRecord(
                        incident_id=incident_id,
                        execution_id=execution_id,
                        agent_name=skipped_agent,
                        status=AgentStatus.SKIPPED,
                        input_evidence_ids=[],
                        output=None,
                        started_at=now,
                        completed_at=now,
                        duration_ms=0.0,
                        inference_mode=self._provider.inference_mode,
                        provider_name=self._provider.provider_name,
                        model_id="skipped",
                        api_call_count=0,
                    )
                )
            add_timeline(
                "early_termination",
                "SKIPPED_DOWNSTREAM",
                "Telemetry is healthy; Hypothesis, Validator, and Planner stages skipped.",
            )
            risk_policy = RiskPolicySummary(
                overall_decision=RiskDecision.DIAGNOSTIC_ONLY,
                action_evaluations=[],
                execution_performed=False,
                policy_notes=["Healthy telemetry; no recovery actions required."],
            )
            return await self._finalize_and_save(
                incident_id=incident_id,
                execution_id=execution_id,
                created_at=created_at,
                wall_start=wall_start,
                pipeline_status="COMPLETED_HEALTHY",
                telemetry=telemetry,
                incident_detected=False,
                incident_type=IncidentType.HEALTHY,
                early_terminated=True,
                early_termination_reason="No abnormal infrastructure conditions detected.",
                severity_assessment=severity_assessment,
                detector_output=detector_output,
                hypothesis_output=None,
                validator_output=None,
                planner_output=None,
                risk_policy=risk_policy,
                dependency_context=dependency_context,
                audit_records=audit_records,
                timeline=timeline,
                errors=errors,
            )

        # --- Stage 2: Hypothesis Agent ---
        stage_start = datetime.now(timezone.utc)
        try:
            hyp_outcome = await self._hypothesis.run(
                telemetry, detector_output, dependency_context
            )
            hypothesis_output = hyp_outcome.output
            audit_records.append(
                self._build_audit_record(
                    incident_id=incident_id,
                    execution_id=execution_id,
                    agent_name=AgentName.HYPOTHESIS,
                    status=AgentStatus.SUCCEEDED,
                    input_evidence_ids=detector_output.supporting_evidence_ids or input_evidence_ids,
                    outcome=hyp_outcome,
                )
            )
            add_timeline(
                AgentName.HYPOTHESIS.value,
                AgentStatus.SUCCEEDED.value,
                f"Generated {len(hypothesis_output.hypotheses)} ranked root cause hypothesis(es).",
                duration_ms=hyp_outcome.duration_ms,
                model_id=hyp_outcome.inference_response.model_id,
                metadata={"primary_hypothesis_id": hypothesis_output.primary_hypothesis_id},
            )
        except Exception as exc:
            return await self._fail_closed(
                incident_id=incident_id,
                execution_id=execution_id,
                created_at=created_at,
                wall_start=wall_start,
                telemetry=telemetry,
                dependency_context=dependency_context,
                failed_agent=AgentName.HYPOTHESIS,
                stage_start=stage_start,
                exc=exc,
                skipped_agents=[AgentName.VALIDATOR, AgentName.PLANNER],
                input_evidence_ids=input_evidence_ids,
                audit_records=audit_records,
                timeline=timeline,
                errors=errors,
                severity_assessment=severity_assessment,
                detector_output=detector_output,
            )

        # --- Stage 3: Validator Agent ---
        stage_start = datetime.now(timezone.utc)
        try:
            val_outcome = await self._validator.run(
                telemetry, detector_output, hypothesis_output, dependency_context
            )
            validator_output = val_outcome.output
            audit_records.append(
                self._build_audit_record(
                    incident_id=incident_id,
                    execution_id=execution_id,
                    agent_name=AgentName.VALIDATOR,
                    status=AgentStatus.SUCCEEDED,
                    input_evidence_ids=input_evidence_ids,
                    outcome=val_outcome,
                    validation_outcome=validator_output.validation_status,
                )
            )
            add_timeline(
                AgentName.VALIDATOR.value,
                AgentStatus.SUCCEEDED.value,
                validator_output.validator_summary,
                duration_ms=val_outcome.duration_ms,
                model_id=val_outcome.inference_response.model_id,
                metadata={
                    "validation_status": validator_output.validation_status.value,
                    "fabricated_evidence_detected": validator_output.fabricated_evidence_detected,
                },
            )
        except Exception as exc:
            return await self._fail_closed(
                incident_id=incident_id,
                execution_id=execution_id,
                created_at=created_at,
                wall_start=wall_start,
                telemetry=telemetry,
                dependency_context=dependency_context,
                failed_agent=AgentName.VALIDATOR,
                stage_start=stage_start,
                exc=exc,
                skipped_agents=[AgentName.PLANNER],
                input_evidence_ids=input_evidence_ids,
                audit_records=audit_records,
                timeline=timeline,
                errors=errors,
                severity_assessment=severity_assessment,
                detector_output=detector_output,
                hypothesis_output=hypothesis_output,
            )

        # --- Stage 4: Planner Agent ---
        stage_start = datetime.now(timezone.utc)
        try:
            plan_outcome = await self._planner.run(
                telemetry,
                detector_output,
                hypothesis_output,
                validator_output,
                dependency_context,
            )
            planner_output = plan_outcome.output
        except Exception as exc:
            return await self._fail_closed(
                incident_id=incident_id,
                execution_id=execution_id,
                created_at=created_at,
                wall_start=wall_start,
                telemetry=telemetry,
                dependency_context=dependency_context,
                failed_agent=AgentName.PLANNER,
                stage_start=stage_start,
                exc=exc,
                skipped_agents=[],
                input_evidence_ids=input_evidence_ids,
                audit_records=audit_records,
                timeline=timeline,
                errors=errors,
                severity_assessment=severity_assessment,
                detector_output=detector_output,
                hypothesis_output=hypothesis_output,
                validator_output=validator_output,
            )

        # --- Stage 5: Deterministic Risk Policy ---
        risk_policy = self._risk_engine.evaluate_plan(
            telemetry, validator_output, planner_output
        )

        audit_records.append(
            self._build_audit_record(
                incident_id=incident_id,
                execution_id=execution_id,
                agent_name=AgentName.PLANNER,
                status=AgentStatus.SUCCEEDED,
                input_evidence_ids=input_evidence_ids,
                outcome=plan_outcome,
                validation_outcome=validator_output.validation_status,
                risk_policy_decision=risk_policy.overall_decision,
            )
        )
        add_timeline(
            AgentName.PLANNER.value,
            AgentStatus.SUCCEEDED.value,
            planner_output.plan_summary,
            duration_ms=plan_outcome.duration_ms,
            model_id=plan_outcome.inference_response.model_id,
            metadata={
                "diagnostic_only": planner_output.diagnostic_only,
                "action_count": len(planner_output.proposed_actions),
            },
        )
        add_timeline(
            "risk_policy_engine",
            "COMPLETED",
            f"Deterministic risk verdict={risk_policy.overall_decision.value}, execution_performed=False.",
            metadata={
                "overall_decision": risk_policy.overall_decision.value,
                "decisions": [
                    {
                        "action_id": ev.action_id.value,
                        "decision": ev.decision.value,
                    }
                    for ev in risk_policy.action_evaluations
                ],
            },
        )

        return await self._finalize_and_save(
            incident_id=incident_id,
            execution_id=execution_id,
            created_at=created_at,
            wall_start=wall_start,
            pipeline_status="COMPLETED",
            telemetry=telemetry,
            incident_detected=detector_output.incident_detected,
            incident_type=detector_output.incident_type,
            early_terminated=False,
            early_termination_reason=None,
            severity_assessment=severity_assessment,
            detector_output=detector_output,
            hypothesis_output=hypothesis_output,
            validator_output=validator_output,
            planner_output=planner_output,
            risk_policy=risk_policy,
            dependency_context=dependency_context,
            audit_records=audit_records,
            timeline=timeline,
            errors=errors,
        )

    def _build_audit_record(
        self,
        *,
        incident_id: str,
        execution_id: str,
        agent_name: AgentName,
        status: AgentStatus,
        input_evidence_ids: list[str],
        outcome: AgentExecutionOutcome,
        validation_outcome: Optional[ValidationStatus] = None,
        risk_policy_decision: Optional[RiskDecision] = None,
    ) -> AgentAuditRecord:
        resp = outcome.inference_response
        return AgentAuditRecord(
            incident_id=incident_id,
            execution_id=execution_id,
            agent_name=agent_name,
            status=status,
            input_evidence_ids=input_evidence_ids,
            output=outcome.output.model_dump(mode="json"),
            started_at=outcome.started_at,
            completed_at=outcome.completed_at,
            duration_ms=outcome.duration_ms,
            validation_outcome=validation_outcome,
            risk_policy_decision=risk_policy_decision,
            error=None,
            inference_mode=resp.inference_mode,
            provider_name=resp.provider_name,
            model_id=resp.model_id,
            token_usage=resp.token_usage,
            api_call_count=resp.api_call_count,
        )

    async def _fail_closed(
        self,
        *,
        incident_id: str,
        execution_id: str,
        created_at: datetime,
        wall_start: float,
        telemetry: NormalizedTelemetry,
        dependency_context: dict,
        failed_agent: AgentName,
        stage_start: datetime,
        exc: Exception,
        skipped_agents: list[AgentName],
        input_evidence_ids: list[str],
        audit_records: list[AgentAuditRecord],
        timeline: list[TimelineEntry],
        errors: list[str],
        severity_assessment: SeverityAssessment,
        detector_output: Optional[DetectorOutput] = None,
        hypothesis_output: Optional[HypothesisOutput] = None,
        validator_output: Optional[ValidatorOutput] = None,
    ) -> IncidentAnalysisResult:
        now = datetime.now(timezone.utc)
        duration_ms = round((now - stage_start).total_seconds() * 1000.0, 2)
        status = (
            AgentStatus.TIMED_OUT
            if isinstance(exc, ProviderTimeoutError)
            else AgentStatus.FAILED
        )
        safe_err = redact_secrets(str(exc))
        errors.append(f"{failed_agent.value} {status.value}: {safe_err}")
        logger.error("Fail-closed at %s: %s", failed_agent.value, safe_err)

        token_usage = exc.token_usage if isinstance(exc, ProviderError) else None
        api_calls = (
            exc.api_call_count
            if isinstance(exc, ProviderError) and exc.api_call_count > 0
            else 1
        )

        audit_records.append(
            AgentAuditRecord(
                incident_id=incident_id,
                execution_id=execution_id,
                agent_name=failed_agent,
                status=status,
                input_evidence_ids=input_evidence_ids,
                output=None,
                started_at=stage_start,
                completed_at=now,
                duration_ms=duration_ms,
                risk_policy_decision=RiskDecision.BLOCKED,
                error=safe_err,
                inference_mode=self._provider.inference_mode,
                provider_name=self._provider.provider_name,
                model_id=self._settings.adaption_model,
                token_usage=token_usage,
                api_call_count=api_calls,
            )
        )
        timeline.append(
            TimelineEntry(
                sequence=len(timeline) + 1,
                timestamp=now,
                stage=failed_agent.value,
                status=status.value,
                summary=f"Pipeline failed closed at {failed_agent.value}: {safe_err}",
                duration_ms=duration_ms,
                inference_mode=self._provider.inference_mode,
                model_id=self._settings.adaption_model,
            )
        )

        for skipped in skipped_agents:
            audit_records.append(
                AgentAuditRecord(
                    incident_id=incident_id,
                    execution_id=execution_id,
                    agent_name=skipped,
                    status=AgentStatus.SKIPPED,
                    input_evidence_ids=[],
                    output=None,
                    started_at=now,
                    completed_at=now,
                    duration_ms=0.0,
                    risk_policy_decision=RiskDecision.BLOCKED,
                    inference_mode=self._provider.inference_mode,
                    provider_name=self._provider.provider_name,
                    model_id="skipped",
                    api_call_count=0,
                )
            )

        risk_policy = RiskPolicySummary(
            overall_decision=RiskDecision.BLOCKED,
            action_evaluations=[],
            execution_performed=False,
            policy_notes=[
                f"Fail-closed: {failed_agent.value} failed ({status.value}); all remediation blocked."
            ],
        )

        return await self._finalize_and_save(
            incident_id=incident_id,
            execution_id=execution_id,
            created_at=created_at,
            wall_start=wall_start,
            pipeline_status="FAILED_CLOSED",
            telemetry=telemetry,
            incident_detected=(
                detector_output.incident_detected if detector_output else True
            ),
            incident_type=(
                detector_output.incident_type
                if detector_output
                else IncidentType.UNKNOWN_INCIDENT
            ),
            early_terminated=True,
            early_termination_reason=f"Fail-closed on {failed_agent.value} ({status.value}).",
            severity_assessment=severity_assessment,
            detector_output=detector_output,
            hypothesis_output=hypothesis_output,
            validator_output=validator_output,
            planner_output=None,
            risk_policy=risk_policy,
            dependency_context=dependency_context,
            audit_records=audit_records,
            timeline=timeline,
            errors=errors,
        )

    async def _finalize_and_save(
        self,
        *,
        incident_id: str,
        execution_id: str,
        created_at: datetime,
        wall_start: float,
        pipeline_status: str,
        telemetry: NormalizedTelemetry,
        incident_detected: bool,
        incident_type: IncidentType,
        early_terminated: bool,
        early_termination_reason: Optional[str],
        severity_assessment: SeverityAssessment,
        detector_output: Optional[DetectorOutput],
        hypothesis_output: Optional[HypothesisOutput],
        validator_output: Optional[ValidatorOutput],
        planner_output: Optional[PlannerOutput],
        risk_policy: Optional[RiskPolicySummary],
        dependency_context: dict,
        audit_records: list[AgentAuditRecord],
        timeline: list[TimelineEntry],
        errors: list[str],
    ) -> IncidentAnalysisResult:
        completed_at = datetime.now(timezone.utc)
        total_duration_ms = round((time.perf_counter() - wall_start) * 1000.0, 2)
        total_api_calls = sum(r.api_call_count for r in audit_records)
        total_tokens = sum(
            r.token_usage.total_tokens
            for r in audit_records
            if r.token_usage and r.token_usage.total_tokens is not None
        )
        costs = [
            r.token_usage.cost
            for r in audit_records
            if r.token_usage and r.token_usage.cost is not None
        ]
        total_cost = round(sum(costs), 6) if costs else None

        result = IncidentAnalysisResult(
            incident_id=incident_id,
            execution_id=execution_id,
            created_at=created_at,
            completed_at=completed_at,
            total_duration_ms=total_duration_ms,
            pipeline_status=pipeline_status,
            inference_mode=self._provider.inference_mode,
            simulated_telemetry=telemetry.simulated,
            service_id=telemetry.service_id,
            service_name=telemetry.service_name,
            resource_id=telemetry.resource_id,
            incident_detected=incident_detected,
            incident_type=incident_type,
            early_terminated=early_terminated,
            early_termination_reason=early_termination_reason,
            severity_assessment=severity_assessment,
            detector_output=detector_output,
            hypothesis_output=hypothesis_output,
            validator_output=validator_output,
            planner_output=planner_output,
            risk_policy=risk_policy,
            dependency_context=dependency_context,
            audit_records=audit_records,
            timeline=timeline,
            total_api_calls=total_api_calls,
            total_tokens_used=total_tokens,
            total_cost=total_cost,
            errors=errors,
        )
        await self._repository.save(result)
        return result
