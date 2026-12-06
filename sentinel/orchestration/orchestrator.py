"""Multi-agent orchestrator executing the fail-closed SENTINEL analysis pipeline."""

from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Optional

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

    async def analyze(
        self,
        telemetry: NormalizedTelemetry,
        *,
        workspace_id: Optional[str] = None,
        application_id: Optional[str] = None,
        dedup_key: Optional[str] = None,
        extra_graph_context: Optional[dict] = None,
        stage_callback: Optional[Callable[[dict[str, Any]], Awaitable[None]]] = None,
        is_controlled_test: bool = False,
        trigger_run_id: Optional[str] = None,
        test_correlation_id: Optional[str] = None,
    ) -> IncidentAnalysisResult:
        """Execute the full fail-closed multi-agent pipeline and persist the audit trail."""
        created_at = datetime.now(timezone.utc)
        wall_start = time.perf_counter()
        incident_id = f"inc-{uuid.uuid4().hex[:12]}"
        execution_id = f"exec-{uuid.uuid4().hex[:12]}"

        async def _emit_stage(payload: dict[str, Any]) -> None:
            if stage_callback is not None:
                try:
                    await stage_callback(payload)
                except Exception:
                    pass

        evidence_snapshot: list[dict[str, Any]] = []
        for m in telemetry.metrics:
            evidence_snapshot.append(
                {
                    "evidence_id": m.evidence_id,
                    "evidence_type": "METRIC",
                    "summary": f"{m.name}={m.value} {m.unit} ({m.availability.value})",
                    "verified": m.availability.value == "PRESENT",
                    "payload": m.model_dump(mode="json"),
                }
            )
        for hc in telemetry.health_checks:
            evidence_snapshot.append(
                {
                    "evidence_id": hc.evidence_id,
                    "evidence_type": "HEALTH_CHECK",
                    "summary": f"{hc.name}={hc.status.value} ({hc.message or ''})",
                    "verified": True,
                    "payload": hc.model_dump(mode="json"),
                }
            )
        for lg in telemetry.logs:
            evidence_snapshot.append(
                {
                    "evidence_id": lg.evidence_id,
                    "evidence_type": "LOG",
                    "summary": f"[{lg.level}] {lg.message[:180]}",
                    "verified": bool(lg.available),
                    "payload": lg.model_dump(mode="json"),
                }
            )
        for ev in telemetry.events:
            evidence_snapshot.append(
                {
                    "evidence_id": ev.evidence_id,
                    "evidence_type": "EVENT",
                    "summary": f"{ev.event_type}: {ev.summary[:180]}",
                    "verified": True,
                    "payload": ev.model_dump(mode="json"),
                }
            )
        for ho in telemetry.historical_observations:
            evidence_snapshot.append(
                {
                    "evidence_id": ho.evidence_id,
                    "evidence_type": "HISTORICAL_BASELINE",
                    "summary": f"{ho.metric_name or 'baseline'} ({ho.window_description}): {ho.summary[:180]}",
                    "verified": True,
                    "payload": ho.model_dump(mode="json"),
                }
            )

        graph = KnowledgeGraph.from_telemetry(telemetry)
        dependency_context = graph.get_impacted_subgraph(telemetry.service_id)
        if extra_graph_context:
            existing_deps = list(dependency_context.get("downstream_dependencies") or [])
            seen_ids = {d.get("node_id") for d in existing_deps}
            for dep in extra_graph_context.get("downstream_dependencies") or []:
                if dep.get("node_id") not in seen_ids:
                    existing_deps.append(dep)
                    seen_ids.add(dep.get("node_id"))
            dependency_context["downstream_dependencies"] = existing_deps
            extra_edges = extra_graph_context.get("edges") or []
            existing_edges = list(dependency_context.get("edges") or [])
            for e in extra_edges:
                if e not in existing_edges:
                    existing_edges.append(e)
            dependency_context["edges"] = existing_edges
            dependency_context["edge_count"] = len(existing_edges)
            dependency_context["node_count"] = max(
                int(dependency_context.get("node_count", 0)),
                int(extra_graph_context.get("node_count", 0)),
            )
            if extra_graph_context.get("upstream_dependents"):
                dependency_context["upstream_dependents"] = sorted(
                    set(dependency_context.get("upstream_dependents") or [])
                    | set(extra_graph_context["upstream_dependents"])
                )
            if extra_graph_context.get("historical_intelligence"):
                dependency_context["historical_intelligence"] = extra_graph_context["historical_intelligence"]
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

        # Emit initial QUEUED state for all four pipeline agents
        for aname in (AgentName.DETECTOR, AgentName.HYPOTHESIS, AgentName.VALIDATOR, AgentName.PLANNER):
            await _emit_stage(
                {
                    "agent_name": aname.value,
                    "status": "QUEUED",
                    "model_id": self._settings.agent_inference.model_for(aname.value, self._settings.adaption_model),
                    "inference_mode": self._provider.inference_mode.value,
                    "input_evidence_ids": input_evidence_ids,
                }
            )

        # --- Stage 1: Detector Agent ---
        stage_start = datetime.now(timezone.utc)
        await _emit_stage(
            {
                "agent_name": AgentName.DETECTOR.value,
                "status": "RUNNING",
                "started_at": stage_start.isoformat(),
                "model_id": self._settings.agent_inference.model_for(AgentName.DETECTOR.value, self._settings.adaption_model),
                "inference_mode": self._provider.inference_mode.value,
                "input_evidence_ids": input_evidence_ids,
            }
        )
        try:
            det_outcome = await self._detector.run(telemetry, dependency_context)
            detector_output = det_outcome.output
            det_rec = self._build_audit_record(
                incident_id=incident_id,
                execution_id=execution_id,
                agent_name=AgentName.DETECTOR,
                status=AgentStatus.SUCCEEDED,
                input_evidence_ids=input_evidence_ids,
                outcome=det_outcome,
            )
            audit_records.append(det_rec)
            await _emit_stage(
                {
                    "agent_name": AgentName.DETECTOR.value,
                    "status": "SUCCEEDED",
                    "started_at": det_outcome.started_at.isoformat(),
                    "completed_at": det_outcome.completed_at.isoformat(),
                    "duration_ms": det_outcome.duration_ms,
                    "model_id": det_outcome.inference_response.model_id,
                    "inference_mode": det_outcome.inference_response.inference_mode.value,
                    "provider_request_id": det_outcome.inference_response.provider_response_id,
                    "token_usage": det_outcome.inference_response.token_usage.model_dump(mode="json") if det_outcome.inference_response.token_usage else None,
                    "input_evidence_ids": input_evidence_ids,
                    "output_summary": detector_output.detection_summary,
                    "structured_output": detector_output.model_dump(mode="json"),
                }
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
                workspace_id=workspace_id,
                application_id=application_id,
                dedup_key=dedup_key,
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
                is_controlled_test=is_controlled_test,
                trigger_run_id=trigger_run_id,
                test_correlation_id=test_correlation_id,
                evidence_snapshot=evidence_snapshot,
                stage_callback=_emit_stage,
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
                await _emit_stage(
                    {
                        "agent_name": skipped_agent.value,
                        "status": "SKIPPED",
                        "started_at": now.isoformat(),
                        "completed_at": now.isoformat(),
                        "duration_ms": 0.0,
                        "model_id": "skipped",
                        "inference_mode": self._provider.inference_mode.value,
                        "output_summary": "Skipped after healthy telemetry check.",
                    }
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
                workspace_id=workspace_id,
                application_id=application_id,
                dedup_key=dedup_key,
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
                is_controlled_test=is_controlled_test,
                trigger_run_id=trigger_run_id,
                test_correlation_id=test_correlation_id,
                evidence_snapshot=evidence_snapshot,
            )

        # --- Stage 2: Hypothesis Agent ---
        stage_start = datetime.now(timezone.utc)
        hyp_inputs = detector_output.supporting_evidence_ids or input_evidence_ids
        await _emit_stage(
            {
                "agent_name": AgentName.HYPOTHESIS.value,
                "status": "RUNNING",
                "started_at": stage_start.isoformat(),
                "model_id": self._settings.agent_inference.model_for(AgentName.HYPOTHESIS.value, self._settings.adaption_model),
                "inference_mode": self._provider.inference_mode.value,
                "input_evidence_ids": hyp_inputs,
            }
        )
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
                    input_evidence_ids=hyp_inputs,
                    outcome=hyp_outcome,
                )
            )
            await _emit_stage(
                {
                    "agent_name": AgentName.HYPOTHESIS.value,
                    "status": "SUCCEEDED",
                    "started_at": hyp_outcome.started_at.isoformat(),
                    "completed_at": hyp_outcome.completed_at.isoformat(),
                    "duration_ms": hyp_outcome.duration_ms,
                    "model_id": hyp_outcome.inference_response.model_id,
                    "inference_mode": hyp_outcome.inference_response.inference_mode.value,
                    "provider_request_id": hyp_outcome.inference_response.provider_response_id,
                    "token_usage": hyp_outcome.inference_response.token_usage.model_dump(mode="json") if hyp_outcome.inference_response.token_usage else None,
                    "input_evidence_ids": hyp_inputs,
                    "output_summary": f"Generated {len(hypothesis_output.hypotheses)} ranked hypothesis(es). Primary: {hypothesis_output.hypotheses[0].root_cause_statement[:180] if hypothesis_output.hypotheses else hypothesis_output.primary_hypothesis_id}",
                    "structured_output": hypothesis_output.model_dump(mode="json"),
                }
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
                workspace_id=workspace_id,
                application_id=application_id,
                dedup_key=dedup_key,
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
                is_controlled_test=is_controlled_test,
                trigger_run_id=trigger_run_id,
                test_correlation_id=test_correlation_id,
                evidence_snapshot=evidence_snapshot,
                stage_callback=_emit_stage,
            )

        # --- Stage 3: Validator Agent ---
        stage_start = datetime.now(timezone.utc)
        await _emit_stage(
            {
                "agent_name": AgentName.VALIDATOR.value,
                "status": "RUNNING",
                "started_at": stage_start.isoformat(),
                "model_id": self._settings.agent_inference.model_for(AgentName.VALIDATOR.value, self._settings.adaption_model),
                "inference_mode": self._provider.inference_mode.value,
                "input_evidence_ids": input_evidence_ids,
            }
        )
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
            await _emit_stage(
                {
                    "agent_name": AgentName.VALIDATOR.value,
                    "status": "SUCCEEDED",
                    "started_at": val_outcome.started_at.isoformat(),
                    "completed_at": val_outcome.completed_at.isoformat(),
                    "duration_ms": val_outcome.duration_ms,
                    "model_id": val_outcome.inference_response.model_id,
                    "inference_mode": val_outcome.inference_response.inference_mode.value,
                    "provider_request_id": val_outcome.inference_response.provider_response_id,
                    "token_usage": val_outcome.inference_response.token_usage.model_dump(mode="json") if val_outcome.inference_response.token_usage else None,
                    "input_evidence_ids": input_evidence_ids,
                    "validation_outcome": validator_output.validation_status.value,
                    "output_summary": validator_output.validator_summary,
                    "structured_output": validator_output.model_dump(mode="json"),
                }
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
                workspace_id=workspace_id,
                application_id=application_id,
                dedup_key=dedup_key,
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
                is_controlled_test=is_controlled_test,
                trigger_run_id=trigger_run_id,
                test_correlation_id=test_correlation_id,
                evidence_snapshot=evidence_snapshot,
                stage_callback=_emit_stage,
            )

        # --- Stage 4: Planner Agent ---
        stage_start = datetime.now(timezone.utc)
        await _emit_stage(
            {
                "agent_name": AgentName.PLANNER.value,
                "status": "RUNNING",
                "started_at": stage_start.isoformat(),
                "model_id": self._settings.agent_inference.model_for(AgentName.PLANNER.value, self._settings.adaption_model),
                "inference_mode": self._provider.inference_mode.value,
                "input_evidence_ids": input_evidence_ids,
            }
        )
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
                workspace_id=workspace_id,
                application_id=application_id,
                dedup_key=dedup_key,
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
                is_controlled_test=is_controlled_test,
                trigger_run_id=trigger_run_id,
                test_correlation_id=test_correlation_id,
                evidence_snapshot=evidence_snapshot,
                stage_callback=_emit_stage,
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
        await _emit_stage(
            {
                "agent_name": AgentName.PLANNER.value,
                "status": "SUCCEEDED",
                "started_at": plan_outcome.started_at.isoformat(),
                "completed_at": plan_outcome.completed_at.isoformat(),
                "duration_ms": plan_outcome.duration_ms,
                "model_id": plan_outcome.inference_response.model_id,
                "inference_mode": plan_outcome.inference_response.inference_mode.value,
                "provider_request_id": plan_outcome.inference_response.provider_response_id,
                "token_usage": plan_outcome.inference_response.token_usage.model_dump(mode="json") if plan_outcome.inference_response.token_usage else None,
                "input_evidence_ids": input_evidence_ids,
                "validation_outcome": validator_output.validation_status.value,
                "risk_policy_decision": risk_policy.overall_decision.value,
                "output_summary": planner_output.plan_summary,
                "structured_output": planner_output.model_dump(mode="json"),
            }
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
            workspace_id=workspace_id,
            application_id=application_id,
            dedup_key=dedup_key,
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
            is_controlled_test=is_controlled_test,
            trigger_run_id=trigger_run_id,
            test_correlation_id=test_correlation_id,
            evidence_snapshot=evidence_snapshot,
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
            provider_request_id=resp.provider_response_id,
            provider_status=resp.response_status,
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
        workspace_id: Optional[str] = None,
        application_id: Optional[str] = None,
        dedup_key: Optional[str] = None,
        detector_output: Optional[DetectorOutput] = None,
        hypothesis_output: Optional[HypothesisOutput] = None,
        validator_output: Optional[ValidatorOutput] = None,
        is_controlled_test: bool = False,
        trigger_run_id: Optional[str] = None,
        test_correlation_id: Optional[str] = None,
        evidence_snapshot: Optional[list[dict[str, Any]]] = None,
        stage_callback: Optional[Callable[[dict[str, Any]], Awaitable[None]]] = None,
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
        if stage_callback is not None:
            await stage_callback(
                {
                    "agent_name": failed_agent.value,
                    "status": status.value,
                    "started_at": stage_start.isoformat(),
                    "completed_at": now.isoformat(),
                    "duration_ms": duration_ms,
                    "model_id": self._settings.adaption_model,
                    "inference_mode": self._provider.inference_mode.value,
                    "token_usage": token_usage.model_dump(mode="json") if token_usage else None,
                    "error": safe_err,
                    "output_summary": f"Fail-closed ({status.value}): {safe_err}",
                }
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
            if stage_callback is not None:
                await stage_callback(
                    {
                        "agent_name": skipped.value,
                        "status": "SKIPPED",
                        "started_at": now.isoformat(),
                        "completed_at": now.isoformat(),
                        "duration_ms": 0.0,
                        "model_id": "skipped",
                        "inference_mode": self._provider.inference_mode.value,
                        "output_summary": f"Skipped because {failed_agent.value} failed closed.",
                    }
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
            workspace_id=workspace_id,
            application_id=application_id,
            dedup_key=dedup_key,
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
            is_controlled_test=is_controlled_test,
            trigger_run_id=trigger_run_id,
            test_correlation_id=test_correlation_id,
            evidence_snapshot=evidence_snapshot,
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
        workspace_id: Optional[str] = None,
        application_id: Optional[str] = None,
        dedup_key: Optional[str] = None,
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
        is_controlled_test: bool = False,
        trigger_run_id: Optional[str] = None,
        test_correlation_id: Optional[str] = None,
        evidence_snapshot: Optional[list[dict[str, Any]]] = None,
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

        lifecycle_status = "DETECTED"
        if pipeline_status == "FAILED_CLOSED":
            lifecycle_status = "BLOCKED"
        elif not incident_detected:
            lifecycle_status = "CLOSED"
        elif risk_policy is not None:
            dec = risk_policy.overall_decision
            if dec == RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION:
                lifecycle_status = "EXECUTION_ELIGIBLE"
            elif dec == RiskDecision.HUMAN_APPROVAL_REQUIRED:
                lifecycle_status = "APPROVAL_REQUIRED"
            elif dec == RiskDecision.BLOCKED:
                lifecycle_status = "BLOCKED"
            else:
                lifecycle_status = "RECOVERY_PLANNED"
        elif validator_output is not None:
            lifecycle_status = "VALIDATED"

        result = IncidentAnalysisResult(
            incident_id=incident_id,
            execution_id=execution_id,
            created_at=created_at,
            completed_at=completed_at,
            total_duration_ms=total_duration_ms,
            pipeline_status=pipeline_status,
            inference_mode=self._provider.inference_mode,
            simulated_telemetry=telemetry.simulated,
            is_controlled_test=is_controlled_test,
            trigger_run_id=trigger_run_id,
            test_correlation_id=test_correlation_id,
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
            evidence_snapshot=list(evidence_snapshot or []),
            audit_records=audit_records,
            timeline=timeline,
            total_api_calls=total_api_calls,
            total_tokens_used=total_tokens,
            total_cost=total_cost,
            errors=errors,
        )
        await self._repository.save(
            result,
            workspace_id=workspace_id,
            application_id=application_id,
            environment=telemetry.environment.value,
            lifecycle_status=lifecycle_status,
            dedup_key=dedup_key,
            trigger_run_id=trigger_run_id,
            test_correlation_id=test_correlation_id,
            is_controlled_test=is_controlled_test,
        )
        return result
