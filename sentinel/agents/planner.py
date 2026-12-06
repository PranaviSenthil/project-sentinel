"""Agent 4: Planner Agent — proposes standardized, diagnostic-first recovery plans (never executes)."""

from __future__ import annotations

from sentinel.agents.base import (
    AgentExecutionOutcome,
    BaseSentinelAgent,
    compact_dependency_context,
)
from sentinel.providers.base import IntelligenceProvider
from sentinel.schemas.agents import (
    DetectorOutput,
    HypothesisOutput,
    PlannerOutput,
    ProposedAction,
    ValidatorOutput,
)
from sentinel.schemas.taxonomy import ActionId, AgentName, ValidationStatus
from sentinel.schemas.telemetry import NormalizedTelemetry

_READ_ONLY_ACTION_IDS: set[ActionId] = {
    ActionId.COLLECT_DIAGNOSTICS,
    ActionId.COLLECT_LOGS,
    ActionId.INSPECT_METRICS,
    ActionId.ESCALATE_TO_HUMAN,
    ActionId.NO_ACTION,
}


class PlannerAgent(BaseSentinelAgent[PlannerOutput]):
    """Agent 4: Generates structured recovery and diagnostic proposals without executing them."""

    agent_name = AgentName.PLANNER
    output_model = PlannerOutput

    def __init__(self, provider: IntelligenceProvider) -> None:
        super().__init__(provider)

    async def run(
        self,
        telemetry: NormalizedTelemetry,
        detector_output: DetectorOutput,
        hypothesis_output: HypothesisOutput,
        validator_output: ValidatorOutput,
        dependency_context: dict,
    ) -> AgentExecutionOutcome[PlannerOutput]:
        allowed_actions = "|".join(
            a.value
            for a in ActionId
            if a
            not in {
                ActionId.MODIFY_DATABASE_SCHEMA,
                ActionId.DELETE_RESOURCE,
                ActionId.UNKNOWN_ACTION,
            }
        )

        instructions = f"""You are Agent 4 (Planner Agent) of PROJECT SENTINEL.
Propose a concise, diagnostic-first recovery or diagnostic plan. You NEVER execute actions. Keep strings concise (<= 25 words).

Return ONLY valid JSON matching:
{{
  "diagnostic_only": false,
  "plan_summary": "concise 1-sentence summary",
  "diagnostic_steps_first": ["step"],
  "proposed_actions": [
    {{
      "proposal_id": "prop-1",
      "action_id": "{allowed_actions}",
      "raw_action_label": null,
      "target_resource_id": "exact resource_id",
      "description": "concise description",
      "prerequisites": ["prerequisite"],
      "diagnostic_evidence_before_action": ["diagnostic evidence to capture first"],
      "expected_outcome": "concise expected outcome",
      "rollback_considerations": "concise rollback consideration",
      "post_recovery_verification_steps": ["verification step"],
      "is_read_only_diagnostic": false,
      "estimated_blast_radius": "NONE|LOW|MEDIUM|HIGH|CRITICAL|UNKNOWN",
      "reversible": true,
      "requested_scale_delta": null
    }}
  ],
  "verification_plan": ["verification step"],
  "escalation_notes": null
}}

Rules:
- Use ONLY listed `action_id` values; NEVER output shell commands.
- Always include diagnostic evidence capture (`diagnostic_evidence_before_action` and/or a `COLLECT_DIAGNOSTICS` action) BEFORE any mutating action.
- If `validator_summary.fabricated_evidence_detected` is true, `validation_status` is `REJECTED`, or `remediation_justified` is false: MUST set `diagnostic_only: true` and propose ONLY read-only diagnostics or `ESCALATE_TO_HUMAN`.
- Conversely, if `incident_confirmed` is true AND `remediation_justified` is true AND `fabricated_evidence_detected` is false (even when `validation_status` is `PROBABLE` or `root_cause_confirmed` is false): set `diagnostic_only: false` and ALWAYS propose the appropriate bounded/reversible recovery `action_id` (e.g., `SCALE_ECS_SERVICE`, `SCALE_QUEUE_CONSUMERS`, `RESTART_DOCKER_CONTAINER`, `RESTART_BACKGROUND_WORKER`, `ROLLBACK_DEPLOYMENT`, `DRAIN_AND_RECYCLE_DB_POOL`, `CLEAR_DISK_TEMP_FILES`, `REBOOT_EC2_INSTANCE`, `SCALE_EC2_AUTOSCALING`) after diagnostic capture! For `SCALE_*` actions, set `requested_scale_delta: 1`."""

        primary_hyp = next(
            (
                h
                for h in hypothesis_output.hypotheses
                if h.hypothesis_id == hypothesis_output.primary_hypothesis_id
            ),
            hypothesis_output.hypotheses[0] if hypothesis_output.hypotheses else None,
        )

        payload = {
            "target": {
                "service_id": telemetry.service_id,
                "service_name": telemetry.service_name,
                "resource_id": telemetry.resource_id,
                "resource_type": telemetry.resource_type.value,
                "environment": telemetry.environment.value,
                "criticality": telemetry.service_criticality.value,
                "allow_auto_restart": telemetry.policy_context.allow_auto_restart,
                "allow_auto_scale": telemetry.policy_context.allow_auto_scale,
            },
            "incident_type": detector_output.incident_type.value,
            "primary_hypothesis": (
                primary_hyp.root_cause_statement if primary_hyp else None
            ),
            "validator_summary": {
                "validation_status": validator_output.validation_status.value,
                "incident_confirmed": validator_output.incident_confirmed,
                "incident_classification_supported": validator_output.incident_classification_supported,
                "root_cause_confirmed": validator_output.root_cause_confirmed,
                "remediation_justified": validator_output.remediation_justified,
                "fabricated_evidence_detected": validator_output.fabricated_evidence_detected,
                "additional_diagnostics_required": validator_output.additional_diagnostics_required,
            },
        }
        if dependency_context.get("edge_count", 0) > 0:
            payload["downstream_dependencies"] = compact_dependency_context(
                dependency_context
            ).get("downstream_dependencies", [])

        outcome = await self._invoke_structured(
            instructions=instructions,
            payload=payload,
        )

        # Deterministic guardrail: enforce diagnostic-only when remediation is not justified
        must_be_diagnostic_only = (
            validator_output.fabricated_evidence_detected
            or validator_output.validation_status == ValidationStatus.REJECTED
            or (
                validator_output.validation_status == ValidationStatus.INSUFFICIENT_EVIDENCE
                and not (
                    validator_output.incident_confirmed
                    and validator_output.incident_classification_supported
                    and validator_output.remediation_justified
                )
            )
            or (
                not validator_output.remediation_justified
                and validator_output.validation_status != ValidationStatus.CONFIRMED
            )
        )

        if must_be_diagnostic_only:
            outcome.output.diagnostic_only = True
            safe_actions = [
                act
                for act in outcome.output.proposed_actions
                if act.action_id in _READ_ONLY_ACTION_IDS
            ]
            if not safe_actions:
                safe_actions = [
                    ProposedAction(
                        proposal_id="prop-diag-fallback-1",
                        action_id=ActionId.COLLECT_DIAGNOSTICS,
                        target_resource_id=telemetry.resource_id,
                        description=(
                            "Validator returned "
                            f"{validator_output.validation_status.value}; "
                            "collect required diagnostics before any remediation."
                        ),
                        prerequisites=["Read-only telemetry collector access"],
                        diagnostic_evidence_before_action=(
                            validator_output.additional_diagnostics_required
                            or ["Collect missing logs and metrics"]
                        ),
                        expected_outcome="Gather verified telemetry for follow-up analysis.",
                        rollback_considerations="Read-only diagnostics; no rollback needed.",
                        post_recovery_verification_steps=[
                            "Re-submit complete telemetry to SENTINEL."
                        ],
                        is_read_only_diagnostic=True,
                        estimated_blast_radius="NONE",
                        reversible=True,
                    )
                ]
            outcome.output.proposed_actions = safe_actions

        return outcome
