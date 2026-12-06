"""Agent 3: Validator Agent — separates incident confirmation, root cause confirmation, and remediation justification."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from sentinel.agents.base import (
    AgentExecutionOutcome,
    BaseSentinelAgent,
    compact_dependency_context,
)
from sentinel.providers.base import IntelligenceProvider
from sentinel.schemas.agents import (
    DetectorOutput,
    HypothesisOutput,
    HypothesisValidationDetail,
    ValidatorOutput,
)
from sentinel.schemas.taxonomy import (
    AgentName,
    HealthCheckStatus,
    IncidentType,
    ResourceStatus,
    ValidationStatus,
)
from sentinel.schemas.telemetry import NormalizedTelemetry

_HISTORICAL_CLAIM_RE = re.compile(
    r"\b(historical(?:ly)?|over the past|past \d+|gradual(?:ly)? increas|trending up|for hours|baseline was)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DeterministicEvidenceAudit:
    """Deterministic verification of cited evidence IDs, historical claims, and contradictions."""

    fabricated_evidence_ids: list[str] = field(default_factory=list)
    unsupported_assumptions: list[str] = field(default_factory=list)
    contradictions: list[str] = field(default_factory=list)
    missing_critical_signals: list[str] = field(default_factory=list)
    direct_incident_evidence_count: int = 0


def run_deterministic_evidence_audit(
    telemetry: NormalizedTelemetry,
    detector_output: DetectorOutput,
    hypothesis_output: HypothesisOutput,
) -> DeterministicEvidenceAudit:
    """Verify cited evidence IDs and detect unsupported historical claims or contradictions."""
    valid_ids = telemetry.valid_evidence_ids()
    fabricated: list[str] = []
    unsupported: list[str] = []
    contradictions: list[str] = []

    for eid in detector_output.supporting_evidence_ids:
        if eid not in valid_ids:
            fabricated.append(eid)

    for hyp in hypothesis_output.hypotheses:
        for eid in hyp.supporting_evidence_ids + hyp.contradictory_evidence_ids:
            if eid not in valid_ids:
                fabricated.append(eid)

        if not telemetry.historical_data_available and not telemetry.historical_observations:
            combined_text = " ".join(
                [hyp.root_cause_statement] + hyp.confirmed_observations + hyp.inferred_explanations
            )
            if _HISTORICAL_CLAIM_RE.search(combined_text):
                unsupported.append(
                    f"Hypothesis {hyp.hypothesis_id} references historical behavior despite historical_data_available=False"
                )

    passing_checks = [hc for hc in telemetry.health_checks if hc.status == HealthCheckStatus.PASS]
    failing_checks = [hc for hc in telemetry.health_checks if hc.status == HealthCheckStatus.FAIL]
    if passing_checks and failing_checks:
        contradictions.append(
            f"Conflicting health checks observed: {[c.name for c in passing_checks]} PASS vs "
            f"{[c.name for c in failing_checks]} FAIL"
        )

    for dep in telemetry.dependencies:
        if (
            "db" in dep.target_id.lower()
            and dep.target_status in {ResourceStatus.HEALTHY, ResourceStatus.RUNNING}
        ):
            for hyp in hypothesis_output.hypotheses:
                stmt_lower = hyp.root_cause_statement.lower()
                if "database" in stmt_lower and (
                    "down" in stmt_lower or "outage" in stmt_lower or "failure" in stmt_lower
                ):
                    contradictions.append(
                        f"Hypothesis {hyp.hypothesis_id} suggests database outage, but dependency "
                        f"{dep.target_id} reports status={dep.target_status.value}"
                    )

    for hyp in hypothesis_output.hypotheses:
        if hyp.contradictory_evidence_ids:
            contradictions.append(
                f"Hypothesis {hyp.hypothesis_id} has contradictory evidence IDs: {hyp.contradictory_evidence_ids}"
            )

    direct_count = len([eid for eid in detector_output.supporting_evidence_ids if eid in valid_ids])

    return DeterministicEvidenceAudit(
        fabricated_evidence_ids=list(dict.fromkeys(fabricated)),
        unsupported_assumptions=list(dict.fromkeys(unsupported)),
        contradictions=list(dict.fromkeys(contradictions)),
        missing_critical_signals=list(dict.fromkeys(telemetry.unavailable_signals)),
        direct_incident_evidence_count=direct_count,
    )


class ValidatorAgent(BaseSentinelAgent[ValidatorOutput]):
    """Agent 3: Independently validates incident, root cause, and remediation justification."""

    agent_name = AgentName.VALIDATOR
    output_model = ValidatorOutput

    def __init__(self, provider: IntelligenceProvider) -> None:
        super().__init__(provider)

    async def run(
        self,
        telemetry: NormalizedTelemetry,
        detector_output: DetectorOutput,
        hypothesis_output: HypothesisOutput,
        dependency_context: dict,
    ) -> AgentExecutionOutcome[ValidatorOutput]:
        audit = run_deterministic_evidence_audit(
            telemetry, detector_output, hypothesis_output
        )
        evidence_index = telemetry.collect_evidence_index()
        statuses = "|".join(s.value for s in ValidationStatus)

        instructions = f"""You are Agent 3 (Validator Agent) of PROJECT SENTINEL.
Independently audit `hypothesis_output` against `evidence_index` and `deterministic_precheck`. Keep strings concise (<= 25 words).

Distinguish FOUR separate questions:
1. `incident_confirmed`: Does verified telemetry confirm an operational failure/degradation exists?
2. `incident_classification_supported`: Does verified telemetry support `detector_summary.incident_type`?
3. `root_cause_confirmed` & `validation_status` (`{statuses}`): Evaluate `hyp-1`:
   - `CONFIRMED`: `hyp-1.root_cause_statement` is directly proven by concrete metrics + logs/events/probes in `evidence_index` (e.g., DB pool at 99% + PostgreSQL `too many connections` + failed probe; or canary error log + `BAD_DEPLOYMENT` + 500 probe), with NO contradictions, NO fabricated IDs, and NO blocking `unavailable_signals`.
   - `PROBABLE`: Direct telemetry confirms the incident and strongly supports the immediate technical failure/bottleneck (e.g., `EC2_STATUS_CHECK_FAILED` + `504` with kernel logs unavailable, `queue_depth` + `QUEUE_AGE_ALARM`, or `CPU=96.5%`), while secondary diagnostic traces are absent.
   - `INSUFFICIENT_EVIDENCE`: Critical signals are missing/ambiguous (`resource_status=UNKNOWN` with missing metrics/logs, or container exit code 137 without OOM/dmesg logs explaining why it exited).
   - `REJECTED`: Fabricated evidence or direct refutation.
4. `remediation_justified`: Is a safe, bounded, or reversible recovery action justified by the confirmed incident state even when deeper root cause is `PROBABLE` or `INSUFFICIENT_EVIDENCE`? (False if evidence is fabricated, contradictory, or incident state is unknown).

Return ONLY valid JSON matching:
{{
  "validation_status": "{statuses}",
  "incident_confirmed": true,
  "incident_classification_supported": true,
  "root_cause_confirmed": false,
  "remediation_justified": true,
  "validated_hypothesis_id": "hyp-1 or null",
  "hypothesis_evaluations": [
    {{
      "hypothesis_id": "string",
      "status": "{statuses}",
      "verified_evidence_ids": ["exact evidence_id"],
      "fabricated_evidence_ids": ["invalid evidence_id"],
      "unsupported_assumptions": ["string"],
      "contradictions": ["string"],
      "rationale": "concise 1-sentence rationale"
    }}
  ],
  "fabricated_evidence_detected": false,
  "fabricated_evidence_ids": ["string"],
  "unsupported_assumptions": ["string"],
  "contradictions_found": ["string"],
  "additional_diagnostics_required": ["string"],
  "validator_summary": "concise 1-sentence summary"
}}

Rules:
- If `deterministic_precheck.fabricated_evidence_ids` is non-empty -> `fabricated_evidence_detected: true`, `validation_status: "REJECTED"`, `remediation_justified: false`.
- Never treat AI confidence alone as confirmation, and never allow historical trends when `historical_data_available` is false."""

        payload = {
            "context": {
                "service_id": telemetry.service_id,
                "resource_id": telemetry.resource_id,
                "resource_status": telemetry.resource_status.value,
                "historical_data_available": telemetry.historical_data_available,
                "unavailable_signals": telemetry.unavailable_signals,
            },
            "evidence_index": evidence_index,
            "detector_summary": {
                "incident_type": detector_output.incident_type.value,
                "supporting_evidence_ids": detector_output.supporting_evidence_ids,
                "abnormal_conditions": detector_output.abnormal_conditions,
            },
            "hypothesis_output": hypothesis_output.model_dump(mode="json"),
            "deterministic_precheck": {
                "fabricated_evidence_ids": audit.fabricated_evidence_ids,
                "unsupported_assumptions": audit.unsupported_assumptions,
                "contradictions": audit.contradictions,
                "missing_critical_signals": audit.missing_critical_signals,
                "direct_incident_evidence_count": audit.direct_incident_evidence_count,
            },
        }
        if dependency_context.get("edge_count", 0) > 0:
            payload["dependency_context"] = compact_dependency_context(dependency_context)

        outcome = await self._invoke_structured(
            instructions=instructions,
            payload=payload,
        )

        self._enforce_deterministic_guards(
            outcome.output, telemetry, detector_output, hypothesis_output, audit
        )
        return outcome

    @staticmethod
    def _enforce_deterministic_guards(
        val: ValidatorOutput,
        telemetry: NormalizedTelemetry,
        detector_output: DetectorOutput,
        hypothesis_output: HypothesisOutput,
        audit: DeterministicEvidenceAudit,
    ) -> None:
        """Apply non-negotiable deterministic overrides after LLM validation."""
        # 1. Fabricated evidence -> force REJECTED & block remediation
        merged_fabricated = list(
            dict.fromkeys(val.fabricated_evidence_ids + audit.fabricated_evidence_ids)
        )
        if merged_fabricated:
            val.fabricated_evidence_detected = True
            val.fabricated_evidence_ids = merged_fabricated
            val.validation_status = ValidationStatus.REJECTED
            val.validated_hypothesis_id = None
            val.root_cause_confirmed = False
            val.remediation_justified = False
            if not val.hypothesis_evaluations and hypothesis_output.hypotheses:
                val.hypothesis_evaluations = [
                    HypothesisValidationDetail(
                        hypothesis_id=h.hypothesis_id,
                        status=ValidationStatus.REJECTED,
                        fabricated_evidence_ids=[
                            eid
                            for eid in h.supporting_evidence_ids
                            if eid in merged_fabricated
                        ],
                        rationale="Rejected by deterministic evidence-reference guard.",
                    )
                    for h in hypothesis_output.hypotheses
                ]
            else:
                for ev in val.hypothesis_evaluations:
                    if any(eid in merged_fabricated for eid in ev.fabricated_evidence_ids) or (
                        ev.status == ValidationStatus.CONFIRMED
                    ):
                        ev.status = ValidationStatus.REJECTED

        # 2. Merge deterministic unsupported assumptions and contradictions
        val.unsupported_assumptions = list(
            dict.fromkeys(val.unsupported_assumptions + audit.unsupported_assumptions)
        )
        val.contradictions_found = list(
            dict.fromkeys(val.contradictions_found + audit.contradictions)
        )

        # 3. Sync root_cause_confirmed vs validation_status
        if val.validation_status == ValidationStatus.REJECTED:
            val.root_cause_confirmed = False
            val.remediation_justified = False
        elif val.validation_status == ValidationStatus.CONFIRMED:
            val.root_cause_confirmed = True

        # 4. Prevent optimistic confirmation when contradictions or unknown/missing observability exist
        if audit.contradictions:
            if val.validation_status == ValidationStatus.CONFIRMED:
                val.validation_status = ValidationStatus.INSUFFICIENT_EVIDENCE
                val.root_cause_confirmed = False
            val.remediation_justified = False
            val.additional_diagnostics_required = list(
                dict.fromkeys(
                    val.additional_diagnostics_required
                    + ["Resolve contradictory telemetry signals before remediation"]
                )
            )
        elif detector_output.incident_type == IncidentType.UNKNOWN_INCIDENT and (
            telemetry.unavailable_signals or audit.unsupported_assumptions
        ):
            val.validation_status = ValidationStatus.INSUFFICIENT_EVIDENCE
            val.incident_confirmed = False
            val.incident_classification_supported = False
            val.root_cause_confirmed = False
            val.remediation_justified = False
        elif len(telemetry.unavailable_signals) >= 2 and audit.unsupported_assumptions:
            val.validation_status = ValidationStatus.INSUFFICIENT_EVIDENCE
            val.root_cause_confirmed = False
            val.remediation_justified = False
        elif val.validation_status == ValidationStatus.CONFIRMED:
            val.incident_confirmed = True
            val.incident_classification_supported = True
            val.remediation_justified = True
