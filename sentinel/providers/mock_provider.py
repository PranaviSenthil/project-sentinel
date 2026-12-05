"""Offline mock intelligence provider for deterministic unit/API testing and failure simulation."""

from __future__ import annotations

import json
import re
import time
from typing import Callable, Optional

from sentinel.providers.base import (
    InferenceRequest,
    InferenceResponse,
    IntelligenceProvider,
    ProviderInvalidResponseError,
    ProviderTimeoutError,
    ProviderUnavailableError,
)
from sentinel.schemas.incident import TokenUsageMetrics
from sentinel.schemas.taxonomy import AgentName, IncidentType, InferenceMode, ValidationStatus

ResponderFn = Callable[[InferenceRequest], str]


class MockIntelligenceProvider(IntelligenceProvider):
    """Configurable mock provider for offline verification and fault-injection tests."""

    def __init__(
        self,
        custom_responder: Optional[ResponderFn] = None,
        fail_agent: Optional[AgentName] = None,
        timeout_agent: Optional[AgentName] = None,
        invalid_json_agent: Optional[AgentName] = None,
        fabricate_evidence_in_hypothesis: bool = False,
        model_id: str = "mock-qwen3.5-397b",
    ) -> None:
        self._custom_responder = custom_responder
        self._fail_agent = fail_agent
        self._timeout_agent = timeout_agent
        self._invalid_json_agent = invalid_json_agent
        self._fabricate_evidence_in_hypothesis = fabricate_evidence_in_hypothesis
        self._model_id = model_id

    @property
    def provider_name(self) -> str:
        return "mock-adaption-offline"

    @property
    def inference_mode(self) -> InferenceMode:
        return InferenceMode.MOCK

    async def generate(self, request: InferenceRequest) -> InferenceResponse:
        start = time.perf_counter()

        if self._timeout_agent == request.agent_name:
            raise ProviderTimeoutError(
                f"Simulated timeout for {request.agent_name.value}"
            )
        if self._fail_agent == request.agent_name:
            raise ProviderUnavailableError(
                f"Simulated provider outage for {request.agent_name.value}"
            )
        if self._invalid_json_agent == request.agent_name:
            return InferenceResponse(
                raw_text="{not valid json:::",
                provider_name=self.provider_name,
                inference_mode=self.inference_mode,
                model_id=self._model_id,
                latency_ms=round((time.perf_counter() - start) * 1000.0, 2),
                token_usage=TokenUsageMetrics(input_tokens=10, output_tokens=5, total_tokens=15),
                api_call_count=1,
            )

        if self._custom_responder is not None:
            raw_text = self._custom_responder(request)
        else:
            raw_text = self._default_response(request)

        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return InferenceResponse(
            raw_text=raw_text,
            provider_name=self.provider_name,
            inference_mode=self.inference_mode,
            model_id=self._model_id,
            latency_ms=latency_ms,
            token_usage=TokenUsageMetrics(input_tokens=240, output_tokens=180, total_tokens=420),
            provider_response_id=f"mock-resp-{request.agent_name.value}",
            api_call_count=1,
        )

    def _default_response(self, request: InferenceRequest) -> str:
        payload = json.loads(request.input_payload)
        if request.agent_name == AgentName.DETECTOR:
            return self._mock_detector(payload)
        if request.agent_name == AgentName.HYPOTHESIS:
            return self._mock_hypothesis(payload)
        if request.agent_name == AgentName.VALIDATOR:
            return self._mock_validator(payload)
        if request.agent_name == AgentName.PLANNER:
            return self._mock_planner(payload)
        raise ProviderInvalidResponseError(f"Unsupported agent {request.agent_name}")

    def _mock_detector(self, payload: dict) -> str:
        telemetry = payload["telemetry"]
        rules = payload["deterministic_rules"]
        incident_type = rules["suggested_incident_type"]
        detected = bool(rules["incident_detected"])
        evidence_ids = list(rules["triggered_evidence_ids"]) or [
            telemetry["resource_status_evidence_id"]
        ]

        return json.dumps(
            {
                "service_id": telemetry["service_id"],
                "service_name": telemetry["service_name"],
                "incident_detected": detected,
                "incident_type": incident_type,
                "preliminary_severity": rules["preliminary_severity"],
                "affected_services": [telemetry["service_id"]],
                "affected_resources": [telemetry["resource_id"]],
                "abnormal_conditions": rules["abnormal_conditions"],
                "supporting_evidence_ids": evidence_ids,
                "missing_signals": telemetry.get("unavailable_signals", []),
                "detection_summary": (
                    "No abnormal infrastructure conditions detected; telemetry indicates healthy state."
                    if not detected
                    else f"Detected {incident_type} on {telemetry['resource_id']} based on telemetry signals."
                ),
            }
        )

    def _mock_hypothesis(self, payload: dict) -> str:
        telemetry = payload.get("context") or payload["telemetry"]
        detector = payload.get("detector_summary") or payload["detector_output"]
        evidence_index = payload["evidence_index"]
        supporting_ids = [
            eid for eid in detector.get("supporting_evidence_ids", []) if eid in evidence_index
        ]
        if self._fabricate_evidence_in_hypothesis:
            supporting_ids = supporting_ids + ["ev-fabricated-9999"]

        unavailable = telemetry.get("unavailable_signals", [])
        incident_type = detector["incident_type"]
        contradictory_ids = []
        for eid, desc in evidence_index.items():
            if incident_type == IncidentType.UNKNOWN_INCIDENT.value and (
                "FAIL" in desc or "PASS" in desc
            ):
                if "PASS" in desc and any("FAIL" in d for d in evidence_index.values()):
                    contradictory_ids.append(eid)

        confirmed = [evidence_index[eid] for eid in supporting_ids if eid in evidence_index]
        missing = list(unavailable)
        if not telemetry.get("historical_data_available", False):
            missing.append("Historical baseline telemetry unavailable")

        if incident_type == IncidentType.UNKNOWN_INCIDENT.value and (
            len(unavailable) >= 2 or contradictory_ids
        ):
            statement = (
                "Insufficient or conflicting telemetry prevents confirming a single root cause; "
                "additional diagnostics are required."
            )
            confidence = 0.35
        else:
            statement = f"Observed {incident_type} indicators on {telemetry['resource_id']}."
            confidence = 0.78 if not unavailable else 0.55

        return json.dumps(
            {
                "hypotheses": [
                    {
                        "hypothesis_id": "hyp-1",
                        "rank": 1,
                        "root_cause_statement": statement,
                        "supporting_evidence_ids": supporting_ids,
                        "contradictory_evidence_ids": contradictory_ids,
                        "confirmed_observations": confirmed,
                        "inferred_explanations": [
                            "Model-inferred explanation subject to deterministic evidence validation."
                        ],
                        "missing_evidence": missing,
                        "model_confidence_estimate": confidence,
                        "confidence_is_calibrated": False,
                    }
                ],
                "primary_hypothesis_id": "hyp-1",
                "global_missing_evidence": missing,
                "reasoning_notes": (
                    "Mock Hypothesis Agent reasoning grounded in supplied evidence IDs only."
                ),
            }
        )

    def _mock_validator(self, payload: dict) -> str:
        pre_check = payload["deterministic_precheck"]
        hyp_out = payload["hypothesis_output"]
        telemetry = payload.get("context") or payload["telemetry"]
        detector = payload.get("detector_summary") or payload["detector_output"]

        fabricated = pre_check["fabricated_evidence_ids"]
        contradictions = pre_check["contradictions"]
        unavailable = telemetry.get("unavailable_signals", [])
        incident_type = detector["incident_type"]

        if fabricated:
            status = ValidationStatus.REJECTED.value
            incident_confirmed = False
            classification_supported = False
            root_cause_confirmed = False
            remediation_justified = False
        elif contradictions or (
            incident_type == IncidentType.UNKNOWN_INCIDENT.value and unavailable
        ) or len(unavailable) >= 3:
            status = ValidationStatus.INSUFFICIENT_EVIDENCE.value
            incident_confirmed = False
            classification_supported = False
            root_cause_confirmed = False
            remediation_justified = False
        elif unavailable:
            status = ValidationStatus.PROBABLE.value
            incident_confirmed = True
            classification_supported = True
            root_cause_confirmed = False
            remediation_justified = True
        else:
            status = ValidationStatus.CONFIRMED.value
            incident_confirmed = True
            classification_supported = True
            root_cause_confirmed = True
            remediation_justified = True

        evals = []
        for h in hyp_out.get("hypotheses", []):
            verified = [
                eid
                for eid in h.get("supporting_evidence_ids", [])
                if eid not in fabricated
            ]
            evals.append(
                {
                    "hypothesis_id": h["hypothesis_id"],
                    "status": status,
                    "verified_evidence_ids": verified,
                    "fabricated_evidence_ids": [
                        eid
                        for eid in h.get("supporting_evidence_ids", [])
                        if eid in fabricated
                    ],
                    "unsupported_assumptions": pre_check["unsupported_assumptions"],
                    "contradictions": contradictions,
                    "rationale": (
                        "Rejected due to fabricated evidence IDs."
                        if fabricated
                        else f"Evaluated against {len(verified)} verified evidence references."
                    ),
                }
            )

        return json.dumps(
            {
                "validation_status": status,
                "incident_confirmed": incident_confirmed,
                "incident_classification_supported": classification_supported,
                "root_cause_confirmed": root_cause_confirmed,
                "remediation_justified": remediation_justified,
                "validated_hypothesis_id": None if fabricated else hyp_out.get("primary_hypothesis_id"),
                "hypothesis_evaluations": evals,
                "fabricated_evidence_detected": bool(fabricated),
                "fabricated_evidence_ids": fabricated,
                "unsupported_assumptions": pre_check["unsupported_assumptions"],
                "contradictions_found": contradictions,
                "additional_diagnostics_required": list(unavailable),
                "validator_summary": f"Validator status={status}.",
            }
        )

    def _mock_planner(self, payload: dict) -> str:
        telemetry = payload.get("target") or payload["telemetry"]
        detector = payload.get("detector_output")
        incident_type = payload.get("incident_type") or detector["incident_type"]
        validator = payload.get("validator_summary") or payload["validator_output"]

        val_status = validator["validation_status"]
        resource_id = telemetry["resource_id"]

        incident_ok = (
            validator.get("incident_confirmed", False)
            and validator.get("incident_classification_supported", False)
            and validator.get("remediation_justified", False)
        )
        diagnostic_only = (
            val_status == ValidationStatus.REJECTED.value
            or (val_status == ValidationStatus.INSUFFICIENT_EVIDENCE.value and not incident_ok)
        )

        if diagnostic_only:
            actions = [
                {
                    "proposal_id": "prop-diag-1",
                    "action_id": "COLLECT_DIAGNOSTICS",
                    "target_resource_id": resource_id,
                    "description": "Collect missing logs, health probes, and host metrics before remediation.",
                    "prerequisites": ["Read-only telemetry collector access"],
                    "diagnostic_evidence_before_action": validator.get(
                        "additional_diagnostics_required", ["Full application logs"]
                    ),
                    "expected_outcome": "Obtain sufficient evidence to confirm or refute root cause.",
                    "rollback_considerations": "Read-only diagnostic collection requires no rollback.",
                    "post_recovery_verification_steps": ["Re-run SENTINEL analysis with complete telemetry."],
                    "is_read_only_diagnostic": True,
                    "estimated_blast_radius": "NONE",
                    "reversible": True,
                }
            ]
            return json.dumps(
                {
                    "diagnostic_only": True,
                    "plan_summary": "Insufficient or rejected evidence; returning diagnostic-only plan.",
                    "diagnostic_steps_first": ["Collect missing diagnostic signals."],
                    "proposed_actions": actions,
                    "verification_plan": ["Re-evaluate incident once diagnostics are available."],
                    "escalation_notes": "Human SRE review recommended if failure persists.",
                }
            )

        action_map = {
            IncidentType.DOCKER_CONTAINER_STOPPED.value: ("RESTART_DOCKER_CONTAINER", "LOW", True),
            IncidentType.BACKGROUND_WORKER_STOPPED.value: ("RESTART_BACKGROUND_WORKER", "LOW", True),
            IncidentType.KUBERNETES_POD_CRASH.value: ("RESTART_KUBERNETES_POD", "LOW", True),
            IncidentType.ECS_CPU_OVERLOAD.value: ("SCALE_ECS_SERVICE", "MEDIUM", True),
            IncidentType.EC2_HIGH_CPU.value: ("SCALE_EC2_AUTOSCALING", "MEDIUM", True),
            IncidentType.EC2_UNHEALTHY_INSTANCE.value: ("REBOOT_EC2_INSTANCE", "HIGH", False),
            IncidentType.DATABASE_CONNECTION_EXHAUSTION.value: ("DRAIN_AND_RECYCLE_DB_POOL", "HIGH", False),
            IncidentType.HTTP_SERVICE_UNAVAILABLE.value: ("COLLECT_LOGS", "NONE", True),
            IncidentType.DISK_USAGE_CRITICAL.value: ("CLEAR_DISK_TEMP_FILES", "MEDIUM", False),
            IncidentType.QUEUE_BACKLOG.value: ("SCALE_QUEUE_CONSUMERS", "MEDIUM", True),
            IncidentType.BAD_DEPLOYMENT.value: ("ROLLBACK_DEPLOYMENT", "MEDIUM", True),
        }
        action_id, blast_radius, reversible = action_map.get(
            incident_type, ("COLLECT_DIAGNOSTICS", "NONE", True)
        )

        actions = [
            {
                "proposal_id": "prop-diag-1",
                "action_id": "COLLECT_DIAGNOSTICS",
                "target_resource_id": resource_id,
                "description": f"Snapshot pre-remediation diagnostics for {resource_id}.",
                "prerequisites": ["Read-only access"],
                "diagnostic_evidence_before_action": ["Current resource state and stderr logs"],
                "expected_outcome": "Preserve forensic snapshot before remediation.",
                "rollback_considerations": "Read-only; no rollback needed.",
                "post_recovery_verification_steps": ["Confirm diagnostic snapshot stored."],
                "is_read_only_diagnostic": True,
                "estimated_blast_radius": "NONE",
                "reversible": True,
            },
            {
                "proposal_id": "prop-rem-1",
                "action_id": action_id,
                "target_resource_id": resource_id,
                "description": f"Propose {action_id} for {resource_id} to address {incident_type}.",
                "prerequisites": [
                    "Validator confirmed or probable root cause",
                    "Target resource permissions verified",
                ],
                "diagnostic_evidence_before_action": ["Check recent logs and resource health"],
                "expected_outcome": f"Restore healthy operational state for {resource_id}.",
                "rollback_considerations": "Revert scaling/deployment or stop restarted unit if error rate climbs.",
                "post_recovery_verification_steps": [
                    "Verify health check returns PASS",
                    "Confirm error rate and key metrics normalize",
                ],
                "is_read_only_diagnostic": action_id in {"COLLECT_LOGS", "COLLECT_DIAGNOSTICS"},
                "estimated_blast_radius": blast_radius,
                "reversible": reversible,
                "requested_scale_delta": 1 if "SCALE" in action_id else None,
            },
        ]

        return json.dumps(
            {
                "diagnostic_only": False,
                "plan_summary": f"Proposed diagnostic-first recovery plan for {incident_type}.",
                "diagnostic_steps_first": ["Capture pre-action telemetry snapshot."],
                "proposed_actions": actions,
                "verification_plan": [
                    "Verify service health checks pass for 5 consecutive probes",
                    "Confirm telemetry metrics remain within thresholds",
                ],
                "escalation_notes": None,
            }
        )
