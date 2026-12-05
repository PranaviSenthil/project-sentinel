"""Deterministic risk policy engine — authorizes, gates, or blocks actions without AI."""

from __future__ import annotations

import re

from sentinel.config import PolicyLimitsConfig
from sentinel.schemas.agents import PlannerOutput, ProposedAction, ValidatorOutput
from sentinel.schemas.incident import PolicyEvaluation, RiskPolicySummary
from sentinel.schemas.taxonomy import (
    ActionId,
    EnvironmentType,
    RelationshipType,
    ResourceStatus,
    RiskDecision,
    ServiceCriticality,
    ValidationStatus,
)
from sentinel.schemas.telemetry import NormalizedTelemetry

_SHELL_INJECTION_RE = re.compile(
    r"(;|&&|\|\||\$\(|`|\brm\s+-|\bkubectl\b|\bdocker\b|\bpowershell\b|\bbash\b|\bsh\s+-c\b)",
    re.IGNORECASE,
)

_READ_ONLY_ACTIONS: set[ActionId] = {
    ActionId.COLLECT_DIAGNOSTICS,
    ActionId.COLLECT_LOGS,
    ActionId.INSPECT_METRICS,
    ActionId.NO_ACTION,
}

_ALWAYS_BLOCKED_ACTIONS: set[ActionId] = {
    ActionId.DELETE_RESOURCE,
    ActionId.MODIFY_DATABASE_SCHEMA,
    ActionId.UNKNOWN_ACTION,
}

_ALLOWLISTED_RESTART_ACTIONS: set[ActionId] = {
    ActionId.RESTART_DOCKER_CONTAINER,
    ActionId.RESTART_BACKGROUND_WORKER,
    ActionId.RESTART_KUBERNETES_POD,
}

_ALLOWLISTED_SCALE_ACTIONS: set[ActionId] = {
    ActionId.SCALE_ECS_SERVICE,
    ActionId.SCALE_EC2_AUTOSCALING,
    ActionId.SCALE_QUEUE_CONSUMERS,
}

_APPROVAL_REQUIRED_BY_DEFAULT_ACTIONS: set[ActionId] = {
    ActionId.ROLLBACK_DEPLOYMENT,
    ActionId.REBOOT_EC2_INSTANCE,
    ActionId.DRAIN_AND_RECYCLE_DB_POOL,
    ActionId.CLEAR_DISK_TEMP_FILES,
}


class RiskPolicyEngine:
    """Independent deterministic safety policy engine for proposed actions."""

    def __init__(self, limits: PolicyLimitsConfig) -> None:
        self._limits = limits

    def evaluate_plan(
        self,
        telemetry: NormalizedTelemetry,
        validator_output: ValidatorOutput,
        planner_output: PlannerOutput,
    ) -> RiskPolicySummary:
        """Evaluate every ProposedAction deterministically and fail closed."""
        evaluations = [
            self.evaluate_action(action, telemetry, validator_output)
            for action in planner_output.proposed_actions
        ]

        if not evaluations:
            return RiskPolicySummary(
                overall_decision=RiskDecision.DIAGNOSTIC_ONLY,
                action_evaluations=[],
                execution_performed=False,
                policy_notes=["No actions proposed; defaulting to DIAGNOSTIC_ONLY."],
            )

        decisions = {ev.decision for ev in evaluations}
        if RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION in decisions:
            overall = RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION
        elif RiskDecision.HUMAN_APPROVAL_REQUIRED in decisions:
            overall = RiskDecision.HUMAN_APPROVAL_REQUIRED
        elif RiskDecision.DIAGNOSTIC_ONLY in decisions and RiskDecision.BLOCKED not in decisions:
            overall = RiskDecision.DIAGNOSTIC_ONLY
        else:
            overall = RiskDecision.BLOCKED

        notes = [
            "Phase 2 safety lock active: execution_performed=False for all actions.",
            f"Validator status={validator_output.validation_status.value}.",
        ]
        if RiskDecision.BLOCKED in decisions:
            notes.append("One or more proposed actions were BLOCKED by deterministic policy.")

        return RiskPolicySummary(
            overall_decision=overall,
            action_evaluations=evaluations,
            execution_performed=False,
            policy_notes=notes,
        )

    def evaluate_action(
        self,
        action: ProposedAction,
        telemetry: NormalizedTelemetry,
        validator_output: ValidatorOutput,
    ) -> PolicyEvaluation:
        """Evaluate a single action using allowlists, evidence, permissions, and blast radius."""
        passed: list[str] = []
        failed: list[str] = []
        reasons: list[str] = []

        # 1. Block arbitrary shell commands and destructive/unknown actions immediately
        if action.action_id in _ALWAYS_BLOCKED_ACTIONS:
            failed.append(f"Disallowed or destructive action: {action.action_id.value}")
            return PolicyEvaluation(
                proposal_id=action.proposal_id,
                action_id=action.action_id,
                raw_action_label=action.raw_action_label,
                target_resource_id=action.target_resource_id,
                decision=RiskDecision.BLOCKED,
                reasons=["Action is explicitly blocked by safety allowlist policy."],
                checks_passed=passed,
                checks_failed=failed,
                execution_performed=False,
            )

        raw_text = f"{action.raw_action_label or ''} {action.description}"
        if action.raw_action_label and _SHELL_INJECTION_RE.search(action.raw_action_label):
            failed.append("Arbitrary shell command detected in raw_action_label")
            return PolicyEvaluation(
                proposal_id=action.proposal_id,
                action_id=action.action_id,
                raw_action_label=action.raw_action_label,
                target_resource_id=action.target_resource_id,
                decision=RiskDecision.BLOCKED,
                reasons=["Arbitrary shell command execution is strictly blocked."],
                checks_passed=passed,
                checks_failed=failed,
                execution_performed=False,
            )
        if _SHELL_INJECTION_RE.search(raw_text) and action.action_id not in _READ_ONLY_ACTIONS:
            # Only block if raw_action_label or explicit command syntax appears
            if action.raw_action_label:
                failed.append("Shell command pattern blocked")
                return PolicyEvaluation(
                    proposal_id=action.proposal_id,
                    action_id=action.action_id,
                    raw_action_label=action.raw_action_label,
                    target_resource_id=action.target_resource_id,
                    decision=RiskDecision.BLOCKED,
                    reasons=["Shell command pattern is not permitted."],
                    checks_passed=passed,
                    checks_failed=failed,
                    execution_performed=False,
                )

        # 2. Read-only diagnostics are low risk
        if action.action_id in _READ_ONLY_ACTIONS and action.is_read_only_diagnostic:
            passed.append("Read-only diagnostic action in allowlist")
            return PolicyEvaluation(
                proposal_id=action.proposal_id,
                action_id=action.action_id,
                raw_action_label=action.raw_action_label,
                target_resource_id=action.target_resource_id,
                decision=RiskDecision.DIAGNOSTIC_ONLY,
                reasons=["Read-only diagnostic action; safe for diagnostic collection."],
                checks_passed=passed,
                checks_failed=failed,
                execution_performed=False,
            )

        if action.action_id == ActionId.ESCALATE_TO_HUMAN:
            passed.append("Human escalation action")
            return PolicyEvaluation(
                proposal_id=action.proposal_id,
                action_id=action.action_id,
                raw_action_label=action.raw_action_label,
                target_resource_id=action.target_resource_id,
                decision=RiskDecision.HUMAN_APPROVAL_REQUIRED,
                reasons=["Action requires human SRE intervention."],
                checks_passed=passed,
                checks_failed=failed,
                execution_performed=False,
            )

        # 3. Fail-closed checks for all mutating actions
        if validator_output.fabricated_evidence_detected:
            failed.append("Fabricated evidence detected by Validator")
        else:
            passed.append("No fabricated evidence detected")

        if validator_output.validation_status == ValidationStatus.REJECTED:
            failed.append("Validator status REJECTED blocks mutating remediation")
        elif validator_output.validation_status == ValidationStatus.INSUFFICIENT_EVIDENCE:
            reversible_restart_justified = (
                action.action_id in _ALLOWLISTED_RESTART_ACTIONS
                and validator_output.incident_confirmed
                and validator_output.incident_classification_supported
                and validator_output.remediation_justified
            )
            if reversible_restart_justified:
                passed.append(
                    "Incident confirmed and reversible restart justified despite unconfirmed root cause"
                )
            else:
                failed.append(
                    "Validator status INSUFFICIENT_EVIDENCE without confirmed incident/remediation justification blocks mutating remediation"
                )
        else:
            passed.append(f"Validator status acceptable ({validator_output.validation_status.value})")

        if not action.target_resource_id.strip():
            failed.append("Missing target_resource_id")
        else:
            passed.append("Target resource identity present")

        if telemetry.environment == EnvironmentType.UNKNOWN:
            failed.append("Unknown environment; mutating action blocked fail-closed")
        else:
            passed.append(f"Environment identified ({telemetry.environment.value})")

        ctx = telemetry.policy_context
        if not ctx.permissions_verified:
            failed.append("Target resource permissions are not verified")
        else:
            passed.append("Resource permissions verified")

        if not action.prerequisites or not action.post_recovery_verification_steps:
            failed.append("Missing prerequisites or post-recovery verification steps")
        else:
            passed.append("Prerequisites and verification steps specified")

        # Any critical fail-closed failure blocks mutating actions
        if failed:
            return PolicyEvaluation(
                proposal_id=action.proposal_id,
                action_id=action.action_id,
                raw_action_label=action.raw_action_label,
                target_resource_id=action.target_resource_id,
                decision=RiskDecision.BLOCKED,
                reasons=["Mutating action blocked: " + "; ".join(failed)],
                checks_passed=passed,
                checks_failed=failed,
                execution_performed=False,
            )

        # 4. Restart actions (bounded auto-execution eligibility)
        if action.action_id in _ALLOWLISTED_RESTART_ACTIONS:
            return self._evaluate_restart(action, telemetry, validator_output, passed)

        # 5. Bounded scaling actions
        if action.action_id in _ALLOWLISTED_SCALE_ACTIONS:
            return self._evaluate_scaling(action, telemetry, validator_output, passed)

        # 6. High-impact actions requiring human approval by default
        if action.action_id in _APPROVAL_REQUIRED_BY_DEFAULT_ACTIONS:
            passed.append(f"{action.action_id.value} is gated behind human approval by policy")
            return PolicyEvaluation(
                proposal_id=action.proposal_id,
                action_id=action.action_id,
                raw_action_label=action.raw_action_label,
                target_resource_id=action.target_resource_id,
                decision=RiskDecision.HUMAN_APPROVAL_REQUIRED,
                reasons=[
                    f"{action.action_id.value} requires explicit human approval by default policy."
                ],
                checks_passed=passed,
                checks_failed=failed,
                execution_performed=False,
            )

        # Fallback: unknown/unhandled action defaults to BLOCKED
        failed.append(f"Action {action.action_id.value} not covered by an execution policy")
        return PolicyEvaluation(
            proposal_id=action.proposal_id,
            action_id=action.action_id,
            raw_action_label=action.raw_action_label,
            target_resource_id=action.target_resource_id,
            decision=RiskDecision.BLOCKED,
            reasons=["Unrecognized policy category; defaulting to BLOCKED."],
            checks_passed=passed,
            checks_failed=failed,
            execution_performed=False,
        )

    def _evaluate_restart(
        self,
        action: ProposedAction,
        telemetry: NormalizedTelemetry,
        validator_output: ValidatorOutput,
        passed: list[str],
    ) -> PolicyEvaluation:
        ctx = telemetry.policy_context
        failed: list[str] = []
        approval_reasons: list[str] = []

        if not ctx.allow_auto_restart:
            approval_reasons.append("Resource policy_context.allow_auto_restart is False")
        else:
            passed.append("Resource explicitly allows auto-restart")

        if ctx.recent_restart_count >= self._limits.default_max_retries:
            failed.append(
                f"Retry limit reached ({ctx.recent_restart_count} >= {self._limits.default_max_retries})"
            )
        else:
            passed.append("Within retry limit")

        if (
            ctx.seconds_since_last_action is not None
            and ctx.seconds_since_last_action < self._limits.default_cooldown_seconds
        ):
            failed.append(
                f"Cooldown period active ({ctx.seconds_since_last_action}s < "
                f"{self._limits.default_cooldown_seconds}s)"
            )
        else:
            passed.append("Cooldown window satisfied")

        if failed:
            return PolicyEvaluation(
                proposal_id=action.proposal_id,
                action_id=action.action_id,
                raw_action_label=action.raw_action_label,
                target_resource_id=action.target_resource_id,
                decision=RiskDecision.BLOCKED,
                reasons=["Restart blocked: " + "; ".join(failed)],
                checks_passed=passed,
                checks_failed=failed,
                execution_performed=False,
            )

        if not action.reversible or action.estimated_blast_radius not in {"NONE", "LOW"}:
            approval_reasons.append(
                f"Blast radius ({action.estimated_blast_radius}) or reversibility requires review"
            )
        else:
            passed.append("Low blast radius and reversible")

        # Check host/RUNS_ON dependency health when supplied
        unhealthy_hosts = [
            dep.target_id
            for dep in telemetry.dependencies
            if dep.relationship == RelationshipType.RUNS_ON
            and dep.target_status in {
                ResourceStatus.STOPPED,
                ResourceStatus.EXITED,
                ResourceStatus.UNHEALTHY,
                ResourceStatus.CRASH_LOOP,
            }
        ]
        if unhealthy_hosts:
            approval_reasons.append(
                f"Underlying host dependency unhealthy ({unhealthy_hosts}); review before restart"
            )
        else:
            passed.append("Supplied host dependencies healthy or unaffected")

        root_cause_confirmed = (
            validator_output.validation_status == ValidationStatus.CONFIRMED
            or validator_output.root_cause_confirmed
        )
        operational_restart_justified = (
            validator_output.incident_confirmed
            and validator_output.incident_classification_supported
            and validator_output.remediation_justified
            and bool(action.diagnostic_evidence_before_action)
        )

        if root_cause_confirmed:
            passed.append("Validator confirmed root cause")
        elif operational_restart_justified:
            passed.append(
                "Operational incident confirmed & diagnostic preservation specified (root cause unconfirmed)"
            )
        else:
            approval_reasons.append(
                "Neither root cause nor diagnostic-preserving operational restart preconditions fully satisfied"
            )

        if (
            telemetry.environment == EnvironmentType.PRODUCTION
            and telemetry.service_criticality == ServiceCriticality.CRITICAL
        ):
            approval_reasons.append("CRITICAL service in PRODUCTION requires human approval")

        if approval_reasons:
            return PolicyEvaluation(
                proposal_id=action.proposal_id,
                action_id=action.action_id,
                raw_action_label=action.raw_action_label,
                target_resource_id=action.target_resource_id,
                decision=RiskDecision.HUMAN_APPROVAL_REQUIRED,
                reasons=approval_reasons,
                checks_passed=passed,
                checks_failed=[],
                execution_performed=False,
            )

        reason_msg = (
            "All safety checks passed (allowlisted, CONFIRMED, authorized, within retry/cooldown bounds, low blast radius)."
            if root_cause_confirmed
            else "Reversible restart eligible based on confirmed incident state, diagnostic preservation, and verified operational preconditions (underlying root cause unconfirmed)."
        )
        return PolicyEvaluation(
            proposal_id=action.proposal_id,
            action_id=action.action_id,
            raw_action_label=action.raw_action_label,
            target_resource_id=action.target_resource_id,
            decision=RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION,
            reasons=[reason_msg],
            checks_passed=passed,
            checks_failed=[],
            execution_performed=False,
        )

    def _evaluate_scaling(
        self,
        action: ProposedAction,
        telemetry: NormalizedTelemetry,
        validator_output: ValidatorOutput,
        passed: list[str],
    ) -> PolicyEvaluation:
        ctx = telemetry.policy_context
        failed: list[str] = []
        approval_reasons: list[str] = []

        delta = action.requested_scale_delta or 1
        if delta <= 0 or delta > self._limits.max_auto_scale_step:
            failed.append(
                f"Requested scale delta {delta} exceeds max allowed step {self._limits.max_auto_scale_step}"
            )
        else:
            passed.append(f"Scale delta {delta} within bounded step limit")

        if (
            ctx.current_replica_count is not None
            and ctx.max_replica_count is not None
            and (ctx.current_replica_count + delta) > ctx.max_replica_count
        ):
            failed.append(
                f"Target replicas {ctx.current_replica_count + delta} exceeds max_replica_count {ctx.max_replica_count}"
            )
        else:
            passed.append("Replica cap check passed")

        if failed:
            return PolicyEvaluation(
                proposal_id=action.proposal_id,
                action_id=action.action_id,
                raw_action_label=action.raw_action_label,
                target_resource_id=action.target_resource_id,
                decision=RiskDecision.BLOCKED,
                reasons=["Scaling blocked: " + "; ".join(failed)],
                checks_passed=passed,
                checks_failed=failed,
                execution_performed=False,
            )

        if not ctx.allow_auto_scale:
            approval_reasons.append("Resource policy_context.allow_auto_scale is False")
        else:
            passed.append("Auto-scale enabled on resource")

        if validator_output.validation_status != ValidationStatus.CONFIRMED:
            approval_reasons.append("Validator status is not CONFIRMED")

        if (
            telemetry.environment == EnvironmentType.PRODUCTION
            and telemetry.service_criticality == ServiceCriticality.CRITICAL
        ):
            approval_reasons.append("CRITICAL service scaling in PRODUCTION requires human approval")

        if approval_reasons:
            return PolicyEvaluation(
                proposal_id=action.proposal_id,
                action_id=action.action_id,
                raw_action_label=action.raw_action_label,
                target_resource_id=action.target_resource_id,
                decision=RiskDecision.HUMAN_APPROVAL_REQUIRED,
                reasons=approval_reasons,
                checks_passed=passed,
                checks_failed=[],
                execution_performed=False,
            )

        return PolicyEvaluation(
            proposal_id=action.proposal_id,
            action_id=action.action_id,
            raw_action_label=action.raw_action_label,
            target_resource_id=action.target_resource_id,
            decision=RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION,
            reasons=["Bounded scaling eligible under verified resource limits and CONFIRMED validation."],
            checks_passed=passed,
            checks_failed=[],
            execution_performed=False,
        )
