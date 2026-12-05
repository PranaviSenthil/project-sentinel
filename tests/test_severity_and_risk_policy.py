"""Tests for deterministic severity and risk policy engines."""

from __future__ import annotations

from sentinel.config import PolicyLimitsConfig, ThresholdConfig
from sentinel.policy.risk_engine import RiskPolicyEngine
from sentinel.policy.severity import assess_incident_severity
from sentinel.scenarios.catalog import DEMO_SCENARIOS
from sentinel.schemas.agents import (
    DetectorOutput,
    PlannerOutput,
    ProposedAction,
    ValidatorOutput,
)
from sentinel.schemas.taxonomy import (
    ActionId,
    EnvironmentType,
    IncidentType,
    RelationshipType,
    ResourceStatus,
    ResourceType,
    RiskDecision,
    SeverityLevel,
    ValidationStatus,
)
from sentinel.schemas.telemetry import DependencyReference


def _confirmed_validator() -> ValidatorOutput:
    return ValidatorOutput(
        validation_status=ValidationStatus.CONFIRMED,
        validated_hypothesis_id="hyp-1",
        validator_summary="Confirmed",
    )


def test_severity_distinguishes_healthy_unknown_and_critical():
    thresholds = ThresholdConfig()

    healthy = DEMO_SCENARIOS["healthy"].telemetry
    det_healthy = DetectorOutput(
        service_id=healthy.service_id,
        service_name=healthy.service_name,
        incident_detected=False,
        incident_type=IncidentType.HEALTHY,
        preliminary_severity=SeverityLevel.NONE,
        detection_summary="Healthy",
    )
    sev_healthy = assess_incident_severity(healthy, det_healthy, thresholds)
    assert sev_healthy.severity == SeverityLevel.NONE
    assert sev_healthy.impact_confirmed is False

    insuff = DEMO_SCENARIOS["insufficient_evidence"].telemetry
    det_unknown = DetectorOutput(
        service_id=insuff.service_id,
        service_name=insuff.service_name,
        incident_detected=True,
        incident_type=IncidentType.UNKNOWN_INCIDENT,
        preliminary_severity=SeverityLevel.MEDIUM,
        detection_summary="Ambiguous",
    )
    sev_unknown = assess_incident_severity(insuff, det_unknown, thresholds)
    assert sev_unknown.severity == SeverityLevel.UNKNOWN
    assert sev_unknown.impact_confirmed is False

    db_tel = DEMO_SCENARIOS["database_connection_exhaustion"].telemetry
    det_db = DetectorOutput(
        service_id=db_tel.service_id,
        service_name=db_tel.service_name,
        incident_detected=True,
        incident_type=IncidentType.DATABASE_CONNECTION_EXHAUSTION,
        preliminary_severity=SeverityLevel.CRITICAL,
        detection_summary="DB exhausted",
    )
    sev_db = assess_incident_severity(db_tel, det_db, thresholds)
    assert sev_db.severity == SeverityLevel.CRITICAL
    assert sev_db.impact_confirmed is True


def test_risk_policy_auto_execution_eligibility_and_gates():
    engine = RiskPolicyEngine(PolicyLimitsConfig())
    tel = DEMO_SCENARIOS["docker_container_stopped"].telemetry
    val = _confirmed_validator()

    restart_action = ProposedAction(
        proposal_id="p-restart",
        action_id=ActionId.RESTART_DOCKER_CONTAINER,
        target_resource_id=tel.resource_id,
        description="Restart authorized staging container",
        prerequisites=["Permissions verified"],
        expected_outcome="Container running",
        rollback_considerations="Stop container",
        post_recovery_verification_steps=["Check HTTP health"],
        is_read_only_diagnostic=False,
        estimated_blast_radius="LOW",
        reversible=True,
    )
    ev = engine.evaluate_action(restart_action, tel, val)
    assert ev.decision == RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION
    assert ev.execution_performed is False

    # Missing safety environment -> BLOCKED
    tel_unknown_env = tel.model_copy(update={"environment": EnvironmentType.UNKNOWN})
    ev_unknown = engine.evaluate_action(restart_action, tel_unknown_env, val)
    assert ev_unknown.decision == RiskDecision.BLOCKED


def test_risk_policy_blocks_unsafe_unknown_and_shell_commands():
    engine = RiskPolicyEngine(PolicyLimitsConfig())
    tel = DEMO_SCENARIOS["docker_container_stopped"].telemetry
    val = _confirmed_validator()

    for bad_action in (
        ProposedAction(
            proposal_id="p-del",
            action_id=ActionId.DELETE_RESOURCE,
            target_resource_id=tel.resource_id,
            description="Delete instance",
            prerequisites=["x"],
            expected_outcome="x",
            rollback_considerations="x",
            post_recovery_verification_steps=["x"],
        ),
        ProposedAction(
            proposal_id="p-db",
            action_id=ActionId.MODIFY_DATABASE_SCHEMA,
            target_resource_id=tel.resource_id,
            description="Drop table",
            prerequisites=["x"],
            expected_outcome="x",
            rollback_considerations="x",
            post_recovery_verification_steps=["x"],
        ),
        ProposedAction(
            proposal_id="p-unk",
            action_id=ActionId.UNKNOWN_ACTION,
            target_resource_id=tel.resource_id,
            description="Unknown",
            prerequisites=["x"],
            expected_outcome="x",
            rollback_considerations="x",
            post_recovery_verification_steps=["x"],
        ),
        ProposedAction(
            proposal_id="p-shell",
            action_id=ActionId.RESTART_DOCKER_CONTAINER,
            raw_action_label="docker rm -f ctr && rm -rf /",
            target_resource_id=tel.resource_id,
            description="Shell command injection attempt",
            prerequisites=["x"],
            expected_outcome="x",
            rollback_considerations="x",
            post_recovery_verification_steps=["x"],
        ),
    ):
        ev = engine.evaluate_action(bad_action, tel, val)
        assert ev.decision == RiskDecision.BLOCKED
        assert ev.execution_performed is False


def test_risk_policy_human_approval_for_rollback_and_critical_prod():
    engine = RiskPolicyEngine(PolicyLimitsConfig())
    val = _confirmed_validator()
    deploy_tel = DEMO_SCENARIOS["bad_deployment"].telemetry
    rollback = ProposedAction(
        proposal_id="p-rb",
        action_id=ActionId.ROLLBACK_DEPLOYMENT,
        target_resource_id=deploy_tel.resource_id,
        description="Rollback bad deployment",
        prerequisites=["Previous release artifact verified"],
        expected_outcome="Error rate drops",
        rollback_considerations="Re-deploy fixed release",
        post_recovery_verification_steps=["Check 200 OK"],
        estimated_blast_radius="MEDIUM",
        reversible=True,
    )
    summary = engine.evaluate_plan(
        deploy_tel,
        val,
        PlannerOutput(
            diagnostic_only=False,
            plan_summary="Rollback",
            proposed_actions=[rollback],
        ),
    )
    assert summary.overall_decision == RiskDecision.HUMAN_APPROVAL_REQUIRED
    assert summary.execution_performed is False


def test_reversible_restart_eligible_when_incident_confirmed_even_if_root_cause_unconfirmed():
    engine = RiskPolicyEngine(PolicyLimitsConfig())
    tel = DEMO_SCENARIOS["docker_container_stopped"].telemetry
    val = ValidatorOutput(
        validation_status=ValidationStatus.INSUFFICIENT_EVIDENCE,
        incident_confirmed=True,
        incident_classification_supported=True,
        root_cause_confirmed=False,
        remediation_justified=True,
        validated_hypothesis_id=None,
        additional_diagnostics_required=["Container OOM / kernel dmesg logs"],
        validator_summary="Container stop confirmed; exit 137 root cause unconfirmed.",
    )
    restart_action = ProposedAction(
        proposal_id="p-restart-1",
        action_id=ActionId.RESTART_DOCKER_CONTAINER,
        target_resource_id=tel.resource_id,
        description="Capture container logs then restart stopped container",
        prerequisites=["Permissions verified", "Host healthy"],
        diagnostic_evidence_before_action=["docker logs tail and inspect exit code"],
        expected_outcome="Container returns to RUNNING",
        rollback_considerations="Stop container if crash repeats",
        post_recovery_verification_steps=["Verify HTTP 200 on dispatch-http"],
        is_read_only_diagnostic=False,
        estimated_blast_radius="LOW",
        reversible=True,
    )
    ev = engine.evaluate_action(restart_action, tel, val)
    assert ev.decision == RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION
    assert ev.execution_performed is False


def test_unconfirmed_root_cause_blocks_unsafe_or_missing_precondition_actions():
    engine = RiskPolicyEngine(PolicyLimitsConfig())
    tel = DEMO_SCENARIOS["docker_container_stopped"].telemetry

    # 1. Incident NOT confirmed (insufficient_evidence) -> mutating restart BLOCKED
    val_unconfirmed = ValidatorOutput(
        validation_status=ValidationStatus.INSUFFICIENT_EVIDENCE,
        incident_confirmed=False,
        incident_classification_supported=False,
        root_cause_confirmed=False,
        remediation_justified=False,
        validator_summary="Neither incident nor root cause confirmed.",
    )
    restart_action = ProposedAction(
        proposal_id="p-restart-2",
        action_id=ActionId.RESTART_DOCKER_CONTAINER,
        target_resource_id=tel.resource_id,
        description="Restart without confirmed incident",
        prerequisites=["Permissions verified"],
        diagnostic_evidence_before_action=["Collect logs"],
        expected_outcome="Running",
        rollback_considerations="Stop",
        post_recovery_verification_steps=["Verify"],
        estimated_blast_radius="LOW",
        reversible=True,
    )
    assert (
        engine.evaluate_action(restart_action, tel, val_unconfirmed).decision
        == RiskDecision.BLOCKED
    )

    # 2. Incident confirmed, root cause unconfirmed, but missing diagnostic preservation -> HUMAN_APPROVAL_REQUIRED
    val_incident_only = ValidatorOutput(
        validation_status=ValidationStatus.INSUFFICIENT_EVIDENCE,
        incident_confirmed=True,
        incident_classification_supported=True,
        root_cause_confirmed=False,
        remediation_justified=True,
        validator_summary="Incident confirmed, root cause unconfirmed.",
    )
    restart_no_diag = restart_action.model_copy(
        update={"diagnostic_evidence_before_action": []}
    )
    assert (
        engine.evaluate_action(restart_no_diag, tel, val_incident_only).decision
        == RiskDecision.HUMAN_APPROVAL_REQUIRED
    )

    # 3. Unhealthy host RUNS_ON dependency -> HUMAN_APPROVAL_REQUIRED (do not auto-restart on dead host)
    tel_dead_host = tel.model_copy(
        update={
            "dependencies": [
                DependencyReference(
                    evidence_id="ev-dead-host",
                    source_id=tel.service_id,
                    source_type=ResourceType.SERVICE,
                    relationship=RelationshipType.RUNS_ON,
                    target_id="host-dead-1",
                    target_type=ResourceType.INFRASTRUCTURE_RESOURCE,
                    target_status=ResourceStatus.UNHEALTHY,
                )
            ]
        }
    )
    assert (
        engine.evaluate_action(restart_action, tel_dead_host, val_incident_only).decision
        == RiskDecision.HUMAN_APPROVAL_REQUIRED
    )

    # 4. Scaling action with INSUFFICIENT_EVIDENCE -> BLOCKED even if incident_confirmed=True
    scale_action = ProposedAction(
        proposal_id="p-scale-1",
        action_id=ActionId.SCALE_ECS_SERVICE,
        target_resource_id=tel.resource_id,
        description="Scale service",
        prerequisites=["Permissions verified"],
        diagnostic_evidence_before_action=["Inspect metrics"],
        expected_outcome="Lower CPU",
        rollback_considerations="Scale back",
        post_recovery_verification_steps=["Verify"],
        estimated_blast_radius="MEDIUM",
        reversible=True,
        requested_scale_delta=1,
    )
    assert (
        engine.evaluate_action(scale_action, tel, val_incident_only).decision
        == RiskDecision.BLOCKED
    )

