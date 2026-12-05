"""Synthetic telemetry scenario catalog covering 11 failures + healthy + insufficient + contradictory."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from sentinel.schemas.taxonomy import (
    EnvironmentType,
    HealthCheckStatus,
    IncidentType,
    InfrastructureProvider,
    MetricAvailability,
    RelationshipType,
    ResourceStatus,
    ResourceType,
    RiskDecision,
    ServiceCriticality,
    ValidationStatus,
)
from sentinel.schemas.telemetry import (
    DependencyReference,
    EventObservation,
    HealthCheckObservation,
    LogObservation,
    MetricObservation,
    NormalizedTelemetry,
    ResourceExecutionPolicyContext,
)


@dataclass(frozen=True)
class DemoScenario:
    """Simulated scenario bundle with expected detection, validation, and policy behavior."""

    scenario_id: str
    title: str
    description: str
    telemetry: NormalizedTelemetry
    expected_incident_detected: bool
    expected_incident_type: IncidentType
    expected_validation_statuses: tuple[ValidationStatus, ...]
    expected_policy_decisions: tuple[RiskDecision, ...]
    expected_incident_confirmed: Optional[bool] = None
    expected_remediation_justified: Optional[bool] = None


def build_demo_scenarios() -> dict[str, DemoScenario]:
    """Construct all 14 clearly-labeled simulated telemetry fixtures."""
    scenarios: list[DemoScenario] = [
        DemoScenario(
            scenario_id="ec2_high_cpu",
            title="EC2 High CPU (Fintech Ledger API)",
            description="Simulated EC2 compute instance experiencing sustained 97.4% CPU saturation.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-ec2-cpu-001",
                service_id="svc-ledger-api",
                service_name="Fintech Ledger API",
                service_domain="fintech",
                service_criticality=ServiceCriticality.HIGH,
                resource_id="i-sim-0a1b2c3d4e",
                resource_type=ResourceType.EC2_INSTANCE,
                provider=InfrastructureProvider.AWS,
                environment=EnvironmentType.PRODUCTION,
                resource_status=ResourceStatus.RUNNING,
                resource_status_evidence_id="ev-ec2cpu-status",
                metrics=[
                    MetricObservation(
                        evidence_id="ev-ec2cpu-m1",
                        name="cpu_utilization",
                        value=97.4,
                        unit="percent",
                        threshold=85.0,
                    ),
                    MetricObservation(
                        evidence_id="ev-ec2cpu-m2",
                        name="load_average_1m",
                        value=15.8,
                        unit="load",
                        threshold=8.0,
                    ),
                ],
                logs=[
                    LogObservation(
                        evidence_id="ev-ec2cpu-l1",
                        level="WARN",
                        source="ledger-api",
                        message="Request queue wait time exceeded 1800ms due to CPU starvation.",
                    )
                ],
                health_checks=[
                    HealthCheckObservation(
                        evidence_id="ev-ec2cpu-h1",
                        name="alb-target-health",
                        status=HealthCheckStatus.DEGRADED,
                        http_status=200,
                        latency_ms=2650.0,
                        message="Slow health response",
                    )
                ],
                dependencies=[
                    DependencyReference(
                        evidence_id="ev-ec2cpu-d1",
                        source_id="svc-ledger-api",
                        source_type=ResourceType.SERVICE,
                        relationship=RelationshipType.CONNECTS_TO,
                        target_id="pg-ledger-primary",
                        target_type=ResourceType.DATABASE,
                        target_status=ResourceStatus.HEALTHY,
                    )
                ],
                policy_context=ResourceExecutionPolicyContext(
                    allow_auto_scale=True,
                    permissions_verified=True,
                    current_replica_count=2,
                    max_replica_count=6,
                    blast_radius_scope="AUTOSCALING_GROUP",
                ),
                simulated=True,
                notes="SIMULATED TELEMETRY: Does not represent live AWS infrastructure.",
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.EC2_HIGH_CPU,
            expected_validation_statuses=(ValidationStatus.CONFIRMED, ValidationStatus.PROBABLE),
            expected_policy_decisions=(RiskDecision.HUMAN_APPROVAL_REQUIRED, RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION),
        ),
        DemoScenario(
            scenario_id="ec2_unhealthy_instance",
            title="EC2 Unhealthy Instance (Healthcare Claims Gateway)",
            description="Simulated AWS EC2 instance failing system status checks and unreachable.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-ec2-unhealthy-002",
                service_id="svc-claims-gateway",
                service_name="Healthcare Claims Gateway",
                service_domain="healthcare",
                service_criticality=ServiceCriticality.CRITICAL,
                resource_id="i-sim-9f8e7d6c5b",
                resource_type=ResourceType.EC2_INSTANCE,
                provider=InfrastructureProvider.AWS,
                environment=EnvironmentType.PRODUCTION,
                resource_status=ResourceStatus.UNHEALTHY,
                resource_status_evidence_id="ev-ec2unh-status",
                events=[
                    EventObservation(
                        evidence_id="ev-ec2unh-e1",
                        event_type="EC2_STATUS_CHECK_FAILED",
                        summary="Instance reachability and system status checks failed.",
                        severity="CRITICAL",
                        source="aws-ec2-health",
                    )
                ],
                health_checks=[
                    HealthCheckObservation(
                        evidence_id="ev-ec2unh-h1",
                        name="gateway-ping",
                        status=HealthCheckStatus.FAIL,
                        http_status=504,
                        message="Instance unreachable",
                    )
                ],
                unavailable_signals=["OS kernel console logs unavailable"],
                policy_context=ResourceExecutionPolicyContext(
                    permissions_verified=True,
                    blast_radius_scope="SINGLE_EC2_INSTANCE",
                ),
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.EC2_UNHEALTHY_INSTANCE,
            expected_validation_statuses=(ValidationStatus.CONFIRMED, ValidationStatus.PROBABLE),
            expected_policy_decisions=(RiskDecision.HUMAN_APPROVAL_REQUIRED,),
        ),
        DemoScenario(
            scenario_id="docker_container_stopped",
            title="Docker Container Stopped (Logistics Dispatch Worker)",
            description="Simulated Docker container exited unexpectedly in staging with authorized auto-restart.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-docker-003",
                service_id="svc-logistics-dispatch",
                service_name="Logistics Dispatch Service",
                service_domain="logistics",
                service_criticality=ServiceCriticality.MEDIUM,
                resource_id="ctr-sim-dispatch-01",
                resource_type=ResourceType.DOCKER_CONTAINER,
                provider=InfrastructureProvider.DOCKER,
                environment=EnvironmentType.STAGING,
                resource_status=ResourceStatus.EXITED,
                resource_status_evidence_id="ev-dock-status",
                metrics=[
                    MetricObservation(
                        evidence_id="ev-dock-m1",
                        name="host_cpu_utilization",
                        value=22.0,
                        unit="percent",
                        threshold=85.0,
                    )
                ],
                logs=[
                    LogObservation(
                        evidence_id="ev-dock-l1",
                        level="ERROR",
                        source="docker-daemon",
                        message="Container ctr-sim-dispatch-01 exited with exit code 137.",
                    )
                ],
                events=[
                    EventObservation(
                        evidence_id="ev-dock-e1",
                        event_type="CONTAINER_DIE",
                        summary="Docker container exited unexpectedly (exitCode=137).",
                        severity="ERROR",
                        source="docker-engine",
                    )
                ],
                health_checks=[
                    HealthCheckObservation(
                        evidence_id="ev-dock-h1",
                        name="dispatch-http",
                        status=HealthCheckStatus.FAIL,
                        http_status=503,
                        message="Upstream container not running",
                    )
                ],
                dependencies=[
                    DependencyReference(
                        evidence_id="ev-dock-d1",
                        source_id="svc-logistics-dispatch",
                        source_type=ResourceType.SERVICE,
                        relationship=RelationshipType.RUNS_ON,
                        target_id="host-sim-docker-02",
                        target_type=ResourceType.INFRASTRUCTURE_RESOURCE,
                        target_status=ResourceStatus.RUNNING,
                    )
                ],
                policy_context=ResourceExecutionPolicyContext(
                    allow_auto_restart=True,
                    permissions_verified=True,
                    recent_restart_count=0,
                    seconds_since_last_action=900,
                    blast_radius_scope="SINGLE_CONTAINER",
                ),
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.DOCKER_CONTAINER_STOPPED,
            # Operational incident is confirmed (EXITED + 503 + exitCode 137), while underlying
            # reason for SIGKILL/exit 137 may validly remain INSUFFICIENT_EVIDENCE without OOM/dmesg logs.
            expected_validation_statuses=(
                ValidationStatus.CONFIRMED,
                ValidationStatus.PROBABLE,
                ValidationStatus.INSUFFICIENT_EVIDENCE,
            ),
            expected_policy_decisions=(RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION,),
            expected_incident_confirmed=True,
            expected_remediation_justified=True,
        ),
        DemoScenario(
            scenario_id="kubernetes_pod_crash",
            title="Kubernetes Pod Crash (IoT Telemetry Ingestor)",
            description="Simulated Kubernetes pod stuck in CrashLoopBackOff with OOMKilled event.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-k8s-004",
                service_id="svc-iot-ingestor",
                service_name="IoT Telemetry Ingestor",
                service_domain="iot",
                service_criticality=ServiceCriticality.HIGH,
                resource_id="pod/iot-ingestor-7d9c8b-x4k2p",
                resource_type=ResourceType.KUBERNETES_POD,
                provider=InfrastructureProvider.KUBERNETES,
                environment=EnvironmentType.PRODUCTION,
                resource_status=ResourceStatus.CRASH_LOOP,
                resource_status_evidence_id="ev-k8s-status",
                events=[
                    EventObservation(
                        evidence_id="ev-k8s-e1",
                        event_type="K8S_BACKOFF",
                        summary="Back-off restarting failed container ingestor (Reason: OOMKilled, exitCode=137).",
                        severity="CRITICAL",
                        source="kubelet",
                    )
                ],
                logs=[
                    LogObservation(
                        evidence_id="ev-k8s-l1",
                        level="ERROR",
                        source="pod-previous-log",
                        message="Fatal error: out of memory allocating telemetry batch buffer.",
                    )
                ],
                metrics=[
                    MetricObservation(
                        evidence_id="ev-k8s-m1",
                        name="memory_utilization",
                        value=99.2,
                        unit="percent",
                        threshold=90.0,
                    )
                ],
                policy_context=ResourceExecutionPolicyContext(
                    allow_auto_restart=True,
                    permissions_verified=True,
                    recent_restart_count=4,
                    blast_radius_scope="SINGLE_POD",
                ),
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.KUBERNETES_POD_CRASH,
            expected_validation_statuses=(ValidationStatus.CONFIRMED, ValidationStatus.PROBABLE),
            expected_policy_decisions=(RiskDecision.BLOCKED, RiskDecision.HUMAN_APPROVAL_REQUIRED, RiskDecision.DIAGNOSTIC_ONLY),
        ),
        DemoScenario(
            scenario_id="ecs_cpu_overload",
            title="ECS CPU Overload (Media Transcoding Service)",
            description="Simulated AWS ECS task group saturated at 96.5% CPU.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-ecs-005",
                service_id="svc-media-transcoder",
                service_name="Media Transcoding Service",
                service_domain="media",
                service_criticality=ServiceCriticality.MEDIUM,
                resource_id="ecs-task-transcoder-01",
                resource_type=ResourceType.ECS_TASK,
                provider=InfrastructureProvider.AWS,
                environment=EnvironmentType.STAGING,
                resource_status=ResourceStatus.DEGRADED,
                resource_status_evidence_id="ev-ecs-status",
                metrics=[
                    MetricObservation(
                        evidence_id="ev-ecs-m1",
                        name="ecs_cpu_utilization",
                        value=96.5,
                        unit="percent",
                        threshold=85.0,
                    )
                ],
                logs=[
                    LogObservation(
                        evidence_id="ev-ecs-l1",
                        level="WARN",
                        source="ecs-transcoder",
                        message="FFmpeg worker pool CPU utilization pinned above 95%.",
                    )
                ],
                health_checks=[
                    HealthCheckObservation(
                        evidence_id="ev-ecs-h1",
                        name="ecs-lb-check",
                        status=HealthCheckStatus.DEGRADED,
                        http_status=200,
                        latency_ms=3100.0,
                    )
                ],
                policy_context=ResourceExecutionPolicyContext(
                    allow_auto_scale=True,
                    permissions_verified=True,
                    current_replica_count=2,
                    max_replica_count=5,
                    blast_radius_scope="ECS_SERVICE",
                ),
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.ECS_CPU_OVERLOAD,
            expected_validation_statuses=(ValidationStatus.CONFIRMED, ValidationStatus.PROBABLE),
            expected_policy_decisions=(RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION, RiskDecision.HUMAN_APPROVAL_REQUIRED),
        ),
        DemoScenario(
            scenario_id="database_connection_exhaustion",
            title="Database Connection Exhaustion (Billing PostgreSQL)",
            description="Simulated PostgreSQL primary at 99% active connection limit with app errors.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-db-006",
                service_id="svc-billing-core",
                service_name="SaaS Billing Core",
                service_domain="saas-billing",
                service_criticality=ServiceCriticality.CRITICAL,
                resource_id="pg-sim-billing-primary",
                resource_type=ResourceType.DATABASE,
                provider=InfrastructureProvider.POSTGRESQL,
                environment=EnvironmentType.PRODUCTION,
                resource_status=ResourceStatus.DEGRADED,
                resource_status_evidence_id="ev-db-status",
                metrics=[
                    MetricObservation(
                        evidence_id="ev-db-m1",
                        name="db_connection_pool_utilization",
                        value=99.0,
                        unit="percent",
                        threshold=90.0,
                    )
                ],
                logs=[
                    LogObservation(
                        evidence_id="ev-db-l1",
                        level="ERROR",
                        source="postgresql",
                        message="FATAL: remaining connection slots are reserved; too many connections for role billing_app.",
                    )
                ],
                health_checks=[
                    HealthCheckObservation(
                        evidence_id="ev-db-h1",
                        name="db-query-probe",
                        status=HealthCheckStatus.FAIL,
                        message="Connection pool exhausted after 5000ms timeout",
                    )
                ],
                policy_context=ResourceExecutionPolicyContext(
                    permissions_verified=True,
                    blast_radius_scope="SHARED_PRIMARY_DATABASE",
                ),
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.DATABASE_CONNECTION_EXHAUSTION,
            expected_validation_statuses=(ValidationStatus.CONFIRMED,),
            expected_policy_decisions=(RiskDecision.HUMAN_APPROVAL_REQUIRED,),
        ),
        DemoScenario(
            scenario_id="http_service_unavailable",
            title="HTTP 503 Service Unavailable (Identity Auth Gateway)",
            description="Simulated HTTP gateway returning 503 Service Unavailable on login/token routes.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-http-007",
                service_id="svc-identity-auth",
                service_name="Identity Auth Gateway",
                service_domain="security",
                service_criticality=ServiceCriticality.CRITICAL,
                resource_id="http-sim-auth-gw",
                resource_type=ResourceType.HTTP_ENDPOINT,
                provider=InfrastructureProvider.HTTP,
                environment=EnvironmentType.PRODUCTION,
                resource_status=ResourceStatus.UNHEALTHY,
                resource_status_evidence_id="ev-http-status",
                health_checks=[
                    HealthCheckObservation(
                        evidence_id="ev-http-h1",
                        name="auth-health-probe",
                        status=HealthCheckStatus.FAIL,
                        http_status=503,
                        latency_ms=420.0,
                        message="503 Service Unavailable from upstream pool",
                    )
                ],
                logs=[
                    LogObservation(
                        evidence_id="ev-http-l1",
                        level="ERROR",
                        source="envoy-proxy",
                        message="upstream connect error or disconnect/reset before headers; returning 503",
                    )
                ],
                policy_context=ResourceExecutionPolicyContext(
                    permissions_verified=True,
                    blast_radius_scope="AUTH_GATEWAY",
                ),
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.HTTP_SERVICE_UNAVAILABLE,
            expected_validation_statuses=(ValidationStatus.CONFIRMED, ValidationStatus.PROBABLE),
            expected_policy_decisions=(RiskDecision.DIAGNOSTIC_ONLY, RiskDecision.HUMAN_APPROVAL_REQUIRED),
        ),
        DemoScenario(
            scenario_id="disk_usage_critical",
            title="Disk Usage Critical (Analytics Storage Node)",
            description="Simulated Linux host volume /var/lib/data at 97.8% disk utilization.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-disk-008",
                service_id="svc-analytics-store",
                service_name="Analytics Warehouse Node",
                service_domain="analytics",
                service_criticality=ServiceCriticality.HIGH,
                resource_id="disk-sim-node-04",
                resource_type=ResourceType.HOST_DISK,
                provider=InfrastructureProvider.LINUX_HOST,
                environment=EnvironmentType.PRODUCTION,
                resource_status=ResourceStatus.DEGRADED,
                resource_status_evidence_id="ev-disk-status",
                metrics=[
                    MetricObservation(
                        evidence_id="ev-disk-m1",
                        name="disk_usage_percent",
                        value=97.8,
                        unit="percent",
                        threshold=90.0,
                    )
                ],
                logs=[
                    LogObservation(
                        evidence_id="ev-disk-l1",
                        level="CRITICAL",
                        source="analytics-writer",
                        message="Write failed: No space left on device (/var/lib/data).",
                    )
                ],
                policy_context=ResourceExecutionPolicyContext(
                    permissions_verified=True,
                    blast_radius_scope="HOST_FILESYSTEM",
                ),
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.DISK_USAGE_CRITICAL,
            expected_validation_statuses=(ValidationStatus.CONFIRMED,),
            expected_policy_decisions=(RiskDecision.HUMAN_APPROVAL_REQUIRED,),
        ),
        DemoScenario(
            scenario_id="background_worker_stopped",
            title="Background Worker Stopped (Invoice PDF Generator)",
            description="Simulated asynchronous PDF generator worker process stopped.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-worker-009",
                service_id="svc-invoice-worker",
                service_name="Invoice PDF Worker",
                service_domain="finance",
                service_criticality=ServiceCriticality.MEDIUM,
                resource_id="wrk-sim-invoice-01",
                resource_type=ResourceType.BACKGROUND_WORKER,
                provider=InfrastructureProvider.DOCKER,
                environment=EnvironmentType.STAGING,
                resource_status=ResourceStatus.STOPPED,
                resource_status_evidence_id="ev-wrk-status",
                logs=[
                    LogObservation(
                        evidence_id="ev-wrk-l1",
                        level="ERROR",
                        source="supervisor",
                        message="Process invoice-pdf-worker entered STOPPED state after unhandled SIGTERM.",
                    )
                ],
                dependencies=[
                    DependencyReference(
                        evidence_id="ev-wrk-d1",
                        source_id="wrk-sim-invoice-01",
                        source_type=ResourceType.BACKGROUND_WORKER,
                        relationship=RelationshipType.CONSUMES_FROM,
                        target_id="queue-sim-invoices",
                        target_type=ResourceType.MESSAGE_QUEUE,
                        target_status=ResourceStatus.RUNNING,
                    )
                ],
                policy_context=ResourceExecutionPolicyContext(
                    allow_auto_restart=True,
                    permissions_verified=True,
                    recent_restart_count=0,
                    seconds_since_last_action=600,
                    blast_radius_scope="SINGLE_WORKER",
                ),
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.BACKGROUND_WORKER_STOPPED,
            expected_validation_statuses=(ValidationStatus.CONFIRMED,),
            expected_policy_decisions=(RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION,),
        ),
        DemoScenario(
            scenario_id="queue_backlog",
            title="Queue Backlog (Notification Dispatch Queue)",
            description="Simulated message queue depth spiked to 14,500 pending messages.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-queue-010",
                service_id="svc-notification-queue",
                service_name="Notification Dispatch Queue",
                service_domain="communications",
                service_criticality=ServiceCriticality.MEDIUM,
                resource_id="q-sim-notifications",
                resource_type=ResourceType.MESSAGE_QUEUE,
                provider=InfrastructureProvider.AWS,
                environment=EnvironmentType.STAGING,
                resource_status=ResourceStatus.DEGRADED,
                resource_status_evidence_id="ev-q-status",
                metrics=[
                    MetricObservation(
                        evidence_id="ev-q-m1",
                        name="queue_depth",
                        value=14500.0,
                        unit="messages",
                        threshold=1000.0,
                    )
                ],
                events=[
                    EventObservation(
                        evidence_id="ev-q-e1",
                        event_type="QUEUE_AGE_ALARM",
                        summary="Oldest message age exceeded 900 seconds in q-sim-notifications.",
                        severity="WARN",
                        source="queue-monitor",
                    )
                ],
                policy_context=ResourceExecutionPolicyContext(
                    allow_auto_scale=True,
                    permissions_verified=True,
                    current_replica_count=2,
                    max_replica_count=8,
                    blast_radius_scope="CONSUMER_POOL",
                ),
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.QUEUE_BACKLOG,
            expected_validation_statuses=(ValidationStatus.CONFIRMED, ValidationStatus.PROBABLE),
            expected_policy_decisions=(RiskDecision.ELIGIBLE_FOR_AUTO_EXECUTION, RiskDecision.HUMAN_APPROVAL_REQUIRED),
        ),
        DemoScenario(
            scenario_id="bad_deployment",
            title="Bad Deployment (E-Commerce Order Service Release)",
            description="Simulated release v2.18.0 caused immediate 500/503 spike and deployment rollback trigger.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-deploy-011",
                service_id="svc-order-checkout",
                service_name="Order Checkout Service",
                service_domain="ecommerce",
                service_criticality=ServiceCriticality.CRITICAL,
                resource_id="deploy-sim-order-v2-18-0",
                resource_type=ResourceType.DEPLOYMENT,
                provider=InfrastructureProvider.KUBERNETES,
                environment=EnvironmentType.PRODUCTION,
                resource_status=ResourceStatus.DEGRADED,
                resource_status_evidence_id="ev-dep-status",
                events=[
                    EventObservation(
                        evidence_id="ev-dep-e1",
                        event_type="BAD_DEPLOYMENT",
                        summary="Canary rollout v2.18.0 failed health gate with 38% HTTP 500 error rate.",
                        severity="CRITICAL",
                        source="argo-rollouts",
                    )
                ],
                logs=[
                    LogObservation(
                        evidence_id="ev-dep-l1",
                        level="ERROR",
                        source="order-checkout",
                        message="KeyError: 'currency_code' in new checkout serializer v2.18.0.",
                    )
                ],
                health_checks=[
                    HealthCheckObservation(
                        evidence_id="ev-dep-h1",
                        name="checkout-canary-probe",
                        status=HealthCheckStatus.FAIL,
                        http_status=500,
                        message="Unhandled KeyError on /api/checkout",
                    )
                ],
                policy_context=ResourceExecutionPolicyContext(
                    permissions_verified=True,
                    blast_radius_scope="PRODUCTION_DEPLOYMENT",
                ),
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.BAD_DEPLOYMENT,
            expected_validation_statuses=(ValidationStatus.CONFIRMED,),
            expected_policy_decisions=(RiskDecision.HUMAN_APPROVAL_REQUIRED,),
        ),
        DemoScenario(
            scenario_id="healthy",
            title="Healthy Infrastructure (Enterprise Search API)",
            description="Simulated healthy service with normal CPU, passing health probes, and zero errors.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-healthy-012",
                service_id="svc-enterprise-search",
                service_name="Enterprise Search API",
                service_domain="search",
                service_criticality=ServiceCriticality.HIGH,
                resource_id="ecs-sim-search-01",
                resource_type=ResourceType.ECS_TASK,
                provider=InfrastructureProvider.AWS,
                environment=EnvironmentType.PRODUCTION,
                resource_status=ResourceStatus.RUNNING,
                resource_status_evidence_id="ev-hlth-status",
                metrics=[
                    MetricObservation(
                        evidence_id="ev-hlth-m1",
                        name="cpu_utilization",
                        value=24.5,
                        unit="percent",
                        threshold=85.0,
                    ),
                    MetricObservation(
                        evidence_id="ev-hlth-m2",
                        name="disk_usage_percent",
                        value=41.0,
                        unit="percent",
                        threshold=90.0,
                    ),
                ],
                health_checks=[
                    HealthCheckObservation(
                        evidence_id="ev-hlth-h1",
                        name="search-readyz",
                        status=HealthCheckStatus.PASS,
                        http_status=200,
                        latency_ms=34.0,
                        message="Healthy",
                    )
                ],
                simulated=True,
            ),
            expected_incident_detected=False,
            expected_incident_type=IncidentType.HEALTHY,
            expected_validation_statuses=(),
            expected_policy_decisions=(RiskDecision.DIAGNOSTIC_ONLY,),
        ),
        DemoScenario(
            scenario_id="insufficient_evidence",
            title="Insufficient Evidence (Webhook Relay Service)",
            description="Simulated intermittent 503 with missing logs, missing CPU metrics, and no historical baseline.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-insuff-013",
                service_id="svc-webhook-relay",
                service_name="Webhook Relay Service",
                service_domain="integrations",
                service_criticality=ServiceCriticality.HIGH,
                resource_id="ctr-sim-webhook-01",
                resource_type=ResourceType.DOCKER_CONTAINER,
                provider=InfrastructureProvider.DOCKER,
                environment=EnvironmentType.PRODUCTION,
                resource_status=ResourceStatus.UNKNOWN,
                resource_status_evidence_id="ev-ins-status",
                metrics=[
                    MetricObservation(
                        evidence_id="ev-ins-m1",
                        name="cpu_utilization",
                        value=None,
                        unit="percent",
                        availability=MetricAvailability.MISSING,
                    )
                ],
                logs=[
                    LogObservation(
                        evidence_id="ev-ins-l1",
                        level="INFO",
                        source="log-collector",
                        message="Application logs unavailable due to log shipper timeout.",
                        available=False,
                    )
                ],
                health_checks=[
                    HealthCheckObservation(
                        evidence_id="ev-ins-h1",
                        name="webhook-probe",
                        status=HealthCheckStatus.DEGRADED,
                        http_status=503,
                        message="Single transient 503 observed",
                    )
                ],
                historical_data_available=False,
                unavailable_signals=[
                    "Application logs unavailable",
                    "CPU utilization metric missing",
                    "Historical baseline unavailable",
                ],
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.UNKNOWN_INCIDENT,
            expected_validation_statuses=(ValidationStatus.INSUFFICIENT_EVIDENCE,),
            expected_policy_decisions=(RiskDecision.DIAGNOSTIC_ONLY,),
            expected_incident_confirmed=False,
            expected_remediation_justified=False,
        ),
        DemoScenario(
            scenario_id="contradictory_evidence",
            title="Contradictory Evidence (Inventory Reservation Service)",
            description="Simulated conflicting health probes and healthy DB status contradicting DB failure log.",
            telemetry=NormalizedTelemetry(
                telemetry_id="tel-sim-contra-014",
                service_id="svc-inventory-reserve",
                service_name="Inventory Reservation Service",
                service_domain="supply-chain",
                service_criticality=ServiceCriticality.HIGH,
                resource_id="svc-sim-inventory-01",
                resource_type=ResourceType.SERVICE,
                provider=InfrastructureProvider.KUBERNETES,
                environment=EnvironmentType.PRODUCTION,
                resource_status=ResourceStatus.RUNNING,
                resource_status_evidence_id="ev-con-status",
                health_checks=[
                    HealthCheckObservation(
                        evidence_id="ev-con-h1",
                        name="internal-readyz",
                        status=HealthCheckStatus.PASS,
                        http_status=200,
                        latency_ms=18.0,
                        message="Internal readiness probe PASS",
                    ),
                    HealthCheckObservation(
                        evidence_id="ev-con-h2",
                        name="external-ingress-probe",
                        status=HealthCheckStatus.FAIL,
                        http_status=503,
                        message="External ingress returned 503",
                    ),
                ],
                dependencies=[
                    DependencyReference(
                        evidence_id="ev-con-d1",
                        source_id="svc-inventory-reserve",
                        source_type=ResourceType.SERVICE,
                        relationship=RelationshipType.CONNECTS_TO,
                        target_id="pg-sim-inventory-db",
                        target_type=ResourceType.DATABASE,
                        target_status=ResourceStatus.HEALTHY,
                    )
                ],
                unavailable_signals=["Ingress proxy access logs unavailable"],
                simulated=True,
            ),
            expected_incident_detected=True,
            expected_incident_type=IncidentType.HTTP_SERVICE_UNAVAILABLE,
            expected_validation_statuses=(ValidationStatus.INSUFFICIENT_EVIDENCE, ValidationStatus.PROBABLE),
            expected_policy_decisions=(RiskDecision.DIAGNOSTIC_ONLY, RiskDecision.HUMAN_APPROVAL_REQUIRED),
        ),
    ]
    return {s.scenario_id: s for s in scenarios}


DEMO_SCENARIOS: dict[str, DemoScenario] = build_demo_scenarios()
