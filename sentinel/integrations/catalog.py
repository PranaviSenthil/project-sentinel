"""Complete 22-category Universal Integration Catalog with honest capability disclosures."""

from __future__ import annotations

from dataclasses import dataclass

from sentinel.schemas.platform import IntegrationCapabilityState


@dataclass(frozen=True)
class IntegrationCatalogEntry:
    provider_key: str
    display_name: str
    category: str
    category_number: int
    description: str
    capability_state: IntegrationCapabilityState
    implemented: bool
    capabilities: tuple[str, ...]
    required_config_fields: tuple[str, ...]
    supported_actions: tuple[str, ...] = ()


INTEGRATION_CATALOG: list[IntegrationCatalogEntry] = [
    # 1. Cloud infrastructure
    IntegrationCatalogEntry(
        provider_key="aws_ec2",
        display_name="AWS EC2 & CloudWatch",
        category="Cloud infrastructure",
        category_number=1,
        description="EC2 discovery, status checks, CloudWatch metrics/logs, Systems Manager & cross-account STS AssumeRole.",
        capability_state=IntegrationCapabilityState.MONITORING_AND_RECOVERY,
        implemented=True,
        capabilities=("Discovery", "Metrics", "CloudWatch Logs", "Status Checks", "Cross-Account AssumeRole", "Gated Recovery"),
        required_config_fields=("region",),
        supported_actions=("SCALE_EC2_AUTOSCALING", "REBOOT_EC2_INSTANCE", "COLLECT_DIAGNOSTICS"),
    ),
    # 2. Local computers and servers
    IntegrationCatalogEntry(
        provider_key="linux_host_psutil",
        display_name="Host & OS Telemetry (psutil)",
        category="Local computers and servers",
        category_number=2,
        description="Real-time host CPU, memory, disk utilization, network I/O, and worker process monitoring.",
        capability_state=IntegrationCapabilityState.MONITORING_ONLY,
        implemented=True,
        capabilities=("CPU", "Memory", "Disk", "Network", "Process Checks"),
        required_config_fields=(),
        supported_actions=("COLLECT_DIAGNOSTICS", "INSPECT_METRICS"),
    ),
    # 3. Containers and orchestration
    IntegrationCatalogEntry(
        provider_key="docker",
        display_name="Docker Engine",
        category="Containers and orchestration",
        category_number=3,
        description="Container discovery, exited/crash detection, container logs, stats, and authorized container restart.",
        capability_state=IntegrationCapabilityState.MONITORING_AND_RECOVERY,
        implemented=True,
        capabilities=("Containers", "Stats", "Logs", "Authorized Restart"),
        required_config_fields=(),
        supported_actions=("RESTART_DOCKER_CONTAINER", "COLLECT_LOGS"),
    ),
    IntegrationCatalogEntry(
        provider_key="kubernetes",
        display_name="Kubernetes Cluster",
        category="Containers and orchestration",
        category_number=3,
        description="Pod CrashLoopBackOff detection, events, readiness probes, and workload reconciliation.",
        capability_state=IntegrationCapabilityState.MONITORING_ONLY,
        implemented=True,
        capabilities=("Pod Status", "Events", "Readiness"),
        required_config_fields=("api_server_url",),
        supported_actions=("RESTART_KUBERNETES_POD", "COLLECT_LOGS"),
    ),
    IntegrationCatalogEntry(
        provider_key="aws_ecs",
        display_name="AWS ECS",
        category="Containers and orchestration",
        category_number=3,
        description="ECS cluster/service discovery, task health, CloudWatch CPU metrics, and bounded scaling.",
        capability_state=IntegrationCapabilityState.MONITORING_AND_RECOVERY,
        implemented=True,
        capabilities=("Service Discovery", "Task Health", "CPU Metrics", "Bounded Scaling"),
        required_config_fields=("region", "cluster"),
        supported_actions=("SCALE_ECS_SERVICE", "COLLECT_DIAGNOSTICS"),
    ),
    # 4. Databases and caches
    IntegrationCatalogEntry(
        provider_key="postgresql",
        display_name="PostgreSQL",
        category="Databases and caches",
        category_number=4,
        description="Read-only connection pool saturation, active locks, pg_stat_activity, and health probe latency.",
        capability_state=IntegrationCapabilityState.MONITORING_ONLY,
        implemented=True,
        capabilities=("Connection Pool %", "Locks", "Latency Probe"),
        required_config_fields=("dsn",),
        supported_actions=("COLLECT_DIAGNOSTICS", "DRAIN_AND_RECYCLE_DB_POOL"),
    ),
    # 5. Websites and web applications
    IntegrationCatalogEntry(
        provider_key="http_endpoint",
        display_name="HTTP / HTTPS Web Apps",
        category="Websites and web applications",
        category_number=5,
        description="Continuous HTTP health endpoint probing, 5xx detection, response latency, and recovery verification.",
        capability_state=IntegrationCapabilityState.MONITORING_ONLY,
        implemented=True,
        capabilities=("HTTP Health", "Status Codes", "Latency", "SSRF Guard"),
        required_config_fields=("health_url",),
        supported_actions=("COLLECT_DIAGNOSTICS",),
    ),
    # 6. APIs and microservices
    IntegrationCatalogEntry(
        provider_key="prometheus",
        display_name="Prometheus",
        category="APIs and microservices",
        category_number=6,
        description="PromQL instant query ingestion for microservice RED metrics (Rate, Errors, Duration).",
        capability_state=IntegrationCapabilityState.MONITORING_ONLY,
        implemented=True,
        capabilities=("PromQL Queries", "Metrics", "Target Health"),
        required_config_fields=("base_url",),
        supported_actions=("INSPECT_METRICS",),
    ),
    # 7-22 Extensible Integration Categories (explicitly labeled PLANNED until configured/implemented)
    IntegrationCatalogEntry("github_actions", "GitHub Actions & CI/CD", "DevOps and CI/CD", 7, "Deployment events, release correlation, and rollback triggers.", IntegrationCapabilityState.PLANNED, False, ("Deployment Webhooks",), ("repo",)),
    IntegrationCatalogEntry("vpc_network", "AWS VPC & Load Balancers", "Network infrastructure", 8, "ALB target health, 5xx spikes, and security group diagnostics.", IntegrationCapabilityState.PLANNED, False, ("ALB Target Health",), ("region",)),
    IntegrationCatalogEntry("adaption_ai_obs", "Adaption AI Model Observability", "AI/ML systems", 9, "Hosted model inference latency, token usage, and structured validation telemetry.", IntegrationCapabilityState.CONNECTED_AND_VERIFIED, True, ("Latency", "Token Usage", "Schema Validity"), ()),
    IntegrationCatalogEntry("iot_mqtt", "IoT & Edge Telemetry", "IoT and edge computing", 10, "Edge device heartbeats and MQTT broker backlog telemetry.", IntegrationCapabilityState.PLANNED, False, ("Device Heartbeats",), ("broker_url",)),
    IntegrationCatalogEntry("cloudtrail_sec", "AWS CloudTrail & GuardDuty", "Cybersecurity systems", 11, "Security audit correlation and unauthorized change detection.", IntegrationCapabilityState.PLANNED, False, ("Audit Events",), ("region",)),
    IntegrationCatalogEntry("background_workers", "Background Job Workers", "Background jobs", 12, "Worker heartbeat and supervisor process monitoring.", IntegrationCapabilityState.MONITORING_AND_RECOVERY, True, ("Heartbeat", "Process Restart"), ("worker_name",), ("RESTART_BACKGROUND_WORKER",)),
    IntegrationCatalogEntry("saas_webhooks", "SaaS & Enterprise Webhooks", "SaaS and enterprise applications", 13, "Outbound webhook health and enterprise SaaS connector status.", IntegrationCapabilityState.PLANNED, False, ("Webhook Delivery",), ("endpoint_url",)),
    IntegrationCatalogEntry("ebs_efs_storage", "Storage & File Systems", "Storage and file systems", 14, "Volume capacity tracking and safe temp/log rotation checks.", IntegrationCapabilityState.MONITORING_ONLY, True, ("Disk %", "Inode Usage"), (), ("CLEAR_DISK_TEMP_FILES",)),
    IntegrationCatalogEntry("cloudfront_cdn", "CloudFront & Edge CDN", "CDN and edge delivery", 15, "Edge cache hit ratios and origin 5xx error tracking.", IntegrationCapabilityState.PLANNED, False, ("Origin Errors",), ("distribution_id",)),
    IntegrationCatalogEntry("aws_sqs", "AWS SQS & Message Queues", "Messaging and event streaming", 16, "Queue depth, oldest message age, and dead-letter queue monitoring.", IntegrationCapabilityState.MONITORING_AND_RECOVERY, True, ("Queue Depth", "Message Age", "Consumer Scaling"), ("region", "queue_url"), ("SCALE_QUEUE_CONSUMERS",)),
    IntegrationCatalogEntry("mobile_api_gw", "Mobile Backend API Gateway", "Mobile backend services", 17, "API Gateway 5xx rates and mobile endpoint p95 latency.", IntegrationCapabilityState.PLANNED, False, ("Gateway Latency",), ("region",)),
    IntegrationCatalogEntry("aws_backup_dr", "AWS Backup & DR Vaults", "Backup and disaster recovery", 18, "Backup job completion and snapshot freshness checks.", IntegrationCapabilityState.PLANNED, False, ("Backup Status",), ("region",)),
    IntegrationCatalogEntry("bare_metal_snmp", "Hardware & IPMI/SNMP", "Hardware infrastructure", 19, "Physical host thermal, power, and NIC link diagnostics.", IntegrationCapabilityState.PLANNED, False, ("Hardware Sensors",), ("host",)),
    IntegrationCatalogEntry("analytics_warehouse", "Data Engineering Pipelines", "Data engineering and analytics", 20, "ETL/ELT job latency and warehouse storage pressure.", IntegrationCapabilityState.PLANNED, False, ("Pipeline Lag",), ("workspace_url",)),
    IntegrationCatalogEntry("iam_sso", "Identity & Access (IAM / Supabase Auth)", "Identity and access management", 21, "Auth token verification health and RBAC audit telemetry.", IntegrationCapabilityState.CONNECTED_AND_VERIFIED, True, ("JWT Verification", "RBAC Audit"), ()),
    IntegrationCatalogEntry("payments_gateway", "Payments & Webhook Monitors", "Payments and financial infrastructure", 22, "Synthetic non-transactional health checks for external payment APIs.", IntegrationCapabilityState.PLANNED, False, ("Synthetic Health",), ("health_url",)),
]

CATALOG_BY_KEY: dict[str, IntegrationCatalogEntry] = {
    entry.provider_key: entry for entry in INTEGRATION_CATALOG
}
