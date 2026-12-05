"""Standardized enums and taxonomy definitions for PROJECT SENTINEL."""

from __future__ import annotations

from enum import Enum


class IncidentType(str, Enum):
    """Standardized universal incident classification taxonomy."""

    EC2_HIGH_CPU = "EC2_HIGH_CPU"
    EC2_UNHEALTHY_INSTANCE = "EC2_UNHEALTHY_INSTANCE"
    DOCKER_CONTAINER_STOPPED = "DOCKER_CONTAINER_STOPPED"
    KUBERNETES_POD_CRASH = "KUBERNETES_POD_CRASH"
    ECS_CPU_OVERLOAD = "ECS_CPU_OVERLOAD"
    DATABASE_CONNECTION_EXHAUSTION = "DATABASE_CONNECTION_EXHAUSTION"
    HTTP_SERVICE_UNAVAILABLE = "HTTP_SERVICE_UNAVAILABLE"
    DISK_USAGE_CRITICAL = "DISK_USAGE_CRITICAL"
    BACKGROUND_WORKER_STOPPED = "BACKGROUND_WORKER_STOPPED"
    QUEUE_BACKLOG = "QUEUE_BACKLOG"
    BAD_DEPLOYMENT = "BAD_DEPLOYMENT"
    UNKNOWN_INCIDENT = "UNKNOWN_INCIDENT"
    HEALTHY = "HEALTHY"


class SeverityLevel(str, Enum):
    """Deterministic severity levels."""

    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


class ServiceCriticality(str, Enum):
    """Business/operational criticality of a monitored service."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class InfrastructureProvider(str, Enum):
    """Supported infrastructure provider identifiers."""

    AWS = "AWS"
    DOCKER = "DOCKER"
    KUBERNETES = "KUBERNETES"
    POSTGRESQL = "POSTGRESQL"
    HTTP = "HTTP"
    LINUX_HOST = "LINUX_HOST"
    ON_PREM = "ON_PREM"
    OTHER = "OTHER"
    UNKNOWN = "UNKNOWN"


class ResourceType(str, Enum):
    """Supported infrastructure and application resource types."""

    SERVICE = "SERVICE"
    EC2_INSTANCE = "EC2_INSTANCE"
    DOCKER_CONTAINER = "DOCKER_CONTAINER"
    KUBERNETES_POD = "KUBERNETES_POD"
    ECS_TASK = "ECS_TASK"
    DATABASE = "DATABASE"
    HTTP_ENDPOINT = "HTTP_ENDPOINT"
    HOST_DISK = "HOST_DISK"
    BACKGROUND_WORKER = "BACKGROUND_WORKER"
    MESSAGE_QUEUE = "MESSAGE_QUEUE"
    DEPLOYMENT = "DEPLOYMENT"
    INFRASTRUCTURE_RESOURCE = "INFRASTRUCTURE_RESOURCE"
    UNKNOWN = "UNKNOWN"


class EnvironmentType(str, Enum):
    """Deployment environment classification."""

    PRODUCTION = "PRODUCTION"
    STAGING = "STAGING"
    DEVELOPMENT = "DEVELOPMENT"
    SANDBOX = "SANDBOX"
    UNKNOWN = "UNKNOWN"


class ResourceStatus(str, Enum):
    """Normalized runtime status of a resource."""

    RUNNING = "RUNNING"
    HEALTHY = "HEALTHY"
    STOPPED = "STOPPED"
    EXITED = "EXITED"
    CRASH_LOOP = "CRASH_LOOP"
    UNHEALTHY = "UNHEALTHY"
    DEGRADED = "DEGRADED"
    UNKNOWN = "UNKNOWN"


class MetricAvailability(str, Enum):
    """Distinguishes present numeric metrics (including 0) from missing data."""

    PRESENT = "PRESENT"
    MISSING = "MISSING"


class HealthCheckStatus(str, Enum):
    """Normalized health check outcome."""

    PASS = "PASS"
    FAIL = "FAIL"
    DEGRADED = "DEGRADED"
    UNKNOWN = "UNKNOWN"


class RelationshipType(str, Enum):
    """Knowledge graph dependency edge types."""

    RUNS_ON = "RUNS_ON"
    DEPENDS_ON = "DEPENDS_ON"
    CONNECTS_TO = "CONNECTS_TO"
    CONSUMES_FROM = "CONSUMES_FROM"
    PRODUCES_TO = "PRODUCES_TO"


class ValidationStatus(str, Enum):
    """Validator Agent verdicts."""

    CONFIRMED = "CONFIRMED"
    PROBABLE = "PROBABLE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    REJECTED = "REJECTED"


class ActionId(str, Enum):
    """Standardized, non-arbitrary recovery and diagnostic action identifiers."""

    COLLECT_DIAGNOSTICS = "COLLECT_DIAGNOSTICS"
    COLLECT_LOGS = "COLLECT_LOGS"
    INSPECT_METRICS = "INSPECT_METRICS"
    RESTART_DOCKER_CONTAINER = "RESTART_DOCKER_CONTAINER"
    RESTART_BACKGROUND_WORKER = "RESTART_BACKGROUND_WORKER"
    RESTART_KUBERNETES_POD = "RESTART_KUBERNETES_POD"
    SCALE_ECS_SERVICE = "SCALE_ECS_SERVICE"
    SCALE_EC2_AUTOSCALING = "SCALE_EC2_AUTOSCALING"
    REBOOT_EC2_INSTANCE = "REBOOT_EC2_INSTANCE"
    ROLLBACK_DEPLOYMENT = "ROLLBACK_DEPLOYMENT"
    CLEAR_DISK_TEMP_FILES = "CLEAR_DISK_TEMP_FILES"
    DRAIN_AND_RECYCLE_DB_POOL = "DRAIN_AND_RECYCLE_DB_POOL"
    SCALE_QUEUE_CONSUMERS = "SCALE_QUEUE_CONSUMERS"
    MODIFY_DATABASE_SCHEMA = "MODIFY_DATABASE_SCHEMA"
    DELETE_RESOURCE = "DELETE_RESOURCE"
    ESCALATE_TO_HUMAN = "ESCALATE_TO_HUMAN"
    NO_ACTION = "NO_ACTION"
    UNKNOWN_ACTION = "UNKNOWN_ACTION"


class RiskDecision(str, Enum):
    """Deterministic risk policy classifications."""

    ELIGIBLE_FOR_AUTO_EXECUTION = "ELIGIBLE_FOR_AUTO_EXECUTION"
    HUMAN_APPROVAL_REQUIRED = "HUMAN_APPROVAL_REQUIRED"
    BLOCKED = "BLOCKED"
    DIAGNOSTIC_ONLY = "DIAGNOSTIC_ONLY"


class AgentName(str, Enum):
    """Identifiers for the four pipeline agents."""

    DETECTOR = "detector_agent"
    HYPOTHESIS = "hypothesis_agent"
    VALIDATOR = "validator_agent"
    PLANNER = "planner_agent"


class AgentStatus(str, Enum):
    """Execution status of an individual agent stage."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    SKIPPED = "SKIPPED"


class InferenceMode(str, Enum):
    """Execution mode distinguishing live Adaption inference from offline mock."""

    LIVE_ADAPTION = "live"
    MOCK = "mock"
