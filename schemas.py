from pydantic import BaseModel, ConfigDict, Field
from typing import Literal


class IncidentAnalysis(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        strict=True
    )

    service: str = Field(min_length=1)

    incident_detected: bool

    incident_type: Literal[
        "CONTAINER_STOPPED",
        "SERVICE_UNAVAILABLE",
        "HIGH_CPU",
        "HIGH_MEMORY",
        "DISK_FULL",
        "DATABASE_FAILURE",
        "WORKER_STOPPED",
        "QUEUE_BACKLOG",
        "DEPLOYMENT_FAILURE",
        "UNKNOWN"
    ]

    severity: Literal[
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL"
    ]

    confirmed_facts: list[str]

    probable_root_cause: str

    root_cause_confirmed: bool

    missing_evidence: list[str]

    recommended_action: str

    verification_steps: list[str]
