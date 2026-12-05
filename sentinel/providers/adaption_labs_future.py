"""Extensible interfaces for future Adaption Labs capabilities (Phase 3+ readiness).

IMPORTANT: These interfaces inspect and map to verified SDK resource namespaces
(`adaption.Adaption.datasets`, `.autoscientist`, `.stacks`, `.training_models`, `.models`)
without launching training jobs, spending credits, or invoking unimplemented endpoints.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional

from sentinel.schemas.incident import IncidentAnalysisResult


@dataclass(frozen=True)
class EvaluationSampleRecord:
    """Reusable incident evaluation record for future dataset generation & benchmarking."""

    scenario_id: str
    incident_id: str
    telemetry_payload: dict[str, Any]
    expected_incident_type: str
    predicted_incident_type: str
    expected_validation_status: str
    actual_validation_status: Optional[str]
    expected_policy_decision: str
    actual_policy_decision: Optional[str]
    model_id: str
    inference_mode: str
    total_tokens: int
    total_latency_ms: float
    passed_expectations: bool
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class AdaptionLabsCapabilityMap:
    """Verified SDK resource namespaces installed in adaption==0.20.0."""

    responses_api: str = "client.responses.create"
    datasets_api: str = "client.datasets (create, augment, adapt, custom_evals, publish)"
    autoscientist_api: str = "client.autoscientist (create, recommend_hyperparams, list_models)"
    stacks_api: str = "client.stacks (create, get, list, update)"
    training_models_api: str = "client.training_models.list"
    models_api: str = "client.models.list"
    phase2_active_features: tuple[str, ...] = ("client.responses.create",)
    phase3_planned_features: tuple[str, ...] = (
        "Incident dataset generation via client.datasets",
        "Historical incident evaluation via client.datasets.custom_evals",
        "Domain-specialized agent fine-tuning via client.autoscientist",
        "Inference stack optimization via client.stacks",
        "Adaptive memory & self-improvement flags (agentic_memory, self_improvement)",
    )


class IncidentDatasetBuilder(ABC):
    """Future interface for converting audited SENTINEL runs into Adaption datasets."""

    @abstractmethod
    def export_evaluation_records(
        self, results: list[IncidentAnalysisResult]
    ) -> list[dict[str, Any]]:
        """Format audited incident analyses into structured training/eval records."""


class ModelBenchmarkEvaluator(ABC):
    """Future interface for comparing base vs Adaption-tuned models on incident evals."""

    @abstractmethod
    def compare_models(
        self, candidate_models: list[str], samples: list[EvaluationSampleRecord]
    ) -> dict[str, Any]:
        """Compare accuracy, evidence grounding, and latency across models."""


class AdaptiveFeedbackLoop(ABC):
    """Future interface for post-incident human feedback and reasoning improvement."""

    @abstractmethod
    def record_operator_feedback(
        self,
        incident_id: str,
        confirmed_root_cause: str,
        approved_action_effective: bool,
        notes: Optional[str] = None,
    ) -> dict[str, Any]:
        """Persist human SRE feedback for future dataset augmentation and evaluation."""
