"""Tests for universal telemetry contract and MetricAvailability semantics."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sentinel.schemas.taxonomy import (
    InfrastructureProvider,
    MetricAvailability,
    ResourceStatus,
    ResourceType,
)
from sentinel.schemas.telemetry import (
    MetricObservation,
    NormalizedTelemetry,
    TelemetryAdapter,
)


def test_metric_distinguishes_zero_from_missing():
    zero_metric = MetricObservation(
        evidence_id="ev-m-zero",
        name="queue_depth",
        value=0.0,
        unit="messages",
        availability=MetricAvailability.PRESENT,
    )
    missing_metric = MetricObservation(
        evidence_id="ev-m-miss",
        name="cpu_utilization",
        value=None,
        unit="percent",
        availability=MetricAvailability.MISSING,
    )
    assert zero_metric.value == 0.0
    assert missing_metric.value is None

    with pytest.raises(ValidationError):
        MetricObservation(
            evidence_id="ev-bad-1",
            name="cpu_utilization",
            value=None,
            unit="percent",
            availability=MetricAvailability.PRESENT,
        )

    with pytest.raises(ValidationError):
        MetricObservation(
            evidence_id="ev-bad-2",
            name="cpu_utilization",
            value=10.0,
            unit="percent",
            availability=MetricAvailability.MISSING,
        )


def test_normalized_telemetry_forbids_extra_fields_and_indexes_evidence():
    telemetry = NormalizedTelemetry(
        telemetry_id="tel-1",
        service_id="svc-1",
        service_name="Payment API",
        resource_id="res-1",
        resource_type=ResourceType.DOCKER_CONTAINER,
        provider=InfrastructureProvider.DOCKER,
        resource_status=ResourceStatus.RUNNING,
        resource_status_evidence_id="ev-status",
        metrics=[
            MetricObservation(
                evidence_id="ev-cpu",
                name="cpu_utilization",
                value=12.5,
                unit="percent",
            )
        ],
    )
    index = telemetry.collect_evidence_index()
    assert "ev-status" in index
    assert "ev-cpu" in index
    assert telemetry.valid_evidence_ids() == {"ev-status", "ev-cpu"}

    with pytest.raises(ValidationError):
        NormalizedTelemetry(
            telemetry_id="tel-2",
            service_id="svc-1",
            service_name="Payment API",
            resource_id="res-1",
            resource_type=ResourceType.DOCKER_CONTAINER,
            unexpected_field="should_fail",  # type: ignore[call-arg]
        )


def test_telemetry_adapter_interface_is_extensible():
    class DummyAdapter(TelemetryAdapter):
        @property
        def provider_name(self) -> InfrastructureProvider:
            return InfrastructureProvider.OTHER

        def normalize(self, raw_payload: dict) -> NormalizedTelemetry:
            return NormalizedTelemetry(
                telemetry_id=raw_payload["id"],
                service_id=raw_payload["svc"],
                service_name=raw_payload["svc"],
                resource_id=raw_payload["res"],
                resource_type=ResourceType.SERVICE,
            )

    adapter = DummyAdapter()
    normalized = adapter.normalize({"id": "t1", "svc": "s1", "res": "r1"})
    assert normalized.service_id == "s1"
