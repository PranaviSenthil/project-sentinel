"""Tests for lightweight knowledge graph foundation."""

from __future__ import annotations

from sentinel.graph.knowledge_graph import KnowledgeGraph
from sentinel.schemas.taxonomy import (
    RelationshipType,
    ResourceStatus,
    ResourceType,
)
from sentinel.schemas.telemetry import DependencyReference, NormalizedTelemetry


def test_knowledge_graph_builds_strictly_from_supplied_dependencies():
    telemetry = NormalizedTelemetry(
        telemetry_id="tel-kg-1",
        service_id="svc-orders",
        service_name="Orders API",
        resource_id="ctr-orders-1",
        resource_type=ResourceType.DOCKER_CONTAINER,
        resource_status=ResourceStatus.RUNNING,
        dependencies=[
            DependencyReference(
                evidence_id="ev-dep-1",
                source_id="svc-orders",
                source_type=ResourceType.SERVICE,
                relationship=RelationshipType.CONNECTS_TO,
                target_id="pg-orders",
                target_type=ResourceType.DATABASE,
                target_status=ResourceStatus.HEALTHY,
            ),
            DependencyReference(
                evidence_id="ev-dep-2",
                source_id="svc-orders",
                source_type=ResourceType.SERVICE,
                relationship=RelationshipType.PRODUCES_TO,
                target_id="q-orders",
                target_type=ResourceType.MESSAGE_QUEUE,
                target_status=ResourceStatus.RUNNING,
            ),
            DependencyReference(
                evidence_id="ev-dep-3",
                source_id="wrk-billing",
                source_type=ResourceType.BACKGROUND_WORKER,
                relationship=RelationshipType.CONSUMES_FROM,
                target_id="q-orders",
                target_type=ResourceType.MESSAGE_QUEUE,
                target_status=ResourceStatus.RUNNING,
            ),
            DependencyReference(
                evidence_id="ev-dep-4",
                source_id="svc-checkout",
                source_type=ResourceType.SERVICE,
                relationship=RelationshipType.DEPENDS_ON,
                target_id="svc-orders",
                target_type=ResourceType.SERVICE,
                target_status=ResourceStatus.RUNNING,
            ),
        ],
    )

    graph = KnowledgeGraph.from_telemetry(telemetry)
    subgraph = graph.get_impacted_subgraph("svc-orders")

    assert subgraph["node_count"] == 6
    assert subgraph["edge_count"] == 5  # 1 RUNS_ON + 4 explicit dependencies
    downstream_ids = {d["node_id"] for d in subgraph["downstream_dependencies"]}
    assert downstream_ids == {"ctr-orders-1", "pg-orders", "q-orders"}
    assert subgraph["upstream_dependents"] == ["svc-checkout"]
