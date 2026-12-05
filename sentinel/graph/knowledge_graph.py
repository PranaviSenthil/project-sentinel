"""Lightweight in-memory dependency knowledge graph for infrastructure context."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sentinel.schemas.taxonomy import RelationshipType, ResourceStatus, ResourceType
from sentinel.schemas.telemetry import NormalizedTelemetry


@dataclass(frozen=True)
class GraphNode:
    """Entity node in the SENTINEL dependency graph."""

    node_id: str
    node_type: ResourceType
    status: ResourceStatus = ResourceStatus.UNKNOWN
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GraphEdge:
    """Directed relationship edge between two infrastructure nodes."""

    source_id: str
    relationship: RelationshipType
    target_id: str
    evidence_id: str
    metadata: dict[str, Any] = field(default_factory=dict)


class KnowledgeGraph:
    """Lightweight Python dependency graph built strictly from supplied telemetry."""

    def __init__(self) -> None:
        self._nodes: dict[str, GraphNode] = {}
        self._edges: list[GraphEdge] = []

    def add_node(self, node: GraphNode) -> None:
        existing = self._nodes.get(node.node_id)
        if existing is None or (
            existing.status == ResourceStatus.UNKNOWN
            and node.status != ResourceStatus.UNKNOWN
        ):
            self._nodes[node.node_id] = node

    def add_edge(self, edge: GraphEdge) -> None:
        if edge not in self._edges:
            self._edges.append(edge)

    @classmethod
    def from_telemetry(cls, telemetry: NormalizedTelemetry) -> "KnowledgeGraph":
        """Build a graph strictly from supplied telemetry nodes and dependencies."""
        graph = cls()
        graph.add_node(
            GraphNode(
                node_id=telemetry.service_id,
                node_type=ResourceType.SERVICE,
                status=telemetry.resource_status,
                metadata={
                    "service_name": telemetry.service_name,
                    "domain": telemetry.service_domain,
                    "criticality": telemetry.service_criticality.value,
                    "environment": telemetry.environment.value,
                },
            )
        )
        if telemetry.resource_id != telemetry.service_id:
            graph.add_node(
                GraphNode(
                    node_id=telemetry.resource_id,
                    node_type=telemetry.resource_type,
                    status=telemetry.resource_status,
                    metadata={"provider": telemetry.provider.value},
                )
            )
            graph.add_edge(
                GraphEdge(
                    source_id=telemetry.service_id,
                    relationship=RelationshipType.RUNS_ON,
                    target_id=telemetry.resource_id,
                    evidence_id=telemetry.resource_status_evidence_id,
                )
            )

        for dep in telemetry.dependencies:
            graph.add_node(
                GraphNode(
                    node_id=dep.source_id,
                    node_type=dep.source_type,
                    status=ResourceStatus.UNKNOWN,
                )
            )
            graph.add_node(
                GraphNode(
                    node_id=dep.target_id,
                    node_type=dep.target_type,
                    status=dep.target_status,
                    metadata=dict(dep.metadata),
                )
            )
            graph.add_edge(
                GraphEdge(
                    source_id=dep.source_id,
                    relationship=dep.relationship,
                    target_id=dep.target_id,
                    evidence_id=dep.evidence_id,
                    metadata=dict(dep.metadata),
                )
            )
        return graph

    @property
    def nodes(self) -> dict[str, GraphNode]:
        return dict(self._nodes)

    @property
    def edges(self) -> list[GraphEdge]:
        return list(self._edges)

    def get_downstream(self, node_id: str) -> list[GraphEdge]:
        """Return outgoing dependencies from node_id."""
        return [edge for edge in self._edges if edge.source_id == node_id]

    def get_upstream(self, node_id: str) -> list[GraphEdge]:
        """Return incoming dependencies targeting node_id."""
        return [edge for edge in self._edges if edge.target_id == node_id]

    def get_impacted_subgraph(self, root_id: str) -> dict[str, Any]:
        """Traverse supplied edges (BFS) to identify upstream/downstream neighbors."""
        downstream_nodes: set[str] = set()
        queue = [root_id]
        visited = {root_id}
        while queue:
            current = queue.pop(0)
            for edge in self.get_downstream(current):
                downstream_nodes.add(edge.target_id)
                if edge.target_id not in visited:
                    visited.add(edge.target_id)
                    queue.append(edge.target_id)

        upstream_sources = [edge.source_id for edge in self.get_upstream(root_id)]

        return {
            "root_id": root_id,
            "node_count": len(self._nodes),
            "edge_count": len(self._edges),
            "downstream_dependencies": [
                {
                    "node_id": nid,
                    "type": self._nodes[nid].node_type.value,
                    "status": self._nodes[nid].status.value,
                }
                for nid in sorted(downstream_nodes)
                if nid in self._nodes
            ],
            "upstream_dependents": sorted(set(upstream_sources)),
            "edges": [
                {
                    "source": e.source_id,
                    "relationship": e.relationship.value,
                    "target": e.target_id,
                    "evidence_id": e.evidence_id,
                }
                for e in self._edges
            ],
        }
