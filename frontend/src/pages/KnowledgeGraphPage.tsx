import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Background,
  Controls,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { GitBranch, Plus } from "lucide-react";
import { apiFetch } from "@/lib/api";

interface GraphNodeRow {
  id: string;
  label: string;
  node_type: string;
  environment?: string;
  health_status?: string;
}

interface GraphEdgeRow {
  id: string;
  source_node_id: string;
  source_type: string;
  relationship_type: string;
  target_node_id: string;
  target_type: string;
  provenance: string;
}

export function KnowledgeGraphPage() {
  const queryClient = useQueryClient();
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [selectedNode, setSelectedNode] = useState<GraphNodeRow | null>(null);
  const [sourceId, setSourceId] = useState("");
  const [targetId, setTargetId] = useState("");
  const [relType, setRelType] = useState("DEPENDS_ON");

  const { data } = useQuery({
    queryKey: ["workspace-graph"],
    queryFn: () => apiFetch<{ nodes: GraphNodeRow[]; edges: GraphEdgeRow[] }>("/api/v1/graph"),
  });

  const filteredNodes = useMemo(() => {
    const raw = data?.nodes || [];
    if (typeFilter === "ALL") return raw;
    return raw.filter((n) => n.node_type === typeFilter);
  }, [data, typeFilter]);

  const rfNodes: Node[] = useMemo(() => {
    return filteredNodes.map((n, idx) => {
      const col = idx % 3;
      const row = Math.floor(idx / 3);
      const isBad = ["UNHEALTHY", "EXITED", "STOPPED", "CRITICAL"].includes(n.health_status || "");
      const isOk = ["RUNNING", "HEALTHY"].includes(n.health_status || "");
      return {
        id: n.id,
        position: { x: 80 + col * 260, y: 60 + row * 140 },
        data: {
          label: `${n.label}\n(${n.node_type} • ${n.health_status || "UNKNOWN"})`,
        },
        style: {
          background: isBad ? "#FEF2F2" : isOk ? "#ECFDF5" : "#FFFFFF",
          border: `1.5px solid ${isBad ? "#F87171" : isOk ? "#34D399" : "#CBD5E1"}`,
          borderRadius: 12,
          padding: 10,
          fontSize: 12,
          color: "#0F172A",
          width: 210,
        },
      };
    });
  }, [filteredNodes]);

  const rfEdges: Edge[] = useMemo(() => {
    const nodeIds = new Set(filteredNodes.map((n) => n.id));
    return (data?.edges || [])
      .filter((e) => nodeIds.has(e.source_node_id) && nodeIds.has(e.target_node_id))
      .map((e) => ({
        id: e.id,
        source: e.source_node_id,
        target: e.target_node_id,
        label: `${e.relationship_type} (${e.provenance})`,
        animated: e.provenance === "VERIFIED",
        style: { stroke: e.provenance === "INFERRED" ? "#94A3B8" : "#0284C7" },
      }));
  }, [data, filteredNodes]);

  const handleAddEdge = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sourceId.trim() || !targetId.trim()) return;
    await apiFetch("/api/v1/graph/edges", {
      method: "POST",
      body: JSON.stringify({
        source_node_id: sourceId.trim(),
        source_type: "SERVICE",
        relationship_type: relType,
        target_node_id: targetId.trim(),
        target_type: "INFRASTRUCTURE_RESOURCE",
        provenance: "MANUAL",
      }),
    });
    setSourceId("");
    setTargetId("");
    await queryClient.invalidateQueries({ queryKey: ["workspace-graph"] });
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-slate-900">Cloud Knowledge Graph</h1>
          <p className="text-xs text-slate-700">
            Verified, manual, and inferred infrastructure dependency topology for blast-radius analysis.
          </p>
        </div>

        <select
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          className="sentinel-input w-52"
        >
          <option value="ALL">All Resource Types</option>
          <option value="APPLICATION">Applications</option>
          <option value="AWS_ACCOUNT">AWS Accounts</option>
          <option value="AWS_REGION">AWS Regions</option>
          <option value="EC2_INSTANCE">EC2 Instances</option>
          <option value="OPERATING_SYSTEM">Operating Systems</option>
          <option value="SSM_MANAGED_INSTANCE">SSM Managed Instances</option>
          <option value="HOST_DISK">EBS / Storage Volumes</option>
          <option value="DOCKER_ENGINE">Docker Engines</option>
          <option value="DOCKER_CONTAINER">Docker Containers</option>
          <option value="DATABASE">Databases</option>
          <option value="HTTP_ENDPOINT">HTTP Endpoints</option>
        </select>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-9 sentinel-card h-[520px] overflow-hidden">
          {rfNodes.length === 0 ? (
            <div className="h-full flex items-center justify-center text-xs text-slate-700 p-6 text-center">
              Register an application, discover resources, or add a dependency edge to populate the workspace knowledge graph.
            </div>
          ) : (
            <ReactFlow
              nodes={rfNodes}
              edges={rfEdges}
              fitView
              onNodeClick={(_ev, node) => {
                const match = filteredNodes.find((n) => n.id === node.id) || null;
                setSelectedNode(match);
              }}
            >
              <Background color="#E2E8F0" gap={16} />
              <MiniMap />
              <Controls />
            </ReactFlow>
          )}
        </div>

        <div className="lg:col-span-3 space-y-4">
          <div className="sentinel-card p-4 space-y-2">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-700">
              Selected Node
            </div>
            {selectedNode ? (
              <div className="text-xs space-y-1">
                <div className="font-bold text-slate-900">{selectedNode.label}</div>
                <div className="font-mono text-slate-700">{selectedNode.id}</div>
                <div>Type: {selectedNode.node_type}</div>
                <div>Health: {selectedNode.health_status}</div>
                <div>Environment: {selectedNode.environment || "—"}</div>
              </div>
            ) : (
              <p className="text-xs text-slate-700">Click any node in the graph to inspect details.</p>
            )}
          </div>

          <form onSubmit={handleAddEdge} className="sentinel-card p-4 space-y-2.5">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-800">
              <GitBranch className="h-3.5 w-3.5 text-sky-600" /> Add Dependency Edge
            </div>
            <input
              type="text"
              value={sourceId}
              onChange={(e) => setSourceId(e.target.value)}
              placeholder="Source node ID"
              className="sentinel-input text-xs"
            />
            <select
              value={relType}
              onChange={(e) => setRelType(e.target.value)}
              className="sentinel-input text-xs"
            >
              <option value="DEPENDS_ON">DEPENDS_ON</option>
              <option value="RUNS_ON">RUNS_ON</option>
              <option value="CONNECTS_TO">CONNECTS_TO</option>
              <option value="HOSTS">HOSTS</option>
              <option value="CONSUMES_FROM">CONSUMES_FROM</option>
            </select>
            <input
              type="text"
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              placeholder="Target node ID"
              className="sentinel-input text-xs"
            />
            <button type="submit" className="sentinel-btn-primary w-full text-xs">
              <Plus className="h-3.5 w-3.5" /> Add Verified/Manual Edge
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
