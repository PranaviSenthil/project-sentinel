import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Search } from "lucide-react";
import { IncidentInvestigationPanel } from "@/components/IncidentInvestigationPanel";
import { PolicyBadge, SeverityBadge, ValidationBadge } from "@/components/StatusBadge";
import { apiFetch } from "@/lib/api";
import type { IncidentDetail, IncidentSummary } from "@/types/sentinel";

export function IncidentsPage() {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [sourceFilter, setSourceFilter] = useState<"ALL" | "LIVE" | "CONTROLLED_TEST" | "SIMULATED">("ALL");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string | null>(null);
  const [actionLoading, setActionLoading] = useState(false);

  const { data: incidents = [] } = useQuery({
    queryKey: ["incidents"],
    queryFn: () => apiFetch<IncidentSummary[]>("/api/v1/incidents?limit=100"),
    refetchInterval: 10000,
  });

  const filtered = useMemo(() => {
    return incidents.filter((i) => {
      if (sourceFilter === "LIVE" && (i.simulated_telemetry || i.is_controlled_test)) return false;
      if (sourceFilter === "CONTROLLED_TEST" && !i.is_controlled_test) return false;
      if (sourceFilter === "SIMULATED" && !i.simulated_telemetry) return false;
      if (severityFilter !== "ALL" && i.severity !== severityFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          i.incident_id.toLowerCase().includes(q) ||
          i.service_name.toLowerCase().includes(q) ||
          i.incident_type.toLowerCase().includes(q) ||
          i.resource_id.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [incidents, severityFilter, sourceFilter, search]);

  const activeId = selectedId || filtered[0]?.incident_id || null;

  const { data: detail = null } = useQuery({
    queryKey: ["incident-detail", activeId],
    queryFn: () => apiFetch<IncidentDetail>(`/api/v1/incidents/${activeId}`),
    enabled: Boolean(activeId),
  });

  const acknowledge = async (incidentId: string) => {
    await apiFetch(`/api/v1/incidents/${incidentId}/acknowledge`, {
      method: "POST",
      body: JSON.stringify({ note: "Acknowledged by operator" }),
    });
    setStatusNote(`Incident ${incidentId} acknowledged.`);
    await queryClient.invalidateQueries({ queryKey: ["incidents"] });
  };

  const resolveIncident = async (incidentId: string) => {
    await apiFetch(`/api/v1/incidents/${incidentId}/lifecycle`, {
      method: "PATCH",
      body: JSON.stringify({ lifecycle_status: "RESOLVED", resolution_summary: "Resolved by operator" }),
    });
    setStatusNote(`Incident ${incidentId} marked RESOLVED.`);
    await queryClient.invalidateQueries({ queryKey: ["incidents"] });
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-slate-900">Incident Command Center</h1>
          <p className="text-xs text-slate-700">
            Search, filter, investigate, acknowledge, and resolve persisted incidents.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <div className="relative">
            <Search className="h-4 w-4 text-slate-600 absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search incidents..."
              className="sentinel-input pl-9 w-56"
            />
          </div>
          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value as "ALL" | "LIVE" | "CONTROLLED_TEST" | "SIMULATED")}
            className="sentinel-input w-44"
          >
            <option value="ALL">All Origins</option>
            <option value="LIVE">Live Monitoring Only</option>
            <option value="CONTROLLED_TEST">Controlled Tests Only</option>
            <option value="SIMULATED">Demo Lab Only</option>
          </select>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="sentinel-input w-40"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>
        </div>
      </div>

      {statusNote && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2 text-xs font-medium text-emerald-800">
          {statusNote}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-5 sentinel-card divide-y divide-slate-100 max-h-[680px] overflow-y-auto">
          {filtered.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-700">No matching incidents found.</div>
          ) : (
            filtered.map((inc) => (
              <div
                key={inc.incident_id}
                onClick={() => setSelectedId(inc.incident_id)}
                className={`p-3.5 cursor-pointer transition-colors ${
                  activeId === inc.incident_id ? "bg-sky-50/70" : "hover:bg-slate-50"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-mono text-slate-700">{inc.incident_id}</span>
                  <SeverityBadge severity={inc.severity} />
                </div>
                <div className="text-sm font-semibold text-slate-900 mt-1">{inc.service_name}</div>
                <div className="text-xs text-slate-700 mt-0.5">{inc.incident_type}</div>
                <div className="flex flex-wrap items-center gap-2 mt-2">
                  {inc.lifecycle_status && (
                    <span className={`rounded px-1.5 py-0.5 text-[10px] font-semibold border ${
                      inc.lifecycle_status === "RESOLVED"
                        ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                        : "bg-sky-50 text-sky-700 border-sky-200"
                    }`}>
                      {inc.lifecycle_status}
                    </span>
                  )}
                  {inc.simulated_telemetry && (
                    <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold bg-violet-50 text-violet-700 border border-violet-200">
                      SIMULATED
                    </span>
                  )}
                  {inc.is_controlled_test && (
                    <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold bg-amber-50 text-amber-800 border border-amber-200">
                      CONTROLLED TEST
                    </span>
                  )}
                  {inc.validation_status && <ValidationBadge status={inc.validation_status} />}
                  <PolicyBadge decision={inc.overall_risk_decision} />
                </div>
              </div>
            ))
          )}
        </div>

        <div className="lg:col-span-7 space-y-3">
          {detail && (
            <div className="flex flex-wrap gap-2 justify-end">
              <button
                type="button"
                onClick={() => void acknowledge(detail.incident_id)}
                className="sentinel-btn-secondary text-xs"
              >
                Acknowledge
              </button>
              <button
                type="button"
                onClick={() => void resolveIncident(detail.incident_id)}
                className="sentinel-btn-primary text-xs"
              >
                <Check className="h-3.5 w-3.5" /> Mark Resolved
              </button>
            </div>
          )}
          <IncidentInvestigationPanel
            incident={detail}
            actionLoading={actionLoading}
            onAiResolve={async (inc) => {
              setActionLoading(true);
              try {
                const res = await apiFetch<{
                  incident_status: string;
                  recovery_execution?: { action_id: string; status: string };
                  verification_result?: { status: string; consecutive_passes: number; required_passes: number };
                  shopflow_recovery_proof?: { recovered_payment_id?: string; payment_status?: string };
                }>(`/api/v1/incidents/${inc.incident_id}/start-automation`, { method: "POST" });
                const proof = res.shopflow_recovery_proof
                  ? ` • SHOPFLOW Payment ${res.shopflow_recovery_proof.recovered_payment_id} (${res.shopflow_recovery_proof.payment_status})`
                  : "";
                setStatusNote(
                  `Automation ${res.incident_status}: ${res.recovery_execution?.status} • Verification ${res.verification_result?.status} (${res.verification_result?.consecutive_passes}/${res.verification_result?.required_passes})${proof}`
                );
                await Promise.all([
                  queryClient.invalidateQueries({ queryKey: ["incidents"] }),
                  queryClient.invalidateQueries({ queryKey: ["incident-detail", inc.incident_id] }),
                  queryClient.invalidateQueries({ queryKey: ["analytics-overview"] }),
                  queryClient.invalidateQueries({ queryKey: ["trigger-runs"] }),
                  queryClient.invalidateQueries({ queryKey: ["executions"] }),
                  queryClient.invalidateQueries({ queryKey: ["verifications"] }),
                  queryClient.invalidateQueries({ queryKey: ["audit-logs"] }),
                  queryClient.invalidateQueries({ queryKey: ["learning-metrics"] }),
                ]);
              } catch (err) {
                setStatusNote(err instanceof Error ? err.message : "Start Automation blocked or failed.");
              } finally {
                setActionLoading(false);
              }
            }}
            onDryRun={async (inc, actionId, proposalId, target) => {
              await apiFetch("/api/v1/recovery/execute", {
                method: "POST",
                body: JSON.stringify({
                  incident_id: inc.incident_id,
                  proposal_id: proposalId,
                  action_id: actionId,
                  target_resource_id: target,
                  mode: "DRY_RUN",
                }),
              });
              setStatusNote(`Dry-Run executed for ${actionId}.`);
            }}
            onRequestApproval={async (incidentId) => {
              await apiFetch(`/api/v1/approvals/request/${incidentId}`, { method: "POST" });
              setStatusNote("Approval request submitted.");
            }}
          />
        </div>
      </div>
    </div>
  );
}
