import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, FlaskConical, RefreshCw, Zap } from "lucide-react";
import { IncidentInvestigationPanel } from "@/components/IncidentInvestigationPanel";
import { IntegrationCenterPanel } from "@/components/IntegrationCenterPanel";
import { OverviewArchitectureHero } from "@/components/OverviewArchitectureHero";
import { apiFetch } from "@/lib/api";
import type { IncidentDetail, IncidentSummary, IntegrationCatalogItem } from "@/types/sentinel";

export function OverviewPage() {
  const queryClient = useQueryClient();
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionLoading, setActionLoading] = useState(false);

  const { data: overview } = useQuery({
    queryKey: ["analytics-overview"],
    queryFn: () =>
      apiFetch<{
        active_incidents: number;
        resources_warning: number;
        resources_critical: number;
        resources_healthy: number;
        resources_total?: number;
        recoveries_total: number;
        recoveries_succeeded: number;
        applications_count: number;
        docker_containers_total?: number;
        docker_containers_healthy?: number;
        ssm_executions_total?: number;
        ssm_executions_succeeded?: number;
        latest_ssm_execution?: {
          status: string;
          ssm_command_id: string | null;
          execution_elapsed_ms: number | null;
          executed_at: string;
        } | null;
      }>("/api/v1/analytics/overview"),
    refetchInterval: 15000,
  });

  const { data: incidents = [] } = useQuery({
    queryKey: ["incidents"],
    queryFn: () => apiFetch<IncidentSummary[]>("/api/v1/incidents?limit=20&include_simulated=false&include_controlled_tests=false"),
    refetchInterval: 10000,
  });

  const activeId = selectedIncidentId || incidents[0]?.incident_id || null;

  const { data: activeIncident = null } = useQuery({
    queryKey: ["incident-detail", activeId],
    queryFn: () => apiFetch<IncidentDetail>(`/api/v1/incidents/${activeId}`),
    enabled: Boolean(activeId),
  });

  const { data: catalog = [] } = useQuery({
    queryKey: ["integration-catalog"],
    queryFn: () => apiFetch<IntegrationCatalogItem[]>("/api/v1/integrations/catalog"),
  });

  const { data: configuredIntegrations = [] } = useQuery({
    queryKey: ["integrations"],
    queryFn: () =>
      apiFetch<Array<{ id: string; provider_key: string; display_name: string; category: string; status: string; capability_state: string }>>(
        "/api/v1/integrations"
      ),
  });

  const { data: sysPers } = useQuery({
    queryKey: ["system-persistence"],
    queryFn: () =>
      apiFetch<{
        persistence: {
          connected: boolean;
          mode: string;
          buffered_pending?: number;
          buffered_telemetry_count?: number;
        };
        ssm_live_recovery_enabled: boolean;
      }>("/api/v1/system/persistence"),
    refetchInterval: 15000,
  });

  const { data: jobs = [] } = useQuery({
    queryKey: ["autonomous-jobs"],
    queryFn: () =>
      apiFetch<
        Array<{
          id: string;
          status: string;
          progress_stage: string;
          progress_detail?: string;
          result?: {
            incident_id?: string;
            policy_decision?: string;
            recovery_status?: string | null;
            verification_status?: string | null;
            detection_latency_ms?: number | null;
            ai_duration_ms?: number | null;
            recovery_duration_ms?: number | null;
            total_resolution_ms?: number | null;
          } | null;
        }>
      >("/api/v1/jobs?limit=5"),
    refetchInterval: (query) =>
      query.state.data?.some((j) => j.status === "RUNNING" || j.status === "QUEUED") ? 2000 : 10000,
  });

  const handleDryRun = async (inc: IncidentDetail, actionId: string, proposalId: string, target: string) => {
    setActionLoading(true);
    setActionMsg(null);
    try {
      const res = await apiFetch<{ status: string; execution_result: { message?: string } }>("/api/v1/recovery/execute", {
        method: "POST",
        body: JSON.stringify({
          incident_id: inc.incident_id,
          proposal_id: proposalId,
          action_id: actionId,
          target_resource_id: target,
          mode: "DRY_RUN",
        }),
      });
      setActionMsg(`Dry Run (${actionId}): ${res.status} — ${res.execution_result?.message || ""}`);
      await queryClient.invalidateQueries({ queryKey: ["analytics-overview"] });
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Dry run failed.");
    } finally {
      setActionLoading(false);
    }
  };

  const handleRequestApproval = async (incidentId: string) => {
    setActionLoading(true);
    setActionMsg(null);
    try {
      await apiFetch(`/api/v1/approvals/request/${incidentId}`, { method: "POST" });
      setActionMsg("Human approval request created in Automation & Approvals queue.");
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Approval request failed.");
    } finally {
      setActionLoading(false);
    }
  };

  const handleAiResolve = async (inc: IncidentDetail) => {
    setActionLoading(true);
    setActionMsg(null);
    try {
      const res = await apiFetch<{
        incident_status: string;
        recovery_execution?: { action_id: string; status: string };
        verification_result?: { status: string; consecutive_passes: number; required_passes: number };
        shopflow_recovery_proof?: { payment_status?: string; recovered_payment_id?: string };
      }>(`/api/v1/incidents/${inc.incident_id}/start-automation`, { method: "POST" });
      const proof = res.shopflow_recovery_proof
        ? ` | SHOPFLOW payment ${res.shopflow_recovery_proof.recovered_payment_id} -> ${res.shopflow_recovery_proof.payment_status}`
        : "";
      setActionMsg(
        `Automation completed (${res.incident_status}): ${res.recovery_execution?.action_id || "Recovery"} -> ${res.recovery_execution?.status} | Verification: ${res.verification_result?.status} (${res.verification_result?.consecutive_passes}/${res.verification_result?.required_passes})${proof}`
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
      setActionMsg(err instanceof Error ? err.message : "Start Automation blocked or failed.");
    } finally {
      setActionLoading(false);
    }
  };

  const handleConfigureAndTest = async (
    providerKey: string,
    displayName: string,
    category: string,
    config: Record<string, string>
  ) => {
    const created = await apiFetch<{ id: string }>("/api/v1/integrations", {
      method: "POST",
      body: JSON.stringify({
        provider_key: providerKey,
        display_name: displayName,
        category,
        config,
      }),
    });
    await apiFetch(`/api/v1/integrations/${created.id}/test`, {
      method: "POST",
      body: JSON.stringify({ discover_resources: true }),
    });
    await queryClient.invalidateQueries({ queryKey: ["integrations"] });
    await queryClient.invalidateQueries({ queryKey: ["analytics-overview"] });
  };

  const recoveryRate =
    overview && overview.recoveries_total > 0
      ? `${Math.round((overview.recoveries_succeeded / overview.recoveries_total) * 100)}%`
      : "—";

  return (
    <div className="space-y-4">
      {/* 4-Card KPI Strip matching visual reference */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5">
        <div className="sentinel-card p-4 flex items-center gap-3.5">
          <div className="h-11 w-11 rounded-xl bg-red-50 border border-red-200 flex items-center justify-center shrink-0">
            <Zap className="h-5 w-5 text-red-600" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-xs font-medium text-slate-700">Active Incidents</div>
            <div className="flex items-baseline gap-2 mt-0.5">
              <span className="text-2xl font-bold text-slate-900">
                {overview?.active_incidents ?? 0}
              </span>
              <span className="text-xs font-medium text-red-600">
                {incidents.length} total
              </span>
            </div>
          </div>
        </div>

        <div className="sentinel-card p-4 flex items-center gap-3.5">
          <div className="h-11 w-11 rounded-xl bg-amber-50 border border-amber-200 flex items-center justify-center shrink-0">
            <AlertTriangle className="h-5 w-5 text-amber-600" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-xs font-medium text-slate-700">At Risk Resources</div>
            <div className="flex items-baseline gap-2 mt-0.5">
              <span className="text-2xl font-bold text-slate-900">
                {(overview?.resources_warning ?? 0) + (overview?.resources_critical ?? 0)}
              </span>
              <span className="text-xs text-slate-700">
                {overview?.applications_count ?? 0} apps
              </span>
            </div>
          </div>
        </div>

        <div className="sentinel-card p-4 flex items-center gap-3.5">
          <div className="h-11 w-11 rounded-xl bg-emerald-50 border border-emerald-200 flex items-center justify-center shrink-0">
            <CheckCircle2 className="h-5 w-5 text-emerald-600" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-xs font-medium text-slate-700">Healthy Resources</div>
            <div className="flex items-baseline gap-2 mt-0.5">
              <span className="text-2xl font-bold text-slate-900">
                {overview?.resources_healthy ?? 0}
              </span>
              <span className="text-xs font-medium text-emerald-600">
                Docker {overview?.docker_containers_healthy ?? 0}/{overview?.docker_containers_total ?? 0} • SSM {overview?.latest_ssm_execution?.status || "Idle"}
              </span>
            </div>
          </div>
        </div>

        <div className="sentinel-card p-4 flex items-center gap-3.5">
          <div className="h-11 w-11 rounded-xl bg-sky-50 border border-sky-200 flex items-center justify-center shrink-0">
            <RefreshCw className="h-5 w-5 text-sky-600" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-xs font-medium text-slate-700">Auto-Recoveries</div>
            <div className="flex items-baseline gap-2 mt-0.5">
              <span className="text-2xl font-bold text-slate-900">
                {overview?.recoveries_succeeded ?? 0}
              </span>
              <span className="rounded-full bg-emerald-50 border border-emerald-200 px-2 py-0.5 text-[11px] font-semibold text-emerald-700">
                {recoveryRate}
              </span>
            </div>
          </div>
        </div>
      </div>

      {actionMsg && (
        <div className="rounded-xl border border-sky-200 bg-sky-50 px-4 py-2.5 text-xs font-medium text-sky-800">
          {actionMsg}
        </div>
      )}

      {/* Incident selector strip & Live Trigger Lab shortcut */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-1">
        <div className="flex items-center gap-2 overflow-x-auto">
          {incidents.length > 0 ? (
            <>
              <span className="text-xs font-semibold text-slate-700 shrink-0">Recent Live Incidents:</span>
              {incidents.slice(0, 6).map((inc) => (
                <button
                  key={inc.incident_id}
                  type="button"
                  onClick={() => setSelectedIncidentId(inc.incident_id)}
                  className={`rounded-lg border px-2.5 py-1 text-xs font-medium whitespace-nowrap transition-colors ${
                    activeId === inc.incident_id
                      ? "border-sky-300 bg-sky-50 text-sky-700"
                      : "border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                  }`}
                >
                  {inc.service_name} ({inc.incident_type})
                </button>
              ))}
            </>
          ) : (
            <span className="text-xs text-slate-700">All monitored live services nominal.</span>
          )}
        </div>
        <div className="flex items-center gap-2">
          {sysPers && (
            <span
              className={`rounded-full border px-2.5 py-1 text-[11px] font-semibold ${
                sysPers.persistence.connected
                  ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                  : "border-amber-200 bg-amber-50 text-amber-800"
              }`}
            >
              DB: {sysPers.persistence.mode}
              {(sysPers.persistence.buffered_pending ?? sysPers.persistence.buffered_telemetry_count ?? 0) > 0
                ? ` (${sysPers.persistence.buffered_pending ?? sysPers.persistence.buffered_telemetry_count} buffered)`
                : ""}
            </span>
          )}
          <Link to="/demo-lab?tab=live-trigger" className="sentinel-btn-secondary text-xs py-1.5 shrink-0">
            <FlaskConical className="h-3.5 w-3.5 text-sky-600" />
            Open Live Trigger &amp; AI Lab
          </Link>
        </div>
      </div>

      {/* Latest Real-Time Autonomous Workflow Strip (Phase 5 Live Metrics) */}
      {jobs.length > 0 && (
        <div className="sentinel-card px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-bold text-slate-900">Autonomous Orchestrator:</span>
            <span className="rounded-full border border-sky-200 bg-sky-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-sky-800">
              {jobs[0].progress_stage}
            </span>
            <span className="text-slate-600">{jobs[0].progress_detail}</span>
          </div>
          {jobs[0].result && (
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-600">
              <span>Detect: <strong>{jobs[0].result.detection_latency_ms ?? "—"}ms</strong></span>
              <span>• AI: <strong>{jobs[0].result.ai_duration_ms != null ? `${(jobs[0].result.ai_duration_ms / 1000).toFixed(1)}s` : "—"}</strong></span>
              <span>• Policy: <strong>{jobs[0].result.policy_decision || "—"}</strong></span>
              <span>• Recovery: <strong>{jobs[0].result.recovery_status || "NONE"}</strong></span>
              <span>• Total: <strong>{jobs[0].result.total_resolution_ms != null ? `${(jobs[0].result.total_resolution_ms / 1000).toFixed(1)}s` : "—"}</strong></span>
            </div>
          )}
        </div>
      )}

      {/* Premium Cloud & AI Self-Healing Architecture Illustration */}
      <OverviewArchitectureHero
        resourcesHealthy={overview?.resources_healthy ?? 0}
        resourcesTotal={overview?.resources_total ?? 0}
        dockerHealthy={overview?.docker_containers_healthy ?? 0}
        dockerTotal={overview?.docker_containers_total ?? 0}
        ssmStatus={overview?.latest_ssm_execution?.status || "Online"}
        dbConnected={sysPers?.persistence.connected ?? true}
        dbMode={sysPers?.persistence.mode || "IPV4_SESSION_POOLER"}
        activeIncidents={overview?.active_incidents ?? 0}
        recoveriesSucceeded={overview?.recoveries_succeeded ?? 0}
        latestStage={jobs[0]?.progress_stage || null}
      />

      {/* Main Workspace: Split when live incident selected, or Horizontally Centered Universal Integration Center when nominal */}
      {activeIncident ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
          <div className="lg:col-span-7">
            <IncidentInvestigationPanel
              incident={activeIncident}
              onDryRun={handleDryRun}
              onRequestApproval={handleRequestApproval}
              onAiResolve={handleAiResolve}
              actionLoading={actionLoading}
            />
          </div>
          <div className="lg:col-span-5">
            <IntegrationCenterPanel
              catalog={catalog}
              configured={configuredIntegrations}
              onConfigureAndTest={handleConfigureAndTest}
            />
          </div>
        </div>
      ) : (
        <div className="mx-auto w-full max-w-6xl">
          <IntegrationCenterPanel
            catalog={catalog}
            configured={configuredIntegrations}
            onConfigureAndTest={handleConfigureAndTest}
            horizontal
          />
        </div>
      )}
    </div>
  );
}
