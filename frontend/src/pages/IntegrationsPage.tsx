import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, History, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { IntegrationCenterPanel } from "@/components/IntegrationCenterPanel";
import { apiFetch } from "@/lib/api";
import type { IntegrationCatalogItem } from "@/types/sentinel";

interface ConfiguredRow {
  id: string;
  provider_key: string;
  display_name: string;
  category: string;
  status: string;
  capability_state: string;
  capabilities?: string[];
  config?: {
    aws_profile?: string;
    region?: string;
    _verification?: {
      account_suffix?: string;
      principal?: string;
      profile_name?: string;
      region?: string;
      ssm_available?: boolean;
      logs_available?: boolean;
      cloudtrail_available?: boolean;
      cw_agent_detected?: boolean;
      ssm_document_ready?: boolean;
      ssm_document_name?: string;
      ssm_managed_count?: number;
      missing_permissions?: string[];
    };
  };
  last_verified_at?: string | null;
  last_sync_at?: string | null;
  last_error?: string | null;
}

export function IntegrationsPage() {
  const queryClient = useQueryClient();
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const { data: catalog = [] } = useQuery({
    queryKey: ["integration-catalog"],
    queryFn: () => apiFetch<IntegrationCatalogItem[]>("/api/v1/integrations/catalog"),
  });

  const { data: configured = [] } = useQuery({
    queryKey: ["integrations"],
    queryFn: () => apiFetch<ConfiguredRow[]>("/api/v1/integrations"),
  });

  const refreshAll = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["integrations"] }),
      queryClient.invalidateQueries({ queryKey: ["resources"] }),
      queryClient.invalidateQueries({ queryKey: ["workspace-graph"] }),
      queryClient.invalidateQueries({ queryKey: ["telemetry"] }),
    ]);
  };

  const handleConfigureAndTest = async (
    providerKey: string,
    displayName: string,
    category: string,
    config: Record<string, string>
  ) => {
    const created = await apiFetch<{ id: string }>("/api/v1/integrations", {
      method: "POST",
      body: JSON.stringify({ provider_key: providerKey, display_name: displayName, category, config }),
    });
    await apiFetch(`/api/v1/integrations/${created.id}/test`, {
      method: "POST",
      body: JSON.stringify({ discover_resources: true }),
    });
    await refreshAll();
  };

  const retest = async (id: string) => {
    setBusyId(id);
    setActionMsg(null);
    try {
      const res = await apiFetch<{ message: string; discovered_resources: unknown[] }>(`/api/v1/integrations/${id}/test`, {
        method: "POST",
        body: JSON.stringify({ discover_resources: true }),
      });
      setActionMsg(`${res.message} (${res.discovered_resources.length} resource(s) synced)`);
      await refreshAll();
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Test failed.");
    } finally {
      setBusyId(null);
    }
  };

  const syncHistory = async (id: string, hours: number) => {
    setBusyId(id);
    setActionMsg(null);
    try {
      const res = await apiFetch<{ collected: number; inserted: number; duplicates_skipped: number }>(
        `/api/v1/integrations/${id}/sync-history?hours=${hours}`,
        { method: "POST" }
      );
      setActionMsg(
        `Historical CloudWatch sync (${hours}h): collected ${res.collected}, inserted ${res.inserted}, skipped ${res.duplicates_skipped} duplicate(s).`
      );
      await refreshAll();
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "Historical sync failed.");
    } finally {
      setBusyId(null);
    }
  };

  const disconnect = async (id: string) => {
    await apiFetch(`/api/v1/integrations/${id}`, { method: "DELETE" });
    await refreshAll();
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-bold text-slate-900">Universal Integration Marketplace</h1>
        <p className="text-xs text-slate-700">
          22 infrastructure categories with real STS/API permission disclosure, AWS resource discovery, and historical CloudWatch synchronization.
        </p>
      </div>

      {actionMsg && (
        <div className="rounded-xl border border-sky-200 bg-sky-50 px-4 py-2 text-xs font-medium text-sky-900">
          {actionMsg}
        </div>
      )}

      <IntegrationCenterPanel
        catalog={catalog}
        configured={configured}
        onConfigureAndTest={handleConfigureAndTest}
      />

      {configured.length > 0 && (
        <div className="sentinel-card p-5 space-y-3">
          <h2 className="text-sm font-bold text-slate-900">Configured Connections & Capability Audit</h2>
          <div className="space-y-3">
            {configured.map((c) => {
              const ver = c.config?._verification;
              const missing = ver?.missing_permissions || [];
              return (
                <div key={c.id} className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-bold text-slate-900">{c.display_name}</span>
                      <span className="rounded-full bg-white border border-slate-200 px-2 py-0.5 text-[11px] font-semibold">
                        {c.status}
                      </span>
                      {ver?.account_suffix && (
                        <span className="font-mono text-slate-600">
                          Account ***{ver.account_suffix} • {ver.region || c.config?.region} • Profile: {ver.profile_name || c.config?.aws_profile}
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        disabled={busyId === c.id}
                        onClick={() => void retest(c.id)}
                        className="sentinel-btn-secondary text-[11px] py-1 px-2.5"
                      >
                        <RefreshCw className={`h-3 w-3 ${busyId === c.id ? "animate-spin" : ""}`} /> Verify & Sync
                      </button>
                      {c.provider_key === "aws_ec2" && (
                        <>
                          <button
                            type="button"
                            disabled={busyId === c.id}
                            onClick={() => void syncHistory(c.id, 24)}
                            className="sentinel-btn-secondary text-[11px] py-1 px-2.5"
                          >
                            <History className="h-3 w-3" /> Sync 24h
                          </button>
                          <button
                            type="button"
                            disabled={busyId === c.id}
                            onClick={() => void syncHistory(c.id, 168)}
                            className="sentinel-btn-secondary text-[11px] py-1 px-2.5"
                          >
                            Sync 7d
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        onClick={() => void disconnect(c.id)}
                        className="rounded-lg border border-red-200 bg-white px-2.5 py-1 text-red-600 hover:bg-red-50 inline-flex items-center gap-1"
                      >
                        <Trash2 className="h-3.5 w-3.5" /> Disconnect
                      </button>
                    </div>
                  </div>

                  {c.capabilities && c.capabilities.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-emerald-800">
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
                      <span>Verified: {c.capabilities.join(", ")}</span>
                    </div>
                  )}

                  {ver && (
                    <div className="flex flex-wrap gap-3 text-[11px] text-slate-600">
                      <span>
                        SSM: <strong>{ver.ssm_available ? `Online (${ver.ssm_managed_count ?? 1} managed)` : "Missing Permission / Agent"}</strong>
                      </span>
                      <span>
                        SSM Doc ({ver.ssm_document_name || "SentinelReadOnlyDiagnostics"}):{" "}
                        <strong>{ver.ssm_document_ready ? "Active (Read-Only)" : "Unverified"}</strong>
                      </span>
                      <span>CW Logs: <strong>{ver.logs_available ? "Available" : "Missing Permission"}</strong></span>
                      <span>CW Agent: <strong>{ver.cw_agent_detected ? "Publishing CWAgent metrics" : "Not detected (SSM provides OS metrics)"}</strong></span>
                      {c.last_sync_at && <span>Last sync: {new Date(c.last_sync_at).toLocaleString()}</span>}
                    </div>
                  )}

                  {missing.length > 0 && (
                    <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-800 flex items-start gap-1.5">
                      <ShieldAlert className="h-3.5 w-3.5 text-amber-600 shrink-0 mt-0.5" />
                      <span>
                        Missing optional IAM permissions for Logs/SSM/CloudTrail: <span className="font-mono">{missing.join(", ")}</span>
                      </span>
                    </div>
                  )}

                  {c.last_error && <div className="text-red-600">{c.last_error}</div>}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
