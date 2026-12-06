import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  Clock,
  Cpu,
  Database,
  ExternalLink,
  FlaskConical,
  History,
  Link2,
  Loader2,
  Play,
  Radio,
  RefreshCw,
  Server,
  ShieldAlert,
  Smartphone,
  Sparkles,
  Square,
  Zap,
} from "lucide-react";
import { IncidentInvestigationPanel } from "@/components/IncidentInvestigationPanel";
import { apiFetch } from "@/lib/api";
import type {
  IncidentDetail,
  TriggerRun,
  TriggerRunDetail,
  TriggerScenarioCapability,
} from "@/types/sentinel";

interface ScenarioMeta {
  scenario_id: string;
  title: string;
  description: string;
  service_name: string;
  service_domain: string;
  provider: string;
  environment: string;
  expected_incident_type: string;
  simulated: boolean;
}

interface AppItem {
  id: string;
  name: string;
  app_url?: string;
  health_endpoint?: string;
  health_url?: string;
  base_url?: string;
  environment: string;
  monitoring_status: string;
}

interface CapabilitiesResponse {
  inference_mode: "live" | "mock";
  adaption_api_key_configured: boolean;
  default_model: string;
  limits: {
    allowed_methods: string[];
    max_request_count: number;
    min_interval_seconds: number;
    max_interval_seconds: number;
    max_concurrency: number;
    max_timeout_seconds: number;
    max_duration_seconds: number;
    max_active_runs_per_workspace: number;
  };
  selected_application: AppItem | null;
  scenarios: Record<string, TriggerScenarioCapability>;
  live_docker_failure?: {
    enabled: boolean;
    target_container: string;
    document_name: string;
    disabled_reason?: string | null;
  };
}

interface ShopFlowSyncState {
  connected: boolean;
  base_url?: string | null;
  synced_at?: string | null;
  demo_user?: { id?: string; email?: string; name?: string } | null;
  payment_id?: string | null;
  checkout_session_id?: string | null;
  tx_ref?: string | null;
  payment_status?: string | null;
  order_id?: string | null;
  product_title?: string | null;
  shopflow_demo_url?: string | null;
  auto_poll_supported?: boolean;
}

const AGENT_LABELS: Record<string, string> = {
  detector_agent: "1. Detector Agent",
  hypothesis_agent: "2. Hypothesis Agent",
  validator_agent: "3. Validator Agent",
  planner_agent: "4. Planner Agent",
};

function statusChip(status: string) {
  switch (status) {
    case "COMPLETED":
    case "SUCCEEDED":
    case "VERIFIED":
    case "RECOVERED":
    case "SUCCESS":
    case "PAID":
    case "PASSED":
    case "RESOLVED":
      return "bg-emerald-50 text-emerald-800 border-emerald-200";
    case "RUNNING":
    case "PENDING":
      return "bg-sky-50 text-sky-800 border-sky-200";
    case "QUEUED":
      return "bg-indigo-50 text-indigo-800 border-indigo-200";
    case "SKIPPED":
    case "STOPPED":
      return "bg-amber-50 text-amber-800 border-amber-200";
    case "FAILED":
    case "TIMED_OUT":
    case "BLOCKED":
      return "bg-red-50 text-red-800 border-red-200";
    default:
      return "bg-slate-100 text-slate-800 border-slate-300";
  }
}

export function DemoLabPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const queryClient = useQueryClient();

  const initialTab = searchParams.get("tab") === "simulated" ? "simulated" : "live-trigger";
  const initialAppId = searchParams.get("appId") || "";

  const [activeTab, setActiveTab] = useState<"live-trigger" | "simulated">(initialTab);
  const [mode, setMode] = useState<"REAL_APP_REQUEST" | "CONTROLLED_TEST">("REAL_APP_REQUEST");
  const [selectedAppId, setSelectedAppId] = useState<string>(initialAppId);
  const [method, setMethod] = useState<"GET" | "HEAD" | "OPTIONS">("GET");
  const [path, setPath] = useState("/");
  const [requestCount, setRequestCount] = useState(4);
  const [intervalSeconds] = useState(0.35);
  const [concurrency] = useState(2);
  const [timeoutSeconds] = useState(10);
  const [maxDurationSeconds] = useState(30);
  const [simulatedDelayMs, setSimulatedDelayMs] = useState(2400);
  const [triggerAi, setTriggerAi] = useState(false);
  const [inferenceMode, setInferenceMode] = useState<"live" | "mock">("live");

  const [activeRunId, setActiveRunId] = useState<string | null>(null);
  const [triggerError, setTriggerError] = useState<string | null>(null);
  const [startingScenario, setStartingScenario] = useState<string | null>(null);
  const [stopping, setStopping] = useState(false);
  const [fiConfirmed, setFiConfirmed] = useState(false);

  // Synchronized SHOPFLOW session state & live automation progress
  const [sfSessionCookie, setSfSessionCookie] = useState("");
  const [sfPaymentRef, setSfPaymentRef] = useState("");
  const [syncingShopflow, setSyncingShopflow] = useState(false);
  const [automationRunning, setAutomationRunning] = useState(false);
  const [automationDurationMs, setAutomationDurationMs] = useState<number | null>(null);
  const [automationMsg, setAutomationMsg] = useState<string | null>(null);

  // History Filters
  const [historyOriginFilter, setHistoryOriginFilter] = useState("ALL");
  const [historyScenarioFilter, setHistoryScenarioFilter] = useState("ALL");
  const [historyStatusFilter, setHistoryStatusFilter] = useState("ALL");

  // Legacy Simulated Demo Lab State
  const [selectedSimId, setSelectedSimId] = useState("docker_container_stopped");
  const [simRunning, setSimRunning] = useState(false);
  const [simError, setSimError] = useState<string | null>(null);
  const [simResult, setSimResult] = useState<{
    analysis: IncidentDetail;
    simulated_recovery?: { status: string; action_id: string } | null;
    simulated_verification?: { status: string } | null;
  } | null>(null);

  const { data: apps = [] } = useQuery({
    queryKey: ["applications"],
    queryFn: () => apiFetch<AppItem[]>("/api/v1/applications"),
  });

  useEffect(() => {
    if (!selectedAppId && apps.length > 0) {
      setSelectedAppId(apps[0].id);
    }
  }, [apps, selectedAppId]);

  const { data: capabilities } = useQuery({
    queryKey: ["trigger-capabilities", selectedAppId],
    queryFn: () =>
      apiFetch<CapabilitiesResponse>(
        `/api/v1/triggers/capabilities${selectedAppId ? `?application_id=${selectedAppId}` : ""}`
      ),
    refetchInterval: 15000,
  });

  useEffect(() => {
    if (capabilities?.inference_mode) {
      setInferenceMode(capabilities.inference_mode);
    }
  }, [capabilities?.inference_mode]);

  const { data: shopflowSession } = useQuery({
    queryKey: ["shopflow-session", selectedAppId],
    queryFn: () =>
      apiFetch<ShopFlowSyncState>(
        `/api/v1/triggers/shopflow/session${selectedAppId ? `?application_id=${selectedAppId}` : ""}`
      ),
    refetchInterval: 3500,
  });

  const { data: triggerRuns = [] } = useQuery({
    queryKey: ["trigger-runs", historyOriginFilter, historyScenarioFilter, historyStatusFilter],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: "50" });
      if (historyOriginFilter !== "ALL") qs.set("execution_origin", historyOriginFilter);
      if (historyScenarioFilter !== "ALL") qs.set("scenario", historyScenarioFilter);
      if (historyStatusFilter !== "ALL") qs.set("status_filter", historyStatusFilter);
      return apiFetch<TriggerRun[]>(`/api/v1/triggers?${qs.toString()}`);
    },
    refetchInterval: 3000,
  });

  useEffect(() => {
    if (!activeRunId && triggerRuns.length > 0) {
      setActiveRunId(triggerRuns[0].id);
    }
  }, [triggerRuns, activeRunId]);

  const { data: runDetail } = useQuery({
    queryKey: ["trigger-run-detail", activeRunId],
    queryFn: () => apiFetch<TriggerRunDetail>(`/api/v1/triggers/${activeRunId}`),
    enabled: Boolean(activeRunId),
    refetchInterval: (query) => {
      const st = query.state.data?.run?.status;
      return st === "RUNNING" || st === "QUEUED" || automationRunning ? 800 : false;
    },
  });

  const { data: scenarios = [] } = useQuery({
    queryKey: ["demo-scenarios"],
    queryFn: () => apiFetch<ScenarioMeta[]>("/api/v1/demo/scenarios"),
    enabled: activeTab === "simulated",
  });

  const activeRun = runDetail?.run || null;
  const isRunInProgress = activeRun?.status === "RUNNING" || activeRun?.status === "QUEUED";

  const selectedApp = useMemo(
    () => apps.find((a) => a.id === selectedAppId) || apps[0] || null,
    [apps, selectedAppId]
  );

  const invalidateAllOperationalCaches = async (runIdToRefresh?: string | null) => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["trigger-runs"] }),
      ...(runIdToRefresh ? [queryClient.invalidateQueries({ queryKey: ["trigger-run-detail", runIdToRefresh] })] : []),
      queryClient.invalidateQueries({ queryKey: ["shopflow-session"] }),
      queryClient.invalidateQueries({ queryKey: ["incidents"] }),
      queryClient.invalidateQueries({ queryKey: ["incident-detail"] }),
      queryClient.invalidateQueries({ queryKey: ["analytics-overview"] }),
      queryClient.invalidateQueries({ queryKey: ["learning-metrics"] }),
      queryClient.invalidateQueries({ queryKey: ["learning-records"] }),
      queryClient.invalidateQueries({ queryKey: ["executions"] }),
      queryClient.invalidateQueries({ queryKey: ["verifications"] }),
      queryClient.invalidateQueries({ queryKey: ["audit-logs"] }),
      queryClient.invalidateQueries({ queryKey: ["notifications"] }),
      queryClient.invalidateQueries({ queryKey: ["autonomous-jobs"] }),
    ]);
  };

  const syncShopflow = async () => {
    setTriggerError(null);
    setAutomationMsg(null);
    setSyncingShopflow(true);
    try {
      const synced = await apiFetch<ShopFlowSyncState>("/api/v1/triggers/shopflow/sync", {
        method: "POST",
        body: JSON.stringify({
          application_id: selectedApp?.id || null,
          shopflow_session_cookie: sfSessionCookie.trim() || null,
          payment_session_ref: sfPaymentRef.trim() || null,
          create_pending_if_missing: true,
        }),
      });
      if (synced.payment_id) {
        setSfPaymentRef(synced.payment_id);
      }
      setAutomationMsg(
        `Session synced (${synced.demo_user?.email || "aarav@shopflow.demo"}): Payment ${synced.payment_id} [${synced.payment_status}]`
      );
      await invalidateAllOperationalCaches(activeRunId);
    } catch (err) {
      setTriggerError(err instanceof Error ? err.message : "Failed to sync SHOPFLOW mobile session.");
    } finally {
      setSyncingShopflow(false);
    }
  };

  const launchTrigger = async (
    scenario: string,
    targetMode: "REAL_APP_REQUEST" | "CONTROLLED_TEST",
    overrides?: { count?: number; timeout?: number; customPath?: string }
  ) => {
    setTriggerError(null);
    setAutomationMsg(null);
    setAutomationDurationMs(null);
    setStartingScenario(scenario);
    setMode(targetMode);
    try {
      const created = await apiFetch<TriggerRun>("/api/v1/triggers/start", {
        method: "POST",
        body: JSON.stringify({
          mode: targetMode,
          scenario,
          application_id: selectedApp?.id || null,
          method,
          path: overrides?.customPath ?? (path.trim() || "/"),
          request_count: overrides?.count ?? requestCount,
          interval_seconds: intervalSeconds,
          concurrency,
          timeout_seconds: overrides?.timeout ?? timeoutSeconds,
          max_duration_seconds: maxDurationSeconds,
          simulated_delay_ms: simulatedDelayMs,
          trigger_ai_investigation: triggerAi,
          inference_mode_override: inferenceMode,
          ...(sfSessionCookie.trim() ? { shopflow_session_cookie: sfSessionCookie.trim() } : {}),
          ...(sfPaymentRef.trim() ? { shopflow_payment_id: sfPaymentRef.trim() } : {}),
        }),
      });
      setActiveRunId(created.id);
      await invalidateAllOperationalCaches(created.id);
    } catch (err) {
      setTriggerError(err instanceof Error ? err.message : "Failed to start trigger execution.");
    } finally {
      setStartingScenario(null);
    }
  };

  const runStartAutomation = async (runId?: string, incidentId?: string) => {
    setTriggerError(null);
    setAutomationMsg(null);
    setAutomationRunning(true);
    const t0 = performance.now();
    try {
      const endpoint = runId
        ? `/api/v1/triggers/${runId}/start-automation`
        : `/api/v1/incidents/${incidentId}/start-automation`;
      const res = await apiFetch<{
        run_id?: string;
        incident_id: string;
        incident_status: string;
        recovery_execution?: { action_id: string; status: string };
        verification_result?: { status: string; consecutive_passes: number; required_passes: number };
        shopflow_recovery_proof?: {
          recovered_payment_id?: string;
          payment_status?: string;
          tx_ref?: string;
          order_id?: string;
        };
      }>(endpoint, {
        method: "POST",
        body: runId
          ? JSON.stringify({
              rerun_agents: false,
              ...(sfSessionCookie.trim() ? { sf_session_cookie: sfSessionCookie.trim() } : {}),
            })
          : undefined,
      });

      const elapsed = Math.round(performance.now() - t0);
      setAutomationDurationMs(elapsed);

      const proof = res.shopflow_recovery_proof
        ? ` • SHOPFLOW ${res.shopflow_recovery_proof.recovered_payment_id} -> ${res.shopflow_recovery_proof.payment_status}`
        : "";

      setAutomationMsg(
        `Recovered in ${(elapsed / 1000).toFixed(2)}s (${res.incident_status}): 4 Agents Verified • ${res.recovery_execution?.action_id || "Action"} (${res.recovery_execution?.status}) • Verification ${res.verification_result?.status} (${res.verification_result?.consecutive_passes}/${res.verification_result?.required_passes})${proof}`
      );
      await invalidateAllOperationalCaches(runId || activeRunId);
    } catch (err) {
      setTriggerError(err instanceof Error ? err.message : "Start Automation blocked or failed.");
    } finally {
      setAutomationRunning(false);
    }
  };

  const triggerLiveDockerFailure = async () => {
    if (!fiConfirmed) {
      setTriggerError("Confirm the isolated 'sentinel-validation-worker' safety checkbox first.");
      return;
    }
    setTriggerError(null);
    setStartingScenario("LIVE_DOCKER_FAILURE");
    try {
      const created = await apiFetch<{ id: string }>("/api/v1/triggers/live-docker-failure", {
        method: "POST",
        body: JSON.stringify({
          target_container: "sentinel-validation-worker",
          application_id: selectedAppId || null,
          confirm: true,
        }),
      });
      setActiveRunId(created.id);
      setFiConfirmed(false);
      await invalidateAllOperationalCaches(created.id);
    } catch (err) {
      setTriggerError(err instanceof Error ? err.message : "Failed to trigger controlled Docker failure.");
    } finally {
      setStartingScenario(null);
    }
  };

  const stopActiveTrigger = async () => {
    if (!activeRun) return;
    setStopping(true);
    try {
      await apiFetch(`/api/v1/triggers/${activeRun.id}/stop`, { method: "POST" });
      await invalidateAllOperationalCaches(activeRun.id);
    } catch (err) {
      setTriggerError(err instanceof Error ? err.message : "Failed to stop active trigger.");
    } finally {
      setStopping(false);
    }
  };

  const runSimulation = async () => {
    setSimRunning(true);
    setSimError(null);
    try {
      const res = await apiFetch<{
        analysis: IncidentDetail;
        simulated_recovery?: { status: string; action_id: string } | null;
        simulated_verification?: { status: string } | null;
      }>(`/api/v1/demo/${selectedSimId}/simulate-full?inference_mode=${inferenceMode}`, {
        method: "POST",
      });
      setSimResult(res);
      await invalidateAllOperationalCaches(activeRunId);
    } catch (err) {
      setSimError(err instanceof Error ? err.message : "Simulation failed.");
    } finally {
      setSimRunning(false);
    }
  };

  const capFor = (scenarioKey: string): TriggerScenarioCapability | undefined =>
    capabilities?.scenarios?.[scenarioKey];

  const switchTab = (tab: "live-trigger" | "simulated") => {
    setActiveTab(tab);
    setSearchParams(tab === "simulated" ? { tab: "simulated" } : { tab: "live-trigger" });
  };

  const faultMatrix = [
    {
      key: "SHOPFLOW_DEMO_PAYMENT_FAILURE",
      title: "Payment Failure",
      subtitle: "Live Demo Session • Payment Failed",
      mode: "REAL_APP_REQUEST" as const,
      scope: "LIVE SHOPFLOW",
      scopeCls: "bg-indigo-50 text-indigo-800 border-indigo-200",
      icon: Zap,
      iconCls: "text-indigo-600",
      count: 1,
    },
    {
      key: "CONTROLLED_HTTP_500",
      title: "HTTP 500",
      subtitle: "Internal Server Error",
      mode: "CONTROLLED_TEST" as const,
      scope: "CONTROLLED",
      scopeCls: "bg-sky-50 text-sky-800 border-sky-200",
      icon: AlertTriangle,
      iconCls: "text-red-600",
      count: 2,
    },
    {
      key: "CONTROLLED_HTTP_404",
      title: "HTTP 404",
      subtitle: "Page / Route Not Found",
      mode: "CONTROLLED_TEST" as const,
      scope: "CONTROLLED",
      scopeCls: "bg-sky-50 text-sky-800 border-sky-200",
      icon: AlertTriangle,
      iconCls: "text-amber-600",
      count: 2,
    },
    {
      key: "CONTROLLED_HTTP_503",
      title: "HTTP 503",
      subtitle: "Service Unavailable",
      mode: "CONTROLLED_TEST" as const,
      scope: "CONTROLLED",
      scopeCls: "bg-sky-50 text-sky-800 border-sky-200",
      icon: Server,
      iconCls: "text-red-600",
      count: 2,
    },
    {
      key: "CONTROLLED_HTTP_502",
      title: "HTTP 502",
      subtitle: "Bad Gateway",
      mode: "CONTROLLED_TEST" as const,
      scope: "CONTROLLED",
      scopeCls: "bg-sky-50 text-sky-800 border-sky-200",
      icon: Server,
      iconCls: "text-red-600",
      count: 2,
    },
    {
      key: "CONTROLLED_SERVICE_STOPPED",
      title: "Service Stopped",
      subtitle: "503 Process Unavailable",
      mode: "CONTROLLED_TEST" as const,
      scope: "CONTROLLED",
      scopeCls: "bg-sky-50 text-sky-800 border-sky-200",
      icon: ShieldAlert,
      iconCls: "text-red-600",
      count: 2,
    },
    {
      key: "CONTROLLED_TIMEOUT",
      title: "Request Timeout",
      subtitle: "504 Connection Timed Out",
      mode: "CONTROLLED_TEST" as const,
      scope: "CONTROLLED",
      scopeCls: "bg-sky-50 text-sky-800 border-sky-200",
      icon: Clock,
      iconCls: "text-red-600",
      count: 2,
      timeout: 2,
    },
    {
      key: "CONTROLLED_HIGH_LATENCY",
      title: "High Latency",
      subtitle: `Slow Response (${simulatedDelayMs}ms)`,
      mode: "CONTROLLED_TEST" as const,
      scope: "CONTROLLED",
      scopeCls: "bg-sky-50 text-sky-800 border-sky-200",
      icon: Activity,
      iconCls: "text-amber-600",
      count: 2,
    },
  ];

  const sfStatsSess = (activeRun?.stats as Record<string, {
    payment_id?: string;
    tx_ref?: string;
    payment_status?: string;
    shopflow_demo_url?: string;
  }>)?.shopflow_session;
  const sfStatsRec = (activeRun?.stats as Record<string, {
    recovered_payment_id?: string;
    payment_status?: string;
    tx_ref?: string;
    verified_passes?: number;
    shopflow_demo_url?: string;
  }>)?.shopflow_recovery;

  const stages = activeRun?.agent_stages || [];
  const agentsDone = stages.filter((s) => s.status === "SUCCEEDED").length;
  const hasVerified = Boolean(activeRun?.verification_result_id) || Boolean(sfStatsRec?.verified_passes);
  const hasRecovered = Boolean(activeRun?.recovery_execution_id) || hasVerified;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="sentinel-card p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-900 tracking-tight">
            Live Trigger &amp; AI Verification Center
          </h1>
          <p className="text-sm text-slate-700 mt-0.5">
            Synchronize SHOPFLOW test sessions, inject faults, and execute 4-agent Adaption AI recovery with full Supabase audit logging.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => switchTab("live-trigger")}
            className={`px-4 py-2 rounded-lg text-xs font-semibold border transition-colors inline-flex items-center gap-2 ${
              activeTab === "live-trigger"
                ? "bg-sky-600 text-white border-sky-600 shadow-sm"
                : "bg-white text-slate-800 border-slate-300 hover:bg-slate-50"
            }`}
          >
            <Radio className="h-4 w-4" /> Live Lab
          </button>
          <button
            type="button"
            onClick={() => switchTab("simulated")}
            className={`px-4 py-2 rounded-lg text-xs font-semibold border transition-colors inline-flex items-center gap-2 ${
              activeTab === "simulated"
                ? "bg-indigo-600 text-white border-indigo-600 shadow-sm"
                : "bg-white text-slate-800 border-slate-300 hover:bg-slate-50"
            }`}
          >
            <FlaskConical className="h-4 w-4" /> Simulated Scenarios
          </button>
        </div>
      </div>

      {activeTab === "simulated" ? (
        <div className="space-y-4">
          <div className="sentinel-card p-4 flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs font-semibold text-slate-700">
              Offline training scenarios (<span className="text-indigo-700 font-bold">SIMULATED</span> — zero live infra side effects).
            </span>
            <div className="flex items-center gap-2">
              <select
                value={inferenceMode}
                onChange={(e) => setInferenceMode(e.target.value as "mock" | "live")}
                className="sentinel-input w-44 text-xs"
              >
                <option value="live">Live Adaption AI</option>
                <option value="mock">Offline Mock AI</option>
              </select>
              <button
                type="button"
                disabled={simRunning}
                onClick={() => void runSimulation()}
                className="sentinel-btn-primary text-xs"
              >
                {simRunning ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                {simRunning ? "Running..." : "Run Simulated Scenario"}
              </button>
            </div>
          </div>

          {simError && (
            <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-2.5 text-xs font-semibold text-red-800">
              {simError}
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            <div className="lg:col-span-4 sentinel-card p-3 space-y-1.5 max-h-[600px] overflow-y-auto">
              {scenarios.map((s) => (
                <button
                  key={s.scenario_id}
                  type="button"
                  onClick={() => setSelectedSimId(s.scenario_id)}
                  className={`w-full text-left rounded-xl border p-3 transition-colors ${
                    selectedSimId === s.scenario_id
                      ? "border-sky-300 bg-sky-50"
                      : "border-transparent hover:bg-slate-50"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-slate-900">{s.title}</span>
                    <FlaskConical className="h-3.5 w-3.5 text-indigo-600 shrink-0" />
                  </div>
                  <div className="text-[11px] font-medium text-slate-700 mt-0.5">
                    {s.provider} • {s.environment} • {s.service_domain}
                  </div>
                </button>
              ))}
            </div>
            <div className="lg:col-span-8 space-y-3">
              {simResult?.simulated_recovery && (
                <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs font-semibold text-emerald-900">
                  Simulated Recovery: {simResult.simulated_recovery.action_id} → {simResult.simulated_recovery.status}
                </div>
              )}
              <IncidentInvestigationPanel incident={simResult?.analysis || null} />
            </div>
          </div>
        </div>
      ) : (
        <div className="space-y-5">
          {triggerError && (
            <div className="rounded-xl border border-red-300 bg-red-50 px-4 py-3 text-xs font-semibold text-red-800">
              {triggerError}
            </div>
          )}
          {automationMsg && (
            <div className="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-3 text-xs font-semibold text-emerald-900">
              {automationMsg}
            </div>
          )}

          {/* Top Control Bar: SHOPFLOW Session Sync + Highlighted Start Automation + Live Progress */}
          <div className="sentinel-card p-5 space-y-4 border-sky-200">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-3">
                <div className="h-10 w-10 rounded-xl bg-sky-50 border border-sky-200 flex items-center justify-center shrink-0">
                  <Smartphone className="h-5 w-5 text-sky-600" />
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-sm font-bold text-slate-900">
                      SHOPFLOW Session &amp; Autonomous Recovery
                    </h2>
                    <span
                      className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${
                        shopflowSession?.connected
                          ? statusChip(shopflowSession.payment_status || "PENDING")
                          : "bg-slate-100 text-slate-700 border-slate-300"
                      }`}
                    >
                      {shopflowSession?.connected
                        ? `SYNCED • ${shopflowSession.payment_status || "READY"}`
                        : "NOT SYNCED"}
                    </span>
                    {shopflowSession?.payment_id && (
                      <span className="font-mono text-xs font-semibold text-sky-700">
                        {shopflowSession.payment_id}
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-700 mt-0.5">
                    Isolated demo account <span className="font-mono font-semibold text-slate-900">{shopflowSession?.demo_user?.email || "aarav@shopflow.demo"}</span> — production traffic untouched.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                {shopflowSession?.shopflow_demo_url && (
                  <a
                    href={shopflowSession.shopflow_demo_url}
                    target="_blank"
                    rel="noreferrer"
                    className="sentinel-btn-secondary text-xs py-2 px-3"
                  >
                    <ExternalLink className="h-3.5 w-3.5 text-sky-600" />
                    Open Mobile Session
                  </a>
                )}
                <button
                  type="button"
                  disabled={!activeRun || automationRunning || isRunInProgress}
                  onClick={() => activeRun && void runStartAutomation(activeRun.id, activeRun.incident_id || undefined)}
                  className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-indigo-600 to-sky-600 px-5 py-2.5 text-sm font-bold text-white shadow-md ring-2 ring-indigo-200 hover:from-indigo-700 hover:to-sky-700 disabled:opacity-45 disabled:shadow-none transition-all"
                >
                  {automationRunning ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <Sparkles className="h-4 w-4" />
                  )}
                  {automationRunning ? "Executing AI Recovery..." : "Start Automation"}
                </button>
              </div>
            </div>

            {/* Live Recovery Stepper */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5 pt-1">
              {[
                {
                  step: "1. Fault Captured",
                  done: Boolean(activeRun && activeRun.status === "COMPLETED"),
                  active: isRunInProgress,
                  detail: activeRun ? `${activeRun.scenario}` : "Waiting for trigger",
                },
                {
                  step: "2. Four Adaption Agents",
                  done: agentsDone === 4,
                  active: stages.some((s) => s.status === "RUNNING"),
                  detail: stages.length ? `${agentsDone}/4 succeeded` : "Pending",
                },
                {
                  step: "3. Authorized Recovery",
                  done: hasRecovered,
                  active: automationRunning && !hasRecovered,
                  detail: hasRecovered ? (sfStatsRec?.payment_status || "RECOVERED") : "Awaiting automation",
                },
                {
                  step: "4. Independent Verify & DB",
                  done: hasVerified,
                  active: automationRunning && hasRecovered && !hasVerified,
                  detail: hasVerified
                    ? `${automationDurationMs != null ? `${(automationDurationMs / 1000).toFixed(2)}s • ` : ""}Passed 2/2`
                    : "Pending check",
                },
              ].map((st) => (
                <div
                  key={st.step}
                  className={`rounded-lg border px-3 py-2 text-xs transition-colors ${
                    st.done
                      ? "border-emerald-200 bg-emerald-50/70"
                      : st.active
                      ? "border-sky-300 bg-sky-50"
                      : "border-slate-200 bg-slate-50/60"
                  }`}
                >
                  <div className="flex items-center justify-between gap-1 font-bold text-slate-900">
                    <span className="truncate">{st.step}</span>
                    {st.done ? (
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700 shrink-0" />
                    ) : st.active ? (
                      <Loader2 className="h-3.5 w-3.5 text-sky-600 animate-spin shrink-0" />
                    ) : null}
                  </div>
                  <div className="text-[11px] font-medium text-slate-700 truncate mt-0.5">{st.detail}</div>
                </div>
              ))}
            </div>

            {/* Compact Session Bind Form */}
            <div className="grid grid-cols-1 md:grid-cols-12 gap-2.5 items-center pt-1">
              <div className="md:col-span-5">
                <input
                  type="text"
                  value={sfPaymentRef}
                  onChange={(e) => setSfPaymentRef(e.target.value)}
                  placeholder="Optional SHOPFLOW Payment ID or URL (auto-created if blank)"
                  className="sentinel-input text-xs font-mono py-2"
                />
              </div>
              <div className="md:col-span-5">
                <input
                  type="text"
                  value={sfSessionCookie}
                  onChange={(e) => setSfSessionCookie(e.target.value)}
                  placeholder="Optional sf_session demo cookie"
                  className="sentinel-input text-xs font-mono py-2"
                />
              </div>
              <div className="md:col-span-2">
                <button
                  type="button"
                  disabled={syncingShopflow}
                  onClick={() => void syncShopflow()}
                  className="w-full sentinel-btn-primary text-xs py-2"
                >
                  {syncingShopflow ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Link2 className="h-3.5 w-3.5" />}
                  {syncingShopflow ? "Syncing..." : "Sync Session"}
                </button>
              </div>
            </div>
          </div>

          {/* Fault Trigger Grid (Aligned 4x2) */}
          <div className="sentinel-card p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-sm font-bold text-slate-900">Fault Scenarios</h2>
              <div className="flex flex-wrap items-center gap-3">
                <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-800 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={triggerAi}
                    onChange={(e) => setTriggerAi(e.target.checked)}
                    className="rounded border-slate-400 text-sky-600"
                  />
                  Auto-run 4 Agents on Trigger
                </label>
                <div className="flex items-center gap-1.5 rounded-lg bg-slate-100 p-1 text-xs font-semibold">
                  <button
                    type="button"
                    onClick={() => setMode("REAL_APP_REQUEST")}
                    className={`rounded-md px-2.5 py-1 transition-colors ${
                      mode === "REAL_APP_REQUEST" ? "bg-white text-sky-700 shadow-sm" : "text-slate-700"
                    }`}
                  >
                    Mode A Live
                  </button>
                  <button
                    type="button"
                    onClick={() => setMode("CONTROLLED_TEST")}
                    className={`rounded-md px-2.5 py-1 transition-colors ${
                      mode === "CONTROLLED_TEST" ? "bg-white text-indigo-700 shadow-sm" : "text-slate-700"
                    }`}
                  >
                    Mode B Fixture
                  </button>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 items-stretch">
              {faultMatrix.map((item) => {
                const Icon = item.icon;
                const cap = capFor(item.key);
                const enabled = cap ? cap.enabled : true;
                const isRunningThis = startingScenario === item.key;
                return (
                  <div
                    key={item.key}
                    className="rounded-xl border border-slate-200 bg-white p-3.5 flex flex-col justify-between gap-3 hover:border-sky-300 transition-colors"
                  >
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${item.scopeCls}`}>
                          {item.scope}
                        </span>
                        <Icon className={`h-4 w-4 ${item.iconCls} shrink-0`} />
                      </div>
                      <div className="text-sm font-bold text-slate-900">{item.title}</div>
                      <div className="text-xs font-medium text-slate-700">{item.subtitle}</div>
                    </div>

                    <button
                      type="button"
                      disabled={Boolean(startingScenario) || !enabled}
                      title={cap?.disabled_reason || undefined}
                      onClick={() =>
                        void launchTrigger(item.key, item.mode, {
                          count: item.count,
                          timeout: item.timeout,
                        })
                      }
                      className={`w-full text-xs py-2 rounded-lg font-semibold inline-flex items-center justify-center gap-1.5 transition-colors disabled:opacity-45 ${
                        item.mode === "REAL_APP_REQUEST"
                          ? "bg-indigo-600 hover:bg-indigo-700 text-white shadow-sm"
                          : "bg-sky-600 hover:bg-sky-700 text-white shadow-sm"
                      }`}
                    >
                      {isRunningThis ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Play className="h-3.5 w-3.5" />
                      )}
                      {isRunningThis ? "Triggering..." : "Trigger Error"}
                    </button>
                  </div>
                );
              })}
            </div>

            {/* Compact Request & Target Toolbar */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-2 border-t border-slate-100">
              <div>
                <label className="block text-xs font-semibold text-slate-800 mb-1">Application</label>
                <select
                  value={selectedAppId}
                  onChange={(e) => setSelectedAppId(e.target.value)}
                  className="sentinel-input text-xs py-1.5"
                >
                  {apps.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.environment})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-800 mb-1">Endpoint Path</label>
                <input
                  type="text"
                  value={path}
                  onChange={(e) => setPath(e.target.value)}
                  placeholder="/"
                  className="sentinel-input text-xs font-mono py-1.5"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-xs font-semibold text-slate-800 mb-1">Method</label>
                  <select
                    value={method}
                    onChange={(e) => setMethod(e.target.value as "GET" | "HEAD" | "OPTIONS")}
                    className="sentinel-input text-xs py-1.5"
                  >
                    <option value="GET">GET</option>
                    <option value="HEAD">HEAD</option>
                    <option value="OPTIONS">OPTIONS</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-800 mb-1">Count</label>
                  <input
                    type="number"
                    min={1}
                    max={50}
                    value={requestCount}
                    onChange={(e) => setRequestCount(Math.max(1, Math.min(50, Number(e.target.value) || 1)))}
                    className="sentinel-input text-xs py-1.5"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-xs font-semibold text-slate-800 mb-1">AI Provider</label>
                  <select
                    value={inferenceMode}
                    onChange={(e) => setInferenceMode(e.target.value as "live" | "mock")}
                    className="sentinel-input text-xs py-1.5"
                  >
                    <option value="live">Live Adaption AI</option>
                    <option value="mock">Offline Mock AI</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-semibold text-slate-800 mb-1">Delay (ms)</label>
                  <input
                    type="number"
                    min={100}
                    max={5000}
                    step={100}
                    value={simulatedDelayMs}
                    onChange={(e) =>
                      setSimulatedDelayMs(Math.max(100, Math.min(5000, Number(e.target.value) || 2400)))
                    }
                    className="sentinel-input text-xs py-1.5"
                  />
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                disabled={Boolean(startingScenario) || !capFor("SINGLE_REQUEST")?.enabled}
                onClick={() => void launchTrigger("SINGLE_REQUEST", "REAL_APP_REQUEST", { count: 1 })}
                className="sentinel-btn-secondary text-xs py-1.5 px-3"
              >
                <Play className="h-3.5 w-3.5 text-sky-600" /> Single Probe
              </button>
              <button
                type="button"
                disabled={Boolean(startingScenario) || !capFor("BATCH_REQUESTS")?.enabled}
                onClick={() => void launchTrigger("BATCH_REQUESTS", "REAL_APP_REQUEST")}
                className="sentinel-btn-secondary text-xs py-1.5 px-3"
              >
                <Activity className="h-3.5 w-3.5 text-sky-600" /> Batch ({requestCount})
              </button>
              <button
                type="button"
                disabled={Boolean(startingScenario) || !capFor("SINGLE_REQUEST")?.enabled}
                onClick={() =>
                  void launchTrigger("SINGLE_REQUEST", "REAL_APP_REQUEST", {
                    count: 1,
                    customPath: "/api/v1/sentinel-probe-not-found",
                  })
                }
                className="sentinel-btn-secondary text-xs py-1.5 px-3"
              >
                <AlertTriangle className="h-3.5 w-3.5 text-amber-600" /> SHOPFLOW 404 Probe
              </button>
              <button
                type="button"
                disabled={Boolean(startingScenario) || !capFor("ANALYZE_APPLICATION_NOW")?.enabled}
                onClick={() => void launchTrigger("ANALYZE_APPLICATION_NOW", "REAL_APP_REQUEST", { count: 3 })}
                className="sentinel-btn-primary text-xs py-1.5 px-3"
              >
                <Bot className="h-3.5 w-3.5" /> Analyze App
              </button>
              <button
                type="button"
                disabled={Boolean(startingScenario)}
                onClick={() => void launchTrigger("FULL_AI_VERIFICATION", "CONTROLLED_TEST")}
                className="sentinel-btn-secondary text-xs py-1.5 px-3"
              >
                <RefreshCw className="h-3.5 w-3.5 text-indigo-600" /> Full Controlled Test
              </button>
              {isRunInProgress && (
                <button
                  type="button"
                  disabled={stopping}
                  onClick={() => void stopActiveTrigger()}
                  className="rounded-lg border border-red-300 bg-red-50 px-3 py-1.5 text-xs font-semibold text-red-800 hover:bg-red-100 inline-flex items-center gap-1.5"
                >
                  <Square className="h-3.5 w-3.5" />
                  {stopping ? "Stopping..." : "Stop"}
                </button>
              )}
            </div>

            {/* Expandable Safety / Disposable Docker Worker Gate */}
            <details className="rounded-xl border border-amber-200 bg-amber-50/40 px-3.5 py-2.5 text-xs">
              <summary className="cursor-pointer font-bold text-slate-900 flex items-center justify-between">
                <span>
                  Safety Gate: AWS SSM Disposable Worker (
                  <span className="font-mono text-amber-900">
                    {capabilities?.live_docker_failure?.target_container || "sentinel-validation-worker"}
                  </span>{" "}
                  • {capabilities?.live_docker_failure?.enabled ? "AUTHORIZED" : "AWAITING AWS SETUP"})
                </span>
                <ChevronDown className="h-4 w-4 text-slate-700" />
              </summary>
              <div className="mt-2.5 pt-2.5 border-t border-amber-200/70 flex flex-wrap items-center justify-between gap-3">
                <p className="text-xs font-medium text-slate-700 max-w-2xl">
                  {capabilities?.live_docker_failure?.disabled_reason ||
                    "Targets only sentinel-validation-worker via SentinelControlledFaultInjection. Production trivora-* containers remain protected."}
                </p>
                <div className="flex flex-wrap items-center gap-3">
                  <label className="inline-flex items-center gap-1.5 font-medium text-slate-800 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={fiConfirmed}
                      onChange={(e) => setFiConfirmed(e.target.checked)}
                      className="rounded border-slate-400 text-amber-600"
                    />
                    Confirm disposable target
                  </label>
                  <button
                    type="button"
                    disabled={!capabilities?.live_docker_failure?.enabled || !fiConfirmed || Boolean(startingScenario)}
                    onClick={() => void triggerLiveDockerFailure()}
                    className="rounded-lg bg-amber-600 hover:bg-amber-700 text-white px-3 py-1.5 text-xs font-semibold disabled:opacity-45 inline-flex items-center gap-1.5"
                  >
                    <Cpu className="h-3.5 w-3.5" /> Trigger Live Docker Stop
                  </button>
                </div>
              </div>
            </details>
          </div>

          {/* Active Run: Compact KPIs + Equal-Height 4-Agent Cards */}
          {activeRun && (
            <div className="space-y-5">
              <div className="sentinel-card p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${statusChip(activeRun.status)}`}>
                      {activeRun.status}
                    </span>
                    <span className="text-sm font-bold text-slate-900">{activeRun.scenario}</span>
                    {activeRun.incident_id && (
                      <span className="font-mono text-xs font-semibold text-sky-700">{activeRun.incident_id}</span>
                    )}
                  </div>
                  <div className="flex items-center gap-3 text-xs font-mono text-slate-700">
                    <span className="truncate max-w-xs">{activeRun.http_method} {activeRun.target_url}</span>
                  </div>
                </div>

                {/* KPI Grid */}
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <div className="text-xs font-semibold text-slate-700">Requests</div>
                    <div className="text-lg font-bold text-slate-900 mt-0.5">
                      {activeRun.stats?.requests_sent ?? 0}/{activeRun.stats?.requests_planned ?? 0}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <div className="text-xs font-semibold text-slate-700">OK / Failed</div>
                    <div className="text-lg font-bold text-slate-900 mt-0.5">
                      <span className="text-emerald-700">{activeRun.stats?.requests_succeeded ?? 0}</span>
                      {" / "}
                      <span className="text-red-700">{activeRun.stats?.requests_failed ?? 0}</span>
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <div className="text-xs font-semibold text-slate-700">Error Rate</div>
                    <div className="text-lg font-bold text-slate-900 mt-0.5">
                      {activeRun.stats?.error_rate_pct ?? 0}%
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <div className="text-xs font-semibold text-slate-700">Avg Latency</div>
                    <div className="text-lg font-bold text-sky-700 mt-0.5">
                      {activeRun.stats?.avg_latency_ms != null ? `${activeRun.stats.avg_latency_ms}ms` : "—"}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <div className="text-xs font-semibold text-slate-700">P95 Latency</div>
                    <div className="text-lg font-bold text-slate-900 mt-0.5">
                      {activeRun.stats?.p95_latency_ms != null ? `${activeRun.stats.p95_latency_ms}ms` : "—"}
                    </div>
                  </div>
                  <div className="rounded-lg bg-slate-50 border border-slate-200 p-3">
                    <div className="text-xs font-semibold text-slate-700">Codes</div>
                    <div className="text-xs font-mono font-bold text-slate-900 mt-1.5">
                      {Object.entries(activeRun.stats?.status_codes || {})
                        .map(([code, cnt]) => `${code}:${cnt}`)
                        .join(" ") || "—"}
                    </div>
                  </div>
                </div>

                {/* Equal-Height Four Adaption Agents */}
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 items-stretch pt-1">
                  {stages.map((st) => (
                    <div
                      key={st.agent_name}
                      className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 flex flex-col justify-between gap-2 min-h-[156px]"
                    >
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-bold text-slate-900">
                            {AGENT_LABELS[st.agent_name] || st.agent_name}
                          </span>
                          <span className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${statusChip(st.status)}`}>
                            {st.status}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono font-medium text-slate-700 truncate">
                          {st.model_id || "—"} • {st.inference_mode || "—"}
                        </div>
                        {st.validation_outcome && (
                          <div className="text-[11px] font-bold text-indigo-700">
                            Verdict: {st.validation_outcome}
                          </div>
                        )}
                        {st.output_summary ? (
                          <p className="text-xs text-slate-800 leading-snug line-clamp-3">
                            {st.output_summary}
                          </p>
                        ) : (
                          <p className="text-xs text-slate-600 italic">
                            Ready for Start Automation.
                          </p>
                        )}
                        {st.error && <p className="text-xs font-medium text-red-700">{st.error}</p>}
                      </div>

                      <div className="pt-2 border-t border-slate-200 flex items-center justify-between text-[11px] font-semibold text-slate-700">
                        <span>{st.duration_ms != null ? `${Math.round(st.duration_ms)}ms` : "—"}</span>
                        <span>{st.token_usage?.total_tokens != null ? `${st.token_usage.total_tokens} tok` : "—"}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Expandable Detailed Logs, Baselines & Investigation */}
              <div className="space-y-3">
                <details className="sentinel-card p-4">
                  <summary className="cursor-pointer flex items-center justify-between text-xs font-bold uppercase tracking-wider text-slate-800">
                    <span>
                      Detailed Execution Timeline &amp; Supabase Baselines ({activeRun.timeline?.length || 0} events)
                    </span>
                    <ChevronDown className="h-4 w-4 text-slate-700" />
                  </summary>
                  <div className="mt-4 grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
                    <div className="lg:col-span-5 space-y-2">
                      <div className="flex items-center gap-1.5 text-xs font-bold text-slate-800">
                        <Database className="h-3.5 w-3.5 text-sky-600" /> Historical Baselines
                      </div>
                      {(activeRun.historical_context_summary?.baselines || []).length === 0 ? (
                        <div className="text-xs text-slate-700">No historical baselines recorded yet.</div>
                      ) : (
                        <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
                          {(activeRun.historical_context_summary?.baselines || []).map((b) => (
                            <div key={b.evidence_id} className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-xs">
                              <div className="font-bold text-slate-900">{b.metric_name || b.evidence_id}</div>
                              <div className="text-slate-800 mt-0.5">{b.summary}</div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                    <div className="lg:col-span-7 space-y-2 max-h-64 overflow-y-auto pr-1">
                      {(activeRun.timeline || []).map((ev, idx) => (
                        <div key={idx} className="flex items-start gap-2 text-xs border-b border-slate-200 pb-2 last:border-0">
                          <span className={`rounded px-2 py-0.5 text-[10px] font-bold border shrink-0 ${statusChip(ev.status)}`}>
                            {ev.status}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-bold text-slate-900">{ev.stage}</span>
                              <span className="text-[11px] font-mono text-slate-700">
                                {new Date(ev.timestamp).toLocaleTimeString()}
                                {ev.duration_ms != null ? ` (${Math.round(ev.duration_ms)}ms)` : ""}
                              </span>
                            </div>
                            <div className="text-xs text-slate-800 mt-0.5">{ev.summary}</div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </details>

                <details className="sentinel-card p-4">
                  <summary className="cursor-pointer flex items-center justify-between text-xs font-bold uppercase tracking-wider text-slate-800">
                    <span>
                      Persisted HTTP &amp; Session Request Logs ({runDetail?.requests?.length || 0} rows)
                    </span>
                    <ChevronDown className="h-4 w-4 text-slate-700" />
                  </summary>
                  <div className="mt-3 overflow-x-auto max-h-64 overflow-y-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="text-[11px] font-bold uppercase text-slate-700 border-b border-slate-200">
                        <tr>
                          <th className="py-2 pr-3">#</th>
                          <th className="py-2 pr-3">Method</th>
                          <th className="py-2 pr-3">Status</th>
                          <th className="py-2 pr-3">Latency</th>
                          <th className="py-2 pr-3">Outcome</th>
                          <th className="py-2 pr-3">Time</th>
                          <th className="py-2">Detail</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200">
                        {(runDetail?.requests || []).map((r) => (
                          <tr key={r.id}>
                            <td className="py-2 pr-3 font-mono font-semibold text-slate-900">{r.sequence_no}</td>
                            <td className="py-2 pr-3 font-semibold text-slate-900">{r.method}</td>
                            <td className="py-2 pr-3 font-mono font-semibold text-slate-900">{r.status_code ?? "ERR"}</td>
                            <td className="py-2 pr-3 font-mono text-slate-800">{r.latency_ms}ms</td>
                            <td className="py-2 pr-3">
                              <span className={`rounded px-2 py-0.5 text-[10px] font-bold border ${statusChip(r.outcome)}`}>
                                {r.outcome}
                              </span>
                            </td>
                            <td className="py-2 pr-3 font-mono text-[11px] text-slate-700">
                              {new Date(r.sent_at).toLocaleTimeString()}
                            </td>
                            <td className="py-2 font-mono text-[11px] text-slate-800 truncate max-w-md">
                              {r.error_detail || r.response_preview || "OK"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </details>

                {runDetail?.incident && (
                  <details className="sentinel-card p-4" open>
                    <summary className="cursor-pointer flex items-center justify-between text-xs font-bold uppercase tracking-wider text-slate-800 mb-3">
                      <span>Incident Root Cause &amp; Verification Report ({runDetail.incident.incident_id})</span>
                      <ChevronDown className="h-4 w-4 text-slate-700" />
                    </summary>
                    <IncidentInvestigationPanel
                      incident={runDetail.incident}
                      actionLoading={automationRunning}
                      onAiResolve={() => runStartAutomation(activeRun.id, runDetail.incident!.incident_id)}
                    />
                  </details>
                )}
              </div>
            </div>
          )}

          {/* Persistent Trigger History Table */}
          <div className="sentinel-card p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-800">
                <History className="h-4 w-4 text-sky-600" />
                Trigger History ({triggerRuns.length})
              </div>
              <div className="flex flex-wrap gap-2">
                <select
                  value={historyOriginFilter}
                  onChange={(e) => setHistoryOriginFilter(e.target.value)}
                  className="sentinel-input w-40 text-xs py-1.5"
                >
                  <option value="ALL">All Origins</option>
                  <option value="MANUAL_ASSESSMENT">Mode A Live</option>
                  <option value="CONTROLLED_TEST">Mode B Controlled</option>
                </select>
                <select
                  value={historyStatusFilter}
                  onChange={(e) => setHistoryStatusFilter(e.target.value)}
                  className="sentinel-input w-36 text-xs py-1.5"
                >
                  <option value="ALL">All Statuses</option>
                  <option value="RUNNING">RUNNING</option>
                  <option value="COMPLETED">COMPLETED</option>
                  <option value="STOPPED">STOPPED</option>
                  <option value="FAILED">FAILED</option>
                </select>
                <input
                  type="text"
                  value={historyScenarioFilter === "ALL" ? "" : historyScenarioFilter}
                  onChange={(e) => setHistoryScenarioFilter(e.target.value.trim() || "ALL")}
                  placeholder="Exact scenario..."
                  className="sentinel-input w-40 text-xs py-1.5"
                />
              </div>
            </div>

            {triggerRuns.length === 0 ? (
              <div className="text-xs font-medium text-slate-700 py-4 text-center">
                No triggers recorded yet.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-[11px] font-bold uppercase text-slate-700 border-b border-slate-200">
                    <tr>
                      <th className="py-2 pr-3">Scenario</th>
                      <th className="py-2 pr-3">Origin</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 pr-3">OK/Total</th>
                      <th className="py-2 pr-3">Latency</th>
                      <th className="py-2 pr-3">Incident</th>
                      <th className="py-2 pr-3">Started</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {triggerRuns.map((tr) => (
                      <tr
                        key={tr.id}
                        onClick={() => setActiveRunId(tr.id)}
                        className={`cursor-pointer transition-colors ${
                          activeRunId === tr.id ? "bg-sky-50" : "hover:bg-slate-50"
                        }`}
                      >
                        <td className="py-2.5 pr-3 font-bold text-slate-900">{tr.scenario}</td>
                        <td className="py-2.5 pr-3 text-xs font-mono text-slate-800">{tr.execution_origin}</td>
                        <td className="py-2.5 pr-3">
                          <span className={`rounded px-2 py-0.5 text-[10px] font-bold border ${statusChip(tr.status)}`}>
                            {tr.status}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3 font-mono font-semibold text-slate-900">
                          {tr.stats?.requests_succeeded ?? 0}/{tr.stats?.requests_sent ?? 0}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-800">
                          {tr.stats?.avg_latency_ms != null ? `${tr.stats.avg_latency_ms}ms` : "—"}
                        </td>
                        <td className="py-2.5 pr-3 font-mono font-semibold text-sky-700">{tr.incident_id || "—"}</td>
                        <td className="py-2.5 pr-3 text-xs text-slate-700">
                          {new Date(tr.started_at).toLocaleString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
