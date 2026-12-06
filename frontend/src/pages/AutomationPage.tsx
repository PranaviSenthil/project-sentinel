import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, AlertOctagon, Check, Database, Plus, RefreshCw, ShieldCheck, X } from "lucide-react";
import { apiFetch } from "@/lib/api";

export function AutomationPage() {
  const queryClient = useQueryClient();
  const [policyName, setPolicyName] = useState("");
  const [env, setEnv] = useState("STAGING");
  const [actionId, setActionId] = useState("RESTART_DOCKER_CONTAINER");
  const [opFeedback, setOpFeedback] = useState<string | null>(null);

  const { data: stopState } = useQuery({
    queryKey: ["emergency-stop"],
    queryFn: () => apiFetch<{ active: boolean; reason?: string }>("/api/v1/workspaces/emergency-stop"),
  });

  const { data: policies = [] } = useQuery({
    queryKey: ["policies"],
    queryFn: () => apiFetch<Array<{ id: string; name: string; environment: string; enabled: boolean; live_execution_enabled: boolean; allowed_actions: string[] }>>("/api/v1/policies"),
  });

  const { data: approvals = [] } = useQuery({
    queryKey: ["approvals"],
    queryFn: () => apiFetch<Array<{ id: string; incident_id: string; action_id: string; target_resource_id: string; status: string; requested_by: string }>>("/api/v1/approvals"),
  });

  const { data: executions = [] } = useQuery({
    queryKey: ["executions"],
    queryFn: () => apiFetch<Array<{ id: string; incident_id: string; action_id: string; target_resource_id: string; mode: string; status: string; error?: string }>>("/api/v1/recovery/executions"),
    refetchInterval: 10000,
  });

  const { data: verifications = [] } = useQuery({
    queryKey: ["verifications"],
    queryFn: () => apiFetch<Array<{ id: string; recovery_execution_id: string; incident_id: string; status: string; consecutive_passes: number; required_passes: number }>>("/api/v1/recovery/verifications?limit=25"),
    refetchInterval: 10000,
  });

  const { data: jobs = [] } = useQuery({
    queryKey: ["autonomous-jobs"],
    queryFn: () =>
      apiFetch<
        Array<{
          id: string;
          job_type: string;
          status: string;
          progress_stage: string;
          progress_detail?: string;
          progress_message?: string;
          started_at?: string;
          completed_at?: string;
          result?: {
            incident_id?: string;
            policy_decision?: string;
            validation_status?: string;
            recovery_status?: string | null;
            verification_status?: string | null;
            detection_latency_ms?: number | null;
            ai_duration_ms?: number | null;
            recovery_duration_ms?: number | null;
            verification_duration_ms?: number | null;
            total_resolution_ms?: number | null;
            agent_stages?: Array<{
              agent_name: string;
              status: string;
              duration_ms?: number | null;
              model_id?: string | null;
            }>;
          } | null;
        }>
      >("/api/v1/jobs?limit=10"),
    refetchInterval: (query) =>
      query.state.data?.some((j) => j.status === "RUNNING" || j.status === "QUEUED") ? 2000 : 8000,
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
          last_error?: string;
        };
        ssm_live_recovery_enabled: boolean;
        auto_live_recovery_enabled: boolean;
        fault_injection_enabled?: boolean;
        ssm_recovery_document: string;
        approved_recovery_containers?: string[];
        policy_limits?: {
          default_max_retries: number;
          default_cooldown_seconds: number;
        };
      }>("/api/v1/system/persistence"),
    refetchInterval: 10000,
  });

  const { data: overviewStats } = useQuery({
    queryKey: ["analytics-overview"],
    queryFn: () =>
      apiFetch<{
        recoveries_total: number;
        recoveries_succeeded: number;
        recovery_success_rate_pct?: number | null;
        escalated_incidents?: number;
        pending_approvals: number;
      }>("/api/v1/analytics/overview"),
    refetchInterval: 15000,
  });

  const { data: catalog = [] } = useQuery({
    queryKey: ["recovery-catalog"],
    queryFn: () =>
      apiFetch<
        Array<{
          incident: string;
          action_id: string;
          operation: string;
          adapter: string;
          execution_support: string;
          requires_approval: boolean;
        }>
      >("/api/v1/recovery/catalog"),
  });

  const { data: learningMetrics } = useQuery({
    queryKey: ["learning-metrics"],
    queryFn: () =>
      apiFetch<{
        total_learning_records: number;
        recovery_effectiveness_pct?: number | null;
      }>("/api/v1/learning/metrics"),
    refetchInterval: 20000,
  });

  const toggleEmergencyStop = async () => {
    const next = !stopState?.active;
    await apiFetch("/api/v1/workspaces/emergency-stop", {
      method: "POST",
      body: JSON.stringify({
        active: next,
        reason: next ? "Operator triggered emergency stop" : "Operator cleared emergency stop",
      }),
    });
    await queryClient.invalidateQueries({ queryKey: ["emergency-stop"] });
  };

  const createPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policyName.trim()) return;
    await apiFetch("/api/v1/policies", {
      method: "POST",
      body: JSON.stringify({
        name: policyName,
        environment: env,
        allowed_actions: [actionId],
        require_human_approval: env === "PRODUCTION",
        live_execution_enabled: false,
      }),
    });
    setPolicyName("");
    await queryClient.invalidateQueries({ queryKey: ["policies"] });
  };

  const decideApproval = async (id: string, decision: "APPROVED" | "REJECTED") => {
    setOpFeedback(null);
    const res = await apiFetch<{
      status: string;
      autonomous_resume?: {
        recovery_execution?: { status: string; mode: string; action_id: string } | null;
        verification_result?: { status: string } | null;
      } | null;
    }>(`/api/v1/approvals/${id}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision, reason: `${decision} from Automation Console` }),
    });
    if (res.autonomous_resume?.recovery_execution) {
      const r = res.autonomous_resume.recovery_execution;
      const v = res.autonomous_resume.verification_result;
      setOpFeedback(
        `Decision ${res.status} -> Autonomous resume executed ${r.action_id} (${r.mode}): ${r.status}${v ? ` • Verification: ${v.status}` : ""}`
      );
    } else {
      setOpFeedback(`Approval updated: ${res.status}`);
    }
    await queryClient.invalidateQueries({ queryKey: ["approvals"] });
    await queryClient.invalidateQueries({ queryKey: ["executions"] });
    await queryClient.invalidateQueries({ queryKey: ["verifications"] });
    await queryClient.invalidateQueries({ queryKey: ["autonomous-jobs"] });
  };

  const replayBuffer = async () => {
    const res = await apiFetch<{ replayed: number }>("/api/v1/system/persistence/replay", { method: "POST" });
    setOpFeedback(`Replayed ${res.replayed} buffered telemetry record(s) to PostgreSQL.`);
    await queryClient.invalidateQueries({ queryKey: ["system-persistence"] });
  };

  const verifyExec = async (execId: string) => {
    await apiFetch(`/api/v1/recovery/executions/${execId}/verify`, { method: "POST" });
    await queryClient.invalidateQueries({ queryKey: ["executions"] });
    await queryClient.invalidateQueries({ queryKey: ["verifications"] });
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-slate-900">Automation & Self-Healing Control</h1>
          <p className="text-xs text-slate-700">
            Deterministic recovery policies, human approval gates, execution ledger, and emergency stop.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void toggleEmergencyStop()}
          className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-sm font-bold shadow-sm border ${
            stopState?.active
              ? "bg-red-600 text-white border-red-700 hover:bg-red-700"
              : "bg-red-50 text-red-700 border-red-200 hover:bg-red-100"
          }`}
        >
          <AlertOctagon className="h-4 w-4" />
          {stopState?.active ? "EMERGENCY STOP ACTIVE (Click to Clear)" : "Emergency Stop"}
        </button>
      </div>

      {/* Autonomous Persistence & SSM Recovery Posture */}
      {sysPers && (
        <div className="sentinel-card p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-4">
            <div className="flex items-center gap-2">
              <Database className="h-4 w-4 text-sky-600" />
              <span className="text-slate-700">DB Persistence:</span>
              <span className={`font-bold ${sysPers.persistence.connected ? "text-emerald-700" : "text-red-700"}`}>
                {sysPers.persistence.connected ? `Connected (${sysPers.persistence.mode})` : "Degraded (Buffering Locally)"}
              </span>
            </div>
            <div>
              <span className="text-slate-700">Buffered Queue:</span>{" "}
              <strong className="text-slate-900">
                {sysPers.persistence.buffered_pending ?? sysPers.persistence.buffered_telemetry_count ?? 0} pending
              </strong>
            </div>
            <div>
              <span className="text-slate-700">SSM Live Recovery:</span>{" "}
              <strong className={sysPers.ssm_live_recovery_enabled ? "text-emerald-700" : "text-amber-700"}>
                {sysPers.ssm_live_recovery_enabled ? `Armed (${sysPers.ssm_recovery_document})` : "Gated / Dry-Run Default"}
              </strong>
            </div>
            <div>
              <span className="text-slate-700">Authorized Targets:</span>{" "}
              <strong className="font-mono text-slate-900">
                {(sysPers.approved_recovery_containers && sysPers.approved_recovery_containers.length > 0)
                  ? sysPers.approved_recovery_containers.join(", ")
                  : "None armed"}
              </strong>
            </div>
            {sysPers.policy_limits && (
              <div>
                <span className="text-slate-700">Guardrails:</span>{" "}
                <strong className="text-slate-800">
                  Max {sysPers.policy_limits.default_max_retries} retries • {sysPers.policy_limits.default_cooldown_seconds}s cooldown
                </strong>
              </div>
            )}
          </div>
          {(sysPers.persistence.buffered_pending ?? sysPers.persistence.buffered_telemetry_count ?? 0) > 0 && (
            <button type="button" onClick={() => void replayBuffer()} className="sentinel-btn-secondary text-xs py-1 px-2.5">
              <RefreshCw className="h-3.5 w-3.5" /> Replay Buffer Now
            </button>
          )}
        </div>
      )}

      {opFeedback && (
        <div className="rounded-xl border border-sky-200 bg-sky-50 px-4 py-2.5 text-xs font-medium text-sky-800">
          {opFeedback}
        </div>
      )}

      {/* Self-Healing Operational Posture KPIs */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="sentinel-card p-3.5">
          <div className="text-[11px] text-slate-700">Live Recoveries / Success Rate</div>
          <div className="text-lg font-bold text-slate-900 mt-0.5">
            {overviewStats?.recoveries_succeeded ?? 0} / {overviewStats?.recoveries_total ?? 0}
            {overviewStats?.recovery_success_rate_pct != null ? (
              <span className="ml-2 text-xs text-emerald-700">({overviewStats.recovery_success_rate_pct}%)</span>
            ) : null}
          </div>
        </div>
        <div className="sentinel-card p-3.5">
          <div className="text-[11px] text-slate-700">Pending Approvals / Escalated</div>
          <div className="text-lg font-bold text-slate-900 mt-0.5">
            {overviewStats?.pending_approvals ?? 0} pending • {overviewStats?.escalated_incidents ?? 0} escalated
          </div>
        </div>
        <div className="sentinel-card p-3.5">
          <div className="text-[11px] text-slate-700">Fault Injection Control</div>
          <div className="text-sm font-bold mt-1 text-slate-900">
            {sysPers?.fault_injection_enabled ? "Authorized (sentinel-validation-worker)" : "Gated (Awaiting AWS Setup)"}
          </div>
        </div>
        <div className="sentinel-card p-3.5">
          <div className="text-[11px] text-slate-700">Historical Learning Records</div>
          <div className="text-lg font-bold text-slate-900 mt-0.5">
            {learningMetrics?.total_learning_records ?? 0}
            {learningMetrics?.recovery_effectiveness_pct != null ? (
              <span className="ml-2 text-xs text-sky-700">({learningMetrics.recovery_effectiveness_pct}% effective)</span>
            ) : null}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Policies */}
        <div className="sentinel-card p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <ShieldCheck className="h-4 w-4 text-sky-600" /> Recovery Policies
          </div>
          <form onSubmit={createPolicy} className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input
              value={policyName}
              onChange={(e) => setPolicyName(e.target.value)}
              placeholder="Policy name"
              className="sentinel-input text-xs"
            />
            <select value={env} onChange={(e) => setEnv(e.target.value)} className="sentinel-input text-xs">
              <option value="STAGING">STAGING</option>
              <option value="PRODUCTION">PRODUCTION</option>
            </select>
            <select value={actionId} onChange={(e) => setActionId(e.target.value)} className="sentinel-input text-xs">
              <option value="RESTART_DOCKER_CONTAINER">RESTART_DOCKER_CONTAINER</option>
              <option value="SCALE_ECS_SERVICE">SCALE_ECS_SERVICE</option>
              <option value="ROLLBACK_DEPLOYMENT">ROLLBACK_DEPLOYMENT</option>
            </select>
            <button type="submit" className="sentinel-btn-primary text-xs sm:col-span-3">
              <Plus className="h-3.5 w-3.5" /> Create Safe Policy (Dry-Run Default)
            </button>
          </form>

          <div className="space-y-2">
            {policies.map((p) => (
              <div key={p.id} className="sentinel-subcard p-3 text-xs flex justify-between items-center">
                <div>
                  <div className="font-semibold text-slate-900">{p.name} ({p.environment})</div>
                  <div className="font-mono text-slate-700">{(p.allowed_actions || []).join(", ")}</div>
                </div>
                <span className="rounded bg-white border border-slate-200 px-2 py-0.5 text-[11px]">
                  {p.live_execution_enabled ? "Live Armed" : "Dry-Run Only"}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Approvals */}
        <div className="sentinel-card p-5 space-y-4">
          <div className="text-sm font-bold text-slate-900">Human Approval Queue</div>
          <div className="space-y-2">
            {approvals.length === 0 ? (
              <p className="text-xs text-slate-700">No pending or historical approval requests.</p>
            ) : (
              approvals.map((a) => (
                <div key={a.id} className="sentinel-subcard p-3 text-xs flex flex-wrap justify-between items-center gap-2">
                  <div>
                    <div className="font-mono font-semibold text-slate-900">{a.action_id}</div>
                    <div className="text-slate-700">
                      {a.target_resource_id} • {a.incident_id} • <strong>{a.status}</strong>
                    </div>
                  </div>
                  {a.status === "PENDING" && (
                    <div className="flex gap-1.5">
                      <button
                        type="button"
                        onClick={() => void decideApproval(a.id, "APPROVED")}
                        className="rounded-lg bg-emerald-600 text-white px-2.5 py-1 inline-flex items-center gap-1"
                      >
                        <Check className="h-3 w-3" /> Approve
                      </button>
                      <button
                        type="button"
                        onClick={() => void decideApproval(a.id, "REJECTED")}
                        className="rounded-lg bg-red-600 text-white px-2.5 py-1 inline-flex items-center gap-1"
                      >
                        <X className="h-3 w-3" /> Reject
                      </button>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Executions Ledger */}
      <div className="sentinel-card p-5 space-y-3">
        <div className="text-sm font-bold text-slate-900">Recovery Executions &amp; Verification</div>
        <div className="space-y-2">
          {executions.length === 0 ? (
            <p className="text-xs text-slate-700">No recovery executions recorded yet.</p>
          ) : (
            executions.map((ex) => {
              const ver = verifications.find((v) => v.recovery_execution_id === ex.id);
              return (
                <div key={ex.id} className="sentinel-subcard p-3 text-xs flex flex-wrap justify-between items-center gap-2">
                  <div>
                    <span className="font-mono font-semibold text-slate-900">{ex.action_id}</span>
                    <span className="text-slate-700 ml-2">
                      ({ex.mode}) • {ex.target_resource_id} • Status: <strong>{ex.status}</strong>
                    </span>
                    {ver && (
                      <span className="ml-2 rounded-full bg-white border border-slate-200 px-2 py-0.5 text-[11px] font-semibold">
                        Verify: {ver.status} ({ver.consecutive_passes}/{ver.required_passes})
                      </span>
                    )}
                    {ex.error && <div className="text-red-600 mt-0.5">{ex.error}</div>}
                  </div>
                  <button type="button" onClick={() => void verifyExec(ex.id)} className="sentinel-btn-secondary text-xs py-1 px-2.5">
                    Run Verification
                  </button>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Autonomous Orchestrator Workflows */}
      <div className="sentinel-card p-5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <Activity className="h-4 w-4 text-sky-600" /> Autonomous Incident Lifecycles &amp; Measured Latencies
          </div>
          {sysPers && (
            <span className="text-[11px] font-medium text-emerald-700">
              DB Persistence: {sysPers.persistence.connected ? `Durable (${sysPers.persistence.mode})` : "Buffered Offline"}
            </span>
          )}
        </div>
        {jobs.length === 0 ? (
          <p className="text-xs text-slate-700">No autonomous workflow jobs recorded yet.</p>
        ) : (
          <div className="space-y-3">
            {jobs.map((j) => {
              const res = j.result || undefined;
              const stages = res?.agent_stages || [];
              return (
                <div key={j.id} className="sentinel-subcard p-3.5 text-xs space-y-2.5">
                  <div className="flex flex-wrap justify-between items-center gap-2">
                    <div>
                      <span className="font-mono font-bold text-slate-900">{j.progress_stage}</span>
                      <span className="text-slate-600 ml-2">• {j.progress_detail || j.progress_message || j.job_type}</span>
                      {res?.incident_id && (
                        <span className="ml-2 font-mono text-sky-700 font-semibold">({res.incident_id})</span>
                      )}
                    </div>
                    <span className="rounded-full border border-slate-200 bg-white px-2.5 py-0.5 text-[11px] font-bold">
                      {j.status}
                    </span>
                  </div>

                  {res && (
                    <>
                      <div className="flex flex-wrap gap-2 text-[11px]">
                        <span className="rounded bg-white border border-slate-200 px-2 py-0.5">
                          Detection: <strong>{res.detection_latency_ms != null ? `${res.detection_latency_ms} ms` : "—"}</strong>
                        </span>
                        <span className="rounded bg-white border border-slate-200 px-2 py-0.5">
                          4-Agent AI: <strong>{res.ai_duration_ms != null ? `${(res.ai_duration_ms / 1000).toFixed(1)}s` : "—"}</strong>
                        </span>
                        <span className="rounded bg-white border border-slate-200 px-2 py-0.5">
                          Policy: <strong>{res.policy_decision || "—"}</strong>
                        </span>
                        <span className="rounded bg-white border border-slate-200 px-2 py-0.5">
                          Recovery: <strong>{res.recovery_status || "SKIPPED"}</strong>
                          {res.recovery_duration_ms != null ? ` (${res.recovery_duration_ms} ms)` : ""}
                        </span>
                        <span className="rounded bg-white border border-slate-200 px-2 py-0.5">
                          Verify: <strong>{res.verification_status || "—"}</strong>
                        </span>
                        <span className="rounded bg-sky-50 border border-sky-200 text-sky-800 px-2 py-0.5">
                          Total Resolution: <strong>{res.total_resolution_ms != null ? `${(res.total_resolution_ms / 1000).toFixed(1)}s` : "—"}</strong>
                        </span>
                      </div>

                      {stages.length > 0 && (
                        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-1">
                          {stages.map((st) => (
                            <div key={st.agent_name} className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-[11px]">
                              <div className="font-semibold text-slate-800 truncate">{st.agent_name.replace(/_agent$/, "").toUpperCase()}</div>
                              <div className="text-slate-700">
                                {st.status} {st.duration_ms != null ? `• ${Math.round(st.duration_ms)}ms` : ""}
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
      {/* Self-Healing Recovery Action Catalog */}
      {catalog.length > 0 && (
        <div className="sentinel-card p-5 space-y-3">
          <div className="text-sm font-bold text-slate-900">Supported Self-Healing Action Catalog</div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[11px] uppercase text-slate-700 border-b border-slate-200">
                <tr>
                  <th className="py-1.5 pr-3">Incident</th>
                  <th className="py-1.5 pr-3">Action</th>
                  <th className="py-1.5 pr-3">Adapter</th>
                  <th className="py-1.5 pr-3">Support Mode</th>
                  <th className="py-1.5">Approval Gate</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {catalog.map((c) => (
                  <tr key={`${c.incident}-${c.action_id}`}>
                    <td className="py-1.5 pr-3 font-medium text-slate-900">{c.incident}</td>
                    <td className="py-1.5 pr-3 font-mono text-slate-700">{c.action_id} ({c.operation})</td>
                    <td className="py-1.5 pr-3 text-slate-600">{c.adapter}</td>
                    <td className="py-1.5 pr-3">
                      <span className="rounded bg-slate-100 border border-slate-200 px-1.5 py-0.5 text-[10px] font-semibold">
                        {c.execution_support}
                      </span>
                    </td>
                    <td className="py-1.5 text-slate-600">{c.requires_approval ? "Human Approval Required" : "Policy Auto-Eligible"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
