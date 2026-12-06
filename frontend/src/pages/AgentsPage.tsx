import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, Bot, Cpu, FlaskConical, ShieldCheck } from "lucide-react";
import { apiFetch } from "@/lib/api";

interface AgentStat {
  agent_name: string;
  configured_model: string;
  reasoning_effort: string;
  invocations: number;
  live_adaption_calls?: number;
  succeeded: number;
  failed: number;
  skipped: number;
  avg_duration_ms: number | null;
  total_tokens: number;
}

interface RecentInvocation {
  incident_id: string;
  agent_name: string;
  model_id: string;
  inference_mode: string;
  status: string;
  validation_outcome?: string | null;
  duration_ms: number;
  input_tokens?: number | null;
  output_tokens?: number | null;
  total_tokens: number;
  provider_request_id?: string | null;
  provider_status?: string | null;
  simulated: boolean;
  is_controlled_test?: boolean;
  trigger_run_id?: string | null;
  error?: string | null;
  started_at: string;
}

export function AgentsPage() {
  const [includeSimulated, setIncludeSimulated] = useState(false);
  const [includeControlledTests, setIncludeControlledTests] = useState(false);

  const { data } = useQuery({
    queryKey: ["agents-status", includeSimulated, includeControlledTests],
    queryFn: () =>
      apiFetch<{
        inference_mode: string;
        default_model: string;
        adaption_api_key_configured: boolean;
        use_chat_completions: boolean;
        live_incident_count: number;
        controlled_test_incident_count?: number;
        simulated_incident_count: number;
        agents: AgentStat[];
        recent_invocations: RecentInvocation[];
      }>(`/api/v1/agents/status?include_simulated=${includeSimulated}&include_controlled_tests=${includeControlledTests}`),
    refetchInterval: 10000,
  });

  const { data: modelsData } = useQuery({
    queryKey: ["adaption-models"],
    queryFn: () =>
      apiFetch<{ available: boolean; models: Array<{ id: string; owned_by: string }> }>("/api/v1/adaption/models"),
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-slate-900">AI Intelligence Center</h1>
          <p className="text-xs text-slate-700">
            Adaption Labs four-agent pipeline telemetry, model routing, and verified provider invocations.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <label className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={includeControlledTests}
              onChange={(e) => setIncludeControlledTests(e.target.checked)}
              className="rounded border-slate-300 text-sky-600"
            />
            Include Controlled Tests ({data?.controlled_test_incident_count ?? 0})
          </label>
          <label className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={includeSimulated}
              onChange={(e) => setIncludeSimulated(e.target.checked)}
              className="rounded border-slate-300 text-sky-600"
            />
            Include Demo Lab Runs ({data?.simulated_incident_count ?? 0})
          </label>
          <span className="rounded-lg border border-sky-200 bg-sky-50 px-3 py-1.5 font-medium text-sky-700">
            Mode: {data?.inference_mode || "—"} • Key: {data?.adaption_api_key_configured ? "Configured" : "Missing"}
          </span>
          <Link to="/demo-lab?tab=live-trigger" className="sentinel-btn-secondary text-xs py-1.5">
            <FlaskConical className="h-3.5 w-3.5 text-sky-600" /> Trigger &amp; Verify Agents
          </Link>
        </div>
      </div>

      {/* Pipeline Diagram */}
      <div className="sentinel-card p-5">
        <div className="flex items-center justify-between mb-4">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-700">
            Orchestration Pipeline ({data?.live_incident_count ?? 0} live incident(s))
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {(data?.agents || []).map((ag, idx) => (
            <div key={ag.agent_name} className="flex items-center gap-3">
              <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 min-w-[210px]">
                <div className="flex items-center justify-between">
                  <Bot className="h-4 w-4 text-sky-600" />
                  <span className="rounded bg-white border border-slate-200 px-2 py-0.5 text-[10px] font-mono text-slate-600">
                    effort={ag.reasoning_effort}
                  </span>
                </div>
                <div className="text-sm font-bold text-slate-900 mt-2">{ag.agent_name}</div>
                <div className="text-xs font-mono text-sky-700 mt-0.5">{ag.configured_model}</div>
                <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] text-slate-600">
                  <div>Calls: <strong>{ag.invocations}</strong></div>
                  <div>Avg ms: <strong>{ag.avg_duration_ms ?? "—"}</strong></div>
                  <div>Pass: <strong className="text-emerald-700">{ag.succeeded}</strong></div>
                  <div>Tokens: <strong>{ag.total_tokens.toLocaleString()}</strong></div>
                </div>
              </div>
              {idx < 3 && <ArrowRight className="h-4 w-4 text-slate-600 hidden xl:block" />}
            </div>
          ))}
          <ArrowRight className="h-4 w-4 text-slate-600 hidden xl:block" />
          <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-4 min-w-[190px]">
            <ShieldCheck className="h-4 w-4 text-emerald-700" />
            <div className="text-sm font-bold text-emerald-900 mt-2">Deterministic Policy</div>
            <div className="text-xs text-emerald-700 mt-0.5">AI cannot bypass rules</div>
          </div>
        </div>
      </div>

      {/* Recent Provider Invocations */}
      <div className="sentinel-card overflow-hidden">
        <div className="px-5 py-3 border-b border-slate-200 text-sm font-semibold text-slate-900">
          Recorded Agent Invocations ({data?.recent_invocations?.length ?? 0})
        </div>
        {(data?.recent_invocations?.length ?? 0) === 0 ? (
          <div className="p-6 text-center text-xs text-slate-700">
            No {includeSimulated ? "" : "live operational "}AI invocations yet. All monitored endpoints are currently healthy or awaiting an anomaly trigger.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-700 uppercase">
                <tr>
                  <th className="px-4 py-2.5">Timestamp</th>
                  <th className="px-4 py-2.5">Incident</th>
                  <th className="px-4 py-2.5">Agent / Model</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Latency</th>
                  <th className="px-4 py-2.5">Tokens (In/Out)</th>
                  <th className="px-4 py-2.5">Request ID</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(data?.recent_invocations || []).map((inv, idx) => (
                  <tr key={`${inv.incident_id}-${inv.agent_name}-${idx}`} className="hover:bg-slate-50">
                    <td className="px-4 py-2 font-mono text-slate-700">{new Date(inv.started_at).toLocaleTimeString()}</td>
                    <td className="px-4 py-2 font-mono text-slate-800">
                      {inv.incident_id}
                      {inv.simulated && <span className="ml-1.5 text-[10px] text-violet-600">(SIM)</span>}
                    </td>
                    <td className="px-4 py-2">
                      <div className="font-semibold text-slate-900">{inv.agent_name}</div>
                      <div className="font-mono text-[11px] text-sky-700">{inv.model_id}</div>
                    </td>
                    <td className="px-4 py-2 font-semibold">{inv.status}</td>
                    <td className="px-4 py-2 font-mono">{inv.duration_ms} ms</td>
                    <td className="px-4 py-2 font-mono">
                      {inv.total_tokens.toLocaleString()} ({inv.input_tokens ?? "—"}/{inv.output_tokens ?? "—"})
                    </td>
                    <td className="px-4 py-2 font-mono text-[11px] text-slate-700">
                      {inv.provider_request_id || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Discovered Hosted Models */}
      <div className="sentinel-card p-5">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 mb-3">
          <Cpu className="h-4 w-4 text-sky-600" />
          Discovered Adaption Hosted Models ({modelsData?.models.length ?? 0})
        </div>
        <div className="flex flex-wrap gap-2">
          {(modelsData?.models || []).map((m) => (
            <span key={m.id} className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-mono text-slate-700">
              {m.id}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}
