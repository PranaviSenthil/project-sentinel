import { useQuery } from "@tanstack/react-query";
import { Activity, Cpu, HardDrive, History, Server } from "lucide-react";
import { apiFetch } from "@/lib/api";

interface ResourceRow {
  id: string;
  external_resource_id: string;
  name: string;
  resource_type: string;
  provider: string;
  region?: string;
  environment: string;
  health_status: string;
  monitoring_status: string;
  permissions_verified: boolean;
  last_collected_at?: string;
  metadata?: Record<string, unknown>;
}

interface TransitionRow {
  id: string;
  resource_id: string;
  resource_type: string;
  previous_status: string | null;
  new_status: string;
  previous_health: string | null;
  new_health: string | null;
  source: string;
  ssm_command_id: string | null;
  transitioned_at: string;
}

export function InfrastructurePage() {
  const { data: resources = [], isLoading } = useQuery({
    queryKey: ["resources"],
    queryFn: () => apiFetch<ResourceRow[]>("/api/v1/resources"),
    refetchInterval: 15000,
  });

  const { data: transitions = [] } = useQuery({
    queryKey: ["resource-transitions"],
    queryFn: () => apiFetch<TransitionRow[]>("/api/v1/resources/transitions?limit=50"),
    refetchInterval: 15000,
  });

  const containers = resources.filter((r) => r.resource_type === "DOCKER_CONTAINER");

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-bold text-slate-900">Infrastructure Inventory &amp; Container Runtime</h1>
        <p className="text-xs text-slate-700">
          EC2 instances, EBS volumes, Ubuntu host OS, AWS SSM agent, Docker Engine, and dynamically discovered containers.
        </p>
      </div>

      {/* Docker Container Runtime Grid */}
      {containers.length > 0 && (
        <div className="sentinel-card p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <Cpu className="h-4 w-4 text-sky-600" /> Discovered Docker Containers ({containers.length})
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
            {containers.map((c) => {
              const m = (c.metadata || {}) as Record<string, unknown>;
              const isOneShot = m.lifecycle_kind === "ONE_SHOT_COMPLETED";
              return (
                <div key={c.id} className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-xs space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-slate-900 truncate">{c.name}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-bold border ${
                        isOneShot
                          ? "bg-slate-100 text-slate-700 border-slate-300"
                          : c.monitoring_status === "HEALTHY"
                          ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                          : "bg-red-50 text-red-700 border-red-200"
                      }`}
                    >
                      {String(m.display_state || c.health_status)}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-700 truncate">
                    {String(m.image || "—")}
                  </div>
                  <div className="text-[11px] text-slate-600">
                    Role: <strong>{isOneShot ? "Completed one-shot container" : "Long-running service"}</strong>
                  </div>
                  <div className="text-[11px] text-slate-600">
                    CPU: <strong>{m.cpu_percent != null ? `${m.cpu_percent}%` : "—"}</strong> • Mem:{" "}
                    <strong>{m.mem_percent != null ? `${m.mem_percent}%` : "—"}</strong> • PIDs:{" "}
                    <strong>{m.pids != null ? String(m.pids) : "—"}</strong>
                  </div>
                  {Array.isArray(m.ports) && m.ports.length > 0 && (
                    <div className="font-mono text-[10px] text-slate-700 truncate">
                      Ports: {(m.ports as string[]).join(", ")}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* All Resources Inventory Table */}
      <div className="sentinel-card overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 text-xs font-bold uppercase tracking-wider text-slate-600 flex items-center gap-2">
          <HardDrive className="h-3.5 w-3.5 text-sky-600" />
          Workspace Resource Registry ({resources.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-700 uppercase">
              <tr>
                <th className="px-4 py-3">Resource</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Provider / Region</th>
                <th className="px-4 py-3">Environment</th>
                <th className="px-4 py-3">Health</th>
                <th className="px-4 py-3">Permissions</th>
                <th className="px-4 py-3">Last Synced</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {isLoading ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-700">
                    Loading discovered resources...
                  </td>
                </tr>
              ) : resources.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-700">
                    No resources discovered yet. Connect and test an integration in the Integration Center.
                  </td>
                </tr>
              ) : (
                resources.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-50">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <Server className="h-4 w-4 text-sky-600 shrink-0" />
                        <div>
                          <div className="font-semibold text-slate-900">{r.name}</div>
                          <div className="font-mono text-[11px] text-slate-700">{r.external_resource_id}</div>
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono">{r.resource_type}</td>
                    <td className="px-4 py-3">{r.provider} ({r.region || "—"})</td>
                    <td className="px-4 py-3">{r.environment}</td>
                    <td className="px-4 py-3">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-semibold border ${
                          ["RUNNING", "HEALTHY"].includes(r.health_status)
                            ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                            : "bg-amber-50 text-amber-700 border-amber-200"
                        }`}
                      >
                        {r.health_status}
                      </span>
                    </td>
                    <td className="px-4 py-3">{r.permissions_verified ? "Verified" : "Unverified"}</td>
                    <td className="px-4 py-3 text-slate-700">
                      {r.last_collected_at ? new Date(r.last_collected_at).toLocaleString() : "—"}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Resource State Transitions */}
      <div className="sentinel-card p-4 space-y-3">
        <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-600">
          <History className="h-3.5 w-3.5 text-sky-600" />
          Historical Resource State Transitions ({transitions.length})
        </div>
        {transitions.length === 0 ? (
          <div className="text-xs text-slate-700 py-3">
            No resource state transitions recorded yet (all tracked resources remained stable).
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-slate-700 uppercase text-[11px]">
                <tr>
                  <th className="py-2 pr-3">Time</th>
                  <th className="py-2 pr-3">Resource</th>
                  <th className="py-2 pr-3">Health Transition</th>
                  <th className="py-2 pr-3">Source</th>
                  <th className="py-2">SSM Command</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {transitions.map((t) => (
                  <tr key={t.id}>
                    <td className="py-2 pr-3 font-mono text-slate-700">{new Date(t.transitioned_at).toLocaleString()}</td>
                    <td className="py-2 pr-3 font-semibold text-slate-900">{t.resource_id} ({t.resource_type})</td>
                    <td className="py-2 pr-3 font-mono">
                      <Activity className="h-3 w-3 inline mr-1 text-sky-600" />
                      {t.previous_health || "?"} → {t.new_health || t.new_status}
                    </td>
                    <td className="py-2 pr-3">{t.source}</td>
                    <td className="py-2 font-mono text-[11px] text-slate-700">{t.ssm_command_id || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
