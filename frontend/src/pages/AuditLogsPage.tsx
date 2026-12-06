import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download, Search, Terminal } from "lucide-react";
import { apiFetch } from "@/lib/api";

interface AuditRow {
  id: string;
  actor: string;
  actor_role?: string;
  action: string;
  target_type: string;
  target_id: string;
  outcome: string;
  incident_id?: string;
  created_at: string;
}

interface SsmExecutionAuditRow {
  id: string;
  instance_id: string;
  document_name: string;
  ssm_command_id: string | null;
  status: string;
  response_code: number | null;
  execution_elapsed_ms: number | null;
  containers_discovered: number;
  metrics_collected: number;
  error_message: string | null;
  executed_at: string;
}

export function AuditLogsPage() {
  const [search, setSearch] = useState("");
  const [tab, setTab] = useState<"audit" | "ssm">("audit");

  const { data: logs = [] } = useQuery({
    queryKey: ["audit-logs"],
    queryFn: () => apiFetch<AuditRow[]>("/api/v1/audit-logs?limit=200"),
    refetchInterval: 15000,
  });

  const { data: ssmExecs = [] } = useQuery({
    queryKey: ["ssm-executions"],
    queryFn: () => apiFetch<SsmExecutionAuditRow[]>("/api/v1/monitoring/ssm-executions?limit=50"),
    refetchInterval: 15000,
  });

  const filtered = useMemo(() => {
    if (!search.trim()) return logs;
    const q = search.toLowerCase();
    return logs.filter(
      (l) =>
        l.actor.toLowerCase().includes(q) ||
        l.action.toLowerCase().includes(q) ||
        l.target_id.toLowerCase().includes(q) ||
        l.outcome.toLowerCase().includes(q)
    );
  }, [logs, search]);

  const exportCsv = () => {
    const header = "timestamp,actor,action,target_type,target_id,outcome,incident_id\n";
    const body = filtered
      .map((r) => `${r.created_at},${r.actor},${r.action},${r.target_type},${r.target_id},${r.outcome},${r.incident_id || ""}`)
      .join("\n");
    const blob = new Blob([header + body], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sentinel-audit-logs.csv";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-slate-900">Immutable Audit Trail &amp; SSM Execution History</h1>
          <p className="text-xs text-slate-700">
            Append-only history of authentication, restricted SSM diagnostic commands, investigations, policy verdicts, and approvals.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setTab("audit")}
            className={`px-3 py-1.5 rounded-xl text-xs font-semibold border ${
              tab === "audit" ? "bg-sky-600 text-white border-sky-600" : "bg-white text-slate-700 border-slate-200"
            }`}
          >
            Platform Audit ({filtered.length})
          </button>
          <button
            type="button"
            onClick={() => setTab("ssm")}
            className={`px-3 py-1.5 rounded-xl text-xs font-semibold border inline-flex items-center gap-1.5 ${
              tab === "ssm" ? "bg-sky-600 text-white border-sky-600" : "bg-white text-slate-700 border-slate-200"
            }`}
          >
            <Terminal className="h-3.5 w-3.5" /> SSM Command Runs ({ssmExecs.length})
          </button>
          <div className="relative">
            <Search className="h-4 w-4 text-slate-600 absolute left-3 top-2.5" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter audit logs..."
              className="sentinel-input pl-9 w-56"
            />
          </div>
          <button type="button" onClick={exportCsv} className="sentinel-btn-secondary text-xs">
            <Download className="h-4 w-4" /> Export CSV
          </button>
        </div>
      </div>

      {tab === "ssm" ? (
        <div className="sentinel-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-700 uppercase">
                <tr>
                  <th className="px-4 py-3">Executed</th>
                  <th className="px-4 py-3">Instance / Document</th>
                  <th className="px-4 py-3">SSM Command ID</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Duration</th>
                  <th className="px-4 py-3">Collected</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {ssmExecs.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-50">
                    <td className="px-4 py-2.5 font-mono text-slate-700">
                      {new Date(s.executed_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-800">
                      {s.instance_id} • {s.document_name}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-sky-700">{s.ssm_command_id || "—"}</td>
                    <td className="px-4 py-2.5 font-semibold">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] border ${
                          s.status === "Success"
                            ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                            : "bg-red-50 text-red-700 border-red-200"
                        }`}
                      >
                        {s.status}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono">
                      {s.execution_elapsed_ms != null ? `${s.execution_elapsed_ms} ms` : "—"}
                    </td>
                    <td className="px-4 py-2.5 text-slate-600">
                      {s.error_message || `${s.containers_discovered} containers • ${s.metrics_collected} records`}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="sentinel-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-700 uppercase">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Actor</th>
                  <th className="px-4 py-3">Action</th>
                  <th className="px-4 py-3">Target</th>
                  <th className="px-4 py-3">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filtered.map((row) => (
                  <tr key={row.id} className="hover:bg-slate-50">
                    <td className="px-4 py-2.5 font-mono text-slate-700">
                      {new Date(row.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 font-medium text-slate-800">{row.actor}</td>
                    <td className="px-4 py-2.5 font-mono text-sky-700">{row.action}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-600">
                      {row.target_type}:{row.target_id}
                    </td>
                    <td className="px-4 py-2.5 font-semibold">{row.outcome}</td>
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
