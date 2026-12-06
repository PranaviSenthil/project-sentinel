import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiFetch } from "@/lib/api";

export function AnalyticsPage() {
  const { data } = useQuery({
    queryKey: ["analytics-overview"],
    queryFn: () =>
      apiFetch<{
        incidents_total: number;
        simulated_incidents_total?: number;
        controlled_test_incidents_total?: number;
        controlled_test_runs_total?: number;
        resolved_incidents: number;
        recoveries_total: number;
        recoveries_succeeded: number;
        avg_investigation_ms: number | null;
        total_tokens_used: number;
        total_api_calls: number;
        docker_containers_total?: number;
        docker_containers_healthy?: number;
        ssm_executions_total?: number;
        ssm_executions_succeeded?: number;
        incidents_by_type: Record<string, number>;
        incidents_by_severity: Record<string, number>;
      }>("/api/v1/analytics/overview?include_simulated=false&include_controlled_tests=false"),
  });

  const typeChart = useMemo(
    () =>
      Object.entries(data?.incidents_by_type || {}).map(([name, count]) => ({
        name: name.replace(/_/g, " "),
        count,
      })),
    [data]
  );

  const exportReport = () => {
    const blob = new Blob([JSON.stringify(data || {}, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sentinel-analytics-report.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-bold text-slate-900">Operational Analytics & Reports</h1>
          <p className="text-xs text-slate-700">
            Calculated exclusively from recorded incident, inference, and recovery execution data.
          </p>
        </div>
        <button type="button" onClick={exportReport} className="sentinel-btn-secondary text-xs">
          <Download className="h-4 w-4" /> Export JSON Report
        </button>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="sentinel-card p-4">
          <div className="text-xs text-slate-700">Live Production Incidents</div>
          <div className="text-2xl font-bold text-slate-900 mt-1">{data?.incidents_total ?? 0}</div>
          <div className="text-[11px] text-slate-600 mt-0.5">
            Excluded: {data?.controlled_test_incidents_total ?? 0} test • {data?.simulated_incidents_total ?? 0} sim
          </div>
        </div>
        <div className="sentinel-card p-4">
          <div className="text-xs text-slate-700">Avg Investigation Latency</div>
          <div className="text-2xl font-bold text-sky-700 mt-1">
            {data?.avg_investigation_ms ? `${(data.avg_investigation_ms / 1000).toFixed(1)}s` : "—"}
          </div>
        </div>
        <div className="sentinel-card p-4">
          <div className="text-xs text-slate-700">Total Adaption API Calls</div>
          <div className="text-2xl font-bold text-slate-900 mt-1">{data?.total_api_calls ?? 0}</div>
        </div>
        <div className="sentinel-card p-4">
          <div className="text-xs text-slate-700">SSM &amp; Docker Health</div>
          <div className="text-2xl font-bold text-emerald-700 mt-1">
            {data?.docker_containers_healthy ?? 0}/{data?.docker_containers_total ?? 0}
          </div>
          <div className="text-[11px] text-slate-600 mt-0.5">
            SSM runs: {data?.ssm_executions_succeeded ?? 0}/{data?.ssm_executions_total ?? 0} OK
          </div>
        </div>
      </div>

      <div className="sentinel-card p-5">
        <div className="text-sm font-bold text-slate-900 mb-4">Incidents by Category</div>
        {typeChart.length === 0 ? (
          <div className="h-56 flex items-center justify-center text-xs text-slate-700">
            No incident records yet. Run a Demo Lab scenario or live monitor to populate analytics.
          </div>
        ) : (
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={typeChart}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                <XAxis dataKey="name" tick={{ fontSize: 10, fill: "#64748B" }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "#64748B" }} />
                <Tooltip />
                <Bar dataKey="count" fill="#0284C7" radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </div>
  );
}
