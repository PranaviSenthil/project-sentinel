import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, AlertTriangle, CheckCircle2, Cpu, FlaskConical, HardDrive, Network, Pause, Play, RefreshCw, Server } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiFetch } from "@/lib/api";

interface TelemetryRow {
  id: string;
  application_id?: string | null;
  resource_id: string;
  metric_name: string | null;
  observation_type?: string;
  numeric_value: number | null;
  unit: string | null;
  availability: string;
  freshness_status: string;
  source: string;
  observed_at: string;
  payload?: { status?: string; http_status?: number; message?: string };
}

interface ResourceRowFull {
  id: string;
  external_resource_id: string;
  name: string;
  resource_type: string;
  provider?: string;
  health_status?: string;
  monitoring_status?: string;
  last_collected_at?: string;
  metadata?: {
    container_id?: string;
    image?: string;
    image_name?: string;
    image_version?: string;
    state?: string;
    container_health?: string | null;
    exit_code?: number | null;
    uptime_text?: string | null;
    ports?: string[];
    cpu_percent?: number | null;
    mem_usage_mb?: number | null;
    mem_limit_mb?: number | null;
    mem_percent?: number | null;
    net_rx_bytes_cumulative?: number | null;
    net_tx_bytes_cumulative?: number | null;
    block_read_bytes_cumulative?: number | null;
    block_write_bytes_cumulative?: number | null;
    pids?: number | null;
    lifecycle_kind?: string;
    display_state?: string;
    ec2_instance_id?: string;
    ssm_command_id?: string;
  };
}

interface SsmExecutionRow {
  id: string;
  instance_id: string;
  document_name: string;
  ssm_command_id: string | null;
  status: string;
  execution_elapsed_ms: number | null;
  hostname: string | null;
  containers_discovered: number;
  metrics_collected: number;
  error_message: string | null;
  executed_at: string;
}

interface WorkerStatusResponse {
  background_worker_running: boolean;
  ssm_poll_interval_seconds?: number;
  aws_cloudwatch_poll_interval_seconds?: number;
  last_loop_at?: string | null;
  last_successful_collection_at?: string | null;
  last_db_write_at?: string | null;
  total_records_persisted?: number;
  db_write_errors?: number;
  failed_collection_attempts?: number;
  active_poll_count: number;
  monitored_applications: number;
  paused_applications: number;
  stale_applications: number;
}

export function LiveMonitoringPage() {
  const queryClient = useQueryClient();
  const [paused, setPaused] = useState(false);
  const [appFilter, setAppFilter] = useState("ALL");
  const [resourceFilter, setResourceFilter] = useState("ALL");
  const [sourceFilter, setSourceFilter] = useState("ALL");
  const [hoursWindow, setHoursWindow] = useState(24);
  const [pollingNow, setPollingNow] = useState(false);
  const [pollError, setPollError] = useState<string | null>(null);

  const { data: apps = [] } = useQuery({
    queryKey: ["applications"],
    queryFn: () => apiFetch<Array<{ id: string; name: string; monitoring_status: string; last_checked_at?: string }>>("/api/v1/applications"),
    refetchInterval: paused ? false : 10000,
  });

  const { data: resources = [] } = useQuery({
    queryKey: ["resources"],
    queryFn: () => apiFetch<ResourceRowFull[]>("/api/v1/resources"),
    refetchInterval: paused ? false : 10000,
  });

  const { data: ssmExecutions = [] } = useQuery({
    queryKey: ["ssm-executions"],
    queryFn: () => apiFetch<SsmExecutionRow[]>("/api/v1/monitoring/ssm-executions?limit=20"),
    refetchInterval: paused ? false : 15000,
  });

  const { data: workerStatus } = useQuery({
    queryKey: ["monitoring-status"],
    queryFn: () => apiFetch<WorkerStatusResponse>("/api/v1/monitoring/status"),
    refetchInterval: paused ? false : 8000,
  });

  const { data: telemetry = [] } = useQuery({
    queryKey: ["telemetry", appFilter, resourceFilter, sourceFilter, hoursWindow],
    queryFn: () => {
      const qs = new URLSearchParams({ limit: "800", hours: String(hoursWindow) });
      if (appFilter !== "ALL") qs.set("application_id", appFilter);
      if (resourceFilter !== "ALL") qs.set("resource_id", resourceFilter);
      if (sourceFilter !== "ALL") qs.set("source", sourceFilter);
      return apiFetch<TelemetryRow[]>(`/api/v1/telemetry?${qs.toString()}`);
    },
    refetchInterval: paused ? false : 8000,
  });

  const fmtTime = (iso: string) =>
    hoursWindow > 24
      ? new Date(iso).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })
      : new Date(iso).toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });

  const latencySeries = useMemo(() => {
    return [...telemetry]
      .filter((t) => t.metric_name === "http_response_latency_ms" && t.numeric_value !== null)
      .reverse()
      .slice(-40)
      .map((t) => ({ time: fmtTime(t.observed_at), latency_ms: t.numeric_value }));
  }, [telemetry, hoursWindow]);

  const statusSeries = useMemo(() => {
    return [...telemetry]
      .filter((t) => t.metric_name === "http_status_code" && t.numeric_value !== null)
      .reverse()
      .slice(-40)
      .map((t) => ({ time: fmtTime(t.observed_at), status_code: t.numeric_value }));
  }, [telemetry, hoursWindow]);

  const awsCpuSeries = useMemo(() => {
    return [...telemetry]
      .filter((t) => t.metric_name === "cpu_utilization" && t.numeric_value !== null)
      .reverse()
      .slice(-60)
      .map((t) => ({ time: fmtTime(t.observed_at), cpu: t.numeric_value, source: t.source }));
  }, [telemetry, hoursWindow]);

  const networkSeries = useMemo(() => {
    const byTs = new Map<string, { time: string; in_kb?: number; out_kb?: number }>();
    [...telemetry]
      .filter((t) => (t.metric_name === "network_in_bytes" || t.metric_name === "network_out_bytes") && t.numeric_value !== null)
      .reverse()
      .slice(-100)
      .forEach((t) => {
        const key = t.observed_at;
        const entry = byTs.get(key) || { time: fmtTime(t.observed_at) };
        const kb = Math.round(((t.numeric_value || 0) / 1024) * 100) / 100;
        if (t.metric_name === "network_in_bytes") entry.in_kb = kb;
        if (t.metric_name === "network_out_bytes") entry.out_kb = kb;
        byTs.set(key, entry);
      });
    return Array.from(byTs.values()).slice(-40);
  }, [telemetry, hoursWindow]);

  const ebsOpsSeries = useMemo(() => {
    const byTs = new Map<string, { time: string; read_ops?: number; write_ops?: number }>();
    [...telemetry]
      .filter((t) => (t.metric_name === "ebs_read_ops" || t.metric_name === "ebs_write_ops") && t.numeric_value !== null)
      .reverse()
      .slice(-100)
      .forEach((t) => {
        const key = t.observed_at;
        const entry = byTs.get(key) || { time: fmtTime(t.observed_at) };
        if (t.metric_name === "ebs_read_ops") entry.read_ops = t.numeric_value || 0;
        if (t.metric_name === "ebs_write_ops") entry.write_ops = t.numeric_value || 0;
        byTs.set(key, entry);
      });
    return Array.from(byTs.values()).slice(-40);
  }, [telemetry, hoursWindow]);

  const hostMemDiskSeries = useMemo(() => {
    const byTs = new Map<string, { time: string; memory_pct?: number; disk_pct?: number }>();
    [...telemetry]
      .filter(
        (t) =>
          (t.metric_name === "memory_utilization_percent" ||
            t.metric_name === "disk_utilization_percent" ||
            t.metric_name === "memory_utilization") &&
          t.numeric_value !== null
      )
      .reverse()
      .slice(-120)
      .forEach((t) => {
        const key = t.observed_at.slice(0, 19);
        const entry = byTs.get(key) || { time: fmtTime(t.observed_at) };
        if (t.metric_name === "memory_utilization_percent" || t.metric_name === "memory_utilization") {
          entry.memory_pct = t.numeric_value ?? undefined;
        }
        if (t.metric_name === "disk_utilization_percent") {
          entry.disk_pct = t.numeric_value ?? undefined;
        }
        byTs.set(key, entry);
      });
    return Array.from(byTs.values()).slice(-40);
  }, [telemetry, hoursWindow]);

  const containerMetricsSeries = useMemo(() => {
    const byTs = new Map<string, { time: string; cpu_pct?: number; mem_pct?: number; resource?: string }>();
    [...telemetry]
      .filter(
        (t) =>
          (t.metric_name === "container_cpu_percent" || t.metric_name === "container_memory_utilization_percent") &&
          t.numeric_value !== null
      )
      .reverse()
      .slice(-120)
      .forEach((t) => {
        const key = `${t.observed_at.slice(0, 19)}:${t.resource_id}`;
        const entry = byTs.get(key) || { time: `${fmtTime(t.observed_at)} (${t.resource_id})`, resource: t.resource_id };
        if (t.metric_name === "container_cpu_percent") entry.cpu_pct = t.numeric_value ?? undefined;
        if (t.metric_name === "container_memory_utilization_percent") entry.mem_pct = t.numeric_value ?? undefined;
        byTs.set(key, entry);
      });
    return Array.from(byTs.values()).slice(-40);
  }, [telemetry, hoursWindow]);

  const dockerContainers = useMemo(
    () => resources.filter((r) => r.resource_type === "DOCKER_CONTAINER"),
    [resources]
  );

  const latestSsm = ssmExecutions[0] || null;

  const healthStats = useMemo(() => {
    const availRows = telemetry.filter((t) => t.metric_name === "endpoint_availability" && t.numeric_value !== null);
    const total = availRows.length;
    const passed = availRows.filter((r) => (r.numeric_value ?? 0) >= 1.0).length;
    const failed = total - passed;
    const uptimePct = total > 0 ? Math.round((passed / total) * 1000) / 10 : null;
    const latestHealthy = availRows[0] ? (availRows[0].numeric_value ?? 0) >= 1.0 : true;
    return { total, passed, failed, uptimePct, latestHealthy };
  }, [telemetry]);

  const triggerManualPoll = async () => {
    if (apps.length === 0) return;
    setPollingNow(true);
    setPollError(null);
    try {
      const targetApps = appFilter === "ALL" ? apps : apps.filter((a) => a.id === appFilter);
      for (const a of targetApps) {
        await apiFetch(`/api/v1/applications/${a.id}/poll`, { method: "POST" });
      }
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["telemetry"] }),
        queryClient.invalidateQueries({ queryKey: ["applications"] }),
        queryClient.invalidateQueries({ queryKey: ["monitoring-status"] }),
        queryClient.invalidateQueries({ queryKey: ["resources"] }),
        queryClient.invalidateQueries({ queryKey: ["ssm-executions"] }),
      ]);
    } catch (err) {
      setPollError(err instanceof Error ? err.message : "Poll failed.");
    } finally {
      setPollingNow(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-slate-900">Live Telemetry & Monitoring</h1>
          <p className="text-xs text-slate-700">
            Unit-separated HTTP, AWS EC2, CloudWatch, Network, EBS, and verified infrastructure telemetry.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select value={appFilter} onChange={(e) => setAppFilter(e.target.value)} className="sentinel-input w-44">
            <option value="ALL">All Applications</option>
            {apps.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} ({a.monitoring_status})
              </option>
            ))}
          </select>

          <select value={resourceFilter} onChange={(e) => setResourceFilter(e.target.value)} className="sentinel-input w-48">
            <option value="ALL">All Resources</option>
            {resources.map((r) => (
              <option key={r.id} value={r.external_resource_id}>
                {r.name} ({r.resource_type})
              </option>
            ))}
          </select>

          <select value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)} className="sentinel-input w-40">
            <option value="ALL">All Sources</option>
            <option value="HTTP">HTTP Probe</option>
            <option value="AWS">AWS CloudWatch</option>
            <option value="AWS_SSM">AWS SSM (Host)</option>
            <option value="DOCKER_SSM">Docker via SSM</option>
          </select>

          <select value={hoursWindow} onChange={(e) => setHoursWindow(Number(e.target.value))} className="sentinel-input w-32">
            <option value={1}>Last 1 Hour</option>
            <option value={24}>Last 24 Hours</option>
            <option value={168}>Last 7 Days</option>
            <option value={720}>Last 30 Days</option>
          </select>

          <button type="button" onClick={() => setPaused(!paused)} className="sentinel-btn-secondary">
            {paused ? <Play className="h-4 w-4 text-emerald-600" /> : <Pause className="h-4 w-4 text-amber-600" />}
            {paused ? "Resume UI" : "Pause UI"}
          </button>

          <button type="button" disabled={pollingNow || apps.length === 0} onClick={() => void triggerManualPoll()} className="sentinel-btn-primary">
            <RefreshCw className={`h-4 w-4 ${pollingNow ? "animate-spin" : ""}`} />
            Poll Now
          </button>

          <Link
            to={appFilter !== "ALL" ? `/demo-lab?tab=live-trigger&appId=${appFilter}` : "/demo-lab?tab=live-trigger"}
            className="sentinel-btn-secondary"
          >
            <FlaskConical className="h-4 w-4 text-sky-600" />
            Trigger &amp; AI Lab
          </Link>
        </div>
      </div>

      {pollError && <div className="rounded-xl border border-red-200 bg-red-50 px-4 py-2 text-xs text-red-700">{pollError}</div>}

      {/* Scheduler Health & Availability Summary */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="sentinel-card p-4">
          <div className="text-xs text-slate-700 flex items-center gap-1.5">
            <Server className="h-3.5 w-3.5 text-sky-600" /> Backend Scheduler
          </div>
          <div className="text-sm font-bold mt-1 text-slate-900">
            {workerStatus?.background_worker_running ? "RUNNING (Autonomous)" : "STOPPED"}
          </div>
          <div className="text-[11px] text-slate-700 mt-0.5">
            Writes: {workerStatus?.total_records_persisted ?? 0} • DB errs: {workerStatus?.db_write_errors ?? 0}
          </div>
        </div>

        <div className="sentinel-card p-4">
          <div className="text-xs text-slate-700">Observed HTTP Uptime</div>
          <div className="text-2xl font-bold text-slate-900 mt-0.5">
            {healthStats.uptimePct !== null ? `${healthStats.uptimePct}%` : "—"}
          </div>
          <div className="text-[11px] text-slate-700">
            {healthStats.passed} pass • {healthStats.failed} fail ({healthStats.total} checks)
          </div>
        </div>

        <div className="sentinel-card p-4">
          <div className="text-xs text-slate-700">Endpoint Health vs Freshness</div>
          <div className="flex items-center gap-1.5 mt-1 text-sm font-bold">
            {healthStats.total === 0 ? (
              <span className="text-slate-700">No HTTP checks in window</span>
            ) : healthStats.latestHealthy ? (
              <>
                <CheckCircle2 className="h-4 w-4 text-emerald-600" />
                <span className="text-emerald-700">HEALTHY (FRESH)</span>
              </>
            ) : (
              <>
                <AlertTriangle className="h-4 w-4 text-red-600" />
                <span className="text-red-700">FAILING (FRESH Telemetry)</span>
              </>
            )}
          </div>
        </div>

        <div className="sentinel-card p-4">
          <div className="text-xs text-slate-700">AWS SSM Diagnostics ({workerStatus?.ssm_poll_interval_seconds ?? 60}s cadence)</div>
          <div className="flex items-center gap-1.5 mt-1 text-xs font-bold">
            {!latestSsm ? (
              <span className="text-slate-700">No SSM executions yet</span>
            ) : latestSsm.status === "Success" ? (
              <>
                <CheckCircle2 className="h-4 w-4 text-emerald-600 shrink-0" />
                <span className="text-emerald-700">
                  Online • {latestSsm.containers_discovered} containers ({latestSsm.execution_elapsed_ms ?? 0}ms)
                </span>
              </>
            ) : (
              <>
                <AlertTriangle className="h-4 w-4 text-red-600 shrink-0" />
                <span className="text-red-700">{latestSsm.status}</span>
              </>
            )}
          </div>
          <div className="text-[11px] font-mono text-slate-700 mt-0.5 truncate">
            {latestSsm ? `${latestSsm.document_name} • ${new Date(latestSsm.executed_at).toLocaleTimeString()}` : "Never executed"}
          </div>
        </div>
      </div>

      {latestSsm && latestSsm.status !== "Success" && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-2.5 text-xs text-amber-900">
          <strong>SSM Diagnostic Collection Issue ({latestSsm.status}):</strong>{" "}
          {latestSsm.error_message || "Remote command failed; utilization is NOT reported as 0%."}
        </div>
      )}

      {/* HTTP Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="sentinel-card p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Activity className="h-4 w-4 text-sky-600" /> HTTP Response Latency (ms)
            </div>
            <span className="text-[11px] text-slate-700">{latencySeries.length} sample(s)</span>
          </div>
          {latencySeries.length === 0 ? (
            <div className="h-52 flex items-center justify-center rounded-xl border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-700">
              No HTTP latency telemetry in this window.
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={latencySeries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="time" tick={{ fontSize: 10, fill: "#64748B" }} />
                  <YAxis unit="ms" tick={{ fontSize: 10, fill: "#64748B" }} />
                  <Tooltip />
                  <Line type="monotone" dataKey="latency_ms" name="Latency (ms)" stroke="#0284C7" strokeWidth={2} dot={{ r: 3, fill: "#0284C7" }} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="sentinel-card p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Server className="h-4 w-4 text-emerald-600" /> HTTP Status Codes
            </div>
            <span className="text-[11px] text-slate-700">{statusSeries.length} check(s)</span>
          </div>
          {statusSeries.length === 0 ? (
            <div className="h-52 flex items-center justify-center rounded-xl border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-700">
              Status codes appear on HTTP checks.
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={statusSeries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="time" tick={{ fontSize: 10, fill: "#64748B" }} />
                  <YAxis tick={{ fontSize: 10, fill: "#64748B" }} />
                  <Tooltip />
                  <Bar dataKey="status_code" name="HTTP Status" fill="#10B981" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* AWS EC2 CPU, Network, EBS & Host/Docker Charts (only rendered from real verified data) */}
      {(awsCpuSeries.length > 0 || networkSeries.length > 0 || ebsOpsSeries.length > 0) && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          {awsCpuSeries.length > 0 && (
            <div className="sentinel-card p-5">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 mb-3">
                <Cpu className="h-4 w-4 text-sky-600" /> EC2 CPU Utilization (%)
              </div>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={awsCpuSeries}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis dataKey="time" tick={{ fontSize: 9, fill: "#64748B" }} />
                    <YAxis domain={[0, "auto"]} unit="%" tick={{ fontSize: 10, fill: "#64748B" }} />
                    <Tooltip />
                    <Line type="monotone" dataKey="cpu" name="CPU %" stroke="#0284C7" strokeWidth={2} dot={{ r: 2.5 }} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {networkSeries.length > 0 && (
            <div className="sentinel-card p-5">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 mb-3">
                <Network className="h-4 w-4 text-emerald-600" /> EC2 Network Traffic (KB)
              </div>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={networkSeries}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis dataKey="time" tick={{ fontSize: 9, fill: "#64748B" }} />
                    <YAxis unit="KB" tick={{ fontSize: 10, fill: "#64748B" }} />
                    <Tooltip />
                    <Line type="monotone" dataKey="in_kb" name="NetworkIn (KB)" stroke="#10B981" strokeWidth={2} dot={false} />
                    <Line type="monotone" dataKey="out_kb" name="NetworkOut (KB)" stroke="#6366F1" strokeWidth={2} dot={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {ebsOpsSeries.length > 0 && (
            <div className="sentinel-card p-5">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 mb-3">
                <HardDrive className="h-4 w-4 text-amber-600" /> EBS Read / Write Ops (count)
              </div>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={ebsOpsSeries}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                    <XAxis dataKey="time" tick={{ fontSize: 9, fill: "#64748B" }} />
                    <YAxis tick={{ fontSize: 10, fill: "#64748B" }} />
                    <Tooltip />
                    <Bar dataKey="read_ops" name="EBS ReadOps" fill="#0EA5E9" />
                    <Bar dataKey="write_ops" name="EBS WriteOps" fill="#F59E0B" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="sentinel-card p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Cpu className="h-4 w-4 text-sky-600" /> Host Memory &amp; Disk Utilization (%) — Source: AWS_SSM
            </div>
            <span className="text-[11px] text-slate-700">{hostMemDiskSeries.length} point(s)</span>
          </div>
          {hostMemDiskSeries.length === 0 ? (
            <div className="h-52 flex items-center justify-center rounded-xl border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-700">
              No host SSM memory/disk metrics yet. Click Poll Now or wait for the 60s SSM cycle.
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={hostMemDiskSeries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="time" tick={{ fontSize: 10, fill: "#64748B" }} />
                  <YAxis domain={[0, 100]} unit="%" tick={{ fontSize: 10, fill: "#64748B" }} />
                  <Tooltip />
                  <Line type="monotone" dataKey="memory_pct" name="Host Memory (%)" stroke="#0284C7" strokeWidth={2} dot={{ r: 2.5 }} />
                  <Line type="monotone" dataKey="disk_pct" name="Root Disk (%)" stroke="#F59E0B" strokeWidth={2} dot={{ r: 2.5 }} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="sentinel-card p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Server className="h-4 w-4 text-indigo-600" /> Container CPU &amp; Memory (%) — Source: DOCKER_SSM
            </div>
            <span className="text-[11px] text-slate-700">{containerMetricsSeries.length} sample(s)</span>
          </div>
          {containerMetricsSeries.length === 0 ? (
            <div className="h-52 flex items-center justify-center rounded-xl border border-dashed border-slate-200 bg-slate-50 text-xs text-slate-700">
              No Docker container stats recorded yet in this time window.
            </div>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={containerMetricsSeries}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="time" tick={{ fontSize: 9, fill: "#64748B" }} />
                  <YAxis domain={[0, "auto"]} unit="%" tick={{ fontSize: 10, fill: "#64748B" }} />
                  <Tooltip />
                  <Bar dataKey="cpu_pct" name="Container CPU (%)" fill="#0EA5E9" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="mem_pct" name="Container Mem (%)" fill="#6366F1" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Docker Containers Live Cards */}
      <div className="sentinel-card p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-sm font-semibold text-slate-900">
            Discovered Docker Containers ({dockerContainers.length})
          </div>
          <span className="text-[11px] text-slate-700">
            Net I/O and Block I/O are cumulative container counters reported by docker stats
          </span>
        </div>
        {dockerContainers.length === 0 ? (
          <div className="text-xs text-slate-700 py-4 text-center">
            No Docker containers discovered via SSM yet.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
            {dockerContainers.map((ctr) => {
              const m = ctr.metadata || {};
              const isOneShot = m.lifecycle_kind === "ONE_SHOT_COMPLETED";
              return (
                <div key={ctr.id} className="rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 text-xs space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-slate-900 truncate">{ctr.name}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-bold border ${
                        isOneShot
                          ? "bg-slate-100 text-slate-700 border-slate-300"
                          : ctr.monitoring_status === "HEALTHY"
                          ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                          : "bg-red-50 text-red-700 border-red-200"
                      }`}
                    >
                      {m.display_state || ctr.health_status}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-700 truncate">
                    {m.image || "—"} • {m.container_id || "—"}
                  </div>
                  <div className="text-[10px] font-semibold text-sky-700">
                    {isOneShot ? "One-shot Completed Task" : "Long-running Service"}
                  </div>
                  <div className="grid grid-cols-2 gap-1 pt-1 text-[11px] text-slate-700">
                    <span>CPU: <strong>{m.cpu_percent != null ? `${m.cpu_percent}%` : "—"}</strong></span>
                    <span>Mem: <strong>{m.mem_percent != null ? `${m.mem_percent}%` : "—"}</strong></span>
                    <span>RAM: <strong>{m.mem_usage_mb != null ? `${m.mem_usage_mb} MB` : "—"}</strong></span>
                    <span>PIDs: <strong>{m.pids ?? "—"}</strong></span>
                  </div>
                  <div className="text-[10px] font-mono text-slate-700">
                    Net cum: {m.net_rx_bytes_cumulative != null ? `${(m.net_rx_bytes_cumulative / 1e6).toFixed(1)}/${((m.net_tx_bytes_cumulative || 0) / 1e6).toFixed(1)} MB` : "—"}
                  </div>
                  <div className="text-[10px] font-mono text-slate-700">
                    Blk cum: {m.block_read_bytes_cumulative != null ? `${(m.block_read_bytes_cumulative / 1e6).toFixed(1)}/${((m.block_write_bytes_cumulative || 0) / 1e6).toFixed(1)} MB` : "—"}
                  </div>
                  {ctr.last_collected_at && (
                    <div className="text-[10px] text-slate-600">
                      Observed: {new Date(ctr.last_collected_at).toLocaleTimeString()}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Raw Observations Table */}
      <div className="sentinel-card overflow-hidden">
        <div className="px-5 py-3 border-b border-slate-200 text-sm font-semibold text-slate-900">
          Persisted Telemetry Records ({telemetry.length} shown)
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-700 uppercase">
              <tr>
                <th className="px-4 py-2.5">Source Timestamp</th>
                <th className="px-4 py-2.5">Resource</th>
                <th className="px-4 py-2.5">Metric / Check</th>
                <th className="px-4 py-2.5">Value</th>
                <th className="px-4 py-2.5">Freshness</th>
                <th className="px-4 py-2.5">Source</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {telemetry.slice(0, 40).map((row) => (
                <tr key={row.id} className="hover:bg-slate-50">
                  <td className="px-4 py-2.5 font-mono text-slate-700">{new Date(row.observed_at).toLocaleString()}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-800">{row.resource_id}</td>
                  <td className="px-4 py-2.5 font-medium text-slate-900">{row.metric_name || "—"}</td>
                  <td className="px-4 py-2.5 font-mono text-sky-700">
                    {row.numeric_value !== null ? `${row.numeric_value} ${row.unit || ""}` : "MISSING"}
                  </td>
                  <td className="px-4 py-2.5">{row.availability} ({row.freshness_status})</td>
                  <td className="px-4 py-2.5 text-slate-600">{row.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
