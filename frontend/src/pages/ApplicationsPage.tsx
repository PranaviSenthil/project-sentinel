import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, AppWindow, Pause, Play, Plus, RefreshCw, Server, Trash2 } from "lucide-react";
import { apiFetch } from "@/lib/api";

interface AppRow {
  id: string;
  name: string;
  description: string;
  app_url?: string;
  health_endpoint?: string;
  environment: string;
  application_type?: string;
  cloud_provider: string;
  region: string;
  criticality: string;
  monitoring_interval_seconds: number;
  monitoring_status: string;
  monitoring_paused: boolean;
  last_checked_at?: string;
  resource_identifiers?: string[];
  initial_poll?: {
    status: string;
    samples_collected?: number;
    records_stored?: number;
    errors?: string[];
  };
}

function normalizeHealthUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    return trimmed;
  }
  const hostPart = trimmed.split("/")[0].split(":")[0].toLowerCase();
  const scheme =
    hostPart === "localhost" || hostPart === "127.0.0.1" || hostPart === "[::1]"
      ? "http"
      : "https";
  return `${scheme}://${trimmed}`;
}

export function ApplicationsPage() {
  const queryClient = useQueryClient();
  const [showWizard, setShowWizard] = useState(false);
  const [name, setName] = useState("");
  const [healthEndpoint, setHealthEndpoint] = useState("");
  const [environment, setEnvironment] = useState("STAGING");
  const [criticality, setCriticality] = useState("MEDIUM");
  const [cloudProvider, setCloudProvider] = useState("AWS");
  const [region, setRegion] = useState("ap-south-1");
  const [monitoringInterval, setMonitoringInterval] = useState(60);
  const [resourceIds, setResourceIds] = useState("");
  const [isSaving, setIsSaving] = useState(false);
  const [pollingId, setPollingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: "success" | "error"; message: string } | null>(
    null
  );

  const { data: apps = [] } = useQuery({
    queryKey: ["applications"],
    queryFn: () => apiFetch<AppRow[]>("/api/v1/applications"),
  });

  const refreshMonitoringQueries = async () => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["applications"] }),
      queryClient.invalidateQueries({ queryKey: ["telemetry"] }),
      queryClient.invalidateQueries({ queryKey: ["resources"] }),
      queryClient.invalidateQueries({ queryKey: ["workspace-graph"] }),
      queryClient.invalidateQueries({ queryKey: ["analytics-overview"] }),
    ]);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isSaving) return;
    setFeedback(null);

    const trimmedName = name.trim();
    if (trimmedName.length < 2) {
      setFeedback({ type: "error", message: "Application name must be at least 2 characters." });
      return;
    }

    const normalizedHealthUrl = normalizeHealthUrl(healthEndpoint);
    if (normalizedHealthUrl) {
      try {
        const parsed = new URL(normalizedHealthUrl);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
          setFeedback({ type: "error", message: "Health Endpoint must start with http:// or https://." });
          return;
        }
      } catch {
        setFeedback({ type: "error", message: "Health Endpoint URL is not valid." });
        return;
      }
    }

    setIsSaving(true);
    try {
      const created = await apiFetch<AppRow>("/api/v1/applications", {
        method: "POST",
        body: JSON.stringify({
          name: trimmedName,
          health_endpoint: normalizedHealthUrl,
          environment,
          criticality,
          application_type: cloudProvider === "LOCAL_HOST" ? "local_service" : "microservice",
          cloud_provider: cloudProvider,
          region: region.trim() || (cloudProvider === "LOCAL_HOST" ? "local" : "ap-south-1"),
          monitoring_interval_seconds: Math.min(3600, Math.max(15, Number(monitoringInterval) || 60)),
          resource_identifiers: resourceIds
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        }),
      });
      setName("");
      setHealthEndpoint("");
      setResourceIds("");
      setShowWizard(false);

      const poll = created.initial_poll;
      if (poll && (poll.records_stored ?? 0) > 0) {
        setFeedback({
          type: "success",
          message: `Application "${created.name}" saved & verified (${poll.records_stored} telemetry record(s), status: ${created.monitoring_status}).`,
        });
      } else if (poll?.errors && poll.errors.length > 0) {
        setFeedback({
          type: "success",
          message: `Application "${created.name}" saved (initial poll: ${poll.status} — ${poll.errors[0]}).`,
        });
      } else {
        setFeedback({
          type: "success",
          message: `Application "${created.name}" saved. Add a health endpoint, select Local Host metrics, or connect an integration to stream telemetry.`,
        });
      }
      await refreshMonitoringQueries();
    } catch (err) {
      setFeedback({
        type: "error",
        message: err instanceof Error ? err.message : "Failed to register application.",
      });
    } finally {
      setIsSaving(false);
    }
  };

  const togglePause = async (app: AppRow) => {
    try {
      await apiFetch(`/api/v1/applications/${app.id}`, {
        method: "PATCH",
        body: JSON.stringify({ monitoring_paused: !app.monitoring_paused }),
      });
      await refreshMonitoringQueries();
    } catch (err) {
      setFeedback({
        type: "error",
        message: err instanceof Error ? err.message : "Failed to update monitoring state.",
      });
    }
  };

  const pollNow = async (app: AppRow) => {
    setPollingId(app.id);
    setFeedback(null);
    try {
      const res = await apiFetch<{ status: string; records_stored?: number; errors?: string[] }>(
        `/api/v1/applications/${app.id}/poll`,
        { method: "POST" }
      );
      if ((res.records_stored ?? 0) > 0) {
        setFeedback({
          type: "success",
          message: `Polled ${app.name}: status=${res.status}, collected ${res.records_stored} metric/check record(s).`,
        });
      } else {
        setFeedback({
          type: res.errors?.length ? "error" : "success",
          message: `Polled ${app.name}: ${res.status}${res.errors?.length ? ` (${res.errors[0]})` : ""}`,
        });
      }
      await refreshMonitoringQueries();
    } catch (err) {
      setFeedback({
        type: "error",
        message: err instanceof Error ? err.message : `Failed to poll ${app.name}.`,
      });
    } finally {
      setPollingId(null);
    }
  };

  const removeApp = async (app: AppRow) => {
    if (!confirm(`Remove ${app.name} from SENTINEL monitoring? External infrastructure is untouched.`)) return;
    try {
      await apiFetch(`/api/v1/applications/${app.id}`, { method: "DELETE" });
      await refreshMonitoringQueries();
    } catch (err) {
      setFeedback({
        type: "error",
        message: err instanceof Error ? err.message : `Failed to remove ${app.name}.`,
      });
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-lg font-bold text-slate-900">Monitored Applications</h1>
          <p className="text-xs text-slate-700">
            Register independent client applications and manage polling, environments, and criticality.
          </p>
        </div>
        <button
          type="button"
          onClick={() => {
            setShowWizard(!showWizard);
            setFeedback(null);
          }}
          className="sentinel-btn-primary"
        >
          <Plus className="h-4 w-4" /> Register Application
        </button>
      </div>

      {feedback && (
        <div
          className={`rounded-xl border px-4 py-2.5 text-xs font-medium ${
            feedback.type === "error"
              ? "border-red-200 bg-red-50 text-red-700"
              : "border-emerald-200 bg-emerald-50 text-emerald-800"
          }`}
        >
          {feedback.message}
        </div>
      )}

      {showWizard && (
        <form onSubmit={handleCreate} noValidate className="sentinel-card p-5 grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">Application Name</label>
            <input
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Client Commerce API"
              className="sentinel-input"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">Health Endpoint URL (optional)</label>
            <input
              type="text"
              value={healthEndpoint}
              onChange={(e) => setHealthEndpoint(e.target.value)}
              placeholder="http://127.0.0.1:8000/health or https://app.example.com/health"
              className="sentinel-input"
            />
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">Environment</label>
            <select value={environment} onChange={(e) => setEnvironment(e.target.value)} className="sentinel-input">
              <option value="DEVELOPMENT">DEVELOPMENT</option>
              <option value="TESTING">TESTING</option>
              <option value="STAGING">STAGING</option>
              <option value="PRODUCTION">PRODUCTION</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">Criticality</label>
            <select value={criticality} onChange={(e) => setCriticality(e.target.value)} className="sentinel-input">
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-semibold text-slate-700 mb-1">Provider & Region</label>
            <div className="flex gap-2">
              <select
                value={cloudProvider}
                onChange={(e) => {
                  const val = e.target.value;
                  setCloudProvider(val);
                  if (val === "LOCAL_HOST") setRegion("local");
                  else if (val === "AWS" && region === "local") setRegion("ap-south-1");
                }}
                className="sentinel-input"
              >
                <option value="AWS">AWS (EC2 / CloudWatch)</option>
                <option value="LOCAL_HOST">LOCAL_HOST (CPU / Mem / Disk)</option>
                <option value="HTTP">HTTP / Website</option>
                <option value="DOCKER">DOCKER</option>
                <option value="AZURE">AZURE</option>
                <option value="GCP">GCP</option>
                <option value="CUSTOM">CUSTOM</option>
              </select>
              <input value={region} onChange={(e) => setRegion(e.target.value)} className="sentinel-input w-32" />
            </div>
          </div>
          <div className="flex gap-2">
            <div className="flex-1">
              <label className="block text-xs font-semibold text-slate-700 mb-1">Resource IDs (comma-separated)</label>
              <input
                value={resourceIds}
                onChange={(e) => setResourceIds(e.target.value)}
                placeholder={cloudProvider === "LOCAL_HOST" ? "host-local" : "i-03d7f181ef6c85c33"}
                className="sentinel-input"
              />
            </div>
            <div className="w-28">
              <label className="block text-xs font-semibold text-slate-700 mb-1">Poll (sec)</label>
              <input
                type="number"
                min={15}
                max={3600}
                value={monitoringInterval}
                onChange={(e) => setMonitoringInterval(Number(e.target.value))}
                className="sentinel-input"
              />
            </div>
          </div>
          <div className="md:col-span-3 flex flex-wrap items-center justify-between gap-2 pt-1">
            <span className="text-[11px] text-slate-700">
              Tip: Provide a Health Endpoint URL, choose LOCAL_HOST for live system CPU/memory/disk telemetry, or attach an integration.
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={isSaving}
                onClick={() => setShowWizard(false)}
                className="sentinel-btn-secondary"
              >
                Cancel
              </button>
              <button type="submit" disabled={isSaving} className="sentinel-btn-primary">
                {isSaving ? "Saving & Polling..." : "Save Application"}
              </button>
            </div>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {apps.length === 0 ? (
          <div className="md:col-span-3 sentinel-card p-8 text-center text-xs text-slate-700">
            No applications registered in this workspace yet. Click "Register Application" to onboard a service.
          </div>
        ) : (
          apps.map((app) => (
            <div key={app.id} className="sentinel-card p-5 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <div className="h-9 w-9 rounded-lg bg-sky-50 border border-sky-200 flex items-center justify-center">
                      <AppWindow className="h-4 w-4 text-sky-600" />
                    </div>
                    <div>
                      <h3 className="text-sm font-bold text-slate-900">{app.name}</h3>
                      <div className="text-[11px] text-slate-700">
                        {app.environment} • {app.cloud_provider} ({app.region})
                      </div>
                    </div>
                  </div>
                  <span
                    className={`rounded-full px-2 py-0.5 text-[11px] font-semibold border ${
                      app.monitoring_status === "HEALTHY"
                        ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                        : app.monitoring_status === "CRITICAL" || app.monitoring_status === "UNREACHABLE"
                        ? "bg-red-50 text-red-700 border-red-200"
                        : "bg-amber-50 text-amber-700 border-amber-200"
                    }`}
                  >
                    {app.monitoring_paused ? "PAUSED" : app.monitoring_status}
                  </span>
                </div>
                <div className="mt-3 text-xs text-slate-600 font-mono truncate">
                  {app.health_endpoint || (app.cloud_provider === "LOCAL_HOST" ? "Local host psutil collector" : "No health URL configured")}
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px] text-slate-700">
                  <span>Every {app.monitoring_interval_seconds}s</span>
                  <span>•</span>
                  <span>
                    {app.last_checked_at
                      ? `Last poll: ${new Date(app.last_checked_at).toLocaleTimeString()}`
                      : "Not polled yet"}
                  </span>
                  {app.resource_identifiers && app.resource_identifiers.length > 0 && (
                    <>
                      <span>•</span>
                      <span className="font-mono text-slate-600 truncate max-w-[140px]">
                        {app.resource_identifiers.join(", ")}
                      </span>
                    </>
                  )}
                </div>
              </div>

              <div className="flex items-center justify-between pt-3 border-t border-slate-100 gap-2">
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={pollingId === app.id}
                    onClick={() => void pollNow(app)}
                    className="sentinel-btn-secondary text-xs py-1 px-2.5"
                  >
                    <RefreshCw className={`h-3 w-3 ${pollingId === app.id ? "animate-spin" : ""}`} />
                    {pollingId === app.id ? "Polling" : "Poll"}
                  </button>
                  <Link
                    to="/monitoring"
                    className="sentinel-btn-secondary text-xs py-1 px-2.5"
                  >
                    <Activity className="h-3 w-3 text-sky-600" /> Metrics
                  </Link>
                  <Link
                    to="/infrastructure"
                    className="sentinel-btn-secondary text-xs py-1 px-2.5"
                  >
                    <Server className="h-3 w-3 text-slate-600" /> Infra
                  </Link>
                  <Link
                    to={`/demo-lab?tab=live-trigger&appId=${app.id}`}
                    className="sentinel-btn-secondary text-xs py-1 px-2.5"
                  >
                    <Play className="h-3 w-3 text-emerald-600" /> Trigger Lab
                  </Link>
                </div>
                <div className="flex items-center gap-1.5">
                  <button type="button" onClick={() => void togglePause(app)} className="sentinel-btn-secondary text-xs py-1 px-2.5">
                    {app.monitoring_paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
                    {app.monitoring_paused ? "Resume" : "Pause"}
                  </button>
                  <button type="button" onClick={() => void removeApp(app)} className="rounded-lg border border-red-200 bg-red-50 p-1.5 text-red-600 hover:bg-red-100">
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
