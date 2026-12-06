import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Save } from "lucide-react";
import { useAuth } from "@/context/AuthContext";
import { apiFetch } from "@/lib/api";

export function SettingsPage() {
  const { user, workspaces } = useAuth();
  const queryClient = useQueryClient();
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const { data: settings } = useQuery({
    queryKey: ["inference-settings"],
    queryFn: () =>
      apiFetch<{
        inference_mode: "live" | "mock";
        detector_model: string;
        hypothesis_model: string;
        validator_model: string;
        planner_model: string;
        detector_reasoning_effort: string;
        hypothesis_reasoning_effort: string;
        validator_reasoning_effort: string;
        planner_reasoning_effort: string;
      }>("/api/v1/settings/inference"),
  });

  const { data: sysPers } = useQuery({
    queryKey: ["system-persistence"],
    queryFn: () =>
      apiFetch<{
        persistence: { connected: boolean; mode: string; buffered_pending: number };
        notification_channels: {
          in_app: boolean;
          webhook_configured: boolean;
          slack_configured: boolean;
          email_smtp_configured: boolean;
        };
        ssm_live_recovery_enabled: boolean;
      }>("/api/v1/system/persistence"),
  });

  const [form, setForm] = useState({
    inference_mode: "live",
    detector_model: "glm-5.3-flash",
    hypothesis_model: "qwen3.8-27b",
    validator_model: "qwen3.8-27b",
    planner_model: "glm-5.3-flash",
  });

  useEffect(() => {
    if (settings) {
      setForm({
        inference_mode: settings.inference_mode,
        detector_model: settings.detector_model,
        hypothesis_model: settings.hypothesis_model,
        validator_model: settings.validator_model,
        planner_model: settings.planner_model,
      });
    }
  }, [settings]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavedMsg(null);
    await apiFetch("/api/v1/settings/inference", {
      method: "PATCH",
      body: JSON.stringify(form),
    });
    setSavedMsg("Adaption inference configuration updated.");
    await queryClient.invalidateQueries({ queryKey: ["inference-settings"] });
    await queryClient.invalidateQueries({ queryKey: ["agents-status"] });
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-bold text-slate-900">Workspace & AI Settings</h1>
        <p className="text-xs text-slate-700">
          Manage user profile, workspace isolation, and per-agent Adaption Labs model routing.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="sentinel-card p-5 space-y-3 text-xs">
          <h2 className="text-sm font-bold text-slate-900">Operator Profile & Workspace</h2>
          <div>Email: <strong>{user?.email}</strong></div>
          <div>Role: <strong className="uppercase">{user?.role}</strong></div>
          <div>Active Workspace ID: <span className="font-mono">{user?.workspace_id}</span></div>
          <div>Workspaces Accessible: {workspaces.length}</div>
          {sysPers && (
            <div className="pt-3 mt-2 border-t border-slate-100 space-y-1.5">
              <div className="font-semibold text-slate-800">Notification &amp; Persistence Channels</div>
              <div>PostgreSQL Path: <strong>{sysPers.persistence.mode}</strong> ({sysPers.persistence.connected ? "Connected" : "Degraded"})</div>
              <div>In-App Notifications: <strong>Active</strong></div>
              <div>Webhook: <strong>{sysPers.notification_channels.webhook_configured ? "Configured" : "Not configured"}</strong></div>
              <div>Slack: <strong>{sysPers.notification_channels.slack_configured ? "Configured" : "Not configured"}</strong></div>
              <div>Email SMTP: <strong>{sysPers.notification_channels.email_smtp_configured ? "Configured" : "Not configured"}</strong></div>
            </div>
          )}
        </div>

        <form onSubmit={handleSave} className="sentinel-card p-5 space-y-3">
          <h2 className="text-sm font-bold text-slate-900">Adaption Model Routing</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Inference Mode</label>
              <select
                value={form.inference_mode}
                onChange={(e) => setForm({ ...form, inference_mode: e.target.value })}
                className="sentinel-input"
              >
                <option value="live">live (Adaption Labs API)</option>
                <option value="mock">mock (Offline)</option>
              </select>
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Detector Model</label>
              <input
                value={form.detector_model}
                onChange={(e) => setForm({ ...form, detector_model: e.target.value })}
                className="sentinel-input font-mono"
              />
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Hypothesis Model</label>
              <input
                value={form.hypothesis_model}
                onChange={(e) => setForm({ ...form, hypothesis_model: e.target.value })}
                className="sentinel-input font-mono"
              />
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Validator Model</label>
              <input
                value={form.validator_model}
                onChange={(e) => setForm({ ...form, validator_model: e.target.value })}
                className="sentinel-input font-mono"
              />
            </div>
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Planner Model</label>
              <input
                value={form.planner_model}
                onChange={(e) => setForm({ ...form, planner_model: e.target.value })}
                className="sentinel-input font-mono"
              />
            </div>
          </div>

          {savedMsg && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-700">
              {savedMsg}
            </div>
          )}

          <button type="submit" className="sentinel-btn-primary text-xs">
            <Save className="h-3.5 w-3.5" /> Save AI Settings
          </button>
        </form>
      </div>
    </div>
  );
}
