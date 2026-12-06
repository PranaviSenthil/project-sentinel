import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Database, FlaskConical, Sparkles, Upload } from "lucide-react";
import { apiFetch } from "@/lib/api";
import type { IncidentSummary } from "@/types/sentinel";

export function AdaptiveLearningPage() {
  const queryClient = useQueryClient();
  const [dsName, setDsName] = useState("");
  const [incidentId, setIncidentId] = useState("");
  const [rootCause, setRootCause] = useState("");
  const [effectiveAction, setEffectiveAction] = useState("RESTART_DOCKER_CONTAINER");
  const [notes, setNotes] = useState("");
  const [feedbackMsg, setFeedbackMsg] = useState<string | null>(null);
  const [evaluating, setEvaluating] = useState(false);

  const { data: caps } = useQuery({
    queryKey: ["learning-capabilities"],
    queryFn: () =>
      apiFetch<{
        api_key_configured: boolean;
        supported_sdk_namespaces: string[];
        auto_training_enabled: boolean;
        training_models: Array<{ id: string; display_name?: string }>;
        remote_adaption_datasets: Array<{ dataset_id?: string; name?: string; status?: string }>;
        autoscientist_runs: Array<{ id?: string; status?: string; model?: string }>;
        recorded_evaluation_reports: Array<{
          filename: string;
          model?: string;
          scenarios_executed?: number;
          scenarios_passed?: number;
          total_api_calls?: number;
          total_tokens_used?: number;
        }>;
      }>("/api/v1/learning/capabilities"),
  });

  const { data: datasets = [] } = useQuery({
    queryKey: ["datasets"],
    queryFn: () =>
      apiFetch<Array<{ id: string; name: string; source_type: string; sample_count: number; adaption_dataset_id?: string | null; created_at: string }>>(
        "/api/v1/learning/datasets"
      ),
  });

  const { data: records = [] } = useQuery({
    queryKey: ["learning-records"],
    queryFn: () =>
      apiFetch<Array<{ id: string; incident_id: string; incident_type: string; confirmed_root_cause: string; effective_action_id?: string }>>(
        "/api/v1/learning/records"
      ),
  });

  const { data: evalRuns = [] } = useQuery({
    queryKey: ["eval-runs"],
    queryFn: () =>
      apiFetch<Array<{
        id: string;
        run_label: string;
        scenarios_executed: number;
        scenarios_passed: number;
        total_api_calls: number;
        total_tokens?: number | null;
        model_config_json?: { promoted?: boolean; baseline_passed?: number; candidate_passed?: number };
      }>>("/api/v1/learning/evaluations"),
  });

  const { data: incidents = [] } = useQuery({
    queryKey: ["incidents"],
    queryFn: () => apiFetch<IncidentSummary[]>("/api/v1/incidents?limit=25"),
  });

  const createDataset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dsName.trim()) return;
    setFeedbackMsg(null);
    try {
      await apiFetch("/api/v1/learning/datasets", {
        method: "POST",
        body: JSON.stringify({
          name: dsName,
          source_type: "CURATED_MIXED",
          incident_ids: incidents.slice(0, 5).map((i) => i.incident_id),
          include_synthetic_scenarios: ["docker_container_stopped", "ec2_high_cpu", "healthy"],
        }),
      });
      setDsName("");
      setFeedbackMsg("Dataset curated cleanly from workspace records.");
      await queryClient.invalidateQueries({ queryKey: ["datasets"] });
    } catch (err) {
      setFeedbackMsg(err instanceof Error ? err.message : "Failed to curate dataset.");
    }
  };

  const uploadToAdaption = async (datasetId: string) => {
    setFeedbackMsg(null);
    try {
      const res = await apiFetch<{ adaption_dataset_id?: string }>(
        `/api/v1/learning/datasets/${datasetId}/upload-adaption`,
        { method: "POST" }
      );
      setFeedbackMsg(`Uploaded dataset to Adaption SDK (remote ID: ${res.adaption_dataset_id || "created"}).`);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["datasets"] }),
        queryClient.invalidateQueries({ queryKey: ["learning-capabilities"] }),
      ]);
    } catch (err) {
      setFeedbackMsg(err instanceof Error ? err.message : "Adaption upload failed.");
    }
  };

  const runComparison = async () => {
    setEvaluating(true);
    setFeedbackMsg(null);
    try {
      const res = await apiFetch<{ run_label: string; model_config_json?: { promoted?: boolean } }>("/api/v1/learning/evaluate", {
        method: "POST",
        body: JSON.stringify({
          baseline_model: "qwen3.8-27b",
          candidate_model: "glm-5.3-flash",
          inference_mode: "mock",
          scenario_ids: ["docker_container_stopped", "ec2_high_cpu", "healthy"],
        }),
      });
      setFeedbackMsg(
        `Comparison complete (${res.run_label}): promotion=${res.model_config_json?.promoted ? "ELIGIBLE" : "BLOCKED"}`
      );
      await queryClient.invalidateQueries({ queryKey: ["eval-runs"] });
    } catch (err) {
      setFeedbackMsg(err instanceof Error ? err.message : "Evaluation failed.");
    } finally {
      setEvaluating(false);
    }
  };

  const submitFeedback = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!incidentId || !rootCause.trim()) return;
    setFeedbackMsg(null);
    try {
      await apiFetch("/api/v1/learning/feedback", {
        method: "POST",
        body: JSON.stringify({
          incident_id: incidentId,
          confirmed_root_cause: rootCause,
          effective_action_id: effectiveAction,
          recovery_effective: true,
          notes,
        }),
      });
      setRootCause("");
      setNotes("");
      setFeedbackMsg("Verified operator feedback persisted.");
      await queryClient.invalidateQueries({ queryKey: ["learning-records"] });
    } catch (err) {
      setFeedbackMsg(err instanceof Error ? err.message : "Failed to save feedback.");
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-lg font-bold text-slate-900">Adaptive Learning & Adaption Labs</h1>
        <p className="text-xs text-slate-700">
          Curate verified incident datasets, upload JSONL corpora to Adaption SDK, record operator corrections, and gate model promotion.
        </p>
      </div>

      {/* Visual Loop */}
      <div className="sentinel-card p-4 flex flex-wrap items-center justify-center gap-3 text-xs font-semibold text-slate-700">
        {["Observe", "Investigate", "Recover", "Verify", "Learn"].map((step, i) => (
          <div key={step} className="flex items-center gap-3">
            <span className="rounded-lg border border-sky-200 bg-sky-50 px-3 py-1.5 text-sky-800">{step}</span>
            {i < 4 && <ArrowRight className="h-3.5 w-3.5 text-slate-600" />}
          </div>
        ))}
      </div>

      {feedbackMsg && (
        <div className="rounded-xl border border-sky-200 bg-sky-50 px-4 py-2 text-xs font-medium text-sky-900">
          {feedbackMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Curate Dataset */}
        <div className="sentinel-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
              <Database className="h-4 w-4 text-sky-600" /> Curated Datasets & Adaption Upload
            </div>
            <span className="text-[11px] text-slate-700">
              {caps?.remote_adaption_datasets?.length ?? 0} remote in Adaption
            </span>
          </div>
          <form onSubmit={createDataset} className="flex gap-2">
            <input
              value={dsName}
              onChange={(e) => setDsName(e.target.value)}
              placeholder="New dataset name (e.g. Q4 Cloud Incidents)"
              className="sentinel-input text-xs"
            />
            <button type="submit" className="sentinel-btn-primary text-xs shrink-0">
              Curate Dataset
            </button>
          </form>
          <div className="space-y-2">
            {datasets.map((d) => (
              <div key={d.id} className="sentinel-subcard p-3 text-xs flex flex-wrap justify-between items-center gap-2">
                <div>
                  <span className="font-semibold text-slate-900">{d.name}</span>
                  <span className="text-slate-700 ml-2">{d.sample_count} samples ({d.source_type})</span>
                  {d.adaption_dataset_id && (
                    <div className="font-mono text-[10px] text-emerald-700 mt-0.5">
                      Adaption Dataset ID: {d.adaption_dataset_id}
                    </div>
                  )}
                </div>
                {!d.adaption_dataset_id && (
                  <button
                    type="button"
                    onClick={() => void uploadToAdaption(d.id)}
                    className="sentinel-btn-secondary text-[11px] py-1 px-2"
                  >
                    <Upload className="h-3 w-3" /> Upload to Adaption
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Operator Feedback */}
        <div className="sentinel-card p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <Sparkles className="h-4 w-4 text-sky-600" /> Submit Operator Feedback
          </div>
          <form onSubmit={submitFeedback} className="space-y-2.5">
            <select value={incidentId} onChange={(e) => setIncidentId(e.target.value)} className="sentinel-input text-xs">
              <option value="">Select Incident...</option>
              {incidents.map((i) => (
                <option key={i.incident_id} value={i.incident_id}>
                  {i.incident_id} — {i.service_name} ({i.incident_type})
                </option>
              ))}
            </select>
            <input
              value={rootCause}
              onChange={(e) => setRootCause(e.target.value)}
              placeholder="Confirmed root cause explanation"
              className="sentinel-input text-xs"
            />
            <div className="flex gap-2">
              <input value={effectiveAction} onChange={(e) => setEffectiveAction(e.target.value)} placeholder="Effective action" className="sentinel-input text-xs" />
              <input value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Notes" className="sentinel-input text-xs" />
            </div>
            <button type="submit" className="sentinel-btn-primary text-xs w-full">
              Record Verified Pattern
            </button>
          </form>
          <div className="space-y-2 max-h-40 overflow-y-auto">
            {records.map((r) => (
              <div key={r.id} className="sentinel-subcard p-2.5 text-xs">
                <span className="font-mono text-slate-700">{r.incident_id}</span>: {r.confirmed_root_cause}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* SDK Training Capabilities & Baseline Comparison Gate */}
      <div className="sentinel-card p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-slate-900">Adaption SDK Training & Evaluation Promotion Gate</h2>
            <p className="text-[11px] text-slate-700">
              {caps?.training_models?.length ?? 0} Autoscientist base model(s) discovered •{" "}
              {caps?.autoscientist_runs?.length ?? 0} active run(s) • Auto-training gated
            </p>
          </div>
          <button
            type="button"
            disabled={evaluating}
            onClick={() => void runComparison()}
            className="sentinel-btn-secondary text-xs"
          >
            <FlaskConical className="h-3.5 w-3.5 text-sky-600" />
            {evaluating ? "Evaluating..." : "Run Baseline Comparison Check"}
          </button>
        </div>

        {evalRuns.length > 0 && (
          <div className="space-y-2">
            {evalRuns.map((ev) => (
              <div key={ev.id} className="sentinel-subcard p-3 text-xs flex flex-wrap justify-between items-center gap-2">
                <div>
                  <span className="font-semibold text-slate-900">{ev.run_label}</span>
                  <span className="text-slate-700 ml-2">
                    Passed: {ev.scenarios_passed}/{ev.scenarios_executed}
                  </span>
                </div>
                <span className={`rounded px-2 py-0.5 text-[11px] font-semibold ${
                  ev.model_config_json?.promoted ? "bg-emerald-50 text-emerald-700" : "bg-amber-50 text-amber-700"
                }`}>
                  {ev.model_config_json?.promoted ? "PROMOTE_ELIGIBLE" : "PROMOTION_BLOCKED"}
                </span>
              </div>
            ))}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {(caps?.recorded_evaluation_reports || []).map((rep) => (
            <div key={rep.filename} className="sentinel-subcard p-3.5 text-xs space-y-1">
              <div className="font-mono font-semibold text-slate-900">{rep.filename}</div>
              <div>Model: {rep.model || "multi-model"}</div>
              <div>Pass Rate: <strong>{rep.scenarios_passed}/{rep.scenarios_executed}</strong></div>
              <div>Calls: {rep.total_api_calls} • Tokens: {rep.total_tokens_used?.toLocaleString() ?? "—"}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
