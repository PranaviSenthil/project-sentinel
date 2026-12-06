import { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Cpu,
  FileSearch,
  Loader2,
  Play,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "lucide-react";
import { DependencyMiniGraph } from "@/components/DependencyMiniGraph";
import { PolicyBadge, SeverityBadge, ValidationBadge } from "@/components/StatusBadge";
import type { IncidentDetail } from "@/types/sentinel";

interface Props {
  incident: IncidentDetail | null;
  onDryRun?: (incident: IncidentDetail, actionId: string, proposalId: string, target: string) => Promise<void>;
  onRequestApproval?: (incidentId: string) => Promise<void>;
  onAiResolve?: (incident: IncidentDetail) => Promise<void>;
  actionLoading?: boolean;
}

export function IncidentInvestigationPanel({
  incident,
  onDryRun,
  onRequestApproval,
  onAiResolve,
  actionLoading,
}: Props) {
  const [tab, setTab] = useState<"investigation" | "evidence" | "recovery" | "audit">("investigation");

  if (!incident) {
    return (
      <div className="sentinel-card p-8 flex flex-col items-center justify-center text-center min-h-[420px]">
        <div className="h-12 w-12 rounded-xl bg-sky-50 border border-sky-200 flex items-center justify-center mb-3">
          <Sparkles className="h-6 w-6 text-sky-600" />
        </div>
        <h3 className="text-base font-semibold text-slate-900">No Incident Selected</h3>
        <p className="text-sm text-slate-700 max-w-md mt-1">
          Select an incident or launch a controlled scenario from Demo Lab to inspect the four-agent Adaption investigation pipeline.
        </p>
      </div>
    );
  }

  const primaryHyp =
    incident.hypothesis_output?.hypotheses.find(
      (h) => h.hypothesis_id === incident.hypothesis_output?.primary_hypothesis_id
    ) || incident.hypothesis_output?.hypotheses[0];

  const val = incident.validator_output;
  const primaryAction =
    incident.planner_output?.proposed_actions.find((a) => !a.is_read_only_diagnostic) ||
    incident.planner_output?.proposed_actions[0];

  return (
    <div className="sentinel-card p-5 flex flex-col gap-4">
      {/* Header matching visual reference */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className="h-10 w-10 rounded-xl bg-sky-50 border border-sky-200 flex items-center justify-center shrink-0">
            <Cpu className="h-5 w-5 text-sky-600" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-mono text-slate-700 uppercase">
                {incident.incident_id}
              </span>
              {incident.simulated_telemetry && (
                <span className="rounded bg-violet-50 border border-violet-200 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-violet-700">
                  Simulated
                </span>
              )}
              {incident.is_controlled_test && (
                <span className="rounded bg-amber-50 border border-amber-200 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-amber-800">
                  Controlled Test
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2.5 mt-0.5">
              <h2 className="text-base font-bold text-slate-900">
                {incident.incident_type.replace(/_/g, " ")}
              </h2>
              <SeverityBadge severity={incident.severity_assessment.severity} />
            </div>
            <p className="text-xs text-slate-700 mt-0.5">
              {incident.service_name} • <span className="font-mono">{incident.resource_id}</span> •{" "}
              {(incident.total_duration_ms / 1000).toFixed(1)}s • {incident.total_tokens_used.toLocaleString()} tokens
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {onAiResolve && incident.incident_detected && (
            <button
              type="button"
              disabled={actionLoading}
              onClick={() => void onAiResolve(incident)}
              className="sentinel-btn-indigo text-xs py-1.5 px-3"
            >
              {actionLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5" />}
              Start Automation
            </button>
          )}
          <span className="inline-flex items-center gap-1.5 rounded-full border border-sky-200 bg-sky-50 px-3 py-1 text-xs font-medium text-sky-700">
            <span className="h-2 w-2 rounded-full bg-sky-500" />
            {incident.pipeline_status}
          </span>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-6 border-b border-slate-200 text-sm">
        {(
          [
            ["investigation", "Investigation"],
            ["evidence", "Evidence"],
            ["recovery", "Recovery"],
            ["audit", "Audit"],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`pb-2.5 font-medium transition-colors border-b-2 -mb-px ${
              tab === key
                ? "border-sky-600 text-sky-700"
                : "border-transparent text-slate-700 hover:text-slate-800"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Tab Content */}
      {tab === "investigation" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Root Cause Analysis Card */}
          <div className="sentinel-subcard p-4 flex flex-col gap-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-700 flex items-center gap-1.5">
                <FileSearch className="h-3.5 w-3.5 text-sky-600" />
                Root Cause Analysis
              </span>
              {val && <ValidationBadge status={val.validation_status} />}
            </div>

            {primaryHyp ? (
              <div className="rounded-lg border border-amber-200 bg-amber-50/70 p-3">
                <div className="flex items-center justify-between gap-2 text-xs font-semibold text-amber-800 mb-1">
                  <span className="flex items-center gap-1.5">
                    <AlertTriangle className="h-3.5 w-3.5 text-amber-600" />
                    Model Estimate ({Math.round(primaryHyp.model_confidence_estimate * 100)}% uncalibrated)
                  </span>
                  {val && (
                    <span className="text-[10px] font-mono">
                      incident={String(val.incident_confirmed)} • root={String(val.root_cause_confirmed)}
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-800 leading-relaxed">
                  {primaryHyp.root_cause_statement}
                </p>
              </div>
            ) : (
              <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-3 text-xs text-emerald-800">
                {incident.early_termination_reason || incident.detector_output?.detection_summary}
              </div>
            )}

            <div className="space-y-1.5">
              <div className="text-xs font-semibold text-slate-700">Contributing Factors & Signals</div>
              {(incident.detector_output?.abnormal_conditions || []).length > 0 ? (
                <ul className="space-y-1">
                  {incident.detector_output?.abnormal_conditions.slice(0, 4).map((c, idx) => (
                    <li key={idx} className="flex items-start gap-2 text-xs text-slate-600">
                      <span className="mt-1.5 h-1.5 w-1.5 rounded-full bg-amber-500 shrink-0" />
                      <span>{c}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-slate-700">All observed signals within healthy thresholds.</p>
              )}
            </div>
          </div>

          {/* Dependency Impact Card */}
          <DependencyMiniGraph incident={incident} />
        </div>
      )}

      {tab === "evidence" && (
        <div className="sentinel-subcard p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-slate-700">Supporting Evidence IDs:</span>
            {(incident.detector_output?.supporting_evidence_ids || []).map((id) => (
              <span key={id} className="rounded bg-white border border-slate-200 px-2 py-0.5 font-mono text-slate-700">
                {id}
              </span>
            ))}
          </div>
          {primaryHyp && (
            <div>
              <div className="font-semibold text-slate-700 mb-1">Confirmed Observations</div>
              <ul className="list-disc pl-4 space-y-1 text-slate-600">
                {primaryHyp.confirmed_observations.map((o, i) => (
                  <li key={i}>{o}</li>
                ))}
              </ul>
            </div>
          )}
          {val && (val.additional_diagnostics_required.length > 0 || val.contradictions_found.length > 0) && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 space-y-1">
              {val.contradictions_found.length > 0 && (
                <div className="text-red-700 font-medium">
                  Contradictions: {val.contradictions_found.join("; ")}
                </div>
              )}
              {val.additional_diagnostics_required.length > 0 && (
                <div className="text-amber-800">
                  Missing Diagnostics: {val.additional_diagnostics_required.join("; ")}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {tab === "recovery" && (
        <div className="sentinel-subcard p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <PolicyBadge decision={incident.risk_policy?.overall_decision} />
            <span className="text-xs text-slate-700">
              Live execution performed: <strong className="text-slate-800">No (Gated)</strong>
            </span>
          </div>
          <p className="text-xs text-slate-700">
            {incident.planner_output?.plan_summary || "No recovery actions required."}
          </p>
          <div className="space-y-2">
            {(incident.planner_output?.proposed_actions || []).map((act) => (
              <div
                key={act.proposal_id}
                className="rounded-lg border border-slate-200 bg-white p-3 flex flex-wrap items-center justify-between gap-3"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <Wrench className="h-3.5 w-3.5 text-sky-600" />
                    <span className="text-xs font-mono font-semibold text-slate-900">
                      {act.action_id}
                    </span>
                    <span className="text-[11px] text-slate-700">→ {act.target_resource_id}</span>
                  </div>
                  <p className="text-xs text-slate-600 mt-1">{act.description}</p>
                </div>
                <div className="flex items-center gap-2">
                  {onAiResolve && incident.incident_detected && (
                    <button
                      type="button"
                      disabled={actionLoading}
                      onClick={() => void onAiResolve(incident)}
                      className="sentinel-btn-indigo text-xs py-1.5 px-2.5"
                    >
                      <Sparkles className="h-3 w-3" /> Start Automation
                    </button>
                  )}
                  {onDryRun && (
                    <button
                      type="button"
                      disabled={actionLoading}
                      onClick={() => onDryRun(incident, act.action_id, act.proposal_id, act.target_resource_id)}
                      className="sentinel-btn-secondary text-xs py-1.5 px-2.5"
                    >
                      <Play className="h-3 w-3" /> Dry Run
                    </button>
                  )}
                  {onRequestApproval && !act.is_read_only_diagnostic && (
                    <button
                      type="button"
                      disabled={actionLoading}
                      onClick={() => onRequestApproval(incident.incident_id)}
                      className="sentinel-btn-primary text-xs py-1.5 px-2.5"
                    >
                      <ShieldCheck className="h-3 w-3" /> Request Approval
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === "audit" && (
        <div className="sentinel-subcard p-4 space-y-2 max-h-60 overflow-y-auto">
          {incident.audit_records.map((rec, i) => (
            <div
              key={i}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-white border border-slate-200 px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <span className="font-mono font-semibold text-slate-800">{rec.agent_name}</span>
                <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-600">
                  {rec.model_id}
                </span>
              </div>
              <div className="flex items-center gap-3 text-slate-700">
                <span>{rec.status}</span>
                <span>{rec.duration_ms.toFixed(0)} ms</span>
                <span>{rec.token_usage?.total_tokens ?? "—"} tok</span>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Bottom Incident Timeline Stepper matching visual reference */}
      <div className="pt-2 border-t border-slate-200">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-700 mb-3">
          <Clock className="h-3.5 w-3.5 text-sky-600" />
          Incident Timeline
        </div>
        <div className="space-y-2">
          {incident.timeline.slice(0, 6).map((step, idx) => {
            const isLast = idx === Math.min(incident.timeline.length, 6) - 1;
            const timeLabel = new Date(step.timestamp).toLocaleTimeString([], {
              hour12: false,
              hour: "2-digit",
              minute: "2-digit",
              second: "2-digit",
            });
            return (
              <div key={step.sequence} className="flex items-center gap-3">
                <div className="relative flex flex-col items-center">
                  <div
                    className={`h-5 w-5 rounded-full flex items-center justify-center border ${
                      step.status === "FAILED" || step.status === "TIMED_OUT"
                        ? "bg-red-50 border-red-300 text-red-600"
                        : isLast && primaryAction && incident.risk_policy?.overall_decision === "HUMAN_APPROVAL_REQUIRED"
                        ? "bg-amber-50 border-amber-300 text-amber-600"
                        : "bg-sky-50 border-sky-300 text-sky-600"
                    }`}
                  >
                    {step.status === "RUNNING" ? (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    ) : (
                      <CheckCircle2 className="h-3 w-3" />
                    )}
                  </div>
                </div>
                <span className="text-xs font-mono text-slate-600 w-16 shrink-0">{timeLabel}</span>
                <div className="flex-1 rounded-lg border border-slate-200 bg-slate-50/70 px-3 py-1.5 text-xs text-slate-700 truncate">
                  {step.summary}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
