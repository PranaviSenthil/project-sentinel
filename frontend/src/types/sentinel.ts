export type UserRole = "admin" | "operator" | "approver" | "viewer";

export interface AuthUser {
  id: string;
  email: string;
  full_name: string;
  workspace_id: string;
  role: UserRole;
}

export interface WorkspaceItem {
  id: string;
  slug: string;
  name: string;
  description: string;
  emergency_stop_active: boolean;
  emergency_stop_reason?: string | null;
  role?: UserRole;
}

export interface IncidentSummary {
  incident_id: string;
  execution_id: string;
  created_at: string;
  service_name: string;
  resource_id: string;
  incident_detected: boolean;
  incident_type: string;
  severity: string;
  validation_status: string | null;
  overall_risk_decision: string | null;
  pipeline_status: string;
  lifecycle_status?: string | null;
  inference_mode: string;
  simulated_telemetry: boolean;
  is_controlled_test?: boolean;
  trigger_run_id?: string | null;
  test_correlation_id?: string | null;
}

export interface TriggerScenarioCapability {
  mode: "REAL_APP_REQUEST" | "CONTROLLED_TEST";
  enabled: boolean;
  disabled_reason: string | null;
  target: string | null;
}

export interface TriggerAgentStage {
  agent_name: string;
  status: string;
  model_id: string | null;
  inference_mode: string | null;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  token_usage?: { input_tokens?: number; output_tokens?: number; total_tokens?: number; cost?: number } | null;
  provider_request_id?: string | null;
  input_evidence_ids?: string[];
  output_summary?: string | null;
  validation_outcome?: string | null;
  risk_policy_decision?: string | null;
  error?: string | null;
}

export interface TriggerRequestItem {
  id: string;
  trigger_run_id: string;
  sequence_no: number;
  method: string;
  target_url: string;
  status_code: number | null;
  latency_ms: number;
  outcome: string;
  error_detail: string | null;
  response_headers: Record<string, string>;
  response_preview: string | null;
  sent_at: string;
}

export interface TriggerRun {
  id: string;
  workspace_id: string;
  application_id: string | null;
  test_correlation_id: string;
  mode: "REAL_APP_REQUEST" | "CONTROLLED_TEST";
  execution_origin: string;
  scenario: string;
  target_url: string;
  http_method: string;
  status: string;
  initiated_by: string;
  request_config: Record<string, unknown>;
  stats: {
    requests_planned?: number;
    requests_sent?: number;
    requests_succeeded?: number;
    requests_failed?: number;
    error_rate_pct?: number;
    avg_latency_ms?: number | null;
    p95_latency_ms?: number | null;
    min_latency_ms?: number | null;
    max_latency_ms?: number | null;
    status_codes?: Record<string, number>;
  };
  agent_stages: TriggerAgentStage[];
  historical_context_summary?: {
    baselines_count?: number;
    baselines?: Array<{
      evidence_id: string;
      metric_name?: string;
      window_description: string;
      summary: string;
      baseline_value?: number | null;
      unit?: string | null;
    }>;
    similar_incidents_count?: number;
    similar_incidents?: Array<Record<string, unknown>>;
    learning_records_count?: number;
    prior_recoveries_count?: number;
  };
  timeline: Array<{
    timestamp: string;
    stage: string;
    status: string;
    summary: string;
    duration_ms?: number | null;
    model_id?: string | null;
  }>;
  incident_id: string | null;
  recovery_execution_id: string | null;
  verification_result_id: string | null;
  error_message: string | null;
  started_at: string;
  completed_at: string | null;
  updated_at: string;
}

export interface TriggerRunDetail {
  run: TriggerRun;
  requests: TriggerRequestItem[];
  telemetry: Array<Record<string, unknown>>;
  incident: IncidentDetail | null;
}

export interface IncidentDetail {
  incident_id: string;
  execution_id: string;
  created_at: string;
  completed_at: string;
  total_duration_ms: number;
  pipeline_status: string;
  inference_mode: string;
  simulated_telemetry: boolean;
  is_controlled_test?: boolean;
  trigger_run_id?: string | null;
  test_correlation_id?: string | null;
  service_id: string;
  service_name: string;
  resource_id: string;
  incident_detected: boolean;
  incident_type: string;
  early_terminated: boolean;
  early_termination_reason: string | null;
  severity_assessment: {
    severity: string;
    impact_confirmed: boolean;
    rationale: string[];
    triggered_thresholds: string[];
  };
  detector_output: {
    incident_type: string;
    preliminary_severity: string;
    abnormal_conditions: string[];
    supporting_evidence_ids: string[];
    missing_signals: string[];
    detection_summary: string;
  } | null;
  hypothesis_output: {
    hypotheses: Array<{
      hypothesis_id: string;
      rank: number;
      root_cause_statement: string;
      supporting_evidence_ids: string[];
      contradictory_evidence_ids: string[];
      confirmed_observations: string[];
      inferred_explanations: string[];
      missing_evidence: string[];
      model_confidence_estimate: number;
      confidence_is_calibrated: false;
    }>;
    primary_hypothesis_id: string | null;
    global_missing_evidence: string[];
    reasoning_notes: string;
  } | null;
  validator_output: {
    validation_status: string;
    incident_confirmed: boolean;
    incident_classification_supported: boolean;
    root_cause_confirmed: boolean;
    remediation_justified: boolean;
    fabricated_evidence_detected: boolean;
    fabricated_evidence_ids: string[];
    unsupported_assumptions: string[];
    contradictions_found: string[];
    additional_diagnostics_required: string[];
    validator_summary: string;
  } | null;
  planner_output: {
    diagnostic_only: boolean;
    plan_summary: string;
    diagnostic_steps_first: string[];
    proposed_actions: Array<{
      proposal_id: string;
      action_id: string;
      target_resource_id: string;
      description: string;
      prerequisites: string[];
      diagnostic_evidence_before_action: string[];
      expected_outcome: string;
      rollback_considerations: string;
      post_recovery_verification_steps: string[];
      is_read_only_diagnostic: boolean;
      estimated_blast_radius: string;
      reversible: boolean;
    }>;
    verification_plan: string[];
  } | null;
  risk_policy: {
    overall_decision: string;
    execution_performed: boolean;
    policy_notes: string[];
    action_evaluations: Array<{
      proposal_id: string;
      action_id: string;
      target_resource_id: string;
      decision: string;
      reasons: string[];
      checks_passed: string[];
      checks_failed: string[];
    }>;
  } | null;
  dependency_context: {
    root_id?: string;
    downstream_dependencies?: Array<{ node_id: string; type: string; status: string }>;
    upstream_dependents?: string[];
    edges?: Array<{ source: string; relationship: string; target: string; evidence_id: string }>;
  };
  audit_records: Array<{
    agent_name: string;
    status: string;
    duration_ms: number;
    model_id: string;
    inference_mode: string;
    error: string | null;
    token_usage: { input_tokens?: number; output_tokens?: number; total_tokens?: number; cost?: number } | null;
  }>;
  timeline: Array<{
    sequence: number;
    timestamp: string;
    stage: string;
    status: string;
    summary: string;
    duration_ms: number | null;
    model_id: string | null;
  }>;
  total_api_calls: number;
  total_tokens_used: number;
}

export interface IntegrationCatalogItem {
  provider_key: string;
  display_name: string;
  category: string;
  category_number: number;
  description: string;
  capability_state: string;
  implemented: boolean;
  capabilities: string[];
  required_config_fields: string[];
  supported_actions: string[];
}
