-- PROJECT SENTINEL — Complete PostgreSQL / Supabase Persistent Schema (Migration 001)
-- Preserves existing Supabase auth schema; safe idempotent DDL.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. User Profiles & Workspaces
CREATE TABLE IF NOT EXISTS public.user_profiles (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL DEFAULT '',
    avatar_url TEXT,
    default_role TEXT NOT NULL DEFAULT 'operator' CHECK (default_role IN ('admin', 'operator', 'approver', 'viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.workspaces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    emergency_stop_active BOOLEAN NOT NULL DEFAULT FALSE,
    emergency_stop_reason TEXT,
    emergency_stop_by UUID,
    emergency_stop_at TIMESTAMPTZ,
    settings JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.workspace_memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES public.user_profiles(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'approver', 'viewer')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (workspace_id, user_id)
);

-- 2. Applications & Integrations
CREATE TABLE IF NOT EXISTS public.applications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    app_url TEXT,
    health_endpoint TEXT,
    environment TEXT NOT NULL CHECK (environment IN ('DEVELOPMENT', 'TESTING', 'STAGING', 'PRODUCTION', 'UNKNOWN')),
    application_type TEXT NOT NULL DEFAULT 'microservice',
    cloud_provider TEXT NOT NULL DEFAULT 'AWS',
    region TEXT NOT NULL DEFAULT 'ap-south-1',
    criticality TEXT NOT NULL DEFAULT 'MEDIUM' CHECK (criticality IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
    monitoring_interval_seconds INTEGER NOT NULL DEFAULT 60,
    monitoring_status TEXT NOT NULL DEFAULT 'HEALTHY',
    monitoring_paused BOOLEAN NOT NULL DEFAULT FALSE,
    last_checked_at TIMESTAMPTZ,
    resource_identifiers JSONB NOT NULL DEFAULT '[]'::jsonb,
    authorized_recovery_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.integrations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    application_id UUID REFERENCES public.applications(id) ON DELETE SET NULL,
    category TEXT NOT NULL,
    provider_key TEXT NOT NULL,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'AWAITING_CREDENTIALS',
    capability_state TEXT NOT NULL DEFAULT 'MONITORING_SUPPORTED',
    capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    secret_ref TEXT,
    last_verified_at TIMESTAMPTZ,
    last_sync_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Infrastructure Inventory & Knowledge Graph
CREATE TABLE IF NOT EXISTS public.infrastructure_resources (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    application_id UUID REFERENCES public.applications(id) ON DELETE SET NULL,
    integration_id UUID REFERENCES public.integrations(id) ON DELETE SET NULL,
    external_resource_id TEXT NOT NULL,
    name TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    provider TEXT NOT NULL,
    region TEXT,
    environment TEXT NOT NULL DEFAULT 'UNKNOWN',
    health_status TEXT NOT NULL DEFAULT 'UNKNOWN',
    monitoring_status TEXT NOT NULL DEFAULT 'UNKNOWN',
    allow_auto_restart BOOLEAN NOT NULL DEFAULT FALSE,
    allow_auto_scale BOOLEAN NOT NULL DEFAULT FALSE,
    permissions_verified BOOLEAN NOT NULL DEFAULT FALSE,
    last_collected_at TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (workspace_id, external_resource_id)
);

CREATE TABLE IF NOT EXISTS public.resource_relationships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    source_node_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    target_node_id TEXT NOT NULL,
    target_type TEXT NOT NULL,
    provenance TEXT NOT NULL DEFAULT 'VERIFIED' CHECK (provenance IN ('VERIFIED', 'MANUAL', 'INFERRED')),
    evidence_id TEXT,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (workspace_id, source_node_id, relationship_type, target_node_id)
);

-- 4. Monitoring Configurations & Telemetry
CREATE TABLE IF NOT EXISTS public.monitoring_configs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES public.applications(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    polling_interval_seconds INTEGER NOT NULL DEFAULT 60,
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    thresholds JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_heartbeat_at TIMESTAMPTZ,
    last_status TEXT NOT NULL DEFAULT 'INITIALIZED',
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (application_id)
);

CREATE TABLE IF NOT EXISTS public.telemetry_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    application_id UUID REFERENCES public.applications(id) ON DELETE SET NULL,
    resource_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    observation_type TEXT NOT NULL CHECK (observation_type IN ('METRIC', 'LOG', 'TRACE', 'EVENT', 'HEALTH_CHECK')),
    metric_name TEXT,
    numeric_value DOUBLE PRECISION,
    unit TEXT,
    availability TEXT NOT NULL DEFAULT 'PRESENT' CHECK (availability IN ('PRESENT', 'MISSING', 'UNAVAILABLE')),
    freshness_status TEXT NOT NULL DEFAULT 'FRESH' CHECK (freshness_status IN ('FRESH', 'STALE', 'UNAVAILABLE')),
    source TEXT NOT NULL,
    environment TEXT NOT NULL DEFAULT 'UNKNOWN',
    simulated BOOLEAN NOT NULL DEFAULT FALSE,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_telemetry_ws_observed ON public.telemetry_records (workspace_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_app_resource ON public.telemetry_records (application_id, resource_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS public.alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    application_id UUID REFERENCES public.applications(id) ON DELETE SET NULL,
    resource_id TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    incident_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    summary TEXT NOT NULL,
    suppressed BOOLEAN NOT NULL DEFAULT FALSE,
    incident_id TEXT,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    occurrence_count INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON public.alerts (workspace_id, dedup_key, status);

-- 5. Incidents & Multi-Agent Investigation Records
CREATE TABLE IF NOT EXISTS public.incidents (
    incident_id TEXT PRIMARY KEY,
    workspace_id UUID REFERENCES public.workspaces(id) ON DELETE CASCADE,
    application_id UUID REFERENCES public.applications(id) ON DELETE SET NULL,
    execution_id TEXT NOT NULL,
    service_id TEXT NOT NULL,
    service_name TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    environment TEXT NOT NULL DEFAULT 'UNKNOWN',
    lifecycle_status TEXT NOT NULL DEFAULT 'DETECTED',
    pipeline_status TEXT NOT NULL,
    inference_mode TEXT NOT NULL,
    simulated_telemetry BOOLEAN NOT NULL DEFAULT FALSE,
    incident_detected BOOLEAN NOT NULL,
    incident_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    validation_status TEXT,
    overall_risk_decision TEXT,
    assigned_to TEXT,
    acknowledged_by TEXT,
    acknowledged_at TIMESTAMPTZ,
    dedup_key TEXT,
    operator_notes TEXT,
    resolution_summary TEXT,
    total_api_calls INTEGER NOT NULL DEFAULT 0,
    total_tokens_used INTEGER NOT NULL DEFAULT 0,
    total_cost DOUBLE PRECISION,
    total_duration_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    result_payload JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_incidents_ws_created ON public.incidents (workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON public.incidents (lifecycle_status, severity);

CREATE TABLE IF NOT EXISTS public.incident_evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id TEXT NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    evidence_id TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    summary TEXT NOT NULL,
    verified BOOLEAN NOT NULL DEFAULT TRUE,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.agent_executions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id TEXT NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    execution_id TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    status TEXT NOT NULL,
    model_id TEXT NOT NULL,
    inference_mode TEXT NOT NULL,
    duration_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    input_tokens INTEGER,
    output_tokens INTEGER,
    total_tokens INTEGER,
    cost DOUBLE PRECISION,
    api_call_count INTEGER NOT NULL DEFAULT 0,
    output_payload JSONB,
    error TEXT,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS public.root_cause_hypotheses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id TEXT NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    hypothesis_id TEXT NOT NULL,
    rank INTEGER NOT NULL,
    root_cause_statement TEXT NOT NULL,
    model_confidence_estimate DOUBLE PRECISION NOT NULL,
    supporting_evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    contradictory_evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    missing_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.validation_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id TEXT NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    validation_status TEXT NOT NULL,
    incident_confirmed BOOLEAN NOT NULL,
    incident_classification_supported BOOLEAN NOT NULL,
    root_cause_confirmed BOOLEAN NOT NULL,
    remediation_justified BOOLEAN NOT NULL,
    fabricated_evidence_detected BOOLEAN NOT NULL DEFAULT FALSE,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.recovery_plans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    incident_id TEXT NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    diagnostic_only BOOLEAN NOT NULL DEFAULT TRUE,
    plan_summary TEXT NOT NULL,
    proposed_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    verification_plan JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. Policies, Approvals, Recovery Executions & Verification
CREATE TABLE IF NOT EXISTS public.automation_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    application_id UUID REFERENCES public.applications(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    environment TEXT NOT NULL DEFAULT 'STAGING',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    allowed_actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    max_retries INTEGER NOT NULL DEFAULT 2,
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    max_scale_step INTEGER NOT NULL DEFAULT 2,
    require_human_approval BOOLEAN NOT NULL DEFAULT TRUE,
    live_execution_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    rules JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.approval_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    proposal_id TEXT NOT NULL,
    action_id TEXT NOT NULL,
    target_resource_id TEXT NOT NULL,
    environment TEXT NOT NULL,
    risk_decision TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED')),
    requested_by TEXT NOT NULL,
    decided_by TEXT,
    decision_reason TEXT,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS public.recovery_executions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    approval_request_id UUID REFERENCES public.approval_requests(id) ON DELETE SET NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    action_id TEXT NOT NULL,
    target_resource_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('DRY_RUN', 'LIVE', 'SIMULATED')),
    status TEXT NOT NULL DEFAULT 'PROPOSED',
    pre_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    execution_result JSONB NOT NULL DEFAULT '{}'::jsonb,
    error TEXT,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.verification_results (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    recovery_execution_id UUID NOT NULL REFERENCES public.recovery_executions(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL REFERENCES public.incidents(incident_id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'PASSED', 'FAILED', 'INCONCLUSIVE')),
    consecutive_passes INTEGER NOT NULL DEFAULT 0,
    required_passes INTEGER NOT NULL DEFAULT 2,
    before_telemetry JSONB NOT NULL DEFAULT '{}'::jsonb,
    after_telemetry JSONB NOT NULL DEFAULT '{}'::jsonb,
    checks JSONB NOT NULL DEFAULT '[]'::jsonb,
    failed_checks JSONB NOT NULL DEFAULT '[]'::jsonb,
    verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. Notifications, Audit Logs, Jobs, Adaptive Learning & Evaluation
CREATE TABLE IF NOT EXISTS public.notifications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    incident_id TEXT,
    category TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'INFO',
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notifications_ws_read ON public.notifications (workspace_id, is_read, created_at DESC);

CREATE TABLE IF NOT EXISTS public.audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID REFERENCES public.workspaces(id) ON DELETE CASCADE,
    actor TEXT NOT NULL,
    actor_role TEXT,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    incident_id TEXT,
    correlation_id TEXT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_ws_created ON public.audit_logs (workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.background_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID REFERENCES public.workspaces(id) ON DELETE CASCADE,
    job_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'CANCELLED')),
    progress_stage TEXT NOT NULL DEFAULT 'QUEUED',
    progress_detail TEXT,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    result JSONB,
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS public.datasets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    source_type TEXT NOT NULL CHECK (source_type IN ('REAL_INCIDENT', 'SYNTHETIC', 'CURATED_MIXED')),
    version INTEGER NOT NULL DEFAULT 1,
    sample_count INTEGER NOT NULL DEFAULT 0,
    adaption_dataset_id TEXT,
    samples JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.evaluation_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID REFERENCES public.workspaces(id) ON DELETE CASCADE,
    run_label TEXT NOT NULL,
    model_config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    scenarios_executed INTEGER NOT NULL DEFAULT 0,
    scenarios_passed INTEGER NOT NULL DEFAULT 0,
    total_api_calls INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER,
    total_cost DOUBLE PRECISION,
    avg_latency_ms DOUBLE PRECISION,
    report_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.learning_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    incident_id TEXT NOT NULL,
    incident_type TEXT NOT NULL,
    confirmed_root_cause TEXT NOT NULL,
    effective_action_id TEXT,
    recovery_effective BOOLEAN,
    operator_feedback TEXT,
    evidence_pattern JSONB NOT NULL DEFAULT '{}'::jsonb,
    submitted_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.model_versions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID REFERENCES public.workspaces(id) ON DELETE CASCADE,
    model_id TEXT NOT NULL,
    role_scope TEXT NOT NULL DEFAULT 'ALL',
    status TEXT NOT NULL DEFAULT 'CANDIDATE',
    baseline_pass_rate DOUBLE PRECISION,
    candidate_pass_rate DOUBLE PRECISION,
    notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. Row Level Security (Supabase Workspace Isolation)
ALTER TABLE public.user_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workspace_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.integrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.infrastructure_resources ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.resource_relationships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.monitoring_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.telemetry_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.incident_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agent_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.root_cause_hypotheses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.validation_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.automation_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.recovery_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.verification_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.background_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.datasets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.evaluation_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.learning_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.model_versions ENABLE ROW LEVEL SECURITY;

-- Workspace membership RLS policies for authenticated Supabase JWT callers
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'workspaces' AND policyname = 'ws_member_select') THEN
        CREATE POLICY ws_member_select ON public.workspaces
            FOR SELECT USING (
                EXISTS (
                    SELECT 1 FROM public.workspace_memberships m
                    WHERE m.workspace_id = workspaces.id AND m.user_id = auth.uid()
                )
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'applications' AND policyname = 'apps_ws_isolation') THEN
        CREATE POLICY apps_ws_isolation ON public.applications
            FOR ALL USING (
                EXISTS (
                    SELECT 1 FROM public.workspace_memberships m
                    WHERE m.workspace_id = applications.workspace_id AND m.user_id = auth.uid()
                )
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'incidents' AND policyname = 'incidents_ws_isolation') THEN
        CREATE POLICY incidents_ws_isolation ON public.incidents
            FOR ALL USING (
                workspace_id IS NULL OR EXISTS (
                    SELECT 1 FROM public.workspace_memberships m
                    WHERE m.workspace_id = incidents.workspace_id AND m.user_id = auth.uid()
                )
            );
    END IF;
END $$;
