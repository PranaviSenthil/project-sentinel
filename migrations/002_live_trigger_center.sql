-- PROJECT SENTINEL — Non-destructive Migration 002
-- Adds Live Trigger & AI Verification Center durability tables and correlation columns

CREATE TABLE IF NOT EXISTS public.trigger_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    application_id UUID REFERENCES public.applications(id) ON DELETE SET NULL,
    test_correlation_id TEXT NOT NULL UNIQUE,
    mode TEXT NOT NULL,
    execution_origin TEXT NOT NULL,
    scenario TEXT NOT NULL,
    target_url TEXT NOT NULL,
    http_method TEXT NOT NULL DEFAULT 'GET',
    status TEXT NOT NULL DEFAULT 'QUEUED',
    initiated_by TEXT NOT NULL,
    request_config JSONB NOT NULL DEFAULT '{}'::jsonb,
    stats JSONB NOT NULL DEFAULT '{}'::jsonb,
    agent_stages JSONB NOT NULL DEFAULT '[]'::jsonb,
    historical_context_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    timeline JSONB NOT NULL DEFAULT '[]'::jsonb,
    incident_id TEXT,
    recovery_execution_id UUID,
    verification_result_id UUID,
    error_message TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_trigger_runs_ws_started ON public.trigger_runs (workspace_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_trigger_runs_app ON public.trigger_runs (application_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_trigger_runs_origin ON public.trigger_runs (workspace_id, execution_origin, started_at DESC);

CREATE TABLE IF NOT EXISTS public.trigger_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    trigger_run_id UUID NOT NULL REFERENCES public.trigger_runs(id) ON DELETE CASCADE,
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    application_id UUID REFERENCES public.applications(id) ON DELETE SET NULL,
    sequence_no INTEGER NOT NULL,
    method TEXT NOT NULL,
    target_url TEXT NOT NULL,
    status_code INTEGER,
    latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    outcome TEXT NOT NULL,
    error_detail TEXT,
    response_headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    response_preview TEXT,
    sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_trigger_requests_run_seq ON public.trigger_requests (trigger_run_id, sequence_no ASC);

ALTER TABLE public.telemetry_records
    ADD COLUMN IF NOT EXISTS trigger_run_id UUID REFERENCES public.trigger_runs(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS test_correlation_id TEXT,
    ADD COLUMN IF NOT EXISTS is_controlled_test BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_telemetry_trigger_run ON public.telemetry_records (trigger_run_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_telemetry_controlled ON public.telemetry_records (workspace_id, is_controlled_test, observed_at DESC);

ALTER TABLE public.incidents
    ADD COLUMN IF NOT EXISTS trigger_run_id UUID REFERENCES public.trigger_runs(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS test_correlation_id TEXT,
    ADD COLUMN IF NOT EXISTS is_controlled_test BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_incidents_trigger_run ON public.incidents (trigger_run_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_controlled ON public.incidents (workspace_id, is_controlled_test, created_at DESC);

ALTER TABLE public.trigger_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.trigger_requests ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'trigger_runs' AND policyname = 'trigger_runs_ws_isolation') THEN
        CREATE POLICY trigger_runs_ws_isolation ON public.trigger_runs
            FOR ALL USING (
                EXISTS (
                    SELECT 1 FROM public.workspace_memberships m
                    WHERE m.workspace_id = trigger_runs.workspace_id AND m.user_id = auth.uid()
                )
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'trigger_requests' AND policyname = 'trigger_requests_ws_isolation') THEN
        CREATE POLICY trigger_requests_ws_isolation ON public.trigger_requests
            FOR ALL USING (
                EXISTS (
                    SELECT 1 FROM public.workspace_memberships m
                    WHERE m.workspace_id = trigger_requests.workspace_id AND m.user_id = auth.uid()
                )
            );
    END IF;
END $$;
