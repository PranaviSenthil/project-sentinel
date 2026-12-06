-- PROJECT SENTINEL — Non-destructive Migration 003
-- Adds durable AWS SSM restricted diagnostic execution records and historical resource state transitions

CREATE TABLE IF NOT EXISTS public.ssm_command_executions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    application_id UUID REFERENCES public.applications(id) ON DELETE SET NULL,
    integration_id UUID REFERENCES public.integrations(id) ON DELETE SET NULL,
    instance_id TEXT NOT NULL,
    document_name TEXT NOT NULL,
    ssm_command_id TEXT,
    status TEXT NOT NULL,
    response_code INTEGER,
    execution_elapsed_ms DOUBLE PRECISION,
    hostname TEXT,
    containers_discovered INTEGER NOT NULL DEFAULT 0,
    metrics_collected INTEGER NOT NULL DEFAULT 0,
    raw_output_redacted TEXT,
    parsed_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_message TEXT,
    executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ssm_exec_ws_time ON public.ssm_command_executions (workspace_id, executed_at DESC);
CREATE INDEX IF NOT EXISTS idx_ssm_exec_instance ON public.ssm_command_executions (workspace_id, instance_id, executed_at DESC);
CREATE INDEX IF NOT EXISTS idx_ssm_exec_cmd ON public.ssm_command_executions (ssm_command_id);

CREATE TABLE IF NOT EXISTS public.resource_state_transitions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
    application_id UUID REFERENCES public.applications(id) ON DELETE SET NULL,
    resource_id TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    previous_status TEXT,
    new_status TEXT NOT NULL,
    previous_health TEXT,
    new_health TEXT,
    source TEXT NOT NULL,
    ssm_command_id TEXT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    transitioned_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_res_trans_ws_time ON public.resource_state_transitions (workspace_id, transitioned_at DESC);
CREATE INDEX IF NOT EXISTS idx_res_trans_res ON public.resource_state_transitions (workspace_id, resource_id, transitioned_at DESC);

ALTER TABLE public.ssm_command_executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.resource_state_transitions ENABLE ROW LEVEL SECURITY;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'ssm_command_executions' AND policyname = 'ssm_exec_ws_isolation') THEN
        CREATE POLICY ssm_exec_ws_isolation ON public.ssm_command_executions
            FOR ALL USING (
                EXISTS (
                    SELECT 1 FROM public.workspace_memberships m
                    WHERE m.workspace_id = ssm_command_executions.workspace_id AND m.user_id = auth.uid()
                )
            );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'resource_state_transitions' AND policyname = 'res_trans_ws_isolation') THEN
        CREATE POLICY res_trans_ws_isolation ON public.resource_state_transitions
            FOR ALL USING (
                EXISTS (
                    SELECT 1 FROM public.workspace_memberships m
                    WHERE m.workspace_id = resource_state_transitions.workspace_id AND m.user_id = auth.uid()
                )
            );
    END IF;
END $$;
