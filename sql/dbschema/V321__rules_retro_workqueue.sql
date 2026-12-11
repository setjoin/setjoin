-- #834: Durable sweep progress and an app-readable, worker-written status seam.
BEGIN;

CREATE TABLE IF NOT EXISTS public.rules_retro_sweeps (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    mailbox_id BIGINT NOT NULL REFERENCES public.mailboxes(id) ON DELETE CASCADE,
    apply_all BOOLEAN NOT NULL DEFAULT FALSE,
    target_rule_id BIGINT,
    window_name TEXT NOT NULL CHECK (window_name IN ('90d','1y','all')),
    cutoff_at TIMESTAMPTZ,
    upper_bound_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    status TEXT NOT NULL CHECK (status IN ('pending','processing','done','failed')),
    total_estimate BIGINT NOT NULL DEFAULT 0 CHECK (total_estimate >= 0),
    processed BIGINT NOT NULL DEFAULT 0 CHECK (processed >= 0),
    truncated BOOLEAN NOT NULL DEFAULT FALSE,
    next_chunk_seq INT NOT NULL DEFAULT 0 CHECK (next_chunk_seq >= 0),
    cursor_received_at TIMESTAMPTZ,
    cursor_message_id BIGINT,
    dedup_key TEXT NOT NULL,
    error_message TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    CONSTRAINT rules_retro_sweeps_target_chk CHECK (apply_all = (target_rule_id IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS rules_retro_sweeps_active_dedup_idx
    ON public.rules_retro_sweeps (dedup_key) WHERE status IN ('pending','processing');
CREATE INDEX IF NOT EXISTS rules_retro_sweeps_mailbox_status_idx
    ON public.rules_retro_sweeps (mailbox_id, status);
CREATE INDEX IF NOT EXISTS messages_mailbox_retro_cursor_idx
    ON public.messages (mailbox_id, received_at DESC, id DESC);

ALTER TABLE public.rules_retro_sweeps OWNER TO setjoin_owner;
ALTER TABLE public.rules_retro_sweeps ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rules_retro_sweeps FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS rules_retro_sweeps_app_select ON public.rules_retro_sweeps;
CREATE POLICY rules_retro_sweeps_app_select ON public.rules_retro_sweeps
    FOR SELECT TO setjoin_app USING (public.rls_mailbox_in_scope(mailbox_id));
REVOKE ALL ON TABLE public.rules_retro_sweeps FROM PUBLIC, setjoin_app;
GRANT SELECT ON TABLE public.rules_retro_sweeps TO setjoin_app;
GRANT ALL ON TABLE public.rules_retro_sweeps TO setjoin_worker, setjoin_owner;

-- Preserve polling and worker draining of handles created before V321.
DROP POLICY IF EXISTS scheduled_actions_app_all ON public.scheduled_actions;
DROP POLICY IF EXISTS scheduled_actions_app_select ON public.scheduled_actions;
CREATE POLICY scheduled_actions_app_select ON public.scheduled_actions
    FOR SELECT TO setjoin_app
    USING (public.rls_mailbox_in_scope(mailbox_id)
           AND action_kind IN ('send','snooze','remind','dsn','rules_retro'));
DROP POLICY IF EXISTS scheduled_actions_app_insert ON public.scheduled_actions;
CREATE POLICY scheduled_actions_app_insert ON public.scheduled_actions
    FOR INSERT TO setjoin_app
    WITH CHECK (public.rls_mailbox_in_scope(mailbox_id)
                AND action_kind IN ('send','snooze','remind','dsn'));
DROP POLICY IF EXISTS scheduled_actions_app_update ON public.scheduled_actions;
CREATE POLICY scheduled_actions_app_update ON public.scheduled_actions
    FOR UPDATE TO setjoin_app
    USING (public.rls_mailbox_in_scope(mailbox_id)
           AND action_kind IN ('send','snooze','remind','dsn'))
    WITH CHECK (public.rls_mailbox_in_scope(mailbox_id)
                AND action_kind IN ('send','snooze','remind','dsn'));
DROP POLICY IF EXISTS scheduled_actions_app_delete ON public.scheduled_actions;
CREATE POLICY scheduled_actions_app_delete ON public.scheduled_actions
    FOR DELETE TO setjoin_app
    USING (public.rls_mailbox_in_scope(mailbox_id)
           AND action_kind IN ('send','snooze','remind','dsn'));

INSERT INTO public.schema_migrations (version, applied_at) VALUES (321, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;
