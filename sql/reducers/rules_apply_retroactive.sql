-- Caller-bound enqueue for historical mail organization. The mailbox lock
-- serializes deduplication and admission with other enqueues and DLQ replay.
CREATE OR REPLACE FUNCTION public.rules_apply_retroactive(
    p_mailbox_id BIGINT,
    p_rule_id    BIGINT DEFAULT NULL,
    p_window     TEXT DEFAULT '90d'
) RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_privileged BOOLEAN := public.rls_caller_is_privileged();
    v_actor_id BIGINT;
    v_ctx_mailbox BIGINT;
    v_owner_id BIGINT;
    v_dedup TEXT;
    v_existing UUID;
    v_active BIGINT;
    v_upper TIMESTAMPTZ := now();
    v_cutoff TIMESTAMPTZ;
    v_estimate BIGINT;
    v_id UUID;
BEGIN
    IF p_mailbox_id IS NULL THEN
        RAISE EXCEPTION 'mailbox is required'
            USING ERRCODE = 'BZ120', HINT = '{"type":"mailbox_required"}';
    END IF;

    IF NOT v_privileged THEN
        v_actor_id := NULLIF(current_setting('app.current_user_id', true), '')::BIGINT;
        v_ctx_mailbox := NULLIF(current_setting('app.current_mailbox_id', true), '')::BIGINT;
        IF v_actor_id IS NULL OR v_ctx_mailbox IS DISTINCT FROM p_mailbox_id THEN
            RAISE EXCEPTION 'mailbox owner context required' USING ERRCODE = 'BZ003';
        END IF;
    END IF;

    IF p_window IS NULL OR p_window NOT IN ('90d','1y','all') THEN
        RAISE EXCEPTION 'invalid retro window %', p_window
            USING ERRCODE = 'BZ120',
                  HINT = jsonb_build_object('type','bad_window','window',p_window)::TEXT;
    END IF;

    SELECT user_id INTO v_owner_id FROM public.mailboxes
     WHERE id = p_mailbox_id FOR UPDATE;
    IF (NOT FOUND AND NOT v_privileged)
        OR (NOT v_privileged AND v_owner_id IS DISTINCT FROM v_actor_id) THEN
        RAISE EXCEPTION 'mailbox owner context required' USING ERRCODE = 'BZ003';
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'mailbox not found' USING ERRCODE = 'BZ120';
    END IF;

    IF p_rule_id IS NOT NULL THEN
        -- Verify the target under the mailbox lock. A key-share lock also
        -- serializes with legacy paths that delete the rule directly.
        PERFORM 1 FROM public.rules
         WHERE id = p_rule_id AND mailbox_id = p_mailbox_id AND NOT is_transport_rule
         FOR KEY SHARE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'rule not found for mailbox'
                USING ERRCODE = 'BZ121', HINT = '{"type":"rule_not_found"}';
        END IF;
    END IF;

    v_dedup := 'rules_retro:' || p_mailbox_id || ':' || COALESCE(p_rule_id::TEXT, 'all');
    SELECT id INTO v_existing FROM public.rules_retro_sweeps
     WHERE mailbox_id = p_mailbox_id AND dedup_key = v_dedup
       AND status IN ('pending','processing');
    IF FOUND THEN
        RETURN v_existing;
    END IF;
    SELECT id INTO v_existing FROM public.scheduled_actions
     WHERE mailbox_id = p_mailbox_id AND action_kind = 'rules_retro' AND dedup_key = v_dedup
       AND status IN ('pending','enqueued','processing');
    IF FOUND THEN
        RETURN v_existing;
    END IF;

    SELECT public.rules_retro_active_count(p_mailbox_id) INTO v_active;
    IF v_active >= 3 THEN
        RAISE EXCEPTION 'mailbox has three active rule sweeps'
            USING ERRCODE = 'BZ122', HINT = '{"type":"rules_retro_cap"}';
    END IF;

    v_cutoff := CASE p_window
        WHEN '90d' THEN v_upper - interval '90 days'
        WHEN '1y' THEN v_upper - interval '1 year'
    END;
    SELECT count(*) INTO v_estimate FROM (
        SELECT 1 FROM public.messages
         WHERE mailbox_id = p_mailbox_id
           AND (v_cutoff IS NULL OR received_at >= v_cutoff)
           AND received_at <= v_upper
         LIMIT 5001
    ) AS candidates;

    INSERT INTO public.rules_retro_sweeps (
        mailbox_id, apply_all, target_rule_id, window_name, cutoff_at, upper_bound_at,
        status, total_estimate, dedup_key
    ) VALUES (
        p_mailbox_id, p_rule_id IS NULL, p_rule_id, p_window, v_cutoff, v_upper,
        'pending', LEAST(v_estimate, 5000), v_dedup
    ) RETURNING id INTO v_id;

    INSERT INTO public.mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details)
    VALUES (p_mailbox_id, COALESCE(v_actor_id, v_owner_id), 'rule.retro_apply', NULL,
            jsonb_build_object('sweep_id', v_id, 'rule_id', p_rule_id, 'window', p_window));

    INSERT INTO public.jmap_entity_state (mailbox_id, datatype, seq)
    VALUES (p_mailbox_id, 'Rule', 1)
    ON CONFLICT (mailbox_id, datatype) DO UPDATE SET seq = public.jmap_entity_state.seq + 1;
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || p_mailbox_id || ':0:Rule');

    PERFORM public.work_enqueue('rules.retro_chunk',
        jsonb_build_object('sweep_id', v_id, 'chunk_seq', 0),
        'rules_retro:' || v_id || ':0', now(), p_max_attempts => 5);

    RETURN v_id;
END;
$$;

-- PG 15+ requires the new owner to have CREATE on the containing schema.
DO $$
DECLARE
    v_granted_create BOOLEAN := FALSE;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        IF NOT has_schema_privilege('setjoin_worker', 'public', 'CREATE') THEN
            GRANT CREATE ON SCHEMA public TO setjoin_worker;
            v_granted_create := TRUE;
        END IF;

        ALTER FUNCTION public.rules_apply_retroactive(bigint, bigint, text) OWNER TO setjoin_worker;

        IF v_granted_create THEN
            REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
        END IF;
    END IF;

    REVOKE ALL ON FUNCTION public.rules_apply_retroactive(bigint, bigint, text) FROM PUBLIC;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
        GRANT EXECUTE ON FUNCTION public.rules_apply_retroactive(bigint, bigint, text) TO setjoin_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_owner') THEN
        GRANT EXECUTE ON FUNCTION public.rules_apply_retroactive(bigint, bigint, text) TO setjoin_owner;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
        GRANT EXECUTE ON FUNCTION public.rules_apply_retroactive(bigint, bigint, text) TO setjoin_worker;
    END IF;
END;
$$;
