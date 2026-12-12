-- Call only while holding the mailbox row lock. Legacy actions count until
-- their dispatcher settles them.
CREATE OR REPLACE FUNCTION public.rules_retro_active_count(p_mailbox_id BIGINT)
RETURNS BIGINT LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
    SELECT (SELECT count(*) FROM public.rules_retro_sweeps
             WHERE mailbox_id = p_mailbox_id AND status IN ('pending','processing'))
         + (SELECT count(*) FROM public.scheduled_actions
             WHERE mailbox_id = p_mailbox_id AND action_kind = 'rules_retro'
               AND status IN ('pending','enqueued','processing'));
$$;

-- A malformed queue payload can be dead-lettered without acquiring a mailbox
-- lock. Reclaim sorting and settlement must resolve the same sweep identifier.
CREATE OR REPLACE FUNCTION public.rules_retro_payload_sweep_id(p_payload JSONB)
RETURNS UUID LANGUAGE plpgsql IMMUTABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
BEGIN
    RETURN (p_payload->>'sweep_id')::UUID;
EXCEPTION WHEN invalid_text_representation THEN
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION public.rules_retro_execute_chunk(
    p_work_item_id BIGINT,
    p_claim_generation BIGINT,
    p_worker_id TEXT,
    p_chunk_limit INT DEFAULT 200
) RETURNS JSONB LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_item public.work_items;
    v_sweep public.rules_retro_sweeps;
    v_sweep_id UUID;
    v_expected_seq INT;
    v_mailbox_id BIGINT;
    v_batch_cap INT;
    v_needs_trust BOOLEAN;
    v_msg RECORD;
    v_chunk_done INT := 0;
    v_last_received_at TIMESTAMPTZ;
    v_last_id BIGINT;
    v_more BOOLEAN := FALSE;
    v_truncated BOOLEAN := FALSE;
    v_done BOOLEAN;
    v_status TEXT;
BEGIN
    PERFORM public.work_queue_require_worker();
    IF p_chunk_limit IS NULL OR p_chunk_limit NOT BETWEEN 1 AND 500 THEN
        RAISE EXCEPTION 'rule sweep chunk limit must be between 1 and 500' USING ERRCODE = 'BZ120';
    END IF;

    -- Work item -> mailbox -> sweep -> messages. The reclaimer skips the
    -- locked item, and every write rolls back together if completion loses its fence.
    SELECT * INTO v_item FROM public.work_items WHERE id = p_work_item_id FOR UPDATE;
    IF NOT FOUND OR v_item.kind <> 'rules.retro_chunk' OR v_item.status <> 'leased'
       OR v_item.claim_generation IS DISTINCT FROM p_claim_generation
       OR v_item.locked_by IS DISTINCT FROM p_worker_id
       OR v_item.lease_expires_at IS NULL OR v_item.lease_expires_at <= clock_timestamp() THEN
        RETURN jsonb_build_object('status', 'lease_lost');
    END IF;

    v_sweep_id := public.rules_retro_payload_sweep_id(v_item.payload);
    v_expected_seq := (v_item.payload->>'chunk_seq')::INT;
    IF v_sweep_id IS NULL OR v_expected_seq IS NULL OR v_expected_seq < 0 THEN
        RAISE EXCEPTION 'invalid rule sweep chunk payload'
            USING ERRCODE = 'BZ040', HINT = '{"type":"invalid_rules_retro_chunk"}';
    END IF;

    SELECT mailbox_id INTO v_mailbox_id FROM public.rules_retro_sweeps WHERE id = v_sweep_id;
    IF FOUND THEN
        PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR UPDATE;
    END IF;
    IF NOT FOUND THEN
        v_status := 'missing';
    ELSE
        SELECT * INTO v_sweep FROM public.rules_retro_sweeps WHERE id = v_sweep_id FOR UPDATE;
        IF NOT FOUND OR v_sweep.status NOT IN ('pending','processing')
           OR v_sweep.next_chunk_seq <> v_expected_seq THEN
            v_status := 'stale_noop';
        END IF;
    END IF;

    IF v_status IS NULL AND NOT v_sweep.apply_all THEN
        PERFORM 1 FROM public.rules
         WHERE id = v_sweep.target_rule_id AND mailbox_id = v_mailbox_id AND NOT is_transport_rule
         FOR KEY SHARE;
        IF NOT FOUND THEN
            UPDATE public.rules_retro_sweeps
               SET status = 'failed', error_message = 'rule_deleted', completed_at = now(), updated_at = now()
             WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id;
            v_status := 'rule_deleted';
        END IF;
    END IF;

    IF v_status IS NULL THEN
        v_batch_cap := LEAST(p_chunk_limit, GREATEST(0, 5000 - v_sweep.processed));
        SELECT EXISTS (
            SELECT 1 FROM public.rules r
             WHERE r.mailbox_id = v_mailbox_id AND NOT r.is_transport_rule AND r.enabled
               AND r.run_on IN ('server','both')
               AND (v_sweep.apply_all OR r.id = v_sweep.target_rule_id)
               AND r.conditions @? '$.** ? (@.field == "protected")'
        ) INTO v_needs_trust;
        FOR v_msg IN
            WITH batch AS MATERIALIZED (
                SELECT id, received_at, from_addr FROM public.messages
                 WHERE mailbox_id = v_mailbox_id
                   AND (v_sweep.cutoff_at IS NULL OR received_at >= v_sweep.cutoff_at)
                   AND received_at <= v_sweep.upper_bound_at
                   AND (v_sweep.cursor_received_at IS NULL
                        OR (received_at, id) < (v_sweep.cursor_received_at, v_sweep.cursor_message_id))
                 ORDER BY received_at DESC, id DESC
                 LIMIT v_batch_cap + 1
            ), trusted AS MATERIALIZED (
                SELECT sender FROM public.rule_trusted_senders(v_mailbox_id,
                    ARRAY(SELECT DISTINCT from_addr FROM batch))
                 WHERE v_needs_trust
            )
            SELECT b.id, b.received_at, CASE WHEN v_needs_trust THEN t.sender IS NOT NULL END AS trusted
              FROM batch b LEFT JOIN trusted t ON t.sender = lower(btrim(b.from_addr))
             ORDER BY b.received_at DESC, b.id DESC
        LOOP
            IF v_chunk_done = v_batch_cap THEN
                v_more := TRUE;
                EXIT;
            END IF;
            PERFORM public.apply_rules(
                v_msg.id, v_msg.received_at, v_mailbox_id, 'server', TRUE, v_sweep.target_rule_id, v_sweep_id, v_msg.trusted);
            v_chunk_done := v_chunk_done + 1;
            v_last_received_at := v_msg.received_at;
            v_last_id := v_msg.id;
        END LOOP;

        v_truncated := v_more AND v_sweep.processed + v_chunk_done >= 5000;
        v_done := NOT v_more OR v_truncated;
        v_status := CASE WHEN v_done THEN 'done' ELSE 'processing' END;
        UPDATE public.rules_retro_sweeps
           SET status = v_status,
               processed = v_sweep.processed + v_chunk_done,
               truncated = v_sweep.truncated OR v_truncated,
               cursor_received_at = COALESCE(v_last_received_at, v_sweep.cursor_received_at),
               cursor_message_id = COALESCE(v_last_id, v_sweep.cursor_message_id),
               next_chunk_seq = v_expected_seq + 1,
               updated_at = now(),
               completed_at = CASE WHEN v_done THEN now() END
         WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id;

        IF NOT v_done THEN
            PERFORM public.work_enqueue('rules.retro_chunk',
                jsonb_build_object('sweep_id', v_sweep_id, 'chunk_seq', v_expected_seq + 1),
                'rules_retro:' || v_sweep_id || ':' || (v_expected_seq + 1), now(), p_max_attempts => 5);
        END IF;
    END IF;

    -- The row lock fences reclamation but cannot extend the lease. Roll
    -- back the actions, evidence, cursor and successor if time ran out.
    IF v_item.lease_expires_at <= clock_timestamp()
       OR NOT public.work_queue_complete(p_work_item_id, v_item.claim_generation, p_worker_id) THEN
        RAISE EXCEPTION 'rules_retro_execute_chunk: work_queue_complete fence lost';
    END IF;
    RETURN jsonb_build_object('status', v_status);
END;
$$;

-- Called by fail/reclaim with the work item already locked. A stale or
-- malformed item can still be dead-lettered without settling a newer chunk.
CREATE OR REPLACE FUNCTION public.rules_retro_dead_letter(p_payload JSONB, p_error TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_sweep_id UUID := public.rules_retro_payload_sweep_id(p_payload);
    v_chunk_seq INT;
    v_mailbox_id BIGINT;
BEGIN
    PERFORM public.work_queue_require_worker();
    BEGIN
        v_chunk_seq := (p_payload->>'chunk_seq')::INT;
    EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
        RETURN;
    END;

    SELECT mailbox_id INTO v_mailbox_id FROM public.rules_retro_sweeps WHERE id = v_sweep_id;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    -- UPDATE acquires the sweep row lock and checks the active sequence together.
    UPDATE public.rules_retro_sweeps
       SET status = 'failed', error_message = public.work_truncate_utf8(p_error, 512),
           completed_at = now(), updated_at = now()
     WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id
       AND status IN ('pending','processing') AND next_chunk_seq = v_chunk_seq;
END;
$$;

-- Called by replay with the dead letter already locked. If the successor
-- enqueue fails, the caller's transaction rolls back the reopen as well.
CREATE OR REPLACE FUNCTION public.rules_retro_reopen(p_payload JSONB)
RETURNS VOID LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_sweep_id UUID := public.rules_retro_payload_sweep_id(p_payload);
    v_chunk_seq INT := (p_payload->>'chunk_seq')::INT;
    v_mailbox_id BIGINT;
    v_sweep public.rules_retro_sweeps;
BEGIN
    PERFORM public.work_queue_require_worker();
    SELECT mailbox_id INTO v_mailbox_id FROM public.rules_retro_sweeps WHERE id = v_sweep_id;
    IF FOUND THEN
        PERFORM 1 FROM public.mailboxes WHERE id = v_mailbox_id FOR UPDATE;
    END IF;
    IF FOUND THEN
        SELECT * INTO v_sweep FROM public.rules_retro_sweeps WHERE id = v_sweep_id FOR UPDATE;
    END IF;
    IF NOT FOUND OR v_sweep.status <> 'failed' OR v_sweep.next_chunk_seq IS DISTINCT FROM v_chunk_seq THEN
        RAISE EXCEPTION 'rule sweep no longer has this failed chunk'
            USING ERRCODE = 'BZ040', HINT = '{"type":"rules_retro_stale_chunk"}';
    END IF;

    IF EXISTS (
        SELECT 1 FROM public.rules_retro_sweeps
         WHERE mailbox_id = v_mailbox_id AND dedup_key = v_sweep.dedup_key
           AND status IN ('pending','processing')
        UNION ALL
        SELECT 1 FROM public.scheduled_actions
         WHERE mailbox_id = v_mailbox_id AND action_kind = 'rules_retro' AND dedup_key = v_sweep.dedup_key
           AND status IN ('pending','enqueued','processing')
    ) THEN
        RAISE EXCEPTION 'a replacement rule sweep is already active'
            USING ERRCODE = 'BZ040', HINT = '{"type":"rules_retro_replacement_active"}';
    END IF;
    IF public.rules_retro_active_count(v_mailbox_id) >= 3 THEN
        RAISE EXCEPTION 'mailbox has three active rule sweeps'
            USING ERRCODE = 'BZ122', HINT = '{"type":"rules_retro_cap"}';
    END IF;

    UPDATE public.rules_retro_sweeps
       SET status = 'processing', error_message = NULL, completed_at = NULL, updated_at = now()
     WHERE id = v_sweep_id AND mailbox_id = v_mailbox_id;
END;
$$;

REVOKE ALL ON FUNCTION
    public.rules_retro_active_count(bigint),
    public.rules_retro_payload_sweep_id(jsonb),
    public.rules_retro_execute_chunk(bigint,bigint,text,integer),
    public.rules_retro_dead_letter(jsonb,text),
    public.rules_retro_reopen(jsonb)
FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION
    public.rules_retro_active_count(bigint),
    public.rules_retro_payload_sweep_id(jsonb),
    public.rules_retro_execute_chunk(bigint,bigint,text,integer),
    public.rules_retro_dead_letter(jsonb,text),
    public.rules_retro_reopen(jsonb)
TO setjoin_worker;
