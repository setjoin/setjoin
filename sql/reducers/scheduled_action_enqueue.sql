-- scheduled_action_enqueue.sql: the single writer callers use to schedule or
-- cancel a deferred action. Every statement is owner-scoped by p_mailbox_id
-- with native FORCE RLS for the request pool.
--
-- enqueue_scheduled_action returns the new action id. For the `send` kind (and
-- Chat A3 QoL's `chat_send`) the caller passes no dedup_key and the function
-- defaults it to id::TEXT (one UPDATE in the same txn), so a post-crash reclaim
-- of the same action conflicts on the partial-UNIQUE dedup index and cannot
-- double-transmit. Explicit keys return NULL on conflict.
CREATE OR REPLACE FUNCTION enqueue_scheduled_action(
    p_kind       TEXT,
    p_fire_at    TIMESTAMPTZ,
    p_payload    JSONB,
    p_mailbox_id BIGINT,
    p_dedup_key  TEXT DEFAULT NULL
) RETURNS UUID AS $$
DECLARE
    v_id UUID;
BEGIN
    IF p_kind IS NULL OR p_kind NOT IN ('send','snooze','remind','dsn','chat_send') THEN
        RAISE EXCEPTION 'Unknown action_kind %', p_kind
            USING ERRCODE = 'BZ036',
                  HINT = jsonb_build_object('type','bad_action_kind','kind',p_kind)::TEXT;
    END IF;

    IF p_fire_at IS NULL THEN
        RAISE EXCEPTION 'fire_at is required'
            USING ERRCODE = 'BZ037',
                  HINT = jsonb_build_object('type','fire_at_required')::TEXT;
    END IF;

    -- Also sanitize callers still sending the pre-V020 flag payload.
    IF p_kind = 'remind' AND p_payload->>'source_type' = 'flag' THEN
        p_payload := p_payload - 'title' - 'body';
    END IF;

    INSERT INTO scheduled_actions (action_kind, fire_at, payload, mailbox_id, dedup_key)
    VALUES (p_kind, p_fire_at, COALESCE(p_payload, '{}'::JSONB), p_mailbox_id, p_dedup_key)
    ON CONFLICT (dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING
    RETURNING id INTO v_id;

    -- Default the send-style kinds' dedup_key to the action id (egress
    -- idempotency / reclaim correlation). chat_send joins send here — see
    -- the header note above.
    IF p_kind IN ('send', 'chat_send') AND p_dedup_key IS NULL THEN
        UPDATE scheduled_actions SET dedup_key = v_id::TEXT WHERE id = v_id AND mailbox_id IS NOT DISTINCT FROM p_mailbox_id;
    END IF;

    RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- cancel_scheduled_action: delete the matching pending/enqueued action for this owner.
-- Matches on action_kind + a payload subset (e.g. {message_id}); ownership via
-- p_mailbox_id in the same DELETE (R3). Pending and promoted-but-unstarted
-- ('enqueued') rows are cancellable (if a work_items row was already enqueued,
-- execute_scheduled_action_work observes the missing scheduled_action and
-- completes harmlessly); processing/done/failed actions have already fired or
-- are mid-flight. Returns the number of cancelled rows.
CREATE OR REPLACE FUNCTION cancel_scheduled_action(
    p_mailbox_id    BIGINT,
    p_kind          TEXT,
    p_payload_match JSONB DEFAULT '{}'::JSONB
) RETURNS INT AS $$
DECLARE
    v_count INT;
BEGIN
    -- The dispatcher can hold an action lock while waiting on our source
    -- lock. Let its live-source check retire claimed reminders instead.
    IF p_kind = 'remind' THEN
        WITH candidates AS (
            SELECT id FROM public.scheduled_actions
            WHERE mailbox_id = p_mailbox_id AND action_kind = 'remind'
              AND status IN ('pending', 'enqueued')
              AND payload @> COALESCE(p_payload_match, '{}'::JSONB)
            FOR UPDATE SKIP LOCKED
        )
        DELETE FROM public.scheduled_actions a USING candidates c
        WHERE a.id = c.id AND a.mailbox_id = p_mailbox_id;
        GET DIAGNOSTICS v_count = ROW_COUNT;
        RETURN v_count;
    END IF;

    WITH del AS (
        DELETE FROM public.scheduled_actions
        WHERE mailbox_id = p_mailbox_id
          AND action_kind = p_kind
          AND status IN ('pending', 'enqueued')
          AND payload @> COALESCE(p_payload_match, '{}'::JSONB)
        RETURNING 1
    )
    SELECT count(*) INTO v_count FROM del;
    RETURN v_count;
END;
$$ LANGUAGE plpgsql;
