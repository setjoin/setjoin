-- scheduled_action_enqueue.sql: the single writer callers use to schedule or
-- cancel a deferred action. Mailbox scope and native RLS protect app writes.
--
-- Allocate the UUID before INSERT so send and chat_send can default their
-- deduplication key to the action id without a follow-up write. The owner
-- scheduling entry point is permitted to insert a send action only.
CREATE OR REPLACE FUNCTION enqueue_scheduled_action(
    p_kind       TEXT,
    p_fire_at    TIMESTAMPTZ,
    p_payload    JSONB,
    p_mailbox_id BIGINT,
    p_dedup_key  TEXT DEFAULT NULL
) RETURNS UUID AS $$
DECLARE
    v_id UUID := gen_random_uuid();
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

    INSERT INTO public.scheduled_actions (id, action_kind, fire_at, payload, mailbox_id, dedup_key)
    VALUES (v_id, p_kind, p_fire_at, COALESCE(p_payload, '{}'::JSONB), p_mailbox_id,
            COALESCE(p_dedup_key, CASE WHEN p_kind IN ('send', 'chat_send') THEN v_id::TEXT END));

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
    WITH del AS (
        DELETE FROM scheduled_actions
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
