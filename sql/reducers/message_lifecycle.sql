-- message_lifecycle.sql: scheduled-send / undo-send lifecycle.
--
-- A6 (Scheduled Actions): the unified process_message_timers() cron handler is
-- GONE — firing is now the deferred-action dispatcher (dispatch_scheduled_actions)
-- + the `send` handler. message_schedule enqueues a `send` scheduled_action (the
-- "second fact") and still applies the Scheduled tag (the "first fact", §6
-- two-facts decoupling), WITHOUT touching the dropped tags.timer_type side-channel.
-- message_cancel cancels the pending action and restores Drafts.

-- message_schedule: schedule a message for later delivery or an undo-send window.
-- p_mailbox_id: the mailbox ID (ownership validated)
-- p_message_id: the message to schedule
-- p_send_at: when to send (future scheduled send)
-- p_undo_window_s: seconds to wait before sending (undo-send window)
-- p_extra_payload: optional JSONB merged into the scheduled_action payload
CREATE OR REPLACE FUNCTION message_schedule(
    p_mailbox_id    BIGINT,
    p_message_id    BIGINT,
    p_send_at       TIMESTAMPTZ DEFAULT NULL,
    p_undo_window_s INT DEFAULT NULL,
    p_extra_payload JSONB DEFAULT NULL
) RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public AS $$
DECLARE
    v_actor bigint := NULLIF(current_setting('app.current_user_id',true),'')::bigint;
    v_worker boolean := public.rls_caller_is_privileged();
    v_msg            RECORD;
    v_scheduled_tag  BIGINT;
    v_drafts_tag     BIGINT;
    v_received_at    TIMESTAMPTZ;
    v_effective_send TIMESTAMPTZ;
    v_is_undo        BOOLEAN;
    v_action_id      UUID;
BEGIN
    -- The compatibility entry point accepts no worker evidence from an app
    -- session. Require both scoped GUCs and a live owner under the parent locks.
    IF NOT v_worker THEN
      p_extra_payload := '{}';
      IF v_actor IS NULL OR p_mailbox_id IS DISTINCT FROM NULLIF(current_setting('app.current_mailbox_id',true),'')::bigint
         OR NOT EXISTS (SELECT 1 FROM public.users WHERE id=v_actor AND enabled FOR SHARE) THEN
        RAISE EXCEPTION 'Owner scope required' USING ERRCODE='BZ003';
      END IF;
    END IF;
    PERFORM 1 FROM public.mailboxes WHERE id=p_mailbox_id
      AND (v_worker OR (user_id=v_actor AND enabled AND public.mailbox_lifecycle_access_allowed(id))) FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Mailbox unavailable' USING ERRCODE='BZ003';
    END IF;

    -- A local ID alone is ambiguous if it occurs in multiple partitions.
    SELECT m.id, m.received_at, m.is_draft, m.scheduled_at, m.submission_handed_off INTO v_msg
      FROM public.messages m
     WHERE m.id = p_message_id AND m.mailbox_id = p_mailbox_id
       AND m.received_at = (
           SELECT min(c.received_at) FROM public.messages c
            WHERE c.mailbox_id = p_mailbox_id AND c.id = p_message_id HAVING count(*) = 1
       )
     FOR UPDATE;

    IF v_msg.id IS NULL THEN
        RAISE EXCEPTION 'Message not found'
            USING ERRCODE = 'BZ020', HINT = jsonb_build_object('type', 'message_not_found', 'message_id', p_message_id)::TEXT;
    END IF;

    v_received_at := v_msg.received_at;
    IF NOT v_worker THEN
      PERFORM public.mail_submit_identity(v_actor,p_mailbox_id,m.from_addr,'owner',false)
        FROM public.messages m WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id
          AND m.received_at=v_received_at AND NOT m.is_deleted AND m.submission_handed_off IS FALSE;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'Unsent owner copy required' USING ERRCODE='BZ003';
      END IF;
    END IF;

    SELECT id INTO v_scheduled_tag FROM public.tags WHERE mailbox_id = p_mailbox_id AND name = 'Scheduled';
    SELECT id INTO v_drafts_tag    FROM public.tags WHERE mailbox_id = p_mailbox_id AND name = 'Drafts';

    -- Determine effective send time and whether this is an undo-send window.
    IF p_undo_window_s IS NOT NULL AND p_undo_window_s > 0 THEN
        v_effective_send := now() + make_interval(secs => p_undo_window_s);
        v_is_undo := TRUE;
    ELSIF p_send_at IS NOT NULL AND p_send_at > now() THEN
        v_effective_send := p_send_at;
        v_is_undo := COALESCE((p_extra_payload->>'undo')::boolean,false);
    ELSE
        -- Immediate send: no deferred action needed.
        v_effective_send := NULL;
        v_is_undo := FALSE;
    END IF;

    IF v_effective_send IS NOT NULL THEN
        IF public.mail_submission_held(p_mailbox_id,p_message_id,v_received_at) THEN
            RAISE EXCEPTION 'Cannot schedule held mail' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
        END IF;
        IF public.rule_replay_eligible(p_mailbox_id, p_message_id, v_received_at,
                v_msg.is_draft, v_msg.scheduled_at, v_msg.submission_handed_off, true) THEN
            RAISE invalid_parameter_value USING MESSAGE = 'Message has already been submitted';
        END IF;

        -- First fact: move the draft to the Scheduled tag (snooze exclusive group).
        IF v_drafts_tag IS NOT NULL THEN
            DELETE FROM public.message_tags
            WHERE message_id = p_message_id
              AND received_at = v_received_at
              AND tag_id = v_drafts_tag;
        END IF;

        INSERT INTO public.message_tags (message_id, received_at, tag_id, added_by, is_primary)
        VALUES (p_message_id, v_received_at, v_scheduled_tag, 'schedule', TRUE)
        ON CONFLICT (message_id, received_at, tag_id) DO UPDATE
            SET added_by = EXCLUDED.added_by, is_primary = EXCLUDED.is_primary;

        -- Second fact: enqueue the deferred `send` action. dedup_key defaults to the
        -- action id (egress idempotency). payload carries the message reference + the
        -- undo flag so the submission view can derive undoSendBefore.
        -- Only worker submissions supply envelope and actor metadata.
        -- No caller can replace the resolved copy or the undo decision.
        IF jsonb_typeof(p_extra_payload) IS DISTINCT FROM 'object' THEN
            p_extra_payload := '{}'::jsonb;
        END IF;
        v_action_id := public.enqueue_scheduled_action(
            'send', v_effective_send,
            p_extra_payload || jsonb_build_object(
                'message_id', p_message_id, 'received_at', v_received_at, 'undo', v_is_undo),
            p_mailbox_id);

        -- An old draft can predate the submission outcome column.
        UPDATE public.messages SET submission_handed_off = false
         WHERE mailbox_id = p_mailbox_id AND id = p_message_id AND received_at = v_received_at
           AND submission_handed_off IS NULL;
    END IF;

    RETURN jsonb_build_object(
        'messageId', p_message_id::TEXT,
        'scheduled', v_effective_send IS NOT NULL,
        'sendAt', v_effective_send,
        'undo', v_is_undo,
        'actionId', v_action_id
    );
END;
$$;

-- message_cancel: cancel a pending scheduled send / undo-send.
-- Cancels the deferred `send` action and restores the Drafts tag.
CREATE OR REPLACE FUNCTION message_cancel(
    p_mailbox_id BIGINT,
    p_message_id BIGINT
) RETURNS JSONB AS $$
DECLARE
    v_msg           RECORD;
    v_scheduled_tag BIGINT;
    v_drafts_tag    BIGINT;
    v_received_at   TIMESTAMPTZ;
    v_cancelled INT;
    v_actor bigint := NULLIF(current_setting('app.current_user_id',true),'')::bigint;
    v_action public.scheduled_actions%ROWTYPE;
    v_owner bigint;
    v_memory boolean := false;
BEGIN
    SELECT min(m.received_at) INTO v_received_at FROM public.messages m
     WHERE m.id = p_message_id AND m.mailbox_id = p_mailbox_id HAVING count(*) = 1;
    IF NOT FOUND AND EXISTS (SELECT 1 FROM public.scheduled_actions WHERE mailbox_id=p_mailbox_id
        AND action_kind='send' AND payload->>'message_id'=p_message_id::text AND send_handed_off_at IS NOT NULL) THEN
      RETURN jsonb_build_object('cancelled',false,'messageId',p_message_id::text);
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Message not found'
            USING ERRCODE = 'BZ020', HINT = jsonb_build_object('type', 'message_not_found', 'message_id', p_message_id)::TEXT;
    END IF;

    -- Match the instant even if the caller uses a different time zone.
    -- Claim the action before locking the copy, in the same order as dispatch.
    SELECT * INTO v_action FROM public.scheduled_actions a
     WHERE a.mailbox_id=p_mailbox_id AND a.action_kind='send' AND a.status IN ('pending','enqueued')
       AND a.send_handed_off_at IS NULL
       AND a.payload @> jsonb_build_object('message_id',p_message_id)
       AND CASE WHEN pg_input_is_valid(a.payload->>'received_at','timestamptz')
                THEN (a.payload->>'received_at')::timestamptz END=v_received_at
     ORDER BY a.id LIMIT 1 FOR UPDATE;
    IF NOT FOUND OR v_action.send_handed_off_at IS NOT NULL THEN
      RETURN jsonb_build_object('cancelled',false,'messageId',p_message_id::text);
    END IF;
    IF v_actor IS NULL AND public.rls_caller_is_privileged() THEN
      SELECT user_id INTO v_actor FROM public.mailboxes WHERE id=p_mailbox_id;
    END IF;
    PERFORM 1 FROM public.users WHERE id=v_actor AND enabled FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    SELECT user_id INTO v_owner FROM public.mailboxes WHERE id=p_mailbox_id AND enabled
      AND public.mailbox_lifecycle_access_allowed(id) FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
    END IF;
    IF v_actor IS DISTINCT FROM v_owner AND NOT EXISTS (SELECT 1 FROM public.mailbox_delegates d
        WHERE d.mailbox_id=p_mailbox_id AND d.user_id=v_actor AND d.permission='full_access') THEN
      IF v_action.payload->>'version' IS DISTINCT FROM '17'
         OR v_action.payload->>'submit_only' IS DISTINCT FROM 'true'
         OR v_action.payload->>'actor_user_id' IS DISTINCT FROM v_actor::text
         OR NOT EXISTS (SELECT 1 FROM public.mailbox_delegates d
           WHERE d.mailbox_id=p_mailbox_id AND d.user_id=v_actor
             AND d.permission IN ('send_as','send_on_behalf')
             AND d.permission=v_action.payload#>>'{authority,mode}'
             AND d.grant_instance::text=v_action.payload#>>'{authority,grant_instance}') THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      v_memory := true;
    END IF;
    -- A second pending action is cancellable even if another action already
    -- handed this copy off. Never retag or retire that completed copy.
    SELECT m.is_draft, m.scheduled_at, m.submission_handed_off INTO v_msg
      FROM public.messages m
     WHERE m.mailbox_id=p_mailbox_id AND m.id=p_message_id AND m.received_at=v_received_at FOR UPDATE;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('cancelled',false,'messageId',p_message_id::text);
    END IF;
    DELETE FROM public.scheduled_actions a
     WHERE a.id=v_action.id AND a.send_handed_off_at IS NULL AND a.mailbox_id = p_mailbox_id AND a.action_kind = 'send'
       AND a.status IN ('pending','enqueued')
       AND a.payload @> jsonb_build_object('message_id', p_message_id)
       AND CASE WHEN pg_input_is_valid(a.payload->>'received_at','timestamptz')
                THEN (a.payload->>'received_at')::timestamptz END = v_received_at;
    GET DIAGNOSTICS v_cancelled = ROW_COUNT;
    IF v_cancelled = 0 THEN
        RETURN jsonb_build_object('cancelled', false, 'messageId', p_message_id::text);
    END IF;

    -- Multiple schedules can refer to the same copy. Removing a remaining
    -- action never retracts a handoff that already committed.
    IF public.rule_replay_eligible(p_mailbox_id,p_message_id,v_received_at,
        v_msg.is_draft,v_msg.scheduled_at,v_msg.submission_handed_off,true) THEN
      RETURN jsonb_build_object('cancelled',true,'messageId',p_message_id::text);
    END IF;
    IF v_memory THEN
      IF NOT EXISTS (SELECT 1 FROM public.messages m JOIN public.mailboxes mb ON mb.id=m.mailbox_id
        WHERE m.id=p_message_id AND m.received_at=v_received_at AND m.mailbox_id=p_mailbox_id
          AND NOT m.held AND NOT mb.litigation_hold AND NOT m.submission_handed_off FOR UPDATE OF m) THEN
        RAISE EXCEPTION 'Sending authority unavailable' USING ERRCODE='BZ003', HINT='{"type":"forbidden"}';
      END IF;
      PERFORM public.delete_draft_message(p_message_id,v_received_at,p_mailbox_id,true);
      RETURN jsonb_build_object('cancelled',true,'restore','memory','messageId',p_message_id::text);
    END IF;

    UPDATE public.messages SET submission_handed_off = false
     WHERE mailbox_id = p_mailbox_id AND id = p_message_id AND received_at = v_received_at
       AND submission_handed_off IS NULL;

    SELECT id INTO v_scheduled_tag FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Scheduled';
    SELECT id INTO v_drafts_tag    FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Drafts';

    -- Remove the Scheduled tag.
    DELETE FROM message_tags
    WHERE message_id = p_message_id
      AND received_at = v_received_at
      AND tag_id = v_scheduled_tag;

    -- Restore the Drafts tag.
    IF v_drafts_tag IS NOT NULL THEN
        INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
        VALUES (p_message_id, v_received_at, v_drafts_tag, 'user', TRUE)
        ON CONFLICT (message_id, received_at, tag_id) DO NOTHING;
    END IF;

    -- The Scheduled→Drafts tag swap is a visibility change. The counter trigger
    -- only bumps the per-tag tags.jmap_state; it does NOT advance
    -- mailboxes.jmap_email_state or push. Route through the single owner so WS/IMAP
    -- consumers on 'tag:{mailbox_id}' see the move without a manual refresh (mirrors
    -- the message_schedule caller in jmap_email_submission.sql).
    PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    RETURN jsonb_build_object(
        'cancelled', true, 'restore','draft',
        'messageId', p_message_id::TEXT
    );
END;
$$ LANGUAGE plpgsql;

-- undo_send: retract a sent message within the undo window.
-- Moves the message from Sent back to Drafts, cancels any pending `send` action,
-- and deletes any outbound queue entries not yet dispatched.
CREATE OR REPLACE FUNCTION undo_send(
    p_mailbox_id BIGINT,
    p_message_id BIGINT
) RETURNS JSONB AS $$
DECLARE
    v_msg           RECORD;
    v_sent_tag      BIGINT;
    v_drafts_tag    BIGINT;
    v_received_at   TIMESTAMPTZ;
    v_deleted_queue INT;
    v_deleted_tag   INT;
    v_legacy        BOOLEAN;
BEGIN
    PERFORM 1 FROM mailboxes WHERE id = p_mailbox_id FOR KEY SHARE;

    SELECT * INTO v_msg
      FROM public.messages m
     WHERE m.id = p_message_id AND m.mailbox_id = p_mailbox_id
       AND m.received_at = (
           SELECT min(c.received_at) FROM public.messages c
            WHERE c.mailbox_id = p_mailbox_id AND c.id = p_message_id HAVING count(*) = 1
       );

    IF v_msg.id IS NULL THEN
        RAISE EXCEPTION 'Message not found'
            USING ERRCODE = 'BZ021', HINT = jsonb_build_object('type', 'message_not_found', 'message_id', p_message_id)::TEXT;
    END IF;

    v_received_at := v_msg.received_at;

    SELECT id INTO v_sent_tag   FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Sent';
    SELECT id INTO v_drafts_tag FROM tags WHERE mailbox_id = p_mailbox_id AND name = 'Drafts';

    IF v_sent_tag IS NULL OR NOT EXISTS (
        SELECT 1 FROM message_tags
        WHERE message_id = p_message_id
          AND received_at = v_received_at
          AND tag_id = v_sent_tag
    ) THEN
        RAISE EXCEPTION 'Message has not been sent'
            USING ERRCODE = 'BZ022', HINT = jsonb_build_object('type', 'not_sent', 'message_id', p_message_id)::TEXT;
    END IF;

    -- Only rows written before the local key was introduced may fall
    -- back to a wire ID, and then only if it identifies a single copy.
    v_legacy := v_msg.submission_handed_off IS NULL AND NOT EXISTS (
        SELECT 1 FROM public.messages m WHERE m.mailbox_id = p_mailbox_id
          AND m.message_id = v_msg.message_id AND (m.id, m.received_at) <> (p_message_id, v_received_at)
    );

    -- Delete the still-undoable row before touching the message. The worker
    -- claims that same queue row first. A concurrent claim makes this DELETE
    -- recheck status and fail closed instead of retracting a released send.
    DELETE FROM public.outbound_queue q
     WHERE q.mailbox_id = p_mailbox_id AND q.message_id = v_msg.message_id
       AND (q.message_pk = p_message_id OR (q.message_pk IS NULL AND v_legacy))
       AND q.status = 'deferred' AND q.attempt_count = 0 AND q.next_attempt_at > now();
    GET DIAGNOSTICS v_deleted_queue = ROW_COUNT;

    DELETE FROM public.scheduled_actions sa
     WHERE sa.mailbox_id = p_mailbox_id AND sa.action_kind = 'send'
       AND sa.status IN ('pending', 'enqueued') AND sa.fire_at > now()
       AND sa.payload @> jsonb_build_object('message_id', p_message_id)
       AND (CASE WHEN pg_input_is_valid(sa.payload->>'received_at','timestamptz')
                 THEN (sa.payload->>'received_at')::timestamptz END = v_received_at
            OR (v_legacy AND v_deleted_queue > 0 AND NOT sa.payload ? 'received_at'));
    IF NOT FOUND AND v_deleted_queue = 0 THEN
        RAISE EXCEPTION 'Undo window has expired'
            USING ERRCODE = 'BZ022', HINT = jsonb_build_object('type', 'undo_expired', 'message_id', p_message_id)::TEXT;
    END IF;

    -- Recheck after the queue/action lock. An earlier worker may have
    -- completed a different action for this very copy while undo waited.
    SELECT m.* INTO v_msg FROM public.messages m
     WHERE m.mailbox_id = p_mailbox_id AND m.id = p_message_id AND m.received_at = v_received_at
     FOR UPDATE;
    IF NOT FOUND OR public.rule_replay_eligible(p_mailbox_id, p_message_id, v_received_at,
            v_msg.is_draft, v_msg.scheduled_at, v_msg.submission_handed_off, true) THEN
        RAISE EXCEPTION 'Undo window has expired'
            USING ERRCODE = 'BZ022', HINT = jsonb_build_object('type', 'undo_expired', 'message_id', p_message_id)::TEXT;
    END IF;

    WITH deleted AS (
        DELETE FROM public.outbound_queue_hot q
         WHERE q.mailbox_id = p_mailbox_id AND q.message_id = v_msg.message_id
           AND (q.message_pk = p_message_id OR (q.message_pk IS NULL AND v_legacy))
           AND q.status = 'pending' AND q.attempt_count = 0
        RETURNING 1
    )
    SELECT count(*) + v_deleted_queue INTO v_deleted_queue FROM deleted;

    -- Remove Sent tag.
    WITH deleted AS (
        DELETE FROM message_tags
        WHERE message_id = p_message_id
          AND received_at = v_received_at
          AND tag_id = v_sent_tag
        RETURNING 1
    )
    SELECT count(*) INTO v_deleted_tag FROM deleted;

    -- Restore Drafts tag.
    IF v_drafts_tag IS NOT NULL THEN
        INSERT INTO message_tags (message_id, received_at, tag_id, added_by, is_primary)
        VALUES (p_message_id, v_received_at, v_drafts_tag, 'user', TRUE)
        ON CONFLICT (message_id, received_at, tag_id) DO NOTHING;
    END IF;

    UPDATE public.messages SET submission_handed_off = false
     WHERE mailbox_id = p_mailbox_id AND id = p_message_id AND received_at = v_received_at;

    -- The Sent→Drafts tag swap is a visibility change. The counter trigger only
    -- bumps the per-tag tags.jmap_state; it does NOT advance
    -- mailboxes.jmap_email_state or push. Route through the single owner so WS/IMAP
    -- consumers on 'tag:{mailbox_id}' see the retraction without a manual refresh.
    PERFORM notify_state_change(p_mailbox_id, NULL, p_message_id, 'updated');

    RETURN jsonb_build_object(
        'undone', v_deleted_tag > 0,
        'messageId', p_message_id::TEXT,
        'queueItemsCleared', v_deleted_queue
    );
END;
$$ LANGUAGE plpgsql;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.message_schedule(bigint,bigint,timestamptz,integer,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.message_schedule(bigint,bigint,timestamptz,integer,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.message_schedule(bigint,bigint,timestamptz,integer,jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.message_cancel(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.message_cancel(bigint,bigint) TO setjoin_app, setjoin_worker;
