-- Apply the server's submission outcome before consulting legacy metadata.
-- Ordinary mail takes the fast path without probing labels or the queue.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_replay_eligible(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_is_draft boolean, p_scheduled_at timestamptz, p_submission_handed_off boolean,
    p_require_sent boolean DEFAULT false
) RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF p_submission_handed_off IS NOT NULL THEN
        RETURN p_submission_handed_off;
    END IF;
    IF NOT p_is_draft AND p_scheduled_at IS NULL AND NOT p_require_sent THEN
        RETURN true;
    END IF;

    -- V322 and older: completion alone could also mean a dedup no-op.
    -- Require the worker's actual handoff for this exact scheduled copy.
    RETURN EXISTS (
        SELECT 1 FROM public.scheduled_actions a
        JOIN public.scheduled_action_log l ON l.action_id = a.id
         WHERE a.mailbox_id = p_mailbox_id AND a.action_kind = 'send' AND a.status = 'done'
           AND length(a.payload->>'message_id') <= 19 AND a.payload->>'message_id' = p_message_id::text
           AND CASE WHEN pg_input_is_valid(a.payload->>'received_at','timestamptz')
                    THEN (a.payload->>'received_at')::timestamptz END = p_received_at
           AND l.from_status = 'processing' AND l.to_status = 'done'
           AND l.outcome = 'done' AND l.note = 'sent'
    ) OR EXISTS (
        SELECT 1 FROM public.outbound_queue q
        JOIN public.messages m ON m.mailbox_id = q.mailbox_id
            AND m.id = q.message_pk AND m.message_id = q.message_id
         WHERE q.mailbox_id = p_mailbox_id AND q.message_pk = p_message_id
           AND m.received_at = p_received_at
           AND NOT EXISTS (
               SELECT 1 FROM public.messages c WHERE c.mailbox_id = p_mailbox_id
                 AND c.id = p_message_id AND c.message_id = q.message_id AND c.received_at <> p_received_at
           )
           AND (q.status IN ('pending','sending','delivered','uncertain') OR q.attempt_count > 0)
    );
END;
$$;

REVOKE ALL ON FUNCTION public.rule_replay_eligible(bigint,bigint,timestamptz,boolean,timestamptz,boolean,boolean)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_replay_eligible(bigint,bigint,timestamptz,boolean,timestamptz,boolean,boolean)
    TO setjoin_app, setjoin_worker;
