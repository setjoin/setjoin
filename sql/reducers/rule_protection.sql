-- One result per candidate. Accept the caller's already-scoped message metadata
-- so delivery, sweeps and replay never have to fetch the body a second time.
-- p_trusted comes exclusively from rule_trusted_senders for the candidate mailbox.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_protection(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_thread_id text, p_from_addr text, p_is_flagged boolean, p_pinned_at timestamptz,
    p_trusted boolean
) RETURNS TABLE (replied boolean, marked boolean, trusted boolean, rescued boolean)
LANGUAGE plpgsql STABLE SECURITY INVOKER ROWS 1
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RETURN QUERY SELECT EXISTS (
        SELECT 1 FROM public.messages r
         WHERE r.mailbox_id = p_mailbox_id AND r.thread_id = NULLIF(p_thread_id, '')
           AND NOT r.is_deleted
           AND (r.is_answered OR (r.in_reply_to IS NOT NULL
                AND (r.submission_handed_off OR r.is_draft OR r.scheduled_at IS NOT NULL OR r.sent_at <= now())))
           -- Without a local parent, a header alone can be an inbound reply.
           AND public.rule_replay_eligible(r.mailbox_id, r.id, r.received_at, r.is_draft,
                   r.scheduled_at, r.submission_handed_off, NOT r.is_answered AND r.reply_parent_id IS NULL)
    ),
    COALESCE(p_is_flagged, false) OR p_pinned_at IS NOT NULL,
    COALESCE(p_trusted, false),
    public.rule_was_rescued(p_mailbox_id, p_message_id, p_received_at, p_from_addr);
END;
$$;

REVOKE ALL ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz,boolean)
    TO setjoin_app, setjoin_worker;


-- Single-message callers use the same lookup without having to build a batch.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_protection(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_thread_id text, p_from_addr text, p_is_flagged boolean, p_pinned_at timestamptz
) RETURNS TABLE (replied boolean, marked boolean, trusted boolean, rescued boolean)
LANGUAGE sql STABLE SECURITY INVOKER ROWS 1
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT * FROM public.rule_protection(p_mailbox_id, p_message_id, p_received_at,
        p_thread_id, p_from_addr, p_is_flagged, p_pinned_at,
        EXISTS (SELECT 1 FROM public.rule_trusted_senders(p_mailbox_id, ARRAY[p_from_addr])));
$$;

REVOKE ALL ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_protection(bigint,bigint,timestamptz,text,text,boolean,timestamptz)
    TO setjoin_app, setjoin_worker;
