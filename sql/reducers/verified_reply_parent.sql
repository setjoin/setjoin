-- Recheck a stored key at handoff. Unlike a new RFC lookup, a duplicate
-- header cannot displace this parent or invalidate a previously exact choice.
CREATE OR REPLACE FUNCTION public.verified_reply_parent(
    p_mailbox_id bigint, p_parent_id bigint, p_parent_received_at timestamptz, p_header text
) RETURNS TABLE (id bigint, received_at timestamptz, thread_id text)
LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT m.id, m.received_at, m.thread_id
      FROM public.messages m
     WHERE m.mailbox_id = p_mailbox_id AND m.id = p_parent_id
       AND m.received_at = p_parent_received_at AND NOT m.is_deleted
       AND (m.message_id = p_header OR m.message_id = '<' || p_header || '>'
            OR '<' || m.message_id || '>' = p_header);
$$;

REVOKE ALL ON FUNCTION public.verified_reply_parent(bigint,bigint,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.verified_reply_parent(bigint,bigint,timestamptz,text) TO setjoin_app, setjoin_worker;
