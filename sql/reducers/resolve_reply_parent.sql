-- Webmail sends a local Email id as a string. RFC 8621 supplies an array
-- of Message-IDs. A textual header can identify a parent only if it selects a
-- single message in this mailbox. Never choose an arbitrary duplicate.
CREATE OR REPLACE FUNCTION public.resolve_reply_parent(p_mailbox_id bigint, p_reference jsonb)
RETURNS TABLE (id bigint, received_at timestamptz, message_id text, thread_id text)
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_ref text;
    v_id bigint;
BEGIN
    CASE jsonb_typeof(p_reference)
        WHEN 'string' THEN
            v_ref := p_reference #>> '{}';
            IF v_ref ~ '^[1-9][0-9]{0,18}$' THEN
                IF v_ref::numeric > 9223372036854775807 THEN
                    RETURN;
                END IF;
                v_id := v_ref::bigint;
            END IF;
        WHEN 'array' THEN
            IF jsonb_array_length(p_reference) <> 1 OR jsonb_typeof(p_reference->0) <> 'string' THEN
                RETURN;
            END IF;
            v_ref := p_reference->>0;
        ELSE RETURN;
    END CASE;

    IF left(v_ref, 1) = '<' AND right(v_ref, 1) = '>' THEN
        v_ref := substr(v_ref, 2, length(v_ref) - 2);
    END IF;
    IF v_ref = '' OR v_ref ~ '[[:space:]<>]' THEN
        RETURN;
    END IF;
    RETURN QUERY
        SELECT min(m.id), min(m.received_at), min(m.message_id), min(m.thread_id)
          FROM (
            SELECT candidate.id, candidate.received_at, candidate.message_id, candidate.thread_id
              FROM public.messages candidate
             WHERE v_id IS NOT NULL AND candidate.id = v_id
               AND candidate.mailbox_id = p_mailbox_id AND NOT candidate.is_deleted
            UNION ALL
            SELECT candidate.id, candidate.received_at, candidate.message_id, candidate.thread_id
              FROM public.messages candidate
             WHERE v_id IS NULL AND candidate.message_id IN (v_ref, '<' || v_ref || '>')
               AND candidate.mailbox_id = p_mailbox_id AND NOT candidate.is_deleted
             LIMIT 2
          ) m
        HAVING count(*) = 1;
END;
$$;

REVOKE ALL ON FUNCTION public.resolve_reply_parent(bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_reply_parent(bigint,jsonb) TO setjoin_app, setjoin_worker;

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
