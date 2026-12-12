-- A bounded key keeps malformed imported addresses from exceeding the GIN
-- entry size. The candidate is checked again in full before granting trust.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_contact_addresses(p_emails jsonb)
RETURNS text[] LANGUAGE sql IMMUTABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT ARRAY(
        SELECT left(lower(btrim(e->>'address')),320)
          FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p_emails) = 'array'
                                       THEN p_emails ELSE '[]'::jsonb END) e
         WHERE NULLIF(btrim(e->>'address'),'') IS NOT NULL
    );
$$;

REVOKE ALL ON FUNCTION public.rule_contact_addresses(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_contact_addresses(jsonb) TO setjoin_app, setjoin_worker;

-- One address-book scan per mailbox, including under FORCE RLS. Only
-- senders in the caller's bounded, already-scoped candidate set are returned.
-- account_scope is installed by the reducer loader after schema migrations.
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION public.rule_trusted_senders(p_mailbox_id bigint, p_from_addrs text[])
RETURNS TABLE(sender text) LANGUAGE plpgsql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF cardinality(p_from_addrs) > 1000 THEN
        RAISE invalid_parameter_value USING MESSAGE = 'too many rule candidates';
    END IF;
    RETURN QUERY
    WITH wanted AS MATERIALIZED (
        SELECT DISTINCT lower(btrim(addr)) AS address
          FROM unnest(p_from_addrs) addr WHERE NULLIF(btrim(addr),'') IS NOT NULL
    )
    SELECT w.address FROM wanted w
    JOIN public.user_sender_list s ON s.list_type = 'safe' AND lower(btrim(s.sender)) = w.address
    JOIN public.account_scope(p_mailbox_id) owner ON owner.user_id = s.user_id
    UNION
    SELECT w.address FROM public.addressbooks ab
    JOIN public.contacts c ON c.addressbook_id = ab.id
    CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(c.emails) = 'array'
                                               THEN c.emails ELSE '[]'::jsonb END) e
    JOIN wanted w ON w.address = lower(btrim(e->>'address'))
     WHERE ab.mailbox_id = p_mailbox_id
       AND public.rule_contact_addresses(c.emails) && ARRAY(SELECT left(address,320) FROM wanted);
END;
$$;

REVOKE ALL ON FUNCTION public.rule_trusted_senders(bigint,text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_trusted_senders(bigint,text[]) TO setjoin_app, setjoin_worker;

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
