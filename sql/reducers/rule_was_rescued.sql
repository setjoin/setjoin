-- Pin normalization for application and replay. Never consider two unknown
-- senders related, or expose an address digest shared across mailboxes.
CREATE OR REPLACE FUNCTION public.rule_sender_hash(p_mailbox_id bigint, p_from_addr text)
RETURNS bytea LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT sha256(convert_to(p_mailbox_id::text || '/' ||
        lower(NULLIF(btrim(p_from_addr, E' \t\r\n\f\013'), '')), 'UTF8'));
$$;

-- A candidate can match by exact message, by sender, or by both. Separate
-- probes let the planner stop at one hit in either mailbox-leading index.
CREATE OR REPLACE FUNCTION public.rule_was_rescued(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz, p_from_addr text
) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.rule_applications
         WHERE mailbox_id = p_mailbox_id AND message_id = p_message_id
           AND received_at = p_received_at AND rescued_at IS NOT NULL AND rescued_at <= now()
           AND applied_at > now() - interval '168 hours' AND applied_at <= now()
    ) OR EXISTS (
        SELECT 1 FROM public.rule_applications
         WHERE mailbox_id = p_mailbox_id AND sender_hash = public.rule_sender_hash(p_mailbox_id, p_from_addr)
           AND rescued_at IS NOT NULL AND rescued_at <= now()
           AND applied_at > now() - interval '168 hours' AND applied_at <= now()
    );
$$;

REVOKE ALL ON FUNCTION public.rule_sender_hash(bigint,text),
    public.rule_was_rescued(bigint,bigint,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_sender_hash(bigint,text),
    public.rule_was_rescued(bigint,bigint,timestamptz,text) TO setjoin_app, setjoin_worker;
