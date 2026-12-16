-- Pin normalization for application and replay. Never consider two unknown
-- senders related, or expose an address digest shared across mailboxes.
CREATE OR REPLACE FUNCTION public.rule_sender_hash(p_mailbox_id bigint, p_from_addr text)
RETURNS bytea LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT sha256(convert_to(p_mailbox_id::text || '/' ||
        lower(NULLIF(btrim(p_from_addr, E' \t\r\n\f\013'), '')), 'UTF8'));
$$;

REVOKE ALL ON FUNCTION public.rule_sender_hash(bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_sender_hash(bigint,text) TO setjoin_app, setjoin_worker;
