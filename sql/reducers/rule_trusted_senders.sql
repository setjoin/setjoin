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
