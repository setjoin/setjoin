-- Observe persisted membership. Relabel operations may rewrite unchanged
-- memberships, and scheduled wakes also use added_by = 'user'.
CREATE OR REPLACE FUNCTION public.rule_message_in_inbox(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz
) RETURNS boolean LANGUAGE sql STABLE STRICT SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.message_tags mt
        JOIN public.tags t ON t.id = mt.tag_id AND t.mailbox_id = p_mailbox_id
         WHERE mt.message_id = p_message_id AND mt.received_at = p_received_at
           AND t.name = 'Inbox' AND t.exclusive_group = 'location'
    );
$$;

REVOKE ALL ON FUNCTION public.rule_message_in_inbox(bigint,bigint,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_message_in_inbox(bigint,bigint,timestamptz) TO setjoin_app, setjoin_worker;
