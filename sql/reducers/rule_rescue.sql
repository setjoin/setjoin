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

-- The app has SELECT only. Only the Inbox branch can run on a request
-- credential, after the caller has applied a user-initiated tag transition.
CREATE OR REPLACE FUNCTION public.rule_rescue(
    p_mailbox_id bigint, p_message_id bigint, p_received_at timestamptz,
    p_kind text, p_actor bigint DEFAULT NULL
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_actor bigint;
    v_rule record;
BEGIN
    IF NULLIF(current_setting('app.current_agent_grant_id', true), '') IS NOT NULL THEN
        RETURN;
    END IF;
    SELECT user_id INTO v_actor FROM public.account_scope(p_mailbox_id);
    IF v_actor IS NULL OR (NOT public.rls_caller_is_privileged() AND (
        v_actor IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint OR
        p_mailbox_id IS DISTINCT FROM NULLIF(current_setting('app.current_mailbox_id', true), '')::bigint
    )) THEN
        RETURN;
    END IF;
    IF p_kind = 'reply' THEN
        IF NOT public.rls_caller_is_privileged() OR p_actor IS DISTINCT FROM v_actor THEN
            RETURN;
        END IF;
    ELSIF p_kind IS DISTINCT FROM 'inbox' OR
        public.rule_message_in_inbox(p_mailbox_id, p_message_id, p_received_at) IS NOT TRUE THEN
        RETURN;
    END IF;

    -- The row lock and recheck of rescued_at win a race exactly once.
    FOR v_rule IN
        WITH rescued AS (
            UPDATE public.rule_applications a
               SET rescued_at = now(), rescue_kind = p_kind,
                   sender_hash = public.rule_sender_hash(p_mailbox_id, m.from_addr)
              FROM public.messages m
             WHERE a.mailbox_id = p_mailbox_id AND a.message_id = p_message_id
               AND a.received_at = p_received_at AND a.rescued_at IS NULL
               AND a.applied_at > now() - interval '168 hours' AND a.applied_at <= now()
               AND m.mailbox_id = p_mailbox_id AND m.id = a.message_id
               AND m.received_at = a.received_at AND NOT m.is_deleted
            RETURNING a.rule_id
        )
        SELECT rule_id, count(*) AS n FROM rescued GROUP BY rule_id ORDER BY rule_id
    LOOP
        UPDATE public.rules SET rescue_count = rescue_count + v_rule.n
         WHERE mailbox_id = p_mailbox_id AND id = v_rule.rule_id AND NOT is_transport_rule;
        IF FOUND THEN
            PERFORM public.rule_personal_changed(p_mailbox_id, v_actor, 'rule.rescue', v_rule.rule_id);
        END IF;
    END LOOP;
END;
$$;

DO $$
DECLARE
    v_granted_create boolean := NOT has_schema_privilege('setjoin_worker', 'public', 'CREATE');
BEGIN
    IF v_granted_create THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    ALTER FUNCTION public.rule_rescue(bigint,bigint,timestamptz,text,bigint) OWNER TO setjoin_worker;
    IF v_granted_create THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION public.rule_rescue(bigint,bigint,timestamptz,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_rescue(bigint,bigint,timestamptz,text,bigint) TO setjoin_app, setjoin_worker;
