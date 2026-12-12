-- An undo window leaves a deferred queue row and removes the original draft.
-- Only the submitted Sent copy carries a trusted local parent. Never join on
-- the RFC Message-ID alone, or guess if the local id itself is ambiguous.
CREATE OR REPLACE FUNCTION public.rule_rescue_deferred_reply()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_sent record;
BEGIN
    IF NOT public.rls_caller_is_privileged() THEN
        RETURN NEW;
    END IF;
    SELECT min(m.reply_parent_id) AS parent_id, min(m.reply_parent_received_at) AS parent_at,
           min(m.in_reply_to) AS header
      INTO v_sent FROM public.messages m
     WHERE m.mailbox_id = NEW.mailbox_id AND m.id = NEW.message_pk
       AND m.message_id = NEW.message_id AND m.scheduled_at IS NOT NULL
    HAVING count(*) = 1;
    IF v_sent.parent_id IS NOT NULL THEN
        PERFORM public.rule_rescue(NEW.mailbox_id, parent.id, parent.received_at,
            'reply', (SELECT user_id FROM public.account_scope(NEW.mailbox_id)))
          FROM public.verified_reply_parent(NEW.mailbox_id, v_sent.parent_id,
                  v_sent.parent_at, v_sent.header) parent;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.rule_rescue_deferred_reply() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.rule_rescue_deferred_reply() TO setjoin_worker;
