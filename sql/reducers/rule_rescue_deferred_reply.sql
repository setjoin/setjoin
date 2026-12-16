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
    -- The queue has no partition timestamp. Require one unambiguous local
    -- copy before recording its first release, even for non-replies.
    UPDATE public.messages m SET submission_handed_off = true
     WHERE m.mailbox_id = NEW.mailbox_id AND m.id = NEW.message_pk
       AND m.message_id = NEW.message_id AND m.scheduled_at IS NOT NULL
       AND m.submission_handed_off IS DISTINCT FROM true
       AND m.received_at = (
           SELECT min(c.received_at) FROM public.messages c
            WHERE c.mailbox_id = NEW.mailbox_id AND c.id = NEW.message_pk
              AND c.message_id = NEW.message_id
           HAVING count(*) = 1
       )
    RETURNING m.reply_parent_id AS parent_id, m.reply_parent_received_at AS parent_at,
              m.in_reply_to AS header INTO v_sent;
    IF FOUND AND v_sent.parent_id IS NOT NULL THEN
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
