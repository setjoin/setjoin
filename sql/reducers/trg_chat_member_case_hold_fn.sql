CREATE OR REPLACE FUNCTION public.trg_chat_member_case_hold_fn() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $$
DECLARE
  v_hold RECORD;
BEGIN
  -- The BEFORE arm precedes the membership FK's channel KEY SHARE.
  -- Only AFTER a real insert may we extend coverage and write hold.set.
  IF TG_WHEN = 'BEFORE' THEN
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_user_' || NEW.user_id::text));
    PERFORM pg_advisory_xact_lock(hashtext('chat_hold_chan_' || NEW.channel_id::text));
    RETURN NEW;
  END IF;
  FOR v_hold IN
    SELECT id, case_id FROM public.chat_case_holds
     WHERE custodian_user_id = NEW.user_id AND released_at IS NULL
  LOOP
    INSERT INTO public.chat_case_hold_channels (hold_id, channel_id, source)
    VALUES (v_hold.id, NEW.channel_id, 'join')
    ON CONFLICT DO NOTHING;
    IF FOUND THEN
      PERFORM public.chat_access_audit(NULL, NEW.channel_id, 'hold.set', 'channel',
        NEW.channel_id, NULL,
        jsonb_build_object('caseId', v_hold.case_id, 'holdId', v_hold.id,
                           'scope', 'custodian', 'source', 'join'),
        NULL, NULL);
    END IF;
  END LOOP;
  RETURN NEW;
END $$;
