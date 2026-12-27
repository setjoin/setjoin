CREATE OR REPLACE FUNCTION public.scheduled_send_write_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_send boolean;
BEGIN
  v_send := NEW.action_kind = 'send';

  IF TG_OP = 'UPDATE' THEN
    v_send := v_send OR OLD.action_kind = 'send';
  END IF;

  -- message_schedule runs as the worker only after checking the bound owner.
  IF v_send AND NOT public.rls_caller_is_privileged() AND (
       TG_OP <> 'INSERT' OR current_user <> 'setjoin_worker' OR NEW.action_kind <> 'send'
       OR NEW.mailbox_id IS DISTINCT FROM NULLIF(current_setting('app.current_mailbox_id',true),'')::bigint
       OR NEW.send_handed_off_at IS NOT NULL OR NEW.status <> 'pending'
       OR NEW.payload - ARRAY['message_id','received_at','undo'] <> '{}'::jsonb
       OR NOT EXISTS (SELECT 1 FROM public.mailboxes mb WHERE mb.id=NEW.mailbox_id
         AND mb.user_id=NULLIF(current_setting('app.current_user_id',true),'')::bigint AND mb.enabled)
     ) THEN
    RAISE EXCEPTION
      'scheduled send writes require a worker'
      USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'UPDATE'
     AND OLD.action_kind = 'send'
     AND OLD.send_handed_off_at IS NOT NULL
     AND (
       NEW.send_handed_off_at
         IS DISTINCT FROM OLD.send_handed_off_at
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.mailbox_id IS DISTINCT FROM OLD.mailbox_id
       OR NEW.action_kind IS DISTINCT FROM OLD.action_kind
       OR NEW.payload IS DISTINCT FROM OLD.payload
       OR NEW.dedup_key IS DISTINCT FROM OLD.dedup_key
     )
  THEN
    RAISE EXCEPTION 'scheduled handoff is immutable'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

-- V017 execution boundary (also enforced after role provisioning).
ALTER FUNCTION public.scheduled_send_write_guard() OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.scheduled_send_write_guard() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.scheduled_send_write_guard() TO setjoin_worker;
