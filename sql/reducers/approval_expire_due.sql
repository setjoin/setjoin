-- Worker-only batch. Identity, purge and upgrade state machines own the
-- corresponding approval rows and have their own release/cancel rules.
CREATE OR REPLACE FUNCTION approval_expire_due()
RETURNS int LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
  v_req record;
  v_count integer := 0;
  v_cutoff timestamptz := clock_timestamp();
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    RAISE EXCEPTION 'approval expiry requires worker authority' USING ERRCODE = '42501';
  END IF;
  FOR v_req IN
    SELECT id, consumer_type FROM public.approval_requests
     WHERE status = 'pending' AND expires_at <= v_cutoff
       AND public.approval_personal_consumer(consumer_type)
     ORDER BY expires_at, id LIMIT 100 FOR UPDATE SKIP LOCKED
  LOOP
    UPDATE public.approval_requests SET status = 'expired', decided_at = v_cutoff
     WHERE id = v_req.id AND consumer_type = v_req.consumer_type
       AND status = 'pending' AND expires_at <= v_cutoff;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'approval expiry conflict' USING ERRCODE = 'BZ108';
    END IF;
    IF v_req.consumer_type = 'mail.external_send' THEN
      PERFORM public.mail_external_ndr(v_req.id, 'Approval window expired.');
    ELSIF v_req.consumer_type = 'mail.group_moderation' THEN
      DELETE FROM public.held_inbound_messages WHERE approval_request_id = v_req.id;
    END IF;
    PERFORM public.audit_write(NULL, 'approval_expired', 'approval_request', v_req.id,
      NULL, jsonb_build_object('consumer_type', v_req.consumer_type),
      NULL, 'approval window expired', 'core');
    PERFORM public.app_notify('approval_decided',
      json_build_object('request_id', v_req.id, 'status', 'expired')::text);
    v_count := v_count + 1;
  END LOOP;
  RETURN v_count;
END;
$$;
