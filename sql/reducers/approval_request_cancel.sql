-- Personal withdrawal is requester-only. Identity transitions and mailbox
-- purges have dedicated cancellation procedures. Upgrade cancellation is
-- called from its own worker-owned command after checking upgrade authority.
CREATE OR REPLACE FUNCTION approval_request_cancel(
  p_request_id bigint, p_actor bigint
) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY INVOKER AS $$
DECLARE
  v_consumer text;
BEGIN
  SELECT consumer_type INTO v_consumer FROM public.approval_requests
   WHERE id = p_request_id AND requester_user_id = p_actor AND status = 'pending'
     AND ((public.approval_personal_consumer(consumer_type) AND consumer_type <> 'mail.group_moderation'
           AND (public.rls_caller_is_privileged()
                OR p_actor = NULLIF(current_setting('app.current_user_id', true), '')::bigint))
          OR (consumer_type = 'system_upgrade' AND current_user = 'setjoin_worker'))
   FOR UPDATE;

  UPDATE public.approval_requests
     SET status = 'cancelled', decided_at = clock_timestamp(), decided_by_user_id = p_actor
   WHERE id = p_request_id AND requester_user_id = p_actor AND consumer_type = v_consumer
     AND status = 'pending' AND expires_at > clock_timestamp();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'approval request not found or not pending' USING ERRCODE = 'BZ125';
  END IF;
  PERFORM public.audit_write(p_actor, 'approval_cancelled', 'approval_request',
                             p_request_id, NULL, NULL, NULL, NULL, 'core');
  PERFORM public.app_notify('approval_decided',
    json_build_object('request_id', p_request_id, 'status', 'cancelled')::text);
  RETURN 'cancelled';
END;
$$;
