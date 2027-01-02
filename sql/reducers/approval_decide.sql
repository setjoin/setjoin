-- Decide a locked request using its assigned reviewer. Dedicated protected
-- workflows call through worker-owned reducers and retain their own gates.
-- The V334 revision trigger counts the pending transition once, even if the
-- consumer applies its effect in the same transaction.
CREATE OR REPLACE FUNCTION approval_decide(
  p_request_id bigint, p_actor_user_id bigint, p_decision text, p_comment text, p_signed_exp bigint
) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_req record;
  v_status text;
BEGIN
  IF p_actor_user_id IS NULL OR (NOT public.rls_caller_is_privileged() AND
      p_actor_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint) THEN
    RAISE EXCEPTION 'actor is not authorized to decide this request' USING ERRCODE = 'BZ107';
  END IF;

  SELECT requester_user_id, approver_kind, approver_ref, consumer_type, expires_at
    INTO v_req FROM public.approval_requests
   WHERE id = p_request_id AND status = 'pending'
     AND (public.approval_personal_consumer(consumer_type)
          OR current_user = 'setjoin_worker')
     AND (requester_user_id = p_actor_user_id
          OR (approver_kind = 'user' AND approver_ref = p_actor_user_id)
          OR (approver_kind = 'role_group' AND EXISTS (
            SELECT 1 FROM public.admin_role_assignments a
             WHERE a.user_id = p_actor_user_id AND a.role_group_id = approver_ref))
          -- Mailbox purge has already resolved and locked the protected
          -- request in a worker-owned function. Preserve BZ107 for a different
          -- reviewer. The UPDATE still requires the live assigned approver.
          OR (consumer_type = 'mailbox.purge' AND current_user = 'setjoin_worker')
          OR public.rls_caller_is_privileged())
   FOR UPDATE;
  IF NOT FOUND OR v_req.expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'approval request not found or not pending' USING ERRCODE = 'BZ108';
  END IF;
  IF v_req.requester_user_id = p_actor_user_id THEN
    RAISE EXCEPTION 'requester cannot decide their own request' USING ERRCODE = 'BZ106';
  END IF;
  v_status := CASE p_decision WHEN 'approve' THEN 'approved' WHEN 'deny' THEN 'denied' END;
  IF v_status IS NULL THEN
    RAISE EXCEPTION 'decision must be ''approve'' or ''deny''' USING ERRCODE = 'BZ108';
  END IF;

  -- now() is fixed at transaction start. Recheck all time windows against
  -- the wall clock after the lock, including an eligible role's JIT window.
  UPDATE public.approval_requests r
     SET status = v_status, decided_by_user_id = p_actor_user_id,
         decided_at = clock_timestamp(), decision_comment = p_comment
   WHERE r.id = p_request_id AND r.consumer_type = v_req.consumer_type
     AND r.status = 'pending' AND r.expires_at > clock_timestamp()
     AND (p_signed_exp IS NULL OR
          (p_signed_exp > extract(epoch FROM clock_timestamp())
           AND p_signed_exp <= extract(epoch FROM r.expires_at)))
     AND r.requester_user_id IS DISTINCT FROM p_actor_user_id
     AND EXISTS (SELECT 1 FROM public.users u WHERE u.id = p_actor_user_id AND u.enabled)
     AND ((r.approver_kind = 'user' AND r.approver_ref = p_actor_user_id)
       OR (r.approver_kind = 'role_group' AND EXISTS (
           SELECT 1 FROM public.admin_role_assignments a
            WHERE a.user_id = p_actor_user_id AND a.role_group_id = r.approver_ref
              AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
              AND public.admin_assignment_active(a.eligible,
                    CASE WHEN a.activated_until > clock_timestamp() THEN a.activated_until END)
       )));
  IF NOT FOUND THEN
    IF v_req.expires_at <= clock_timestamp()
       OR p_signed_exp <= extract(epoch FROM clock_timestamp())
       OR p_signed_exp > extract(epoch FROM v_req.expires_at) THEN
      RAISE EXCEPTION 'approval request not found or not pending' USING ERRCODE = 'BZ108';
    END IF;
    RAISE EXCEPTION 'actor is not authorized to decide this request' USING ERRCODE = 'BZ107';
  END IF;
  PERFORM public.audit_write(p_actor_user_id, 'approval_' || v_status, 'approval_request',
                             p_request_id, NULL, NULL, NULL, p_comment, 'core');
  PERFORM public.app_notify('approval_decided',
    json_build_object('request_id', p_request_id, 'status', v_status)::text);
  RETURN v_status;
END;
$$;

CREATE OR REPLACE FUNCTION approval_decide(
  p_request_id bigint, p_actor_user_id bigint, p_decision text, p_comment text
) RETURNS text LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  RETURN public.approval_decide(p_request_id, p_actor_user_id, p_decision, p_comment, NULL::bigint);
END;
$$;
