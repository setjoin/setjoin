-- Revoke an owned AgentGrant, cancel open pending actions, and write a metadata-only agent_audit_log entry.
-- audit: EXEMPT agent access lifecycle reducer records metadata-only audit directly in agent_audit_log (#719)
CREATE OR REPLACE FUNCTION agent_grant_revoke(
  p_user_id BIGINT,
  p_grant_id UUID,
  p_reason TEXT,
  p_ip INET
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_reason TEXT := COALESCE(NULLIF(btrim(p_reason), ''), 'user_revoked');
  v_grant public.agent_grants%ROWTYPE;
  v_cancelled_actions INT := 0;
BEGIN
  IF p_user_id IS NULL OR p_user_id <= 0 THEN
    RAISE EXCEPTION 'agent access unavailable'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  UPDATE public.agent_grants
     SET revoked_at = now(),
         revoked_reason = left(v_reason, 128)
   WHERE id = p_grant_id
     AND user_id = p_user_id
     AND revoked_at IS NULL
   RETURNING * INTO v_grant;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'agent grant not found or already revoked'
      USING ERRCODE = 'BZ332', HINT = '{"type":"agent_grant_not_found"}';
  END IF;

  UPDATE public.agent_oauth_refresh_tokens
     SET revoked_at = COALESCE(revoked_at, v_grant.revoked_at),
         revoked_reason = COALESCE(revoked_reason, v_grant.revoked_reason)
   WHERE grant_id = v_grant.id
     AND user_id = p_user_id
     AND revoked_at IS NULL;

  UPDATE public.agent_pending_actions
     SET status = 'cancelled',
         decided_at = COALESCE(decided_at, v_grant.revoked_at),
         error_detail = COALESCE(error_detail, 'grant_revoked')
   WHERE agent_grant_id = v_grant.id
     AND user_id = p_user_id
     AND status = 'pending';
  GET DIAGNOSTICS v_cancelled_actions = ROW_COUNT;

  IF v_cancelled_actions > 0 THEN
    PERFORM public.app_notify(
      'agent_pending',
      jsonb_build_object(
        'event', 'grant_revoked',
        'user_id', p_user_id,
        'grant_id', v_grant.id::TEXT,
        'cancelled', v_cancelled_actions
      )::text
    );
  END IF;

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, metadata, client_ip
  )
  VALUES (
    p_user_id,
    v_grant.id,
    v_grant.client_id,
    'http',
    'grant.revoke',
    'agent_grant',
    ARRAY[v_grant.id::TEXT],
    'ok',
    jsonb_build_object('reason', v_grant.revoked_reason, 'cancelled_pending_actions', v_cancelled_actions),
    p_ip
  );

  RETURN jsonb_build_object(
    'status', 'revoked',
    'id', v_grant.id::TEXT,
    'revokedAt', to_char(v_grant.revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'cancelledPendingActions', v_cancelled_actions
  );
END;
$$;
