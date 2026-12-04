-- Emergency admin revocation of any user's AgentGrant within admin reach
-- (`admin_can_reach_perm`). Immediately revokes refresh tokens, cancels all
-- open PendingAgentActions, writes mandatory core audit + metadata-only
-- agent_audit_log (#727, ARCH-039).
CREATE OR REPLACE FUNCTION agent_admin_grant_revoke(
  p_actor BIGINT,
  p_perms TEXT[],
  p_grant_id UUID,
  p_reason TEXT DEFAULT NULL,
  p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_reason TEXT := COALESCE(NULLIF(btrim(p_reason), ''), 'admin_emergency_revoke');
  v_grant public.agent_grants%ROWTYPE;
  v_before JSONB;
  v_after JSONB;
  v_cancelled INT := 0;
  v_primary_mb BIGINT;
BEGIN
  IF p_actor IS NULL OR p_actor <= 0 OR p_perms IS NULL OR cardinality(p_perms) = 0 THEN
    RAISE EXCEPTION 'admin authority required'
      USING ERRCODE = 'BZ330', HINT = '{"type":"forbidden"}';
  END IF;

  SELECT * INTO v_grant
    FROM public.agent_grants
   WHERE id = p_grant_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'agent grant not found'
      USING ERRCODE = 'BZ332', HINT = '{"type":"agent_grant_not_found"}';
  END IF;

  IF NOT public.admin_can_reach_perm(p_actor, v_grant.user_id, p_perms) THEN
    RAISE EXCEPTION 'target user is outside admin reach'
      USING ERRCODE = 'BZ330', HINT = '{"type":"out_of_scope"}';
  END IF;

  IF v_grant.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'agent grant already revoked'
      USING ERRCODE = 'BZ332', HINT = '{"type":"agent_grant_already_revoked"}';
  END IF;

  v_before := jsonb_build_object(
    'id', v_grant.id::TEXT,
    'user_id', v_grant.user_id,
    'client_id', v_grant.client_id,
    'scopes', v_grant.scopes,
    'revoked_at', NULL
  );

  UPDATE public.agent_grants
     SET revoked_at = now(),
         revoked_reason = left('admin_revoked: ' || v_reason, 128)
   WHERE id = v_grant.id
     AND user_id = v_grant.user_id
     AND revoked_at IS NULL
   RETURNING * INTO STRICT v_grant;

  v_after := jsonb_build_object(
    'id', v_grant.id::TEXT,
    'user_id', v_grant.user_id,
    'client_id', v_grant.client_id,
    'scopes', v_grant.scopes,
    'revoked_at', v_grant.revoked_at,
    'revoked_reason', v_grant.revoked_reason
  );

  UPDATE public.agent_oauth_refresh_tokens
     SET revoked_at = COALESCE(revoked_at, v_grant.revoked_at),
         revoked_reason = COALESCE(revoked_reason, v_grant.revoked_reason)
   WHERE grant_id = v_grant.id
     AND user_id = v_grant.user_id
     AND revoked_at IS NULL;

  UPDATE public.agent_pending_actions
     SET status = 'cancelled',
         decided_at = COALESCE(decided_at, v_grant.revoked_at),
         error_detail = COALESCE(error_detail, 'admin_grant_revoked')
   WHERE agent_grant_id = v_grant.id
     AND user_id = v_grant.user_id
     AND status = 'pending';
  GET DIAGNOSTICS v_cancelled = ROW_COUNT;

  IF v_cancelled > 0 THEN
    PERFORM public.app_notify(
      'agent_pending',
      jsonb_build_object(
        'event', 'admin_grant_revoked',
        'user_id', v_grant.user_id,
        'grant_id', v_grant.id::TEXT,
        'cancelled', v_cancelled
      )::text
    );
    SELECT id INTO v_primary_mb
      FROM public.mailboxes
     WHERE user_id = v_grant.user_id AND is_primary = TRUE
     LIMIT 1;
    IF v_primary_mb IS NOT NULL THEN
      PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || v_primary_mb || ':0:AgentPending');
    END IF;
  END IF;

  PERFORM public.audit_write(
    p_actor,
    'agent_grant.emergency_revoke',
    'agent_grant',
    v_grant.user_id,
    v_before,
    v_after,
    p_ip,
    left(v_reason, 1024),
    'core'
  );

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, metadata, client_ip
  )
  VALUES (
    v_grant.user_id,
    v_grant.id,
    v_grant.client_id,
    'admin',
    'admin.grant.revoke',
    'agent_grant',
    ARRAY[v_grant.id::TEXT],
    'ok',
    jsonb_build_object(
      'revoked_by', p_actor,
      'reason', v_grant.revoked_reason,
      'cancelled_pending_actions', v_cancelled
    ),
    p_ip
  );

  RETURN jsonb_build_object(
    'revoked', TRUE,
    'grantId', v_grant.id::TEXT,
    'userId', v_grant.user_id,
    'cancelledPendingActions', v_cancelled
  );
END;
$$;
