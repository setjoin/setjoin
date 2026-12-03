-- Revoke/remove an OAuth 2.1 client from allowlist/CIMD cache and optionally
-- revoke all active grants & open pending actions bound to it (#727, ARCH-039).
CREATE OR REPLACE FUNCTION agent_admin_oauth_client_revoke(
  p_actor BIGINT,
  p_client_id TEXT,
  p_revoke_active_grants BOOLEAN DEFAULT TRUE,
  p_reason TEXT DEFAULT NULL,
  p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_cid TEXT := btrim(COALESCE(p_client_id, ''));
  v_reason TEXT := COALESCE(NULLIF(btrim(p_reason), ''), 'admin_oauth_client_revoked');
  v_before JSONB;
  v_after JSONB;
  v_in_policy BOOLEAN := FALSE;
  v_revoked_grants INT := 0;
  v_cancelled_actions INT := 0;
  v_affected_users BIGINT[] := ARRAY[]::BIGINT[];
  v_mb BIGINT;
BEGIN
  IF p_actor IS NULL OR p_actor <= 0
     OR NOT public.admin_org_wide_grant(p_actor, ARRAY['roles.manage', 'access.policy_write', 'system.config']) THEN
    RAISE EXCEPTION 'organization-wide agent policy permission required'
      USING ERRCODE = 'BZ330', HINT = '{"type":"forbidden"}';
  END IF;

  IF octet_length(v_cid) NOT BETWEEN 1 AND 512 THEN
    RAISE EXCEPTION 'invalid client_id'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"clientId"}';
  END IF;

  SELECT to_jsonb(c) INTO v_before
    FROM public.agent_oauth_clients c
   WHERE c.client_id = v_cid
   FOR UPDATE;

  SELECT v_cid = ANY(allowed_client_ids) INTO v_in_policy
    FROM public.agent_org_policies WHERE id = 1;

  IF v_before IS NULL AND NOT COALESCE(v_in_policy, FALSE) THEN
    RAISE EXCEPTION 'oauth client not found'
      USING ERRCODE = 'BZ332', HINT = '{"type":"agent_oauth_client_not_found"}';
  END IF;

  UPDATE public.agent_oauth_clients
     SET revoked_at = COALESCE(revoked_at, now()),
         updated_at = now()
   WHERE client_id = v_cid
  RETURNING to_jsonb(agent_oauth_clients) INTO v_after;

  UPDATE public.agent_org_policies
     SET allowed_client_ids = array_remove(allowed_client_ids, v_cid),
         updated_at = now(),
         updated_by = p_actor
   WHERE id = 1
     AND v_cid = ANY(allowed_client_ids);

  IF COALESCE(p_revoke_active_grants, TRUE) THEN
    WITH rev AS (
      UPDATE public.agent_grants
         SET revoked_at = now(),
             revoked_reason = left('admin_client_revoked: ' || v_reason, 128)
       WHERE client_id = v_cid
         AND token_kind = 'oauth_client'
         AND revoked_at IS NULL
      RETURNING id, user_id
    )
    SELECT count(*)::int, COALESCE(array_agg(DISTINCT user_id), ARRAY[]::BIGINT[])
      INTO v_revoked_grants, v_affected_users
      FROM rev;

    UPDATE public.agent_oauth_refresh_tokens
       SET revoked_at = COALESCE(revoked_at, now()),
           revoked_reason = COALESCE(revoked_reason, left('admin_client_revoked: ' || v_reason, 128))
     WHERE client_id = v_cid
       AND revoked_at IS NULL;

    UPDATE public.agent_pending_actions
       SET status = 'cancelled',
           decided_at = COALESCE(decided_at, now()),
           error_detail = COALESCE(error_detail, 'oauth_client_revoked')
     WHERE client_id = v_cid
       AND status = 'pending';
    GET DIAGNOSTICS v_cancelled_actions = ROW_COUNT;

    IF v_cancelled_actions > 0 THEN
      PERFORM public.app_notify(
        'agent_pending',
        jsonb_build_object('event', 'oauth_client_revoked', 'client_id', v_cid, 'cancelled', v_cancelled_actions)::text
      );
      FOR v_mb IN
        SELECT DISTINCT m.id
          FROM public.mailboxes m
         WHERE m.user_id = ANY(v_affected_users)
           AND m.is_primary = TRUE
      LOOP
        PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || v_mb || ':0:AgentPending');
      END LOOP;
    END IF;
  END IF;

  PERFORM public.audit_write(
    p_actor,
    'agent_oauth_client.revoke',
    'agent_oauth_client',
    NULL,
    v_before,
    COALESCE(v_after, jsonb_build_object('client_id', v_cid, 'removed_from_allowlist', TRUE)),
    p_ip,
    left(v_reason, 1024),
    'core'
  );

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, metadata, client_ip
  )
  VALUES (
    p_actor,
    NULL,
    v_cid,
    'admin',
    'admin.oauth_client.revoke',
    'agent_oauth_client',
    ARRAY[v_cid],
    'ok',
    jsonb_build_object('revoked_grants', v_revoked_grants, 'cancelled_pending_actions', v_cancelled_actions),
    p_ip
  );

  RETURN jsonb_build_object(
    'revoked', TRUE,
    'clientId', v_cid,
    'revokedGrants', v_revoked_grants,
    'cancelledPendingActions', v_cancelled_actions
  );
END;
$$;
