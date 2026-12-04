-- ── 3. Reject a PendingAgentAction atomically ────────────────────────────────
CREATE OR REPLACE FUNCTION agent_pending_action_reject(
  p_user_id BIGINT,
  p_action_id UUID,
  p_reason TEXT DEFAULT NULL,
  p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_user_enabled BOOLEAN;
  v_act public.agent_pending_actions%ROWTYPE;
  v_cur_status TEXT;
  v_cur_expired BOOLEAN;
  v_reason TEXT := NULLIF(left(btrim(COALESCE(p_reason, '')), 512), '');
  v_primary_mb BIGINT;
BEGIN
  IF p_user_id IS NULL OR p_user_id <= 0 THEN
    RAISE EXCEPTION 'agent access unavailable'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;
  IF NOT v_enabled THEN
    RAISE EXCEPTION 'agent access is disabled'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  SELECT enabled INTO v_user_enabled FROM public.users WHERE id = p_user_id;
  IF v_user_enabled IS DISTINCT FROM TRUE OR public.is_guest_account(p_user_id) THEN
    RAISE EXCEPTION 'user cannot decide agent actions'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  UPDATE public.agent_pending_actions
     SET status = 'rejected',
         decided_at = now(),
         error_detail = COALESCE(v_reason, 'rejected_by_user')
   WHERE id = p_action_id
     AND user_id = p_user_id
     AND status = 'pending'
     AND expires_at > now()
   RETURNING * INTO v_act;

  IF NOT FOUND THEN
    SELECT status, (expires_at <= now())
      INTO v_cur_status, v_cur_expired
      FROM public.agent_pending_actions
     WHERE id = p_action_id
       AND user_id = p_user_id;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('status', 'not_found');
    END IF;
    IF v_cur_status = 'pending' AND v_cur_expired THEN
      UPDATE public.agent_pending_actions
         SET status = 'expired',
             decided_at = COALESCE(decided_at, now())
       WHERE id = p_action_id AND user_id = p_user_id AND status = 'pending';
      RETURN jsonb_build_object('status', 'expired', 'actionStatus', 'expired');
    END IF;
    RETURN jsonb_build_object('status', 'conflict', 'actionStatus', v_cur_status);
  END IF;

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, confirmation_id, metadata, client_ip
  )
  VALUES (
    p_user_id,
    v_act.agent_grant_id,
    v_act.client_id,
    'http',
    'action.reject',
    'agent_pending_action',
    ARRAY[v_act.id::TEXT],
    'ok',
    v_act.id,
    jsonb_strip_nulls(jsonb_build_object(
      'tool_name', v_act.tool_name,
      'reason', v_act.error_detail
    )),
    p_ip
  );

  PERFORM public.app_notify(
    'agent_pending',
    jsonb_build_object('event', 'rejected', 'user_id', p_user_id, 'action_id', v_act.id::TEXT)::text
  );

  SELECT id INTO v_primary_mb
    FROM public.mailboxes
   WHERE user_id = p_user_id AND is_primary = TRUE
   LIMIT 1;
  IF v_primary_mb IS NOT NULL THEN
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || v_primary_mb || ':0:AgentPending');
  END IF;

  RETURN jsonb_build_object(
    'status', 'rejected',
    'actionId', v_act.id::TEXT,
    'actionStatus', 'rejected',
    'decidedAt', to_char(v_act.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'errorDetail', v_act.error_detail
  );
END;
$$;
