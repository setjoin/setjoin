-- ── 1. Stage a PendingAgentAction under serialized FOR UPDATE grant lock ─────
-- audit: EXEMPT stages pending action row with per-user advisory lock + FOR UPDATE cap and agent_audit_log attribution (#724)
CREATE OR REPLACE FUNCTION agent_pending_action_stage(
  p_user_id BIGINT,
  p_grant_id UUID,
  p_client_id TEXT,
  p_tool_name TEXT,
  p_required_scope TEXT,
  p_target_mailbox_id BIGINT DEFAULT NULL,
  p_payload JSONB DEFAULT '{}'::JSONB,
  p_payload_sha256 TEXT DEFAULT '',
  p_summary TEXT DEFAULT '',
  p_ttl_seconds INT DEFAULT NULL,
  p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_user_enabled BOOLEAN;
  v_grant public.agent_grants%ROWTYPE;
  v_policy public.agent_org_policies%ROWTYPE;
  v_open_count INT := 0;
  v_ttl INT;
  v_summary TEXT := btrim(COALESCE(p_summary, ''));
  v_sha TEXT := lower(btrim(COALESCE(p_payload_sha256, '')));
  v_act public.agent_pending_actions%ROWTYPE;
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
    RAISE EXCEPTION 'user cannot stage agent actions'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  -- Serialize concurrent staging per grant before counting open pending actions.
  SELECT * INTO v_grant
    FROM public.agent_grants
   WHERE id = p_grant_id
     AND user_id = p_user_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'agent grant not found'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_grant_not_found"}';
  END IF;

  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;

  IF v_grant.revoked_at IS NOT NULL
     OR v_grant.expires_at <= now()
     OR v_grant.last_used_at + make_interval(secs => v_policy.grant_idle_ttl_seconds) <= now() THEN
    RAISE EXCEPTION 'agent grant is revoked or expired'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_grant_inactive"}';
  END IF;

  IF p_required_scope IS NULL
     OR p_required_scope NOT IN ('mail:act', 'calendar:act', 'drive:act', 'chat:act')
     OR NOT (p_required_scope = ANY(v_grant.scopes))
     OR NOT (p_required_scope = ANY(v_policy.max_scopes)) THEN
    RAISE EXCEPTION 'missing required act scope'
      USING ERRCODE = 'BZ330', HINT = '{"type":"insufficient_scope"}';
  END IF;

  IF p_tool_name IS NULL OR octet_length(btrim(p_tool_name)) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'invalid tool name'
      USING ERRCODE = 'BZ331', HINT = '{"type":"invalid_tool_name"}';
  END IF;
  IF octet_length(v_sha) <> 64 OR v_sha !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'invalid payload_sha256'
      USING ERRCODE = 'BZ331', HINT = '{"type":"invalid_payload_sha256"}';
  END IF;
  IF octet_length(v_summary) NOT BETWEEN 1 AND 2048 THEN
    RAISE EXCEPTION 'invalid summary'
      USING ERRCODE = 'BZ331', HINT = '{"type":"invalid_summary"}';
  END IF;
  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'payload must be a JSON object'
      USING ERRCODE = 'BZ331', HINT = '{"type":"invalid_payload"}';
  END IF;

  -- Serialize concurrent staging per user across all grants before counting open pending actions.
  PERFORM pg_advisory_xact_lock(hashtextextended('agent_pending_actions:' || p_user_id::TEXT, 0));

  SELECT count(*)::int INTO v_open_count
    FROM public.agent_pending_actions
   WHERE user_id = p_user_id
     AND status = 'pending'
     AND expires_at > now();

  IF v_open_count >= 10 THEN
    RAISE EXCEPTION 'maximum concurrent pending actions (10) reached'
      USING ERRCODE = 'BZ331', HINT = '{"type":"pending_action_limit_exceeded"}';
  END IF;

  v_ttl := LEAST(
    GREATEST(COALESCE(p_ttl_seconds, v_policy.pending_action_default_ttl_seconds), 60),
    v_policy.pending_action_max_ttl_seconds
  );

  INSERT INTO public.agent_pending_actions (
    user_id, agent_grant_id, client_id, tool_name, required_scope, target_mailbox_id,
    payload, payload_sha256, summary, status, expires_at
  )
  VALUES (
    p_user_id,
    v_grant.id,
    COALESCE(NULLIF(btrim(p_client_id), ''), v_grant.client_id),
    btrim(p_tool_name),
    p_required_scope,
    p_target_mailbox_id,
    p_payload,
    v_sha,
    v_summary,
    'pending',
    now() + make_interval(secs => v_ttl)
  )
  RETURNING * INTO v_act;

  UPDATE public.agent_grants
     SET last_used_at = now()
   WHERE id = v_grant.id
     AND user_id = p_user_id
     AND revoked_at IS NULL;

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, confirmation_id, metadata, client_ip
  )
  VALUES (
    p_user_id,
    v_grant.id,
    v_act.client_id,
    'agent',
    v_act.tool_name,
    'agent_pending_action',
    ARRAY[v_act.id::TEXT],
    'confirmation_required',
    v_act.id,
    jsonb_strip_nulls(jsonb_build_object(
      'required_scope', v_act.required_scope,
      'payload_sha256', v_act.payload_sha256,
      'mailbox_id', v_act.target_mailbox_id
    )),
    p_ip
  );

  PERFORM public.app_notify(
    'agent_pending',
    jsonb_build_object(
      'event', 'staged',
      'user_id', p_user_id,
      'action_id', v_act.id::TEXT,
      'grant_id', v_grant.id::TEXT
    )::text
  );

  SELECT id INTO v_primary_mb
    FROM public.mailboxes
   WHERE user_id = p_user_id AND is_primary = TRUE
   LIMIT 1;
  IF v_primary_mb IS NOT NULL THEN
    PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || v_primary_mb || ':0:AgentPending');
  END IF;

  RETURN jsonb_build_object(
    'actionId', v_act.id::TEXT,
    'status', v_act.status,
    'toolName', v_act.tool_name,
    'requiredScope', v_act.required_scope,
    'payloadSha256', v_act.payload_sha256,
    'summary', v_act.summary,
    'createdAt', to_char(v_act.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'expiresAt', to_char(v_act.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
  );
END;
$$;
