-- ── 2. Read a PendingAgentAction preview / status ────────────────────────────
CREATE OR REPLACE FUNCTION agent_pending_action_get(
  p_user_id BIGINT,
  p_action_id UUID
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_agent_grant_id UUID := NULLIF(current_setting('app.current_agent_grant_id', true), '')::uuid;
  v_row RECORD;
  v_eff_status TEXT;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Wait for the winning UPDATE to finish before taking a fresh snapshot
  -- of the authorized action, its live grant and the optional marker.
  PERFORM 1
    FROM public.agent_pending_actions a
   WHERE a.id = p_action_id
     AND a.user_id = p_user_id
     AND (v_agent_grant_id IS NULL OR a.agent_grant_id = v_agent_grant_id)
     FOR SHARE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;

  SELECT a.*,
         replace(r.operation_id::text, '-', '') AS operation_id,
         ag.name AS grant_name,
         (ag.revoked_at IS NULL AND ag.expires_at > now()
          AND ag.last_used_at + make_interval(secs => policy.grant_idle_ttl_seconds) > now()
          AND a.required_scope = ANY(ag.scopes)
          AND a.required_scope = ANY(policy.max_scopes)) IS TRUE AS grant_active
    INTO v_row
    FROM public.agent_pending_actions a
    JOIN public.users u ON u.id = a.user_id AND u.enabled
    JOIN public.agent_org_policies policy ON policy.id = 1
    LEFT JOIN public.agent_grants ag
      ON ag.id = a.agent_grant_id AND ag.user_id = a.user_id
    LEFT JOIN public.rust_operation_receipts r
      ON a.status IN ('executed', 'awaiting_org_approval')
     AND r.family = 'agent' AND r.command = 'pending_action.execute'
     AND r.operation_id = left(encode(sha256(convert_to('agent-op:confirm-approve:' || a.id::text, 'UTF8')), 'hex'), 32)::uuid
   WHERE a.id = p_action_id
     AND a.user_id = p_user_id
     AND (v_agent_grant_id IS NULL OR a.agent_grant_id = v_agent_grant_id);

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  v_eff_status := CASE
    WHEN v_row.status = 'pending' AND v_row.expires_at <= now() THEN 'expired'
    ELSE v_row.status
  END;
  IF v_agent_grant_id IS NOT NULL AND (
    NOT v_enabled OR NOT v_row.grant_active
    OR public.check_user_app_entitlement(p_user_id, split_part(v_row.required_scope, ':', 1)) IS NOT TRUE
  ) THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  RETURN jsonb_build_object(
    'status', 'ok',
    'actionId', v_row.id::TEXT,
    'operationId', v_row.operation_id,
    'agentGrantId', v_row.agent_grant_id::TEXT,
    'grantName', COALESCE(v_row.grant_name, ''),
    'clientId', v_row.client_id,
    'toolName', v_row.tool_name,
    'requiredScope', v_row.required_scope,
    'targetMailboxId', v_row.target_mailbox_id,
    'actionStatus', v_eff_status,
    'summary', v_row.summary,
    'payload', v_row.payload,
    'payloadSha256', v_row.payload_sha256,
    'createdAt', to_char(v_row.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'expiresAt', to_char(v_row.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
    'decidedAt', CASE WHEN v_row.decided_at IS NULL THEN NULL
                      ELSE to_char(v_row.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') END,
    'resultSummary', v_row.result_summary,
    'errorDetail', v_row.error_detail,
    'grantActive', v_row.grant_active,
    'featureEnabled', v_enabled
  );
END;
$$;
