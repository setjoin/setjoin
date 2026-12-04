-- ── 2. Read a PendingAgentAction preview / status ────────────────────────────
CREATE OR REPLACE FUNCTION agent_pending_action_get(
  p_user_id BIGINT,
  p_action_id UUID
) RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_row RECORD;
  v_eff_status TEXT;
  v_grant_active BOOLEAN := FALSE;
BEGIN
  IF NOT public.rls_caller_is_privileged() THEN
    IF p_user_id IS NULL
       OR p_user_id IS DISTINCT FROM NULLIF(current_setting('app.current_user_id', true), '')::bigint THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;

  SELECT a.*,
         ag.name AS grant_name,
         ag.revoked_at AS grant_revoked_at,
         ag.expires_at AS grant_expires_at,
         ag.scopes AS grant_scopes,
         ag.allow_delegated_mailboxes AS grant_allow_delegated
    INTO v_row
    FROM public.agent_pending_actions a
    LEFT JOIN public.agent_grants ag
      ON ag.id = a.agent_grant_id AND ag.user_id = a.user_id
   WHERE a.id = p_action_id
     AND a.user_id = p_user_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'not_found');
  END IF;

  v_eff_status := CASE
    WHEN v_row.status = 'pending' AND v_row.expires_at <= now() THEN 'expired'
    ELSE v_row.status
  END;
  v_grant_active := (
    v_row.grant_revoked_at IS NULL
    AND v_row.grant_expires_at IS NOT NULL
    AND v_row.grant_expires_at > now()
    AND v_row.required_scope = ANY(COALESCE(v_row.grant_scopes, '{}'::TEXT[]))
  );

  RETURN jsonb_build_object(
    'status', 'ok',
    'actionId', v_row.id::TEXT,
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
    'grantActive', v_grant_active,
    'featureEnabled', v_enabled
  );
END;
$$;
