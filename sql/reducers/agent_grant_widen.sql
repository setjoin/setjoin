-- Update or widen an owned active AgentGrant.
-- Adding any scope or enabling allow_delegated_mailboxes requires consuming a
-- fresh single-use 'agent.grant.widen' step-up token from mfa_reauth_step_ups.
-- audit: EXEMPT agent access lifecycle reducer records metadata-only audit directly in agent_audit_log (#719)
CREATE OR REPLACE FUNCTION agent_grant_widen(
  p_user_id BIGINT,
  p_claims JSONB,
  p_step_up_hash TEXT,
  p_grant_id UUID,
  p_name TEXT,
  p_scopes TEXT[],
  p_allow_delegated_mailboxes BOOLEAN,
  p_ip INET
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_policy public.agent_org_policies%ROWTYPE;
  v_grant public.agent_grants%ROWTYPE;
  v_new_name TEXT;
  v_new_scopes TEXT[];
  v_new_delegated BOOLEAN;
  v_widened BOOLEAN := FALSE;
  v_allowed_scopes TEXT[] := ARRAY[
    'mail:read', 'mail:write_local', 'mail:act',
    'calendar:read', 'calendar:write_local', 'calendar:act',
    'drive:read', 'drive:write_local', 'drive:act',
    'chat:read', 'chat:act'
  ]::TEXT[];
  v_gate JSONB;
BEGIN
  IF p_user_id IS NULL OR p_user_id <= 0 THEN
    RAISE EXCEPTION 'agent access unavailable'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;
  IF NOT v_enabled THEN
    RAISE EXCEPTION 'agent access is disabled'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  IF public.is_guest_account(p_user_id) THEN
    RAISE EXCEPTION 'guest accounts cannot modify agent grants'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  SELECT * INTO v_grant
    FROM public.agent_grants
   WHERE id = p_grant_id
     AND user_id = p_user_id
     AND revoked_at IS NULL
     AND expires_at > now()
     FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'agent grant not found or inactive'
      USING ERRCODE = 'BZ332', HINT = '{"type":"agent_grant_not_found"}';
  END IF;

  v_new_name := COALESCE(NULLIF(btrim(p_name), ''), v_grant.name);
  IF octet_length(v_new_name) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'invalid agent grant name'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"name"}';
  END IF;

  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;

  IF p_scopes IS NULL THEN
    v_new_scopes := v_grant.scopes;
  ELSE
    SELECT COALESCE(array_agg(DISTINCT s ORDER BY s), ARRAY[]::TEXT[])
      INTO v_new_scopes
      FROM unnest(p_scopes) AS s;
    IF cardinality(v_new_scopes) = 0
       OR NOT (v_new_scopes <@ v_allowed_scopes)
       OR NOT (v_new_scopes <@ v_policy.max_scopes) THEN
      RAISE EXCEPTION 'requested scopes exceed allowed or organization policy ceiling'
        USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"scopes"}';
    END IF;
    IF NOT (v_new_scopes <@ v_grant.scopes) THEN
      v_widened := TRUE;
    END IF;
  END IF;

  v_new_delegated := COALESCE(p_allow_delegated_mailboxes, v_grant.allow_delegated_mailboxes);
  IF v_new_delegated AND NOT v_grant.allow_delegated_mailboxes THEN
    v_widened := TRUE;
  END IF;

  IF v_widened THEN
    v_gate := public.rust_identity_possession_consume(
      p_user_id, p_claims, p_step_up_hash, 'agent.grant.widen', FALSE, NULL
    );
    IF v_gate->>'status' IS DISTINCT FROM 'ready' THEN
      RETURN COALESCE(v_gate, jsonb_build_object('status', 'internal'));
    END IF;
  END IF;

  UPDATE public.agent_grants
     SET name = v_new_name,
         scopes = v_new_scopes,
         allow_delegated_mailboxes = v_new_delegated
   WHERE id = p_grant_id
     AND user_id = p_user_id
   RETURNING * INTO STRICT v_grant;

  UPDATE public.agent_pending_actions
     SET status = 'cancelled',
         decided_at = COALESCE(decided_at, now()),
         error_detail = COALESCE(error_detail, 'grant_scope_narrowed')
   WHERE agent_grant_id = v_grant.id
     AND user_id = p_user_id
     AND status = 'pending'
     AND NOT (required_scope = ANY(v_grant.scopes));

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, metadata, client_ip
  )
  VALUES (
    p_user_id,
    v_grant.id,
    v_grant.client_id,
    'http',
    CASE WHEN v_widened THEN 'grant.widen' ELSE 'grant.update' END,
    'agent_grant',
    ARRAY[v_grant.id::TEXT],
    'ok',
    jsonb_build_object('scopes', v_grant.scopes, 'allow_delegated_mailboxes', v_grant.allow_delegated_mailboxes),
    p_ip
  );

  RETURN jsonb_build_object(
    'status', 'updated',
    'id', v_grant.id::TEXT,
    'name', v_grant.name,
    'clientId', v_grant.client_id,
    'tokenKind', v_grant.token_kind,
    'tokenPrefix', v_grant.token_prefix,
    'scopes', to_jsonb(v_grant.scopes),
    'allowDelegatedMailboxes', v_grant.allow_delegated_mailboxes,
    'createdAt', to_char(v_grant.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'lastUsedAt', to_char(v_grant.last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'expiresAt', to_char(v_grant.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
  );
END;
$$;
