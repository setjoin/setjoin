-- Create an AgentGrant for an authenticated non-guest user after consuming
-- a fresh single-use step-up token from mfa_reauth_step_ups ('agent.grant.create').
-- Defaults scopes to read-only and records a metadata-only agent_audit_log entry.
-- audit: EXEMPT agent access lifecycle reducer records metadata-only audit directly in agent_audit_log (#719)
CREATE OR REPLACE FUNCTION agent_grant_create(
  p_user_id BIGINT,
  p_claims JSONB,
  p_step_up_hash TEXT,
  p_name TEXT,
  p_scopes TEXT[],
  p_allow_delegated_mailboxes BOOLEAN,
  p_ttl_seconds INTEGER,
  p_token_hash TEXT,
  p_token_prefix TEXT,
  p_ip INET
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_user_enabled BOOLEAN;
  v_policy public.agent_org_policies%ROWTYPE;
  v_ttl INTEGER;
  v_scopes TEXT[];
  v_default_scopes TEXT[] := ARRAY['mail:read', 'calendar:read', 'drive:read', 'chat:read']::TEXT[];
  v_allowed_scopes TEXT[] := ARRAY[
    'mail:read', 'mail:write_local', 'mail:act',
    'calendar:read', 'calendar:write_local', 'calendar:act',
    'drive:read', 'drive:write_local', 'drive:act',
    'chat:read', 'chat:act'
  ]::TEXT[];
  v_gate JSONB;
  v_grant public.agent_grants%ROWTYPE;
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
    RAISE EXCEPTION 'guest accounts cannot create agent grants'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  SELECT enabled INTO v_user_enabled FROM public.users WHERE id = p_user_id;
  IF COALESCE(v_user_enabled, FALSE) IS NOT TRUE THEN
    RAISE EXCEPTION 'user account is disabled'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  IF p_name IS NULL OR octet_length(btrim(p_name)) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'invalid agent grant name'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"name"}';
  END IF;

  IF p_token_hash IS NULL OR octet_length(p_token_hash) <> 64 THEN
    RAISE EXCEPTION 'invalid agent token hash'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"token_hash"}';
  END IF;

  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;

  v_ttl := COALESCE(p_ttl_seconds, v_policy.grant_default_ttl_seconds);
  IF v_ttl < 60 OR v_ttl > v_policy.grant_max_ttl_seconds THEN
    RAISE EXCEPTION 'grant ttl out of organization policy bounds'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"ttl_seconds"}';
  END IF;

  IF p_scopes IS NULL OR cardinality(p_scopes) = 0 THEN
    SELECT COALESCE(array_agg(s ORDER BY ord), ARRAY[]::TEXT[])
      INTO v_scopes
      FROM unnest(v_default_scopes) WITH ORDINALITY AS t(s, ord)
     WHERE s = ANY(v_policy.max_scopes);
    IF cardinality(v_scopes) = 0 THEN
      RAISE EXCEPTION 'organization policy permits no default read scopes'
        USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"scopes"}';
    END IF;
  ELSE
    SELECT COALESCE(array_agg(DISTINCT s ORDER BY s), ARRAY[]::TEXT[])
      INTO v_scopes
      FROM unnest(p_scopes) AS s;
    IF NOT (v_scopes <@ v_allowed_scopes) OR NOT (v_scopes <@ v_policy.max_scopes) THEN
      RAISE EXCEPTION 'requested scopes exceed allowed or organization policy ceiling'
        USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"scopes"}';
    END IF;
  END IF;

  v_gate := public.rust_identity_possession_consume(
    p_user_id, p_claims, p_step_up_hash, 'agent.grant.create', FALSE, NULL
  );
  IF v_gate->>'status' IS DISTINCT FROM 'ready' THEN
    RETURN COALESCE(v_gate, jsonb_build_object('status', 'internal'));
  END IF;

  INSERT INTO public.agent_grants (
    user_id, name, client_id, token_kind, token_hash, token_prefix,
    scopes, allow_delegated_mailboxes, expires_at
  )
  VALUES (
    p_user_id,
    btrim(p_name),
    'personal_token',
    'personal_token',
    p_token_hash,
    p_token_prefix,
    v_scopes,
    COALESCE(p_allow_delegated_mailboxes, FALSE),
    now() + make_interval(secs => v_ttl)
  )
  RETURNING * INTO STRICT v_grant;

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, metadata, client_ip
  )
  VALUES (
    p_user_id,
    v_grant.id,
    v_grant.client_id,
    'http',
    'grant.create',
    'agent_grant',
    ARRAY[v_grant.id::TEXT],
    'ok',
    jsonb_build_object('scopes', v_grant.scopes, 'allow_delegated_mailboxes', v_grant.allow_delegated_mailboxes),
    p_ip
  );

  RETURN jsonb_build_object(
    'status', 'created',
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
