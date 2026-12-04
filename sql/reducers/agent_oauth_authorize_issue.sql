-- Issue a single-use OAuth 2.1 authorization request + PKCE S256 code
-- bound to RFC 8707 resource under user_scoped FORCE RLS (#720).
CREATE OR REPLACE FUNCTION agent_oauth_authorize_issue(
  p_user_id BIGINT,
  p_client_id TEXT,
  p_client_name TEXT,
  p_redirect_uri TEXT,
  p_resource TEXT,
  p_code_challenge TEXT,
  p_code_challenge_method TEXT,
  p_code_hash TEXT,
  p_scopes TEXT[],
  p_allow_delegated_mailboxes BOOLEAN,
  p_state TEXT,
  p_ttl_seconds INTEGER,
  p_ip INET,
  p_claims JSONB DEFAULT '{}'::JSONB,
  p_step_up_hash TEXT DEFAULT ''
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_user_enabled BOOLEAN;
  v_policy public.agent_org_policies%ROWTYPE;
  v_allowed_scopes TEXT[] := ARRAY[
    'mail:read', 'mail:write_local', 'mail:act',
    'calendar:read', 'calendar:write_local', 'calendar:act',
    'drive:read', 'drive:write_local', 'drive:act',
    'chat:read', 'chat:act'
  ]::TEXT[];
  v_default_scopes TEXT[] := ARRAY['mail:read', 'calendar:read', 'drive:read', 'chat:read']::TEXT[];
  v_scopes TEXT[];
  v_ttl INTEGER := GREATEST(30, LEAST(COALESCE(p_ttl_seconds, 300), 600));
  v_gate JSONB;
  v_req public.agent_oauth_auth_requests%ROWTYPE;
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
    RAISE EXCEPTION 'guest accounts cannot authorize agent oauth grants'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  SELECT enabled INTO v_user_enabled FROM public.users WHERE id = p_user_id;
  IF COALESCE(v_user_enabled, FALSE) IS NOT TRUE THEN
    RAISE EXCEPTION 'user account is disabled'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  IF p_code_challenge_method IS DISTINCT FROM 'S256' THEN
    RAISE EXCEPTION 'pkce code_challenge_method must be S256'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"code_challenge_method"}';
  END IF;

  IF p_code_challenge IS NULL OR octet_length(p_code_challenge) NOT BETWEEN 43 AND 128 THEN
    RAISE EXCEPTION 'invalid pkce code_challenge'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"code_challenge"}';
  END IF;

  IF p_code_hash IS NULL OR octet_length(p_code_hash) <> 64 THEN
    RAISE EXCEPTION 'invalid code hash'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"code_hash"}';
  END IF;

  IF p_client_id IS NULL OR octet_length(btrim(p_client_id)) NOT BETWEEN 1 AND 512 THEN
    RAISE EXCEPTION 'invalid client_id'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"client_id"}';
  END IF;

  IF p_redirect_uri IS NULL OR octet_length(btrim(p_redirect_uri)) NOT BETWEEN 1 AND 2048 THEN
    RAISE EXCEPTION 'invalid redirect_uri'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"redirect_uri"}';
  END IF;

  IF p_resource IS NULL OR octet_length(btrim(p_resource)) NOT BETWEEN 1 AND 512 THEN
    RAISE EXCEPTION 'invalid resource indicator'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"resource"}';
  END IF;

  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;

  IF p_scopes IS NULL OR cardinality(p_scopes) = 0 THEN
    SELECT COALESCE(array_agg(s ORDER BY ord), ARRAY[]::TEXT[])
      INTO v_scopes
      FROM unnest(v_default_scopes) WITH ORDINALITY AS t(s, ord)
     WHERE s = ANY(v_policy.max_scopes);
  ELSE
    SELECT COALESCE(array_agg(DISTINCT s ORDER BY s), ARRAY[]::TEXT[])
      INTO v_scopes
      FROM unnest(p_scopes) AS s;
    IF NOT (v_scopes <@ v_allowed_scopes) OR NOT (v_scopes <@ v_policy.max_scopes) THEN
      RAISE EXCEPTION 'requested scopes exceed allowed or organization policy ceiling'
        USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"scope"}';
    END IF;
  END IF;

  IF v_scopes IS NULL OR cardinality(v_scopes) = 0 THEN
    RAISE EXCEPTION 'no permitted agent scopes remain'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"scope"}';
  END IF;

  v_gate := public.rust_identity_possession_consume(
    p_user_id, p_claims, p_step_up_hash, 'agent.grant.create', FALSE, NULL
  );
  IF v_gate->>'status' IS DISTINCT FROM 'ready' THEN
    RETURN COALESCE(v_gate, jsonb_build_object('status', 'internal'));
  END IF;

  INSERT INTO public.agent_oauth_auth_requests (
    user_id, client_id, client_name, redirect_uri, resource,
    code_challenge, code_challenge_method, code_hash,
    scopes, allow_delegated_mailboxes, state, expires_at
  )
  VALUES (
    p_user_id,
    btrim(p_client_id),
    left(COALESCE(NULLIF(btrim(p_client_name), ''), 'OAuth Agent'), 128),
    btrim(p_redirect_uri),
    btrim(p_resource),
    p_code_challenge,
    'S256',
    p_code_hash,
    v_scopes,
    COALESCE(p_allow_delegated_mailboxes, FALSE),
    p_state,
    now() + make_interval(secs => v_ttl)
  )
  RETURNING * INTO STRICT v_req;

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, metadata, client_ip
  )
  VALUES (
    p_user_id,
    NULL,
    v_req.client_id,
    'http',
    'oauth.authorize',
    'agent_oauth_auth_request',
    ARRAY[v_req.id::TEXT],
    'ok',
    jsonb_build_object(
      'resource', v_req.resource,
      'scopes', v_req.scopes,
      'allow_delegated_mailboxes', v_req.allow_delegated_mailboxes
    ),
    p_ip
  );

  RETURN jsonb_build_object(
    'status', 'issued',
    'id', v_req.id::TEXT,
    'scopes', to_jsonb(v_req.scopes),
    'expiresAt', to_char(v_req.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
  );
END;
$$;
