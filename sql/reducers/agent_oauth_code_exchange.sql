-- Exchange a single-use OAuth 2.1 authorization code for a persistent
-- oauth_client AgentGrant and rotating refresh token family (#720).
-- Never raises on validation/PKCE failures once a request row is locked, so
-- burning consumed_at and recording the audit row always commits.
-- audit: EXEMPT OAuth 2.1 authorization code exchanger logs metadata-only oauth.token.code to agent_audit_log (#720)
CREATE OR REPLACE FUNCTION agent_oauth_code_exchange(
  p_user_id BIGINT,
  p_code_hash TEXT,
  p_client_id TEXT,
  p_redirect_uri TEXT,
  p_resource TEXT,
  p_computed_challenge TEXT,
  p_new_refresh_hash TEXT,
  p_grant_name TEXT,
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
  v_req public.agent_oauth_auth_requests%ROWTYPE;
  v_grant public.agent_grants%ROWTYPE;
  v_family_id UUID := gen_random_uuid();
  v_effective_scopes TEXT[];
  v_refresh_expires TIMESTAMPTZ;
BEGIN
  IF p_user_id IS NULL OR p_user_id <= 0 THEN
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'missing_user');
  END IF;

  IF p_new_refresh_hash IS NULL OR octet_length(p_new_refresh_hash) <> 64 THEN
    RAISE EXCEPTION 'invalid new_refresh_hash'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"new_refresh_hash"}';
  END IF;

  SELECT * INTO v_req
    FROM public.agent_oauth_auth_requests
   WHERE code_hash = p_code_hash
     AND user_id = p_user_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'code_not_found');
  END IF;

  IF v_req.consumed_at IS NOT NULL THEN
    IF v_req.issued_grant_id IS NOT NULL THEN
      UPDATE public.agent_grants
         SET revoked_at = COALESCE(revoked_at, now()),
             revoked_reason = COALESCE(revoked_reason, 'auth_code_replay')
       WHERE id = v_req.issued_grant_id
         AND user_id = p_user_id;

      UPDATE public.agent_oauth_refresh_tokens
         SET revoked_at = COALESCE(revoked_at, now()),
             revoked_reason = COALESCE(revoked_reason, 'auth_code_replay')
       WHERE grant_id = v_req.issued_grant_id
         AND user_id = p_user_id;
    END IF;

    INSERT INTO public.agent_audit_log (
      user_id, agent_grant_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, metadata, client_ip
    )
    VALUES (
      p_user_id, v_req.issued_grant_id, v_req.client_id, 'agent', 'oauth.token.code_replay',
      'agent_oauth_auth_request', ARRAY[v_req.id::TEXT], 'denied',
      jsonb_strip_nulls(jsonb_build_object(
        'reason', 'code_already_consumed',
        'revoked_grant_id', v_req.issued_grant_id::TEXT
      )),
      p_ip
    );
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'code_already_consumed');
  END IF;

  -- Single-use code: burn on first exchange attempt regardless of outcome.
  UPDATE public.agent_oauth_auth_requests
     SET consumed_at = now()
   WHERE id = v_req.id
     AND user_id = p_user_id;

  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;
  SELECT enabled INTO v_user_enabled FROM public.users WHERE id = p_user_id;
  IF NOT v_enabled OR public.is_guest_account(p_user_id) OR COALESCE(v_user_enabled, FALSE) IS NOT TRUE THEN
    INSERT INTO public.agent_audit_log (
      user_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, metadata, client_ip
    )
    VALUES (
      p_user_id, v_req.client_id, 'agent', 'oauth.token.code',
      'agent_oauth_auth_request', ARRAY[v_req.id::TEXT], 'denied',
      jsonb_build_object('reason', 'agent_access_disabled'), p_ip
    );
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'agent_access_disabled');
  END IF;

  IF v_req.expires_at <= now() THEN
    INSERT INTO public.agent_audit_log (
      user_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, metadata, client_ip
    )
    VALUES (
      p_user_id, v_req.client_id, 'agent', 'oauth.token.code',
      'agent_oauth_auth_request', ARRAY[v_req.id::TEXT], 'denied',
      jsonb_build_object('reason', 'code_expired'), p_ip
    );
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'code_expired');
  END IF;

  IF v_req.client_id IS DISTINCT FROM btrim(COALESCE(p_client_id, ''))
     OR v_req.redirect_uri IS DISTINCT FROM btrim(COALESCE(p_redirect_uri, ''))
     OR v_req.resource IS DISTINCT FROM btrim(COALESCE(p_resource, ''))
     OR v_req.code_challenge IS DISTINCT FROM COALESCE(p_computed_challenge, '') THEN
    INSERT INTO public.agent_audit_log (
      user_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, metadata, client_ip
    )
    VALUES (
      p_user_id, v_req.client_id, 'agent', 'oauth.token.code',
      'agent_oauth_auth_request', ARRAY[v_req.id::TEXT], 'denied',
      jsonb_build_object('reason', 'binding_or_pkce_mismatch'), p_ip
    );
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'binding_or_pkce_mismatch');
  END IF;

  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;

  SELECT COALESCE(array_agg(s ORDER BY s), ARRAY[]::TEXT[])
    INTO v_effective_scopes
    FROM unnest(v_req.scopes) AS s
   WHERE s = ANY(v_policy.max_scopes);

  IF v_effective_scopes IS NULL OR cardinality(v_effective_scopes) = 0 THEN
    INSERT INTO public.agent_audit_log (
      user_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, metadata, client_ip
    )
    VALUES (
      p_user_id, v_req.client_id, 'agent', 'oauth.token.code',
      'agent_oauth_auth_request', ARRAY[v_req.id::TEXT], 'denied',
      jsonb_build_object('reason', 'invalid_scope'), p_ip
    );
    RETURN jsonb_build_object('status', 'invalid_scope', 'reason', 'scopes_exceed_policy');
  END IF;

  INSERT INTO public.agent_grants (
    user_id, name, client_id, token_kind, token_hash, token_prefix,
    scopes, allow_delegated_mailboxes, expires_at
  )
  VALUES (
    p_user_id,
    left(COALESCE(NULLIF(btrim(p_grant_name), ''), v_req.client_name), 128),
    v_req.client_id,
    'oauth_client',
    NULL,
    NULL,
    v_effective_scopes,
    v_req.allow_delegated_mailboxes,
    now() + make_interval(secs => v_policy.grant_default_ttl_seconds)
  )
  RETURNING * INTO STRICT v_grant;

  UPDATE public.agent_oauth_auth_requests
     SET issued_grant_id = v_grant.id
   WHERE id = v_req.id
     AND user_id = p_user_id;

  v_refresh_expires := LEAST(
    now() + make_interval(secs => v_policy.grant_idle_ttl_seconds),
    v_grant.expires_at
  );

  INSERT INTO public.agent_oauth_refresh_tokens (
    family_id, grant_id, user_id, client_id, resource,
    token_hash, scopes, expires_at, family_expires_at
  )
  VALUES (
    v_family_id,
    v_grant.id,
    p_user_id,
    v_grant.client_id,
    v_req.resource,
    p_new_refresh_hash,
    v_effective_scopes,
    v_refresh_expires,
    v_grant.expires_at
  );

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, metadata, client_ip
  )
  VALUES (
    p_user_id,
    v_grant.id,
    v_grant.client_id,
    'agent',
    'oauth.token.code',
    'agent_grant',
    ARRAY[v_grant.id::TEXT],
    'ok',
    jsonb_build_object(
      'resource', v_req.resource,
      'family_id', v_family_id::TEXT,
      'scopes', v_effective_scopes
    ),
    p_ip
  );

  RETURN jsonb_build_object(
    'status', 'ok',
    'grantId', v_grant.id::TEXT,
    'userId', p_user_id,
    'clientId', v_grant.client_id,
    'resource', v_req.resource,
    'scopes', to_jsonb(v_effective_scopes),
    'familyId', v_family_id::TEXT
  );
END;
$$;
