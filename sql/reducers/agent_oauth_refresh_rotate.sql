-- Rotate a grant-bound OAuth 2.1 refresh token (#720).
-- Presenting an already-used or revoked refresh token revokes the ENTIRE
-- refresh family AND the bound AgentGrant, committing that revocation and
-- returning status = 'reused' without raising an exception.
-- audit: EXEMPT OAuth 2.1 refresh token rotation logs metadata-only oauth.refresh* to agent_audit_log (#720)
CREATE OR REPLACE FUNCTION agent_oauth_refresh_rotate(
  p_user_id BIGINT,
  p_token_hash TEXT,
  p_new_token_hash TEXT,
  p_client_id TEXT,
  p_resource TEXT,
  p_scopes TEXT[],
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
  v_tok public.agent_oauth_refresh_tokens%ROWTYPE;
  v_grant public.agent_grants%ROWTYPE;
  v_effective_scopes TEXT[];
  v_new_id UUID;
  v_new_expires TIMESTAMPTZ;
BEGIN
  IF p_user_id IS NULL OR p_user_id <= 0 THEN
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'missing_user');
  END IF;

  IF p_new_token_hash IS NULL OR octet_length(p_new_token_hash) <> 64 THEN
    RAISE EXCEPTION 'invalid new_token_hash'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"new_token_hash"}';
  END IF;

  SELECT * INTO v_tok
    FROM public.agent_oauth_refresh_tokens
   WHERE token_hash = p_token_hash
     AND user_id = p_user_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'not_found');
  END IF;

  -- Reuse / spent-token presentation revokes the entire family and bound grant.
  IF v_tok.used_at IS NOT NULL OR v_tok.revoked_at IS NOT NULL THEN
    UPDATE public.agent_oauth_refresh_tokens
       SET revoked_at = COALESCE(revoked_at, now()),
           revoked_reason = COALESCE(revoked_reason, 'refresh_token_reuse')
     WHERE family_id = v_tok.family_id
       AND user_id = p_user_id;

    UPDATE public.agent_grants
       SET revoked_at = COALESCE(revoked_at, now()),
           revoked_reason = COALESCE(revoked_reason, 'refresh_token_reuse')
     WHERE id = v_tok.grant_id
       AND user_id = p_user_id;

    INSERT INTO public.agent_audit_log (
      user_id, agent_grant_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, metadata, client_ip
    )
    VALUES (
      p_user_id,
      v_tok.grant_id,
      v_tok.client_id,
      'agent',
      'oauth.refresh.reuse_revoked',
      'agent_grant',
      ARRAY[v_tok.grant_id::TEXT],
      'denied',
      jsonb_build_object('family_id', v_tok.family_id::TEXT),
      p_ip
    );

    RETURN jsonb_build_object(
      'status', 'reused',
      'grantId', v_tok.grant_id::TEXT,
      'familyId', v_tok.family_id::TEXT
    );
  END IF;

  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;
  SELECT enabled INTO v_user_enabled FROM public.users WHERE id = p_user_id;
  IF NOT v_enabled OR public.is_guest_account(p_user_id) OR COALESCE(v_user_enabled, FALSE) IS NOT TRUE THEN
    INSERT INTO public.agent_audit_log (
      user_id, agent_grant_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, metadata, client_ip
    )
    VALUES (
      p_user_id, v_tok.grant_id, v_tok.client_id, 'agent', 'oauth.refresh',
      'agent_grant', ARRAY[v_tok.grant_id::TEXT], 'denied',
      jsonb_build_object('reason', 'agent_access_disabled'), p_ip
    );
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'agent_access_disabled');
  END IF;

  IF v_tok.client_id IS DISTINCT FROM btrim(COALESCE(p_client_id, ''))
     OR (NULLIF(btrim(COALESCE(p_resource, '')), '') IS NOT NULL
         AND v_tok.resource IS DISTINCT FROM btrim(p_resource)) THEN
    INSERT INTO public.agent_audit_log (
      user_id, agent_grant_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, metadata, client_ip
    )
    VALUES (
      p_user_id, v_tok.grant_id, v_tok.client_id, 'agent', 'oauth.refresh',
      'agent_grant', ARRAY[v_tok.grant_id::TEXT], 'denied',
      jsonb_build_object('reason', 'client_or_resource_mismatch'), p_ip
    );
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'client_or_resource_mismatch');
  END IF;

  IF v_tok.expires_at <= now() OR v_tok.family_expires_at <= now() THEN
    INSERT INTO public.agent_audit_log (
      user_id, agent_grant_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, metadata, client_ip
    )
    VALUES (
      p_user_id, v_tok.grant_id, v_tok.client_id, 'agent', 'oauth.refresh',
      'agent_grant', ARRAY[v_tok.grant_id::TEXT], 'denied',
      jsonb_build_object('reason', 'refresh_expired'), p_ip
    );
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'refresh_expired');
  END IF;

  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;

  SELECT * INTO v_grant
    FROM public.agent_grants
   WHERE id = v_tok.grant_id
     AND user_id = p_user_id
   FOR UPDATE;

  IF NOT FOUND
     OR v_grant.revoked_at IS NOT NULL
     OR v_grant.expires_at <= now()
     OR v_grant.last_used_at + make_interval(secs => v_policy.grant_idle_ttl_seconds) <= now() THEN
    UPDATE public.agent_oauth_refresh_tokens
       SET revoked_at = COALESCE(revoked_at, now()),
           revoked_reason = COALESCE(revoked_reason, 'grant_inactive')
     WHERE family_id = v_tok.family_id
       AND user_id = p_user_id
       AND revoked_at IS NULL;

    INSERT INTO public.agent_audit_log (
      user_id, agent_grant_id, client_id, surface, tool_or_action,
      target_type, target_ids, outcome, metadata, client_ip
    )
    VALUES (
      p_user_id, v_tok.grant_id, v_tok.client_id, 'agent', 'oauth.refresh',
      'agent_grant', ARRAY[v_tok.grant_id::TEXT], 'denied',
      jsonb_build_object('reason', 'grant_inactive'), p_ip
    );
    RETURN jsonb_build_object('status', 'invalid_grant', 'reason', 'grant_inactive');
  END IF;

  IF p_scopes IS NOT NULL AND cardinality(p_scopes) > 0 THEN
    IF NOT (p_scopes <@ v_tok.scopes) OR NOT (p_scopes <@ v_grant.scopes) OR NOT (p_scopes <@ v_policy.max_scopes) THEN
      INSERT INTO public.agent_audit_log (
        user_id, agent_grant_id, client_id, surface, tool_or_action,
        target_type, target_ids, outcome, metadata, client_ip
      )
      VALUES (
        p_user_id, v_grant.id, v_grant.client_id, 'agent', 'oauth.refresh',
        'agent_grant', ARRAY[v_grant.id::TEXT], 'denied',
        jsonb_build_object('reason', 'invalid_scope'), p_ip
      );
      RETURN jsonb_build_object('status', 'invalid_scope', 'reason', 'scopes_exceed_grant');
    END IF;
    SELECT COALESCE(array_agg(DISTINCT s ORDER BY s), ARRAY[]::TEXT[])
      INTO v_effective_scopes
      FROM unnest(p_scopes) AS s;
  ELSE
    SELECT COALESCE(array_agg(s ORDER BY s), ARRAY[]::TEXT[])
      INTO v_effective_scopes
      FROM unnest(v_tok.scopes) AS s
     WHERE s = ANY(v_grant.scopes)
       AND s = ANY(v_policy.max_scopes);
  END IF;

  IF v_effective_scopes IS NULL OR cardinality(v_effective_scopes) = 0 THEN
    RETURN jsonb_build_object('status', 'invalid_scope', 'reason', 'no_remaining_scopes');
  END IF;

  v_new_expires := LEAST(
    now() + make_interval(secs => v_policy.grant_idle_ttl_seconds),
    v_tok.family_expires_at,
    v_grant.expires_at
  );

  INSERT INTO public.agent_oauth_refresh_tokens (
    family_id, grant_id, user_id, client_id, resource,
    token_hash, scopes, expires_at, family_expires_at
  )
  VALUES (
    v_tok.family_id,
    v_grant.id,
    p_user_id,
    v_tok.client_id,
    v_tok.resource,
    p_new_token_hash,
    v_effective_scopes,
    v_new_expires,
    v_tok.family_expires_at
  )
  RETURNING id INTO v_new_id;

  UPDATE public.agent_oauth_refresh_tokens
     SET used_at = now(),
         replaced_by_id = v_new_id
   WHERE id = v_tok.id
     AND user_id = p_user_id;

  UPDATE public.agent_grants
     SET last_used_at = now()
   WHERE id = v_grant.id
     AND user_id = p_user_id;

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, metadata, client_ip
  )
  VALUES (
    p_user_id,
    v_grant.id,
    v_grant.client_id,
    'agent',
    'oauth.refresh',
    'agent_grant',
    ARRAY[v_grant.id::TEXT],
    'ok',
    jsonb_build_object(
      'resource', v_tok.resource,
      'family_id', v_tok.family_id::TEXT,
      'scopes', v_effective_scopes
    ),
    p_ip
  );

  RETURN jsonb_build_object(
    'status', 'ok',
    'grantId', v_grant.id::TEXT,
    'userId', p_user_id,
    'clientId', v_tok.client_id,
    'resource', v_tok.resource,
    'scopes', to_jsonb(v_effective_scopes),
    'familyId', v_tok.family_id::TEXT
  );
END;
$$;
