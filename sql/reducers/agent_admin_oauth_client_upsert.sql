-- Upsert an admin-allowlisted OAuth 2.1 client in `agent_oauth_clients` and
-- `agent_org_policies.allowed_client_ids` (#727, ARCH-039). Open DCR remains forbidden.
CREATE OR REPLACE FUNCTION agent_admin_oauth_client_upsert(
  p_actor BIGINT,
  p_client_id TEXT,
  p_client_name TEXT,
  p_redirect_uris TEXT[],
  p_allowed_scopes TEXT[] DEFAULT NULL,
  p_reason TEXT DEFAULT NULL,
  p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_cid TEXT := btrim(COALESCE(p_client_id, ''));
  v_name TEXT := btrim(COALESCE(p_client_name, ''));
  v_reason TEXT := COALESCE(NULLIF(btrim(p_reason), ''), 'admin_oauth_client_upsert');
  v_allowed_scopes TEXT[] := ARRAY[
    'mail:read', 'mail:write_local', 'mail:act',
    'calendar:read', 'calendar:write_local', 'calendar:act',
    'drive:read', 'drive:write_local', 'drive:act',
    'chat:read', 'chat:act'
  ]::TEXT[];
  v_default_scopes TEXT[] := ARRAY['mail:read', 'calendar:read', 'drive:read', 'chat:read']::TEXT[];
  v_scopes TEXT[];
  v_uris TEXT[];
  v_uri TEXT;
  v_before JSONB;
  v_row public.agent_oauth_clients%ROWTYPE;
BEGIN
  IF p_actor IS NULL OR p_actor <= 0
     OR NOT public.admin_org_wide_grant(p_actor, ARRAY['roles.manage', 'access.policy_write', 'system.config']) THEN
    RAISE EXCEPTION 'organization-wide agent policy permission required'
      USING ERRCODE = 'BZ330', HINT = '{"type":"forbidden"}';
  END IF;

  IF octet_length(v_cid) NOT BETWEEN 1 AND 512 OR v_cid ~ '[[:cntrl:][:space:]]' THEN
    RAISE EXCEPTION 'invalid client_id'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"clientId"}';
  END IF;
  IF octet_length(v_name) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'invalid clientName'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"clientName"}';
  END IF;

  SELECT COALESCE(array_agg(DISTINCT btrim(u) ORDER BY btrim(u)), ARRAY[]::TEXT[])
    INTO v_uris
    FROM unnest(COALESCE(p_redirect_uris, ARRAY[]::TEXT[])) AS u
   WHERE btrim(u) <> '';
  IF cardinality(v_uris) < 1 OR cardinality(v_uris) > 16 THEN
    RAISE EXCEPTION 'redirectUris must contain 1 to 16 entries'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"redirectUris"}';
  END IF;
  FOREACH v_uri IN ARRAY v_uris LOOP
    IF octet_length(v_uri) > 512
       OR v_uri ~ '[[:cntrl:][:space:]#*]'
       OR NOT (
         v_uri ~* '^https://[A-Za-z0-9.\-:\[\]]+(/.*)?$'
         OR v_uri ~* '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]{1,5})?(/.*)?$'
       ) THEN
      RAISE EXCEPTION 'invalid redirect_uri'
        USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"redirectUris"}';
    END IF;
  END LOOP;

  IF p_allowed_scopes IS NULL OR cardinality(p_allowed_scopes) = 0 THEN
    v_scopes := v_default_scopes;
  ELSE
    SELECT COALESCE(array_agg(DISTINCT s ORDER BY s), ARRAY[]::TEXT[])
      INTO v_scopes
      FROM unnest(p_allowed_scopes) AS s;
    IF cardinality(v_scopes) = 0 OR NOT (v_scopes <@ v_allowed_scopes) THEN
      RAISE EXCEPTION 'invalid allowedScopes'
        USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"allowedScopes"}';
    END IF;
  END IF;

  SELECT to_jsonb(c) INTO v_before
    FROM public.agent_oauth_clients c
   WHERE c.client_id = v_cid;

  INSERT INTO public.agent_oauth_clients (
    client_id, client_name, source_kind, redirect_uris, allowed_scopes,
    cimd_document, fetched_at, expires_at, revoked_at, updated_at
  )
  VALUES (
    v_cid, v_name, 'allowlist', v_uris, v_scopes,
    NULL, NULL, NULL, NULL, now()
  )
  ON CONFLICT (client_id) DO UPDATE
    SET client_name = EXCLUDED.client_name,
        source_kind = 'allowlist',
        redirect_uris = EXCLUDED.redirect_uris,
        allowed_scopes = EXCLUDED.allowed_scopes,
        revoked_at = NULL,
        expires_at = NULL,
        updated_at = now()
  RETURNING * INTO STRICT v_row;

  UPDATE public.agent_org_policies
     SET allowed_client_ids = (
           SELECT COALESCE(array_agg(DISTINCT x ORDER BY x), ARRAY[]::TEXT[])
             FROM unnest(allowed_client_ids || ARRAY[v_cid]) AS x
         ),
         updated_at = now(),
         updated_by = p_actor
   WHERE id = 1;

  PERFORM public.audit_write(
    p_actor,
    'agent_oauth_client.upsert',
    'agent_oauth_client',
    NULL,
    v_before,
    to_jsonb(v_row),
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
    v_row.client_id,
    'admin',
    'admin.oauth_client.upsert',
    'agent_oauth_client',
    ARRAY[v_row.client_id],
    'ok',
    jsonb_build_object('allowed_scopes', v_row.allowed_scopes),
    p_ip
  );

  RETURN jsonb_build_object(
    'client', jsonb_build_object(
      'clientId', v_row.client_id,
      'clientName', v_row.client_name,
      'sourceKind', v_row.source_kind,
      'redirectUris', to_jsonb(v_row.redirect_uris),
      'allowedScopes', to_jsonb(v_row.allowed_scopes),
      'fetchedAt', NULL,
      'expiresAt', NULL,
      'revokedAt', NULL,
      'createdAt', to_char(v_row.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'updatedAt', to_char(v_row.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    )
  );
END;
$$;
