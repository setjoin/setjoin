-- Worker-owned SECURITY DEFINER cache upsert for verified SSRF-checked
-- Client ID Metadata Documents (CIMD, #720). Never overwrites admin
-- allowlist entries or un-revokes revoked clients.
-- audit: EXEMPT SSRF-checked CIMD metadata cache upsert into org_global agent_oauth_clients (#720)
CREATE OR REPLACE FUNCTION agent_oauth_cimd_cache_upsert(
  p_client_id TEXT,
  p_client_name TEXT,
  p_redirect_uris TEXT[],
  p_allowed_scopes TEXT[],
  p_document JSONB,
  p_ttl_seconds INTEGER
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_policy public.agent_org_policies%ROWTYPE;
  v_existing public.agent_oauth_clients%ROWTYPE;
  v_allowed_scopes TEXT[] := ARRAY[
    'mail:read', 'mail:write_local', 'mail:act',
    'calendar:read', 'calendar:write_local', 'calendar:act',
    'drive:read', 'drive:write_local', 'drive:act',
    'chat:read', 'chat:act'
  ]::TEXT[];
  v_default_scopes TEXT[] := ARRAY['mail:read', 'calendar:read', 'drive:read', 'chat:read']::TEXT[];
  v_scopes TEXT[];
  v_ttl INTEGER := GREATEST(60, LEAST(COALESCE(p_ttl_seconds, 3600), 86400));
  v_row public.agent_oauth_clients%ROWTYPE;
BEGIN
  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;
  IF NOT v_enabled THEN
    RAISE EXCEPTION 'agent access is disabled'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  IF p_client_id IS NULL OR octet_length(btrim(p_client_id)) NOT BETWEEN 1 AND 512
     OR btrim(p_client_id) NOT LIKE 'https://%' THEN
    RAISE EXCEPTION 'invalid cimd client_id'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"client_id"}';
  END IF;

  IF p_client_name IS NULL OR octet_length(btrim(p_client_name)) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'invalid client_name'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"client_name"}';
  END IF;

  IF p_redirect_uris IS NULL OR cardinality(p_redirect_uris) < 1 THEN
    RAISE EXCEPTION 'redirect_uris must be non-empty'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"redirect_uris"}';
  END IF;

  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;

  IF NOT v_policy.cimd_enabled AND NOT (btrim(p_client_id) = ANY(v_policy.allowed_client_ids)) THEN
    RAISE EXCEPTION 'cimd is disabled by organization policy'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_cimd_disabled"}';
  END IF;

  SELECT * INTO v_existing
    FROM public.agent_oauth_clients
   WHERE client_id = btrim(p_client_id)
   FOR UPDATE;

  IF FOUND THEN
    IF v_existing.revoked_at IS NOT NULL THEN
      RAISE EXCEPTION 'oauth client is revoked'
        USING ERRCODE = 'BZ330', HINT = '{"type":"agent_client_revoked"}';
    END IF;
    IF v_existing.source_kind = 'allowlist' THEN
      RETURN jsonb_build_object(
        'status', 'existing_allowlist',
        'clientId', v_existing.client_id,
        'clientName', v_existing.client_name,
        'redirectUris', to_jsonb(v_existing.redirect_uris),
        'allowedScopes', to_jsonb(v_existing.allowed_scopes)
      );
    END IF;
  END IF;

  IF p_allowed_scopes IS NULL OR cardinality(p_allowed_scopes) = 0 THEN
    SELECT COALESCE(array_agg(s ORDER BY ord), ARRAY[]::TEXT[])
      INTO v_scopes
      FROM unnest(v_default_scopes) WITH ORDINALITY AS t(s, ord)
     WHERE s = ANY(v_policy.max_scopes);
  ELSE
    SELECT COALESCE(array_agg(DISTINCT s ORDER BY s), ARRAY[]::TEXT[])
      INTO v_scopes
      FROM unnest(p_allowed_scopes) AS s
     WHERE s = ANY(v_allowed_scopes)
       AND s = ANY(v_policy.max_scopes);
  END IF;

  IF v_scopes IS NULL OR cardinality(v_scopes) = 0 THEN
    RAISE EXCEPTION 'cimd scopes contain no permitted agent scopes'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"scope"}';
  END IF;

  INSERT INTO public.agent_oauth_clients (
    client_id, client_name, source_kind, redirect_uris, allowed_scopes,
    cimd_document, fetched_at, expires_at, updated_at
  )
  VALUES (
    btrim(p_client_id),
    left(btrim(p_client_name), 128),
    'cimd',
    p_redirect_uris,
    v_scopes,
    p_document,
    now(),
    now() + make_interval(secs => v_ttl),
    now()
  )
  ON CONFLICT (client_id) DO UPDATE
    SET client_name = EXCLUDED.client_name,
        redirect_uris = EXCLUDED.redirect_uris,
        allowed_scopes = EXCLUDED.allowed_scopes,
        cimd_document = EXCLUDED.cimd_document,
        fetched_at = EXCLUDED.fetched_at,
        expires_at = EXCLUDED.expires_at,
        updated_at = now()
  WHERE public.agent_oauth_clients.source_kind = 'cimd'
    AND public.agent_oauth_clients.revoked_at IS NULL
  RETURNING * INTO STRICT v_row;

  RETURN jsonb_build_object(
    'status', 'cached',
    'clientId', v_row.client_id,
    'clientName', v_row.client_name,
    'redirectUris', to_jsonb(v_row.redirect_uris),
    'allowedScopes', to_jsonb(v_row.allowed_scopes)
  );
END;
$$;

SELECT public.apply_worker_ownership(
  'public.agent_oauth_cimd_cache_upsert(text,text,text[],text[],jsonb,integer)'::regprocedure
);
