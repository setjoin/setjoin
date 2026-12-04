-- Organization-wide Agent Access policy update (#727, ARCH-039).
-- Enforces max scope ceilings, OAuth client allowlist & CIMD rules, TTL caps
-- (grants <= 90 days, pending actions <= 60 minutes), clamps active TTLs on
-- tightening, emits wakeup bells for cancelled pending actions, and writes a
-- mandatory core audit row.
CREATE OR REPLACE FUNCTION agent_admin_policy_set(
  p_actor BIGINT,
  p_max_scopes TEXT[],
  p_allowed_client_ids TEXT[] DEFAULT NULL,
  p_cimd_enabled BOOLEAN DEFAULT FALSE,
  p_cimd_allowed_domains TEXT[] DEFAULT NULL,
  p_grant_default_ttl_seconds INTEGER DEFAULT 2592000,
  p_grant_max_ttl_seconds INTEGER DEFAULT 7776000,
  p_grant_idle_ttl_seconds INTEGER DEFAULT 1209600,
  p_pending_action_default_ttl_seconds INTEGER DEFAULT 900,
  p_pending_action_max_ttl_seconds INTEGER DEFAULT 3600,
  p_audit_retention_days INTEGER DEFAULT 365,
  p_reason TEXT DEFAULT NULL,
  p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_allowed_scopes TEXT[] := ARRAY[
    'mail:read', 'mail:write_local', 'mail:act',
    'calendar:read', 'calendar:write_local', 'calendar:act',
    'drive:read', 'drive:write_local', 'drive:act',
    'chat:read', 'chat:act'
  ]::TEXT[];
  v_scopes TEXT[];
  v_clients TEXT[];
  v_domains TEXT[];
  v_g_max INT := p_grant_max_ttl_seconds;
  v_g_def INT := p_grant_default_ttl_seconds;
  v_g_idle INT := p_grant_idle_ttl_seconds;
  v_pa_max INT := p_pending_action_max_ttl_seconds;
  v_pa_def INT := p_pending_action_default_ttl_seconds;
  v_ret_days INT := COALESCE(p_audit_retention_days, 365);
  v_reason TEXT := COALESCE(NULLIF(btrim(p_reason), ''), 'admin_agent_policy_update');
  v_before public.agent_org_policies%ROWTYPE;
  v_after public.agent_org_policies%ROWTYPE;
  v_affected_users BIGINT[] := ARRAY[]::BIGINT[];
  v_cancelled INT := 0;
  v_mb BIGINT;
  v_dom TEXT;
  v_cid TEXT;
BEGIN
  IF p_actor IS NULL OR p_actor <= 0
     OR NOT public.admin_org_wide_grant(p_actor, ARRAY['roles.manage', 'access.policy_write', 'system.config']) THEN
    RAISE EXCEPTION 'organization-wide agent policy permission required'
      USING ERRCODE = 'BZ330', HINT = '{"type":"forbidden"}';
  END IF;

  IF p_max_scopes IS NULL THEN
    RAISE EXCEPTION 'maxScopes is required'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"maxScopes"}';
  END IF;

  SELECT COALESCE(array_agg(DISTINCT s ORDER BY s), ARRAY[]::TEXT[])
    INTO v_scopes
    FROM unnest(p_max_scopes) AS s;
  IF NOT (v_scopes <@ v_allowed_scopes) THEN
    RAISE EXCEPTION 'maxScopes contains unknown scope'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"maxScopes"}';
  END IF;

  IF v_g_max IS NULL OR v_g_max < 60 OR v_g_max > 7776000 THEN
    RAISE EXCEPTION 'grantMaxTtlSeconds must be between 60 and 7776000 (90 days)'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"grantMaxTtlSeconds"}';
  END IF;
  IF v_g_def IS NULL OR v_g_def < 60 OR v_g_def > v_g_max THEN
    RAISE EXCEPTION 'grantDefaultTtlSeconds must be between 60 and grantMaxTtlSeconds'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"grantDefaultTtlSeconds"}';
  END IF;
  IF v_g_idle IS NULL OR v_g_idle < 60 OR v_g_idle > 7776000 THEN
    RAISE EXCEPTION 'grantIdleTtlSeconds must be between 60 and 7776000'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"grantIdleTtlSeconds"}';
  END IF;
  IF v_pa_max IS NULL OR v_pa_max < 60 OR v_pa_max > 3600 THEN
    RAISE EXCEPTION 'pendingActionMaxTtlSeconds must be between 60 and 3600 (60 minutes)'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"pendingActionMaxTtlSeconds"}';
  END IF;
  IF v_pa_def IS NULL OR v_pa_def < 60 OR v_pa_def > v_pa_max THEN
    RAISE EXCEPTION 'pendingActionDefaultTtlSeconds must be between 60 and pendingActionMaxTtlSeconds'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"pendingActionDefaultTtlSeconds"}';
  END IF;
  IF v_ret_days < 0 OR v_ret_days > 3650 THEN
    RAISE EXCEPTION 'auditRetentionDays must be between 0 and 3650'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"auditRetentionDays"}';
  END IF;

  SELECT * INTO STRICT v_before FROM public.agent_org_policies WHERE id = 1 FOR UPDATE;

  IF p_allowed_client_ids IS NULL THEN
    v_clients := v_before.allowed_client_ids;
  ELSE
    SELECT COALESCE(array_agg(DISTINCT btrim(c) ORDER BY btrim(c)), ARRAY[]::TEXT[])
      INTO v_clients
      FROM unnest(p_allowed_client_ids) AS c
     WHERE btrim(c) <> '';
    FOREACH v_cid IN ARRAY v_clients LOOP
      IF octet_length(v_cid) > 512 OR v_cid ~ '[[:cntrl:][:space:]]' THEN
        RAISE EXCEPTION 'invalid allowed client_id'
          USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"allowedClientIds"}';
      END IF;
    END LOOP;
  END IF;

  IF p_cimd_allowed_domains IS NULL THEN
    v_domains := v_before.cimd_allowed_domains;
  ELSE
    SELECT COALESCE(array_agg(DISTINCT lower(btrim(d)) ORDER BY lower(btrim(d))), ARRAY[]::TEXT[])
      INTO v_domains
      FROM unnest(p_cimd_allowed_domains) AS d
     WHERE btrim(d) <> '';
    FOREACH v_dom IN ARRAY v_domains LOOP
      IF octet_length(v_dom) > 255
         OR v_dom ~ '[[:cntrl:][:space:]/\\?#@]'
         OR v_dom = '*' THEN
        RAISE EXCEPTION 'invalid CIMD domain pattern'
          USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"cimdAllowedDomains"}';
      END IF;
    END LOOP;
  END IF;

  SELECT COALESCE(array_agg(DISTINCT user_id), ARRAY[]::BIGINT[]), count(*)::int
    INTO v_affected_users, v_cancelled
    FROM public.agent_pending_actions
   WHERE status = 'pending'
     AND NOT (required_scope = ANY(v_scopes));

  UPDATE public.agent_org_policies
     SET max_scopes = v_scopes,
         allowed_client_ids = v_clients,
         cimd_enabled = COALESCE(p_cimd_enabled, FALSE),
         cimd_allowed_domains = v_domains,
         grant_default_ttl_seconds = v_g_def,
         grant_max_ttl_seconds = v_g_max,
         grant_idle_ttl_seconds = v_g_idle,
         pending_action_default_ttl_seconds = v_pa_def,
         pending_action_max_ttl_seconds = v_pa_max,
         audit_retention_days = v_ret_days,
         updated_at = now(),
         updated_by = p_actor
   WHERE id = 1
   RETURNING * INTO STRICT v_after;

  -- Clamp remaining active grant TTLs and open pending action TTLs if caps narrowed.
  IF v_g_max < v_before.grant_max_ttl_seconds THEN
    UPDATE public.agent_grants
       SET expires_at = LEAST(expires_at, now() + make_interval(secs => v_g_max))
     WHERE revoked_at IS NULL
       AND expires_at > now() + make_interval(secs => v_g_max);
  END IF;
  IF v_pa_max < v_before.pending_action_max_ttl_seconds THEN
    UPDATE public.agent_pending_actions
       SET expires_at = LEAST(expires_at, now() + make_interval(secs => v_pa_max))
     WHERE status = 'pending'
       AND expires_at > now() + make_interval(secs => v_pa_max);
  END IF;

  IF v_cancelled > 0 AND cardinality(v_affected_users) > 0 THEN
    FOR v_mb IN
      SELECT DISTINCT m.id
        FROM public.mailboxes m
       WHERE m.user_id = ANY(v_affected_users)
         AND m.is_primary = TRUE
    LOOP
      PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || v_mb || ':0:AgentPending');
    END LOOP;
  END IF;

  PERFORM public.audit_write(
    p_actor,
    'agent_org_policy.update',
    'agent_org_policy',
    1,
    to_jsonb(v_before),
    to_jsonb(v_after),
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
    'admin_portal',
    'admin',
    'admin.policy.update',
    'agent_org_policy',
    ARRAY['1'],
    'ok',
    jsonb_build_object(
      'max_scopes', v_after.max_scopes,
      'cimd_enabled', v_after.cimd_enabled,
      'grant_max_ttl_seconds', v_after.grant_max_ttl_seconds,
      'pending_action_max_ttl_seconds', v_after.pending_action_max_ttl_seconds,
      'audit_retention_days', v_after.audit_retention_days,
      'cancelled_pending_actions', v_cancelled
    ),
    p_ip
  );

  RETURN jsonb_build_object(
    'policy', jsonb_build_object(
      'maxScopes', to_jsonb(v_after.max_scopes),
      'allowedClientIds', to_jsonb(v_after.allowed_client_ids),
      'cimdEnabled', v_after.cimd_enabled,
      'cimdAllowedDomains', to_jsonb(v_after.cimd_allowed_domains),
      'grantDefaultTtlSeconds', v_after.grant_default_ttl_seconds,
      'grantMaxTtlSeconds', v_after.grant_max_ttl_seconds,
      'grantIdleTtlSeconds', v_after.grant_idle_ttl_seconds,
      'pendingActionDefaultTtlSeconds', v_after.pending_action_default_ttl_seconds,
      'pendingActionMaxTtlSeconds', v_after.pending_action_max_ttl_seconds,
      'auditRetentionDays', v_after.audit_retention_days,
      'updatedAt', to_char(v_after.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'updatedBy', v_after.updated_by
    ),
    'cancelledPendingActions', v_cancelled
  );
END;
$$;
