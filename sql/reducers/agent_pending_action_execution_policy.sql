CREATE OR REPLACE FUNCTION public.agent_pending_action_execution_policy(
  p_user_id bigint, p_action_id uuid, p_context jsonb
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
  v_actor bigint := NULLIF(current_setting('app.current_user_id', true), '')::bigint;
  v_grant_guc text := NULLIF(current_setting('app.current_agent_grant_id', true), '');
  v_grant_id uuid;
  v_device_id bigint;
  v_device_hash text := p_context->>'device_hash';
  v_session_hash text := p_context->>'session_device_hash';
  v_registry text;
  v_ca boolean;
  v_lockdown boolean;
  v_trust boolean;
  v_risk_enabled boolean;
  v_risk text := 'none';
  v_signals jsonb;
  v_jit boolean;
  v_enabled boolean;
  v_session_revoked boolean := false;
  v_bound boolean := false;
  v_state text := '';
  v_tier text := 'unknown';
  v_geo text := 'low';
  v_now timestamptz;
  v_minute bigint := 0;
  v_break_glass jsonb := '[]';
  v_groups bigint[] := '{}';
  v_roles bigint[] := '{}';
  v_terms bigint[] := '{}';
  v_policies jsonb := '[]';
  v_locations jsonb := '[]';
  v_strengths jsonb := '[]';
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'Agent approval requires READ COMMITTED' USING ERRCODE = '25001';
  END IF;
  IF p_user_id IS NULL OR p_user_id <= 0
     OR (p_user_id IS DISTINCT FROM v_actor AND (v_actor IS NOT NULL OR NOT public.rls_caller_is_privileged()))
     OR jsonb_typeof(p_context) IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
  END IF;

  SELECT agent_grant_id INTO v_grant_id
    FROM public.agent_pending_actions
   WHERE id = p_action_id AND user_id = p_user_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Agent action not found' USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
  END IF;
  IF (v_grant_guc IS NOT NULL AND v_grant_guc <> v_grant_id::text)
     OR p_context->>'grant_id' IS DISTINCT FROM v_grant_id::text
     OR p_context - ARRAY['grant_id','device_id','device_hash','session_device_hash','country'] <> '{}'
     OR jsonb_typeof(p_context->'device_hash') IS DISTINCT FROM 'string'
     OR jsonb_typeof(p_context->'session_device_hash') IS DISTINCT FROM 'string'
     OR jsonb_typeof(p_context->'country') IS DISTINCT FROM 'string'
     OR v_device_hash !~ '^([0-9a-f]{64})?$'
     OR v_session_hash !~ '^([0-9a-f]{64})?$'
     OR p_context->>'country' !~ '^([A-Za-z]{2})?$'
     OR (p_context->'device_id' <> 'null'::jsonb AND
         (jsonb_typeof(p_context->'device_id') <> 'number'
          OR p_context->>'device_id' !~ '^[1-9][0-9]*$'
          OR NOT pg_input_is_valid(p_context->>'device_id', 'bigint')))
     OR NOT (p_context ? 'device_id') THEN
    RAISE EXCEPTION 'Invalid approval context' USING ERRCODE = '42501';
  END IF;
  v_device_id := (p_context->>'device_id')::bigint;

  -- CA reachability and feature registry writers take these keys exclusively
  -- before touching rows. A table SHARE on their trigger tables would invert that order.
  PERFORM pg_advisory_xact_lock_shared(831755170172::bigint);
  PERFORM pg_advisory_xact_lock_shared(783104532, 183);
  SELECT mode || ':' || registry_digest INTO STRICT v_registry
    FROM public.feature_toggle_registry_state WHERE singleton FOR SHARE;
  SELECT EXISTS (SELECT FROM public.feature_toggles WHERE key = 'feature.conditional_access' AND enabled),
         EXISTS (SELECT FROM public.feature_toggles WHERE key = 'feature.device_lockdown' AND enabled),
         EXISTS (SELECT FROM public.feature_toggles WHERE key = 'feature.device_trust_enforcement' AND enabled),
         EXISTS (SELECT FROM public.feature_toggles WHERE key = 'feature.user_risk' AND enabled),
         EXISTS (SELECT FROM public.feature_toggles WHERE key = 'rbac.jit' AND enabled),
         EXISTS (SELECT FROM public.feature_toggles WHERE key = 'feature.agent_access' AND enabled)
    INTO v_ca, v_lockdown, v_trust, v_risk_enabled, v_jit, v_enabled;
  IF NOT v_enabled THEN
    RAISE EXCEPTION 'Agent access is disabled'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;
  IF v_ca THEN
    LOCK TABLE public.conditional_access_policies, public.named_locations,
               public.auth_strengths, public.geo_country_tiers, public.terms_of_use IN SHARE MODE;
  END IF;

  -- Policy tightening locks the singleton before grants. Revocation and
  -- staging lock the grant before touching the action or taking user FK locks.
  PERFORM 1 FROM public.agent_org_policies WHERE id = 1 FOR SHARE;
  PERFORM 1 FROM public.agent_grants WHERE user_id = p_user_id AND id = v_grant_id FOR SHARE;
  PERFORM 1 FROM public.agent_pending_actions
   WHERE id = p_action_id AND user_id = p_user_id AND agent_grant_id = v_grant_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Agent action not found' USING ERRCODE = 'BZ332', HINT = '{"type":"not_found"}';
  END IF;
  IF v_ca OR (v_trust AND v_session_hash <> '') THEN
    -- Exclude new actor-owned FK children, including previously absent trust facts.
    SELECT enabled INTO v_enabled FROM public.users WHERE id = p_user_id FOR UPDATE;
  ELSE
    SELECT enabled INTO v_enabled FROM public.users WHERE id = p_user_id FOR SHARE;
  END IF;
  IF v_enabled IS DISTINCT FROM true OR public.is_guest_account(p_user_id) THEN
    RAISE EXCEPTION 'User cannot approve agent actions'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  IF v_device_id IS NOT NULL THEN
    SELECT revoked_at IS NULL AND enroll_state <> 'revoked', enroll_state
      INTO v_bound, v_state FROM public.devices
     WHERE user_id = p_user_id AND id = v_device_id FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Forbidden' USING ERRCODE = '42501';
    END IF;
  END IF;

  IF v_ca THEN
    IF v_risk_enabled THEN
      SELECT level, signals INTO v_risk, v_signals
        FROM public.user_risk WHERE user_id = p_user_id FOR SHARE;
      IF NOT FOUND THEN
        v_risk := 'none';
      ELSIF v_risk <> 'none' AND (CASE
        WHEN jsonb_typeof(v_signals) = 'array' THEN EXISTS (
          SELECT FROM jsonb_array_elements(v_signals) AS signal(value)
           WHERE jsonb_typeof(value) <> 'string')
        ELSE true END) THEN
        RAISE EXCEPTION 'Invalid user risk evidence' USING ERRCODE = '42501';
      END IF;
    END IF;
    PERFORM 1 FROM public.terms_of_use_acceptance WHERE user_id = p_user_id ORDER BY tou_id, version FOR SHARE;
    IF v_device_hash <> '' THEN
      PERFORM 1 FROM public.managed_devices WHERE user_id = p_user_id ORDER BY device_hash FOR SHARE;
      PERFORM 1 FROM public.device_registry WHERE user_id = p_user_id ORDER BY id FOR SHARE;
    END IF;
  END IF;

  IF v_trust AND v_session_hash <> '' THEN
    -- The worker checks its global denylist at admission. Only this actor's
    -- current device state belongs in the application transaction.
    PERFORM 1 FROM public.user_devices
     WHERE user_id = p_user_id ORDER BY id FOR SHARE;
    SELECT EXISTS (
      SELECT FROM public.user_devices
       WHERE user_id = p_user_id AND fingerprint_hash = decode(v_session_hash, 'hex')
         AND (wipe_requested OR offline_approval = 'revoked')
    ) INTO v_session_revoked;
  END IF;

  IF v_ca THEN
    v_now := clock_timestamp();
    SELECT value INTO STRICT v_break_glass FROM public.system_config WHERE key = 'ca_break_glass_user_ids';
    IF jsonb_typeof(v_break_glass) IS DISTINCT FROM 'array' OR EXISTS (
      SELECT FROM jsonb_array_elements(v_break_glass) AS item(id)
       WHERE jsonb_typeof(id) <> 'number' OR id::text !~ '^[1-9][0-9]*$'
          OR NOT pg_input_is_valid(id::text, 'bigint')
    ) THEN
      RAISE EXCEPTION 'Invalid conditional access emergency accounts' USING ERRCODE = '42501';
    END IF;
    v_groups := ARRAY(SELECT group_id FROM public.user_group_members WHERE user_id = p_user_id ORDER BY group_id);
    v_roles := ARRAY(SELECT role_group_id FROM public.admin_role_assignments
                      WHERE user_id = p_user_id AND (expires_at IS NULL OR expires_at > v_now)
                        AND (NOT v_jit OR NOT eligible OR activated_until > v_now)
                      ORDER BY role_group_id);
    v_terms := ARRAY(SELECT t.id FROM public.terms_of_use t WHERE t.enabled
                       AND NOT EXISTS (SELECT FROM public.terms_of_use_acceptance a
                                        WHERE a.user_id = p_user_id AND a.tou_id = t.id AND a.version = t.version)
                     ORDER BY t.id);
    IF v_device_hash <> '' THEN
      IF EXISTS (SELECT FROM public.managed_devices WHERE user_id = p_user_id
                  AND device_hash = v_device_hash AND compliance_status = 'compliant') THEN
        v_tier := 'managed';
      ELSIF EXISTS (SELECT FROM public.device_registry WHERE user_id = p_user_id
                     AND device_hash = v_device_hash AND auth_count >= 3
                     AND last_seen > v_now - interval '90 days') THEN
        v_tier := 'known';
      END IF;
    END IF;
    SELECT COALESCE((SELECT tier FROM public.geo_country_tiers WHERE country_code = upper((p_context->>'country') COLLATE "C")), 'low')
      INTO v_geo;

    SELECT COALESCE(jsonb_agg(to_jsonb(p) ORDER BY p.priority, p.id), '[]'),
           CASE WHEN bool_or(p.conditions ? 'time_of_day')
                THEN floor(extract(epoch FROM v_now) / 60)::bigint ELSE 0 END
      INTO v_policies, v_minute
      FROM (
        SELECT id, priority, name, state, scope_type, scope_target, conditions, actions,
               ARRAY(SELECT x FROM jsonb_array_elements(exclude_users) x WHERE x = to_jsonb(p_user_id)) AS exclude_users,
               ARRAY(SELECT x FROM jsonb_array_elements(exclude_groups) x WHERE to_jsonb(v_groups) @> x ORDER BY x) AS exclude_groups
          FROM public.conditional_access_policies
         WHERE state IN ('on', 'report_only') AND deleted_at IS NULL
           AND (scope_type = 'global' OR
                (scope_target ~ '^[+]?[0-9]+$' AND CASE scope_type
                   WHEN 'user' THEN ltrim(scope_target, '+0') = p_user_id::text
                   WHEN 'group' THEN ltrim(scope_target, '+0') = ANY(v_groups::text[])
                   WHEN 'role' THEN ltrim(scope_target, '+0') = ANY(v_roles::text[])
                   ELSE false END))
      ) p;
    SELECT COALESCE(jsonb_agg(to_jsonb(l) ORDER BY l.id), '[]') INTO v_locations
      FROM (SELECT id, ip_ranges, countries, is_trusted FROM public.named_locations WHERE deleted_at IS NULL) l;
    SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.id), '[]') INTO v_strengths
      FROM (SELECT id, requirement, min_acr FROM public.auth_strengths) s;
  END IF;

  RETURN jsonb_build_object(
    'actor_id', p_user_id, 'action_id', p_action_id, 'grant_id', v_grant_id,
    'transaction_id', pg_current_xact_id()::text, 'registry', v_registry,
    'context_hash', encode(sha256(convert_to(p_context::text, 'UTF8')), 'hex'),
    'conditional_access', v_ca, 'device_lockdown', v_lockdown, 'device_trust_enforcement', v_trust,
    'session_revoked', v_session_revoked, 'device_bound', v_bound, 'enroll_state', v_state,
    'trust_tier', v_tier, 'geo_tier', v_geo, 'minute', v_minute,
    'user_risk_enabled', v_ca AND v_risk_enabled, 'risk_level', v_risk,
    'break_glass_active', jsonb_array_length(v_break_glass) > 0,
    'break_glass_actor', v_break_glass @> jsonb_build_array(p_user_id),
    'groups', v_groups, 'roles', v_roles, 'unmet_terms', v_terms,
    'policies', v_policies, 'locations', v_locations, 'strengths', v_strengths
  );
END;
$$;

ALTER FUNCTION public.agent_pending_action_execution_policy(bigint,uuid,jsonb) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.agent_pending_action_execution_policy(bigint,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.agent_pending_action_execution_policy(bigint,uuid,jsonb) TO setjoin_app, setjoin_worker, setjoin_owner;
