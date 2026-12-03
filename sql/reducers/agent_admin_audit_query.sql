-- Read-only org-wide agent_audit_log query & export within admin_can_reach_perm
-- reach and audit_policy retention posture (#727, ARCH-039). Executed inside
-- AdminSensitiveRead BEGIN READ ONLY after Tx 1 writes a core audit event.
CREATE OR REPLACE FUNCTION agent_admin_audit_query(
  p_actor BIGINT,
  p_perms TEXT[],
  p_user_id BIGINT DEFAULT NULL,
  p_grant_id UUID DEFAULT NULL,
  p_client_id TEXT DEFAULT NULL,
  p_tool TEXT DEFAULT NULL,
  p_outcome TEXT DEFAULT NULL,
  p_from TIMESTAMPTZ DEFAULT NULL,
  p_to TIMESTAMPTZ DEFAULT NULL,
  p_query TEXT DEFAULT NULL,
  p_limit INTEGER DEFAULT 50,
  p_offset INTEGER DEFAULT 0
) RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
AS $$
DECLARE
  v_client_id TEXT := NULLIF(btrim(COALESCE(p_client_id, '')), '');
  v_tool TEXT := NULLIF(lower(btrim(COALESCE(p_tool, ''))), '');
  v_outcome TEXT := NULLIF(lower(btrim(COALESCE(p_outcome, ''))), '');
  v_q TEXT := NULLIF(lower(btrim(COALESCE(p_query, ''))), '');
  v_limit INT := GREATEST(1, LEAST(COALESCE(p_limit, 50), 5000));
  v_offset INT := GREATEST(0, COALESCE(p_offset, 0));
  v_grant_uid BIGINT;
  v_policy public.agent_org_policies%ROWTYPE;
  v_audit_policy public.audit_policy%ROWTYPE;
  v_total BIGINT := 0;
  v_rows JSONB := '[]'::jsonb;
BEGIN
  IF p_actor IS NULL OR p_actor <= 0 OR p_perms IS NULL OR cardinality(p_perms) = 0 THEN
    RAISE EXCEPTION 'admin authority required'
      USING ERRCODE = 'BZ330', HINT = '{"type":"forbidden"}';
  END IF;

  IF p_user_id IS NOT NULL AND NOT public.admin_can_reach_perm(p_actor, p_user_id, p_perms) THEN
    RAISE EXCEPTION 'target user is outside admin reach'
      USING ERRCODE = 'BZ330', HINT = '{"type":"out_of_scope"}';
  END IF;

  IF p_grant_id IS NOT NULL THEN
    SELECT user_id INTO v_grant_uid FROM public.agent_grants WHERE id = p_grant_id;
    IF FOUND AND NOT public.admin_can_reach_perm(p_actor, v_grant_uid, p_perms) THEN
      RAISE EXCEPTION 'target grant is outside admin reach'
        USING ERRCODE = 'BZ330', HINT = '{"type":"out_of_scope"}';
    END IF;
  END IF;

  IF v_outcome IS NOT NULL AND v_outcome NOT IN ('ok', 'denied', 'confirmation_required', 'error') THEN
    RAISE EXCEPTION 'invalid audit outcome filter'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"outcome"}';
  END IF;

  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;
  SELECT * INTO STRICT v_audit_policy FROM public.audit_policy WHERE id = 1;

  SELECT count(*)::bigint
    INTO v_total
    FROM public.agent_audit_log l
    LEFT JOIN public.users u ON u.id = l.user_id
   WHERE public.admin_can_reach_perm(p_actor, l.user_id, p_perms)
     AND (v_policy.audit_retention_days <= 0
          OR l.occurred_at >= now() - make_interval(days => v_policy.audit_retention_days))
     AND (p_user_id IS NULL OR l.user_id = p_user_id)
     AND (p_grant_id IS NULL OR l.agent_grant_id = p_grant_id)
     AND (v_client_id IS NULL OR l.client_id = v_client_id)
     AND (v_tool IS NULL OR strpos(lower(l.tool_or_action), v_tool) > 0)
     AND (v_outcome IS NULL OR l.outcome = v_outcome)
     AND (p_from IS NULL OR l.occurred_at >= p_from)
     AND (p_to IS NULL OR l.occurred_at <= p_to)
     AND (
       v_q IS NULL
       OR strpos(lower(COALESCE(u.email, '')), v_q) > 0
       OR strpos(lower(l.client_id), v_q) > 0
       OR strpos(lower(l.tool_or_action), v_q) > 0
       OR strpos(lower(COALESCE(l.target_type, '')), v_q) > 0
     );

  SELECT COALESCE(jsonb_agg(sub.row_obj ORDER BY sub.occurred_at DESC, sub.id DESC), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT l.occurred_at,
             l.id,
             jsonb_build_object(
               'id', l.id,
               'occurredAt', to_char(l.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
               'userId', l.user_id,
               'userEmail', COALESCE(u.email, ''),
               'agentGrantId', l.agent_grant_id::TEXT,
               'clientId', l.client_id,
               'surface', l.surface,
               'toolOrAction', l.tool_or_action,
               'targetType', l.target_type,
               'targetIds', to_jsonb(l.target_ids),
               'outcome', l.outcome,
               'confirmationId', l.confirmation_id::TEXT,
               'metadata', COALESCE(l.metadata, '{}'::jsonb)
             ) AS row_obj
        FROM public.agent_audit_log l
        LEFT JOIN public.users u ON u.id = l.user_id
       WHERE public.admin_can_reach_perm(p_actor, l.user_id, p_perms)
         AND (v_policy.audit_retention_days <= 0
              OR l.occurred_at >= now() - make_interval(days => v_policy.audit_retention_days))
         AND (p_user_id IS NULL OR l.user_id = p_user_id)
         AND (p_grant_id IS NULL OR l.agent_grant_id = p_grant_id)
         AND (v_client_id IS NULL OR l.client_id = v_client_id)
         AND (v_tool IS NULL OR strpos(lower(l.tool_or_action), v_tool) > 0)
         AND (v_outcome IS NULL OR l.outcome = v_outcome)
         AND (p_from IS NULL OR l.occurred_at >= p_from)
         AND (p_to IS NULL OR l.occurred_at <= p_to)
         AND (
           v_q IS NULL
           OR strpos(lower(COALESCE(u.email, '')), v_q) > 0
           OR strpos(lower(l.client_id), v_q) > 0
           OR strpos(lower(l.tool_or_action), v_q) > 0
           OR strpos(lower(COALESCE(l.target_type, '')), v_q) > 0
         )
       ORDER BY l.occurred_at DESC, l.id DESC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'entries', v_rows,
    'total', v_total,
    'hasMore', (v_offset + jsonb_array_length(v_rows)) < v_total,
    'auditPolicy', jsonb_build_object(
      'level', v_audit_policy.level,
      'reasonRequiredAreas', to_jsonb(v_audit_policy.reason_required_areas),
      'agentAuditRetentionDays', v_policy.audit_retention_days
    )
  );
END;
$$;
