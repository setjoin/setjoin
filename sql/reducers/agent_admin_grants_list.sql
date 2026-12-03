-- Read-only admin inspection of user AgentGrants within admin_can_reach_perm
-- reach (#727, ARCH-039). Executed inside AdminSensitiveRead BEGIN READ ONLY.
CREATE OR REPLACE FUNCTION agent_admin_grants_list(
  p_actor BIGINT,
  p_perms TEXT[],
  p_query TEXT DEFAULT NULL,
  p_status TEXT DEFAULT NULL,
  p_user_id BIGINT DEFAULT NULL,
  p_limit INTEGER DEFAULT 50,
  p_offset INTEGER DEFAULT 0
) RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
AS $$
DECLARE
  v_q TEXT := NULLIF(lower(btrim(COALESCE(p_query, ''))), '');
  v_status TEXT := COALESCE(NULLIF(lower(btrim(p_status)), ''), 'active');
  v_limit INT := GREATEST(1, LEAST(COALESCE(p_limit, 50), 200));
  v_offset INT := GREATEST(0, COALESCE(p_offset, 0));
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

  IF v_status NOT IN ('active', 'revoked', 'expired', 'all') THEN
    RAISE EXCEPTION 'invalid grant status filter'
      USING ERRCODE = 'BZ331', HINT = '{"type":"agent_invalid_arguments","field":"status"}';
  END IF;

  SELECT count(*)::bigint
    INTO v_total
    FROM public.agent_grants ag
    JOIN public.users u ON u.id = ag.user_id
   WHERE public.admin_can_reach_perm(p_actor, ag.user_id, p_perms)
     AND (p_user_id IS NULL OR ag.user_id = p_user_id)
     AND (
       v_status = 'all'
       OR (v_status = 'active' AND ag.revoked_at IS NULL AND ag.expires_at > now())
       OR (v_status = 'revoked' AND ag.revoked_at IS NOT NULL)
       OR (v_status = 'expired' AND ag.revoked_at IS NULL AND ag.expires_at <= now())
     )
     AND (
       v_q IS NULL
       OR strpos(lower(u.email), v_q) > 0
       OR strpos(lower(COALESCE(u.display_name, '')), v_q) > 0
       OR strpos(lower(ag.name), v_q) > 0
       OR strpos(lower(ag.client_id), v_q) > 0
     );

  SELECT COALESCE(jsonb_agg(sub.row_obj ORDER BY sub.created_at DESC, sub.id DESC), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT ag.created_at,
             ag.id,
             jsonb_build_object(
               'id', ag.id::TEXT,
               'userId', ag.user_id,
               'userEmail', u.email,
               'userDisplayName', COALESCE(NULLIF(btrim(u.display_name), ''), u.email),
               'name', ag.name,
               'clientId', ag.client_id,
               'tokenKind', ag.token_kind,
               'tokenPrefix', ag.token_prefix,
               'scopes', to_jsonb(ag.scopes),
               'allowDelegatedMailboxes', ag.allow_delegated_mailboxes,
               'pendingActionCount', (
                 SELECT count(*)::int
                   FROM public.agent_pending_actions apa
                  WHERE apa.agent_grant_id = ag.id
                    AND apa.status = 'pending'
                    AND apa.expires_at > now()
               ),
               'createdAt', to_char(ag.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
               'lastUsedAt', to_char(ag.last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
               'expiresAt', to_char(ag.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
               'revokedAt', to_char(ag.revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
               'revokedReason', ag.revoked_reason
             ) AS row_obj
        FROM public.agent_grants ag
        JOIN public.users u ON u.id = ag.user_id
       WHERE public.admin_can_reach_perm(p_actor, ag.user_id, p_perms)
         AND (p_user_id IS NULL OR ag.user_id = p_user_id)
         AND (
           v_status = 'all'
           OR (v_status = 'active' AND ag.revoked_at IS NULL AND ag.expires_at > now())
           OR (v_status = 'revoked' AND ag.revoked_at IS NOT NULL)
           OR (v_status = 'expired' AND ag.revoked_at IS NULL AND ag.expires_at <= now())
         )
         AND (
           v_q IS NULL
           OR strpos(lower(u.email), v_q) > 0
           OR strpos(lower(COALESCE(u.display_name, '')), v_q) > 0
           OR strpos(lower(ag.name), v_q) > 0
           OR strpos(lower(ag.client_id), v_q) > 0
         )
       ORDER BY ag.created_at DESC, ag.id DESC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'grants', v_rows,
    'total', v_total,
    'hasMore', (v_offset + jsonb_array_length(v_rows)) < v_total
  );
END;
$$;
