-- Read-only org governance overview for Admin Portal -> Agent Access (#727).
CREATE OR REPLACE FUNCTION agent_admin_overview_get()
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN;
  v_policy public.agent_org_policies%ROWTYPE;
  v_audit_policy public.audit_policy%ROWTYPE;
  v_clients JSONB;
BEGIN
  SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)
    INTO v_enabled;
  SELECT * INTO STRICT v_policy FROM public.agent_org_policies WHERE id = 1;
  SELECT * INTO STRICT v_audit_policy FROM public.audit_policy WHERE id = 1;

  SELECT COALESCE(jsonb_agg(
    jsonb_build_object(
      'clientId', c.client_id,
      'clientName', c.client_name,
      'sourceKind', c.source_kind,
      'redirectUris', to_jsonb(c.redirect_uris),
      'allowedScopes', to_jsonb(c.allowed_scopes),
      'fetchedAt', to_char(c.fetched_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'expiresAt', to_char(c.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'revokedAt', to_char(c.revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'createdAt', to_char(c.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'updatedAt', to_char(c.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    )
    ORDER BY (c.revoked_at IS NOT NULL) ASC, c.source_kind ASC, c.client_id ASC
  ), '[]'::jsonb)
    INTO v_clients
    FROM public.agent_oauth_clients c;

  RETURN jsonb_build_object(
    'featureEnabled', v_enabled,
    'policy', jsonb_build_object(
      'maxScopes', to_jsonb(v_policy.max_scopes),
      'allowedClientIds', to_jsonb(v_policy.allowed_client_ids),
      'cimdEnabled', v_policy.cimd_enabled,
      'cimdAllowedDomains', to_jsonb(v_policy.cimd_allowed_domains),
      'grantDefaultTtlSeconds', v_policy.grant_default_ttl_seconds,
      'grantMaxTtlSeconds', v_policy.grant_max_ttl_seconds,
      'grantIdleTtlSeconds', v_policy.grant_idle_ttl_seconds,
      'pendingActionDefaultTtlSeconds', v_policy.pending_action_default_ttl_seconds,
      'pendingActionMaxTtlSeconds', v_policy.pending_action_max_ttl_seconds,
      'auditRetentionDays', v_policy.audit_retention_days,
      'updatedAt', to_char(v_policy.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
      'updatedBy', v_policy.updated_by
    ),
    'clients', v_clients,
    'auditPolicy', jsonb_build_object(
      'level', v_audit_policy.level,
      'reasonRequiredAreas', to_jsonb(v_audit_policy.reason_required_areas),
      'agentAuditRetentionDays', v_policy.audit_retention_days
    )
  );
END;
$$;
