-- Record a metadata-only agent_audit_log row under user_scoped FORCE RLS
-- and touch agent_grants.last_used_at in the same transaction on agent surface calls.
-- audit: EXEMPT metadata-only agent_audit_log append sink under user_scoped FORCE RLS (#719)
CREATE OR REPLACE FUNCTION agent_audit_record(
  p_user_id BIGINT,
  p_grant_id UUID,
  p_client_id TEXT,
  p_surface TEXT,
  p_tool_or_action TEXT,
  p_target_type TEXT,
  p_target_ids TEXT[],
  p_outcome TEXT,
  p_confirmation_id UUID,
  p_metadata JSONB,
  p_ip INET
) RETURNS BIGINT
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_id BIGINT;
BEGIN
  IF p_user_id IS NULL OR p_user_id <= 0 THEN
    RAISE EXCEPTION 'agent access unavailable'
      USING ERRCODE = 'BZ330', HINT = '{"type":"agent_access_disabled"}';
  END IF;

  INSERT INTO public.agent_audit_log (
    user_id, agent_grant_id, client_id, surface, tool_or_action,
    target_type, target_ids, outcome, confirmation_id, metadata, client_ip
  )
  VALUES (
    p_user_id,
    p_grant_id,
    COALESCE(p_client_id, ''),
    COALESCE(p_surface, 'agent'),
    p_tool_or_action,
    p_target_type,
    COALESCE(p_target_ids, '{}'::TEXT[]),
    p_outcome,
    p_confirmation_id,
    COALESCE(p_metadata, '{}'::JSONB),
    p_ip
  )
  RETURNING id INTO v_id;

  IF p_grant_id IS NOT NULL AND COALESCE(p_surface, 'agent') = 'agent' THEN
    UPDATE public.agent_grants
       SET last_used_at = now()
     WHERE id = p_grant_id
       AND user_id = p_user_id
       AND revoked_at IS NULL;
  END IF;

  RETURN v_id;
END;
$$;
