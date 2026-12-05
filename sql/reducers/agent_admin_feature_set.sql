-- Org-wide admin toggle for `feature.agent_access` (#727, #762, ARCH-039).
-- Delegates toggle mutation, mandatory core audit, atomic PendingAgentAction
-- cancellation, and SyncWakeupHub AgentPending wakeup bells to
-- `feature_toggle_set` + worker-owned `trg_agent_access_toggle_off_cancel()`.
-- audit: EXEMPT delegates toggle write and mandatory core audit to feature_toggle_set
CREATE OR REPLACE FUNCTION agent_admin_feature_set(
  p_actor BIGINT,
  p_enabled BOOLEAN,
  p_reason TEXT DEFAULT NULL,
  p_ip INET DEFAULT NULL
) RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_enabled BOOLEAN := COALESCE(p_enabled, FALSE);
  v_reason TEXT := COALESCE(NULLIF(btrim(p_reason), ''), 'admin_agent_access_toggle');
  v_cancelled INT := 0;
BEGIN
  IF p_actor IS NULL OR p_actor <= 0
     OR NOT public.admin_org_wide_grant(p_actor, ARRAY['system.config']) THEN
    RAISE EXCEPTION 'organization-wide system.config grant required'
      USING ERRCODE = 'BZ330', HINT = '{"type":"forbidden"}';
  END IF;

  PERFORM set_config('app.agent_toggle_off_cancelled', '0', TRUE);

  PERFORM public.feature_toggle_set(
    'feature.agent_access',
    v_enabled,
    p_actor,
    p_ip,
    left(v_reason, 1024)
  );

  IF NOT v_enabled THEN
    v_cancelled := COALESCE(
      NULLIF(current_setting('app.agent_toggle_off_cancelled', TRUE), '')::INT,
      0
    );
  END IF;
  PERFORM set_config('app.agent_toggle_off_cancelled', '0', TRUE);

  RETURN jsonb_build_object(
    'featureEnabled', v_enabled,
    'cancelledPendingActions', v_cancelled
  );
END;
$$;
