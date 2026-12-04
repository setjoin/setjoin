-- Org-wide admin toggle for `feature.agent_access` (#727, ARCH-039).
-- Delegates toggle mutation and mandatory core audit to `feature_toggle_set`,
-- relies on `agent_pending_toggle_off_cancel` trigger to cancel open pending
-- actions when disabled, and emits `SyncWakeupHub` bell hints for affected users.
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
  v_pre_pending BIGINT[] := ARRAY[]::BIGINT[];
  v_cancelled INT := 0;
  v_mb BIGINT;
BEGIN
  IF p_actor IS NULL OR p_actor <= 0
     OR NOT public.admin_org_wide_grant(p_actor, ARRAY['system.config']) THEN
    RAISE EXCEPTION 'organization-wide system.config grant required'
      USING ERRCODE = 'BZ330', HINT = '{"type":"forbidden"}';
  END IF;

  IF NOT v_enabled THEN
    SELECT COALESCE(array_agg(DISTINCT user_id), ARRAY[]::BIGINT[])
      INTO v_pre_pending
      FROM public.agent_pending_actions
     WHERE status = 'pending';
    v_cancelled := COALESCE((
      SELECT count(*)::int FROM public.agent_pending_actions WHERE status = 'pending'
    ), 0);
  END IF;

  PERFORM public.feature_toggle_set(
    'feature.agent_access',
    v_enabled,
    p_actor,
    p_ip,
    left(v_reason, 1024)
  );

  IF NOT v_enabled AND cardinality(v_pre_pending) > 0 THEN
    FOR v_mb IN
      SELECT DISTINCT m.id
        FROM public.mailboxes m
       WHERE m.user_id = ANY(v_pre_pending)
         AND m.is_primary = TRUE
    LOOP
      PERFORM public.emit_wakeup_bell('sync', 'mailbox:' || v_mb || ':0:AgentPending');
    END LOOP;
  END IF;

  RETURN jsonb_build_object(
    'featureEnabled', v_enabled,
    'cancelledPendingActions', v_cancelled
  );
END;
$$;
