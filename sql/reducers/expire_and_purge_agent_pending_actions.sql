-- ── 5. ScheduleRunner sweep: expire stale pending & purge >30d rows ──────────
CREATE OR REPLACE FUNCTION expire_and_purge_agent_pending_actions()
RETURNS JSONB
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
AS $$
DECLARE
  v_expired INT := 0;
  v_purged INT := 0;
BEGIN
  PERFORM public.work_queue_require_worker();

  UPDATE public.agent_pending_actions
     SET status = 'expired',
         decided_at = COALESCE(decided_at, now())
   WHERE status = 'pending'
     AND expires_at <= now();
  GET DIAGNOSTICS v_expired = ROW_COUNT;

  IF v_expired > 0 THEN
    PERFORM public.app_notify(
      'agent_pending',
      jsonb_build_object('event', 'expired_sweep', 'count', v_expired)::text
    );
  END IF;

  -- Purge terminal/expired rows older than 30 days.
  -- agent_audit_log carries no FK to agent_pending_actions, so audit rows are retained.
  DELETE FROM public.agent_pending_actions
   WHERE status IN ('executed', 'rejected', 'expired', 'cancelled', 'failed')
     AND COALESCE(decided_at, expires_at) < now() - interval '30 days';
  GET DIAGNOSTICS v_purged = ROW_COUNT;

  RETURN jsonb_build_object(
    'expired', v_expired,
    'purged', v_purged
  );
END;
$$;

REVOKE ALL ON FUNCTION public.expire_and_purge_agent_pending_actions() FROM PUBLIC;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_app') THEN
    REVOKE ALL ON FUNCTION public.expire_and_purge_agent_pending_actions() FROM setjoin_app;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'setjoin_worker') THEN
    GRANT EXECUTE ON FUNCTION public.expire_and_purge_agent_pending_actions() TO setjoin_worker;
  END IF;
END $$;
