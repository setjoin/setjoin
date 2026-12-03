-- ═════════════════════════════════════════════════════════════════════════════
-- V309__agent_pending_actions.sql — PendingAgentAction confirmation queue
-- (Issue #724, ARCH-039).
--
--   1. Creates `agent_pending_actions` (user_scoped, ENABLE + FORCE RLS on
--      `app.current_user_id`), storing immutable canonical `payload JSONB`
--      snapshots, `payload_sha256`, human preview `summary`, and lifecycle
--      status (`pending`, `executing`, `executed`, `rejected`, `expired`,
--      `cancelled`, `failed`, `awaiting_org_approval`).
--   2. Adds worker-owned trigger `agent_pending_toggle_off_cancel` on
--      `public.feature_toggles` so disabling `feature.agent_access`
--      immediately cancels all open `pending` actions regardless of whether
--      the update comes from `feature_toggle_set()` or direct SQL.
-- ═════════════════════════════════════════════════════════════════════════════

CREATE TABLE public.agent_pending_actions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id BIGINT NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
  agent_grant_id UUID NOT NULL REFERENCES public.agent_grants (id) ON DELETE CASCADE,
  client_id TEXT NOT NULL DEFAULT '',
  tool_name TEXT NOT NULL CHECK (octet_length(btrim(tool_name)) BETWEEN 1 AND 128),
  required_scope TEXT NOT NULL CHECK (
    required_scope IN ('mail:act', 'calendar:act', 'drive:act', 'chat:act')
  ),
  target_mailbox_id BIGINT REFERENCES public.mailboxes (id) ON DELETE SET NULL,
  payload JSONB NOT NULL,
  payload_sha256 TEXT NOT NULL CHECK (octet_length(payload_sha256) = 64),
  summary TEXT NOT NULL CHECK (octet_length(btrim(summary)) BETWEEN 1 AND 2048),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (
    status IN (
      'pending',
      'executing',
      'executed',
      'rejected',
      'expired',
      'cancelled',
      'failed',
      'awaiting_org_approval'
    )
  ),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  decided_at TIMESTAMPTZ,
  result_summary JSONB,
  error_detail TEXT
);

CREATE INDEX agent_pending_actions_user_status_idx
  ON public.agent_pending_actions USING btree (user_id, status, expires_at DESC);

CREATE INDEX agent_pending_actions_grant_status_idx
  ON public.agent_pending_actions USING btree (agent_grant_id, status);

CREATE INDEX agent_pending_actions_pending_exp_idx
  ON public.agent_pending_actions USING btree (expires_at)
  WHERE status = 'pending';

CREATE INDEX agent_pending_actions_purge_idx
  ON public.agent_pending_actions USING btree (COALESCE(decided_at, expires_at))
  WHERE status IN ('executed', 'rejected', 'expired', 'cancelled', 'failed');

ALTER TABLE public.agent_pending_actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.agent_pending_actions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS agent_pending_actions_app_all ON public.agent_pending_actions;
CREATE POLICY agent_pending_actions_app_all ON public.agent_pending_actions
  FOR ALL TO setjoin_app
  USING (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint)
  WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), '')::bigint);

REVOKE ALL ON public.agent_pending_actions FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.agent_pending_actions TO setjoin_app, setjoin_worker;

-- Worker-owned trigger to cancel open pending actions immediately when
-- `feature.agent_access` is toggled OFF.
CREATE OR REPLACE FUNCTION public.trg_agent_access_toggle_off_cancel()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_cancelled INT := 0;
BEGIN
  IF NEW.key = 'feature.agent_access' AND NOT NEW.enabled THEN
    UPDATE public.agent_pending_actions
       SET status = 'cancelled',
           decided_at = COALESCE(decided_at, now()),
           error_detail = COALESCE(error_detail, 'feature_disabled')
     WHERE status = 'pending';
    GET DIAGNOSTICS v_cancelled = ROW_COUNT;
    IF v_cancelled > 0 THEN
      PERFORM public.app_notify(
        'agent_pending',
        jsonb_build_object('event', 'feature_disabled', 'cancelled', v_cancelled)::text
      );
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
SELECT public.apply_worker_ownership('trg_agent_access_toggle_off_cancel()'::regprocedure);
REVOKE ALL ON FUNCTION public.trg_agent_access_toggle_off_cancel() FROM PUBLIC;

DROP TRIGGER IF EXISTS agent_pending_toggle_off_cancel ON public.feature_toggles;
CREATE TRIGGER agent_pending_toggle_off_cancel
  AFTER INSERT OR UPDATE OF enabled ON public.feature_toggles
  FOR EACH ROW
  WHEN (NEW.key = 'feature.agent_access' AND NOT NEW.enabled)
  EXECUTE FUNCTION public.trg_agent_access_toggle_off_cancel();

-- Worker-owned trigger to cancel open pending actions immediately when
-- org policy max_scopes ceiling is tightened.
CREATE OR REPLACE FUNCTION public.trg_agent_org_policy_tighten_cancel()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_cancelled INT := 0;
BEGIN
  UPDATE public.agent_pending_actions
     SET status = 'cancelled',
         decided_at = COALESCE(decided_at, now()),
         error_detail = COALESCE(error_detail, 'org_policy_tightened')
   WHERE status = 'pending'
     AND NOT (required_scope = ANY(NEW.max_scopes));
  GET DIAGNOSTICS v_cancelled = ROW_COUNT;
  IF v_cancelled > 0 THEN
    PERFORM public.app_notify(
      'agent_pending',
      jsonb_build_object('event', 'org_policy_tightened', 'cancelled', v_cancelled)::text
    );
  END IF;
  RETURN NEW;
END;
$$;
SELECT public.apply_worker_ownership('trg_agent_org_policy_tighten_cancel()'::regprocedure);
REVOKE ALL ON FUNCTION public.trg_agent_org_policy_tighten_cancel() FROM PUBLIC;

DROP TRIGGER IF EXISTS agent_pending_org_policy_tighten_cancel ON public.agent_org_policies;
CREATE TRIGGER agent_pending_org_policy_tighten_cancel
  AFTER UPDATE OF max_scopes ON public.agent_org_policies
  FOR EACH ROW
  EXECUTE FUNCTION public.trg_agent_org_policy_tighten_cancel();

INSERT INTO public.schema_migrations (version, applied_at) VALUES (309, now())
  ON CONFLICT (version) DO NOTHING;
