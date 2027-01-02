-- v039_exchange_trial_revocation_notify.sql
-- Canonical replayable trigger function for V039 narrow authority invalidation
-- notifications (`exchange_authority_changed` via `public.app_notify`).
-- SECURITY INVOKER with pinned search_path; payload contains only table and op.

CREATE OR REPLACE FUNCTION public.trg_exchange_authority_changed_fn()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  PERFORM public.app_notify(
    'exchange_authority_changed',
    pg_catalog.jsonb_build_object('table', TG_TABLE_NAME, 'op', TG_OP)::text
  );
  RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.trg_exchange_authority_changed_fn() FROM PUBLIC;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app') THEN
    GRANT EXECUTE ON FUNCTION public.trg_exchange_authority_changed_fn() TO setjoin_app;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker') THEN
    GRANT EXECUTE ON FUNCTION public.trg_exchange_authority_changed_fn() TO setjoin_worker;
  END IF;
END;
$$;
