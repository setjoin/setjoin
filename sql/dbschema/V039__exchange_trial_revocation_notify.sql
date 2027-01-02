-- V039: narrow AFTER triggers emitting `exchange_authority_changed` via
-- `public.app_notify` on the 7 authority tables not already covered by
-- existing revocation channels (P07 isolated Exchange trial prerequisite).
-- Triggers are SECURITY INVOKER with pinned search_path; payloads carry only
-- table name and operation (zero credentials or PII).
SET LOCAL search_path = pg_catalog, public, pg_temp;
DO $preflight$
BEGIN
  IF current_user <> session_user OR (current_user <> 'setjoin_owner' AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = current_user AND rolsuper))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V039 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
    RAISE EXCEPTION 'V039 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38] THEN
    RAISE EXCEPTION 'V039 requires the V038 prefix';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_owner'
                 AND NOT (rolsuper OR rolbypassrls))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                 AND rolbypassrls AND NOT rolsuper)
     OR NOT pg_catalog.pg_has_role(current_user, 'setjoin_worker', 'USAGE')
     OR NOT pg_catalog.pg_has_role(current_user, 'setjoin_worker', 'SET')
     OR pg_catalog.pg_has_role('setjoin_worker', 'setjoin_owner', 'MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER')
     OR pg_catalog.has_database_privilege('setjoin_app', current_database(), 'CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app', 'public', 'CREATE') THEN
    RAISE EXCEPTION 'V039 requires isolated application and worker roles';
  END IF;
  IF pg_catalog.to_regprocedure('public.trg_exchange_authority_changed_fn()') IS NOT NULL
     OR EXISTS (
       SELECT 1 FROM pg_catalog.pg_trigger t
        WHERE NOT t.tgisinternal
          AND t.tgname = ANY(ARRAY[
            'trg_v039_entitlements_authority_ins_del',
            'trg_v039_entitlements_authority_upd',
            'trg_v039_users_authority_upd',
            'trg_v039_users_authority_del',
            'trg_v039_domains_authority_upd',
            'trg_v039_domains_authority_del',
            'trg_v039_mailboxes_authority_upd',
            'trg_v039_mailboxes_authority_del',
            'trg_v039_oauth_tokens_authority_upd',
            'trg_v039_oauth_tokens_authority_del',
            'trg_v039_user_devices_authority_upd',
            'trg_v039_user_devices_authority_del',
            'trg_v039_abp_assignments_authority_del'
          ])
     ) THEN
    RAISE EXCEPTION 'V039 exchange authority notify metadata predates the migration';
  END IF;
END;
$preflight$;

-- Source: sql/reducers/v039_exchange_trial_revocation_notify.sql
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
GRANT EXECUTE ON FUNCTION public.trg_exchange_authority_changed_fn() TO setjoin_app, setjoin_worker;

CREATE TRIGGER trg_v039_entitlements_authority_ins_del
  AFTER INSERT OR DELETE ON public.user_app_entitlements
  FOR EACH ROW
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_entitlements_authority_upd
  AFTER UPDATE ON public.user_app_entitlements
  FOR EACH ROW
  WHEN (
    OLD.user_id IS DISTINCT FROM NEW.user_id
    OR OLD.app IS DISTINCT FROM NEW.app
    OR OLD.enabled IS DISTINCT FROM NEW.enabled
  )
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_users_authority_upd
  AFTER UPDATE ON public.users
  FOR EACH ROW
  WHEN (
    OLD.enabled IS DISTINCT FROM NEW.enabled
    OR OLD.domain_id IS DISTINCT FROM NEW.domain_id
    OR OLD.email IS DISTINCT FROM NEW.email
    OR OLD.factor_generation IS DISTINCT FROM NEW.factor_generation
  )
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_users_authority_del
  AFTER DELETE ON public.users
  FOR EACH ROW
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_domains_authority_upd
  AFTER UPDATE ON public.domains
  FOR EACH ROW
  WHEN (
    OLD.name IS DISTINCT FROM NEW.name
    OR OLD.is_local IS DISTINCT FROM NEW.is_local
  )
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_domains_authority_del
  AFTER DELETE ON public.domains
  FOR EACH ROW
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_mailboxes_authority_upd
  AFTER UPDATE ON public.mailboxes
  FOR EACH ROW
  WHEN (
    OLD.enabled IS DISTINCT FROM NEW.enabled
    OR OLD.is_primary IS DISTINCT FROM NEW.is_primary
    OR OLD.email IS DISTINCT FROM NEW.email
    OR OLD.user_id IS DISTINCT FROM NEW.user_id
    OR OLD.domain_id IS DISTINCT FROM NEW.domain_id
    OR OLD.type IS DISTINCT FROM NEW.type
    OR OLD.hidden_from_gal IS DISTINCT FROM NEW.hidden_from_gal
  )
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_mailboxes_authority_del
  AFTER DELETE ON public.mailboxes
  FOR EACH ROW
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_oauth_tokens_authority_upd
  AFTER UPDATE ON public.oauth_tokens
  FOR EACH ROW
  WHEN (
    OLD.revoked_at IS DISTINCT FROM NEW.revoked_at
    OR OLD.rotated_at IS DISTINCT FROM NEW.rotated_at
    OR OLD.user_id IS DISTINCT FROM NEW.user_id
    OR OLD.family_id IS DISTINCT FROM NEW.family_id
    OR OLD.token_type IS DISTINCT FROM NEW.token_type
    OR OLD.token_hash IS DISTINCT FROM NEW.token_hash
    OR (OLD.expires_at IS NOT NULL AND NEW.expires_at IS NULL)
    OR (
      NEW.expires_at IS NOT NULL
      AND (OLD.expires_at IS NULL OR NEW.expires_at < OLD.expires_at)
    )
  )
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_oauth_tokens_authority_del
  AFTER DELETE ON public.oauth_tokens
  FOR EACH ROW
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_user_devices_authority_upd
  AFTER UPDATE ON public.user_devices
  FOR EACH ROW
  WHEN (
    OLD.offline_approval IS DISTINCT FROM NEW.offline_approval
    OR OLD.wipe_requested IS DISTINCT FROM NEW.wipe_requested
    OR OLD.fingerprint_hash IS DISTINCT FROM NEW.fingerprint_hash
  )
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_user_devices_authority_del
  AFTER DELETE ON public.user_devices
  FOR EACH ROW
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

CREATE TRIGGER trg_v039_abp_assignments_authority_del
  AFTER DELETE ON public.address_book_policy_assignments
  FOR EACH ROW
  EXECUTE FUNCTION public.trg_exchange_authority_changed_fn();

INSERT INTO public.schema_migrations (version) VALUES (39);
