-- V339: initialize state during authorized account creation (#778).
LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
SET LOCAL search_path = pg_catalog, public, pg_temp;

DO $preflight$
BEGIN
    IF (SELECT max(version) FROM public.schema_migrations) IS DISTINCT FROM 338 THEN
        RAISE EXCEPTION 'V339 requires the V338 schema';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_proc p ON p.oid = t.tgfoid
        WHERE t.tgrelid = 'public.users'::regclass
          AND t.tgname = 'sender_control_user_seed'
          AND t.tgfoid = 'public.sender_control_user_seed()'::regprocedure
          AND p.proowner = c.relowner
          AND t.tgenabled = 'O' AND t.tgtype = 5 AND NOT t.tgisinternal
          AND t.tgnargs = 0 AND t.tgqual IS NULL
    ) THEN
        RAISE EXCEPTION 'V339 requires the original user insert trigger and owner';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_proc p ON p.oid = t.tgfoid
        WHERE t.tgrelid = 'public.mailboxes'::regclass
          AND t.tgname = 'mailbox_lifecycle_mailbox_insert'
          AND t.tgfoid = 'public.mailbox_lifecycle_mailbox_insert_sync()'::regprocedure
          AND p.proowner = c.relowner AND p.prosecdef
          AND t.tgenabled = 'O' AND t.tgtype = 5 AND NOT t.tgisinternal
          AND t.tgnargs = 0 AND t.tgqual IS NULL
    ) THEN
        RAISE EXCEPTION 'V339 requires the original mailbox insert trigger and owner';
    END IF;
END;
$preflight$;

-- User creation already runs as an authorized provisioning writer.
ALTER FUNCTION public.sender_control_user_seed() SECURITY INVOKER;
ALTER FUNCTION public.sender_control_user_seed() SET search_path = pg_catalog, public, pg_temp;

-- The application may create its own mailbox under V288, but may not
-- directly write lifecycle or address state. Keep that work in the trigger.
CREATE OR REPLACE FUNCTION public.mailbox_lifecycle_mailbox_insert_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $seed$
BEGIN
    IF TG_RELID <> 'public.mailboxes'::regclass OR TG_OP <> 'INSERT'
       OR TG_LEVEL <> 'ROW' OR TG_WHEN <> 'AFTER' OR TG_NARGS <> 0 THEN
        RAISE EXCEPTION 'mailbox insert trigger context required' USING ERRCODE = '42501';
    END IF;
    INSERT INTO public.mailbox_lifecycle
        (mailbox_id, access_state, delivery_state, binding_state, bound_user_id, was_primary)
    VALUES (
        NEW.id,
        CASE WHEN NEW.enabled THEN 'active' ELSE 'suspended' END,
        CASE WHEN NEW.receive_enabled THEN 'accepting' ELSE 'rejecting' END,
        CASE WHEN NEW.user_id IS NULL THEN 'shared' ELSE 'bound' END,
        NEW.user_id, NEW.is_primary
    );
    INSERT INTO public.mailbox_address_claims(normalized_address, mailbox_id, address_kind)
    VALUES (pg_catalog.lower(NEW.email), NEW.id, 'primary');
    RETURN NEW;
END;
$seed$;

REVOKE ALL ON FUNCTION public.mailbox_lifecycle_mailbox_insert_sync() FROM PUBLIC, setjoin_app;

DO $handoff$
DECLARE
    had_create boolean := has_schema_privilege('setjoin_worker', 'public', 'CREATE');
BEGIN
    IF NOT had_create THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    ALTER FUNCTION public.mailbox_lifecycle_mailbox_insert_sync() OWNER TO setjoin_worker;
    IF NOT had_create THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;
END;
$handoff$;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (339, transaction_timestamp());
