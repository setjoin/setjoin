-- V340: maintain the V199 lifecycle projections under FORCE RLS (#778).
-- The caller supplies one transaction. No existing mailbox data is rewritten.
LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
SET LOCAL search_path = pg_catalog, pg_temp;

DO $preflight$
DECLARE
    expected record;
BEGIN
    IF (SELECT max(version) FROM public.schema_migrations) IS DISTINCT FROM 339 THEN
        RAISE EXCEPTION 'V340 requires the V339 schema';
    END IF;

    -- Validate all three bindings before changing any routine or its authority.
    FOR expected IN
        SELECT * FROM (VALUES
            ('public.mailboxes'::regclass, 'mailbox_lifecycle_mailbox_delete',
             'public.mailbox_lifecycle_mailbox_delete_guard()'::regprocedure,
             11, ARRAY[]::text[]),
            ('public.mailboxes'::regclass, 'mailbox_lifecycle_mailbox_update',
             'public.mailbox_lifecycle_mailbox_update_sync()'::regprocedure,
             17, ARRAY['email','enabled','receive_enabled','user_id']),
            ('public.aliases'::regclass, 'mailbox_lifecycle_alias_sync',
             'public.mailbox_lifecycle_alias_sync()'::regprocedure,
             29, ARRAY[]::text[])
        ) AS binding(relation_id, trigger_name, function_id, trigger_type, attributes)
    LOOP
        IF NOT EXISTS (
            SELECT FROM pg_trigger t
            JOIN pg_class c ON c.oid = t.tgrelid
            JOIN pg_proc p ON p.oid = t.tgfoid
            JOIN pg_language l ON l.oid = p.prolang
            WHERE t.tgrelid = expected.relation_id AND t.tgname = expected.trigger_name
              AND t.tgfoid = expected.function_id AND t.tgtype = expected.trigger_type
              AND t.tgenabled = 'O' AND NOT t.tgisinternal
              AND t.tgnargs = 0 AND t.tgqual IS NULL
              AND cardinality(t.tgattr) = cardinality(expected.attributes)
              AND ARRAY(
                  SELECT a.attname::text
                  FROM unnest(t.tgattr) AS col(attnum)
                  JOIN pg_attribute a ON a.attrelid = t.tgrelid AND a.attnum = col.attnum
                  WHERE a.attnum > 0 AND NOT a.attisdropped
                  ORDER BY a.attname::text COLLATE "C"
              ) = expected.attributes
              AND p.proowner = c.relowner AND p.prosecdef
              AND p.pronargs = 0 AND p.prorettype = 'pg_catalog.trigger'::regtype
              AND p.prokind = 'f' AND l.lanname = 'plpgsql'
        ) THEN
            RAISE EXCEPTION 'V340 requires the original trigger and owner for %', expected.trigger_name;
        END IF;
    END LOOP;
END;
$preflight$;

CREATE OR REPLACE FUNCTION public.mailbox_lifecycle_mailbox_delete_guard() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $delete$
DECLARE
    v_binding text;
BEGIN
    IF TG_RELID <> 'public.mailboxes'::regclass OR TG_TABLE_SCHEMA <> 'public'
       OR TG_NAME <> 'mailbox_lifecycle_mailbox_delete' OR TG_OP <> 'DELETE'
       OR TG_LEVEL <> 'ROW' OR TG_WHEN <> 'BEFORE' OR TG_NARGS <> 0 THEN
        RAISE EXCEPTION 'mailbox delete trigger context required' USING ERRCODE = '42501';
    END IF;

    -- Approved purge removes the lifecycle row before deleting the mailbox.
    SELECT binding_state INTO v_binding
      FROM public.mailbox_lifecycle WHERE mailbox_id = OLD.id FOR UPDATE;
    IF v_binding = 'retained' AND COALESCE((SELECT enabled FROM public.feature_toggles
                                         WHERE key = 'feature.mailbox_lifecycle_retention'), false) THEN
        RAISE EXCEPTION 'retained mailbox requires approved purge' USING ERRCODE = 'BZ313';
    END IF;
    DELETE FROM public.mailbox_address_claims WHERE mailbox_id = OLD.id;
    DELETE FROM public.mailbox_lifecycle WHERE mailbox_id = OLD.id;
    RETURN OLD;
END;
$delete$;

CREATE OR REPLACE FUNCTION public.mailbox_lifecycle_mailbox_update_sync() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $update$
DECLARE
    v_enabled boolean;
    v_binding text;
BEGIN
    IF TG_RELID <> 'public.mailboxes'::regclass OR TG_TABLE_SCHEMA <> 'public'
       OR TG_NAME <> 'mailbox_lifecycle_mailbox_update' OR TG_OP <> 'UPDATE'
       OR TG_LEVEL <> 'ROW' OR TG_WHEN <> 'AFTER' OR TG_NARGS <> 0 THEN
        RAISE EXCEPTION 'mailbox update trigger context required' USING ERRCODE = '42501';
    END IF;

    IF OLD.id IS DISTINCT FROM NEW.id THEN
        RAISE EXCEPTION 'mailbox identity cannot change' USING ERRCODE = '42501';
    END IF;
    -- Lock first. Under READ COMMITTED the following commands must see an
    -- alias that committed while this mailbox update waited.
    SELECT binding_state INTO v_binding
      FROM public.mailbox_lifecycle WHERE mailbox_id = OLD.id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'mailbox lifecycle state required' USING ERRCODE = '42501';
    END IF;
    v_enabled := COALESCE((SELECT enabled FROM public.feature_toggles
                           WHERE key = 'feature.mailbox_lifecycle_retention'), false);
    IF v_enabled AND v_binding = 'retained'
       AND OLD.email COLLATE "C" IS DISTINCT FROM NEW.email COLLATE "C" THEN
        RAISE EXCEPTION 'retained mailbox addresses cannot be changed' USING ERRCODE = 'BZ314';
    END IF;
    IF lower(OLD.email) <> lower(NEW.email) THEN
        -- Address policy turns the old primary into an alias before renaming it.
        DELETE FROM public.mailbox_address_claims c
         WHERE c.normalized_address = lower(OLD.email) AND c.mailbox_id = OLD.id
           AND NOT (c.address_kind = 'alias' AND EXISTS (
               SELECT FROM public.aliases a
                WHERE a.mailbox_id = OLD.id AND lower(a.email) = c.normalized_address
           ));
        INSERT INTO public.mailbox_address_claims(normalized_address, mailbox_id, address_kind)
        VALUES (lower(NEW.email), NEW.id, 'primary');
    END IF;

    -- Explicit lifecycle transitions own these fields when retention is on.
    IF NOT v_enabled THEN
        UPDATE public.mailbox_lifecycle SET
            access_state = CASE WHEN NEW.enabled THEN 'active' ELSE 'suspended' END,
            delivery_state = CASE WHEN NEW.receive_enabled THEN 'accepting' ELSE 'rejecting' END,
            binding_state = CASE WHEN NEW.user_id IS NULL THEN 'shared' ELSE 'bound' END,
            bound_user_id = NEW.user_id,
            was_primary = NEW.is_primary,
            retained_at = NULL, retention_until = NULL, redirect_address = NULL,
            generation = generation + 1, updated_at = statement_timestamp()
        WHERE mailbox_id = NEW.id;
    END IF;
    RETURN NEW;
END;
$update$;

CREATE OR REPLACE FUNCTION public.mailbox_lifecycle_alias_sync() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $alias$
DECLARE
    v_source bigint;
    v_target bigint;
    v_binding text;
    v_locked integer := 0;
    v_retained boolean := false;
BEGIN
    IF TG_RELID <> 'public.aliases'::regclass OR TG_TABLE_SCHEMA <> 'public'
       OR TG_NAME <> 'mailbox_lifecycle_alias_sync' OR TG_OP NOT IN ('INSERT','UPDATE','DELETE')
       OR TG_LEVEL <> 'ROW' OR TG_WHEN <> 'AFTER' OR TG_NARGS <> 0 THEN
        RAISE EXCEPTION 'mailbox alias trigger context required' USING ERRCODE = '42501';
    END IF;

    IF TG_OP <> 'INSERT' THEN
        v_source := OLD.mailbox_id;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        v_target := NEW.mailbox_id;
    END IF;

    -- Share locks allow concurrent aliases but serialize with rename and
    -- detach/reconnect. Lock both sides of a move in the same order.
    FOR v_binding IN
        SELECT binding_state FROM public.mailbox_lifecycle
         WHERE mailbox_id IN (v_source, v_target) ORDER BY mailbox_id FOR SHARE
    LOOP
        v_locked := v_locked + 1;
        v_retained := v_retained OR v_binding = 'retained';
    END LOOP;
    IF v_locked <> (CASE WHEN v_source <> v_target THEN 2 ELSE 1 END) THEN
        -- Only an alias FK cascade can follow removal of its parent and state.
        IF TG_OP = 'DELETE' AND NOT EXISTS (SELECT FROM public.mailboxes WHERE id = v_source) THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'alias requires mailbox lifecycle state' USING ERRCODE = '42501';
    END IF;

    IF v_retained AND COALESCE((SELECT enabled FROM public.feature_toggles
                                WHERE key = 'feature.mailbox_lifecycle_retention'), false) THEN
        -- JMAP display metadata can change without refreshing a retained claim.
        IF TG_OP = 'UPDATE' THEN
            IF ROW(NEW.id, NEW.mailbox_id, NEW.email COLLATE "C", NEW.domain_id,
                   NEW.is_primary, NEW.bcc_send COLLATE "C", NEW.created_at)
               IS NOT DISTINCT FROM
               ROW(OLD.id, OLD.mailbox_id, OLD.email COLLATE "C", OLD.domain_id,
                   OLD.is_primary, OLD.bcc_send COLLATE "C", OLD.created_at) THEN
                RETURN NEW;
            END IF;
        END IF;
        RAISE EXCEPTION 'retained mailbox addresses cannot be released' USING ERRCODE = 'BZ314';
    END IF;

    IF TG_OP = 'DELETE' THEN
        DELETE FROM public.mailbox_address_claims
         WHERE normalized_address = lower(OLD.email) AND mailbox_id = OLD.mailbox_id;
        RETURN OLD;
    END IF;
    IF TG_OP = 'UPDATE' AND lower(OLD.email) <> lower(NEW.email) THEN
        DELETE FROM public.mailbox_address_claims
         WHERE normalized_address = lower(OLD.email) AND mailbox_id = OLD.mailbox_id;
    END IF;
    INSERT INTO public.mailbox_address_claims AS claim(normalized_address, mailbox_id, address_kind)
    VALUES (lower(NEW.email), NEW.mailbox_id, 'alias')
    ON CONFLICT (normalized_address) DO UPDATE SET
        mailbox_id = EXCLUDED.mailbox_id, address_kind = 'alias',
        claim_state = 'active', released_at = NULL, generation = claim.generation + 1
    WHERE claim.mailbox_id = EXCLUDED.mailbox_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'address is reserved by another mailbox' USING ERRCODE = 'BZ315';
    END IF;
    RETURN NEW;
END;
$alias$;

-- Keep trigger execution available through the existing bindings only.
REVOKE ALL ON FUNCTION public.mailbox_lifecycle_mailbox_delete_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.mailbox_lifecycle_mailbox_update_sync() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.mailbox_lifecycle_alias_sync() FROM PUBLIC, setjoin_app;

DO $handoff$
DECLARE
    had_create boolean := has_schema_privilege('setjoin_worker','public','CREATE');
BEGIN
    IF NOT had_create THEN
        GRANT CREATE ON SCHEMA public TO setjoin_worker;
    END IF;
    ALTER FUNCTION public.mailbox_lifecycle_mailbox_delete_guard() OWNER TO setjoin_worker;
    ALTER FUNCTION public.mailbox_lifecycle_mailbox_update_sync() OWNER TO setjoin_worker;
    ALTER FUNCTION public.mailbox_lifecycle_alias_sync() OWNER TO setjoin_worker;
    IF NOT had_create THEN
        REVOKE CREATE ON SCHEMA public FROM setjoin_worker;
    END IF;

    IF has_schema_privilege('setjoin_worker','public','CREATE') IS DISTINCT FROM had_create
       OR (SELECT count(*) FROM pg_proc
            WHERE oid IN ('public.mailbox_lifecycle_mailbox_delete_guard()'::regprocedure,
                          'public.mailbox_lifecycle_mailbox_update_sync()'::regprocedure,
                          'public.mailbox_lifecycle_alias_sync()'::regprocedure)
              AND proowner = 'setjoin_worker'::regrole
              AND NOT has_function_privilege('setjoin_app', oid, 'EXECUTE')) <> 3 THEN
        RAISE EXCEPTION 'V340 mailbox trigger privileges are inconsistent';
    END IF;
END;
$handoff$;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (340, transaction_timestamp());
