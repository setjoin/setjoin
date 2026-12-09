-- A validated CHECK covers all rows under FORCE RLS. The table lock keeps
-- validation, column removal and the version stamp atomic with concurrent writes.
DO $migration$
BEGIN
    LOCK TABLE public.users IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = 318) THEN
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_attribute
                   WHERE attrelid = 'public.users'::regclass
                     AND attname = 'webauthn_credentials' AND NOT attisdropped) THEN
            RAISE EXCEPTION 'V318 is recorded but the retired users credential column still exists';
        END IF;
        RETURN;
    END IF;

    ALTER TABLE public.users ADD CONSTRAINT users_legacy_webauthn_credentials_empty
        CHECK (webauthn_credentials IS NOT DISTINCT FROM '[]'::jsonb);
    ALTER TABLE public.users DROP COLUMN webauthn_credentials RESTRICT;
    INSERT INTO public.schema_migrations (version, applied_at) VALUES (318, now());
END
$migration$;
