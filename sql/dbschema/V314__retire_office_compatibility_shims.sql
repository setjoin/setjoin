-- The former split revision writer and direct policy setter both failed closed.
DROP FUNCTION IF EXISTS
    public.office_app_revision_record(uuid, bigint, text, uuid, text, text, jsonb, jsonb),
    public.office_provider_policy_set(bigint, text, boolean, boolean, text, text, jsonb, text)
    RESTRICT;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (314, now())
ON CONFLICT (version) DO NOTHING;
