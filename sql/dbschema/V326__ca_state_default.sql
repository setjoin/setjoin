-- A state-only INSERT must not look like a legacy enabled=true INSERT to
-- ca_sync_enabled. Preserve explicit legacy inputs and all existing rows.
BEGIN;
ALTER TABLE public.conditional_access_policies
    ALTER COLUMN enabled SET DEFAULT false;

INSERT INTO public.schema_migrations (version, applied_at) VALUES (326, now())
    ON CONFLICT (version) DO NOTHING;
COMMIT;
