-- V305__consolidate_drive_reducers.sql — Fix #144: drop the retired
-- rust_drive_audit_view and rust_drive_restore_version parity shims now that
-- their canonical counterparts live in drive_access_audit.sql
-- (drive_access_audit_view) and drive_file_restore_version.sql
-- (drive_file_restore_version_with_manifest).

BEGIN;

DROP FUNCTION IF EXISTS public.rust_drive_audit_view(BIGINT, BIGINT, BIGINT);
DROP FUNCTION IF EXISTS public.rust_drive_restore_version(BIGINT, BIGINT, JSONB);

INSERT INTO public.schema_migrations (version, applied_at) VALUES (305, now())
    ON CONFLICT (version) DO NOTHING;

COMMIT;
