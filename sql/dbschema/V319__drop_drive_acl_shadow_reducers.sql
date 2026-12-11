-- #831 / #764: Retire the compatibility reducers and retain V187 evidence.
DO $migration$
BEGIN
    LOCK TABLE public.drive_spaces IN ACCESS EXCLUSIVE MODE;

    IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = 319) THEN
        IF to_regprocedure('public.drive_acl_shadow_start(bigint,bigint)') IS NOT NULL
           OR to_regprocedure('public.drive_acl_shadow_compare(bigint,bigint)') IS NOT NULL
           OR to_regprocedure('public.drive_acl_shadow_classify(bigint,bigint,bigint,bigint,text,text)') IS NOT NULL
           OR to_regprocedure('public.drive_acl_cutover_evidence_record(bigint,bigint,boolean,boolean,text)') IS NOT NULL
           OR to_regprocedure('public.drive_acl_cutover(bigint,bigint,bigint)') IS NOT NULL
           OR to_regprocedure('public.drive_acl_rollback(bigint,bigint)') IS NOT NULL
           OR to_regprocedure('public.drive_acl_shadow_readiness(bigint,bigint)') IS NOT NULL THEN
            RAISE EXCEPTION 'V319 is recorded but a retired Drive ACL shadow reducer still exists';
        END IF;
        RETURN;
    END IF;

    -- CHECK validation scans every row under FORCE RLS. Keep the table locked
    -- through the ledger insert so the preflight and retirement are atomic.
    ALTER TABLE public.drive_spaces ADD CONSTRAINT drive_spaces_v319_no_shadow_mode_chk
        CHECK (acl_mode <> 'shadow');
    ALTER TABLE public.drive_spaces DROP CONSTRAINT drive_spaces_v319_no_shadow_mode_chk;

    DROP FUNCTION IF EXISTS
        public.drive_acl_shadow_start(bigint, bigint),
        public.drive_acl_shadow_compare(bigint, bigint),
        public.drive_acl_shadow_classify(bigint, bigint, bigint, bigint, text, text),
        public.drive_acl_cutover_evidence_record(bigint, bigint, boolean, boolean, text),
        public.drive_acl_cutover(bigint, bigint, bigint),
        public.drive_acl_rollback(bigint, bigint),
        public.drive_acl_shadow_readiness(bigint, bigint)
    RESTRICT;

    INSERT INTO public.schema_migrations (version, applied_at) VALUES (319, now());
END
$migration$;
