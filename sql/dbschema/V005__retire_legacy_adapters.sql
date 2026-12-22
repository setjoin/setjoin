-- #756.19. Retire the old replay entry points and the V001 timer backfill.
-- No call to a retired function and no conversion of existing data.
DO $retire$
DECLARE
    prior_timeout text := pg_catalog.current_setting('lock_timeout');
    prior_path text := pg_catalog.current_setting('search_path');
    v1 constant text := 'public.migration_checkpoint_commit(bigint,text,text,jsonb,bigint,bigint)';
    v2 constant text := 'public.migration_checkpoint_commit_v2(bigint,text,text,text,jsonb,bigint,bigint)';
    opt_in constant text := 'public.offline_device_opt_in(bigint,bigint,boolean,integer)';
    preferences constant text := 'public.offline_device_set_preferences(bigint,bigint,boolean,integer,boolean,text,text)';
    backfill constant text := 'public.backfill_scheduled_actions()';
    v1_oid oid;
    v2_oid oid;
    opt_in_oid oid;
    preferences_oid oid;
    backfill_oid oid;
    login_oid oid;
    worker_oid oid;
    expected_grantees oid[];
    expected record;
    family oid[];
BEGIN
    IF SESSION_USER <> CURRENT_USER OR CURRENT_USER IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V005 direct login required';
    END IF;
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog', true);
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840) THEN
        RAISE EXCEPTION 'V005 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version)
             FROM public.schema_migrations) IS DISTINCT FROM ARRAY[1, 2, 3, 4] THEN
        RAISE EXCEPTION 'V005 requires the standard V004 prefix';
    END IF;

    v1_oid := pg_catalog.to_regprocedure(v1);
    v2_oid := pg_catalog.to_regprocedure(v2);
    opt_in_oid := pg_catalog.to_regprocedure(opt_in);
    preferences_oid := pg_catalog.to_regprocedure(preferences);
    backfill_oid := pg_catalog.to_regprocedure(backfill);
    family := pg_catalog.array_remove(
        ARRAY[v1_oid, v2_oid, opt_in_oid, preferences_oid, backfill_oid], NULL);
    -- Even a same-name overload in another schema requires reconciliation.
    IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_proc
         WHERE proname IN ('migration_checkpoint_commit', 'migration_checkpoint_commit_v2',
                           'offline_device_opt_in', 'offline_device_set_preferences',
                           'backfill_scheduled_actions')) <> pg_catalog.cardinality(family) THEN
        RAISE EXCEPTION 'V005 family mismatch';
    END IF;

    SELECT oid INTO login_oid FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER;
    SELECT oid INTO worker_oid FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker';
    IF CURRENT_USER = 'setjoin_owner' THEN
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                        WHERE oid = login_oid AND rolcanlogin
                          AND NOT (rolsuper OR rolbypassrls OR rolcreatedb))
           OR pg_catalog.pg_is_in_recovery()
           OR NOT pg_catalog.pg_has_role('setjoin_owner', 'setjoin_worker', 'USAGE')
           OR NOT pg_catalog.pg_has_role('setjoin_owner', 'setjoin_worker', 'SET')
           OR pg_catalog.pg_has_role('setjoin_worker', 'setjoin_owner', 'MEMBER')
           OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
           OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
            RAISE EXCEPTION 'V005 installed owner required';
        END IF;
        IF v2_oid IS NULL OR preferences_oid IS NULL THEN
            RAISE EXCEPTION 'V005 family missing a current writer';
        END IF;
    ELSE
        -- V001 supplies the backfill. The two writers only arrive at reducer
        -- replay, after the entire forward catalog, on an empty installation.
        IF v1_oid IS NOT NULL OR v2_oid IS NOT NULL OR opt_in_oid IS NOT NULL
           OR preferences_oid IS NOT NULL OR pg_catalog.row_security_active('public.users'::regclass) THEN
            RAISE EXCEPTION 'V005 installed owner required';
        END IF;
        IF backfill_oid IS NULL THEN
            RAISE EXCEPTION 'V005 family missing the V001 backfill';
        END IF;
        IF EXISTS (SELECT 1 FROM public.users) THEN
            RAISE EXCEPTION 'V005 populated bootstrap';
        END IF;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r'
                      AND relowner = login_oid) THEN
        RAISE EXCEPTION 'V005 ledger owner mismatch';
    END IF;

    -- The worker owns the checkpoint writers. The ledger owner owns the
    -- invokers and need not have a particular name on fresh bootstrap.
    SELECT pg_catalog.array_agg(oid ORDER BY oid) INTO expected_grantees
      FROM pg_catalog.pg_roles WHERE rolname IN (CURRENT_USER, 'setjoin_app', 'setjoin_worker');
    IF pg_catalog.cardinality(expected_grantees) IS DISTINCT FROM 3 THEN
        RAISE EXCEPTION 'V005 routine grantees missing';
    END IF;
    FOR expected IN SELECT * FROM (VALUES
        (v1_oid, 'void'::regtype, true,
         ARRAY['p_job_id','p_scope_key','p_cursor_kind','p_cursor_value','p_source_generation','p_committed_count'],
         '73e5633e8eebaf97506e73c8c7e59502dfc9e01d9e68169393eba937a506f612'),
        (v2_oid, 'void'::regtype, true,
         ARRAY['p_job_id','p_scope_key','p_legacy_scope_key','p_cursor_kind','p_cursor_value',
               'p_source_generation','p_committed_count'],
         '5e17e75bed671e966b46044661ee1b56be83c3b1b31f88a40ee556b1d612e01f'),
        (opt_in_oid, 'void'::regtype, false,
         ARRAY['p_mailbox_id','p_device_id','p_opt_in','p_window_days'],
         'd5f2f0d79b5729a1f9cf2f85c0fc50124b4c6bc6e86ce64a0d84a7440c0c6cbe'),
        (preferences_oid, 'void'::regtype, false,
         ARRAY['p_mailbox_id','p_device_id','p_opt_in','p_window_days',
               'p_background_sync_enabled','p_automatic_network_pref','p_attachment_prefetch_pref'],
         '361e2a6556ccb414861aab257c90128d1c9635647ad4274460cac43837ae5e56'),
        (backfill_oid, 'integer'::regtype, false, NULL::text[],
         'b311d2a62ab2a9f71443a71137e54fb66715e6a306fdad99574ef3c04c0fb4cd')
    ) AS required(routine, result_type, worker_owned, names, digest)
    WHERE routine IS NOT NULL
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc p
            JOIN pg_catalog.pg_language l ON l.oid = p.prolang
            WHERE p.oid = expected.routine AND p.prokind = 'f' AND l.lanname = 'plpgsql'
              AND p.proowner = CASE WHEN expected.worker_owned THEN worker_oid ELSE login_oid END
              AND p.prosecdef = expected.worker_owned
              AND p.proconfig IS NOT DISTINCT FROM
                  CASE WHEN expected.worker_owned THEN ARRAY['search_path=pg_catalog, public'] END
              AND p.prorettype = expected.result_type AND NOT p.proretset
              AND p.provolatile = 'v' AND p.proparallel = 'u' AND NOT p.proisstrict
              AND p.proargnames IS NOT DISTINCT FROM expected.names AND p.pronargdefaults = 0
              AND p.provariadic = 0 AND NOT p.proleakproof AND p.proargmodes IS NULL
              AND p.proallargtypes IS NULL AND p.prosupport = 0
              AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')),
                                    'hex') = expected.digest
              AND (SELECT pg_catalog.array_agg(
                           CASE WHEN a.grantor = p.proowner AND NOT a.is_grantable
                                 AND a.privilege_type = 'EXECUTE' THEN a.grantee END ORDER BY a.grantee)
                   FROM pg_catalog.aclexplode(p.proacl) a) = expected_grantees
              AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                               WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                                 AND d.objid = p.oid AND d.deptype IN ('e', 'x'))
        ) THEN
            RAISE EXCEPTION 'V005 routine mismatch for %', expected.routine::regprocedure;
        END IF;
    END LOOP;

    -- PL/pgSQL and SQL strings can reference a routine without a tracked
    -- dependency. Match whole names so that a v2 caller remains valid.
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid <> ALL (family)
                 AND p.prosrc ~* '\m(migration_checkpoint_commit|offline_device_opt_in|backfill_scheduled_actions)\M') THEN
        RAISE EXCEPTION 'V005 stored caller still references a retired routine';
    END IF;
    IF v1_oid IS NOT NULL THEN
        DROP FUNCTION public.migration_checkpoint_commit(bigint,text,text,jsonb,bigint,bigint) RESTRICT;
    END IF;
    IF opt_in_oid IS NOT NULL THEN
        DROP FUNCTION public.offline_device_opt_in(bigint,bigint,boolean,integer) RESTRICT;
    END IF;
    IF backfill_oid IS NOT NULL THEN
        DROP FUNCTION public.backfill_scheduled_actions() RESTRICT;
    END IF;
    IF pg_catalog.to_regprocedure(v1) IS NOT NULL OR pg_catalog.to_regprocedure(opt_in) IS NOT NULL
       OR pg_catalog.to_regprocedure(backfill) IS NOT NULL
       OR pg_catalog.to_regprocedure(v2)::oid IS DISTINCT FROM v2_oid
       OR pg_catalog.to_regprocedure(preferences)::oid IS DISTINCT FROM preferences_oid THEN
        RAISE EXCEPTION 'V005 family changed during retirement';
    END IF;

    INSERT INTO public.schema_migrations (version) VALUES (5);
    PERFORM pg_catalog.set_config('lock_timeout', prior_timeout, true);
    PERFORM pg_catalog.set_config('search_path', prior_path, true);
END
$retire$;
