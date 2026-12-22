-- #756.19. Remove the unscoped SCIM writer and the historical V249 report.
-- Never run the report, mutate a claim or change a quarantine decision.
DO $retire$
DECLARE
    prior_timeout text := pg_catalog.current_setting('lock_timeout');
    prior_path text := pg_catalog.current_setting('search_path');
    legacy constant text := 'public.scim_upsert_user(text,text,text,text,text,text,text,text,text,boolean,boolean)';
    overlap constant text := 'public.identity_address_overlap_backfill()';
    scim constant text := 'public.identity_source_scim_apply(bigint,bigint,uuid,text,jsonb)';
    provision constant text :=
        'public.provision_account(text,text,text,text,boolean,boolean,text,text,text,text,text,bigint,bigint,'
        'uuid,bigint,text,text,text,text[],boolean,bigint,timestamptz,boolean,bigint)';
    resolver constant text := 'public.resolve_identity(text)';
    legacy_oid oid;
    overlap_oid oid;
    scim_oid oid;
    provision_oid oid;
    resolver_oid oid;
    login_oid oid;
    worker_oid oid;
    expected_grantees oid[];
    expected record;
    family oid[];
BEGIN
    IF SESSION_USER <> CURRENT_USER OR CURRENT_USER IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V006 direct login required';
    END IF;
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog', true);
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840) THEN
        RAISE EXCEPTION 'V006 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version)
             FROM public.schema_migrations) IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5] THEN
        RAISE EXCEPTION 'V006 requires the standard V005 prefix';
    END IF;

    legacy_oid := pg_catalog.to_regprocedure(legacy);
    overlap_oid := pg_catalog.to_regprocedure(overlap);
    scim_oid := pg_catalog.to_regprocedure(scim);
    provision_oid := pg_catalog.to_regprocedure(provision);
    resolver_oid := pg_catalog.to_regprocedure(resolver);
    family := pg_catalog.array_remove(
        ARRAY[legacy_oid, overlap_oid, scim_oid, provision_oid, resolver_oid], NULL);
    IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_proc
         WHERE proname IN ('scim_upsert_user', 'identity_address_overlap_backfill',
                           'identity_source_scim_apply', 'provision_account', 'resolve_identity'))
       <> pg_catalog.cardinality(family) THEN
        RAISE EXCEPTION 'V006 family mismatch';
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
            RAISE EXCEPTION 'V006 installed owner required';
        END IF;
        IF scim_oid IS NULL OR provision_oid IS NULL OR resolver_oid IS NULL THEN
            RAISE EXCEPTION 'V006 family missing a current entry point';
        END IF;
    ELSE
        -- V001 supplies only the worker-owned report before fresh replay.
        IF legacy_oid IS NOT NULL OR scim_oid IS NOT NULL OR provision_oid IS NOT NULL
           OR resolver_oid IS NOT NULL OR pg_catalog.row_security_active('public.users'::regclass) THEN
            RAISE EXCEPTION 'V006 installed owner required';
        END IF;
        IF overlap_oid IS NULL THEN
            RAISE EXCEPTION 'V006 family missing the V001 report';
        END IF;
        IF EXISTS (SELECT 1 FROM public.users) THEN
            RAISE EXCEPTION 'V006 populated bootstrap';
        END IF;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r'
                      AND relowner = login_oid) THEN
        RAISE EXCEPTION 'V006 ledger owner mismatch';
    END IF;

    -- The bootstrap administrator never receives a grant on the report.
    SELECT pg_catalog.array_agg(oid ORDER BY oid) INTO expected_grantees
      FROM pg_catalog.pg_roles WHERE rolname IN ('setjoin_owner', 'setjoin_app', 'setjoin_worker');
    IF pg_catalog.cardinality(expected_grantees) IS DISTINCT FROM 3 THEN
        RAISE EXCEPTION 'V006 routine grantees missing';
    END IF;
    FOR expected IN SELECT * FROM (VALUES
        (legacy_oid, 'bigint'::regtype, false, NULL::text[], 'v'::"char",
         ARRAY['p_external_id','p_email','p_display_name','p_first_name','p_last_name','p_job_title',
               'p_phone','p_department','p_manager_external_id','p_active','p_is_admin'],
         NULL::"char"[], NULL::oid[], NULL::text,
         '12899fa8491035a89e26512877de3b0a3b803f580293fc676e8961fbde164e4d'),
        (overlap_oid, 'record'::regtype, true, ARRAY['search_path=pg_catalog, public'], 'v',
         ARRAY['quarantined_address','owner_ids','action'],
         ARRAY['t','t','t']::"char"[], ARRAY['text'::regtype,'bigint[]'::regtype,'text'::regtype]::oid[],
         NULL, 'a44928498bd375d0bf390dc634168afbff62f6a6e623dfa22ee329e33411d822'),
        (scim_oid, 'jsonb'::regtype, true, ARRAY['search_path=pg_catalog, public'], 'v',
         ARRAY['p_source_id','p_expected_generation','p_request_id','p_external_subject','p_payload'],
         NULL, NULL, NULL, 'a97f143dd5523ffa1aeaa8fe476fdcffc9ea2052ca07d2ed4a6739a2c3e3b000'),
        (provision_oid, 'jsonb'::regtype, false, NULL, 'v',
         ARRAY['p_email','p_display_name','p_username','p_password_hash','p_is_local_admin','p_enabled',
               'p_sync_source','p_first_name','p_last_name','p_job_title','p_phone','p_department_id',
               'p_quota_bytes','p_ad_object_guid','p_ad_usn_changed','p_ad_upn','p_krb5_principal',
               'p_scim_external_id','p_aliases','p_guest','p_invited_by','p_guest_expires_at',
               'p_create_only','p_actor'],
         NULL, NULL, '02d3857b126dc2cfed861726293ccb91c57d1193b7a3d4b95bf2433f9c202975',
         '9500afb598213e22a9052394d83c6376a4c5a8abd4985c097ac90e9f85ea5491'),
        (resolver_oid, 'record'::regtype, true, ARRAY['search_path=pg_catalog, public, pg_temp'], 's',
         ARRAY['p_address','user_id','primary_mailbox','domain_id'],
         ARRAY['i','t','t','t']::"char"[],
         ARRAY['text'::regtype,'bigint'::regtype,'bigint'::regtype,'bigint'::regtype]::oid[],
         NULL, '3d0c126a09b74d3d9027af98075f30368fb87cd6ef989c20a39c0a824d2a57c5')
    ) AS required(routine, result_type, worker_owned, settings, volatility, names, modes,
                  arg_types, defaults_digest, digest)
    WHERE routine IS NOT NULL
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc p
            JOIN pg_catalog.pg_language l ON l.oid = p.prolang
            WHERE p.oid = expected.routine AND p.prokind = 'f' AND l.lanname = 'plpgsql'
              AND p.proowner = CASE WHEN expected.worker_owned THEN worker_oid ELSE login_oid END
              AND p.prosecdef = expected.worker_owned
              AND p.proconfig IS NOT DISTINCT FROM expected.settings
              AND p.prorettype = expected.result_type AND p.proretset = (expected.modes IS NOT NULL)
              AND p.provolatile = expected.volatility AND p.proparallel = 'u' AND NOT p.proisstrict
              AND p.proargnames IS NOT DISTINCT FROM expected.names
              AND p.proargmodes IS NOT DISTINCT FROM expected.modes
              AND p.proallargtypes IS NOT DISTINCT FROM expected.arg_types
              AND p.pronargdefaults = CASE WHEN expected.defaults_digest IS NULL THEN 0 ELSE 23 END
              AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
                      pg_catalog.pg_get_expr(p.proargdefaults, 0::oid), 'UTF8')), 'hex')
                  IS NOT DISTINCT FROM expected.defaults_digest
              AND p.provariadic = 0 AND NOT p.proleakproof AND p.prosupport = 0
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
            RAISE EXCEPTION 'V006 routine mismatch for %', expected.routine::regprocedure;
        END IF;
    END LOOP;

    -- The exact provision_account body verified above contains two historical
    -- comments naming scim_upsert_user. No other untracked reference is known.
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
                WHERE p.oid IS DISTINCT FROM provision_oid
                  AND p.prosrc ~* '\m(scim_upsert_user|identity_address_overlap_backfill)\M') THEN
        RAISE EXCEPTION 'V006 stored caller still references a retired routine';
    END IF;
    IF legacy_oid IS NOT NULL THEN
        DROP FUNCTION public.scim_upsert_user(
            text,text,text,text,text,text,text,text,text,boolean,boolean) RESTRICT;
    END IF;
    IF overlap_oid IS NOT NULL THEN
        DROP FUNCTION public.identity_address_overlap_backfill() RESTRICT;
    END IF;
    IF pg_catalog.to_regprocedure(legacy) IS NOT NULL OR pg_catalog.to_regprocedure(overlap) IS NOT NULL
       OR pg_catalog.to_regprocedure(scim)::oid IS DISTINCT FROM scim_oid
       OR pg_catalog.to_regprocedure(provision)::oid IS DISTINCT FROM provision_oid
       OR pg_catalog.to_regprocedure(resolver)::oid IS DISTINCT FROM resolver_oid THEN
        RAISE EXCEPTION 'V006 family changed during retirement';
    END IF;

    INSERT INTO public.schema_migrations (version) VALUES (6);
    PERFORM pg_catalog.set_config('lock_timeout', prior_timeout, true);
    PERFORM pg_catalog.set_config('search_path', prior_path, true);
END
$retire$;
