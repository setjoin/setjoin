-- #756. V001 and V002 ship the same user-keyed capability resolver.
-- Fresh loaders apply this file before replaying reducers. Installed owners
-- must already have the exact supported definitions and execution rights.
DO $retire$
DECLARE
    saved_timeout text := pg_catalog.current_setting('lock_timeout');
    wrapper oid;
    family_size integer;
    expected record;
    routine oid;
BEGIN
    IF SESSION_USER <> CURRENT_USER OR CURRENT_USER IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V003 direct login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840) THEN
        RAISE EXCEPTION 'V003 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version)
             FROM public.schema_migrations) IS DISTINCT FROM ARRAY[1, 2]
       OR NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_proc
            WHERE pronamespace = 'public'::regnamespace
              AND proname = 'apply_worker_ownership' AND prokind = 'f'
              AND pronargs = 1 AND proargtypes[0] = 'regprocedure'::regtype
              AND prorettype = 'void'::regtype AND NOT proretset
       ) THEN
        RAISE EXCEPTION 'V003 requires the standard V002 prefix';
    END IF;

    wrapper := pg_catalog.to_regprocedure('public.check_app_entitlement(bigint,text)');
    SELECT pg_catalog.count(*) INTO family_size FROM pg_catalog.pg_proc
     WHERE pronamespace = 'public'::regnamespace
       AND proname IN ('account_scope', 'effective_capabilities', 'set_app_entitlement',
                       'check_user_app_entitlement', 'check_app_entitlement');
    IF family_size = 0 THEN
        -- The installer, test loader and D2 all load this catalog as the
        -- bootstrap administrator before handing the objects to the owner.
        IF CURRENT_USER = 'setjoin_owner'
           OR pg_catalog.row_security_active('public.users'::regclass) THEN
            RAISE EXCEPTION 'V003 missing installed resolver family';
        END IF;
        IF EXISTS (SELECT 1 FROM public.users) THEN
            RAISE EXCEPTION 'V003 populated bootstrap';
        END IF;
    ELSIF CURRENT_USER <> 'setjoin_owner'
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                       WHERE rolname = CURRENT_USER AND rolcanlogin
                         AND NOT (rolsuper OR rolbypassrls OR rolcreatedb))
       OR pg_catalog.pg_is_in_recovery()
       OR NOT pg_catalog.pg_has_role('setjoin_owner', 'setjoin_worker', 'USAGE')
       OR NOT pg_catalog.pg_has_role('setjoin_owner', 'setjoin_worker', 'SET')
       OR pg_catalog.pg_has_role('setjoin_worker', 'setjoin_owner', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V003 installed owner required';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r'
                      AND relowner = CURRENT_USER::regrole) THEN
        RAISE EXCEPTION 'V003 ledger owner mismatch';
    END IF;

    IF family_size <> 0 THEN
        IF family_size <> 5 + (wrapper IS NOT NULL)::integer THEN
            RAISE EXCEPTION 'V003 family mismatch';
        END IF;

        -- SHA-256 over the exact UTF-8 prosrc, including the boundary newlines.
        -- Preserve the existing OIDs, grants and invoker/definer distinction.
        FOR expected IN SELECT * FROM (VALUES
            ('account_scope(bigint)', 'sql', 'record', 's', false,
             ARRAY['p_mailbox_id','mailbox_id','user_id','domain_id'],
             'a9129a7fa2f73d820f7664e6a8c15645c031350b51e46bd85ea8794ac63abb8d'),
            ('effective_capabilities(bigint)', 'plpgsql', 'jsonb', 's', false,
             ARRAY['p_mailbox_id'],
             '6bb57573677e2c0045fe99746f670c3c6e6e11002a28b72e36f986b951b00550'),
            ('effective_capabilities(bigint,bigint)', 'sql', 'jsonb', 's', false,
             ARRAY['p_mailbox_id','p_device_id'],
             'cbb3dd60bda4c0b6f34d37f8b10c2471e6050ca0ea58cc96f40914b1599a8364'),
            ('set_app_entitlement(bigint,text,boolean,bigint)', 'plpgsql', 'void', 'v', false,
             ARRAY['p_target_user_id','p_app','p_enabled','p_admin_user_id'],
             '121ddae57b664028713baeedf6de88c14699a508a7b105f39f7052f008dae138'),
            ('check_user_app_entitlement(bigint,text)', 'plpgsql', 'boolean', 's', true,
             ARRAY['p_user_id','p_app'],
             '47efa8dc6326b8bef8d2b13058891c3b09499082989080eb38710d7d023cf234'),
            ('check_app_entitlement(bigint,text)', 'plpgsql', 'boolean', 's', true,
             ARRAY['p_mailbox_id','p_app'],
             '7d3d933d77e758f28ba609565f34f00ca785a8800896e13e095d7d1e08d11810')
        ) AS f(signature, lang, result_type, volatility, definer, names, digest)
        LOOP
            routine := pg_catalog.to_regprocedure('public.' || expected.signature);
            IF routine IS NULL THEN
                CONTINUE WHEN expected.signature = 'check_app_entitlement(bigint,text)';
                RAISE EXCEPTION 'V003 family incomplete';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM pg_catalog.pg_proc p
                JOIN pg_catalog.pg_language l ON l.oid = p.prolang
                WHERE p.oid = routine AND p.prokind = 'f' AND l.lanname = expected.lang
                  AND p.prorettype = expected.result_type::regtype
                  AND p.provolatile::text = expected.volatility AND NOT p.proisstrict
                  AND p.proargnames = expected.names AND p.pronargdefaults = 0
                  AND p.provariadic = 0 AND NOT p.proleakproof
                  AND p.proretset = (expected.result_type = 'record')
                  AND CASE WHEN p.proretset THEN p.proargmodes::text = '{i,t,t,t}'
                         AND p.proallargtypes = pg_catalog.array_fill('bigint'::regtype::oid, ARRAY[4])
                      ELSE p.proargmodes IS NULL AND p.proallargtypes IS NULL END
                  AND p.prosecdef = expected.definer
                  AND p.proowner = CASE WHEN expected.definer THEN 'setjoin_worker'::regrole
                                       ELSE 'setjoin_owner'::regrole END
                  AND p.proconfig IS NOT DISTINCT FROM
                      CASE WHEN expected.definer THEN ARRAY['search_path=pg_catalog, public'] END
                  AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')),
                                        'hex') = expected.digest
                  AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
                  AND p.proacl IS NOT NULL
                  AND (SELECT pg_catalog.array_agg(
                                 CASE WHEN a.grantor = p.proowner AND NOT a.is_grantable
                                       AND a.privilege_type = 'EXECUTE' THEN r.rolname::text END
                                 ORDER BY r.rolname)
                         FROM pg_catalog.aclexplode(p.proacl) a
                         LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee)
                      = ARRAY['setjoin_app','setjoin_owner','setjoin_worker']
                  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                                   WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                                     AND d.objid = p.oid AND d.deptype = 'e')
            ) THEN
                RAISE EXCEPTION 'V003 routine mismatch for %', expected.signature;
            END IF;
        END LOOP;

        FOR expected IN SELECT * FROM (VALUES
            ('is_guest_account(bigint)', 'boolean'),
            ('approval_personal_consumer(text)', 'boolean'),
            ('admin_assignment_active(boolean,timestamptz)', 'boolean'),
            ('offline_effective_policy(bigint,bigint)', 'jsonb'),
            ('offline_effective_policy_snapshot(bigint,bigint)', 'jsonb')
        ) AS dep(signature, result_type)
        LOOP
            routine := pg_catalog.to_regprocedure('public.' || expected.signature);
            IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc
                            WHERE oid = routine AND prokind = 'f' AND NOT proretset
                              AND prorettype = expected.result_type::regtype
                              AND pg_catalog.has_function_privilege('setjoin_app', oid, 'EXECUTE')) THEN
                RAISE EXCEPTION 'V003 dependency unavailable for %', expected.signature;
            END IF;
            IF expected.signature = 'is_guest_account(bigint)' AND NOT EXISTS (
                SELECT 1 FROM pg_catalog.pg_proc WHERE oid = routine
                  AND pg_catalog.has_function_privilege('setjoin_worker', oid, 'EXECUTE')
                  AND proowner = 'setjoin_worker'::regrole AND prosecdef
                  AND proconfig = ARRAY['search_path=pg_catalog, public, pg_temp']
            ) THEN
                RAISE EXCEPTION 'V003 worker execute or guest authority mismatch';
            END IF;
        END LOOP;

        IF EXISTS (
            SELECT 1 FROM (VALUES
                ('mailboxes', ARRAY['id','user_id','domain_id']),
                ('users', ARRAY['id','external_sender_warning']),
                ('guest_accounts', ARRAY['user_id']),
                ('user_app_entitlements', ARRAY['user_id','app','enabled']),
                ('feature_toggles', ARRAY['key','enabled']),
                ('approval_requests', ARRAY['requester_user_id','consumer_type','status',
                                            'expires_at','approver_kind','approver_ref']),
                ('admin_role_assignments', ARRAY['user_id','role_group_id','expires_at',
                                                 'eligible','activated_until'])
            ) AS t(relation, fields)
            CROSS JOIN LATERAL pg_catalog.unnest(t.fields) AS f(field)
            WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
                               WHERE a.attrelid = pg_catalog.to_regclass('public.' || t.relation)
                                 AND a.attname = f.field AND a.attnum > 0 AND NOT a.attisdropped)
        ) THEN
            RAISE EXCEPTION 'V003 dependency column missing';
        END IF;
    END IF;

    -- PL/pgSQL body references can be absent from pg_depend.
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
                WHERE p.oid IS DISTINCT FROM wrapper
                  AND p.prosrc ~* '\mcheck_app_entitlement\M'
                  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                                   WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                                     AND d.objid = p.oid AND d.deptype = 'e')) THEN
        RAISE EXCEPTION 'V003 stored caller still references the mailbox wrapper';
    END IF;
    IF wrapper IS NOT NULL THEN
        DROP FUNCTION public.check_app_entitlement(bigint,text) RESTRICT;
    END IF;
    IF pg_catalog.to_regprocedure('public.check_app_entitlement(bigint,text)') IS NOT NULL THEN
        RAISE EXCEPTION 'V003 wrapper still present';
    END IF;
    INSERT INTO public.schema_migrations (version) VALUES (3);
    PERFORM pg_catalog.set_config('lock_timeout', saved_timeout, true);
END
$retire$;
