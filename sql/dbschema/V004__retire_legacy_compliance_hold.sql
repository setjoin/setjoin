-- #756. Replayed reducers supply the live signature after a fresh bootstrap.
-- On upgrade remove only the verified four-argument predecessor.
DO $retire$
DECLARE
    prior_timeout text := pg_catalog.current_setting('lock_timeout');
    prior_path text := pg_catalog.current_setting('search_path');
    legacy_signature constant text := 'public.rust_compliance_message_hold(bigint,bigint[],boolean,text)';
    live_signature constant text := 'public.rust_compliance_message_hold(bigint,bigint[],boolean,text,boolean)';
    legacy_oid oid;
    live_oid oid;
    family_size integer;
    expected record;
BEGIN
    IF SESSION_USER <> CURRENT_USER OR CURRENT_USER IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V004 direct login required';
    END IF;
    PERFORM pg_catalog.set_config('search_path', 'pg_catalog', true);
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840) THEN
        RAISE EXCEPTION 'V004 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version)
             FROM public.schema_migrations) IS DISTINCT FROM ARRAY[1, 2, 3] THEN
        RAISE EXCEPTION 'V004 requires the standard V003 prefix';
    END IF;

    legacy_oid := pg_catalog.to_regprocedure(legacy_signature);
    live_oid := pg_catalog.to_regprocedure(live_signature);
    -- A shadow definition in a different schema is not a supported preimage.
    SELECT pg_catalog.count(*) INTO family_size
      FROM pg_catalog.pg_proc WHERE proname = 'rust_compliance_message_hold';
    IF family_size = 0 THEN
        IF CURRENT_USER = 'setjoin_owner'
           OR pg_catalog.row_security_active('public.users'::regclass) THEN
            RAISE EXCEPTION 'V004 family missing on installed database';
        END IF;
        IF EXISTS (SELECT 1 FROM public.users) THEN
            RAISE EXCEPTION 'V004 populated bootstrap';
        END IF;
    ELSE
        IF CURRENT_USER <> 'setjoin_owner'
           OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                           WHERE rolname = CURRENT_USER AND rolcanlogin
                             AND NOT (rolsuper OR rolbypassrls OR rolcreatedb))
           OR pg_catalog.pg_is_in_recovery()
           OR NOT pg_catalog.pg_has_role('setjoin_owner', 'setjoin_worker', 'USAGE')
           OR NOT pg_catalog.pg_has_role('setjoin_owner', 'setjoin_worker', 'SET')
           OR pg_catalog.pg_has_role('setjoin_worker', 'setjoin_owner', 'MEMBER')
           OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
           OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
            RAISE EXCEPTION 'V004 installed owner required';
        END IF;
        IF live_oid IS NULL OR family_size <> 1 + (legacy_oid IS NOT NULL)::integer THEN
            RAISE EXCEPTION 'V004 family mismatch';
        END IF;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r'
                      AND relowner = CURRENT_USER::regrole) THEN
        RAISE EXCEPTION 'V004 ledger owner mismatch';
    END IF;

    -- Exact UTF-8 prosrc hashes include the leading and trailing line breaks.
    -- Never replace the retained body, change its OID or re-grant privileges.
    FOR expected IN SELECT * FROM (VALUES
        (legacy_oid, 'bigint[]'::regtype, ARRAY['p_actor','p_ids','p_on','p_ip'],
         '3d3e700114c217e6b05ca8a88aace42ad03c5642bf9d0881ccf40f58db9b8211'),
        (live_oid, 'jsonb'::regtype, ARRAY['p_actor','p_ids','p_on','p_ip','p_with_refs'],
         '7c28d2b1560aba82559361aa93157c484dda8fb96f2f3b68bfbf87eb9ffc6b7d')
    ) AS required(routine, result_type, names, digest)
    WHERE routine IS NOT NULL
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc p
            JOIN pg_catalog.pg_language l ON l.oid = p.prolang
            WHERE p.oid = expected.routine AND p.prokind = 'f' AND l.lanname = 'plpgsql'
              AND p.proowner = 'setjoin_owner'::regrole AND NOT p.prosecdef
              AND p.prorettype = expected.result_type AND NOT p.proretset
              AND p.provolatile = 'v' AND p.proparallel = 'u' AND NOT p.proisstrict
              AND p.proargnames = expected.names AND p.pronargdefaults = 0
              AND p.provariadic = 0 AND NOT p.proleakproof AND p.proconfig IS NULL
              AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.prosupport = 0
              AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')),
                                    'hex') = expected.digest
              AND (SELECT pg_catalog.array_agg(
                           CASE WHEN a.grantor = p.proowner AND NOT a.is_grantable
                                 AND a.privilege_type = 'EXECUTE' THEN r.rolname::text END
                           ORDER BY r.rolname)
                   FROM pg_catalog.aclexplode(p.proacl) a
                   LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee)
                  = ARRAY['setjoin_app','setjoin_owner','setjoin_worker']
              AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                               WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                                 AND d.objid = p.oid AND d.deptype IN ('e', 'x'))
        ) THEN
            RAISE EXCEPTION 'V004 routine mismatch for %', expected.routine::regprocedure;
        END IF;
    END LOOP;

    -- SQL strings and PL/pgSQL can lack a dependency edge. Refuse even an
    -- ambiguous literal reference. RESTRICT handles tracked dependents.
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
                WHERE p.oid IS DISTINCT FROM legacy_oid AND p.oid IS DISTINCT FROM live_oid
                  AND p.prosrc ~* '\mrust_compliance_message_hold\M') THEN
        RAISE EXCEPTION 'V004 stored caller still references a message hold';
    END IF;
    IF legacy_oid IS NOT NULL THEN
        DROP FUNCTION public.rust_compliance_message_hold(bigint,bigint[],boolean,text) RESTRICT;
    END IF;
    IF pg_catalog.to_regprocedure(legacy_signature) IS NOT NULL
       OR pg_catalog.to_regprocedure(live_signature)::oid IS DISTINCT FROM live_oid THEN
        RAISE EXCEPTION 'V004 family changed during retirement';
    END IF;
    INSERT INTO public.schema_migrations (version) VALUES (4);
    PERFORM pg_catalog.set_config('lock_timeout', prior_timeout, true);
    PERFORM pg_catalog.set_config('search_path', prior_path, true);
END
$retire$;
