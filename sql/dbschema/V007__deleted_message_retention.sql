-- #922. Deliver the same three invoker definitions as the reducer replay.
-- Never sweep, rewrite a setting, or change ownership during an upgrade.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
    v_job oid := pg_catalog.to_regprocedure('public.purge_deleted_messages()');
    v_days oid := pg_catalog.to_regprocedure('public.effective_deleted_purge_days(integer,jsonb,boolean)');
    v_due oid := pg_catalog.to_regprocedure('public.deleted_message_purge_due(timestamptz,timestamptz,integer)');
    v_required record;
BEGIN
    IF session_user <> current_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V007 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
        NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840) THEN
        RAISE EXCEPTION 'V007 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version)
           FROM public.schema_migrations) IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V007 requires the owned standard V006 prefix';
    END IF;

    IF (v_days IS NULL) <> (v_due IS NULL)
       OR (SELECT count(*) FROM pg_catalog.pg_proc
            WHERE proname IN ('purge_deleted_messages', 'effective_deleted_purge_days', 'deleted_message_purge_due'))
          <> cardinality(array_remove(ARRAY[v_job, v_days, v_due], NULL)) THEN
        RAISE EXCEPTION 'V007 unexpected deleted-items routine family';
    END IF;
    IF current_user <> 'setjoin_owner' THEN
        -- Fresh V001–V006 replay precedes the reducer loader. No installed
        -- routine can be replaced through this empty-bootstrap branch.
        IF v_job IS NOT NULL OR v_days IS NOT NULL OR pg_catalog.row_security_active('public.users'::regclass)
           OR EXISTS (SELECT 1 FROM public.users) THEN
            RAISE EXCEPTION 'V007 empty bootstrap required';
        END IF;
        RETURN;
    END IF;
    IF v_job IS NULL OR NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE oid = v_owner AND rolcanlogin AND NOT (rolsuper OR rolbypassrls OR rolcreatedb)
    ) OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
      OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V007 installed owner and predecessor required';
    END IF;

    -- The V006 installer has only the legacy sweep. A pre-provisioned
    -- rehearsal can already have the complete current reducer family.
    FOR v_required IN
        SELECT * FROM (VALUES
            (v_job, 'plpgsql', 'integer'::regtype,
             CASE WHEN v_days IS NULL THEN 'd704ada8a9cebe36fa206c92293ce19ac9b2a96b0415a5ac863db1f009e5ead4'
                  ELSE '2922ab011a2f1c7b47d099a2b87698b8c0b5f91edc000769a24326f3d0dbdcee' END),
            (v_days, 'plpgsql', 'integer'::regtype,
             '23a9524be3e3d049dfdea78345468b65b37a9d927dd9cb8f66a7da1203c3073f'),
            (v_due, 'sql', 'boolean'::regtype,
             'e4c4b20e42b175920fbf41474f1617cf342cd48fa20fb033c1bfdbdd03b9e4ac')
        ) AS expected(routine, language_name, result_type, source_digest)
        WHERE routine IS NOT NULL
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc p
            JOIN pg_catalog.pg_language l ON l.oid = p.prolang
            WHERE p.oid = v_required.routine AND p.proowner = v_owner AND p.prokind = 'f'
              AND l.lanname = v_required.language_name AND p.prorettype = v_required.result_type
              AND NOT p.prosecdef AND NOT p.proretset AND NOT p.proleakproof
              AND p.pronargdefaults = 0 AND p.provariadic = 0 AND p.prosupport = 0
              AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex')
                  = v_required.source_digest
              AND NOT EXISTS (
                  SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                  AND d.objid = p.oid AND d.deptype IN ('e', 'x'))
              AND NOT EXISTS (
                  SELECT 1 FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
                  WHERE a.grantee NOT IN (v_owner, 'setjoin_app'::regrole, 'setjoin_worker'::regrole)
                     OR a.grantor <> v_owner OR a.is_grantable)
        ) THEN
            RAISE EXCEPTION 'V007 incompatible routine %', v_required.routine::regprocedure;
        END IF;
    END LOOP;
END;
$preflight$;

-- #922. The configured mailbox value is authoritative, including zero.
-- NULL as a result means unknown, never a deletion default. No data access.
CREATE OR REPLACE FUNCTION public.effective_deleted_purge_days(
    p_mailbox_days integer, p_global_value jsonb, p_encrypted boolean
) RETURNS integer
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_text text;
    v_days numeric;
BEGIN
    IF p_mailbox_days IS NOT NULL THEN
        RETURN CASE WHEN p_mailbox_days >= 0 THEN p_mailbox_days END;
    END IF;
    IF p_encrypted IS DISTINCT FROM false THEN
        RETURN NULL;
    END IF;

    CASE jsonb_typeof(p_global_value)
        WHEN 'number' THEN
            v_days := p_global_value::numeric;
        WHEN 'string' THEN
            v_text := p_global_value #>> '{}';
            IF v_text COLLATE "C" !~ '^[0-9]+$' THEN
                RETURN NULL;
            END IF;
            v_text := ltrim(v_text, '0');
            IF v_text = '' THEN
                RETURN 0;
            ELSIF length(v_text) > 10 THEN
                RETURN NULL;
            END IF;
            v_days := v_text::numeric;
        ELSE
            RETURN NULL;
    END CASE;
    IF v_days BETWEEN 0 AND 2147483647 AND trunc(v_days) = v_days THEN
        RETURN v_days::integer;
    END IF;
    RETURN NULL;
END;
$$;

REVOKE ALL ON FUNCTION public.effective_deleted_purge_days(integer,jsonb,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.effective_deleted_purge_days(integer,jsonb,boolean) TO setjoin_app, setjoin_worker;

-- A retention day is 86,400 elapsed seconds, regardless of month length or DST.
-- Compare exact epochs so even the largest int4 window cannot overflow a timestamp.
CREATE OR REPLACE FUNCTION public.deleted_message_purge_due(
    p_deleted_at timestamptz, p_as_of timestamptz, p_days integer
) RETURNS boolean
LANGUAGE sql STABLE PARALLEL SAFE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE WHEN p_days > 0 AND isfinite(p_deleted_at) AND isfinite(p_as_of)
        THEN extract(epoch FROM p_as_of) - extract(epoch FROM p_deleted_at) >= p_days::bigint * 86400
        ELSE false
    END
$$;

REVOKE ALL ON FUNCTION public.deleted_message_purge_due(timestamptz,timestamptz,integer) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.deleted_message_purge_due(timestamptz,timestamptz,integer) TO setjoin_worker;

-- #922. This worker finishes a soft deletion already accounted for in quota,
-- Email changes and wakeups. Independent compliance and user-directed purges
-- keep their own authority. Only GC may actually remove objects.
CREATE OR REPLACE FUNCTION public.purge_deleted_messages()
RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    v_now constant timestamptz := now();
    v_limit constant integer := 1000;
    v_inherited integer;
    v_value jsonb;
    v_encrypted boolean;
    v_mailbox bigint;
    v_days integer;
    v_row record;
    v_raw_ref text;
    v_refs text[] := '{}';
BEGIN
    -- A scoped request cannot see all live raw references, even if it has
    -- accidentally been granted EXECUTE. Match the existing blob-GC boundary.
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname = current_user AND (rolbypassrls OR rolsuper)
    ) THEN
        RAISE EXCEPTION 'Global mailbox visibility required for deleted-items cleanup'
            USING ERRCODE = 'BZ003',
                  HINT = '{"type":"forbidden","reason":"bypassrls_required"}';
    END IF;

    SELECT public.effective_deleted_purge_days(NULL, c.value, c.encrypted)
      INTO v_inherited FROM public.system_config c WHERE c.key = 'deleted_items_purge_days';

    -- No write locks during discovery. Use the partial (mailbox_id, deleted_at)
    -- index and exclude holds before either limit, including an outstanding
    -- draft whose matching payload has a missing or malformed receipt time.
    FOR v_row IN
        SELECT batch.* FROM (
            SELECT mb.id AS mailbox_id, due.id, due.received_at, due.deleted_at
            FROM public.mailboxes mb
            CROSS JOIN LATERAL (
                SELECT m.id, m.received_at, m.deleted_at
                FROM public.messages m
                WHERE m.mailbox_id = mb.id AND m.is_deleted AND NOT m.held
                  AND m.deleted_at <= v_now - interval '24 hours'
                  AND public.deleted_message_purge_due(
                      m.deleted_at, v_now, COALESCE(mb.deleted_purge_days, v_inherited))
                  AND NOT EXISTS (
                      SELECT 1 FROM public.message_retention_tags t
                      LEFT JOIN public.retention_policies p ON p.id = t.policy_id
                      WHERE t.message_id = m.id AND t.received_at = m.received_at
                        AND (p.id IS NULL OR p.action = 'hold' OR t.expires_at IS NULL OR t.expires_at > v_now)
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM public.approval_requests a
                      WHERE a.consumer_type = 'mail.external_send' AND a.status IN ('pending', 'approved')
                        AND a.payload->>'p_mailbox_id' = m.mailbox_id::text
                        AND a.payload->>'p_source_message_id' = m.id::text
                        AND CASE
                            WHEN a.payload->>'p_source_received_at' ~
                                 '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$'
                             AND pg_input_is_valid(a.payload->>'p_source_received_at', 'timestamptz')
                            THEN (a.payload->>'p_source_received_at')::timestamptz = m.received_at
                            ELSE true
                        END
                  )
                ORDER BY m.deleted_at, m.id, m.received_at
                LIMIT v_limit
            ) due
            WHERE NOT mb.litigation_hold AND COALESCE(mb.deleted_purge_days, v_inherited) > 0
              AND NOT EXISTS (
                  SELECT 1 FROM public.mailbox_lifecycle ml
                  WHERE ml.mailbox_id = mb.id AND ml.binding_state = 'retained'
                    AND ml.retention_until > v_now
              )
            ORDER BY due.deleted_at, mb.id, due.id, due.received_at
            LIMIT v_limit
        ) batch
        ORDER BY batch.mailbox_id, batch.id, batch.received_at
    LOOP
        -- The shortlist conveys no authority. Lock policy once, then follow
        -- the mailbox-first order of recovery and lifecycle transitions (#481).
        IF v_mailbox IS NULL THEN
            SELECT c.value, c.encrypted INTO v_value, v_encrypted
            FROM public.system_config c WHERE c.key = 'deleted_items_purge_days' FOR SHARE;
        END IF;
        IF v_mailbox IS DISTINCT FROM v_row.mailbox_id THEN
            v_mailbox := v_row.mailbox_id;
            SELECT public.effective_deleted_purge_days(mb.deleted_purge_days, v_value, v_encrypted)
              INTO v_days FROM public.mailboxes mb
             WHERE mb.id = v_mailbox AND NOT mb.litigation_hold FOR UPDATE;
            IF v_days > 0 THEN
                PERFORM 1 FROM public.mailbox_lifecycle ml
                 WHERE ml.mailbox_id = v_mailbox FOR SHARE;
            END IF;
        END IF;
        CONTINUE WHEN v_days IS NULL OR v_days <= 0;

        -- FOR UPDATE also fences new referencing tags through their FK. Lock
        -- existing tag and policy rows before rechecking in a fresh statement.
        PERFORM 1 FROM public.messages m
         WHERE m.mailbox_id = v_mailbox AND m.id = v_row.id AND m.received_at = v_row.received_at
           AND m.is_deleted AND NOT m.held AND m.deleted_at = v_row.deleted_at
           AND public.deleted_message_purge_due(m.deleted_at, v_now, v_days)
         FOR UPDATE;
        CONTINUE WHEN NOT FOUND;
        PERFORM 1 FROM public.message_retention_tags t
        JOIN public.retention_policies p ON p.id = t.policy_id
        WHERE t.message_id = v_row.id AND t.received_at = v_row.received_at
        FOR SHARE OF t, p;

        BEGIN
            DELETE FROM public.messages m
            USING public.mailboxes mb
            WHERE m.mailbox_id = v_mailbox AND m.id = v_row.id AND m.received_at = v_row.received_at
              AND m.is_deleted AND NOT m.held AND m.deleted_at = v_row.deleted_at
              AND public.deleted_message_purge_due(m.deleted_at, v_now, v_days)
              AND mb.id = m.mailbox_id AND NOT mb.litigation_hold
              AND NOT EXISTS (
                  SELECT 1 FROM public.mailbox_lifecycle ml
                  WHERE ml.mailbox_id = m.mailbox_id AND ml.binding_state = 'retained'
                    AND ml.retention_until > v_now
              )
              AND NOT EXISTS (
                  SELECT 1 FROM public.message_retention_tags t
                  LEFT JOIN public.retention_policies p ON p.id = t.policy_id
                  WHERE t.message_id = m.id AND t.received_at = m.received_at
                    AND (p.id IS NULL OR p.action = 'hold' OR t.expires_at IS NULL OR t.expires_at > v_now)
              )
              AND NOT EXISTS (
                  SELECT 1 FROM public.approval_requests a
                  WHERE a.consumer_type = 'mail.external_send' AND a.status IN ('pending', 'approved')
                    AND a.payload->>'p_mailbox_id' = m.mailbox_id::text
                    AND a.payload->>'p_source_message_id' = m.id::text
                    AND CASE
                        WHEN a.payload->>'p_source_received_at' ~
                             '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?(Z|[+-][0-9]{2}:[0-9]{2})$'
                         AND pg_input_is_valid(a.payload->>'p_source_received_at', 'timestamptz')
                        THEN (a.payload->>'p_source_received_at')::timestamptz = m.received_at
                        ELSE true
                    END
              )
            RETURNING m.raw_ref INTO v_raw_ref;
            CONTINUE WHEN NOT FOUND;
        EXCEPTION WHEN SQLSTATE 'BZ015' THEN
            -- Only an actual litigation-hold refusal is a successful skip.
            CONTINUE;
        END;
        v_refs := array_append(v_refs, v_raw_ref);
    END LOOP;

    -- Check the whole returned set only after the last deletion. The separate
    -- object worker rechecks live roots, staging, WORM and queue references.
    IF cardinality(v_refs) > 0 THEN
        INSERT INTO public.orphaned_message_blobs(raw_ref)
        SELECT DISTINCT r.ref FROM unnest(v_refs) AS r(ref)
        WHERE NOT EXISTS (SELECT 1 FROM public.messages m WHERE m.raw_ref = r.ref)
        ORDER BY r.ref
        ON CONFLICT DO NOTHING;
    END IF;
    RETURN cardinality(v_refs);
END;
$$;

REVOKE ALL ON FUNCTION public.purge_deleted_messages() FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.purge_deleted_messages() TO setjoin_worker;

INSERT INTO public.schema_migrations (version) VALUES (7);
