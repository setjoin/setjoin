-- #754 (V011). Deliver rule & rule-template audit metadata projection reducers
-- in place through the direct migration runner in its single transaction.
-- Keep existing invoker identity, OIDs (on owner upgrades), ownership, and grants.
-- No table structure, index, row, or historical audit row is modified.
-- Fresh bootstrap note: public.users/mailboxes/messages/rules carry FORCE RLS in V001,
-- so fresh installs rely on the same superuser/BYPASSRLS bootstrap role assumption as V010.
-- Control flow note: preflight DO never uses RETURN to skip top-level DDL; it records
-- transaction-local OID markers and validates everything in postcondition.
DO $preflight$
DECLARE
    v_owner oid := current_user::regrole;
    v_spec record;
    v_target oid;
BEGIN
    IF current_user <> session_user OR current_user IN ('setjoin_app', 'setjoin_worker') THEN
        RAISE EXCEPTION 'V011 direct migration login required';
    END IF;
    IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
       NOT BETWEEN 1 AND 5000 THEN
        PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
    END IF;
    IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840) THEN
        RAISE EXCEPTION 'V011 operator lock unavailable';
    END IF;
    LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
    IF pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
           IS DISTINCT FROM 'setjoin.schema.v1.771'
       OR (SELECT pg_catalog.array_agg(version ORDER BY version) FROM public.schema_migrations)
           IS DISTINCT FROM ARRAY[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
       OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
           WHERE oid = 'public.schema_migrations'::regclass AND relkind = 'r' AND relowner = v_owner) THEN
        RAISE EXCEPTION 'V011 requires the owned standard V010 prefix';
    END IF;
    IF pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
       OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER') THEN
        RAISE EXCEPTION 'V011 isolated application role required';
    END IF;

    -- Validate all 7 target functions and record pre-image OIDs in transaction-local settings.
    -- Owner branch fails closed on any missing routine, overload, attribute, ACL, or hash drift.
    -- Fresh branch validates absent routines, five empty owned tables, and no non-system rule_templates (V001 pre-seeds built-in is_system = true templates) before top-level DDL runs.
    IF current_user <> 'setjoin_owner' THEN
        IF (SELECT count(*) FROM pg_catalog.pg_class
            WHERE oid IN (
                'public.users'::regclass,
                'public.mailboxes'::regclass,
                'public.messages'::regclass,
                'public.rules'::regclass,
                'public.rule_templates'::regclass,
                'public.admin_audit_log'::regclass
            ) AND relkind IN ('r', 'p') AND relowner = v_owner) <> 6 THEN
            RAISE EXCEPTION 'V011 fresh owned catalog required';
        END IF;
        IF pg_catalog.row_security_active('public.users'::regclass)
           OR pg_catalog.row_security_active('public.mailboxes'::regclass)
           OR pg_catalog.row_security_active('public.messages'::regclass)
           OR pg_catalog.row_security_active('public.rules'::regclass) THEN
            RAISE EXCEPTION 'V011 unrestricted bootstrap visibility required';
        END IF;
        IF EXISTS (SELECT 1 FROM public.users)
           OR EXISTS (SELECT 1 FROM public.mailboxes)
           OR EXISTS (SELECT 1 FROM public.messages)
           OR EXISTS (SELECT 1 FROM public.rules)
           OR EXISTS (SELECT 1 FROM public.rule_templates WHERE is_system IS NOT TRUE)
           OR EXISTS (SELECT 1 FROM public.admin_audit_log) THEN
            RAISE EXCEPTION 'V011 empty bootstrap required';
        END IF;
    ELSE
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles
                        WHERE oid = v_owner AND rolcanlogin
                          AND NOT (rolsuper OR rolbypassrls OR rolcreatedb)) THEN
            RAISE EXCEPTION 'V011 isolated migration owner required';
        END IF;
    END IF;

    FOR v_spec IN
        SELECT * FROM (VALUES
        ('rule_config_create', 'public.rule_config_create(bigint,bigint,text,boolean,integer,text,boolean,jsonb,jsonb,boolean)', 10, ARRAY['p_actor','p_mailbox_id','p_name','p_enabled','p_priority','p_run_on','p_is_transport','p_conditions','p_actions','p_stop']::text[], 'bigint'::regtype, 'd5f995071e120c50cb4b9a36d7f5a4625d1f2cb79b694027b3db845027ce4526', '93542316f11fce19fa518631bba5561f4e8edde4a40af79ed61be3c191982fef', 'setjoin.v011_oid_rule_config_create'),
        ('rule_config_delete', 'public.rule_config_delete(bigint,bigint)', 2, ARRAY['p_actor','p_rule_id']::text[], 'boolean'::regtype, 'f605dd3c038652129279e0d7d9b2b45de0de97040e6e63006dd4b664a629b14c', '8e7b310f4d8b49b1bea15f861e8dea77fc8b9cdcca1883b16a297f5e76916214', 'setjoin.v011_oid_rule_config_delete'),
        ('rule_config_template_create', 'public.rule_config_template_create(bigint,bigint,text,jsonb,jsonb)', 5, ARRAY['p_actor','p_mailbox_id','p_name','p_conditions','p_actions']::text[], 'bigint'::regtype, '1834a5b9603503d6f655a750ba0355489dcf2609a4a410178d3a337b594a430e', 'ccf0454bdc0094fbbc303d293b5b15dd251835d5a1f827b035a442589e4d4587', 'setjoin.v011_oid_rule_config_template_create'),
        ('rule_config_update', 'public.rule_config_update(bigint,bigint,bigint,text,boolean,integer,text,boolean,jsonb,jsonb,boolean)', 11, ARRAY['p_actor','p_rule_id','p_mailbox_id','p_name','p_enabled','p_priority','p_run_on','p_is_transport','p_conditions','p_actions','p_stop']::text[], 'boolean'::regtype, 'b94b888ff2d18bf2eb3ed99b5e4a175ff31a06c1d490b9439ca783f58cfd6f02', '684915b6a49074983ff1995b9792385cb689756bdbfac58f4896c6a222f93b22', 'setjoin.v011_oid_rule_config_update'),
        ('rule_template_create', 'public.rule_template_create(bigint,text,text,text,jsonb,jsonb,jsonb,boolean,integer)', 9, ARRAY['p_actor','p_name','p_description','p_category','p_conditions','p_actions','p_parameters','p_enabled','p_sort_order']::text[], 'bigint'::regtype, 'f0acb46242edad98e8dd7f233f5ce866d04d3be8a0ec335cfd8d651717c0d1d8', 'd0339bb2509410a32755c8c72445fbaaa738838b05b0613b8685f6de1c2e28e1', 'setjoin.v011_oid_rule_template_create'),
        ('rule_template_update', 'public.rule_template_update(bigint,bigint,text,text,boolean,text,jsonb,jsonb,jsonb,boolean,integer)', 11, ARRAY['p_actor','p_id','p_name','p_description','p_description_present','p_category','p_conditions','p_actions','p_parameters','p_enabled','p_sort_order']::text[], 'boolean'::regtype, '76a8fafeb536f04b0e13d588d641976863c05ef3d70c3d0949ecd75ad09c0b26', '86662d3f36147e6c38c8caa49d949be366d8d1945527ad0f335edbed9274efc9', 'setjoin.v011_oid_rule_template_update'),
        ('rule_template_delete', 'public.rule_template_delete(bigint,bigint)', 2, ARRAY['p_actor','p_id']::text[], 'boolean'::regtype, '69e26e9508268cf407c3abeeda35d54bdd8df2620da272df525cf44ea60a9f8f', 'd0faf990399438d40c280a31c3f1e38f60448d1d34b433bca1775841ca803876', 'setjoin.v011_oid_rule_template_delete')
        ) AS t(fname, sig, nargs, argnames, rettype, old_sha, new_sha, cfg_key)
    LOOP
        v_target := pg_catalog.to_regprocedure(v_spec.sig);
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc
                   WHERE pronamespace = 'public'::regnamespace
                     AND proname = v_spec.fname
                     AND oid IS DISTINCT FROM v_target) THEN
            RAISE EXCEPTION 'V011 unexpected overload or shadow routine: %', v_spec.fname;
        END IF;
        IF current_user <> 'setjoin_owner' THEN
            IF v_target IS NOT NULL THEN
                RAISE EXCEPTION 'V011 fresh bootstrap routine already exists: %', v_spec.fname;
            END IF;
            PERFORM pg_catalog.set_config(v_spec.cfg_key, '', true);
        ELSE
            IF v_target IS NULL THEN
                RAISE EXCEPTION 'V011 installed routine missing: %', v_spec.fname;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM pg_catalog.pg_proc AS p
                JOIN pg_catalog.pg_language AS l ON l.oid = p.prolang
                WHERE p.oid = v_target AND p.proowner = v_owner AND p.prokind = 'f'
                  AND l.lanname = 'plpgsql' AND p.prorettype = v_spec.rettype
                  AND NOT p.prosecdef AND NOT p.proretset AND NOT p.proleakproof
                  AND NOT p.proisstrict AND p.provolatile = 'v' AND p.proparallel = 'u'
                  AND p.prosupport = 0 AND p.provariadic = 0 AND p.proconfig IS NULL
                  AND p.proallargtypes IS NULL AND p.proargmodes IS NULL
                  AND p.pronargs = v_spec.nargs AND p.pronargdefaults = 0
                  AND p.proargnames = v_spec.argnames
                  AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d
                                  WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                                    AND d.objid = p.oid AND d.deptype IN ('e', 'x'))
                  AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex')
                      IN (v_spec.old_sha, v_spec.new_sha)
                  AND (SELECT count(*) = 3 AND count(DISTINCT a.grantee) = 3
                              AND bool_and(a.grantor = v_owner AND NOT a.is_grantable
                                           AND a.privilege_type = 'EXECUTE'
                                           AND a.grantee IN (v_owner, 'setjoin_app'::regrole, 'setjoin_worker'::regrole))
                         FROM pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a)
                  AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
                  AND pg_catalog.has_function_privilege('setjoin_worker', p.oid, 'EXECUTE')
            ) THEN
                RAISE EXCEPTION 'V011 incompatible installed routine: %', v_spec.fname;
            END IF;
            PERFORM pg_catalog.set_config(v_spec.cfg_key, v_target::text, true);
        END IF;
    END LOOP;
END;
$preflight$;

-- rule_config_create (from sql/reducers/rule_config_create.sql)
CREATE OR REPLACE FUNCTION public.rule_config_create(
    p_actor         BIGINT,
    p_mailbox_id    BIGINT,
    p_name          TEXT,
    p_enabled       BOOLEAN,
    p_priority      INT,
    p_run_on        TEXT,
    p_is_transport  BOOLEAN,
    p_conditions    JSONB,
    p_actions       JSONB,
    p_stop          BOOLEAN
) RETURNS BIGINT AS $$
DECLARE
    v_id BIGINT;
    v_after JSONB;
BEGIN
    IF NULLIF(btrim(COALESCE(p_name, '')), '') IS NULL THEN
        RAISE EXCEPTION 'rule name required'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"name required"}';
    END IF;
    IF COALESCE(p_is_transport, FALSE) THEN
        PERFORM public.rule_template_require_pipeline(p_actor);
    ELSIF p_mailbox_id IS NULL THEN
        RAISE EXCEPTION 'mailbox_id required for non-transport rules'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments"}';
    END IF;
    IF NOT COALESCE(p_is_transport, FALSE) THEN
        PERFORM 1 FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'mailbox not found'
                USING ERRCODE='BZ162', HINT='{"type":"invalidArguments","detail":"mailbox not found"}';
        END IF;
        IF (SELECT count(*) FROM public.rules WHERE mailbox_id = p_mailbox_id AND NOT is_transport_rule)
           >= 100 THEN
            RAISE check_violation USING MESSAGE = 'rule limit reached for this mailbox', HINT = 'personal_rule_cap';
        END IF;
    END IF;

    PERFORM public.rule_validate_conditions(p_conditions, false);
    PERFORM public.rule_validate_actions(p_actions, false);

    INSERT INTO rules (mailbox_id, name, enabled, priority, run_on, is_transport_rule,
                       conditions, actions, stop_processing)
    VALUES (p_mailbox_id, p_name, COALESCE(p_enabled, TRUE), COALESCE(p_priority, 0),
            COALESCE(NULLIF(p_run_on, ''), 'server'), COALESCE(p_is_transport, FALSE),
            p_conditions, p_actions, COALESCE(p_stop, FALSE))
    RETURNING id, jsonb_build_object('mailbox_id', mailbox_id, 'is_transport_rule', is_transport_rule,
                                     'enabled', enabled, 'priority', priority)
    INTO v_id, v_after;

    -- #754: names and programs stay on the rule, including forwarding rules.
    PERFORM audit_write(p_actor, 'rule_config_create', 'rule', v_id,
                        NULL, v_after, NULL, NULL, 'core');

    IF NOT COALESCE(p_is_transport, FALSE) THEN
        PERFORM public.rule_personal_changed(p_mailbox_id, p_actor, 'rule.create', v_id);
    END IF;

    RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- rule_config_delete (from sql/reducers/rule_config_delete.sql)
CREATE OR REPLACE FUNCTION public.rule_config_delete(
    p_actor   BIGINT,
    p_rule_id BIGINT
) RETURNS BOOLEAN AS $$
DECLARE
    v_before jsonb;
    v_mailbox_id bigint;
    v_is_transport boolean;
    v_lock_mailbox_id bigint;
    v_lock_is_transport boolean;
    v_attempts int := 0;
BEGIN
    -- Lock owning mailbox before locking/deleting the rule so concurrent
    -- rule_personal_update / rule_personal_changed FK locks never invert order.
    -- Wrap each lock attempt in a subtransaction so a scope-change retry releases
    -- any stale mailbox FOR UPDATE lock before re-acquiring on retry.
    LOOP
        v_attempts := v_attempts + 1;
        IF v_attempts > 8 THEN
            RAISE EXCEPTION 'concurrent rule scope change' USING ERRCODE = '40001';
        END IF;

        BEGIN
            SELECT r.mailbox_id, r.is_transport_rule
              INTO v_lock_mailbox_id, v_lock_is_transport
              FROM public.rules r
              LEFT JOIN public.mailboxes m
                ON m.id = r.mailbox_id AND m.user_id = p_actor
             WHERE r.id = p_rule_id
               AND (
                 (NOT r.is_transport_rule AND m.id IS NOT NULL)
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
               );
            IF NOT FOUND THEN
                RETURN FALSE;
            END IF;

            IF NOT COALESCE(v_lock_is_transport, FALSE) AND v_lock_mailbox_id IS NOT NULL THEN
                PERFORM 1
                  FROM public.mailboxes
                 WHERE id = v_lock_mailbox_id
                   AND user_id = p_actor
                   FOR UPDATE;
            END IF;

            DELETE FROM public.rules r
             WHERE r.id = p_rule_id
               AND r.mailbox_id IS NOT DISTINCT FROM v_lock_mailbox_id
               AND r.is_transport_rule IS NOT DISTINCT FROM v_lock_is_transport
               AND (
                 (NOT r.is_transport_rule AND r.mailbox_id IN (
                      SELECT id FROM public.mailboxes WHERE user_id = p_actor
                  ))
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
               )
            RETURNING r.mailbox_id,
                      r.is_transport_rule,
                      jsonb_build_object('mailbox_id', r.mailbox_id,
                                         'is_transport_rule', r.is_transport_rule)
              INTO v_mailbox_id, v_is_transport, v_before;

            IF FOUND THEN
                EXIT;
            END IF;

            PERFORM 1
              FROM public.rules r
              LEFT JOIN public.mailboxes m
                ON m.id = r.mailbox_id AND m.user_id = p_actor
             WHERE r.id = p_rule_id
               AND (
                 (NOT r.is_transport_rule AND m.id IS NOT NULL)
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
               );
            IF NOT FOUND THEN
                RAISE EXCEPTION '__rule_scope_missing__' USING ERRCODE = 'P0001';
            END IF;
            RAISE EXCEPTION '__rule_scope_retry__' USING ERRCODE = 'P0001';
        EXCEPTION WHEN SQLSTATE 'P0001' THEN
            IF SQLERRM = '__rule_scope_missing__' THEN
                RETURN FALSE;
            ELSIF SQLERRM = '__rule_scope_retry__' THEN
                NULL;
            ELSE
                RAISE;
            END IF;
        END;
    END LOOP;

    -- WP3 audit coverage: configuration deletion (core).
    PERFORM audit_write(
        p_actor, 'rule_config_delete', 'rule', p_rule_id,
        v_before, NULL, NULL, NULL, 'core');

    IF NOT COALESCE(v_is_transport, FALSE) AND v_mailbox_id IS NOT NULL THEN
        PERFORM public.rule_personal_changed(v_mailbox_id, p_actor, 'rule.delete', p_rule_id);
    END IF;

    RETURN TRUE;
END;
$$ LANGUAGE plpgsql;

-- rule_config_template_create (from sql/reducers/rule_config_template_create.sql)
CREATE OR REPLACE FUNCTION public.rule_config_template_create(
    p_actor       BIGINT,
    p_mailbox_id  BIGINT,
    p_name        TEXT,
    p_conditions  JSONB,
    p_actions     JSONB
) RETURNS BIGINT AS $$
DECLARE
    v_id BIGINT;
    v_after JSONB;
BEGIN
    PERFORM public.rule_template_require_pipeline(p_actor);
    IF p_mailbox_id IS NULL OR p_mailbox_id <= 0
       OR NOT public.rule_personal_can_create(p_mailbox_id, p_actor) THEN
        RAISE EXCEPTION 'mailbox_id required for template instantiation'
            USING ERRCODE='BZ162', HINT='{"type":"invalidArguments"}';
    END IF;

    PERFORM public.rule_validate_conditions(p_conditions, false);
    PERFORM public.rule_validate_actions(p_actions, false);

    INSERT INTO rules (mailbox_id, name, enabled, priority, run_on, conditions, actions, stop_processing)
    VALUES (p_mailbox_id, p_name, TRUE, 0, 'server', p_conditions, p_actions, FALSE)
    RETURNING id, jsonb_build_object('mailbox_id', mailbox_id, 'source', 'template')
    INTO v_id, v_after;

    -- WP3 audit coverage: template instantiation writes a rule (core).
    PERFORM audit_write(p_actor, 'rule_config_template_create', 'rule', v_id,
                        NULL, v_after, NULL, NULL, 'core');

    PERFORM public.rule_personal_changed(p_mailbox_id, p_actor, 'rule.create', v_id);
    RETURN v_id;
END;
$$ LANGUAGE plpgsql;

-- rule_config_update (from sql/reducers/rule_config_update.sql)
CREATE OR REPLACE FUNCTION public.rule_config_update(
    p_actor         BIGINT,
    p_rule_id       BIGINT,
    p_mailbox_id    BIGINT,
    p_name          TEXT,
    p_enabled       BOOLEAN,
    p_priority      INT,
    p_run_on        TEXT,
    p_is_transport  BOOLEAN,
    p_conditions    JSONB,
    p_actions       JSONB,
    p_stop          BOOLEAN
) RETURNS BOOLEAN AS $$
DECLARE
    v_before jsonb;
    v_after jsonb;
    v_old_mailbox bigint;
    v_mailbox bigint;
    v_transport boolean;
    v_was_personal boolean;
    v_conditions jsonb;
    v_cand_mailbox bigint;
    v_cand_transport boolean;
    v_cand_target bigint;
    v_has_pipeline boolean;
    v_locked_mailboxes bigint[];
    v_mb_id bigint;
    v_attempts int := 0;
BEGIN
    -- Zero is the protocol adapter's sentinel for an explicitly cleared
    -- mailbox. SQL NULL remains "omitted" for forwarding and other callers.
    -- Lock affected mailboxes in deterministic order BEFORE locking public.rules
    -- so personal mutations and admin transfers/sync never invert lock order.
    -- Wrap each lock attempt in a subtransaction so a scope-change retry releases
    -- all FOR UPDATE locks cleanly before re-acquiring in ascending mailbox order.
    LOOP
        v_attempts := v_attempts + 1;
        IF v_attempts > 8 THEN
            RAISE EXCEPTION 'concurrent rule scope change' USING ERRCODE = '40001';
        END IF;

        BEGIN
            SELECT r.mailbox_id, r.is_transport_rule
              INTO v_cand_mailbox, v_cand_transport
              FROM public.rules r
              LEFT JOIN public.mailboxes m
                ON m.id = r.mailbox_id AND m.user_id = p_actor
             WHERE r.id = p_rule_id
               AND (
                 m.id IS NOT NULL
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND public.rule_has_global_pipeline(p_actor))
               );
            IF NOT FOUND THEN
                RETURN false;
            END IF;

            v_cand_target := NULLIF(COALESCE(p_mailbox_id, v_cand_mailbox), 0);
            v_has_pipeline := public.rule_has_global_pipeline(p_actor);
            v_locked_mailboxes := ARRAY[]::bigint[];
            FOR v_mb_id IN
                SELECT m.id
                  FROM public.mailboxes m
                 WHERE m.id = ANY(ARRAY[v_cand_mailbox, v_cand_target])
                   AND (
                     (m.id = v_cand_mailbox AND m.user_id = p_actor)
                     OR (m.id = v_cand_target AND (m.user_id = p_actor OR v_has_pipeline))
                   )
                 ORDER BY m.id
                 FOR UPDATE
            LOOP
                v_locked_mailboxes := array_append(v_locked_mailboxes, v_mb_id);
            END LOOP;

            IF v_cand_mailbox IS NOT NULL AND NOT (v_cand_mailbox = ANY(v_locked_mailboxes)) THEN
                RAISE EXCEPTION '__rule_scope_missing__' USING ERRCODE = 'P0001';
            END IF;
            IF v_cand_target IS NOT NULL
               AND NOT COALESCE(p_is_transport, v_cand_transport)
               AND NOT (v_cand_target = ANY(v_locked_mailboxes)) THEN
                IF NOT v_has_pipeline THEN
                    RAISE insufficient_privilege USING MESSAGE = 'not authorized for target mailbox';
                END IF;
                RAISE EXCEPTION 'mailbox not found'
                    USING ERRCODE = 'BZ162', HINT = '{"type":"invalidArguments","detail":"mailbox not found"}';
            END IF;

            WITH locked AS MATERIALIZED (
                SELECT mailbox_id, is_transport_rule, enabled, priority, conditions
                FROM public.rules
                WHERE id = p_rule_id
                  AND mailbox_id IS NOT DISTINCT FROM v_cand_mailbox
                  AND is_transport_rule IS NOT DISTINCT FROM v_cand_transport
                  AND (
                    mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id = p_actor)
                    OR (is_transport_rule AND mailbox_id IS NULL AND v_has_pipeline)
                  )
                FOR UPDATE
            )
            SELECT jsonb_build_object('mailbox_id', mailbox_id,
                       'is_transport_rule', is_transport_rule, 'enabled', enabled, 'priority', priority),
                   mailbox_id,
                   NULLIF(COALESCE(p_mailbox_id, mailbox_id), 0),
                   COALESCE(p_is_transport, is_transport_rule), NOT is_transport_rule,
                   COALESCE(p_conditions, conditions)
            INTO v_before, v_old_mailbox, v_mailbox, v_transport, v_was_personal, v_conditions FROM locked;
            IF FOUND THEN
                EXIT;
            END IF;

            PERFORM 1
              FROM public.rules r
              LEFT JOIN public.mailboxes m
                ON m.id = r.mailbox_id AND m.user_id = p_actor
             WHERE r.id = p_rule_id
               AND (
                 m.id IS NOT NULL
                 OR (r.is_transport_rule AND r.mailbox_id IS NULL AND v_has_pipeline)
               );
            IF NOT FOUND THEN
                RAISE EXCEPTION '__rule_scope_missing__' USING ERRCODE = 'P0001';
            END IF;
            RAISE EXCEPTION '__rule_scope_retry__' USING ERRCODE = 'P0001';
        EXCEPTION WHEN SQLSTATE 'P0001' THEN
            IF SQLERRM = '__rule_scope_missing__' THEN
                RETURN false;
            ELSIF SQLERRM = '__rule_scope_retry__' THEN
                NULL;
            ELSE
                RAISE;
            END IF;
        END;
    END LOOP;

    IF v_transport IS DISTINCT FROM (v_mailbox IS NULL) THEN
        RAISE invalid_text_representation USING MESSAGE = 'mailbox scope does not match rule type';
    END IF;
    IF v_transport THEN
        PERFORM public.rule_template_require_pipeline(p_actor);
    ELSIF NOT v_was_personal OR v_mailbox IS DISTINCT FROM v_old_mailbox THEN
        IF (SELECT count(*) FROM public.rules WHERE mailbox_id = v_mailbox AND NOT is_transport_rule)
           >= 100 THEN
            RAISE check_violation USING MESSAGE = 'rule limit reached for this mailbox', HINT = 'personal_rule_cap';
        END IF;
    END IF;
    -- A scope-only conversion retains the locked program. Personal protected
    -- leaves cannot be promoted into a transport rule by omitting conditions.
    IF p_conditions IS NOT NULL OR (v_transport AND v_was_personal) THEN
        PERFORM public.rule_validate_conditions(v_conditions, false);
    END IF;
    IF p_actions IS NOT NULL THEN
        PERFORM public.rule_validate_actions(p_actions, false);
    END IF;

    UPDATE public.rules r SET
        mailbox_id = v_mailbox, is_transport_rule = v_transport,
        name = COALESCE(NULLIF(p_name, ''), r.name),
        enabled = COALESCE(p_enabled, r.enabled),
        priority = COALESCE(p_priority, r.priority),
        run_on = COALESCE(NULLIF(p_run_on, ''), r.run_on),
        conditions = v_conditions,
        actions = COALESCE(p_actions, r.actions),
        stop_processing = COALESCE(p_stop, r.stop_processing),
        updated_at = now()
    WHERE r.id = p_rule_id
      AND (r.mailbox_id IS NULL AND r.is_transport_rule AND public.rule_has_global_pipeline(p_actor)
           OR r.mailbox_id IN (SELECT id FROM public.mailboxes WHERE user_id = p_actor))
      AND (
           (v_transport AND public.rule_has_global_pipeline(p_actor))
           OR (NOT v_transport AND EXISTS (
               SELECT 1 FROM public.mailboxes dst
                WHERE dst.id = v_mailbox
                  AND (dst.user_id = p_actor OR public.rule_has_global_pipeline(p_actor))
           ))
      )
    RETURNING jsonb_build_object('mailbox_id', r.mailbox_id,
        'is_transport_rule', r.is_transport_rule, 'enabled', r.enabled, 'priority', r.priority)
    INTO v_after;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.audit_write(p_actor, 'rule_config_update', 'rule', p_rule_id,
        v_before, v_after, NULL, NULL, 'core');
    IF NOT v_transport THEN
        PERFORM public.rule_personal_changed(v_mailbox, p_actor, 'rule.update', p_rule_id);
    END IF;
    IF v_was_personal AND (v_transport OR v_mailbox IS DISTINCT FROM v_old_mailbox) THEN
        PERFORM public.rule_personal_changed(v_old_mailbox, p_actor, 'rule.delete', p_rule_id);
    END IF;
    RETURN true;
END;
$$ LANGUAGE plpgsql;

-- rule_template_create (from sql/reducers/rule_template_crud.sql)
CREATE OR REPLACE FUNCTION public.rule_template_create(
    p_actor bigint, p_name text, p_description text, p_category text, p_conditions jsonb,
    p_actions jsonb, p_parameters jsonb, p_enabled boolean, p_sort_order integer
) RETURNS bigint LANGUAGE plpgsql SECURITY INVOKER AS $$
DECLARE
    v_id bigint;
    v_after jsonb;
BEGIN
    PERFORM public.rule_template_require_pipeline(p_actor);
    PERFORM public.rule_validate_conditions(p_conditions, false, true);
    PERFORM public.rule_validate_actions(p_actions, false, true);
    PERFORM public.rule_template_validate_bindings(p_conditions, p_actions, COALESCE(p_parameters, '[]'));
    INSERT INTO public.rule_templates(name, description, category, conditions, actions, parameters, enabled, sort_order)
    VALUES (p_name, p_description, p_category, p_conditions, p_actions,
            COALESCE(p_parameters, '[]'), COALESCE(p_enabled, true), COALESCE(p_sort_order, 0))
    RETURNING id, jsonb_build_object('enabled', enabled, 'sort_order', sort_order)
    INTO v_id, v_after;

    PERFORM public.audit_write(p_actor, 'rule_template_create', 'rule_template', v_id,
        NULL, v_after, NULL, NULL, 'core');
    RETURN v_id;
END;
$$;

-- rule_template_update (from sql/reducers/rule_template_crud.sql)
CREATE OR REPLACE FUNCTION public.rule_template_update(
    p_actor bigint, p_id bigint, p_name text, p_description text, p_description_present boolean,
    p_category text, p_conditions jsonb, p_actions jsonb, p_parameters jsonb,
    p_enabled boolean, p_sort_order integer
) RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER AS $$
DECLARE
    v_before public.rule_templates%ROWTYPE;
    v_after public.rule_templates%ROWTYPE;
BEGIN
    PERFORM public.rule_template_require_pipeline(p_actor);
    SELECT * INTO v_before FROM public.rule_templates WHERE id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    -- System programs and metadata are immutable. Availability and ordering
    -- are administrator preferences even for the built-in templates.
    IF NOT v_before.is_system THEN
        IF p_conditions IS NOT NULL THEN
            PERFORM public.rule_validate_conditions(p_conditions, false, true);
        END IF;
        IF p_actions IS NOT NULL THEN
            PERFORM public.rule_validate_actions(p_actions, false, true);
        END IF;
        IF p_conditions IS NOT NULL OR p_actions IS NOT NULL OR p_parameters IS NOT NULL THEN
            PERFORM public.rule_template_validate_bindings(
                COALESCE(p_conditions, v_before.conditions), COALESCE(p_actions, v_before.actions),
                COALESCE(p_parameters, v_before.parameters));
        END IF;
    END IF;
    UPDATE public.rule_templates SET
        name = CASE WHEN is_system THEN name ELSE COALESCE(p_name, name) END,
        description = CASE WHEN NOT is_system AND p_description_present THEN p_description ELSE description END,
        category = CASE WHEN is_system THEN category ELSE COALESCE(p_category, category) END,
        conditions = CASE WHEN is_system THEN conditions ELSE COALESCE(p_conditions, conditions) END,
        actions = CASE WHEN is_system THEN actions ELSE COALESCE(p_actions, actions) END,
        parameters = CASE WHEN is_system THEN parameters ELSE COALESCE(p_parameters, parameters) END,
        enabled = COALESCE(p_enabled, enabled), sort_order = COALESCE(p_sort_order, sort_order),
        updated_at = now()
    WHERE id = p_id RETURNING * INTO v_after;

    PERFORM public.audit_write(p_actor, 'rule_template_update', 'rule_template', p_id,
        jsonb_build_object('enabled', v_before.enabled, 'sort_order', v_before.sort_order),
        jsonb_build_object('enabled', v_after.enabled, 'sort_order', v_after.sort_order),
        NULL, NULL, 'core');
    RETURN true;
END;
$$;

-- rule_template_delete (from sql/reducers/rule_template_crud.sql)
CREATE OR REPLACE FUNCTION public.rule_template_delete(p_actor bigint, p_id bigint)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER AS $$
DECLARE
    v_before jsonb;
BEGIN
    PERFORM public.rule_template_require_pipeline(p_actor);
    DELETE FROM public.rule_templates WHERE id = p_id AND NOT is_system
    RETURNING jsonb_build_object('enabled', enabled, 'sort_order', sort_order) INTO v_before;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM public.audit_write(p_actor, 'rule_template_delete', 'rule_template', p_id,
        v_before, NULL, NULL, NULL, 'core');
    RETURN true;
END;
$$;

-- Deliberately explicit top-level idempotent ACL enforcement on both owner and fresh paths
-- (differs from V010, which only ran REVOKE/GRANT inside postcondition on the fresh branch).
REVOKE ALL ON FUNCTION public.rule_config_create(bigint,bigint,text,boolean,integer,text,boolean,jsonb,jsonb,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_config_create(bigint,bigint,text,boolean,integer,text,boolean,jsonb,jsonb,boolean) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.rule_config_delete(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_config_delete(bigint,bigint) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.rule_config_template_create(bigint,bigint,text,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_config_template_create(bigint,bigint,text,jsonb,jsonb) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.rule_config_update(bigint,bigint,bigint,text,boolean,integer,text,boolean,jsonb,jsonb,boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_config_update(bigint,bigint,bigint,text,boolean,integer,text,boolean,jsonb,jsonb,boolean) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.rule_template_create(bigint,text,text,text,jsonb,jsonb,jsonb,boolean,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_template_create(bigint,text,text,text,jsonb,jsonb,jsonb,boolean,integer) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.rule_template_update(bigint,bigint,text,text,boolean,text,jsonb,jsonb,jsonb,boolean,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_template_update(bigint,bigint,text,text,boolean,text,jsonb,jsonb,jsonb,boolean,integer) TO setjoin_app, setjoin_worker;
REVOKE ALL ON FUNCTION public.rule_template_delete(bigint,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.rule_template_delete(bigint,bigint) TO setjoin_app, setjoin_worker;

DO $postcondition$
DECLARE
    v_owner oid := current_user::regrole;
    v_spec record;
    v_target oid;
    v_previous text;
BEGIN
    IF current_user <> session_user THEN
        RAISE EXCEPTION 'V011 direct migration login required';
    END IF;
    FOR v_spec IN
        SELECT * FROM (VALUES
        ('rule_config_create', 'public.rule_config_create(bigint,bigint,text,boolean,integer,text,boolean,jsonb,jsonb,boolean)', 10, ARRAY['p_actor','p_mailbox_id','p_name','p_enabled','p_priority','p_run_on','p_is_transport','p_conditions','p_actions','p_stop']::text[], 'bigint'::regtype, 'd5f995071e120c50cb4b9a36d7f5a4625d1f2cb79b694027b3db845027ce4526', '93542316f11fce19fa518631bba5561f4e8edde4a40af79ed61be3c191982fef', 'setjoin.v011_oid_rule_config_create'),
        ('rule_config_delete', 'public.rule_config_delete(bigint,bigint)', 2, ARRAY['p_actor','p_rule_id']::text[], 'boolean'::regtype, 'f605dd3c038652129279e0d7d9b2b45de0de97040e6e63006dd4b664a629b14c', '8e7b310f4d8b49b1bea15f861e8dea77fc8b9cdcca1883b16a297f5e76916214', 'setjoin.v011_oid_rule_config_delete'),
        ('rule_config_template_create', 'public.rule_config_template_create(bigint,bigint,text,jsonb,jsonb)', 5, ARRAY['p_actor','p_mailbox_id','p_name','p_conditions','p_actions']::text[], 'bigint'::regtype, '1834a5b9603503d6f655a750ba0355489dcf2609a4a410178d3a337b594a430e', 'ccf0454bdc0094fbbc303d293b5b15dd251835d5a1f827b035a442589e4d4587', 'setjoin.v011_oid_rule_config_template_create'),
        ('rule_config_update', 'public.rule_config_update(bigint,bigint,bigint,text,boolean,integer,text,boolean,jsonb,jsonb,boolean)', 11, ARRAY['p_actor','p_rule_id','p_mailbox_id','p_name','p_enabled','p_priority','p_run_on','p_is_transport','p_conditions','p_actions','p_stop']::text[], 'boolean'::regtype, 'b94b888ff2d18bf2eb3ed99b5e4a175ff31a06c1d490b9439ca783f58cfd6f02', '684915b6a49074983ff1995b9792385cb689756bdbfac58f4896c6a222f93b22', 'setjoin.v011_oid_rule_config_update'),
        ('rule_template_create', 'public.rule_template_create(bigint,text,text,text,jsonb,jsonb,jsonb,boolean,integer)', 9, ARRAY['p_actor','p_name','p_description','p_category','p_conditions','p_actions','p_parameters','p_enabled','p_sort_order']::text[], 'bigint'::regtype, 'f0acb46242edad98e8dd7f233f5ce866d04d3be8a0ec335cfd8d651717c0d1d8', 'd0339bb2509410a32755c8c72445fbaaa738838b05b0613b8685f6de1c2e28e1', 'setjoin.v011_oid_rule_template_create'),
        ('rule_template_update', 'public.rule_template_update(bigint,bigint,text,text,boolean,text,jsonb,jsonb,jsonb,boolean,integer)', 11, ARRAY['p_actor','p_id','p_name','p_description','p_description_present','p_category','p_conditions','p_actions','p_parameters','p_enabled','p_sort_order']::text[], 'boolean'::regtype, '76a8fafeb536f04b0e13d588d641976863c05ef3d70c3d0949ecd75ad09c0b26', '86662d3f36147e6c38c8caa49d949be366d8d1945527ad0f335edbed9274efc9', 'setjoin.v011_oid_rule_template_update'),
        ('rule_template_delete', 'public.rule_template_delete(bigint,bigint)', 2, ARRAY['p_actor','p_id']::text[], 'boolean'::regtype, '69e26e9508268cf407c3abeeda35d54bdd8df2620da272df525cf44ea60a9f8f', 'd0faf990399438d40c280a31c3f1e38f60448d1d34b433bca1775841ca803876', 'setjoin.v011_oid_rule_template_delete')
        ) AS t(fname, sig, nargs, argnames, rettype, old_sha, new_sha, cfg_key)
    LOOP
        v_target := pg_catalog.to_regprocedure(v_spec.sig);
        v_previous := pg_catalog.current_setting(v_spec.cfg_key);
        IF v_target IS NULL
           OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc
                      WHERE pronamespace = 'public'::regnamespace
                        AND proname = v_spec.fname
                        AND oid <> v_target) THEN
            RAISE EXCEPTION 'V011 unexpected routine identity: %', v_spec.fname;
        END IF;
        IF current_user <> 'setjoin_owner' THEN
            IF v_previous IS DISTINCT FROM '' THEN
                RAISE EXCEPTION 'V011 unexpected fresh pre-image OID: %', v_spec.fname;
            END IF;
        ELSIF v_previous IS DISTINCT FROM v_target::text THEN
            RAISE EXCEPTION 'V011 changed installed routine identity: %', v_spec.fname;
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_proc AS p
            JOIN pg_catalog.pg_language AS l ON l.oid = p.prolang
            WHERE p.oid = v_target AND p.proowner = v_owner AND p.prokind = 'f'
              AND l.lanname = 'plpgsql' AND p.prorettype = v_spec.rettype
              AND NOT p.prosecdef AND NOT p.proretset AND NOT p.proleakproof
              AND NOT p.proisstrict AND p.provolatile = 'v' AND p.proparallel = 'u'
              AND p.prosupport = 0 AND p.provariadic = 0 AND p.proconfig IS NULL
              AND p.proallargtypes IS NULL AND p.proargmodes IS NULL
              AND p.pronargs = v_spec.nargs AND p.pronargdefaults = 0
              AND p.proargnames = v_spec.argnames
              AND NOT EXISTS (SELECT FROM pg_catalog.pg_depend d
                              WHERE d.classid = 'pg_catalog.pg_proc'::regclass
                                AND d.objid = p.oid AND d.deptype IN ('e', 'x'))
              AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc, 'UTF8')), 'hex')
                  = v_spec.new_sha
              AND (SELECT count(*) = 3 AND count(DISTINCT a.grantee) = 3
                          AND bool_and(a.grantor = v_owner AND NOT a.is_grantable
                                       AND a.privilege_type = 'EXECUTE'
                                       AND a.grantee IN (v_owner, 'setjoin_app'::regrole, 'setjoin_worker'::regrole))
                     FROM pg_catalog.aclexplode(coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a)
              AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE')
              AND pg_catalog.has_function_privilege('setjoin_worker', p.oid, 'EXECUTE')
        ) THEN
            RAISE EXCEPTION 'V011 routine delivery not confirmed: %', v_spec.fname;
        END IF;
    END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (11);
