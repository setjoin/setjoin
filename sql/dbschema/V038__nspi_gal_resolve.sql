SET LOCAL search_path = pg_catalog, public, pg_temp;
DO $preflight$
BEGIN
  IF current_user <> session_user OR (current_user <> 'setjoin_owner' AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = current_user AND rolsuper))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V038 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout', '5s', true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
    RAISE EXCEPTION 'V038 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37] THEN
    RAISE EXCEPTION 'V038 requires the V037 prefix';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_owner'
                 AND NOT (rolsuper OR rolbypassrls))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                 AND rolbypassrls AND NOT rolsuper)
     OR NOT pg_catalog.pg_has_role(current_user, 'setjoin_worker', 'USAGE')
     OR NOT pg_catalog.pg_has_role(current_user, 'setjoin_worker', 'SET')
     OR pg_catalog.pg_has_role('setjoin_worker', 'setjoin_owner', 'MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_worker', 'MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app', 'setjoin_owner', 'MEMBER')
     OR pg_catalog.has_database_privilege('setjoin_app', current_database(), 'CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app', 'public', 'CREATE') THEN
    RAISE EXCEPTION 'V038 requires isolated application and worker roles';
  END IF;
  IF pg_catalog.to_regclass('public.address_book_list_members') IS NOT NULL
     OR pg_catalog.to_regprocedure('public.ablm_member_guard()') IS NOT NULL
     OR pg_catalog.to_regprocedure('public.address_book_list_member_apply(bigint,bigint,boolean)') IS NOT NULL
     OR pg_catalog.to_regprocedure('public.nspi_viewer_policy_resolve(bigint)') IS NOT NULL
     OR pg_catalog.to_regprocedure('public.nspi_gal_resolve_names(bigint,text[])') IS NOT NULL THEN
    RAISE EXCEPTION 'V038 NSPI GAL metadata predates the migration';
  END IF;
END;
$preflight$;

CREATE TABLE public.address_book_list_members (
  tenant_id bigint NOT NULL,
  list_id bigint NOT NULL,
  list_kind text GENERATED ALWAYS AS ('GlobalAddressList'::text) STORED,
  mailbox_id bigint NOT NULL,
  user_id bigint NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, list_id, mailbox_id),
  FOREIGN KEY (tenant_id, list_id, list_kind)
    REFERENCES public.address_book_lists(tenant_id, list_id, kind),
  FOREIGN KEY (mailbox_id, tenant_id)
    REFERENCES public.mailboxes(id, domain_id) ON DELETE CASCADE,
  FOREIGN KEY (user_id, tenant_id)
    REFERENCES public.users(id, domain_id) ON DELETE CASCADE
);

CREATE INDEX ablm_list_idx ON public.address_book_list_members (tenant_id, list_id, list_kind);
CREATE INDEX ablm_mailbox_idx ON public.address_book_list_members (mailbox_id, tenant_id);
CREATE INDEX ablm_user_idx ON public.address_book_list_members (user_id, tenant_id);

ALTER TABLE public.address_book_list_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.address_book_list_members FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.address_book_list_members FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT, INSERT, DELETE ON TABLE public.address_book_list_members TO setjoin_worker;

-- Source: sql/reducers/v038_nspi_gal_resolve.sql
CREATE OR REPLACE FUNCTION public.ablm_member_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM public.mailboxes m
      JOIN public.users u ON u.id = m.user_id AND u.domain_id = m.domain_id
     WHERE m.id = NEW.mailbox_id
       AND m.domain_id = NEW.tenant_id
       AND m.user_id = NEW.user_id
       AND m.is_primary
       AND m.type = 'personal'
       AND NOT public.is_guest_account(NEW.user_id)
     FOR SHARE OF m, u
  ) THEN
    RAISE EXCEPTION 'GAL member mailbox owner mismatch' USING ERRCODE = '23503';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.address_book_list_member_apply(
  p_list_id bigint,
  p_mailbox_id bigint,
  p_present boolean
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id', true), '')::bigint;
  v_tenant bigint;
  v_owner bigint;
  v_old public.address_book_list_members%ROWTYPE;
  v_new public.address_book_list_members%ROWTYPE;
  v_changed boolean := false;
BEGIN
  IF p_list_id IS NULL OR p_list_id <= 0 OR p_mailbox_id IS NULL OR p_mailbox_id <= 0 OR p_present IS NULL THEN
    RAISE EXCEPTION 'Invalid GAL membership arguments' USING ERRCODE = '22023';
  END IF;
  PERFORM public.admin_authority_fence();
  v_tenant := public.ex13_policy_admin('identity.write');
  PERFORM 1
    FROM public.address_book_lists l
   WHERE l.tenant_id = v_tenant
     AND l.list_id = p_list_id
     AND l.kind = 'GlobalAddressList'
     AND l.enabled
   FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Unknown or disabled global address list' USING ERRCODE = '42501';
  END IF;
  SELECT m.user_id INTO v_owner
    FROM public.mailboxes m
    JOIN public.users u ON u.id = m.user_id AND u.domain_id = m.domain_id
   WHERE m.id = p_mailbox_id
     AND m.domain_id = v_tenant
     AND m.is_primary
     AND m.type = 'personal'
     AND NOT public.is_guest_account(u.id)
   FOR SHARE OF m, u;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Invalid GAL member mailbox' USING ERRCODE = '42501';
  END IF;
  IF p_present THEN
    DELETE FROM public.address_book_list_members mem
     WHERE mem.tenant_id = v_tenant
       AND mem.list_id = p_list_id
       AND mem.mailbox_id = p_mailbox_id
       AND mem.user_id IS DISTINCT FROM v_owner
    RETURNING * INTO v_old;
    INSERT INTO public.address_book_list_members (tenant_id, list_id, mailbox_id, user_id)
    VALUES (v_tenant, p_list_id, p_mailbox_id, v_owner)
    ON CONFLICT (tenant_id, list_id, mailbox_id) DO NOTHING
    RETURNING * INTO v_new;
    v_changed := FOUND;
    IF v_changed THEN
      PERFORM public.admin_authority_fence();
      IF v_tenant IS DISTINCT FROM public.ex13_policy_admin('identity.write') THEN
        RAISE EXCEPTION 'Exchange tenant mismatch' USING ERRCODE = '42501';
      END IF;
      PERFORM public.audit_write(
        v_actor,
        'exchange.address_book_list_members',
        'address_book_list_members',
        v_tenant,
        CASE WHEN v_old.mailbox_id IS NOT NULL THEN to_jsonb(v_old) END,
        to_jsonb(v_new),
        NULL,
        NULL,
        'core'
      );
      PERFORM public.app_notify(
        'exchange:' || v_tenant,
        jsonb_build_object(
          'event', 'address_book_list_members',
          'list_id', p_list_id,
          'mailbox_id', p_mailbox_id,
          'present', true
        )::text
      );
    END IF;
  ELSE
    DELETE FROM public.address_book_list_members mem
     WHERE mem.tenant_id = v_tenant
       AND mem.list_id = p_list_id
       AND mem.mailbox_id = p_mailbox_id
    RETURNING * INTO v_old;
    v_changed := FOUND;
    IF v_changed THEN
      PERFORM public.admin_authority_fence();
      IF v_tenant IS DISTINCT FROM public.ex13_policy_admin('identity.write') THEN
        RAISE EXCEPTION 'Exchange tenant mismatch' USING ERRCODE = '42501';
      END IF;
      PERFORM public.audit_write(
        v_actor,
        'exchange.address_book_list_members',
        'address_book_list_members',
        v_tenant,
        to_jsonb(v_old),
        NULL,
        NULL,
        NULL,
        'core'
      );
      PERFORM public.app_notify(
        'exchange:' || v_tenant,
        jsonb_build_object(
          'event', 'address_book_list_members',
          'list_id', p_list_id,
          'mailbox_id', p_mailbox_id,
          'present', false
        )::text
      );
    END IF;
  END IF;
  RETURN v_changed;
END;
$$;

CREATE OR REPLACE FUNCTION public.nspi_viewer_policy_resolve(p_mailbox_id bigint)
RETURNS TABLE (
  tenant_id bigint,
  abp_id bigint,
  abp_name text,
  gal_id bigint,
  policy_generation bigint,
  assignment_generation bigint
) LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id', true), '')::bigint;
  v_mailbox bigint := nullif(current_setting('app.current_mailbox_id', true), '')::bigint;
  v_tenant bigint := nullif(current_setting('app.current_tenant_id', true), '')::bigint;
  v_policy public.address_book_policies%ROWTYPE;
  v_match record;
  v_assign_gen bigint;
  v_list_count integer;
BEGIN
  IF v_actor IS NULL OR v_mailbox IS NULL OR v_tenant IS NULL
     OR p_mailbox_id IS NULL OR p_mailbox_id <> v_mailbox THEN
    RAISE EXCEPTION 'No unique address book policy' USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (
    SELECT 1
      FROM public.users u
      JOIN public.mailboxes m ON m.user_id = u.id AND m.domain_id = u.domain_id
     WHERE u.id = v_actor
       AND u.domain_id = v_tenant
       AND u.enabled
       AND NOT public.is_guest_account(u.id)
       AND m.id = v_mailbox
       AND m.domain_id = v_tenant
       AND m.user_id = v_actor
       AND m.enabled
       AND m.is_primary
       AND m.type = 'personal'
       AND public.mailbox_lifecycle_access_allowed(v_mailbox) IS TRUE
       AND public.check_user_app_entitlement(v_actor, 'mail') IS TRUE
  ) THEN
    RAISE EXCEPTION 'No unique address book policy' USING ERRCODE = '42501';
  END IF;
  SELECT b AS policy, a.generation AS assign_gen
    INTO STRICT v_match
    FROM public.address_book_policy_assignments a
    JOIN public.address_book_policies b
      ON b.tenant_id = a.tenant_id
     AND b.policy_id = a.policy_id
     AND b.enabled
   WHERE a.tenant_id = v_tenant
     AND a.mailbox_id = v_mailbox
     AND a.user_id = v_actor
     AND a.revoked_at IS NULL;
  v_policy := v_match.policy;
  v_assign_gen := v_match.assign_gen;
  SELECT count(*)::integer INTO v_list_count
    FROM public.address_book_lists l
   WHERE l.tenant_id = v_policy.tenant_id
     AND l.enabled
     AND (
       (l.kind = 'GlobalAddressList' AND l.list_id = v_policy.global_address_list_id)
       OR (l.kind = 'RoomList' AND l.list_id = v_policy.room_list_id)
       OR (l.kind = 'OfflineAddressBook' AND l.list_id = v_policy.offline_address_book_id)
       OR (l.kind = 'AddressList' AND l.list_id = ANY(v_policy.address_list_ids))
     );
  IF v_list_count IS DISTINCT FROM 3 + cardinality(v_policy.address_list_ids) THEN
    RAISE EXCEPTION 'No unique address book policy' USING ERRCODE = '42501';
  END IF;
  tenant_id := v_policy.tenant_id;
  abp_id := v_policy.policy_id;
  abp_name := v_policy.name;
  gal_id := v_policy.global_address_list_id;
  policy_generation := v_policy.generation;
  assignment_generation := v_assign_gen;
  RETURN NEXT;
EXCEPTION WHEN no_data_found OR too_many_rows THEN
  RAISE EXCEPTION 'No unique address book policy' USING ERRCODE = '42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.nspi_gal_resolve_names(
  p_mailbox_id bigint,
  p_names text[]
) RETURNS TABLE (
  query_idx integer,
  target_user_id bigint,
  target_mailbox_id bigint,
  display_name text,
  email text,
  tenant_id bigint,
  abp_id bigint,
  gal_id bigint,
  policy_generation bigint,
  assignment_generation bigint
) LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_viewer record;
  v_count integer;
BEGIN
  IF p_names IS NULL OR array_ndims(p_names) IS DISTINCT FROM 1
     OR cardinality(p_names) NOT BETWEEN 1 AND 128 THEN
    RAISE EXCEPTION 'Invalid resolve names input' USING ERRCODE = '22023';
  END IF;
  IF EXISTS (
    SELECT 1
      FROM unnest(p_names) AS raw_name
     WHERE raw_name IS NULL
        OR char_length(btrim(raw_name)) NOT BETWEEN 1 AND 256
        OR raw_name ~ '[[:cntrl:]]'
  ) THEN
    RAISE EXCEPTION 'Invalid resolve names input' USING ERRCODE = '22023';
  END IF;
  SELECT v.* INTO STRICT v_viewer FROM public.nspi_viewer_policy_resolve(p_mailbox_id) v;

  RETURN QUERY
  WITH queries AS (
    SELECT ord::integer AS q_idx,
           lower(btrim(raw_name) COLLATE "C") AS q_norm
      FROM unnest(p_names) WITH ORDINALITY AS q(raw_name, ord)
  ),
  ranked AS (
    SELECT q.q_idx,
           u.id AS u_id,
           m.id AS m_id,
           u.display_name AS disp,
           m.email AS addr,
           CASE
             WHEN lower(m.email COLLATE "C") = q.q_norm
               OR lower(u.email COLLATE "C") = q.q_norm
               OR lower(u.ad_upn COLLATE "C") = q.q_norm
               OR EXISTS (
                    SELECT 1 FROM public.aliases a
                     WHERE a.mailbox_id = m.id
                       AND a.domain_id = v_viewer.tenant_id
                       AND lower(a.email COLLATE "C") = q.q_norm
                  )
               THEN 1
             WHEN lower(u.display_name COLLATE "C") = q.q_norm
               THEN 2
             WHEN starts_with(lower(m.email COLLATE "C"), q.q_norm)
               OR starts_with(lower(u.email COLLATE "C"), q.q_norm)
               OR starts_with(lower(u.ad_upn COLLATE "C"), q.q_norm)
               OR starts_with(lower(u.display_name COLLATE "C"), q.q_norm)
               OR EXISTS (
                    SELECT 1 FROM public.aliases a
                     WHERE a.mailbox_id = m.id
                       AND a.domain_id = v_viewer.tenant_id
                       AND starts_with(lower(a.email COLLATE "C"), q.q_norm)
                  )
               THEN 3
           END AS rnk
      FROM queries q
      JOIN public.address_book_list_members mem
        ON mem.tenant_id = v_viewer.tenant_id
       AND mem.list_id = v_viewer.gal_id
      JOIN public.mailboxes m
        ON m.id = mem.mailbox_id
       AND m.domain_id = v_viewer.tenant_id
       AND m.user_id = mem.user_id
       AND m.enabled
       AND m.is_primary
       AND m.type = 'personal'
       AND NOT m.hidden_from_gal
      JOIN public.users u
        ON u.id = m.user_id
       AND u.domain_id = v_viewer.tenant_id
       AND u.enabled
       AND NOT public.is_guest_account(u.id)
  ),
  dedup AS (
    SELECT r.q_idx, r.u_id, r.m_id, r.disp, r.addr, min(r.rnk) AS best_rnk
      FROM ranked r
     WHERE r.rnk IS NOT NULL
     GROUP BY r.q_idx, r.u_id, r.m_id, r.disp, r.addr
  ),
  group_min AS (
    SELECT d.q_idx, min(d.best_rnk) AS grp_rnk
      FROM dedup d
     GROUP BY d.q_idx
  ),
  best AS (
    SELECT d.q_idx, d.u_id, d.m_id, d.disp, d.addr
      FROM dedup d
      JOIN group_min g ON g.q_idx = d.q_idx AND g.grp_rnk = d.best_rnk
     ORDER BY d.q_idx, d.u_id, d.m_id
     LIMIT 257
  )
  SELECT b.q_idx,
         b.u_id,
         b.m_id,
         b.disp,
         b.addr,
         v_viewer.tenant_id,
         v_viewer.abp_id,
         v_viewer.gal_id,
         v_viewer.policy_generation,
         v_viewer.assignment_generation
    FROM best b;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count > 256 THEN
    RAISE EXCEPTION 'ResolveNames candidate limit exceeded' USING ERRCODE = '54000';
  END IF;
END;
$$;

-- Transactional schema CREATE grant strictly for non-superuser ownership transfer (matches V028).
GRANT CREATE ON SCHEMA public TO setjoin_worker;

ALTER FUNCTION public.ablm_member_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.address_book_list_member_apply(bigint, bigint, boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.nspi_viewer_policy_resolve(bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.nspi_gal_resolve_names(bigint, text[]) OWNER TO setjoin_worker;

REVOKE ALL ON FUNCTION public.ablm_member_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.address_book_list_member_apply(bigint, bigint, boolean) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.nspi_viewer_policy_resolve(bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.nspi_gal_resolve_names(bigint, text[]) FROM PUBLIC, setjoin_app;

GRANT EXECUTE ON FUNCTION public.address_book_list_member_apply(bigint, bigint, boolean) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.nspi_viewer_policy_resolve(bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.nspi_gal_resolve_names(bigint, text[]) TO setjoin_app;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

CREATE TRIGGER trg_ablm_member_guard
  BEFORE INSERT OR UPDATE OF tenant_id, list_id, mailbox_id, user_id
  ON public.address_book_list_members
  FOR EACH ROW EXECUTE FUNCTION public.ablm_member_guard();

DO $postcondition$
BEGIN
  IF current_user <> session_user
     OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_class c
        WHERE c.oid = 'public.address_book_list_members'::regclass
          AND c.relowner = current_user::regrole
          AND c.relrowsecurity AND c.relforcerowsecurity
          AND NOT pg_catalog.has_table_privilege('setjoin_app', c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
          AND NOT pg_catalog.has_table_privilege('public', c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
          AND pg_catalog.has_table_privilege('setjoin_worker', c.oid, 'SELECT')
          AND pg_catalog.has_table_privilege('setjoin_worker', c.oid, 'INSERT')
          AND pg_catalog.has_table_privilege('setjoin_worker', c.oid, 'DELETE')
          AND NOT pg_catalog.has_table_privilege('setjoin_worker', c.oid, 'UPDATE,TRUNCATE,REFERENCES,TRIGGER')
     )
     OR (SELECT count(*) FROM (VALUES
          ('tenant_id', 'bigint'::regtype, true, ''::text),
          ('list_id', 'bigint'::regtype, true, ''::text),
          ('list_kind', 'text'::regtype, false, 's'::text),
          ('mailbox_id', 'bigint'::regtype, true, ''::text),
          ('user_id', 'bigint'::regtype, true, ''::text),
          ('created_at', 'timestamptz'::regtype, true, ''::text)
        ) AS col(name, typ, nn, gen)
        JOIN pg_catalog.pg_attribute a
          ON a.attrelid = 'public.address_book_list_members'::regclass
         AND a.attname = col.name AND NOT a.attisdropped
        WHERE a.atttypid = col.typ
          AND a.attnotnull = col.nn
          AND a.attgenerated::text = col.gen
        ) <> 6
     OR (SELECT count(*) FROM pg_catalog.pg_constraint c
          WHERE c.conrelid = 'public.address_book_list_members'::regclass
            AND c.contype = 'p'
            AND c.convalidated
            AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                   FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord)
                   JOIN pg_catalog.pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum)
                = ARRAY['tenant_id','list_id','mailbox_id']) <> 1
     OR (SELECT count(*) FROM pg_catalog.pg_constraint
          WHERE conrelid = 'public.address_book_list_members'::regclass AND contype = 'p') <> 1
     OR (SELECT count(*) FROM (VALUES
          (ARRAY['tenant_id','list_id','list_kind'], 'public.address_book_lists'::regclass, ARRAY['tenant_id','list_id','kind'], 'a'::"char"),
          (ARRAY['mailbox_id','tenant_id'], 'public.mailboxes'::regclass, ARRAY['id','domain_id'], 'c'::"char"),
          (ARRAY['user_id','tenant_id'], 'public.users'::regclass, ARRAY['id','domain_id'], 'c'::"char")
        ) AS fk(cols, ref_tbl, ref_cols, del_action)
        WHERE (SELECT count(*) FROM pg_catalog.pg_constraint c
                WHERE c.conrelid = 'public.address_book_list_members'::regclass
                  AND c.contype = 'f'
                  AND c.convalidated
                  AND c.confrelid = fk.ref_tbl
                  AND c.confdeltype = fk.del_action
                  AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                         FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord)
                         JOIN pg_catalog.pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum) = fk.cols
                  AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                         FROM unnest(c.confkey) WITH ORDINALITY AS k(attnum, ord)
                         JOIN pg_catalog.pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.attnum) = fk.ref_cols) = 1
        ) <> 3
     OR (SELECT count(*) FROM pg_catalog.pg_constraint
          WHERE conrelid = 'public.address_book_list_members'::regclass AND contype = 'f') <> 3
     OR (SELECT count(*) FROM (VALUES
          ('ablm_list_idx', ARRAY['tenant_id','list_id','list_kind']),
          ('ablm_mailbox_idx', ARRAY['mailbox_id','tenant_id']),
          ('ablm_user_idx', ARRAY['user_id','tenant_id'])
        ) AS idx(name, cols)
        JOIN pg_catalog.pg_class ic ON ic.relnamespace = 'public'::regnamespace AND ic.relname = idx.name
        JOIN pg_catalog.pg_am am ON am.oid = ic.relam AND am.amname = 'btree'
        JOIN pg_catalog.pg_index i ON i.indexrelid = ic.oid AND i.indrelid = 'public.address_book_list_members'::regclass
        WHERE i.indisvalid AND i.indisready AND NOT i.indisunique AND i.indpred IS NULL AND NOT i.indisexclusion
          AND i.indnkeyatts = array_length(idx.cols, 1)
          AND i.indnatts = array_length(idx.cols, 1)
          AND (SELECT array_agg(a.attname::text ORDER BY k.ord)
                 FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                 JOIN pg_catalog.pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum) = idx.cols
        ) <> 3
     OR NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_trigger t
        WHERE t.tgrelid = 'public.address_book_list_members'::regclass
          AND t.tgname = 'trg_ablm_member_guard'
          AND t.tgfoid = 'public.ablm_member_guard()'::regprocedure
          AND t.tgenabled = 'O'
     )
     OR (SELECT count(*) FROM (VALUES
          ('public.ablm_member_guard()'::regprocedure, 'v', false, false),
          ('public.address_book_list_member_apply(bigint,bigint,boolean)'::regprocedure, 'v', true, true),
          ('public.nspi_viewer_policy_resolve(bigint)'::regprocedure, 's', true, true),
          ('public.nspi_gal_resolve_names(bigint,text[])'::regprocedure, 's', true, true)
        ) AS expected(fn, vol, app_exec, needs_utc)
        JOIN pg_catalog.pg_proc p ON p.oid = expected.fn
        WHERE p.prosecdef
          AND p.proowner = 'setjoin_worker'::regrole
          AND p.provolatile = expected.vol
          AND 'search_path=pg_catalog, public, pg_temp' = ANY(p.proconfig)
          AND (NOT expected.needs_utc OR EXISTS (
                SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg) = 'timezone=utc'))
          AND NOT pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')
          AND pg_catalog.has_function_privilege('setjoin_app', p.oid, 'EXECUTE') = expected.app_exec
        ) <> 4
     OR pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app', 'public', 'CREATE')
     OR pg_catalog.has_database_privilege('setjoin_app', current_database(), 'CREATE') THEN
    RAISE EXCEPTION 'V038 NSPI GAL postcondition failed';
  END IF;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (38);
