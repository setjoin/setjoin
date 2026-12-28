-- ERP M0 (#1935, ARCH-049). Runner owns the transaction.
-- Shared migration gate and the V019 operator gate, in the same order.
DO $preflight$
BEGIN
  IF current_user <> session_user OR (current_user <> 'setjoin_owner' AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V030 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
    RAISE EXCEPTION 'V030 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29] THEN
    RAISE EXCEPTION 'V030 requires the V029 prefix';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_app'
                 AND NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'setjoin_worker'
                    AND rolbypassrls AND NOT rolsuper)
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','USAGE')
     OR NOT pg_catalog.pg_has_role(current_user,'setjoin_worker','SET')
     OR pg_catalog.pg_has_role('setjoin_worker','setjoin_owner','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_worker','MEMBER')
     OR pg_catalog.pg_has_role('setjoin_app','setjoin_owner','MEMBER')
     OR pg_catalog.has_database_privilege('setjoin_app',current_database(),'CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_schema_privilege('setjoin_app','public','CREATE') THEN
    RAISE EXCEPTION 'V030 requires isolated application and worker roles';
  END IF;
END;
$preflight$;

SELECT pg_catalog.set_config('search_path','public',true);

CREATE TABLE public.erp_tenant_settings (
  tenant_id bigint PRIMARY KEY REFERENCES public.domains(id) CHECK (tenant_id > 0),
  erp_enabled boolean NOT NULL DEFAULT false
);

CREATE TABLE public.erp_companies (
  company_id bigserial PRIMARY KEY CHECK (company_id > 0),
  tenant_id bigint NOT NULL REFERENCES public.erp_tenant_settings(tenant_id),
  code text NOT NULL CHECK (btrim(code) <> ''),
  name text NOT NULL CHECK (btrim(name) <> ''),
  currency_code text NOT NULL CHECK (currency_code COLLATE "C" ~ '^[A-Z]{3}$'),
  jurisdiction_code text NOT NULL DEFAULT 'CN' CHECK (btrim(jurisdiction_code) <> ''),
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, code),
  UNIQUE (tenant_id, company_id)
);

CREATE TABLE public.erp_company_memberships (
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  user_id bigint NOT NULL CHECK (user_id > 0),
  role_key text NOT NULL CHECK (role_key IN (
    'viewer','accountant','sales','purchasing','inventory','hr','approver',
    'company_admin','group_consolidation_readonly')),
  revoked_at timestamptz,
  granted_by bigint NOT NULL CHECK (granted_by > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, company_id, user_id, role_key),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (user_id, tenant_id) REFERENCES public.users(id, domain_id),
  FOREIGN KEY (granted_by, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_membership_user_idx ON public.erp_company_memberships (user_id, tenant_id);
CREATE INDEX erp_membership_grantor_idx ON public.erp_company_memberships (granted_by, tenant_id);

-- Keep identical ownership on the disposable superuser loader and direct owner upgrades.
ALTER TABLE public.erp_tenant_settings OWNER TO setjoin_owner;
ALTER TABLE public.erp_companies OWNER TO setjoin_owner;
ALTER TABLE public.erp_company_memberships OWNER TO setjoin_owner;
ALTER TABLE public.erp_tenant_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_tenant_settings FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_companies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_companies FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_company_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_company_memberships FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.erp_tenant_settings, public.erp_companies, public.erp_company_memberships
  FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_companies_company_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT ON TABLE public.erp_tenant_settings, public.erp_companies, public.erp_company_memberships TO setjoin_app;
GRANT SELECT, INSERT, UPDATE (erp_enabled) ON TABLE public.erp_tenant_settings TO setjoin_worker;
GRANT SELECT, INSERT, UPDATE (is_active) ON TABLE public.erp_companies TO setjoin_worker;
GRANT SELECT, INSERT, UPDATE (revoked_at, granted_by, created_at) ON TABLE public.erp_company_memberships TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_companies_company_id_seq TO setjoin_worker;

GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- ERP M0 (#1935). Resolve only the authenticated actor's live roles.
-- The worker breaks policy recursion. Never accept a lookup identity.
CREATE OR REPLACE FUNCTION public.erp_current_company_roles()
RETURNS text[] LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
  SELECT array_agg(m.role_key ORDER BY m.role_key)
  FROM public.erp_company_memberships m
  JOIN public.erp_companies c USING (tenant_id, company_id)
  JOIN public.erp_tenant_settings s USING (tenant_id)
  JOIN public.users u ON u.id=m.user_id AND u.domain_id=m.tenant_id
  WHERE m.user_id = nullif(current_setting('app.current_user_id',true),'')::bigint
    AND m.tenant_id = nullif(current_setting('app.current_tenant_id',true),'')::bigint
    AND m.company_id = nullif(current_setting('app.current_company_id',true),'')::bigint
    AND current_setting('app.erp_company_tx',true) = format('%s/%s/%s',m.user_id,m.tenant_id,m.company_id)
    AND u.enabled AND s.erp_enabled AND c.is_active AND m.revoked_at IS NULL
$$;

-- Bind once. An exception unwinds all three local settings as a unit.
CREATE OR REPLACE FUNCTION public.erp_company_tx_enter(p_tenant_id bigint, p_company_id bigint)
RETURNS text[] LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
  v_tenant bigint := nullif(current_setting('app.current_tenant_id',true),'')::bigint;
  v_company bigint := nullif(current_setting('app.current_company_id',true),'')::bigint;
  v_binding text := format('%s/%s/%s',v_actor,p_tenant_id,p_company_id);
  v_roles text[];
BEGIN
  IF NOT coalesce(v_actor > 0 AND p_tenant_id > 0 AND p_company_id > 0,false)
     OR v_tenant <> p_tenant_id OR v_company <> p_company_id
     OR nullif(current_setting('app.erp_company_tx',true),'') <> v_binding THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM set_config('app.current_tenant_id',p_tenant_id::text,true);
  PERFORM set_config('app.current_company_id',p_company_id::text,true);
  PERFORM set_config('app.erp_company_tx',v_binding,true);
  v_roles := public.erp_current_company_roles();
  IF v_roles IS NULL THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  RETURN v_roles;
END;
$$;

-- Tenant bootstrap precedes CompanyTx. A fenced tenant administrator
-- appoints a different enabled member of this domain as the first admin.
CREATE OR REPLACE FUNCTION public.erp_company_create(
  p_tenant_id bigint, p_code text, p_name text, p_currency_code text,
  p_admin_user_id bigint, p_jurisdiction_code text DEFAULT 'CN'
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
  v_tenant bigint := nullif(current_setting('app.current_tenant_id',true),'')::bigint;
  v_company bigint;
BEGIN
  IF v_tenant IS DISTINCT FROM p_tenant_id OR v_actor IS NOT DISTINCT FROM p_admin_user_id
     OR nullif(current_setting('app.current_company_id',true),'') IS NOT NULL
     OR nullif(current_setting('app.erp_company_tx',true),'') IS NOT NULL THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.admin_authority_fence();
  PERFORM public.ex13_policy_admin('domains.write');
  INSERT INTO public.erp_companies (tenant_id,code,name,currency_code,jurisdiction_code)
    SELECT s.tenant_id,p_code,p_name,p_currency_code,p_jurisdiction_code
    FROM public.erp_tenant_settings s JOIN public.users u ON u.domain_id=s.tenant_id
    WHERE s.tenant_id=v_tenant AND s.erp_enabled AND u.id=p_admin_user_id AND u.enabled
    FOR SHARE OF s,u
    RETURNING company_id INTO v_company;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  INSERT INTO public.erp_company_memberships (tenant_id,company_id,user_id,role_key,granted_by)
    VALUES (v_tenant,v_company,p_admin_user_id,'company_admin',v_actor);
  PERFORM public.ex13_policy_admin('domains.write');
  PERFORM public.audit_write(v_actor,'erp.company.create','erp_company',v_company,NULL,
    jsonb_build_object('tenant_id',v_tenant,'code',p_code,'admin_user_id',p_admin_user_id),NULL,NULL,'core');
  PERFORM public.app_notify('erp:' || v_tenant,'{"event":"company.create"}');
  RETURN v_company;
EXCEPTION WHEN insufficient_privilege THEN
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

-- Private common writer. Serialize grants and revocations on the company
-- before rechecking authority, including after a wait on another writer.
CREATE OR REPLACE FUNCTION public.erp_change_membership(
  p_tenant_id bigint, p_company_id bigint, p_user_id bigint, p_role_key text, p_grant boolean
) RETURNS void LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
  v_tenant bigint := nullif(current_setting('app.current_tenant_id',true),'')::bigint;
  v_company bigint := nullif(current_setting('app.current_company_id',true),'')::bigint;
  v_event text := CASE WHEN p_grant THEN 'membership.grant' ELSE 'membership.revoke' END;
  v_row public.erp_company_memberships%ROWTYPE;
BEGIN
  IF p_tenant_id IS DISTINCT FROM v_tenant OR p_company_id IS DISTINCT FROM v_company
     OR p_user_id IS NOT DISTINCT FROM v_actor
     OR ('company_admin' = ANY(public.erp_current_company_roles())) IS NOT TRUE THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM public.erp_companies c
    JOIN public.erp_tenant_settings s USING (tenant_id)
    JOIN public.users a ON a.domain_id=c.tenant_id AND a.id=v_actor AND a.enabled
    JOIN public.users u ON u.domain_id=c.tenant_id AND u.id=p_user_id AND (u.enabled OR NOT p_grant)
    WHERE c.tenant_id=v_tenant AND c.company_id=v_company AND c.is_active AND s.erp_enabled
    FOR UPDATE OF c FOR SHARE OF s,a,u;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM 1 FROM public.erp_company_memberships m
    WHERE m.tenant_id=v_tenant AND m.company_id=v_company AND m.user_id=v_actor
      AND m.role_key='company_admin' AND m.revoked_at IS NULL FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  IF p_grant THEN
    INSERT INTO public.erp_company_memberships AS m (tenant_id,company_id,user_id,role_key,granted_by)
      SELECT v_tenant,v_company,p_user_id,p_role_key,v_actor
      WHERE 'company_admin' = ANY(public.erp_current_company_roles())
      ON CONFLICT (tenant_id,company_id,user_id,role_key) DO UPDATE
        SET revoked_at=NULL, granted_by=v_actor, created_at=clock_timestamp()
        WHERE m.tenant_id=v_tenant AND m.company_id=v_company AND m.user_id=p_user_id
          AND m.role_key=p_role_key AND m.revoked_at IS NOT NULL
      RETURNING * INTO v_row;
  ELSE
    UPDATE public.erp_company_memberships SET revoked_at=clock_timestamp()
      WHERE tenant_id=v_tenant AND company_id=v_company AND user_id=p_user_id
        AND role_key=p_role_key AND revoked_at IS NULL
        AND 'company_admin' = ANY(public.erp_current_company_roles())
      RETURNING * INTO v_row;
  END IF;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.audit_write(v_actor,'erp.' || v_event,'erp_company',v_company,NULL,
    to_jsonb(v_row),NULL,NULL,'core');
  PERFORM public.app_notify('erp:' || v_tenant || ':' || v_company,jsonb_build_object('event',v_event)::text);
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_company_grant_membership(
  p_tenant_id bigint, p_company_id bigint, p_user_id bigint, p_role_key text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  PERFORM public.erp_change_membership(p_tenant_id,p_company_id,p_user_id,p_role_key,true);
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_company_revoke_membership(
  p_tenant_id bigint, p_company_id bigint, p_user_id bigint, p_role_key text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  PERFORM public.erp_change_membership(p_tenant_id,p_company_id,p_user_id,p_role_key,false);
END;
$$;

-- A fact for future audited reports. Never widen the caller's RLS scope.
CREATE OR REPLACE FUNCTION public.erp_group_consolidation_assert_readonly(p_tenant_id bigint)
RETURNS void LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
BEGIN
  IF NOT coalesce((
    SELECT bool_and(m.user_id IS NOT NULL)
    FROM public.erp_tenant_settings s
    JOIN public.erp_companies c ON c.tenant_id=s.tenant_id AND c.is_active
    JOIN public.users u ON u.domain_id=s.tenant_id AND u.id=v_actor AND u.enabled
    LEFT JOIN public.erp_company_memberships m ON m.tenant_id=c.tenant_id AND m.company_id=c.company_id
      AND m.user_id=u.id AND m.role_key='group_consolidation_readonly' AND m.revoked_at IS NULL
    WHERE s.tenant_id=p_tenant_id AND s.erp_enabled
      AND s.tenant_id=nullif(current_setting('app.current_tenant_id',true),'')::bigint
  ),false) THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
END;
$$;

ALTER FUNCTION public.erp_current_company_roles() OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_company_tx_enter(bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_company_create(bigint,text,text,text,bigint,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_change_membership(bigint,bigint,bigint,text,boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_company_grant_membership(bigint,bigint,bigint,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_company_revoke_membership(bigint,bigint,bigint,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_group_consolidation_assert_readonly(bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.erp_current_company_roles() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_company_tx_enter(bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_company_create(bigint,text,text,text,bigint,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_change_membership(bigint,bigint,bigint,text,boolean) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_company_grant_membership(bigint,bigint,bigint,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_company_revoke_membership(bigint,bigint,bigint,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_group_consolidation_assert_readonly(bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_current_company_roles() TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_company_tx_enter(bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_company_create(bigint,text,text,text,bigint,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_company_grant_membership(bigint,bigint,bigint,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_company_revoke_membership(bigint,bigint,bigint,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_group_consolidation_assert_readonly(bigint) TO setjoin_app;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

CREATE POLICY erp_tenant_settings_read ON public.erp_tenant_settings FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND erp_enabled AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_companies_read ON public.erp_companies FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND is_active AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_company_memberships_read ON public.erp_company_memberships FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND user_id = (SELECT nullif(current_setting('app.current_user_id',true),'')::bigint)
  AND revoked_at IS NULL AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);

DO $postcondition$
DECLARE
  v_table regclass;
  v_fn record;
BEGIN
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE')
     OR pg_catalog.has_sequence_privilege('setjoin_app','public.erp_companies_company_id_seq','USAGE,SELECT,UPDATE') THEN
    RAISE EXCEPTION 'V030 unexpected schema or sequence grants';
  END IF;
  FOREACH v_table IN ARRAY ARRAY['public.erp_tenant_settings'::regclass,'public.erp_companies'::regclass,
                                  'public.erp_company_memberships'::regclass] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid=v_table AND relrowsecurity
                   AND relforcerowsecurity AND relowner='setjoin_owner'::regrole)
       OR (SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid=v_table) <> 1
       OR pg_catalog.has_table_privilege('public',v_table,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR NOT pg_catalog.has_table_privilege('setjoin_app',v_table,'SELECT')
       OR pg_catalog.has_any_column_privilege('setjoin_app',v_table,'INSERT,UPDATE,REFERENCES')
       OR pg_catalog.has_table_privilege('setjoin_app',v_table,'DELETE,TRUNCATE,TRIGGER') THEN
      RAISE EXCEPTION 'V030 unexpected policy or privileges on %', v_table;
    END IF;
  END LOOP;
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.erp_current_company_roles()'::regprocedure,true),
    ('public.erp_company_tx_enter(bigint,bigint)'::regprocedure,true),
    ('public.erp_company_create(bigint,text,text,text,bigint,text)'::regprocedure,true),
    ('public.erp_change_membership(bigint,bigint,bigint,text,boolean)'::regprocedure,false),
    ('public.erp_company_grant_membership(bigint,bigint,bigint,text)'::regprocedure,true),
    ('public.erp_company_revoke_membership(bigint,bigint,bigint,text)'::regprocedure,true),
    ('public.erp_group_consolidation_assert_readonly(bigint)'::regprocedure,true)
  ) AS expected(fn,app_entry) LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=v_fn.fn AND p.proowner='setjoin_worker'::regrole
        AND p.prosecdef=v_fn.app_entry AND 'search_path=pg_catalog, public, pg_temp'=ANY(p.proconfig)
        AND EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc')
        AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE')=v_fn.app_entry
    ) THEN
      RAISE EXCEPTION 'V030 unexpected function authority for %', v_fn.fn;
    END IF;
  END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (30);
