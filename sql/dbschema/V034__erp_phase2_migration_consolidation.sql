-- ERP Phase 2 (#1992, ARCH-049). Runner owns the transaction.
-- Shared migration gate and the V019 operator gate, in the same order.
DO $preflight$
BEGIN
  IF current_user <> session_user OR (current_user <> 'setjoin_owner' AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V034 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
    RAISE EXCEPTION 'V034 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33] THEN
    RAISE EXCEPTION 'V034 requires the V033 prefix';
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
    RAISE EXCEPTION 'V034 requires isolated application and worker roles';
  END IF;
END;
$preflight$;

SELECT pg_catalog.set_config('search_path','public',true);

CREATE TABLE public.erp_migration_batches (
  batch_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  source_ref text NOT NULL CHECK (btrim(source_ref) <> ''),
  created_by bigint NOT NULL,
  state text NOT NULL DEFAULT 'staging' CHECK (state IN ('staging','frozen','cutover','rolled_back')),
  write_fenced boolean GENERATED ALWAYS AS (state <> 'staging') STORED,
  UNIQUE (tenant_id, company_id, batch_id),
  UNIQUE (tenant_id, company_id, source_ref),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (created_by, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_batch_creator_idx ON public.erp_migration_batches (created_by, tenant_id);

CREATE TABLE public.erp_migration_mappings (
  mapping_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  batch_id bigint NOT NULL,
  entity_kind text NOT NULL CHECK (entity_kind COLLATE "C" ~ '^[a-z][a-z0-9_]{0,62}$'),
  legacy_id text NOT NULL CHECK (btrim(legacy_id) <> ''),
  target_id bigint NOT NULL CHECK (target_id > 0),
  UNIQUE (tenant_id, company_id, batch_id, entity_kind, legacy_id),
  UNIQUE (tenant_id, company_id, batch_id, entity_kind, target_id),
  FOREIGN KEY (tenant_id, company_id, batch_id) REFERENCES public.erp_migration_batches(tenant_id, company_id, batch_id)
);

CREATE TABLE public.erp_consolidation_groups (
  group_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  group_code text NOT NULL CHECK (btrim(group_code) <> ''),
  currency_code text NOT NULL CHECK (currency_code COLLATE "C" ~ '^[A-Z]{3}$'),
  owner_user_id bigint NOT NULL,
  UNIQUE (tenant_id, company_id, group_id),
  UNIQUE (tenant_id, company_id, group_code),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (owner_user_id, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_group_owner_idx ON public.erp_consolidation_groups (owner_user_id, tenant_id);

CREATE TABLE public.erp_intercompany_eliminations (
  elimination_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  group_id bigint NOT NULL,
  counterparty_company_id bigint NOT NULL CHECK (counterparty_company_id <> company_id),
  reference_key text NOT NULL CHECK (btrim(reference_key) <> ''),
  debit_minor bigint NOT NULL CHECK (debit_minor > 0),
  credit_minor bigint NOT NULL CHECK (credit_minor > 0),
  created_by bigint NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK (debit_minor = credit_minor),
  UNIQUE (tenant_id, company_id, group_id, reference_key),
  FOREIGN KEY (tenant_id, company_id, group_id) REFERENCES public.erp_consolidation_groups(tenant_id, company_id, group_id),
  FOREIGN KEY (tenant_id, counterparty_company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (created_by, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_elimination_counterparty_idx ON public.erp_intercompany_eliminations (tenant_id, counterparty_company_id);
CREATE INDEX erp_elimination_creator_idx ON public.erp_intercompany_eliminations (created_by, tenant_id);

CREATE TABLE public.erp_fixed_assets (
  asset_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  asset_code text NOT NULL CHECK (btrim(asset_code) <> ''),
  acquisition_cost_minor bigint NOT NULL CHECK (acquisition_cost_minor > 0),
  salvage_value_minor bigint NOT NULL CHECK (salvage_value_minor BETWEEN 0 AND acquisition_cost_minor),
  useful_life_months int NOT NULL CHECK (useful_life_months > 0),
  depreciation_method text NOT NULL CHECK (depreciation_method IN ('straight_line','declining')),
  months_depreciated int NOT NULL DEFAULT 0 CHECK (months_depreciated BETWEEN 0 AND useful_life_months),
  accumulated_depreciation_minor bigint NOT NULL DEFAULT 0,
  CHECK (accumulated_depreciation_minor BETWEEN 0 AND acquisition_cost_minor - salvage_value_minor),
  UNIQUE (tenant_id, company_id, asset_code),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id)
);

CREATE TABLE public.erp_payroll_runs (
  run_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  period_start date NOT NULL CHECK (isfinite(period_start)),
  period_end date NOT NULL CHECK (isfinite(period_end) AND period_end >= period_start),
  gross_minor bigint NOT NULL CHECK (gross_minor >= 0),
  social_minor bigint NOT NULL CHECK (social_minor >= 0),
  tax_minor bigint NOT NULL CHECK (tax_minor >= 0),
  net_minor bigint NOT NULL CHECK (net_minor >= 0),
  prepared_by bigint NOT NULL,
  approved_by bigint,
  state text NOT NULL DEFAULT 'prepared' CHECK (state IN ('prepared','approved')),
  CHECK (gross_minor = social_minor::numeric + tax_minor + net_minor),
  CHECK (approved_by IS NULL OR approved_by <> prepared_by),
  CHECK ((state='approved') = (approved_by IS NOT NULL)),
  UNIQUE (tenant_id, company_id, period_start, period_end),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (prepared_by, tenant_id) REFERENCES public.users(id, domain_id),
  FOREIGN KEY (approved_by, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_payroll_preparer_idx ON public.erp_payroll_runs (prepared_by, tenant_id);
CREATE INDEX erp_payroll_approver_idx ON public.erp_payroll_runs (approved_by, tenant_id);

CREATE TABLE public.erp_helpdesk_tickets (
  ticket_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  subject text NOT NULL CHECK (btrim(subject) <> ''),
  priority text NOT NULL CHECK (priority IN ('low','normal','high','urgent')),
  due_at timestamptz NOT NULL CHECK (isfinite(due_at)),
  assignee_user_id bigint NOT NULL,
  state text NOT NULL DEFAULT 'open' CHECK (state IN ('open','in_progress','resolved','closed')),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (assignee_user_id, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_ticket_due_idx ON public.erp_helpdesk_tickets (tenant_id, company_id, state, due_at);
CREATE INDEX erp_ticket_assignee_idx ON public.erp_helpdesk_tickets (assignee_user_id, tenant_id);

CREATE TABLE public.erp_custom_fields (
  field_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  entity_kind text NOT NULL CHECK (entity_kind COLLATE "C" ~ '^[a-z][a-z0-9_]{0,62}$'),
  field_key text NOT NULL CHECK (field_key COLLATE "C" ~ '^[a-z][a-z0-9_]{0,62}$'),
  field_type text NOT NULL CHECK (field_type IN ('text','integer','decimal','boolean','date','datetime')),
  UNIQUE (tenant_id, company_id, entity_kind, field_key),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id)
);

ALTER TABLE public.erp_migration_batches OWNER TO setjoin_owner;
ALTER TABLE public.erp_migration_mappings OWNER TO setjoin_owner;
ALTER TABLE public.erp_consolidation_groups OWNER TO setjoin_owner;
ALTER TABLE public.erp_intercompany_eliminations OWNER TO setjoin_owner;
ALTER TABLE public.erp_fixed_assets OWNER TO setjoin_owner;
ALTER TABLE public.erp_payroll_runs OWNER TO setjoin_owner;
ALTER TABLE public.erp_helpdesk_tickets OWNER TO setjoin_owner;
ALTER TABLE public.erp_custom_fields OWNER TO setjoin_owner;
ALTER TABLE public.erp_migration_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_migration_mappings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_consolidation_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_intercompany_eliminations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_fixed_assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_payroll_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_helpdesk_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_custom_fields ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_migration_batches FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_migration_mappings FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_consolidation_groups FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_intercompany_eliminations FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_fixed_assets FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_payroll_runs FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_helpdesk_tickets FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_custom_fields FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.erp_migration_batches FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_migration_mappings FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_consolidation_groups FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_intercompany_eliminations FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_fixed_assets FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_payroll_runs FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_helpdesk_tickets FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_custom_fields FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_migration_batches_batch_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_migration_mappings_mapping_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_consolidation_groups_group_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_intercompany_eliminations_elimination_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_fixed_assets_asset_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_payroll_runs_run_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_helpdesk_tickets_ticket_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_custom_fields_field_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT ON TABLE public.erp_migration_batches TO setjoin_app;
GRANT SELECT ON TABLE public.erp_migration_mappings TO setjoin_app;
GRANT SELECT ON TABLE public.erp_consolidation_groups TO setjoin_app;
GRANT SELECT ON TABLE public.erp_intercompany_eliminations TO setjoin_app;
GRANT SELECT ON TABLE public.erp_fixed_assets TO setjoin_app;
GRANT SELECT ON TABLE public.erp_payroll_runs TO setjoin_app;
GRANT SELECT ON TABLE public.erp_helpdesk_tickets TO setjoin_app;
GRANT SELECT ON TABLE public.erp_custom_fields TO setjoin_app;
GRANT SELECT, INSERT (tenant_id,company_id,source_ref,created_by), UPDATE (state) ON TABLE public.erp_migration_batches TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,batch_id,entity_kind,legacy_id,target_id) ON TABLE public.erp_migration_mappings TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,group_code,currency_code,owner_user_id) ON TABLE public.erp_consolidation_groups TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,group_id,counterparty_company_id,reference_key,debit_minor,credit_minor,created_by) ON TABLE public.erp_intercompany_eliminations TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,asset_code,acquisition_cost_minor,salvage_value_minor,useful_life_months,depreciation_method), UPDATE (months_depreciated,accumulated_depreciation_minor) ON TABLE public.erp_fixed_assets TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,period_start,period_end,gross_minor,social_minor,tax_minor,net_minor,prepared_by), UPDATE (state,approved_by) ON TABLE public.erp_payroll_runs TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,subject,priority,due_at,assignee_user_id), UPDATE (state) ON TABLE public.erp_helpdesk_tickets TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,entity_kind,field_key,field_type) ON TABLE public.erp_custom_fields TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_migration_batches_batch_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_migration_mappings_mapping_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_consolidation_groups_group_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_intercompany_eliminations_elimination_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_fixed_assets_asset_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_payroll_runs_run_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_helpdesk_tickets_ticket_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_custom_fields_field_id_seq TO setjoin_worker;

GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- ERP Phase 2 (#1992). The group role cannot authorize a write, even alongside another role.
CREATE OR REPLACE FUNCTION public.erp_phase2_member(
  p_tenant_id bigint, p_company_id bigint, p_role text
) RETURNS public.erp_company_memberships LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  IF 'group_consolidation_readonly'=ANY(public.erp_current_company_roles()) THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  RETURN public.erp_trade_member(p_tenant_id,p_company_id,p_role);
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_migration_batch_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  IF (OLD.state='staging' AND NEW.state IN ('frozen','rolled_back'))
     OR (OLD.state='frozen' AND NEW.state IN ('cutover','rolled_back'))
     OR (OLD.state='cutover' AND NEW.state='rolled_back') THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_migration_mapping_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  -- SHARE conflicts with the state change. A foreign-key key-share lock would not.
  PERFORM 1 FROM public.erp_migration_batches
    WHERE tenant_id=NEW.tenant_id AND company_id=NEW.company_id AND batch_id=NEW.batch_id
      AND NOT write_fenced FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_migration_batch_create(
  p_tenant_id bigint, p_company_id bigint, p_source_ref text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'company_admin');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_migration_batches (tenant_id,company_id,source_ref,created_by)
    VALUES (v_member.tenant_id,v_member.company_id,btrim(p_source_ref),v_member.user_id)
    RETURNING batch_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'migration_batch.create','erp_migration_batch',v_id,
    jsonb_build_object('state','staging'));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_migration_mapping_add(
  p_tenant_id bigint, p_company_id bigint, p_batch_id bigint, p_entity_kind text, p_legacy_id text, p_target_id bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'company_admin');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_migration_mappings (tenant_id,company_id,batch_id,entity_kind,legacy_id,target_id)
    VALUES (v_member.tenant_id,v_member.company_id,p_batch_id,p_entity_kind,p_legacy_id,p_target_id)
    RETURNING mapping_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'migration_mapping.add','erp_migration_mapping',v_id,
    jsonb_build_object('batch_id',p_batch_id,'entity_kind',p_entity_kind,'target_id',p_target_id));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_migration_batch_transition(
  p_tenant_id bigint, p_company_id bigint, p_batch_id bigint, p_state text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'company_admin');
BEGIN
  UPDATE public.erp_migration_batches SET state=p_state
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND batch_id=p_batch_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'migration_batch.transition','erp_migration_batch',p_batch_id,
    jsonb_build_object('state',p_state));
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_consolidation_group_create(
  p_tenant_id bigint, p_company_id bigint, p_group_code text, p_currency_code text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'company_admin');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_consolidation_groups (tenant_id,company_id,group_code,currency_code,owner_user_id)
    VALUES (v_member.tenant_id,v_member.company_id,btrim(p_group_code),p_currency_code,v_member.user_id)
    RETURNING group_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'consolidation_group.create','erp_consolidation_group',v_id,
    jsonb_build_object('currency_code',p_currency_code,'owner_user_id',v_member.user_id));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_intercompany_elimination_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_intercompany_elimination_post(
  p_tenant_id bigint, p_company_id bigint, p_group_id bigint, p_counterparty_company_id bigint,
  p_reference_key text, p_debit_minor bigint, p_credit_minor bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'accountant');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_intercompany_eliminations
    (tenant_id,company_id,group_id,counterparty_company_id,reference_key,debit_minor,credit_minor,created_by)
    SELECT g.tenant_id,g.company_id,g.group_id,c.company_id,btrim(p_reference_key),
           p_debit_minor,p_credit_minor,v_member.user_id
    FROM public.erp_consolidation_groups g
    JOIN public.erp_companies c ON c.tenant_id=g.tenant_id AND c.company_id=p_counterparty_company_id
    WHERE g.tenant_id=v_member.tenant_id AND g.company_id=v_member.company_id AND g.group_id=p_group_id
      AND c.company_id <> g.company_id AND c.is_active FOR SHARE OF c
    RETURNING elimination_id INTO v_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'intercompany_elimination.post','erp_intercompany_elimination',v_id,
    jsonb_build_object('group_id',p_group_id,'counterparty_company_id',p_counterparty_company_id,
                       'debit_minor',p_debit_minor,'credit_minor',p_credit_minor));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_group_consolidation_totals(
  p_tenant_id bigint, p_company_id bigint, p_group_id bigint
) RETURNS TABLE (currency_code text, debit_minor numeric, credit_minor numeric) LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_actor bigint;
BEGIN
  v_actor := nullif(current_setting('app.current_user_id',true),'')::bigint;
  IF p_company_id IS DISTINCT FROM nullif(current_setting('app.current_company_id',true),'')::bigint
     OR ('group_consolidation_readonly'=ANY(public.erp_current_company_roles())) IS NOT TRUE THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_group_consolidation_assert_readonly(p_tenant_id);
  -- The assertion and aggregate share one snapshot. Keep READ ONLY transactions free of DML.
  RAISE LOG 'erp.group_consolidation.read actor=% tenant=% company=% group=%',v_actor,p_tenant_id,p_company_id,p_group_id;
  RETURN QUERY
    SELECT home.currency_code,coalesce(sum(e.debit_minor),0),coalesce(sum(e.credit_minor),0)
    FROM public.erp_consolidation_groups home
    JOIN public.erp_consolidation_groups g ON g.tenant_id=home.tenant_id
      AND g.group_code=home.group_code AND g.currency_code=home.currency_code
    JOIN public.erp_companies c ON c.tenant_id=g.tenant_id AND c.company_id=g.company_id AND c.is_active
    LEFT JOIN public.erp_intercompany_eliminations e
      ON e.tenant_id=g.tenant_id AND e.company_id=g.company_id AND e.group_id=g.group_id
    WHERE home.tenant_id=p_tenant_id AND home.company_id=p_company_id AND home.group_id=p_group_id
    GROUP BY home.currency_code;
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_fixed_asset_register(
  p_tenant_id bigint, p_company_id bigint, p_asset_code text, p_acquisition_cost_minor bigint,
  p_salvage_value_minor bigint, p_useful_life_months int, p_depreciation_method text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'accountant');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_fixed_assets
    (tenant_id,company_id,asset_code,acquisition_cost_minor,salvage_value_minor,useful_life_months,depreciation_method)
    VALUES (v_member.tenant_id,v_member.company_id,btrim(p_asset_code),p_acquisition_cost_minor,
            p_salvage_value_minor,p_useful_life_months,p_depreciation_method)
    RETURNING asset_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'fixed_asset.register','erp_fixed_asset',v_id,
    jsonb_build_object('acquisition_cost_minor',p_acquisition_cost_minor,'depreciation_method',p_depreciation_method));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_fixed_asset_depreciate(
  p_tenant_id bigint, p_company_id bigint, p_asset_id bigint, p_month int
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'accountant');
  v_total bigint;
BEGIN
  -- Use cumulative straight-line amounts or double declining balance, with a final true-up.
  UPDATE public.erp_fixed_assets SET months_depreciated=p_month,
    accumulated_depreciation_minor=CASE
      WHEN p_month=useful_life_months THEN acquisition_cost_minor - salvage_value_minor
      WHEN depreciation_method='straight_line' THEN
        div((acquisition_cost_minor - salvage_value_minor)::numeric * p_month,useful_life_months)
      ELSE least(acquisition_cost_minor - salvage_value_minor,
        accumulated_depreciation_minor + div((acquisition_cost_minor - accumulated_depreciation_minor)::numeric * 2,
                                             useful_life_months))
    END
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND asset_id=p_asset_id
      AND p_month BETWEEN 1 AND useful_life_months AND months_depreciated=p_month::bigint - 1
    RETURNING accumulated_depreciation_minor INTO v_total;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'fixed_asset.depreciate','erp_fixed_asset',p_asset_id,
    jsonb_build_object('month',p_month,'accumulated_depreciation_minor',v_total));
  RETURN v_total;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_payroll_run_prepare(
  p_tenant_id bigint, p_company_id bigint, p_period_start date, p_period_end date,
  p_gross_minor bigint, p_social_minor bigint, p_tax_minor bigint, p_net_minor bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'hr');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_payroll_runs
    (tenant_id,company_id,period_start,period_end,gross_minor,social_minor,tax_minor,net_minor,prepared_by)
    VALUES (v_member.tenant_id,v_member.company_id,p_period_start,p_period_end,
            p_gross_minor,p_social_minor,p_tax_minor,p_net_minor,v_member.user_id)
    RETURNING run_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'payroll_run.prepare','erp_payroll_run',v_id,
    jsonb_build_object('period_start',p_period_start,'period_end',p_period_end,'prepared_by',v_member.user_id));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_payroll_run_approve(
  p_tenant_id bigint, p_company_id bigint, p_run_id bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'approver');
  v_preparer bigint;
BEGIN
  UPDATE public.erp_payroll_runs SET state='approved',approved_by=v_member.user_id
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND run_id=p_run_id
      AND state='prepared' AND approved_by IS NULL AND prepared_by <> v_member.user_id
    RETURNING prepared_by INTO v_preparer;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'payroll_run.approve','erp_payroll_run',p_run_id,
    jsonb_build_object('prepared_by',v_preparer,'approved_by',v_member.user_id));
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_helpdesk_ticket_create(
  p_tenant_id bigint, p_company_id bigint, p_subject text, p_priority text,
  p_due_at timestamptz, p_assignee_user_id bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'sales');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_helpdesk_tickets (tenant_id,company_id,subject,priority,due_at,assignee_user_id)
    SELECT m.tenant_id,m.company_id,btrim(p_subject),p_priority,p_due_at,m.user_id
    FROM public.erp_company_memberships m JOIN public.users u ON u.id=m.user_id AND u.domain_id=m.tenant_id
    WHERE m.tenant_id=v_member.tenant_id AND m.company_id=v_member.company_id AND m.user_id=p_assignee_user_id
      AND m.revoked_at IS NULL AND u.enabled AND m.role_key <> 'group_consolidation_readonly'
    ORDER BY m.role_key LIMIT 1 FOR SHARE OF m,u
    RETURNING ticket_id INTO v_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'helpdesk_ticket.create','erp_helpdesk_ticket',v_id,
    jsonb_build_object('priority',p_priority,'due_at',p_due_at,'assignee_user_id',p_assignee_user_id));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_helpdesk_ticket_transition(
  p_tenant_id bigint, p_company_id bigint, p_ticket_id bigint, p_state text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'sales');
BEGIN
  UPDATE public.erp_helpdesk_tickets SET state=p_state
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND ticket_id=p_ticket_id
      AND ((state='open' AND p_state='in_progress')
        OR (state='in_progress' AND p_state='resolved')
        OR (state='resolved' AND p_state IN ('in_progress','closed')));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'helpdesk_ticket.transition','erp_helpdesk_ticket',p_ticket_id,
    jsonb_build_object('state',p_state));
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_custom_field_define(
  p_tenant_id bigint, p_company_id bigint, p_entity_kind text, p_field_key text, p_field_type text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_phase2_member(p_tenant_id,p_company_id,'company_admin');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_custom_fields (tenant_id,company_id,entity_kind,field_key,field_type)
    VALUES (v_member.tenant_id,v_member.company_id,p_entity_kind,p_field_key,p_field_type)
    RETURNING field_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'custom_field.define','erp_custom_field',v_id,
    jsonb_build_object('entity_kind',p_entity_kind,'field_key',p_field_key,'field_type',p_field_type));
  RETURN v_id;
END;
$$;

ALTER FUNCTION public.erp_phase2_member(bigint,bigint,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_migration_batch_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_migration_mapping_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_migration_batch_create(bigint,bigint,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_migration_mapping_add(bigint,bigint,bigint,text,text,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_migration_batch_transition(bigint,bigint,bigint,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_consolidation_group_create(bigint,bigint,text,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_intercompany_elimination_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_intercompany_elimination_post(bigint,bigint,bigint,bigint,text,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_group_consolidation_totals(bigint,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_fixed_asset_register(bigint,bigint,text,bigint,bigint,int,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_fixed_asset_depreciate(bigint,bigint,bigint,int) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_payroll_run_prepare(bigint,bigint,date,date,bigint,bigint,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_payroll_run_approve(bigint,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_helpdesk_ticket_create(bigint,bigint,text,text,timestamptz,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_helpdesk_ticket_transition(bigint,bigint,bigint,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_custom_field_define(bigint,bigint,text,text,text) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.erp_phase2_member(bigint,bigint,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_migration_batch_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_migration_mapping_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_migration_batch_create(bigint,bigint,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_migration_mapping_add(bigint,bigint,bigint,text,text,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_migration_batch_transition(bigint,bigint,bigint,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_consolidation_group_create(bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_intercompany_elimination_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_intercompany_elimination_post(bigint,bigint,bigint,bigint,text,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_group_consolidation_totals(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_fixed_asset_register(bigint,bigint,text,bigint,bigint,int,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_fixed_asset_depreciate(bigint,bigint,bigint,int) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_payroll_run_prepare(bigint,bigint,date,date,bigint,bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_payroll_run_approve(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_helpdesk_ticket_create(bigint,bigint,text,text,timestamptz,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_helpdesk_ticket_transition(bigint,bigint,bigint,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_custom_field_define(bigint,bigint,text,text,text) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_migration_batch_create(bigint,bigint,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_migration_mapping_add(bigint,bigint,bigint,text,text,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_migration_batch_transition(bigint,bigint,bigint,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_consolidation_group_create(bigint,bigint,text,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_intercompany_elimination_post(bigint,bigint,bigint,bigint,text,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_group_consolidation_totals(bigint,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_fixed_asset_register(bigint,bigint,text,bigint,bigint,int,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_fixed_asset_depreciate(bigint,bigint,bigint,int) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_payroll_run_prepare(bigint,bigint,date,date,bigint,bigint,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_payroll_run_approve(bigint,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_helpdesk_ticket_create(bigint,bigint,text,text,timestamptz,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_helpdesk_ticket_transition(bigint,bigint,bigint,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_custom_field_define(bigint,bigint,text,text,text) TO setjoin_app;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

CREATE TRIGGER erp_migration_batch_guard BEFORE UPDATE OF state ON public.erp_migration_batches
  FOR EACH ROW EXECUTE FUNCTION public.erp_migration_batch_guard();
CREATE TRIGGER erp_migration_mapping_guard BEFORE INSERT ON public.erp_migration_mappings
  FOR EACH ROW EXECUTE FUNCTION public.erp_migration_mapping_guard();
CREATE TRIGGER erp_intercompany_elimination_guard BEFORE UPDATE OR DELETE ON public.erp_intercompany_eliminations
  FOR EACH ROW EXECUTE FUNCTION public.erp_intercompany_elimination_guard();

CREATE POLICY erp_migration_batches_read ON public.erp_migration_batches FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_migration_mappings_read ON public.erp_migration_mappings FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_consolidation_groups_read ON public.erp_consolidation_groups FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_intercompany_eliminations_read ON public.erp_intercompany_eliminations FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_fixed_assets_read ON public.erp_fixed_assets FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_payroll_runs_read ON public.erp_payroll_runs FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_helpdesk_tickets_read ON public.erp_helpdesk_tickets FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_custom_fields_read ON public.erp_custom_fields FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);

DO $postcondition$
DECLARE
  v_table regclass;
  v_fn record;
BEGIN
  IF pg_catalog.has_schema_privilege('setjoin_worker','public','CREATE') THEN
    RAISE EXCEPTION 'V034 unexpected schema grants';
  END IF;
  FOREACH v_table IN ARRAY ARRAY[
    'public.erp_migration_batches_batch_id_seq'::regclass,
    'public.erp_migration_mappings_mapping_id_seq'::regclass,
    'public.erp_consolidation_groups_group_id_seq'::regclass,
    'public.erp_intercompany_eliminations_elimination_id_seq'::regclass,
    'public.erp_fixed_assets_asset_id_seq'::regclass,
    'public.erp_payroll_runs_run_id_seq'::regclass,
    'public.erp_helpdesk_tickets_ticket_id_seq'::regclass,
    'public.erp_custom_fields_field_id_seq'::regclass
  ] LOOP
    IF pg_catalog.has_sequence_privilege('setjoin_app',v_table,'USAGE,SELECT,UPDATE')
       OR NOT pg_catalog.has_sequence_privilege('setjoin_worker',v_table,'USAGE') THEN
      RAISE EXCEPTION 'V034 unexpected sequence grants on %', v_table;
    END IF;
  END LOOP;
  FOREACH v_table IN ARRAY ARRAY[
    'public.erp_migration_batches'::regclass,
    'public.erp_migration_mappings'::regclass,
    'public.erp_consolidation_groups'::regclass,
    'public.erp_intercompany_eliminations'::regclass,
    'public.erp_fixed_assets'::regclass,
    'public.erp_payroll_runs'::regclass,
    'public.erp_helpdesk_tickets'::regclass,
    'public.erp_custom_fields'::regclass
  ] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid=v_table AND relrowsecurity
                   AND relforcerowsecurity AND relowner='setjoin_owner'::regrole)
       OR (SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid=v_table) <> 1
       OR pg_catalog.has_table_privilege('public',v_table,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR pg_catalog.has_table_privilege('setjoin_worker',v_table,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
       OR NOT pg_catalog.has_table_privilege('setjoin_app',v_table,'SELECT')
       OR pg_catalog.has_any_column_privilege('setjoin_app',v_table,'INSERT,UPDATE,REFERENCES')
       OR pg_catalog.has_table_privilege('setjoin_app',v_table,'DELETE,TRUNCATE,TRIGGER') THEN
      RAISE EXCEPTION 'V034 unexpected policy or privileges on %', v_table;
    END IF;
  END LOOP;
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.erp_phase2_member(bigint,bigint,text)'::regprocedure,false),
    ('public.erp_migration_batch_guard()'::regprocedure,false),
    ('public.erp_migration_mapping_guard()'::regprocedure,false),
    ('public.erp_migration_batch_create(bigint,bigint,text)'::regprocedure,true),
    ('public.erp_migration_mapping_add(bigint,bigint,bigint,text,text,bigint)'::regprocedure,true),
    ('public.erp_migration_batch_transition(bigint,bigint,bigint,text)'::regprocedure,true),
    ('public.erp_consolidation_group_create(bigint,bigint,text,text)'::regprocedure,true),
    ('public.erp_intercompany_elimination_guard()'::regprocedure,false),
    ('public.erp_intercompany_elimination_post(bigint,bigint,bigint,bigint,text,bigint,bigint)'::regprocedure,true),
    ('public.erp_group_consolidation_totals(bigint,bigint,bigint)'::regprocedure,true),
    ('public.erp_fixed_asset_register(bigint,bigint,text,bigint,bigint,int,text)'::regprocedure,true),
    ('public.erp_fixed_asset_depreciate(bigint,bigint,bigint,int)'::regprocedure,true),
    ('public.erp_payroll_run_prepare(bigint,bigint,date,date,bigint,bigint,bigint,bigint)'::regprocedure,true),
    ('public.erp_payroll_run_approve(bigint,bigint,bigint)'::regprocedure,true),
    ('public.erp_helpdesk_ticket_create(bigint,bigint,text,text,timestamptz,bigint)'::regprocedure,true),
    ('public.erp_helpdesk_ticket_transition(bigint,bigint,bigint,text)'::regprocedure,true),
    ('public.erp_custom_field_define(bigint,bigint,text,text,text)'::regprocedure,true)
  ) AS expected(fn,app_entry) LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=v_fn.fn AND p.proowner='setjoin_worker'::regrole
        AND p.prosecdef=v_fn.app_entry AND 'search_path=pg_catalog, public, pg_temp'=ANY(p.proconfig)
        AND EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc')
        AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE')=v_fn.app_entry
    ) THEN
      RAISE EXCEPTION 'V034 unexpected function authority for %', v_fn.fn;
    END IF;
  END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (34);
