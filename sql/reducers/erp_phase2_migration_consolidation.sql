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
    IF NEW.state='rolled_back' THEN
      RETURN NEW;
    END IF;
    -- BEFORE UPDATE holds the batch row against the mapping guard's SHARE lock.
    -- Recheck on both transitions, including batches frozen before party validation.
    IF EXISTS (
      SELECT 1 FROM public.erp_migration_mappings m
      WHERE m.tenant_id=OLD.tenant_id AND m.company_id=OLD.company_id AND m.batch_id=OLD.batch_id
    ) AND NOT EXISTS (
      SELECT 1 FROM public.erp_migration_mappings m
      WHERE m.tenant_id=OLD.tenant_id AND m.company_id=OLD.company_id AND m.batch_id=OLD.batch_id
        AND m.entity_kind='party' AND NOT EXISTS (
          SELECT 1 FROM public.erp_parties p
          WHERE p.tenant_id=m.tenant_id AND p.company_id=m.company_id AND p.party_id=m.target_id
        )
    ) THEN
      RETURN NEW;
    END IF;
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
  -- Keep the column constraints' errors for null and nonpositive target IDs.
  IF NEW.entity_kind='party' AND NEW.target_id>0 AND NOT EXISTS (
    SELECT 1 FROM public.erp_parties p
    WHERE p.tenant_id=NEW.tenant_id AND p.company_id=NEW.company_id AND p.party_id=NEW.target_id
  ) THEN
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
    JOIN public.erp_consolidation_groups peer ON peer.tenant_id=c.tenant_id AND peer.company_id=c.company_id
      AND peer.group_code=g.group_code AND peer.currency_code=g.currency_code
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
