-- ERP M4-W4 (#1956-#1991). Pick a permitted role, then let V032 lock and
-- revalidate it, the actor, the company and the tenant opt-in.
CREATE OR REPLACE FUNCTION public.erp_ops_member(
  p_tenant_id bigint, p_company_id bigint, p_roles text[], p_self_user_id bigint DEFAULT NULL
) RETURNS public.erp_company_memberships LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_role text;
BEGIN
  SELECT role_key INTO v_role FROM unnest(public.erp_current_company_roles()) AS live(role_key)
    WHERE role_key=ANY(p_roles)
       OR (p_self_user_id=nullif(current_setting('app.current_user_id',true),'')::bigint
           AND role_key <> 'group_consolidation_readonly')
    ORDER BY role_key LIMIT 1;
  RETURN public.erp_trade_member(p_tenant_id,p_company_id,v_role);
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_bom_edge_add(
  p_tenant_id bigint, p_company_id bigint, p_parent_product_id bigint, p_component_product_id bigint, p_qty_milli bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_trade_member(p_tenant_id,p_company_id,'inventory');
BEGIN
  -- The recursive query needs a fresh snapshot after waiting for another writer.
  IF current_setting('transaction_isolation') NOT IN ('read committed','read uncommitted') THEN
    RAISE EXCEPTION 'BOM writes require read committed' USING ERRCODE='25001';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('erp.bom:' || v_member.tenant_id || ':' || v_member.company_id,0));
  PERFORM 1 FROM public.erp_products p JOIN public.erp_products c USING (tenant_id,company_id)
    WHERE p.tenant_id=v_member.tenant_id AND p.company_id=v_member.company_id
      AND p.product_id=p_parent_product_id AND c.product_id=p_component_product_id
      AND p.is_active AND c.is_active FOR SHARE OF p,c;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  IF EXISTS (
    WITH RECURSIVE descendants(product_id) AS (
      SELECT p_component_product_id
      UNION
      SELECT e.component_product_id FROM public.erp_bom_edges e
        JOIN descendants d ON d.product_id=e.parent_product_id
        WHERE e.tenant_id=v_member.tenant_id AND e.company_id=v_member.company_id
    )
    SELECT 1 FROM descendants WHERE product_id=p_parent_product_id
  ) THEN
    RAISE EXCEPTION 'BOM cycle' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  INSERT INTO public.erp_bom_edges (tenant_id,company_id,parent_product_id,component_product_id,qty_milli)
    VALUES (v_member.tenant_id,v_member.company_id,p_parent_product_id,p_component_product_id,p_qty_milli);
  PERFORM public.erp_accounting_event(v_member,'bom_edge.add','erp_product',p_parent_product_id,
    jsonb_build_object('component_product_id',p_component_product_id,'qty_milli',p_qty_milli));
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_expense_claim_submit(
  p_tenant_id bigint, p_company_id bigint, p_total_minor bigint, p_currency_code text, p_receipt_sha256 text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_ops_member(p_tenant_id,p_company_id,ARRAY['hr','approver']);
  v_id bigint;
BEGIN
  INSERT INTO public.erp_expense_claims
    (tenant_id,company_id,employee_user_id,total_minor,currency_code,receipt_sha256,state)
    VALUES (v_member.tenant_id,v_member.company_id,v_member.user_id,p_total_minor,p_currency_code,p_receipt_sha256,'submitted')
    RETURNING claim_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'expense_claim.submit','erp_expense_claim',v_id,
    jsonb_build_object('total_minor',p_total_minor,'currency_code',p_currency_code));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_expense_claim_approve(
  p_tenant_id bigint, p_company_id bigint, p_claim_id bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_ops_member(p_tenant_id,p_company_id,ARRAY['hr','approver']);
  v_employee bigint;
BEGIN
  UPDATE public.erp_expense_claims SET state='approved',approved_by=v_member.user_id
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND claim_id=p_claim_id
      AND state='submitted' AND approved_by IS NULL AND employee_user_id <> v_member.user_id
    RETURNING employee_user_id INTO v_employee;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'expense_claim.approve','erp_expense_claim',p_claim_id,
    jsonb_build_object('employee_user_id',v_employee,'approved_by',v_member.user_id));
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_timesheet_log(
  p_tenant_id bigint, p_company_id bigint, p_employee_user_id bigint, p_work_date date,
  p_minutes int, p_billable boolean DEFAULT false, p_note_ref_id text DEFAULT NULL
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships :=
    public.erp_ops_member(p_tenant_id,p_company_id,ARRAY['hr','accountant'],p_employee_user_id);
  v_id bigint;
BEGIN
  INSERT INTO public.erp_timesheets (tenant_id,company_id,employee_user_id,work_date,minutes,billable,note_ref_id)
    SELECT m.tenant_id,m.company_id,m.user_id,p_work_date,p_minutes,p_billable,p_note_ref_id
    FROM public.erp_company_memberships m JOIN public.users u ON u.id=m.user_id AND u.domain_id=m.tenant_id
    WHERE m.tenant_id=v_member.tenant_id AND m.company_id=v_member.company_id AND m.user_id=p_employee_user_id
      AND m.revoked_at IS NULL AND u.enabled ORDER BY m.role_key LIMIT 1 FOR SHARE OF m,u
    RETURNING timesheet_id INTO v_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'timesheet.log','erp_timesheet',v_id,
    jsonb_build_object('employee_user_id',p_employee_user_id,'work_date',p_work_date,'minutes',p_minutes));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_jurisdiction_pack_activate(
  p_tenant_id bigint, p_company_id bigint, p_pack_code text, p_pack_version text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id,true);
BEGIN
  INSERT INTO public.erp_jurisdiction_packs AS pack (tenant_id,company_id,pack_code,pack_version)
    VALUES (v_member.tenant_id,v_member.company_id,p_pack_code,p_pack_version)
    ON CONFLICT (tenant_id,company_id,pack_code) DO UPDATE
      SET pack_version=excluded.pack_version,is_active=true,activated_at=clock_timestamp()
      WHERE pack.tenant_id=v_member.tenant_id AND pack.company_id=v_member.company_id;
  PERFORM public.erp_accounting_event(v_member,'jurisdiction_pack.activate','erp_company',v_member.company_id,
    jsonb_build_object('pack_code',p_pack_code,'pack_version',p_pack_version));
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_bank_statement_import(
  p_tenant_id bigint, p_company_id bigint, p_external_ref text, p_statement_date date,
  p_amount_minor bigint, p_currency_code text, p_format_kind text, p_reconciled_invoice_id bigint DEFAULT NULL
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id);
  v_id bigint;
  v_exact_retry boolean;
BEGIN
  IF p_reconciled_invoice_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.erp_invoices
      WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND invoice_id=p_reconciled_invoice_id
        AND currency_code=p_currency_code AND total_minor=abs(p_amount_minor::numeric)
  ) THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  -- A matching retry can race on both the reference and V036's full-invoice
  -- index. Let either index stop the insert, then read the winning reference
  -- in a fresh statement. Never replay by invoice alone.
  INSERT INTO public.erp_bank_statements
    (tenant_id,company_id,external_ref,statement_date,amount_minor,currency_code,format_kind,reconciled_invoice_id)
    VALUES (v_member.tenant_id,v_member.company_id,p_external_ref,p_statement_date,p_amount_minor,
            p_currency_code,p_format_kind,p_reconciled_invoice_id)
    ON CONFLICT DO NOTHING
    RETURNING statement_id INTO v_id;
  IF NOT FOUND THEN
    SELECT statement_id,
           (statement_date,amount_minor,currency_code,format_kind,reconciled_invoice_id)
             IS NOT DISTINCT FROM
           (p_statement_date,p_amount_minor,p_currency_code,p_format_kind,p_reconciled_invoice_id)
      INTO v_id,v_exact_retry
      FROM public.erp_bank_statements
      WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND external_ref=p_external_ref;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Conflicting bank allocation' USING ERRCODE='23505';
    END IF;
    IF NOT v_exact_retry THEN
      RAISE EXCEPTION 'Conflicting bank reference' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
    END IF;
    RETURN v_id;
  END IF;
  PERFORM public.erp_accounting_event(v_member,'bank_statement.import','erp_bank_statement',v_id,
    jsonb_build_object('amount_minor',p_amount_minor,'currency_code',p_currency_code,'invoice_id',p_reconciled_invoice_id));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_subscription_transition(
  p_tenant_id bigint, p_company_id bigint, p_sub_id bigint, p_state text
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_ops_member(p_tenant_id,p_company_id,ARRAY['sales','accountant']);
BEGIN
  UPDATE public.erp_subscriptions SET state=p_state
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND sub_id=p_sub_id
      AND ((state='active' AND p_state IN ('paused','cancelled'))
        OR (state='paused' AND p_state IN ('active','cancelled')));
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'subscription.transition','erp_subscription',p_sub_id,
    jsonb_build_object('state',p_state));
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_cn_einvoice_issue(
  p_tenant_id bigint, p_company_id bigint, p_invoice_id bigint, p_fapiao_code text, p_fapiao_number text,
  p_vat_rate_bp int, p_is_red_letter boolean DEFAULT false
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id);
  v_id bigint;
BEGIN
  INSERT INTO public.erp_cn_einvoices
    (tenant_id,company_id,invoice_id,fapiao_code,fapiao_number,vat_rate_bp,is_red_letter,total_minor)
    SELECT tenant_id,company_id,invoice_id,btrim(p_fapiao_code),btrim(p_fapiao_number),p_vat_rate_bp,p_is_red_letter,total_minor
    FROM public.erp_invoices
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND invoice_id=p_invoice_id
      AND p_is_red_letter=(state='reversed' OR invoice_kind='customer_credit_note')
    RETURNING einvoice_id INTO v_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'cn_einvoice.issue','erp_cn_einvoice',v_id,
    jsonb_build_object('invoice_id',p_invoice_id,'vat_rate_bp',p_vat_rate_bp,'is_red_letter',p_is_red_letter));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_cn_seal_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_cn_seal_record(
  p_tenant_id bigint, p_company_id bigint, p_seal_kind text, p_contract_digest_sha256 text, p_requested_by bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_trade_member(p_tenant_id,p_company_id,'approver');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_cn_seal_logs (tenant_id,company_id,seal_kind,contract_digest_sha256,requested_by,approved_by)
    SELECT m.tenant_id,m.company_id,p_seal_kind,p_contract_digest_sha256,m.user_id,v_member.user_id
    FROM public.erp_company_memberships m JOIN public.users u ON u.id=m.user_id AND u.domain_id=m.tenant_id
    WHERE m.tenant_id=v_member.tenant_id AND m.company_id=v_member.company_id AND m.user_id=p_requested_by
      AND m.user_id <> v_member.user_id AND m.revoked_at IS NULL AND u.enabled
    ORDER BY m.role_key LIMIT 1 FOR SHARE OF m,u
    RETURNING seal_log_id INTO v_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'cn_seal.record','erp_cn_seal_log',v_id,
    jsonb_build_object('requested_by',p_requested_by,'approved_by',v_member.user_id,'seal_kind',p_seal_kind));
  RETURN v_id;
END;
$$;

ALTER FUNCTION public.erp_ops_member(bigint,bigint,text[],bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_bom_edge_add(bigint,bigint,bigint,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_expense_claim_submit(bigint,bigint,bigint,text,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_expense_claim_approve(bigint,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_timesheet_log(bigint,bigint,bigint,date,int,boolean,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_jurisdiction_pack_activate(bigint,bigint,text,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_bank_statement_import(bigint,bigint,text,date,bigint,text,text,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_subscription_transition(bigint,bigint,bigint,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_cn_einvoice_issue(bigint,bigint,bigint,text,text,int,boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_cn_seal_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_cn_seal_record(bigint,bigint,text,text,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.erp_ops_member(bigint,bigint,text[],bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_bom_edge_add(bigint,bigint,bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_expense_claim_submit(bigint,bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_expense_claim_approve(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_timesheet_log(bigint,bigint,bigint,date,int,boolean,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_jurisdiction_pack_activate(bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_bank_statement_import(bigint,bigint,text,date,bigint,text,text,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_subscription_transition(bigint,bigint,bigint,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_cn_einvoice_issue(bigint,bigint,bigint,text,text,int,boolean) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_cn_seal_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_cn_seal_record(bigint,bigint,text,text,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_bom_edge_add(bigint,bigint,bigint,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_expense_claim_submit(bigint,bigint,bigint,text,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_expense_claim_approve(bigint,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_timesheet_log(bigint,bigint,bigint,date,int,boolean,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_jurisdiction_pack_activate(bigint,bigint,text,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_bank_statement_import(bigint,bigint,text,date,bigint,text,text,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_subscription_transition(bigint,bigint,bigint,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_cn_einvoice_issue(bigint,bigint,bigint,text,text,int,boolean) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_cn_seal_record(bigint,bigint,text,text,bigint) TO setjoin_app;
