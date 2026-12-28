-- ERP M4-W4 (#1956-#1991, ARCH-049). Runner owns the transaction.
-- Shared migration gate and the V019 operator gate, in the same order.
DO $preflight$
BEGIN
  IF current_user <> session_user OR (current_user <> 'setjoin_owner' AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V033 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
    RAISE EXCEPTION 'V033 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32] THEN
    RAISE EXCEPTION 'V033 requires the V032 prefix';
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
    RAISE EXCEPTION 'V033 requires isolated application and worker roles';
  END IF;
END;
$preflight$;

SELECT pg_catalog.set_config('search_path','public',true);

CREATE TABLE public.erp_bom_edges (
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  parent_product_id bigint NOT NULL,
  component_product_id bigint NOT NULL,
  qty_milli bigint NOT NULL CHECK (qty_milli > 0),
  CHECK (parent_product_id <> component_product_id),
  PRIMARY KEY (tenant_id, company_id, parent_product_id, component_product_id),
  FOREIGN KEY (tenant_id, company_id, parent_product_id) REFERENCES public.erp_products(tenant_id, company_id, product_id),
  FOREIGN KEY (tenant_id, company_id, component_product_id) REFERENCES public.erp_products(tenant_id, company_id, product_id)
);
CREATE INDEX erp_bom_component_idx ON public.erp_bom_edges (tenant_id, company_id, component_product_id);

CREATE TABLE public.erp_expense_claims (
  claim_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  employee_user_id bigint NOT NULL,
  total_minor bigint NOT NULL CHECK (total_minor > 0),
  currency_code text NOT NULL CHECK (currency_code COLLATE "C" ~ '^[A-Z]{3}$'),
  receipt_sha256 text NOT NULL CHECK (receipt_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
  state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','submitted','approved','rejected','reimbursed')),
  approved_by bigint,
  CHECK (approved_by IS NULL OR approved_by <> employee_user_id),
  CHECK (state NOT IN ('approved','reimbursed') OR approved_by IS NOT NULL),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (employee_user_id, tenant_id) REFERENCES public.users(id, domain_id),
  FOREIGN KEY (approved_by, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_claim_company_idx ON public.erp_expense_claims (tenant_id, company_id);
CREATE INDEX erp_claim_employee_idx ON public.erp_expense_claims (employee_user_id, tenant_id);
CREATE INDEX erp_claim_approver_idx ON public.erp_expense_claims (approved_by, tenant_id);

CREATE TABLE public.erp_timesheets (
  timesheet_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  employee_user_id bigint NOT NULL,
  work_date date NOT NULL CHECK (isfinite(work_date)),
  minutes int NOT NULL CHECK (minutes BETWEEN 1 AND 1440),
  billable boolean NOT NULL DEFAULT false,
  note_ref_id text,
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (employee_user_id, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_timesheet_company_idx ON public.erp_timesheets (tenant_id, company_id);
CREATE INDEX erp_timesheet_employee_idx ON public.erp_timesheets (employee_user_id, tenant_id);

CREATE TABLE public.erp_jurisdiction_packs (
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  pack_code text NOT NULL CHECK (pack_code IN ('CN','US','EU')),
  pack_version text NOT NULL CHECK (btrim(pack_version) <> ''),
  is_active boolean NOT NULL DEFAULT true,
  activated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, company_id, pack_code),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id)
);

CREATE TABLE public.erp_bank_statements (
  statement_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  external_ref text NOT NULL CHECK (btrim(external_ref) <> ''),
  statement_date date NOT NULL CHECK (isfinite(statement_date)),
  amount_minor bigint NOT NULL,
  currency_code text NOT NULL CHECK (currency_code COLLATE "C" ~ '^[A-Z]{3}$'),
  format_kind text NOT NULL CHECK (format_kind IN ('ofx','csv','camt')),
  reconciled_invoice_id bigint,
  UNIQUE (tenant_id, company_id, external_ref),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (tenant_id, company_id, reconciled_invoice_id) REFERENCES public.erp_invoices(tenant_id, company_id, invoice_id)
);
CREATE INDEX erp_statement_invoice_idx ON public.erp_bank_statements (tenant_id, company_id, reconciled_invoice_id);

CREATE TABLE public.erp_subscriptions (
  sub_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  party_id bigint NOT NULL,
  plan_code text NOT NULL CHECK (btrim(plan_code) <> ''),
  amount_minor bigint NOT NULL CHECK (amount_minor > 0),
  currency_code text NOT NULL CHECK (currency_code COLLATE "C" ~ '^[A-Z]{3}$'),
  cadence text NOT NULL CHECK (cadence IN ('monthly','quarterly','annual')),
  state text NOT NULL DEFAULT 'active' CHECK (state IN ('active','paused','cancelled')),
  next_bill_date date NOT NULL CHECK (isfinite(next_bill_date)),
  FOREIGN KEY (tenant_id, company_id, party_id) REFERENCES public.erp_parties(tenant_id, company_id, party_id)
);
CREATE INDEX erp_subscription_party_idx ON public.erp_subscriptions (tenant_id, company_id, party_id);

CREATE TABLE public.erp_cn_einvoices (
  einvoice_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  invoice_id bigint NOT NULL,
  fapiao_code text NOT NULL CHECK (btrim(fapiao_code) <> ''),
  fapiao_number text NOT NULL CHECK (btrim(fapiao_number) <> ''),
  vat_rate_bp int NOT NULL CHECK (vat_rate_bp IN (0,600,900,1300)),
  is_red_letter boolean NOT NULL DEFAULT false,
  total_minor bigint NOT NULL CHECK (total_minor > 0),
  UNIQUE (tenant_id, company_id, fapiao_code, fapiao_number),
  FOREIGN KEY (tenant_id, company_id, invoice_id) REFERENCES public.erp_invoices(tenant_id, company_id, invoice_id)
);
CREATE INDEX erp_einvoice_invoice_idx ON public.erp_cn_einvoices (tenant_id, company_id, invoice_id);

CREATE TABLE public.erp_cn_seal_logs (
  seal_log_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  seal_kind text NOT NULL CHECK (seal_kind IN ('company','finance','contract','legal_rep')),
  contract_digest_sha256 text NOT NULL CHECK (contract_digest_sha256 COLLATE "C" ~ '^[0-9a-f]{64}$'),
  requested_by bigint NOT NULL,
  approved_by bigint NOT NULL,
  used_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK (approved_by <> requested_by),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (requested_by, tenant_id) REFERENCES public.users(id, domain_id),
  FOREIGN KEY (approved_by, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_seal_company_idx ON public.erp_cn_seal_logs (tenant_id, company_id);
CREATE INDEX erp_seal_requester_idx ON public.erp_cn_seal_logs (requested_by, tenant_id);
CREATE INDEX erp_seal_approver_idx ON public.erp_cn_seal_logs (approved_by, tenant_id);

ALTER TABLE public.erp_bom_edges OWNER TO setjoin_owner;
ALTER TABLE public.erp_expense_claims OWNER TO setjoin_owner;
ALTER TABLE public.erp_timesheets OWNER TO setjoin_owner;
ALTER TABLE public.erp_jurisdiction_packs OWNER TO setjoin_owner;
ALTER TABLE public.erp_bank_statements OWNER TO setjoin_owner;
ALTER TABLE public.erp_subscriptions OWNER TO setjoin_owner;
ALTER TABLE public.erp_cn_einvoices OWNER TO setjoin_owner;
ALTER TABLE public.erp_cn_seal_logs OWNER TO setjoin_owner;
ALTER TABLE public.erp_bom_edges ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_expense_claims ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_timesheets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_jurisdiction_packs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_bank_statements ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_cn_einvoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_cn_seal_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_bom_edges FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_expense_claims FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_timesheets FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_jurisdiction_packs FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_bank_statements FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_subscriptions FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_cn_einvoices FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_cn_seal_logs FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.erp_bom_edges FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_expense_claims FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_timesheets FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_jurisdiction_packs FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_bank_statements FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_subscriptions FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_cn_einvoices FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_cn_seal_logs FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_expense_claims_claim_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_timesheets_timesheet_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_bank_statements_statement_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_subscriptions_sub_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_cn_einvoices_einvoice_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_cn_seal_logs_seal_log_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT ON TABLE public.erp_bom_edges TO setjoin_app;
GRANT SELECT ON TABLE public.erp_expense_claims TO setjoin_app;
GRANT SELECT ON TABLE public.erp_timesheets TO setjoin_app;
GRANT SELECT ON TABLE public.erp_jurisdiction_packs TO setjoin_app;
GRANT SELECT ON TABLE public.erp_bank_statements TO setjoin_app;
GRANT SELECT ON TABLE public.erp_subscriptions TO setjoin_app;
GRANT SELECT ON TABLE public.erp_cn_einvoices TO setjoin_app;
GRANT SELECT ON TABLE public.erp_cn_seal_logs TO setjoin_app;
GRANT SELECT, INSERT (tenant_id,company_id,parent_product_id,component_product_id,qty_milli) ON TABLE public.erp_bom_edges TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,employee_user_id,total_minor,currency_code,receipt_sha256,state), UPDATE (state,approved_by) ON TABLE public.erp_expense_claims TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,employee_user_id,work_date,minutes,billable,note_ref_id) ON TABLE public.erp_timesheets TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,pack_code,pack_version), UPDATE (pack_version,is_active,activated_at) ON TABLE public.erp_jurisdiction_packs TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,external_ref,statement_date,amount_minor,currency_code,format_kind,reconciled_invoice_id) ON TABLE public.erp_bank_statements TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,party_id,plan_code,amount_minor,currency_code,cadence,next_bill_date), UPDATE (state) ON TABLE public.erp_subscriptions TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,invoice_id,fapiao_code,fapiao_number,vat_rate_bp,is_red_letter,total_minor) ON TABLE public.erp_cn_einvoices TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,seal_kind,contract_digest_sha256,requested_by,approved_by) ON TABLE public.erp_cn_seal_logs TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_expense_claims_claim_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_timesheets_timesheet_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_bank_statements_statement_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_subscriptions_sub_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_cn_einvoices_einvoice_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_cn_seal_logs_seal_log_id_seq TO setjoin_worker;

GRANT CREATE ON SCHEMA public TO setjoin_worker;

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
BEGIN
  IF p_reconciled_invoice_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.erp_invoices
      WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND invoice_id=p_reconciled_invoice_id
        AND currency_code=p_currency_code AND total_minor=abs(p_amount_minor::numeric)
  ) THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  INSERT INTO public.erp_bank_statements
    (tenant_id,company_id,external_ref,statement_date,amount_minor,currency_code,format_kind,reconciled_invoice_id)
    VALUES (v_member.tenant_id,v_member.company_id,p_external_ref,p_statement_date,p_amount_minor,
            p_currency_code,p_format_kind,p_reconciled_invoice_id)
    ON CONFLICT (tenant_id,company_id,external_ref) DO NOTHING
    RETURNING statement_id INTO v_id;
  IF NOT FOUND THEN
    SELECT statement_id INTO v_id FROM public.erp_bank_statements
      WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND external_ref=p_external_ref
        AND statement_date=p_statement_date AND amount_minor=p_amount_minor AND currency_code=p_currency_code
        AND format_kind=p_format_kind AND reconciled_invoice_id IS NOT DISTINCT FROM p_reconciled_invoice_id;
    IF NOT FOUND THEN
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

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

CREATE TRIGGER erp_cn_seal_guard BEFORE UPDATE OR DELETE ON public.erp_cn_seal_logs
  FOR EACH ROW EXECUTE FUNCTION public.erp_cn_seal_guard();

CREATE POLICY erp_bom_edges_read ON public.erp_bom_edges FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_expense_claims_read ON public.erp_expense_claims FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_timesheets_read ON public.erp_timesheets FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_jurisdiction_packs_read ON public.erp_jurisdiction_packs FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_bank_statements_read ON public.erp_bank_statements FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_subscriptions_read ON public.erp_subscriptions FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_cn_einvoices_read ON public.erp_cn_einvoices FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_cn_seal_logs_read ON public.erp_cn_seal_logs FOR SELECT TO setjoin_app USING (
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
    RAISE EXCEPTION 'V033 unexpected schema grants';
  END IF;
  FOREACH v_table IN ARRAY ARRAY[
    'public.erp_expense_claims_claim_id_seq'::regclass,
    'public.erp_timesheets_timesheet_id_seq'::regclass,
    'public.erp_bank_statements_statement_id_seq'::regclass,
    'public.erp_subscriptions_sub_id_seq'::regclass,
    'public.erp_cn_einvoices_einvoice_id_seq'::regclass,
    'public.erp_cn_seal_logs_seal_log_id_seq'::regclass
  ] LOOP
    IF pg_catalog.has_sequence_privilege('setjoin_app',v_table,'USAGE,SELECT,UPDATE')
       OR NOT pg_catalog.has_sequence_privilege('setjoin_worker',v_table,'USAGE') THEN
      RAISE EXCEPTION 'V033 unexpected sequence grants on %', v_table;
    END IF;
  END LOOP;
  FOREACH v_table IN ARRAY ARRAY[
    'public.erp_bom_edges'::regclass,
    'public.erp_expense_claims'::regclass,
    'public.erp_timesheets'::regclass,
    'public.erp_jurisdiction_packs'::regclass,
    'public.erp_bank_statements'::regclass,
    'public.erp_subscriptions'::regclass,
    'public.erp_cn_einvoices'::regclass,
    'public.erp_cn_seal_logs'::regclass
  ] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid=v_table AND relrowsecurity
                   AND relforcerowsecurity AND relowner='setjoin_owner'::regrole)
       OR (SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid=v_table) <> 1
       OR pg_catalog.has_table_privilege('public',v_table,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR pg_catalog.has_table_privilege('setjoin_worker',v_table,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
       OR NOT pg_catalog.has_table_privilege('setjoin_app',v_table,'SELECT')
       OR pg_catalog.has_any_column_privilege('setjoin_app',v_table,'INSERT,UPDATE,REFERENCES')
       OR pg_catalog.has_table_privilege('setjoin_app',v_table,'DELETE,TRUNCATE,TRIGGER') THEN
      RAISE EXCEPTION 'V033 unexpected policy or privileges on %', v_table;
    END IF;
  END LOOP;
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.erp_ops_member(bigint,bigint,text[],bigint)'::regprocedure,false),
    ('public.erp_bom_edge_add(bigint,bigint,bigint,bigint,bigint)'::regprocedure,true),
    ('public.erp_expense_claim_submit(bigint,bigint,bigint,text,text)'::regprocedure,true),
    ('public.erp_expense_claim_approve(bigint,bigint,bigint)'::regprocedure,true),
    ('public.erp_timesheet_log(bigint,bigint,bigint,date,int,boolean,text)'::regprocedure,true),
    ('public.erp_jurisdiction_pack_activate(bigint,bigint,text,text)'::regprocedure,true),
    ('public.erp_bank_statement_import(bigint,bigint,text,date,bigint,text,text,bigint)'::regprocedure,true),
    ('public.erp_subscription_transition(bigint,bigint,bigint,text)'::regprocedure,true),
    ('public.erp_cn_einvoice_issue(bigint,bigint,bigint,text,text,int,boolean)'::regprocedure,true),
    ('public.erp_cn_seal_guard()'::regprocedure,false),
    ('public.erp_cn_seal_record(bigint,bigint,text,text,bigint)'::regprocedure,true)
  ) AS expected(fn,app_entry) LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=v_fn.fn AND p.proowner='setjoin_worker'::regrole
        AND p.prosecdef=v_fn.app_entry AND 'search_path=pg_catalog, public, pg_temp'=ANY(p.proconfig)
        AND EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc')
        AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE')=v_fn.app_entry
    ) THEN
      RAISE EXCEPTION 'V033 unexpected function authority for %', v_fn.fn;
    END IF;
  END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (33);
