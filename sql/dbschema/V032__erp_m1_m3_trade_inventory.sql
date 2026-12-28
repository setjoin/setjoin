-- ERP M1-M3 (#1940-#1955, ARCH-049). Runner owns the transaction.
-- Shared migration gate and the V019 operator gate, in the same order.
DO $preflight$
BEGIN
  IF current_user <> session_user OR (current_user <> 'setjoin_owner' AND NOT EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper))
     OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class
                    WHERE oid = 'public.schema_migrations'::regclass AND relowner = current_user::regrole)
     OR pg_catalog.obj_description('public.schema_migrations'::regclass, 'pg_class')
          IS DISTINCT FROM 'setjoin.schema.v1.771' THEN
    RAISE EXCEPTION 'V032 requires the direct migration owner';
  END IF;
  IF (SELECT setting::integer FROM pg_catalog.pg_settings WHERE name = 'lock_timeout')
     NOT BETWEEN 1 AND 5000 THEN
    PERFORM pg_catalog.set_config('lock_timeout','5s',true);
  END IF;
  IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)
     OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848) THEN
    RAISE EXCEPTION 'V032 operator lock unavailable';
  END IF;
  LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;
  IF (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
      IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31] THEN
    RAISE EXCEPTION 'V032 requires the V031 prefix';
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
    RAISE EXCEPTION 'V032 requires isolated application and worker roles';
  END IF;
END;
$preflight$;

SELECT pg_catalog.set_config('search_path','public',true);

CREATE TABLE public.erp_warehouses (
  warehouse_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  code text NOT NULL CHECK (btrim(code) <> ''),
  name text NOT NULL CHECK (btrim(name) <> ''),
  is_active boolean NOT NULL DEFAULT true,
  UNIQUE (tenant_id, company_id, code),
  UNIQUE (tenant_id, company_id, warehouse_id),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id)
);

CREATE TABLE public.erp_products (
  product_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  sku text NOT NULL CHECK (btrim(sku) <> ''),
  name text NOT NULL CHECK (btrim(name) <> ''),
  uom text NOT NULL CHECK (btrim(uom) <> ''),
  cost_method text NOT NULL CHECK (cost_method IN ('fifo','avco','standard')),
  unit_cost_minor bigint NOT NULL CHECK (unit_cost_minor >= 0),
  track_lots boolean NOT NULL DEFAULT false,
  is_active boolean NOT NULL DEFAULT true,
  UNIQUE (tenant_id, company_id, sku),
  UNIQUE (tenant_id, company_id, product_id),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id)
);

CREATE TABLE public.erp_lots (
  lot_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  product_id bigint NOT NULL,
  lot_code text NOT NULL CHECK (btrim(lot_code) <> ''),
  expires_on date CHECK (isfinite(expires_on)),
  is_blocked boolean NOT NULL DEFAULT false,
  UNIQUE (tenant_id, company_id, product_id, lot_code),
  UNIQUE (tenant_id, company_id, lot_id),
  UNIQUE (tenant_id, company_id, product_id, lot_id),
  FOREIGN KEY (tenant_id, company_id, product_id) REFERENCES public.erp_products(tenant_id, company_id, product_id)
);

CREATE TABLE public.erp_sales_orders (
  order_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  order_number text NOT NULL CHECK (btrim(order_number) <> ''),
  party_id bigint NOT NULL,
  currency_code text NOT NULL CHECK (currency_code COLLATE "C" ~ '^[A-Z]{3}$'),
  total_minor bigint NOT NULL CHECK (total_minor >= 0),
  margin_minor bigint NOT NULL,
  state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','confirmed','invoiced','cancelled')),
  created_by bigint NOT NULL,
  UNIQUE (tenant_id, company_id, order_number),
  UNIQUE (tenant_id, company_id, order_id),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (tenant_id, company_id, party_id) REFERENCES public.erp_parties(tenant_id, company_id, party_id),
  FOREIGN KEY (created_by, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_sales_party_idx ON public.erp_sales_orders (tenant_id, company_id, party_id);
CREATE INDEX erp_sales_creator_idx ON public.erp_sales_orders (created_by, tenant_id);

CREATE TABLE public.erp_purchase_orders (
  po_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  po_number text NOT NULL CHECK (btrim(po_number) <> ''),
  party_id bigint NOT NULL,
  currency_code text NOT NULL CHECK (currency_code COLLATE "C" ~ '^[A-Z]{3}$'),
  total_minor bigint NOT NULL CHECK (total_minor >= 0),
  state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','approved','received','billed','cancelled')),
  created_by bigint NOT NULL,
  approved_by bigint,
  CHECK (approved_by IS NULL OR approved_by <> created_by),
  CHECK (state NOT IN ('approved','received','billed') OR approved_by IS NOT NULL),
  UNIQUE (tenant_id, company_id, po_number),
  UNIQUE (tenant_id, company_id, po_id),
  FOREIGN KEY (tenant_id, company_id) REFERENCES public.erp_companies(tenant_id, company_id),
  FOREIGN KEY (tenant_id, company_id, party_id) REFERENCES public.erp_parties(tenant_id, company_id, party_id),
  FOREIGN KEY (created_by, tenant_id) REFERENCES public.users(id, domain_id),
  FOREIGN KEY (approved_by, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_po_party_idx ON public.erp_purchase_orders (tenant_id, company_id, party_id);
CREATE INDEX erp_po_creator_idx ON public.erp_purchase_orders (created_by, tenant_id);
CREATE INDEX erp_po_approver_idx ON public.erp_purchase_orders (approved_by, tenant_id);

CREATE TABLE public.erp_invoices (
  invoice_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  invoice_number text NOT NULL CHECK (btrim(invoice_number) <> ''),
  invoice_kind text NOT NULL CHECK (invoice_kind IN ('customer_invoice','customer_credit_note','vendor_bill','vendor_debit_note')),
  party_id bigint NOT NULL,
  po_id bigint,
  order_id bigint,
  journal_entry_id bigint,
  currency_code text NOT NULL CHECK (currency_code COLLATE "C" ~ '^[A-Z]{3}$'),
  total_minor bigint NOT NULL CHECK (total_minor > 0),
  state text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft','posted','paid','reversed')),
  reversal_of_invoice_id bigint CHECK (reversal_of_invoice_id <> invoice_id),
  UNIQUE (tenant_id, company_id, invoice_number),
  UNIQUE (tenant_id, company_id, invoice_id),
  FOREIGN KEY (tenant_id, company_id, party_id) REFERENCES public.erp_parties(tenant_id, company_id, party_id),
  FOREIGN KEY (tenant_id, company_id, po_id) REFERENCES public.erp_purchase_orders(tenant_id, company_id, po_id),
  FOREIGN KEY (tenant_id, company_id, order_id) REFERENCES public.erp_sales_orders(tenant_id, company_id, order_id),
  FOREIGN KEY (tenant_id, company_id, journal_entry_id) REFERENCES public.erp_journal_entries(tenant_id, company_id, entry_id),
  FOREIGN KEY (tenant_id, company_id, reversal_of_invoice_id) REFERENCES public.erp_invoices(tenant_id, company_id, invoice_id)
);
CREATE INDEX erp_invoice_party_idx ON public.erp_invoices (tenant_id, company_id, party_id);
CREATE INDEX erp_invoice_po_idx ON public.erp_invoices (tenant_id, company_id, po_id);
CREATE UNIQUE INDEX erp_one_vendor_bill_idx ON public.erp_invoices (tenant_id, company_id, po_id)
  WHERE invoice_kind='vendor_bill' AND state <> 'reversed';
CREATE INDEX erp_invoice_order_idx ON public.erp_invoices (tenant_id, company_id, order_id);
CREATE INDEX erp_invoice_entry_idx ON public.erp_invoices (tenant_id, company_id, journal_entry_id);
CREATE INDEX erp_invoice_reversal_idx ON public.erp_invoices (tenant_id, company_id, reversal_of_invoice_id);

CREATE TABLE public.erp_stock_moves (
  move_id bigserial PRIMARY KEY,
  tenant_id bigint NOT NULL,
  company_id bigint NOT NULL,
  product_id bigint NOT NULL,
  warehouse_id bigint NOT NULL,
  lot_id bigint,
  move_kind text NOT NULL CHECK (move_kind IN ('receipt','delivery','transfer_in','transfer_out','adjustment')),
  qty_milli bigint NOT NULL CHECK (qty_milli > 0),
  unit_cost_minor bigint NOT NULL CHECK (unit_cost_minor >= 0),
  po_id bigint,
  order_id bigint,
  reference_key text NOT NULL CHECK (btrim(reference_key) <> ''),
  created_by bigint NOT NULL,
  posted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, company_id, reference_key),
  FOREIGN KEY (tenant_id, company_id, product_id) REFERENCES public.erp_products(tenant_id, company_id, product_id),
  FOREIGN KEY (tenant_id, company_id, warehouse_id) REFERENCES public.erp_warehouses(tenant_id, company_id, warehouse_id),
  FOREIGN KEY (tenant_id, company_id, product_id, lot_id) REFERENCES public.erp_lots(tenant_id, company_id, product_id, lot_id),
  FOREIGN KEY (tenant_id, company_id, po_id) REFERENCES public.erp_purchase_orders(tenant_id, company_id, po_id),
  FOREIGN KEY (tenant_id, company_id, order_id) REFERENCES public.erp_sales_orders(tenant_id, company_id, order_id),
  FOREIGN KEY (created_by, tenant_id) REFERENCES public.users(id, domain_id)
);
CREATE INDEX erp_move_product_lot_idx ON public.erp_stock_moves (tenant_id, company_id, product_id, lot_id);
CREATE INDEX erp_move_warehouse_idx ON public.erp_stock_moves (tenant_id, company_id, warehouse_id);
CREATE INDEX erp_move_po_idx ON public.erp_stock_moves (tenant_id, company_id, po_id);
CREATE INDEX erp_move_order_idx ON public.erp_stock_moves (tenant_id, company_id, order_id);
CREATE INDEX erp_move_creator_idx ON public.erp_stock_moves (created_by, tenant_id);

ALTER TABLE public.erp_warehouses OWNER TO setjoin_owner;
ALTER TABLE public.erp_products OWNER TO setjoin_owner;
ALTER TABLE public.erp_lots OWNER TO setjoin_owner;
ALTER TABLE public.erp_sales_orders OWNER TO setjoin_owner;
ALTER TABLE public.erp_purchase_orders OWNER TO setjoin_owner;
ALTER TABLE public.erp_invoices OWNER TO setjoin_owner;
ALTER TABLE public.erp_stock_moves OWNER TO setjoin_owner;
ALTER TABLE public.erp_warehouses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_products ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_lots ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_sales_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_purchase_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_stock_moves ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.erp_warehouses FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_products FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_lots FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_sales_orders FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_purchase_orders FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_invoices FORCE ROW LEVEL SECURITY;
ALTER TABLE public.erp_stock_moves FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.erp_warehouses FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_products FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_lots FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_sales_orders FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_purchase_orders FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_invoices FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON TABLE public.erp_stock_moves FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_warehouses_warehouse_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_products_product_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_lots_lot_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_sales_orders_order_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_purchase_orders_po_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_invoices_invoice_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
REVOKE ALL ON SEQUENCE public.erp_stock_moves_move_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;
GRANT SELECT ON TABLE public.erp_warehouses TO setjoin_app;
GRANT SELECT ON TABLE public.erp_products TO setjoin_app;
GRANT SELECT ON TABLE public.erp_lots TO setjoin_app;
GRANT SELECT ON TABLE public.erp_sales_orders TO setjoin_app;
GRANT SELECT ON TABLE public.erp_purchase_orders TO setjoin_app;
GRANT SELECT ON TABLE public.erp_invoices TO setjoin_app;
GRANT SELECT ON TABLE public.erp_stock_moves TO setjoin_app;
GRANT SELECT, INSERT (tenant_id,company_id,code,name), UPDATE (is_active) ON TABLE public.erp_warehouses TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,sku,name,uom,cost_method,unit_cost_minor,track_lots), UPDATE (is_active) ON TABLE public.erp_products TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,product_id,lot_code,expires_on), UPDATE (is_blocked) ON TABLE public.erp_lots TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,order_number,party_id,currency_code,total_minor,margin_minor,created_by), UPDATE (state) ON TABLE public.erp_sales_orders TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,po_number,party_id,currency_code,total_minor,created_by), UPDATE (state,approved_by) ON TABLE public.erp_purchase_orders TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,invoice_number,invoice_kind,party_id,po_id,order_id,journal_entry_id,currency_code,total_minor,reversal_of_invoice_id) ON TABLE public.erp_invoices TO setjoin_worker;
GRANT SELECT, INSERT (tenant_id,company_id,product_id,warehouse_id,lot_id,move_kind,qty_milli,unit_cost_minor,po_id,order_id,reference_key,created_by) ON TABLE public.erp_stock_moves TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_warehouses_warehouse_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_products_product_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_lots_lot_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_sales_orders_order_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_purchase_orders_po_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_invoices_invoice_id_seq TO setjoin_worker;
GRANT USAGE ON SEQUENCE public.erp_stock_moves_move_id_seq TO setjoin_worker;

GRANT CREATE ON SCHEMA public TO setjoin_worker;

-- ERP M1-M3 (#1940-#1955). Lock the live role used for this operation.
-- Prefer the admin row so a dual-role actor can exercise the margin override.
CREATE OR REPLACE FUNCTION public.erp_trade_member(
  p_tenant_id bigint, p_company_id bigint, p_role text
) RETURNS public.erp_company_memberships LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships%ROWTYPE;
BEGIN
  IF p_tenant_id IS DISTINCT FROM nullif(current_setting('app.current_tenant_id',true),'')::bigint
     OR p_company_id IS DISTINCT FROM nullif(current_setting('app.current_company_id',true),'')::bigint
     OR (public.erp_current_company_roles() && ARRAY[p_role,'company_admin']) IS NOT TRUE THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  SELECT m.* INTO v_member
    FROM public.erp_companies c
    JOIN public.erp_tenant_settings s USING (tenant_id)
    JOIN public.erp_company_memberships m USING (tenant_id,company_id)
    JOIN public.users u ON u.id=m.user_id AND u.domain_id=m.tenant_id
    WHERE c.tenant_id=p_tenant_id AND c.company_id=p_company_id AND s.erp_enabled AND c.is_active
      AND m.user_id=nullif(current_setting('app.current_user_id',true),'')::bigint AND u.enabled
      AND m.revoked_at IS NULL AND m.role_key IN (p_role,'company_admin')
    ORDER BY (m.role_key='company_admin') DESC LIMIT 1 FOR SHARE OF c,s,m,u;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  RETURN v_member;
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_warehouse_create(
  p_tenant_id bigint, p_company_id bigint, p_code text, p_name text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_trade_member(p_tenant_id,p_company_id,'inventory');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_warehouses (tenant_id,company_id,code,name)
    VALUES (v_member.tenant_id,v_member.company_id,p_code,p_name)
    RETURNING warehouse_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'warehouse.create','erp_warehouse',v_id,
    jsonb_build_object('code',p_code));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_product_create(
  p_tenant_id bigint, p_company_id bigint, p_sku text, p_name text, p_uom text,
  p_cost_method text, p_unit_cost_minor bigint, p_track_lots boolean DEFAULT false
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_trade_member(p_tenant_id,p_company_id,'inventory');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_products (tenant_id,company_id,sku,name,uom,cost_method,unit_cost_minor,track_lots)
    VALUES (v_member.tenant_id,v_member.company_id,p_sku,p_name,p_uom,p_cost_method,p_unit_cost_minor,p_track_lots)
    RETURNING product_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'product.create','erp_product',v_id,
    jsonb_build_object('sku',p_sku,'cost_method',p_cost_method,'unit_cost_minor',p_unit_cost_minor));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_lot_create(
  p_tenant_id bigint, p_company_id bigint, p_product_id bigint, p_lot_code text, p_expires_on date DEFAULT NULL
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_trade_member(p_tenant_id,p_company_id,'inventory');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_lots (tenant_id,company_id,product_id,lot_code,expires_on)
    SELECT tenant_id,company_id,product_id,p_lot_code,p_expires_on FROM public.erp_products
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND product_id=p_product_id
      AND is_active AND track_lots FOR SHARE
    RETURNING lot_id INTO v_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'lot.create','erp_lot',v_id,
    jsonb_build_object('product_id',p_product_id,'lot_code',p_lot_code,'expires_on',p_expires_on));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_sales_order_create(
  p_tenant_id bigint, p_company_id bigint, p_order_number text, p_party_id bigint,
  p_currency_code text, p_total_minor bigint, p_margin_minor bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_trade_member(p_tenant_id,p_company_id,'sales');
  v_id bigint;
BEGIN
  IF p_margin_minor < 0 AND v_member.role_key <> 'company_admin' THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  INSERT INTO public.erp_sales_orders
    (tenant_id,company_id,order_number,party_id,currency_code,total_minor,margin_minor,created_by)
    SELECT tenant_id,company_id,p_order_number,party_id,p_currency_code,p_total_minor,p_margin_minor,v_member.user_id
    FROM public.erp_parties
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND party_id=p_party_id
      AND is_active AND is_customer
    RETURNING order_id INTO v_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'sales_order.create','erp_sales_order',v_id,
    jsonb_build_object('party_id',p_party_id,'total_minor',p_total_minor,'margin_minor',p_margin_minor));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_sales_order_confirm(
  p_tenant_id bigint, p_company_id bigint, p_order_id bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_trade_member(p_tenant_id,p_company_id,'sales');
  v_margin bigint;
BEGIN
  UPDATE public.erp_sales_orders SET state='confirmed'
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND order_id=p_order_id
      AND state='draft' AND (margin_minor >= 0 OR v_member.role_key='company_admin')
    RETURNING margin_minor INTO v_margin;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'sales_order.confirm','erp_sales_order',p_order_id,
    jsonb_build_object('margin_minor',v_margin));
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_purchase_order_create(
  p_tenant_id bigint, p_company_id bigint, p_po_number text, p_party_id bigint,
  p_currency_code text, p_total_minor bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_trade_member(p_tenant_id,p_company_id,'purchasing');
  v_id bigint;
BEGIN
  INSERT INTO public.erp_purchase_orders (tenant_id,company_id,po_number,party_id,currency_code,total_minor,created_by)
    SELECT tenant_id,company_id,p_po_number,party_id,p_currency_code,p_total_minor,v_member.user_id
    FROM public.erp_parties
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND party_id=p_party_id
      AND is_active AND is_vendor
    RETURNING po_id INTO v_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'purchase_order.create','erp_purchase_order',v_id,
    jsonb_build_object('party_id',p_party_id,'total_minor',p_total_minor));
  RETURN v_id;
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_purchase_order_approve(
  p_tenant_id bigint, p_company_id bigint, p_po_id bigint
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_trade_member(p_tenant_id,p_company_id,'approver');
  v_creator bigint;
BEGIN
  UPDATE public.erp_purchase_orders SET state='approved',approved_by=v_member.user_id
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND po_id=p_po_id
      AND state='draft' AND approved_by IS NULL AND created_by <> v_member.user_id
    RETURNING created_by INTO v_creator;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'purchase_order.approve','erp_purchase_order',p_po_id,
    jsonb_build_object('created_by',v_creator,'approved_by',v_member.user_id));
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_stock_move_guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
BEGIN
  RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
END;
$$;

CREATE OR REPLACE FUNCTION public.erp_stock_move_post(
  p_tenant_id bigint, p_company_id bigint, p_product_id bigint, p_warehouse_id bigint, p_lot_id bigint,
  p_move_kind text, p_qty_milli bigint, p_unit_cost_minor bigint, p_reference_key text,
  p_po_id bigint DEFAULT NULL, p_order_id bigint DEFAULT NULL
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_trade_member(p_tenant_id,p_company_id,'inventory');
  v_id bigint;
  v_lot public.erp_lots%ROWTYPE;
BEGIN
  IF (p_qty_milli > 0 AND p_unit_cost_minor >= 0) IS NOT TRUE THEN
    RAISE EXCEPTION 'Invalid stock quantity or cost' USING ERRCODE='BZ040', HINT='{"type":"invalidArguments"}';
  END IF;
  -- Serialize every receipt with billing, including subsequent partial receipts.
  IF p_po_id IS NOT NULL THEN
    UPDATE public.erp_purchase_orders SET state='received'
      WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND po_id=p_po_id
        AND p_move_kind='receipt' AND state IN ('approved','received');
    IF NOT FOUND THEN
      RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
    END IF;
  END IF;
  IF p_order_id IS NOT NULL THEN
    PERFORM 1 FROM public.erp_sales_orders
      WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND order_id=p_order_id
        AND p_move_kind='delivery' AND state IN ('confirmed','invoiced') FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
    END IF;
  END IF;
  PERFORM 1 FROM public.erp_products p JOIN public.erp_warehouses w USING (tenant_id,company_id)
    WHERE p.tenant_id=v_member.tenant_id AND p.company_id=v_member.company_id AND p.product_id=p_product_id
      AND w.warehouse_id=p_warehouse_id AND p.is_active AND w.is_active
      AND p.track_lots=(p_lot_id IS NOT NULL) FOR SHARE OF p,w;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  IF p_lot_id IS NOT NULL THEN
    SELECT * INTO v_lot FROM public.erp_lots
      WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id
        AND product_id=p_product_id AND lot_id=p_lot_id FOR SHARE;
    IF NOT FOUND OR (p_move_kind='delivery' AND (v_lot.is_blocked OR v_lot.expires_on < clock_timestamp()::date)) THEN
      RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
    END IF;
  END IF;
  INSERT INTO public.erp_stock_moves
    (tenant_id,company_id,product_id,warehouse_id,lot_id,move_kind,qty_milli,unit_cost_minor,
     po_id,order_id,reference_key,created_by)
    VALUES (v_member.tenant_id,v_member.company_id,p_product_id,p_warehouse_id,p_lot_id,p_move_kind,
            p_qty_milli,p_unit_cost_minor,p_po_id,p_order_id,p_reference_key,v_member.user_id)
    RETURNING move_id INTO v_id;
  PERFORM public.erp_accounting_event(v_member,'stock_move.post','erp_stock_move',v_id,
    jsonb_build_object('move_kind',p_move_kind,'product_id',p_product_id,'qty_milli',p_qty_milli,
                       'po_id',p_po_id,'order_id',p_order_id,'reference_key',p_reference_key));
  RETURN v_id;
END;
$$;

-- One full bill per PO. Compare in thousandths of a minor unit to avoid
-- rounding. Widen before multiplying so even two maximum bigints are exact.
CREATE OR REPLACE FUNCTION public.erp_vendor_bill_three_way_match(
  p_tenant_id bigint, p_company_id bigint, p_po_id bigint, p_invoice_number text,
  p_party_id bigint, p_currency_code text, p_total_minor bigint, p_qty_milli bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  v_member public.erp_company_memberships := public.erp_accounting_member(p_tenant_id,p_company_id);
  v_po public.erp_purchase_orders%ROWTYPE;
  v_id bigint;
BEGIN
  SELECT * INTO v_po FROM public.erp_purchase_orders
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND po_id=p_po_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
  END IF;
  IF (v_po.state IN ('approved','received') AND v_po.party_id=p_party_id
      AND v_po.currency_code=p_currency_code AND v_po.total_minor=p_total_minor
      AND p_total_minor > 0 AND p_qty_milli > 0) IS NOT TRUE
     OR NOT EXISTS (SELECT 1 FROM public.erp_parties
       WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND party_id=v_po.party_id
         AND is_vendor AND is_active)
     OR NOT EXISTS (
       SELECT 1 FROM public.erp_stock_moves m
       JOIN public.erp_products p USING (tenant_id,company_id,product_id)
       WHERE m.tenant_id=v_member.tenant_id AND m.company_id=v_member.company_id AND m.po_id=v_po.po_id
         AND m.move_kind='receipt' AND m.posted_at IS NOT NULL
       HAVING count(DISTINCT p.uom)=1 AND sum(m.qty_milli)=p_qty_milli
          AND sum(m.qty_milli::numeric * m.unit_cost_minor)=p_total_minor::numeric * 1000
     ) THEN
    RAISE EXCEPTION 'Vendor bill mismatch' USING ERRCODE='BZ041', HINT='{"type":"invalidArguments"}';
  END IF;
  UPDATE public.erp_purchase_orders SET state='billed'
    WHERE tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND po_id=v_po.po_id
      AND state IN ('approved','received');
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Vendor bill mismatch' USING ERRCODE='BZ041', HINT='{"type":"invalidArguments"}';
  END IF;
  INSERT INTO public.erp_invoices (tenant_id,company_id,invoice_number,invoice_kind,party_id,po_id,currency_code,total_minor)
    VALUES (v_member.tenant_id,v_member.company_id,p_invoice_number,'vendor_bill',v_po.party_id,v_po.po_id,
            v_po.currency_code,v_po.total_minor)
    ON CONFLICT (tenant_id,company_id,po_id) WHERE invoice_kind='vendor_bill' AND state <> 'reversed' DO NOTHING
    RETURNING invoice_id INTO v_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Vendor bill mismatch' USING ERRCODE='BZ041', HINT='{"type":"invalidArguments"}';
  END IF;
  PERFORM public.erp_accounting_event(v_member,'vendor_bill.match','erp_invoice',v_id,
    jsonb_build_object('po_id',v_po.po_id,'party_id',v_po.party_id,'total_minor',v_po.total_minor,
                       'currency_code',v_po.currency_code,'qty_milli',p_qty_milli));
  RETURN v_id;
END;
$$;

ALTER FUNCTION public.erp_trade_member(bigint,bigint,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_warehouse_create(bigint,bigint,text,text) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_product_create(bigint,bigint,text,text,text,text,bigint,boolean) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_lot_create(bigint,bigint,bigint,text,date) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_sales_order_create(bigint,bigint,text,bigint,text,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_sales_order_confirm(bigint,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_purchase_order_create(bigint,bigint,text,bigint,text,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_purchase_order_approve(bigint,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_stock_move_guard() OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_stock_move_post(bigint,bigint,bigint,bigint,bigint,text,bigint,bigint,text,bigint,bigint) OWNER TO setjoin_worker;
ALTER FUNCTION public.erp_vendor_bill_three_way_match(bigint,bigint,bigint,text,bigint,text,bigint,bigint) OWNER TO setjoin_worker;
REVOKE ALL ON FUNCTION public.erp_trade_member(bigint,bigint,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_warehouse_create(bigint,bigint,text,text) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_product_create(bigint,bigint,text,text,text,text,bigint,boolean) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_lot_create(bigint,bigint,bigint,text,date) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_sales_order_create(bigint,bigint,text,bigint,text,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_sales_order_confirm(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_purchase_order_create(bigint,bigint,text,bigint,text,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_purchase_order_approve(bigint,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_stock_move_guard() FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_stock_move_post(bigint,bigint,bigint,bigint,bigint,text,bigint,bigint,text,bigint,bigint) FROM PUBLIC, setjoin_app;
REVOKE ALL ON FUNCTION public.erp_vendor_bill_three_way_match(bigint,bigint,bigint,text,bigint,text,bigint,bigint) FROM PUBLIC, setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_warehouse_create(bigint,bigint,text,text) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_product_create(bigint,bigint,text,text,text,text,bigint,boolean) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_lot_create(bigint,bigint,bigint,text,date) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_sales_order_create(bigint,bigint,text,bigint,text,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_sales_order_confirm(bigint,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_purchase_order_create(bigint,bigint,text,bigint,text,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_purchase_order_approve(bigint,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_stock_move_post(bigint,bigint,bigint,bigint,bigint,text,bigint,bigint,text,bigint,bigint) TO setjoin_app;
GRANT EXECUTE ON FUNCTION public.erp_vendor_bill_three_way_match(bigint,bigint,bigint,text,bigint,text,bigint,bigint) TO setjoin_app;

REVOKE CREATE ON SCHEMA public FROM setjoin_worker;

CREATE TRIGGER erp_stock_move_guard BEFORE UPDATE OR DELETE ON public.erp_stock_moves
  FOR EACH ROW EXECUTE FUNCTION public.erp_stock_move_guard();

CREATE POLICY erp_warehouses_read ON public.erp_warehouses FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_products_read ON public.erp_products FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_lots_read ON public.erp_lots FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_sales_orders_read ON public.erp_sales_orders FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_purchase_orders_read ON public.erp_purchase_orders FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_invoices_read ON public.erp_invoices FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);
CREATE POLICY erp_stock_moves_read ON public.erp_stock_moves FOR SELECT TO setjoin_app USING (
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
    RAISE EXCEPTION 'V032 unexpected schema grants';
  END IF;
  FOREACH v_table IN ARRAY ARRAY[
    'public.erp_warehouses_warehouse_id_seq'::regclass,
    'public.erp_products_product_id_seq'::regclass,
    'public.erp_lots_lot_id_seq'::regclass,
    'public.erp_sales_orders_order_id_seq'::regclass,
    'public.erp_purchase_orders_po_id_seq'::regclass,
    'public.erp_invoices_invoice_id_seq'::regclass,
    'public.erp_stock_moves_move_id_seq'::regclass
  ] LOOP
    IF pg_catalog.has_sequence_privilege('setjoin_app',v_table,'USAGE,SELECT,UPDATE')
       OR NOT pg_catalog.has_sequence_privilege('setjoin_worker',v_table,'USAGE') THEN
      RAISE EXCEPTION 'V032 unexpected sequence grants on %', v_table;
    END IF;
  END LOOP;
  FOREACH v_table IN ARRAY ARRAY[
    'public.erp_warehouses'::regclass,
    'public.erp_products'::regclass,
    'public.erp_lots'::regclass,
    'public.erp_sales_orders'::regclass,
    'public.erp_purchase_orders'::regclass,
    'public.erp_invoices'::regclass,
    'public.erp_stock_moves'::regclass
  ] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid=v_table AND relrowsecurity
                   AND relforcerowsecurity AND relowner='setjoin_owner'::regrole)
       OR (SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid=v_table) <> 1
       OR pg_catalog.has_table_privilege('public',v_table,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
       OR pg_catalog.has_table_privilege('setjoin_worker',v_table,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
       OR NOT pg_catalog.has_table_privilege('setjoin_app',v_table,'SELECT')
       OR pg_catalog.has_any_column_privilege('setjoin_app',v_table,'INSERT,UPDATE,REFERENCES')
       OR pg_catalog.has_table_privilege('setjoin_app',v_table,'DELETE,TRUNCATE,TRIGGER') THEN
      RAISE EXCEPTION 'V032 unexpected policy or privileges on %', v_table;
    END IF;
  END LOOP;
  FOR v_fn IN SELECT * FROM (VALUES
    ('public.erp_trade_member(bigint,bigint,text)'::regprocedure,false),
    ('public.erp_warehouse_create(bigint,bigint,text,text)'::regprocedure,true),
    ('public.erp_product_create(bigint,bigint,text,text,text,text,bigint,boolean)'::regprocedure,true),
    ('public.erp_lot_create(bigint,bigint,bigint,text,date)'::regprocedure,true),
    ('public.erp_sales_order_create(bigint,bigint,text,bigint,text,bigint,bigint)'::regprocedure,true),
    ('public.erp_sales_order_confirm(bigint,bigint,bigint)'::regprocedure,true),
    ('public.erp_purchase_order_create(bigint,bigint,text,bigint,text,bigint)'::regprocedure,true),
    ('public.erp_purchase_order_approve(bigint,bigint,bigint)'::regprocedure,true),
    ('public.erp_stock_move_guard()'::regprocedure,false),
    ('public.erp_stock_move_post(bigint,bigint,bigint,bigint,bigint,text,bigint,bigint,text,bigint,bigint)'::regprocedure,true),
    ('public.erp_vendor_bill_three_way_match(bigint,bigint,bigint,text,bigint,text,bigint,bigint)'::regprocedure,true)
  ) AS expected(fn,app_entry) LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=v_fn.fn AND p.proowner='setjoin_worker'::regrole
        AND p.prosecdef=v_fn.app_entry AND 'search_path=pg_catalog, public, pg_temp'=ANY(p.proconfig)
        AND EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE lower(cfg)='timezone=utc')
        AND NOT pg_catalog.has_function_privilege('public',p.oid,'EXECUTE')
        AND pg_catalog.has_function_privilege('setjoin_app',p.oid,'EXECUTE')=v_fn.app_entry
    ) THEN
      RAISE EXCEPTION 'V032 unexpected function authority for %', v_fn.fn;
    END IF;
  END LOOP;
END;
$postcondition$;

INSERT INTO public.schema_migrations (version) VALUES (32);
