#!/usr/bin/env bash
# V032 install, reducer reload and role replay must agree.
set -euo pipefail
if (( $# > 1 )) || [[ $# == 1 && $1 != --self-test ]]; then
  echo "Usage: $0 [--self-test]" >&2
  exit 2
fi
cd "$(dirname "$0")/../.."
migration=sql/dbschema/V032__erp_m1_m3_trade_inventory.sql
reducer=sql/reducers/erp_m1_m3_trade_inventory.sql
test_file=sql/tests/erp_m1_m3_trade_inventory.pg

check_protections() {
  local ddl table policy signature
  ddl=$(sed 's/--.*$//' <<<"$1")
  for table in erp_warehouses erp_products erp_lots erp_sales_orders erp_purchase_orders erp_invoices erp_stock_moves; do
    policy="CREATE POLICY ${table}_read ON public.$table FOR SELECT TO setjoin_app USING (
  tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)
  AND company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)
  AND (SELECT public.erp_current_company_roles()) IS NOT NULL
);"
    [[ $ddl == *"$policy"* &&
       $ddl == *"ALTER TABLE public.$table OWNER TO setjoin_owner;"* &&
       $ddl == *"ALTER TABLE public.$table ENABLE ROW LEVEL SECURITY;"* &&
       $ddl == *"ALTER TABLE public.$table FORCE ROW LEVEL SECURITY;"* &&
       $ddl == *"REVOKE ALL ON TABLE public.$table FROM PUBLIC, setjoin_app, setjoin_worker;"* &&
       $ddl == *"GRANT SELECT ON TABLE public.$table TO setjoin_app;"* ]] || return 1
  done
  [[ $(grep -c '^REVOKE ALL ON SEQUENCE public.erp_.* FROM PUBLIC, setjoin_app, setjoin_worker;$' <<<"$ddl") == 7 &&
     $(grep -c '^ALTER FUNCTION public.erp_.* OWNER TO setjoin_worker;' <<<"$ddl") == 11 &&
     $(grep -c '^GRANT EXECUTE ON FUNCTION public.erp_.* TO setjoin_app;' <<<"$ddl") == 9 &&
     $(grep -c "^SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC'" <<<"$ddl") == 11 &&
     $ddl == *'REVOKE CREATE ON SCHEMA public FROM setjoin_worker;'* ]] || return 1
  while IFS= read -r signature; do
    [[ $ddl == *"REVOKE ALL ON FUNCTION $signature FROM PUBLIC, setjoin_app;"* ]] || return 1
  done < <(sed -n 's/^ALTER FUNCTION \(public\.erp_.*\) OWNER TO setjoin_worker;$/\1/p' <<<"$ddl")

  [[ $(grep -c '^CREATE POLICY ' <<<"$ddl") == 7 &&
     $(grep -c '^GRANT USAGE ON SEQUENCE public.erp_.* TO setjoin_worker;' <<<"$ddl") == 7 &&
     $(grep -c '^GRANT SELECT, INSERT (.*) ON TABLE public.erp_.* TO setjoin_worker;' <<<"$ddl") == 7 &&
     $(grep -c 'LANGUAGE plpgsql SECURITY DEFINER$' <<<"$ddl") == 9 &&
     $(grep -c 'PERFORM public.erp_accounting_event(v_member,' <<<"$ddl") == 9 &&
     $ddl == *"FOR SHARE OF c,s,m,u;"* &&
     $ddl == *"CHECK (approved_by IS NULL OR approved_by <> created_by)"* &&
     $ddl == *"AND state='draft' AND approved_by IS NULL AND created_by <> v_member.user_id"* &&
     $ddl == *"IF p_margin_minor < 0 AND v_member.role_key <> 'company_admin' THEN"* &&
     $ddl == *"AND state='draft' AND (margin_minor >= 0 OR v_member.role_key='company_admin')"* &&
     $ddl == *"qty_milli bigint NOT NULL CHECK (qty_milli > 0)"* &&
     $ddl == *"AND p.track_lots=(p_lot_id IS NOT NULL) FOR SHARE OF p,w;"* &&
     $ddl == *"p_move_kind='delivery' AND (v_lot.is_blocked OR v_lot.expires_on < clock_timestamp()::date)"* &&
     $ddl == *'CREATE TRIGGER erp_stock_move_guard BEFORE UPDATE OR DELETE ON public.erp_stock_moves
  FOR EACH ROW EXECUTE FUNCTION public.erp_stock_move_guard();'* ]] || return 1

  local bill
  bill=$(sed -n '/^CREATE OR REPLACE FUNCTION public.erp_vendor_bill_three_way_match(/,/^\$\$;/p' <<<"$ddl")
  [[ $bill == *'public.erp_accounting_member(p_tenant_id,p_company_id)'* &&
     $bill == *'AND po_id=p_po_id FOR UPDATE;'* &&
     $bill == *"AND v_po.party_id=p_party_id"* &&
     $bill == *"AND v_po.currency_code=p_currency_code AND v_po.total_minor=p_total_minor"* &&
     $bill == *"SELECT 1 FROM public.erp_stock_moves m
       JOIN public.erp_products p USING (tenant_id,company_id,product_id)
       WHERE m.tenant_id=v_member.tenant_id AND m.company_id=v_member.company_id AND m.po_id=v_po.po_id
         AND m.move_kind='receipt' AND m.posted_at IS NOT NULL
       HAVING count(DISTINCT p.uom)=1 AND sum(m.qty_milli)=p_qty_milli
          AND sum(m.qty_milli::numeric * m.unit_cost_minor)=p_total_minor::numeric * 1000"* &&
     $bill == *"RAISE EXCEPTION 'Vendor bill mismatch' USING ERRCODE='BZ041'"* &&
     $bill == *"UPDATE public.erp_purchase_orders SET state='billed'"* ]] || return 1
}

# V032 uses literal, single-line FK, UNIQUE and B-tree definitions. Check the
# leading columns here as well as in the live FK/partition catalog guard.
check_indexes() {
  awk '
    /^CREATE TABLE public\./ { table=$3 }
    /^  FOREIGN KEY \(/ {
      sub(/^  FOREIGN KEY \(/,""); sub(/\).*/,"")
      fk[++n]=table "(" $0 ","
    }
    /^  UNIQUE \(/ || /^CREATE INDEX / {
      target=($1=="UNIQUE" ? table : $5)
      sub(/^[^(]*\(/,""); sub(/\).*/,"")
      idx[++m]=target "(" $0 ","
    }
    END {
      if (n != 21) exit 1
      for (i=1;i<=n;i++) {
        for (j=1;j<=m;j++) if (index(idx[j],fk[i])==1) break
        if (j>m) exit 1
      }
    }
  ' <<<"$1"
}

ddl=$(<"$migration")
check_protections "$ddl" || { echo 'V032 missing isolation, ACL or trade protection' >&2; exit 1; }
check_indexes "$ddl" || { echo 'V032 missing FK or leading index' >&2; exit 1; }
if grep -Ei 'SET[[:space:]]+ROLE|apply_worker_ownership[[:space:]]*\(|to_regprocedure[[:space:]]*\(|INSERT INTO (public\.)?admin_audit_log' "$migration"; then
  echo 'V032 forbidden role, lookup or direct audit write' >&2
  exit 1
fi
grep -Fq "IS DISTINCT FROM ARRAY[$(seq -s, 1 31)]" "$migration"
grep -Fxq 'INSERT INTO public.schema_migrations (version) VALUES (32);' "$migration"
grep -Fxq "SELECT plan($(grep -Ec '^SELECT (is|ok|throws_ok|lives_ok)\(' "$test_file"));" "$test_file"
diff -u "$reducer" <(sed -n '/^-- ERP M1-M3 (#1940-#1955)\./,/^GRANT EXECUTE ON FUNCTION public.erp_vendor_bill_three_way_match/p' "$migration")
diff -u <(sed -n '/^REVOKE ALL ON TABLE public.erp_warehouses /,/^GRANT USAGE ON SEQUENCE public.erp_stock_moves_move_id_seq/p' "$migration"
          sed -n '/^REVOKE ALL ON FUNCTION public.erp_trade_member/,$p' "$reducer") \
        <(sed -n '/^    REVOKE ALL ON TABLE public.erp_warehouses /,/^    GRANT EXECUTE ON FUNCTION public.erp_vendor_bill_three_way_match/p' scripts/provision-roles.sql | sed 's/^    //')
echo 'V032 policies, trade checks, FK indexes, reducers, provisioning and pgTAP plan agree.'

if [[ ${1:-} == --self-test ]]; then
  for mutation in '/erp_products FORCE ROW LEVEL SECURITY/s/^/-- /' \
                  '/^REVOKE ALL ON TABLE public.erp_lots /d' \
                  '/^REVOKE ALL ON FUNCTION public.erp_trade_member/d' \
                  '/^REVOKE ALL ON SEQUENCE public.erp_invoices_/d' \
                  's/created_by <> v_member.user_id/true/' \
                  's/margin_minor >= 0/true/' \
                  's/v_lot.is_blocked/false/' \
                  '/^CREATE TRIGGER erp_stock_move_guard/d' \
                  's/sum(m.qty_milli)=p_qty_milli/true/' \
                  's/p_total_minor::numeric \* 1000/0/'; do
    if check_protections "$(sed "$mutation" "$migration")"; then
      echo "V032 accepted mutation $mutation" >&2
      exit 1
    fi
  done
  if check_indexes "$(sed '/^CREATE INDEX erp_invoice_entry_idx/d' "$migration")"; then
    echo 'V032 accepted an unindexed invoice FK' >&2
    exit 1
  fi
  echo 'V032 rejected isolation, ACL, approval, margin, stock, match and FK index mutations.'
fi
