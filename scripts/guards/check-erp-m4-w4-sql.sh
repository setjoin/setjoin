#!/usr/bin/env bash
# V033 install, reducer reload and role replay must agree.
set -euo pipefail
if (( $# > 1 )) || [[ $# == 1 && $1 != --self-test ]]; then
  echo "Usage: $0 [--self-test]" >&2
  exit 2
fi
cd "$(dirname "$0")/../.."
migration=sql/dbschema/V033__erp_m4_w4_ops_cn_governance.sql
reducer=sql/reducers/erp_m4_w4_ops_cn_governance.sql
test_file=sql/tests/erp_m4_w4_ops_cn_governance.pg

check_protections() {
  local ddl table policy signature
  ddl=$(sed 's/--.*$//' <<<"$1")
  for table in erp_bom_edges erp_expense_claims erp_timesheets erp_jurisdiction_packs erp_bank_statements erp_subscriptions erp_cn_einvoices erp_cn_seal_logs; do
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
  [[ $(grep -c '^REVOKE ALL ON SEQUENCE public.erp_.* FROM PUBLIC, setjoin_app, setjoin_worker;$' <<<"$ddl") == 6 &&
     $(grep -c '^ALTER FUNCTION public.erp_.* OWNER TO setjoin_worker;' <<<"$ddl") == 11 &&
     $(grep -c '^GRANT EXECUTE ON FUNCTION public.erp_.* TO setjoin_app;' <<<"$ddl") == 9 &&
     $(grep -c "^SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC'" <<<"$ddl") == 11 &&
     $ddl == *'REVOKE CREATE ON SCHEMA public FROM setjoin_worker;'* ]] || return 1
  while IFS= read -r signature; do
    [[ $ddl == *"REVOKE ALL ON FUNCTION $signature FROM PUBLIC, setjoin_app;"* ]] || return 1
  done < <(sed -n 's/^ALTER FUNCTION \(public\.erp_.*\) OWNER TO setjoin_worker;$/\1/p' <<<"$ddl")

  [[ $(grep -c '^CREATE POLICY ' <<<"$ddl") == 8 &&
     $(grep -c '^GRANT USAGE ON SEQUENCE public.erp_.* TO setjoin_worker;' <<<"$ddl") == 6 &&
     $(grep -c '^GRANT SELECT, INSERT (.*) ON TABLE public.erp_.* TO setjoin_worker;' <<<"$ddl") == 8 &&
     $(grep -c 'LANGUAGE plpgsql SECURITY DEFINER$' <<<"$ddl") == 9 &&
     $(grep -c 'PERFORM public.erp_accounting_event(v_member,' <<<"$ddl") == 9 &&
     $(grep -Ec 'public.erp_(trade|ops|accounting)_member\(p_tenant_id,p_company_id,' <<<"$ddl") == 8 &&
     $(grep -Fc 'public.erp_accounting_member(p_tenant_id,p_company_id);' <<<"$ddl") == 2 &&
     $ddl == *"RETURN public.erp_trade_member(p_tenant_id,p_company_id,v_role);"* &&
     $ddl == *"PERFORM pg_advisory_xact_lock(hashtextextended('erp.bom:'"* &&
     $ddl == *"WITH RECURSIVE descendants(product_id) AS ("* &&
     $ddl == *"JOIN descendants d ON d.product_id=e.parent_product_id"* &&
     $ddl == *"SELECT 1 FROM descendants WHERE product_id=p_parent_product_id"* &&
     $ddl == *"RAISE EXCEPTION 'BOM cycle' USING ERRCODE='BZ040'"* &&
     $ddl == *"CHECK (approved_by IS NULL OR approved_by <> employee_user_id)"* &&
     $ddl == *"AND state='submitted' AND approved_by IS NULL AND employee_user_id <> v_member.user_id"* &&
     $ddl == *"ARRAY['hr','accountant'],p_employee_user_id)"* &&
     $ddl == *"CHECK (minutes BETWEEN 1 AND 1440)"* &&
     $ddl == *"CHECK (pack_code IN ('CN','US','EU'))"* &&
     $ddl == *"public.erp_accounting_member(p_tenant_id,p_company_id,true);"* &&
     $ddl == *"UNIQUE (tenant_id, company_id, external_ref)"* &&
     $ddl == *"ON CONFLICT (tenant_id,company_id,external_ref) DO NOTHING"* &&
     $ddl == *"ARRAY['sales','accountant']"* &&
     $ddl == *"UNIQUE (tenant_id, company_id, fapiao_code, fapiao_number)"* &&
     $ddl == *"CHECK (vat_rate_bp IN (0,600,900,1300))"* &&
     $ddl == *"AND p_is_red_letter=(state='reversed' OR invoice_kind='customer_credit_note')"* &&
     $ddl == *"CHECK (approved_by <> requested_by)"* &&
     $ddl == *"AND m.user_id <> v_member.user_id AND m.revoked_at IS NULL AND u.enabled"* &&
     $ddl == *"CREATE TRIGGER erp_cn_seal_guard BEFORE UPDATE OR DELETE ON public.erp_cn_seal_logs
  FOR EACH ROW EXECUTE FUNCTION public.erp_cn_seal_guard();"* ]] || return 1
}

# V033 uses literal, single-line FK, primary key, UNIQUE and B-tree definitions. Check the
# leading columns here as well as in the live FK/partition catalog guard.
check_indexes() {
  awk '
    /^CREATE TABLE public\./ { table=$3 }
    /^  FOREIGN KEY \(/ {
      sub(/^  FOREIGN KEY \(/,""); sub(/\).*/,"")
      fk[++n]=table "(" $0 ","
    }
    /^  PRIMARY KEY \(/ || /^  UNIQUE \(/ || /^CREATE INDEX / {
      target=($1=="CREATE" ? $5 : table)
      sub(/^[^(]*\(/,""); sub(/\).*/,"")
      idx[++m]=target "(" $0 ","
    }
    END {
      if (n != 15) exit 1
      for (i=1;i<=n;i++) {
        for (j=1;j<=m;j++) if (index(idx[j],fk[i])==1) break
        if (j>m) exit 1
      }
    }
  ' <<<"$1"
}

ddl=$(<"$migration")
check_protections "$ddl" || { echo 'V033 missing isolation, ACL or operational protection' >&2; exit 1; }
check_indexes "$ddl" || { echo 'V033 missing FK or leading index' >&2; exit 1; }
if grep -Ei 'SET[[:space:]]+ROLE|apply_worker_ownership[[:space:]]*\(|to_regprocedure[[:space:]]*\(|INSERT INTO (public\.)?admin_audit_log' "$migration"; then
  echo 'V033 forbidden role, lookup or direct audit write' >&2
  exit 1
fi
grep -Fq "IS DISTINCT FROM ARRAY[$(seq -s, 1 32)]" "$migration"
grep -Fxq 'INSERT INTO public.schema_migrations (version) VALUES (33);' "$migration"
grep -Fxq "SELECT plan($(grep -Ec '^SELECT (is|ok|throws_ok|lives_ok)\(' "$test_file"));" "$test_file"
diff -u "$reducer" <(sed -n '/^-- ERP M4-W4 (#1956-#1991)\./,/^GRANT EXECUTE ON FUNCTION public.erp_cn_seal_record/p' "$migration")
diff -u <(sed -n '/^REVOKE ALL ON TABLE public.erp_bom_edges /,/^GRANT USAGE ON SEQUENCE public.erp_cn_seal_logs_seal_log_id_seq/p' "$migration"
          sed -n '/^REVOKE ALL ON FUNCTION public.erp_ops_member/,$p' "$reducer") \
        <(sed -n '/^    REVOKE ALL ON TABLE public.erp_bom_edges /,/^    GRANT EXECUTE ON FUNCTION public.erp_cn_seal_record/p' scripts/provision-roles.sql | sed 's/^    //')
echo 'V033 policies, operations checks, FK indexes, reducers, provisioning and pgTAP plan agree.'

if [[ ${1:-} == --self-test ]]; then
  for mutation in '/erp_bom_edges FORCE ROW LEVEL SECURITY/s/^/-- /' \
                  '/^REVOKE ALL ON TABLE public.erp_timesheets /d' \
                  '/^REVOKE ALL ON FUNCTION public.erp_ops_member/d' \
                  '/^REVOKE ALL ON SEQUENCE public.erp_cn_einvoices_/d' \
                  '/^  PERFORM pg_advisory_xact_lock/d' \
                  's/d.product_id=e.parent_product_id/false/' \
                  's/employee_user_id <> v_member.user_id/true/' \
                  's/BETWEEN 1 AND 1440/BETWEEN 1 AND 1441/' \
                  's/p_tenant_id,p_company_id,true/p_tenant_id,p_company_id,false/' \
                  '/^  UNIQUE .*external_ref/d' \
                  '/^  UNIQUE .*fapiao_number/d' \
                  's/600,900,1300/600,900,1400/' \
                  '/AND p_is_red_letter=/d' \
                  's/m.user_id <> v_member.user_id/true/' \
                  '/^CREATE TRIGGER erp_cn_seal_guard/d'; do
    if check_protections "$(sed "$mutation" "$migration")"; then
      echo "V033 accepted mutation $mutation" >&2
      exit 1
    fi
  done
  if check_indexes "$(sed '/^CREATE INDEX erp_bom_component_idx/d' "$migration")"; then
    echo 'V033 accepted an unindexed BOM component FK' >&2
    exit 1
  fi
  echo 'V033 rejected isolation, ACL, cycle, approval, time, pack, bank, invoice, seal and FK index mutations.'
fi
