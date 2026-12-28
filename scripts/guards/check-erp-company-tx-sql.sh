#!/usr/bin/env bash
# V030 must deliver the same protected tables and reducers on install and replay.
set -euo pipefail
if (( $# > 1 )) || [[ $# == 1 && $1 != --self-test ]]; then
  echo "Usage: $0 [--self-test]" >&2
  exit 2
fi
cd "$(dirname "$0")/../.."
migration=sql/dbschema/V030__erp_m0_company_tx_rls.sql
reducer=sql/reducers/erp_m0_company_tx.sql
test_file=sql/tests/erp_m0_company_tx_rls.pg

# Check protections independently of the parity checks below.
check_protections() {
  local ddl=$1 table action policy
  for table in erp_tenant_settings erp_companies erp_company_memberships; do
    for action in ENABLE FORCE; do
      grep -Fxq "ALTER TABLE public.$table $action ROW LEVEL SECURITY;" <<<"$ddl" || return 1
    done
    policy=$(sed -n "/^CREATE POLICY ${table}_read ON public\\.$table FOR SELECT TO setjoin_app USING (/,/^);/p" <<<"$ddl")
    grep -Fq "tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)" <<<"$policy" || return 1
    grep -Fq '(SELECT public.erp_current_company_roles()) IS NOT NULL' <<<"$policy" || return 1
    if [[ $table != erp_tenant_settings ]]; then
      grep -Fq "company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)" <<<"$policy" || return 1
    fi
  done
  grep -Fxq '  erp_enabled boolean NOT NULL DEFAULT false' <<<"$ddl" || return 1
  grep -Fxq 'REVOKE ALL ON TABLE public.erp_tenant_settings, public.erp_companies, public.erp_company_memberships' <<<"$ddl" || return 1
  grep -Fxq '  FROM PUBLIC, setjoin_app, setjoin_worker;' <<<"$ddl" || return 1
  grep -Fxq 'REVOKE ALL ON SEQUENCE public.erp_companies_company_id_seq FROM PUBLIC, setjoin_app, setjoin_worker;' <<<"$ddl" || return 1
  grep -Fxq 'REVOKE CREATE ON SCHEMA public FROM setjoin_worker;' <<<"$ddl" || return 1
  local signature
  while IFS= read -r signature; do
    grep -Fxq "REVOKE ALL ON FUNCTION $signature FROM PUBLIC, setjoin_app;" <<<"$ddl" || return 1
  done < <(sed -n 's/^ALTER FUNCTION \(public\.erp_.*\) OWNER TO setjoin_worker;$/\1/p' <<<"$ddl")
}

check_protections "$(<"$migration")" || { echo 'V030 missing RLS or privilege restrictions' >&2; exit 1; }
if grep -Ei 'SET[[:space:]]+ROLE|apply_worker_ownership[[:space:]]*\(|to_regprocedure[[:space:]]*\(|INSERT INTO (public\.)?admin_audit_log' "$migration"; then
  echo 'V030 forbidden role, lookup or direct audit write' >&2
  exit 1
fi
grep -Fq "IS DISTINCT FROM ARRAY[$(seq -s, 1 29)]" "$migration"
grep -Fxq 'INSERT INTO public.schema_migrations (version) VALUES (30);' "$migration"
grep -Fxq "SELECT plan($(grep -Ec '^SELECT (is|ok|throws_ok|lives_ok)\(' "$test_file"));" "$test_file"
diff -u "$reducer" <(sed -n '/^-- ERP M0 (#1935)\./,/^GRANT EXECUTE ON FUNCTION public.erp_group_consolidation_assert_readonly/p' "$migration")
diff -u <(sed -n '/^REVOKE ALL ON TABLE public.erp_tenant_settings/,/^GRANT USAGE ON SEQUENCE public.erp_companies_company_id_seq/p' "$migration"
          sed -n '/^REVOKE ALL ON FUNCTION public.erp_current_company_roles/,$p' "$reducer") \
        <(sed -n '/^    REVOKE ALL ON TABLE public.erp_tenant_settings/,/^    GRANT EXECUTE ON FUNCTION public.erp_group_consolidation_assert_readonly/p' scripts/provision-roles.sql | sed 's/^    //')
echo 'V030 policies, reducer delivery, provisioning and pgTAP plan agree.'

if [[ ${1:-} == --self-test ]]; then
  for pattern in 'erp_company_memberships FORCE ROW LEVEL SECURITY' '^REVOKE ALL ON TABLE' '^REVOKE ALL ON FUNCTION public.erp_change_membership'; do
    if check_protections "$(sed "/$pattern/d" "$migration")"; then
      echo "V030 accepted missing protection $pattern" >&2
      exit 1
    fi
  done
  echo 'V030 self-test rejected missing FORCE RLS and table and function revokes.'
fi
