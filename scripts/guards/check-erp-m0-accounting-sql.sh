#!/usr/bin/env bash
# V031 install, reducer reload and role replay must agree.
set -euo pipefail
if (( $# > 1 )) || [[ $# == 1 && $1 != --self-test ]]; then
  echo "Usage: $0 [--self-test]" >&2
  exit 2
fi
cd "$(dirname "$0")/../.."
migration=sql/dbschema/V031__erp_m0_accounting_fiscal_parties.sql
reducer=sql/reducers/erp_m0_accounting_fiscal_parties.sql
test_file=sql/tests/erp_m0_accounting_fiscal_parties.pg

check_protections() {
  local ddl table policy signature
  ddl=$(sed 's/--.*$//' <<<"$1")
  for table in erp_accounts erp_journals erp_fiscal_periods erp_parties erp_sequences erp_journal_entries erp_journal_lines; do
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
     $(grep -c '^ALTER FUNCTION public.erp_.* OWNER TO setjoin_worker;' <<<"$ddl") == 12 &&
     $(grep -c '^GRANT EXECUTE ON FUNCTION public.erp_.* TO setjoin_app;' <<<"$ddl") == 7 &&
     $(grep -c "^SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC'" <<<"$ddl") == 12 &&
     $ddl == *'REVOKE CREATE ON SCHEMA public FROM setjoin_worker;'* ]] || return 1
  while IFS= read -r signature; do
    [[ $ddl == *"REVOKE ALL ON FUNCTION $signature FROM PUBLIC, setjoin_app;"* ]] || return 1
  done < <(sed -n 's/^ALTER FUNCTION \(public\.erp_.*\) OWNER TO setjoin_worker;$/\1/p' <<<"$ddl")

  # Check the actual posting branch and trigger, independently of source parity.
  local branch
  branch=$(sed -n "/^  ELSIF TG_OP='UPDATE' AND OLD.state='draft' AND NEW.state='posted'/,/^  ELSIF/p" <<<"$ddl")
  [[ $ddl == *'CREATE TRIGGER erp_journal_entry_guard BEFORE INSERT OR UPDATE OR DELETE ON public.erp_journal_entries
  FOR EACH ROW EXECUTE FUNCTION public.erp_journal_entry_guard();'* &&
     $branch == *"AND state='open' AND NEW.posting_date BETWEEN start_date AND end_date FOR SHARE;"* &&
     $branch == *"    SELECT sum(debit_minor)::bigint, sum(credit_minor)::bigint INTO v_debit,v_credit
      FROM public.erp_journal_lines
      WHERE tenant_id=NEW.tenant_id AND company_id=NEW.company_id AND entry_id=NEW.entry_id;
    IF v_debit IS NULL OR v_debit <= 0 OR v_debit <> v_credit THEN
      RAISE EXCEPTION 'Unbalanced journal entry' USING ERRCODE='BZ040',"* &&
     $(grep -c 'RETURN NEW;' <<<"$branch") == 1 ]] || return 1
}

ddl=$(<"$migration")
check_protections "$ddl" || { echo 'V031 missing isolation, ACL or posting protection' >&2; exit 1; }
if grep -Ei 'SET[[:space:]]+ROLE|apply_worker_ownership[[:space:]]*\(|to_regprocedure[[:space:]]*\(|INSERT INTO (public\.)?admin_audit_log' "$migration"; then
  echo 'V031 forbidden role, lookup or direct audit write' >&2
  exit 1
fi
grep -Fq "IS DISTINCT FROM ARRAY[$(seq -s, 1 30)]" "$migration"
grep -Fxq 'INSERT INTO public.schema_migrations (version) VALUES (31);' "$migration"
grep -Fxq "SELECT plan($(grep -Ec '^SELECT (is|ok|throws_ok|lives_ok)\(' "$test_file"));" "$test_file"
diff -u "$reducer" <(sed -n '/^-- ERP M0 (#1937, #1938, #1939)\./,/^GRANT EXECUTE ON FUNCTION public.erp_journal_entry_reverse/p' "$migration")
diff -u <(sed -n '/^REVOKE ALL ON TABLE public.erp_accounts /,/^GRANT USAGE ON SEQUENCE public.erp_journal_lines_line_id_seq/p' "$migration"
          sed -n '/^REVOKE ALL ON FUNCTION public.erp_accounting_member/,$p' "$reducer") \
        <(sed -n '/^    REVOKE ALL ON TABLE public.erp_accounts /,/^    GRANT EXECUTE ON FUNCTION public.erp_journal_entry_reverse/p' scripts/provision-roles.sql | sed 's/^    //')
echo 'V031 policies, ledger checks, reducers, provisioning and pgTAP plan agree.'

if [[ ${1:-} == --self-test ]]; then
  for mutation in '/erp_accounts FORCE ROW LEVEL SECURITY/s/^/-- /' \
                  '/^REVOKE ALL ON TABLE public.erp_parties /d' \
                  '/^REVOKE ALL ON FUNCTION public.erp_book_entry/d' \
                  '/^REVOKE ALL ON SEQUENCE public.erp_journals_/d' \
                  's/v_debit <> v_credit/false/' \
                  '/^CREATE TRIGGER erp_journal_entry_guard/d'; do
    if check_protections "$(sed "$mutation" "$migration")"; then
      echo "V031 accepted mutation $mutation" >&2
      exit 1
    fi
  done
  echo 'V031 rejected missing FORCE RLS, revokes, balance enforcement and posting trigger.'
fi
