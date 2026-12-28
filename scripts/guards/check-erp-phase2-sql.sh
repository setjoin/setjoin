#!/usr/bin/env bash
# V034 install, reducer reload and role replay must agree.
set -euo pipefail
if (( $# > 1 )) || [[ $# == 1 && $1 != --self-test ]]; then
  echo "Usage: $0 [--self-test]" >&2
  exit 2
fi
cd "$(dirname "$0")/../.."
migration=sql/dbschema/V034__erp_phase2_migration_consolidation.sql
reducer=sql/reducers/erp_phase2_migration_consolidation.sql
test_file=sql/tests/erp_phase2_migration_consolidation.pg

check_protections() {
  local ddl table policy signature
  ddl=$(sed 's/--.*$//' <<<"$1")
  for table in erp_migration_batches erp_migration_mappings erp_consolidation_groups erp_intercompany_eliminations erp_fixed_assets erp_payroll_runs erp_helpdesk_tickets erp_custom_fields; do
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
  [[ $(grep -c '^CREATE TABLE public.erp_' <<<"$ddl") == 8 &&
     $(grep -c '^CREATE POLICY ' <<<"$ddl") == 8 &&
     $(grep -c '^GRANT ' <<<"$ddl") == 38 &&
     $(grep -c '^REVOKE ALL ON SEQUENCE public.erp_.* FROM PUBLIC, setjoin_app, setjoin_worker;$' <<<"$ddl") == 8 &&
     $(grep -c '^GRANT USAGE ON SEQUENCE public.erp_.* TO setjoin_worker;$' <<<"$ddl") == 8 &&
     $(grep -Ec '^GRANT SELECT, INSERT \([a-z_,]+\)(, UPDATE \([a-z_,]+\))? ON TABLE public.erp_[a-z_]+ TO setjoin_worker;$' <<<"$ddl") == 8 &&
     $(grep -c '^ALTER FUNCTION public.erp_.* OWNER TO setjoin_worker;' <<<"$ddl") == 17 &&
     $(grep -c '^GRANT EXECUTE ON FUNCTION public.erp_.* TO setjoin_app;' <<<"$ddl") == 13 &&
     $(grep -c "^SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC'" <<<"$ddl") == 17 &&
     $(grep -c 'LANGUAGE plpgsql SECURITY DEFINER$' <<<"$ddl") == 12 &&
     $(grep -c 'PERFORM public.erp_accounting_event(v_member,' <<<"$ddl") == 12 &&
     $(grep -c 'public.erp_phase2_member(p_tenant_id,p_company_id,' <<<"$ddl") == 12 &&
     $ddl == *'REVOKE CREATE ON SCHEMA public FROM setjoin_worker;'* ]] || return 1
  # Only state-bearing tables permit updates. In particular the worker cannot
  # revise an elimination, rewrite a mapping or designate its own payroll approver on insert.
  [[ $(grep -c '^GRANT SELECT, INSERT .* UPDATE (' <<<"$ddl") == 4 &&
     $ddl == *'INSERT (tenant_id,company_id,source_ref,created_by), UPDATE (state) ON TABLE public.erp_migration_batches'* &&
     $ddl == *'UPDATE (months_depreciated,accumulated_depreciation_minor) ON TABLE public.erp_fixed_assets'* &&
     $ddl == *'net_minor,prepared_by), UPDATE (state,approved_by) ON TABLE public.erp_payroll_runs'* &&
     $ddl == *'UPDATE (state) ON TABLE public.erp_helpdesk_tickets'* ]] || return 1
  while IFS= read -r signature; do
    [[ $ddl == *"REVOKE ALL ON FUNCTION $signature FROM PUBLIC, setjoin_app;"* ]] || return 1
  done < <(sed -n 's/^ALTER FUNCTION \(public\.erp_.*\) OWNER TO setjoin_worker;$/\1/p' <<<"$ddl")

  [[ $ddl == *"pg_catalog.set_config('lock_timeout','5s',true)"* &&
     $ddl == *'pg_catalog.pg_try_advisory_xact_lock(21322, 21840)'* &&
     $ddl == *'pg_catalog.pg_try_advisory_xact_lock(21322, 21848)'* &&
     $ddl == *"IS DISTINCT FROM ARRAY[$(seq -s, 1 33)]"* &&
     $ddl == *"IF 'group_consolidation_readonly'=ANY(public.erp_current_company_roles()) THEN"* &&
     $ddl == *'RETURN public.erp_trade_member(p_tenant_id,p_company_id,p_role);'* &&
     $ddl == *"write_fenced boolean GENERATED ALWAYS AS (state <> 'staging') STORED"* &&
     $ddl == *"OLD.state='frozen' AND NEW.state IN ('cutover','rolled_back')"* &&
     $ddl == *"AND NOT write_fenced FOR SHARE;"* &&
     $ddl == *"UNIQUE (tenant_id, company_id, batch_id, entity_kind, legacy_id)"* &&
     $ddl == *"UNIQUE (tenant_id, company_id, batch_id, entity_kind, target_id)"* &&
     $ddl == *"FOREIGN KEY (tenant_id, company_id, batch_id) REFERENCES public.erp_migration_batches(tenant_id, company_id, batch_id)"* &&
     $ddl == *"FOREIGN KEY (tenant_id, company_id, group_id) REFERENCES public.erp_consolidation_groups(tenant_id, company_id, group_id)"* &&
     $ddl == *"CHECK (debit_minor = credit_minor)"* &&
     $ddl == *'LANGUAGE plpgsql STABLE SECURITY DEFINER'* &&
     $ddl == *"RAISE LOG 'erp.group_consolidation.read actor=% tenant=% company=% group=%'"* &&
     $ddl == *'WHERE home.tenant_id=p_tenant_id AND home.company_id=p_company_id AND home.group_id=p_group_id'* &&
     $ddl == *'PERFORM public.erp_group_consolidation_assert_readonly(p_tenant_id);'* &&
     $ddl == *'g.group_code=home.group_code AND g.currency_code=home.currency_code'* &&
     $ddl == *"CHECK (depreciation_method IN ('straight_line','declining'))"* &&
     $ddl == *'AND months_depreciated=p_month::bigint - 1'* &&
     $ddl == *'CHECK (approved_by IS NULL OR approved_by <> prepared_by)'* &&
     $ddl == *"AND state='prepared' AND approved_by IS NULL AND prepared_by <> v_member.user_id"* &&
     $ddl == *'CHECK (gross_minor = social_minor::numeric + tax_minor + net_minor)'* &&
     $ddl == *"AND ((state='open' AND p_state='in_progress')"* &&
     $ddl == *"CHECK (field_key COLLATE \"C\" ~ '^[a-z][a-z0-9_]{0,62}$')"* &&
     $ddl == *"CHECK (field_type IN ('text','integer','decimal','boolean','date','datetime'))"* &&
     $ddl == *"CREATE TRIGGER erp_migration_batch_guard BEFORE UPDATE OF state ON public.erp_migration_batches
  FOR EACH ROW EXECUTE FUNCTION public.erp_migration_batch_guard();"* &&
     $ddl == *"CREATE TRIGGER erp_migration_mapping_guard BEFORE INSERT ON public.erp_migration_mappings
  FOR EACH ROW EXECUTE FUNCTION public.erp_migration_mapping_guard();"* &&
     $ddl == *"CREATE TRIGGER erp_intercompany_elimination_guard BEFORE UPDATE OR DELETE ON public.erp_intercompany_eliminations
  FOR EACH ROW EXECUTE FUNCTION public.erp_intercompany_elimination_guard();"* ]] || return 1
}

# V034 uses literal, single-line FK, primary key, UNIQUE and B-tree definitions. Check the
# leading columns here as well as in the live FK/partition catalog guard.
check_indexes() {
  awk '
    /^CREATE TABLE public\./ { table=$3 }
    /^  FOREIGN KEY \(/ {
      sub(/^  FOREIGN KEY \(/,""); sub(/\).*/,"")
      fk[++n]=table "(" $0 ","
    }
    /^  PRIMARY KEY \(/ || /^  UNIQUE \(/ || /^CREATE INDEX [a-z_]+ ON public[.][a-z_]+ [(][a-z_, ]+[)];$/ {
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
check_protections "$ddl" || { echo 'V034 missing isolation, ACL or operational protection' >&2; exit 1; }
check_indexes "$ddl" || { echo 'V034 missing FK or leading index' >&2; exit 1; }
if grep -Ei 'SET[[:space:]]+ROLE|apply_worker_ownership[[:space:]]*\(|to_regprocedure[[:space:]]*\(|INSERT INTO (public\.)?admin_audit_log|REFERENCES (public\.)?mailboxes|(Calendar|Chat)Set|l[g]pl|o[d]oo' "$migration"; then
  echo 'V034 forbidden role, lookup or direct audit write' >&2
  exit 1
fi
grep -Fxq 'INSERT INTO public.schema_migrations (version) VALUES (34);' "$migration"
grep -Fxq "SELECT plan($(grep -Ec '^SELECT (is|ok|throws_ok|lives_ok)\(' "$test_file"));" "$test_file"
diff -u "$reducer" <(sed -n '/^-- ERP Phase 2 (#1992)\./,/^GRANT EXECUTE ON FUNCTION public.erp_custom_field_define/p' "$migration")
diff -u <(sed -n '/^REVOKE ALL ON TABLE public.erp_migration_batches /,/^GRANT USAGE ON SEQUENCE public.erp_custom_fields_field_id_seq/p' "$migration"
          sed -n '/^REVOKE ALL ON FUNCTION public.erp_phase2_member/,$p' "$reducer") \
        <(sed -n '/^    REVOKE ALL ON TABLE public.erp_migration_batches /,/^    GRANT EXECUTE ON FUNCTION public.erp_custom_field_define/p' scripts/provision-roles.sql | sed 's/^    //')
echo 'V034 policies, business checks, FK indexes, reducers, provisioning and pgTAP plan agree.'

if [[ ${1:-} == --self-test ]]; then
  for mutation in '/erp_migration_batches FORCE ROW LEVEL SECURITY/s/^/-- /' \
                  '/^REVOKE ALL ON TABLE public.erp_custom_fields /d' \
                  '/^REVOKE ALL ON FUNCTION public.erp_phase2_member/d' \
                  '/^REVOKE ALL ON SEQUENCE public.erp_fixed_assets_/d' \
                  '/ON TABLE public.erp_payroll_runs TO setjoin_worker/s/INSERT ([^)]*)/INSERT/' \
                  '/ON TABLE public.erp_intercompany_eliminations TO setjoin_worker/s/) ON TABLE/), UPDATE (credit_minor) ON TABLE/' \
                  '/^  UNIQUE .*entity_kind, legacy_id/d' \
                  '/^  UNIQUE .*entity_kind, target_id/d' \
                  '/AND NOT write_fenced FOR SHARE/d' \
                  '/^CREATE TRIGGER erp_migration_batch_guard/d' \
                  '/^CREATE TRIGGER erp_migration_mapping_guard/d' \
                  '/^CREATE TRIGGER erp_intercompany_elimination_guard/d' \
                  '/^  IF .*group_consolidation_readonly/d' \
                  '/RAISE LOG /d' \
                  's/home.tenant_id=p_tenant_id/true/' \
                  '/PERFORM public.erp_group_consolidation_assert_readonly/d' \
                  's/debit_minor = credit_minor/debit_minor >= credit_minor/' \
                  's/prepared_by <> v_member.user_id/true/' \
                  's/months_depreciated=p_month::bigint - 1/true/' \
                  '/CHECK (field_key /d' \
                  '/CHECK (field_type /d' \
                  '/^  PERFORM public.erp_accounting_event/d'; do
    if check_protections "$(sed "$mutation" "$migration")"; then
      echo "V034 accepted mutation $mutation" >&2
      exit 1
    fi
  done
  for mutation in '/^CREATE INDEX erp_payroll_approver_idx/d' \
                  '/^CREATE INDEX erp_ticket_assignee_idx/s/;/ WHERE false;/' \
                  '/^CREATE INDEX erp_batch_creator_idx/s/created_by, tenant_id/tenant_id, created_by/'; do
    if check_indexes "$(sed "$mutation" "$migration")"; then
      echo "V034 accepted missing, partial or misordered FK index: $mutation" >&2
      exit 1
    fi
  done
  echo 'V034 rejected isolation, privilege, mapping, state, consolidation, approval, field, audit and index mutations.'
fi
