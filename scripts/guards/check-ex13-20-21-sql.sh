#!/usr/bin/env bash
# The installer and reducer replay must expose the same V029 contract.
set -euo pipefail
cd "$(dirname "$0")/../.."
name=ex13_20_21_recoverable_quotas_pst
migration=sql/dbschema/V029__${name}.sql
reducer=sql/reducers/${name}.sql
test_file=sql/tests/${name}.pg

diff -u "$reducer" <(sed -n '/^-- EX13-20\/21\./,/^GRANT EXECUTE ON FUNCTION public.pst_import_checkpoint/p' "$migration")
for fn in blob_has_live_reference blob_live_catalog blob_gc_live_sources; do
  signature="^CREATE OR REPLACE FUNCTION $fn("
  grep -q "$signature" "$migration"
  diff -u <(sed -n "/$signature/,/^\\\$\\\$;/p" sql/reducers/blob_gc.sql) \
          <(sed -n "/$signature/,/^\\\$\\\$;/p" "$migration")
done

# Role provisioning follows a broad grant pass. Check every exception,
# including the worker-only functions and the identity sequence.
diff -u <(sed -n '/^REVOKE ALL ON TABLE public.recoverable_item_versions/,/^GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_quota_defaults/p' "$migration"
          sed -n '/^REVOKE ALL ON FUNCTION public.ex13_bound_owner/,$p' "$reducer") \
        <(sed -n '/^    REVOKE ALL ON TABLE public.recoverable_item_versions/,/^    GRANT EXECUTE ON FUNCTION public.pst_import_checkpoint/p' scripts/provision-roles.sql | sed 's/^    //')

if grep -Ei 'insert[[:space:]]+into[[:space:]]+(public\.)?admin_audit_log' "$migration"; then
  echo 'V029 must use audit_write' >&2
  exit 1
fi
for lock in 21840 21848; do
  grep -Fq "pg_try_advisory_xact_lock(21322, $lock)" "$migration"
done
grep -Fq "IS DISTINCT FROM ARRAY[$(seq -s, 1 28)]" "$migration"
grep -Fq 'INSERT INTO public.schema_migrations (version) VALUES (29);' "$migration"
grep -Fxq "SELECT plan($(grep -Ec '^SELECT (is|ok|throws_ok|lives_ok)\(' "$test_file"));" "$test_file"
echo 'V029 migration, reducer, blob roots, provisioning and pgTAP plan agree.'
