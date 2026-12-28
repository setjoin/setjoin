#!/usr/bin/env bash
# V035 supplies the retention contract. V036 extends the V029 GC readers.
set -euo pipefail
if (( $# > 1 )) || [[ $# == 1 && $1 != --self-test ]]; then
  echo "Usage: $0 [--self-test]" >&2
  exit 2
fi
cd "$(dirname "$0")/../.."
name=ex13_20_21_recoverable_quotas_pst
migration=sql/dbschema/V029__${name}.sql
forward=sql/dbschema/V035__longtail_r1_consolidation_and_smtp_fence.sql
gc=sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql
ownership=server/crates/pg/src/operator/schema/ownership.sql
reducer=sql/reducers/${name}.sql
test_file=sql/tests/${name}.pg

diff -u "$reducer" <(sed -n '/^-- EX13-20\/21\./,/^GRANT EXECUTE ON FUNCTION public.pst_import_checkpoint_v2(/p' "$forward")
grep -Fxq 'CREATE TRIGGER trg_recoverable_attachment BEFORE INSERT OR UPDATE OR DELETE ON public.message_attachments' "$forward"
grep -Fq 'trg_ex13_quota_charge BEFORE UPDATE OF used_bytes, sending_sent_today, sending_quota_reset_at' "$migration"
rollover='OR (NEW.sending_quota_reset_at > OLD.sending_quota_reset_at AND NEW.sending_sent_today > 0)'
grep -Fq "$rollover" "$reducer"
sed -n '/^CREATE TRIGGER trg_ex13_quota_charge/,/EXECUTE FUNCTION/p' "$migration" | grep -Fq "$rollover"
for fn in blob_has_live_reference blob_live_catalog blob_gc_live_sources; do
  signature="^CREATE OR REPLACE FUNCTION $fn("
  grep -q "$signature" "$migration"
  grep -q "$signature" "$gc"
  diff -u <(sed -n "/$signature/,/^\\\$\\\$;/p" sql/reducers/blob_gc.sql) \
          <(sed -n "/$signature/,/^\\\$\\\$;/p" "$gc")
  if sed -n "/$signature/,/^\\\$\\\$;/p" "$gc" | grep -E "ar\.payload[[:space:]]*\?[[:space:]]*'evidence'" >/dev/null; then
    echo "V036 approval roots must include owner MIME in $fn" >&2
    exit 1
  fi
done

# Role provisioning follows a broad grant pass. Check every exception,
# including the worker-only functions and the identity sequence.
if ! grep -Fxq 'REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.message_retention_tags, public.retention_policies FROM PUBLIC, setjoin_app;' "$migration"; then
  echo 'V029 missing retention write revoke' >&2
  exit 1
fi
diff -u <(sed -n '/^REVOKE ALL ON TABLE public.recoverable_item_versions/,/^GRANT SELECT, INSERT, UPDATE ON TABLE public.tenant_quota_defaults/p' "$migration"
          sed -n '/^REVOKE ALL ON FUNCTION public.ex13_bound_owner/,/^GRANT EXECUTE ON FUNCTION public.pst_import_checkpoint(/p' "$migration") \
        <(sed -n '/^    REVOKE ALL ON TABLE public.recoverable_item_versions/,/^    GRANT EXECUTE ON FUNCTION public.pst_import_checkpoint/p' scripts/provision-roles.sql | sed 's/^    //')

acl_range='/^  -- V035 private evidence\./,/^  -- End V035 private evidence\./p'
grep -Fq "('public.pst_import_checkpoint_v2(bigint,uuid)'::regprocedure, true, true, true, true)" "$forward"
grep -Fq '  -- V035 private evidence.' "$forward"
diff -u <(sed -n "$acl_range" "$forward") <(sed -n "$acl_range" scripts/provision-roles.sql)
# Compare the final app grant for each canonical PST/retention overload with
# the first flag in the repair matrix. A later revoke must also be reflected.
awk '
  FNR == NR && /^REVOKE ALL ON FUNCTION / { expected[$5] = "false"; next }
  FNR == NR && /^GRANT EXECUTE ON FUNCTION .* TO setjoin_app;/ { expected[$5] = "true"; next }
  FNR != NR && /::regprocedure, (true|false),/ {
    split($0, parts, "\047")
    if (parts[2] in expected && index(parts[3], "::regprocedure, " expected[parts[2]] ",") == 1)
      delete expected[parts[2]]
  }
  END {
    for (fn in expected) { print "V035 missing or mismatched grant for " fn; mismatch = 1 }
    exit mismatch
  }
' "$reducer" scripts/provision-roles.sql
# The operator checks the same signatures and writable columns after repair.
# Its pre-upgrade query uses late binding for objects that may not exist yet.
diff -u <(sed -n "$acl_range" "$forward" | sed -n '/^  FOR v_fn IN SELECT/,/^  ) AS expected(fn,/{ /^    (/p; }' | sed 's/::regprocedure//') \
        <(sed -n '/^), reducers(/,/^)$/{ /^    (/p; }' "$ownership")
diff -u <(sed -n "$acl_range" "$forward" | sed -n '/^  FOR v_table IN SELECT/,/^  ) AS expected(rel,/{ /^    /p; }' | sed 's/::regclass//') \
        <(sed -n '/^WITH evidence(/,/^), reducers(/{ /^    /p; }' "$ownership")

if grep -Ei 'insert[[:space:]]+into[[:space:]]+(public\.)?admin_audit_log' "$migration" "$forward"; then
  echo 'Exchange migrations must use audit_write' >&2
  exit 1
fi
for lock in 21840 21848; do
  grep -Fq "pg_try_advisory_xact_lock(21322, $lock)" "$migration"
  grep -Fq "pg_try_advisory_xact_lock(21322, $lock)" "$forward"
done
grep -Fq "IS DISTINCT FROM ARRAY[$(seq -s, 1 28)]" "$migration"
grep -Fq 'INSERT INTO public.schema_migrations (version) VALUES (29);' "$migration"
grep -Fq "IS DISTINCT FROM ARRAY[$(seq -s, 1 34)]" "$forward"
grep -Fxq 'INSERT INTO public.schema_migrations (version) VALUES (35);' "$forward"
grep -Fxq "SELECT plan($(grep -Ec '^SELECT (is|ok|throws_ok|lives_ok)\(' "$test_file"));" "$test_file"
echo 'V029, V035 and V036 agree with retention, blob roots, provisioning and the pgTAP plan.'

if [[ ${1:-} == --self-test ]]; then
  fixture=$(mktemp -d "${TMPDIR:-/tmp}/ex13-20-21.XXXXXX")
  trap 'rm -rf -- "$fixture"' EXIT
  guard=scripts/guards/check-ex13-20-21-sql.sh
  mkdir "$fixture"/{scripts,sql}
  mkdir "$fixture"/{scripts/guards,sql/dbschema,sql/reducers,sql/tests}
  mkdir -p "$fixture/$(dirname "$ownership")"
  for file in "$guard" "$migration" "$forward" "$gc" "$ownership" "$reducer" "$test_file" sql/reducers/blob_gc.sql scripts/provision-roles.sql; do
    cp "$file" "$fixture/$file"
  done
  bash "$fixture/$guard" >/dev/null
  # A parity check alone misses a simultaneous regression in both copies.
  for file in "$gc" sql/reducers/blob_gc.sql; do
    sed "s/ar\.consumer_type='mail\.external_send'/& AND ar.payload ? 'evidence'/" "$file" >"$fixture/$file"
  done
  if bash "$fixture/$guard" >"$fixture/result" 2>&1; then
    echo 'V036 self-test accepted missing owner approval roots' >&2
    exit 1
  fi
  grep -Fq 'V036 approval roots must include owner MIME' "$fixture/result"
  cp "$gc" "$fixture/$gc"
  cp sql/reducers/blob_gc.sql "$fixture/sql/reducers/blob_gc.sql"
  sed '/^CREATE TRIGGER trg_recoverable_attachment /s/INSERT OR //' "$forward" >"$fixture/$forward"
  if bash "$fixture/$guard" >"$fixture/result" 2>&1; then
    echo 'V035 self-test accepted missing attachment insert capture' >&2
    exit 1
  fi
  cp "$forward" "$fixture/$forward"
  # Remove both copies so parity alone cannot catch the missing protection.
  for file in "$migration" scripts/provision-roles.sql; do
    sed '/REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public\.message_retention_tags/d' "$file" >"$fixture/$file"
  done
  if bash "$fixture/$guard" >"$fixture/result" 2>&1; then
    echo 'V029 self-test accepted missing retention revokes' >&2
    exit 1
  fi
  grep -Fxq 'V029 missing retention write revoke' "$fixture/result"
  echo 'V029 self-test passed. Missing retention revokes were rejected.'
fi
