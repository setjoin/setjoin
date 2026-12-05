#!/usr/bin/env bash
# check-audit-coverage-selftest.sh — mutation-proof the source-derived audit guard.
#
# Plants each failure class against a sandbox reducers tree (no TSV file) and
# proves the guard fires with the right diagnosis; then proves a clean fixture
# passes.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="$ROOT/scripts/guards/check-audit-coverage.sh"
SBX="$(mktemp -d /tmp/audit-coverage-selftest.XXXXXX)"
trap 'rm -rf "$SBX"' EXIT
mkdir -p "$SBX/reducers"

fail() {
  echo "SELFTEST FAIL: $1" >&2
  exit 1
}
expect_fire() { # <label> <expected-substring>
  local label="$1" want="$2"
  local out rc
  out=$(AUDIT_REDUCERS_ROOT="$SBX/reducers" bash "$GUARD" 2>&1)
  rc=$?
  if [ $rc -eq 0 ]; then fail "$label — guard passed, expected it to fire"; fi
  if ! grep -q "$want" <<<"$out"; then
    fail "$label — fired but did not name the planted defect ($want):" $'\n'"$out"
  fi
  echo "  ✓ $label"
}
expect_clean() {
  local label="$1"
  local out rc
  out=$(AUDIT_REDUCERS_ROOT="$SBX/reducers" bash "$GUARD" 2>&1)
  rc=$?
  if [ $rc -ne 0 ]; then fail "$label — guard failed on the clean fixture:" $'\n'"$out"; fi
  echo "  ✓ $label"
}

write_sink() {
  cat >"$SBX/reducers/audit_write.sql" <<'SQL'
CREATE OR REPLACE FUNCTION audit_write(p_actor bigint, p_action text) RETURNS void AS $$
BEGIN
  INSERT INTO admin_audit_log (user_id, action) VALUES (p_actor, p_action);
END;
$$ LANGUAGE plpgsql;
SQL
}

reset() {
  rm -f "$SBX/reducers"/*.sql
  write_sink
}

# (0) clean baseline: sink, MUST core, MUST routine, user-content EXEMPT,
#     authority-table EXEMPT with reason, READ_ONLY.
reset
cat >"$SBX/reducers/thing_create.sql" <<'SQL'
-- audit: MUST core
CREATE OR REPLACE FUNCTION thing_create(p_actor bigint) RETURNS void AS $$
BEGIN
  INSERT INTO things (id) VALUES (1);
  PERFORM audit_write(p_actor, 'thing.create', 'thing', 1, NULL, NULL, NULL, NULL, 'core');
END;
$$ LANGUAGE plpgsql;
SQL
cat >"$SBX/reducers/thing_note.sql" <<'SQL'
-- audit: MUST routine
CREATE OR REPLACE FUNCTION thing_note(p_actor bigint) RETURNS void AS $$
BEGIN
  INSERT INTO things (id) VALUES (2);
  PERFORM audit_write(p_actor, 'thing.note', 'thing', 2, NULL, NULL, NULL, NULL, 'routine');
END;
$$ LANGUAGE plpgsql;
SQL
cat >"$SBX/reducers/thing_touch.sql" <<'SQL'
CREATE OR REPLACE FUNCTION thing_touch(p_id bigint) RETURNS void AS $$
BEGIN
  UPDATE things SET touched = now() WHERE id = p_id;
END;
$$ LANGUAGE plpgsql;
SQL
cat >"$SBX/reducers/auth_exempt.sql" <<'SQL'
-- audit: EXEMPT caller-audited at tier core in gateway
CREATE OR REPLACE FUNCTION auth_exempt(p_id bigint) RETURNS void AS $$
BEGIN
  UPDATE approval_policies SET name = 'x' WHERE id = p_id;
END;
$$ LANGUAGE plpgsql;
SQL
cat >"$SBX/reducers/thing_get.sql" <<'SQL'
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION thing_get(p_id bigint) RETURNS jsonb AS $$
  SELECT row_to_json(t) FROM things t WHERE id = p_id;
$$ LANGUAGE sql;
SQL
expect_clean "clean fixture passes"

# (1) missing AUDIT_SINK
rm -f "$SBX/reducers/audit_write.sql"
expect_fire "missing AUDIT_SINK fails closed" "NO-SINK"

# (2) second AUDIT_SINK directive
reset
cat >"$SBX/reducers/second_sink.sql" <<'SQL'
-- audit: AUDIT_SINK
CREATE OR REPLACE FUNCTION second_sink(p_actor bigint) RETURNS void AS $$
BEGIN
  PERFORM audit_write(p_actor, 'x');
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "second AUDIT_SINK is caught" "MULTI-SINK.*second_sink"

# (3) unauthorized direct INSERT INTO admin_audit_log outside audit_write.sql
reset
cat >"$SBX/reducers/rogue_audit.sql" <<'SQL'
CREATE OR REPLACE FUNCTION rogue_audit(p_actor bigint) RETURNS void AS $$
BEGIN
  INSERT INTO admin_audit_log (user_id, action) VALUES (p_actor, 'rogue');
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "unauthorized direct INSERT INTO admin_audit_log fires" "UNAUTHORIZED-AUDIT-INSERT.*rogue_audit"

# (4) bundled sibling without audit_write() under -- audit: MUST
reset
cat >"$SBX/reducers/bundled.sql" <<'SQL'
CREATE OR REPLACE FUNCTION audited_sibling(p_actor bigint) RETURNS void AS $$
BEGIN
  PERFORM audit_write(p_actor, 'x', 'y', 1, NULL, NULL, NULL, NULL, 'core');
END;
$$ LANGUAGE plpgsql;
-- audit: MUST core
CREATE OR REPLACE FUNCTION unaudited_sibling(p_actor bigint) RETURNS void AS $$
BEGIN
  UPDATE things SET x = 1 WHERE id = p_actor;
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "bundled sibling MUST without call fires" "MUST-NO-CALL.*unaudited_sibling"

# (5) unaudited first overload hidden behind audited second overload
reset
cat >"$SBX/reducers/overload_pair.sql" <<'SQL'
CREATE OR REPLACE FUNCTION overload_pair(p_actor bigint) RETURNS void AS $$
BEGIN
  UPDATE things SET x = 1 WHERE id = p_actor;
END;
$$ LANGUAGE plpgsql;
CREATE OR REPLACE FUNCTION overload_pair(p_actor bigint, p_n int) RETURNS void AS $$
BEGIN
  PERFORM audit_write(p_actor, 'x', 'y', 1, NULL, NULL, NULL, NULL, 'core');
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "unaudited first overload fires" "MUST-NO-CALL.*overload_pair"

# (6) comment-only audit_write() does not satisfy MUST
reset
cat >"$SBX/reducers/comment_liar.sql" <<'SQL'
-- audit: MUST core
CREATE OR REPLACE FUNCTION comment_liar(p_actor bigint) RETURNS void AS $$
BEGIN
  -- PERFORM audit_write(p_actor, 'x', 'y', 1, NULL, NULL, NULL, NULL, 'core');
  UPDATE things SET x = 1 WHERE id = p_actor;
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "commented audit_write does not satisfy MUST" "MUST-NO-CALL.*comment_liar"

# (7) string-literal PERFORM/SELECT audit_write( does not satisfy MUST
reset
cat >"$SBX/reducers/literal_liar.sql" <<'SQL'
-- audit: MUST core
CREATE OR REPLACE FUNCTION literal_liar(p_actor bigint) RETURNS void AS $$
BEGIN
  RAISE NOTICE 'PERFORM audit_write(1, ''x'')';
  UPDATE things SET x = 1 WHERE id = p_actor;
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "string-literal PERFORM audit_write does not satisfy MUST" "MUST-NO-CALL.*literal_liar"

# (7b) '--' inside single-quoted string literal (e.g. PEM header) must not unpair quotes and mask later DML
reset
cat >"$SBX/reducers/pem_auth.sql" <<'SQL'
CREATE OR REPLACE FUNCTION pem_auth(p_id bigint, p_pem text) RETURNS void AS $$
BEGIN
  IF position('-----BEGIN CERTIFICATE-----' IN p_pem) = 0 THEN
    RAISE EXCEPTION 'bad';
  END IF;
  UPDATE approval_policies SET name = 'oops' WHERE id = p_id;
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "PEM '--' inside string literal does not mask authority DML" "UNAUDITED-AUTHORITY-MUTATOR.*pem_auth"

# (8) tier mismatch: MUST core calling 'routine'
reset
cat >"$SBX/reducers/tier_core_routine.sql" <<'SQL'
-- audit: MUST core
CREATE OR REPLACE FUNCTION tier_core_routine(p_actor bigint) RETURNS void AS $$
BEGIN
  PERFORM audit_write(p_actor, 'x', 'y', 1, NULL, NULL, NULL, NULL, 'routine');
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "MUST core calling routine fires TIER-MISMATCH" "TIER-MISMATCH.*tier_core_routine"

# (9) tier mismatch: MUST routine calling 'core'
reset
cat >"$SBX/reducers/tier_routine_core.sql" <<'SQL'
-- audit: MUST routine
CREATE OR REPLACE FUNCTION tier_routine_core(p_actor bigint) RETURNS void AS $$
BEGIN
  PERFORM audit_write(p_actor, 'x', 'y', 1, NULL, NULL, NULL, NULL, 'core');
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "MUST routine calling core fires TIER-MISMATCH" "TIER-MISMATCH.*tier_routine_core"

# (10) READ_ONLY-MUTATES (including $body$ tag and GRANT)
reset
cat >"$SBX/reducers/tagged.sql" <<'SQL'
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION tagged_mutator(p_id bigint) RETURNS void AS $body$
BEGIN
  UPDATE things SET x = 1 WHERE id = p_id;
END;
$body$ LANGUAGE plpgsql;
SQL
expect_fire "tagged-body UPDATE under READ_ONLY fires" "READ_ONLY-MUTATES.*tagged_mutator"

reset
cat >"$SBX/reducers/granter.sql" <<'SQL'
-- audit: READ_ONLY
CREATE OR REPLACE FUNCTION granter() RETURNS void AS $$
BEGIN
  GRANT SELECT ON things TO somebody;
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "GRANT under READ_ONLY fires" "READ_ONLY-MUTATES.*granter"

# (11) unaudited authority-table mutator without EXEMPT reason fails closed
reset
cat >"$SBX/reducers/auth_rogue.sql" <<'SQL'
CREATE OR REPLACE FUNCTION auth_rogue(p_id bigint) RETURNS void AS $$
BEGIN
  UPDATE approval_policies SET name = 'oops' WHERE id = p_id;
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "unaudited authority-table mutator fires" "UNAUDITED-AUTHORITY-MUTATOR.*auth_rogue"

# (12) quoted function name mutating authority table cannot evade backstop
reset
cat >"$SBX/reducers/quoted.sql" <<'SQL'
CREATE OR REPLACE FUNCTION "quoted_auth_mutator"(p_id bigint) RETURNS void AS $$
BEGIN
  DELETE FROM agent_grants WHERE id = p_id;
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "quoted authority-table mutator fires" "UNAUDITED-AUTHORITY-MUTATOR.*quoted_auth_mutator"

# (13) empty EXEMPT reason is rejected
reset
cat >"$SBX/reducers/empty_reason.sql" <<'SQL'
-- audit: EXEMPT
CREATE OR REPLACE FUNCTION empty_reason(p_id bigint) RETURNS void AS $$
BEGIN
  UPDATE approval_policies SET name = 'oops' WHERE id = p_id;
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "empty EXEMPT reason fires" "REASON.*empty_reason"

# (14) cross-file duplicate definition fails closed (including same basename across dirs)
reset
cat >"$SBX/reducers/dup_a.sql" <<'SQL'
CREATE OR REPLACE FUNCTION dup_fn(p_id bigint) RETURNS void AS $$
BEGIN
  UPDATE things SET x = 1 WHERE id = p_id;
END;
$$ LANGUAGE plpgsql;
SQL
cat >"$SBX/reducers/dup_b.sql" <<'SQL'
CREATE OR REPLACE FUNCTION dup_fn(p_id text) RETURNS void AS $$
BEGIN
  UPDATE things SET x = 2 WHERE name = p_id;
END;
$$ LANGUAGE plpgsql;
SQL
expect_fire "cross-file duplicate definition fires" "DUPLICATE-DEFINITION.*dup_fn"

reset
mkdir -p "$SBX/auth_reducers"
cat >"$SBX/reducers/same.sql" <<'SQL'
CREATE OR REPLACE FUNCTION same_base_dup(p_id bigint) RETURNS void AS $$
BEGIN
  UPDATE things SET x = 1 WHERE id = p_id;
END;
$$ LANGUAGE plpgsql;
SQL
cat >"$SBX/auth_reducers/same.sql" <<'SQL'
CREATE OR REPLACE FUNCTION same_base_dup(p_id text) RETURNS void AS $$
BEGIN
  UPDATE things SET x = 2 WHERE name = p_id;
END;
$$ LANGUAGE plpgsql;
SQL
out_sbd=$(AUDIT_REDUCERS_ROOT="$SBX/reducers" AUDIT_AUTH_REDUCERS_ROOT="$SBX/auth_reducers" bash "$GUARD" 2>&1) && fail "same-basename cross-dir duplicate passed"
grep -q "DUPLICATE-DEFINITION.*same_base_dup" <<<"$out_sbd" || fail "same-basename cross-dir duplicate not named: $out_sbd"
rm -rf "$SBX/auth_reducers"
echo "  ✓ same-basename cross-dir duplicate definition fires"

# (15) unparseable body fails closed
reset
cat >"$SBX/reducers/stringbody.sql" <<'SQL'
CREATE OR REPLACE FUNCTION stringbody(p_id bigint) RETURNS void
  LANGUAGE sql AS 'UPDATE things SET x = 1 WHERE id = p_id';
SQL
expect_fire "unparseable body fails closed" "UNPARSEABLE.*stringbody"

echo "check-audit-coverage self-test: all cases green."
