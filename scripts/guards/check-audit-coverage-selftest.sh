#!/usr/bin/env bash
# check-audit-coverage-selftest.sh — mutation-proof the source-derived audit guard.
#
# Plants each failure class against a sandbox reducers tree (no TSV file) and
# proves the guard fires with the right diagnosis; then proves a clean fixture
# passes.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUARD="$ROOT/scripts/guards/check-audit-coverage.sh"
SBX="$(mktemp -d /tmp/audit-coverage-selftest.XXXXXX)" || exit 1
trap 'rm -rf "$SBX"' EXIT
mkdir -p "$SBX/reducers"

fail() {
  echo "SELFTEST FAIL: $*" >&2
  exit 1
}
expect_fire() { # <label> <expected-substring> [reducers root]
  local label="$1" want="$2"
  local out rc
  out=$(AUDIT_REDUCERS_ROOT="${3:-$SBX/reducers}" bash "$GUARD" 2>&1)
  rc=$?
  if [ $rc -ne 2 ]; then fail "$label — expected guard exit 2, got $rc" $'\n'"$out"; fi
  if ! grep -q "$want" <<<"$out"; then
    fail "$label — fired but did not name the planted defect ($want):" $'\n'"$out"
  fi
  echo "  ✓ $label"
}
expect_clean() {
  local label="$1"
  local out rc
  out=$(AUDIT_REDUCERS_ROOT="${2:-$SBX/reducers}" bash "$GUARD" 2>&1)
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

# (14) cross-file duplicate definition fails closed, including verbatim copies.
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
cat >"$SBX/reducers/identity.sql" <<'SQL'
CREATE OR REPLACE FUNCTION identity_dup(p_id bigint) RETURNS void AS $$
BEGIN
  UPDATE things SET x = 1 WHERE id = p_id;
END;
$$ LANGUAGE plpgsql;
SQL
cp "$SBX/reducers/identity.sql" "$SBX/reducers/identity_copy.sql"
expect_fire "verbatim duplicate definition fires" "DUPLICATE-DEFINITION.*identity_dup"

# (15) unparseable body fails closed
reset
cat >"$SBX/reducers/stringbody.sql" <<'SQL'
CREATE OR REPLACE FUNCTION stringbody(p_id bigint) RETURNS void
  LANGUAGE sql AS 'UPDATE things SET x = 1 WHERE id = p_id';
SQL
expect_fire "unparseable body fails closed" "UNPARSEABLE.*stringbody"

# (16) The real tree must carry both inputs even if the whole pair disappears.
reset
mkdir -p "$SBX/checkout/scripts/guards" "$SBX/checkout/sql/reducers" || fail "create checkout"
cp "$GUARD" "$SBX/checkout/scripts/guards/" || fail "copy guard"
cp "$SBX/reducers/audit_write.sql" "$SBX/checkout/sql/reducers/" || fail "copy sink"
GUARD="$SBX/checkout/scripts/guards/check-audit-coverage.sh" \
  expect_fire "missing both files in a checkout" "PURGE-DRIFT.*require both" "$SBX/checkout/sql/reducers"
GUARD="$SBX/checkout/scripts/guards/check-audit-coverage.sh" \
  expect_fire "missing approval inputs in a checkout" "APPROVAL-DRIFT" "$SBX/checkout/sql/reducers"

# (17) Mutate the real pair only inside isolated fixtures. An independent
# digest must reject identical edits to both files, even with valid-looking SQL.
python3 - "$ROOT" "$SBX" <<'PYEOF' || fail "prepare audit fixtures"
import re
import sys
from pathlib import Path

root, sandbox = map(Path, sys.argv[1:])
source = "reducers/chat_purge_expired.sql"
schema = "dbschema/V023__drive_delete_protected_version.sql"
purge = (root / "sql" / source).read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
v023 = (root / "sql" / schema).read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
sink = (sandbox / "reducers/audit_write.sql").read_text(encoding="utf-8")


def plant(label, reducer=purge, migration=v023, *, extra=None, want="PURGE-DRIFT"):
    case = sandbox / "cases" / label
    inputs = {"reducers/audit_write.sql": sink, source: reducer, schema: migration}
    inputs.update(extra or {})
    for name, text in inputs.items():
        if text is None:
            continue
        path = case / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    (case / "expected").write_text(want, encoding="utf-8")


def changed(text, old, new):
    if text.count(old) != 1 or old == new:
        raise ValueError(f"expected exactly one mutation site for {old!r}")
    return text.replace(old, new)


def statement(start):
    offset = purge.index(start)
    return purge[offset:purge.index(";", offset) + 1]


plant("reviewed pair", want="clean")
plant("CRLF pair", purge.replace("\n", "\r\n"), v023.replace("\n", "\r\n"), want="clean")
plant("missing reducer", reducer=None)
plant("missing V023", migration=None)
plant("invalid input encoding", migration=b"\xff", want="PURGE-DRIFT.*cannot verify")
plant("bare CR", reducer=purge.replace("\n", "\r", 1))
marker = f"-- Source: sql/{source}\n"
plant("duplicate block marker", migration=v023 + marker)
plant("missing block marker", migration=changed(v023, marker, ""))
plant("duplicate block", migration=v023 + marker + purge)
plant("duplicate migration version", extra={"dbschema/V023__other.sql": "SELECT 1;"})
plant("masked block plus replacement", migration=changed(v023, marker, "/*\n\n" + marker) + "\n*/\n" + purge)
plant("migration-only comment", migration=changed(v023, purge, "-- changed\n" + purge))
plant("reducer-only comment", reducer="-- changed\n" + purge)

wrapper = statement("RETURN QUERY SELECT * FROM public.chat_purge_expired")
channel = statement("PERFORM chat_access_audit")
global_call = statement("PERFORM public.audit_write")
for label, old, new in (
    ("wrapper changes drain flag", wrapper, wrapper.replace("false", "true")),
    ("extra wrapper statement", wrapper, "PERFORM 1; " + wrapper),
    ("wrong default", "p_batch_size INT DEFAULT 1000", "p_batch_size INT DEFAULT 5"),
    ("wrong arity", "p_dry_run    BOOLEAN DEFAULT FALSE", "p_dry_run BOOLEAN DEFAULT FALSE, extra INT DEFAULT 0"),
    ("wrong callee signature", "p_drain boolean\n)", "p_drain int\n)"),
    ("conditional wrapper", wrapper, "IF false THEN " + wrapper + " END IF;"),
    ("missing channel audit", channel, "NULL;"),
    ("conditional channel lookalike", channel, "IF false THEN " + channel + " END IF;"),
    ("altered channel event", channel, channel.replace("'purge.execute'", "'other'")),
    ("missing global audit", global_call, "NULL;"),
    ("commented global audit", global_call, "/* " + global_call + " */ NULL;"),
    ("conditional global lookalike", global_call, "IF false THEN " + global_call + " END IF;"),
    ("wrong audit header", global_call, global_call.replace("'chat.purge_run'", "'other'")),
    ("missing drain gate", "IF p_drain AND p_dry_run IS NOT TRUE THEN", "IF true THEN"),
    ("altered cron entry", "chat_purge_expired(5000, false, true)", "chat_purge_expired(5000, false, false)"),
    ("wrong grants", "TO setjoin_app, setjoin_worker, setjoin_owner;", "TO PUBLIC;"),
):
    mutant = changed(purge, old, new)
    plant(label, mutant, changed(v023, purge, mutant))

shadow = 'CrEaTe OR REPLACE FUNCTION "public" /* schema */ . "CHAT_PURGE_EXPIRED"() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql;'
plant("quoted shadow in another reducer", extra={"reducers/other.sql": shadow})
plant("mixed case shadow in migration", migration=v023 + "\n" + shadow)
plant("later migration redefines drain", extra={"dbschema/V999__shadow.sql": shadow.replace('"CHAT_PURGE_EXPIRED"', 'Chat_Purge_Run')})
plant("extra overload", reducer=purge + shadow)
other = purge.replace("chat_purge_expired", "other_expired").replace("chat_purge_run", "other_run")
plant("unrelated forwarding wrapper still fires", extra={"reducers/other.sql": other},
      want="MUST-NO-CALL.*other_expired")
plant("explicit MUST still fires", "-- audit: MUST core\n" + purge, want="MUST-NO-CALL.*chat_purge_expired")
insert = "INSERT INTO admin_audit_log DEFAULT VALUES; "
plant("wrapper direct insert still fires", changed(purge, wrapper, insert + wrapper),
      want="UNAUTHORIZED-AUDIT-INSERT.*chat_purge_expired")

# (18) Preserve the four-argument member ABI. Only the five-argument
# command owns the decision, applied and apply_failed audit events.
decision = "reducers/approval_decide.sql"
moderation = "reducers/group_moderation_approval_decide.sql"
external = "reducers/mail_external_approval_decide.sql"
upgrade = "dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql"
commands = {p: (root / "sql" / p).read_text(encoding="utf-8") for p in (decision, moderation, external)}
ddl = (root / "sql" / upgrade).read_text(encoding="utf-8")
blocks = {}
for path in commands:
    marker = f"-- Source: sql/{path}\n\n"
    blocks[path] = marker + ddl.split(marker)[1].split("-- Source: ", 1)[0]
v036 = "\n\n" + "".join(blocks.values()) + "-- Source: sql/reducers/other.sql\n"
inputs = {**commands, upgrade: v036}


def approval(label, edits=None, want="APPROVAL-DRIFT"):
    plant(label, None, None, extra={**inputs, **(edits or {})}, want=want)


approval("reviewed approval commands", want="clean")
approval("missing approval migration", {upgrade: None})
approval("missing approval reducer", {decision: None})
approval("duplicate approval version", {"dbschema/V036__extra.sql": "SELECT 1;"})
shadow = 'CREATE FUNCTION "public"."APPROVAL_DECIDE"() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql;'
approval("approval overload in another reducer", {"reducers/extra.sql": shadow})
approval("extra overload in approval reducer", {decision: commands[decision] + shadow})
approval("approval overload after source blocks", {upgrade: v036 + "\n" + shadow})
approval("approval overload in later migration", {"dbschema/V999__extra.sql": shadow})
approval("commented approval definitions", {upgrade: "/*" + v036 + "*/"})
other = commands[decision].replace("approval_decide", "other_decide")
approval("unrelated member entry still fires", {"reducers/other.sql": other}, "MUST-NO-CALL.*other_decide")
marker = f"-- Source: sql/{decision}\n"
approval("missing approval marker", {upgrade: changed(v036, marker, "")})
approval("duplicate approval marker", {upgrade: v036 + marker})

for path, sql in commands.items():
    name = Path(path).stem
    block = blocks[path]
    wrapper = re.search(rf"RETURN public\.{name}\(.*?;", sql)[0]
    swapped = re.sub(r"p_request_id, (p_actor\w*)", r"\1, p_request_id", wrapper)
    approval(f"{name} reducer only", {path: changed(sql, wrapper, swapped)})
    approval(f"{name} migration only", {upgrade: changed(v036, wrapper, swapped)})
    mutations = [
        ("argument order", wrapper, swapped),
        ("wrong target", wrapper, wrapper.replace(name, "other_command")),
        ("untyped deadline", wrapper, wrapper.replace("NULL::bigint", "NULL")),
        ("conditional return", wrapper, "IF false THEN " + wrapper + " END IF;"),
        ("extra DML", wrapper, "DELETE FROM things; " + wrapper),
        ("default deadline", "p_signed_exp bigint", "p_signed_exp bigint DEFAULT NULL"),
    ]
    if path == moderation:
        settings = "SET app.smtp_moderation_replay = 'true' AS $$\nBEGIN"
        mutations.append(("wrapper setting", settings, settings.replace("true", "false")))
    if path == decision:
        settings = "SECURITY INVOKER\nSET search_path = pg_catalog, public, pg_temp AS $$\nBEGIN"
        mutations.append(("security definer", settings, settings.replace("INVOKER", "DEFINER")))
        mutations.append(("search path", settings, settings.replace("pg_catalog, ", "")))
    calls = re.findall(r"PERFORM (?:public\.)?audit_write\([^;]*;", sql)
    if len(calls) != (2 if path == external else 1):
        raise ValueError(f"unexpected audit sites for {name}")
    for i, call in enumerate(calls):
        mutations.append((f"missing audit {i}", call, "NULL;"))
        mutations.append((f"fake audit {i}", call, "RAISE NOTICE 'PERFORM audit_write()';"))
    for label, old, new in mutations:
        # Mirror the same mutation so a parity-only guard cannot pass this case.
        approval(f"{name} {label}", {
            path: changed(sql, old, new),
            upgrade: changed(v036, block, changed(block, old, new)),
        })
PYEOF

for fixture in "$SBX"/cases/*; do
  label="${fixture##*/}"
  want=$(<"$fixture/expected") || fail "read expectation for $label"
  if [ "$want" = clean ]; then
    expect_clean "$label" "$fixture/reducers"
  else
    expect_fire "$label" "$want" "$fixture/reducers"
  fi
done

echo "check-audit-coverage self-test: all cases green."
