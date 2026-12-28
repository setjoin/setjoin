#!/usr/bin/env bash
# V036 must protect upgrades before the installer's separate reducer replay.
set -euo pipefail
cd "$(dirname "$0")/../.."
python3 -B - "$@" <<'PY'
from collections import Counter
import json
from pathlib import Path
import re
import sys

if sys.argv[1:] not in ([], ["--self-test"]):
    sys.exit("Usage: check-v036-mail-integrity.sh [--self-test]")

def read(path):
    return Path(path).read_text(encoding="utf-8")

migration = "sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql"
provision = "scripts/provision-roles.sql"
ownership = "server/crates/pg/src/operator/schema/ownership.sql"
worker = "server/crates/worker-adapters/src/blob_gc.rs"
transfer = "server/crates/protocols/imap/src/transfer.rs"
manifest = "config/blob-reference-manifest.json"
inputs = {p: read(p) for p in (migration, provision, ownership, worker, transfer, manifest)}
source = re.compile(r"^-- Source: (sql/reducers/\w+\.sql)$", re.M)
for path in source.findall(inputs[migration]):
    inputs[path] = read(path)

def require(condition, message):
    if not condition:
        raise ValueError(message)

def ordered(text, *steps):
    pos = 0
    for step in steps:
        pos = text.find(step, pos)
        require(pos >= 0, f"missing or out of order: {step}")
        pos += len(step)

def between(text, start, end):
    require(start in text and end in text.split(start, 1)[1], f"missing block: {start}")
    return text.split(start, 1)[1].split(end, 1)[0]

def check(files):
    ddl = files[migration]
    ordered(ddl, "pg_try_advisory_xact_lock(21322, 21840)", "pg_try_advisory_xact_lock(21322, 21848)",
            "IS DISTINCT FROM ARRAY[" + ",".join(map(str, range(1, 36))) + "]",
            "LOCK TABLE public.outbound_queue_hot IN ACCESS EXCLUSIVE MODE",
            "LOCK TABLE public.outbound_queue IN ACCESS EXCLUSIVE MODE",
            "pg_get_serial_sequence('public.outbound_queue','id')",
            "pg_get_expr(d.adbin, d.adrelid)", "JOIN public.outbound_queue q USING (id)",
            "JOIN public.outbound_queue q USING (dedup_key)", "TABLE public.outbound_queue_hot;",
            "ALTER TABLE public.outbound_queue_hot SET LOGGED;",
            "ROW(b.*) IS DISTINCT FROM ROW(h.*)", "CREATE INDEX approval_requests_external_raw_ref_idx",
            "SET LOCAL ROLE setjoin_worker;", "UPDATE public.calendar_subscriptions s",
            "c.id = s.calendar_id AND m.user_id = s.user_id", "UPDATE public.calendar_events e",
            "s.id = v_sub.id AND s.user_id = v_sub.user_id", "c.mailbox_id = v_sub.mailbox_id",
            "SET LOCAL ROLE NONE;", "DO $v036_acl$", "INSERT INTO public.schema_migrations (version) VALUES (36);")
    require(ddl.rstrip().endswith("INSERT INTO public.schema_migrations (version) VALUES (36);"), "ledger must be last")
    require("SET UNLOGGED" not in ddl and "TRUNCATE public.outbound_queue" not in ddl, "destructive queue conversion")

    # Compare full marked declarations and bodies, including default arguments,
    # language and per-function settings. Do not replay source-only DROP / ACL SQL.
    parts = source.split(ddl.split("DO $v036_acl$", 1)[0])
    installed = {}
    for path, section in zip(parts[1::2], parts[2::2]):
        for statement in re.split(r"(?m)(?=^CREATE OR REPLACE (?:FUNCTION|VIEW) )", section.strip()):
            if not statement:
                continue
            match = re.match(r"CREATE OR REPLACE (FUNCTION|VIEW) (?:public\.)?(\w+)", statement)
            require(match and statement.rstrip().endswith(";") and statement.strip() in files[path],
                    f"embedded definition differs from {path}")
            if match[1] == "FUNCTION":
                require(re.search(r"\bAS\s+(\$\w*\$).*?\1[^;]*;\s*\Z", statement, re.I | re.S),
                        f"incomplete function from {path}")
                installed.setdefault(match[2], []).append(statement.strip())

    def acl(text):
        return between(text, "-- V036 function matrix.", "-- End V036 function matrix.")

    block = acl(ddl)
    require(block == acl(files[provision]), "provisioning differs from migration")
    ordered(block, "GRANT CREATE ON SCHEMA public TO setjoin_worker",
            "ALTER FUNCTION %s OWNER TO setjoin_worker", "REVOKE CREATE ON SCHEMA public FROM setjoin_worker",
            "REVOKE ALL ON FUNCTION %s FROM PUBLIC, setjoin_app, setjoin_worker",
            "IF v_fn.app_entry THEN", "IF v_fn.worker_entry THEN")
    ordered(files[provision], "AND matviewowner <> 'setjoin_worker'", "IF NOT v_had_create THEN",
            "GRANT CREATE ON SCHEMA public TO setjoin_worker",
            "ALTER MATERIALIZED VIEW public.antiphish_contact_graph OWNER TO setjoin_worker",
            "IF NOT v_had_create THEN", "REVOKE CREATE ON SCHEMA public FROM setjoin_worker")
    values = between(block, "FOR v_fn IN SELECT * FROM (VALUES\n", "\n  ) AS expected(")
    signature_rows = values.replace("::regprocedure", "")
    require(signature_rows in files[ownership] and "WHERE version = 36" in files[ownership],
            "late-bound operator matrix differs")
    require("WHERE version = 36" in files[provision], "unguarded V036 repair")
    names = re.findall(r"^    \('public\.(\w+)\(", values, re.M)
    require(Counter(names) == Counter({n: len(fns) for n, fns in installed.items()}),
            "reducer and ACL counts differ")
    for name in ("smtp_submission_plan", "smtp_submission_reserve", "smtp_submission_assert_target"):
        require(re.search(rf"'public\.{name}\([^']+\)'::regprocedure, false, true, true, false, true, NULL", values),
                f"{name} must be a UTC worker-only invoker")
    for name in ("smtp_submission_send", "smtp_submit_resolved"):
        require(re.search(rf"'public\.{name}\([^']+\)'::regprocedure, false, true, true, false, false, "
                          r"'app\.smtp_submission_phase=dispatch'", values), f"{name} dispatch lost")
        require("public.smtp_submission_reserve(" in installed[name][0], f"{name} must reserve first")
    for name in ("clear_captions_if_unchanged", "finish_meeting_if_stale",
                 "meeting_mark_participant_left_if_unchanged", "calendar_subscription_refresh",
                 "blob_has_live_reference", "blob_live_catalog", "blob_gc_live_sources"):
        require(re.search(rf"'public\.{name}\([^']*\)'::regprocedure, false, true,", values),
                f"{name} must stay worker-only")
    require("public.imap_store_deleted(bigint,bigint,bigint[],boolean)'::regprocedure, true, false, false, false" in values,
            "STORE must remain an app-only invoker")
    require("public.imap_batch_copy(bigint,bigint,bigint,bigint[],timestamptz[],bigint[])'::regprocedure, true, true, true, true, true" in values,
            "COPY must remain a scoped UTC definer")
    require("public.drive_bound_chunk_size_matches(bigint,bigint,bigint,bigint,text,text,bigint)'::regprocedure, true, true, true, true" in values,
            "Drive length comparison requires a scoped definer")

    predicate = "ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved')"
    roots = json.loads(files[manifest])["live_roots"]
    require([r["predicate"] for r in roots if (r["table"], r["column"]) == ("approval_requests", "payload")]
            == [predicate + " AND ar.payload->>'p_raw_ref' = p_sha256"], "approval MIME manifest drift")
    for name in ("blob_has_live_reference", "blob_live_catalog", "blob_gc_live_sources"):
        check_ref = "~ '^[0-9a-f]{64}$'" if name == "blob_live_catalog" else "= p_sha256"
        require(predicate + " AND ar.payload->>'p_raw_ref' " + check_ref in " ".join(installed[name][0].split()),
                f"{name} omits owner approval roots")
    reap = between(files[worker], "fn reap_orphan_with_lock", "object.delete().await")
    ordered(" ".join(reap.replace("\\\n", " ").split()), "pg_advisory_xact_lock(public.blob_gc_lock_key($1))",
            "FROM public.orphaned_message_blobs WHERE raw_ref = $1 FOR UPDATE",
            "AND NOT EXISTS (SELECT 1 FROM public.approval_requests ar WHERE ar.consumer_type = 'mail.external_send' "
            "AND ar.status IN ('pending','approved') AND ar.payload->>'p_raw_ref' = $1)", "self.check_lease")

    reserve = " ".join(installed["smtp_submission_reserve"][0].split())
    ordered(reserve, "public.smtp_submission_plan(", "public.blob_gc_lock_key(ref)", "ORDER BY k",
            "pg_advisory_xact_lock_shared(v_key)", "hashtextextended('ews-cutover:'", "ORDER BY k",
            "pg_advisory_xact_lock(v_key)", "ORDER BY u.id FOR UPDATE", "ORDER BY m.id FOR UPDATE",
            "public.smtp_submission_plan(", "IS DISTINCT FROM v_plan")
    ordered(files[transfer], "async fn copy_in_tx(", "FROM public.imap_batch_copy(", "if !mov {",
            "copy_selection(", "return copy_in_tx(", "INSERT INTO message_tags")
    require("INSERT INTO message_tags" not in files[transfer].split("return copy_in_tx(", 1)[0],
            "COPY still inserts a shared membership")
    return len(names)

count = check(inputs)
if sys.argv[1:]:
    for path, before, after in [
        (migration, " SET LOGGED;", " SET UNLOGGED;"),
        (migration, "s.id = v_sub.id AND s.user_id = v_sub.user_id", "s.id = v_sub.id"),
        (migration, "SMTP submission routing changed", "stale reducer"),
        (provision, "imap_store_deleted(bigint,bigint,bigint[],boolean)'::regprocedure, true, false",
                    "imap_store_deleted(bigint,bigint,bigint[],boolean)'::regprocedure, true, true"),
        (ownership, "app.smtp_submission_phase=dispatch", "app.smtp_submission_phase="),
        (provision, "AND matviewowner <> 'setjoin_worker'", ""),
        (manifest, "AND ar.payload->>'p_raw_ref'", "AND ar.payload ? 'evidence' AND ar.payload->>'p_raw_ref'"),
        (worker, "ar.payload->>'p_raw_ref' = $1", "ar.payload->>'p_raw_ref' <> $1"),
        (transfer, "return copy_in_tx(", "copy_in_tx("),
    ]:
        require(before in inputs[path], f"stale mutation fixture: {before}")
        try:
            check({**inputs, path: inputs[path].replace(before, after, 1)})
        except ValueError:
            continue
        sys.exit(f"V036 accepted broken {path}: {before}")
print(f"V036 verified {count} reducer definitions, role grants, durable queues and mail integrity")
PY
