#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
python3 -B - "$@" <<'PY'
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

if sys.argv[1:] not in ([], ["--self-test"]):
    sys.exit("Usage: check-v036-mail-integrity.sh [--self-test]")

def read(path):
    return Path(path).read_text(encoding="utf-8")

migration = "sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql"
internaldate = "sql/dbschema/V037__imap_append_internaldate.sql"
copy_path = "sql/reducers/imap_batch_copy.sql"
v036_copy_sha256 = "60ac06a570f7ab14e90ac1302c378fbc6ab428680fa5ad1cb858cf9c5abbc3f2"
predecessor = "sql/dbschema/V035__longtail_r1_consolidation_and_smtp_fence.sql"
provision = "scripts/provision-roles.sql"
ownership = "server/crates/pg/src/operator/schema/ownership.sql"
worker = "server/crates/worker-adapters/src/blob_gc.rs"
transfer = "server/crates/protocols/imap/src/transfer.rs"
manifest = "config/blob-reference-manifest.json"
upgrade = "docs/guides/UPGRADE.md"
loader = "scripts/load-test-schema.sh"
deployment = "scripts/deploy/unified-deployment-d2.sh"
preimage = "server/bins/mailctl/tests/schema_preimage.py"
rehearsal = "server/bins/mailctl/tests/v036_upgrade.py"
roles_test = "sql/tests/rls_role_model.pg"
policy = "sql/reducers/trg_drive_worm_policy_fn.sql"
inputs = {p: read(p) for p in (migration, internaldate, predecessor, provision, ownership, worker, transfer, manifest, upgrade,
                               loader, deployment, preimage, rehearsal, roles_test, policy)}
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

def check_internaldate(files, local, previous_copy, previous_digest):
    ddl = files[internaldate]
    expected = previous_copy
    for prefix in ("", "v_message."):
        header = f", {prefix}imap_append_message_id"
        expected = expected.replace(header + "\n", f"{header},\n            "
                                    f"{prefix}imap_internal_date, {prefix}imap_internal_zone\n")
    declaration = between(ddl, f"-- Source: {copy_path}", "DO $postcondition$").strip()
    require(declaration == expected, "V037 COPY must preserve receipt and copy the supplied date and zone")
    require(f"\n{declaration}\n" in files[copy_path] and all(
        text.count("CREATE OR REPLACE FUNCTION public.imap_batch_copy(") == 1
        for text in (ddl, files[copy_path])), "V037 COPY differs from the installed reducer")
    digest = hashlib.sha256(declaration.split("$$", 2)[1].encode()).hexdigest()

    addition = (
        "ALTER TABLE public.messages ADD COLUMN imap_internal_date timestamp(0) without time zone, "
        "ADD COLUMN imap_internal_zone text, ADD CONSTRAINT messages_imap_internal_date_check CHECK ( "
        "(imap_internal_date IS NULL AND imap_internal_zone IS NULL) OR "
        "(imap_internal_date IS NOT NULL AND imap_internal_zone IS NOT NULL "
        "AND EXTRACT(YEAR FROM imap_internal_date) BETWEEN 1 AND 9999 "
        "AND octet_length(imap_internal_zone)=5 "
        "AND imap_internal_zone COLLATE \"C\" ~ '^[+-]([01][0-9]|2[0-3])[0-5][0-9]$') ) NOT VALID;"
    )
    ledger = "INSERT INTO public.schema_migrations (version) VALUES (37);"
    ordered(" ".join(ddl.split()), "IF current_user <> session_user", "relowner = current_user::regrole",
            "IS DISTINCT FROM 'setjoin.schema.v1.771'", "pg_catalog.set_config('lock_timeout','5s',true)",
            "IF NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21840)",
            "OR NOT pg_catalog.pg_try_advisory_xact_lock(21322, 21848)",
            "LOCK TABLE public.schema_migrations IN SHARE ROW EXCLUSIVE MODE;",
            "(SELECT array_agg(version ORDER BY version) FROM public.schema_migrations) "
            "IS DISTINCT FROM ARRAY[" + ",".join(map(str, range(1, 37))) + "] THEN",
            "LOCK TABLE public.messages IN ACCESS EXCLUSIVE MODE;", "m.relrowsecurity AND m.relforcerowsecurity",
            "receipt.attname='received_at'", "-- V037 IMAP INTERNALDATE source.",
            "CREATE TEMP VIEW v037_copy_contract AS", "pg_catalog.replace(p.prosrc,chr(13),'')",
            "p.prosecdef AND p.proowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname='setjoin_worker')", "NOT g.is_grantable",
            "= ARRAY['setjoin_app','setjoin_owner','setjoin_worker']", "FROM pg_catalog.aclexplode(p.proacl)",
            f"IF NOT EXISTS ( SELECT FROM pg_temp.v037_copy_contract WHERE body_sha256='{previous_digest}' ) THEN",
            addition, f"-- Source: {copy_path}", "-- V037 IMAP INTERNALDATE target.",
            "m.relrowsecurity AND m.relforcerowsecurity",
            f"OR NOT EXISTS ( SELECT FROM pg_temp.v037_copy_contract WHERE body_sha256='{digest}' ) THEN",
            "DROP VIEW pg_temp.v037_copy_contract;", ledger)
    require(ddl.rstrip().endswith(ledger) and ddl.count("INSERT INTO public.schema_migrations") == 1,
            "V037 must record its ledger entry once and last")
    require(not re.search(r"\b(?:FROM|JOIN|UPDATE|INTO|ALTER TABLE)\s+(?:ONLY\s+)?(?:public\.)?messages\b",
                          " ".join(ddl.replace(declaration, "").split()).replace(addition, "", 1), re.I),
            "V037 may only add nullable metadata to messages")

    proofs = {}
    for stage in ("source", "target"):
        marker = f"V037 IMAP INTERNALDATE {stage}."
        block = between(ddl, f"-- {marker}", f"-- End {marker}")
        proof = " ".join(between(block, "  IF NOT (\n", "\n  ) THEN").split())
        require("IF NOT ( " + proof + " ) THEN RAISE EXCEPTION" in " ".join(local.split()),
                f"V037 {stage} differs in provisioning")
        inspection = between(files[ownership], f"-- {marker}", f"-- End {marker}")
        require(proof == " ".join(inspection.split()), f"V037 {stage} differs in inspection")
        proofs[stage] = proof
    ordered(proofs["source"], "pg_catalog.pg_partition_tree(", "a.attname IN ('imap_internal_date','imap_internal_zone')",
            "k.conname='messages_imap_internal_date_check'")
    ordered(proofs["target"], "pg_catalog.pg_partition_tree(", "('imap_internal_date','timestamp'::regtype,0)",
            "('imap_internal_zone','text'::regtype,-1)", "a.atttypid<>expected.typ", "a.atttypmod<>expected.mod",
            "a.attnotnull OR a.atthasdef OR a.atthasmissing", "a.attacl IS NOT NULL", "k.oid IS NULL",
            "pg_catalog.pg_get_expr(k.conbin,k.conrelid) IS DISTINCT FROM", "i.indisunique OR i.indisexclusion",
            "d.refobjsubid=a.attnum")
    gate = "EXISTS (SELECT FROM public.schema_migrations WHERE version = 37)"
    prefix = "(SELECT count(*) FROM public.schema_migrations WHERE version IN (35,36))"
    ordered(" ".join(local.split()), f"IF {gate} AND {prefix} <> 2 THEN RAISE EXCEPTION",
            f"IF {gate} THEN -- V037 IMAP INTERNALDATE target.", "ELSE -- V037 IMAP INTERNALDATE source.")
    ordered(" ".join(files[ownership].split()), f"AND CASE WHEN {gate} THEN {prefix} = 2 AND",
            "-- V037 IMAP INTERNALDATE target.", "WHEN EXISTS (SELECT FROM public.schema_migrations WHERE version = 35)",
            "-- V037 IMAP INTERNALDATE source.", "ELSE true END")
    return digest

def check(files):
    ddl = files[migration]
    cluster, local = files[provision].split("-- === SETJOIN_PROVISION_ROLES_DB_LOCAL_PASS ===")
    grant = between(cluster, "-- Begin function parameter grants.", "-- End function parameter grants.")
    grant = grant[grant.index("GRANT SET ON PARAMETER"):].strip()
    smtp = ["app.smtp_moderation_replay", "app.smtp_submission_phase", "app.smtp_vacation_creates"]
    names = ["app.drive_protection_write", *smtp]
    expected = "GRANT SET ON PARAMETER " + ", ".join(f'"{n}"' for n in names) + " TO setjoin_owner;"
    require(" ".join(grant.split()) == expected and grant in files[upgrade], "owner parameter grants drifted")
    require("GRANT SET ON PARAMETER" not in local.replace("requires cluster GRANT SET ON PARAMETER", ""),
            "owner pass must not grant cluster parameters")
    for script in (ddl, local):
        gate = between(script, "SELECT string_agg(setting, ', ' ORDER BY setting)", "END IF;")
        require(all(f"'{n}'" in gate for n in smtp)
                and "has_parameter_privilege('setjoin_owner', setting, 'SET') IS NOT TRUE" in gate
                and "ERRCODE = '42501'" in gate, "lost owner parameter precondition")
    require('-v ON_ERROR_STOP=1' in files[loader] and
            '$PG --single-transaction -f provision-roles.sql' in files[loader],
            "schema loader grants must be atomic")
    require('psql -Xw -v ON_ERROR_STOP=1 --single-transaction -f -' in files[deployment],
            "deployment grants must be atomic")
    require('"ON_ERROR_STOP=1"' in files[preimage] and
            files[preimage].count('load("--single-transaction", "--file", "-", stdin=local_grants)') == 3,
            "preimage grants must be atomic")
    ordered(local, "DO $v036_inputs$", "pg_catalog.aclexplode(c.relacl)", "pg_catalog.aclexplode(a.attacl)",
            "g.grantor <> c.relowner OR g.is_grantable", "V036 queue defaults and sequence.",
            "$v036_inputs$;", "GRANT USAGE ON SCHEMA public", "ON ALL TABLES IN SCHEMA public",
            "ON ALL FUNCTIONS IN SCHEMA public", "REVOKE EXECUTE ON ALL FUNCTIONS", "DO $v036_acl$")
    for script in (ddl, local):
        pre = between(script, "DO $v036_inputs$", "$v036_inputs$;")
        ordered(pre, "pg_catalog.to_regclass('public.schema_migrations') IS NULL",
                "WHERE version = 35", "CREATE TEMP TABLE v036_functions ON COMMIT DROP AS",
                "IF NOT EXISTS (SELECT FROM public.schema_migrations WHERE version = 36)",
                "v_owner = current_user::regrole", "WHERE oid = v_owner AND rolsuper",
                "NOT EXISTS (SELECT FROM public.users)",
                "pg_catalog.to_regprocedure(r.signature)", "pg_catalog.aclexplode(",
                "COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))",
                "g.grantor <> p.proowner OR g.is_grantable OR g.privilege_type <> 'EXECUTE'",
                "g.grantee IN (p.proowner, 'setjoin_app'::regrole, 'setjoin_worker'::regrole)",
                "r.worker_owned AND r.is_definer AND g.grantee = 'setjoin_owner'::regrole",
                "v_bootstrap AND p.proowner = v_owner AND g.grantee = 0",
                "RAISE EXCEPTION 'V036 unexpected owner, settings or privileges")
    ordered(ddl, "pg_try_advisory_xact_lock(21322, 21840)", "pg_try_advisory_xact_lock(21322, 21848)",
            "IS DISTINCT FROM ARRAY[" + ",".join(map(str, range(1, 36))) + "]",
            "DO $v036_inputs$", "AND r.signature IN ('public.drive_file_lock(bigint,bigint,text,bigint,bigint,text,integer)',",
            "'public.meeting_join(bigint,bigint)',",
            "'public.meeting_admit(bigint,bigint)'))", "$v036_inputs$;",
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
    ordered(ddl, "LOCK TABLE public.outbound_queue_hot IN ACCESS EXCLUSIVE MODE",
            "WHERE status IS NULL OR status NOT IN ('pending','deferred')",
            "ADD CONSTRAINT outbound_queue_hot_staging_check",
            "CHECK (status IS NOT NULL AND status IN ('pending','deferred'))",
            "CREATE TABLE public.smtp_outbound_claims (",
            "REFERENCES public.outbound_queue(id) ON DELETE RESTRICT",
            "ALTER TABLE public.smtp_outbound_claims FORCE ROW LEVEL SECURITY",
            "SET status = 'uncertain'", "WHERE q.status = 'sending'",
            "q.last_error IN ('reset by startup_recovery after crash','failed to mark delivered')",
            "q.last_error LIKE 'failed to mark delivered:%'",
            "CREATE OR REPLACE FUNCTION public.trg_outbound_queue_status_guard()",
            "CREATE TRIGGER outbound_queue_insert_guard BEFORE INSERT ON public.outbound_queue",
            "CREATE TRIGGER outbound_queue_delete_guard BEFORE DELETE ON public.outbound_queue")

    # Compare full marked declarations and bodies, including default arguments,
    # language and per-function settings. The mail import also carries its
    # exact overload drops and grants, with CREATE limited to the ownership transfer.
    imports = "sql/reducers/import_export.sql"
    projection = "sql/reducers/migration_apply_mail_object.sql"
    ordered(ddl, f"-- Source: {imports}", "DROP FUNCTION IF EXISTS public.import_message(",
            "DROP FUNCTION IF EXISTS public.import_message(", "CREATE OR REPLACE FUNCTION public.import_message(",
            "GRANT CREATE ON SCHEMA public TO setjoin_worker;", f"-- Source: {projection}",
            "CREATE OR REPLACE FUNCTION public.migration_apply_mail_object_v2(",
            "CREATE OR REPLACE FUNCTION public.migration_apply_mail_object(",
            "REVOKE CREATE ON SCHEMA public FROM setjoin_worker;")
    parts = source.split(ddl.split("-- End V036 canonical reducers.", 1)[0])
    installed = {}
    for path, section in zip(parts[1::2], parts[2::2]):
        if path in (imports, projection):
            if path == imports:
                start = "-- #19. Drop only the exact older forms."
                boundary = "GRANT CREATE ON SCHEMA public TO setjoin_worker;"
            else:
                start = "CREATE OR REPLACE FUNCTION public.migration_apply_mail_object_v2("
                boundary = "REVOKE CREATE ON SCHEMA public FROM setjoin_worker;"
            canonical = files[path][files[path].index(start):]
            require(section.strip() == canonical + "\n" + boundary, f"mail import or grants differ from {path}")
            section = "\n".join(re.findall(r"^CREATE OR REPLACE FUNCTION .*?^\$\$;", canonical, re.M | re.S))
        for statement in re.split(r"(?m)(?=^CREATE OR REPLACE (?:FUNCTION|VIEW) )", section.strip()):
            if not statement:
                continue
            match = re.match(r"CREATE OR REPLACE (FUNCTION|VIEW) (?:public\.)?(\w+)", statement)
            matches = (hashlib.sha256(statement.strip().encode()).hexdigest() == v036_copy_sha256
                       if path == copy_path else statement.strip() in files[path])
            require(match and statement.rstrip().endswith(";") and matches,
                    f"embedded definition differs from {path}")
            if match[1] == "FUNCTION":
                require(re.search(r"\bAS\s+(\$\w*\$).*?\1[^;]*;\s*\Z", statement, re.I | re.S),
                        f"incomplete function from {path}")
                installed.setdefault(match[2], []).append(statement.strip())

    # The APPEND header is nullable display metadata. V036 must not infer
    # it from stored MIME or introduce a second message identity.
    field = "imap_append_message_id"
    addition = f"ALTER TABLE public.messages ADD COLUMN {field} text;"
    ordered(ddl, "-- V036 IMAP APPEND source.", addition, "CREATE OR REPLACE FUNCTION public.imap_batch_copy(",
            "-- V036 IMAP APPEND target.", "INSERT INTO public.schema_migrations (version) VALUES (36);")
    require(ddl.count(addition)==1 and len(re.findall(rf"\b{field}\b", ddl))==5,
            "APPEND requires exactly one nullable column and one COPY projection")
    preamble = ddl.split("-- Source: sql/reducers/", 1)[0].replace(addition, "")
    require(not re.search(r"\b(?:FROM|JOIN|UPDATE|INTO|ALTER TABLE)\s+(?:ONLY\s+)?(?:public\.)?messages\b",
                          preamble, re.I), "APPEND DDL may inspect catalogs only")
    require({name for name, bodies in installed.items() if any(field in body for body in bodies)}
            == {"imap_batch_copy"}, "an unrelated reducer reads the APPEND header")
    copy = installed["imap_batch_copy"][0]
    ordered(copy, "public.ex13_lock_ics_mailbox(p_mailbox_id, true)",
            "ORDER BY m.id, m.received_at FOR UPDATE OF m",
            "SELECT array_agg(parts.total ORDER BY i.ord) INTO v_attachment_counts",
            "b.sha256 = a.blob_sha256 AND b.size_bytes = a.size_bytes",
            "g.blob_sha256 = a.blob_sha256 AND g.gc_state = 'purging'",
            "m.mailbox_id = p_mailbox_id AND parts.total = parts.live",
            "NOT m.has_attachments OR parts.total > 0",
            "m.size_bytes > 0 AND m.raw_ref COLLATE \"C\" ~ '^(inbound|blobs)/[0-9a-f]{64}$'",
            "cardinality(v_attachment_counts) IS DISTINCT FROM v_count",
            "UPDATE public.tags SET imap_uid_next", "UPDATE public.mailboxes mb SET used_bytes",
            "SELECT m.* INTO STRICT v_message FROM public.messages m",
            "m.mailbox_id = p_mailbox_id AND m.id = source_id AND m.received_at = source_received_at",
            "INSERT INTO public.messages (", "received_at, message_id, subject",
            "submission_handed_off, imap_append_message_id", ") VALUES (",
            "v_uid, source_received_at, v_message.message_id,", "v_message.body_text, v_message.body_html",
            "v_message.smime_issuer_cn, false, v_message.imap_append_message_id",
            "RETURNING id, received_at INTO STRICT destination_id, destination_received_at",
            "IF v_locked IS DISTINCT FROM v_attachment_counts[ordinal] THEN")
    copy_digest = hashlib.sha256(copy.split("$$", 2)[1].encode()).hexdigest()
    new_digest = check_internaldate(files, local, copy, copy_digest)
    digest_case = ("CASE WHEN EXISTS (SELECT FROM public.schema_migrations WHERE version = 37) "
                   f"THEN '{new_digest}' ELSE '{copy_digest}' END")
    for stage in ("source", "target"):
        contract = between(ddl, f"-- V036 IMAP APPEND {stage}.", f"-- End V036 IMAP APPEND {stage}.")
        proof = " ".join(between(contract, "  IF NOT (\n", "\n  ) THEN").split())
        role_proof = proof.replace(f"'{copy_digest}'", digest_case)
        require(role_proof in " ".join(local.split()) and role_proof in " ".join(files[ownership].split()),
                f"APPEND {stage} differs in provisioning or inspection")
        ordered(proof, "id.attname='message_id'", "m.relkind='p'", "m.relrowsecurity AND m.relforcerowsecurity",
                "id.atttypid='text'::regtype AND id.attnotnull",
                "pg_catalog.pg_partition_tree(m.oid)", "a.attname='imap_append_message_id' AND NOT a.attisdropped")
        if stage == "target":
            ordered(proof, "a.attnum IS NULL", "a.atttypid<>'text'::regtype",
                    "a.atttypmod <> -1 OR a.attcollation<>id.attcollation",
                    "a.attnotnull OR a.atthasdef OR a.atthasmissing", "a.attidentity<>'' OR a.attgenerated<>''",
                    "a.attnum=ANY(k.conkey)", "i.indisunique OR i.indisexclusion",
                    "a.attnum=ANY(i.indkey)", "d.objid=i.indexrelid", "d.refobjsubid=a.attnum",
                    "pg_catalog.aclexplode(a.attacl)", "public.imap_batch_copy(", copy_digest)
    ordered(local, "-- V036 IMAP APPEND target.", "-- V036 IMAP APPEND source.",
            "-- V037 IMAP INTERNALDATE target.", "-- V037 IMAP INTERNALDATE source.",
            "-- End V036 role inputs.", "ON ALL TABLES IN SCHEMA public")
    ordered(files[ownership], "CASE WHEN EXISTS (SELECT FROM public.schema_migrations WHERE version = 36) THEN",
            new_digest, copy_digest, "WHEN EXISTS (SELECT FROM public.schema_migrations WHERE version = 35) THEN",
            "a.attname='imap_append_message_id'", "ELSE true END")

    allocation = between(ddl, "-- V036 ERP allocation and migration.",
                         "-- End V036 ERP allocation and migration.")
    require(allocation in local, "ERP allocation checks differ in provisioning")
    indexes = " ".join(between(allocation, "  IF NOT (\n", "\n  ) THEN").split())
    require(indexes in " ".join(files[ownership].split()), "ERP operator checks differ")
    ordered(indexes, "c.relrowsecurity AND c.relforcerowsecurity",
            "('public.erp_statement_invoice_idx', false)",
            "('public.erp_bank_statement_full_invoice_uidx', true)",
            "i.indisready AND i.indisvalid AND i.indislive", "i.indisunique<>expected.full_match",
            "i.indnkeyatts<>3 OR i.indnatts<>3 OR i.indexprs IS NOT NULL",
            "pg_get_indexdef(i.indexrelid,1,false)<>'tenant_id'",
            "pg_get_indexdef(i.indexrelid,2,false)<>'company_id'",
            "pg_get_indexdef(i.indexrelid,3,false)<>'reconciled_invoice_id'",
            "CASE WHEN expected.full_match THEN '(reconciled_invoice_id IS NOT NULL)' END",
            "k.contype='u' AND k.convalidated AND NOT k.condeferrable",
            "pg_get_indexdef(i.indexrelid,3,false)='external_ref'",
            "t.tgenabled='O'", "t.tgname='erp_migration_batch_guard' AND t.tgtype=19",
            "a.attname='state'", "t.tgname='erp_migration_mapping_guard' AND t.tgtype=7")
    unique = ("CREATE UNIQUE INDEX erp_bank_statement_full_invoice_uidx "
              "ON public.erp_bank_statements (tenant_id, company_id, reconciled_invoice_id) "
              "WHERE reconciled_invoice_id IS NOT NULL;")
    ordered(" ".join(ddl.split()), "-- End V036 role inputs.", unique,
            "CREATE OR REPLACE FUNCTION public.erp_bank_statement_import(")
    require("CREATE UNIQUE INDEX erp_bank_statement_full_invoice_uidx" not in local,
            "role replay must not touch the full-allocation index")
    require(not re.search(r"\b(?:UPDATE|DELETE FROM|INSERT INTO|FROM)\s+public\.erp_bank_statements\b",
                          preamble, re.I), "index build must validate duplicates without modifying receipts")
    ordered(installed["erp_bank_statement_import"][0],
            "tenant_id=v_member.tenant_id AND company_id=v_member.company_id AND invoice_id=p_reconciled_invoice_id",
            "currency_code=p_currency_code AND total_minor=abs(p_amount_minor::numeric)",
            "ON CONFLICT DO NOTHING", "RETURNING statement_id INTO v_id",
            "IS NOT DISTINCT FROM", "tenant_id=v_member.tenant_id AND company_id=v_member.company_id",
            "external_ref=p_external_ref", "'Conflicting bank allocation' USING ERRCODE='23505'",
            "'Conflicting bank reference' USING ERRCODE='BZ040'", "RETURN v_id;",
            "public.erp_accounting_event(")
    ordered(installed["erp_migration_batch_guard"][0], "IF NEW.state='rolled_back' THEN",
            "IF EXISTS (", "m.tenant_id=OLD.tenant_id AND m.company_id=OLD.company_id AND m.batch_id=OLD.batch_id",
            "AND NOT EXISTS (", "m.entity_kind='party'", "p.tenant_id=m.tenant_id",
            "p.company_id=m.company_id AND p.party_id=m.target_id")
    ordered(installed["erp_migration_mapping_guard"][0], "AND NOT write_fenced FOR SHARE",
            "IF NEW.entity_kind='party' AND NEW.target_id>0 AND NOT EXISTS (",
            "p.tenant_id=NEW.tenant_id AND p.company_id=NEW.company_id AND p.party_id=NEW.target_id")
    ordered(installed["erp_intercompany_elimination_post"][0],
            "peer.tenant_id=c.tenant_id AND peer.company_id=c.company_id",
            "peer.group_code=g.group_code AND peer.currency_code=g.currency_code",
            "g.tenant_id=v_member.tenant_id AND g.company_id=v_member.company_id",
            "c.company_id <> g.company_id AND c.is_active FOR SHARE OF c")

    # A historical guard body is required for the history-only update.
    # New functions run only after every legacy row has been checked.
    previous = between(files[predecessor], "CREATE OR REPLACE FUNCTION public.eas_wipe_transition_guard()",
                       "CREATE OR REPLACE FUNCTION public.eas_partnership_apply(")
    prior = between(previous, "AS $$", "$$;")
    prior_digest = hashlib.sha256(prior.encode()).hexdigest()
    ordered(ddl, "LOCK TABLE public.eas_device_partnerships IN ACCESS EXCLUSIVE MODE",
            "DO $eas_source$", "eas_device_partnerships_policy_status_check", prior_digest,
            "-- V036 EAS evidence.", "-- V036 EAS enrollment.",
            "ADD COLUMN company_id bigint", 'ADD COLUMN wire_device_id text COLLATE "C"',
            "ADD COLUMN enrollment_generation numeric", "ADD COLUMN revocation_generation numeric",
            "ADD COLUMN policy_version numeric", "ADD COLUMN has_been_active boolean NOT NULL DEFAULT false",
            "DROP CONSTRAINT eas_device_partnerships_policy_status_check",
            "CHECK (policy_status IN ('offered','active','revoked','blocked','unprovisioned'))",
            "ADD CONSTRAINT eas_enrollment_binding", "policy_version) IN (0,5)",
            "policy_status NOT IN ('blocked','unprovisioned') OR company_id IS NOT NULL",
            "company_id > 0 AND wire_device_id ~ '^[A-Za-z0-9]{1,32}$'",
            "enrollment_generation BETWEEN 1 AND 18446744073709551615",
            "enrollment_generation = trunc(enrollment_generation)",
            "revocation_generation BETWEEN 1 AND 18446744073709551615",
            "revocation_generation = trunc(revocation_generation)",
            "policy_version BETWEEN 1 AND 18446744073709551615", "policy_version = trunc(policy_version)",
            "NOT has_been_active OR policy_key >= 2", "policy_status <> 'active' OR has_been_active",
            "SET LOCAL ROLE setjoin_worker;", "DO $eas_history$", "WHERE e.policy_key >= 2",
            "UPDATE public.eas_device_partnerships e SET has_been_active = true",
            "e.tenant_id=p.tenant_id AND e.user_id=p.user_id",
            "e.mailbox_id=p.mailbox_id AND e.device_id=p.device_id",
            "RETURNING to_jsonb(e) = (p.evidence ||", "count(*) FILTER (WHERE preserved)",
            "e.has_been_active IS DISTINCT FROM (e.policy_key >= 2)",
            "SET LOCAL ROLE NONE;", "VALIDATE CONSTRAINT eas_activation_history",
            "CREATE OR REPLACE FUNCTION public.eas_wipe_transition_guard()",
            "CREATE OR REPLACE FUNCTION public.eas_partnership_transition(",
            "CREATE OR REPLACE FUNCTION public.eas_partnership_apply(",
            "CREATE OR REPLACE FUNCTION public.eas_partnership_apply_bound(")
    require("DO $eas_history$" not in local, "grant repair cannot infer historical activations")
    require(not re.search(r"\b(?:DISABLE TRIGGER|NO FORCE ROW LEVEL SECURITY|DISABLE ROW LEVEL SECURITY|"
                          r"session_replication_role)\b", ddl, re.I), "EAS migration bypasses evidence protection")
    for marker in ("EAS evidence", "EAS enrollment contract", "Exchange receipt signatures", "enrollment and retention bodies"):
        contract = between(ddl, f"-- V036 {marker}.", f"-- End V036 {marker}.")
        require(contract in local, f"{marker} provisioning drift")
        proof = between(contract, "  IF NOT (\n", "\n  ) THEN")
        require(" ".join(proof.split()) in " ".join(files[ownership].split()),
                f"{marker} operator verification drift")
    evidence = between(ddl, "-- V036 EAS evidence.", "-- End V036 EAS evidence.")
    ordered(evidence, "c.relrowsecurity AND c.relforcerowsecurity",
            "pol.polname='eas_device_partnerships_select' AND pol.polcmd='r'",
            "pg_catalog.pg_get_expr(pol.polqual,pol.polrelid)",
            "g.grantor<>c.relowner OR g.is_grantable", "pg_catalog.aclexplode(a.attacl)",
            "t.tgenabled='O' AND t.tgtype=23 AND t.tgqual IS NULL",
            "trg_eas_mailbox_owner_guard", "t.tgattr::text='2 1 3'",
            "trg_eas_wipe_transition_guard", "t.tgattr::text=''",
            "eas_policy_phase", "eas_wipe_evidence", "eas_delivery_evidence",
            "pg_catalog.pg_get_constraintdef(k.oid) IS DISTINCT FROM wanted.definition")
    ordered(installed["eas_wipe_transition_guard"][0], "Immutable EAS binding",
            "NEW.policy_key < OLD.policy_key", "OLD.has_been_active AND NOT NEW.has_been_active",
            "Invalid EAS policy replacement", "public.ex13_lock_mailbox(",
            "l.access_state='active'", "Immutable EAS issuance history",
            "NEW.wipe_state,NEW.wipe_requested_by", "Wipe delivery must be committed")
    ordered(installed["eas_partnership_transition"][0], "public.ex13_lock_mailbox(",
            "Stale EAS binding", "EAS grant exhausted", "Device blocked",
            "v_row.policy_status := 'unprovisioned'", "v_row.policy_status := 'blocked'",
            "v_row.grant_generation <= 9223372036854775805",
            "v_row.policy_key + v_row.policy_key % 2 <= 4294967293",
            "v_row.has_been_active := true", "e.grant_generation = p_grant_generation")
    ordered(installed["eas_partnership_apply"][0], "p_policy_key bigint DEFAULT NULL",
            "SECURITY DEFINER", "public.eas_partnership_transition(")
    ordered(installed["eas_partnership_apply_bound"][0], "SECURITY DEFINER",
            'p_wire_device_id COLLATE "C"', "Invalid EAS binding", "public.eas_partnership_transition(")
    digest_checks = between(ddl, "-- V036 enrollment and retention bodies.",
                            "-- End V036 enrollment and retention bodies.")
    checked_bodies = set()
    for name in ("chat_channel_set_classification", "ex13_lock_mailbox", "eas_wipe_transition_guard",
                 "eas_partnership_transition", "eas_partnership_apply", "eas_partnership_apply_bound",
                 "drive_file_lock", "import_message", "migration_apply_mail_object_v2", "migration_apply_mail_object",
                 "drive_file_put_version", "trg_drive_vc_refcount_inc_fn", "drive_worm_policy",
                 "jmap_calendar_event_get", "jmap_calendar_event_set_occurrence",
                 "identity_source_batch_begin", "jmap_email_set_update", "jmap_mailbox_query", "jmap_mailbox_query_changes",
                 "imap_vanished_uids_since", "jmap_email_recover", "erp_bank_statement_import",
                 "erp_migration_batch_guard", "erp_migration_mapping_guard", "erp_intercompany_elimination_post",
                 "smtp_submission_plan", "smtp_submission_send", "smtp_submit_resolved", "send"):
        candidates = installed[name]
        if name == "send":
            candidates = [s for s in candidates if "p_mode text," in s.split("$$", 1)[0]]
        require(len(candidates)==1, f"ambiguous body verification for {name}")
        statement = candidates[0]
        header, body, _ = statement.split("$$", 2)
        digest = hashlib.sha256(body.encode()).hexdigest()
        defaults = len(re.findall(r"\bDEFAULT\b", header, re.I))
        row = re.search(rf"\('public\.({name}\([^']*\))',\s*'{digest}', {defaults}\)", digest_checks)
        require(row, f"installed body or defaults do not match {name}")
        checked_bodies.add(row[1])

    ordered(digest_checks, "proname='import_message') = 1", "p.pronargdefaults<>wanted.defaults",
            "WHEN p.proname IN ('send','import_message') THEN 'bigint'",
            "WHEN p.proname='drive_file_lock' THEN '''soft''::text, NULL::bigint, NULL::bigint, NULL::text, 480'",
            "WHEN p.proname='import_message'",
            "NULL::bigint, NULL::text, NULL::bigint, NULL::bigint, NULL::timestamp with time zone",
            "p.proisstrict OR p.proretset OR p.prorettype<>'jsonb'::regtype",
            "pg_catalog.pg_get_expr(p.proargdefaults,0) IS DISTINCT FROM CASE p.proname",
            "WHEN 'identity_source_batch_begin' THEN 'NULL::uuid'",
            "WHEN 'jmap_calendar_event_get' THEN NULL::text",
            "WHEN 'jmap_calendar_event_set_occurrence' THEN '''{}''::jsonb, NULL::bigint, NULL::integer, false'",
            "WHEN 'jmap_email_set_update' THEN NULL::text",
            "WHEN 'jmap_mailbox_query' THEN 'NULL::jsonb, NULL::jsonb, 0, NULL::integer'",
            "WHEN 'jmap_mailbox_query_changes' THEN 'NULL::jsonb, NULL::jsonb, ''0''::text'")

    def acl(text):
        return between(text, "-- V036 function matrix.", "-- End V036 function matrix.")

    block = acl(ddl)
    require(block == acl(files[provision]), "provisioning differs from migration")
    queue = between(ddl, "-- V036 queue defaults and sequence.", "-- End V036 queue defaults and sequence.")
    queue = " ".join(between(queue, "IF NOT ", " THEN").split())
    ordered(queue, "seq.relpersistence = 'p'", "seq.relowner = ledger.relowner",
            "meta.seqincrement = 1 AND meta.seqcache = 1", "NOT meta.seqcycle",
            "pg_catalog.pg_get_serial_sequence('public.outbound_queue','id')::regclass = seq.oid",
            "count(DISTINCT c.oid) = 2", "a.attname = 'id'", "k.conkey = ARRAY[a.attnum]",
            "pg_catalog.pg_get_expr(d.adbin, d.adrelid) = format('nextval(%L::regclass)', seq.oid::regclass)",
            "s.last_value::numeric + s.is_called::integer <= meta.seqmax",
            "s.last_value::numeric + s.is_called::integer > greatest(0,",
            "max(id) FROM public.outbound_queue_hot", "max(id) FROM public.outbound_queue)",
            "public.outbound_queue_hot h JOIN public.outbound_queue q USING (id)")
    for path in (provision, ownership):
        require(queue in " ".join(files[path].split()), f"queue verification differs in {path}")
    drive = between(ddl, "-- V036 Drive trigger bindings.", "-- End V036 Drive trigger bindings.")
    require(drive in local, "installer Drive verification differs")
    bindings = " ".join(between(drive, "  IF NOT (\n", "\n  ) THEN").split())
    require(bindings in " ".join(files[ownership].split()), "operator Drive verification differs")
    ordered(bindings, "c.relrowsecurity AND c.relforcerowsecurity",
            "count(*) = 2 AND bool_and", "t.tgenabled = 'O'", "t.tgconstraint = 0 AND t.tgnargs = 0",
            "public.drive_version_chunks", "public.trg_drive_vc_refcount_inc_fn()",
            "t.tgname = 'trg_drive_vc_refcount_inc' AND t.tgtype = 5",
            "t.tgattr::text = '' AND t.tgqual IS NULL", "public.drive_spaces",
            "public.trg_drive_worm_policy_fn()", "t.tgname = 'trg_drive_worm_policy' AND t.tgtype = 17",
            "pg_catalog.pg_get_triggerdef(t.oid)", "AFTER UPDATE OF classification, retention_days, worm_mode",
            "FOR EACH ROW WHEN (((new.classification = ''gxp''::text)",
            "old.classification IS DISTINCT FROM new.classification",
            "old.retention_days IS DISTINCT FROM new.retention_days",
            "old.worm_mode IS DISTINCT FROM new.worm_mode")
    trigger = "CREATE OR REPLACE TRIGGER trg_drive_worm_policy"
    ordered(files[policy], "DO $policy_owner$", "PERFORM public.apply_worker_ownership(",
            "REVOKE ALL ON FUNCTION public.trg_drive_worm_policy_fn() FROM PUBLIC, setjoin_app;",
            "$policy_owner$;", trigger)
    require(trigger + files[policy].split(trigger,1)[1].rstrip() in ddl, "policy trigger differs from reload")
    require("apply_worker_ownership(" not in ddl, "migration cannot run the app-granting ownership helper")
    ordered(ddl, "CREATE OR REPLACE FUNCTION public.trg_drive_worm_policy_fn()",
            "-- End V036 canonical reducers.", trigger, "$v036_acl$;", "-- V036 retained Drive content.",
            "LOCK TABLE public.drive_file_versions, public.drive_version_chunks IN SHARE MODE",
            "SET LOCAL ROLE setjoin_worker;", "DO $drive_retention$",
            "current_setting('transaction_isolation') <> 'read committed'",
            "c.retain_until IS NOT NULL AND EXISTS", "s.classification='gxp'",
            "vc.scope_key=c.scope_key AND vc.chunk_sha256=c.sha256",
            "vc.stream='content' AND vc.scope_key IN ('g','s'||s.id)",
            "FROM pg_temp.v036_drive_keys ORDER BY scope_key,sha256",
            "pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(",
            "'drive-chunk:'||v_key.scope_key||':'||v_key.sha256,0",
            "ORDER BY c.scope_key,c.sha256 FOR UPDATE OF c;",
            "prior_until=c.retain_until, prior_applied=c.worm_applied_until",
            "LEFT JOIN LATERAL public.drive_worm_policy(c.scope_key,c.sha256)",
            "c.retain_until IS NOT NULL", "NOT isfinite(k.deadline)",
            "isfinite(k.prior_applied) AND k.deadline < k.prior_applied",
            "UPDATE public.drive_chunks c", "retain_until=k.deadline",
            "CASE WHEN k.mode='governance' AND isfinite(k.prior_applied)",
            "c.scope_key=k.scope_key AND c.sha256=k.sha256",
            "c.retain_until=k.prior_until AND c.worm_applied_until IS NOT DISTINCT FROM k.prior_applied",
            "k.deadline>now()", "k.mode='compliance' OR NOT isfinite(k.prior_applied)",
            "$drive_retention$;", "SET LOCAL ROLE NONE;", "DROP TABLE pg_temp.v036_drive_keys;",
            "INSERT INTO public.schema_migrations (version) VALUES (36);")
    require("v036_drive_keys" not in local and "$drive_retention$" not in local,
            "re-provisioning must never clear a later acknowledgement")
    checkpoint = between(ddl, "-- V036 outbound delivery checkpoints.", "-- End V036 outbound delivery checkpoints.")
    require(checkpoint in files[provision], "checkpoint role repair differs from migration")
    checks = " ".join(between(checkpoint, "  IF NOT (\n", "\n  ) THEN").split())
    require(checks in " ".join(files[ownership].split()), "operator checkpoint inspection differs")
    ordered(checks, "pg_catalog.aclexplode(c.relacl)", "pg_catalog.aclexplode(a.attacl)",
            "fk.confdeltype = 'r'", "t.tgrelid = pg_catalog.to_regclass('public.outbound_queue')",
            "t.tgfoid = pg_catalog.to_regprocedure('public.trg_outbound_queue_status_guard()')",
            "t.tgenabled = 'O'", "t.tgqual IS NULL AND t.tgattr::text = ''",
            "('outbound_queue_insert_guard',7)", "('outbound_queue_delete_guard',11)",
            "('outbound_queue_status_guard',19)")
    ordered(block, "GRANT CREATE ON SCHEMA public TO setjoin_worker",
            "ALTER FUNCTION %s OWNER TO setjoin_worker", "REVOKE CREATE ON SCHEMA public FROM setjoin_worker",
            "REVOKE ALL ON FUNCTION %s FROM PUBLIC, setjoin_app, setjoin_worker",
            "IF v_fn.app_entry THEN", "IF v_fn.worker_entry THEN")
    ordered(files[provision], "AND matviewowner <> 'setjoin_worker'", "IF NOT v_had_create THEN",
            "GRANT CREATE ON SCHEMA public TO setjoin_worker",
            "ALTER MATERIALIZED VIEW public.antiphish_contact_graph OWNER TO setjoin_worker",
            "IF NOT v_had_create THEN", "REVOKE CREATE ON SCHEMA public FROM setjoin_worker")
    ordered(block, "r.signature::regprocedure AS fn FROM pg_temp.v036_functions",
            "IF v_fn.worker_owned AND v_fn.is_definer THEN",
            "GRANT EXECUTE ON FUNCTION %s TO setjoin_owner", "REVOKE ALL ON FUNCTION %s FROM setjoin_owner",
            "SELECT r.signature INTO v_bad", "cardinality(p.proconfig) IS DISTINCT FROM",
            "bool_and(g.grantor = p.proowner AND g.privilege_type = 'EXECUTE' AND NOT g.is_grantable)",
            "array_agg(g.grantee ORDER BY g.grantee) = ARRAY(",
            "('setjoin_app'::regrole::oid, r.app_entry)", "('setjoin_worker'::regrole::oid, r.worker_entry)",
            "('setjoin_owner'::regrole::oid, r.worker_owned AND r.is_definer)",
            "FROM pg_catalog.aclexplode(p.proacl) g) IS NOT TRUE", "DROP TABLE pg_temp.v036_functions")
    inspection = between(block, "SELECT r.signature INTO v_bad FROM pg_temp.v036_functions r",
                         "ORDER BY r.signature LIMIT 1")
    require(" ".join(inspection.split()) in " ".join(files[ownership].split()),
            "operator function privilege inspection differs")
    values = between(ddl, "CREATE TEMP TABLE v036_functions ON COMMIT DROP AS\n  SELECT * FROM (VALUES\n",
                     "\n  ) AS expected(signature,")
    require(values in local and values in files[ownership] and "WHERE version = 36" in files[ownership],
            "late-bound operator matrix differs")
    require("WHERE version = 36" in files[provision], "unguarded V036 repair")
    names = re.findall(r"^    \('public\.(\w+)\(", values, re.M)
    require(Counter(names) == Counter({n: len(fns) for n, fns in installed.items()}),
            "reducer and ACL counts differ")
    ordered(files[rehearsal], "OR ({CA_AUTHORITY}) IS NOT TRUE",
            'run(failure="V036 fixture ledger fault (SQLSTATE P0001)")', "installed_snapshot = snapshot(dsn)",
            "exercise_ca_promotion(app, worker)", 'run("provision-roles")',
            "exercise_ca_promotion(app, worker)", '"ca_lockout_guard.sql",',
            '"ca_signin_log_append.sql",', '"ca_signin_log_prune.sql",',
            '"ca_coverage_report.sql",', '"ca_policy_impact.sql",',
            '"ca_policy_promote.sql",', "exercise_ca_promotion(app, worker)",
            'run("provision-roles")', "exercise_ca_promotion(app, worker)")
    require(files[rehearsal].count("    exercise_partition_rotation(owner, app, worker)") == 2,
            "check partition rotation before and after repair")
    ordered(files[rehearsal], "def exercise_partition_rotation(owner, app, worker):",
            "current_user=session_user AND current_user='setjoin_owner'",
            "for runtime in (app, worker):", "position('42501' in SQLERRM)",
            "SET LOCAL TIME ZONE 'Asia/Kathmandu'", "pg_get_expr(c.relpartbound,c.oid)",
            "rotation replaced a leaf", "installed_snapshot = snapshot(dsn)",
            "exercise_partition_rotation(owner, app, worker)", "exercise_recovery_journal(app)",
            "exercise_erp_contract(dsn, app)")
    ordered(installed["create_monthly_partitions"][0],
            "public.create_monthly_partitions(p_months_ahead INT DEFAULT 1)",
            "SET search_path = pg_catalog, public, pg_temp",
            "date_trunc('month', now() AT TIME ZONE 'UTC')",
            "CREATE TABLE public.%I PARTITION OF public.%I FOR VALUES FROM (%L) TO (%L)",
            "to_char(v_start,", "00:00:00+00", "to_char(v_end,", "00:00:00+00")
    for signature in ("create_monthly_partitions(integer)",
                      "jmap_mailbox_parent_valid(bigint,bigint,bigint)",
                      "jmap_email_set_update(bigint,jsonb)",
                      "jmap_mailbox_query(bigint,jsonb,jsonb,integer,integer)",
                      "jmap_mailbox_query_changes(bigint,jsonb,jsonb,text)",
                      "jmap_mailbox_set_create(bigint,jsonb)", "jmap_mailbox_set_update(bigint,jsonb)",
                      "jmap_mailbox_set_destroy(bigint,bigint[])",
                      "jmap_calendar_event_get(bigint,bigint[])",
                      "jmap_calendar_event_query(bigint,jsonb,jsonb,integer,integer)",
                      "jmap_calendar_event_set_update(bigint,jsonb)",
                      "jmap_contact_query(bigint,jsonb,jsonb,integer,integer)"):
        require(f"('public.{signature}', true, true, false, false, false, NULL)" in values,
                f"{signature} must remain an app and worker invoker")
    ordered(installed["jmap_contact_query"][0], "ab.mailbox_id = $1",
            "c.display_name ASC, c.id ASC", "WHERE %s ORDER BY %s LIMIT %s OFFSET %s",
            "v_where, v_order, p_limit, p_position", "USING p_mailbox_id")
    definers = re.findall(r"\('(public\.\w+\([^']*\))', (true|false), true, true, true,", values)
    mail_args = ("bigint,uuid,text,text,text,text,text,bigint,text,text,text,text,jsonb,jsonb,jsonb,"
                 "text,text,text,text,bigint,boolean,boolean,text,timestamptz")
    projections = (f"public.migration_apply_mail_object_v2({mail_args},timestamptz)",
                   f"public.migration_apply_mail_object({mail_args})")
    exclusions = between(local, "ON ALL FUNCTIONS IN SCHEMA public", ") AS exact_worker(signature)")
    settle = "public.dmarc_report_settle(text,text,text[],text,text,text[],text)"
    require(f"('{settle}', false, true, false, false, false, NULL)" in values
            and f"('{settle}')" in exclusions and f"('{settle}', false, true)" in files[roles_test],
            "DMARC report settlement must remain worker-only")
    ordered(installed["dmarc_report_settle"][0], "SECURITY INVOKER",
            "SET search_path = pg_catalog, public, pg_temp", "public.rls_caller_is_privileged()",
            "DELETE FROM public.dmarc_reports", "r.report_uri", "r.xmin", "r.ctid",
            "v_deleted <> pg_catalog.cardinality(p_versions)", "INSERT INTO public.outbound_queue", "RETURNING q.id")
    ordered(ddl, "LOCK TABLE public.journaling_envelopes", "INTO STRICT v_digest_key",
            "IF v_digest_key <> 'journaling_envelopes_tenant_id_journal_mailbox_id_report_sh_key'",
            "DROP CONSTRAINT journaling_envelopes_tenant_id_journal_mailbox_id_report_sh_key RESTRICT", "LOCK TABLE public.tls_rpt_sessions",
            "ADD COLUMN policy_evidence jsonb NOT NULL DEFAULT '{}'::jsonb",
            "DROP INDEX public.tls_rpt_sessions_uniq_idx RESTRICT",
            "CREATE UNIQUE INDEX tls_rpt_sessions_uniq_idx", "report_date, policy_type,",
            "pg_catalog.sha256(pg_catalog.jsonb_send(policy_evidence))")
    ordered(between(files[rehearsal], "def rehearse(", "def main("),
            "exercise_report_constraints(dsn, owner, run)", "exercise_reports(app, worker)",
            "exercise_report_race(worker, worker_race)", '"dmarc_report_settle.sql",',
            "exercise_reports(app, worker)")
    ca_view = (
        "CREATE OR REPLACE VIEW public.ca_runtime_policies WITH (security_barrier = true) AS "
        "SELECT id, name, priority, state, scope_type, scope_target, exclude_users, exclude_groups, "
        "conditions, actions FROM public.conditional_access_policies "
        "WHERE deleted_at IS NULL AND state IN ('on', 'report_only') OFFSET 0;"
    )
    ordered(" ".join(files["sql/reducers/ca_coverage_report.sql"].split()), ca_view,
            "REVOKE ALL ON TABLE public.ca_runtime_policies FROM PUBLIC, setjoin_app, setjoin_worker;",
            "GRANT SELECT ON TABLE public.ca_runtime_policies TO setjoin_app;")
    ordered(" ".join(ddl.split()), "-- V036 conditional access inputs.", ca_view,
            "-- V036 conditional access grants.", "-- V036 conditional access target.",
            "INSERT INTO public.schema_migrations (version) VALUES (36);")
    ordered(local, "-- V036 conditional access inputs.", "ON ALL TABLES IN SCHEMA public",
            "ON ALL SEQUENCES IN SCHEMA public", "-- V036 conditional access grants.",
            "-- V036 conditional access target.")
    ca_checks = {}
    for stage in ("inputs", "grants", "target"):
        label = f"V036 conditional access {stage}."
        start, end = f"-- {label}", f"-- End {label}"
        ca_checks[stage] = " ".join(between(ddl, start, end).split())
        require(ca_checks[stage] == " ".join(between(local, start, end).split()),
                f"conditional access {stage} differ on repair")
    ordered(ca_checks["inputs"], "pg_catalog.aclexplode(c.relacl)", "pg_catalog.aclexplode(a.attacl)",
            "g.grantor <> c.relowner OR g.is_grantable",
            "g.grantee NOT IN (c.relowner, 'setjoin_app'::regrole, 'setjoin_worker'::regrole)",
            "RAISE EXCEPTION 'V036 unexpected conditional access relation privileges'")
    tables = "public.conditional_access_policies, public.ca_signin_log"
    sequences = "public.conditional_access_policies_id_seq, public.ca_signin_log_id_seq"
    ordered(ca_checks["grants"],
            f"REVOKE ALL ON TABLE {tables}, public.ca_runtime_policies FROM PUBLIC, setjoin_app, setjoin_worker;",
            f"REVOKE ALL ON SEQUENCE {sequences} FROM PUBLIC, setjoin_app, setjoin_worker;",
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {tables} TO setjoin_worker;",
            f"GRANT SELECT, USAGE ON SEQUENCE {sequences} TO setjoin_worker;",
            "GRANT SELECT ON TABLE public.ca_runtime_policies TO setjoin_app;")
    ca_proof = between(ca_checks["target"], "IF NOT (", ") THEN").strip()
    ordered(ca_proof, "'public.ca_runtime_policies', 'v', 'setjoin_app'::regrole, ARRAY['SELECT']",
            "g.grantor = c.relowner AND g.grantee = expected.grantee AND NOT g.is_grantable",
            "pg_catalog.aclexplode(a.attacl)", "pg_catalog.has_sequence_privilege('setjoin_app'",
            "pg_catalog.has_any_column_privilege('setjoin_app'", "c.relrowsecurity AND c.relforcerowsecurity",
            "NOT EXISTS (SELECT FROM pg_catalog.pg_policy WHERE polrelid = c.oid)",
            "t.tgname = 'ca_signin_log_append_only_trg'", "v.reloptions = ARRAY['security_barrier=true']",
            "pg_catalog.pg_relation_is_updatable(v.oid, true) = 0", "pg_catalog.pg_get_viewdef(v.oid, false)")
    require(ca_proof in " ".join(files[ownership].split()), "operator conditional access proof differs")
    ca_guard = "ca_lockout_guard(text,text,jsonb,jsonb,jsonb)"
    ca_revalidate = "ca_revalidate_active_lockout_policies()"
    ca_reach = "rust_ca_policy_impact_reach(bigint,bigint,text,text[])"
    for signature in ("ca_policy_impact(bigint,text,text)", "ca_policy_promote(bigint,bigint)",
                      "ca_signin_log_append(jsonb)", "ca_signin_log_prune(integer)",
                      "ca_coverage_report()", ca_reach, ca_guard, ca_revalidate):
        name = signature.split("(")[0]
        definer = signature == ca_revalidate
        flags = "true, true" if definer else "false, false"
        require(f"('public.{signature}', false, true, {flags}, false, NULL)" in values
                and f"('public.{signature}')" in exclusions, f"incorrect worker-only ACL for {signature}")
        if not definer:
            require(f"('public.{signature}', false, true)" in files[roles_test],
                    f"missing worker-only invoker test for {signature}")
        require(len(installed.get(name, [])) == 1, f"missing or ambiguous CA reducer: {signature}")
        statement = installed[name][0]
        reducer = {ca_reach: "ca_policy_impact", ca_revalidate: "ca_lockout_guard"}.get(signature, name)
        callers = "setjoin_worker, setjoin_owner" if definer else "setjoin_worker"
        ordered(files[f"sql/reducers/{reducer}.sql"], statement,
                f"REVOKE ALL ON FUNCTION public.{signature} FROM PUBLIC, setjoin_app;",
                f"GRANT EXECUTE ON FUNCTION public.{signature} TO {callers};")
        header, body, tail = statement.split("$$", 2)
        security = "DEFINER" if definer else "INVOKER"
        require(f"SECURITY {security}" in header + tail
                and re.search(r"SET search_path = pg_catalog, public, pg_temp(?:\s+AS\s*|;)$",
                              header if "SET search_path" in header else tail),
                f"unpinned or incorrect execution context for {signature}")
        if signature in (ca_guard, ca_revalidate):
            require("rls_caller_is_privileged" not in body, f"app-triggered checks blocked by {signature}")
        if signature != ca_revalidate:
            first = re.sub(r"--[^\n]*", "", body).partition("BEGIN")[2]
            guard = ("IF NOT EXISTS ( SELECT 1 FROM pg_catalog.pg_roles r "
                     "WHERE r.rolname = current_user AND (r.rolbypassrls OR r.rolsuper) )"
                     if signature == ca_guard else "IF NOT public.rls_caller_is_privileged()")
            require(" ".join(first.split()).startswith(
                guard + " THEN RAISE EXCEPTION 'insufficient privilege for worker-only reducer' "
                "USING ERRCODE = '42501'; END IF;"),
                f"{signature} must reject stale app grants first")
    require("{CA_RAW}, {CA_REACH}, {CA_GUARD} TO setjoin_app" in files[rehearsal],
            "the upgrade must test stale app execution of the lockout guard")
    ordered(installed["ca_revalidate_active_lockout_policies"][0],
            "public.conditional_access_policies%ROWTYPE", "PERFORM public.ca_reachability_fence();",
            "FROM public.conditional_access_policies", "state = 'on'", "scope_type = 'global'",
            "deleted_at IS NULL", "ORDER BY id", "PERFORM public.ca_lockout_guard(")
    ordered(installed["ca_lockout_guard"][0], "PERFORM public.ca_reachability_fence();",
            "public.ca_grant_discriminators_valid(p_actions)", "p_state <> 'on'", "p_scope_type <> 'global'",
            "jsonb_array_elements(p_actions->'grants')", "IN ('block', 'step_up')",
            "FROM public.system_config", "FROM public.admin_role_assignments ara",
            "JOIN public.users u ON u.id = ara.user_id AND u.enabled", "ara.expires_at IS NULL",
            "ara.eligible = FALSE", "public.admin_assignment_active(ara.eligible, ara.activated_until)",
            "jsonb_array_elements_text(p_exclude_users)", "jsonb_array_elements_text(v_break_glass)",
            "FROM public.user_group_members", "jsonb_array_elements_text(p_exclude_groups)",
            "IF v_reachable_count = 0 THEN", "ERRCODE = 'BZ080'")
    unexpired = "AND (ara.expires_at IS NULL OR ara.expires_at > now())"
    ordered(" ".join(installed["ca_policy_impact"][0].split()),
            f"WHERE ara.user_id = l.user_id {unexpired} )", "AS would_block_admins",
            "SELECT DISTINCT l.user_id", f"WHERE ara.user_id = u.id {unexpired} ) AS is_admin",
            "HAVING COUNT(*) = COUNT(id)", "ERRCODE = '22000'")
    ordered(installed["rust_ca_policy_impact_reach"][0], "public.admin_org_wide_grant(",
            "public.rust_ca_policy_row_reach(", "IF p_list_window IS NULL THEN", "RETURN NOT EXISTS",
            "SELECT DISTINCT l.user_id", "FROM public.ca_signin_log", "l.would_decision = 'block'",
            "public.admin_can_reach_perm(p_actor, blocked.user_id, p_perms) IS NOT TRUE")
    ordered(installed["ca_policy_promote"][0], "PERFORM public.ca_reachability_fence();", "FOR UPDATE;",
            "IF v_state = 'on' THEN", "'would_block_users', 0", "PERFORM public.ca_lockout_guard(",
            "COUNT(*), COUNT(DISTINCT l.user_id)", "HAVING COUNT(*) = COUNT(u.id)", "ERRCODE = '22000'",
            "UPDATE public.conditional_access_policies", "'would_block_snapshot', v_block_events",
            "public.audit_write(", "public.ca_notify_policy_change(", "'would_block_users', v_block_users")
    for signature in projections:
        require(f"('{signature}', false, true, true, true, false, NULL)" in values
                and f"('{signature}')" in exclusions, f"missing worker-only projection: {signature}")
        ordered(files[projection], f"ALTER FUNCTION {signature} OWNER TO setjoin_worker;",
                f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC, setjoin_app;",
                f"GRANT EXECUTE ON FUNCTION {signature} TO setjoin_worker, setjoin_owner;")
    definer_names = {sig.split("(")[0].removeprefix("public.") for sig, _ in definers}
    require(definer_names == {"admin_reset_password", "agent_mail_draft_pending_approval",
            "agent_pending_action_execution_policy", "drive_export_approval_decide",
            "exchange_assessment_delete_finalize", "exchange_assessment_publish_signed",
            "identity_source_rebind_preview", "identity_transition_execute",
            "office_save_accept", "office_wopi_lock_apply",
            "chat_ediscovery_message_json", "guest_active_preview", "guest_transfer",
            "revoke_user_sessions", "rust_compliance_chat_command",
            "blob_live_catalog", "ca_revalidate_active_lockout_policies", "chat_channel_set_classification",
            "eas_partnership_apply", "eas_partnership_apply_bound", "drive_bound_chunk_size_matches",
            "drive_member_grant", "drive_share_approval_decide", "drive_space_members_list", "drive_worm_pending",
            "erp_bank_statement_import", "erp_intercompany_elimination_post",
            "guest_set_status", "identity_source_batch_begin", "imap_batch_copy", "meeting_join_request_create",
            "calendar_lock_rsvp_grant", "jmap_calendar_event_set_occurrence", "jmap_calendar_share_set", "mail_draft_replace",
            "mail_draft_submission_authorize",
            "meeting_join_request_poll", "meeting_local_capture_lease_expire", "meeting_participant_event",
            "migration_apply_mail_object_v2", "migration_apply_mail_object",
            "trg_drive_vc_refcount_inc_fn", "trg_drive_worm_policy_fn"}, "unexpected worker definer inventory")
    require({sig for sig,app in definers if app=="false"} ==
            {*projections, "public.blob_live_catalog()", f"public.{ca_revalidate}",
             "public.chat_channel_set_classification(bigint,bigint,text)",
             "public.identity_source_batch_begin(bigint,bigint,uuid,jsonb,jsonb,uuid)",
             "public.chat_ediscovery_message_json(bigint)", "public.meeting_local_capture_lease_expire(integer)",
             "public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz)",
             "public.trg_drive_worm_policy_fn()"}, "unexpected app grant on a V036 private definer")
    private = "public.revoke_user_sessions_internal(bigint,text,text,bigint,text,text)"
    require(f"('{private}', false, true, true, false, false, NULL)" in values,
            "session revocation body must stay worker-only")
    for signature in (private, "public.chat_ediscovery_message_json(bigint)",
                      "public.meeting_local_capture_lease_expire(integer)"):
        require(f"('{signature}')" in exclusions, f"missing worker-only exclusion for {signature}")
    for path, signature in (
        ("chat_ediscovery_read", "public.chat_ediscovery_message_json(bigint)"),
        ("meeting_local_capture", "public.meeting_local_capture_lease_expire(integer)"),
    ):
        ordered(files[f"sql/reducers/{path}.sql"], "DO $worker_only$",
                f"PERFORM public.apply_worker_ownership('{signature}'::regprocedure);",
                f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC, setjoin_app;", "$worker_only$;")
    for name, actor in (
        ("guest_set_status", "p_admin_user_id"), ("guest_active_preview", "p_user_id"),
        ("guest_transfer", "p_actor_user_id"), ("meeting_join_request_create", "p_user_id"),
        ("drive_export_approval_decide", "p_actor"),
        ("admin_reset_password", "p_actor_id"), ("drive_share_approval_decide", "p_actor"),
        ("rust_compliance_chat_command", "p_actor"), ("rust_platform_sod_mode_set", "p_actor"),
        ("revoke_user_sessions", "p_user_id"),
    ):
        ordered(installed[name][0], "BEGIN", "NOT public.rls_caller_is_privileged()",
                f"NULLIF(current_setting('app.current_user_id', true), '')::bigint IS DISTINCT FROM {actor}",
                "ERRCODE = '42501'")
    ordered(installed["guest_set_status"][0], "p_admin_user_id IS NULL AND p_action = 'expire'",
            "AND public.rls_caller_is_privileged();", "BEGIN", "ERRCODE = '42501'",
            "PERFORM admin_authority_fence()")
    ordered(installed["rust_platform_sod_mode_set"][0], "public.admin_authority_fence()",
            "public.admin_org_wide_grant(p_actor, ARRAY['security.write']) IS NOT TRUE",
            "ERRCODE = '42501'", "public.feature_registry_lock()")
    ordered(installed["rust_compliance_chat_command"][0], "p_signed IS TRUE", "ERRCODE = '42501'")
    ordered(installed["meeting_join_request_create"][0], "IF p_user_id IS NOT NULL AND NOT",
            "public.meeting_activity_lock(", "state = 'pending'", "expires_at > now()",
            "(user_id IS NULL) = (p_user_id IS NULL)", "v_pending_count >= 100", "INSERT INTO meeting_join_requests")
    ordered(installed["agent_mail_upsert_draft"][0], "AND NOT m.is_deleted", "FOR UPDATE;",
            "public.agent_mail_draft_pending_approval(", "'pending_approval'", "UPDATE public.messages")
    ordered(installed["agent_mail_draft_pending_approval"][0], "public.rls_mailbox_in_scope(p_mailbox_id)",
            "a.consumer_type = 'mail.external_send' AND a.status = 'pending'",
            "a.payload->>'p_mailbox_id' = p_mailbox_id::text", "a.payload->>'p_source_message_id' = p_draft_id::text")
    batch = "public.identity_source_batch_begin(bigint,bigint,uuid,jsonb,jsonb,uuid)"
    require(f"('{batch}', false, true, true, true, false, NULL)" in values,
            "direct batch staging requires a private worker definer")
    ordered(files["sql/reducers/identity_source_batch_begin.sql"], "DO $batch_owner$",
            f"PERFORM public.apply_worker_ownership('{batch}'::regprocedure);",
            f"REVOKE ALL ON FUNCTION {batch} FROM PUBLIC, setjoin_app;",
            f"ALTER FUNCTION {batch}", "SET search_path = pg_catalog, public, pg_temp;", "$batch_owner$;")
    ordered(installed["identity_source_batch_begin"][0], "p_process_instance_id UUID DEFAULT NULL",
            "SECURITY DEFINER", "octet_length(p_remote_cursor::text) > 4096", "v_count > 500",
            "WHERE id = p_source_id", "FOR UPDATE;", "v_generation <> p_expected_generation",
            "l.process_instance_id = p_process_instance_id", "l.lease_until > statement_timestamp()",
            "state <> 'completed'", "RETURNING * INTO v_batch;", "v_replayed := NOT FOUND;",
            "v_batch.remote_cursor_digest <> v_cursor_digest", "v_batch.entry_count <> v_count",
            "IF v_replayed THEN", "PERFORM 1 FROM identity_source_inbox", "WHERE source_id = p_source_id",
            "AND batch_id = p_batch_id", "AND object_key = v_entry->>'objectKey'",
            "AND source_generation = p_expected_generation", "AND remote_cursor_digest = v_cursor_digest",
            "AND immutable_subject = v_entry->>'immutableSubject'", "AND sanitized_payload = v_entry->'payload'",
            "AND (v_batch.state <> 'completed' OR state IN ('applied','quarantined'));",
            "ELSE", "INSERT INTO identity_source_inbox", "ON CONFLICT (source_id, batch_id, object_key) DO NOTHING;",
            "END IF;", "IF NOT FOUND THEN", "ERRCODE = 'BZ240'", "END LOOP;",
            "count(*) FROM identity_source_inbox", "WHERE source_id = p_source_id AND batch_id = p_batch_id) <> v_count",
            "OR (v_replayed AND (SELECT count(DISTINCT value->>'objectKey')", "FROM jsonb_array_elements(p_entries)) <> v_count)",
            "ERRCODE = 'BZ240'", "IF NOT v_replayed THEN", "UPDATE identity_sources", "SET pending_cursor = p_remote_cursor",
            "WHERE id = p_source_id AND generation = p_expected_generation;", "END IF;",
            "'replayed',v_replayed")
    for signature in ("erp_bank_statement_import(bigint,bigint,text,date,bigint,text,text,bigint)",
                      "erp_intercompany_elimination_post(bigint,bigint,bigint,bigint,text,bigint,bigint)"):
        require(f"('public.{signature}', true, true, true, true, true, NULL)" in values,
                f"{signature} must remain a UTC worker definer")
    for name in ("erp_migration_batch_guard", "erp_migration_mapping_guard"):
        require(f"('public.{name}()', false, true, true, false, true, NULL)" in values,
                f"{name} must remain a private UTC worker invoker")
    bound_args = "bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric"
    for signature in ("eas_wipe_transition_guard()", "ex13_lock_mailbox(bigint,bigint,boolean,boolean)",
                      f"eas_partnership_transition({bound_args})"):
        require(f"('public.{signature}', false, true, true, false, false, NULL)" in values,
                f"{signature} must remain a worker-owned private invoker")
    for signature in ("eas_partnership_apply(bigint,bigint,text,bigint,bigint)",
                      f"eas_partnership_apply_bound({bound_args})"):
        require(f"('public.{signature}', true, true, true, true, true, NULL)" in values,
                f"{signature} must remain a UTC worker definer with both callers")
    for path in (roles_test, rehearsal):
        cases = between(files[path], "WITH expected(signature, app_entry) AS (VALUES", "SELECT ")
        tested = re.findall(r"\('(public\.\w+\([^']*\))', (true|false)\)", cases)
        require(Counter(tested)==Counter(definers), f"incomplete direct-grant proof in {path}")
    for signature in ("chat_messages_page(bigint,bigint,bigint,bigint,bigint)",
                      "drive_file_lock(bigint,bigint,text,bigint,bigint,text,integer)",
                      "import_message(bigint,bigint,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,"
                      "bigint,boolean,boolean,text,timestamptz,bigint,text,bigint,bigint,timestamptz)",
                      "drive_branch_resolve(bigint,bigint,text,text)",
                      "drive_file_put_version(bigint,bigint,text,bigint,text,bigint,jsonb,text,text,bigint)",
                      "drive_file_restore_prepare(bigint,bigint,jsonb)",
                      "drive_file_restore_source(bigint,bigint,bigint)",
                      "drive_file_restore_version(bigint,bigint,bigint,bigint,text,text,bigint)",
                      "drive_file_restore_version_with_manifest(bigint,bigint,jsonb)"):
        require(f"('public.{signature}', true, true, false, false, false, NULL)" in values
                and f"('public.{signature}', true, true)" in files[roles_test],
                f"{signature} must remain an app and worker invoker")
    for signature in ("drive_worm_policy(text,text)", "drive_space_worm_pending(bigint)"):
        require(f"('public.{signature}', false, true, false, false, false, NULL)" in values,
                f"{signature} must remain a worker-only invoker")
    require("('public.jmap_email_set_seen(bigint,bigint,text,bigint[],boolean[],text)', true, false, "
            "false, false, false, NULL)" in values, "Seen must remain an app-only invoker")
    update = installed["jmap_email_set_update"][0]
    require("DEFAULT" not in update.split("$$", 1)[0], "Email/set update requires an explicit patch")
    ordered(update, "SECURITY INVOKER", "FROM public.mailboxes WHERE id = p_mailbox_id FOR UPDATE",
            "FROM public.messages WHERE id = v_id AND mailbox_id = p_mailbox_id FOR UPDATE",
            "WHERE id = v_tag_id_chk AND mailbox_id = p_mailbox_id", "ERRCODE = 'BZ002'",
            "v_initial_tags := v_want_tags;", "IF NOT (v_tag_id = ANY(v_want_tags)) THEN",
            "IF v_add_group = 'location' THEN", "v_added_location := v_tag_id;",
            "v_new_primary := COALESCE(v_added_location, v_old_folder);",
            "ELSIF v_patch ? 'mailboxIds' THEN", "COALESCE(v_inbox_id, v_old_folder, v_want_tags[1])",
            "v_old_folder IS NULL AND v_initial_tags @> v_want_tags AND v_initial_tags <@ v_want_tags",
            "v_new_primary := NULL;", "SELECT * FROM cur EXCEPT SELECT * FROM want",
            "DELETE FROM public.message_tags", "AND m.mailbox_id = p_mailbox_id",
            "INSERT INTO public.message_tags", "PERFORM public.rule_rescue(",
            "public.bump_tag_mailbox_state(p_mailbox_id)", "IF v_changed THEN",
            "public.bump_email_state(p_mailbox_id)", "PERFORM public.append_email_change(",
            "PERFORM public.app_notify(")
    require("('public.jmap_email_set_update(bigint,jsonb)', true, true)" in files[roles_test],
            "Email/set invoker roles missing from the catalog test")
    ordered(installed["jmap_email_set_seen"][0], "v_actor IS DISTINCT FROM p_actor_user_id",
            "p_mailbox_id FOR UPDATE", "public.rls_mailbox_delegate_for_current_user(",
            "jsonb_build_object('keywords/$seen'", "public.jmap_email_set_update(")
    ordered(installed["chat_messages_page"][0], "p_user_id::text IS DISTINCT FROM v_actor",
            "m.channel_id = p_channel_id AND m.user_id = p_user_id",
            "p_since_seq > v_high_water", "ERRCODE='BZ011'")
    ordered(installed["drive_worm_policy"][0], "v.id AS version_id,v.file_node_id",
            "vc.stream='content'", "max(until_at)", "bool_or(worm_mode='compliance')",
            "a.version_id=f.version_id AND a.file_node_id=f.file_node_id",
            "m.id=a.message_id AND m.channel_id=a.channel_id", "ch.id=m.channel_id",
            "greatest(c.retain_until,r.until_at,",
            "CASE WHEN isfinite(c.worm_applied_until) THEN c.worm_applied_until END")
    ordered(installed["chat_channel_set_classification"][0],
            "public.rls_caller_is_privileged()", "PERFORM chat_access_audit(",
            "a.channel_id=m.channel_id AND a.message_id=m.id",
            "v.id=a.version_id AND v.file_node_id=a.file_node_id",
            "ORDER BY c.scope_key,c.sha256 FOR UPDATE OF c", "FROM public.drive_worm_policy(",
            "greatest(c.retain_until,v_until,v_drive_until", "v_worm='compliance' AND v_mode='compliance'")
    ordered(installed["trg_drive_vc_refcount_inc_fn"][0], "NEW.stream='content'",
            "DELETE FROM public.drive_upload_authorizations ua", "v.id=NEW.version_id",
            "v.merged_from_version_id IS NULL", "v.author_user_id::text=current_setting('app.current_user_id',true)",
            "ua.user_id=v.author_user_id AND ua.space_id=v.space_id AND ua.target_node_id=v.file_node_id",
            "ua.scope_key=NEW.scope_key AND ua.sha256=NEW.chunk_sha256",
            "ua.acl_epoch=g.epoch AND ua.expires_at>now()", "UPDATE public.drive_chunks SET ref_count=ref_count+1")
    ordered(installed["drive_file_put_version"][0], "actor does not match authenticated context",
            "v_saved_at+make_interval(days=>v_ret)>now()",
            "vc.version_id=v_vid AND vc.stream='content'", "GROUP BY vc.scope_key ORDER BY vc.scope_key",
            "ORDER BY m.c->>'sha256',m.ord")
    ordered(installed["drive_file_restore_source"][0], "public.drive_tree_lock(v_space)",
            "public.drive_require_node_mutation_capability(", "'scope',vc.scope_key",
            "vc.scope_key IN ('g',v_source.scope_key)", "vc.version_id=p_source_version_id")
    ordered(installed["drive_file_restore_prepare"][0], "public.drive_file_restore_source(",
            "pg_advisory_xact_lock(hashtextextended(", "public.drive_file_restore_version_with_manifest(")
    for name in ("drive_share_approval_decide", "drive_member_grant"):
        require("public.drive_space_worm_pending(" in installed[name][0], f"{name} lost pending gate")
    for signature in ("jmap_email_recover(bigint,bigint[])",
                      "imap_vanished_uids_since(bigint,bigint,bigint,boolean,bigint[])"):
        require(f"('public.{signature}', true, true, false, false, false, NULL)" in values,
                f"{signature} must remain an app and worker invoker")
    recover = installed["jmap_email_recover"][0]
    ordered(recover, "SECURITY INVOKER", "FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE",
            "SELECT m.received_at, m.size_bytes, m.imap_uid",
            "other.mailbox_id = p_mailbox_id AND other.id = v_id", "other.received_at <> m.received_at",
            "IF NOT check_quota(p_mailbox_id, v_size_bytes)", "v_had_inbox := public.rule_message_in_inbox(",
            "SELECT mt.tag_id INTO v_removed_tag", "t.mailbox_id = p_mailbox_id",
            "mt.message_id = v_id AND mt.received_at = v_received_at",
            "mt.is_primary AND t.exclusive_group = 'location'", "FOR UPDATE OF mt",
            "UPDATE public.messages SET is_deleted = FALSE", "AND mailbox_id = p_mailbox_id AND is_deleted",
            "PERFORM transition_message_location(v_id, v_received_at, 'Inbox', p_mailbox_id, 'user', FALSE)",
            "array_append(v_removed_tags, v_removed_tag)", "array_append(v_legacy_uids, v_imap_uid)",
            "v_new_state := bump_email_state(p_mailbox_id)", "PERFORM public.append_email_change(",
            "v_recovered_ids[v_idx], 'created'", "v_removed_tags[v_idx], v_legacy_uids[v_idx]")
    require(recover.count("bump_email_state(")==1 and recover.count("append_email_change(")==1,
            "recovery must keep one batch state and one journal append per recovered message")
    ordered(installed["imap_vanished_uids_since"][0],
            "LANGUAGE plpgsql STABLE SECURITY INVOKER", "v_scoped_mb IS DISTINCT FROM p_mailbox_id",
            "t.exclusive_group = 'location' AND t.name <> 'Inbox'", "JOIN public.tags t ON t.mailbox_id = m.id",
            "WHEN p_use_membership_uid THEN l.imap_uid", "WHEN j.op = 'created' THEN j.imap_uid",
            "l.tag_id = p_tag_id", "l.message_id = j.entity_id", "l.active = FALSE",
            "l.retired_modseq > v_since_modseq", "l.retired_modseq = j.state_seq + 1",
            "j.mailbox_id = p_mailbox_id", "j.state_seq > v_since_state AND j.state_seq <= v_current",
            "j.op = 'created' AND v_recovery_source AND l.imap_uid IS NOT NULL",
            "j.collection_id IN (p_tag_id, public.get_tag_id('Inbox', p_mailbox_id))",
            "array_agg(DISTINCT cand.uid ORDER BY cand.uid)", "cand.uid = ANY(p_known_uids)",
            "m.mailbox_id = p_mailbox_id", "mt.tag_id = p_tag_id", "mt.is_primary = TRUE")
    ordered(installed["jmap_mailbox_query"][0], "p_position   INT   DEFAULT 0", "p_limit      INT   DEFAULT NULL",
            "jmap_mailbox_state::TEXT INTO v_state FROM mailboxes WHERE id = p_mailbox_id",
            "t.mailbox_id = %s", "IF p_filter->'parentId' = 'null'::JSONB THEN", "AND t.parent_id IS NULL",
            "v_state := 'root1-' || v_state;", "ELSIF p_filter ? 'parentId'", "AND t.parent_id = %s",
            "'state', v_state,")
    ordered(installed["jmap_mailbox_query_changes"][0], "p_since_query_state  TEXT DEFAULT '0'",
            "v_roots BOOLEAN := COALESCE(p_filter->'parentId' = 'null'::JSONB, FALSE);",
            "IF NOT v_roots THEN", "v_since_state := p_since_query_state::BIGINT;",
            "FROM mailboxes WHERE id = p_mailbox_id", "ERRCODE = 'BZ006'",
            "CASE WHEN v_roots THEN 'root1-' ELSE '' END || v_current_state::TEXT",
            "v_roots AND p_since_query_state IS DISTINCT FROM v_query_state",
            "NOT v_roots AND v_since_state != v_current_state", "ERRCODE = 'BZ011'", "'newQueryState', v_query_state")
    ordered(" ".join(files[rehearsal].split()), 'roles = (root / "scripts/provision-roles.sql").read_bytes()',
            'hashlib.sha256(roles).hexdigest() == "c8181b1b087c30b9210c04af5e29a82f9567726daf2a43fc3facc9a292ab36d8"',
            '_, predecessor_grants = roles.decode("utf-8").split(LOCAL_PASS)',
            "with migration_owner(dsn) as owner, preserve_database(dsn, Path(tmp))",
            "rehearse(binary, dsn, owner, app, worker, predecessor_grants)")
    ordered(" ".join(files[rehearsal].split()), "load_owned_catalog(dsn, CATALOG[:35], local_grants=predecessor_grants)",
            "sql(dsn, SEED)",
            "archived = seed_archive_history(app, worker)",
            "old_token = cached_root_query(app)", "history = seed_ad_history(worker)",
            "pending = seed_open_page(worker)",
            "events = calendar_history(worker)", "check_stored_moves(app, worker, events, upgraded=False)",
            "OR ({MAILBOX_INVOKERS}) IS NOT TRUE", "OR ({DEFINERS}) IS NOT TRUE",
            'run(failure="V036 fixture ledger fault (SQLSTATE P0001)")',
            "cached_root_query(app) == old_token", "ad_evidence(worker) == history",
            "open_page_history(worker) == pending", "archive_history(worker) == archived",
            "check_stored_moves(app, worker, events, upgraded=False)",
            "output, late = apply_while_acknowledging(dsn, worker, run)",
            "exercise_root_query(app, old_token)", "exercise_ad_retry(worker, history)",
            "exercise_open_page(worker, pending)", "exercise_archive(app, worker, archived)",
            "exercise_batch_limits(worker, history)", "events = exercise_calendar(app, worker, events)",
            "exercise_replay_drift(dsn, owner, run)", "REVOKE EXECUTE ON FUNCTION {OCCURRENCE} FROM setjoin_app;",
            "inspect_target(owner, False, v035_valid=False)",
            "for _ in range(2):", 'run("provision-roles")', "exercise_root_query(app, old_token)",
            "exercise_ad_retry(worker, history)", "exercise_open_page(worker, pending)",
            "exercise_archive(app, worker, archived)", "check_stored_moves(app, worker, events, upgraded=True)",
            "replay_occurrence(app, worker, events)", "for _ in range(2):",
            "for reducer in (", '"drive_file_lock.sql"', '"import_export.sql"', '"migration_apply_mail_object.sql"',
            '"identity_source_batch_begin.sql"', '"jmap_mailbox.sql"', '"jmap_email.sql"',
            '"jmap_calendar.sql"', '"calendar_recurrence.sql"',
            '(ROOT / "sql/reducers" / reducer).read_text("utf-8")', 'sql(owner, DEFINERS) == "t"',
            'run("provision-roles")', "inspect_target(owner, True)", "exercise_root_query(app, old_token)",
            "exercise_ad_retry(worker, history)", "exercise_open_page(worker, pending)",
            "exercise_archive(app, worker, archived)", "check_stored_moves(app, worker, events, upgraded=True)",
            "replay_occurrence(app, worker, events)")
    ordered(installed["jmap_mailbox_parent_valid"][0], "STABLE SECURITY INVOKER",
            "v_max_depth CONSTANT INT := 64", "t.id <> ALL(a.visited)",
            "FROM ancestors WHERE parent_id IS NULL", "FROM subtree WHERE depth > v_max_depth")
    for fn in ("jmap_mailbox_set_create", "jmap_mailbox_set_update"):
        ordered(installed[fn][0], "FROM mailboxes WHERE id = p_mailbox_id FOR UPDATE",
                "public.jmap_mailbox_parent_valid(p_mailbox_id,")
    occurrence = "public.jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)"
    require(f"('{occurrence}', true, true, true, true, false, NULL)" in values,
            "the occurrence definer requires both callers and a direct owner grant")
    require(f"('{occurrence}'::regprocedure, true, true, true, false)" in local
            and f"('{occurrence}', true, true, true, false)" in files[ownership],
            "the original V035 occurrence requirements must survive V036")
    require("DROP FUNCTION IF EXISTS public.jmap_calendar_event_set_occurrence" not in ddl
            and "CREATE OR REPLACE FUNCTION public.jmap_calendar_event_set_occurrence_as_actor(" not in ddl,
            "V036 must replace only the live eight-argument writer")
    require("('public.jmap_calendar_event_get(bigint,bigint[])', true, true)" in files[roles_test],
            "personal event invoker roles missing from the catalog test")
    ordered(installed["jmap_calendar_event_get"][0], "SET search_path = pg_catalog, public, pg_temp",
            "WHERE c.mailbox_id = p_mailbox_id", "AND ce.id = ANY(p_ids)",
            "v_free_busy_status := CASE", "WHEN v_row.status = 'tentative' THEN 'tentative'",
            "WHEN v_row.transp = 'TRANSPARENT' THEN 'free'", "'freeBusyStatus', v_free_busy_status",
            "to_char(o.recurrence_override AT TIME ZONE COALESCE(v_row.timezone, 'UTC')",
            "jsonb_strip_nulls(jsonb_build_object(", "'freeBusyStatus', NULLIF(CASE",
            "WHEN o.status = 'tentative' THEN 'tentative'", "WHEN o.transp = 'TRANSPARENT' THEN 'free'",
            "END, v_free_busy_status)", "o.calendar_id = v_row.calendar_id AND o.uid = v_row.uid",
            "o2.calendar_id = v_row.calendar_id AND o2.uid = v_row.uid", "o2.recurrence_override = x")
    ordered(installed["jmap_calendar_event_set_occurrence"][0],
            "p_patch          JSONB DEFAULT '{}'::JSONB", "p_actor_user_id  BIGINT DEFAULT NULL",
            "p_explicit_sequence INT DEFAULT NULL", "p_suppress_invite BOOLEAN DEFAULT FALSE",
            "SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp",
            "public.rls_mailbox_in_scope(p_mailbox_id) IS NOT TRUE", "p_explicit_sequence IS NOT NULL",
            "p_actor_user_id IS DISTINCT FROM v_actor", "ERRCODE = '42501'",
            "ce.id = p_master_id AND ce.recurrence_override IS NULL", "c.mailbox_id = p_mailbox_id",
            "ERRCODE = 'BZ001'", "ce.calendar_id = v_calendar_id", "FOR UPDATE;", "ERRCODE = 'BZ123'",
            "IF p_scope = 'this' THEN", "v_before := v_master;", "v_before := v_override;",
            "v_next.transp := CASE p_patch->>'freeBusyStatus'", "WHEN 'free' THEN 'TRANSPARENT'",
            "WHEN 'busy' THEN 'OPAQUE'", "ELSE v_before.transp", "v_before IS NOT DISTINCT FROM v_next",
            "UPDATE public.calendar_events", "INSERT INTO public.calendar_events AS target",
            "v_next.transp, v_master.is_meeting", "ON CONFLICT (calendar_id, uid, recurrence_override)",
            "transp         = EXCLUDED.transp", "public.notify_calendar_state(v_owner_mbox,")
    ordered(installed["jmap_calendar_event_query"][0], "c.mailbox_id = $1",
            "public.rls_mailbox_in_scope($1)", "public.calendar_event_occurrences(c.id, $3, $4)",
            "h.calendar_id = c.id AND h.uid = ce.uid", "ce.recurrence_override IS NULL",
            "ORDER BY %s, ce.id LIMIT $6 OFFSET $7")
    require("color = CASE WHEN v_patch ? 'color' THEN v_patch->>'color' ELSE ce.color END"
            in installed["jmap_calendar_event_set_update"][0], "event color clear lost")
    ordered(installed["smtp_submission_plan"][0],
            "CASE WHEN d.is_local THEN lower(addr)", "split_part(addr,'@',1)||'@'||lower(split_part(addr,'@',2))",
            "min(n) AS ord", "v_sender_mailbox := CASE WHEN v_identity->>'mode'='send_on_behalf'",
            "a.mailbox_id=s.id AND lower(a.email)=v_identity->>'authorized_from'",
            "rule_forwarding_address_valid(to_jsonb(v_auto_bcc))",
            "UNION SELECT v_auto_bcc WHERE w.depth=-1", "'target',v_auto_bcc,'route',v_auto_route",
            "'envelope',p_envelope", "'recipients',v_recipients,'sender_alias',v_alias")
    for name in ("smtp_submission_send", "smtp_submit_resolved"):
        ordered(installed[name][0], "SELECT DISTINCT ON (r.ord)", "jsonb_to_recordset(v_plan->'recipients')",
                "r.is_local OR split_part(h.email,'@',1)=split_part(r.email,'@',1)", "ORDER BY r.ord,h.priority,h.n")
    extended = [s for s in installed["send"] if "p_mode text," in s.split("$$", 1)[0]]
    require(len(extended)==1, "extended send missing")
    ordered(extended[0], "IF v_approved AND p_source_message_id IS NOT NULL AND (",
            "v_evidence->>'source_fingerprint' IS NULL",
            "v_evidence->>'source_fingerprint' IS DISTINCT FROM p_context->>'source_fingerprint'",
            "ERRCODE='BZ003'", "IF (v_fire OR v_approved) AND p_context ? 'version'")
    ordered(extended[0], "v_sender_alias := v_smtp_plan->'sender_alias'",
            "v_smtp_plan IS DISTINCT FROM public.smtp_submission_plan(",
            "a.requester_user_id=p_user_id AND a.payload->>'p_mailbox_id'=p_mailbox_id::text",
            "p_context->'sender_alias' IS DISTINCT FROM v_sender_alias", "Sender copy authority unavailable",
            "v_auto_bcc := v_sender_alias->>'target'", "v_smtp_plan->'recipients'", "v_auto_bcc := NULL",
            "Sender copy was not approved", "jsonb_build_object('sender_alias',v_sender_alias)",
            "v_snapshot := jsonb_set(v_snapshot,'{bcc_addrs}'")
    for name in ("smtp_submission_plan", "smtp_submission_reserve", "smtp_submission_assert_target"):
        require(re.search(rf"'public\.{name}\([^']+\)', false, true, true, false, true, NULL", values),
                f"{name} must be a UTC worker-only invoker")
    for name in ("smtp_submission_send", "smtp_submit_resolved"):
        require(re.search(rf"'public\.{name}\([^']+\)', false, true, true, false, false, "
                          r"'app\.smtp_submission_phase=dispatch'", values), f"{name} dispatch lost")
        require("public.smtp_submission_reserve(" in installed[name][0], f"{name} must reserve first")
    for name in ("mail_deliver_attributed_v3", "deliver_internal_v3", "mail_vacation_reply",
                 "rust_smtp_inbound_security_v2", "smtp_inbound_deliver_v2"):
        require(re.search(rf"'public\.{name}\([^']+\)', false, true, true, false,", values),
                f"{name} must stay a worker-owned private invoker")
    for name in ("smtp_outbound_claim", "smtp_outbound_progress", "smtp_outbound_settle", "smtp_outbound_recover"):
        require(re.search(rf"'public\.{name}\([^']+\)', false, true, true, false,", values),
                f"{name} must stay a worker-owned private invoker")
        require("pg_catalog.set_config('synchronous_commit', 'on', true)" in installed[name][0],
                f"{name} must request durable outer commit")
    for name in ("startup_recovery", "rust_mailsec_queue_retry", "rust_mailsec_queue_bounce"):
        require(re.search(rf"'public\.{name}\([^']*\)', false, true, false, false,", values),
                f"{name} requires worker execution")
    require("q.status IN ('pending','sending','delivered','uncertain') OR q.attempt_count > 0"
            in installed["rule_replay_eligible"][0], "legacy uncertain handoff lost")
    require("WHEN 'uncertain' THEN 'dead'" in ddl, "jobs view hides uncertain deliveries")
    require("public.mail_vacation_reply(bigint,text,text)', false, true, true, false, false, "
            "'app.smtp_vacation_creates=[]'" in values, "vacation call scope lost")
    require("public.group_moderation_approval_decide(bigint,bigint,text,text)', true, true, false, "
            "false, false, 'app.smtp_moderation_replay=true'" in values, "moderation replay scope lost")
    require("CASE WHEN p_params->'p_suppress_vacation'='false'::jsonb THEN p_reverse_path END"
            in installed["deliver_internal_v3"][0], "vacation must use a checked reverse path")
    for name in ("clear_captions_if_unchanged", "finish_meeting_if_stale",
                 "meeting_mark_participant_left_if_unchanged", "calendar_subscription_refresh",
                 "blob_has_live_reference", "blob_live_catalog", "blob_gc_live_sources"):
        require(re.search(rf"'public\.{name}\([^']*\)', false, true,", values),
                f"{name} must stay worker-only")
    require("public.imap_store_deleted(bigint,bigint,bigint[],boolean)', true, false, false, false" in values,
            "STORE must remain an app-only invoker")
    require("public.imap_batch_copy(bigint,bigint,bigint,bigint[],timestamptz[],bigint[])', true, true, true, true, true" in values,
            "COPY must remain a scoped UTC definer")
    copy_signature = "public.imap_batch_copy(bigint,bigint,bigint,bigint[],timestamptz[],bigint[])"
    ordered(files[copy_path], f"ALTER FUNCTION {copy_signature} OWNER TO setjoin_worker;",
            f"REVOKE ALL ON FUNCTION {copy_signature} FROM PUBLIC;",
            f"GRANT EXECUTE ON FUNCTION {copy_signature} TO setjoin_app, setjoin_worker, setjoin_owner;")
    require("public.drive_bound_chunk_size_matches(bigint,bigint,bigint,bigint,text,text,bigint)', true, true, true, true" in values,
            "Drive length comparison requires a scoped definer")

    # Keep the two send overloads distinct. The twenty-argument app call
    # and the worker-only extended call carry different defaults and roles.
    transfer_cases = (
        ("drain_outbound_hot()", False, False, False, False),
        ("jmap_email_get(bigint,bigint[],text[])", True, False, False, False),
        ("jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)", False, True, True, False),
        ("jmap_email_submission_get(bigint,bigint[])", True, False, True, False),
        ("jmap_email_submission_query(bigint,jsonb,integer,integer)", True, False, False, False),
        ("mail_deliver_attributed_v3(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text,text)", False, True, False, False),
        ("mail_external_approval_decide(bigint,bigint,text,text,bigint)", True, True, False, False),
        ("mail_external_approval_decide(bigint,bigint,text,text)", True, True, False, False),
        ("rule_apply_action(bigint,timestamptz,bigint,jsonb,bigint,boolean)", True, False, False, False),
        ("send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)", True, False, True, False),
        ("send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)", False, True, True, False),
        ("smtp_submission_reserve(bigint,bigint,text,text,jsonb,text)", False, True, True, False),
        ("smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb)", False, True, False, True),
        ("smtp_submit_resolved(bigint,bigint,text,text,text,jsonb,jsonb,text,text,text,text,text,bigint,boolean,jsonb,text,text,text,text)", False, True, False, True),
    )
    catalog = between(files[rehearsal], 'SUBMISSION_CATALOG = """\n', '\n"""')
    require(catalog in files[roles_test], "fresh and upgraded submission catalog checks differ")
    for path in (roles_test, rehearsal):
        require(f"count(*)={len(transfer_cases)} AND bool_and(valid AND settings) FROM observed" in files[path],
                "incomplete submission catalog")
    ordered(files[rehearsal], f"count(*)={len(transfer_cases)} AND bool_and((valid AND CASE",
            "WHEN proname='mail_deliver_attributed_v3' THEN proconfig=ARRAY['search_path=pg_catalog, public']")
    ordered(catalog, "NOT p.prosecdef AND NOT p.proisstrict", "pg_get_function_result(p.oid)=e.result",
            "pg_get_expr(p.proargdefaults,0) IS NOT DISTINCT FROM e.expressions", "p.prosrc",
            "p.proowner=CASE", "NOT has_function_privilege('public'", "has_function_privilege('setjoin_app'",
            "has_function_privilege('setjoin_worker'", "g.grantor=p.proowner AND NOT g.is_grantable",
            "array_agg(g.grantee ORDER BY g.grantee)", "cardinality(p.proconfig)=1+e.utc::int+e.dispatch::int",
            "search_path=pg_catalog, public, pg_temp", "timezone=utc", "app.smtp_submission_phase=dispatch")
    ordered(digest_checks, "p.proisstrict OR p.provolatile<>'v'", "p.proretset IS DISTINCT FROM",
            "pg_catalog.pg_get_function_result(p.oid) IS DISTINCT FROM CASE",
            "TABLE(message_id bigint, subject_user_id bigint, subject_mailbox_id bigint, publication_enrolled boolean)",
            "WHEN p.proname='jmap_email_get' THEN 'NULL::text[]'",
            "WHEN p.proname='jmap_email_submission_set' THEN 'NULL::jsonb, NULL::jsonb'",
            "WHEN p.proname='jmap_email_submission_get' THEN 'NULL::bigint[]'",
            "WHEN p.proname='jmap_email_submission_query' THEN 'NULL::jsonb, 0, 50'",
            "WHEN p.proname='send' AND p.pronargs=20",
            "NULL::timestamp with time zone, false, false, NULL::bigint, NULL::timestamp with time zone")
    for signature, app, owned, utc, dispatch in transfer_cases:
        name = signature.split("(", 1)[0]
        setting = "'app.smtp_submission_phase=dispatch'" if dispatch else "NULL"
        flags = ", ".join(str(x).lower() for x in (app, True, owned, False, utc))
        require(f"('public.{signature}', {flags}, {setting})" in values, f"wrong authority for {signature}")
        candidates = installed[name]
        if name == "send":
            candidates = [s for s in candidates if ("p_mode text," in s.split("$$",1)[0]) == owned]
        if name == "mail_external_approval_decide":
            signed = signature.endswith("text,bigint)")
            candidates = [s for s in candidates if ("p_signed_exp bigint" in s.split("$$",1)[0]) == signed]
        require(len(candidates)==1, f"wrong overload count for {signature}")
        header, body, _ = candidates[0].split("$$",2)
        digest = hashlib.sha256(body.encode()).hexdigest()
        defaults = len(re.findall(r"\bDEFAULT\b", header, re.I))
        require(f"('public.{signature}', '{digest}', {defaults})" in " ".join(digest_checks.split()),
                f"missing body verification for {signature}")
        checked_bodies.add(signature)
        flags = ", ".join(str(x).lower() for x in (app, owned, utc, dispatch))
        entry = re.escape(f"('public.{signature}', {flags}, {defaults}, ")
        require(re.search(entry + rf"(?:NULL::text|'[^']*'), '[^']*', '{digest}'\)", " ".join(catalog.split())),
                f"missing direct execution test for {signature}")
    body_signatures = re.findall(r"\('public\.(\w+\([^']*\))',\s*'[a-f0-9]{64}', \d+\)", digest_checks)
    require(Counter(body_signatures) == Counter(checked_bodies)
            and all(f"('public.{sig}'," in values for sig in checked_bodies),
            "body digest inventory differs from the checked overloads or ACL matrix")
    drain = installed["drain_outbound_hot"][0]
    ordered(drain, "SECURITY INVOKER", "DELETE FROM public.outbound_queue_hot RETURNING *",
            "INSERT INTO public.outbound_queue SELECT * FROM drained;")
    require("ON CONFLICT" not in drain.upper(), "the drain must abort on duplicate handoffs")
    ordered(ddl, "AND c.relnatts = 16 AND NOT c.relispartition", "$queue_shape$;",
            "ROW(b.*) IS DISTINCT FROM ROW(h.*)", "DROP TABLE pg_temp.v036_hot_before;",
            "ALTER TABLE public.outbound_queue_hot ADD COLUMN requires_binarymime boolean NOT NULL DEFAULT false;",
            "ALTER TABLE public.outbound_queue ADD COLUMN requires_binarymime boolean NOT NULL DEFAULT false;",
            "FROM public.outbound_queue_hot WHERE requires_binarymime IS DISTINCT FROM false",
            "FROM public.outbound_queue WHERE requires_binarymime IS DISTINCT FROM false", "$binary_history$;",
            "CREATE OR REPLACE FUNCTION public.drain_outbound_hot()")
    ordered(queue, "c.relnatts = 17", "ORDER BY col.attnum", "col.attidentity = '' AND col.attgenerated = ''",
            "'message_pk:bigint', 'requires_binarymime:boolean'", "flag.attnum=17 AND flag.attname='requires_binarymime'",
            "flag.attnotnull AND flag.atthasdef AND flag.atttypid='boolean'::regtype",
            "pg_catalog.pg_get_expr(def.adbin,def.adrelid)='false'", "pg_catalog.aclexplode(flag.attacl)")
    columns = between(files[rehearsal], 'TRANSFER_COLUMNS = """\n', '\n"""')
    require(columns in files[roles_test], "fresh and upgraded transfer column checks differ")
    ordered(columns, "c.relnatts=17 AND a.attnum=17", "a.attnotnull AND a.atthasdef",
            "a.atttypid='boolean'::regtype", "pg_get_expr(d.adbin,d.adrelid)='false'", "aclexplode(a.attacl)")
    ordered(" ".join(files[rehearsal].split()), "load_owned_catalog(dsn, CATALOG[:35], local_grants=predecessor_grants)",
            "submissions = seed_submission_history(worker)", "full_draft = check_personal_reply(app, upgraded=False)",
            "OR ({SUBMISSION_INSTALLED}) IS NOT TRUE", "OR ({TRANSFER_COLUMNS}) IS NOT TRUE",
            "submission_history(worker) == submissions", "check_personal_reply(app, upgraded=False) == full_draft",
            "output, late = apply_while_acknowledging(dsn, worker, run)",
            "check_submission_reads(app, worker, submissions, full_draft)", "check_stale_reply(dsn)",
            "create_scheduled_identities(worker)", "exercise_submission_upgrade(app, worker, submissions, full_draft)",
            "exercise_transfer_drift(dsn, owner, run)", "for _ in range(2):", 'run("provision-roles")',
            "exercise_submission_upgrade(app, worker, submissions, full_draft)",
            "for _ in range(2):", '"jmap_email.sql"', '"jmap_email_submission.sql"', '"drain_outbound_hot.sql"',
            '"mail_deliver_attributed.sql"', '"mail_external_approval_decide.sql"', '"rule_apply_action.sql"', '"send.sql"',
            '"smtp_submission_reserve.sql"', '"smtp_submission_send.sql"', '"smtp_submit_resolved.sql"',
            'sql(owner, SUBMISSION_RELOADED) == "t"', 'run("provision-roles")',
            "exercise_submission_upgrade(app, worker, submissions, full_draft)")
    ordered(files[rehearsal], "def exercise_binary_drain(worker):", "ARRAY[true,false,NULL::boolean]",
            "ARRAY[true,false,false]", "SAVEPOINT collision;", "PERFORM public.drain_outbound_hot();",
            "EXCEPTION WHEN unique_violation", "ROLLBACK TO collision;", "SAVEPOINT interrupted;",
            "SELECT public.drain_outbound_hot();", "ROLLBACK TO interrupted;", "PERFORM public.drain_outbound_hot();",
            "PERFORM public.drain_outbound_hot();", "WHERE dedup_key='v036-terminal')<>2")
    ordered(installed["smtp_submission_reserve"][0], "IF v_staged IS NOT NULL THEN",
            "v_prior IS NULL OR v_phase IS DISTINCT FROM 'dispatch'", "pg_input_is_valid(v_staged,'jsonb')",
            "jsonb_typeof(v_transfer->'requires_binarymime') IS DISTINCT FROM 'boolean'",
            "'xid',pg_current_xact_id()::text,'authority',v_plan->'authority','envelope',p_envelope",
            "'raw_ref',p_raw_ref,'message_id',v_transfer->>'message_id'", "SMTP transfer metadata changed",
            "(v_transfer - 'authority' - 'envelope')::text,true)")
    for fn in ("smtp_submission_send","smtp_submit_resolved"):
        ordered(installed[fn][0], "public.smtp_submission_reserve(", "current_setting('app.smtp_submission_transfer'",
                "v_transfer->>'message_id' IS DISTINCT FROM p_message_id", "SMTP transfer Message-ID changed",
                "send(", "set_config('app.smtp_submission_transfer','',true)", "public.smtp_submission_plan(")
    for fn in installed["send"]:
        ordered(fn, "WHEN v_smtp AND p_user_id IS NOT NULL AND public.rls_caller_is_privileged()",
                "current_setting('app.smtp_submission_transfer',true)", "'xid',pg_current_xact_id_if_assigned()::text",
                "'message_id',p_message_id,'requires_binarymime',true",
                "CASE WHEN v_smtp THEN jsonb_build_object('requires_binarymime',v_requires_binarymime)",
                "outbound_queue_hot", "requires_binarymime", "v_requires_binarymime",
                "outbound_queue", "requires_binarymime", "v_requires_binarymime")
    ordered(extended[0], "v_future AND NOT v_delegated AND NOT v_smtp",
            "current_setting('app.webhook_origin',true) = 'jmap_submission'", "p_context->'authority' = v_identity",
            "jsonb_build_object('jmap_identity_id',p_context->'jmap_identity_id')", "Prepared SMTP binary object changed")
    for fn, target in ((installed["send"][0], "p_mailbox_id,v_message_id,v_sent_at"),
                       (installed["mail_deliver_attributed_v3"][0], "v_mailbox.id,v_message_id,v_received_at")):
        ordered(fn, "set_config('app.smtp_submission_transfer',(v_transfer || jsonb_build_object(",
                f"'rule_target',jsonb_build_array({target})", "public.apply_rules_result(",
                "set_config('app.smtp_submission_transfer',v_transfer::text,true)")
    ordered(installed["rule_apply_action"][0], "IN ('dispatch','replay')", "app.smtp_vacation_creates",
            "p_received_at=transaction_timestamp() AND public.rls_caller_is_privileged()",
            "public.smtp_submission_assert_target(m.domain_id,m.id)", "forward_unwrap_links,",
            "requires_binarymime)", "v_smtp_transfer = jsonb_build_object(",
            "pg_current_xact_id_if_assigned()", "'message_id',message_id",
            "'rule_target',jsonb_build_array(p_mailbox_id,p_message_id,p_received_at)",
            "WHERE id = p_message_id AND received_at = p_received_at AND mailbox_id = p_mailbox_id")
    ordered(installed["mail_external_approval_decide"][0], "Mail release requires worker authority",
            "Unexpected SMTP transfer during approval", "v_status := approval_decide(",
            "decided_by_user_id = p_actor FOR UPDATE", "jsonb_typeof(v_p->'requires_binarymime') IS DISTINCT FROM 'boolean'",
            "jsonb_typeof(v_p->'p_message_id') IS DISTINCT FROM 'string'",
            "Invalid SMTP transfer mode", "public.smtp_submission_reserve(", "IF v_p->'requires_binarymime'='true'::jsonb",
            "set_config('app.smtp_submission_transfer',jsonb_build_object(", "v_sent_id := send(",
            "set_config('app.smtp_submission_transfer','',true)")
    ordered(installed["jmap_email_get"][0], "public.jmap_email_read_state(p_mailbox_id)",
            "'replyParentId' = ANY(p_properties)", "current_setting('app.current_mailbox_id'",
            "public.account_scope(p_mailbox_id)", "current_setting('app.current_user_id'",
            "v_reply_parent AND v_row.is_draft AND v_row.reply_parent_id > 0", "v_row.reply_parent_id <> v_row.id",
            "public.verified_reply_parent(p_mailbox_id", "public.resolve_reply_parent(p_mailbox_id",
            "(resolved.id, resolved.received_at) = (parent.id, parent.received_at)")
    ordered(installed["jmap_email_submission_set"][0], "public.mail_submit_identity(", "v_identity_id := NULL",
            "v_identity->>'mode' = 'owner'", "to_jsonb('i' || p_user_id::text)", "v_identity->>'personal_mailbox_id'",
            "a.mailbox_id = p_mailbox_id AND lower(a.email) = v_identity->>'authorized_from'",
            "to_jsonb('a' || a.id::text)", "FOR SHARE;", "v_sub->'identityId' IS DISTINCT FROM to_jsonb(v_identity_id)",
            "Invalid submission identity", "mail_draft_submission_authorize(", "'jmap_identity_id',v_identity_id")
    for fn in ("jmap_email_submission_get","jmap_email_submission_query"):
        ordered(installed[fn][0], "WITH account AS MATERIALIZED", "mb.user_id::text = v_actor",
                "SELECT DISTINCT ON (sa.payload->>'message_id')", "sa.payload#>'{authority,personal_mailbox_id}' = to_jsonb(p_mailbox_id)",
                "pg_input_is_valid(substr(sa.payload->>'jmap_identity_id',2),'bigint')",
                "sa.mailbox_id = p_mailbox_id AND sa.action_kind = 'send'",
                "ORDER BY sa.payload->>'message_id', sa.fire_at, sa.id")
    ordered(installed["jmap_email_submission_query"][0], "matched AS MATERIALIZED", "p.identity_id IN",
            "FROM matched", "ORDER BY fire_at, action_id", "OFFSET GREATEST(p_position, 0)", "count(*) FROM matched")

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
    # Vacation replies are inline MIME. Only the original object needs a
    # publication lock, followed by distinct sorted cutover advisory keys.
    ordered(reserve, "public.smtp_submission_plan(", "v_key := public.blob_gc_lock_key(p_raw_ref)",
            "pg_advisory_xact_lock_shared(v_key)", "hashtextextended('ews-cutover:'", "ORDER BY k",
            "pg_advisory_xact_lock(v_key)", "ORDER BY u.id FOR UPDATE", "ORDER BY m.id FOR UPDATE",
            "public.smtp_submission_plan(", "IS DISTINCT FROM v_plan")
    ordered(files[transfer], "async fn copy_in_tx(", "FROM public.imap_batch_copy(", "if !mov {",
            "copy_selection(", "return copy_in_tx(", "INSERT INTO message_tags")
    require("INSERT INTO message_tags" not in files[transfer].split("return copy_in_tx(", 1)[0],
            "COPY still inserts a shared membership")
    return len(names), len(checked_bodies)

count, digest_count = check(inputs)
if sys.argv[1:]:
    # Change all copies together to exercise the contract independently of parity checks.
    matrix = (migration, provision, ownership)
    append = "sql/reducers/ca_signin_log_append.sql"
    append_sql = between(inputs[append], "CREATE OR REPLACE FUNCTION ", "REVOKE ALL ON FUNCTION").strip()
    active_digest = hashlib.sha256(inputs[copy_path].split("$$", 2)[1].encode()).hexdigest()
    old_body = between(inputs[migration], f"-- Source: {copy_path}", "$$;").split("$$", 1)[1]
    old_digest = hashlib.sha256(old_body.encode()).hexdigest()
    for path, before, after in [
        (matrix, "('public.ca_policy_promote(bigint,bigint)', false,",
         "('public.ca_policy_promote(bigint,bigint)', true,"),
        (matrix, "('public.ca_revalidate_active_lockout_policies()', false, true, true, true,",
         "('public.ca_revalidate_active_lockout_policies()', false, true, false, true,"),
        ((migration, "sql/reducers/ca_lockout_guard.sql"),
         "r.rolname = current_user AND (r.rolbypassrls OR r.rolsuper)",
         "r.rolname = session_user AND (r.rolbypassrls OR r.rolsuper)"),
        (rehearsal, "{CA_RAW}, {CA_REACH}, {CA_GUARD} TO setjoin_app", "{CA_RAW}, {CA_REACH} TO setjoin_app"),
        ((migration, "sql/reducers/ca_lockout_guard.sql"), "IF v_reachable_count = 0 THEN", "IF false THEN"),
        ((migration, "sql/reducers/ca_coverage_report.sql"), "WITH (security_barrier = true) AS",
         "WITH (security_barrier = false) AS"),
        ((migration, append), append_sql, append_sql.replace("BEGIN", "BEGIN RETURN;", 1)),
        ((migration, append), append_sql, append_sql.replace("public, pg_temp", "public", 1)),
        ("sql/reducers/ca_lockout_guard.sql",
         "public.ca_revalidate_active_lockout_policies() TO setjoin_worker, setjoin_owner;",
         "public.ca_revalidate_active_lockout_policies() TO setjoin_worker;"),
        (roles_test, "('public.ca_signin_log_prune(integer)', false, true)", ""),
        (rehearsal, "OR ({CA_AUTHORITY}) IS NOT TRUE", ""),
        (provision, "-- V036 conditional access target.", ""),
        ((migration, provision), "GRANT SELECT, USAGE ON SEQUENCE public.conditional_access_policies_id_seq,",
         "GRANT SELECT, USAGE, UPDATE ON SEQUENCE public.conditional_access_policies_id_seq,"),
        (ownership, "t.tgname = 'ca_signin_log_append_only_trg'", "true"),
        (rehearsal, '"ca_lockout_guard.sql",', ""),
        (provision, "('public.ca_coverage_report()')", ""),
        (migration, "DROP CONSTRAINT journaling_envelopes_tenant_id_journal_mailbox_id_report_sh_key RESTRICT", "DROP CONSTRAINT journaling_envelopes_tenant_id_journal_mailbox_id_report_sh_key CASCADE"),
        (migration, "IF v_digest_key <> 'journaling_envelopes_tenant_id_journal_mailbox_id_report_sh_key'", "IF false"),
        (migration, "pg_catalog.sha256(pg_catalog.jsonb_send(policy_evidence))", "policy_type"),
        (provision, "('public.dmarc_report_settle(text,text,text[],text,text,text[],text)'),", ""),
        (rehearsal, '"dmarc_report_settle.sql",', ""),
        (rehearsal, "    exercise_report_constraints(dsn, owner, run)", ""),
        (rehearsal, "    exercise_reports(app, worker)", ""),
        (rehearsal, "    exercise_report_race(worker, worker_race)", ""),
        (migration, "('public.ca_policy_impact(bigint,text,text)',", "('public.ca_policy_impact(integer,text,text)',"),
        (migration, "('public.rust_ca_policy_impact_reach(bigint,bigint,text,text[])', false,",
         "('public.rust_ca_policy_impact_reach(bigint,bigint,text,text[])', true,"),
        (migration, "'would_block_users', v_block_users", "'would_block_users', v_block_events"),
        (rehearsal, "    exercise_ca_promotion(app, worker)\n", ""),
        (provision, "('public.rust_ca_policy_impact_reach(bigint,bigint,text,text[])'),", ""),
        (provision, "('public.meeting_local_capture_lease_expire(integer)'),", ""),
        (ownership, "('public.chat_ediscovery_message_json(bigint)', false", "('public.chat_ediscovery_message_json(bigint)', true"),
        (migration, "IF v_approved AND p_source_message_id IS NOT NULL AND (", "IF false AND ("),
        (migration, "(user_id IS NULL) = (p_user_id IS NULL)", "true"),
        (migration, "p_signed IS TRUE OR p_actor IS NULL", "p_actor IS NULL"),
        (migration, "DROP FUNCTION IF EXISTS public.import_message(", "DROP FUNCTION public.import_message("),
        (provision, "boolean,text,timestamptz,timestamptz)'),", "boolean,text,timestamptz)'),"),
        (ownership, "5b3cd99443b24d3e", "0000000000000000"),
        (roles_test, "drive_file_lock(bigint,bigint,text,bigint,bigint,text,integer)', true", "drive_file_lock()', false"),
        (migration, " SET LOGGED;", " SET UNLOGGED;"),
        (migration, "ADD COLUMN requires_binarymime boolean NOT NULL DEFAULT false;",
                    "ADD COLUMN requires_binarymime boolean DEFAULT false;"),
        (migration, "WHERE requires_binarymime IS DISTINCT FROM false", "WHERE false"),
        (migration, "INSERT INTO public.outbound_queue SELECT * FROM drained;",
                    "INSERT INTO public.outbound_queue SELECT * FROM drained ON CONFLICT DO NOTHING;"),
        (ownership, "flag.attnum=17", "flag.attnum=16"),
        (provision, "pg_catalog.pg_get_expr(def.adbin,def.adrelid)='false'", "true"),
        (ownership, "col.attidentity = '' AND col.attgenerated = ''", "true"),
        (roles_test, "a.attnum=17 AND NOT a.attisdropped", "NOT a.attisdropped"),
        (provision, "drain_outbound_hot()', false, true", "drain_outbound_hot()', true, true"),
        (ownership, "jmap_email_submission_query(bigint,jsonb,integer,integer)', true, true",
                    "jmap_email_submission_query(bigint,jsonb,integer,integer)', true, false"),
        (migration, "jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)', false, true",
                    "jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)', true, true"),
        (provision, "WHEN p.proname='jmap_email_get' THEN 'NULL::text[]'", "WHEN p.proname='jmap_email_get' THEN NULL"),
        (ownership, "WHEN p.proname='send' AND p.pronargs=20", "WHEN p.proname='send' AND p.pronargs=22"),
        (roles_test, "p.proretset=e.dispatch AND pg_get_function_result(p.oid)=e.result", "true"),
        (migration, "p_received_at=transaction_timestamp() AND public.rls_caller_is_privileged()", "true"),
        (migration, "jsonb_build_array(p_mailbox_id,p_message_id,p_received_at)", "NULL"),
        (migration, "jsonb_build_array(v_mailbox.id,v_message_id,v_received_at)", "NULL"),
        (rehearsal, "c8181b1b087c30b9210c04af5e29a82f9567726daf2a43fc3facc9a292ab36d8", "unverified"),
        (rehearsal, "WHEN proname='mail_deliver_attributed_v3' THEN proconfig=ARRAY['search_path=pg_catalog, public']",
                    "WHEN proname='mail_deliver_attributed_v3' THEN true"),
        (migration, "v_transfer - 'authority' - 'envelope'", "v_transfer"),
        (migration, "v_transfer->>'message_id' IS DISTINCT FROM p_message_id", "false"),
        (migration, "v_p->'requires_binarymime'='true'::jsonb", "false"),
        (migration, "v_row.reply_parent_id <> v_row.id", "true"),
        (migration, "public.resolve_reply_parent(p_mailbox_id, to_jsonb(v_row.reply_parent_id::text))", "unverified_parent()"),
        (migration, "v_sub->'identityId' IS DISTINCT FROM to_jsonb(v_identity_id)", "false"),
        (migration, "sa.payload#>'{authority,personal_mailbox_id}' = to_jsonb(p_mailbox_id)", "true"),
        (migration, "ORDER BY sa.payload->>'message_id', sa.fire_at, sa.id", "ORDER BY sa.payload->>'message_id'"),
        (migration, "v_future AND NOT v_delegated AND NOT v_smtp", "v_future"),
        (rehearsal, "submissions = seed_submission_history(worker)", "pass"),
        (rehearsal, "ROLLBACK TO interrupted;", "RELEASE interrupted;"),
        (rehearsal, "sql(owner, SUBMISSION_RELOADED)", "sql(owner, SUBMISSION_INSTALLED)"),
        (migration, "CREATE UNIQUE INDEX erp_bank_statement_full_invoice_uidx", "CREATE INDEX erp_bank_statement_full_invoice_uidx"),
        (migration, "WHERE reconciled_invoice_id IS NOT NULL;", "WHERE reconciled_invoice_id > 0;"),
        (migration, "ON CONFLICT DO NOTHING\n    RETURNING statement_id", "ON CONFLICT (external_ref) DO NOTHING\n    RETURNING statement_id"),
        (migration, "peer.currency_code=g.currency_code", "peer.currency_code=peer.currency_code"),
        (provision, "erp_migration_mapping_guard()', false, true, true", "erp_migration_mapping_guard()', true, true, true"),
        (ownership, "i.indisunique<>expected.full_match", "false"),
        (ownership, "t.tgname='erp_migration_batch_guard' AND t.tgtype=19", "t.tgtype=19"),
        (migration, "WHEN d.is_local THEN lower(addr)", "WHEN true THEN lower(addr)"),
        (migration, "p_context->'sender_alias' IS DISTINCT FROM v_sender_alias", "false"),
        (migration, "r.is_local OR split_part(h.email,'@',1)=split_part(r.email,'@',1)", "true"),
        (migration, "^(inbound|blobs)/[0-9a-f]{64}$", "^blobs/"),
        (migration, "parts.total = parts.live", "parts.total >= parts.live"),
        (migration, "v_removed_tags[v_idx], v_legacy_uids[v_idx]", "NULL, v_legacy_uids[v_idx]"),
        (migration, "l.retired_modseq = j.state_seq + 1", "l.retired_modseq >= j.state_seq + 1"),
        (migration, "WHEN j.op = 'created' THEN j.imap_uid", "WHEN j.op = 'created' THEN l.imap_uid"),
        (ownership, "imap_vanished_uids_since(bigint,bigint,bigint,boolean,bigint[])', true, true",
                    "imap_vanished_uids_since(bigint,bigint,bigint,boolean,bigint[])', false, true"),
        (provision, "jmap_email_recover(bigint,bigint[])', true, true",
                    "jmap_email_recover(bigint,bigint[])', true, false"),
        (migration, "ADD COLUMN imap_append_message_id text;", "ADD COLUMN imap_append_message_id text DEFAULT '';"),
        (migration, "false, v_message.imap_append_message_id", "false, v_message.message_id"),
        (migration, "v_count integer := cardinality(p_message_ids);", "v_count integer := 0;"),
        (internaldate, "35,36] THEN", "35] THEN"),
        (internaldate, "ADD COLUMN imap_internal_zone text,", "ADD COLUMN imap_internal_zone text DEFAULT '+0000',"),
        (internaldate, "BETWEEN 1 AND 9999", "BETWEEN 1 AND 10000"),
        (internaldate, "DROP VIEW pg_temp.v037_copy_contract;",
                       "UPDATE public.messages SET imap_internal_date=received_at;\nDROP VIEW pg_temp.v037_copy_contract;"),
        (internaldate, "AND NOT g.is_grantable", ""),
        (internaldate, "WHERE body_sha256='", "WHERE body_sha256<>'"),
        (internaldate, active_digest, "0" * 64),
        (internaldate, "v_message.imap_internal_date", "source_received_at"),
        (copy_path, "v_message.imap_internal_zone", "NULL"),
        (copy_path, "FROM PUBLIC;", "FROM setjoin_app;"),
        ((internaldate, copy_path), "v_message.imap_internal_zone", "'+0000'"),
        (provision, "WHERE version IN (35,36)) <> 2", "WHERE version IN (35,36)) > 2"),
        (ownership, "WHERE version IN (35,36)) = 2", "WHERE version IN (35,36)) >= 1"),
        (provision, active_digest, old_digest),
        (ownership, active_digest, old_digest),
        (provision, old_digest, active_digest),
        (ownership, old_digest, active_digest),
        (provision, "a.attgenerated<>'' OR a.attacl IS NOT NULL", "a.attgenerated<>''"),
        (ownership, "k.conname='messages_imap_internal_date_check'", "k.contype='c'"),
        (internaldate, "INSERT INTO public.schema_migrations (version) VALUES (37);",
                       "INSERT INTO public.schema_migrations (version) VALUES (38);"),
        (provision, "a.attnotnull OR a.atthasdef OR a.atthasmissing", "a.attnotnull"),
        (ownership, "i.indisunique OR i.indisexclusion", "i.indisexclusion"),
        (ownership, "a.atttypmod <> -1 OR a.attcollation<>id.attcollation", "a.atttypmod <> -1"),
        (migration, "WHERE e.policy_key >= 2", "WHERE e.policy_key >= 3"),
        (migration, "ADD COLUMN has_been_active boolean NOT NULL DEFAULT false",
                    "ADD COLUMN has_been_active boolean NOT NULL DEFAULT true"),
        (migration, "policy_version) IN (0,5)", "policy_version) IN (0,1,5)"),
        (ownership, "t.tgattr::text='2 1 3'", "t.tgattr::text='2 3'"),
        (ownership, "k.conname=wanted.name", "k.conname<>wanted.name"),
        (provision, "p.pronargdefaults<>wanted.defaults", "false"),
        (migration, "a.version_id=f.version_id AND a.file_node_id=f.file_node_id", "a.file_node_id=f.file_node_id"),
        (migration, "ua.acl_epoch=g.epoch AND ua.expires_at>now()", "ua.acl_epoch=g.epoch"),
        (ownership, "chat_channel_set_classification(bigint,bigint,text)', false, true",
                    "chat_channel_set_classification(bigint,bigint,text)', true, true"),
        (provision, "eas_partnership_transition(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric)', false, true, true, false",
                    "eas_partnership_transition(bigint,bigint,text,bigint,bigint,bigint,text,numeric,numeric,numeric)', false, true, true, true"),
        (policy, "FROM PUBLIC, setjoin_app;", "FROM PUBLIC;"),
        (migration, "NEW.classification='gxp' AND (OLD.classification,OLD.retention_days",
                    "NEW.classification='gxp' AND (NEW.classification,OLD.retention_days"),
        (migration, "k.deadline>now() AND (k.deadline>k.prior_until", "k.deadline>k.prior_until AND (true"),
        (migration, "ORDER BY c.scope_key,c.sha256 FOR UPDATE OF c;",
                    "ORDER BY c.sha256 FOR UPDATE OF c;"),
        (ownership, "t.tgname = 'trg_drive_worm_policy' AND t.tgtype = 17", "t.tgtype = 17"),
        (provision, "trg_drive_vc_refcount_inc_fn()', true, true", "trg_drive_vc_refcount_inc_fn()', false, true"),
        (roles_test, "trg_drive_worm_policy_fn()', false", "trg_drive_worm_policy_fn()', true"),
        (rehearsal, "drive_worm_pending(bigint)', true", "drive_worm_pending(bigint)', false"),
        (ownership, "jmap_email_set_seen(bigint,bigint,text,bigint[],boolean[],text)', true, false",
                    "jmap_email_set_seen(bigint,bigint,text,bigint[],boolean[],text)', true, true"),
        (loader, "$PG --single-transaction -f provision-roles.sql", "$PG -f provision-roles.sql"),
        (deployment, "--single-transaction -f -", "-f -"),
        (preimage, '"--file", "-", stdin=local_grants', "stdin=local_grants"),
        (migration, "c.display_name ASC, c.id ASC", "c.display_name ASC"),
        (provision, "g.grantor <> p.proowner OR g.is_grantable", "g.grantor <> p.proowner"),
        (migration, "v_bootstrap AND p.proowner = v_owner AND g.grantee = 0", "g.grantee = 0"),
        (ownership, "AND NOT g.is_grantable)", ")"),
        (ownership, "r.worker_owned AND r.is_definer", "r.is_definer OR r.worker_owned"),
        (ownership, "jmap_contact_query(bigint,jsonb,jsonb,integer,integer)', true, true",
                    "jmap_contact_query(bigint,jsonb,jsonb,integer,integer)', true, false"),
        (ownership, "count(DISTINCT c.oid) = 2", "count(*) = 2"),
        (provision, "s.is_called::integer >", "1 >"),
        (ownership, "a.attname = 'id'", "a.attname <> 'id'"),
        (provision, '"app.smtp_vacation_creates"\nTO setjoin_owner;',
                    '"app.smtp_vacation_creates"\nTO setjoin_worker;'),
        (migration, "ON DELETE RESTRICT", "ON DELETE CASCADE"),
        (migration, "WHERE status IS NULL OR status NOT IN", "WHERE status IS NULL AND status NOT IN"),
        (ownership, "t.tgqual IS NULL AND t.tgattr::text = ''", "t.tgqual IS NULL"),
        (provision, "pg_catalog.aclexplode(a.attacl)", "pg_catalog.aclexplode(c.relacl)"),
        (migration, "s.id = v_sub.id AND s.user_id = v_sub.user_id", "s.id = v_sub.id"),
        (migration, "SMTP submission routing changed", "stale reducer"),
        (provision, "imap_store_deleted(bigint,bigint,bigint[],boolean)', true, false",
                    "imap_store_deleted(bigint,bigint,bigint[],boolean)', true, true"),
        (ownership, "app.smtp_submission_phase=dispatch", "app.smtp_submission_phase="),
        (ownership, "app.smtp_vacation_creates=[]", "app.smtp_vacation_creates=null"),
        (ownership, "app.smtp_moderation_replay=true", "app.smtp_moderation_replay=false"),
        (ownership, "jmap_mailbox_parent_valid(bigint,bigint,bigint)', true, true",
                    "jmap_mailbox_parent_valid(bigint,bigint,bigint)', true, false"),
        (migration, "v_batch.state <> 'completed' OR state IN ('applied','quarantined')", "true"),
        (migration, "OR (v_replayed AND (SELECT count(DISTINCT value->>'objectKey')", "OR (false AND (SELECT count(*)"),
        (migration, "IF NOT v_replayed THEN", "IF true THEN"),
        (migration, "v_new_primary := COALESCE(v_added_location, v_old_folder);", "v_new_primary := v_old_folder;"),
        (migration, "v_initial_tags @> v_want_tags AND v_initial_tags <@ v_want_tags", "false"),
        (provision, "WHEN 'jmap_email_set_update' THEN NULL::text", "WHEN 'jmap_email_set_update' THEN 'NULL::jsonb'"),
        (ownership, "jmap_email_set_update(bigint,jsonb)', true, true", "jmap_email_set_update(bigint,jsonb)', false, true"),
        (roles_test, "jmap_email_set_update(bigint,jsonb)', true, true", "jmap_email_set_update(bigint,jsonb)', true, false"),
        (rehearsal, "exercise_open_page(worker, pending)", "pass"),
        (rehearsal, "exercise_archive(app, worker, archived)", "pass"),
        (migration, "v_state := 'root1-' || v_state;", "v_state := v_state;"),
        (migration, "p_since_query_state IS DISTINCT FROM v_query_state", "p_since_query_state <> v_query_state"),
        (migration, "p_since_query_state  TEXT DEFAULT '0'", "p_since_query_state  TEXT DEFAULT '1'"),
        (provision, "WHEN 'identity_source_batch_begin' THEN 'NULL::uuid'", "WHEN 'identity_source_batch_begin' THEN NULL"),
        (provision, "NULL::jsonb, NULL::jsonb, 0, NULL::integer", "NULL::jsonb, NULL::jsonb, 1, NULL::integer"),
        (ownership, "NULL::jsonb, NULL::jsonb, ''0''::text", "NULL::jsonb, NULL::jsonb, ''1''::text"),
        (ownership, "jmap_mailbox_query(bigint,jsonb,jsonb,integer,integer)', true, true",
                    "jmap_mailbox_query(bigint,jsonb,jsonb,integer,integer)', true, false"),
        (provision, "jmap_mailbox_query_changes(bigint,jsonb,jsonb,text)', true, true",
                    "jmap_mailbox_query_changes(bigint,jsonb,jsonb,text)', false, true"),
        (migration, "identity_source_batch_begin(bigint,bigint,uuid,jsonb,jsonb,uuid)', false, true",
                    "identity_source_batch_begin(bigint,bigint,uuid,jsonb,jsonb,uuid)', true, true"),
        ("sql/reducers/identity_source_batch_begin.sql", "FROM PUBLIC, setjoin_app;", "FROM PUBLIC;"),
        (roles_test, "identity_source_batch_begin(bigint,bigint,uuid,jsonb,jsonb,uuid)', false",
                     "identity_source_batch_begin(bigint,bigint,uuid,jsonb,jsonb,uuid)', true"),
        (rehearsal, "old_token = cached_root_query(app)", "old_token = '37'"),
        (rehearsal, "(ROOT / \"sql/reducers\" / reducer)", "(root / \"sql/reducers\" / reducer)"),
        (migration, "FROM subtree WHERE depth > v_max_depth", "FROM subtree WHERE depth >= v_max_depth"),
        (migration, "END, v_free_busy_status)", "END, NULL)"),
        (rehearsal, "events = exercise_calendar(app, worker, events)", "pass"),
        (rehearsal, "inspect_target(owner, False, v035_valid=False)", "inspect_target(owner, False)"),
        (rehearsal, '"calendar_recurrence.sql"', '"calendar_subscription_refresh.sql"'),
        (migration, "v_next.transp, v_master.is_meeting", "v_master.transp, v_master.is_meeting"),
        (migration, "transp         = EXCLUDED.transp", "transp         = target.transp"),
        (migration, "p_suppress_invite BOOLEAN DEFAULT FALSE", "p_suppress_invite BOOLEAN DEFAULT TRUE"),
        (provision, "WHEN 'jmap_calendar_event_set_occurrence' THEN '''{}''::jsonb, NULL::bigint, NULL::integer, false'",
                    "WHEN 'jmap_calendar_event_set_occurrence' THEN NULL"),
        (ownership, "WHEN 'jmap_calendar_event_get' THEN NULL::text", "WHEN 'jmap_calendar_event_get' THEN 'NULL::bigint[]'"),
        (ownership, "jmap_calendar_event_get(bigint,bigint[])', true, true", "jmap_calendar_event_get(bigint,bigint[])', true, false"),
        (provision, "jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)', true, true, true, true",
                    "jmap_calendar_event_set_occurrence(bigint,bigint,timestamptz,text,jsonb,bigint,integer,boolean)', true, true, true, false"),
        (roles_test, "jmap_calendar_event_get(bigint,bigint[])', true, true", "jmap_calendar_event_get(bigint,bigint[])', false, true"),
        (migration, "h.calendar_id = c.id AND h.uid = ce.uid", "h.uid = ce.uid"),
        (migration, "THEN v_patch->>'color' ELSE ce.color END", "THEN ce.color ELSE ce.color END"),
        (rehearsal, "    exercise_partition_rotation(owner, app, worker)", ""),
        (migration, "CREATE TABLE public.%I PARTITION OF public.%I", "CREATE TABLE %I PARTITION OF %I"),
        (ownership, "create_monthly_partitions(integer)', true, true, false, false",
                    "create_monthly_partitions(integer)', true, true, true, false"),
        (provision, "AND matviewowner <> 'setjoin_worker'", ""),
        (manifest, "AND ar.payload->>'p_raw_ref'", "AND ar.payload ? 'evidence' AND ar.payload->>'p_raw_ref'"),
        (worker, "ar.payload->>'p_raw_ref' = $1", "ar.payload->>'p_raw_ref' <> $1"),
        (transfer, "return copy_in_tx(", "copy_in_tx("),
    ]:
        broken = inputs.copy()
        for target in (path,) if isinstance(path, str) else path:
            require(before in inputs[target], f"stale mutation fixture in {target}: {before}")
            broken[target] = inputs[target].replace(before, after, 1)
        try:
            check(broken)
        except ValueError:
            continue
        sys.exit(f"V036/V037 accepted broken {path}: {before}")
print(f"V036 verified {count} reducer definitions, {digest_count} body digests, role grants, durable queues and mail integrity")
print("V037 verified IMAP INTERNALDATE, COPY delivery and role checks")
PY
