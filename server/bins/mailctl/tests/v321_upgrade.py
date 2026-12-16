"""V318 upgrade rehearsal against an explicitly assigned disposable database."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import urllib.parse
from pathlib import Path

import v334_approval_retirement


def load_migrations(dbschema_dir):
    migrations = {}
    for path in sorted(dbschema_dir.glob("V*__*.sql")):
        if (match := re.match(r"^V(\d+)__", path.name)) and int(match[1]) >= 319:
            version = int(match[1])
            if version in migrations:
                raise AssertionError(
                    f"duplicate migration version {version}: {migrations[version].name} and {path.name}"
                )
            migrations[version] = path
    return migrations


SQL = Path(__file__).resolve().parents[4] / "sql"
MIGRATIONS = load_migrations(SQL / "dbschema")
HEAD = max(MIGRATIONS)
OWNER = "setjoin_owner"
APP = "setjoin_app"
WORKER = "setjoin_worker"
LEGACY_DRIVE_SIGNATURES = (
    "drive_acl_shadow_start(bigint,bigint)",
    "drive_acl_shadow_compare(bigint,bigint)",
    "drive_acl_shadow_classify(bigint,bigint,bigint,bigint,text,text)",
    "drive_acl_cutover_evidence_record(bigint,bigint,boolean,boolean,text)",
    "drive_acl_cutover(bigint,bigint,bigint)",
    "drive_acl_rollback(bigint,bigint)",
    "drive_acl_shadow_readiness(bigint,bigint)",
)
LEGACY_USER_COLUMN = (
    "SELECT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='public.rules'::regclass "
    "AND attname='user_id' AND NOT attisdropped)"
)


def require(condition, detail=None):
    """Fail loudly even under python -O / PYTHONOPTIMIZE."""
    if not condition:
        raise AssertionError("check failed" if detail is None else repr(detail))


def check_result(result, failure=None):
    if failure:
        require(
            result.returncode != 0 and failure in result.stderr,
            (failure, result.returncode, result.stdout, result.stderr),
        )
    else:
        require(result.returncode == 0, (result.stdout, result.stderr))
    return result.stdout.strip()


def assert_duplicate_version_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        dbschema = Path(tmp)
        (dbschema / "V337__a.sql").write_text("SELECT 1;\n", encoding="utf-8")
        (dbschema / "V337__b.sql").write_text("SELECT 2;\n", encoding="utf-8")
        try:
            load_migrations(dbschema)
        except AssertionError as exc:
            require("duplicate migration version 337" in str(exc), str(exc))
            return
        raise AssertionError("load_migrations accepted duplicate version 337")


def assert_source_parity():
    """Pin superseded history and verify every current reducer against its last delivery."""
    assert_duplicate_version_rejected()
    require(HEAD >= 334 and sorted(MIGRATIONS) == list(range(319, HEAD + 1)))
    # V322 replaces V321 rule bodies. V323 supersedes V322 submission writers.
    for version, digest in {
        321: "32fab452d8cdc8ea3f9a09e2ffb0ad2fbdbdda8ce25b58c909f56abe73eb6455",
        322: "d62ca5a8ab5fe4709418f1721780587e0161247ea1c653abd7824225052053e7",
    }.items():
        require(hashlib.sha256(MIGRATIONS[version].read_bytes()).hexdigest() == digest, version)
    marker = re.compile(
        rb"^-- Source: (sql/reducers/\w+\.sql)(?: \((\w+(?:, \w+)*)\))?\n", re.M
    )
    # These historical file markers delivered only selected definitions.
    partial = {
        328: (b"blob_upload_account", b"blob_uploaded_by"),
        330: (b"drive_file_put_version",),
        331: (b"rust_guest_invite_prepare", b"rust_guest_invite"),
        332: (b"drive_file_put_version",),
    }
    counts = {321: 16, 322: 20, 323: 12, 324: 6, 327: 1, 328: 2, 329: 1,
              330: 1, 331: 1, 332: 1, 333: 4, 334: 26, 335: 33, 336: 14, 337: 3, 338: 25}
    latest = {}
    for version in range(321, HEAD + 1):
        migration = MIGRATIONS[version].read_bytes()
        blocks = list(marker.finditer(migration))
        if version in counts:
            require(len(blocks) == counts[version], version)
            require(len({m.groups() for m in blocks}) == len(blocks), version)
        for index, match in enumerate(blocks):
            path, names = match.groups()
            end = blocks[index + 1].start() if index + 1 < len(blocks) else len(migration)
            block = migration[match.end():end]
            # V322 delivered the entire file. V334 replaces this one reducer
            # under its function name. V322 itself is pinned above.
            if version == 322 and path == b"sql/reducers/mail_external_approval_decide.sql":
                require(names is None)
                names = b"mail_external_approval_decide"
            selected = names.split(b", ") if names else partial.get(version, (None,))
            for name in selected:
                latest[path, name] = (block, len(selected) > 1)

    for (path, name), (block, multiple) in latest.items():
        source = (SQL.parent / path.decode()).read_bytes()
        if name:
            definition = re.search(
                rb"^CREATE OR REPLACE FUNCTION (?:public\.)?" + name + rb"\(.*?^\$\$[^;]*;\n",
                source, re.M | re.S,
            )
            require(definition is not None, (path, name))
            source = definition.group()
        if multiple:
            require(block.count(source) == 1, (path, name))
        else:
            require(block.startswith(source), (path, name))


class Rehearsal:
    def __init__(self, binary, database, superuser_dsn=None):
        self.binary = binary.resolve()
        self.database = database
        self.superuser_dsn = superuser_dsn
        self.dsns = {
            OWNER: os.environ["TEST_DB_DSN"],
            APP: os.environ["DB_APP_DSN"],
            WORKER: os.environ["DB_WORKER_DSN"],
        }
        require(database.startswith("gofree_") or database.endswith("_test"), database)
        for role, dsn in self.dsns.items():
            name = urllib.parse.unquote(urllib.parse.urlparse(dsn).path.lstrip("/"))
            require(name == database, f"{role} must target the assigned disposable database")
            require(self.sql("SELECT current_database()", role=role) == database)
            bypass = "t" if role == WORKER else "f"
            require(
                self.sql(
                    "SELECT session_user, current_user, rolsuper, rolbypassrls "
                    "FROM pg_roles WHERE rolname=current_user",
                    role=role,
                )
                == f"{role}|{role}|f|{bypass}"
            )
        require(self.sql("SELECT pg_has_role(current_user,'setjoin_worker','USAGE')") == "t")

    def psql(self, *args, role=OWNER, failure=None, stdin=None):
        result = subprocess.run(
            ["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose",
             "-d", self.dsns[role], *args],
            input=stdin, capture_output=True, text=True, timeout=30,
        )
        return check_result(result, failure)

    def sql(self, statement, *, role=OWNER):
        return self.psql("-c", statement, role=role)

    def replay(self, version, failure=None):
        # Never commit an obsolete function over the current one. Exercise
        # the original statements and discard their transaction at the end.
        if 321 <= version <= 332 and failure is None:
            raw = MIGRATIONS[version].read_text(encoding="utf-8")
            require(re.findall(r"^(?:BEGIN|COMMIT|ROLLBACK);", raw, re.M) == ["BEGIN;", "COMMIT;"])
            prefix, sep, rest = raw.rpartition("\nCOMMIT;")
            require(sep and not rest.strip(), version)
            self.psql("-f", "-", stdin=prefix + "\nROLLBACK;\n")
            return
        # V333 and later require the caller's transaction.
        flags = ["--single-transaction"] if version >= 333 else []
        self.psql(*flags, "-f", str(MIGRATIONS[version]), failure=failure)

    def apply(self, failure=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("DB_", "MAILCTL_"))}
        env["DB_OWNER_DSN"] = self.dsns[OWNER]
        result = subprocess.run(
            [str(self.binary), "schema", "apply", "--yes"], env=env,
            capture_output=True, text=True, timeout=60,
        )
        return check_result(result, failure)

    def ledger(self):
        return self.sql(
            "SELECT version, applied_at FROM public.schema_migrations "
            "WHERE version >= 318 ORDER BY version"
        ).splitlines()

    def drive_signatures(self):
        signatures = ",".join(f"'public.{sig}'" for sig in LEGACY_DRIVE_SIGNATURES)
        return self.sql(
            f"SELECT signature, to_regprocedure(signature)::oid, "
            f"pg_get_functiondef(to_regprocedure(signature)) "
            f"FROM unnest(ARRAY[{signatures}]) AS signatures(signature) ORDER BY signature"
        )

    def account(self, label):
        mailbox = int(self.sql(f"SELECT public.mk_account('{label}')", role=WORKER))
        actor = int(self.sql(
            f"SELECT user_id FROM public.mailboxes WHERE id={mailbox}", role=WORKER
        ))
        return mailbox, actor

    def v319_failures(self, ledger, actor):
        signatures = self.drive_signatures()
        require(signatures.count("CREATE OR REPLACE FUNCTION") == 7, signatures)

        space = int(self.sql(
            "INSERT INTO public.drive_spaces(name, owner_user_id, acl_mode) "
            f"VALUES ('v319-shadow-fixture', {actor}, 'shadow') RETURNING id", role=WORKER
        ))
        try:
            self.apply("drive_spaces_v319_no_shadow_mode_chk")
            require(self.ledger() == ledger)
            require(self.drive_signatures() == signatures)
            require(
                self.sql(
                    f"SELECT acl_mode FROM public.drive_spaces WHERE id={space}", role=WORKER
                )
                == "shadow"
            )
        finally:
            self.sql(f"DELETE FROM public.drive_spaces WHERE id={space}", role=WORKER)

        self.sql(
            "CREATE VIEW public.v319_retired_dependency AS "
            "SELECT public.drive_acl_cutover(NULL::bigint,NULL::bigint,NULL::bigint) AS retired"
        )
        try:
            self.apply("SQLSTATE 2BP01")
            require(self.ledger() == ledger)
            require(self.drive_signatures() == signatures)
            require(self.sql("SELECT to_regclass('public.v319_retired_dependency') IS NOT NULL") == "t")
        finally:
            self.sql("DROP VIEW public.v319_retired_dependency")

    def v319_tampered_replay(self):
        require("CREATE OR REPLACE FUNCTION" not in self.drive_signatures())
        before = self.ledger()
        self.sql(
            "CREATE FUNCTION public.drive_acl_cutover(bigint,bigint,bigint) "
            "RETURNS bigint LANGUAGE sql AS $$ SELECT 0::bigint $$"
        )
        try:
            self.replay(319, "V319 is recorded but a retired Drive ACL shadow reducer still exists")
            require(self.ledger() == before)
            require(
                self.sql(
                    "SELECT to_regprocedure('public.drive_acl_cutover(bigint,bigint,bigint)') IS NOT NULL"
                )
                == "t"
            )
        finally:
            self.sql("DROP FUNCTION public.drive_acl_cutover(bigint,bigint,bigint)")

    def v320_failures(self, mailbox, actor, other_actor):
        cases = [
            (f"{mailbox},{other_actor},false", "rules_v320_mailbox_user_fkey"),
            (f"NULL,{actor},true", "rules_transport_no_legacy_user_chk"),
            (f"NULL,{actor},false", "rules_scope_shape_chk"),
        ]
        template_query = (
            "SELECT to_jsonb(t) FROM public.rule_templates t WHERE is_system ORDER BY id"
        )
        templates_before = self.sql(template_query, role=WORKER)
        for values, constraint in cases:
            rule = int(self.sql(
                "INSERT INTO public.rules(mailbox_id,user_id,is_transport_rule,name) "
                f"VALUES ({values},'v320-invalid-legacy-rule') RETURNING id", role=WORKER
            ))
            original_query = f"SELECT to_jsonb(r) FROM public.rules r WHERE id={rule}"
            original = json.loads(self.sql(original_query, role=WORKER))
            try:
                self.apply(constraint)
                ledger = self.ledger()
                require([line.split("|")[0] for line in ledger] == ["318", "319"], ledger)
                require(self.sql(LEGACY_USER_COLUMN) == "t")
                require(json.loads(self.sql(original_query, role=WORKER)) == original)
                require(self.sql(template_query, role=WORKER) == templates_before)
                require(
                    self.sql(
                        "SELECT count(*) FROM pg_constraint "
                        "WHERE conname IN ('rules_scope_shape_chk','rules_transport_no_legacy_user_chk',"
                        "'rules_v320_mailbox_user_fkey','mailboxes_v320_id_user_uniq')"
                    )
                    == "0"
                )
            finally:
                self.sql(f"DELETE FROM public.rules WHERE id={rule}", role=WORKER)

    def v320_tampered_replay(self):
        ledger = self.ledger()
        self.sql("ALTER TABLE public.rules ADD COLUMN user_id bigint")
        try:
            self.replay(320, "V320 is recorded but the retired rules user column still exists")
            require(self.sql(LEGACY_USER_COLUMN) == "t")
            require(self.ledger() == ledger)
        finally:
            self.sql("ALTER TABLE public.rules DROP COLUMN user_id")

        definition = self.sql(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid='public.rules'::regclass AND conname='rules_scope_shape_chk'"
        )
        require(definition.startswith("CHECK "), definition)
        self.sql("ALTER TABLE public.rules DROP CONSTRAINT rules_scope_shape_chk")
        try:
            self.replay(320, "V320 is recorded but the validated rules scope constraint is missing or incorrect")
            require(self.ledger() == ledger)
        finally:
            self.sql(f"ALTER TABLE public.rules ADD CONSTRAINT rules_scope_shape_chk {definition}")

    def execute_first_chunk(self, mailbox, actor):
        message = int(self.sql(
            "INSERT INTO public.messages(mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref) "
            f"SELECT {mailbox},id,'<v321-upgrade@mk.test>','sender@mk.test','v321-upgrade','raw/v321' "
            f"FROM public.tags WHERE mailbox_id={mailbox} AND name='Inbox' RETURNING id", role=WORKER
        ))
        draft = int(self.sql(
            "INSERT INTO public.messages(mailbox_id,folder_id,message_id,from_addr,thread_id,raw_ref,is_draft) "
            f"SELECT {mailbox},id,'<v324-unsent@mk.test>','sender@mk.test','v324-draft','raw/v324',true "
            f"FROM public.tags WHERE mailbox_id={mailbox} AND name='Inbox' RETURNING id", role=WORKER
        ))
        actor_scope = f"SET app.current_user_id='{actor}'; SET app.current_mailbox_id='{mailbox}';"
        rule = int(self.sql(
            f"{actor_scope} SELECT public.rule_personal_create({mailbox},{actor},"
            """'V321 personal rule',true,0,'server','[]','[{"type":"flag"}]',false)""",
            role=APP,
        ))
        handle = self.sql(
            f"{actor_scope} SELECT public.rules_apply_retroactive({mailbox},{rule},'all')", role=APP
        )
        claimed = self.sql(
            "SELECT id,claim_generation,payload->>'sweep_id' "
            "FROM public.work_queue_claim('v321-upgrade',ARRAY['rules.retro_chunk'],1,60,NULL)",
            role=WORKER,
        )
        work, generation, sweep = claimed.split("|")
        require(sweep == handle)
        require(
            self.sql(
                f"SELECT public.rules_retro_execute_chunk({int(work)},{int(generation)},'v321-upgrade')->>'status'",
                role=WORKER,
            )
            == "done"
        )
        require(
            self.sql(
                f"SELECT is_flagged FROM public.messages WHERE mailbox_id={mailbox} AND id={message}",
                role=WORKER,
            )
            == "t"
        )

        require(self.sql(
            f"SELECT is_draft, is_flagged FROM public.messages WHERE mailbox_id={mailbox} AND id={draft}",
            role=WORKER,
        ) == "t|f")

        # The pre-upgrade mailbox diverges from its user. Verify the actual
        # app and worker grants after applying only the embedded migrations.
        require(mailbox != actor)
        require(self.sql(
            f"{actor_scope} SELECT match_count, last_matched_at IS NOT NULL, rescue_count "
            f"FROM public.rules WHERE mailbox_id={mailbox} AND id={rule}", role=APP
        ) == "1|t|0")
        require(self.sql(
            f"{actor_scope} SELECT count(*) FROM public.rule_applications "
            f"WHERE mailbox_id={mailbox} AND message_id={message} AND sweep_id='{sweep}'", role=APP
        ) == "1")
        inbox = int(self.sql(
            f"{actor_scope} SELECT public.get_tag_id('Inbox',{mailbox})", role=APP
        ))
        patch = json.dumps({str(message): {f"mailboxIds/{inbox}": True}})
        result = json.loads(self.sql(
            f"{actor_scope} SELECT public.jmap_email_set_update({mailbox},'{patch}')", role=APP
        ))
        require(str(message) in result["updated"], result)
        require(self.sql(
            f"{actor_scope} SELECT rescue_count, public.rule_was_rescued({mailbox},NULL,NULL,'SENDER@MK.TEST') "
            f"FROM public.rules WHERE mailbox_id={mailbox} AND id={rule}", role=APP
        ) == "1|t")

    def verify_personal_replay(self, mailbox, actor):
        """The upgraded app role previews the flagged and rescued sweep result."""
        scope = (
            f"BEGIN READ ONLY; SET LOCAL app.current_user_id='{actor}'; "
            f"SET LOCAL app.current_mailbox_id='{mailbox}'; SET LOCAL statement_timeout='2s';"
        )

        def preview(conditions):
            actions = json.dumps([{"type": "archive"}])
            return json.loads(self.sql(
                f"{scope} SELECT public.rule_personal_replay("
                f"{mailbox},'{json.dumps(conditions)}','{actions}'); COMMIT", role=APP
            ))

        sender = {"field": "from_addr", "op": "equals", "value": "sender@mk.test"}
        result = preview([sender])
        require(result["matchCount"] == 1 and result["hurtCount"] == 1, result)
        require(result["hurtMatches"][0]["reasons"] == ["marked", "rescued"], result)
        exception = result["suggestedException"]
        require(exception == {"operator": "NOT", "conditions": [{"field": "protected", "op": "is_true"}]})
        narrowed = preview([sender, exception])
        require(narrowed["matchCount"] == narrowed["hurtCount"] == 0, narrowed)
        require(narrowed["suggestedException"] is None, narrowed)

        # Recheck scope-only promotion before and after replay. Even a live
        # global permission cannot transport an omitted personal condition.
        self.psql("-c", f"""
            BEGIN;
            WITH assigned AS (
                INSERT INTO public.admin_role_groups(name, permissions)
                VALUES ('v324-conversion', ARRAY['mail.pipeline']) RETURNING id
            )
            INSERT INTO public.admin_role_assignments(user_id, role_group_id, granted_by, eligible)
            SELECT {actor}, id, {actor}, false FROM assigned;
            SELECT public.rule_config_update({actor},
                public.rule_personal_create({mailbox},{actor},'v324-exclusion',false,0,'server',
                    '{json.dumps([exception])}','[{{"type":"archive"}}]',false),
                0,NULL,NULL,NULL,NULL,true,NULL,NULL,NULL);
            ROLLBACK;
        """, role=WORKER, failure="22P02: invalid rule condition shape, depth or entry count")

    def verify_rule_action_outcomes(self):
        mailbox, actor = self.account("v322-actions")
        scope = f"SET app.current_user_id='{actor}'; SET app.current_mailbox_id='{mailbox}';"
        for priority, (name, action) in enumerate((
            ("missing", {"type": "move_to", "params": {"folder": "Missing"}}),
            ("archive", {"type": "archive"}),
        )):
            self.sql(
                f"{scope} SELECT public.rule_personal_create({mailbox},{actor},'{name}',"
                f"true,{priority},'server','[]','{json.dumps([action])}',false)", role=APP
            )
        message = int(self.sql(
            "SELECT public.deliver('raw-v322','<v322@sender.test>','sender@sender.test','Sender',"
            f"(SELECT email FROM public.mailboxes WHERE id={mailbox} AND user_id={actor}),"
            "'[]','[]','[]','V322',NULL,NULL,'body',NULL,100,false,now(),'pass','pass','pass',0.0,NULL)",
            role=WORKER,
        ))
        step = int(self.sql(
            f"{scope} SELECT public.quick_step_set({mailbox},NULL,'Return','Zap',"
            """'[{"type":"move_to","params":{"folder":"Inbox"}}]')""", role=APP
        ))
        for _ in range(2):
            self.sql(
                f"{scope} SELECT public.quick_step_apply({mailbox},{step},id,received_at) "
                f"FROM public.messages WHERE mailbox_id={mailbox} AND id={message}", role=APP
            )
        require(self.sql(
            f"{scope} SELECT name,match_count,rescue_count FROM public.rules "
            f"WHERE mailbox_id={mailbox} ORDER BY priority", role=APP
        ) == "missing|0|0\narchive|1|1")

    def seed_pre_upgrade_submissions(self):
        """The historical schedule moved the draft in place. Undo had no durable marker."""
        mailbox, actor = self.account("v323-legacy")
        self.sql(
            f"""
            WITH old_messages AS (
                INSERT INTO public.messages(mailbox_id,folder_id,message_id,subject,from_addr,
                    thread_id,raw_ref,received_at,is_draft,scheduled_at,sent_at,in_reply_to)
                SELECT {mailbox}, public.get_tag_id('Sent',{mailbox}), '<'||name||'@old.test>', name,
                       'me@old.test', name, 'raw', now(), draft,
                       CASE WHEN NOT draft THEN now()-interval '1 hour' END, now(), '<old-parent>'
                  FROM (VALUES ('v323-legacy-sent',true),('v323-legacy-undone',false)) c(name,draft)
                RETURNING mailbox_id,id,received_at,is_draft
            ), completed AS (
                INSERT INTO public.scheduled_actions(mailbox_id,action_kind,fire_at,status,payload)
                SELECT mailbox_id,'send',now(),'done',jsonb_build_object('message_id',id,'received_at',received_at)
                  FROM old_messages WHERE is_draft
                RETURNING id
            )
            INSERT INTO public.scheduled_action_log(action_id,from_status,to_status,outcome,note)
            SELECT id,'processing','done','done','sent' FROM completed
            """,
            role=WORKER,
        )
        # A stale timestamp must not claim the withdrawn copy, and an additional
        # live schedule must not erase the completed copy's worker receipt.
        self.sql(
            f"""
            INSERT INTO public.scheduled_actions(mailbox_id,action_kind,fire_at,payload)
            SELECT mailbox_id,'send',now()+interval '1 hour',jsonb_build_object(
                'message_id',id,'received_at',CASE WHEN is_draft THEN received_at
                                                   ELSE received_at-interval '1 month' END)
            FROM public.messages WHERE mailbox_id={mailbox}
            """,
            role=WORKER,
        )
        return mailbox, actor

    def verify_pre_upgrade_submissions(self, mailbox, actor):
        scope = f"SET app.current_user_id='{actor}'; SET app.current_mailbox_id='{mailbox}';"
        require(self.sql(
            f"{scope} SELECT count(*), bool_and(submission_handed_off IS NULL), "
            "string_agg(subject,',') FILTER (WHERE public.rule_replay_eligible("
            "mailbox_id,id,received_at,is_draft,scheduled_at,submission_handed_off)) "
            f"FROM public.messages WHERE mailbox_id={mailbox}", role=APP
        ) == "2|t|v323-legacy-sent")
        result = json.loads(self.sql(
            """SELECT public.admin_transport_replay(
                '{"field":"subject","op":"starts_with","value":"v323-legacy-"}',
                '[{"type":"archive"}]')""", role=WORKER
        ))
        require(result["matchCount"] == 1 and result["hurtCount"] == 1, result)
        require(result["hurtBreakdown"]["replied"] == 1 and result["hurtBreakdown"]["rescued"] == 0, result)

    def seed_pre_upgrade_drafts(self):
        """Exercise the old in-place scheduler and both sides of the keyword change."""
        mailbox, actor = self.account("v323-pending")
        scope = f"SET app.current_user_id='{actor}'; SET app.current_mailbox_id='{mailbox}';"
        drafts_tag, address = self.sql(
            f"{scope} SELECT public.get_tag_id('Drafts',{mailbox}),email FROM public.mailboxes "
            f"WHERE id={mailbox} AND user_id={actor}", role=APP
        ).split("|")
        payload = {
            label: {
                "mailboxIds": {drafts_tag: True},
                "from": [{"email": address}],
                "to": [{"email": "customer@shop.test"}],
                "subject": f"v323-draft-{label}",
                "bodyValues": {"text": {"value": "Reply", "partId": "text"}},
            }
            for label in ("before", "after", "retained")
        }
        created = json.loads(self.sql(
            f"{scope} SELECT public.jmap_email_set_create({mailbox},'{json.dumps(payload)}')", role=APP
        ))
        require(set(created["created"]) == set(payload), created)
        ids = {key: int(item["id"]) for key, item in created["created"].items()}
        for label in ("before", "after"):
            submission = json.loads(self.sql(
                f"SELECT public.jmap_email_submission_set({mailbox},{actor},jsonb_build_object("
                f"'send',jsonb_build_object('emailId','{ids[label]}','sendAt',now()+interval '1 hour')))",
                role=WORKER,
            ))
            require(submission["created"]["send"]["undoStatus"] == "pending", submission)
        self.clear_draft_keyword(mailbox, actor, ids["before"])
        require(self.sql(
            f"{scope} SELECT count(*),count(*) FILTER (WHERE is_draft) FROM public.messages "
            f"WHERE mailbox_id={mailbox} AND scheduled_at IS NULL", role=APP
        ) == "3|2")
        return mailbox, actor, ids

    def clear_draft_keyword(self, mailbox, actor, draft):
        scope = f"SET app.current_user_id='{actor}'; SET app.current_mailbox_id='{mailbox}';"
        patch = json.dumps({str(draft): {"keywords/$draft": False}})
        result = json.loads(self.sql(
            f"{scope} SELECT public.jmap_email_set_update({mailbox},'{patch}')", role=APP
        ))
        require(str(draft) in result["updated"], result)

    def submit_old_draft(self, mailbox, actor, ids):
        self.clear_draft_keyword(mailbox, actor, ids["after"])
        patch = {"emailId": str(ids["retained"]), "onSuccessUpdateEmail": {"#draft": {"keywords/$draft": False}}}
        submission = json.loads(self.sql(
            f"SELECT public.jmap_email_submission_set({mailbox},{actor},'{json.dumps({'send': patch})}')",
            role=WORKER,
        ))
        sent = int(submission["created"]["send"]["id"])
        require(sent not in ids.values(), submission)
        return sent

    def verify_old_drafts(self, mailbox, actor, ids, sent):
        scope = f"SET app.current_user_id='{actor}'; SET app.current_mailbox_id='{mailbox}';"
        result = self.sql(
            f"{scope} SELECT count(*),count(*) FILTER (WHERE is_draft),"
            "count(*) FILTER (WHERE submission_handed_off IS FALSE),"
            "string_agg(id::text,',') FILTER (WHERE public.rule_replay_eligible("
            "mailbox_id,id,received_at,is_draft,scheduled_at,submission_handed_off)) "
            f"FROM public.messages WHERE mailbox_id={mailbox}", role=APP
        )
        require(result == f"4|0|3|{sent}", result)
        pending = json.loads(self.sql(
            f"{scope} SELECT public.jmap_email_submission_get({mailbox})", role=APP
        ))
        require({int(item["emailId"]) for item in pending["list"]} == {ids["before"], ids["after"]}, pending)
        for query in (
            """SELECT public.admin_transport_replay(
                '{"field":"subject","op":"starts_with","value":"v323-draft-"}',
                '[{"type":"archive"}]')""",
            """SELECT public.admin_dlp_replay('{}',ARRAY['v323-draft-'],1::real,'{}',0,'block')""",
        ):
            result = json.loads(self.sql(query, role=WORKER))
            require(result["matchCount"] == 1, result)

    def seed_pre_upgrade_external_hold(self):
        mailbox, actor = self.account("v337-dlp-sender")
        _, approver = self.account("v337-dlp-approver")
        sender_email, domain_id = self.sql(
            f"SELECT email, domain_id FROM public.mailboxes WHERE id={mailbox}", role=WORKER
        ).split("|")
        self.sql(
            "INSERT INTO public.approval_policies(consumer_type,name,enabled,priority,conditions,requires_approval,approver_spec) "
            f"VALUES ('mail.external_send','v337-dlp-hold',true,5,'{{\"external\":true,\"recipient_domain\":\"outside.v337.test\"}}'::jsonb,"
            f"true,jsonb_build_object('kind','named','user_id',{approver}))",
            role=WORKER,
        )
        require(
            self.sql(
                f"SELECT public.send({actor},{mailbox},'ref-v318-hold','<v318-hold@test>','{sender_email}',"
                """'[{"email":"ext@outside.v337.test"}]'::jsonb,'[]'::jsonb,'[]'::jsonb,"""
                "'V318 held external',NULL,NULL,'contains v337-dlp-secret',NULL,100,false,NULL) IS NULL",
                role=WORKER,
            )
            == "t"
        )
        req_id = int(
            self.sql(
                f"SELECT id FROM public.approval_requests WHERE requester_user_id={actor} "
                "AND consumer_type='mail.external_send' AND status='pending'",
                role=WORKER,
            )
        )
        return mailbox, actor, approver, int(domain_id), sender_email, req_id

    def verify_outbound_dlp_before_approval(self, mailbox, actor, approver, domain_id, sender_email, req_id):
        policy_id = int(
            self.sql(
                "INSERT INTO public.dlp_policies(domain_id,name,enabled,priority,action,keywords,applies_to_all) "
                f"VALUES ({domain_id},'v337-block-secret',true,10,'block',ARRAY['v337-dlp-secret'],true) RETURNING id",
                role=WORKER,
            )
        )
        scope = f"SET app.current_user_id='{actor}'; SET app.current_mailbox_id='{mailbox}';"
        self.psql(
            "-c",
            f"{scope} SELECT public.send({actor},{mailbox},'ref-v337-block','<v337-block@test>','{sender_email}',"
            """'[{"email":"ext@outside.v337.test"}]'::jsonb,'[]'::jsonb,'[]'::jsonb,"""
            "'V337 blocked',NULL,NULL,'contains v337-dlp-secret',NULL,100,false,NULL)",
            role=APP,
            failure="BZ005: Message blocked by DLP policy",
        )
        require(
            self.sql(
                f"SELECT count(*) FROM public.approval_requests WHERE requester_user_id={actor}",
                role=WORKER,
            )
            == "1"
        )
        self.psql(
            "-c",
            f"SELECT public.mail_external_approval_decide({req_id},{approver},'approve','release under block')",
            role=WORKER,
            failure="BZ005: Message blocked by DLP policy",
        )
        require(
            self.sql(
                f"SELECT status FROM public.approval_requests WHERE id={req_id}",
                role=WORKER,
            )
            == "pending"
        )
        require(
            self.sql(
                f"SELECT count(*) FROM public.messages WHERE mailbox_id={mailbox}",
                role=WORKER,
            )
            == "0"
        )
        self.sql(f"UPDATE public.dlp_policies SET enabled=false WHERE id={policy_id}", role=WORKER)
        require(
            self.sql(
                f"SELECT public.mail_external_approval_decide({req_id},{approver},'approve','release after unblock')",
                role=WORKER,
            )
            == "applied"
        )
        require(
            self.sql(
                f"SELECT count(*) FROM public.messages WHERE mailbox_id={mailbox}",
                role=WORKER,
            )
            == "1"
        )
        require(
            self.sql(
                f"SELECT count(*) FROM public.outbound_queue_hot WHERE mailbox_id={mailbox}",
                role=WORKER,
            )
            == "1"
        )

    def run(self):
        ledger = self.ledger()
        require(len(ledger) == 1 and ledger[0].startswith("318|"), ledger)
        require(self.sql("SELECT has_schema_privilege('setjoin_worker','public','CREATE')") == "f")
        require(
            self.sql(
                "SELECT to_regprocedure('public.rule_personal_create"
                "(bigint,bigint,text,boolean,integer,text,jsonb,jsonb,boolean)') IS NULL"
            )
            == "t",
            "fixture must be provisioned at V318 with its original reducers",
        )
        mailbox, actor = self.account("v321-owner")
        _, other_actor = self.account("v321-other")
        self.v319_failures(ledger, actor)
        self.v320_failures(mailbox, actor, other_actor)
        if self.superuser_dsn:
            self.v320_worker_drift(mailbox, other_actor)
        historical = self.seed_pre_upgrade_submissions()
        drafts = self.seed_pre_upgrade_drafts()
        approvals = v334_approval_retirement.prepare(self, require)
        held_dlp = self.seed_pre_upgrade_external_hold()
        upgrade_out = self.apply()
        require(f"database schema is now at version {HEAD}" in upgrade_out, upgrade_out)
        applied = self.ledger()
        v334_approval_retirement.verify(self, require, approvals)
        require([line.split("|")[0] for line in applied] == [str(v) for v in range(318, HEAD + 1)])
        require(self.sql(LEGACY_USER_COLUMN) == "f")
        require(
            self.sql(
                "SELECT conditions->>'operator' FROM public.rule_templates WHERE is_system AND name='Smart Mute'",
                role=WORKER,
            )
            == "AND"
        )
        require(
            self.sql(
                "SELECT pg_get_userbyid(proowner), prosecdef FROM pg_proc WHERE oid="
                "'public.rules_apply_retroactive(bigint,bigint,text)'::regprocedure"
            )
            == "setjoin_worker|t"
        )
        require(self.sql("SELECT has_schema_privilege('setjoin_worker','public','CREATE')") == "f")
        self.verify_pre_upgrade_submissions(*historical)
        sent = self.submit_old_draft(*drafts)
        self.verify_old_drafts(*drafts, sent)
        self.execute_first_chunk(mailbox, actor)
        self.verify_personal_replay(mailbox, actor)
        self.verify_rule_action_outcomes()
        self.verify_outbound_dlp_before_approval(*held_dlp)
        self.v319_tampered_replay()
        self.v320_tampered_replay()
        for version in sorted(MIGRATIONS):
            if version == 328:
                # This transaction creates a new table unconditionally.
                oid = self.sql("SELECT 'public.blob_dedup_uploads'::regclass::oid")
                self.replay(version, '42P07: relation "blob_dedup_uploads" already exists')
                require(self.sql("SELECT 'public.blob_dedup_uploads'::regclass::oid") == oid)
                require(self.ledger() == applied)
            elif version >= 333:
                self.psql("-f", str(MIGRATIONS[version]),
                          failure="25P01: LOCK TABLE can only be used in transaction blocks")
                require(self.ledger() == applied)
                self.replay(version, f"V{version} requires the V{version - 1} schema")
                require(self.ledger() == applied)
            else:
                self.replay(version)
        replay_out = self.apply()
        require(replay_out == f"database schema is up to date (version {HEAD})", replay_out)
        require(self.ledger() == applied)
        v334_approval_retirement.verify(self, require, approvals)
        self.verify_personal_replay(mailbox, actor)
        self.verify_pre_upgrade_submissions(*historical)
        self.verify_old_drafts(*drafts, sent)
        require(self.sql("SELECT has_schema_privilege('setjoin_worker','public','CREATE')") == "f")
        print(f"PASS V318 → V{HEAD} owner upgrade, rollback, replay, sweep, return, sender protection and personal preview")

    def v320_worker_drift(self, mailbox, other_actor):
        parsed_db = urllib.parse.unquote(urllib.parse.urlparse(self.superuser_dsn).path.lstrip("/"))
        if parsed_db != self.database:
            raise RuntimeError(
                f"superuser DSN targets database {parsed_db!r}, expected {self.database!r}"
            )
        owner_cluster = self.sql("SELECT current_database() || '|' || system_identifier FROM pg_control_system()")
        su_cluster = check_result(subprocess.run(
            ["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-d", self.superuser_dsn,
             "-c", "SELECT current_database() || '|' || system_identifier FROM pg_control_system()"],
            capture_output=True, text=True, timeout=30,
        ))
        if su_cluster != owner_cluster:
            raise RuntimeError(
                f"superuser DSN cluster/db mismatch: got {su_cluster!r}, expected {owner_cluster!r}"
            )
        worker_bypass = check_result(subprocess.run(
            ["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-d", self.superuser_dsn,
             "-c", "SELECT rolbypassrls FROM pg_roles WHERE rolname = 'setjoin_worker'"],
            capture_output=True, text=True, timeout=30,
        ))
        if worker_bypass != "t":
            raise RuntimeError(f"expected setjoin_worker BYPASSRLS=t before drift test, got {worker_bypass!r}")

        rule = int(self.sql(
            "INSERT INTO public.rules(mailbox_id,user_id,is_transport_rule,name) "
            f"VALUES ({mailbox},{other_actor},false,'v320-worker-drift') RETURNING id", role=WORKER
        ))
        original_query = f"SELECT to_jsonb(r) FROM public.rules r WHERE id={rule}"
        original = json.loads(self.sql(original_query, role=WORKER))
        revoked = False
        try:
            check_result(subprocess.run(
                ["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-d", self.superuser_dsn,
                 "-c", "ALTER ROLE setjoin_worker NOBYPASSRLS"],
                capture_output=True, text=True, timeout=30,
            ))
            revoked = True
            self.apply("native-RLS role posture incomplete: setjoin_worker")
            require([line.split("|")[0] for line in self.ledger()] == ["318", "319"])
            require(self.sql(LEGACY_USER_COLUMN) == "t")
        finally:
            if revoked:
                check_result(subprocess.run(
                    ["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-d", self.superuser_dsn,
                     "-c", "ALTER ROLE setjoin_worker BYPASSRLS"],
                    capture_output=True, text=True, timeout=30,
                ))
            require(json.loads(self.sql(original_query, role=WORKER)) == original)
            self.sql(f"DELETE FROM public.rules WHERE id={rule}", role=WORKER)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mailctl", type=Path)
    parser.add_argument("--database", required=True, help="assigned disposable V318 database name")
    parser.add_argument("--superuser-dsn", default=None,
                        help="optional explicit superuser DSN on the same cluster/database to exercise worker NOBYPASSRLS drift")
    args = parser.parse_args()
    assert_source_parity()
    Rehearsal(args.mailctl, args.database, superuser_dsn=args.superuser_dsn).run()
