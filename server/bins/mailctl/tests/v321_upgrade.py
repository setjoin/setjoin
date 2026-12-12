"""V318 upgrade rehearsal against an explicitly assigned disposable database."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import urllib.parse
from pathlib import Path


SQL = Path(__file__).resolve().parents[4] / "sql"
MIGRATIONS = {
    int(match[1]): path
    for path in sorted((SQL / "dbschema").glob("V*__*.sql"))
    if (match := re.match(r"^V(\d+)__", path.name)) and int(match[1]) >= 319
}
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


def assert_source_parity():
    """Pin V321 history and verify every current reducer against its last delivery."""
    require(HEAD >= 322 and sorted(MIGRATIONS) == list(range(319, HEAD + 1)))
    # V322 replaces three full V321 blocks. Keep immutable historical bytes
    # covered too, including the retired versions of those three reducers.
    require(hashlib.sha256(MIGRATIONS[321].read_bytes()).hexdigest()
            == "32fab452d8cdc8ea3f9a09e2ffb0ad2fbdbdda8ce25b58c909f56abe73eb6455")
    marker = re.compile(rb"^-- Source: (sql/reducers/\w+\.sql)(?: \((\w+)\))?\n", re.M)
    latest = {}
    for version in range(321, HEAD + 1):
        migration = MIGRATIONS[version].read_bytes()
        blocks = list(marker.finditer(migration))
        if version in (321, 322):
            require(len(blocks) == {321: 16, 322: 20}[version], version)
            require(len({m.groups() for m in blocks}) == len(blocks), version)
        for match in blocks:
            latest[match.groups()] = (migration, match.end())

    for (path, name), (migration, offset) in latest.items():
        source = (SQL.parent / path.decode()).read_bytes()
        if name:
            definition = re.search(
                rb"^CREATE OR REPLACE FUNCTION (?:public\.)?" + name + rb"\(.*?^\$\$[^;]*;\n",
                source, re.M | re.S,
            )
            require(definition is not None, (path, name))
            source = definition.group()
        require(migration[offset:].startswith(source), (path, name))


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

    def psql(self, *args, role=OWNER, failure=None):
        result = subprocess.run(
            ["psql", "-XwqAt", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=verbose",
             "-d", self.dsns[role], *args],
            capture_output=True, text=True, timeout=30,
        )
        return check_result(result, failure)

    def sql(self, statement, *, role=OWNER):
        return self.psql("-c", statement, role=role)

    def replay(self, version, failure=None):
        self.psql("-f", str(MIGRATIONS[version]), failure=failure)

    def apply(self, failure=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("DB_", "MAILCTL_"))}
        env["DB_DIRECT_OWNER_DSN"] = self.dsns[OWNER]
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
        upgrade_out = self.apply()
        require(f"database schema is now at version {HEAD}" in upgrade_out, upgrade_out)
        applied = self.ledger()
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
        self.execute_first_chunk(mailbox, actor)
        self.verify_rule_action_outcomes()
        self.v319_tampered_replay()
        self.v320_tampered_replay()
        for version in sorted(MIGRATIONS):
            self.replay(version)
        replay_out = self.apply()
        require(replay_out == f"database schema is up to date (version {HEAD})", replay_out)
        require(self.ledger() == applied)
        require(self.sql("SELECT has_schema_privilege('setjoin_worker','public','CREATE')") == "f")
        print(f"PASS V318 → V{HEAD} owner upgrade, rollback, replay, sweep, return and sender protection")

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
            self.apply("V320 preflight refused: row security is still active")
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
