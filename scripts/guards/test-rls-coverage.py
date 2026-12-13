"""Exercise both RLS guard CLIs on ordered migrations, as specified in sql/DOX.md."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

MODE = sys.argv.pop(1)
GUARD = Path(__file__).with_name(f"check-rls-{MODE}.sh")


class CoverageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for directory in ("schema", "reducers", "tests"):
            (self.root / directory).mkdir()
        self.env = os.environ.copy()
        for key, value in (
            ("SCHEMA_DIR", "schema"),
            ("REDUCERS_DIR", "reducers"),
            ("TESTS_DIR", "tests"),
            ("ALLOWLIST_FILE", "list"),
        ):
            self.env[f"RLS_{MODE.upper()}_{key}"] = str(self.root / value)
        self.write(
            "schema/V1__anchor.sql",
            """
            CREATE TABLE anchor(id int);
            ALTER TABLE anchor FORCE ROW LEVEL SECURITY;
            CREATE POLICY access ON anchor USING (true);
            """,
        )
        self.write("reducers/update.sql", "UPDATE anchor SET id=0;")
        self.write("list", "anchor\tPENDING\t-\t-\tfixture\n")

    def write(self, path, text):
        (self.root / path).write_text(text, encoding="utf-8")

    def guard(self, expected, *messages):
        result = subprocess.run(
            ["bash", str(GUARD)],
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, expected, result.stdout)
        for message in messages:
            self.assertIn(message, result.stdout)

    def test_dynamic_force_survives_table_rename(self):
        self.write(
            "schema/V2__loop.sql",
            """
            CREATE TABLE old_name(id int);
            DO $body$ DECLARE t text; BEGIN
              FOREACH t IN ARRAY ARRAY['old_name'] LOOP
                EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', t);
              END LOOP;
            END $body$;
            CREATE POLICY access ON old_name USING (true);
            """,
        )
        self.write(
            "schema/V10__rename.sql",
            'ALTER TABLE IF EXISTS ONLY "public"."old_name" RENAME TO current_name;',
        )
        self.write("reducers/write.sql", "DELETE FROM ONLY public.current_name;")
        self.guard(1, "current_name: FORCE'd", "NO entry")

    def test_policy_replay(self):
        self.write(
            "schema/V2__policy.sql",
            """
            CREATE TABLE worker_data(id int);
            ALTER TABLE worker_data FORCE ROW LEVEL SECURITY;
            CREATE POLICY access ON worker_data USING (current_user='setjoin_owner')
              WITH CHECK (current_user='setjoin_owner');
            ALTER POLICY access ON worker_data RENAME TO policy_2;
            CREATE POLICY access ON worker_data FOR UPDATE USING (true);
            DROP POLICY IF EXISTS access ON public.worker_data RESTRICT;
            DO $$ DECLARE t text; BEGIN
              FOREACH t IN ARRAY ARRAY['worker_data'] LOOP
                EXECUTE format('CREATE POLICY %I_read ON public.%I FOR SELECT USING (current_setting(''app.current_user_id'', true) IS NOT NULL)', t, t);
              END LOOP;
            END $$;
            """,
        )
        self.write("reducers/write.sql", "INSERT INTO worker_data VALUES (1);")
        if MODE == "denial":
            self.guard(1, "worker_data: FORCE'd", "NO entry")
            return
        self.guard(0, "required (writer + write-capable):  1")
        self.write(
            "schema/V3__alter.sql",
            """
            ALTER POLICY policy_2 ON worker_data USING (current_user='setjoin_worker')
              WITH CHECK (current_user='setjoin_worker');
            """,
        )
        self.guard(1, "worker_data: FORCE'd", "NO entry")
        self.write(
            "schema/V4__replace.sql",
            """
            DROP POLICY policy_2 ON worker_data;
            CREATE POLICY policy_2 ON worker_data FOR SELECT USING (true);
            """,
        )
        self.guard(0, "required (writer + write-capable):  1")

    def test_replacement_starts_without_force_or_policies(self):
        self.write(
            "schema/V2__replace.sql",
            """
            CREATE TABLE stale(id int);
            CREATE TABLE replacement(id int);
            ALTER TABLE stale FORCE ROW LEVEL SECURITY;
            ALTER TABLE replacement ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
            CREATE POLICY access ON replacement FOR INSERT WITH CHECK (true);
            DROP TABLE IF EXISTS public.stale, "public".replacement RESTRICT;
            CREATE TABLE replacement(id int);
            """,
        )
        self.write("reducers/write.sql", 'UPDATE ONLY public."replacement" SET id=10;')
        self.guard(0)
        self.write(
            "list", "anchor\tPENDING\t-\t-\tfixture\nstale\tPENDING\t-\t-\tretired\n"
        )
        self.guard(1, "stale: stale classification")
        self.write("list", "anchor\tPENDING\t-\t-\tfixture\n")
        self.write(
            "schema/V3__new.sql", "ALTER TABLE replacement FORCE ROW LEVEL SECURITY;"
        )
        if MODE == "allow":
            self.guard(0)
        else:
            self.guard(1, "replacement: FORCE'd")
        self.write(
            "schema/V4__policy.sql", "CREATE POLICY fresh ON replacement USING (true);"
        )
        self.guard(1, "replacement: FORCE'd")
        self.write(
            "schema/V5__unforce.sql",
            "ALTER TABLE replacement NO FORCE ROW LEVEL SECURITY;",
        )
        self.guard(0)

    def test_only_immediate_public_ddl_changes_force(self):
        self.write(
            "schema/V2__immediate.sql",
            r"""
            CREATE TABLE "Keep"(id int);
            DO $do$ BEGIN
              ALTER TABLE "public"."Keep" FORCE ROW LEVEL SECURITY, DISABLE ROW LEVEL SECURITY;
              CREATE POLICY "read and write" ON "Keep" USING (true);
            END $do$;
            CREATE TABLE IF NOT EXISTS "Keep"(id int);
            CREATE TABLE elsewhere."Keep"(id int);
            ALTER TABLE elsewhere."Keep" NO FORCE ROW LEVEL SECURITY;
            DROP TABLE elsewhere."Keep";
            /* outer /* inner */ DROP TABLE "Keep"; */
            SELECT 'DROP TABLE "Keep";', E'quote\' DROP TABLE "Keep";',
                   $tag$DROP TABLE "Keep";$tag$, 1 AS "DROP TABLE ""Keep"";";
            CREATE FUNCTION later() RETURNS void LANGUAGE plpgsql AS $body$
            BEGIN
              ALTER TABLE "Keep" NO FORCE ROW LEVEL SECURITY;
              DROP TABLE "Keep";
            END $body$;
            CREATE TEMP TABLE ignored(id int);
            ALTER TABLE ignored FORCE ROW LEVEL SECURITY;
            CREATE POLICY access ON ignored USING (true);
            ALTER TABLE "Keep" ADD COLUMN note text DEFAULT 'row level security';
            """,
        )
        self.write("reducers/mutate.sql", 'INSERT INTO "public"."Keep" VALUES (1);')
        self.guard(1, "Keep: FORCE'd")
        self.write(
            "list", "anchor\tPENDING\t-\t-\tfixture\nKeep\tPENDING\t-\t-\tfixture\n"
        )
        self.guard(0)

    def test_reject_unknown_dynamic_targets_and_invalid_syntax(self):
        for sql in (
            "DO $$ BEGIN EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', unknown); END $$;",
            "DO $$ BEGIN EXECUTE format('DROP POLICY x ON %I', unknown); END $$;",
            "DO $$ BEGIN EXECUTE format('ALTER TABLE %I RENAME TO hidden', unknown); END $$;",
            (
                "DO $$ BEGIN FOREACH t IN ARRAY ARRAY['anchor', expression] LOOP "
                "EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t); END LOOP; END $$;"
            ),
            "ALTER TABLE anchor MAYBE FORCE ROW LEVEL SECURITY;",
            "CREATE POLICY impossible ON anchor FOR UNKNOWN;",
            "/* unterminated",
        ):
            with self.subTest(sql=sql):
                self.write("schema/V7__invalid.sql", sql)
                self.guard(1, "UNSUPPORTED", "V7__invalid.sql:")

    def test_duplicate_key_and_retired_coverage_fail(self):
        entry = "anchor\tPENDING\t-\t-\tfixture\n"
        self.write("list", entry * 2)
        self.guard(1, "anchor: duplicate")
        self.write("list", entry + "retired\tCOVERED\tnone.pg\tgone\tretired\n")
        self.guard(1, "retired: stale classification")

    def test_covered_entries_need_real_role_and_assertion_text_even_without_writer(
        self,
    ):
        self.write(
            "schema/V2__extra.sql",
            "CREATE TABLE extra(id int); ALTER TABLE extra FORCE ROW LEVEL SECURITY;",
        )
        self.write(
            "list",
            "anchor\tPENDING\t-\t-\tfixture\nextra\tCOVERED\textra.pg\tproof text\tfixture\n",
        )
        self.guard(1, "extra.pg")
        role = "SET LOCAL ROLE setjoin_app;\n"
        assertion = "SELECT is((SELECT count(*) FROM extra), 0::bigint, 'proof text');"
        self.write(
            "tests/extra.pg",
            "-- " + role + "SET LOCAL ROLE setjoin_worker;\n" + assertion,
        )
        self.guard(1, "extra: ", "ROLE setjoin_app")
        for stale in (
            "-- " + assertion,
            assertion.replace("proof text", "changed"),
            "SELECT 'proof text';",
            "SELECT concat('select is (', 'proof text');",
            "SELECT ok(true, 'wrong'), concat('extra', 'proof text');",
            "SELECT is('proof text', 'proof text');",
            "SELECT ok(false, concat('wrong', 'proof text'));",
        ):
            with self.subTest(stale=stale):
                self.write("tests/extra.pg", role + stale)
                self.guard(1, "extra: ", "assertion")
        for prefix in ("", "SELECT 1 AS id \\gset\n", "WITH sample AS (SELECT 1)\n"):
            with self.subTest(prefix=prefix):
                self.write("tests/extra.pg", role + prefix + assertion)
                self.guard(0)
        self.write(
            "tests/extra.pg",
            "SELECT concat('x', $sql$DO $$ BEGIN SET ROLE setjoin_app; END $$;$sql$) "
            "AS throws_ok;\n" + assertion,
        )
        self.guard(1, "extra: ", "ROLE setjoin_app")

    def test_input_paths_and_empty_extraction(self):
        keys = ["SCHEMA_DIR", "TESTS_DIR", "ALLOWLIST_FILE"]
        if MODE == "allow":
            keys.append("REDUCERS_DIR")
        for key in keys:
            with self.subTest(key=key):
                name = f"RLS_{MODE.upper()}_{key}"
                original = self.env[name]
                self.env[name] = str(self.root / "not-found")
                self.guard(1, "not-found")
                self.env[name] = original
        if MODE == "allow":
            self.write("reducers/update.sql", "-- UPDATE anchor SET id = 1;")
            self.guard(1, "No reducer writers")
            self.write("reducers/update.sql", "UPDATE anchor SET id = 1;")
        self.write("schema/V1__anchor.sql", "CREATE TABLE plain(id int);")
        self.guard(1, "no FORCE")
        self.write("schema/V1__anchor.sql", "-- empty")
        self.guard(1, "Zero logical tables")

    def test_live_reducer_body_and_second_write_policy(self):
        self.write(
            "schema/V3__two_policies.sql",
            """
            CREATE TABLE active(id int);
            ALTER TABLE active ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
            CREATE POLICY maintenance ON active USING (current_user = 'setjoin_owner')
              WITH CHECK (current_user = 'setjoin_owner');
            CREATE POLICY application ON active FOR DELETE USING (true);
            """,
        )
        self.write(
            "reducers/foreign.sql",
            """
            -- INSERT INTO active VALUES (1);
            SELECT 'DELETE FROM active', $doc$UPDATE active SET id=1;$doc$;
            UPDATE other.active SET id=1;
            """,
        )
        if MODE == "allow":
            self.guard(0)
        else:
            self.guard(1, "active: FORCE'd")
        self.write(
            "reducers/real.sql",
            """
            CREATE OR REPLACE FUNCTION remove_active() RETURNS void LANGUAGE plpgsql
            AS $code$ BEGIN
              DELETE FROM ONLY
                public.active WHERE id = 1;
            END $code$;
            """,
        )
        self.guard(1, "active: FORCE'd")

    def test_unresolved_dynamic_ddl_cannot_be_ignored(self):
        self.write(
            "schema/V4__unknown.sql",
            """
            DO $block$ DECLARE command text := 'ALTER TABLE anchor NO FORCE ROW LEVEL SECURITY';
            BEGIN EXECUTE command; END $block$;
            """,
        )
        self.guard(1, "UNSUPPORTED", "V4__unknown.sql:")

    def test_dynamic_action_cannot_be_discarded(self):
        for command in (
            "format('ALTER TABLE public.%I %s', t, operation)",
            "'ALTER TABLE public.' || t || ' ' || operation",
            "format('%s', operation)",
        ):
            with self.subTest(command=command):
                self.write(
                    "schema/V2__unresolved.sql",
                    f"""
                    DO $block$ DECLARE t text; operation text := 'FORCE ROW LEVEL SECURITY';
                    BEGIN
                      FOREACH t IN ARRAY ARRAY['anchor'] LOOP
                        EXECUTE {command};
                      END LOOP;
                    END $block$;
                    """,
                )
                self.guard(1, "UNSUPPORTED", "V2__unresolved.sql:")

    def test_dynamic_reducer_writers(self):
        self.write(
            "schema/V2__dynamic.sql",
            """
            CREATE TABLE dyn(id int);
            ALTER TABLE dyn FORCE ROW LEVEL SECURITY;
            CREATE POLICY writer ON dyn USING (true);
            """,
        )
        for command in (
            "EXECUTE 'INSERT INTO public.dyn VALUES (1)'",
            "EXECUTE 'DELETE FROM ONLY public.dyn WHERE ' || 'id=1'",
            "EXECUTE format('UPDATE dyn SET id=%L', 1)",
            "cmd := 'UPDATE public.dyn SET id=' || '1'; EXECUTE cmd",
            "EXECUTE $cmd$DELETE FROM public.dyn WHERE id=$1$cmd$ USING 2",
        ):
            with self.subTest(command=command):
                self.write(
                    "reducers/new.sql",
                    f"""CREATE OR REPLACE FUNCTION f() RETURNS void LANGUAGE plpgsql
                    AS $body$ DECLARE cmd text; BEGIN {command}; END $body$;""",
                )
                self.guard(1, "dyn: FORCE'd", "NO entry")

    def test_force_on_a_partition_still_requires_coverage(self):
        self.write(
            "schema/V2__partition.sql",
            """
            CREATE TABLE parent(id int) PARTITION BY RANGE(id);
            CREATE TABLE child(id int);
            ALTER TABLE parent ATTACH PARTITION child FOR VALUES FROM (1) TO (9);
            ALTER TABLE child FORCE ROW LEVEL SECURITY;
            CREATE POLICY change ON child FOR INSERT WITH CHECK (true);
            """,
        )
        self.write("reducers/write.sql", "INSERT INTO child VALUES (2);")
        self.guard(1, "child: FORCE'd")
        self.write("schema/V3__drop.sql", "DROP TABLE parent;")
        self.guard(0)


if __name__ == "__main__":
    unittest.main()
