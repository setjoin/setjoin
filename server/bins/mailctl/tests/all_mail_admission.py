"""Rollback-only V010 admission cases for the disposable direct-DB suite."""

import subprocess

from all_mail_upgrade import AFTER, MIGRATION, QUERY, require
from backup_support import clean_dsn, pg_env, sql

CHECK = """SELECT jsonb_build_array(
    (SELECT jsonb_agg(to_jsonb(m) ORDER BY version) FROM schema_migrations m),
    (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.oid) FROM pg_proc p
     WHERE p.proname IN ('all_mail','jmap_email_query')),
    (SELECT jsonb_agg(to_jsonb(d) ORDER BY d.oid) FROM pg_default_acl d)
)"""

GUARD = """DO $test$
BEGIN
    IF current_database() !~ '^(gofree_[a-zA-Z0-9_]+|[a-zA-Z0-9_]+_test)$'
       OR current_user <> session_user
       OR current_user IN ('setjoin_app','setjoin_worker')
       OR (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
          IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9] THEN
        RAISE EXCEPTION 'expected dedicated V009 preimage';
    END IF;
END
$test$;"""


def exercise(dsn, setup, failure=None, *, checks=""):
    """ON_ERROR_STOP closes the uncommitted transaction on an expected fault."""
    before = sql(dsn, CHECK)
    command = "\n".join(
        (
            "BEGIN;",
            GUARD,
            setup,
            "SELECT 'fixture ready';",
            MIGRATION.read_text(encoding="utf-8"),
            checks,
            "ROLLBACK;",
        )
    )
    result = subprocess.run(
        ["psql", clean_dsn(dsn), "-XwqAt", "-v", "ON_ERROR_STOP=1"],
        input=command,
        env=pg_env(dsn),
        capture_output=True,
        text=True,
        check=False,  # A refusal must match the expected SQL diagnostic.
        timeout=25,
    )
    require(sql(dsn, CHECK) == before, "V010 admission probe escaped rollback")
    require(
        "fixture ready" in result.stdout.splitlines(), "invalid V010 admission setup"
    )
    if failure:
        require(
            result.returncode == 3 and f"ERROR:  V010 {failure}" in result.stderr,
            f"did not observe expected V010 refusal: {failure}",
        )
    else:
        require(
            result.returncode == 0 and result.stdout.strip().endswith("verified"),
            "V010 bootstrap did not confirm the intended query and privileges",
        )


RESET_DEFAULTS = """
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS
    FROM setjoin_app, setjoin_worker;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM setjoin_app, setjoin_worker;
ALTER DEFAULT PRIVILEGES GRANT EXECUTE ON FUNCTIONS TO PUBLIC;
CREATE FUNCTION public.v010_control() RETURNS integer LANGUAGE sql AS 'SELECT 1';
DO $check$
BEGIN
    IF (SELECT array_agg(a.grantee ORDER BY a.grantee)
          FROM pg_proc p, LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
          WHERE p.oid='public.v010_control()'::regprocedure)
       IS DISTINCT FROM ARRAY[0::oid,current_user::regrole::oid] THEN
        RAISE EXCEPTION 'default grants mask the V010 bootstrap test';
    END IF;
END
$check$;
DROP FUNCTION public.v010_control();
"""

VERIFY_NEW = f"""SELECT 'verified' FROM pg_proc p
WHERE p.oid=to_regprocedure('{QUERY}') AND p.proowner=current_user::regrole
  AND NOT p.prosecdef AND p.prokind='f' AND NOT p.proretset
  AND p.pronargdefaults=4 AND p.proconfig IS NULL
  AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='{AFTER}'
  AND (SELECT count(*) FROM public.schema_migrations WHERE version=10)=1
  AND (SELECT count(*)=3 AND count(DISTINCT a.grantee)=3
       AND bool_and(a.grantee IN (current_user::regrole,'setjoin_app'::regrole,'setjoin_worker'::regrole)
                    AND NOT a.is_grantable AND a.privilege_type='EXECUTE'
                    AND a.grantor=current_user::regrole)
         FROM aclexplode(p.proacl) a);"""


def bootstrap(dsn):
    """Called only before the V009 reducer replay under the direct loader."""
    exercise(dsn, RESET_DEFAULTS, checks=VERIFY_NEW)
    # One real row at a time so foreign keys cannot make the first EXISTS
    # short circuit the other two checks. Each original relation returns
    # intact on rollback, including its dependencies and partition tree.
    for relation in ("users", "mailboxes", "messages"):
        exercise(
            dsn,
            f"""ALTER TABLE public.{relation} RENAME TO v010_original;
                CREATE TABLE public.{relation}(id bigint);
                INSERT INTO public.{relation} VALUES (1);""",
            "empty bootstrap required",
        )
    exercise(
        dsn,
        f"CREATE FUNCTION {QUERY} RETURNS jsonb LANGUAGE sql AS 'SELECT NULL::jsonb';",
        "fresh owned catalog required",
    )
    exercise(dsn, "SET LOCAL ROLE setjoin_app;", "direct migration login required")


def installed(owner):
    """Apply the actual V010 SQL to variants of the installer-owned catalog."""
    for adjustment in (
        "STRICT",
        "STABLE",
        "PARALLEL SAFE",
        "SECURITY DEFINER",
        "SET search_path TO public",
    ):
        exercise(
            owner,
            f"ALTER FUNCTION {QUERY} {adjustment};",
            "incompatible installed query",
        )
    for change in (
        f"REVOKE EXECUTE ON FUNCTION {QUERY} FROM setjoin_app;",
        f"REVOKE EXECUTE ON FUNCTION {QUERY} FROM setjoin_worker;",
        f"GRANT EXECUTE ON FUNCTION {QUERY} TO PUBLIC;",
        f"GRANT EXECUTE ON FUNCTION {QUERY} TO setjoin_app WITH GRANT OPTION;",
    ):
        exercise(owner, change, "incompatible installed query")
    exercise(owner, f"DROP FUNCTION {QUERY};", "installed query missing")
    exercise(
        owner,
        "CREATE FUNCTION public.jmap_email_query(text) RETURNS text LANGUAGE sql AS 'SELECT $1';",
        "unexpected overload or shadow routine",
    )
    for change in (
        "DELETE FROM public.schema_migrations WHERE version=7;",
        "COMMENT ON TABLE public.schema_migrations IS 'foreign';",
    ):
        exercise(owner, change, "requires the owned standard V009 prefix")

    header = """CREATE FUNCTION public.jmap_email_query(
        p_mailbox_id bigint, p_filter jsonb DEFAULT NULL, p_sort jsonb DEFAULT NULL,
        p_position integer DEFAULT 0, p_limit integer DEFAULT 50
    ) RETURNS jsonb"""
    body = """ LANGUAGE plpgsql AS $$BEGIN RETURN '{}'::jsonb; END;$$;"""
    for variant in (
        header + body,
        header.replace("DEFAULT 50", "DEFAULT 5") + body,
        header.replace("p_sort", "foreign_sort") + body,
        header + " LANGUAGE sql AS 'SELECT NULL::jsonb';",
        header.replace("RETURNS jsonb", "RETURNS text")
        + " LANGUAGE sql AS 'SELECT NULL::text';",
        header.replace("RETURNS jsonb", "RETURNS SETOF jsonb")
        + " LANGUAGE plpgsql AS $$BEGIN RETURN NEXT '{}'::jsonb; RETURN; END;$$;",
        header.replace("50\n    )", "50, OUT row_data jsonb\n    )")
        + " LANGUAGE sql AS 'SELECT NULL::jsonb';",
    ):
        exercise(
            owner,
            f"DROP FUNCTION {QUERY};\n{variant}",
            "incompatible installed query",
        )
