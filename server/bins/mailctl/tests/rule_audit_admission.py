"""Rollback-only V011 admission cases for the disposable direct-DB suite."""

import subprocess

from backup_support import clean_dsn, pg_env, sql
from rule_audit_upgrade import MIGRATION, ROUTINES, require

NAMES_SQL = ",".join(f"'{r[1]}'" for r in ROUTINES)
CHECK = f"""SELECT jsonb_build_array(
    (SELECT jsonb_agg(to_jsonb(m) ORDER BY version) FROM schema_migrations m),
    (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.oid) FROM pg_proc p
     WHERE p.proname IN ({NAMES_SQL})),
    (SELECT jsonb_agg(to_jsonb(d) ORDER BY d.oid) FROM pg_default_acl d)
)"""

GUARD = """DO $test$
BEGIN
    IF current_database() !~ '^(gofree_[a-zA-Z0-9_]+|[a-zA-Z0-9_]+_test)$'
       OR current_user <> session_user
       OR current_user IN ('setjoin_app','setjoin_worker')
       OR (SELECT array_agg(version ORDER BY version) FROM public.schema_migrations)
          IS DISTINCT FROM ARRAY[1,2,3,4,5,6,7,8,9,10] THEN
        RAISE EXCEPTION 'expected dedicated V010 preimage';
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
        check=False,
        timeout=25,
    )
    require(sql(dsn, CHECK) == before, "V011 admission probe escaped rollback")
    require("fixture ready" in result.stdout.splitlines(), "invalid V011 admission setup")
    if failure:
        require(
            result.returncode == 3 and f"ERROR:  V011 {failure}" in result.stderr,
            f"did not observe expected V011 refusal: {failure} (got {result.stderr!r})",
        )
    else:
        require(
            result.returncode == 0 and result.stdout.strip().endswith("verified"),
            "V011 bootstrap did not confirm the intended routines and privileges",
        )


def _verify_new_sql():
    clauses = []
    for _rel, name, sig, _before_sha, after_sha, _ret in ROUTINES:
        clauses.append(
            f"""EXISTS (
                SELECT 1 FROM pg_proc p
                WHERE p.oid = to_regprocedure('{sig}')
                  AND p.proowner = current_user::regrole
                  AND NOT p.prosecdef AND p.prokind = 'f' AND NOT p.proretset
                  AND p.pronargdefaults = 0 AND p.proconfig IS NULL
                  AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex') = '{after_sha}'
                  AND (SELECT count(*)=3 AND count(DISTINCT a.grantee)=3
                       AND bool_and(a.grantee IN (current_user::regrole,'setjoin_app'::regrole,'setjoin_worker'::regrole)
                                    AND NOT a.is_grantable AND a.privilege_type='EXECUTE'
                                    AND a.grantor=current_user::regrole)
                       FROM aclexplode(p.proacl) a)
            )"""
        )
    return (
        "SELECT 'verified' WHERE (SELECT count(*) FROM public.schema_migrations WHERE version=11)=1 AND "
        + " AND ".join(clauses)
        + ";"
    )


def bootstrap(dsn):
    """Called only on the V010 catalog before reducer replay under the direct loader."""
    exercise(dsn, "", checks=_verify_new_sql())
    for relation in ("users", "mailboxes", "messages", "rules", "admin_audit_log"):
        exercise(
            dsn,
            f"""ALTER TABLE public.{relation} RENAME TO v011_original;
                CREATE TABLE public.{relation}(id bigint);
                INSERT INTO public.{relation} VALUES (1);""",
            "empty bootstrap required",
        )
    exercise(
        dsn,
        """ALTER TABLE public.rule_templates RENAME TO v011_original;
            CREATE TABLE public.rule_templates(id bigint, is_system boolean NOT NULL);
            INSERT INTO public.rule_templates VALUES (1, false);""",
        "empty bootstrap required",
    )
    exercise(
        dsn,
        f"CREATE FUNCTION {ROUTINES[0][2]} RETURNS {ROUTINES[0][5]} LANGUAGE sql AS 'SELECT 1::bigint';",
        "fresh bootstrap routine already exists",
    )
    exercise(dsn, "SET LOCAL ROLE setjoin_app;", "direct migration login required")


def installed(dsn):
    """Negative admission probes against the installed V010 owner catalog."""
    sig = ROUTINES[0][2]
    name = ROUTINES[0][1]
    exercise(dsn, f"DROP FUNCTION {sig};", f"installed routine missing: {name}")
    exercise(dsn, f"ALTER FUNCTION {sig} SECURITY DEFINER;", f"incompatible installed routine: {name}")
    exercise(dsn, f"REVOKE EXECUTE ON FUNCTION {sig} FROM setjoin_app;", f"incompatible installed routine: {name}")
    exercise(dsn, f"GRANT EXECUTE ON FUNCTION {sig} TO PUBLIC;", f"incompatible installed routine: {name}")
    exercise(
        dsn,
        f"""DO $drift$
DECLARE
    v_def text := pg_catalog.pg_get_functiondef('{sig}'::regprocedure);
    v_mut text := pg_catalog.replace(v_def, 'v_id BIGINT;', 'v_id BIGINT; -- hash drift');
BEGIN
    IF v_mut = v_def THEN
        RAISE EXCEPTION 'failed to mutate routine body for hash-drift probe';
    END IF;
    EXECUTE v_mut;
END
$drift$;""",
        f"incompatible installed routine: {name}",
    )
    exercise(dsn, f"CREATE FUNCTION public.{name}(integer) RETURNS integer LANGUAGE sql AS 'SELECT 1';", f"unexpected overload or shadow routine: {name}")
    exercise(dsn, "DELETE FROM public.schema_migrations WHERE version = 10;", "requires the owned standard V010 prefix")
    exercise(dsn, "SET LOCAL ROLE setjoin_app;", "direct migration login required")
