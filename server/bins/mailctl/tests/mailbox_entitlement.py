"""Product V003 checks inside the direct CLI's guarded disposable database."""

import hashlib
import json
import re
import subprocess
from pathlib import Path

from backup_support import clean_dsn, pg_env, sql

V003 = "V003__retire_mailbox_entitlement_wrapper.sql"
PREDECESSOR = Path(__file__).with_name("v002_mailbox_entitlement.sql")
ROUTINES_PREDECESSOR = Path(__file__).with_name("v002_entitlement_routines.sql")
WRAPPER = "public.check_app_entitlement(bigint,text)"

MIGRATIONS = Path(__file__).resolve().parents[4] / "sql/dbschema"
V012 = MIGRATIONS / "V012__notes_notebooks_sections_pages.sql"
V020 = MIGRATIONS / "V020__a08_mail_task_reminders_and_ref_separation.sql"
V012_ENTITLEMENT_SHA = "9bd3830142db588eb91274658b2b0b68878d4c3241903c38d3c78cfbdd432946"
V020_ENTITLEMENT_SHA = "bbf90a4b8dcd7773a620d90baeb8a1b432beea03cc03f49078928362c533a6f1"
ENTITLEMENT_SIG = r"check_user_app_entitlement\(\s*p_user_id\s+BIGINT,\s*p_app\s+TEXT\s*\)"

# V012 updates these three surviving routines to add 'notes' (and changes
# effective_capabilities(bigint,bigint) from LANGUAGE sql to LANGUAGE plpgsql).
# Pin exact V002 -> V012 prosrc SHA-256 digests so V003 and V012 both validate.
V012_UPDATES = {
    (
        "effective_capabilities",
        "6bb57573677e2c0045fe99746f670c3c6e6e11002a28b72e36f986b951b00550",
    ): "632f9cbc7ad68a8b382903d6515bec8085d1dbb910afdebdbf24ec47b7570ac7",
    (
        "effective_capabilities",
        "cbb3dd60bda4c0b6f34d37f8b10c2471e6050ca0ea58cc96f40914b1599a8364",
    ): "d65e7236860f0b330197bcd6b4e2caccc16e4986535453d00e9e77af7167333f",
    (
        "check_user_app_entitlement",
        "47efa8dc6326b8bef8d2b13058891c3b09499082989080eb38710d7d023cf234",
    ): V012_ENTITLEMENT_SHA,
}
V012_AFTER = {(name, digest) for (name, _before), digest in V012_UPDATES.items()}
_SOURCE_SPECS = (
    (
        "effective_capabilities",
        r"effective_capabilities\(\s*p_mailbox_id\s+BIGINT\s*\)",
        "sql/reducers/effective_capabilities.sql",
        "6bb57573677e2c0045fe99746f670c3c6e6e11002a28b72e36f986b951b00550",
        "632f9cbc7ad68a8b382903d6515bec8085d1dbb910afdebdbf24ec47b7570ac7",
        "plpgsql",
        "plpgsql",
    ),
    (
        "effective_capabilities",
        r"effective_capabilities\(\s*p_mailbox_id\s+BIGINT,\s*p_device_id\s+BIGINT\s*\)",
        "sql/reducers/effective_capabilities.sql",
        "cbb3dd60bda4c0b6f34d37f8b10c2471e6050ca0ea58cc96f40914b1599a8364",
        "d65e7236860f0b330197bcd6b4e2caccc16e4986535453d00e9e77af7167333f",
        "sql",
        "plpgsql",
    ),
    (
        "check_user_app_entitlement",
        ENTITLEMENT_SIG,
        "sql/reducers/check_user_app_entitlement.sql",
        "47efa8dc6326b8bef8d2b13058891c3b09499082989080eb38710d7d023cf234",
        V012_ENTITLEMENT_SHA,
        "plpgsql",
        "plpgsql",
    ),
)
WRAPPER_DIGEST = "7d3d933d77e758f28ba609565f34f00ca785a8800896e13e095d7d1e08d11810"


def routine_definition(text, sig_re):
    pat = re.compile(
        rf"CREATE\s+OR\s+REPLACE\s+FUNCTION\s+(?:public\.)?{sig_re}"
        rf"(?P<head>.*?)AS\s*\$\$(?P<body>.*?)\$\$(?P<tail>[^;]*);",
        re.S,
    )
    matches = list(pat.finditer(text))
    assert len(matches) == 1, f"expected 1 definition for {sig_re}, got {len(matches)}"
    return matches[0]


def _extract_body_and_lang(text, sig_re):
    m = routine_definition(text, sig_re)
    if sig_re == ENTITLEMENT_SIG:
        assert re.search(r"SET\s+search_path\s*=\s*pg_catalog,\s*public\s*$", m["head"], re.I), (
            "unexpected check_user_app_entitlement search path"
        )
    lang_match = re.search(
        r"LANGUAGE\s+(sql|plpgsql)\b", m.group("head") + " " + m.group("tail"), re.I
    )
    assert lang_match is not None, f"missing LANGUAGE for {sig_re}"
    return m.group("body"), lang_match.group(1).lower()


def check_sources(*, v012=True):
    """Pin each historical body separately from the current canonical reducer."""
    root = Path(__file__).resolve().parents[4]
    pred_text = ROUTINES_PREDECESSOR.read_text(encoding="utf-8")
    wrapper_text = PREDECESSOR.read_text(encoding="utf-8")
    wrapper_body, wrapper_lang = _extract_body_and_lang(
        wrapper_text, r"check_app_entitlement\(\s*p_mailbox_id\s+BIGINT,\s*p_app\s+TEXT\s*\)"
    )
    assert wrapper_lang == "plpgsql"
    assert hashlib.sha256(wrapper_body.encode("utf-8")).hexdigest() == WRAPPER_DIGEST

    v012_text = V012.read_text(encoding="utf-8") if v012 else None
    for name, sig_re, rel, before_sha, after_sha, before_lang, after_lang in _SOURCE_SPECS:
        pred_body, pred_lang = _extract_body_and_lang(pred_text, sig_re)
        assert pred_lang == before_lang, f"V002 language mismatch for {name}"
        assert hashlib.sha256(pred_body.encode("utf-8")).hexdigest() == before_sha, (
            f"V002 body mismatch for {name}"
        )
        if v012_text is not None:
            current_sha = V020_ENTITLEMENT_SHA if sig_re == ENTITLEMENT_SIG else after_sha
            sources = [
                ("V012", v012_text, after_sha),
                ("reducer", (root / rel).read_text(encoding="utf-8"), current_sha),
            ]
            if sig_re == ENTITLEMENT_SIG:
                sources.append(("V020", V020.read_text(encoding="utf-8"), current_sha))
            for label, src, expected_sha in sources:
                body, lang = _extract_body_and_lang(src, sig_re)
                assert lang == after_lang, f"{label} language mismatch for {name}"
                assert hashlib.sha256(body.encode("utf-8")).hexdigest() == expected_sha, (
                    f"{label} body mismatch for {name}"
                )


def product(catalog):
    if catalog == [(1, "V001__baseline.sql")]:
        return False
    if catalog[1:] == [(2, "V002__fixture_patch.sql"), (3, "V003__fixture_patch.sql")]:
        return False
    assert catalog[1:3] == [(2, "V002__atomic_overwrite_import.sql"), (3, V003)]
    return True


def snapshot(dsn):
    """Compare actual object identity, authority and body, including after failure."""
    value = sql(
        dsn,
        """SELECT json_build_object(
          'routines', (SELECT json_agg(json_build_array(
            p.proname, p.oid, p.proowner, p.proacl, p.prosecdef, p.provolatile,
            p.proconfig, p.proargtypes, p.prorettype,
            encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')) ORDER BY p.oid)
            FROM pg_proc p WHERE p.pronamespace='public'::regnamespace
             AND p.proname IN ('account_scope','check_user_app_entitlement',
               'effective_capabilities','set_app_entitlement','check_app_entitlement')),
          'ledger', (SELECT json_agg(m ORDER BY version) FROM public.schema_migrations m),
          'evidence', (SELECT json_agg(e ORDER BY schema_version)
                         FROM public.schema_migration_evidence e))""",
    )
    return json.loads(value)


def verify_step(dsn, before, added_versions):
    after = snapshot(dsn)
    if not added_versions:
        assert after == before, "refused CLI step changed the entitlement catalog"
        return
    survivors = [r for r in before["routines"] if r[0] != "check_app_entitlement"]
    assert len(survivors) == 5
    if 12 in added_versions:
        if 3 in added_versions:
            matched = set()
            expected = []
            for row in survivors:
                key = (row[0], row[9])
                if key in V012_UPDATES:
                    matched.add(key)
                    row = [*row[:9], V012_UPDATES[key]]
                expected.append(row)
            assert matched == set(V012_UPDATES), (
                f"expected all V002 entitlement digests before V003..V012, matched {matched}"
            )
            survivors = expected
        else:
            present = {(row[0], row[9]) for row in survivors}
            assert V012_AFTER.issubset(present), (
                f"expected V012 entitlement digests on post-V002 preimage, got {present}"
            )
    if 20 in added_versions:
        (gate,) = [row for row in survivors if row[0] == "check_user_app_entitlement"]
        assert gate[6] == ["search_path=pg_catalog, public"]
        assert gate[9] == V012_ENTITLEMENT_SHA
        survivors = [
            [*row[:9], V020_ENTITLEMENT_SHA] if row is gate else row
            for row in survivors
        ]
    assert after["routines"] == survivors
    start = len(before["ledger"])
    assert after["ledger"][:start] == before["ledger"]
    assert [row["version"] for row in after["ledger"][start:]] == added_versions
    assert after["evidence"] == before["evidence"]


def _psql(dsn, script, *, timeout):
    return subprocess.run(
        [
            "psql",
            clean_dsn(dsn),
            "-XwqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-v",
            "VERBOSITY=verbose",
        ],
        env=pg_env(dsn),
        input=script,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def concurrent_read(owner):
    """The ledger lock must not stall either read on a separate connection."""
    result = _psql(
        owner,
        """BEGIN READ ONLY;
SET LOCAL statement_timeout = '2s';
SET LOCAL lock_timeout = '500ms';
SET LOCAL search_path = pg_catalog, public;
SELECT public.check_user_app_entitlement(-1::bigint, 'mail');
DO $read$
BEGIN
    PERFORM public.effective_capabilities(-1::bigint);
    RAISE EXCEPTION 'missing mailbox unexpectedly resolved';
EXCEPTION WHEN SQLSTATE 'BZ001' THEN
    NULL;
END;
$read$;
ROLLBACK;
""",
        timeout=5,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "f"


def probe(dsn, setup="", failure=None):
    """Use a real caller transaction, including rollback after successful DDL."""
    migration = Path(__file__).resolve().parents[4] / "sql/dbschema" / V003
    body = migration.read_text(encoding="utf-8")
    result = _psql(
        dsn,
        f"""BEGIN;
SET LOCAL lock_timeout = '7s';
SET LOCAL search_path = '';
{setup}
{body}
SELECT current_setting('lock_timeout'),
       to_regprocedure('{WRAPPER}') IS NULL,
       array_agg(version ORDER BY version) FROM public.schema_migrations;
ROLLBACK;
""",
        timeout=12,
    )
    if failure is None:
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "7s|t|{1,2,3}"
    else:
        assert result.returncode == 3, failure
        assert failure in result.stderr, f"expected {failure}, got {result.stderr}"


def bootstrap(dsn):
    probe(dsn)
    probe(
        dsn,
        """INSERT INTO public.users(id,username,domain_id,email,display_name,enabled)
           SELECT 70001,'v003',id,'v003@guest.invalid','test',false
           FROM public.domains WHERE name='guest.invalid';""",
        "V003 populated bootstrap",
    )


def installed(dsn, owner):
    """The original V002 wrapper is a test input, never a surviving reducer."""
    before = snapshot(dsn)
    assert len(before["routines"]) == 6
    probe(owner)
    probe(owner, f"DROP FUNCTION {WRAPPER};")
    probe(dsn, failure="V003 installed owner")
    probe(dsn, "SET LOCAL ROLE setjoin_owner;", "V003 direct login")
    changed = """CREATE OR REPLACE FUNCTION public.effective_capabilities(p_mailbox_id bigint)
      RETURNS jsonb LANGUAGE plpgsql STABLE AS $$BEGIN RETURN '{}'::jsonb; END;$$;"""
    for setup, error in [
        (changed, "V003 routine"),
        (f"DROP FUNCTION {WRAPPER};\n{changed}", "V003 routine"),
        (
            "ALTER FUNCTION public.check_user_app_entitlement(bigint,text) RENAME TO missing_gate;",
            "V003 family",
        ),
        (
            "CREATE FUNCTION public.effective_capabilities(int) RETURNS int LANGUAGE sql AS 'SELECT 1';",
            "V003 family",
        ),
        (f"ALTER FUNCTION {WRAPPER} OWNER TO setjoin_owner;", "V003 routine"),
        (
            "GRANT EXECUTE ON FUNCTION public.account_scope(bigint) TO PUBLIC;",
            "V003 routine",
        ),
        (
            "ALTER FUNCTION public.approval_personal_consumer(text) RENAME TO absent;",
            "V003 dependency",
        ),
        (
            "REVOKE EXECUTE ON FUNCTION public.admin_assignment_active(boolean,timestamptz) FROM setjoin_app;",
            "V003 dependency",
        ),
        (
            """ALTER FUNCTION public.is_guest_account(bigint) OWNER TO setjoin_owner;
               REVOKE EXECUTE ON FUNCTION public.is_guest_account(bigint) FROM setjoin_worker;
               DO $$ BEGIN
                 IF pg_catalog.has_function_privilege('setjoin_worker',
                      'public.is_guest_account(bigint)', 'EXECUTE') THEN
                   RAISE EXCEPTION 'worker denial fixture failed';
                 END IF;
               END; $$;""",
            "V003 worker execute",
        ),
        (
            """CREATE FUNCTION public.indirect_caller() RETURNS boolean LANGUAGE plpgsql
               AS $$BEGIN RETURN public.check_app_entitlement(1,'mail'); END;$$;""",
            "V003 stored caller",
        ),
        (
            "CREATE VIEW public.dependent_gate AS SELECT public.check_app_entitlement(1,'mail') AS permitted;",
            "2BP01",
        ),
    ]:
        probe(owner, setup, error)
    assert snapshot(dsn) == before, "V003 probes failed to roll back"
