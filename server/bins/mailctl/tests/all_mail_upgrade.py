"""V009 query identity and V010 recovery through the real mailctl runner."""

import hashlib
import json
from pathlib import Path

from backup_support import sql

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
PREDECESSOR = HERE / "v009_email_query_predecessor.sql"
MIGRATION = ROOT / "sql/dbschema/V010__all_mail_query.sql"
V036 = (
    ROOT
    / "sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql"
)
QUERY = "public.jmap_email_query(bigint,jsonb,jsonb,integer,integer)"
LEGACY = "public.all_mail(bigint)"
BEFORE = "be3ad99fca7bed4e2a91ab5598e064ca7b546cef420edd2c02c4f9207ef46036"
AFTER = "2e0bce96b7254435b1ae84794ea25f3ac35192dc84894c8b79343a08be03b27e"
CURRENT = "c3c629d4ebce9ce8f21ef3ad00b131f06e593d79858e2aa407f95c6c670a7ac9"


def require(condition, reason):
    if not condition:
        raise AssertionError(reason)


def check_sources():
    """Pin each body independently of the migration's own admission test."""
    for path, expected in (
        (PREDECESSOR, BEFORE),
        (MIGRATION, AFTER),
        (ROOT / "sql/reducers/jmap_email.sql", CURRENT),
        (V036, CURRENT),
    ):
        raw = path.read_text(encoding="utf-8")
        text = raw.replace(
            "FUNCTION public.jmap_email_query(", "FUNCTION jmap_email_query("
        )
        marker = "CREATE OR REPLACE FUNCTION jmap_email_query("
        require(text.count(marker) == 1, "V010 missing query definition")
        body = text.split(marker)[1].split("AS $$", 1)[1].split("$$ LANGUAGE", 1)[0]
        require(
            hashlib.sha256(body.encode()).hexdigest() == expected,
            "V010 body mismatch",
        )


def replay_pre_v036():
    """Restore V010's query definition on pre-V036 fixtures after reducer replay."""
    text = MIGRATION.read_text(encoding="utf-8")
    marker = "CREATE OR REPLACE FUNCTION public.jmap_email_query("
    require(text.count(marker) == 1, "V010 missing query definition")
    start = text.index(marker)
    end = text.index(";", text.index("$$ LANGUAGE plpgsql", start))
    return text[start : end + 1]


def _expected_body(version, *, historical=False):
    if historical:
        return BEFORE
    return CURRENT if version >= 36 else AFTER


def _expected_config(version):
    return ["search_path=pg_catalog, public, pg_temp"] if version >= 36 else None


def before_ledger(oid):
    """The injected failure must occur after the in-place replacement."""
    require(type(oid) is int and 0 < oid < 2**32, "invalid V010 query OID")
    return f"""IF NOT EXISTS (
        SELECT FROM pg_proc p WHERE p.oid={oid}::oid
          AND p.oid=to_regprocedure('{QUERY}')
          AND NOT p.prosecdef AND p.proowner='setjoin_owner'::regrole
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='{AFTER}'
          AND has_function_privilege('setjoin_app',p.oid,'EXECUTE')
          AND has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
          AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) WHERE grantee=0)
    ) THEN RAISE EXCEPTION 'V010 ledger insert preceded query delivery'; END IF;"""


def snapshot(dsn, *, version, historical=False):
    state = json.loads(
        sql(
            dsn,
            f"""SELECT json_build_object(
            'ledger', (SELECT json_agg(version ORDER BY version)
                       FROM public.schema_migrations),
            'routines', (SELECT json_object_agg(p.proname, json_build_object(
                'oid',p.oid::bigint, 'owner',pg_get_userbyid(p.proowner),
                'args',pg_get_function_arguments(p.oid),
                'result',pg_get_function_result(p.oid),
                'definer',p.prosecdef, 'volatile',p.provolatile,
                'config',p.proconfig, 'kind',p.prokind, 'strict',p.proisstrict,
                'parallel',p.proparallel, 'language',l.lanname,
                'body',encode(sha256(convert_to(p.prosrc,'UTF8')),'hex'),
                'definition',CASE WHEN p.proname='all_mail' THEN
                        pg_get_functiondef(p.oid) END,
                'acl',(SELECT json_agg(json_build_array(pg_get_userbyid(a.grantee),
                        a.privilege_type,pg_get_userbyid(a.grantor),a.is_grantable)
                        ORDER BY a.grantee,a.grantor)
                       FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a)
            )) FROM pg_proc p JOIN pg_language l ON p.prolang=l.oid
                WHERE p.oid IN (to_regprocedure('{QUERY}'),to_regprocedure('{LEGACY}'))))""",
        )
    )
    require(state["ledger"] == list(range(1, version + 1)), "V010 ledger mismatch")
    routines = state["routines"]
    require(set(routines) == {"all_mail", "jmap_email_query"}, "V010 missing reader")
    query = routines["jmap_email_query"]
    require(
        query["body"] == _expected_body(version, historical=historical),
        "wrong query body",
    )
    require(
        query["language"] == "plpgsql"
        and query["kind"] == "f"
        and query["result"] == "jsonb"
        and query["config"] == _expected_config(version)
        and query["volatile"] == "v"
        and query["parallel"] == "u"
        and not query["strict"],
        "unexpected query attributes",
    )
    for routine in routines.values():
        require(
            routine["owner"] == "setjoin_owner"
            and not routine["definer"]
            and sorted(routine["acl"])
            == [
                [role, "EXECUTE", "setjoin_owner", False]
                for role in ("setjoin_app", "setjoin_owner", "setjoin_worker")
            ],
            "V010 owner or privileges changed",
        )
    probe = (HERE / "v010_all_mail_probes.sql").read_text(encoding="utf-8")
    require(probe.count(":historical") == 1, "V010 probe selector missing")
    sql(dsn, probe.replace(":historical", "true" if historical else "false"))
    return state


def verify_step(dsn, before, *, historical, applied, latest):
    version = latest if applied else 9
    is_historical = historical and not applied
    after = snapshot(dsn, version=version, historical=is_historical)
    expected = before["routines"] | {
        "jmap_email_query": before["routines"]["jmap_email_query"]
        | {
            "body": _expected_body(version, historical=is_historical),
            "config": _expected_config(version),
        }
    }
    require(
        after["routines"] == expected,
        "V010 changed routine identity, descriptor or grants",
    )
