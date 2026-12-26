"""#923. Verify calendar upgrade and rollback without reading any event rows."""

import hashlib
import json
from pathlib import Path

from backup_support import sql

REDUCERS = Path(__file__).resolve().parents[4] / "sql" / "reducers"
PREDECESSOR = Path(__file__).with_name("v007_calendar_windows_predecessor.sql")
OLD_FIND = "e07816220107113c42a02eb3b359777264cdb184a763e0d8bd4f31aca957db14"


FIND = "public.calendar_find_free_slots(bigint,bigint[],timestamptz,timestamptz,integer,integer,time,time,integer)"
AVAIL = "public.calendar_query_availability(bigint,bigint,bigint[],jsonb,integer,text)"
ROLES = ("setjoin_app", "setjoin_owner", "setjoin_worker")
_CANONICAL = {
    FIND: (
        "calendar_freebusy.sql",
        "CREATE OR REPLACE FUNCTION public.calendar_find_free_slots(",
    ),
    AVAIL: (
        "calendar_query_availability.sql",
        "CREATE OR REPLACE FUNCTION public.calendar_query_availability(",
    ),
}


def _require(condition, message):
    if not condition:
        raise AssertionError(message)


def _canonical_source(signature):
    """Exact canonical prosrc body from the approved reducer source."""
    file_name, marker = _CANONICAL[signature]
    text = (REDUCERS / file_name).read_text(encoding="utf-8")
    _require(text.count(marker) == 1, "canonical reducer marker must be unique")
    return text.split(marker, 1)[1].split("AS $$", 1)[1].split("$$", 1)[0]


# V008 and V009 admit only their pinned bodies, even on a fixture that
# replays reducers before applying the remaining ledger.
_PRE_V019 = {
    FIND: ("V008__continuous_calendar_windows.sql",
           "2074e785f88244d6da4abe8b39426cee4347d4e66ac2221b45ad01ccb3225c3e"),
    AVAIL: ("V009__calendar_availability.sql",
            "662eba8f5516ce4ceb2cb72096a384bb21da38167b8baafe0806611716990874"),
}


def replay_pre_v019():
    for signature, (filename, _) in _PRE_V019.items():
        text = (REDUCERS.parent / "dbschema" / filename).read_text(encoding="utf-8")
        marker = _CANONICAL[signature][1]
        start = text.index(marker)
        end = text.index(";", text.index("$$", text.index("AS $$", start) + 5))
        yield text[start : end + 1]


def _digest(signature, version):
    if version < 19:
        return _PRE_V019[signature][1]
    body = _canonical_source(signature)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _settings(raw):
    """Normalize pg_proc.proconfig for exact contract assertions."""
    values = {}
    for item in raw or ():
        key, _, value = item.partition("=")
        values[key.lower()] = value
    return {
        "search_path": [
            p.strip().strip('"')
            for p in values.pop("search_path", "").split(",")
            if p.strip()
        ],
        "timezone": values.pop("timezone", "").strip().strip("'"),
        **values,
    }


def _delivered(signature, ref, digest, owner, definer, volatile):
    return f"""to_regprocedure('{signature}')::oid IS DISTINCT FROM {ref}
       OR (SELECT encode(sha256(convert_to(prosrc, 'UTF8')), 'hex')
           FROM pg_proc WHERE oid = {ref}) IS DISTINCT FROM '{digest}'
       OR (SELECT pg_get_userbyid(proowner) FROM pg_proc WHERE oid = {ref})
          IS DISTINCT FROM '{owner}'
       OR (SELECT prosecdef FROM pg_proc WHERE oid = {ref}) IS DISTINCT FROM {str(definer).lower()}
       OR (SELECT provolatile FROM pg_proc WHERE oid = {ref}) IS DISTINCT FROM '{volatile}'
       OR (SELECT proacl FROM pg_proc WHERE oid = {ref}) IS NULL
       OR NOT has_function_privilege('setjoin_app', '{signature}', 'EXECUTE')
       OR NOT has_function_privilege('setjoin_worker', '{signature}', 'EXECUTE')
       OR NOT has_function_privilege('setjoin_owner', '{signature}', 'EXECUTE')
       OR EXISTS (SELECT 1 FROM aclexplode(
                    (SELECT proacl FROM pg_proc WHERE oid = {ref})) a
                  WHERE a.grantee = 0 OR a.privilege_type <> 'EXECUTE'
                     OR a.is_grantable)"""


def _settings_guard(ref):
    return f"""(SELECT COALESCE(cardinality(proconfig), 0) FROM pg_proc WHERE oid = {ref}) <> 2
       OR (SELECT count(*) FROM pg_proc p,
                  unnest(COALESCE(p.proconfig, '{{}}'::text[])) AS s
           WHERE p.oid = {ref} AND (
             (lower(split_part(s, '=', 1)) = 'search_path'
              AND replace(replace(substr(s, strpos(s, '=') + 1), ' ', ''), '"', '')
                  = 'pg_catalog,public')
             OR (lower(split_part(s, '=', 1)) = 'timezone'
                 AND upper(trim(both '''' from substr(s, strpos(s, '=') + 1))) = 'UTC')))
           <> 2"""


def before_ledger(version, find_oid, availability_oid=None):
    """Guard a pre-ledger fault for V008 or V009 on synthetic fixtures.

    version is 8 or 9; find_oid is the preserved V007 FIND OID;
    availability_oid is its prior OID when present before V009, else None.
    """
    _require(version in (8, 9), "unsupported calendar fault version")
    _require(
        type(find_oid) is int and 0 < find_oid < 2**32,
        "invalid calendar find routine identifier",
    )
    if availability_oid is not None:
        _require(
            type(availability_oid) is int and 0 < availability_oid < 2**32,
            "invalid calendar availability routine identifier",
        )
    find_ref = f"{find_oid}::oid"
    parts = [_delivered(FIND, find_ref, _digest(FIND, version), "setjoin_owner", False, "v")]
    if version == 8:
        if availability_oid is None:
            parts.append(f"to_regprocedure('{AVAIL}') IS NOT NULL")
        else:
            parts.append(
                f"to_regprocedure('{AVAIL}')::oid IS DISTINCT FROM {availability_oid}::oid"
            )
        message = "V008"
    else:
        parts.append(f"to_regprocedure('{AVAIL}') IS NULL")
        avail_ref = (
            f"{availability_oid}::oid"
            if availability_oid is not None
            else f"to_regprocedure('{AVAIL}')::oid"
        )
        parts.append(
            _delivered(AVAIL, avail_ref, _digest(AVAIL, version), "setjoin_worker", True, "s")
        )
        parts.append(_settings_guard(avail_ref))
        parts.append(
            "pg_catalog.has_schema_privilege('setjoin_worker', 'public', 'CREATE') IS NOT FALSE"
        )
        message = "V009"
    joined = "\n   OR ".join(parts)
    return f"""IF {joined} THEN
    RAISE EXCEPTION '{message} ledger insert preceded routine, setting or grant delivery';
END IF;"""


def snapshot(dsn, *, version, historical=False):
    """SELECT-only snapshot of V007/V008/V009 calendar routines and ledger."""
    _require(version >= 7, "calendar snapshot version below supported baseline")
    query = f"""SELECT json_build_object(
      'ledger', (SELECT COALESCE(json_agg(version ORDER BY version), '[]'::json)
                 FROM public.schema_migrations),
      'worker_schema_create', pg_catalog.has_schema_privilege(
        'setjoin_worker', 'public', 'CREATE'
      ),
      'functions', (
        WITH family(signature) AS (VALUES ('{FIND}'), ('{AVAIL}'))
        SELECT COALESCE(json_agg(json_build_object(
          'signature', f.signature,
          'exact', p.oid = to_regprocedure(f.signature)::oid,
          'oid', p.oid::bigint, 'owner', pg_get_userbyid(p.proowner),
          'digest', encode(sha256(convert_to(p.prosrc, 'UTF8')), 'hex'), 'invoker', NOT p.prosecdef, 'kind', p.prokind,
          'language', l.lanname, 'volatile', p.provolatile,
          'result', p.prorettype::regtype::text, 'settings', p.proconfig,
          'app', has_function_privilege('setjoin_app', p.oid, 'EXECUTE'),
          'worker', has_function_privilege('setjoin_worker', p.oid, 'EXECUTE'),
          'owner_execute', has_function_privilege('setjoin_owner', p.oid, 'EXECUTE'),
          'acl', COALESCE((SELECT json_agg(json_build_array(
              CASE WHEN a.grantee = 0 THEN 'PUBLIC'
                   ELSE pg_get_userbyid(a.grantee) END,
              pg_get_userbyid(a.grantor), a.privilege_type, a.is_grantable))
            FROM aclexplode(p.proacl) a), '[]'::json)
        ) ORDER BY f.signature, p.oid), '[]'::json)
        FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang
        JOIN family f ON p.proname =
          split_part(split_part(f.signature, '.', 2), '(', 1)
      )
    )"""
    state = json.loads(sql(dsn, query))
    if version >= 9:
        _require(
            state["worker_schema_create"] is False,
            "V009 worker retained CREATE on public schema",
        )
    _require(
        state["ledger"] == list(range(1, version + 1)),
        "unexpected migration ledger",
    )
    contracts = {FIND: ("setjoin_owner", True, "v")}
    if version >= 9 or not historical:
        contracts[AVAIL] = ("setjoin_worker", False, "s")
    found = {}
    for row in state["functions"]:
        signature = row["signature"]
        _require(
            signature in contracts and signature not in found,
            "unexpected or duplicate calendar routine",
        )
        owner, invoker, volatile = contracts[signature]
        _require(
            row["exact"] and row["kind"] == "f",
            "calendar routine signature identity or kind mismatch",
        )
        _require(row["owner"] == owner, "calendar routine owner mismatch")
        _require(row["invoker"] is invoker, "calendar routine security mode mismatch")
        _require(
            (row["language"], row["volatile"], row["result"])
            == ("plpgsql", volatile, "jsonb"),
            "calendar routine language, volatility or result mismatch",
        )
        row["acl"].sort()
        _require(
            row["acl"] == [[r, owner, "EXECUTE", False] for r in sorted(ROLES)],
            "calendar routine ACL mismatch",
        )
        _require(
            row["app"] is True
            and row["worker"] is True
            and row["owner_execute"] is True,
            "calendar routine execute privileges mismatch",
        )
        prior = historical and version == 7 and signature == FIND
        _require(
            row["digest"] == (OLD_FIND if prior else _digest(signature, version)),
            "calendar routine source digest mismatch",
        )
        if signature == AVAIL:
            _require(
                _settings(row["settings"])
                == {
                    "search_path": ["pg_catalog", "public"],
                    "timezone": "UTC",
                },
                "calendar availability settings mismatch",
            )
        found[signature] = row
    _require(
        set(found) == set(contracts),
        "unexpected calendar overload or shadow schema",
    )
    return {
        "version": version,
        "ledger": state["ledger"],
        "functions": found,
        "worker_schema_create": state["worker_schema_create"],
    }


def verify_step(dsn, before, *, latest, historical, applied):
    """A successful apply includes every pending version, rollback includes none."""
    installed = snapshot(
        dsn,
        version=latest if applied else before["version"],
        historical=historical and not applied,
    )
    for name, entry in before["functions"].items():
        _require(
            entry["oid"] == installed["functions"][name]["oid"],
            "calendar routine identifier changed across upgrade",
        )
    if not applied:
        _require(installed == before, "calendar predecessor changed on failed upgrade")
