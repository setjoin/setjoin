"""V010 rule-audit predecessor and V011 recovery through the real mailctl runner."""

import hashlib
import json
import re
from pathlib import Path

from backup_support import sql

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
PREDECESSOR = HERE / "v010_rule_audit_predecessor.sql"
MIGRATION = ROOT / "sql/dbschema/V011__rule_audit_metadata.sql"
TARGET_VERSION = 11

# (reducer relative path, proname, regprocedure signature, old prosrc sha256, new prosrc sha256, rettype)
ROUTINES = (
    (
        "sql/reducers/rule_config_create.sql",
        "rule_config_create",
        "public.rule_config_create(bigint,bigint,text,boolean,integer,text,boolean,jsonb,jsonb,boolean)",
        "d5f995071e120c50cb4b9a36d7f5a4625d1f2cb79b694027b3db845027ce4526",
        "93542316f11fce19fa518631bba5561f4e8edde4a40af79ed61be3c191982fef",
        "bigint",
    ),
    (
        "sql/reducers/rule_config_delete.sql",
        "rule_config_delete",
        "public.rule_config_delete(bigint,bigint)",
        "f605dd3c038652129279e0d7d9b2b45de0de97040e6e63006dd4b664a629b14c",
        "8e7b310f4d8b49b1bea15f861e8dea77fc8b9cdcca1883b16a297f5e76916214",
        "boolean",
    ),
    (
        "sql/reducers/rule_config_template_create.sql",
        "rule_config_template_create",
        "public.rule_config_template_create(bigint,bigint,text,jsonb,jsonb)",
        "1834a5b9603503d6f655a750ba0355489dcf2609a4a410178d3a337b594a430e",
        "ccf0454bdc0094fbbc303d293b5b15dd251835d5a1f827b035a442589e4d4587",
        "bigint",
    ),
    (
        "sql/reducers/rule_config_update.sql",
        "rule_config_update",
        "public.rule_config_update(bigint,bigint,bigint,text,boolean,integer,text,boolean,jsonb,jsonb,boolean)",
        "b94b888ff2d18bf2eb3ed99b5e4a175ff31a06c1d490b9439ca783f58cfd6f02",
        "684915b6a49074983ff1995b9792385cb689756bdbfac58f4896c6a222f93b22",
        "boolean",
    ),
    (
        "sql/reducers/rule_template_crud.sql",
        "rule_template_create",
        "public.rule_template_create(bigint,text,text,text,jsonb,jsonb,jsonb,boolean,integer)",
        "f0acb46242edad98e8dd7f233f5ce866d04d3be8a0ec335cfd8d651717c0d1d8",
        "d0339bb2509410a32755c8c72445fbaaa738838b05b0613b8685f6de1c2e28e1",
        "bigint",
    ),
    (
        "sql/reducers/rule_template_crud.sql",
        "rule_template_update",
        "public.rule_template_update(bigint,bigint,text,text,boolean,text,jsonb,jsonb,jsonb,boolean,integer)",
        "76a8fafeb536f04b0e13d588d641976863c05ef3d70c3d0949ecd75ad09c0b26",
        "86662d3f36147e6c38c8caa49d949be366d8d1945527ad0f335edbed9274efc9",
        "boolean",
    ),
    (
        "sql/reducers/rule_template_crud.sql",
        "rule_template_delete",
        "public.rule_template_delete(bigint,bigint)",
        "69e26e9508268cf407c3abeeda35d54bdd8df2620da272df525cf44ea60a9f8f",
        "d0faf990399438d40c280a31c3f1e38f60448d1d34b433bca1775841ca803876",
        "boolean",
    ),
)


def require(condition, reason):
    if not condition:
        raise AssertionError(reason)


def _extract_body(text, name):
    pat = re.compile(
        rf"CREATE\s+OR\s+REPLACE\s+FUNCTION\s+(?:public\.)?{re.escape(name)}\s*\(.*?\)\s*RETURNS\s+[^$]+?(?:LANGUAGE\s+plpgsql(?:\s+SECURITY\s+INVOKER)?\s+AS|AS)\s*\$\$(.*?)\$\$(?:\s*LANGUAGE\s+plpgsql)?\s*;",
        re.S | re.I,
    )
    matches = pat.findall(text)
    require(len(matches) == 1, f"V011 expected exactly one definition for {name}")
    return matches[0]


def check_sources():
    """Pin all 7 function bodies across predecessor, reducers, and V011 migration."""
    pred_text = PREDECESSOR.read_text(encoding="utf-8")
    mig_text = MIGRATION.read_text(encoding="utf-8")
    for rel, name, _sig, before_sha, after_sha, _ret in ROUTINES:
        red_text = (ROOT / rel).read_text(encoding="utf-8")
        require(
            hashlib.sha256(_extract_body(pred_text, name).encode()).hexdigest() == before_sha,
            f"V011 predecessor body mismatch for {name}",
        )
        require(
            hashlib.sha256(_extract_body(red_text, name).encode()).hexdigest() == after_sha,
            f"V011 reducer body mismatch for {name}",
        )
        require(
            hashlib.sha256(_extract_body(mig_text, name).encode()).hexdigest() == after_sha,
            f"V011 migration body mismatch for {name}",
        )


def before_ledger(oids):
    """The injected failure must occur after all 7 in-place replacements."""
    require(isinstance(oids, dict) and set(oids) == {r[1] for r in ROUTINES}, "invalid V011 OID map")
    checks = []
    for _rel, name, sig, _before_sha, after_sha, _ret in ROUTINES:
        oid = oids[name]
        require(type(oid) is int and 0 < oid < 2**32, f"invalid V011 OID for {name}")
        checks.append(
            f"""IF NOT EXISTS (
        SELECT FROM pg_proc p WHERE p.oid={oid}::oid
          AND p.oid=to_regprocedure('{sig}')
          AND NOT p.prosecdef AND p.proowner='setjoin_owner'::regrole
          AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')='{after_sha}'
          AND has_function_privilege('setjoin_app',p.oid,'EXECUTE')
          AND has_function_privilege('setjoin_worker',p.oid,'EXECUTE')
          AND NOT EXISTS (SELECT FROM aclexplode(p.proacl) WHERE grantee=0)
    ) THEN RAISE EXCEPTION 'V011 ledger insert preceded delivery of {name}'; END IF;"""
        )
    return "\n".join(checks)


def snapshot(dsn, *, version, historical=False):
    sigs = ",".join(f"to_regprocedure('{r[2]}')" for r in ROUTINES)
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
                'acl',(SELECT json_agg(json_build_array(pg_get_userbyid(a.grantee),
                        a.privilege_type,pg_get_userbyid(a.grantor),a.is_grantable)
                        ORDER BY a.grantee,a.grantor)
                       FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a)
            )) FROM pg_proc p JOIN pg_language l ON p.prolang=l.oid
                WHERE p.oid IN ({sigs})))""",
        )
    )
    require(state["ledger"] == list(range(1, version + 1)), "V011 ledger mismatch")
    routines = state["routines"]
    expected_names = {r[1] for r in ROUTINES}
    require(set(routines) == expected_names, "V011 missing routine")
    for _rel, name, _sig, before_sha, after_sha, rettype in ROUTINES:
        r = routines[name]
        require(r["body"] == (before_sha if historical else after_sha), f"V011 wrong body for {name}")
        require(
            r["language"] == "plpgsql"
            and r["kind"] == "f"
            and r["result"] == rettype
            and r["config"] is None
            and r["volatile"] == "v"
            and r["parallel"] == "u"
            and not r["strict"]
            and r["owner"] == "setjoin_owner"
            and not r["definer"]
            and sorted(r["acl"])
            == [
                [role, "EXECUTE", "setjoin_owner", False]
                for role in ("setjoin_app", "setjoin_owner", "setjoin_worker")
            ],
            f"V011 unexpected attributes or grants for {name}",
        )
    return state


def verify_step(dsn, before, *, historical, applied, latest):
    after = snapshot(
        dsn,
        version=latest if applied else TARGET_VERSION - 1,
        historical=historical and not applied,
    )
    expected = {
        name: before["routines"][name]
        | {"body": after_sha if (applied or not historical) else before_sha}
        for _rel, name, _sig, before_sha, after_sha, _ret in ROUTINES
    }
    require(after["routines"] == expected, "V011 changed routine identity, descriptor, or grants")
