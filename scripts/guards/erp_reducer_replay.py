"""Compare ERP reloads against the historical install and ordered V036 changes."""

import hashlib
import re
import sys
from pathlib import Path

V035 = "sql/dbschema/V035__longtail_r1_consolidation_and_smtp_fence.sql"
V036 = "sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql"
PROVISION = "scripts/provision-roles.sql"
OPERATOR = "server/crates/pg/src/operator/schema/ownership.sql"

# Pin the entire historical migration, including the superseded definitions.
# The inner hashes are the reviewed V036 pg_proc.prosrc values, in install order.
SOURCES = {
    "V033": (
        "erp_m4_w4_ops_cn_governance",
        "a7facb1408d869457b8e4302049d31fcc1dad721772b135fb0069b75935697be",
        {
            "erp_bank_statement_import": "424e879850aba8895e6c944d56279022f8415e8aa8882845d000305aa949f69b",
        },
    ),
    "V034": (
        "erp_phase2_migration_consolidation",
        "e35470d5e9ecfb4fdec6108736f4be4928b2632b93cdc6b1c4662bc932e25617",
        {
            "erp_migration_batch_guard": "ca05a59df63309de9400751afe7c5914f8e94ba559c5d5b7848df9e3db81c371",
            "erp_migration_mapping_guard": "aa315e3ad6210eddb5fa6ab4da0cb82d475d33b593f7e46324beac0a6a54b454",
            "erp_intercompany_elimination_post": "cfa24fdca669d080b982b32334c9e70614014efb7ca7cc414559744a58f98227",
        },
    ),
}
INDEX = """CREATE UNIQUE INDEX erp_bank_statement_full_invoice_uidx
  ON public.erp_bank_statements (tenant_id, company_id, reconciled_invoice_id)
  WHERE reconciled_invoice_id IS NOT NULL;"""
FUNCTION = re.compile(
    r"^CREATE OR REPLACE FUNCTION public\.(erp_\w+)\(.*? AS \$\$(.*?)^\$\$;$",
    re.M | re.S,
)
ERP_DDL = re.compile(
    r"\b(?:CREATE(?:\s+OR\s+REPLACE)?|ALTER|DROP)\s+FUNCTION\s+"
    r'(?:IF\s+EXISTS\s+)?(?:"?public"?\s*\.\s*)?"?(erp_\w+)"?\s*\(',
    re.I,
)


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def matrix(sql, suffix):
    """Limit the search to active rows in the indicated catalog check."""
    before, sep, _ = sql.partition(suffix)
    _, start, values = before.rpartition("(VALUES")
    require(sep and start, f"missing V036 matrix {suffix}")
    return " ".join(re.sub(r"--.*", "", values).split())


def check_roles(files, original, name, header, digest):
    signature = re.search(
        rf"^ALTER FUNCTION (public\.{name}\(.*\)) OWNER TO setjoin_worker;$",
        original,
        re.M,
    )[1]
    app = f"GRANT EXECUTE ON FUNCTION {signature} TO setjoin_app;" in original
    definer = "SECURITY DEFINER" in header
    prefix = f"('{signature}', "
    app_entry = str(app).lower()
    role = f"{prefix}{app_entry}, true, true, {str(definer).lower()}, true, NULL)"
    body = f"{prefix}'{digest}', {header.count(' DEFAULT ')})"
    for path in (V036, PROVISION, OPERATOR):
        alias = "r" if path == OPERATOR else "expected"
        roles = matrix(
            files[path],
            f") AS {alias}(signature, app_entry, worker_entry, worker_owned, is_definer, utc, local_setting)",
        )
        bodies = matrix(files[path], ") AS wanted(signature,source_sha256,defaults)")
        for rows, row in ((roles, role), (bodies, body)):
            require(
                rows.count(f"('public.{name}(") == 1 and row in rows,
                f"{path} missing or changed V036 row {row}",
            )


def check(files, version):
    stem, historical_hash, replacements = SOURCES[version]
    migration = f"sql/dbschema/{version}__{stem}.sql"
    reducer = f"sql/reducers/{stem}.sql"
    history = files[migration]
    require(sha256(history) == historical_hash, f"immutable {version} changed")
    original = history.split("GRANT CREATE ON SCHEMA public TO setjoin_worker;\n\n")[1]
    original = original.partition("\nREVOKE CREATE ON SCHEMA public FROM ")[0]

    ddl = files[V036]
    expected = [name for _, _, changes in SOURCES.values() for name in changes]
    require(
        not ERP_DDL.search(files[V035]) and ERP_DDL.findall(ddl) == expected,
        "missing, duplicate, reordered or unexpected V035/V036 ERP definition",
    )
    marker = f"-- Source: {reducer}\n\n"
    require(ddl.count(marker) == 1, f"missing or duplicate V036 source {reducer}")
    require(
        ddl.count("\n" + INDEX + "\n") == 1
        and 0 < ddl.find("$v036_inputs$;") < ddl.find(INDEX) < ddl.find(marker)
        and ddl.find(marker) < ddl.find("-- End V036 canonical reducers.")
        and INDEX not in files[PROVISION],
        "V036 full invoice index or reducer install order changed",
    )
    block = ddl.split(marker)[1].split("\n\n-- Source: ", 1)[0]
    functions = list(FUNCTION.finditer(block))
    require(
        [fn[1] for fn in functions] == list(replacements)
        and block == "\n\n".join(fn[0] for fn in functions),
        f"unexpected V036 contents for {reducer}",
    )

    # Only replace the reviewed bodies. The declaration, separators, untouched
    # functions, comments and ownership/grant statements must match exactly.
    effective = original
    for fn in functions:
        name, body = fn.groups()
        prior = next(old for old in FUNCTION.finditer(original) if old[1] == name)
        header = prior[0].split("$$", 1)[0]
        require(
            fn[0] == header + "$$" + body + "$$;"
            and sha256(body) == replacements[name],
            f"V036 {name} declaration or body drift",
        )
        check_roles(files, original, name, header, replacements[name])
        effective = effective.replace(prior[0], fn[0], 1)
    require(effective == files[reducer], f"{reducer} differs from {version} + V036")

    for suite, minimum in plans(version).items():
        test = files[f"sql/tests/{suite}.pg"]
        count = len(re.findall(r"^SELECT (?:is|ok|throws_ok|lives_ok)\(", test, re.M))
        declared = re.findall(r"^SELECT plan\(.*$", test, re.M)
        require(
            count >= minimum and declared == [f"SELECT plan({count});"],
            f"{suite} pgTAP plan mismatch ({count} assertions, minimum {minimum})",
        )


def plans(version):
    stem = SOURCES[version][0]
    if version == "V033":
        return {stem: 110, "erp_1934_bank_allocation": 45}
    return {stem: 150}


def self_test(files, version):
    def reject(path, before, after):
        require(before in files[path] and before != after, f"bad mutation {before}")
        changed = files[path].replace(before, after, 1)
        try:
            check({**files, path: changed}, version)
        except ValueError:
            return
        raise ValueError(f"accepted mutation in {path} at {before[:65]}")

    stem, _, replacements = SOURCES[version]
    migration = f"sql/dbschema/{version}__{stem}.sql"
    reducer = f"sql/reducers/{stem}.sql"
    reject(migration, "-- ERP", "-- changed ERP")
    reject(reducer, "PERFORM public.erp_accounting_event", "PERFORM false")
    reject(V036, INDEX, INDEX.replace(" UNIQUE", ""))
    reject(V036, INDEX, INDEX.replace("IS NOT NULL", "IS NULL"))
    reject(V036, f"-- Source: {reducer}", "-- Source: sql/reducers/other.sql")
    for suite in plans(version):
        reject(f"sql/tests/{suite}.pg", "SELECT is(", "-- SELECT is(")
    for name, digest in replacements.items():
        fn = next(f for f in FUNCTION.finditer(files[V036]) if f[1] == name)
        old = next(f for f in FUNCTION.finditer(files[migration]) if f[1] == name)
        reject(V036, fn[0], "")
        reject(V036, fn[0], fn[0] + "\n\n" + fn[0])
        reject(V036, fn[0], old[0])
        reject(reducer, fn[0], old[0])
        reject(V036, fn[0], fn[0].replace("BEGIN\n", "BEGIN\n  RETURN NULL;\n"))
        reject(V036, fn[0], fn[0].replace("SECURITY ", "SECURITY INVALID "))
        for path in (V036, PROVISION, OPERATOR):
            reject(path, digest, "0" * 64)
            reject(path, f"'{digest}', ", f"'{digest}', 9 + ")
            role = next(
                line
                for line in files[path].splitlines()
                if f"('public.{name}(" in line and "true, NULL)" in line
            )
            flag = "false" if "', true," in role else "true"
            reject(path, role, re.sub(r"', \w+,", f"', {flag},", role, count=1))
    print(f"{version} rejected history, reload, V036 body, index, role and plan drift.")


def main():
    version = sys.argv[1] if len(sys.argv) > 1 else None
    if version not in SOURCES or sys.argv[2:] not in ([], ["--self-test"]):
        sys.exit("Usage: erp_reducer_replay.py V033|V034 [--self-test]")
    stem = SOURCES[version][0]
    paths = [
        V035,
        V036,
        PROVISION,
        OPERATOR,
        f"sql/dbschema/{version}__{stem}.sql",
        f"sql/reducers/{stem}.sql",
        *(f"sql/tests/{suite}.pg" for suite in plans(version)),
    ]
    files = {path: Path(path).read_bytes().decode("utf-8") for path in paths}
    check(files, version)
    if sys.argv[2:]:
        self_test(files, version)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        sys.exit(str(error))
