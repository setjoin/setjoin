"""Validate pgTAP classifications against the effective public RLS schema."""

from __future__ import annotations

import os
import re
import sys
from functools import cache
from pathlib import Path

from sql_schema import (
    SchemaExtractionError,
    clauses,
    literal,
    reducer_writers,
    replay_schema,
    statements,
)

HERE = Path(__file__).resolve().parent
SQL = HERE.parents[1] / "sql"
APP_ROLE = re.compile(r"\bset (?:local )?role setjoin_app$")
# Count a description only in the documented final argument position.
DESCRIPTION_ARITY = {
    "ok": 2,
    "lives_ok": 2,
    "is_empty": 2,
    "isnt_empty": 2,
    "is": 3,
    "isnt": 3,
    "throws_like": 3,
    "throws_matching": 3,
    "results_eq": 3,
    "set_eq": 3,
    "like": 3,
    "unlike": 3,
    "matches": 3,
    "cmp_ok": 4,
    "throws_ok": 4,
}


def assertion_call(words):
    """Recognize a single top-level SELECT [schema.]assertion(..., description)."""
    # psql's \gset executes without a semicolon. Do not treat the preceding
    # statement, a CTE, a nested call or literal text as the assertion.
    start = None
    depth = 0
    for i, token in enumerate(words):
        if token == "select" and not depth:
            start = i + 1
        elif token == "(":
            depth += 1
        elif token == ")":
            depth -= 1
            if depth == 0 and i != len(words) - 1:
                start = None
    if depth or start is None or words[-1] != ")":
        return None
    if words[start + 1 : start + 2] == ["."]:
        start += 2
    if words[start + 1 : start + 2] != ["("]:
        return None
    args = list(clauses(words[start + 2 : -1]))
    if len(args) != DESCRIPTION_ARITY.get(words[start]) or len(args[-1]) != 1:
        return None
    # Classifiers cite raw SQL fragments, including doubled apostrophes.
    if args[-1][0].startswith(("'", "$")):
        return words[start], args
    return None


def executes_role_change(command):
    # In nested pgTAP checks only the executable first argument can switch role.
    if len(command) != 1 or not command[0].startswith(("$", "'")):
        return False
    for sql, _ in statements(literal(command[0])):
        if sql[:1] == ["do"] and len(sql) == 2:
            for inner, _ in statements(literal(sql[1])):
                if inner[:1] == ["begin"]:
                    inner = inner[1:]
                if APP_ROLE.fullmatch(" ".join(inner)):
                    return True
    return False


@cache
def proof(path):
    """Only pgTAP descriptions count. Ignore comments and bare text literals."""
    role = False
    descriptions = []
    for words, _ in statements(path.read_text(encoding="utf-8")):
        if APP_ROLE.fullmatch(" ".join(words)):
            role = True
        if call := assertion_call(words):
            name, args = call
            descriptions.append(args[-1][0])
            if not role and name in ("throws_ok", "lives_ok"):
                role = executes_role_change(args[0])
    return role, descriptions


def classifications(allowlist, tests, forced):
    if not tests.is_dir():
        raise ValueError(f"tests directory not found: {tests}")
    entries = {}
    for number, row in enumerate(allowlist.read_text(encoding="utf-8").splitlines(), 1):
        if not row.strip() or row.lstrip().startswith("#"):
            continue
        fields = row.split("\t")
        if len(fields) != 5 or not fields[-1].strip():
            raise ValueError(
                f"{allowlist}:{number}: expected 5 fields including a reason"
            )
        table, status, file, substring, _ = fields
        if table in entries:
            raise ValueError(f"{table}: duplicate classification in {allowlist}")
        if table not in forced:
            raise ValueError(f"{table}: stale classification, no live FORCE target")
        if status == "PENDING":
            if file != "-" or substring != "-":
                raise ValueError(f"{table}: expected '-' placeholders for PENDING")
        elif status == "COVERED":
            path = tests / file
            if Path(file).name != file or path.suffix != ".pg" or not path.is_file():
                raise ValueError(
                    f"{table}: COVERED but test file {file!r} not found under {tests}"
                )
            role, descriptions = proof(path)
            if not role:
                raise ValueError(
                    f"{table}: {file} lacks a SET [LOCAL] ROLE setjoin_app switch"
                )
            if (
                not substring.strip()
                or substring == "-"
                or not any(substring in text for text in descriptions)
            ):
                raise ValueError(
                    f"{table}: recorded assertion substring missing in {file}"
                )
        else:
            raise ValueError(f"{table}: unknown STATUS {status!r} in {allowlist}")
        entries[table] = status
    return entries


def run(mode):
    def override(key, default):
        return Path(os.environ.get(f"RLS_{mode.upper()}_{key}") or default)

    schema_dir = override("SCHEMA_DIR", SQL / "dbschema")
    tests = override("TESTS_DIR", SQL / "tests")
    allowlist = override("ALLOWLIST_FILE", HERE / f"rls-{mode}-allowlist.txt")
    schema = replay_schema(schema_dir)
    forced = schema.state()[3]
    if not forced:
        raise ValueError(f"no FORCE ROW LEVEL SECURITY tables found under {schema_dir}")
    entries = classifications(allowlist, tests, forced)
    if mode == "allow":
        writers = reducer_writers(override("REDUCERS_DIR", SQL / "reducers"))
        required = {
            name
            for name in forced & writers
            if any(
                policy.write_capable for policy in schema.tables[name].policies.values()
            )
        }
        reason = "FORCE'd + has a reducer writer + has a write-capable policy, but"
    else:
        required = forced
        reason = "FORCE'd table has"

    missing = required - entries.keys()
    for name in sorted(missing):
        print(f"  {name}: {reason} NO entry in {allowlist}.")
    covered = sum(entries.get(name) == "COVERED" for name in required)
    pending = sum(entries.get(name) == "PENDING" for name in required)
    if mode == "allow":
        print(f"  FORCE'd tables total:               {len(forced)}")
        print(f"  excluded (no reducer writer):       {len(forced - writers)}")
        print(
            "  excluded (no write-capable policy — worker/BYPASSRLS-only, auto): "
            f"{len((forced & writers) - required)}"
        )
        print(f"  required (writer + write-capable):  {len(required)}")
        print(f"  with allow-flow test (COVERED):     {covered}")
        print(f"  allowlisted PENDING (gap):          {pending}")
        print(f"  additional live classifications:    {len(entries.keys() - required)}")
    else:
        print(f"  FORCE'd tables total:      {len(forced)}")
        print(f"  with denial test (COVERED): {covered}")
        print(f"  allowlisted PENDING (gap):  {pending}")
    return int(bool(missing))


if __name__ == "__main__":
    mode = sys.argv[1]
    try:
        result = run(mode)
    except (OSError, ValueError, SchemaExtractionError) as error:
        print(error, file=sys.stderr)
        result = 1
    print(f"RLS {mode}-test guard: {'FAILED' if result else 'clean'}")
    sys.exit(result)
