#!/usr/bin/env python3
"""Require each assignment expiry site to enforce JIT or have a reviewed exception."""

import os
import re
from pathlib import Path

from sql_schema import ident, literal, statements

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ALLOWLIST = Path(__file__).with_name("jit-coverage-allowlist.txt")
ASSIGNMENTS = re.compile(r"\badmin_role_assignments\b")
EXPIRY = re.compile(
    r"\bexpires_at is null(?: \))* or(?: \()*(?: \w+ \.)? expires_at > now \( \)"
)
JIT_CALL = re.compile(r"\badmin_assignment_active \(")
INLINE_POLICIES = {
    "approval_policies_admin_only",
    "approval_requests_row_visibility",
    "sharing_defaults_admin_write",
}
INLINE_TERMS = (
    re.compile(r"'rbac\.jit'"),
    re.compile(r"\beligible = false\b"),
    re.compile(r"\bactivated_until > now \( \)"),
)
INLINE_START = re.compile(r"(?: \))* and (?=\()")


def classifications(path):
    exemptions = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, _, site, _ = line.split("\t", 3)
        exemptions.setdefault(key, set()).add(site)
    return exemptions


def declaration(words):
    if words[:3] == ["create", "or", "replace"]:
        words = ["create", *words[3:]]
    if len(words) < 3:
        return "", ""
    if words[0] in ("create", "alter") and words[1] in (
        "policy",
        "function",
        "procedure",
    ):
        name = words[4] if words[3:4] == ["."] else words[2]
        return words[1], ident(name)
    return "", ""


def site_text(words, kind):
    # PostgreSQL also allows the LANGUAGE clause before an anonymous body.
    if words[:2] == ["do", "language"]:
        words = [words[0], *words[3:]]
    if kind in ("function", "procedure") or words[:1] == ["do"]:
        for index, body in enumerate(words):
            if not index:
                continue
            keyword = words[index - 1]
            if (
                keyword == "as" or words[:1] == ["do"] and keyword == "do"
            ) and body.startswith(("$", "'")):
                return " ".join(
                    word
                    for statement, _ in statements(literal(body))
                    for word in statement
                ).lower()
    return " ".join(words).lower()


def has_inline_gate(text, offset):
    # In the reviewed policies, each expiry expression is immediately
    # followed by a parenthesized JIT condition in the same predicate.
    start = INLINE_START.match(text, offset)
    if not start:
        return False
    for words, _ in statements(text[start.end() :]):
        depth = 0
        for i, word in enumerate(words):
            depth += (word == "(") - (word == ")")
            if depth == 0:
                gate = " ".join(words[: i + 1])
                return all(term.search(gate) for term in INLINE_TERMS)
    return False


def scan(paths, exemptions):
    failures = []
    for path in paths:
        for words, line in statements(path.read_text(encoding="utf-8")):
            kind, name = declaration(words)
            text = site_text(words, kind)
            if not ASSIGNMENTS.search(text):
                continue
            expiries = list(EXPIRY.finditer(text))
            if not expiries or JIT_CALL.search(text):
                continue
            if (
                kind == "policy"
                and name in INLINE_POLICIES
                and all(has_inline_gate(text, expiry.end()) for expiry in expiries)
            ):
                continue
            if name in exemptions.get(path.name, ()):
                continue
            label = f" ({name})" if name else ""
            failures.append(
                f"{path}:{line}{label}: active assignment filter without JIT gate"
            )
    return failures


def main():
    schema = Path(os.environ.get("JIT_SCHEMA_DIR", ROOT / "sql/dbschema"))
    reducers = Path(os.environ.get("JIT_REDUCERS_DIR", ROOT / "sql/reducers"))
    allowlist = Path(os.environ.get("JIT_ALLOWLIST_FILE", DEFAULT_ALLOWLIST))
    override = os.environ.get("JIT_SCAN_SQL_FILES")
    try:
        if override is None:
            migrations = sorted(schema.glob("V[0-9]*__*.sql"))
            reducer_files = sorted(reducers.glob("*.sql"))
            if not migrations or not reducer_files:
                raise ValueError("schema migration or reducer corpus is empty")
            paths = [*migrations, *reducer_files]
        else:
            paths = [Path(filename) for filename in override.split()]
            if not paths:
                raise ValueError("no SQL files to scan")
        failures = scan(paths, classifications(allowlist))
    except (OSError, ValueError) as exc:
        print(f"JIT coverage guard: {exc}")
        return 1
    if failures:
        print("\n".join(failures))
        return 1
    print("JIT coverage guard: every active assignment filter is gated or classified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
