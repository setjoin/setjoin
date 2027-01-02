#!/usr/bin/env python3
"""Zero-DB static guard for schema fixture sync, V003 entitlement routine
digests, V012+ $preflight$ vs reload-reducers collisions, and single root
CONTEXT.md glossary.

Exit codes:
  0  all checks passed
  1  one or more violations detected
  2  usage error
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import re
import sys
import tempfile
import types
from collections.abc import Iterator
from pathlib import Path

DIGEST_CONST_RE = re.compile(
    r"pub\s+const\s+COMPILED_REGISTRY_DIGEST\s*:\s*&str\s*=\s*"
    r'"([0-9a-f]{64})"\s*;',
)
DIGEST_COMMENT_RE = re.compile(r"--\s*registry-digest:\s*(\S+)")
DIGEST_UPDATE_RE = re.compile(
    r"\bUPDATE\s+(?:public\.)?feature_toggle_registry_state\b"
    r"[^;]*?\bSET\b(?:(?!\bWHERE\b|\bRETURNING\b)[^;])*?"
    r"\bregistry_digest\s*=\s*'([^']*)'",
    re.IGNORECASE,
)
CLASSIFY_FN_RE = re.compile(
    r"\bCREATE\s+OR\s+REPLACE\s+FUNCTION\s+"
    r"public\.feature_registry_classify\s*\([^)]*\)"
    r"[^;]*?\$(?P<ctag>[A-Za-z_][A-Za-z0-9_]*|)\$.*?\$(?P=ctag)\$\s*;",
    re.IGNORECASE | re.DOTALL,
)

DOLLAR_TAG_RE = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
IDENT_PART = r'"(?:""|[^"])+"|[A-Za-z_][A-Za-z0-9_$]*'
CREATE_FN_RE = re.compile(
    rf"\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+"
    rf"(?:(?P<schema>{IDENT_PART})\s*\.\s*)?(?P<name>{IDENT_PART})\s*\(",
    re.IGNORECASE,
)

MIGRATION_NAME_RE = re.compile(r"^V(\d+)__.*\.sql$")
PREFLIGHT_TAG = "$preflight$"
TO_REGPROCEDURE_RE = re.compile(
    r"\bto_regprocedure\s*\(\s*'([^']+)'(?:\s*::\s*(?:text|regprocedure))?\s*\)",
    re.IGNORECASE,
)
TO_REGPROC_RE = re.compile(
    r"\bto_regproc\s*\(\s*'([^']+)'(?:\s*::\s*(?:text|regproc))?\s*\)",
    re.IGNORECASE,
)
REGPROC_HEAD_RE = re.compile(
    rf"^\s*(?:(?P<schema>{IDENT_PART})\s*\.\s*)?(?P<name>{IDENT_PART})\s*(?P<rest>.*)$",
    re.DOTALL,
)
OUT_PARAM_RE = re.compile(r"^\s*OUT\b", re.IGNORECASE)


def _read_lf(path: Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")


def _write_lf(path: Path, content: str) -> None:
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    path.write_bytes(normalized.encode("utf-8"))


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def _scan_escape_string(text: str, start: int) -> int:
    n = len(text)
    i = start + 2
    while i < n:
        if (
            text[i] == "\\"
            and i + 1 < n
            or text[i] == "'"
            and i + 1 < n
            and text[i + 1] == "'"
        ):
            i += 2
        elif text[i] == "'":
            return i + 1
        else:
            i += 1
    return n


def _scan_doubled_quote(text: str, start: int, quote: str) -> int:
    n = len(text)
    i = start + 1
    while i < n:
        if text[i] == quote:
            if i + 1 < n and text[i + 1] == quote:
                i += 2
            else:
                return i + 1
        else:
            i += 1
    return n


def _iter_sql_tokens(text: str) -> Iterator[tuple[str, str]]:
    """Yield (kind, value) tokens using an escape-aware PostgreSQL lexer.

    Kinds: "comment", "dollar", "string", "ident", "code".
    """
    n = len(text)
    i = 0
    code_start = 0

    def flush_code(end: int) -> Iterator[tuple[str, str]]:
        if end > code_start:
            yield ("code", text[code_start:end])

    while i < n:
        ch = text[i]

        # Line comment: -- ... \n (newline remains outside the comment token).
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            yield from flush_code(i)
            start = i
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl
            yield ("comment", text[start:i])
            code_start = i
            continue

        # Nested block comment: /* ... */.
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            yield from flush_code(i)
            start = i
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            yield ("comment", text[start:i])
            code_start = i
            continue

        # Escape string literal: E'...' / e'...' (not preceded by ident char).
        if (
            ch in ("E", "e")
            and i + 1 < n
            and text[i + 1] == "'"
            and (i == 0 or not _is_ident_char(text[i - 1]))
        ):
            yield from flush_code(i)
            start = i
            i = _scan_escape_string(text, i)
            yield ("string", text[start:i])
            code_start = i
            continue

        # Standard single-quoted string literal: '...' (with '' escapes).
        if ch == "'":
            yield from flush_code(i)
            start = i
            i = _scan_doubled_quote(text, i, "'")
            yield ("string", text[start:i])
            code_start = i
            continue

        # Double-quoted identifier: "..." (with "" escapes).
        if ch == '"':
            yield from flush_code(i)
            start = i
            i = _scan_doubled_quote(text, i, '"')
            yield ("ident", text[start:i])
            code_start = i
            continue

        # Dollar-quoted block: $tag$...$tag$ (case-sensitive matching tag).
        if ch == "$" and (i == 0 or not _is_ident_char(text[i - 1])):
            tag_match = DOLLAR_TAG_RE.match(text, i)
            if tag_match is not None:
                delim = tag_match.group(0)
                close_pos = text.find(delim, tag_match.end())
                yield from flush_code(i)
                start = i
                i = n if close_pos == -1 else close_pos + len(delim)
                yield ("dollar", text[start:i])
                code_start = i
                continue

        i += 1

    yield from flush_code(n)


def _blank_preserving_newlines(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


def strip_sql_comments(text: str) -> str:
    """Replace SQL comments with spaces (preserving newlines) while keeping
    string literals, dollar-quoted blocks, and identifiers verbatim.
    """
    out: list[str] = []
    for kind, value in _iter_sql_tokens(text):
        if kind == "comment":
            out.append(_blank_preserving_newlines(value))
        else:
            out.append(value)
    return "".join(out)


def _mask_sql_literals(text: str) -> str:
    """Replace comments, string literals, and dollar-quoted blocks with spaces
    while preserving newlines and identifiers verbatim.
    """
    out: list[str] = []
    for kind, value in _iter_sql_tokens(text):
        if kind in ("comment", "string", "dollar"):
            out.append(_blank_preserving_newlines(value))
        else:
            out.append(value)
    return "".join(out)


def _mask_comments_and_dollar_quotes(text: str) -> str:
    """Replace comments and dollar-quoted blocks with spaces while preserving
    newlines, single-quoted strings, and identifiers verbatim.
    """
    out: list[str] = []
    for kind, value in _iter_sql_tokens(text):
        if kind in ("comment", "dollar"):
            out.append(_blank_preserving_newlines(value))
        else:
            out.append(value)
    return "".join(out)


def _normalize_sql_ws_outside_quotes(block: str) -> str:
    """Collapse whitespace runs outside quoted strings, identifiers, and
    dollar-quoted literals.
    """
    parts: list[str] = []
    in_ws = False
    for kind, value in _iter_sql_tokens(block):
        if kind == "comment":
            in_ws = True
        elif kind in ("string", "ident", "dollar"):
            if in_ws and parts:
                parts.append(" ")
            in_ws = False
            parts.append(value)
        elif kind == "code":
            for ch in value:
                if ch.isspace():
                    in_ws = True
                    continue
                if in_ws and parts:
                    parts.append(" ")
                in_ws = False
                parts.append(ch)
    return "".join(parts)


def _unquote_ident(raw: str) -> str:
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        return raw[1:-1].replace('""', '"')
    return raw.lower()


def _extract_balanced_parens(text: str, open_idx: int) -> str | None:
    if open_idx >= len(text) or text[open_idx] != "(":
        return None
    depth = 1
    i = open_idx + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
        i += 1
    return None


def _split_top_level_params(params: str) -> list[str]:
    stripped = params.strip()
    if not stripped:
        return []
    items: list[str] = []
    paren_depth = 0
    bracket_depth = 0
    start = 0
    for i, ch in enumerate(params):
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == "," and paren_depth == 0 and bracket_depth == 0:
            items.append(params[start:i].strip())
            start = i + 1
    tail = params[start:].strip()
    if tail:
        items.append(tail)
    return [item for item in items if item]


def _count_input_arity(params: str) -> int:
    masked = _mask_sql_literals(params)
    items = _split_top_level_params(masked)
    return sum(1 for item in items if not OUT_PARAM_RE.match(item))


def _check_digest_comments(raw_text: str, rel: Path, digest: str) -> list[str]:
    found: list[str] = []
    for kind, value in _iter_sql_tokens(raw_text):
        if kind == "comment":
            found.extend(DIGEST_COMMENT_RE.findall(value))
    stale = sorted({d for d in found if d != digest})
    if stale:
        return [
            (
                f"[check-1] {rel} has stale registry-digest comment value(s) "
                f"{stale}; expected {digest}"
            )
        ]
    return []


def check_fixture_registry_sync(root: Path) -> list[str]:
    errors: list[str] = []
    rs_path = root / "server/crates/schema/src/feature_registry.rs"
    fixture_path = root / "server/crates/schema/tests/fixtures/V003__fixture_patch.sql"
    gen_path = root / "sql/generated/feature_toggle_registry_current.sql"

    for p in (rs_path, fixture_path, gen_path):
        if not p.is_file():
            errors.append(f"[check-1] missing required file: {p.relative_to(root)}")
    if errors:
        return errors

    rs_text = _read_lf(rs_path)
    fixture_raw = _read_lf(fixture_path)
    gen_raw = _read_lf(gen_path)
    fixture_stripped = strip_sql_comments(fixture_raw)
    gen_stripped = strip_sql_comments(gen_raw)

    digest_matches = DIGEST_CONST_RE.findall(rs_text)
    if len(digest_matches) != 1:
        errors.append(
            f"[check-1] expected 1 COMPILED_REGISTRY_DIGEST in "
            f"{rs_path.relative_to(root)}, found {len(digest_matches)}"
        )
        return errors
    digest = digest_matches[0]

    fixture_rel = fixture_path.relative_to(root)
    gen_rel = gen_path.relative_to(root)

    fixture_masked = _mask_comments_and_dollar_quotes(fixture_raw)
    update_digests = DIGEST_UPDATE_RE.findall(fixture_masked)
    if not update_digests:
        errors.append(
            f"[check-1] {fixture_rel} is missing registry_digest = '...' UPDATE "
            f"(expected {digest})"
        )
    else:
        stale_updates = sorted({d for d in update_digests if d != digest})
        if stale_updates:
            errors.append(
                f"[check-1] {fixture_rel} has stale registry_digest UPDATE "
                f"value(s) {stale_updates}; expected {digest}"
            )

    errors.extend(_check_digest_comments(fixture_raw, fixture_rel, digest))
    errors.extend(_check_digest_comments(gen_raw, gen_rel, digest))

    gen_classify = [m.group(0) for m in CLASSIFY_FN_RE.finditer(gen_stripped)]
    fixture_classify = [m.group(0) for m in CLASSIFY_FN_RE.finditer(fixture_stripped)]
    if len(gen_classify) != 1:
        errors.append(
            f"[check-1] expected 1 feature_registry_classify definition in "
            f"{gen_rel}, found {len(gen_classify)}"
        )
    if len(fixture_classify) != 1:
        errors.append(
            f"[check-1] expected 1 feature_registry_classify definition in "
            f"{fixture_rel}, found {len(fixture_classify)}"
        )
    if len(gen_classify) == 1 and len(fixture_classify) == 1:
        gen_norm = _normalize_sql_ws_outside_quotes(gen_classify[0])
        fixture_norm = _normalize_sql_ws_outside_quotes(fixture_classify[0])
        if gen_norm != fixture_norm:
            errors.append(
                f"[check-1] feature_registry_classify in {fixture_rel} "
                f"does not match {gen_rel}"
            )

    return errors


def check_entitlement_routine_digests(root: Path) -> list[str]:
    if not __debug__:
        return ["[check-2] requires Python assertions (do not run with -O)"]

    mod_path = root / "server/bins/mailctl/tests/mailbox_entitlement.py"
    if not mod_path.is_file():
        return [f"[check-2] missing required file: {mod_path.relative_to(root)}"]

    dbschema_dir = root / "sql/dbschema"
    has_v012 = dbschema_dir.is_dir() and any(dbschema_dir.glob("V012__*.sql"))

    mod_name = "_sj_mailbox_entitlement_guard"
    prev_dont_write = sys.dont_write_bytecode
    had_backup_support = "backup_support" in sys.modules
    prev_backup_support = sys.modules.get("backup_support")
    had_mod = mod_name in sys.modules
    prev_mod = sys.modules.get(mod_name)

    try:
        sys.dont_write_bytecode = True
        # Stub backup_support so importing mailbox_entitlement.py works without
        # POSIX-only modules (fcntl) on Windows; check_sources() uses none of it.
        sys.modules["backup_support"] = types.SimpleNamespace(
            clean_dsn=None, pg_env=None, sql=None
        )
        spec = importlib.util.spec_from_file_location(mod_name, mod_path)
        if spec is None or spec.loader is None:
            return [f"[check-2] cannot create import spec for {mod_path}"]
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        mod.check_sources(v012=has_v012)
        return []
    except Exception as exc:  # noqa: BLE001
        detail = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
        return [
            (
                f"[check-2] mailbox_entitlement.check_sources(v012={has_v012}) "
                f"failed: {detail}"
            )
        ]
    finally:
        sys.dont_write_bytecode = prev_dont_write
        if had_backup_support:
            sys.modules["backup_support"] = prev_backup_support  # type: ignore[assignment]
        else:
            sys.modules.pop("backup_support", None)
        if had_mod:
            sys.modules[mod_name] = prev_mod  # type: ignore[assignment]
        else:
            sys.modules.pop(mod_name, None)


def _collect_reducer_functions(root: Path) -> dict[str, dict[int, list[str]]]:
    reducers_dir = root / "sql/reducers"
    if not reducers_dir.is_dir():
        return {}
    fn_sources: dict[str, dict[int, list[str]]] = {}
    # Match scripts/reload-reducers.sh: include every sql/reducers/*.sql file.
    for sql_file in sorted(reducers_dir.glob("*.sql")):
        masked = _mask_sql_literals(_read_lf(sql_file))
        rel = str(sql_file.relative_to(root)).replace("\\", "/")
        for m in CREATE_FN_RE.finditer(masked):
            raw_schema = m.group("schema")
            schema = _unquote_ident(raw_schema) if raw_schema else "public"
            if schema != "public":
                continue
            fn_name = _unquote_ident(m.group("name"))
            params = _extract_balanced_parens(masked, m.end() - 1)
            if params is None:
                continue
            arity = _count_input_arity(params)
            by_arity = fn_sources.setdefault(fn_name, {})
            sources = by_arity.setdefault(arity, [])
            if rel not in sources:
                sources.append(rel)
    return fn_sources


def _extract_preflight_bodies(migration_text: str) -> Iterator[tuple[str, str]]:
    """Yield each preflight and the SQL preceding it in this migration."""
    tag_len = len(PREFLIGHT_TAG)
    offset = 0
    for kind, value in _iter_sql_tokens(migration_text):
        if (
            kind == "dollar"
            and len(value) >= 2 * tag_len
            and value.startswith(PREFLIGHT_TAG)
            and value.endswith(PREFLIGHT_TAG)
        ):
            yield value[tag_len:-tag_len], migration_text[:offset]
        offset += len(value)


def _parse_regproc_literal(literal: str) -> tuple[str, str, int | None] | None:
    head = REGPROC_HEAD_RE.match(literal)
    if not head:
        return None
    raw_schema = head.group("schema")
    schema = _unquote_ident(raw_schema) if raw_schema else "public"
    fn_name = _unquote_ident(head.group("name"))
    rest = head.group("rest").lstrip()
    if not rest:
        return (schema, fn_name, None)
    if rest.startswith("("):
        params = _extract_balanced_parens(rest, 0)
        if params is None:
            return None
        return (schema, fn_name, _count_input_arity(params))
    return None


def _iter_regproc_refs(preflight_body: str) -> Iterator[tuple[str, str, bool]]:
    body = _mask_comments_and_dollar_quotes(preflight_body)
    code = _mask_sql_literals(preflight_body)
    for fn_label, pattern in (
        ("to_regprocedure", TO_REGPROCEDURE_RE),
        ("to_regproc", TO_REGPROC_RE),
    ):
        for m in pattern.finditer(body):
            # Only a direct missing-function check that raises can establish
            # a prerequisite. Keep name-only, bare and inverse probes strict.
            required = (
                fn_label == "to_regprocedure"
                and re.search(
                    r"\b(?:IF|OR)\s+(?:pg_catalog\s*\.\s*)?$",
                    code[: m.start()],
                    re.IGNORECASE,
                )
                is not None
                and re.match(
                    r"\s*IS\s+NULL\s+(?:OR\b[^;]*?)?THEN\s+RAISE\s+EXCEPTION\b",
                    code[m.end() :],
                    re.IGNORECASE,
                )
                is not None
            )
            yield (fn_label, m.group(1), required)


def _migration_statements(text: str) -> Iterator[str]:
    """Split only on top-level semicolons, retaining quoted names and bodies."""
    parts: list[str] = []
    for kind, token in _iter_sql_tokens(text):
        if kind != "code":
            parts.append(" " if kind == "comment" else token)
            continue
        first, *rest = token.split(";")
        parts.append(first)
        for part in rest:
            yield "".join(parts).strip()
            parts = [part]


def _earlier_migration_defines(
    migrations: list[tuple[int, Path]],
    version: int,
    prefix: str,
    fn_name: str,
    literal: str,
) -> bool:
    """Prove a public input signature from earlier top-level migration DDL.

    load-test-schema.sh and install.sh run the numbered catalog before replay.
    Only accept explicit schema names and simple types with optional p_ names.
    Unknown declarations cannot prove an overload by arity alone.
    """
    head = REGPROC_HEAD_RE.fullmatch(literal)
    if not head or not head["schema"]:
        return False
    args = re.fullmatch(r"\(([^()]*)\)\s*", head["rest"])
    if not args:
        return False
    types = [t.strip() for t in args[1].split(",")] if args[1].strip() else []
    if not all(re.fullmatch(r"[a-z_]\w*(?:\[\])*", t, re.IGNORECASE) for t in types):
        return False
    params = r"\s*,\s*".join(rf"(?:IN\s+)?(?:p_\w+\s+)?{re.escape(t)}" for t in types)
    signature = re.compile(rf"\s*{params}\s*\)\s*RETURNS\b", re.IGNORECASE)

    # Search backwards so a removal after a matching definition invalidates
    # the proof. A drop or rename of an uncertain overload fails closed.
    for number, path in reversed(migrations):
        if number > version:
            continue
        text = prefix if number == version else _read_lf(path)
        if fn_name.lower() not in text.lower():
            continue
        for statement in reversed(list(_migration_statements(text))):
            if fn_name.lower() not in statement.lower():
                continue
            if re.search(
                r"\bDROP\s+(?:FUNCTION|ROUTINE)\b", statement, re.IGNORECASE
            ) or (
                re.search(r"\bALTER\s+(?:FUNCTION|ROUTINE)\b", statement, re.IGNORECASE)
                and re.search(
                    r"\b(?:RENAME\s+TO|SET\s+SCHEMA)\b", statement, re.IGNORECASE
                )
            ):
                return False
            ddl = CREATE_FN_RE.match(statement)
            if (
                number < version
                and ddl
                and _unquote_ident(ddl["schema"] or "") == "public"
                and _unquote_ident(ddl["name"]) == fn_name
                and signature.match(statement, ddl.end())
            ):
                return True
    return False


def check_preflight_reducer_collisions(root: Path) -> list[str]:
    errors: list[str] = []
    dbschema_dir = root / "sql/dbschema"
    if not dbschema_dir.is_dir():
        return errors

    reducer_fns = _collect_reducer_functions(root)
    if not reducer_fns:
        return errors

    migrations = sorted(
        (int(match[1]), path)
        for path in dbschema_dir.glob("V*.sql")
        if (match := MIGRATION_NAME_RE.match(path.name))
    )
    for version, mig_path in migrations:
        if version < 12:
            continue
        text = _read_lf(mig_path)
        rel = str(mig_path.relative_to(root)).replace("\\", "/")
        for pf_body, prefix in _extract_preflight_bodies(text):
            for fn_label, literal, required in _iter_regproc_refs(pf_body):
                parsed = _parse_regproc_literal(literal)
                if parsed is None:
                    continue
                schema, fn_name, arity = parsed
                if schema != "public" or fn_name not in reducer_fns:
                    continue
                by_arity = reducer_fns[fn_name]
                if arity is not None:
                    matched_sources = by_arity.get(arity, [])
                else:
                    matched_sources = sorted(
                        {src for paths in by_arity.values() for src in paths}
                    )
                if matched_sources and not (
                    required
                    and _earlier_migration_defines(
                        migrations, version, prefix, fn_name, literal
                    )
                ):
                    sources = ", ".join(matched_sources)
                    errors.append(
                        f"[check-3] {rel} $preflight$ references reducer function "
                        f"'{literal}' via {fn_label}() without a proven "
                        f"earlier migration prerequisite; reload-reducers.sh "
                        f"replays {sources} after forward migrations"
                    )
    return errors


def check_single_root_glossary(root: Path) -> list[str]:
    errors: list[str] = []
    glossary = root / "GLOSSARY.md"
    context = root / "CONTEXT.md"
    if glossary.exists() or glossary.is_symlink():
        errors.append(
            "[check-4] duplicate root glossary: GLOSSARY.md exists alongside "
            "CONTEXT.md; keep CONTEXT.md as the single root domain glossary"
        )
    if not context.is_file():
        errors.append(
            "[check-4] missing root glossary: CONTEXT.md must exist as a regular file"
        )
    return errors


def run_all_checks(root: Path) -> list[str]:
    errors: list[str] = []
    errors.extend(check_fixture_registry_sync(root))
    errors.extend(check_entitlement_routine_digests(root))
    errors.extend(check_preflight_reducer_collisions(root))
    errors.extend(check_single_root_glossary(root))
    return errors


def _build_clean_fixture_tree(dest: Path) -> None:
    digest = "a" * 64
    classify = (
        "CREATE OR REPLACE FUNCTION public.feature_registry_classify(p_key text)\n"
        "RETURNS text LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$\n"
        "  SELECT CASE WHEN p_key = ANY (ARRAY[\n"
        "    'feature.notes'\n"
        "  ]::text[]) THEN 'known' ELSE 'unknown' END\n"
        "$$;\n"
    )
    entitlement_src = "CREATE FUNCTION public.stub_entitlement() RETURNS boolean\n"
    entitlement_src += "LANGUAGE sql AS $$ SELECT false; $$;\n"
    entitlement_sha = hashlib.sha256(entitlement_src.encode("utf-8")).hexdigest()
    mailbox_entitlement_py = (
        "from pathlib import Path\n"
        "import hashlib\n"
        "from backup_support import clean_dsn, pg_env, sql\n"
        "\n"
        f'EXPECTED_SHA = "{entitlement_sha}"\n'
        "\n"
        "def check_sources(*, v012=True):\n"
        "    _ = (clean_dsn, pg_env, sql, v012)\n"
        '    src = Path(__file__).with_name("entitlement_source.sql").read_bytes()\n'
        "    digest = hashlib.sha256(src).hexdigest()\n"
        '    assert digest == EXPECTED_SHA, f"entitlement drift: {digest}"\n'
    )
    rel_files = {
        "server/crates/schema/src/feature_registry.rs": (
            f'pub const COMPILED_REGISTRY_DIGEST: &str =\n    "{digest}";\n'
        ),
        "sql/generated/feature_toggle_registry_current.sql": (
            f"-- registry-digest: {digest}\n{classify}"
        ),
        "server/crates/schema/tests/fixtures/V003__fixture_patch.sql": (
            f"-- registry-digest: {digest}\n"
            f"{classify}\n"
            "UPDATE public.feature_toggle_registry_state\n"
            f"   SET registry_digest = '{digest}'\n"
            " WHERE singleton;\n"
        ),
        "server/bins/mailctl/tests/mailbox_entitlement.py": mailbox_entitlement_py,
        "server/bins/mailctl/tests/entitlement_source.sql": entitlement_src,
        "sql/reducers/sample_reducer.sql": (
            "CREATE OR REPLACE FUNCTION public.sample_reducer_fn(p_id bigint)\n"
            "RETURNS void LANGUAGE plpgsql AS $$\n"
            "BEGIN\n"
            "  NULL;\n"
            "END;\n"
            "$$;\n"
        ),
        "sql/dbschema/V012__sample_notes.sql": (
            "DO $preflight$\n"
            "DECLARE\n"
            "  v_tbl oid := to_regclass('public.sample_tbl');\n"
            "BEGIN\n"
            "  NULL;\n"
            "END;\n"
            "$preflight$;\n"
        ),
        "CONTEXT.md": "# Context\n",
    }
    for rel, content in rel_files.items():
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        _write_lf(target, content)


def _run_self_test() -> int:
    failures: list[str] = []
    cases_run = 0

    def record_case(name: str, fn) -> None:
        nonlocal cases_run
        cases_run += 1
        with tempfile.TemporaryDirectory(prefix="sj-schema-fixture-guard-") as tmp:
            root = Path(tmp)
            _build_clean_fixture_tree(root)
            fn(root, name)

    def expect_pass(name: str, root: Path) -> None:
        errs = run_all_checks(root)
        if errs:
            failures.append(f"{name}: expected PASS, got {errs}")

    def expect_fail(name: str, root: Path, needle: str) -> None:
        errs = run_all_checks(root)
        if not any(needle in e for e in errs):
            failures.append(
                f"{name}: expected failure containing {needle!r}, got {errs}"
            )

    def mutate_replace(path: Path, old: str, new: str, name: str) -> bool:
        text = _read_lf(path)
        if old not in text:
            failures.append(f"{name}: mutation target {old!r} not found in {path.name}")
            return False
        _write_lf(path, text.replace(old, new, 1))
        return True

    v003_rel = "server/crates/schema/tests/fixtures/V003__fixture_patch.sql"
    gen_rel = "sql/generated/feature_toggle_registry_current.sql"
    v012_rel = "sql/dbschema/V012__sample_notes.sql"
    a64 = "a" * 64
    b64 = "b" * 64
    a63 = "a" * 63

    # 1. Clean synthetic tree passes.
    def case_clean(root: Path, name: str) -> None:
        expect_pass(name, root)

    record_case("clean", case_clean)

    # 2. Check 1: stale comment digest fails.
    def case_stale_comment(root: Path, name: str) -> None:
        if mutate_replace(
            root / v003_rel,
            f"-- registry-digest: {a64}",
            f"-- registry-digest: {b64}",
            name,
        ):
            expect_fail(name, root, "stale registry-digest comment")

    record_case("check1-stale-comment-digest", case_stale_comment)

    # 3. Check 1: stale comment digest in generated SQL fails.
    def case_stale_gen_comment(root: Path, name: str) -> None:
        if mutate_replace(
            root / gen_rel,
            f"-- registry-digest: {a64}",
            f"-- registry-digest: {b64}",
            name,
        ):
            expect_fail(name, root, "stale registry-digest comment")

    record_case("check1-stale-gen-comment-digest", case_stale_gen_comment)

    # 4. Check 1: matching comment + commented-out UPDATE registry_digest fails.
    def case_commented_update(root: Path, name: str) -> None:
        if mutate_replace(
            root / v003_rel,
            f"UPDATE public.feature_toggle_registry_state\n"
            f"   SET registry_digest = '{a64}'\n"
            " WHERE singleton;",
            f"/* UPDATE public.feature_toggle_registry_state\n"
            f"   SET registry_digest = '{a64}'\n"
            " WHERE singleton; */",
            name,
        ):
            expect_fail(name, root, "missing registry_digest = '...' UPDATE")

    record_case("check1-commented-out-update", case_commented_update)

    # 5. Check 1: matching comment + deleted UPDATE registry_digest fails.
    def case_deleted_update(root: Path, name: str) -> None:
        if mutate_replace(
            root / v003_rel,
            f"UPDATE public.feature_toggle_registry_state\n"
            f"   SET registry_digest = '{a64}'\n"
            " WHERE singleton;\n",
            "",
            name,
        ):
            expect_fail(name, root, "missing registry_digest = '...' UPDATE")

    record_case("check1-deleted-update", case_deleted_update)

    # 5b. Check 1: SELECT ... WHERE registry_digest decoy without UPDATE fails.
    def case_select_decoy_update(root: Path, name: str) -> None:
        if mutate_replace(
            root / v003_rel,
            f"UPDATE public.feature_toggle_registry_state\n"
            f"   SET registry_digest = '{a64}'\n"
            " WHERE singleton;\n",
            "SELECT 1 FROM public.feature_toggle_registry_state\n"
            f" WHERE registry_digest = '{a64}';\n",
            name,
        ):
            expect_fail(name, root, "missing registry_digest = '...' UPDATE")

    record_case("check1-select-decoy-update", case_select_decoy_update)

    # 6. Check 1: truncated 63-hex UPDATE registry_digest fails.
    def case_truncated_update(root: Path, name: str) -> None:
        if mutate_replace(
            root / v003_rel,
            f"registry_digest = '{a64}'",
            f"registry_digest = '{a63}'",
            name,
        ):
            expect_fail(name, root, "stale registry_digest UPDATE")

    record_case("check1-truncated-update-digest", case_truncated_update)

    # 7. Check 1: commented-out feature_registry_classify (/* ... */) fails.
    def case_commented_classify(root: Path, name: str) -> None:
        p = root / v003_rel
        text = _read_lf(p)
        start = text.index("CREATE OR REPLACE FUNCTION")
        end = text.index("$$;\n") + len("$$;\n")
        wrapped = text[:start] + "/* " + text[start:end] + " */\n" + text[end:]
        _write_lf(p, wrapped)
        expect_fail(name, root, "expected 1 feature_registry_classify definition")

    record_case("check1-commented-out-classify", case_commented_classify)

    # 8. Check 1: whitespace change inside a SQL string literal fails.
    def case_literal_ws(root: Path, name: str) -> None:
        if mutate_replace(
            root / v003_rel,
            "'feature.notes'",
            "'feature. notes'",
            name,
        ):
            expect_fail(name, root, "does not match")

    record_case("check1-literal-whitespace", case_literal_ws)

    # 8b. Check 1: whitespace change inside a dollar-quoted literal is kept.
    def case_dollar_ws(root: Path, name: str) -> None:
        _ = root
        a = _normalize_sql_ws_outside_quotes("SELECT   $q$a  b$q$   FROM t")
        b = _normalize_sql_ws_outside_quotes("SELECT $q$a b$q$ FROM t")
        if a != "SELECT $q$a  b$q$ FROM t" or a == b:
            failures.append(f"{name}: unexpected normalization {a!r} vs {b!r}")

    record_case("check1-dollar-quoted-whitespace", case_dollar_ws)

    # 9. Check 1: nested block comments and E'...' escapes do not confuse lexer.
    def case_lexer_escapes(root: Path, name: str) -> None:
        p = root / v003_rel
        prefix = (
            "SELECT E'it\\'s /* not */ -- a comment\\\\';\n"
            f"/* outer /* nested */ SET registry_digest = '{b64}' */\n"
        )
        _write_lf(p, prefix + _read_lf(p))
        expect_pass(name, root)

    record_case("check1-lexer-escapes-nested-comments", case_lexer_escapes)

    # 10. Check 2: synthetic entitlement drift fails.
    def case_entitlement_drift(root: Path, name: str) -> None:
        p = root / "server/bins/mailctl/tests/entitlement_source.sql"
        if mutate_replace(p, "SELECT false;", "SELECT true;", name):
            expect_fail(name, root, "[check-2]")

    record_case("check2-entitlement-drift", case_entitlement_drift)

    # 11. Check 3: planted to_regprocedure on V012 fails.
    def case_v012_collision(root: Path, name: str) -> None:
        if mutate_replace(
            root / v012_rel,
            "v_tbl oid := to_regclass('public.sample_tbl');",
            "v_bad oid := to_regprocedure('public.sample_reducer_fn(bigint)');",
            name,
        ):
            expect_fail(name, root, "[check-3]")

    record_case("check3-v012-regprocedure", case_v012_collision)

    # 12. Check 3: to_regprocedure(...::text) cast fails.
    def case_regprocedure_cast(root: Path, name: str) -> None:
        if mutate_replace(
            root / v012_rel,
            "v_tbl oid := to_regclass('public.sample_tbl');",
            "v_bad oid := to_regprocedure('public.sample_reducer_fn(bigint)'::text);",
            name,
        ):
            expect_fail(name, root, "[check-3]")

    record_case("check3-regprocedure-cast", case_regprocedure_cast)

    # 13. Check 3: to_regproc(...::regproc) cast fails.
    def case_regproc_cast(root: Path, name: str) -> None:
        if mutate_replace(
            root / v012_rel,
            "v_tbl oid := to_regclass('public.sample_tbl');",
            "v_bad oid := to_regproc('public.sample_reducer_fn'::regproc);",
            name,
        ):
            expect_fail(name, root, "[check-3]")

    record_case("check3-regproc-cast", case_regproc_cast)

    # 14. Check 3: V013 collision fails.
    def case_v013_collision(root: Path, name: str) -> None:
        _write_lf(
            root / "sql/dbschema/V013__later.sql",
            "DO $preflight$\nBEGIN\n"
            "  PERFORM to_regprocedure('public.sample_reducer_fn(bigint)');\n"
            "END;\n$preflight$;\n",
        )
        expect_fail(name, root, "V013__later.sql")

    record_case("check3-v013-collision", case_v013_collision)

    # 15. Check 3: V100 collision fails.
    def case_v100_collision(root: Path, name: str) -> None:
        _write_lf(
            root / "sql/dbschema/V100__much_later.sql",
            "DO $preflight$\nBEGIN\n"
            "  PERFORM to_regprocedure('public.sample_reducer_fn(bigint)');\n"
            "END;\n$preflight$;\n",
        )
        expect_fail(name, root, "V100__much_later.sql")

    record_case("check3-v100-collision", case_v100_collision)

    # 16. Check 3: -- $preflight$ comment does NOT hide real $preflight$ collision.
    def case_line_comment_bypass(root: Path, name: str) -> None:
        _write_lf(
            root / "sql/dbschema/V014__comment_bypass.sql",
            "-- $preflight$ decoy comment\n"
            "DO $preflight$\n"
            "BEGIN\n"
            "  PERFORM to_regprocedure('public.sample_reducer_fn(bigint)');\n"
            "END;\n"
            "$preflight$;\n",
        )
        expect_fail(name, root, "V014__comment_bypass.sql")

    record_case("check3-comment-does-not-hide-preflight", case_line_comment_bypass)

    # 17. Check 3: comment-only $preflight$ passes (no false positive).
    def case_comment_only_preflight(root: Path, name: str) -> None:
        _write_lf(
            root / "sql/dbschema/V015__comment_only.sql",
            "DO $preflight$\n"
            "BEGIN\n"
            "  -- to_regprocedure('public.sample_reducer_fn(bigint)');\n"
            "  /* outer /* inner */ to_regproc('public.sample_reducer_fn') */\n"
            "  NULL;\n"
            "END;\n"
            "$preflight$;\n",
        )
        expect_pass(name, root)

    record_case("check3-comment-only-preflight", case_comment_only_preflight)

    # 17b. Check 3: dollar-quoted string in $preflight$ does not false-positive.
    def case_dollar_quoted_preflight_msg(root: Path, name: str) -> None:
        _write_lf(
            root / "sql/dbschema/V020__dollar_msg.sql",
            "DO $preflight$\n"
            "BEGIN\n"
            "  RAISE EXCEPTION $msg$to_regproc('public.sample_reducer_fn')$msg$;\n"
            "END;\n"
            "$preflight$;\n",
        )
        expect_pass(name, root)

    record_case("check3-dollar-quoted-preflight-msg", case_dollar_quoted_preflight_msg)

    # 18. Check 3 negative control: to_regclass('public.sample_tbl') passes.
    def case_regclass_allowed(root: Path, name: str) -> None:
        expect_pass(name, root)

    record_case("check3-regclass-allowed", case_regclass_allowed)

    # 19. Check 3: V011 exemption passes.
    def case_v011_exempt(root: Path, name: str) -> None:
        _write_lf(
            root / "sql/dbschema/V011__pre_notes.sql",
            "DO $preflight$\nBEGIN\n"
            "  PERFORM to_regprocedure('public.sample_reducer_fn(bigint)');\n"
            "END;\n$preflight$;\n",
        )
        expect_pass(name, root)

    record_case("check3-v011-exempt", case_v011_exempt)

    # 20. Check 3: different overload arity passes.
    def case_different_arity(root: Path, name: str) -> None:
        _write_lf(
            root / "sql/dbschema/V016__overload.sql",
            "DO $preflight$\nBEGIN\n"
            "  PERFORM to_regprocedure('public.sample_reducer_fn(bigint, text)');\n"
            "END;\n$preflight$;\n",
        )
        expect_pass(name, root)

    record_case("check3-different-overload-arity", case_different_arity)

    # 21. Check 3: quoted identifier preserves exact case and includes test_*.sql.
    def case_quoted_ident_and_test_sql(root: Path, name: str) -> None:
        _write_lf(
            root / "sql/reducers/test_helper.sql",
            'CREATE OR REPLACE FUNCTION public."MixedCase"(p_id bigint)\n'
            "RETURNS void LANGUAGE sql AS $$ SELECT NULL; $$;\n",
        )
        _write_lf(
            root / "sql/dbschema/V017__case_ok.sql",
            "DO $preflight$\nBEGIN\n"
            "  PERFORM to_regprocedure('public.mixedcase(bigint)');\n"
            "END;\n$preflight$;\n",
        )
        expect_pass(f"{name}-different-case", root)
        _write_lf(
            root / "sql/dbschema/V018__case_hit.sql",
            "DO $preflight$\nBEGIN\n"
            "  PERFORM to_regprocedure('public.\"MixedCase\"(bigint)');\n"
            "END;\n$preflight$;\n",
        )
        expect_fail(f"{name}-exact-case", root, "V018__case_hit.sql")

    record_case("check3-quoted-ident-and-test-reducer", case_quoted_ident_and_test_sql)

    # 21b. Check 3: ARRAY[1,2] default counts as 1 parameter, not 2.
    def case_array_default_param(root: Path, name: str) -> None:
        _write_lf(
            root / "sql/reducers/array_default.sql",
            "CREATE OR REPLACE FUNCTION public.array_default_fn(\n"
            "  p_ids integer[] DEFAULT ARRAY[1,2]\n"
            ")\n"
            "RETURNS void LANGUAGE sql AS $$ SELECT NULL; $$;\n",
        )
        _write_lf(
            root / "sql/dbschema/V019__array_default.sql",
            "DO $preflight$\nBEGIN\n"
            "  PERFORM to_regprocedure('public.array_default_fn(integer[])');\n"
            "END;\n$preflight$;\n",
        )
        expect_fail(name, root, "V019__array_default.sql")

    record_case("check3-array-default-param", case_array_default_param)

    # V015 installs a typed Notes helper that V018 requires before reducer replay.
    # Mirror the loader's order without depending on a particular function name.
    helper = (
        "CREATE OR REPLACE FUNCTION public.mail_helper(\n"
        "  p_user BIGINT, p_box BIGINT, p_id BIGINT, p_at TIMESTAMPTZ\n"
        ") RETURNS boolean LANGUAGE sql AS $$ SELECT true; $$;\n"
    )
    signature = "public.mail_helper(bigint,bigint,bigint,timestamptz)"
    probe = f"to_regprocedure('{signature}')"

    def prerequisite_case(
        label: str,
        *,
        earlier: str = helper,
        between: str = "",
        prefix: str = "",
        current: str = "",
        later: str = "",
        condition: str = f"{probe} IS NULL",
        passes: bool = False,
    ) -> None:
        def exercise(root: Path, name: str) -> None:
            _write_lf(root / "sql/reducers/mail_helper.sql", helper)
            schema = root / "sql/dbschema"
            _write_lf(schema / "V015__provider.sql", earlier)
            _write_lf(schema / "V017__change.sql", between)
            _write_lf(
                schema / "V018__consumer.sql",
                f"{prefix}DO $preflight$\nBEGIN\n"
                f"  IF false OR {condition}\n"
                "     OR false THEN\n"
                "    RAISE EXCEPTION 'missing prerequisite';\n"
                "  END IF;\nEND;\n$preflight$;\n" + current,
            )
            _write_lf(schema / "V019__later.sql", later)
            if passes:
                expect_pass(name, root)
            else:
                expect_fail(name, root, "[check-3] sql/dbschema/V018__consumer.sql")

        record_case(f"check3-prerequisite-{label}", exercise)

    prerequisite_case("earlier-exact", passes=True)
    prerequisite_case("qualified", condition=f"pg_catalog.{probe} IS NULL", passes=True)
    prerequisite_case("reducer-only", earlier="")
    prerequisite_case("same-version", earlier="", current=helper)
    prerequisite_case("future", earlier="", later=helper)
    prerequisite_case("wrong-type", earlier=helper.replace("TIMESTAMPTZ", "TEXT"))
    prerequisite_case("wrong-schema", earlier=helper.replace("public.", "other."))
    prerequisite_case("unqualified-ddl", earlier=helper.replace("public.", ""))
    unqualified = probe.replace("public.", "")
    prerequisite_case("unqualified-probe", condition=f"{unqualified} IS NULL")
    prerequisite_case("shadowed-probe", condition=f"other.{probe} IS NULL")
    prerequisite_case("comment", earlier=f"/* {helper} */")
    prerequisite_case("literal", earlier=f"SELECT $msg$; {helper} $msg$;")
    prerequisite_case("identifier", earlier=f'SELECT 1 AS "; {helper} ";')
    drop = f"DROP FUNCTION IF EXISTS {signature};\n"
    prerequisite_case("dropped", between=drop)
    prerequisite_case("dropped-before-preflight", prefix=drop)
    prerequisite_case("dropped-after-preflight", current=drop, passes=True)
    prerequisite_case("dropped-in-block", between=f"DO $$ BEGIN {drop} END; $$;")
    prerequisite_case("renamed", between=f"ALTER FUNCTION {signature} RENAME TO old;")
    prerequisite_case("restored", between=drop + helper, passes=True)
    prerequisite_case("inverse", condition=f"{probe} IS NOT NULL")
    prerequisite_case("negated", condition=f"NOT {probe} IS NULL")
    prerequisite_case("name-only", condition="to_regproc('public.mail_helper') IS NULL")
    prerequisite_case("mixed", condition=f"{probe} IS NULL OR {probe} IS NOT NULL")

    # 22. Check 4: duplicate GLOSSARY.md fails.
    def case_duplicate_glossary(root: Path, name: str) -> None:
        _write_lf(root / "GLOSSARY.md", "# Duplicate\n")
        expect_fail(name, root, "[check-4]")

    record_case("check4-duplicate-glossary", case_duplicate_glossary)

    # 23. Check 4: missing CONTEXT.md fails.
    def case_missing_context(root: Path, name: str) -> None:
        (root / "CONTEXT.md").unlink()
        expect_fail(name, root, "missing root glossary")

    record_case("check4-missing-context", case_missing_context)

    if failures:
        for f in failures:
            print(f"schema-fixture-sync self-test FAIL: {f}", file=sys.stderr)
        return 1

    print(f"schema-fixture-sync self-test: PASS ({cases_run}/{cases_run} cases)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Check schema fixture registry sync, entitlement digests, "
            "V012+ $preflight$ collisions, and single root glossary."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Repository root directory (default: enclosing repo root)",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run self-tests against hermetic synthetic temporary repo trees",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    root = args.root.resolve()
    errors = run_all_checks(root)
    if errors:
        for err in errors:
            print(f"schema-fixture-sync FAIL: {err}", file=sys.stderr)
        return 1

    print("schema-fixture-sync: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
