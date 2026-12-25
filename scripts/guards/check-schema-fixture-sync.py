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
import importlib.util
import re
import shutil
import sys
import tempfile
import types
from pathlib import Path

DIGEST_CONST_RE = re.compile(
    r'pub\s+const\s+COMPILED_REGISTRY_DIGEST\s*:\s*&str\s*=\s*"([0-9a-f]{64})"\s*;',
)
DIGEST_COMMENT_RE = re.compile(r"--\s*registry-digest:\s*([0-9a-f]{64})")
DIGEST_UPDATE_RE = re.compile(r"registry_digest\s*=\s*'([0-9a-f]{64})'", re.IGNORECASE)
CLASSIFY_FN_RE = re.compile(
    r"CREATE\s+OR\s+REPLACE\s+FUNCTION\s+public\.feature_registry_classify\s*\([^)]*\)"
    r".*?\$\$.*?\$\$\s*;",
    re.IGNORECASE | re.DOTALL,
)

# Mask comments and string/dollar-quoted literals while keeping identifiers intact.
SQL_TOKENS_RE = re.compile(
    r"--[^\n]*|/\*|\$(?P<tag>[a-zA-Z_][a-zA-Z_0-9]*|)\$.*?\$(?P=tag)\$"
    r"|\b[Ee]'(?:\\.|''|[^'\\])*'|'(?:''|[^'])*'|(?P<ident>\"(?:\"\"|[^\"])*\")",
    re.DOTALL,
)
COMMENT_DELIMS_RE = re.compile(r"/\*|\*/")
IDENT_PART = r'"[a-z_][a-z0-9_$]*"|[a-z_][a-z0-9_$]*'
CREATE_FN_RE = re.compile(
    rf"\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+"
    rf"(?:(?P<schema>{IDENT_PART})\s*\.\s*)?(?P<name>{IDENT_PART})\s*\(",
    re.IGNORECASE,
)

MIGRATION_NAME_RE = re.compile(r"^V(\d+)__.*\.sql$")
PREFLIGHT_BLOCK_RE = re.compile(r"\$preflight\$(.*?)\$preflight\$", re.DOTALL | re.IGNORECASE)
TO_REGPROCEDURE_RE = re.compile(r"\bto_regprocedure\s*\(\s*'([^']+)'\s*\)", re.IGNORECASE)
REGPROC_HEAD_RE = re.compile(
    rf"^\s*(?:(?P<schema>{IDENT_PART})\s*\.\s*)?(?P<name>{IDENT_PART})\s*(?:\(|$)",
    re.IGNORECASE,
)


def _read_lf(path: Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")


def _normalize_sql_ws(block: str) -> str:
    return re.sub(r"\s+", " ", block.strip())


def _mask_sql(sql: str, *, keep_single_quoted: bool = False) -> str:
    pieces: list[str] = []
    pos = 0
    while m := SQL_TOKENS_RE.search(sql, pos):
        pieces.append(sql[pos : m.start()])
        start = m.start()
        pos = m.end()
        tok = m.group(0)
        if tok == "/*":
            depth = 1
            for delim in COMMENT_DELIMS_RE.finditer(sql, pos):
                depth += 1 if delim.group(0) == "/*" else -1
                if depth == 0:
                    pos = delim.end()
                    break
            else:
                pos = len(sql)
            pieces.append(" " * (pos - start))
            continue
        ident = m.group("ident")
        if ident and re.fullmatch(IDENT_PART, ident, re.IGNORECASE):
            pieces.append(ident)
        elif keep_single_quoted and tok.startswith("'"):
            pieces.append(tok)
        else:
            pieces.append(" " * (pos - start))
    pieces.append(sql[pos:])
    return "".join(pieces)


def _strip_comments_only(sql: str) -> str:
    comment_re = re.compile(r"--[^\n]*|/\*|\*/|'(?:''|[^'])*'")
    out: list[str] = []
    pos = 0
    while pos < len(sql):
        m = comment_re.search(sql, pos)
        if not m:
            out.append(sql[pos:])
            break
        out.append(sql[pos : m.start()])
        tok = m.group(0)
        if tok == "/*":
            depth = 1
            scan = m.end()
            while depth > 0:
                d = COMMENT_DELIMS_RE.search(sql, scan)
                if not d:
                    scan = len(sql)
                    break
                depth += 1 if d.group(0) == "/*" else -1
                scan = d.end()
            out.append(" ")
            pos = scan
        elif tok.startswith("--"):
            out.append(" ")
            pos = m.end()
        else:
            out.append(tok)
            pos = m.end()
    return "".join(out)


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
    fixture_text = _read_lf(fixture_path)
    gen_text = _read_lf(gen_path)

    digest_matches = DIGEST_CONST_RE.findall(rs_text)
    if len(digest_matches) != 1:
        errors.append(
            f"[check-1] expected 1 COMPILED_REGISTRY_DIGEST in "
            f"{rs_path.relative_to(root)}, found {len(digest_matches)}"
        )
        return errors
    digest = digest_matches[0]

    if digest not in fixture_text:
        errors.append(
            f"[check-1] {fixture_path.relative_to(root)} is missing "
            f"COMPILED_REGISTRY_DIGEST {digest}"
        )

    for label, pattern in (
        ("registry-digest comment", DIGEST_COMMENT_RE),
        ("registry_digest UPDATE", DIGEST_UPDATE_RE),
    ):
        found = pattern.findall(fixture_text)
        stale = sorted({d for d in found if d != digest})
        if stale:
            errors.append(
                f"[check-1] {fixture_path.relative_to(root)} has stale {label} "
                f"value(s) {stale}; expected {digest}"
            )

    gen_classify = CLASSIFY_FN_RE.findall(gen_text)
    fixture_classify = CLASSIFY_FN_RE.findall(fixture_text)
    if len(gen_classify) != 1:
        errors.append(
            f"[check-1] expected 1 feature_registry_classify definition in "
            f"{gen_path.relative_to(root)}, found {len(gen_classify)}"
        )
    if len(fixture_classify) != 1:
        errors.append(
            f"[check-1] expected 1 feature_registry_classify definition in "
            f"{fixture_path.relative_to(root)}, found {len(fixture_classify)}"
        )
    if len(gen_classify) == 1 and len(fixture_classify) == 1:
        if _normalize_sql_ws(gen_classify[0]) != _normalize_sql_ws(fixture_classify[0]):
            errors.append(
                f"[check-1] feature_registry_classify in "
                f"{fixture_path.relative_to(root)} does not match "
                f"{gen_path.relative_to(root)}"
            )

    return errors


def check_entitlement_routine_digests(root: Path) -> list[str]:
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
    except Exception as exc:  # noqa: BLE001 — report any digest/missing-file failure cleanly
        return [f"[check-2] mailbox_entitlement.check_sources(v012={has_v012}) failed: {exc}"]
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


def _collect_reducer_functions(root: Path) -> dict[str, list[str]]:
    reducers_dir = root / "sql/reducers"
    if not reducers_dir.is_dir():
        return {}
    fn_sources: dict[str, list[str]] = {}
    for sql_file in sorted(reducers_dir.glob("*.sql")):
        name = sql_file.name.lower()
        if name.startswith("test_") or name.endswith("_test.sql"):
            continue
        masked = _mask_sql(_read_lf(sql_file))
        for m in CREATE_FN_RE.finditer(masked):
            schema = (m.group("schema") or "public").strip('"').lower()
            if schema != "public":
                continue
            fn_name = m.group("name").strip('"').lower()
            rel = str(sql_file.relative_to(root)).replace("\\", "/")
            fn_sources.setdefault(fn_name, [])
            if rel not in fn_sources[fn_name]:
                fn_sources[fn_name].append(rel)
    return fn_sources


def check_preflight_reducer_collisions(root: Path) -> list[str]:
    errors: list[str] = []
    dbschema_dir = root / "sql/dbschema"
    if not dbschema_dir.is_dir():
        return errors

    reducer_fns = _collect_reducer_functions(root)
    if not reducer_fns:
        return errors

    for mig_path in sorted(dbschema_dir.glob("V*.sql")):
        ver_match = MIGRATION_NAME_RE.match(mig_path.name)
        if not ver_match or int(ver_match.group(1)) < 12:
            continue
        text = _read_lf(mig_path)
        for pf_match in PREFLIGHT_BLOCK_RE.finditer(text):
            body = _strip_comments_only(pf_match.group(1))
            for rp_match in TO_REGPROCEDURE_RE.finditer(body):
                literal = rp_match.group(1)
                head = REGPROC_HEAD_RE.match(literal)
                if not head:
                    continue
                schema = (head.group("schema") or "public").strip('"').lower()
                if schema != "public":
                    continue
                fn_name = head.group("name").strip('"').lower()
                if fn_name in reducer_fns:
                    sources = ", ".join(reducer_fns[fn_name])
                    rel = str(mig_path.relative_to(root)).replace("\\", "/")
                    errors.append(
                        f"[check-3] {rel} $preflight$ references reducer function "
                        f"'{literal}' via to_regprocedure(); reload-reducers.sh "
                        f"defines {fn_name} in {sources} before forward migrations apply"
                    )
    return errors


def check_single_root_glossary(root: Path) -> list[str]:
    if (root / "CONTEXT.md").exists() and (root / "GLOSSARY.md").exists():
        return [
            "[check-4] duplicate root glossary: GLOSSARY.md exists alongside "
            "CONTEXT.md; keep CONTEXT.md as the single root domain glossary"
        ]
    return []


def run_all_checks(root: Path) -> list[str]:
    errors: list[str] = []
    errors.extend(check_fixture_registry_sync(root))
    errors.extend(check_entitlement_routine_digests(root))
    errors.extend(check_preflight_reducer_collisions(root))
    errors.extend(check_single_root_glossary(root))
    return errors


def _build_clean_fixture_tree(repo_root: Path, dest: Path) -> None:
    digest = "a" * 64
    classify = (
        "CREATE OR REPLACE FUNCTION public.feature_registry_classify(p_key text)\n"
        "RETURNS text LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$\n"
        "  SELECT CASE WHEN p_key = ANY (ARRAY[\n"
        "    'feature.notes'\n"
        "  ]::text[]) THEN 'known' ELSE 'unknown' END\n"
        "$$;\n"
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
        "sql/reducers/sample_reducer.sql": (
            "CREATE OR REPLACE FUNCTION public.sample_reducer_fn(p_id bigint)\n"
            "RETURNS void LANGUAGE plpgsql AS $$\n"
            "BEGIN\n"
            "  NULL;\n"
            "END;\n"
            "$$;\n"
        ),
        "CONTEXT.md": "# Context\n",
    }
    for rel, content in rel_files.items():
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")

    # Copy real entitlement fixture/reducer/V012 files so Check 2 exercises
    # mailbox_entitlement.check_sources() verbatim without duplicating hashes.
    copy_rels = (
        "server/bins/mailctl/tests/mailbox_entitlement.py",
        "server/bins/mailctl/tests/v002_mailbox_entitlement.sql",
        "server/bins/mailctl/tests/v002_entitlement_routines.sql",
        "sql/reducers/effective_capabilities.sql",
        "sql/reducers/check_user_app_entitlement.sql",
        "sql/dbschema/V012__notes_notebooks_sections_pages.sql",
    )
    for rel in copy_rels:
        src = repo_root / rel
        dst = dest / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)


def _run_self_test(repo_root: Path) -> int:
    failures: list[str] = []

    def expect_pass(name: str, root: Path) -> None:
        errs = run_all_checks(root)
        if errs:
            failures.append(f"{name}: expected PASS, got {errs}")

    def expect_fail(name: str, root: Path, needle: str) -> None:
        errs = run_all_checks(root)
        if not any(needle in e for e in errs):
            failures.append(f"{name}: expected failure containing {needle!r}, got {errs}")

    def with_tree(fn) -> None:
        with tempfile.TemporaryDirectory(prefix="sj-schema-fixture-guard-") as tmp:
            root = Path(tmp)
            _build_clean_fixture_tree(repo_root, root)
            fn(root)

    # 1. Clean tree passes (also confirm V012 $preflight$ uses to_regclass cleanly).
    def case_clean(root: Path) -> None:
        v012 = root / "sql/dbschema/V012__notes_notebooks_sections_pages.sql"
        text = _read_lf(v012)
        if "to_regclass(" not in text:
            failures.append("clean: expected to_regclass in V012 fixture")
        expect_pass("clean", root)

    with_tree(case_clean)

    # 2. Check 1: stale COMPILED_REGISTRY_DIGEST.
    def case_stale_digest(root: Path) -> None:
        p = root / "server/crates/schema/src/feature_registry.rs"
        p.write_text(
            f'pub const COMPILED_REGISTRY_DIGEST: &str = "{"b" * 64}";\n',
            encoding="utf-8",
            newline="\n",
        )
        expect_fail("check1-stale-digest", root, "[check-1]")

    with_tree(case_stale_digest)

    def mutate_replace(path: Path, old: str, new: str, name: str) -> None:
        text = _read_lf(path)
        if old not in text:
            failures.append(f"{name}: self-test mutation target {old!r} not found in {path.name}")
            return
        path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")

    # 3. Check 1: stale UPDATE registry_digest alongside matching comment.
    def case_stale_update(root: Path) -> None:
        p = root / "server/crates/schema/tests/fixtures/V003__fixture_patch.sql"
        mutate_replace(
            p,
            f"registry_digest = '{'a' * 64}'",
            f"registry_digest = '{'c' * 64}'",
            "check1-stale-update-digest",
        )
        expect_fail("check1-stale-update-digest", root, "stale registry_digest UPDATE")

    with_tree(case_stale_update)

    # 4. Check 1: stale feature_registry_classify body.
    def case_stale_classify(root: Path) -> None:
        p = root / "server/crates/schema/tests/fixtures/V003__fixture_patch.sql"
        mutate_replace(p, "'feature.notes'", "'feature.drifted'", "check1-stale-classify")
        expect_fail("check1-stale-classify", root, "does not match")

    with_tree(case_stale_classify)

    # 5. Check 2: modified entitlement routine source.
    def case_entitlement_drift(root: Path) -> None:
        p = root / "sql/reducers/check_user_app_entitlement.sql"
        mutate_replace(p, "RETURN FALSE;", "RETURN TRUE;", "check2-entitlement-drift")
        expect_fail("check2-entitlement-drift", root, "[check-2]")

    with_tree(case_entitlement_drift)

    # 6. Check 3: planted to_regprocedure('public.<reducer_fn>(...)') in V012 $preflight$.
    def case_preflight_collision(root: Path) -> None:
        v012 = root / "sql/dbschema/V012__notes_notebooks_sections_pages.sql"
        mutate_replace(
            v012,
            "DO $preflight$\nDECLARE",
            "DO $preflight$\nDECLARE\n    v_bad oid := to_regprocedure('public.sample_reducer_fn(bigint)');",
            "check3-preflight-regprocedure",
        )
        expect_fail("check3-preflight-regprocedure", root, "[check-3]")

    with_tree(case_preflight_collision)

    # 7. Check 3 negative control: to_regclass('public.<reducer_fn>') is allowed.
    def case_preflight_regclass_allowed(root: Path) -> None:
        v012 = root / "sql/dbschema/V012__notes_notebooks_sections_pages.sql"
        mutate_replace(
            v012,
            "DO $preflight$\nDECLARE",
            "DO $preflight$\nDECLARE\n    v_ok oid := to_regclass('public.sample_reducer_fn');",
            "check3-regclass-allowed",
        )
        expect_pass("check3-regclass-allowed", root)

    with_tree(case_preflight_regclass_allowed)

    # 8. Check 3 version scoping: V011 $preflight$ is exempt; V013+ is enforced.
    def case_preflight_v011_exempt(root: Path) -> None:
        v011 = root / "sql/dbschema/V011__pre_notes.sql"
        v011.write_text(
            "DO $preflight$\nBEGIN\n"
            "  PERFORM to_regprocedure('public.sample_reducer_fn(bigint)');\n"
            "END;\n$preflight$;\n",
            encoding="utf-8",
            newline="\n",
        )
        expect_pass("check3-v011-exempt", root)

    with_tree(case_preflight_v011_exempt)

    # 9. Check 4: duplicate root GLOSSARY.md alongside CONTEXT.md.
    def case_duplicate_glossary(root: Path) -> None:
        (root / "GLOSSARY.md").write_text("# Duplicate\n", encoding="utf-8", newline="\n")
        expect_fail("check4-duplicate-glossary", root, "[check-4]")

    with_tree(case_duplicate_glossary)

    if failures:
        for f in failures:
            print(f"schema-fixture-sync self-test FAIL: {f}", file=sys.stderr)
        return 1

    print("schema-fixture-sync self-test: PASS (9/9 cases)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check schema fixture registry sync, entitlement digests, "
        "V012+ $preflight$ collisions, and single root glossary."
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
        help="Run self-tests against isolated temporary repo trees",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test(args.root.resolve())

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
