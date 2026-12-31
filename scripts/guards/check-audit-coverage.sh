#!/usr/bin/env bash
# check-audit-coverage.sh — source-derived PL/pgSQL reducer audit-coverage guard.
#
# Derives reducer audit classifications directly from sql/reducers/*.sql
# without any duplicate TSV catalog:
#   - AUDIT_SINK: audit_write in audit_write.sql (sole sink; unauthorized
#     direct INSERT INTO admin_audit_log elsewhere fails closed).
#   - READ_ONLY: functions with zero DML across all overloads (an explicit
#     `-- audit: READ_ONLY` on a mutating overload fails READ_ONLY-MUTATES).
#   - MUST: functions where any overload invokes PERFORM/SELECT audit_write(
#     or carry `-- audit: MUST [core|routine]`; each overload must contain a
#     live (non-comment, non-string-literal) audit_write() call, and explicit
#     tier annotations must match the call's tier argument. Only V023's exact
#     single-pass chat purge wrapper uses channel receipts for implicit MUST.
#     V036's three pinned member entries return the audited command directly.
#   - EXEMPT: remaining mutating functions; mutating any high-sensitivity
#     authority/governance table without audit_write() requires an explicit
#     in-source `-- audit: EXEMPT <reason>` directive (or internal-helper entry).
#
# Env overrides (self-test harness):
#   AUDIT_REDUCERS_ROOT       default sql/reducers, with sibling dbschema/
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REDUCERS_ROOT="${AUDIT_REDUCERS_ROOT:-$ROOT/sql/reducers}"

if [ ! -d "$REDUCERS_ROOT" ]; then
  echo "audit-coverage guard: reducers root missing: $REDUCERS_ROOT" >&2
  exit 2
fi

python3 - "$ROOT" "$REDUCERS_ROOT" <<'PYEOF'
import hashlib
import re
import sys
from pathlib import Path

repo_root = Path(sys.argv[1])
reducers_root = Path(sys.argv[2])

problems = []
die = problems.append

DML = re.compile(
    r"\b(INSERT\s+INTO|UPDATE\s+[a-zA-Z_\"][a-zA-Z0-9_\"]*|DELETE\s+FROM|TRUNCATE|"
    r"ALTER\s+TABLE|CREATE\s+(?:TABLE|INDEX)|DROP\s+TABLE|"
    r"GRANT\s|REVOKE\s|CREATE\s+ROLE|DROP\s+ROLE|ALTER\s+ROLE)\b",
    re.I,
)

AUTHORITY_TABLES = (
    "admin_roles",
    "admin_role_assignments",
    "admin_scope_sets",
    "admin_access_reviews",
    "admin_access_review_items",
    "approval_policies",
    "approval_requests",
    "agent_grants",
    "agent_org_policies",
    "agent_oauth_clients",
    "ca_policies",
    "ca_named_locations",
    "ca_auth_strengths",
    "identity_sources",
    "guest_profiles",
    "guest_invites",
    "dlp_policies",
    "user_app_entitlements",
)

AUTH_TABLE_DML = re.compile(
    r"\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?)\s+"
    r"(?:public\.)?(" + "|".join(AUTHORITY_TABLES) + r")\b",
    re.I,
)

DIRECT_AUDIT_INSERT = re.compile(
    r"\bINSERT\s+INTO\s+(?:public\.)?admin_audit_log\b",
    re.I,
)

LEGACY_DIRECT_AUDIT_FILES = {
    "rust_identity_backup_generate.sql",
    "rust_identity_native_register.sql",
    "rust_identity_totp_bootstrap_confirm.sql",
    "rust_identity_totp_bootstrap_read.sql",
    "rust_identity_totp_confirm.sql",
    "rust_identity_totp_confirm_read.sql",
    "rust_identity_totp_remove.sql",
    "rust_identity_webauthn_finish.sql",
    "rust_identity_webauthn_revoke.sql",
    "content_purge.sql",
    "set_app_entitlement.sql",
}

INTERNAL_AUTHORITY_HELPER_ALLOWLIST = {
    "ca_lockout_guard",
    "identity_transition_set_state",
}


def _walk_sql_comments(src: str, keep_len: bool) -> str:
    # String-literal-aware SQL comment stripper/masker (mirrors _strip_sql_comments
    # in check-rust-sql-contracts.py) so `--` or `/*` inside `'...'` literals
    # (e.g. `'-----BEGIN CERTIFICATE-----'`) never creates unpaired quotes.
    out = []
    n = len(src)
    i = 0
    while i < n:
        ch = src[i]
        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                out.append(src[i])
                if src[i] == "'":
                    if i + 1 < n and src[i + 1] == "'":
                        out.append(src[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == "-" and i + 1 < n and src[i + 1] == "-":
            nl = src.find("\n", i + 2)
            if nl == -1:
                if keep_len:
                    out.append(" " * (n - i))
                break
            if keep_len:
                out.append(" " * (nl - i))
            out.append("\n")
            i = nl + 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            start = i
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if keep_len:
                out.append("".join("\n" if c == "\n" else " " for c in src[start:i]))
            else:
                out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def mask_comments_keep_len(src: str) -> str:
    return _walk_sql_comments(src, keep_len=True)


def strip_comments(src: str) -> str:
    return _walk_sql_comments(src, keep_len=False)


class UnsupportedSyntax(Exception):
    pass


def parse_directives(raw_slice: str, fname: str, fn: str):
    directives = []
    for line in raw_slice.splitlines():
        m = re.match(r"^\s*--\s*audit:\s*(.*)$", line, re.I)
        if not m:
            continue
        spec = m.group(1).strip()
        if not spec:
            die(f"INVALID-DIRECTIVE: {fname}:{fn} empty '-- audit:' directive")
            continue
        parts = spec.split(None, 1)
        kind = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""
        if kind == "MUST":
            if rest and rest.lower() not in {"core", "routine"}:
                die(f"INVALID-DIRECTIVE: {fname}:{fn} invalid MUST tier {rest!r} (expected core|routine)")
                continue
            directives.append(("MUST", rest.lower() if rest else None))
        elif kind == "EXEMPT":
            if not rest:
                die(f"REASON: {fname}:{fn} EXEMPT directive requires a non-empty reason")
                continue
            directives.append(("EXEMPT", rest))
        elif kind == "READ_ONLY":
            directives.append(("READ_ONLY", None))
        elif kind == "AUDIT_SINK":
            directives.append(("AUDIT_SINK", None))
        else:
            die(f"INVALID-DIRECTIVE: {fname}:{fn} unknown '-- audit:' directive {kind!r}")
    return directives


def extract_file_functions(src: str, fname: str):
    masked = mask_comments_keep_len(src)
    out = {}  # fn -> {"bodies": [...], "directives": [...]}
    prev_end = 0
    for m in re.finditer(
        r'\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(?:public\.)?("?([a-zA-Z_][a-zA-Z0-9_]*)"?)',
        masked,
        re.I,
    ):
        name = m.group(2)
        rest_start = m.end()
        rest_masked = masked[rest_start:]
        body_raw = None
        body_end = None
        b = re.search(r"\$\$(.*?)\$\$", rest_masked, re.S)
        if b:
            body_raw = src[rest_start + b.start(1) : rest_start + b.end(1)]
            body_end = rest_start + b.end()
        else:
            t = re.search(r"\$([a-zA-Z_][a-zA-Z0-9_]*)\$", rest_masked)
            if t:
                tag = t.group(1)
                b2 = re.search(
                    r"\$" + re.escape(tag) + r"\$(.*?)\$" + re.escape(tag) + r"\$",
                    rest_masked,
                    re.S,
                )
                if b2:
                    body_raw = src[rest_start + b2.start(1) : rest_start + b2.end(1)]
                    body_end = rest_start + b2.end()
        if body_raw is None:
            raise UnsupportedSyntax(
                f"function {name!r} has no extractable $$/$tag$ body"
            )
        raw_slice = src[prev_end:body_end]
        prev_end = body_end
        dirs = parse_directives(raw_slice, fname, name)
        entry = out.setdefault(name, {"bodies": [], "directives": []})
        entry["bodies"].append(strip_comments(body_raw))
        entry["directives"].extend(dirs)
    return out


# Exact MUST-NO-CALL ratchet. The two-argument entry passes drain=false.
# Destruction (including scheduled-only rows) writes purge.execute per channel.
# Only a non-preview drain writes one global chat.purge_run, even for zero rows.
# See sql/tests/chat_purge.pg. Review both paths before changing this pin.
PURGE_FILE = "chat_purge_expired.sql"
PURGE_MIGRATION = "V023__drive_delete_protected_version.sql"
PURGE_SHA256 = "8dbe73b76381d0fe86c15f59f5938b8627d1bde48173bf454cc09ca1a3fd2853"
ROUTINE_DDL = (
    r"\b(?:(?:CREATE(?:\s+OR\s+REPLACE)?|ALTER|DROP)\s+"
    r"(?:FUNCTION|PROCEDURE|ROUTINE)(?:\s+IF\s+EXISTS)?|RENAME\s+TO)\b\s*"
    r'(?:(?:(?:U&)?"(?:[^"]|"")*"|[\w$]+)\s*\.\s*)*'
    r'(?:(?:U&)?")?'
)
PURGE_DDL = re.compile(ROUTINE_DDL + r"(chat_purge_expired|chat_purge_run)\b", re.I)

# Each reviewed file defines the audited command first, then a SECURITY
# INVOKER member entry whose only statement returns public.<same name>
# with unchanged arguments and NULL::bigint. Review both mail.external_send
# branches (applied and apply_failed) before changing a digest.
APPROVAL_MIGRATION = "V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql"
APPROVAL_SHA256 = {
    "approval_decide": "4b0e5e1085f8ba4887deeb480c69d9e91efd8dc465bfb0f23cad8dc8ee8c9acb",
    "group_moderation_approval_decide": "6d12b68013fa40feca9c467717f6658f2b638155c43ac3daac95581359a380ae",
    "mail_external_approval_decide": "ba7e4990a59fb764c80db027df78c8b917d8fdff82ac31a6bb81c61e555a2e27",
}
APPROVAL_DDL = re.compile(ROUTINE_DDL + "(" + "|".join(APPROVAL_SHA256) + r")\b", re.I)


def read_sql_files(directory, optional=False):
    try:
        paths = sorted(directory.iterdir())
    except FileNotFoundError:
        if optional:
            return {}
        raise
    files = {}
    for path in paths:
        if path.suffix.lower() != ".sql":
            continue
        if path.is_symlink() or not path.is_file():
            raise OSError(f"expected a regular SQL file at {path}")
        try:
            # read_text would also normalize a lone CR, weakening the pin.
            files[path.name] = path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
        except UnicodeError as exc:
            raise OSError(f"{path}: {exc}") from exc
    return files


def verify_purge_occurrence(reducers, migrations):
    reducer = reducers.get(PURGE_FILE)
    migration = migrations.get(PURGE_MIGRATION)
    for folder, files, owner in (
        ("reducers", reducers, PURGE_FILE),
        ("dbschema", migrations, PURGE_MIGRATION),
    ):
        for name, sql in files.items():
            if name == owner or "chat_purge_" not in sql.lower():
                continue
            # Check both entry points outside the pinned pair, including
            # schema-qualified, quoted and case-folded shadow definitions.
            shadow = PURGE_DDL.search(mask_comments_keep_len(sql))
            if shadow:
                raise ValueError(f"{folder}/{name}: ambiguous definition of {shadow.group(1)}")

    # Only the isolated no-purge self-test fixtures may omit both files.
    if (
        reducer is None and migration is None
        and reducers_root.resolve() != (repo_root / "sql/reducers").resolve()
    ):
        return False
    if reducer is None or migration is None:
        raise ValueError(f"require both reducers/{PURGE_FILE} and dbschema/{PURGE_MIGRATION}")
    if sum(name.lower().startswith("v023__") for name in migrations) != 1:
        raise ValueError(f"ambiguous migration version for {PURGE_MIGRATION}")
    marker = f"-- Source: sql/reducers/{PURGE_FILE}\n"
    boundary = "\n-- Source: sql/reducers/agent_drive_write.sql (agent_drive_write_draft)\n"
    if migration.count(marker) != 1 or migration.count(boundary) != 1:
        raise ValueError(f"{PURGE_MIGRATION}: missing or duplicate {PURGE_FILE} source boundaries")
    prefix, _, tail = migration.partition(marker)
    block, end, _ = tail.partition(boundary)
    if not prefix.endswith("\n\n") or not end:
        raise ValueError(f"{PURGE_MIGRATION}: invalid {PURGE_FILE} source boundaries")
    for name, sql in ((PURGE_FILE, reducer), (PURGE_MIGRATION, block)):
        if hashlib.sha256(sql.encode("utf-8")).hexdigest() != PURGE_SHA256:
            raise ValueError(f"{name}: expected reviewed {PURGE_FILE} SHA-256 {PURGE_SHA256}")

    # Bind the live declarations to this block. Counting names alone could
    # accept a commented-out block together with replacements elsewhere.
    start = len(prefix) + len(marker)
    stop = start + len(block)
    masked = mask_comments_keep_len(migration)
    if masked[start:stop] != mask_comments_keep_len(reducer):
        raise ValueError(f"{PURGE_MIGRATION}: masked {PURGE_FILE} block")
    if PURGE_DDL.search(masked[:start]) or PURGE_DDL.search(masked[stop:]):
        raise ValueError(f"{PURGE_MIGRATION}: chat purge redefined outside {PURGE_FILE}")
    return True


def verify_approval_forwarders(reducers, migrations):
    files = {f"{name}.sql" for name in APPROVAL_SHA256}
    migration = migrations.get(APPROVAL_MIGRATION)
    if (migration is None and files.isdisjoint(reducers)
            and reducers_root.resolve() != (repo_root / "sql/reducers").resolve()):
        return False  # Isolated fixtures without any of these commands.
    if migration is None or sum(n.lower().startswith("v036__") for n in migrations) != 1:
        raise ValueError(f"require exactly one dbschema/{APPROVAL_MIGRATION}")

    masked = mask_comments_keep_len(migration)
    for name, digest in APPROVAL_SHA256.items():
        filename = f"{name}.sql"
        sql = reducers.get(filename, "")
        if hashlib.sha256(sql.encode("utf-8")).hexdigest() != digest:
            raise ValueError(f"expected reviewed reducers/{filename} SHA-256 {digest}")
        # V036 copies both complete declarations, without the file's opening
        # comments or trailing grants. Neither copy may be commented out.
        terminator = "\n$$;"
        definitions = sql[sql.index("CREATE OR REPLACE FUNCTION "):sql.rindex(terminator) + len(terminator)]
        marker = f"-- Source: sql/reducers/{filename}\n"
        if migration.count(marker) != 1 or f"\n\n{marker}\n{definitions}\n\n-- Source: " not in migration:
            raise ValueError(f"missing or changed V036 block for {filename}")
        start = migration.index(marker) + len(marker) + 1
        end = start + len(definitions)
        if masked[start:end] != mask_comments_keep_len(definitions):
            raise ValueError(f"masked V036 block for {filename}")
        masked = masked[:start] + " " * len(definitions) + masked[end:]

    if APPROVAL_DDL.search(masked):
        raise ValueError("approval command redefined outside its V036 source block")
    for folder, inputs in (("reducers", reducers), ("dbschema", migrations)):
        for filename, sql in inputs.items():
            if folder == "reducers" and filename in files:
                continue
            if folder == "dbschema" and filename == APPROVAL_MIGRATION:
                continue
            if "approval_decide" not in sql.lower():
                continue
            masked = mask_comments_keep_len(sql)
            # V017 originally shipped the four-argument external-send command.
            if folder == "dbschema" and filename == "V017__a03_shared_send.sql":
                masked = masked.replace(
                    "CREATE OR REPLACE FUNCTION mail_external_approval_decide(\n"
                    "  p_request_id bigint,\n  p_actor      bigint,\n"
                    "  p_decision   text,\n  p_comment    text\n) RETURNS text", "", 1)
            found = APPROVAL_DDL.search(masked)
            if found:
                raise ValueError(f"{folder}/{filename}: ambiguous definition of {found.group(1)}")
    return True


# Verify the same bytes we classify, even when the global call has disappeared
# and the ordinary any_audit test would no longer infer MUST.
try:
    reducers = read_sql_files(reducers_root)
    migrations = read_sql_files(reducers_root.parent / "dbschema", optional=True)
    purge_verified = verify_purge_occurrence(reducers, migrations)
except OSError as exc:
    print(f"audit-coverage guard FAILED — PURGE-DRIFT: cannot verify SQL inputs: {exc}")
    sys.exit(2)
except ValueError as exc:
    # Keep reporting ordinary MUST and direct-INSERT findings on readable SQL.
    purge_verified = False
    die(f"PURGE-DRIFT: {exc}. Review the single-pass and drain audit contract.")

try:
    approvals_verified = verify_approval_forwarders(reducers, migrations)
except ValueError as exc:
    approvals_verified = False
    die(f"APPROVAL-DRIFT: {exc}. Review the member forwarder and command audits.")

if not reducers:
    die(f"EMPTY-UNIVERSE: no .sql files found under {reducers_root}")

source = {}  # fn -> (relpath, fname, bodies, directives)
for filename, sql in reducers.items():
    f = reducers_root / filename
    try:
        relpath = f.relative_to(repo_root).as_posix()
    except ValueError:
        relpath = f"{f.parent.name}/{f.name}"
    try:
        found = extract_file_functions(sql, relpath)
    except UnsupportedSyntax as exc:
        die(f"UNPARSEABLE: {relpath}: {exc} — extend the guard before landing it")
        continue
    for name, info in found.items():
        if name in source and source[name][0] != relpath:
            die(
                f"DUPLICATE-DEFINITION: {relpath}:{name} already defined in {source[name][0]}"
            )
            continue
        source[name] = (relpath, f.name, info["bodies"], info["directives"])

sinks = []
counts = {"MUST": 0, "EXEMPT": 0, "READ_ONLY": 0, "AUDIT_SINK": 0}

for fn, (relpath, fname, bodies, directives) in sorted(source.items()):
    # Check unauthorized direct INSERT INTO admin_audit_log in any overload
    if fname != "audit_write.sql" and fname not in LEGACY_DIRECT_AUDIT_FILES:
        for body in bodies:
            lit_stripped = re.sub(r"'(?:[^']|'')*'", "''", body)
            if DIRECT_AUDIT_INSERT.search(lit_stripped):
                die(
                    f"UNAUTHORIZED-AUDIT-INSERT: {fname}:{fn} inserts directly into "
                    "admin_audit_log outside audit_write.sql"
                )

    # Resolve single effective directive for fn across overloads
    eff_kind = None
    eff_arg = None
    if directives:
        kinds = {(k, a) for k, a in directives}
        if len(kinds) > 1:
            die(f"CONFLICTING-DIRECTIVE: {fname}:{fn} has conflicting '-- audit:' directives: {sorted(kinds)}")
            continue
        eff_kind, eff_arg = directives[0]

    if eff_kind == "AUDIT_SINK" and not (fn == "audit_write" and fname == "audit_write.sql"):
        die(
            f"MULTI-SINK: {fname}:{fn} claims AUDIT_SINK (only audit_write in audit_write.sql may be AUDIT_SINK)"
        )
        continue

    if fn == "audit_write" and fname == "audit_write.sql":
        sinks.append((fname, fn))
        counts["AUDIT_SINK"] += 1
        continue

    any_audit = any(
        re.search(
            r"\b(?:PERFORM|SELECT)\s+(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?audit_write\s*\(",
            re.sub(r"'(?:[^']|'')*'", "''", b),
            re.I,
        )
        for b in bodies
    )
    any_dml = any(
        DML.search(re.sub(r"'(?:[^']|'')*'", "''", b))
        for b in bodies
    )

    if eff_kind == "READ_ONLY":
        if any_dml:
            die(
                f"READ_ONLY-MUTATES: {fname}:{fn} is annotated READ_ONLY but an "
                "overload body contains DML — reclassify it (remove READ_ONLY or call audit_write)"
            )
            continue
        if any_audit:
            die(f"CONFLICTING-DIRECTIVE: {fname}:{fn} annotated READ_ONLY but calls audit_write()")
            continue
        counts["READ_ONLY"] += 1
        continue

    if eff_kind == "MUST" or any_audit:
        if eff_kind == "EXEMPT":
            die(f"CONFLICTING-DIRECTIVE: {fname}:{fn} annotated EXEMPT but calls audit_write()")
            continue
        ok = True
        for index, body in enumerate(bodies):
            body_no_lits = re.sub(r"'(?:[^']|'')*'", "''", body)
            if not re.search(
                r"\b(?:PERFORM|SELECT)\s+(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?audit_write\s*\(",
                body_no_lits,
                re.I,
            ):
                if (
                    purge_verified and eff_kind is None and fname == PURGE_FILE
                    and fn == "chat_purge_expired" and len(bodies) == 2 and index == 0
                ):
                    continue
                if (
                    approvals_verified and eff_kind is None and fn in APPROVAL_SHA256
                    and fname == f"{fn}.sql" and len(bodies) == 2 and index == 1
                ):
                    continue
                die(
                    f"MUST-NO-CALL: {fname}:{fn} requires audit_write() across all "
                    "overloads (a sibling's, a comment's, or a string literal's occurrence does not count)"
                )
                ok = False
                continue
            calls_routine = re.search(
                r"(?:PERFORM|SELECT)\s+(?:[a-zA-Z_][a-zA-Z0-9_]*\.)?audit_write\s*\([^;]*?'routine'",
                body,
                re.S | re.I,
            )
            if eff_arg == "routine" and not calls_routine:
                die(
                    f"TIER-MISMATCH: {fname}:{fn} annotated MUST routine but "
                    "its audit_write call does not pass 'routine'"
                )
                ok = False
            elif eff_arg == "core" and calls_routine:
                die(
                    f"TIER-MISMATCH: {fname}:{fn} annotated MUST core but "
                    "its audit_write call passes 'routine'"
                )
                ok = False
        if ok:
            counts["MUST"] += 1
        continue

    if not any_dml:
        if eff_kind == "EXEMPT":
            counts["EXEMPT"] += 1
        else:
            counts["READ_ONLY"] += 1
        continue

    # Mutating function with no audit_write() call: enforce authority-table backstop.
    touched_auth = None
    for body in bodies:
        lit_stripped = re.sub(r"'(?:[^']|'')*'", "''", body)
        m_auth = AUTH_TABLE_DML.search(lit_stripped)
        if m_auth:
            touched_auth = m_auth.group(1)
            break

    if touched_auth and eff_kind != "EXEMPT" and fn not in INTERNAL_AUTHORITY_HELPER_ALLOWLIST:
        die(
            f"UNAUDITED-AUTHORITY-MUTATOR: {fname}:{fn} mutates authority/governance "
            f"table {touched_auth} without calling audit_write() or carrying '-- audit: EXEMPT <reason>'"
        )
        continue

    counts["EXEMPT"] += 1

if len(sinks) == 0:
    die("NO-SINK: no audit_write AUDIT_SINK definition found in audit_write.sql")

if problems:
    print(f"audit-coverage guard FAILED — {len(problems)} problem(s):")
    for p in problems:
        print(f"  {p}")
    sys.exit(2)

print(
    "audit-coverage guard: clean — {total} functions auto-classified "
    "(MUST {must} / EXEMPT {exempt} / READ_ONLY {ro} / AUDIT_SINK {sink})".format(
        total=len(source),
        must=counts["MUST"],
        exempt=counts["EXEMPT"],
        ro=counts["READ_ONLY"],
        sink=counts["AUDIT_SINK"],
    )
)
PYEOF
