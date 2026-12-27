#!/usr/bin/env bash
# Upgrades load the embedded migrations, so reducer changes need migration DDL.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

check_delivery() {
  python3 - "$1" <<'PY'
import os
import re
import subprocess
import sys

repo = sys.argv[1]


def git(*args):
    return subprocess.check_output(["git", "-C", repo, *args])


def resolves(ref):
    return subprocess.run(
        ["git", "-C", repo, "rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0


if not resolves("HEAD"):
    sys.exit(f"reducer-upgrade-delivery: cannot resolve HEAD in {repo}")

base = os.environ.get("REDUCER_UPGRADE_BASE")
if base and not resolves(base):
    sys.exit(f"reducer-upgrade-delivery: invalid REDUCER_UPGRADE_BASE: {base}")
if not base:
    base = next((ref for ref in ("origin/main", "HEAD~1") if resolves(ref)), None)
if base is None:
    print("reducer-upgrade-delivery: PASS (no comparison base)")
    sys.exit(0)

# An explicit local mode includes new, untracked migrations without staging them.
worktree = os.environ.get("REDUCER_UPGRADE_WORKTREE") == "1"
revision = git("merge-base", base, "HEAD").decode().strip() if worktree else f"{base}...HEAD"
diff = git("diff", "--name-status", "--diff-filter=ADM", "--no-renames", "-z", revision, "--", "sql")
fields = iter(diff.split(b"\0")[:-1])
changes = {os.fsdecode(path): status for status, path in zip(fields, fields)}
if worktree:
    for path in git("ls-files", "--others", "--exclude-standard", "-z", "--", "sql").split(b"\0")[:-1]:
        changes[os.fsdecode(path)] = "A"


def current_sql(path):
    if worktree:
        with open(os.path.join(repo, path), encoding="utf-8") as source:
            return source.read()
    return git("show", f"HEAD:{path}").decode("utf-8")


paths = [path for path, status in changes.items() if status != b"D"]
if any(path.startswith("sql/auth/") for path in paths):
    sys.exit("reducer-upgrade-delivery: the standalone auth SQL tree is retired")
reducers = [path for path in paths if re.fullmatch(r"sql/reducers/[^/]+\.sql", path)]
if not reducers:
    print("reducer-upgrade-delivery: PASS (no changed reducer files)")
    sys.exit(0)

# Mask comments and string/dollar-quoted literals with equal-length spaces so
# character offsets stay aligned with the raw SQL while keeping identifiers intact.
tokens = re.compile(
    r"--[^\n]*|/\*|\$(?P<tag>[a-zA-Z_][a-zA-Z_0-9]*|)\$.*?\$(?P=tag)\$"
    r"|\b[Ee]'(?:\\.|''|[^'\\])*'|'(?:''|[^'])*'|(?P<identifier>\"(?:\"\"|[^\"])*\")",
    re.DOTALL,
)
comment_delimiters = re.compile(r"/\*|\*/")
identifier = r'"[a-z_][a-z0-9_$]*"|[a-z_][a-z0-9_$]*'
ddl = re.compile(
    rf'\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(?:(?P<schema>{identifier})\s*\.\s*)?'
    rf'(?P<name>{identifier})\s*\(',
    re.IGNORECASE,
)


def mask_preserving_offsets(sql):
    pieces = []
    pos = 0
    while token := tokens.search(sql, pos):
        pieces.append(sql[pos:token.start()])
        start = token.start()
        pos = token.end()
        if token[0] == "/*":
            depth = 1
            for delimiter in comment_delimiters.finditer(sql, pos):
                depth += 1 if delimiter[0] == "/*" else -1
                if depth == 0:
                    pos = delimiter.end()
                    break
            else:
                sys.exit("reducer-upgrade-delivery: unterminated block comment")
            pieces.append(" " * (pos - start))
            continue
        name = token["identifier"]
        if name and re.fullmatch(identifier, name, re.IGNORECASE):
            pieces.append(name)
        else:
            pieces.append(" " * (pos - start))
    pieces.append(sql[pos:])
    return "".join(pieces)


def param_arity(masked_sql, open_paren_index):
    depth = 1
    pos = open_paren_index + 1
    in_param = False
    params = 0
    while pos < len(masked_sql) and depth > 0:
        ch = masked_sql[pos]
        if ch == "(":
            depth += 1
            in_param = True
        elif ch == ")":
            depth -= 1
            if depth == 0 and in_param:
                params += 1
        elif ch == "," and depth == 1:
            params += 1
            in_param = False
        elif not ch.isspace():
            in_param = True
        pos += 1
    if depth != 0:
        sys.exit("reducer-upgrade-delivery: unterminated function parameter list")
    return params, pos


def extract_definitions(sql):
    masked = mask_preserving_offsets(sql)
    defs = {}
    for match in ddl.finditer(masked):
        schema = (match["schema"] or "public").strip('"').lower()
        if schema not in {"public", "auth"}:
            continue
        arity, after_params = param_arity(masked, match.end() - 1)
        semi = masked.find(";", after_params)
        end = semi + 1 if semi != -1 else len(sql)
        sig = (schema, match["name"].strip('"').lower(), arity)
        defs.setdefault(sig, []).append(sql[match.start():end].strip())
    return defs


def show_optional(ref, path):
    proc = subprocess.run(
        ["git", "-C", repo, "show", f"{ref}:{path}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8")


merge_base = git("merge-base", base, "HEAD").decode("utf-8").strip()

delivered = {
    sig
    for path in paths
    if re.fullmatch(r"sql/dbschema/V0*(?:[2-9]|[1-9][0-9]+)__[^/]+\.sql", path)
    for sig in extract_definitions(current_sql(path))
}

# The E04 migration labels each embedded definition with its canonical source.
# Compare the entire declaration (including argument types) and body.
for path in paths:
    if path == "sql/dbschema/V018__notes_shared_members_attachments.sql":
        migration = current_sql(path)
        parts = re.split(r"^-- Source: (sql/reducers/\w+\.sql)$", migration, flags=re.M)
        if len(parts) == 1:
            sys.exit("reducer-upgrade-delivery: V018 has no source markers")
        for source, section in zip(parts[1::2], parts[2::2]):
            canonical = extract_definitions(current_sql(source))
            embedded = extract_definitions(section)
            if not embedded or any(defs != canonical.get(sig) for sig, defs in embedded.items()):
                sys.exit(f"reducer-upgrade-delivery: V018 definition drift in {source}")
        print(f"reducer-upgrade-delivery: V018 matches {(len(parts) - 1) // 2} canonical definitions")

missing = []
for path in reducers:
    head_defs = extract_definitions(current_sql(path))
    base_sql = show_optional(merge_base, path)
    base_defs = extract_definitions(base_sql) if base_sql is not None else {}
    changed_sigs = {
        sig for sig, bodies in head_defs.items() if base_defs.get(sig) != bodies
    }
    for schema, name, arity in sorted(changed_sigs - delivered):
        missing.append(f"{path}: {schema}.{name}/{arity}")

if missing:
    for item in missing:
        print(
            f"reducer-upgrade-delivery: {item} needs CREATE FUNCTION or CREATE OR REPLACE FUNCTION "
            "with matching arity in a changed forward sql/dbschema/V*.sql migration",
            file=sys.stderr,
        )
    sys.exit(1)

print("reducer-upgrade-delivery: PASS (changed reducers have matching migration definitions)")
PY
}

if [[ "${1:-}" == "--self-test" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  # Clear Git's per-repository overrides before creating the fixture repository.
  git_local_vars="$(git rev-parse --local-env-vars)"
  while IFS= read -r variable; do
    unset "$variable"
  done <<<"$git_local_vars"

  non_repo="$(mktemp -d)"
  if output="$(check_delivery "$non_repo" 2>&1)" || [[ "$output" != *'cannot resolve HEAD'* ]]; then
    rm -rf "$non_repo"
    echo "reducer-upgrade-delivery self-test: expected non-repo failure: $output" >&2
    exit 1
  fi
  rm -rf "$non_repo"

  git -C "$tmp" init -q --template=
  mkdir -p "$tmp/sql/reducers" "$tmp/sql/dbschema"
  reducer="$tmp/sql/reducers/sample.sql"
  migration="$tmp/sql/dbschema/V002__sample.sql"
  printf '%s\n%s\n' \
    'CREATE FUNCTION sample_fn(p_a int) RETURNS int LANGUAGE sql AS $$ SELECT p_a $$;' \
    'CREATE FUNCTION untouched_fn() RETURNS int LANGUAGE sql AS $$ SELECT 42 $$;' >"$reducer"
  git -C "$tmp" add sql
  commit_fixture() {
    git -C "$tmp" -c user.name=Guard -c user.email=guard@example.invalid \
      -c commit.gpgSign=false -c core.hooksPath="$tmp/.git/hooks" commit -qm "$1"
  }
  commit_fixture baseline
  export REDUCER_UPGRADE_BASE
  REDUCER_UPGRADE_BASE="$(git -C "$tmp" rev-parse HEAD)"
  check_delivery "$tmp"

  printf '%s\n%s\n' \
    'CREATE /* probe */ FUNCTION sample_fn(p_a int, p_b int DEFAULT 1) RETURNS int LANGUAGE sql AS $$ SELECT p_a + p_b $$;' \
    'CREATE FUNCTION untouched_fn() RETURNS int LANGUAGE sql AS $$ SELECT 42 $$;' >"$reducer"
  git -C "$tmp" add sql
  commit_fixture 'change reducer only'
  if output="$(check_delivery "$tmp" 2>&1)" || [[ "$output" != *'sample.sql: public.sample_fn/2 needs'* ]]; then
    echo "reducer-upgrade-delivery self-test: expected missing migration for sample_fn/2: $output" >&2
    exit 1
  fi

  # Wrong overload arity in migration MUST still fail.
  printf '%s\n' 'CREATE OR REPLACE FUNCTION public.sample_fn(p_a int) RETURNS int LANGUAGE sql AS $$ SELECT p_a $$;' >"$migration"
  git -C "$tmp" add sql
  commit_fixture 'deliver wrong arity'
  if output="$(check_delivery "$tmp" 2>&1)" || [[ "$output" != *'sample.sql: public.sample_fn/2 needs'* ]]; then
    echo "reducer-upgrade-delivery self-test: expected arity mismatch failure for sample_fn/2: $output" >&2
    exit 1
  fi

  # V001__baseline.sql MUST NOT satisfy forward migration delivery.
  rm -f "$migration"
  printf '%s\n' 'CREATE OR REPLACE FUNCTION public.sample_fn(p_a int, p_b int DEFAULT 1) RETURNS int LANGUAGE sql AS $$ SELECT p_a + p_b $$;' >"$tmp/sql/dbschema/V001__baseline.sql"
  git -C "$tmp" add -A sql
  commit_fixture 'baseline only'
  if output="$(check_delivery "$tmp" 2>&1)" || [[ "$output" != *'sample.sql: public.sample_fn/2 needs'* ]]; then
    echo "reducer-upgrade-delivery self-test: V001 baseline must not satisfy delivery: $output" >&2
    exit 1
  fi

  # Delivering ONLY the changed sample_fn/2 (not untouched_fn/0) MUST pass.
  rm -f "$tmp/sql/dbschema/V001__baseline.sql"
  printf '%s\n' 'CREATE OR REPLACE FUNCTION public.sample_fn(p_a int, p_b int DEFAULT 1) RETURNS int LANGUAGE sql AS $$ SELECT p_a + p_b $$;' >"$migration"
  git -C "$tmp" add -A sql
  commit_fixture 'deliver reducer with matching arity migration'
  check_delivery "$tmp"

  # Reject any reintroduction of the retired standalone auth tree.
  mkdir -p "$tmp/sql/auth/reducers"
  cp "$reducer" "$tmp/sql/auth/reducers/identity.sql"
  git -C "$tmp" add sql
  commit_fixture 'reintroduce standalone auth reducer'
  if output="$(check_delivery "$tmp" 2>&1)" || [[ "$output" != *'standalone auth SQL tree is retired'* ]]; then
    echo "reducer-upgrade-delivery self-test: expected standalone auth failure: $output" >&2
    exit 1
  fi
  echo "reducer-upgrade-delivery self-test: PASS"
  exit 0
fi

check_delivery "${REDUCER_UPGRADE_DIFF_DIR:-$ROOT}"
