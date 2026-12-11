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

paths = git("diff", "--name-only", "--diff-filter=AM", "--no-renames", "-z", f"{base}...HEAD", "--")
paths = [os.fsdecode(path) for path in paths.split(b"\0") if path]
reducers = [path for path in paths if re.fullmatch(r"sql/(?:auth/)?reducers/[^/]+\.sql", path)]
if not reducers:
    print("reducer-upgrade-delivery: PASS (no changed reducer files)")
    sys.exit(0)

# Ignore comments and SQL strings/bodies so mentions of a definition are not delivery.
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


def code(sql):
    pieces = []
    pos = 0
    while token := tokens.search(sql, pos):
        pieces.append(sql[pos:token.start()])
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
        name = token["identifier"]
        pieces.append(name if name and re.fullmatch(identifier, name, re.IGNORECASE) else " ")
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
    return params


def extract_signatures(sql):
    masked = code(sql)
    sigs = set()
    for match in ddl.finditer(masked):
        schema = (match["schema"] or "public").strip('"').lower()
        if schema in {"public", "auth"}:
            arity = param_arity(masked, match.end() - 1)
            sigs.add((schema, match["name"].strip('"').lower(), arity))
    return sigs


delivered = {
    sig
    for path in paths
    if re.fullmatch(r"sql/dbschema/V(?!0*1__)[0-9]+__[^/]+\.sql", path)
    for sig in extract_signatures(git("show", f"HEAD:{path}").decode("utf-8"))
}
missing = [
    f"{path}: {schema}.{name}/{arity}"
    for path in reducers
    for schema, name, arity in sorted(
        extract_signatures(git("show", f"HEAD:{path}").decode("utf-8")) - delivered
    )
]
if missing:
    for item in missing:
        print(f"reducer-upgrade-delivery: {item} needs CREATE FUNCTION or CREATE OR REPLACE FUNCTION "
              "with matching arity in a changed forward sql/dbschema/V*.sql migration", file=sys.stderr)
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
  migration="$tmp/sql/dbschema/V999__sample.sql"
  printf '%s\n' 'CREATE FUNCTION sample_fn(p_a int) RETURNS int LANGUAGE sql AS $$ SELECT p_a $$;' >"$reducer"
  git -C "$tmp" add sql
  commit_fixture() {
    git -C "$tmp" -c user.name=Guard -c user.email=guard@example.invalid \
      -c commit.gpgSign=false -c core.hooksPath="$tmp/.git/hooks" commit -qm "$1"
  }
  commit_fixture baseline
  export REDUCER_UPGRADE_BASE
  REDUCER_UPGRADE_BASE="$(git -C "$tmp" rev-parse HEAD)"
  check_delivery "$tmp"

  printf '%s\n' 'CREATE /* probe */ FUNCTION sample_fn(p_a int, p_b int DEFAULT 1) RETURNS int LANGUAGE sql AS $$ SELECT p_a + p_b $$;' >"$reducer"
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

  rm -f "$tmp/sql/dbschema/V001__baseline.sql"
  printf '%s\n' 'CREATE OR REPLACE FUNCTION public.sample_fn(p_a int, p_b int DEFAULT 1) RETURNS int LANGUAGE sql AS $$ SELECT p_a + p_b $$;' >"$migration"
  git -C "$tmp" add -A sql
  commit_fixture 'deliver reducer with matching arity migration'
  check_delivery "$tmp"
  echo "reducer-upgrade-delivery self-test: PASS"
  exit 0
fi

check_delivery "${REDUCER_UPGRADE_DIFF_DIR:-$ROOT}"
