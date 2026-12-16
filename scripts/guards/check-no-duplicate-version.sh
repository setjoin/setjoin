#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
# check-no-duplicate-version.sh — migration version-suffix dedup guard.
#
# The schema corpus is "Flyway-compatible" (sql/AGENTS.md): two
# migration files sharing a `V<NNN>` version prefix are a HARD `flyway validate`
# error, and under the test loader (scripts/load-test-schema.sh) their apply
# order is decided by `LC_ALL=C sort` — which we pin precisely so a same-version
# pair never depends on filesystem/collation luck. The pre-collapse duplicate
# pairs belong to sql/_archive/ only. No live migration has an exception.
#
# Greppy + fast, in the genre of scripts/guards/check-account-scope.sh /
# check-identity-predicate.sh.
#
# Usage: scripts/guards/check-no-duplicate-version.sh   (exit 0 = clean, 1 = a new dup).
# Wired into scripts/test.sh; self-tested by scripts/guards/check-no-duplicate-version-selftest.sh.
# MIGRATION_DIRS may be overridden (space-separated absolute dirs) by the self-test.
# ──────────────────────────────────────────────────────────────────────────
source "$(dirname "$0")/../_base.sh"

MIGRATION_DIRS="${MIGRATION_DIRS:-$ROOT/sql/dbschema}"

echo "==> migration version-suffix dedup guard (no new duplicate V<NNN>)"

fail=0
for dir in $MIGRATION_DIRS; do
  [ -d "$dir" ] || { echo "Missing migration directory: $dir" >&2; exit 1; }
  # Enumerate the version prefix of every V<NNN>__*.sql file, find any that
  # names two or more files.
  dups="$(
    # Controlled migration filenames are intentionally parsed as a sorted listing.
    # shellcheck disable=SC2010
    ls "$dir" 2>/dev/null \
      | grep -E '^V[0-9]+__.*\.sql$' \
      | sed -E 's/^(V[0-9]+)__.*/\1/' \
      | LC_ALL=C sort \
      | uniq -d
  )"
  for v in $dups; do
    fail=1
    echo ""
    echo "  DUPLICATE migration version: $v names >1 file in"
    echo "    $dir"
    # shellcheck disable=SC2010
    ls "$dir" | grep -E "^${v}__.*\.sql$" | sed 's/^/      /'
    echo "  → two files at the same version are a flyway-validate error and make"
    echo "    the loader's apply order ambiguous. Rename one to the next free"
    echo "    version in sql/dbschema."
  done
done

if [ "$fail" -ne 0 ]; then
  echo ""
  echo "==> dedup guard FAILED — a new duplicate migration version was introduced."
  exit 1
fi

echo "    no duplicate migration versions."
