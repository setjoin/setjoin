#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────────────
# check-archive-exclusion.sh — machine-checkable non-executability assertion
# for the archived SQL trees (ARCH-007 baseline collapse).
#
# sql/_archive/ (including auth/) is NON-EXECUTED provenance. Its exclusion
# from the canonical SQL loader paths is asserted here three ways:
#   1. SENTINEL: every *.sql under */sql/_archive/ carries the
#      SETJOIN-ARCHIVE-NONEXECUTED header within its first 5 lines — a
#      per-file, greppable marker (not just README prose).
#   2. LOADER-PATH SCAN: top-level scripts may not reference an `_archive`
#      path in an execution context. Allowlisted: comment lines (except //go:
#      directives, which the compiler acts on), the `-prune` find-exclusion
#      lines (check-reducererr-contract.sh / check-toggle-registry.sh), and
#      this guard + its self-test. The sanctioned revival pattern (re-apply a
#      archived file via a new reviewed V-migration, e.g. V074) references the
#      archive only from sql/dbschema/V*.sql files, which are
#      outside the scanned loader sets by construction.
#   3. INPUT-ENUMERATION CONTRACT: the exact file inputs the loaders execute
#      must still exist where this guard expects them (V001__baseline.sql,
#      provision-roles.sql, _fixtures.sql, a non-empty V[0-9]*__*.sql glob,
#      non-empty *.sql reducer glob). Reject any standalone auth tree that
#      would be silently missed by the unified loaders.
#
# Runtime enforcement lives in the loaders themselves (archive_preflight in
# reload-reducers.sh / load-test-schema.sh, placed BEFORE the first psql call
# / the destructive recreate block). check-archive-exclusion-selftest.sh
# proves both the guard and the preflights FIRE on planted archive inputs.
# ──────────────────────────────────────────────────────────────────────────
source "$(dirname "$0")/../_base.sh"

# Self-test override: guard a synthetic scratch root instead of the real repo.
SCAN_ROOT="${ARCHIVE_GUARD_ROOT:-$ROOT}"

violations=()

# ── 1. Sentinel presence on every archive SQL file ────────────────────────
archive_dir="$SCAN_ROOT/sql/_archive"
if [ ! -d "$archive_dir" ] || [ ! -d "$archive_dir/auth" ]; then
  violations+=("missing sql/_archive or sql/_archive/auth under $SCAN_ROOT")
fi
if [ -e "$SCAN_ROOT/sql/auth" ] && [ -n "$(find "$SCAN_ROOT/sql/auth" ! -type d -print -quit)" ]; then
  violations+=("retired sql/auth tree found under $SCAN_ROOT — use sql/dbschema, sql/reducers and sql/tests")
fi
while IFS= read -r f; do
  if ! head -n 5 "$f" 2>/dev/null | grep -q 'SETJOIN-ARCHIVE-NONEXECUTED'; then
    violations+=("archive SQL file missing SETJOIN-ARCHIVE-NONEXECUTED sentinel: $f")
  fi
done < <(find "$archive_dir" -type f -name '*.sql' 2>/dev/null | LC_ALL=C sort)

# ── 2. Loader-path scan (scripts/*) ────────────────────────────────────────
# A line is a violation when it references a path-like `_archive` token (i.e.
# `_archive` NOT followed by an identifier character — `is_archived` and
# `archived` don't match) AND an execution indicator (psql / `-f ` / go:embed /
# embed.FS) survives the allowlist below.
scan_file() {
  local file="$1" base line lineno content
  base="$(basename "$file")"
  case "$base" in
    check-archive-exclusion.sh | check-archive-exclusion-selftest.sh) return 0 ;;
  esac
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    lineno="${line%%:*}"
    content="${line#*:}"
    case "$content" in
      *-prune*) continue ;; # documented find-exclusion lines
      '#'*) continue ;;     # shell comment
      '//'*)                # Go comment — but //go: directives are CODE
        case "$content" in '//go:'*) ;; *) continue ;; esac
        ;;
    esac
    if printf '%s\n' "$content" | grep -Eq 'psql|-f |go:embed|embed\.FS'; then
      violations+=("loader-path scan: $file:$lineno references an _archive path in an execution context: $content")
    fi
  done < <(grep -nE '_archive([^[:alnum:]_]|$)' "$file" 2>/dev/null || true)
}

for f in "$SCAN_ROOT"/scripts/*; do
  [ -f "$f" ] || continue
  scan_file "$f"
done

# ── 3. Loader input-enumeration contract ───────────────────────────────────
require_input() {
  local desc="$1" path="$2"
  [ -f "$path" ] || violations+=("loader input contract: $desc missing: $path")
}
require_input "baseline (load-test-schema.sh direct -f)" \
  "$SCAN_ROOT/sql/dbschema/V001__baseline.sql"
require_input "provision-roles.sql (load-test-schema.sh pre+post pass)" \
  "$SCAN_ROOT/scripts/provision-roles.sql"
require_input "_fixtures.sql (load-test-schema.sh pgTAP step)" \
  "$SCAN_ROOT/sql/tests/_fixtures.sql"

migs="$(LC_ALL=C ls "$SCAN_ROOT"/sql/dbschema/V[0-9]*__*.sql 2>/dev/null || true)"
[ -n "$migs" ] || violations+=("loader input contract: no V[0-9]*__*.sql migrations under $SCAN_ROOT/sql/dbschema")
compgen -G "$SCAN_ROOT/sql/reducers/*.sql" >/dev/null ||
  violations+=("loader input contract: no *.sql reducers under $SCAN_ROOT/sql/reducers")
compgen -G "$SCAN_ROOT/sql/tests/*.pg" >/dev/null ||
  violations+=("loader input contract: no *.pg suites under $SCAN_ROOT/sql/tests")

# ── Verdict ────────────────────────────────────────────────────────────────
if [ "${#violations[@]}" -gt 0 ]; then
  echo "check-archive-exclusion: ${#violations[@]} violation(s):" >&2
  for v in "${violations[@]}"; do echo "  - $v" >&2; done
  exit 1
fi
echo "check-archive-exclusion: OK — archive sentinels present, no loader executes toward an _archive path, loader input contract intact."
