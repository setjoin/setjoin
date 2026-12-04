#!/usr/bin/env bash
# guard-requires: db
# Deterministic SQL guard for unindexed foreign keys (ratcheted) and
# DEFAULT-partition leakage (#715).
#
# Delegates to scripts/guards/check-sql-fk-partition-hygiene.py (stdlib-only Python + psql).
set -euo pipefail

# shellcheck disable=SC1091
source "$(dirname "$0")/../_base.sh"

PY_SCRIPT="$ROOT/scripts/guards/check-sql-fk-partition-hygiene.py"

if ! command -v psql >/dev/null 2>&1; then
  echo "✗ check-sql-fk-partition-hygiene: psql is required" >&2
  exit 1
fi

DSN="${TEST_DB_DSN:-${DB_DSN:-}}"
if [[ -n "$DSN" ]]; then
  exec python3 "$PY_SCRIPT" --dsn "$DSN" "$@"
fi

if [[ -n "${PGPASSWORD:-}" || -n "${PGPASSFILE:-}" || -n "${DB_NAME:-}" ]]; then
  exec python3 "$PY_SCRIPT" \
    --host "${DB_HOST:-127.0.0.1}" \
    --port "${DB_PORT:-5432}" \
    --user "${DB_USER:-postgres}" \
    --dbname "${DB_NAME:-mailserver_test}" \
    "$@"
fi

echo "✗ check-sql-fk-partition-hygiene: TEST_DB_DSN or DB_DSN is required" >&2
exit 1
