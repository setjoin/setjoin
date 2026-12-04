#!/usr/bin/env bash
# Fast disposable PostgreSQL 17 database clone helper using CREATE DATABASE ... TEMPLATE.
# Avoids repeated initdb + scripts/load-test-schema.sh cycles across multi-ticket runs.
#
# Usage:
#   bash scripts/dev/clone-test-db.sh create <db_name> [template_db]
#   bash scripts/dev/clone-test-db.sh drop <db_name>
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  clone-test-db.sh create <db_name> [template_db]   Clone template_db (default: mailserver_test) into db_name
  clone-test-db.sh drop <db_name>                   Force-drop db_name

Environment overrides:
  PG_HOST (127.0.0.1), PG_PORT (5432), PG_USER (postgres), PG_PASS (setjoin_local_dev)
EOF
}

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage
  exit 0
fi

if [ $# -lt 2 ]; then
  usage >&2
  exit 2
fi

cmd="$1"
db_name="$2"
template_db="${3:-mailserver_test}"

validate_ident() {
  if [[ ! "$1" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then
    echo "invalid PostgreSQL identifier: $1" >&2
    exit 2
  fi
}

validate_ident "$db_name"
validate_ident "$template_db"

PG_HOST="${PG_HOST:-127.0.0.1}"
PG_PORT="${PG_PORT:-5432}"
PG_USER="${PG_USER:-postgres}"
PG_PASS="${PG_PASS:-setjoin_local_dev}"
PG_ADMIN="postgres://${PG_USER}:${PG_PASS}@${PG_HOST}:${PG_PORT}"

if ! pg_isready -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -q; then
  echo "PostgreSQL is not ready on ${PG_HOST}:${PG_PORT}; start it with: sudo -n service postgresql start" >&2
  exit 1
fi

case "$cmd" in
  create)
    # Run DROP and CREATE in separate invocations (PG forbids DROP/CREATE DATABASE inside a txn block).
    psql -w "$PG_ADMIN/postgres?sslmode=disable" -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"$db_name\" WITH (FORCE);" >/dev/null
    psql -w "$PG_ADMIN/postgres?sslmode=disable" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"$db_name\" TEMPLATE \"$template_db\";" >/dev/null
    # Clear any stale key-specific encrypted connector row inherited from template runs if present.
    psql -w "$PG_ADMIN/$db_name?sslmode=disable" -v ON_ERROR_STOP=1 -c "DO \$\$ BEGIN IF to_regclass('public.system_config') IS NOT NULL THEN DELETE FROM system_config WHERE key = 'ad_sync_password_enc'; END IF; END \$\$;" >/dev/null
    cat <<EOF
export REQUIRE_DB=1
export TEST_DB_DSN="${PG_ADMIN}/${db_name}?sslmode=disable"
export DB_DIRECT_DSN="\$TEST_DB_DSN"
export DB_APP_DSN="postgres://setjoin_app:${PG_PASS}@${PG_HOST}:${PG_PORT}/${db_name}?sslmode=disable"
export DB_WORKER_DSN="postgres://setjoin_worker:${PG_PASS}@${PG_HOST}:${PG_PORT}/${db_name}?sslmode=disable"
EOF
    ;;
  drop)
    psql -w "$PG_ADMIN/postgres?sslmode=disable" -v ON_ERROR_STOP=0 -c "DROP DATABASE IF EXISTS \"$db_name\" WITH (FORCE);" >/dev/null
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac
