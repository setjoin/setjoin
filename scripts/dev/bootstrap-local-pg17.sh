#!/usr/bin/env bash
# Configure local Linux / WSL2 PostgreSQL 17 and Rust environment to match CI defaults:
#   - glibc en_US.UTF-8 locale generated (prevents collation test drift)
#   - cluster timezone = UTC (prevents local timezone offset failures)
#   - non-empty SCRAM password on local dev role (satisfies DSN password_present checks)
#
# Usage: bash scripts/dev/bootstrap-local-pg17.sh [--check]
set -euo pipefail

CHECK_ONLY=0
if [ "${1:-}" = "--check" ]; then
  CHECK_ONLY=1
elif [ $# -gt 0 ]; then
  echo "usage: bootstrap-local-pg17.sh [--check]" >&2
  exit 2
fi

PG_PORT="${PG_PORT:-5432}"
PG_ROLE="${PG_ROLE:-postgres}"
PG_PASS="${PG_PASS:-setjoin_local_dev}"
PG_DB="${PG_DB:-setjoin_dev}"

echo "==> checking glibc en_US.UTF-8 locale"
if locale -a 2>/dev/null | grep -qiE '^en_US\.utf-?8$'; then
  echo "  ok: en_US.UTF-8 locale available"
elif [ "$CHECK_ONLY" -eq 1 ]; then
  echo "  MISSING: en_US.UTF-8 locale (run: sudo locale-gen en_US.UTF-8)" >&2
  exit 1
else
  sudo locale-gen en_US.UTF-8
fi

echo "==> checking PostgreSQL 17 cluster on port $PG_PORT"
if ! pg_isready -p "$PG_PORT" >/dev/null 2>&1; then
  if [ "$CHECK_ONLY" -eq 1 ]; then
    echo "  MISSING: PostgreSQL not ready on port $PG_PORT" >&2
    exit 1
  fi
  sudo service postgresql start || true
  pg_isready -p "$PG_PORT"
fi

cluster_collate="$(sudo -u postgres psql -p "$PG_PORT" -X -q -At -c "SELECT datcollate FROM pg_database WHERE datname = 'postgres'" postgres 2>/dev/null || true)"
cluster_tz="$(sudo -u postgres psql -p "$PG_PORT" -X -q -At -c "SHOW TimeZone" postgres 2>/dev/null || true)"
echo "  cluster datcollate=$cluster_collate TimeZone=$cluster_tz"

if [[ "$cluster_collate" != en_US.UTF-8 && "$cluster_collate" != en_US.utf8 ]]; then
  echo "  WARN: cluster datcollate is '$cluster_collate' (expected en_US.UTF-8)." >&2
  echo "        Collation-sensitive tests require a cluster created with:" >&2
  echo "        sudo pg_dropcluster --stop 17 main && sudo pg_createcluster 17 main --locale=en_US.UTF-8 --start" >&2
  [ "$CHECK_ONLY" -eq 0 ] || exit 1
fi

if [ "$cluster_tz" != "UTC" ]; then
  if [ "$CHECK_ONLY" -eq 1 ]; then
    echo "  MISMATCH: TimeZone=$cluster_tz (expected UTC)" >&2
    exit 1
  fi
  sudo -u postgres psql -p "$PG_PORT" -X -q -v ON_ERROR_STOP=1 \
    -c "ALTER SYSTEM SET timezone = 'UTC';" \
    -c "SELECT pg_reload_conf();" postgres
  echo "  set PostgreSQL TimeZone = UTC"
fi

if [ "$CHECK_ONLY" -eq 0 ]; then
  sudo -u postgres psql -p "$PG_PORT" -X -q -v ON_ERROR_STOP=1 \
    -v role="$PG_ROLE" -v pass="$PG_PASS" postgres <<'SQL'
SELECT format('ALTER USER %I WITH PASSWORD %L', :'role', :'pass')\gexec
SQL
  db_exists="$(
    sudo -u postgres psql -p "$PG_PORT" -X -q -At -v ON_ERROR_STOP=1 -v db="$PG_DB" postgres <<'SQL'
SELECT 1 FROM pg_database WHERE datname = :'db';
SQL
  )"
  if [ "$db_exists" != "1" ]; then
    sudo -u postgres createdb -p "$PG_PORT" --locale=en_US.UTF-8 -T template0 "$PG_DB"
  fi
fi

if command -v cargo >/dev/null 2>&1; then
  echo "==> checking local Rust CI tools"
  if ! deny_version="$(cargo deny --version 2>/dev/null)" || [[ "$deny_version" != "cargo-deny 0.19.0" ]]; then
    echo "  WARN: cargo-deny 0.19.0 required for CI parity. Run: cargo install --locked cargo-deny --version 0.19.0" >&2
  fi
  if ! cargo llvm-cov --version >/dev/null 2>&1; then
    echo "  WARN: cargo-llvm-cov unavailable. Run: cargo install --locked cargo-llvm-cov" >&2
  fi
fi

cat <<INNER_EOF

==> Recommended shell exports (WSL2 / Linux ext4 checkout):
export CARGO_BUILD_JOBS="\${CARGO_BUILD_JOBS:-6}"
export PGPASSWORD="$PG_PASS"
export DB_DSN="postgres://${PG_ROLE}:${PG_PASS}@127.0.0.1:${PG_PORT}/${PG_DB}?sslmode=disable"
export TEST_DB_DSN="\$DB_DSN"

==> WSL2 Windows host reminders:
  - Keep repo on WSL2 ext4 (not /mnt/c); run \`wsl --manage <distro> --set-sparse true\` on Windows.
  - Use \`bash scripts/dev/clone-test-db.sh create <db> [template]\` for <1s PG17 test clones instead of repeated schema reloads.
  - Clean \`server/target/\` (and any temporary worktree target dirs) after task completion to prevent VHDX bloat.
INNER_EOF
