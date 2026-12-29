#!/usr/bin/env bash
# server-rust-parallel-lane.sh — the server-rust full lane on one Postgres cluster (#550).
#
#   LANE_MODE=parallel (default)  cargo nextest, one cloned database per test, 4-5 tests at once
#   LANE_MODE=serial              the reference lane: plain `cargo test` on one database
#
# Both modes run scripts/guards/check-server-rust.sh unchanged otherwise (family isolation,
# cargo-deny, bench-mark-read and native test evidence), so a missing, ignored
# or skipped case is red in both.
#
# Inputs (the workflow exports them; a dev host sets them by hand):
#   LANE_PG_HOST/LANE_PG_PORT/LANE_PG_USER/PGPASSWORD   superuser of a throwaway cluster
#   LANE_DB_PREFIX    up to 39 ASCII letters, digits, hyphens or underscores, including
#                     `_e2e_` (default gofree_e2e_lane_);
#                     this script drops and recreates ONLY ${prefix}tpl, ${prefix}base,
#                     ${prefix}slot_<N> pool slots, and sweeps ${prefix}<24 hex> clones —
#                     never any other database
#   LANE_APP_PASSWORD    password for setjoin_app (DB_APP_DSN); random when unset
#   LANE_WORKER_PASSWORD password for setjoin_worker (DB_WORKER_DSN); random when unset
#   LANE_JOBS         concurrent tests (default 5)
#   LANE_ARTIFACT_DIR where the log, junit.xml and test lists land
#   LANE_QUICK        1 = manual nextest filter via LANE_NEXTEST_FILTER, never a lane result
#   LANE_LIST          unfiltered nextest list from the archive build
#   LANE_SHARD         K/N, assigned by the hosted matrix
#   LANE_SOURCE_SHA    checkout SHA used to bind hosted evidence to this run and attempt
#   LANE_SHARD_COVERAGE_PROF_DIR fresh directory for isolated sparse test profiles
#   LANE_SKIP_SCHEMA  1 = reuse an existing ${prefix}tpl (dev host iteration)
#   LANE_DB_POOL      1 = pre-create LANE_JOBS reusable slot DBs (${prefix}slot_0..N-1) with
#                     fail-closed fast reset + automatic re-clone on failure/drift (default 1
#                     when LANE_MODE=parallel and LANE_QUICK!=1; 0 disables pool)
#   LANE_LEAK_GUARD   0 = do not make the base database refuse connections during the nextest
#                     phase (default 1: a test that bypasses its clone fails loudly)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

ART="${LANE_ARTIFACT_DIR:-$ROOT/test-results/server-rust-lane}"
mkdir -p "$ART"
ART="$(cd "$ART" && pwd)"
export LANE_ARTIFACT_DIR="$ART"
rm -f "$ART/lane-complete.txt" "$ART/lane.log" "$ART/junit.xml" "$ART/rust-coverage.json" "$ART/lane-evidence.json"
MODE="${LANE_MODE:-parallel}"
case "$MODE" in
  parallel|serial) ;;
  *) echo "invalid LANE_MODE: $MODE" >&2; exit 2 ;;
esac
if [[ "${LANE_QUICK:-}" == 1 ]]; then
  [[ "$MODE" == parallel ]] || { echo "debug filter requires parallel mode" >&2; exit 2; }
  export SERVER_RUST_STAGES=workspace SERVER_RUST_NEXTEST_FILTER="${LANE_NEXTEST_FILTER:?}"
fi
if [[ -n "${LANE_SHARD:-}${LANE_SHARD_COVERAGE_PROF_DIR:-}${SERVER_RUST_NEXTEST_ARCHIVE:-}" ]]; then
  [[ "$MODE" == parallel && "${SERVER_RUST_STAGES:-}" == workspace ]] || { echo "invalid shard stages" >&2; exit 2; }
  : "${LANE_SHARD:?}" "${LANE_LIST:?}" "${LANE_SHARD_COVERAGE_PROF_DIR:?}" "${SERVER_RUST_NEXTEST_ARCHIVE:?}"
  [[ -s "$ART/binaries.json" ]] || { echo "missing binaries.json" >&2; exit 2; }
fi
HOST="${LANE_PG_HOST:-127.0.0.1}"
PORT="${LANE_PG_PORT:?LANE_PG_PORT is required}"
PGU="${LANE_PG_USER:-postgres}"
PREFIX="${LANE_DB_PREFIX:-gofree_e2e_lane_}"
case "$PREFIX" in *_e2e_*) ;; *) echo "LANE_DB_PREFIX must contain _e2e_ (load-test-schema.sh guard)" >&2; exit 2 ;; esac
# The sweep uses the prefix literally in a regex. Reserve 24 of PostgreSQL's
# 63 identifier bytes for clone IDs so names cannot be truncated.
if ! (LC_ALL=C; [[ "$PREFIX" =~ ^[a-zA-Z0-9_-]{1,39}$ ]]); then
  echo "invalid LANE_DB_PREFIX for lane database names" >&2
  exit 2
fi
: "${PGPASSWORD:?PGPASSWORD is required}"
export PGPASSWORD
TPL="${PREFIX}tpl" BASE="${PREFIX}base"
APP_PW="${LANE_APP_PASSWORD:-$(openssl rand -hex 16)}"
WORKER_PW="${LANE_WORKER_PASSWORD:-$(openssl rand -hex 16)}"

stamp() { echo "== lane $(date -u +%FT%TZ) $*"; }
admin() { psql -h "$HOST" -p "$PORT" -U "$PGU" -d postgres -X -q -v ON_ERROR_STOP=1 "$@"; }
dsn() { printf 'postgres://%s:%s@%s:%s/%s' "$1" "$2" "$HOST" "$PORT" "$3"; }
pw_enc() { python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$1"; }
SUPER_PW="$(pw_enc "$PGPASSWORD")"
ENCODED_APP_PW="$(pw_enc "$APP_PW")"
ENCODED_WORKER_PW="$(pw_enc "$WORKER_PW")"

stamp "start mode=$MODE head=$(git rev-parse --short HEAD 2>/dev/null) jobs=${LANE_JOBS:-5}"

# ── schema: load once into the template, clone the base database from it ────────────────
if [[ "${LANE_SKIP_SCHEMA:-}" != 1 ]]; then
  stamp "loading schema into $TPL"
  DB_HOST="$HOST" DB_PORT="$PORT" DB_USER="$PGU" DB_NAME="$TPL" bash scripts/load-test-schema.sh >"$ART/schema.log" 2>&1 || {
    tail -40 "$ART/schema.log"
    echo "✗ lane: schema load failed" >&2
    exit 1
  }
  # Roles are cluster-wide: give setjoin_app and setjoin_worker credentials
  # once (DB_APP_DSN / DB_WORKER_DSN consumers under Wave 1.9 #547 fail-closed boot).
  admin -c "ALTER ROLE setjoin_app LOGIN PASSWORD '$APP_PW'" || exit 1
  admin -c "ALTER ROLE setjoin_worker LOGIN PASSWORD '$WORKER_PW'" || exit 1
  # Keep unrelated IDs distinct across domains in fresh test databases.
  floor="${LANE_SEQUENCE_FLOOR:-100000}"
  if [[ "$floor" -gt 0 ]]; then
    psql -h "$HOST" -p "$PORT" -U "$PGU" -d "$TPL" -X -q -v ON_ERROR_STOP=1 <<SQL || exit 1
DO \$\$
DECLARE r record; n int := 0;
BEGIN
  FOR r IN SELECT schemaname, sequencename, last_value, max_value FROM pg_sequences
           WHERE schemaname = 'public' ORDER BY sequencename LOOP
    n := n + 1;
    IF coalesce(r.last_value, 0) < $floor AND r.max_value > ($floor + n * 1009) * 10 THEN
      PERFORM setval(format('%I.%I', r.schemaname, r.sequencename), $floor + n * 1009);
    END IF;
  END LOOP;
END \$\$;
SQL
  fi
  admin -c "ALTER DATABASE \"$TPL\" WITH ALLOW_CONNECTIONS false" || exit 1
fi
admin -c "DROP DATABASE IF EXISTS \"$BASE\" WITH (FORCE)" -c "CREATE DATABASE \"$BASE\" TEMPLATE \"$TPL\"" || exit 1

BASE_DSN="$(dsn "$PGU" "$SUPER_PW" "$BASE")"
export TEST_DB_DSN="$BASE_DSN" DB_DSN="$BASE_DSN" DB_DIRECT_DSN="$BASE_DSN"
app_connection="$(dsn setjoin_app "$ENCODED_APP_PW" "$BASE")"
worker_connection="$(dsn setjoin_worker "$ENCODED_WORKER_PW" "$BASE")"
LANE_ADMIN_DSN="$(dsn "$PGU" "$SUPER_PW" postgres)"
# Keep every command substitution fallible and the role exports independently visible.
export DB_APP_DSN="$app_connection"
export DB_WORKER_DSN="$worker_connection"
export LANE_ADMIN_DSN
unset app_connection worker_connection
export REQUIRE_DB=1
export LANE_TEMPLATE_DB="$TPL" LANE_BASE_DB="$BASE" LANE_DB_PREFIX="$PREFIX"
export GOFREE_AIRGAP_FIXTURE_ROOT="${GOFREE_AIRGAP_FIXTURE_ROOT:-/dev/shm}"
export LANE_JOBS="${LANE_JOBS:-5}"

# ── prerequisites that must exist, never be skipped ────────────────────────────────
for need in cargo python3 psql docker; do
  command -v "$need" >/dev/null || { echo "✗ lane: $need not on PATH" >&2; exit 1; }
done
if [[ "$MODE" == parallel ]]; then
  cargo nextest --version >/dev/null 2>&1 || { echo "✗ lane: cargo-nextest not installed (scripts/server-rust-lane-tools.sh)" >&2; exit 1; }
  export SERVER_RUST_NEXTEST=1
fi
cargo deny --version >/dev/null 2>&1 || { echo "✗ lane: cargo-deny not installed" >&2; exit 1; }
docker image inspect setjoin-ci-linux-tc:local-amd64 >/dev/null 2>&1 || { echo "✗ lane: image setjoin-ci-linux-tc:local-amd64 missing" >&2; exit 1; }

sweep_lane_dbs() {
  local label="$1" pattern="^${PREFIX}([0-9a-f]{24}|slot_[0-9]+)\$" found db
  local failed=0
  found="$(admin -At -c "SELECT datname FROM pg_database WHERE datname ~ '$pattern'")" || {
    echo "lane: cannot list clone/slot databases ($label)" >&2
    return 1
  }
  if [[ -n "$found" ]]; then
    echo "lane: sweeping $(wc -l <<<"$found" | tr -d ' ') clone/slot database(s) ($label)"
    while read -r db; do
      [[ -n "$db" ]] || continue
      admin -c "DROP DATABASE IF EXISTS \"$db\" WITH (FORCE)" || failed=1
    done <<<"$found"
  fi
  return "$failed"
}

POOL_DIR=""
DAV_DIR=""
cleanup_lane_pool() {
  local failed=0
  if [[ -n "$DAV_DIR" && -d "$DAV_DIR" ]]; then
    rm -rf -- "$DAV_DIR" || failed=1
    DAV_DIR=""
  fi
  if [[ -n "$POOL_DIR" && -d "$POOL_DIR" ]]; then
    rm -rf -- "$POOL_DIR" || failed=1
    POOL_DIR=""
  fi
  sweep_lane_dbs "exit" || failed=1
  return "$failed"
}
# Early exits already failed. Keep the original status if cleanup also fails.
trap 'status=$?; cleanup_lane_pool || exit "$status"' EXIT

# Only the shard with the catalog probe runs nested offline Cargo builds.
# Populate the same job-local registry using the checked-in workspace lock.
if [[ -n "${LANE_SHARD:-}" ]]; then
  plan_dir="$(dirname -- "${SERVER_RUST_NEXTEST_FILTER_FILE:?}")"
  cargo_plan="$(<"$plan_dir/shard-cargo.txt")"
  case "$cargo_plan" in
    catalog-probe)
      stamp "fetching locked inputs for the offline schema catalog probe"
      cargo fetch --locked --manifest-path "$ROOT/server/Cargo.toml" --target x86_64-unknown-linux-gnu
      ;;
    none) ;;
    *)
      echo "invalid shard Cargo prerequisite" >&2
      exit 2
      ;;
  esac
fi

# The hosted lane image has system pip but no DAV clients. In particular the
# relay uses Python -I with an empty environment, so PYTHONPATH has no effect.
# The unsharded precheck and debug filters can select either live client too.
if [[ -n "${GITHUB_RUN_ID:-}" && ",${SERVER_RUST_STAGES:-static,workspace,roots}," == *,workspace,* ]]; then
  if [[ -z "${LANE_SHARD:-}" ]] || grep -Eq 'binary_id\(=setjoind::(caldav|carddav)\)' "${SERVER_RUST_NEXTEST_FILTER_FILE:?}"; then
    stamp "installing pinned DAV test clients"
    DAV_DIR="$(mktemp -d)"
    python3 -m venv --without-pip "$DAV_DIR"
    export SETJOIN_DAV_PYTHON="$DAV_DIR/bin/python"
    python3 -m pip --disable-pip-version-check --python "$SETJOIN_DAV_PYTHON" install \
      --no-cache-dir --only-binary=:all: --require-hashes -r "$ROOT/scripts/ci/dav-clients.txt"
    "$SETJOIN_DAV_PYTHON" -I -B -c 'import aiohttp, caldav, vdirsyncer.storage.dav'
  fi
fi

# Sweep any stale clones or pool slots left over from an interrupted previous run.
sweep_lane_dbs "startup"

# ── reusable N-slot DB reset pool (default ON for parallel non-quick workspace runs) ──
if [[ -z "${LANE_DB_POOL:-}" ]]; then
  if [[ "$MODE" == parallel && "${LANE_QUICK:-}" != 1 && ",${SERVER_RUST_STAGES:-static,workspace,roots}," == *,workspace,* ]]; then
    LANE_DB_POOL=1
  else
    LANE_DB_POOL=0
  fi
fi
if [[ "$LANE_DB_POOL" == 1 && "$MODE" == parallel ]]; then
  POOL_SIZE="$LANE_JOBS"
  POOL_STRATEGY="${LANE_CLONE_STRATEGY:-file_copy}"
  POOL_DIR="$(mktemp -d)"
  LANE_POOL_META="$POOL_DIR/reset.sql"
  stamp "pre-creating $POOL_SIZE pooled slot DBs (${PREFIX}slot_0..$((POOL_SIZE - 1))) from $TPL"
  for ((i = 0; i < POOL_SIZE; i++)); do
    slot_db="${PREFIX}slot_${i}"
    admin -c "DROP DATABASE IF EXISTS \"$slot_db\" WITH (FORCE)" \
      -c "CREATE DATABASE \"$slot_db\" TEMPLATE \"$TPL\" STRATEGY $POOL_STRATEGY" || exit 1
  done
  python3 "$ROOT/scripts/ci/lane-db-pool-meta.py" \
    --dsn "$(dsn "$PGU" "$SUPER_PW" "${PREFIX}slot_0")" \
    --out "$LANE_POOL_META" || exit 1
  export LANE_DB_POOL_DIR="$POOL_DIR"
  export LANE_DB_POOL_SIZE="$POOL_SIZE"
  export LANE_DB_POOL_META="$LANE_POOL_META"
fi

# All modes take the same evidence path. Preserve failures from either the
# command or tee and never issue a passing completion after a partial export.
stamp "check-server-rust.sh"
rc=0
bash scripts/guards/check-server-rust.sh 2>&1 | tee "$ART/lane.log" || rc=$?
stamp "check-server-rust.sh rc=$rc"
if [[ "$rc" -eq 0 && -n "${LANE_SHARD:-}" ]]; then
  python3 "$ROOT/scripts/ci/export-rust-shard-coverage.py" \
    --lane-list "$LANE_LIST" --shard "$LANE_SHARD" \
    --prof-dir "$LANE_SHARD_COVERAGE_PROF_DIR" \
    --binaries "$ART/binaries.json" \
    --extract-root "${SERVER_RUST_NEXTEST_EXTRACT_TO:?}" \
    --clean --output "$ART/rust-coverage.json" 2>&1 | tee -a "$ART/lane.log" || rc=$?
fi

if ! cleanup_lane_pool && [[ "$rc" -eq 0 ]]; then rc=1; fi
trap - EXIT
if [[ "$rc" -eq 0 ]]; then
  if [[ -n "${LANE_SHARD:-}" ]]; then
    python3 scripts/ci/merge-lane-shards.py --record "$LANE_SHARD" --list "$LANE_LIST" --results "$ART" || rc=$?
  elif [[ "${LANE_JOB_TAG:-}" == roots ]]; then
    python3 scripts/ci/merge-lane-shards.py --record roots --results "$ART" || rc=$?
  fi
fi
stamp "end rc=$rc"
echo "rc=$rc" >"$ART/lane-complete.txt"
exit "$rc"
