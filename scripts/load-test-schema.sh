#!/usr/bin/env bash
# Build the combined PostgreSQL schema in a disposable test database.
# Provision cluster roles, bootstrap V001 with its canonical dependencies,
# apply the forward catalog, replay reducers, load test helpers, then grant.
#
# Usage:
#   bash scripts/load-test-schema.sh
#   DB_NAME=mailserver_determinism_a bash scripts/load-test-schema.sh
#   bash scripts/load-test-schema.sh --preflight-only   # no DB contact
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DB_HOST="${DB_HOST:-${PGHOST:-127.0.0.1}}"
DB_PORT="${DB_PORT:-${PGPORT:-5432}}"
DB_USER="${DB_USER:-mail}"
DB_NAME="${DB_NAME:-mailserver_test}"

# Destructive-target guard (default ON): refuse a DB_NAME outside the known
# disposable test-database universe — the pgTAP/boundary lane (mailserver_test),
# the determinism double-build (mailserver_determinism_*), the e2e-marker
# family (mailserver_e2e*, *_e2e, *_e2e_* — the same markers
# check-e2e-seed-drift.sh honors) and the post-upgrade smoke's own throwaway.
# ARCH_R2_TEST_MODE=1 opts out for the R2 surrogate.
if [ "${ARCH_R2_TEST_MODE:-0}" != "1" ]; then
  case "$DB_NAME" in
    mailserver_test | mailserver_determinism_* | mailserver_e2e | mailserver_e2e_* | *_e2e | *_e2e_* | setjoin_post_upgrade_smoke) ;;
    *)
      echo "REFUSING: DB_NAME='$DB_NAME' is not a disposable test database (mailserver_test, mailserver_determinism_*, mailserver_e2e*, *_e2e, *_e2e_*, setjoin_post_upgrade_smoke; set ARCH_R2_TEST_MODE=1 to override)" >&2
      exit 2
      ;;
  esac
fi

# No inputs are selected from another checkout. In particular, V001's
# script-relative reducer dependencies and the final replay must agree.
export REDUCERS_ROOT="$ROOT"
schema_preflight() {
  local LC_ALL=C f base version idx sql="$ROOT/sql"
  local -a catalog=()
  for f in "$sql" "$sql/dbschema" "$sql/tests"; do
    if [[ ! -d "$f" || -L "$f" ]]; then
      echo "Missing or linked SQL directory: $f" >&2
      return 1
    fi
  done
  for f in "$ROOT/scripts/provision-roles.sql" "$sql/tests/_fixtures.sql" "$sql/dbschema/V001__baseline.sql"; do
    if [[ ! -f "$f" || -L "$f" ]]; then
      echo "Expected an ordinary bootstrap input: $f" >&2
      return 1
    fi
  done
  bash "$ROOT/scripts/reload-reducers.sh" --preflight-only || return 1
  REDUCER_MANIFEST_FILES=("$sql/reducers/"*.sql)
  for f in "$sql/dbschema/"V*.sql; do
    base="${f##*/}"
    if [[ ! -f "$f" || -L "$f" || ! "$base" =~ ^V([0-9]{3,9})__[a-zA-Z0-9_]+\.sql$ ]]; then
      echo "Invalid migration path: $f" >&2
      return 1
    fi
    version=$((10#${BASH_REMATCH[1]}))
    if ((version == 0)) || [[ -n "${catalog[version]:-}" ]]; then
      echo "Duplicate or invalid migration: $base" >&2
      return 1
    fi
    catalog[version]="$f"
  done
  MIGRATIONS=()
  for ((idx = 1; idx <= ${#catalog[@]}; idx++)); do
    if [[ -z "${catalog[idx]:-}" ]]; then
      echo "Missing migration version $idx" >&2
      return 1
    fi
    MIGRATIONS+=("${catalog[idx]}")
  done
  # Check every literal script-relative include before recreating a database.
  local line dependency
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" =~ ^[[:space:]]*\\ ]]; then
      if [[ "$line" == '\.' || "$line" =~ ^\\(un)?restrict[[:space:]][A-Za-z0-9]+$ ]]; then
        continue
      fi
      if [[ ! "$line" =~ ^\\ir[[:space:]]\.\./reducers/([a-zA-Z0-9_]+\.sql)$ ]]; then
        echo "Unexpected V001 metacommand: $line" >&2
        return 1
      fi
      dependency="$sql/reducers/${BASH_REMATCH[1]}"
      if [[ ! -f "$dependency" || -L "$dependency" ]]; then
        echo "Missing or linked V001 dependency: $dependency" >&2
        return 1
      fi
    fi
  done < "$sql/dbschema/V001__baseline.sql"
}

schema_preflight || exit 1
if [[ "${1:-}" == --preflight-only ]]; then
  echo "==> Schema inputs checked (no database contact made)."
  exit 0
fi

source "$ROOT/scripts/ci/architecture-r2-test-db.sh"
architecture_r2_validate_test_db || exit $?

export PGCONNECT_TIMEOUT="${PGCONNECT_TIMEOUT:-15}"
PG_NO_PROMPT=""
[ "${PG_ALLOW_PROMPT:-0}" = "1" ] || PG_NO_PROMPT="-w"
PG_OPTS="-h $DB_HOST -p $DB_PORT -U $DB_USER${PG_NO_PROMPT:+ $PG_NO_PROMPT}"
PG="psql -X $PG_OPTS -d $DB_NAME -v ON_ERROR_STOP=1 -q"

fail=0

# Provision cluster roles before V001, test the installer's immediate grants
# before reducer replay, then grant access to the complete set after fixtures.
provision_roles() {
  local prov_log prov_ok attempt
  prov_log="$(mktemp)"
  prov_ok=0
  for attempt in 1 2 3 4 5 6; do
    if (cd "$ROOT/scripts" && $PG --single-transaction -f provision-roles.sql) >"$prov_log" 2>&1; then
      prov_ok=1
      break
    fi
    # jittered backoff: 120ms*attempt + 0–250ms random (seed varies per pid+attempt).
    sleep "$(awk "BEGIN{srand($$*7+$attempt); print 0.12*$attempt + rand()*0.25}")"
  done
  if [ "$prov_ok" -eq 1 ]; then
    [ "$attempt" -gt 1 ] && echo "    OK (after $attempt attempts — lost a cluster-global role race, idempotent retry won)" || echo "    OK"
  else
    echo "    FAIL (provision-roles.sql did not load clean after 6 attempts):"
    sed 's/^/      /' "$prov_log"
    fail=1
  fi
  rm -f "$prov_log"
}

echo "==> Recreating database: $DB_NAME"
# L2-C9 r2-2: values AND identifiers pass as quoted psql variables
# (:"db_name" / :'db_name') — the repository rule forbids concatenating input
# into SQL, and the shell-side name guard (where a lane wires one) is defense
# in depth, not the rule's satisfaction.
if ! psql -X $PG_OPTS -d postgres -v ON_ERROR_STOP=1 -v db_name="$DB_NAME" -v db_user="$DB_USER" <<'SQL' >/dev/null; then
DROP DATABASE IF EXISTS :"db_name" WITH (FORCE);
CREATE DATABASE :"db_name" OWNER :"db_user" TEMPLATE template0;
SQL
  echo "    FAIL (postgres connection/recreate failed; verify DB_USER=$DB_USER and PGPASSWORD — pass PG_ALLOW_PROMPT=1 for interactive auth)" >&2
  exit 1
fi
# L2-C9 WP-2 disposable marker: the e2e DB-target guard
# (scripts/ci/e2e-test-db-guard.sh) refuses to reuse an existing database that
# lacks this comment, so stamp it on every fresh create. Comment metadata
# only — equally harmless for the pgTAP lane (mailserver_test is disposable).
$PG -v db_name="$DB_NAME" <<'SQL' >/dev/null || {
COMMENT ON DATABASE :"db_name" IS 'setjoin-disposable-test-db';
SQL
  echo "    FAIL (disposable-marker stamp)"
  fail=1
}
$PG -c "CREATE EXTENSION IF NOT EXISTS pgtap;" >/dev/null 2>&1 || echo "    (pgtap extension unavailable — pgTAP tests will not run)"

echo "==> 0/4 native-RLS roles (pre-pass — forward migrations reference setjoin_app)"
provision_roles

echo "==> 1/4 V001 baseline and forward migrations"
if ((fail)); then exit 1; fi
for mig in "${MIGRATIONS[@]}"; do
  base="${mig##*/}"
  if ! $PG --single-transaction -f "$mig"; then
    echo "    FAIL ($base — schema must load cleanly)" >&2
    exit 1
  fi
  echo "    OK $base"
done

# The real installer grants privileges before transferring ownership. A
# full reload here would mask missing functions referenced by those grants.
echo "    Verifying installer grants before reducer replay"
provision_roles
if ((fail)); then exit 1; fi

echo "==> 2/4 reducers (fixed-point load — resolves forward refs internally)"
# reload-reducers.sh loads every reducer to a FIXED POINT in one call: a file
# that fails is retried next iteration (a forward reference resolves once its
# target has loaded); the loop stops when an iteration adds zero new
# successes. Its own first iteration is the old "pass 1" (forward refs
# legitimately error, non-fatal); its own converged iteration is the old
# "pass 2" (the gate — a survivor at fixed point is a real SQL error or a
# real dependency cycle, and IS fatal). One call replaces the old two-pass
# wrapper. (See sql/AGENTS.md; do not reintroduce a manual
# multi-pass wrapper here — the fixed point already IS the multi-pass.)
reducer_log="$(mktemp)"
if DB_NAME="$DB_NAME" DB_HOST="$DB_HOST" DB_PORT="$DB_PORT" DB_USER="$DB_USER" \
  bash "$ROOT/scripts/reload-reducers.sh" >"$reducer_log" 2>&1; then
  echo "    OK (reducers loaded to a fixed point)"
else
  echo "    FAIL (reducers did not all load clean at fixed point):"
  sed 's/^/      /' "$reducer_log"
  fail=1
fi
rm -f "$reducer_log"

echo "==> 3/4 pgTAP fixture helpers (mk_account / mk_shared_mailbox — test DB only)"
(cd "$ROOT/sql/tests" && $PG -f _fixtures.sql) &&
  echo "    OK" || {
  echo "    FAIL (_fixtures.sql must load clean)"
  fail=1
}

# ── Native-RLS role/ownership provisioning (W1, fork 7) ────────────────────
# Roles are CLUSTER-GLOBAL, not per-DB schema, so they live in a dedicated
# idempotent script (NOT a V-migration). Runs AFTER fixtures so GRANT ON ALL
# TABLES sees every table the load created, and BEFORE the verdict. INERT: it
# creates roles + GRANTs runtime privileges; it does NOT enable/force RLS or
# change any table's owner (RLS stays a no-op until the W6 flip). Idempotent —
# CREATE ROLE is IF-NOT-EXISTS guarded so a determinism double-build (DB_A then
# DB_B in the same cluster) re-runs cleanly: the roles already exist on the 2nd
# build and only the per-DB GRANTs re-apply.
echo "==> 4/4 native-RLS role provisioning (scripts/provision-roles.sql — cluster-global, idempotent)"
# provision-roles.sql touches CLUSTER-GLOBAL roles (pg_authid). Parallel builds —
# each loading its OWN database but sharing one cluster (a determinism double-build,
# a CI matrix) — race on them: the IF-NOT-EXISTS create is a TOCTOU and concurrent
# ALTER ROLE throws `tuple concurrently updated` (~3/12 full builds, ~23/30 raw,
# before this). A Postgres advisory lock can't help (per-database; the race is
# cross-database), and macOS lacks flock — so RETRY: the script is idempotent, so
# re-running after a lost race converges. Jittered backoff de-syncs colliding
# builds. A PERSISTENT error (real SQL fault) still fails loud after the attempts.
provision_roles

echo "==> Verifying required objects"
$PG -tA <<'SQL'
SELECT '    ' || rpad(name, 26) || ' : ' || CASE WHEN ok THEN 'present' ELSE 'MISSING' END
FROM (VALUES
  ('dlp_check',            (SELECT count(*) > 0 FROM pg_proc WHERE proname='dlp_check')),
  ('get_system_config',    (SELECT count(*) > 0 FROM pg_proc WHERE proname='get_system_config')),
  ('set_system_config',    (SELECT count(*) > 0 FROM pg_proc WHERE proname='set_system_config')),
  ('saml_sp_registrations',(to_regclass('public.saml_sp_registrations') IS NOT NULL)),
  ('device_registry',      (to_regclass('public.device_registry') IS NOT NULL)),
  ('device_policy',        (to_regclass('public.device_policy') IS NOT NULL)),
  ('device_events',        (to_regclass('public.device_events') IS NOT NULL)),
  ('message_recalls',      (to_regclass('public.message_recalls') IS NOT NULL))
) AS t(name, ok);
SQL

# ── Loaded-reducer manifest assertion (expected-set ⊆ actual) ──────────────
# The SOUND backstop (vs a count-floor, which a partial load above the floor
# would pass green): the EXPECTED set is every function the reducers/*.sql files
# DECLARE (`CREATE [OR REPLACE] FUNCTION <name>`); ACTUAL is pg_proc after load.
# Any expected function missing from pg_proc means a reducer was silently dropped
# — fail loudly and NAME the missing functions. This catches a partial drop even
# if the exit-code propagation from reload-reducers.sh is ever defeated (defense
# in depth — the canary adjust_folder_counters lives in this set automatically).
echo "==> Verifying loaded reducer manifest (expected-set ⊆ actual)"
EXPECTED_FUNCS="$(grep -rhoE '^[[:space:]]*CREATE( OR REPLACE)? FUNCTION "?(public\.)?"?[a-zA-Z_][a-zA-Z0-9_]*"?' \
  "${REDUCER_MANIFEST_FILES[@]}" |
  sed -E 's/^[[:space:]]*CREATE( OR REPLACE)? FUNCTION //; s/"//g; s/^public\.//' | LC_ALL=C sort -u)"
EXPECTED_COUNT="$(printf '%s\n' "$EXPECTED_FUNCS" | grep -c . || true)"
if [[ "$EXPECTED_COUNT" -eq 0 ]]; then
  echo "    reducer manifest: extracted 0 expected functions — failing loudly." >&2
  exit 1
fi
# ACTUAL = every proc name in the public schema after load. The set-difference is
# done in shell (comm) — no temp table (psql autocommit would ON COMMIT DROP it
# between statements). expected-set ⊆ actual ⟺ MISSING is empty.
ACTUAL_FUNCS="$($PG -tA -c "SELECT DISTINCT proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public';")"
# LC_ALL=C on BOTH sorts AND comm: sort(1) and comm(1) must agree on collation
# or comm emits false "missing" lines (seen on Ubuntu 26 en_US.UTF-8, where the
# locale-collated sort order of underscore names differs from comm's line
# comparison — 5 loaded reducers were reported MISSING). Byte order is the only
# ordering both tools agree on everywhere (macOS + Linux + CI).
MISSING_FUNCS="$(LC_ALL=C comm -23 \
  <(printf '%s\n' "$EXPECTED_FUNCS" | grep . | LC_ALL=C sort -u) \
  <(printf '%s\n' "$ACTUAL_FUNCS" | grep . | LC_ALL=C sort -u))"
MISSING_COUNT="$(printf '%s\n' "$MISSING_FUNCS" | grep -c .)"
LOADED_COUNT=$((EXPECTED_COUNT - MISSING_COUNT))
if [ -n "$MISSING_FUNCS" ]; then
  echo "    reducer manifest: $LOADED_COUNT / $EXPECTED_COUNT expected functions present — MISSING:" >&2
  printf '%s\n' "$MISSING_FUNCS" | sed 's/^/      - /' >&2
  echo "    → one or more reducers were silently dropped during load (see pass logs)." >&2
  fail=1
else
  echo "    reducer manifest: all $EXPECTED_COUNT expected functions present."
fi

if [ "$fail" -eq 0 ]; then
  echo "==> Schema loaded clean. Run pgTAP with:"
  echo "    pg_prove $PG_OPTS -d $DB_NAME sql/tests/*.pg"
else
  echo "==> One or more migrations failed to load (see FAIL lines above)."
  exit 1
fi
