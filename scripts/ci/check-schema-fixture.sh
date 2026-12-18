#!/usr/bin/env bash
# Verify forward application with a separate build of the V001/V002/V003 catalog.
set -euo pipefail
export LC_ALL=C

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

stage_fixture() {
  local source="$1"
  local schema="$source/sql/dbschema"
  local fixtures="$source/server/crates/schema/tests/fixtures"
  local migration
  local -a names=(V002__fixture_patch.sql V003__fixture_patch.sql)
  for migration in "$schema/V001__baseline.sql" "$fixtures"/"${names[0]}" "$fixtures"/"${names[1]}"; do
    if [[ ! -f "$migration" || ! -s "$migration" || -L "$migration" ]]; then
      printf 'schema fixture: missing or irregular SQL input: %s\n' "$migration" >&2
      return 1
    fi
  done
  # Product migrations belong to the ordinary lane. Retain only the real
  # baseline and add the reviewed fixture DDL inside this fresh snapshot.
  for migration in "$schema"/V[0-9]*__*.sql; do
    if [[ "${migration##*/}" != V001__baseline.sql ]]; then
      rm -- "$migration" || return 1
    fi
  done
  for migration in "${names[@]}"; do
    cp -- "$fixtures/$migration" "$schema/$migration" || return 1
  done
}

if [[ "$#" -gt 1 || "$#" == 1 && "$1" != --self-test ]]; then
  echo 'usage: check-schema-fixture.sh [--self-test]' >&2
  exit 2
fi

scratch="$(mktemp -d "${TMPDIR:-/tmp}/setjoin-schema-fixture.XXXXXXXXXX")"
database=""
owned_database=0

admin() {
  psql -Xw -h 127.0.0.1 -p "$LANE_PG_PORT" -U postgres -d postgres -v ON_ERROR_STOP=1 "$@"
}

cleanup() {
  local status="$?"
  if [[ "$owned_database" == 1 ]]; then
    admin -q -c "DROP DATABASE IF EXISTS \"$database\" WITH (FORCE)" || status=1
  fi
  rm -rf -- "$scratch" || status=1
  exit "$status"
}
trap cleanup EXIT

if [[ "$#" == 1 ]]; then
  schema="$scratch/sql/dbschema"
  fixtures="$scratch/server/crates/schema/tests/fixtures"
  mkdir -p "$schema" "$fixtures"
  echo baseline >"$schema/V001__baseline.sql"
  echo product >"$schema/V002__product.sql"
  echo first >"$fixtures/V002__fixture_patch.sql"
  if stage_fixture "$scratch" >"$scratch/diagnostic" 2>&1; then
    echo 'schema fixture self-test: accepted missing V003 input' >&2
    exit 1
  fi
  grep -Fq 'V003__fixture_patch.sql' "$scratch/diagnostic"
  test -f "$schema/V002__product.sql"
  echo second >"$fixtures/V003__fixture_patch.sql"
  stage_fixture "$scratch"
  [[ ! -e "$schema/V002__product.sql" ]]
  grep -Fxq baseline "$schema/V001__baseline.sql"
  cmp "$fixtures/V002__fixture_patch.sql" "$schema/V002__fixture_patch.sql"
  cmp "$fixtures/V003__fixture_patch.sql" "$schema/V003__fixture_patch.sql"
  # Neither a cwd-relative include nor a hidden or linked dependency may
  # reach the destructive loader. Use a synthetic tree without a database.
  mkdir -p "$scratch/scripts" "$scratch/sql/reducers" "$scratch/sql/tests"
  cp "$ROOT"/scripts/{load-test-schema.sh,reload-reducers.sh,provision-roles.sql} "$scratch/scripts/"
  : >"$scratch/sql/tests/_fixtures.sql"
  : >"$scratch/sql/reducers/probe.sql"
  printf '%s\n' '\ir ../reducers/probe.sql' >"$schema/V001__baseline.sql"
  DB_NAME=mailserver_test bash "$scratch/scripts/load-test-schema.sh" --preflight-only
  ln -s probe.sql "$scratch/sql/reducers/.linked.sql"
  for directive in '\i probe.sql' '  \ir ../shadow.sql' '\ir ../reducers/.linked.sql' '\ir ../reducers/missing.sql'; do
    printf '%s\n' "$directive" >"$schema/V001__baseline.sql"
    if DB_NAME=mailserver_test bash "$scratch/scripts/load-test-schema.sh" --preflight-only >"$scratch/diagnostic" 2>&1; then
      echo "schema fixture: accepted unsafe include $directive" >&2
      exit 1
    fi
    grep -Eq '(Unexpected V001 metacommand|Missing or linked V001 dependency)' "$scratch/diagnostic"
  done
  echo 'schema fixture staging self-test: PASS'
  exit 0
fi

: "${LANE_PG_PORT:?set the port of the disposable Setjoin lane cluster}"
: "${PGPASSWORD:?set the disposable Setjoin lane cluster password}"
: "${CARGO_TARGET_DIR:?set the absolute lane target directory}"
[[ "$CARGO_TARGET_DIR" == /* ]]

source="$scratch/source"
mkdir -p "$source"
commit="$(git -C "$ROOT" rev-parse --verify HEAD)"
git -C "$ROOT" archive --format=tar "$commit" | tar -xf - -C "$source"
stage_fixture "$source"
printf 'schema fixture source=%s\n' "$commit"
sha256sum "$source"/sql/dbschema/V00{1,2,3}__*.sql

# Keep fixture executables and build fingerprints separate from the normal
# lane while reusing its target cache and locked dependency registry.
export CARGO_TARGET_DIR="$CARGO_TARGET_DIR/schema-fixture"
mkdir -p "$CARGO_TARGET_DIR"
exec 9>"$CARGO_TARGET_DIR/fixture.lock"
flock 9
(
  cd "$source/server"
  cargo build --locked -p setjoin-mailctl --bin mailctl
)

suffix="${scratch##*.}"
database="setjoin_e2e_schema_${suffix,,}_test"
[[ "$database" =~ ^setjoin_e2e_schema_[a-z0-9]{10}_test$ ]]
existing="$(admin -Atc "SELECT 1 FROM pg_database WHERE datname = '$database'")"
if [[ -n "$existing" ]]; then
  echo "schema fixture: database already exists: $database" >&2
  exit 1
fi
owned_database=1
unset MIGRATIONS_ROOT REDUCERS_ROOT
DB_HOST=127.0.0.1 DB_PORT="$LANE_PG_PORT" DB_USER=postgres DB_NAME="$database" \
  bash "$source/scripts/load-test-schema.sh" >"$scratch/schema.log" 2>&1 || {
  tail -40 "$scratch/schema.log" >&2
  exit 1
}

password="$(printf '%s' "$PGPASSWORD" | python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.stdin.read(), safe=""))')"
export TEST_DB_DSN="postgres://postgres:$password@127.0.0.1:$LANE_PG_PORT/$database"
export REQUIRE_DB=1
(
  cd "$source"
  python3 server/bins/mailctl/tests/direct_db.py schema-fixture "$CARGO_TARGET_DIR/debug/mailctl"
  cd server
  cargo test --locked -p setjoin-pg --features operator --test suite_misc \
    rls_preflight::live_db_rls_preflight_repair_carveouts_and_owner_safe_pass \
    -- --exact --test-threads=1 --nocapture 2>&1 | tee "$scratch/owner.log"
)
grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored;' "$scratch/owner.log"
grep -Fq 'PASS owner signed V001-V003 fixture' "$scratch/owner.log"
echo 'schema fixture lane: PASS'
