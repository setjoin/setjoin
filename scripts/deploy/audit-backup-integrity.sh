#!/usr/bin/env bash
source "$(dirname "$0")/../_base.sh"

# U2.5 fail-closed evidence gate. The ordinary workspace suite proves broad
# compatibility; this gate additionally executes the Rust backup/restore
# integrity unit and process-oracle suites under REQUIRE_DB=1 (a missing or
# skipped DB oracle is not accepted as green).
export DB_DSN="${DB_DSN:-postgres://mail@127.0.0.1:5432/mailserver_test?sslmode=disable}"
export TEST_DB_DSN="${TEST_DB_DSN:-$DB_DSN}"
export REQUIRE_DB=1

(
  cd "${ROOT:?}/server" || exit 1
  cargo test --locked -p setjoin-backup --lib
  cargo test --locked -p setjoin-mailctl --test suite_serial_mailctl -- backup
  cargo test --locked -p setjoin-mailctl --test direct_db
)
echo "backup-integrity: PASS (setjoin-backup --lib + setjoin-mailctl suite_serial_mailctl::backup + direct_db)"
