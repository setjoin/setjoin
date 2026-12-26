# A03 backend verification

Run from the root of the candidate checkout on the isolated PostgreSQL 17 host.
Follow [execution and cleanup](../docs/guides/TASK_EXECUTION_AND_CLEANUP.md).
Use an exclusive Setjoin test cluster with the existing test credentials, required
native device fixtures and synthetic storage. Role provisioning affects the cluster.
Do not point these scripts at an installation or a shared database. Record the
source SHA and dirty input hashes with the results. The reducer delivery guard
compares commits and needs the complete candidate in HEAD.

## Clean installation and focused tests

```bash
set -euo pipefail
export DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=postgres REQUIRE_DB=1
export PGHOST="$DB_HOST" PGPORT="$DB_PORT" PGUSER="$DB_USER"
export PG_HOST="$DB_HOST" PG_PORT="$DB_PORT" PG_USER="$DB_USER"
export PG_PASS="${PGPASSWORD:?set the disposable Setjoin test password}"
export REDUCER_UPGRADE_BASE=d18f27fda9d3ad073949e9c79986f03b83b41165
test "$(psql -XwAt -d postgres -c 'SHOW server_version_num')" = 170012
prefix="mailserver_determinism_a03_$(date -u +%Y%m%d%H%M%S)_$$"
seed="${prefix}_seed"
export DB_A="${prefix}_a" DB_B="${prefix}_b"
export DB_NAME="${prefix}_lane"
ledger="$(mktemp "$HOME/a03-evidence.XXXXXXXX")"
printf '%s %s %s %s\n' "$(git rev-parse HEAD)" "$(hostname)" "$seed" "$DB_NAME" >"$ledger"
printf '%s %s\n' "$DB_A" "$DB_B" >>"$ledger"
test "$(psql -XwAt -d postgres -c "SELECT count(*) FROM pg_database WHERE datname IN ('$seed','$DB_NAME','$DB_A','$DB_B')")" = 0
cleanup_a03() {
  bash scripts/dev/clone-test-db.sh drop "$DB_NAME"
  bash scripts/dev/clone-test-db.sh drop "$seed"
  psql -XwAt -d postgres -c "SELECT datname FROM pg_database WHERE datname IN ('$seed','$DB_NAME','$DB_A','$DB_B')" >>"$ledger"
}
trap cleanup_a03 EXIT
DB_NAME="$seed" bash scripts/load-test-schema.sh </dev/null
fresh_a03() {
  exports=$(bash scripts/dev/clone-test-db.sh create "$DB_NAME" "$seed")
  eval "$exports"
  test "$(psql -XwAt "$TEST_DB_DSN" -c "SELECT extversion FROM pg_extension WHERE extname='pgtap'")" = 1.3.4
  test "$(psql -XwAt "$TEST_DB_DSN" -c 'SELECT array_agg(version ORDER BY version) FROM schema_migrations')" = '{1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17}'
}
fresh_a03
pg_prove -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" \
  sql/tests/a03_*.pg sql/tests/rls_a03_shared_send.pg \
  sql/tests/{approval_lifecycle,rule_replay_handoff,rule_replies,shared_mailbox_no_type,mail_dlp_before_approval}.pg \
  sql/tests/{a05_recipient_resolution_bcc,send_authz,send,jmap_email_submission,scheduled_action_send,message_cancel,mail_external_approval,mail_work_business_time,rls_mailbox_delegates,mailbox_delete_journal_lock_order}.pg
fresh_a03
bash scripts/ci/run-pgtap-lane.sh scripts/pgtap-known-red.txt -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME"
```

## Rust and guards

Continue in the same shell. The clone helper supplies the test owner and direct
connection plus separate app and worker credentials. Check actual selected test
counts and treat skipped required fixtures as failures.

```bash
run_a03() {
  fresh_a03
  (cd server && cargo test --locked "$@" -- --test-threads=1)
}
run_a03 -p setjoin-schema -p setjoin-authz -p setjoin-jmap -p setjoin-blobs -p setjoin-approvals -p setjoin-admin-adapters
run_a03 -p setjoin-pg --test suite_misc
run_a03 -p setjoin-smtp --lib
run_a03 -p setjoin-smtp --test suite_misc
for suite in suite_misc suite_serial_mailsec_jmap suite_blobs suite_admin suite_drive; do
  run_a03 -p setjoind --test "$suite"
done
run_a03 -p setjoin-mailctl --test direct_db
fresh_a03
bash scripts/ci/fmt-added.sh --touched --check
bash scripts/guards/check-identity-owner-migrations.sh --self-test
for guard in identity-owner-migrations no-duplicate-version reducer-upgrade-delivery \
  reducer-error-codes bz-codes bz-code-coverage audit-coverage app-notify account-scope \
  changes-journal-coverage queue-contract table-ownership-manifest rls-fail-closed \
  rls-allow rls-denial sql-fk-partition-hygiene rust-sql-contracts rust-unwrap-ratchet \
  agent-docs agent-context-budget dox-deleted-crates; do
  bash "scripts/guards/check-$guard.sh"
done
bash scripts/guards/check-schema-determinism.sh
SERVER_RUST_STAGES=static RUN_GUARDS_JOBS=4 bash scripts/run-guards.sh --no-db --known-red scripts/guards-known-red.txt
cleanup_a03
trap - EXIT
```

## Release evidence still required

Rehearse the real V016 upgrade as the migration owner before a reducer reload.
Compare function OIDs, definitions and ACLs before and after reload and reprovisioning.
Check rollback, grants and existing partition rows, future partition inheritance,
grant UUID rewrite time and WAL, and refusal of repeated, gapped or ahead ledgers.
Exercise revoke versus DATA, dispatch, replay and cancellation on independent
connections. Check actual wire bytes, hash equality, local-only replay, quota
deltas and both approval transports. Browser, Edge admin routes and external
Outlook or Exchange evidence belong to subsequent acceptance work.

## Slice inventory

The [signature registry](reducers/README.md#v017-delegated-submission) maps each
V017 definition to its canonical file and role. This inventory records the original implementation at 9d7c2b22a before review fixes. The following paths are relative
to the repository root.

### Modified (58)

```text
AGENTS.md
docs/ref/JMAP.md
scripts/provision-roles.sql
server/AGENTS.md
server/bins/setjoind/tests/attachment_transfer.rs
server/bins/setjoind/tests/f16_download.rs
server/bins/setjoind/tests/jmap_email_oracle/cases.rs
server/bins/setjoind/tests/jmap_email_oracle/files.rs
server/bins/setjoind/tests/jmap_email_oracle/mod.rs
server/bins/setjoind/tests/jmap_email_oracle/session.rs
server/bins/setjoind/tests/jmap_email_oracle/submission.rs
server/crates/admin-adapters/DOX.md
server/crates/admin-adapters/src/approvals.rs
server/crates/authz/DOX.md
server/crates/authz/src/principals.rs
server/crates/domains/approvals/DOX.md
server/crates/domains/approvals/src/lib.rs
server/crates/domains/blobs/DOX.md
server/crates/domains/blobs/src/http/attachment.rs
server/crates/domains/blobs/src/sql.rs
server/crates/domains/jmap/DOX.md
server/crates/domains/jmap/src/http/discovery.rs
server/crates/domains/jmap/src/http/download.rs
server/crates/domains/jmap/src/http/identity.rs
server/crates/domains/jmap/src/http/mod.rs
server/crates/domains/jmap/src/http/set.rs
server/crates/domains/jmap/src/http/smime_outbound.rs
server/crates/domains/jmap/src/http/submission.rs
server/crates/domains/jmap/src/http/transfer.rs
server/crates/domains/jmap/src/identity.rs
server/crates/domains/jmap/src/sql.rs
server/crates/domains/jmap/src/submission.rs
server/crates/domains/jmap/src/sync_hub.rs
server/crates/pg/DOX.md
server/crates/pg/tests/db_scope.rs
server/crates/pg/tests/rls_full_matrix.rs
server/crates/protocols/smtp/DOX.md
server/crates/protocols/smtp/src/message.rs
server/crates/protocols/smtp/src/submission.rs
sql/AGENTS.md
sql/DOX.md
sql/reducers/README.md
sql/reducers/deliver_internal.sql
sql/reducers/jmap_email.sql
sql/reducers/jmap_email_submission.sql
sql/reducers/mail_draft_submission_authorize.sql
sql/reducers/mail_external_approval_decide.sql
sql/reducers/mail_work_record_first_response.sql
sql/reducers/mailbox_delegate_grant.sql
sql/reducers/mailbox_delegate_revoke.sql
sql/reducers/message_lifecycle.sql
sql/reducers/message_to_jmap_email.sql
sql/reducers/scheduled_action_send.sql
sql/reducers/send.sql
sql/reducers/smtp_submission_send.sql
sql/reducers/webhook_mail_committed_publish.sql
sql/tests/mailbox_delete_journal_lock_order.pg
sql/tests/send_authz.pg
```

### Added (30)

```text
sql/A03_VERIFICATION.md
sql/dbschema/V017__a03_shared_send.sql
sql/reducers/mail_approval_evidence_guard.sql
sql/reducers/mail_attachment_readable.sql
sql/reducers/mail_delegation_admin_allowed.sql
sql/reducers/mail_delegation_admin_grant.sql
sql/reducers/mail_delegation_admin_revoke.sql
sql/reducers/mail_delegation_get.sql
sql/reducers/mail_delegation_policy_set.sql
sql/reducers/mail_deliver_attributed.sql
sql/reducers/mail_grant_instance_guard.sql
sql/reducers/mail_inline_prepare.sql
sql/reducers/mail_inline_stage.sql
sql/reducers/mail_inline_submit.sql
sql/reducers/mail_outbound_evaluate.sql
sql/reducers/mail_policy_fingerprint.sql
sql/reducers/mail_policy_write_guard.sql
sql/reducers/mail_render_wire.sql
sql/reducers/mail_sent_finalize.sql
sql/reducers/mail_source_fingerprint.sql
sql/reducers/mail_submit_identity.sql
sql/reducers/scheduled_send_write_guard.sql
sql/reducers/smtp_submit_resolved.sql
sql/tests/_a03_shared.sql
sql/tests/a03_approval_replay.pg
sql/tests/a03_delegate_only.pg
sql/tests/a03_encrypted_schedule.pg
sql/tests/a03_schedule_revoke.pg
sql/tests/a03_shared_send.pg
sql/tests/rls_a03_shared_send.pg
```
