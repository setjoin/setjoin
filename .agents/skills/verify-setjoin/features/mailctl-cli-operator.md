# mailctl CLI operator

Lets an operator check and upgrade the schema, create the first administrator, test push delivery, provision SCIM and S/MIME, and rehearse backup and restore.

## Sub-features

- `mailctl-schema` checks the migration ledger and role posture, applies pending migrations and verifies rollback and replay.
- `mailctl-bootstrap-admin` creates the first administrator and rejects repeat setup.
- `mailctl-push` diagnoses providers and sends a test notification to one user's live devices.
- `mailctl-scim` issues a source-bound provisioning token and lists token states.
- `mailctl-smime` validates a CSV manifest, imports signing material and selects a default certificate.
- `mailctl-backup` runs and lists backups, publishes authenticated database dumps and verifies application recovery sets.
- `mailctl-restore` previews and restores configuration, blobs or a full installation and records rehearsal evidence.

## How to get to it (user POV)

- Open a shell on an isolated Linux verification host with the candidate `mailctl` on `PATH`. Use `mailctl version` and `mailctl schema --help`. No browser session is required.
- `schema check`, `bootstrap-admin` and the dump tools prefer `DB_DIRECT_OWNER_DSN`, then `DB_OWNER_DSN`, `DB_DIRECT_DSN`, `DB_DSN`. For schema writes supply `DB_OWNER_DSN` for the database owner `setjoin_owner`, with a matching direct override if pooled. SCIM, push device lookup and S/MIME writes use only `DB_DSN` for database access.
- For live recovery sets use an operator with unconfined `system.upgrade`, `MAILCTL_TOKEN` and the private Unix socket (`SETJOIN_CONTROL_SOCKET` or `--unix-socket`). Use isolated backup storage and mode 0600 key files. Keep credentials out of argv, shell tracing and evidence.

## Driving it with mailctl / API

Preconditions:

- From the repository root use Python 3 with assertions enabled, PostgreSQL 17 client tools, OpenSSL, libcrypto and libnghttp2. Use the mailctl integration-test binary with the `setjoin-push` dev feature `test-loopback` for the direct cases.
- Export `REQUIRE_DB=1` and an explicit loopback PostgreSQL URL with port in `TEST_DB_DSN`. Assign an exclusive `gofree_`-prefixed or `_test`-suffixed database with the current test schema, `public.mk_account(text)`, standard roles and zero users. The harness dumps and replaces `public`. Keep it separate from the seeded browser stack.
- For an existing owner login export `TEST_OWNER_DSN` as `setjoin_owner` with the same host, port, database and query as `TEST_DB_DSN`. The harness passes it as `DB_OWNER_DSN` for migration cases. Only a dormant passwordless owner can be enabled temporarily under the fixture lock. Other direct cases start with `DB_DSN` and `DB_DIRECT_DSN` from `TEST_DB_DSN`.
- For `recovery.py` export a direct `DB_BACKUP_DSN` for `setjoin_worker` on that database. The driver can source it from `DB_WORKER_DSN`. The CLI itself requires `DB_BACKUP_DSN` for create.

- **Check schema.** `mailctl schema check --json` reports `current`, `expected`, `pending` and `up_to_date`. Expect exit 0 when current, 1 when behind or on error. Human output can report RLS failures on stderr even at exit 0. Run `mailctl schema preflight --json` with separate app and worker credentials. Warnings or hard errors exit 1. Owner credentials add ownership checks. With `--package` and a signed package directory, exit 2 means missing or unusable recovery evidence.
- **Apply on an unmanaged fixture.** `mailctl schema apply` prompts for `yes` when behind. `--yes` or `-y` confirms. Cancellation, missing baseline and a failed migration exit 1. Each successful step commits separately. Check that the failed step leaves no stamp and a repeat at current exits 0 without changing stamps. `mailctl schema provision-roles --yes` provisions roles and grants. Password rotation requires `--rotate-passwords --write-dsns`.
- **Bootstrap.** `mailctl bootstrap-admin --email operator@gofree-mctl3.test --password-stdin` reads one line, at most 74 bytes including the terminator, strips trailing CR/LF and enforces the configured policy and 72 UTF-8 byte maximum. Non-terminal stdin also selects line input. Otherwise enter the password twice with echo off or use `--password-file` with a regular file mode 0600 or stricter. The two flags conflict. Expect exit 0 and `First administrator created:`. Invalid input, repeated setup and missing built-in Super Admin exit 1 with no partial writes.
- **Test push.** `mailctl push doctor` exits 0 even if all providers are absent, 1 for invalid configuration. `mailctl push test --user alice@gofree-mctl3.test` needs `DB_ENCRYPTION_KEY` and a configured provider. Check each `SENT`, `SKIP` and `FAIL` against the loopback requests. One delivery suffices for exit 0. No delivery, unknown user or no readable devices exits 1. Revoked devices and Bob's devices receive nothing.
- **Provision SCIM.** `mailctl scim create-token --name fixture --source scim:gofree-mctl3 --expiry 1h30m --deletion-policy hard` requires an active SCIM source. Defaults are soft deletion and no expiry. Success exits 0 and prints the same 64 lowercase hex characters twice on stdout. Let the harness compare both copies, bcrypt and SHA-256 lookup values privately. Missing or paused source exits 1 with no token. `mailctl scim list-tokens` distinguishes active, paused, expired and revoked entries.
- **Import S/MIME.** In the fixture directory use `mailctl smime import manifest.csv --dry-run --default` with columns `email,cert_path,key_path,label` (label optional). Dry-run checks files without resolving users. Remove `--dry-run` to encrypt with the gateway's `DB_ENCRYPTION_KEY` and upsert by user and label. Expect exit 1 for zero accepted rows, 2 for an unknown flag and 0 for help. Partial success or a failed default update can exit 0. Inspect skips, warnings and the committed rows.
- **Back up.** `mailctl backup run` and `mailctl backup list --json` use the admin API. For `mailctl backup create --json` use `BACKUP_ENDPOINT`, `BACKUP_REGION`, `BACKUP_BUCKET`, `BACKUP_ACCESS_KEY_FILE`, `BACKUP_SECRET_KEY_FILE`, `RECOVERY_SET_HMAC_KEY_FILE` and `DB_ENCRYPTION_KEY_FILE`. Pass the returned `recoverySetId` as the single UUID after `mailctl backup verify --json`. Verify needs no database and may complete interrupted registration. Compare the ID, digest and expiry with the private GET under `/operator/backup/recovery-sets/` for that UUID. Expect exit 0 and `verified`, 1 for missing required configuration, 2 for stale or mismatched recovery evidence.
- **Publish a database dump.** `mailctl backup-db --bucket "$BACKUP_BUCKET" --endpoint "$BACKUP_ENDPOINT" --region "$BACKUP_REGION"` uses `BACKUP_DUMP_HMAC_KEY_FILE` to bind separate `.hmac` sidecars to `db-dump.dump` and its timestamped copy. Require exit 0 and both pairs of objects.
- **Rehearse restore.** Preview with `mailctl restore --bucket "$BACKUP_BUCKET" --endpoint "$BACKUP_ENDPOINT" --region "$BACKUP_REGION" --control-socket "$SETJOIN_CONTROL_SOCKET" --dry-run` (`/setup/preflight`). Only on the isolated target, replace `--dry-run` with `--type config`, `--type blobs` or `--type full` (default). Type `RESTORE` on stdin or use `--yes`. Full restore requests blobs via `/setup/restore`, rechecks empty users under lock, replaces `public` and authenticates the dump before `pg_restore`. Success exits 0, refused confirmation or bad authentication exits 1. `mailctl backup record-restore-proof --json --file proof.json` submits an already completed isolated rehearsal.

**Commands and second view.** Run serially from the repository root. Use a fresh `EVIDENCE_DIR` outside `INSTANCE_DIR`. Point libpq's `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER` and `PGPASSFILE` at the same fixture as `TEST_DB_DSN`. Require the current ordered ledger and zero SCIM fixture sources at entry. Compare both after each driver, including on failure. Keep stderr private. If a driver fails, retain its exit code and run outstanding drivers separately on a clean fixture.

```bash
set -eu
umask 077
mkdir -p "${EVIDENCE_DIR:?}"
export REQUIRE_DB=1
: "${TEST_DB_DSN:?}"
bin=$(command -v mailctl)
tests=server/bins/mailctl/tests
mailctl_readback() {
  PGOPTIONS='-c default_transaction_read_only=on' psql -XwAt -v ON_ERROR_STOP=1 \
    -c 'SELECT version, applied_at FROM public.schema_migrations ORDER BY version' \
    -c "SELECT count(*) FROM identity_sources WHERE source_key='scim:gofree-mctl3'"
}
record_mailctl() {
  label=$1
  shift
  rc=0
  "$@" >"$EVIDENCE_DIR/$label.log" || rc=$?
  printf '%s\n' "$rc" >"$EVIDENCE_DIR/$label.exit"
  mailctl_readback >"$EVIDENCE_DIR/$label.after"
  cmp "$EVIDENCE_DIR/mailctl.before" "$EVIDENCE_DIR/$label.after"
  return "$rc"
}
mailctl_readback >"$EVIDENCE_DIR/mailctl.before"
test "$(tail -n 1 "$EVIDENCE_DIR/mailctl.before")" = 0
(
  unset DB_DIRECT_OWNER_DSN DB_OWNER_DSN DB_DIRECT_DSN
  export DB_DSN="$TEST_DB_DSN"
  record_mailctl mailctl-schema "$bin" schema check --json
)
record_mailctl mailctl-self-test python3 "$tests/direct_db.py" self-test "$bin"
record_mailctl mailctl-direct python3 "$tests/direct_db.py" verify "$bin"
record_mailctl mailctl-preflight python3 "$tests/backup_preflight.py"
record_mailctl mailctl-backup python3 "$tests/backup.py" "$bin"
record_mailctl mailctl-recovery python3 "$tests/recovery.py" "$bin"
```

**Case checks.** `server/bins/mailctl/tests/direct_cases.py` supplies the inputs. `direct_db.py` checks stdout, stderr, exit and effects before reporting each pass. Inspect these read-only results while the corresponding fixture exists. After cleanup the positive rows are gone.

- `bootstrap-create` requires one row from `SELECT m.sending_quota_reset_at = CURRENT_DATE FROM mailboxes m JOIN admin_role_assignments a ON a.user_id=m.user_id JOIN admin_role_groups g ON g.id=a.role_group_id WHERE m.user_id=(SELECT id FROM users WHERE email='operator@gofree-mctl3.test') AND g.is_builtin AND g.name='Super Admin'` returning true.
- `push-test-hms` keeps `SELECT id, push_provider, revoked_at IS NULL FROM push_devices WHERE user_id=9900201 ORDER BY id` identical before and after dispatch. `smime-write-0` makes only Alice's `signing` certificate default in `SELECT user_id, label, is_default FROM user_smime_certs WHERE user_id IN (9900201,9900202) ORDER BY user_id, label`. Bob retains his seed default.
- `scim-expiry` returns one hard-policy row with about 5400 seconds remaining from `SELECT t.deletion_policy, extract(epoch FROM t.expires_at-now()) FROM scim_tokens t JOIN identity_sources s ON s.id=t.source_id WHERE s.source_key='scim:gofree-mctl3' AND t.name='fixture' AND t.created_by='mailctl'`.
- `roundtrip-full` compares all restored rows, requires `SELECT last_value,is_called FROM gofree_mctl4_backup_fixture_id_seq` to return `2|t` and `SELECT has_table_privilege('setjoin_app','gofree_mctl4_backup_fixture','SELECT')` to return `t`.

## Gotchas

- **Host-gated, deferred.** `suite_serial_mailctl` hits host PostgreSQL `max_locks_per_transaction=64 < 256`. Check `SHOW max_locks_per_transaction` on the round-trip target. Use a restarted disposable server at 256 or higher, or point `MAILCTL_BACKUP_ROUNDTRIP_DB_DSN` at a suitably provisioned full fixture for the three round trips only. The preflight stand-ins cannot prove a restore.
- **Reducer replay deferred.** `server/bins/mailctl/tests/schema_preimage.py:203` invokes `scripts/reload-reducers.sh` on pre-V012 catalogs. Current reducer replay blocks the historical rehearsal before the migration assertions. Keep the full `direct_db.py verify` failure visible even when earlier cases print `PASS`. The isolated `schema-fixture` catalog cannot substitute for this path.
- Ordinary builds ignore `MAILCTL_TEST_APNS_ADDR` and `MAILCTL_TEST_WEBPUSH_LOOPBACK`. Use the harness's local peers and synthetic settings only. They cover `APNS_CERT_PATH`, `APNS_CERT_PASSWORD`, `APNS_BUNDLE_ID`, `VAPID_PRIVATE_KEY`, `FCM_SERVICE_ACCOUNT_FILE`, `HMS_APP_ID` and `HMS_APP_SECRET`. The backup drivers use fixture object storage and control peers. Report live provider and gateway coverage separately.
- Cleanup removes case rows. On `MCTL3_RETAINED_SNAPSHOT` preserve the private dump, stop and resolve the failed restoration before reuse.
