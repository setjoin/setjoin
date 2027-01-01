# Setjoin upgrade runbook

For a new host, start with [single-node setup](SINGLE_NODE_SETUP.md).
These steps apply to the `setjoind` package layout described by
[the delivery contract](../ref/TRANSACTIONAL_RELEASE.md). Upgrade only
from a verified package in the [current schema lineage](UPGRADE_RECOVERY.md#schema-lineage).
Check the signing roots, installed release, baseline digest, active sockets
and recovery evidence before planning a transition.

The [package work](https://github.com/setjoin/setjoin/issues/778) and
[operator checks](https://github.com/setjoin/setjoin/issues/801) feed
[release qualification](https://github.com/setjoin/setjoin/issues/803).
Keep the signed package digest, predecessor version, schema and observed
results with the [handoff evidence](UNIFIED_DEPLOYMENT_READINESS.md#package-activation).

Unsynchronized hypervisor DB VM snapshot rollback is unsupported. Plan for
`mailctl backup`, a tested restore and coordinated PostgreSQL WAL/PITR.

## Pre-upgrade

1. **Create one application recovery set:** configure backup-store credentials
   outside argv, then run the command below. It authenticates through the private
   operator socket, exports one PostgreSQL repeatable-read
   snapshot with `pg_dump --snapshot`, rejects component drift, verifies every
   object hash, records the protected-key fingerprint, and writes the HMACed
   recovery manifest last as the sole commit point.

   ```bash
   export BACKUP_BUCKET=setjoin-backup
   export BACKUP_ENDPOINT=https://backup.example.test
   export BACKUP_ACCESS_KEY_FILE=/etc/setjoin/backup-access-key
   export BACKUP_SECRET_KEY_FILE=/etc/setjoin/backup-secret-key
   mailctl backup create --pre-upgrade \
     --recovery-key-file /etc/setjoin/recovery-set.key \
     --protected-key-file /etc/setjoin/db-encryption.key \
     --reason "create recovery point before Setjoin upgrade" --json
   ```

   Use a private operator profile with direct worker access via `DB_BACKUP_DSN`
   and a local Unix socket with an unconfined administrator authorized for
   `system.upgrade`. Set `RECOVERY_SET_HMAC_KEY_FILE` and `DB_ENCRYPTION_KEY_FILE`
   to the same private files used here. The hook needs the backup store settings
   and file paths for protected upgrades. If the package manager strips them,
   stage first and activate from the operator profile.

   The current CLI also accepts the legacy `BACKUP_ACCESS_KEY` and
   `BACKUP_SECRET_KEY` environment variables; never place secrets in shell
   history. Retain the returned recovery-set UUID and digest.
2. **Re-verify the exact set before confirmation:**

   ```bash
   mailctl backup verify --pre-upgrade \
     --recovery-key-file /etc/setjoin/recovery-set.key \
     --protected-key-file /etc/setjoin/db-encryption.key \
     --reason "verify recovery point before Setjoin upgrade" --json \
     11111111-1111-4111-8111-111111111111
   ```

   Exit `0` with `status=verified` is the install gate; exit `2` means the set
   is incomplete, stale, corrupt, or bound to another installation/timeline.
3. **Keep the legacy paths in their honest scope:** `mailctl backup run` captures
   gateway-managed blobs/config only; `mailctl backup-db` is a database-only
   operator dump. Neither is a unified point-in-time recovery set or restore
   proof.
4. **Do not treat `deploy/scripts/backup.sh` as a complete application backup.**
   It is a database-only emergency dump and does not capture SeaweedFS/S3 mail or
   attachment blobs. The two legacy backup paths above are also separate evidence,
   not a unified point-in-time recovery set or restore proof.
5. **Rehearse separately:** a successful recovery set is not a restore proof.
   Follow [Restore rehearsal](RESTORE_REHEARSAL.md) on a newly created isolated
   PostgreSQL cluster and blob namespace. A proof older than 90 days warns by
   default; it does not rewrite a successful backup as failed.
6. **Notify users:** send the maintenance-window notice.
7. **Record the current version** from the authenticated Admin Portal
   or an authorized `GET /api/admin/system/version` request at the configured
   origin. Match the version to the active release and its delivery digest.
8. **Check stored TOTP secrets before the first deployment of the #455 fix:** the Rust authentication subsystem
   no longer verifies a TOTP secret that decrypts to empty or blank (frozen Go did). With
   `app.encryption_key` set, `SELECT id FROM users WHERE totp_enabled AND totp_secret_enc IS NOT NULL AND regexp_replace(pgp_sym_decrypt(totp_secret_enc::bytea, current_setting('app.encryption_key')), '[\u0009-\u000D\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000=]', '', 'g') = '';`
   must return no rows; a listed user cannot pass TOTP after the upgrade. The class is Rust's
   `char::is_whitespace` set plus `=` padding, written as code points so it does not depend on the
   database locale (`[[:space:]]` can miss U+00A0 under the C locale). It may also list secrets
   that never decoded (for example `= =`); those users could not pass TOTP before either.
   Self-check (must return true):
   `SELECT regexp_replace(E'\u00A0\u3000==', '[\u0009-\u000D\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000=]', '', 'g') = '';`

## Function settings before V036

Fresh installations receive these grants in the cluster pass of
[`provision-roles.sql`](../../scripts/provision-roles.sql). On an existing
V035 cluster, arrange the same grant with the PostgreSQL administrator
before stopping services or applying the candidate. PostgreSQL checks
permission to store custom settings on functions separately from the
transaction settings used by callers. The V023 Drive function also needs
its setting during a complete owner-run reducer reload.

Run only this additive statement on the verified Setjoin cluster if the
owner lacks any listed parameter. Existing grants remain in place.

```sql
GRANT SET ON PARAMETER
  "app.drive_protection_write",
  "app.smtp_moderation_replay",
  "app.smtp_submission_phase",
  "app.smtp_vacation_creates"
TO setjoin_owner;
```

Using the direct owner login, confirm this query returns no rows.

```sql
SELECT setting
FROM unnest(ARRAY['app.drive_protection_write','app.smtp_moderation_replay',
                  'app.smtp_submission_phase','app.smtp_vacation_creates']) AS required(setting)
WHERE pg_catalog.has_parameter_privilege('setjoin_owner', setting, 'SET') IS NOT TRUE;
```

Keep the runtime roles and credentials unchanged. The operator needs
neither `ALTER SYSTEM` nor a grant option. The owner-only provisioning pass
cannot issue cluster grants. If V036 reports missing settings with SQLSTATE
`42501`, keep the prior ledger and data intact, have the administrator
restore the named grants, then retry through the same verified owner path.

Check the [V036 queue and privilege requirements](../../sql/REFERENCE.md#v036-upgrade)
during the maintenance window. Review unexpected function grantees, PUBLIC
execution and grant options with the database administrator before retrying.
The owner pass can restore ordinary application and worker execution grants.
Keep the original evidence until both provisioning passes and the target
inspection succeed.

Pause the DMARC and TLS-RPT workers and journal writers before switching
to V036. Allow for exclusive locks on `journaling_envelopes` and
`tls_rpt_sessions` and a rebuild of the TLS-RPT unique index. V036 checks
the V028 journal keys and drops only the original digest constraint.
A renamed digest key or a dependent foreign key stops the upgrade. Inspect
the schema difference with the database administrator before retrying.
Keep the transport key and existing incidents intact.

Use the matching auth, gateway and worker binaries. Verify that the request
role can read `ca_runtime_policies` without direct access to policy or
sign-in tables. Confirm the worker connection can append sign-in events
and that the [break-glass operator](../standards/CONDITIONAL_ACCESS_BREAK_GLASS.md)
can still sign in. Before resuming [TLS reports](../../server/crates/domains/mail-security/DOX.md#slice-tls),
check the reporting contact uses a public domain. Preserve historical rows
with empty evidence.

## IMAP dates in V037

Use the V037 migration, role checks and listener from the same package.
Drain readers and writers of `messages`, including background jobs and
IMAP APPEND, COPY, FETCH and SEARCH. Keep traffic paused until schema
apply and grant verification succeed and the matching listener passes its
checks. A V036 listener discards a supplied date and a V036 role checker
expects the previous COPY body. A V037 listener needs the new fields even
for reads. Do not replay an old reducer catalog.

The operator takes an exclusive lock on `messages` and its partitions.
V037 limits each wait for those locks to five seconds or the shorter
existing limit. The operator locks the migration ledger separately before
V037 runs. Total migration time can exceed five seconds. The two new
columns have no defaults. The `NOT VALID` check applies to new writes
without scanning stored mail. The migration installs COPY in the same
transaction.

If a lock or preflight fails, inspect the blocker and the installed ledger
before retrying. When upgrading from V036, a rollback leaves the V036 data
and COPY body in place. After commit, keep the V037 schema and follow the
[recovery procedure](UPGRADE_RECOVERY.md) for a failed activation.
Verify a dated APPEND through FETCH and ON, then check an undated message
against its UTC receipt before resuming traffic. Earlier messages have no
stored override to backfill.

## Install a verified package

Authenticate APT metadata and package hashes, DNF repository and package
signatures, or the offline archive and its inventory before executing anything
it delivers. Provision approved release keys independently in
`/etc/setjoin/release-roots.json`. Follow the [release contract](../ref/TRANSACTIONAL_RELEASE.md).
Record the delivery digest, source and package-manager result.

A missing signed active release, a pre-cut installation or a legacy
admission request stops the upgrade. Keep the original service and
every configured socket active while investigating. Do not add a release
identity or change a database marker by hand.

Before the first upgrade, check that the installed package hook, unit
catalog, lifecycle command and shared activation library come from the
same reviewed controller release. For Compose, check the host controller
and its adjacent library. Installing a new payload cannot repair the
controller that admits it.

Inspect the candidate from the authenticated package directory as root.

```bash
./mailctl package verify --package "$PWD" --json
./mailctl schema preflight --package "$PWD" --json
```

Verification records a monotonic admission watermark. Preflight reports every
crossed boundary. Exit 2 means insufficient recovery evidence and exit 1 means
an operational or validation error. Neither authorizes later changes.

Use the host's authenticated package manager for the upgrade. Activation is
immediate by default. To defer it, put this assignment in the regular
root-owned file `/etc/setjoin/upgrade.env` before installing.

```text
AUTO_RESTART_ON_UPGRADE=false
```

A missing setting defaults to true. Unknown, duplicate or nonliteral values
fail. A deferred hook copies and verifies the package without opening an
owner connection, switching links or restarting anything. During the window
run the following as root with the protected recovery settings available.

```bash
setjoinctl status
setjoinctl upgrade
setjoinctl status
```

The manual command takes no arguments and leaves the preference intact.
For missing or expired proof, with the verified operator CLI on PATH, run
`mailctl backup create && setjoinctl upgrade`. The signed source identity,
registration, component hashes and freshness must all match. Age must be
strictly below 24 hours, including through the drain.

## Database schema migrations

The host invokes the candidate's `mailctl schema apply --yes --handoff`.
One direct `setjoin_owner` session holds the schema lock across ledger checks,
DDL, role repair, verification and activation. Additive changes keep the old
process serving through provisioning. PID 1 retains all sockets during the
service restart. The controller records the outgoing process's identity
and verifies its exit before accepting the replacement. A restart command
can succeed even if the outgoing process failed. If the upgrade reports
a failure, preserve the [shutdown evidence](UPGRADE_RECOVERY.md#additive-restart-failures)
even when the new service looks healthy.

A destructive migration or flagged major release, including a
skipped boundary, requires verified proof before a maintenance stop. Allow
downtime for this path. Never manually switch links or start mismatched
binaries. See [recovery](UPGRADE_RECOVERY.md) on failure.

Admin reports the compiled version, eligible staged version and advisory
freshness. It cannot initiate upgrades. A missing advisory gives unknown
status. Client fleet delivery is independent.

## Refresh installed settings

From the root of the extracted release matching the installed version,
run the upgrade helper after editing the approved configuration. Keep the
helper with its templates and unit catalog. It records the prior configuration
and socket state, restarts the service and checks readiness. If the service
is active with any configured listener stopped, start that listener or stop
the service before refreshing. A restart would activate all configured sockets.
Use the same extracted release for the recovery commands below.

```bash
sudo ./deploy/scripts/upgrade.sh refresh-setjoind-env
```

Use `upgrade.sh recover` to finish recovery from an interrupted refresh. Use
`upgrade.sh rollback` to restore the prior configuration after a completed
refresh. Both operate on configuration receipts. See [package recovery](UPGRADE_RECOVERY.md) for release incidents.

## Identity-model upgrade (V153–V172)

The baseline includes normalized sources, immutable subject links, lifecycle
authority, source-scoped provenance, durable transitions and bounded
operator jobs. Reader and transition rollout remains a separate decision.

Before and after the binary/schema upgrade:

```bash
mailctl identity doctor --json
mailctl identity inventory export \
  --output identity-inventory.json
mailctl identity upgrade status --json
mailctl identity upgrade preflight \
  --output identity-upgrade-preflight.json
```

Treat any inventory blocker, partial federation pair, missing LDAP immutable
anchor, source-generation mismatch, or unexplained shadow divergence as a stop
condition. If the preflight reports legacy people to migrate, use the bounded
`identity upgrade backfill plan|start` workflow and inspect the durable job
results before considering a source for shadow/canary admission. Keep these
toggles OFF during ordinary upgrade:

- `feature.identity_model_v2`
- `feature.identity_normalized_reads`
- `feature.identity_transitions`

Canary and transition procedures are separate operator decisions documented in
[Identity upgrade and rollback](IDENTITY_UPGRADE_AND_ROLLBACK.md) and
[Identity transitions](IDENTITY_TRANSITION.md). Do not combine schema rollout
with source activation, canary enablement, or a lifecycle transition.

## Identity rollback

If only normalized identity behavior needs to be withdrawn, do not downgrade
the schema or delete evidence:

```bash
mailctl identity upgrade rollback \
  --reason "rollback normalized identity reads"
mailctl identity upgrade status --json
```

This disables identity read/transition admission and returns sources to shadow
mode. Already-committed transition effects continue draining; legacy columns
remain the rollback projection for the release window.

## Production service lifecycle

Use the installer-owned fixed-scope controller for ordinary start, stop, and
restart operations. It owns dependency order and cannot be pointed at an
arbitrary unit or path:

```bash
sudo setjoinctl status
sudo setjoinctl restart
sudo setjoinctl stop
sudo setjoinctl start
```

Finish pending package work before removing registrations.

```bash
sudo setjoinctl uninstall --confirm-preserve-data
```

It removes only the fixed Setjoin systemd registrations and preserves config,
PostgreSQL, object data, recovery sets, immutable releases, and recovery
evidence. There is no purge verb. This is the production counterpart of the
temporary environment's exact-prefix cleanup and failure-preserved diagnosis.
See [Single-node setup](SINGLE_NODE_SETUP.md) and
[application recovery](UPGRADE_RECOVERY.md).

## Monitoring after upgrade

```bash
systemctl status setjoind.service setjoind.socket
journalctl -u setjoind.service --since "5 min ago"
```

Confirm that `/health` and `/.well-known/jwks.json` respond on the configured
origin. Verify a login and a mail synchronization before reopening traffic.

## Version history

| Date | Version | Git Hash | Notes |
|---|---|---|---|
| current | - | - | - |

Update this table after each successful upgrade.
