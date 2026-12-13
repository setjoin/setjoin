# Setjoin upgrade runbook

Unsynchronized hypervisor DB VM snapshot rollback is unsupported. Plan for
`mailctl backup`, a tested restore and coordinated PostgreSQL WAL/PITR.
Read [the V333 retirement checklist](UPGRADE_RECOVERY.md#before-crossing-v333)
before upgrading an installation with legacy client staging data.

## Pre-upgrade

1. **Create one application recovery set:** configure backup-store credentials
   outside argv, then run the command below. It asks the gateway to produce an
   immutable blob/config inventory, exports one PostgreSQL repeatable-read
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
7. **Check current version:** `curl -s http://localhost:80/admin/system/version`
   (requires admin auth) or check the build hash.
8. **Check stored TOTP secrets before the first deployment of the #455 fix:** the Rust auth server
   no longer verifies a TOTP secret that decrypts to empty or blank (frozen Go did). With
   `app.encryption_key` set, `SELECT id FROM users WHERE totp_enabled AND totp_secret_enc IS NOT NULL AND regexp_replace(pgp_sym_decrypt(totp_secret_enc::bytea, current_setting('app.encryption_key')), '[\u0009-\u000D\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000=]', '', 'g') = '';`
   must return no rows; a listed user cannot pass TOTP after the upgrade. The class is Rust's
   `char::is_whitespace` set plus `=` padding, written as code points so it does not depend on the
   database locale (`[[:space:]]` can miss U+00A0 under the C locale). It may also list secrets
   that never decoded (for example `= =`); those users could not pass TOTP before either.
   Self-check (must return true):
   `SELECT regexp_replace(E'\u00A0\u3000==', '[\u0009-\u000D\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000=]', '', 'g') = '';`

## Check readiness before changing the release

The managed-layout Admin Portal is the release-first authorization and observation
surface for transactional server upgrades. Host execution requires a signed
catalog, verified recovery evidence and a policy decision. The updater can
execute only when the database flag and root-owned execution config all permit it.
New installations seed those gates OFF. The retired System-page binary-path handler
cannot authorize an upgrade.

Confirm that `/opt/setjoin/current` resolves to a verified, complete release.
If the host still has a flat layout, stop and plan migration to a supported
installation. Never mix binaries from separate releases. A configuration
refresh does not install artifacts or apply migrations.

## Database schema migrations

Use the release's `mailctl` in a separate operator session with a direct
schema-owner connection (`DB_DIRECT_OWNER_DSN` or `DB_OWNER_DSN`). Keep these
values out of systemd runtime units and shell history. Provision a baseline
first for an empty database. Check schema status before the window and
verify a recovery point before applying pending migrations.

```bash
mailctl schema check --json
# During the approved maintenance window, after reviewing pending DDL
mailctl schema apply --yes
mailctl schema check --json
mailctl schema preflight --json
```

`setjoind` checks the database before admitting traffic. A previous executable
may require a different schema. Confirm compatibility before activating it.
Treat data recovery as a separate operation with an explicit loss window.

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
refresh. Both operate on configuration receipts. Release recovery uses the
separate commands below.

## Identity-model upgrade (V153–V172)

The identity migrations are expand-only. Applying them creates normalized
sources, immutable subject links, lifecycle authority, source-scoped
provenance, durable transitions, cutover controls, and bounded operator jobs;
it does not enable the new readers or transitions.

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

## Restore a previous release

Preserve evidence first. Follow the release's manifest-verified
[`UPGRADE_RECOVERY.md`](UPGRADE_RECOVERY.md). Inspect status and the captured
evidence before deciding whether to activate the complete previous release.

```bash
sudo ./deploy/scripts/upgrade.sh status
sudo ./deploy/scripts/upgrade.sh evidence \
  --reason "capture evidence before recovery"
sudo ./deploy/scripts/upgrade.sh activate-previous \
  --reason "new release failed readiness"
```

`activate-previous` is admitted automatically only for an updater-authored
`recovery_required` transaction. Outside that state it additionally requires
`--force` from a local TTY. It snapshots fixed evidence before mutation, uses
only the complete `previous` cohort, runs the unified server readiness
checks, and reconciles the immutable transaction when one exists. It never
restores PostgreSQL or blobs. Every managed activation and rollback revalidates
the manifest-bound expanded installation tree; a changed or mixed cohort fails
closed before the symlink moves.

Verify HTTPS readiness on the configured origin. A redirect from the cleartext
listener alone does not establish readiness.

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

When transactional execution is enabled, stop/restart refuses unless the
operator has proved no transaction is active and explicitly adds
`--allow-updater-stop`. Reversible service removal is:

```bash
sudo setjoinctl uninstall --confirm-preserve-data
```

It removes only the fixed Setjoin systemd registrations and preserves config,
PostgreSQL, object data, recovery sets, immutable releases, and updater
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
