# Isolated application restore rehearsal

Record the recovery-set ID, digest, source identity and cutoff. Keep the
following evidence separate. A successful backup never implies a successful restore.

| Operator status | Required evidence |
| --- | --- |
| Recovery point created | A committed application set with all components verified for the source installation and timeline. Reverify the exact UUID before use. |
| Restore proven | A successful isolated restore of that set on a distinct cluster, with all checks below recorded against the target ID. |
| Platform snapshot | An operator attestation recording the provider, snapshot identity, scope and time. It confers neither application status. |

Unsynchronized hypervisor DB VM snapshot rollback is unsupported. For
PostgreSQL WAL/PITR or lost object data, follow [application recovery](UPGRADE_RECOVERY.md).

## Non-negotiable isolation

Use a newly created PostgreSQL **cluster** (not another database or schema in the
production cluster), a separate blob bucket or prefix, and setup-mode services
with no production DSN, SMTP route, push credential, federation peer, webhook,
LiveKit room, or client endpoint. Compare PostgreSQL system identifiers and stop
if the target matches production. Give the target a unique opaque ID; it must not
equal the source installation UUID.

Keep all recovery keys and object-store credentials in regular mode-0600 files or
the deployment secret store. Do not put them in argv, documentation output,
screenshots, diagnostics, or the recovery manifest.

## Create and authenticate the set

On the source installation, use the exact command documented in
[Upgrade](UPGRADE.md):

```bash
mailctl backup create --pre-upgrade \
  --recovery-key-file /etc/setjoin/recovery-set.key \
  --protected-key-file /etc/setjoin/db-encryption.key \
  --reason "create recovery point before restore rehearsal" --json
```

Copy only the returned recovery-set UUID and the required secrets through the
approved secret-transfer path. On the source operator host with the private control socket, authenticate all
DB/list/blob/config objects before touching the target:

```bash
mailctl backup verify --pre-upgrade \
  --recovery-key-file /run/setjoin-rehearsal/recovery-set.key \
  --protected-key-file /run/setjoin-rehearsal/db-encryption.key \
  --reason "verify recovery set in isolated rehearsal" --json \
  11111111-1111-4111-8111-111111111111
```

Require the authenticated version 2 recovery manifest before modifying the target.
Do not continue unless this returns exit 0, the expected recovery-set UUID, and
`status: verified`. The verifier reads and hashes every referenced blob; a
present or same-sized object is not sufficient.

## Match the bootstrap role

A [single-database dump](https://www.postgresql.org/docs/18/backup-dump.html)
omits cluster roles. It can still contain [default privileges](https://www.postgresql.org/docs/18/sql-alterdefaultprivileges.html)
for the original bootstrap administrator. For example, the
[single-node installer](SINGLE_NODE_SETUP.md#2-provision-postgresql-and-pgbouncer)
uses `mail` in its example. Restoring its archive without that role stops
at `ALTER DEFAULT PRIVILEGES FOR ROLE mail`.

Before provisioning the empty target, compare the authenticated restore
list with the trusted source role inventory. Check owners and default
privilege entries, including retired roles. Stop on unrecognized names or
conflicting existing roles. Never create privileged roles from archive
text alone or reuse source passwords.

Use a direct, isolated administrative connection. For the documented
`mail` installation, the target administrator can provision a temporary
`NOLOGIN` bootstrap role named `mail` with the required setup privileges.
Run the role script as that identity and select the same identity with
[`pg_restore --role=mail`](https://www.postgresql.org/docs/18/app-pgrestore.html).
Keep this connection out of shared pools. Remove temporary bootstrap
privileges on success or failure. Keep the role without login while
restored grants reference it. Never omit owners or grants to work around
a missing role. After a failed restore, start again on an empty target.

## Restore into the new target

1. Record the source and target PostgreSQL system identifiers using
   `SELECT system_identifier FROM pg_control_system();`; they must differ.
2. As the [matched bootstrap administrator](#match-the-bootstrap-role),
   run the complete [role provisioning
   script](../../scripts/provision-roles.sql) in the empty target database
   with `psql -X -v ON_ERROR_STOP=1 --single-transaction -f scripts/provision-roles.sql`.
   Its default grants cover extensions created during restore. Configure
   separate target logins for `setjoin_owner`, `setjoin_worker` and
   `setjoin_app`. Assign the database to `setjoin_owner`.
3. Restore the manifest-bound custom dump with `pg_restore --exit-on-error`,
   retaining ownership, grants and database comments. The restored
   ledger must retain its [schema generation](SCHEMA_BASELINE.md) and
   the original installation and timeline. Before starting services, run
   `mailctl schema provision-roles --yes` with the target's direct owner
   connection to reapply restrictions after PostgreSQL assigns default grants.
   Run `mailctl schema preflight` and compare role memberships and privileges
   with the source, including default privileges. Confirm temporary
   privileges are gone. Stop on any error or difference.
4. Preserve the `encrypted` flag and give only the isolated services access to
   the protected configuration key. The [auth service](../../server/bins/auth/DOX.md#runtime)
   also needs the source installation's `JWT_SECRET` from the same cutoff to
   open the signing keys stored in PostgreSQL.
   `mailctl backup verify` does not test that decryption. If startup reports
   `open signing key`, stop and check the secret against the recovery point.
5. Restore every manifest-bound blob into the isolated namespace. Do not point
   the target at the production bucket, even read-only.
6. Start the target in setup mode with outbound SMTP, push, webhooks,
   federation, and public listeners disabled.

## Required proof checks

All checks are mandatory and must refer to the same recovery-set UUID:

- schema version and ownership match the manifest and `mailctl schema check`;
- user, mailbox, blob, and blob-byte counts match the manifest;
- every opaque representative user/mailbox ID exists;
- representative mail rows are readable and representative blob bytes hash to
  the manifest identity;
- encrypted protected configuration decrypts and retains its `encrypted` flag;
- one designated rehearsal account can sign in through the isolated endpoint;
- readiness is green while production endpoints remain unreachable/absent.

Record only booleans, opaque IDs, counts, timestamps, and digests. Never attach
addresses, MIME, configuration values, tokens, DSNs, or raw logs. After all checks pass, use the authenticated source operator socket to
record the isolated target evidence with
`mailctl backup record-restore-proof --file proof.json --json`. Keep the
proof ID, recovery-set ID and distinct target ID with the rehearsal record.

## Destroy or retain explicitly

After evidence capture, destroy the disposable PostgreSQL cluster, blob
namespace, setup-mode services, and temporary key files. If an investigation
requires retention, record its owner, expiry, network isolation, and deletion
ticket. A restore proof older than 90 days is shown as stale-warning evidence;
it is not silently treated as a current rehearsal.

Run `bash scripts/guards/check-upgrade-contracts.sh` for the local lifecycle
checks. Provision a separate disposable target for the real restore using
[unified deployment readiness](UNIFIED_DEPLOYMENT_READINESS.md). Keep
historical rehearsal records separate from signed package acceptance.
