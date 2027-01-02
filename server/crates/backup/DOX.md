# Backup infrastructure (#355)

Shared operator/worker backup formats and streaming object transport. This crate
has no HTTP route authority. Local CLI credentials and worker credentials remain
separate. S3 uses SigV4, native trust roots and streaming files. Dump data is never
buffered in memory. Temporary files are private, create-only and removed on drop.
The dump HMAC canonical form uses ordered v1 JSON, including an empty MAC
field while signing. Every object key has its own authenticated sidecar.

## Server worker

`worker::Engine` runs under setjoind when BACKUP_PROVIDER/BACKUP_BUCKET are
configured and the private signing key is valid. Startup requires
`DB_DIRECT_DSN` for backup_run LISTEN, `DB_DSN` for requests and
`DB_WORKER_DSN` for global inventory and bookkeeping.
`RUST_BACKUP_ENGINE_ENABLED=false` disables backups. Invalid signing keys
also disable backups. Process-local
session workers retain their independent ownership.

Startup reclaims stranded running rows and drains pending runs. Each notification
CAS-claims pending -> running. Every live blob is read and SHA-256 verified before
skip and after copy. Copies stream primary -> backup without a local spool. The
config export preserves the encrypted flag and raw JSONB text. The worker signs
the index and checks the serialized size before it writes any metadata.
`backup-manifest.json` is the last commit point.
Terminal bookkeeping uses independent autocommit statements, including
its stranded-running behavior on terminal-write failure. Cancellation joins the
listener and drops in-flight I/O; restart reclaims interrupted work.

GFS retains newest runs per distinct calendar day, ISO week and month. Invalid
stamps are kept. Pruning removes incremental/config objects before the immutable
index, and deletes the row only after all object removals succeed. Blobs and latest
pointers are never retention targets.

### Manifest signing and key rotation

`BACKUP_SIGNING_KEY_FILE` must be a private regular file. Use mode 0600 and
avoid symlinks. Supply a 64-digit hex Ed25519 seed or an unencrypted PKCS#8 DER
key for Ed25519 or ML-DSA-65. The file limit is 8192 bytes. Ed25519 keeps
the untagged v1 wire format. ML-DSA-65 writes v2. Both versions sign Go-escaped
ordered JSON with `signature` omitted. Version 2 includes `signing_algorithm`
before `signing_key_id` and accepts only `ed25519` or `ml-dsa-65`.

Set `BACKUP_TRUSTED_PUBLIC_KEY` independently for restore. Encode the raw public
key in unpadded standard base64. Ed25519 uses 32 bytes and ML-DSA-65 uses 1952.
The verifier checks the algorithm, public key, SHA-256 key ID and signature
against this pin. Only `BACKUP_ALLOW_UNSIGNED_LEGACY=true` permits an unsigned,
untagged v0 restore. The worker never uses this exception for incremental backups.

Install compatible readers before you rotate the signer. Keep each historical
pin with your recovery records. Set `BACKUP_PREVIOUS_TRUSTED_PUBLIC_KEY` to the
old public key in the same encoding, then restart the worker with the new private
key. On verified blob reuse the worker accepts a previous index signed by the
current key or that explicit pin. A missing index permits layout inference.
An invalid index fails the run. Remove the previous pin and restart after the
new index commits. Stop v2 writers before rolling back and keep a compatible
reader for every v2 index.

`src/worker/signing_tests.rs` checks the v1 bytes against AWS-LC, rotation,
partial publication, and key reload. `tests/backup_restore_integrity_e2e.rs`
checks independent signatures, malformed tags, and restore refusal before writes.

## Process tests

Use Python 3, PostgreSQL 17 client tools, OpenSSL and an explicit disposable
`TEST_DB_DSN`. Run database tests serially on each assigned database. The
shared lock at `/tmp/gofree-mctl4-backup.lock` coordinates only these Python
harnesses. The rest of the workspace may also use the database.

* `cargo test -p setjoin-mailctl --test suite_serial_mailctl -- --test-threads=1`
  runs the preflight, backup/restore and recovery cases.
* `cargo test -p setjoind --test backup_worker -- --test-threads=1` starts the
  actual workers subsystem with separate `DB_APP_DSN` and `DB_WORKER_DSN`
  test connections. The backup engine receives no owner credential. Check
  publication, retention, replication and refusal without the request DSN.

The harnesses live in `server/bins/mailctl/tests`. `backup.py` runs real
pg_dump and pg_restore, audits their environment and command lines, and
checks authenticated SigV4 operations, HMAC bindings and Unix control requests.
`roundtrip-import` signs a fresh PostgreSQL dump of a portable schema with the
standard app and worker roles. `roundtrip-full` and `roundtrip-env-password`
exercise the installed schema with credentials in the URL or environment.
Check all table contents, sequence state, grants, target reset before download,
and refusal of a substituted dump, sidecar, locator or key before any restore
child runs.

The three round trips require `max_locks_per_transaction >= 256` for the
atomic schema reset. Preflight fails before snapshotting or modifying a target
below that capacity. `MAILCTL_BACKUP_ROUNDTRIP_DB_DSN` optionally selects a
separate disposable loopback database with the full schema and standard roles
for just those cases. Other cases retain `TEST_DB_DSN`. `backup_preflight.py`
checks capacity and database selection using local PostgreSQL tool stand-ins.
The installer and checked-in Compose files leave this setting to PostgreSQL
provisioning.

`backup_support.py` saves the assigned database before changing its schema.
Cleanup drops objects in separate transactions to bound shared relation locks
and preserves grants per database. Product restore keeps its atomic locked
schema reset. Failed cleanup retains the private original dump and reports
its path.

## Application recovery

Unsynchronized hypervisor rollback of a database VM is unsupported. Use
`mailctl backup` and `mailctl restore` or PostgreSQL WAL/PITR with matching
blobs, keys and configuration. Rehearse on an isolated target.
`Recovery point created` records creation. `Restore proven` requires the rehearsal evidence.
`Platform snapshot` identifies the operator attestation or exact provider observation.

`recovery::verify_for_context(store, keys, expected, now)` returns a
`VerifiedSet` only after authenticating the ordered v2 HMAC envelope at
`recovery-sets/<uuid>/manifest.json`. Publish that object last. Bind the
canonical UUID, installation, timeline, source release, schema, protected
key identity and fingerprint, and any registered manifest digest. The v2
envelope binds recovery to the current schema generation. A pre-GA envelope
fails even if it has a valid HMAC and the same numeric schema version. Check
the dump, restore list, feature digest, counts and representative IDs,
protected configuration, immutable inventory and every blob's bytes.
The CLI owns the exported snapshot, key acquisition, registration and
comparison with PostgreSQL timestamps. Creation checks the generation and
complete ledger from the same worker snapshot as the dump. Verification needs no database.

Require `createdAt <= now < expiresAt <= createdAt + 24h` and elapsed age
strictly below 24 hours. Reject invalid clocks and any future creation.
Callers recheck freshness after I/O and before using the result. The
standalone CLI and locked schema job share this verifier. Unit tests in
`src/recovery/tests.rs` cover the time boundaries and content substitutions.
`recovery.py` restores the exported dump and tests separately generated recovery
sets without database credentials or PostgreSQL executables on the verification
path. Verify that no refusal registers evidence.

### ARCH-042 restore drill guard (Stage B)

`restore_drill_guard` is a library preflight. The host supplies the live
authenticated actor with unconfined global `system.upgrade` authority, the
current tenant, owner and generation, and the verified registration from
trusted state. Keep these inputs independent of submitted evidence. The
guard performs no writes and does not change CLI or package behavior.

Pair the exact registered UUID, source context and lowercase SHA-256 digest
with the `VerifiedSet` in `RegisteredPoint`. Call
`authorize_destructive_upgrade` with a fresh trusted clock under the upgrade
lock before stopping services. Missing evidence blocks the upgrade. Only
the application's creation time and signed expiry govern freshness.

`RegisteredPoint::status` reports historical evidence. Only a committed
[isolated rehearsal](../../../docs/guides/RESTORE_REHEARSAL.md) for that
scope, set and digest can establish restore proof. Supply observed cluster
identifiers, counts and every target check. Proofs older than 90 days carry
a stale warning. No proof refreshes a recovery point.

`PlatformSnapshot::status` reports operator attestation alone unless a
trusted adapter independently returns the same scope, provider, resource,
snapshot ID and capture time. Conflicting observations fail closed. Neither
snapshot label grants application recovery or upgrade authority.

The tests in `src/restore_drill_guard/tests.rs` use the signed recovery
fixture and cover clock boundaries, scope, substitution and isolation.

## Worker providers

Worker replicas run as joined Rust tasks after primary publication. Replica
failure is logged without changing the completed primary run. Shutdown cancels
and joins replicas. Preserve S3, backup_s3, OSS4 and POSIX providers. POSIX
uses a confined two-byte shard layout, private same-directory staging, fsync
and rename. HTTP endpoints are limited to loopback. The standalone CLI uses
S3 regardless of its informational provider flag.

`backup_worker.py` checks stranded-run recovery, verified skips, corruption
repair and refusal before manifest publication. Check exact signed config
contents including the deployment ID, per-provider object order, content
hashes and Ed25519 signatures. The backup_s3 provider reads a source once to
sign the payload and again to stream it. Replica and retention operations may
interleave after the primary manifest commit. Verify both sequences independently.
Bucket-level discovery is transport metadata.

Storage migration transport compatibility (#459)

`Store::with_aws_operation_query`
opts into AWS SDK operation tags (including signing their query string).
`with_signing_region` preserves an explicitly empty OSS signing region. Existing
backup callers keep their default profile. The Platform owner rejects an
unseekable HTTP AWS upload at the same point, after target read-back and before
consuming the lazy source; private staging must not turn it into a successful copy.

`platform_storage_runtime::backup_defaults_preserve_signed_object_io` verifies the
existing S3/backup_s3 profiles through real signed PUT/GET/HEAD/DELETE requests;
the strict peer rejects a migration operation tag at that same boundary.
