# Storage execution (#459)

[Platform](DOX.md) routes requests through `src/http/jobs.rs`.
`src/storage_runtime.rs` owns admission, worker sequencing and shutdown.
`crates/admin-adapters/src/platform_storage.rs` supplies the SQL and S3 adapters.

Storage metadata, blob catalog repair and migration jobs are server-wide objects.
Mail-console reads need an organization-wide grant of one route permission
(#542). Starting a scan, reconciling blobs, or starting or cancelling a
migration requires an organization-wide `system.config` grant (#539).
`storage_org_wide` and `storage_read_org_wide` use `admin_org_wide_grant`.
A restricted grant produces HTTP 403 and a `console.denied` audit entry.
Request bodies never supply ownership.
The sealed actor binds request transactions. Background
maintenance uses a dedicated worker credential.

Reconciliation commits reactivation, reimport and the final count separately.
A known rollback for one blob leaves earlier successful imports intact.
The S3 staging key uses a fresh internal identifier. Reactivation commits the
GC state and any delayed `blob.promote_verify` work together. An uncertain commit
or malformed result stops reconciliation before any further imports or count
update. HTTP returns 503 without an operation ID. Keep the staged copy for the
possible verification job. Check the authorized scan, the blob state and the
verification job for that exact hash and staging key before retrying.

The status handler in `src/storage_runtime/status.rs` queries the cluster and
directory with a 30-second client timeout. It supports map and DataCenters
topologies, including numeric and array volume counts. A failed request,
invalid document, malformed node or unavailable bucket inventory produces
HTTP 503. Never display an invented zero count or a partial inventory.

DR admission detaches from the request and starts one two-hour task. It loads
all blob keys, walks the bucket, saves progress every 1,000 objects, reports
remaining keys as missing, and compares the live catalog with GC state. SQL
counter values are explicitly bigint at the driver boundary. S3 listing errors,
DB cursor errors and failed progress writes stop the scan. The worker clears
each batch of details only after its update commits. The final details and
`completed` status commit together. On failure the worker marks a still-running
scan `failed`, preserving earlier checkpoints for inspection. An operator can
start a fresh scan. Reconcile requires completed status, HEADs only nonempty orphan
keys, defaults empty content type to application/octet-stream, and skips counting
already-present blobs (`reactivated == true`) as reimported (#321).

The process registry covers pending admissions and live tasks. Shutdown closes
admission first, cancels service-owned work and waits for observed exits before
closing dependencies. Its 20-second drain timeout retains ownership and waits;
the executable's outer 60-second overrun terminates the process. A failed or
interrupted scan can retain its running row. A malformed catalog key, drift
record or startup migration row fails the read. The live catalog keeps
referenced hashes active. An unreferenced active blob past the 48-hour
grace period contributes to drift.

The gateway's `--test suite_serial_platform` includes `platform_storage_runtime`
and the nine-route `platform_jobs_storage` regressions. Native
`platform_storage_failures` tests lose the PostgreSQL connection before and after
reactivation commits, check receipt lookup and staging, and inject failed
checkpoints and final commits during scans and migrations. Use the documented disposable DSNs,
`REQUIRE_DB=1` and `--test-threads=1`. Each test runs in its own PostgreSQL
clone and checks HTTP, database state, audit, operation receipts and relevant
object transfers. Local S3 and master peers use ephemeral loopback ports.

## Migration owner

The process `Runtime` owns starts, cancellation and startup observation. Admission
inserts source/target/status in one actor-receipted statement. Each run reads
source blobs through the primary S3 store (#321). Target construction uses
`STORAGE_*` configuration. An omitted target uses the configured default.
Repeated, malformed, unknown or same-provider targets return 400. Names are
case-sensitive. A `backup_s3` transfer records `s3` as the underlying driver.

After persisting the backfill status, `MigrationSource` streams the `public.blob_live_catalog()` catalog in sha order on a separate worker
connection from its progress writes. Verified existing targets are skipped only
after a size+SHA-256 read-back. Source bytes stream through a private 0600 staging
file, keeping memory bounded; target writes are durable/atomic through the
foundation store (including `backup_s3` over HTTP via the seekable `TempFile`, #321).
The source size and SHA-256 must match the catalog before a target write.
After the write, failed read-back verification attempts to remove the bad
copy. Either failure withholds cutover. `total_blobs` tracks all catalog rows attempted, separate from
`migrated` (#321). A checkpoint or final progress write must update one row
and commit successfully. Failure stops the backfill, withholds cutover and
leaves previously verified target copies available to a new migration.
Errors are enumerated in logs, never written to `error_message`.
Success rests at `cutover`, awaiting operator config cutover + restart (live
dual-write and runtime driver hot-swap remain unimplemented).

Cancel checks the DB read model, then joins only a run registered in this process.
A failed read is 500, a missing migration is 404, and terminal or unowned
transitional rows return 409 without changing status.
The run selects/persists its own `cancelled` outcome; a failed
terminal status write surfaces `500` instead of falsely returning `200 cancelled`
(#321). A 10-second join expiry is 503 and retains the live run and transitional row. Service shutdown
selects `failed`, rather than an admin cancellation. Local filesystem calls are
joined: dropping an async filesystem future can leave blocking work running.
Cooperative network waits observe cancellation, and row boundaries stop accepted
work. Cancellation racing a selected cutover is a 409 after the join.

Startup `recover` reads and logs transitional rows before admission. It
does not reclaim jobs from another executor. The FIFO test blocks a live
reader and checks the 503 and unchanged row before release, then verifies
the terminal state. The scoped cancellation test resumes the original run
and verifies that it still reaches cutover.

The AWS backup target defaults to us-east-1 regardless of AWS_REGION. OSS
uses an empty region. AWS requests carry operation query tags. Both HTTP
and HTTPS backup targets use seekable temporary files (#321).

Late-cursor and invalid-key tests temporarily replace the assigned clone's
blob table with an ordered view. Cleanup restores it before fixture teardown.
