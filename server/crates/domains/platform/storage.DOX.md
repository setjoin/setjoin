# Storage execution (#459)

[Platform](DOX.md) routes requests through `src/http/jobs.rs`.
`src/storage_runtime.rs` owns admission, worker sequencing and shutdown.
`crates/admin-adapters/src/platform_storage.rs` supplies the SQL and S3 adapters.

Storage metadata, blob catalog repair and migration jobs are server-wide objects.
Go gates status with Mail-console permissions and mutations with `system.config`;
a domain-scoped holder passed those gates. Owner-approved security fix 2026-11-05 (#539): scan start,
reconcile, migration start and migration cancel now also need an organization-wide `system.config`
grant (`setjoin_platform::storage_org_wide`, SQL `admin_org_wide_grant`); a domain-scoped or
OU/set-confined holder gets the bare 403 and a `console.denied` row. Reads keep Go's gates and (#542) also need an organization-wide grant of a gate permission (`storage_read_org_wide`; mutants `storage-read-scoped-*`, `scripts/dev/test-secfix11-mutants.py`). The
`*-scoped` goldens of those four routes are pinned in `platform/divergences.json` with reviewed
`platform/security/` expectations; mutants `storage-scoped-grant-{scan,reconcile,migrate,cancel}`
(`scripts/dev/test-secfix10-mutants.py`). Request bodies never supply ownership.
The sealed actor binds request transactions and operation receipts. Background
maintenance uses a dedicated worker credential.

Reconciliation commits reactivation, reimport and the final count separately.
A known rollback for one blob leaves earlier successful imports intact.
The S3 staging key and the `F08` receipt for `storage.reactivate_blob_v2` use the
same operation ID. The receipt commits with the GC state and any delayed
`blob.promote_verify` job. An unknown commit stops reconciliation before any
further imports or count update. HTTP returns 503 and the affected
`X-Operation-ID` for lookup under the verified actor. Keep the staged copy
available because the verification job may have committed.

Status derives the master address from shared S3 configuration, replacing an
explicit S3 port with 9333. The master client has Go's 30-second timeout and
accepts valid JSON even on a non-2xx HTTP status. A missing/bad cluster document
answers Go's 503; directory errors leave version/topology/volumes empty. Both
legacy map topology and modern SeaweedFS `DataCenters` arrays are projected (#321).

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
interrupted scan can retain its running row, as frozen Go does. HTTP inventory
ownership prevents Go from admitting a second copy of these on-demand jobs.

The gateway's `--test suite_serial_platform` includes `platform_storage_runtime`
and the nine-route `platform_jobs_storage` regressions. Native
`platform_storage_failures` tests lose the PostgreSQL connection before and after
reactivation commits, check receipt lookup and staging, and inject failed
checkpoints and final commits during scans and migrations. Use the documented disposable DSNs,
`REQUIRE_DB=1` and `--test-threads=1`. The shared Platform runner records the real
covered Go process behind the front door, fake S3 and (for status) master on
127.0.0.1:9333. Replay needs no Go upstream and asserts F08 proxy count zero.
Goldens under `tests/conformance/platform/goldens/storage-*` are create-only;
row companions observe committed mutations. Route mutants change real responses.

## Migration owner

The process `Runtime` owns starts, cancellation and startup observation. Admission
inserts source/target/status in one actor-receipted statement. Each run reads
source blobs with the primary `S3Store` credentials (`self.store.clone()`, #321);
target creation uses the `STORAGE_*` configuration. Provider labels and
case-sensitive target validation match Go.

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
Missing rows are 404; terminal/cutover and unowned transitional rows are 409, with
no status mutation. The run selects/persists its own `cancelled` outcome; a failed
terminal status write surfaces `500` instead of falsely returning `200 cancelled`
(#321). A 10-second join expiry is 503 and retains the live run and transitional row. Service shutdown
selects `failed`, rather than an admin cancellation. Local filesystem calls are
joined: dropping an async filesystem future can leave blocking work running.
Cooperative network waits observe cancellation, and row boundaries stop accepted
work. Cancellation racing a selected cutover is a 409 after the join.

Startup `recover` reads transitional rows before HTTP admission and logs them;
without Go's future exclusivity attestation it never reclaims another executor's
job. These are on-demand jobs admitted by the transferred HTTP routes, rather
than independently scheduled singleton workers; Go's idle process registry and
read-only startup observer may remain until Go deletion.

The migration recorder mounts an owned workdir at `/gofree-plat3b-target`; both
implementations write the same host `mailblobs` directory. `common::go_oracle`
supports per-case `--workdir` and a read-only owned-container descriptor probe.
The FIFO drain case observes an actual blocked target reader, records Go's 503
and unchanged row at response time, then releases it and observes terminal state.
Fixture cleanup joins native jobs even when comparisons fail.

Target query bytes preserve invalid UTF-8 through Go-compatible quoted errors. The AWS
backup target defaults to us-east-1 regardless of AWS_REGION; OSS signs with an empty
region. AWS requests use SDK operation query tags. Both HTTP and HTTPS `backup_s3`
targets upload through the seekable `TempFile` staging file (#321).

The late-cursor-error oracle temporarily replaces the assigned database's blobs table
with an ordered view that raises on a later row. Cleanup restores the table before
other fixture teardown. No production schema changes are needed.
