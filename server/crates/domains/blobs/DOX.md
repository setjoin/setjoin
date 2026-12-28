# Blobs and attachments (F16, #265)

The Blobs crate owns F16 HTTP in `src/http/`, conditional streaming in
`src/content.rs`, S3 in `src/store.rs`, retention in `src/retention.rs` and
cleanup policy in `src/gc.rs`. [Deferred promotion](#deferred-promotion) runs in
`src/promotion.rs`. The gateway binds verified principals and
credentials to the database interfaces. PL/pgSQL remains authoritative.

## Office handoff and version restore

The Stage B [blob guard](src/office_handoff.rs) checks a pinned Drive head
against a fresh write grant for the authenticated actor. Resolve the tenant,
owner, space, file, document generation, grant generation, filename and MIME
from trusted state. Pass `None` on denial, deletion or uncertainty.

For P09–P11 (#1066–#1068), pass `handoff` the producer's lowercase SHA-256,
length, scoped reference with a newer Drive version ID and received bytes.
The guard checks the final extension and exact MIME. It accepts nonempty
DOCX up to 20 MiB, XLSX up to 4 MiB and PPTX up to 32 MiB. The manifest
preserves order and repeated 4 MiB chunks, with a possibly shorter last chunk.

For P03 (#1061), pin a readable older revision from trusted history. Pass
`validate_restore` that pin independently of the fetched manifest and bytes.
It checks the complete reference, whole digest, lengths and every chunk.
The guard performs no I/O. Office still owns package admission. Drive must
recheck authority, protections and head atomically before appending a version.

## File cutover recovery

H10 Stage A (#1169) uses [FileCutover](src/file_cutover_revoke.rs) in memory.
Create one verifier per trusted tenant, space and cutover epoch. Load known
revocations and baseline adds, then replay each file's revisions in order.
Adds and updates carry the full grant set. A revoke takes effect immediately
for that file and grant ID, even before an add or across delete and recreation.
Use a fresh grant ID for a reissue.

Supply blob ownership independently of the event scope. Compare the complete
scoped inventory of measured SHA-256 values against one physical copy per
live digest. Check `Reconciliation::matches()` for missing and extra copies
even when totals agree. This offline check has no storage or authorization
side effects.

## PST source manifest (EX13-21, #1569)

The [guard](src/pst_source_manifest_guard.rs) verifies the full archive and
the [V029](../../../../sql/DOX.md#exchange-retention-quotas-and-pst-import-v029)
SHA-256 over the binary source digest followed by ordered record digests.
Supply a fresh tenant, company, mailbox, owner, batch and grant generation
binding on each call. Pass `None` on revocation or uncertainty. Resume from
the committed receipt prefix. Exact replays preserve counts. Digest mismatches
and invalid items count toward the job limit, including the first excess
item that stops progress. The caller owns decoding, authorization and writes.

## Selection and admission

Edge selects three F16 registrations. GET and PUT use `/api/blobs/{sha256}`.
GET also serves `/mail-attachment/{sha256}` at the root. GET admits HEAD.
No adapter forwards a consumed body or an attempted mutation.

The host checks member admission and mints a scoped `UserPrincipal` through
`TxFactory` before accepting uploads or opening bytes. A client cache is
never an authority for restoring mail after a database rollback. See the
[backup contract](../../backup/DOX.md#application-recovery).

`PolicyGateHttpAdapter` admits the dedicated attachment transfer surface.
`admit_attachment` verifies its token. The handler checks the signed digest,
mailbox scope, current device and revocation state, prefetch policy generation
and owner or delegated authority before reading S3 or returning a validator.

`DB_DSN` serves requests. The host uses a dedicated `DB_WORKER_DSN` for
the explicitly authorized worker contracts and maintenance. Actor-scoped
queries derive identity from verified context. Database rules R1–R4 apply.

## Transactions and storage

The host passes a verified user, an operation ID and a typed
`ACCOUNT_UPLOAD` contract to `run_user_write_contract_pipelined`.
`blob_upload_account` commits the caller's charge, GC reactivation, durable
promotion work and any state changes in one transaction. An unknown commit
returns 503 without a lookup ID and retains staging for reconciliation.

PUT uses a 100 MiB bounded exclusive 0600 spool, then streams the temporary
object. Hash mismatch and reducer rollback remove only that temporary key.
After commit the request keeps staging if verification is pending or recovery
cancellation is uncertain. Canonical content is shared and is never compensated. The reducer
owns quota, charge and reclamation arming. `BLOB_RECLAIM_GRACE_MINUTES` defaults
to 1440 for nonpositive or invalid input. `BLOB_USER_QUOTA_BYTES` defaults to zero.
Cross-user dedup preserves the first uploader's charge.

`WORM_MODE` (`governance` or `compliance`, `WORM_RETENTION_DAYS` default 2557)
arms Object Lock retention on the canonical key. The handler enqueues
`blob.worm_arm` before `blob_upload_account` and applies retention inline after
promotion. A successful lock records the expiry and a core audit. A refusal
expedites the same work item for `WormArmConsumer` and keeps the successful 201
response. Invalid mode or days returns `500 upload failed` before storage.

## Deferred promotion

The [promotion policy](src/promotion.rs) handles `blob.promote_recover` after a
crash and `blob.promote_verify` after a delayed delete. Validate the bare
lowercase SHA-256 and the [V293 staging key](../../../../sql/reducers/blob_gc.sql)
(`tmp/blob-upload/` followed by 16 to 64 lowercase hex digits) before reading
blob state or accessing storage. Invalid payloads go to the dead-letter queue.

For an active blob, check the canonical key first and use a server-side copy
only if it is missing. HEAD and copy failures use the durable retry path.
An absent or purging blob skips both operations. Both paths require the
current claim to complete and a fresh committed read to confirm that neither
job kind has pending or leased work for the exact staging key. Only then may
the worker delete staging with `delete_blob_checked`. A refused or failed
delete leaves the key for the [abandoned staging sweep](#mark-and-sweep-s3-blob-gc-550-v292-551-v293).

The [worker adapter](../../worker-adapters/DOX.md#deferred-blob-promotion)
binds `PromotionStore` to one claim. Lease loss stops further work and wakes
pending reads and object operations. A queue settlement already in progress
returns its fenced result. Acknowledged completion ends renewal, while
supervisor cancellation still stops cleanup. Database errors propagate.
No promotion transaction spans an S3 call.

## Read paths

[Chat preview images](../chat/DOX.md) use `S3Store::unfurl_image` after
the global preview-cache check. Each GET or HEAD fetches the complete object.
Missing objects and interrupted reads return an error to the Chat adapter
before it sends HTTP headers. See `suite_chat` tests under `chat_messages::image_`.

Blob GET checks the actor's mail attachments and linked personal contact photos.
Unknown or malformed hashes return 404. Malformed URL encoding returns 400 before
storage access. Cold objects smaller than 10 MiB buffer once, falling back to
streaming if the buffered read fails after `head_object`. The cache has a
10-minute TTL, a 512 MiB bound and replacement accounting. Larger objects stream
with bounded reads and response-owned cancellation. HEAD emits no body.

Blob reads omit ETag. Cold, cached and streamed reads apply validator
precedence and ranges using S3 `Last-Modified` metadata (#296). The SMTP raw-object reader also accepts
legacy S3 timestamps with padded days, abbreviated years, one-digit hours and
fractional seconds. The GMT date and weekday must agree. Single, suffix,
open and multipart ranges, invalid and disjoint ranges, empty objects, zero
suffix and excessive aggregate ranges have direct HTTP tests. Multipart
responses open S3 parts lazily, without buffering the whole representation.

The dedicated `/mail-attachment` bearer uses HS256 kid and HKDF-SHA256
separation in shared authz. `JWT_MAIL_ATTACHMENT_SECRET` falls back to
`JWT_SECRET`. `JWT_MAIL_ATTACHMENT_PREVIOUS_SECRET` verifies the retiring key.
Every request repeats origin JTI/family/watermark, fingerprint/platform/wipe,
effective offline-policy generation and blob ownership checks. Responses retain
a strong ETag, attachment disposition and sandbox.
Live S3 size is checked independently of the shared small-object cache. A missing
object or size mismatch returns plain 404 before immutable headers are set.
Conditional and range reads are native (#419), including strong/weak ETag lists,
validator precedence, If-Range, single/suffix/open/multipart ranges, HEAD and 416.
This immutable route supplies no modification time. Date
validators do not replace its strong hash ETag. Authority checks precede every
conditional/range response, including 304. Multipart boundaries are independently
validated 60-hex values. S3 parts open sequentially as
the response is consumed and cancellation drops the current read. Delegates are native through `setjoin_authz::mailbox::can_read` (#419).
The request credential sets authenticated user scope for FORCE-RLS grants.
Delegates need `read` or `full_access` on the exact selected shared mailbox.
Submission and calendar permissions alone deny access. Each request rechecks grants, so revocation
denies the next range or conditional read before any bytes or 304. Only attachments on the exact selected mailbox qualify. Redemption checks the
enabled actor, enabled mailbox, lifecycle, live grant and non-deleted message
including its partition timestamp. Delegated responses use `private, no-store`.
Matching personal transfers keep immutable caching.
Normal `/api/blobs` accepts an owned mail attachment or an avatar
linked through the user's personal address book and verified by
`blob_uploaded_by`. An upload alone gives no download authority. Deduplicated
uploads record each additional uploader without a second quota charge. Only the
linked contact is a GC root for its photo.
JMAP permits a sender to stage a new, actor-owned upload. Download and
transfer redemption independently check current attachment read authority.
The standard verifier never accepts this narrow token on ordinary routes.

## Object storage

S3 uses `S3_ENDPOINT`, `S3_BUCKET` (mailblobs), `S3_ACCESS_KEY`, `S3_SECRET_KEY`,
`S3_SECURE`, and corresponding `MINIO_*` fallbacks. Missing/partial credentials
are anonymous. Scheme-less loopback defaults to HTTP. Remote
endpoints require TLS. Scheme/secure conflicts fail startup. Private CAs use the
system trust store. Object operations use bucket-region discovery and SigV4.

## Verification

Run `cargo test --locked -p setjoin-blobs` from `server/` for domain behavior.
The [promotion tests](tests/promotion.rs) inject queue, lease and storage
failures. Run the `blob_mark_and_sweep_gc::stress_e_` and `stress_f_` recovery
cases in `suite_misc` for delayed verification and post-commit restart.
Run `suite_blobs` through the server test lane with
`REQUIRE_DB=1` and disposable PG17 clones. The tests use loopback HTTP, the
real adapters and reducers, distinct request and worker credentials and
a local storage peer. Each request checks the status, headers,
bytes or JSON, scoped PostgreSQL rows, audit and notifications. Generated
fields are bound to the request window, actor or related rows.

The storage peer verifies signed object requests, staged bytes, promotions,
cleanup and retention. Transfer cases check validator precedence, parts,
stream interruption, cached reads and grant revocation. [Storage tests](../../../bins/setjoind/tests/blob_store.rs)
cover bucket regions, anonymous requests and isolated private CA trust.
Use `suite_serial_drain` and the `suite_misc` GC, startup and dispatch
cases for worker and router coverage.

## Security (#531 F3, #549, #551)
Before readiness, `WorkerSupervisor::boot` verifies that the worker credential
can see roots across tenants. Without that privilege startup fails closed.
See `blob_cleanup_refuses_a_credential_without_bypassrls`.

See [RECEIPTS.md](RECEIPTS.md) for recovery evidence, protected audits and WORM retry handoff (#419).

## Mark-and-Sweep S3 Blob GC (#550 V292, #551 V293)

The supervisor schedules `blob-cleanup` (alias `blob-gc`). `BLOB_GC_MODE`
overrides `blob_gc_config.mode`. Off skips cleanup and shadow marks only.
Live mode queues previously committed purges first, claims new candidates
and appends successful claims before starting deletion. Invalid WORM
settings stop the sweep.

The host adapter `crates/worker-adapters/src/blob_gc.rs` commits the claim, then takes
the digest advisory lock and `FOR UPDATE OF s, b`. A fresh READ COMMITTED
statement checks live, hold and retention roots. A new reference
reactivates the row. The current schedule owner, fencing token and unexpired
lease are checked under a shared row lock held through deletion. The domain
bounds version-aware deletion at 5 seconds, HTTP at 4 seconds and the host
bounds idle time in the transaction at 8 seconds. Transient failures leave
purging rows retryable. Object Lock refusals restore retention through the
audited reducer.

Orphan cleanup rechecks roots under lock. Staging cleanup requires a known
timestamp at least 24 hours old for every version and delete marker plus an
acknowledged check for pending or leased promote work. An uncertain lookup
or failed delete defers that key for retry. While the lease and time budget
permit, cleanup continues with other keys and orphaned extracted text before
reporting the deferred count to the supervisor. Cancellation stops new work.
See `bins/setjoind/tests/blob_mark_and_sweep_gc.rs` and `tests/garbage_collection.rs`.

## Notes attachment transfer (V018, #1037)

[Notes](../notes/DOX.md) supplies a measured private spool to
`publish_spool`. The staged object follows F16 accounting, retention and
promotion. Preserve staging on unknown accounting or pending recovery.
A committed `notes_page_attachments.blob_sha256` is an independent GC root.
Membership loss never removes that reference. The adapter obtains a fresh
canonical size and uses `serve_live_ranges` without the small-object cache.
Its cancellation token interrupts each pending frame, including a lazy
multipart part open. Dropping the response releases the registration.
