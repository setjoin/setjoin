# Blobs, attachments and recovery uploads (F16, #265)

The Blobs crate owns F16 HTTP in `src/http/`, conditional streaming in
`src/content.rs`, S3 in `src/store.rs`, retention in `src/retention.rs` and
cleanup policy in `src/gc.rs`. The gateway binds verified principals and
credentials to the database interfaces. PL/pgSQL remains authoritative.

## Selection and admission

Edge selects the ten F16 registrations. Blob and recovery paths mount under
`/api` and `/mail-attachment` is root-pinned. GET also admits HEAD.
No adapter forwards a consumed body or an attempted mutation.

The host checks member admission and mints a scoped `UserPrincipal` through
`TxFactory` before accepting uploads or opening bytes. Recovery also checks
the session denylist. Missing, cold or revoked state denies the request before
the readiness check. An unavailable control plane, missing storage on a
storage-backed route or missing receipt verifier on begin returns 404 after
admission. A verified raw item still needs a working scanner for finalization.

`PolicyGateHttpAdapter` admits the dedicated attachment transfer surface.
`admit_attachment` verifies its token. The handler checks the signed digest,
mailbox scope, current device and revocation state, prefetch policy generation
and owner or delegated authority before reading S3 or returning a validator.

`DB_DSN` serves requests. The host uses a dedicated `DB_WORKER_DSN` for
the explicitly authorized worker contracts and maintenance. Actor-scoped
queries derive identity from verified context. Database rules R1–R4 apply.

## Transactions and storage

HTTP mutations call their reducers through `setjoin_pg::run_receipted_command`.
Its trusted `$1` to `$3` are mailbox, actor and operation ID. Targets start at
`$4`. Data, audit, state, notifications and the operation receipt commit
together. A definite rollback uses the reducer's error classification.
Unknown returns 503 with `X-Operation-ID`. Use `lookup_command` to resolve the
outcome before inferring success from deduplication or a no-op.

| HTTP operation | Reducer and external effects |
| --- | --- |
| Blob PUT | Upload random `tmp/blob-upload/<32 hex>` object, verify measured SHA-256, call `blob_upload_account` (atomically enqueuing `blob.promote_recover` / `blob.promote_verify`), copy to canonical hash, cancel `blob.promote_recover`, remove temp object when no `blob.promote_verify` is pending. |
| Recovery begin | Verify receipt and inventory, call `mail_recovery_upload_begin`. Session, items, reservation budgets, idempotency and consent audit commit atomically. |
| Chunk PUT | Write deterministic quarantine key, call `mail_recovery_upload_chunk_record`. Row and both offsets are atomic. Exact replay writes nothing. |
| Item commit | Assemble verified chunks to an exclusive 0600 file, upload canonical object, call `mail_recovery_upload_item_verify`. Remove quarantine keys only after acknowledged commit. |
| Finalize | Read verified raw item, require scanner, parse MIME, call `mail_recovery_artifact_quarantine`. Artifact, session, ledger, audit and incident notification commit atomically. |
| Abort | Call `mail_recovery_upload_abort`. Delete returned keys after acknowledged commit. Chunk rows remain for cleanup, including failed deletes. |
| Fork consent | Call `mail_recovery_fork_consent`. Lock the artifact, check the device and affected-user or full-delegate authority, then record consent and audit. Repeat preserves the first consent. |

PUT uses a 100 MiB bounded exclusive 0600 spool, then streams the temporary
object. Hash mismatch, reducer rollback or promote failure removes only that
temporary key. Canonical content is shared and is never compensated. The reducer
owns quota, charge and reclamation arming. `BLOB_RECLAIM_GRACE_MINUTES` defaults
to 1440 for nonpositive or invalid input. `BLOB_USER_QUOTA_BYTES` defaults to zero.
Cross-user dedup preserves the first uploader's charge.

`WORM_MODE` (`governance` or `compliance`, `WORM_RETENTION_DAYS` default 2557)
arms Object Lock retention on the canonical key. The handler enqueues
`blob.worm_arm` before `blob_upload_account` and applies retention inline after
promotion. A successful lock records the expiry and a core audit. A refusal
expedites the same work item for `WormArmConsumer` and keeps the successful 201
response. Invalid mode or days returns `500 upload failed` before storage.

Chunks accept the canonical signed-64-bit Content-Range grammar and at most
256 KiB. Reads constrain session, item and chunk to the sealed uploading actor.
After a known record rollback, probe the same owned coordinate. Only proven
absence permits deletion. A failed probe or unknown commit retains the object.
Item commit checks ordering, contiguity, every chunk digest/length and assembled
digest/length. The temporary file is removed on return or cancellation.

Finalization repeats the actor-owned raw-item read. A terminal replay returns the
existing artifact without S3 or scanner I/O. Raw reads are bounded at 50 MiB.
`ClamAV` mirrors `nINSTREAM`, 4096-byte frames, a 30-second deadline and connection
cache, using TCP or Unix sockets. Scanner failure writes nothing. Infection and
malformed MIME become rejected artifacts through the same reducer. The MIME
projection retains raw transfer encoding, converts declared charset and
bounds text/HTML fields at 64 KiB. Parsed message dates retain the existing validity window.

Begin and fork commands accept one JSON object up to 1 MiB. Input names are
case-sensitive. Reject unknown or duplicate fields, invalid UTF-8, unpaired
surrogates, trailing input, positional arrays in place of objects and null
strings. Apply the same rules to the receipt, its claims and blob digests,
and inventory entries. The signed receipt retains its canonical representation.
Parse nonzero UUIDs with `setjoin_contracts::ids::parse_nonzero_uuid`.
Consent uses the shared BZ003 denial text. A foreign abort gets a generic
500 and foreign chunk, commit and finalize get a generic 400. A terminal
abort gets BZ002/403. A repeated abort retains the first audit and terminal state.

## Read paths

[Chat preview images](../chat/DOX.md) use `S3Store::unfurl_image` after
the global preview-cache check. Each GET or HEAD fetches the complete object.
Missing objects and interrupted reads return an error to the Chat adapter
before it sends HTTP headers. See `suite_chat` tests under `chat_messages::image_`.

Blob GET checks the actor's mail attachments and linked personal contact photos.
It also checks HR receipt requester, approver, governed-role and super-admin access.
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
the immutable cache policy, strong ETag, attachment disposition and sandbox.
Live S3 size is checked independently of the shared small-object cache. A missing
object or size mismatch returns plain 404 before immutable headers are set.
Conditional and range reads are native (#419), including strong/weak ETag lists,
validator precedence, If-Range, single/suffix/open/multipart ranges, HEAD and 416.
This immutable route supplies no modification time. Date
validators do not replace its strong hash ETag. Authority checks precede every
conditional/range response, including 304. Multipart boundaries are independently
validated 60-hex values. S3 parts open sequentially as
the response is consumed and cancellation drops the current read. Delegates are native through `setjoin_authz::mailbox::can_read` (#419).
The request credential sets authenticated user scope for FORCE-RLS grants. Read,
send_as, send_on_behalf and full_access admit the exact selected shared mailbox,
while manage_calendar alone does not. Each request rechecks grants, so revocation
denies the next range or conditional read before any bytes or 304. Own attachments
remain readable across the actor's mailboxes even with another account selector.
Normal `/api/blobs` accepts an owned mail attachment, an authorized HR receipt
or an avatar linked through the user's personal address book and verified by
`blob_uploaded_by`. An upload alone gives no download authority. Deduplicated
uploads record each additional uploader without a second quota charge. Only the
linked contact is a GC root for its photo.
JMAP HTTP upload/download/recovery reuse the same foundation read gate.
The standard verifier never accepts this narrow token on ordinary routes.

Recovery incident listing calls `mail_recovery_user_incident_list` with the
verified principal through `TxFactory`. The handler ignores an invalid limit query.

## Recovery cleanup worker

The explicit `mail-recovery-cleanup` schedule runs at startup and hourly,
independent of intake. The domain expires uploads and visits the oldest 256
terminal chunks. The gateway locks the exact terminal row and verifies the
schedule lease before a bounded S3 remove. Only an acknowledged removal
permits `mail_recovery_chunk_cleanup_complete`. Deferred deletes and failed
acknowledgements are reported to the supervisor and retry idempotently.

S3 uses `S3_ENDPOINT`, `S3_BUCKET` (mailblobs), `S3_ACCESS_KEY`, `S3_SECRET_KEY`,
`S3_SECURE`, and corresponding `MINIO_*` fallbacks. Missing/partial credentials
are anonymous. Scheme-less loopback defaults to HTTP. Remote
endpoints require TLS. Scheme/secure conflicts fail startup. Private CAs use the
system trust store. Object operations use bucket-region discovery and SigV4.
Recovery readiness requires `CONTINUITY_SIGNING_KEY_FILE` (clean absolute path,
one Ed25519 PKCS#8 PEM block) and `CONTINUITY_SIGNING_KEY_ID`. The receipt verifier
uses canonical field order, sorted blob IDs and empty-blobs-null canonicalization,
180-day maximum age plus five-minute skew, account/eligibility/artifact bindings
and complete bounded inventory. `CLAMAV_ADDR` configures finalization's scanner.

## Verification

Run `cargo test --locked -p setjoin-blobs` from `server/` for domain behavior.
Run `suite_blobs` and `suite_recovery` through the server test lane with
`REQUIRE_DB=1` and disposable PG17 clones. The tests use loopback HTTP, the
real adapters and reducers, distinct request and worker credentials and
local storage and scanner peers. Each request checks the status, headers,
bytes or JSON, scoped PostgreSQL rows, audit and notifications. Generated
fields are bound to the request window, actor or related rows.

The storage peer verifies signed object requests, staged bytes, promotions,
cleanup and retention. Transfer cases check validator precedence, parts,
stream interruption, cached reads and grant revocation. [Recovery incident tests](ORACLE.md) check user visibility. Other recovery cases
check idempotency, reservations, artifact ownership and scanner frames.
Use `suite_serial_drain` and the `suite_misc` GC, startup and dispatch
cases for worker and router coverage.

## Security (#531 F3, #549, #551)
Before readiness, `WorkerSupervisor::boot` verifies that the worker credential
can see roots across tenants. Without that privilege startup fails closed.
See `blob_cleanup_refuses_a_credential_without_bypassrls`.

See [RECEIPTS.md](RECEIPTS.md) for operation receipts, protected audits and WORM retry handoff (#419).

## Mark-and-Sweep S3 Blob GC (#550 V292, #551 V293)

The supervisor schedules `blob-cleanup` (alias `blob-gc`). `BLOB_GC_MODE`
overrides `blob_gc_config.mode`. Off skips cleanup and shadow marks only.
Live mode queues previously committed purges first, claims new candidates
and appends successful claims before starting deletion. Invalid WORM
settings stop the sweep.

The host adapter `crates/worker-adapters/src/blob_gc.rs` commits the claim, then takes
the digest advisory lock and `FOR UPDATE OF s, b`. A fresh READ COMMITTED
statement checks live, quarantine, hold and retention roots. A new reference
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
