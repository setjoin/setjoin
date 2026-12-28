# Notes (E03 W0–W1, V012, #999)

`setjoin-notes` owns the Notes domain: canonical v1 document codec, SQL
contract catalog, typed read/write helpers over `setjoin-pg`, and the
`/api/notes/*` adapter in `setjoin-http-adapters` (`src/notes.rs`). The
feature switch `feature.notes` defaults OFF (missing/off returns 404); an
explicit `user_app_entitlements(app='notes', enabled=true)` row is also
required and Guests never receive Notes. A missing entitlement returns an
application-level 403 for concrete Notes routes and records a best-effort
`app_blocked` audit before any resource lookup.

## Schema and RLS (V012)

`sql/dbschema/V012__notes_notebooks_sections_pages.sql` creates five tables,
all `ENABLE` + `FORCE ROW LEVEL SECURITY`:

- `notes_notebooks` (standard or one quick-notes container per owner; title
  1..200; structural guards are triggers).
- `notes_sections` (notebook FK `RESTRICT`, unique `(notebook_id, position)`,
  one default section per notebook, `tree_version`).
- `notes_pages` (owner/notebook/section composite `RESTRICT` FKs, deferred
  self-parent FK, deferred unique sibling position, notebook-scoped
  `conflict_of_page_id` and owner-scoped `copied_from_page_id` `SET NULL` with
  detached-conflict base-revision cleanup, 256 KiB/2000-node/32-depth/8-list-depth
  canonical content with derived `search_text` ≤64 KiB, `revision`,
  categories ≤20 × 64 chars, six-token colour palette).
- `notes_operation_receipts` (PK `(owner_user_id, operation_id)`, 64-hex
  request digest, closed operation/outcome vocabulary, replay extras).
- `notes_audit_log` (append-only, closed 12-action vocabulary, zero RLS
  policies, worker-only SELECT/INSERT and identity sequence; app role has no
  privilege).

Policies restrict app reads/writes through `notes_account_active(bigint)`,
`notes_notebook_role(bigint, uuid)` and row ownership predicates (owner direct
branch on `notes_notebooks_select` for `INSERT ... RETURNING`; receipts require
an active Notes account). Helpers
live in `sql/reducers/notes_*.sql`. Deliver each change verbatim in a new
forward migration. V012, V015 and V018 are immutable. The same transaction performs data mutation,
`tree_version`/`revision` bumps, audit append (`notes_audit_write`) and
`app_notify` on the affected Notes channels; receipts make idempotent replays return
the first committed response shape and reject digest reuse with BZ339.

Account deletion hooks: `rust_admin_user_delete` and `scim_delete_user`
`PERFORM notes_purge_user(...)` before deleting the user row; the worker-only
retention sweep is `notes_prune_operation_receipts(integer)`.

## Reducers

- Core: `notes_notebooks_list`, `notes_notebook_create`, `notes_notebook_rename`,
  `notes_notebook_delete`, `notes_section_create`, `notes_section_rename`,
  `notes_section_delete`, `notes_tree`, `notes_page_get`,
  `notes_page_create`, `notes_page_save`, `notes_page_move`,
  `notes_page_copy`, `notes_page_delete`, `notes_search`.
- Quick-notes compatibility: `notes_quick_notes_ensure`,
  `notes_quick_page_create` (internal/E01 seam; not exposed by the W1 HTTP
  routes).
- Helpers: canonical codec, categories/title/colour/link validation, search
  pattern escaping, position allocation, receipt replay, audit writer.
- Error band: BZ334 no-oracle notFound; BZ335 invalid arguments with hint
  slug; BZ336 document/search ceiling; BZ337 import revision conflict;
  BZ338 tree version conflict with current version hints; BZ339 idempotency
  digest conflict; BZ340/BZ341 non-empty container; BZ342 quick-notes
  protection; BZ343 depth/subtree limit; BZ344 stale precondition; BZ345 unavailable attachment. See
  [reducer error codes](../../../../docs/reducer-error-codes.md#BZ334).

## Domain crate

`src/canonical.rs` mirrors the SQL codec/normalization rules byte-for-byte
(ASCII whitespace trim/collapse, NFC, link allowlist, title/category/search
bounds, derived search text) for early validation and deterministic tests.
`src/sql.rs` registers the SQL contracts (user-scoped/auth-pre-scope, standard
audit, `notes.*` reducer names). `src/lib.rs` exposes typed read/write helpers
using `TxFactory`; rejected contract failures stay typed. `src/tests.rs` and
`src/proptest_test.rs` cover codec/validation boundaries (deterministic
proptest, 256 cases, fixed seed).

## HTTP routes

Family 23 has 37 user-scoped registrations under `/api/notes`. E03 provides
`GET|POST /notebooks`, `PATCH|DELETE /notebooks/{id}`,
`POST /notebooks/{id}/sections`, `GET /notebooks/{id}/tree`,
`PATCH|DELETE /sections/{id}`, `POST /sections/{id}/pages`,
`GET /search`, `GET|PATCH|DELETE /{pageId}`,
`POST /{pageId}/move`, `POST /{pageId}/copy`. Writes require an
`Idempotency-Key` UUID header. JSON commands have a 512 KiB limit except for
import creation (2 MiB). Multipart uploads have separate limits below. Errors are RFC 9457 Problem
Details with `cache-control: no-store`: 404 `notes_not_found` (uniform for
missing/foreign), 400 slugs from the hint, 413 `notes_document_too_large`, 409
`notes_revision_conflict`/`notes_tree_conflict`/`notes_idempotency_conflict`
etc., 503 `notes_outcome_unknown` for unacknowledged commits. The OpenAPI
contract is `contracts/edge/modules/notes.tsp`; the edge route ratchet covers
the Notes operations.

## Verification

- `cargo test --offline --manifest-path server/Cargo.toml -p setjoin-notes`
  (unit + proptest; no database required).
- `cargo clippy --offline --manifest-path server/Cargo.toml -p setjoin-notes
  --all-targets --no-deps -- -D warnings`.
- PostgreSQL/pgTAP (requires a loaded disposable database): `sql/tests/notes_core.pg` (191
  assertions), `sql/tests/rls_notes.pg` (69 assertions, live RLS denial/allow
  via `scripts/guards/rls_coverage.py`), and
  `sql/tests/feature_toggle_registry.pg` (V335 digest).
- Concurrency proofs (require `REQUIRE_DB=1` and DB credentials):
  `notes_concurrent_stale_saves_create_exactly_one_conflict_copy`,
  `notes_concurrent_same_idempotency_key_replays_one_commit`,
  `notes_concurrent_moves_serialize_without_deadlock_or_duplicate_positions`,
  `notes_concurrent_page_creates_keep_unique_positions`,
  `notes_concurrent_save_and_delete_serialize_without_orphans` in
  `server/tests/conformance/tests/reducer_concurrency.rs`.
- Schema migration framing: `cargo test -p setjoin-schema`.

## E01 Quick Notes & Zero-Copy Mail Refs (V015, #998, ARCH-045)

`sql/dbschema/V015__notes_quick_notes_mail_refs.sql` adds
`public.notes_page_email_refs` (zero copied mail metadata, no FK to
`mailboxes`/`messages`, owner-only `ENABLE` + `FORCE ROW LEVEL SECURITY` with
`SELECT`/`INSERT`/`DELETE` only and no `UPDATE` policy or grant to
`setjoin_app`), extends `notes_operation_receipts` (`result_ref_id`,
`quick_page_from_mail`/`page_mail_ref_attach`/`page_mail_ref_detach`,
`existing`/`attached`/`detached`), and expands `notes_audit_actions()` to 14
events (`page.mail_ref_attach`, `page.mail_ref_detach`).

Live authorization resolves on every read through worker-owned
`SECURITY DEFINER STABLE` helpers `notes_mail_ref_can_read(bigint,bigint,bigint,timestamptz)`
and 5-arg `notes_mail_ref_resolve_one(uuid,bigint,bigint,bigint,timestamptz)`
(pinned `search_path`, no `PUBLIC EXECUTE`), requiring active Notes account,
`mail` entitlement, active mailbox lifecycle, owner or mail delegate
(`read`/`send_as`/`send_on_behalf`/`full_access`), non-deleted message, and
absence of active quarantine. Both `available` and `inaccessible` states carry
note-side `id` so tombstones remain detachable while omitting all mail metadata
when inaccessible.

E01 added six HTTP routes under family 23.
`GET /api/notes/quick`, `POST /api/notes/quick`,
`POST /api/notes/quick/from-mail`, `GET /api/notes/by-mail`,
`POST /api/notes/{pageId}/mail-refs`, and
`DELETE /api/notes/{pageId}/mail-refs/{refId}`. `BZ338` honors `hint_slug` so
cross-page attach conflicts return `notes_mail_ref_conflict`.

## Outlook imports

E02 (#1036, [V021](../../../../sql/DOX.md#outlook-imports)) adds eight routes
under the existing default-off entitlement gate. The accepted package is decoded
JSON with `targetMode` (`quick_notes` or `section`), both target IDs for a section,
and 1–500 items. Each item uses `sourceAccountKey`, `sourceItemId`, canonical v1
`content`, optional title, categories, color and strict RFC 3339 source timestamps.
Only canonical text and supported marks can enter pages. HTML input and
attachments are unsupported. Display strings containing tag-like markup are
quarantined with the original record for correction. Render all returned
strings as text, including owner-only raw fields. Source IDs never name files.
Native Outlook Classic parity remains unverified.

- POST `/imports` stages up to 2 MiB, depth 16, with at most five open batches
  per user. The server hashes the exact request bytes. Individual records may
  occupy up to 256 KiB. Duplicate packages are allowed with distinct operation IDs.
- GET `/imports` pages by creation time and batch UUID. GET `/imports/{batchId}`
  returns counts and status. GET `/imports/{batchId}/items` supports an ordinal
  cursor and optional state. Both lists accept `limit` from 1 to 100.
- POST `/imports/{batchId}/run` processes up to 50 pending records. POST
  `/imports/{batchId}/cancel` scrubs remaining records and counts them as skipped.
  Both require the batch's `expectedRevision`. The response's `revision` always
  refers to the batch. Use `status` to distinguish running and paused batches.
- PATCH `/imports/{batchId}/items/{itemId}` with the item’s `expectedRevision`
  and a valid replacement `record` requeues a missing or invalid record for the
  next run. Embedded mail references are quarantined. POST to the same item’s
  `/resolve` suffix with its revision and a resolution of `keep_existing`,
  `save_as_copy` or `apply_update`. Only `apply_update` accepts and requires a
  positive `expectedPageRevision`. Other resolutions must omit the field.
  Copies into a different shared notebook omit the original page ID.

Only the owner sees `importOrigin` on page detail and Quick Notes cards.
Search and tree omit it. Operation receipts replay the original metadata even
after retention. V021 keeps raw replay worker-only. The authorized replay
function checks the active owner, operation kind, request digest and any
batch and item IDs from the path. Shared editors cannot import into another owner’s notebook.
Test with `notes_e02.pg`, `rls_notes.pg`, the `notes_e02`
HTTP suite and the import race in `reducer_concurrency.rs`.

### Outlook import planning (E02 Stage A, #1036)

[`outlook_import::plan`](src/outlook_import/plan.rs) reuses the package limits
above. Keep one in-memory `Ledger` per tenant and owner, up to 500 committed
source pairs. Supply the trusted package origin and fresh owner, destination
and source grants. Private originals and shared copies use separate grants.
Embedded mail references stay quarantined.

`Batch::plan` reports one result per ordinal. Call `record_committed` only
after a confirmed create, then replan waiting rows. Retry with the same
ledger. Timestamp drift alone is a duplicate. Conflicts compare title, body,
categories and color with the last imported source. `correct` replaces one
failed record and reruns deduplication on the next plan.
[Synthetic tests](src/outlook_import/plan/tests.rs) cover this offline model.
V021 owns durable writes and live page comparisons. Outlook Classic parity
remains unverified.

[`outlook_import_recovery`](src/outlook_import_recovery.rs) tracks a SHA-256
digest of each sorted JSON record and its outcome. Keep one in-memory recovery
state per unique batch ID. Resume at the earliest unresolved ordinal. Call
`begin` before submission and `finish` only on a confirmed outcome. Reconcile
unknown writes before retrying. Permanent failures remain in the report.
For a committed shared page, `authorize_shared` checks the owner, current
member version and page rights on every grant or asset attachment. Recheck
under lock at publication. This adds no HTTP attachment support or live writes.

## Shared notebooks and attachments (V018, #1037)

V018 expanded family 23 to 29 registrations. A standard notebook can start shared through
`isShared` on creation. Only its owner may manage members and structure.
Viewers can read and search. Editors can save and create conflict copies
owned by the notebook owner. Each response uses current permissions. Author
labels require a real reference and directory visibility. Hidden or deleted
authors have no label. Private pages and mail remain independent. Copying
across the shared boundary requires explicit confirmation, source revision,
target ACL revision and selected attachment IDs. The destination has no
source pointer or mail references.

Membership and file lists require distinct grants. Only an owner or an
authorized editor can upload, and editors can remove only their own files.
Each effective change rotates the generation checked during download and
receipt replay. After revocation a retry fails with BZ334. When authorized
under a new grant the old key is obsolete (BZ339). Supply a new operation
only after a fresh decision. BZ344 means a stale precondition (412).
BZ345 means the canonical object is unavailable (503).

The [adapter](../../http-adapters/DOX.md) measures and hashes each private
spool, checks authorized replay before durable storage, promotes through
F16, and verifies live object size. One reducer publishes the page and all
references after locking blob and GC state. A failed batch creates no page.
The download handler resolves again after registration and before headers.
Session loss or a membership reduction interrupts pending object reads.

### Shared notebook guard (E04 Stage A, #1037)

[`shared_notebook_guard`](src/shared_notebook_guard.rs) plans owner changes
for internal members. Supply fresh membership and page access on every call.
Reads expose only directory-visible author labels. Edits credit the actor
and preserve ownership. Snippets accept only the matching shared copy.
Downloads recheck the actor, page, attachment and member ACL revision, so
regranting access leaves old entries invalid.

For a new page in an open section, the owner gets a plan only after the
whole batch passes quota, digest and stored-size checks. This in-memory
model leaves live grant IDs and atomic publication to V018. Isolated
OneNote comparison remains pending.

## Offline page edits (E06, #1110)

`src/note_offline_merge.rs` models one client's queue in memory for one
tenant, user and nonzero session epoch. Enqueue canonical page-save fields
with the observed server revision and a positive, strictly increasing client
sequence. A full queue rejects the new edit without evicting earlier drafts.

On each reconnect supply a fresh verified session, effective edit permission
for the exact page and a trusted head. Process edits in order within each
page. Denial, stale sessions, a head behind the base and revision overflow
leave the queue and head intact. Matching revisions advance the head and
return its previous fields. A newer head stays intact and the result carries
the complete local conflict copy with its source, actor, sequence and revisions.

Stage A has no live wiring. Keep durable drafts until the reducer confirms
the save or sibling creation under current permissions and the expected head.
`feature.notes` stays OFF.
## Sticky note sharing (E05, #1109)

Stage A in `src/note_share_copy.rs` plans a new shared page from a committed
private Quick Note. Supply the verified direct owner of both notebooks, a
current destination write grant and fresh snapshots in the same tenant.
Confirm both notebooks, the source page and revision, target section and
ACL version. Only canonical title, body and explicitly publishable categories
cross the boundary. Personal tags, local drafts and mail references stay private.

Keep `CopyPlan::provenance()` owner-only and separate from `CopyPlan::page()`.
The plan leaves the original intact and performs no writes. A future writer
must recheck access, versions and the fresh page ID in the insert transaction.

## Freeform canvas (E07, #1111)

`src/note_canvas_layout.rs` provides a separate Stage A preflight for one
authorized page. `validate_layout` checks finite document rectangles within
the canvas, unique object IDs and z-orders, and up to 2,000 objects. Canvas
sides and absolute edge coordinates are limited to 16,384 units. At most
64 tables share 16,384 grid slots. Each table permits 256 rows and 64 columns.
Rows omit slots covered by spans and must fill the grid exactly once.

Supply current, independently verified attachment IDs, lowercase SHA-256
digests and page counts. Each printout must contain every source page once,
including blanks, with the exact file digest and bounds inside its object.
All printouts share a 128-page limit. The result lists objects by top, left,
then ID, expanding each printout in ascending source page order.

`src/canvas.rs` reopens a trusted in-memory layout containing document
coordinates, layers, links, viewport and source IDs. Never send a snapshot
to a reader. Keyboard traversal, screen readers and export use top, left,
then block ID. Painting uses layer then ID. Search locates text, one-based
table cells, image descriptions or supplied recognition text, and one-based
printout pages including blank pages in the numbering.

Bind `Access` to the verified viewer on every operation. Check the containing
page, resolve each private original, shared copy and email reference separately,
and deny on failure. Mail requires both Notes and mail access. Keep distinct
sources in separate blocks. Hidden blocks and links to inaccessible targets
are omitted. Export returns a fresh filtered projection.

`tests/e07_canvas.rs` uses synthetic inputs only. Live authorization, storage,
UI and assistive technology, file rendering and native OneNote comparison
remain unverified. No runtime wiring or change to `feature.notes`.

## E08 Ink and recognition (#1148)

`src/ink.rs` replays strokes in strictly increasing sequence with finite
coordinates and pressure in [0, 1]. A drawing admits 4,096 IDs including
erased strokes, 8,192 points per stroke and 131,072 active points. Erase
requires an ID or a unique exact bounding box.

Recognition freezes the strokes or image bytes and their SHA-256 digest.
Corrections override machine text across retries. Errors and timeouts set
`RecognitionFailed` without losing the source. Each search checks the caller's
live access to each private original, shared copy or email reference before
matching, returning only authorized target IDs. The caller supplies the
resolver and must check both Notes and mail access for references.

`tests/e08_ink.rs` covers this in-memory contract. A live OCR engine, canvas
UI, SQL persistence and native OneNote ink parity remain pending.

## Recording bookmarks (E09, #1112)

`src/audio_marks.rs` models a synthetic recording in memory. The caller
supplies current access decisions through `Access`. Consent defaults to denied.
Start, resume and every captured chunk check recording consent. A media-only
share plan checks separate sharing consent and carries no note content.

Each note anchor keeps one offset in captured milliseconds. Seeking pauses
capture, resume appends at the end, and reopen starts paused at zero.
The caller resolves visible text separately for private originals, shared
copies and mail references on each read. Missing or revoked media blocks
playback and sharing while visible notes retain their offsets and show
`Missing` or `Revoked`.

`src/note_audio_anchor.rs` binds each block once to a recording ID, SHA-256
and original offset. Supply the verified actor and current page snapshot on
each call. Revalidation keeps binding order and reports `BrokenAnchor` for
unavailable blocks or media. Trims change only the projected playback time.
Seek checks verify the observed media and compare absolute drift against an
inclusive millisecond tolerance. The exact recording end is a valid mark.

`tests/e09_audio_marks.rs` uses synthetic inputs only. Live authorization,
device capture, playback, sharing, persistence and isolated OneNote comparison
remain pending. No SQL or runtime wiring is added. `feature.notes` stays OFF.

## Page recovery and protected sections (E10, #1113)

`src/recovery.rs` models one page in memory. Load trusted revisions in
increasing order, including retained content for deleted versions. Supply
fresh actor, section lock, page grants, policy and independent mail grants
on every call. Private originals are owner-only. Shared copies have separate
grants. Title, preview, search text, attachments and cache hits use the same
read check. Compare checks both versions and hides unauthorized mail IDs.

For protected history, load one `ProtectedPage` per tenant and page in
`src/protected_section_restore.rs`. Keep a `ProtectedSection` per verified
session and section grant. Each read, diff and restore requires the current
unlock handle, matching grant generation and fresh `UnlockedFor(actor)`
decision. Supply monotonic time. Only successful user operations renew the
idle deadline. Expiry, clock rollback and manual lock invalidate old handles
even after a new unlock. Revoke the gate on session or credential loss.

Restore requires the expected head, edit rights on both versions and live
access to every source mail reference. It rejects broader grants, retention
and legal holds. Success appends a live revision with current grants and
keeps all previous content. `tests/e10_recovery.rs` uses synthetic fixtures.
Live authorization, persistence, index and cache invalidation, server-side
preservation and native OneNote comparison remain pending. No runtime wiring
or change to `feature.notes`.

## OneNote preflight and import plan (E11, #1114)

`src/notebook_import_preflight.rs` adds a read-only Stage A check before
planning a live import. Pass the verified write scope, requested destination,
decoded inventory, current source grants and an independent lowercase SHA-256
manifest keyed by attachment ID. Use local ASCII identifiers and represent
links separately from literal text. Groups count toward the section limit,
depth counts the root and leaves, and repeated payloads count each time.
Scope, structure, path, resource, budget or digest errors reject the inventory.
A blocked report stops import. Otherwise review `LossyFallback` items and
`unsupported()` before proceeding. The report grants no write authority.

`src/onenote_import.rs` operates on one decoded notebook inventory in memory.
Supply opaque, notebook-unique item IDs, explicit parent IDs and placeholders
for missing or inaccessible items. Keep page text separate from quotations.
Supply fresh, trusted grants for private originals, shared copies and email
references independently. A denied quotation contributes only its item ID,
kind and diagnostic. Even an authorized email reference carries only its
message ID. Resolve it under live permissions when reading.

`preflight` classifies the root and every item before any writes. It orders
siblings by source ID, maps nested groups, sections and pages to stable target
IDs, and resolves links after both endpoints are available. Revision history
stays at source. `left_at_source()` lists every loss and reason, including
unavailable descendants, broken links and ambiguous IDs. A blocked root
yields `Blocked` and no writes. Any other loss yields `Partial`. `Complete`
means the plan covers every item, including matching receipts. It makes no
claim that pending writes have committed.

Keep one `ImportLedger` per destination account. One SHA-256 blob can back
multiple named page attachments. Record successful uploads with
`record_blob_committed` if they commit separately. Process `pending` in
order and call `record_committed` only after each item and its blob commit.
Replan with that ledger and current grants on retry. Matching receipts
suppress duplicate work. A changed payload under the same source identity
stays at source with `SourceChanged`.

Run `cargo test --locked --offline --manifest-path server/Cargo.toml -p setjoin-notes --test e11_onenote_import`.
Fixtures are synthetic. A real OneNote format parser, native parity (E12,
#1149), durable receipts and live server, blob storage and SQL wiring remain
pending. The module has no runtime entry point and leaves `feature.notes` OFF.

## Quick capture and task links (E13, #1038)

[`capture`](src/capture.rs) models synthetic captures in memory. Use the
[Stage A guard](#capture-guard-e13-stage-a) on every lookup.
Preview the destination and copy scope before confirming. Quick text and
selected web text are plain text only. The trusted clipper binds a selection
ID to text and an HTTP(S) URL with an ASCII DNS host and simple path.
Markup, credentials, ports, queries, fragments and percent escapes are rejected.
Render as text. A changed or inaccessible selection hides the entire clip.

File, mail and task references copy no content. A note can create a task
with a link to a private original or shared copy. Check each source separately
from the result, including mail access. Lost access hides the source and
editors can detach it. Retries cannot reattach a detached link.

Live authorization, browser clipping, durable offline storage, SQL and task
writes, UI and native OneNote/Outlook Classic comparison remain pending.
`feature.notes` stays OFF.

### Capture guard (E13 Stage A)

[`capture/guard.rs`](src/capture/guard.rs) binds fresh grants and source
projections to the verified tenant, ledger and actor. Use a unique ledger ID
per lifetime. Rotate the destination grant generation on permission or
audience changes. A changed generation requires a new preview and operation ID.
Invalid or mismatched references yield `View::Unavailable` on read. Plain text
is limited to 64 KiB and 20,000 Unicode scalar values.

Each ledger admits 256 actor-scoped operations including offline reservations.
At capacity only existing keys can retry. Exact replays return `Duplicate`
with the original location after access checks. Changed requests conflict.
`offline_failures` lists only the caller's pending operation IDs. Synthetic
coverage lives in [unit tests](src/capture/tests.rs) and [E13](tests/e13_capture.rs).

## Cross-system references (H07 Stage A, #1190)

`src/cross_ref_relink.rs` verifies a proposed mapping against a trusted
inventory in memory. Supply a positive authenticated tenant ID and separate
pinned HTTPS origins without ports or trailing slashes. Use opaque resource
paths without bearer secrets. Absolute URLs and root-relative paths share a
key within each system. Paths accept only unreserved ASCII segments and
exclude dot segments, escapes, queries and fragments.

`verify` returns one operation per mapped source in inventory order and
reports every unmapped live occurrence verbatim. A share requires explicit
reissue with the same or narrower audience and a fresh path. Preserve old
revocation times and revoke replaced links when applying a reissue. Check
live permissions and issue credentials separately. Stage A performs no writes.
## Quick Notes convergence (E14, #1115)

Stage A uses [`DualSync`](src/note_dual_sync.rs) to simulate two devices
starting from one trusted private note. Supply the verified tenant, user and
note on every call. Revisions range from 1 through 2^53 − 1. A plain text
update must fit 64 KiB and 20,000 Unicode scalar values.

`write` requires the current revision and returns a complete replacement
for the peer. Keep rejected drafts. Replay deliveries in any order within
the same pair. A delete covers edits its author saw. A concurrent edit
remains available in `DeleteVsUpdate` alongside the tombstone. Conflicts
block writes and tombstones cannot be restored. `verify_convergence`
requires both latest deliveries and can return an unresolved conflict.

Inline unit tests cover synthetic deliveries only. Live sync, durable
storage and conflict resolution remain outside Stage A. `feature.notes` stays OFF.

## Out of scope (W2+)

Tier-2 external search and release
registry compatibility digests.
