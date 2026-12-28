# Notes

[Runtime contracts and verification](RUNTIME.md) cover V012–V021, RLS,
reducers, HTTP, Quick Notes and shared notebooks. `feature.notes` stays OFF.

## Outlook imports

See [E02 routes and owner-only metadata](RUNTIME.md#outlook-imports).

### Outlook import planning (E02 Stage A, #1036)

See [batch planning and recovery](RUNTIME.md#outlook-import-planning-e02-stage-a-1036).

## Shared notebooks and attachments (V018, #1037)

See [V018 publication and revocation](RUNTIME.md#shared-notebooks-and-attachments-v018-1037).

### Shared notebook guard (E04 Stage A, #1037)

See [membership and attachment checks](RUNTIME.md#shared-notebook-guard-e04-stage-a-1037).

## Stage B guards (E05–E07, #1109–#1111)

[`stage_b_guard`](src/stage_b_guard.rs) extends the in-memory checks below.
Supply fresh access after Notes admission. Recheck grants and versions and
persist receipts with writes in the reducer. No routes or live writes change.

- `authorize_copy` requires a live target, owner confirmation and matching ACL.
  Resolve revoked spaces to `None`. Only selected attachments and non-mail hidden
  references with independent grants for the exact source and destination can
  transfer (eight total). Keep transfer IDs, source provenance and its SHA-256
  private. Share only `copy().page()`.
- Capture `Version` before editing. SHA-256 covers the exact title, JSON bytes,
  color and ordered categories with length prefixes. Keep one `RecoveryLedger`
  per session and page for up to 128 operations. A revision or digest mismatch
  preserves the draft for explicit merge, keep-both or discard. Reconnect to
  review a changed head. Retry the same operation and decision for a receipt.
  Keep durable drafts until the save or sibling creation commits.
- `validate_print_layout` checks the canvas and tables, positive margins,
  printable area and the 128-sheet limit at one point per canvas unit.

Run the Notes unit tests matching `stage_b` for all three guards.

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

Stage B [onenote_preflight](src/onenote_preflight.rs) requires a live owner
grant per batch. Keep all source items on failure, including quarantined
ordinals. Protected recovery requires the original E10 unlock epoch.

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

## ERP refs

Revoked links show tombstones.

## Out of scope (W2+)

Tier-2 external search and release
registry compatibility digests.
