# Recording transaction/publication adapter

Reserved package setjoin-recording at server/crates/domains/recording; authored privately. Path-only dependencies are the exact retained contracts and db sources in MEETING-ADAPTER-ALLOCATION-02. Qualification copies that tree without editing its retained crate sources. Only the private workspace members list adds this crate.

The recording wrapper reuses CommitObservation/ConnectionDisposition, not TransactionLifecycle or its unrelated accepted_contract. RecordingStore::transact is an injected serialized transaction boundary: operation identity lookup by operation ID, locks, authorization and final fence held through commit, rollback on every closure error, and clean connection per receipt lookup. RecordingTx exposes exact retained facts, trusted content verification, reference lock, atomic publication bundle, immutable evidence append and commit fence. These are explicit driver obligations, not a claim that DTO equality or public flags establish authorization. The test fixture supplies these obligations in memory; it is not a PostgreSQL implementation.

PublishRecording::plan verifies fresh exact content/publication, actor/scope and capture/participant generations. ReferenceState::plan attaches the immutable reference once. The transaction stages node/version/reference/Ready/journal/audit/event together. A previously journaled identical request returns the original receipt after current authorization and fence; changed input refuses. Ready without its original journal reconciles and never fabricates a receipt. Lookup opens a separate clean transaction; missing data never permits capture/resend. Unknown commit suppresses all staged output, quarantines the original connection and retains staging. Known terminal responses require reset verification; only known committed receipt returns RemoveAfterAcceptedCommit. No physical deletion, external effect or download capability exists here.

Provider evidence must already be authenticated by a trusted observer. Immutable contradictory observations remain retained and reconciliation-required; no auto-clear or provider business settlement. Authority/reference generation values are bounded to BIGINT at this adapter boundary. ReferenceState's hold semantics permit attach while held; trusted verifier additionally enforces the applicable publication hold policy. Replays return receipts and grant no fresh content access.

Self-review uses the installed review-agent procedure, inspecting complete source and serialized fixture. Qualification compiler version and exact source/trait/test/recipe hashes are recorded in the sibling run evidence. Production Rust1.97.1 qualification is a distinct claim from whichever installed compiler runs these tests.

Unqualified production work: real serialized driver/reset verification and commit-response classification; schema/role/workspace adoption; trusted verifier/observer; membership/live ACL/holds/retention/GC; media stop/cancellation; actual C01-C03 participants/SYS-05. No full-slice acceptance or runtime activation.

Successor after coordinator P1/P2 review: persisted reconciliation_required is read under the same operation lock before both publication and journal lookup. While set, no receipt or staging-cleanup permission is returned; journal/projection/evidence remain intact. There is no clearing API. Evidence and flag share one atomic transaction; ambiguous commits require a new clean lookup. OperationId must be nonzero and original issuance positive and BIGINT-bounded, and both must match the retained committed operation. Prior13-test version is preserved separately; five affected tests qualify this successor.

## Screen sharing and remote control

In [ScreenShareControl](src/screenshare_control.rs), the host assigns the presenter.
Only the active presenter can approve remote input. Both the host and presenter
can stop the presentation, deny a request or revoke control. A requester can
cancel their request and a controller can release control.

Keep each queued command's original fence. Presenter revocation accepts epochs
from the start of the presentation through the current epoch, inclusive.
Control revocation uses the same rule for the current request or grant.
Approval starts a fresh control phase. Bystander departures advance the session
epoch without restarting either phase. All other commands and input frames
require the current epoch.
## Slide narration export (#1147, D17 Stage A)

[`validate_slide_narration_export`](src/slide_narration_export.rs) checks one
decoded video manifest against independently verified visible slides in deck
order. The caller verifies slide and audio SHA-256 digests and audio durations.
Scenes run contiguously from zero. Each scene carries one slide-local caption
track in milliseconds. Adjacent cues may touch. Cues must end within the
verified take or, when no take exists, within the scene.

Check `ExportReport::is_complete()` before claiming a fully narrated and
captioned export. The report separates missing audio and caption slide IDs,
video duration and included audio duration. Invalid bindings, timing, text or
totals fail the entire check. The validator follows the
[offline courseware](../../presentation-format/DOX.md#offline-courseware-1147-d17)
timeline and limits. It grants no access and performs no capture or encoding.

## Controlled meeting recap and recording access (#1194, G24 Stage B)

Use one [RecapAccessGuard](src/recap_access_guard.rs) per authenticated archive
session. Serialize revocation with every read and chunk. Resolve committed
membership, the scoped grant, retention, consent, holds and current artifact
under one fence held through delivery. Advance participant generations on
removal and re-entry and grant generations on permission or policy changes.
Cancel every delivery on eviction. Re-entry requires a new guard.

Playback and transcript reads have separate grants. A recap also needs its own
grant, AI consent, tenant approval for the processor and location, and live
read access to every cited source. Recording downloads and transcript exports
each require their own grant, source access, host or organizer status and DLP
clearance. Ownership confers no permission. Active or unknown holds block all
operations. Stop at the earliest applicable exclusive Unix-second deadline.
Hold release preserves the original retention deadlines.

Reserve a fresh nonce for each rendition. Bind the source digest to its exact
version and citations. Independently verify the delivered bytes, extracted
watermark and stored manifest against the live inventory. These SHA-256
commitments rely on authenticated evidence. The guard performs no I/O,
rendering or session cancellation and enables no endpoint or feature.

## Split migration manifest (#1197)

[Verify](src/split_migration_manifest_guard.rs) independently measured source and
destination inventories against a trusted SHA-256 manifest digest. It binds the
tenant, mailbox, company, recording, actor and grant generation to separate
recording, transcript and compliance hold records. Each must preserve its logical
version, content digest and known hold state. Recheck the live grant and both
inventories under the cutover fence. The guard performs no I/O or hold release.
