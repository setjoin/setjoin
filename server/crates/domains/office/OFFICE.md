# Office contract details

See the [Office index](DOX.md) for shared contracts and PdfSet envelope encryption.

## COM add-in comparison (I12 Stage A, #1125)

[`com_addin::review`](src/com_addin.rs) checks two independent synthetic
copies against an approved procedure, scope, distinct builds, sample, original
package, CLSID and bitness. Each trace covers startup, discovery, load, one command,
one object's calls, properties and ordered events, release and unload. The
limits are 64 steps and 96 bytes per identifier. After failure only required
cleanup may follow. The review compares HRESULTs, outputs and final sessions
and distinguishes matching failures from successful operations.

Missing prerequisites stay pending. Crashes, overreach, Office.js and rewrites
block comparison. The [unit tests](src/com_addin/tests.rs) use synthetic traces.
No add-in runs here. Isolated Windows Office verification remains pending.

## PdfSet sidecar (P01)

[`PdfSidecarService`](src/pdf_sidecar.rs) checks each input with
[MIME admission](../../mime/DOX.md#pdfset-admission-p01) before dispatch to
`PdfEngineSidecar`. Rejection blocks every operation. Read-only inputs allow
info, rendering and redaction audits. No production route or Drive write is enabled.

Editing and combining require `with_signature_lookup`. For each canonical
source path, the host must supply trusted `Signature::Unsigned` evidence
with the SHA-256 digest of the exact bytes admitted by P01. Return `None`
for missing, stale or inconclusive evidence. Every input must also be
`SafeEditable` and free of signature markers. An `/ObjStm` in any input
blocks both operations. P01 alone cannot establish unsigned status.

Use a blocking worker and a private work root. The caller must keep inputs
and directories immutable during the call and discard the workspace on
failure. Paths resolve under the canonical root. The resolved output parent
must be a directory. Parent traversal, escaping symlinks and existing output
names are refused. After the CLI exits, the canonical output path must still
equal the admitted path and remain under the work root.

After every edit or combine, the service checks the returned path against
the admitted path and reopens the file for bounded P01 admission. Only a
`SafeEditable` PDF without signature markers passes. Missing, rejected,
read-only or signature-marked output fails with `MalformedOutput`. Oversized
output fails with `OutputLimitExceeded`.

For every renderer, the service requires the exact requested path and
rechecks the canonical path under the work root after dispatch. The new
file must be regular, nonempty and within the service's `max_bytes`.
CLI renders must also meet the CLI file limit. This check skips PDF
admission and does not decode or verify pixels.

`PdfcraftCliSidecar` clears the inherited environment and requires a
configured executable. It limits captured stdout (`max_stdout_bytes`, 64 KiB
by default) independently of the file size checked after exit
(`max_output_file_bytes`, 64 MiB by default). On timeout (5 seconds by
default) it kills and reaps the child. Info requires a positive `page_count`
fitting `u32`. Audit requires an unsigned `faux_redaction_count` fitting
`u64`. Both require a single JSON object with unique keys. Edits use
`--delete N` and `--rotate N:90` in request order. Pages are one-based.

The [service and Unix fixture tests](src/pdf_sidecar/pdf_sidecar_tests.rs)
cover admission, confinement, argv, timeouts, limits and malformed replies.
Compatibility with a real pdfcraft-cli release remains unverified.

## PdfSet Phase B viewport (#1521)

The [Stage A Rust contract](src/pdf_wasm_viewport.rs) defaults to
`ViewportFlag::PhaseASidecar`. Explicit `WasmQualification` permits offline
checks only. Phase A keeps rendering until [ARCH-048](../../../../docs/adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md)
graduation and rollout approval. No browser worker, build hook or save route runs here.

Pass an independently reviewed allowlist and the complete resolved WASM graph
to [`validate_dependencies`](src/pdf_wasm_viewport/dependencies.rs) before opening
a viewport. Each list allows 1–512 entries and each package allows up to 16
classes. After trimming, names and classes must consist of nonempty ASCII
alphanumeric segments separated by `-` or `_`. Compare in lowercase with
`_` mapped to `-`. Reject exact matches for [catalog](#third-party-sidecar-catalog)
forbidden classes, excluded AGPL apps and non-app repositories. Also reject
`egui`, `eframe`, `winit` or `cloud` as any segment and `artcraft-account`,
`suite-account` or `http-server` as any adjacent pair.
Only MIT and MIT/Apache-2.0 dual expressions pass. Keep the approval with the
exact build whose inventory the host verified.

Use one isolated, network-free channel per authorized version. Discard it on
authority changes. The host enforces at most 4,096 linear memory pages (256 MiB)
and terminates renders at the deadline (at most 5 seconds). `begin` takes a
one-based page, 10–800% zoom, 36–600 DPI and trusted page dimensions in points.
Echo its sequence on every reply and interaction. Cancellation, failure or a
new render retires the token. Only a completed tile accepts page-local hit
tests, overlay and CJK IME rectangles, and [editor focus bindings](#editor-keyboard-navigation-p07-stage-a-1064).

The [P01 sidecar](#pdfset-sidecar-p01) remains authoritative. Rejected files
cannot open. Signed and read-only files cannot be edited. The client cannot
replace or delete originals or change [Drive envelope and version protections](../drive/DOX.md#pdfset-envelopes-1532).
Only a server audit of the exact burned copy with zero faux redactions and
zero recoverable text satisfies the [redaction gate](../../../../webmail/DOX.md#pdfset).

For [tile parity](src/pdf_wasm_viewport/parity.rs), pair matching Phase A and B
captures for CJK, rotated pages, annotations and vector paths. Every group
needs 1–4,096 tiles. Each RGBA8 tile must match dimensions (1–4,096 per axis)
and SHA-256 equality must agree with zero changed pixels. The per-tile limit
is 0–1,000 parts per million. [Unit tests](src/pdf_wasm_viewport/tests.rs)
use synthetic captures. Live corpus qualification remains pending.

## PdfSet oracle qualification (#1534)

[`pdf_oracle_harness::evaluate`](src/pdf_oracle_harness.rs) compares captured
pdfcraft output with PDF24, Stirling PDF and Acrobat Pro in memory. Supply the
original fixture bytes and one observation per engine with its version, input
SHA-256 and execution time. For redaction probes, check extracted text and
decoded object streams before grading missing evidence. A pdfcraft token leak
always grades `FailCriticalFauxRedaction`. A leak confined to a reference
grades `Fail`, even with missing captures. Otherwise missing evidence grades
`Incomplete`. Envelope probes compare the recovered plaintext
and its SHA-256 with the original signed PDF. Record each verdict once with
`Scorecard::record` and export the counts with `to_json`.

The [offline runner](../../../../scripts/qualify/pdfset_oracle_runner.py)
checks each adapter's capture time against its launch and return times with
60 seconds of clock skew allowed on either side. Missing captures grade
`Pending` unless evidence already establishes failure. A dangling symlink,
changed staged input, reference-engine token leak or explicit `encrypted: false`
on an envelope grades `Fail`. Run `--self-test` alone for synthetic probes.
Live engine qualification remains pending.

For [offline replay](../../../../scripts/qualify/pdfset_3way_oracle.py), supply
`--manifest FILE --manifest-sha256 PIN --captures DIR`. Obtain the P01 pin
independently. The trusted collector must retain the raw adapter files under
`DIR/<category>/<fixture_sha256>/<engine>/` after checking capture times.
Replay reads these files without launching adapters. Only a pass on every
fixture across all seven categories sets `oracle_approved` to true. Replay
requires exact pixels and text against each reference, zero faux redactions
and byte-identical signed PDFs after opening both envelope probes. Run
`--self-test` alone to exercise the gate with synthetic evidence.

## Edit history and restore (#1061)

[`office_history_restore::History`](src/office_history_restore.rs) models P03
Stage A in memory. Load the full trusted timeline in increasing revision
order for one tenant, account, space, node and document epoch. The host
supplies the active actor, current grant generation, live grant, time,
deletion status and protections on every call.

`pin_diff` checks both snapshots against the timeline and their SHA-256
digests. Keep the actor-bound pin and fetch the source again for `restore`.
Use the latest history and a fresh write grant. A changed head returns a
branch for review without changing history. A matching base appends a new
revision referencing the source and retaining legal hold and delete
protection from the source, head and live policy. Publication covers only
this in-memory timeline. Durable writes still require an atomic authority
and head check. No route or storage integration is enabled.

The module's unit tests cover scope, integrity, revocation, conflicts and
append-only restoration.
## Current version relay (P02 Stage A, #1023)

Use one [`VersionRelay`](src/version_relay.rs) per tenant, space and file
for an ordered synthetic trace starting at the verified Drive main version.
Supply fresh grants, sealed projections, nondecreasing time and file-wide lock
observations. `open` pins the current version, size, digest and writer. Retain
that edit across retries. Reopen after a lock change.

`verify_save` compares the submitted bytes, confirmed [V013 result](../../../../sql/reducers/office_save_accept.sql)
and observed main head. Stale bases and soft conflicts require a distinct
Drive branch and unchanged main. Lock expiry blocks new writes. Replay
checks live authority and returns only the recorded result. Unknown commits
change neither main nor receipts. At 256 saves the verifier accepts only
replays. The [unit tests](src/version_relay/tests.rs)
use synthetic evidence. Isolated Drive and Office LTSC 2024 reopen checks remain pending.

## Desktop handoff (#1062)

[`desktop_handoff`](src/desktop_handoff.rs) is a pure P04 library contract.
It borrows bytes and performs no file copy, launch, write or database call.
The [Electron launcher](../../../../clients/DOX.md#office-local-open-boundary-default-off)
is unchanged. Real Windows Office LTSC 2024 launch, edit and reopen parity
remain **pending**.

Before copying or opening, call `admit` with the sealed P02 projection, the
independent Drive head, trusted time and current policy. Only supply a grant
for confirmed read, download, desktop edit and lock ownership. Resolve the
installed suite, editor family, file identity and path containment in trusted
code. Treat unknown classification as `UnclassifiedRestricted`. Only controlled
destinations qualify for restricted, sensitive or unclassified-restricted files.
Resolve the launch tenant from authentication. Match the grant, mirror and
Drive head to that tenant, space, node and base. Check the actor, lock digest
and expiry, size and SHA-256. Reject Windows device names and filenames
longer than 255 UTF-16 units. Both legs require at most 32 projection fields
and an editable [P01 package](../../mime/DOX.md#office-package-preflight-992)
whose bytes, MIME and extension agree on DOCX, XLSX or PPTX.

### Desktop return plan (P04 Stage A)

Retain the original `Handoff`. Before launch, use `open_evidence` to compare
server and local SHA-256 values for the selected version, editor and family.
[`plan_return`](src/desktop_handoff/return_plan.rs) calls `verify_return`
with fresh facts. Preserve edits on refusal, including a changed head, online
edits, revocation, session or fence changes, clock rollback or an expired or
changed lock. Receipts omit the returned digest above P01's 20 MiB limit.

Unchanged copies need no write. Only changed, verified bytes yield an append
candidate. Drive must recheck authority and base atomically. Compare trusted
commit evidence with `Candidate::confirm` for the actor, scoped child version,
parent, size and digest. An unknown outcome remains unconfirmed.

Run `cargo test --locked -p setjoin-office --lib desktop_handoff` from `server/`.

## P06 paragraph co-authoring (#1129)

Create one [`DocxCoeditSession`](src/docx_coedit_session.rs) per account,
space, node and unique document epoch. The trusted host supplies stable IDs
and classifies regions when opening the document. Only `Paragraph` enters
the underlying [`coauthor::Room`](src/coauthor.rs). Other families, empty
selections and unknown or complex regions require sequential editing
(`SequentialRequired`).

Supply the active user and account, current time and live grant on every
operation. Queue changes using the `EditBase` returned by `read`. It binds the
observed version and paragraph to the originating session. Send revocation
events to `revoke`. The reconnect callback must resolve fresh authority for
the authenticated caller and supplied document. Return no grant on denial
or uncertainty. The room checks the previous session, pinned grant and
expiry and replaces the session before replaying queued edits.

`flush` compares each paragraph's base independently. A stale edit or deletion
returns a `Conflict` with both revisions and their originating sessions.
`safe_exit` releases presence and returns only that author's confirmed,
pending and conflicted revisions. Either pending or conflicted work makes
the DOCX exit `RecoveryRequired`. Confirmation is in memory only. Durable
saves, live WebSocket/CRDT transport and native Office co-authoring parity
remain **pending**. No route or feature is enabled.

Run `cargo test --locked -p setjoin-office --lib coauthor::` and
`cargo test --locked -p setjoin-office --lib docx_coedit_session::` from `server/`.

## External editor qualification and exit (#1063)

[`external_editor`](src/external_editor.rs) is a pure P05 library. The trusted
host supplies the environment, original binding, deadline and observations.
Only `IsolatedQualification` can issue or verify a `QualificationReceipt`.
Production rejects it. Never use probe evidence for activation, launch, save
or as the source of production admission facts.

At each callback independently resolve the Drive head, measure the file and
record trusted time. Use `Binding::verify_callback` for the individual check.
Call `qualify` with one ordered open, proposed save and close. The probe
does not commit a version. The provider and generation,
actor, space, node, version, lock identity, SHA-256 of the opaque lock bytes,
exact expiry and policies must match the original pin. Reject expired locks,
unauthorized Save As and empty or oversized files. The limit cannot exceed
the WOPI 200 MiB bound. The saved size may change and must match at close.

Provider IDs follow the 2–64 byte configuration grammar. Locks contain
1–4,096 UTF-8 characters. Hash their exact bytes. See the
[channel guard](#external-editor-channel-guard-p05-stage-a) for session checks.

Run `cargo test --locked -p setjoin-office --lib external_editor` from `server/`.
The [tests](src/external_editor/external_editor_tests.rs) use synthetic callbacks.
No SQL or runtime wiring changes. Real WOPI provider and native Office LTSC 2024
channel parity remain **pending**.

## Legacy extension inventory (I03 Stage A, #1007)

[`office_addon_inventory::inventory`](src/office_addon_inventory.rs) compares
decoded VBA, XLM, Office Scripts, COM, VSTO and Office.js metadata in memory.
The caller verifies the tenant, manifest revision, synthetic approvals, sample
hashes and static records. Limits are 128 extensions, 32 labels per list and
160 UTF-8 bytes per label. Reports list host, version and workflow differences
and flag each unknown capability. Missing approval or evidence leaves a row
pending. Native rebuild candidates and original retention advice are separate.
The verifier never runs sample code or loads plug-ins. Compatibility stays untested.

From `server/`, the focused synthetic lane is
`cargo test --locked -p setjoin-office --lib office_addon_inventory`.
### External editor channel guard (P05 Stage A)

[`external_editor::channel`](src/external_editor/channel.rs) checks one
existing provider in memory. Supply independently trusted facts for the
tenant and configuration. `Channel::admission` requires the selected passed
qualification from the generation before activation and fresh, available
health for the active generation. Use `None` for missing or revoked evidence.
Disablement and draining block opens without changing the admin switch.

Use `Session::open` and `verify_callback` for one base, at most one proposed
save and a close. Call `review` on changes and expiry. A draining writer can
only flush the original. Lost write access forces read-only. Revocation,
scope changes and invalid evidence evict. Recovery requires a fresh launch.
The host still enforces routing, entitlement and atomic write authority.
## Windows COM and VSTO boundary (I11 Stage A, #1051)

[`com_vsto_boundary::plan_trial`](src/com_vsto_boundary.rs) checks one isolated
synthetic run against live approval for the original sample, tenant and user.
It hashes up to 64 MiB and checks package version, Office app, build, process
bitness, per-user registration, runtime versions and copy access. Supply trusted
host observations of Authenticode for native COM or both signed manifests for
VSTO. Refusals stop at inventory.

Keep the plan for `verify_exit` on every exit. It checks the same run and sample,
process shutdown, scratch cleanup, restoration to the pinned profile digest and
confirmation that production was untouched. [Synthetic tests](src/com_vsto_boundary/tests.rs)
exercise only the in-memory checks. Native signature verification, Windows
execution, restoration and Office comparison remain pending. No runtime is enabled.

## Editor keyboard navigation (P07 Stage A, #1064)

[`office_a11y_keymap::Keymap`](src/office_a11y_keymap.rs) validates a complete
in-memory map before dispatch. Editor, toolbar and modal each need next and
previous focus commands. Each scope allows one shortcut per command and one
command per shortcut. Use Tab and Shift+Tab or unmodified arrows for navigation,
with optional Home and End. Plain Escape must return from the toolbar to the
editor and dismiss a modal back to its invoker. Other chords stay with the host.

Resolve the exact key and modifiers only in the active scope. The host applies
the command and announces its original plain-text label (1–256 UTF-8 bytes,
no blank labels or control characters). The module tests cover conflicts, exits,
reserved keys and label boundaries. Browser focus and screen-reader integration
remain pending.

## Office.js host capabilities (I07 Stage A, #1124)

[`office_js_caps::inspect`](src/office_js_caps.rs) compares a decoded original
with a trusted Word, Excel, PowerPoint or Outlook build profile. Numeric minima
apply to host and requirement versions. Only an exact build and a full match
allow approval. Partial reviews list matched entries and individual gaps.

The shell pins the original ID, HTTPS source, version and digest, supplies live
tenant, account, generation and exact grants, and advances the generation on
replacement or authority changes. Refresh on disable, revocation or uninstall
to close all handles. Recheck before reads and event delivery.
[Synthetic tests](src/office_js_caps/tests.rs) exercise the in-memory guard.
No plugin runs or substitutes for the original. Desktop parity remains unverified.

## Offline recovery (#1065)

[`offline::OfflineCopy`](src/offline.rs) models one document in memory.
The trusted host supplies the active user and account, time and current
offline policy on every call. Never source these from the document or renderer.
Use `Denied` if permission is unknown. Admission requires an explicit grant
for that owner, space, node and version, plus a writable P02 `Launch` matching
the actor, file, version, byte count and SHA-256. P02 alone grants no offline
access. The host must bind the account to the authenticated session.

The original grant and confirmed bytes stay pinned. An owner mismatch
blocks access before reporting any document state. Revocation and reaching
the expiry timestamp permanently close that copy, including preview and
upload. Revalidate policy on reconnect and discard borrowed views when
the session changes. The engine cannot discover remote revocation offline.

`stage` reserves simulated free space for a separate temporary write.
`commit` verifies its digest before replacing the previous local edit.
`recover` discards uncommitted bytes. A full disk or interrupted write
leaves both committed slots intact. With a fresh writable projection,
`reconnect` offers a modified edit only against its exact base. A changed
version freezes both copies and returns both SHA-256 digests and version
IDs. Use authorized `preview` to recover them. Only P02 can accept a save
and resolve a race after the check.

Run `cargo test --locked -p setjoin-office --lib offline::` in `server/`.
The [tests](src/offline/offline_tests.rs) simulate failures. There is no
filesystem, upload, SQL or desktop integration here. Feature defaults stay
OFF. Real Windows desktop crash, disk-full and reconnect parity remain **pending**.

### Offline edit journal (P08 Stage A)

[`office_offline_journal::Journal`](src/office_offline_journal.rs) records opaque
edits against one pinned Drive revision. The trusted host supplies the current
offline-authorized tenant, actor, space, node, canonical Office session UUID
and base on every call. It retains the source version separately. The journal
accepts up to 65,536 nonempty edits and 64 MiB of payload in total.

`append` stages edits in memory. Use one writer per scope. Write `persist` to
a fresh temporary file, sync it and atomically publish it before acknowledging
durability. Keep the previous image on failure. The versioned image chains
SHA-256 over the scope and ordered frames, including a final seal. The host
must protect stored bytes against disclosure, replacement and rollback.

`recover` rejects foreign images. On damage, `local` exposes the verified
prefix and the first suspect byte offset. Retain the original for recovery.
The engine blocks append, replacement and replay of a damaged journal.
Supply a fresh, unexpired write grant and matching P02 projection on each
reconnect. A changed head freezes a local branch for explicit resolution.
Persist that branch before closing. Replay only offers a conditional save
against the pinned base and never consumes edits. No desktop or upload wiring.

Run `cargo test --locked -p setjoin-office --lib office_offline_journal::`
in `server/` for recovery, isolation and reconnect cases.
## PPTX playback (D04 Stage A #1034)

[`Playback`](src/pptx_playback.rs) binds one authenticated run to a tenant,
actor, Drive node and source version. Supply the decoded basic deck with
notes and complete review threads. It uses the [slideshow controller](../../presentation-format/DOX.md#slideshow-controller-and-dual-screen-privacy-1034)
for keys, jumps, timer and preview. Only the [visible projection](../../presentation-format/src/presenter_notes_isolator.rs)
goes to the audience. Effects and animations are outside this slice.

Cancel queued frames and blank all surfaces before acknowledging the latest
barrier. This applies on entry, after each display change, when advancing
past the last visible slide and on exit. Confirm distinct private and audience
displays explicitly. Single output is audience-only. Use `Screens::Off` for
mirrored or uncertain layouts and to release focus on exit.

At the end of the show, confirming the displays leaves both surfaces blank
and focus captured. Previous (P) reopens the last visible slide. Next exits
through a fresh barrier. Use `ToggleTimerPause` to pause or resume the clock.
Synthetic unit tests cover the in-memory plan. Windows dual-monitor capture
and PowerPoint LTSC 2024 comparison remain unverified.
## PPTX slide object copies (D03 Stage A, #1033)

[`pptx_slide_objects::plan_copy`](src/pptx_slide_objects.rs) takes trusted
[object registries](../../presentation-format/DOX.md#d03-object-model-slice-1033)
for one tenant, deck, source version and revision. Pass the same snapshot
twice for duplication. Include enclosing groups and all bound connector
targets. The plan refuses promotion or detachment and reports copied
unsupported embeddings as read-only through `degradations()`.

Before further edits, `CopyPlan::verify` checks the entire target against
the planned IDs, geometry, layers, groups, anchors, editable payloads,
alt text and reading order. Each slide allows 4,096 objects, 100,000 combined
cells and chart items, 64 KiB per text field and 4 MiB total text.
These in-memory checks leave PPTX bytes and Drive unchanged. PowerPoint
LTSC 2024 comparison remains unverified.
## PPTX master edit rehearsal (#1032)

[`pptx_master::plan`](src/pptx_master.rs) checks the host's tenant, node,
source version and SHA-256 pin. It uses the [D02 engine](../../presentation-format/DOX.md#master-theme-and-layout-inheritance-1032)
to rehearse a master title geometry change and one major theme font change
in memory. After reopening, it reapplies the selected slide's layout and
reopens again. Existing shapes and overrides must survive. Only missing
editable content placeholders may be appended. The report includes inherited
values, script runs, wrapping, missing fonts and overflow.

Run `cargo test --locked -p setjoin-office --lib pptx_master::` in `server/`.
No Drive write or rollout. Native PowerPoint LTSC 2024 comparison remains pending.

## Basic PPTX transitions (#1141)

`pptx_basic_transition::TransitionSpec::new` validates the 30 Stage A variants
from the [D06 catalog](../../presentation-format/DOX.md#basic-transition-variants-and-keyframeocclusion-model-1141).
Fade and Cut take no direction. Push and Wipe take cardinal directions.
Cover and Uncover also accept diagonals. Split pairs horizontal or vertical
orientation with in or out. Other pairs return `UnsupportedDirection`.

Durations are 1–60,000 ms, with zero allowed for an instant Cut. A timed Cut
switches at its midpoint. `evaluate` clamps elapsed progress, applies cubic
smoothstep and returns the engine's slide layers. Reduced motion immediately
shows the incoming slide using Cut. Sampling leaves the deck unchanged.
## D16 deck coauthoring policy (#1146)

The host supplies authenticated actors and one [in-memory deck](src/pptx_coauthor_policy.rs)
per tenant, Drive node and pinned source version. Start with the stable slide
and shape IDs from [local review](../../presentation-format/DOX.md#local-review-and-version-comparison-1146).
Whole-deck checks require an exact version. Each accepted edit increments
the shape, slide and deck revisions. Independent edits can share a base.
For a stale shape, retain both branches returned by `EditOutcome::Conflict`
for review. The accepted text and all counters stay unchanged.

Comments keep their slide or shape anchor across text edits. Opening, resolving
and reopening advance the deck version. Transitions require the comment's
last revision. Stage A has no transport, persistence or native PPTX writes.
## D09 transition validation (#1144)

`pptx_complex_transition::ComplexTransitionSpec` checks one
[D09 preset](../../presentation-format/DOX.md#complex-transitions-and-gap-inventory-1144)
in memory. Stage A accepts 0–60,000 ms and finite fractions in [0, 1].
Particle effects require 1–4,096 particles. Warp grids require 1–256 cells
per side and at most 16,384 cells total. Each preset accepts only its own
parameter family. `reduced_motion_fallback` validates first, then returns a
cut at zero or a fade lasting the shorter of the requested duration and
200 ms. The validator leaves playback, package bytes and Drive saves unchanged.
## PPTX transition validation (#1143)

[`TransitionSpec`](src/pptx_3d_transition.rs) pairs a [D08 spatial preset](../../presentation-format/DOX.md#dynamic-content-and-3d-slide-transitions-1143)
with host geometry and a duration of 0–60,000 ms. Stage A accepts finite
perspective distances of 1–10,000 px, angles of −360° to 360° and nonzero
axes with each component between −1 and 1 inclusive. `for_playback` validates
first, then selects an instant change for reduced motion or zero duration.
Otherwise it returns the original preset and duration. Geometry stays on
the spec. This check runs in memory and does not edit a deck or start playback.
## PPTX mask transitions (#1142)

[`MaskTransitionSpec::validate`](src/pptx_mask_transition.rs) accepts canonical
family and variant key pairs from the [D07 catalog](../../presentation-format/DOX.md#mask-pattern-and-texture-transitions-1142).
Each grid axis takes 1–128 cells (at most 16,384 tiles). Feather and softness
must be finite and within `[0.0, 1.0]`. After validation, reduced motion selects
a cut without black. Stage A returns the playback effect in memory and leaves
the authored spec, renderer and saved slides unchanged.
## Remote presentation (D18 Stage A, #1108)

Create one [`Broadcast`](src/pptx_remote_present.rs) per authenticated
presenter, tenant, Drive space, deck, version and fresh session ID. The host
supplies the pinned slideshow and complete review threads. The audience
projection accepts up to 1,000 source slides, excludes hidden slides and
rejects private text collisions. Navigation uses zero-based visible positions.

Only the presenter can move the broadcast, enable local browsing, admit
up to the configured limit (1–1,000 viewers), kick or end. Call `view` on
every delivery with the authenticated viewer and current in-process token.
`FollowPresenter` is the default. `BrowseLocal` requires live permission
and leaves the broadcast unchanged. Withhold output on denial, including
requests for speaker notes. Kick revokes that admission and end revokes all
admissions permanently. No transport, persistence or route is enabled.

Run `cargo test --locked -p setjoin-office --lib pptx_remote_present::` from `server/`.
## PPTX animation timeline (#1106 D12 Stage A)

Pass one slide's object IDs and authored effects to
[`validate_timeline`](src/pptx_animation_timeline.rs). Object and effect IDs
must be unique within their respective sets and nonzero. `With` and `After`
reference effect IDs, including forward references. Each inherits the root's
entry, numbered slide click or shape click. Dispatch only the matching group.
Reduced motion applies final values in completion order at zero elapsed time
within each group. The caller owns click consumption.

The validator accepts up to 512 objects, 256 effects and 32 effects per
dependency chain. Linear paths have 2–129 points in the unit square. Delays
are 0–3,600,000 ms and durations are 0–600,000 ms. Zero duration is permitted
for instantaneous changes in this in-memory plan. The [format engine's
timing codec](../../presentation-format/DOX.md#object-animations-motion-paths-and-triggers-1106)
still requires positive authored durations. Stage A adds no playback or save wiring.
## PPTX Zoom path validation (#1105)

[`pptx_zoom_nav::validate_show_path`](src/pptx_zoom_nav.rs) checks all links
against a host-supplied Drive space, node and live presentation snapshot.
Each source must have distinct resolved destinations across summary, section
and slide links. Hidden slides default to excluded. Missing and excluded
endpoints yield the same error without IDs or partial history.

Stage A replays explicit steps through the [D11 navigator](../../presentation-format/DOX.md#zoom-and-nonlinear-navigation-1105)
using only identities and visibility. Returns pop one level. One-way jumps
clear the stack. Steps that stall or enter a pending return slide fail.
Limits are 1,000 slides, sections and links each, 32 return levels and
4,096 history entries including the start. Revalidate after edits or policy
changes. This library has no route, persistence or display integration.

Run `cargo test --locked -p setjoin-office --lib pptx_zoom_nav` in `server/`.
## PPTX transition timing (#1104)

`pptx_transition_timing::validate` plans one slide in memory using the
[D05 transition model](../../presentation-format/DOX.md#slide-transitions-sound-timing-and-unknown-preservation-1104).
The host supplies the slide-local relationship, embedded bytes and codec
from media preflight. Start requires a matching SHA-256 and audio MIME.
Stop and silence take no binding. External sounds are refused even when
muted. Stop a loop on cancellation, replacement, slide change or show exit.

The timer starts after the effect and accepts 0 through 86,400,000 ms.
Reduced motion skips the effect while preserving the delay. Mute stops
sound. Neither preference edits the slide. Pass the first eligible click
to `advance_due` on the same monotonic clock. The earlier trigger wins,
with click winning ties. Discard the plan after navigation or cancellation.
With both triggers disabled, wait for explicit navigation. Stage A has
no player integration. Unit tests live in `pptx_transition_timing.rs`.

## PPTX round-trip verification (D01 Stage A, #996)

[`pptx_roundtrip::plan`](src/pptx_roundtrip.rs) matches the log to a host-pinned
tenant, space, node, version and source SHA-256. The [engine](../../presentation-format/DOX.md)
returns unsupported originals with read-only reasons and recovery bytes before edits.
Replay allows 32 steps and 64 MiB of expanded revisions, checks undo and redo
against whole-package digests and rejects reuse of discarded slide IDs.
`Plan::verify` requires the exact deterministic export and reopens it for editing.
No runtime writes are wired. [PowerPoint LTSC 2024 comparison](../../presentation-format/DOX.md#d01-comparison-record) remains pending.

## PPTX version handoff (#1068)

For P11 Stage A, [`pptx_drive_handoff_guard::validate`](src/pptx_drive_handoff_guard.rs)
checks a finished export against a trusted Drive head. Pin the tenant, space,
file, name, PPTX MIME type, base version, actor and positive write grant epoch
when editing starts. Supply the export's byte count and lowercase SHA-256
independently of the received bytes. Only a complete D01-editable package
and a strictly newer Drive version ID yield an immutable candidate.

`ValidatedVersion::compare_and_swap` rechecks the binding and grant on the
shared in-memory head. A stale writer leaves the head unchanged. Stage A
performs no I/O. Durable publication still requires an atomic Drive check
after all bytes are stored. The existing P02 conflict path is unchanged.

`pptx_handoff` is a library entry point for [D01 edits](../../presentation-format/DOX.md) and P02 saves.
No route or provider is enabled by this change. The host still gates access
through `wopi_enabled`. Office features stay default-OFF. Playback, DOCX and
spreadsheet engines are independent of this handoff.

1. Obtain the sealed `Launch` with `projection`. Supply the requested Drive
   version and downloaded bytes to `pptx_handoff::open`. The projection binds
   actor, launch, session, fence, space and node. The version, PPTX MIME type,
   write capability, byte count and source SHA-256 must match. The caller
   retains its bytes on refusal. Surface D01's `ReadOnlyPresentation` with
   its original bytes, digest and structured reasons before offering edits.
2. Use `Editor::document` for D01 edits. Moving or duplicating a slide updates
   section membership under D01's partition rules. `prepare` freezes the edit,
   reopens the package, compares slides including text, hidden flags, section
   order and IDs, and rejects changes to preserved parts. The manifest contains
   ordered slides, count, sections, theme digests, a sorted part-name to SHA-256
   map (including masters and layouts), and the exact package SHA-256.
   Reopen a fresh projection after a successful save to edit the new base.
3. Call `PreparedSave::save` with the matching authenticated principal, launch
   token, stable operation key, optional raw WOPI lock and transaction ID.
   The adapter hashes the lock and namespaces the key by actor within the
   cohort. Changing bytes under the same key reaches `BZ326`. The original
   base stays pinned even if another author has advanced the cohort.
   P02 rechecks permissions, lease, fence and locks. A conflict receipt
   identifies a separate recoverable branch. Replays preserve the version
   and branch IDs. Retry the frozen save after a lost acknowledgement.

D01's ZIP gate runs before in-memory part hashing. The handoff caps input
and output at 32 MiB, entries at 1024, decompressed data at 64 MiB and
each preserved part at 16 MiB. It allows up to 1000 slides and 1000 sections,
1024 bytes per section name, 256 per section ID, 256 KiB of identity JSON
and another 1 KiB for at most eight Drive chunk entries. The first entry
carries the presentation JSON. V013 stores chunk references and version
facts only. The returned receipt includes the identity JSON and a peer
can regenerate it from the exact version bytes.

Bounded PPTX saves use one
`TxFactory` effect transaction. A transaction advisory lock serializes
PPTX saves per space before shared upload locks can contend with quota
updates. Registration takes Drive's chunk locks in digest order. An
existing receipt or denied callback skips registration and still goes
through `office_save_accept`. The trusted store callback must durably put
or verify each content-addressed chunk before commit. A failed put rolls
back database changes. Previously written immutable objects may remain
after failure or an unknown commit. Never delete shared keys on retry.

Run from `server/` with an external Cargo target directory.

```sh
cargo test --locked -p setjoin-office --lib
REQUIRE_DB=1 cargo test --locked -p setjoin-office --test pptx_handoff
```

Use a disposable schema-loaded PG17 clone. `TEST_DB_DSN` supplies fixture
privileges. Set `DB_APP_DSN` for constrained application-role coverage.
Without it the fixture DSN also runs the handoff. The test creates synthetic
users, a provider, a cohort and committed Drive versions in that clone.
It uses an in-memory chunk store and leaves global feature flags unchanged.
It checks peer reopen, stale saves, racing ACL-mode edits, branch recovery,
replay, quota, failed storage, lock, revocation, expiry and fencing.

Native PowerPoint LTSC 2024 parity, including embedded media round-trip,
and live object storage remain **pending**. D01 rejects unsupported media,
pictures, macros, charts and OLE before editing. Synthetic reopen tests
cannot establish native parity.

## PPTX Morph transition (#1145)

D10 Stage A runs in memory. Supply two consecutive slides in paint order to
`pptx_morph_transition::match_objects` with up to 4096 objects per slide,
unique nonzero shape IDs and names of at most 512 UTF-8 bytes. Exact
`!!name` keys take priority. Repeated keys reserve equal IDs first, then
pair in paint order. Unkeyed objects match only by ID. Unmatched objects
fade in place. `MorphTrack::interpolate` accepts progress in `[0, 1]` and
interpolates fractional coordinates, signed rotation and opacity linearly.
This API leaves PPTX parsing, playback and version handoffs unchanged.
## Slide media validation (#1107)

`pptx_media_trim::SlideMedia::validate` checks one clip in memory and returns
its trimmed length in milliseconds. Use the [D13 inspector](../../presentation-format/DOX.md#embedded-media-1107)
for package, codec and source duration checks. Stage A accepts WAV or MP4
audio and MP4 video. It verifies the nonzero SHA-256 against the exact
decompressed part (1 byte to 16 MiB). The trim may span the full source,
must have positive length and must fit both fades combined. Volume must
be finite and within `0.0..=1.0`.

The host supplies the playback policy. Offline and sandboxed modes block
all external sources. Online mode requires an exact match to an HTTPS URL
the host has independently validated and approved. This check performs no
fetch and leaves the inspector's external relationship restrictions intact.

## D19 deck compatibility (#1035)

[`pptx_compat_365::review`](src/pptx_compat_365.rs) pairs independent synthetic
copies by deck version, sample digest, procedure, build and capture settings.
The [D19 catalog](../../presentation-format/DOX.md#microsoft-365-and-legacy-playback-d19-1035)
supplies planned groups. Each edition reports open, play, select and re-edit
discrepancies separately from those groups. Played animations and exact slide
transition variants require matching keyframe digests. Trigger-relative starts
allow 100 ms for animations and require equality for transitions.

Stage A accepts up to 512 effects per inventory or capture and 96-byte IDs.
Withhold a pair without authorization, isolation, builds or the approved sample.
Missing probes and previews stay pending. Native LTSC 2024 and 365 inventories,
legacy playback and external dependencies remain unverified.

## Qualified adapters

`OfficeRoute` covers CheckFileInfo, chunk-stream GetFile, WOPI locks and PutFile.
The immutable `Launch` is minted only by `office_wopi_file_query`; a primary
mailbox lookup for its reducer-derived actor supplies transaction scope. WOPI tokens
are launch credentials; browser JWT identity is never substituted for them.
`OfficeAdminRoute` uses shared ES256/CSRF/session admission and live Office
permissions. Denials write a separate best-effort `console.denied` audit.
Office provider configuration is organization-wide.

All durable mutations call the existing Office/Drive reducers through scoped
transactions. For HTTP PutFile, a chunk's transaction authorizes and takes the advisory lock,
promotes its verified temporary object, calls the existing registration reducer,
and commits. Final save is a separate `office_save_accept` transaction (updated
in `V013`): live node/provider/write authority (`BZ323`) is checked before
session/lease/fence checks (`BZ324`), expired or stale WOPI locks fail closed
(`BZ325`), `draining` stays `draining`, and stale conflict branches keep the
shared cohort session on main.
A lost commit returns 503 without an operation ID. Canonical bytes remain for
recovery. Only temporary upload objects are removed. Saves use 4 MiB
chunks, 200 MiB bound, lock hash and operation-key derivation.

[Provider tests](../../../bins/setjoind/tests/common/office_provider.rs)
use a temporary TLS peer and the [test-only certificate material](../../../tests/conformance/office/provider/).
Check qualification HTTPS, XML proof-key admission, DNS pinning and the
explicit hostname and private-CIDR policy. Validate generated identifiers,
timestamps and provider notifications against the affected rows.

Run `suite_misc` group [f15_dispatch](../../../bins/setjoind/tests/f15_dispatch.rs)
to check every registration, invalid startup settings and direct dispatch
even with remote Auth configured.
The shared foundation's authenticated-user scope sets Drive's FORCE-RLS GUC
only from the reducer-derived launch actor during chunk registration. After
integration with F10, both scoped reads and writes install this named GUC;
Office needs no family-specific scope opt-in.

Provider discovery uses a 12-hour process-local key cache, 20-minute
Windows-epoch timestamp window and three permitted key/header combinations.
Its TLS request preserves the discovery headers and simple Unicode
uppercase proof payload. Qualification retains the separate explicit paired
hostname/private-CIDR exception; runtime proof discovery has no such exception.

For mutations, check complete business rows, audit chains, notifications,
S3 and provider effects after each call. On uncertain commit, verify
that the response preserves the request ID and omits the operation ID.

Opaque WOPI lock values and audit reasons preserve valid UTF-8 header bytes,
including current-lock conflict replies. Session tests cover lock,
unlock/relock, refresh and unlock, with business rows observed after each step.

WOPI routing splits escaped URI segments before decoding the file ID.
An encoded slash stays inside that ID and fails numeric parsing. Check for
400 with no storage read or dispatch to the contents route.

## DOCX review relay (B04 Stage A, #1025)

Open one [`ReviewRelay`](src/docx_review_relay.rs) per tenant and document
epoch with two distinct actors and author labels. The host supplies live
access and UTC time. Each edit, decision or handoff requires the active
reviewer's current base and advances the sequence. The [review model](../../office-docx/DOX.md#dual-author-review-slice-b04--1025)
tracks raw Unicode scalar ranges, moves, formatting and thread anchors.
Reply to an open root. Resolve or reopen the whole thread by root ID.
Accept or reject one revision or all pending revisions by one named author.
The relay refuses a decision that would also remove an unselected revision.

Limits are 64 paragraphs, 8,192 raw UTF-8 bytes, 64 pending revisions and
64 comments including replies. Run the [synthetic tests](src/docx_review_relay/tests.rs)
with `cargo test --locked -p setjoin-office --lib docx_review_relay::` from
`server/`. Package writes and Word LTSC 2024 comparison remain pending.
## DOCX contract pagination (B02 Stage A, #1024)

[`docx_cjk_pagination::plan`](src/docx_cjk_pagination.rs) checks tenant,
document epoch, revision and ordered paragraph IDs before calling the
[B02 engine](../../office-docx/DOX.md#b02-deterministic-cjklatin-pagination-engine-1024)
with synthetic metrics. Replan after each edit. Paragraph and print ranges
use inclusive physical pages starting at one, even across numbering restarts.
Limits include 16 sections, 512 paragraphs, 2,048 runs, 32 KiB of body text
and 512 output pages.

`Plan::verify` checks the full layout, including line metrics, page breaks,
headers, footers and diagnostics outside the print range. Manual page breaks
are rejected. Missing fonts allow preview with warnings and block verification.
[Synthetic tests](src/docx_cjk_pagination/tests.rs) cover reflow and rejection
cases. Word LTSC 2024 glyph rendering and print comparison remain unverified.

## DOCX caption integrity (B06 Stage A, #1130)

[`CaptionEngine`](src/docx_caption_xref.rs) numbers figures and tables in
document order per label and optional chapter. Moves take a final zero-based
index and the destination chapter. The host saves and reloads the typed
`Snapshot` with both ID counters and all reference bindings. Deleting a node
leaves each reference in `BrokenLink` state even if its number is reused.
The [DOCX format library](../../office-docx/DOX.md#captions-and-cross-references-b06--1130)
owns Word fields and package I/O. Its limits of 2,048 captions, 4,096
references and 4,096 bytes of caption text also apply here.

Resolve by reference ID and use `Resolved::verify` to check target identity,
display text and page independently. Structural edits and reload invalidate
pages. Supply fresh layout with `set_page` before expecting a page verdict.
The module's unit tests exercise edits, broken links, reload and limits.
## DOCX table pagination (B03 Stage A, #1069)

[`docx_table_pagination`](src/docx_table_pagination.rs) works in memory on one
table of measured rows. Supply integer twips and include reserved page header
and footer space in the margins. `paginate_table` fills the body width and
may split ordinary rows at whole twips. `validate_pagination` also accepts
other break positions and checks source indices, offsets, heights and order.
Each page needs the complete leading header group and some body content.
An oversized `cantSplit` row fails. A `keepWithNext` row must end on the page
where its successor starts. Floating figures must fit inside the margins on
their caller-resolved anchor page. All indices start at zero.

The [B03 flow limits](../../office-docx/DOX.md#b03-tables-and-pictures-1069)
allow 16,384 rows, 16,384 pages, 512 figures and 262,144 fragments including
header copies. Unit tests cover malformed layouts and budget exhaustion.
This check leaves DOCX parsing, rendering and Drive handoffs unchanged.

## DOCX independent copies (B01 Stage A, #993)

[`docx_roundtrip::CopyPlan`](src/docx_roundtrip.rs) checks the active owner,
selected file, version and SHA-256 against the [handoff](#native-docx-version-handoff-1066)
and returns read-only reasons before editing. Supply one text per run of one
paragraph (one for an empty paragraph), up to 1,024 runs and 256 KiB total.
Preparation requires a fresh export and create grant for a distinct vacant
node in the same account and space. It reopens the output before release.
`verify_readback` checks both identities, the original digest and exact copy
bytes. The host owns atomic create-only storage. Stage A performs no writes.

Synthetic checks use `cargo test --locked -p setjoin-office --lib docx_roundtrip::`
from `server/`. Word LTSC 2024 comparison remains unverified.

## Native DOCX version handoff (#1066)

`docx_handoff` is a domain API for callers that already have a P02
[`Launch`](src/lib.rs) and its downloaded bytes. It adds no route or provider
and leaves all feature defaults unchanged. Check `wopi_enabled` before opening.
The launch must allow writes and identify a DOCX by extension and MIME type.
`DocxHandoff::open` verifies size and SHA-256 and pins the actor and base version
from that projection. A newer projection must never replace the original base.
Require an editable [P01 source](../../mime/DOX.md#office-package-preflight-992)
before B01 opens the package and checks editability. P01 limits both input
and prepared output to 20 MiB, 256 entries, 32 MiB expanded and a 100:1 compression ratio for
entries larger than 64 KiB.
Return `DocxError::Preflight` with the reasons if the package fails this check,
including a document marked final in custom properties. The launch alone
does not establish permission to export a copy.

[B01](../../office-docx/DOX.md#contract) limits apply to input and output
(32 MiB package, 512 entries, 64 MiB expanded, 8 MiB document XML). Only
paragraph and run text edits are exposed. On open, the handoff reserves the
actual uncompressed document XML size and caps named WordprocessingML prefixes
at 64 UTF-8 bytes. Namespace URIs containing character references count as
possible WordprocessingML bindings. Each edit charges the remaining XML budget
for escaping, run markup, tabs and breaks using the longest possible prefix.
Over-budget edits leave the document and budget unchanged.
Review markup, anchors, comment parts and unknown
objects are read-only in B01. Return the reasons and keep the original bytes.
Editable review-package round trips and native Word qualification remain open.

`prepare` runs P01 with the output size and digest before B01 reopens the
package. It checks text and formatting before freezing the bytes.
Retry the same prepared save and operation key after a lost response. Keys are
scoped by authenticated actor inside the V013 cohort, with a separator forbidden
in HTTP headers. This keeps another writer's receipt out of the replay path.

`submit` binds the sealed principal, launch token, live feature gates and
write capability. Native writers serialize per space before Drive registration
and quota charging. The scoped effect transaction registers distinct chunks
in digest order, submits the ordered 4 MiB manifest and pinned base to
`office_save_accept`, then calls the supplied storage callback under the chunk
locks before commit. The callback must durably promote and verify each slice
at the supplied key within the effect deadline. A failure aborts all database
effects. Preserve canonical objects on failure or unknown commit. V013 replay
skips storage and rolls back transient claims before reporting the previous
commit. The returned conflict bit identifies a branch even on a replay.
If Drive deduplicates the same edit under a different operation key, its
locked space change sequence stays unchanged. The adapter rejects that
attempt and rolls back the extra receipt, claims and session update.

Run `cargo test --locked -p setjoin-office --lib` for synthetic B01 cases.
With a disposable [conformance database](../../../tests/conformance/DOX.md),
run `REQUIRE_DB=1 cargo test --locked -p setjoin-office --test docx_handoff`.
The test uses real V013 and Drive rows with an in-memory storage callback.
It checks both refs and authors, retry counts, upload claims, ACL-only edits,
revocation, quota and storage failures. Live object storage and Word reopen
require separate verification.

### DOCX Drive handoff guard (P09 Stage A)

[`DriveHead::validate_and_advance`](src/docx_drive_handoff_guard.rs) models
one in-memory head shared by all writers. Supply the trusted Drive filename,
the caller's current write grant and a fresh Drive version ID. The pinned
tenant, space, file, base version and positive grant epoch must match.
Version IDs must increase but may have gaps. A refusal leaves the head intact.

The guard checks the DOCX extension and MIME type, exact nonempty byte length
and lowercase SHA-256. The exporter must attest to retention of tracked changes
and comments. P01 package inspection and B01 edit restrictions still apply.
This guard performs no storage or database writes. Drive must check the live
grant and base atomically when saving. The `docx_drive_handoff_guard` unit
tests cover competing writers, rejected inputs and head preservation.
## DOCX outline and TOC (B05 Stage A, #1070)

Pass the [DOCX engine's](../../office-docx/DOX.md#b05-heading-navigation-and-tocs-1070)
current paginated headings to [`build_outline`](src/docx_toc_outline.rs) in
global paragraph order. Each heading needs a unique paired `_Toc` bookmark.
Level jumps are reported. Navigation uses the nearest earlier heading of
lower level as the parent. Limits are 10,000 headings, nine levels,
1,000,000 heading text bytes and 20,000 cached entries.

Rebuild after an edit, move or deletion. `Outline::toc` yields the replacement
text, anchor, level and displayed page for every heading. `verify_toc` checks
one complete, unfiltered field including its PAGEREFs and optional hyperlinks.
`verify_navigation` checks the ordered nodes and parent indices. These checks
run in memory. The engine retains responsibility for pagination and DOCX edits.

## XLSX coauthoring policy (C16 Stage A, #1173)

Create one [`WorkbookPolicy`](src/xlsx_coauthor_policy.rs) per tenant and
document epoch with the starting version and stable sheet IDs. The trusted
host supplies live authorization and actor identity. Stage cell edits against
the observed workbook version. Disjoint edits can commit independently.
A competing draft returns both proposals and leaves the reservation intact.
Only the exact staged edit can commit. Its author can withdraw the draft for
recovery without advancing the version. A sheet-wide edit requires no pending
cells and invalidates older cell bases on that sheet.

Keep one `CommentThread` per root. Bind each action to the active workbook,
cell, root ID and current thread revision. Resolve and reopen explicitly.
These in-memory checks do not save files or enable live collaboration.
Use [spreadsheet comparison](../../spreadsheet/DOX.md#offline-co-authoring-c16-1173)
for package changes and formula dependencies.
## XLSX lookup verification (#1164)

[`xlsx_lookup_verify`](src/xlsx_lookup_verify.rs) computes independent X06
Stage A results from decoded `CellValue` slices in memory. Scalar INDEX and
MATCH use one-based positions. Area INDEX keeps an axis when its coordinate
is zero. Approximate MATCH returns `#N/A` for out-of-order comparable keys.
Linear XLOOKUP accepts unsorted keys and breaks ties in scan order. Only a
miss selects the optional fallback. Non-finite keys give `#NUM!`.

MATCH type 0 and XLOOKUP wildcard mode accept up to 255 UTF-16 units per
pattern. The matcher uses one row of prefix states and a shared limit of
16,777,216 state updates per search. Exceeding either limit gives `#VALUE!`.
The module tests cover these limits and lookup results independently of
[worksheet evaluation](../../spreadsheet/DOX.md#lookup-and-reference-functions-x06-1164).
Native Excel comparison remains pending.
## DOCX complex objects (B15 Stage A, #1132)

Pass the complete [B15 inventory](../../office-docx/DOX.md#b15-complex-objects-1132)
from `ObjectDocument::objects()` to `docx_complex_objects::validate`. It checks
preorder, reciprocal edges and slot policy for up to 4,096 objects and 64 levels.
`Inventory::iter` pairs each object with `Editable`, `PreserveOnly` or
`ExternalHandOff`. Only existing editable slots can change. `check_action`
denies activation and external fetches for every class.

Keep the original inventory and pass the reopened copy's inventory and the
requested edits to `check_round_trip`. IDs are local to that document. Ordered
children, parents, anchors, identities, policy and untouched values must match.
The format editor owns opaque byte preservation. Stage A adds no runtime route
or launch permission and leaves B01 admission unchanged.

## Mail merge preview (B09 Stage A #1026)

[`PreviewPlan`](src/docx_mail_merge_preview.rs) pins the text template and
source bytes by SHA-256 (16 KiB template, 4 MiB source). Supply the exact
first-row headers and mapping. Select the CSV encoding and delimiter or
the XLSX sheet name and formula policy. The
[`office-docx` engine](../../office-docx/src/mail_merge/preview.rs) evaluates
one batch of up to 1,000 rows and 64 columns. Select by source row number.
Blocked rows expose only diagnostics.

Resolve the active tenant, actor, mailbox, sender, merge ID and preview
grant on every call. Advance the grant revision on edits and permission changes.
Ready rows carry the pinned policy and attachment manifest version, parsed
table digest, recipient and rendered body digest. No approval, generation or
delivery runs here. [Synthetic tests](src/docx_mail_merge_preview/tests.rs)
cover both formats. Word and Excel LTSC 2024 comparison remains pending.
## Document exchange (B16 Stage A, #1027)

[`docx_exchange`](src/docx_exchange.rs) binds the [format preview and policy](../../office-docx/DOX.md#document-exchange-b16--1027)
to the selected tenant, actor, Drive space, node, version and SHA-256. Show
font, field, content-control and protection findings before confirming import,
conversion to a separate DOCX or opaque preservation. Recheck the authorized
selection at execution. Detected protection, signatures or macros allow only
preservation. The engine never decrypts or executes content.

Supply distinct node and version IDs in the same space for conversion. Retain
the `Record` and pass fresh original and copy snapshots to `verify_copy` for
identity checks and deterministic replay. Synthetic unit tests cover this
in-memory contract. Storage, native Word LTSC 2024 and remote licensing remain
unverified. No route or feature switch changes.

## Mail merge generation plan (B10 #1131)

[`MailMergePlan`](src/docx_mail_merge_plan.rs) wraps the in-memory
[`office-docx` generator](../../office-docx/src/mail_merge/generate.rs).
Supply the pinned template, source and parsed table digests, one preview
binding per source row, and the policy and version in force at preview.
Each attempt checks current policy and drafts. A recipient, body digest or
ordered attachment mismatch withholds the entire attempt without advancing
retry state.

Keep one plan per merge. Only newly generated rows expose a DOCX, clean
PDF and draft. Later calls retry failed rows and preserve edited drafts.
A draft appearing for a previously failed row blocks the retry. The plan
has no persistence, approval or delivery authority. Unit tests in the
module use synthetic CSV rows and review templates.
## XLSX CUBE verification (X29 Stage A, #1103)

[`verify_cube_formula`](src/xlsx_cube_verify.rs) checks one literal formula
for the seven [X29 functions](../../spreadsheet/DOX.md#offline-olap-and-cube-functions-x29-1103).
Supply the authenticated tenant and trusted grants for this workbook. All
nested calls must use the same exact connection name. `CUBESETCOUNT`
inherits that binding from a nested `CUBESET`. Missing, ambiguous, out-of-scope
and offline grants yield `#N/A`. Only an authorized pending retrieval yields
`#GETTING_DATA`. Success identifies the function without computing a value.

The verifier accepts bracketed member paths, keys, tuples, named sets and
finite set literals. It rejects unresolved references, dynamic MDX, malformed
arguments and exceeded limits with `#VALUE!`. Limits are 8192 UTF-8 bytes
per formula, 4096 per MDX string, 256 per member and 128 per connection name.
Four call levels share 254 members and 128 set items. Ranks run from 1 to 128.
The module's unit tests cover scope, availability, syntax and bounds. It opens
no connection and leaves workbook evaluation and XLSX handoff unchanged.
## XLSX database functions (X26 Stage A, #1100)

[`xlsx_db_funcs_verify`](src/xlsx_db_funcs_verify.rs) evaluates `DSUM`,
`DAVERAGE`, `DCOUNT`, `DGET`, `DMIN` and `DMAX` on decoded cell grids in
memory. `verify` compares the result with an independent typed observation,
including the exact Excel error. Admission and engine failures return `Err`.
The module has no route, storage access or feature activation.

Each rectangular grid includes a header and at least one further row. Office
requires unique, nonblank, case-insensitive database labels even for a
one-based field index. Criteria may repeat a label to intersect bounds.
The [spreadsheet engine](../../spreadsheet/DOX.md#database-functions-x26-1100)
applies all tests within a row and accepts any matching row once. Missing
fields and empty `DGET` selections give `#VALUE!`. Multiple `DGET` matches
give `#NUM!` even when the first target is an error. `DAVERAGE` without
numeric matches gives `#DIV/0!`.

Limits include headers. Both grids allow 128 columns. The database allows
4,096 rows and 8,192 cells, and criteria allow 256 rows and 4,096 cells.
The field and both grids share a 4 MiB UTF-8 text budget. Run the synthetic
cases with `cargo test --locked -p setjoin-office --lib xlsx_db_funcs_verify`
in `server/`. Native Excel qualification remains pending.
## XLSX depreciation and fractional dollars (X22, #1096)

[`xlsx_fin_depr_verify`](src/xlsx_fin_depr_verify.rs) checks decoded SLN,
SYD, DB, DDB, VDB, DOLLARDE and DOLLARFR inputs in memory. SLN accepts signed
inputs and returns `#DIV/0!` for zero life. Other depreciation functions require
nonnegative cost and salvage, positive life and factor, and periods from one
through life. DB truncates the period before validation and allows a prorated
period through life + 1 for a partial first year. VDB uses `0 <= start <= end <= life`.
DOLLARDE and DOLLARFR truncate nonnegative fractions and return `#DIV/0!` for
a zero denominator. Other invalid or non-finite values return `#NUM!`.
Use `verify` with `Precision::Cents` for amounts rounded to cents or
`Precision::Full` for fractional quotes and unrounded results within
`max(1e-10, abs(expected) * 1e-12)`. The module's unit tests run with the
Office library tests. [Worksheet coercion and errors](../../spreadsheet/DOX.md#depreciation-and-currency-conversion-x22-1096)
remain separate.
## X21 bond and security verifier (#1095)

[`xlsx_fin_bonds_verify`](src/xlsx_fin_bonds_verify.rs) independently
recomputes numeric `PRICE`, `YIELD`, `ACCRINT`, `DURATION`, `MDURATION`,
`DISC`, `INTRATE` and `RECEIVED` calls. Pass `evaluate` whole date serials
in the workbook's date system and numeric arguments in worksheet order.
Supply explicit par for `ACCRINT`. Basis defaults to 0 and its calculation
method defaults to 1. The verifier checks exact bases 0–4 and frequencies
1, 2 or 4 before applying the [X21 day counts](../../spreadsheet/DOX.md#x21-securities-functions-1095).

`YIELD` uses at most 64 bracket probes and 100 Newton or bisection steps.
It returns `#NUM!` if no nonnegative yield reprices within `1e-13` of
the target in relative terms. `verify` compares a numeric observation
within `1e-10 * max(1, abs(expected))` and propagates calculation errors.
Stage A runs in memory with no workbook writes or runtime registration.
## X17 continuous distribution verifier (#1091)

[`xlsx_stat_cont_verify`](src/xlsx_stat_cont_verify.rs) provides independent
Stage A scalar checks for the [spreadsheet X17 functions](../../spreadsheet/DOX.md#continuous-distributions-x17-1091).
It covers normal and standard normal distributions and inverses, plus
lognormal, exponential, gamma and beta distributions. Pass finite numbers
and a boolean for CDF (true) or density (false). Beta defaults to [0, 1].
Use `beta_dist_with_bounds` for a custom interval.

Both inverses require 0 < p < 1 and an absolute CDF residual at most 1e-9
after scaling. Invalid domains, nonfinite results, singular densities and
failed convergence return `#NUM!`. The module's unit tests exercise these
checks in memory. Workbook evaluation and Drive saves are unchanged.
## XLSX statistical verifier (X18 Stage A, #1092)

[`xlsx_stat_tests_verify`](src/xlsx_stat_tests_verify.rs) independently computes
`CONFIDENCE.NORM` and `CONFIDENCE.T` half-widths and `Z.TEST`, `T.TEST`,
`F.TEST` and `CHISQ.TEST` probabilities. Callers supply numeric slices of up
to 8,192 values each and integer sizes and selectors. The verifier runs in
memory and leaves [worksheet evaluation](../../spreadsheet/DOX.md#x18-statistical-functions)
unchanged.

The verifier accepts one degree of freedom. This covers `CONFIDENCE.T`
at size two, `T.TEST` with two pairs, `F.TEST` with two observations in
either sample and `CHISQ.TEST` on a 2×2 table or two-element vector.
Welch retains fractional degrees, including values between one and two.
Degrees below one give `#DIV/0!`.

- Both confidence functions and `Z.TEST` return `#NUM!` for nonpositive
  explicit sigma. `Z.TEST` returns `#DIV/0!` when the estimated variance
  is zero, as does `F.TEST` when either sample has zero variance.
- Paired `T.TEST` returns `#N/A` for unequal lengths. Pooled and Welch
  samples may differ in length and one may be constant. All three tests
  return `#DIV/0!` for insufficient observations or nonpositive standard error.
- `CHISQ.TEST` returns `#N/A` for mismatched, empty or singleton tables.
  A zero expected count gives `#DIV/0!` even in a singleton table.
  Negative expected counts give `#NUM!`.

Alpha outside (0, 1), non-finite inputs and exceeded limits give `#NUM!`.
The module's unit tests cover reference values and these boundaries.
## XLSX legacy statistics verifier (#1101)

[`xlsx_legacy_stats_verify::verify`](src/xlsx_legacy_stats_verify.rs) compares
the 40 [X27 calls](../../spreadsheet/DOX.md#legacy-statistics-and-rounding-x27-1101)
with their successors on an isolated sheet. Stage A accepts scalar literals
and single-column ranges, up to 255 arguments and 65,536 referenced cells.
Inspect both results or call `agrees()`. It compares worksheet errors, ranks,
modes, integer quantiles and rounding exactly. Other numbers use a relative
tolerance of 2e-11, tightened to 1e-12 outside 1e-100 through 1e100 in magnitude.
No file access, runtime switch or native Excel qualification is involved.
## X12 text verification (#1086)

[`xlsx_text_format_verify`](src/xlsx_text_format_verify.rs) computes expected
text or `#VALUE!` from already-coerced values in memory. Stage A takes flattened
cells for `CONCAT` and `TEXTJOIN`, a single delimiter, and signed integer
counts and positions. Inputs and outputs are limited to 32,767 UTF-16 units.
Both joins and `REPT` check the complete length before allocating the result.
`REPLACE` counts Unicode scalars from one. `SUBSTITUTE` matches literal,
non-overlapping occurrences. `TRIM` collapses only ASCII spaces and `CLEAN`
removes only C0 controls.

`TEXT` checks finite numbers against the [X12 numeric formats](../../spreadsheet/DOX.md#x12-text-functions)
with decimal ties rounded away from zero. It accepts up to 255 UTF-16 units
of format text. Date and time formats and workbook evaluation are outside
this verifier. The module's unit tests cover the limits and error cases.
## DOCX notes and bibliography (B07 Stage A, #1071)

[`Inventory::verify`](src/docx_notes_bibliography.rs) checks decoded IDs and
keys in memory. Supply anchors in reading order and all ordinary definitions,
excluding separators. Each positive ID must occur once on each side within
its kind. Edits use original IDs. Apply the final assignments to both sides
simultaneously, numbering footnotes and endnotes separately from one.
Delete a note only as an explicit reference and definition pair.

Supply one case-sensitive key per citation occurrence. `BrokenCitation`
identifies the first invalid key, missing source or missing bibliography
entry by occurrence index. A bibliography entry protects its source from
deletion even if uncited. The two note kinds share an 8,192-note limit.
Citation occurrences, sources and bibliography entries each have a separate
8,192-item limit. Keys are at most 128 UTF-8 bytes. Package parsing and
writing remain outside this verifier.
## DOCX review merge (#1074)

[`docx_review_merge::plan_merge`](src/docx_review_merge.rs) compares two
independent B04 reviews against a trusted base in memory. Bind each snapshot
to its immutable Drive version. Both branches must match the base tenant,
space, document and base revision. Supply a live read check for all three
versions that denies access if any grant is unknown.

The [B17 engine](../../office-docx/DOX.md#three-way-review-merge-b17--1074)
checks ancestry and preserves source-local revision IDs, attribution and
comment threads. A paragraph changed on both branches is an unresolved
hunk with the base and both alternatives, even if the accepted text agrees.
`automatic()` and `conflicts()` share zero-based paragraph indices.
`merged()` requires a conflict-free plan. Stage A enables no route, package
write or Drive publication.

Run `cargo test --locked -p setjoin-office --lib docx_review_merge::` from `server/`.
## XLSX sum and rounding verifier (X01 Stage A, #1080)

[`xlsx_math_sum_verify`](src/xlsx_math_sum_verify.rs) checks captured numbers
and Excel errors exactly against results recomputed from decoded cells in
memory. It has no workbook, save or runtime hooks. Each row-major reference
holds 1–8192 cells. `SUM` and `SUMPRODUCT` take up to 255 references.
`SUMIF` and `SUMIFS` accept up to 255 UTF-16 units per criterion and
`SUMIFS` accepts 1–127 pairs. Text bytes and wildcard steps share a
4,194,304-unit budget per call. Exceeding a limit or misaligning dimensions
in a conditional sum or product returns `#VALUE!`.

The four aggregates use Neumaier compensation. `CEILING.MATH`, `FLOOR.MATH`
and `MROUND` use integer remainders of the shortest round-tripping decimals.
`MROUND` takes ties away from zero and rejects opposite nonzero signs with
`#NUM!`. The module's unit tests cover cancellation and half-cent boundaries.
## Contract PDF gate (B08 Stage A, #1072)

Run [`preflight`](src/docx_contract_pdf_gate.rs) with the pinned version,
source bytes and redline report before clean-copy acceptance. Supply the
planned full pagination and face mappings in first-use order. Physical pages
start at one. Positive margins must leave printable space. Each signature
block must stay on the page with its introducing clause. Present pending
revision counts, unresolved threads and each requested and replacement face.

`verify_final` requires the same warnings acknowledged in order. A trusted
renderer supplies the final page geometry, normalized content and placement
hashes, signature positions, decoded font sizes, source revision and PDF
digest. The gate checks fidelity against the plan, requires embedded outlines,
runs [P01](../../mime/DOX.md#pdfset-admission-p01) and hashes the exact PDF.
The receipt binds the big-endian version ID and both SHA-256 digests.
The [B08 writer](../../office-docx/DOX.md#contract-pdf-export-slice-b08--1072-refs-only)
currently relies on viewer fonts, so its output alone cannot pass. This
in-memory gate does no rendering, font extraction, authorization or publishing.
## DOCX styles and sections (B14 Stage A, #1073)

[`docx_style_structure`](src/docx_style_structure.rs) checks borrowed
[B14 template data](../../office-docx/DOX.md#b14-templates-and-long-documents-1073)
in memory. Pass `validate_styles` the declarations before deduplication and all
referenced style kinds and IDs. It checks up to 4,096 styles and 32 styles per
`basedOn` chain, including both endpoints. Only `basedOn` contributes properties.
`StyleTable::resolve` overlays declarations from root to child, then direct
formatting, preserving explicit off values. The editor handles toggle rendering.

For `validate_sections`, pair each section with the DOCX reader's resolved
bindings and its displayed page span from the same revision. Include the
implicit final section in the 4,096 limit. Paragraph ranges must partition the
body. Omitted default, first and even slots inherit independently. Each span
has at least one page and continues from the preceding span or explicitly
restarts at a positive number. Package admission and pagination stay upstream.

## XLSX cross-sheet recalculation (C02 Stage A, #1028)

[`xlsx_cross_sheet_recalc::verify`](src/xlsx_cross_sheet_recalc.rs) binds a
synthetic case to the host's tenant, workbook and revision. It imports a
deliberately stale manual-mode cache and uses the [C02 engine](../../spreadsheet/DOX.md#formula-evaluation-and-recalculation-c02-1028)
to check each input edit, row insertion and formula copy against the expected
dirty cells, formula text and typed results. Independent full calculation and
in-memory XLSX save, reopen and recalculation must agree on every cell and name.

Cases allow 2–8 sheets, 256 cells, 16 names and 16 edits. Comparisons are
exact, with integer cents in the monthly fixture. Cycles, volatile calls and
spills are refused. No runtime wiring. Native Excel LTSC 2024 parity is pending.

## Protected workbook exchange (C14 Stage A, #1030)

[`xlsx_exchange::Plan`](src/xlsx_exchange.rs) binds the immutable source and
requested format to an actor, tenant, document epoch, Drive version and SHA-256.
Supply a fresh authorized pin and the proposal's source pin to `review`.
Both must match. The [exchange engine](../../spreadsheet/DOX.md#read-only-workbook-exchange-c14-1030)
inspects up to 16 MiB per input. Reports show formats, risk differences,
changed part counts and both directions of protection changes by kind.
They omit names, paths, coordinates and ACLs.

Keep the original under its existing controls on every refusal. Only risk-free
XLSX repackaging with identical members and protections returns a verified copy.
The guard performs no conversion, decryption, activation or writes.
Run `cargo test --locked -p setjoin-office --lib xlsx_exchange` in `server/`
for synthetic cases. Native Excel LTSC 2024 comparison remains pending.

## XLSX round trip (C01 Stage A, #994)

[`xlsx_roundtrip::prepare`](src/xlsx_roundtrip.rs) checks a batch of 1–32
changes against the host's tenant, account and document epoch and the
[pinned launch](#pinned-xlsx-handoff-1067) for the actor, space, file and
base version. Targets use stable sheet IDs. Insert and move destinations
are zero-based positions. Insert and copy allocate the highest ID plus one.
Structural checks compare the active ID, ordered tabs, typed cells, styles,
formulas and scoped names. The handoff also checks the date system on reopen.

Only the complete batch yields `Prepared`. Keep the original on any refusal,
including names outside the [static profile](../../spreadsheet/src/named_range_guard.rs),
tables, pivots, charts, annotations, validation rules, conditional formats
and array formulas or spills. No I/O or runtime wiring. The [synthetic tests](src/xlsx_roundtrip/tests.rs)
expect a second editor's change from 7 to 11 to leave the copy at 7 and
raise Cover!A1 from 23 to 27. Native Excel LTSC 2024 comparison remains pending.

## Pinned XLSX handoff (#1067)

[`xlsx_handoff`](src/xlsx_handoff.rs) is a library entry point for the
[spreadsheet engine](../../spreadsheet/DOX.md). It adds no route or migration.
Office feature flags stay default-OFF. Native Excel LTSC 2024 reopen,
cross-sheet recalculation and save parity remain **pending**.

The [P10 Stage A guard](src/xlsx_drive_handoff_guard.rs) models a single
Drive head in memory. Share one `DriveHead` per tenant, space and file across
writers. Pass `validate_and_advance` the producer's metadata and prepared
bytes, an independently resolved live write grant (`None` on denial or
uncertainty) and a Drive-assigned version ID. The actor, scope, grant epoch
and base must match exactly. The new ID must exceed the head. The guard
checks the XLSX MIME, filename extension, nonzero length and SHA-256 before
advancing. The immutable result preserves the producer's fresh, stale or
unknown formula-cache marker. Refusals leave the head unchanged. This
model performs no storage operations. Durable saves still use the reducer
and conflict handling below.

1. Resolve `projection` using the launch token and load the projected content.
   Pass the immutable `Launch`, selected Drive version ID and original bytes
   to `Edit::open`. The pin records the launch, session, actor, file, base,
   original SHA-256 and ordered sheet IDs and names. Size, digest, write
   capability, XLSX MIME and extension must agree. Keep the original on any
   `Refusal`. The editor never writes to its input.
2. Use `set_value`, `set_formula`, `set_format` and `set_active_sheet` on
   zero-based sheet positions. Each edit recalculates a private copy.
   `insert_sheet`, `copy_sheet` and `move_sheet` first verify the expected
   sheet list, then round-trip the candidate before adopting its new order.
   Copy inserts after the source and refuses sheets that own structured
   tables, pivot reports or charts, even when a linked chart is on another
   sheet. Move takes a final index. `set_format` accepts up to 256 UTF-8
   bytes per font name and 1024 per number format. Both `set_format` and
   `set_value` (which can derive date and number styles) round-trip
   the candidate before adoption, enforcing the 4 MiB uncompressed part limit
   on the accumulated `xl/styles.xml`. Keep the original
   launch pin for authorization. The manifest and receipt describe the output
   sheet IDs and names. Both open and `prepare`
   perform full engine recalculation before serialization and again on
   reopen. Compare sheet order and IDs, active sheet, defined names, cell
   addresses, formulas, typed values, style indices, resolved formats and
   recomputed results.
   Unsupported parts, protection, macros, cycles, formula errors and loss
   of fidelity refuse editing or save. An imported formula cache proves nothing.
3. Retain the immutable `Prepared` bytes and operation key through retries.
   `Prepared::save` requires the matching user principal and launch token.
   A scoped effect transaction orders XLSX saves by space before acquiring
   shared registration locks and charging quota. The `XLSX_NEEDS_UPLOAD`
   read avoids new claims for existing receipts and defers denials to V013.
   Registration uses the projected target and epoch for ACL spaces.
   `WOPI_SAVE_ACCEPT` always receives the original base and a chunk array
   containing the computed digest, size and `xlsx` sheet snapshot. Drive
   persists the chunk references and workbook bytes carry sheet identities.
   The receipt returns the snapshot. Reopen reconstructs it from the bytes.
4. Supply a trusted, idempotent storage callback. It must publish the exact
   bytes to the supplied Drive content address within the effect deadline.
   Promotion follows reducer acceptance under the chunk lock, before commit.
   Storage failure rolls back database changes. Keep canonical objects on
   uncertain commit and retry the same payload and key. Only `Committed`
   confirms success. A conflict returns its own branch and version IDs.
   Replay skips promotion, and changed content under that key fails with
   `BZ326`. Reopen from a fresh projection for subsequent edits.

The profile admits one 4 MiB Drive chunk, classic single-disk ZIP without
comments, 128 entries, 4 MiB per part, 12 MiB expanded, 32 sheets, 8192
cells and 4 MiB of expanded cell text. Large shared-string tables reduce
the cell cap to bound worst-case text cloning to 64 MiB before parsing.
Manifest and reducer reply bounds
are 8 KiB and 4 KiB. Operation keys are limited to 200 bytes.

Run `cargo test --locked -p setjoin-office --lib` in `server/` for the
[synthetic workbook tests](src/xlsx_handoff/xlsx_handoff_tests.rs).
For #994, the structural edit case inserts Cover, copies Input data to
Backup, and moves Summary to the second position. A second synthetic
editor changes Input data!A1 from 7 to 11. Expect Summary!A1 to change
from 14 to 22, Backup!A1 to stay 7 and the blank Backup!B2 to retain
bold percentage formatting. A rejected edit must leave the prior output
unchanged. The web preview uses
[`openpyxl_workbook.xlsx`](../../spreadsheet/tests/fixtures/openpyxl_workbook.xlsx)
(SHA-256 `91b935c3bef30be1f938887e3d94f6e09cc368319bd887e953c134ea84514bd2`).
Its saved tab is Data Set, with Amount in A1. These are synthetic expectations.
For native comparison, use independent copies, record both build IDs,
roles, language, region and settings, then reopen and edit in LTSC 2024.
Record actual types, formats, tabs and dependencies before judging differences.

The [live handoff test](tests/xlsx_handoff.rs) uses disposable PG17 with
V013, `TEST_DB_DSN` for fixtures and `DB_APP_DSN` for application calls.
Run `REQUIRE_DB=1 cargo test --locked -p setjoin-office --test xlsx_handoff`.
It seeds a synthetic cohort without changing feature flags and uses an
in-memory store for the object bytes. It exercises simultaneous saves,
both refs, retries, reopen and further editing, quota, failed storage,
permission revocation, fencing and lock rejection. It does not qualify S3
or a native spreadsheet application.

## Microsoft 365 function comparisons (C15 Stage A, #1031)

[`xlsx_m365_compat::Plan`](src/xlsx_m365_compat.rs) uses the
[spreadsheet catalogs](../../spreadsheet/DOX.md#microsoft-365-compatibility-catalog-c15-1031)
for LTSC 2024 and Current Channel 2508. Each registered spelling has separate
normal, boundary and error samples. The host supplies synthetic workbook and
step digests, independent copy IDs and a tenant and run scope. The plan caps
fixtures at 256 and results at 1,024 cells per grid.

Reviews compare read-only opening, incremental and full calculation and
reopen after an edit. Numeric tolerances are frozen per build and function.
Previews require a separate build. [Unit tests](src/xlsx_m365_compat/tests.rs)
use decoded captures only. Native Excel, service and license checks remain pending.

## Microsoft 365 text and statistics verifier (X31 Stage A, #1140)

[`xlsx_m365_text_stats`](src/xlsx_m365_text_stats.rs) computes reference
results in memory from decoded arguments. `TEXTSPLIT`, `TEXTBEFORE` and
`TEXTAFTER` match ordered delimiter lists on Unicode scalar boundaries.
`ARRAYTOTEXT` and scalar `VALUETOTEXT` support concise and strict formatting.
The verifier caps text at 32,767 UTF-16 units, arrays at 16,384 columns and
65,536 cells, repeated padding at 1 MiB and matching at 1,048,576 comparisons.
An empty spill gives `#CALC!`. Missing matches and default padding give
`#N/A`. Invalid arguments and limit violations give `#VALUE!`.

`STDEV.S` and `STDEV.P` use centered, scaled Welford updates on numeric
slices. Insufficient observations give `#DIV/0!` and non-finite inputs
or results give `#VALUE!`. Inline tests use synthetic fixtures. This module
does not register workbook functions or establish native Excel parity.
## XLSX entity fields (X30 Stage A, #1139)

[`EntityRegistry`](src/xlsx_entity_fields.rs) consumes a decoded snapshot for
one nonzero tenant and one source. Supply the authenticated tenant and current
access policy on every read. Cross-tenant records, links and reads are blocked.
Numeric links resolve only inside the snapshot. No provider requests occur.

`field_value` and `dot_field` share the [spreadsheet field rules](../../spreadsheet/DOX.md#entity-fields-x30-1139).
Pass the bound cell's key and decoded selector, such as `HQ.City`. The limit
of eight segments includes links and inline fields. Missing fields and dangling
links return `#FIELD!`. Revisiting an entity or ending on a non-scalar returns
`#VALUE!`. Only `resolve_cached_readonly` exposes stale linked scalars offline
or under unentitled LTSC. Revocation blocks all reads. The in-memory unit tests
cover decoded inputs only. Native Microsoft 365 verification remains pending.
## XLSX lexical evaluation (X10 Stage A, #1138)

[`xlsx_lambda_eval::evaluate`](src/xlsx_lambda_eval.rs) takes a borrowed numeric
expression and limits. It performs no parsing, workbook writes or I/O.
`LET` evaluates bindings in order. A directly bound `LAMBDA` can call itself.
Nested scopes may shadow names, but this boundary rejects case-insensitive
duplicates within a single declaration, including a single `LET`. The
[workbook evaluator](../../spreadsheet/DOX.md#lexical-functions-and-array-callbacks-x10-1138)
keeps its existing rebinding rules.

`MAP` broadcasts singleton axes. `REDUCE` and `SCAN` fold in row-major order
with an optional seed. Callbacks produce one number per invocation. Each
evaluation permits at most 32 active calls (`#NUM!`), 1,000,000 shared steps,
4,096 pending tasks or operands per stack, 65,536 binding slots and 65,536
cells per array (`#CALC!` on exhaustion). Callers can lower the call and
step limits. Failure discards all partial results.
## XLSX array verifier (X08 Stage A, #1137)

[`xlsx_array_stack`](src/xlsx_array_stack.rs) independently checks captured
results for `TAKE`, `DROP`, `CHOOSEROWS`, `CHOOSECOLS`, `VSTACK`, `HSTACK`,
`WRAPROWS` and `WRAPCOLS` against the [X08 worksheet contract](../../spreadsheet/DOX.md#array-slicing-stacking-and-reshaping-x08-1137).
Supply rectangular row-major `CellValue` slices and integral controls.
Pass the operation's result and the complete observed rectangle to `verify`.
Shape, types and values must match, including error cells. The 65,536-cell
output cap includes padding. A limit refusal cannot count as a match.
The in-memory unit tests cover signed counts, repeated selectors, typed
padding and size limits. Workbook evaluation and placement remain in the
spreadsheet engine.
## XLSX array verifier (X05 Stage A, #1135)

[`xlsx_rand_sequence`](src/xlsx_rand_sequence.rs) generates reference arrays
from decoded `SEQUENCE` or seeded `RANDARRAY` arguments. `Array::verify`
compares the shape and all row-major values exactly. It uses the
[X05](../../spreadsheet/DOX.md#random-and-sequence-functions-x05-1135)
65,536-cell limit and standalone SplitMix64 seed. Workbook recalculation
derives a separate stream per cell. Integer endpoints must be integral
and within ±2⁵³. Decimal draws exclude the upper bound unless both bounds
are equal. The verifier returns `#VALUE!` for zero dimensions or invalid
arguments and `#CALC!` for overflow, excess cells, allocation failure or
non-finite results. It never opens or modifies a workbook.

## XLSX automation review (I15 Stage A, #1052)

[`xlsx_automation_review`](src/xlsx_automation_review.rs) classifies each
script, cloud connector or Python calculation as workbook-only, dependent on
a tenant service ID or unsupported. Supply fresh approval for the actor,
workbook revision, item and synthetic sample. Pin independent copies, builds,
workbook and operation digests, role, language, region and settings.

Keep the redacted captures with the trigger, input, typed output, retry,
offline, replay and revocation differences. Missing approval, evidence or
required service keeps the original tool. Transfers and system access fail
review. Stage A executes nothing. Matches apply only to the synthetic sample.
Native and service verification remain pending.

## External refresh policy (C11 Stage A, #1134)

[`xlsx_external_refresh`](src/xlsx_external_refresh.rs) is an in-memory gate
for manual workbook links and [Power Query](../../spreadsheet/DOX.md#controlled-external-data-and-power-query-preview-c11-1134)
sources. Refresh defaults OFF. Before DNS, check the exact HTTPS URL and
connector against trusted tenant policy and obtain explicit consent for the
actor, tenant, Drive space, file, revision and endpoint. Keep full inventory,
credential and privacy checks in place. Preflight all sources before use.

Supply fresh, complete DNS results for the approved host to `pin`. Any blocked
address refuses the request. A future transport must use the pinned socket
with the original TLS hostname, disable redirects, proxies and repeat lookups,
and enforce the approved limits throughout refresh. Tenant limits can lower
the ceilings of 10,000 rows before filtering, 4 MiB expanded and 30 seconds.
Stage A adds no live connector, route or workbook changes.
## Monthly pivot validation (C06 Stage A, #1133)

[`xlsx_pivot_refresh`](src/xlsx_pivot_refresh.rs) uses the
[internal pivot engine](../../spreadsheet/DOX.md#internal-pivots-c06-1133)
in memory. `build` accepts a range or table with `Dept` first on rows,
`When` grouped by month on columns and `Sum` of `Amount`. Edit the source in
the workbook and call `refresh`. `slice` replaces the slicers and keeps report
filters. Blank items remain distinct from literal `(blank)` text, and
selections survive removal and reinsertion.

Refresh and slice invalidate the report before staging a workbook copy.
Publication requires a newer revision, resolved references and finite totals.
Failure leaves the pending definition stale and returns
`RefreshFailed { last_good_revision }`. Zero means no successful in-memory
snapshot. `validate_cache` compares the entire supplied snapshot with the
current report. A reopened workbook requires refresh. Unit tests in the
module use synthetic workbooks. No route, persistence or rollout changes.
## Dynamic array verifier (X07 Stage A, #1136)

[`xlsx_filter_sort`](src/xlsx_filter_sort.rs) computes reference spills for
`FILTER`, `SORT`, `SORTBY` and `UNIQUE` from rectangular rows of
`setjoin_spreadsheet::CellValue`. Supply resolved arguments and represent
scalars as 1×1 arrays. The [X07 contract](../../spreadsheet/DOX.md#dynamic-filter-sort-and-unique-x07-1136)
defines comparison, stable ordering and blank handling. Masks and sort keys
must match a complete axis or return `#VALUE!`. Only a valid empty selection
reads `if_empty`. Nonfinite numbers in a consumed array give `#NUM!`.

Each array, including the output, is limited to 65,536 cells and the Excel
column limit. Operands share a one-million-cell and 16 MiB text budget per
call. `Error::LimitExceeded` rejects the operation without a partial result.
The unit tests run in memory. Workbook evaluation, placement and native
Excel qualification remain outside this verifier.
## XLSX web function policy (X28 Stage A, #1102)

[`WebFunctionPolicy::verify`](src/xlsx_web_func_policy.rs) checks one decoded
call. Pass materialized scalar strings and check nested calls separately.
Only `ENCODEURL` and `FILTERXML` produce values. Both use fixed formulas in a
fresh in-memory workbook with the [X28 text, XML and XPath limits](../../spreadsheet/DOX.md#web-network-and-external-add-in-formulas-x28-1102).
Invalid local inputs return `#VALUE!`. Policy denials return `#BLOCKED!`,
including RTD and external add-ins even with HTTPS exceptions.

By default no endpoint passes. Supply exact `WEBSERVICE` URLs and a separate
optional `STOCKHISTORY` provider from trusted configuration. Each needs a
complete, current set of public IP addresses. `HttpsPreflight` reports only
eligibility. Stage A performs no DNS, fetch or provider execution and leaves
workbook recalculation unchanged. Any future transport must pin the checked
addresses, verify TLS for the approved name and disable redirects and proxies.
## XLSX information verifier (X25, #1099)

[`xlsx_info_funcs_verify::Verifier`](src/xlsx_info_funcs_verify.rs) checks
resolved calls against the [X25 contract](../../spreadsheet/DOX.md#information-and-sheet-attributes-x25-1099)
in memory. Pass a workbook, formula location, typed arguments and the observed
result to `verify`. Recalculate before reading formula values. Stale or circular
references fail verification separately from Excel errors. Check predicates
element by element. `TYPE` accepts a whole array and `CELL` uses the upper-left
cell of a range.

`INFO` exposes only worksheet count and calculation mode. `CELL` exposes
coordinates, contents, type and format classification. The filename is always
empty. Neither function reads host metadata. Stage A adds no runtime wiring.
## X24 engineering verifier (#1098 Stage A)

[`xlsx_eng_complex_verify`](src/xlsx_eng_complex_verify.rs) computes in-memory
reference values from scalar arguments independently of the
[worksheet evaluator](../../spreadsheet/DOX.md#x24-engineering-functions-1098).
It adds no workbook dispatch or runtime wiring. Complex text accepts decimal
and exponent components with an optional lowercase `i` or `j`. Plain reals
carry no suffix preference. `IMSUM` and `IMPRODUCT` take 1–255 operands.
The verifier returns `#VALUE!` for invalid `COMPLEX` suffixes or conflicting
units and `#NUM!` for malformed text, a zero divisor, non-finite values,
undefined arguments or failure to converge.

`BESSELJ` truncates nonnegative orders through 100,000 and accepts |x| ≤ 1024.
It uses a bounded power series through |x| = 8 and checks agreement between
successive backward recurrences above that point. `ERF` and `ERFC` use a
central series and a continued fraction for the tail. `erf_between` evaluates
two-limit intervals using the smaller tail when both limits lie beyond ±1
on the same side. Unit tests live in the module.
## XLSX engineering verifier (X23 Stage A, #1097)

[`xlsx_eng_base_verify`](src/xlsx_eng_base_verify.rs) independently recomputes
`BIN2DEC`, `HEX2BIN`, `OCT2HEX`, `BITAND`, `BITOR`, `BITXOR`, `BITLSHIFT`,
`BITRSHIFT` and `CONVERT` from resolved scalar arguments. Use `Call::evaluate`
for the expected `CellValue` or `Call::verify` to check an observed value.
The caller handles formula parsing, coercion and argument errors.

Follow the [X23 widths, unit table and comparison tolerances](../../spreadsheet/DOX.md#x23-engineering-functions).
Ten digits encode signed 10-, 30- and 40-bit words in binary, octal and
hexadecimal respectively. Bit operands and results must fit unsigned 48 bits.
Unknown or incompatible units give `#N/A`. Only numeric `CONVERT` results use
a tolerance. The verifier has no workbook, storage or route side effects.
The module's unit tests cover all binary words, narrowing, shift overflow,
unit families and affine temperatures. Native Excel parity remains pending.
## XLSX cash flows and interest (X20 Stage A, #1094)

[`xlsx_fin_cashflow_verify`](src/xlsx_fin_cashflow_verify.rs) independently
checks PV, FV, PMT, IPMT, PPMT, NPER, RATE, NPV, IRR, XNPV and XIRR on numeric
inputs. Receipts are positive and payments negative. NPV starts at period one,
IRR at zero. NPV accepts rates below −1 and returns `#DIV/0!` at −1.
PV, FV and PMT accept negative period counts. Dated flows use Excel 1900
serial days in any order from the first date onward, net same-day amounts
and discount on an actual/365 basis. XNPV requires a positive rate.

Inputs are limited to 8,192 flows. IRR and XIRR need both signs after netting.
RATE, IRR and XIRR default to a 10% guess and return `#NUM!` if bounded
iteration cannot verify a finite root. Inline tests cover reference values,
payment identities and error cases. Stage A performs no I/O and leaves the
[worksheet evaluator](../../spreadsheet/DOX.md#cash-flows-loans-and-rates-x20-1094)
and Office activation unchanged.
## X19 discrete distribution verifier (#1093)

[`xlsx_stat_discrete_verify`](src/xlsx_stat_discrete_verify.rs) provides
independent Stage A reference values for `BINOM.DIST`, `BINOM.INV`,
`POISSON.DIST`, `HYPGEOM.DIST` and `NEGBINOM.DIST`. Pass numeric arguments
in worksheet order and a boolean cumulative flag for the four distributions.
The [X19 scalar domains](../../spreadsheet/DOX.md#discrete-distributions-and-probability-x19-1093)
apply. The verifier caps truncated counts at 1,000,000, including the total
of successes and failures for `NEGBINOM.DIST`. Invalid arguments and counts
above the cap return `Err("#NUM!")`. Inline tests cover reference values,
CDF monotonicity and inverse thresholds. No workbook or runtime wiring changes.
## XLSX statistics verifier (X15 Stage A, #1089)

[`xlsx_stat_spread_verify`](src/xlsx_stat_spread_verify.rs) independently
checks up to 8,192 resolved numbers in memory. `Statistic::evaluate` returns
the expected value or worksheet error. `Statistic::verify` compares errors
exactly and finite numbers within `1e-12 * max(1, abs(expected))`, following
the [X15 fixtures](../../spreadsheet/DOX.md#statistics-x15-1089).
This library has no workbook or runtime integration.

- `VAR.S` and `STDEV.S` require two observations. `VAR.P` and `STDEV.P`
  require one. Insufficient observations give `#DIV/0!`.
- `PERCENTILE.INC` accepts `[0, 1]`. For `n` observations, `PERCENTILE.EXC`
  accepts Excel's closed interval `[1/(n+1), n/(n+1)]`. The endpoints return
  the minimum and maximum, respectively. `QUARTILE.INC` and `QUARTILE.EXC`
  apply the corresponding bounds to `trunc(q)/4` after rejecting negative arguments.
  Empty percentile inputs, invalid bounds, over-budget samples and
  non-finite arguments or results give `#NUM!`.
- `RANK.EQ` returns the first tied position and `RANK.AVG` the mean tied
  position. Zero order ranks largest first. Missing numbers give `#N/A`.
## XLSX date and workday verifier (X13, #1087)

[`xlsx_date_workday_verify`](src/xlsx_date_workday_verify.rs) computes
independent expected values for the [X13 worksheet functions](../../spreadsheet/DOX.md#date-and-time-functions-x13-1087).
Stage A accepts integer arguments after worksheet coercion and returns a
number or an Excel error literal. It runs in memory without opening a workbook.

- DATE, DATEDIF, EDATE and EOMONTH use serials 0 through 2,958,465.
  January day zero is 0 and the fictitious 1900-02-29 is 60. Reversed
  DATEDIF dates, unknown units and out-of-range dates return `#NUM!`.
- NETWORKDAYS counts both endpoints. WORKDAY excludes the start for nonzero
  shifts. Both INTL variants accept numeric weekend codes or seven Monday-first
  bits. Malformed or all-weekend masks return `#VALUE!`. More than 65,536
  holidays return `#NUM!` before deduplication.
- WEEKNUM accepts 1, 2, 11–17 and 21. Type 21 and ISOWEEKNUM use ISO weeks.
## X11 text verifier (#1085 Stage A)

[`TextFunction`](src/xlsx_text_dbcs_verify.rs) takes already-coerced text and
numeric arguments. `evaluate` returns a spreadsheet `CellValue` and `verify`
compares a supplied observation exactly, including its type. Both run in
memory without changing workbook evaluation or activating a feature.

`LEN`, `LEFT`, `RIGHT` and `MID` count UTF-16 units. Splitting a surrogate
pair returns `#VALUE!`. Their B variants count Unicode 17.0 Wide and Fullwidth
scalars as two bytes and all others as one. A partial double-byte scalar
returns one space. This deliberately differs from the
[spreadsheet approximation](../../spreadsheet/DOX.md#x11-text-and-dbcs-functions)
for characters such as `é`. Inputs and outputs are bounded by 32,767 UTF-16
units and 65,534 DBCS bytes. `UNICODE` reads the first scalar. `UNICHAR`
rejects zero, surrogates, out-of-range codes and U+FFFE/U+FFFF with `#VALUE!`.
`ASC` and `DBCS` fold printable ASCII, spaces, katakana and kana punctuation.
The module tests use synthetic observations. Native Excel parity remains unverified.
## XLSX logic and error verifier (X09, #1084)

[`xlsx_logic_error_verify`](src/xlsx_logic_error_verify.rs) checks one decoded
call against the [X09 rules](../../spreadsheet/DOX.md#conditionals-and-logical-values-x09-1084)
in memory. Pass unevaluated handles and a resolver that distinguishes direct
scalars, cell references and ranges or arrays. `evaluate` returns the expected
cell value. `verify` returns that value on a mismatch. Invalid arity returns
`#VALUE!` before the first resolver call. Logical aggregates scan at most
1,000,000 values per call, including ignored text and blanks.

The module tests check the order of resolver calls and exact Excel error
literals. Stage A adds no workbook execution path or native Excel qualification.
## XLSX statistics verifier (#1088)

[`xlsx_stat_desc_verify`](src/xlsx_stat_desc_verify.rs) checks the Stage A
subset of [X14](../../spreadsheet/DOX.md#descriptive-statistics-and-conditional-counts-x14-1088).
Pass decoded `CellValue` arguments in Excel order to `evaluate` or use `verify`
for an exact numeric or error comparison. Supply references as row-major
rectangles with explicit blanks, including for a single referenced cell.
The verifier runs independently of workbook calculation and save.

The profile covers `AVERAGE`, `AVERAGEIF`, `AVERAGEIFS`, `COUNT`, `COUNTA`,
`COUNTBLANK`, `COUNTIF`, `COUNTIFS`, `MEDIAN` and `MODE.SNGL`. It accepts up to
255 arguments, 127 criteria pairs and 8,192 cells per range. Each criterion
allows 255 UTF-16 units. A call shares 4 MiB of text and four million wildcard
steps. Exceeding a resource budget refuses verification. Misaligned ranges
give `#VALUE!`. The module's synthetic tests leave native Excel parity pending.
## X04 numeric verifier (#1083)

[`xlsx_math_matrix_verify`](src/xlsx_math_matrix_verify.rs) checks numeric
arguments in memory. Stage A adds no runtime wiring. `FACT`, `COMBIN`,
`COMBINA` and `PERMUT` truncate nonnegative inputs below 2^53 toward zero.
`SERIESSUM` takes 1 to 65,536 coefficients in row-major order. The initial
exponent, step and every generated exponent have an absolute limit of
1,000,000. Zero raised to a negative power yields `#DIV/0!`.

`MMULT`, `MDETERM` and `MINVERSE` require nonempty rectangular matrices up to
64 by 64. Shape errors yield `#VALUE!`. Oversized matrices and non-finite
numbers yield `#NUM!`. For singular matrices, `MDETERM` returns zero and
`MINVERSE` returns `#NUM!`, matching the [worksheet evaluator](../../spreadsheet/DOX.md#x04-worksheet-functions).
After row normalization, let `c` be the original normalized column maximum
and `n` the matrix order. A zero row or a pivot magnitude at or below
`n * f64::EPSILON * c` indicates singularity. For nonsingular matrices, both
functions return `#NUM!` if any pivot magnitude is at or below `1e-12 * c`.
Every entry of `MMULT(A, MINVERSE(A))` must match the identity within 1e-12
absolute error before the verifier returns the inverse.
## X03 math verifier (#1082 Stage A)

[`xlsx_math_trig_verify`](src/xlsx_math_trig_verify.rs) checks individual
calls in memory using uppercase names and numeric arguments. It covers
`SIN`, `COS`, `TAN`, their inverses and hyperbolic counterparts, `ATAN2(x, y)`,
`RADIANS` and `DEGREES`. Angles use radians. `evaluate` returns a finite
number or a worksheet error. `verify` checks errors exactly and accepts
numeric differences up to `max(1e-15, 2e-14 * abs(expected))` per the
[X03 contract](../../spreadsheet/DOX.md#x03-trigonometric-and-hyperbolic-functions).
The module's unit tests use synthetic references. Stage A adds no workbook
or runtime integration.
## XLSX numeric verifier (X02 Stage A, #1081)

[`MathFunction`](src/xlsx_math_bounds_verify.rs) evaluates numeric arguments
in memory and verifies a supplied number or worksheet error. It covers
`ABS`, `SIGN`, `INT`, `TRUNC`, `ROUND`, `ROUNDUP`, `ROUNDDOWN`, `MOD`,
`QUOTIENT`, `LN`, `LOG`, `LOG10`, `EXP`, `POWER` and `SQRT`.
The three ROUND functions use the spreadsheet engine's precision range
of −15 through 15. [X02](../../spreadsheet/DOX.md#numeric-bounds-and-transforms-x02-1081)
defines the domain errors and comparison rules. Logs, exponentials, powers
and roots allow relative error up to 2e-15. Other results and errors must
match exactly, and all zero results must be positive zero. Unit tests use
synthetic inputs. Stage A has no workbook or runtime integration.
## XLSX spill recovery (C04 Stage A, #1076)

[`xlsx_spill_recovery`](src/xlsx_spill_recovery.rs) exposes `analyze_spill`
for a proposed shape on the current layout. After each batch of edits, call
`plan_spill_recovery` to recalculate a private copy using the
[spreadsheet engine](../../spreadsheet/DOX.md#dynamic-array-spill-and-spill-recovery-c04-1076).
The preview preserves authored cells and formulas. Blocked anchors display
`#SPILL!` until the target clears. Adopt the preview as a whole so that
followers and dependent values change together.

`changes` compares placements with the input's last calculation. Edits
already calculated in automatic mode appear in the input. This library
does not change the pinned handoff's formula error policy or save files.
Verify with `cargo test --locked -p setjoin-office --lib xlsx_spill_recovery`.
## XLSX calculation controller (C03 Stage A, #1075)

[`CalculationController`](src/xlsx_calc_mode.rs) uses the spreadsheet engine's
[calculation modes and limits](../../spreadsheet/DOX.md#calculation-modes-c03-1075)
in memory. It invalidates incoming formula caches. Manual edits keep stale
display values marked dirty until a successful calculation. Both automatic
modes refresh formulas on edit. Callers use `calculates_on_edit` to schedule
what-if data table previews only in `Automatic`.

The controller publishes a candidate only after every reported cycle has
converged within the sweep count and finite change tolerance. A cycle with
iteration disabled, missing diagnostics or a failed sweep leaves the prior
workbook intact. The pinned XLSX handoff still refuses cycles. The unit tests
cover mode changes, stale dependents, rollback and convergence boundaries.
## XLSX scale limits (C09 Stage A, #1078)

Call [`xlsx_scale_limits::classify`](src/xlsx_scale_limits.rs) on the complete
proposed workbook before allocating cells or parsing formulas. Supply measured
sheet extents, explicit cell counts including styled blanks, every decoded
formula and additional planned bytes for expanded values, caches and scratch
space. The classifier adds cell storage and raw UTF-8 formula bytes. Gaps in
a sparse sheet cost no cells.

The [C09 profile](../../spreadsheet/src/limits.rs) allows 1,048,576 rows and
16,384 columns per sheet, 1,000,000 explicit cells and 256 MiB of estimated
storage per workbook. Each formula admits 8,192 Unicode characters after
trimming and removing one optional leading `=`, and 64 nested calls.
On any refusal keep the complete input. Diagnostics identify the zero-based
sheet and optional formula position without including source text.

Stage A is a standalone library check. The [pinned handoff](#pinned-xlsx-handoff-1067)
retains its tighter package limits. Syntax, expression evaluation and runtime
budgets remain with the spreadsheet engine. The Office library tests under
`xlsx_scale_limits::tests` cover boundaries, overflow and cumulative charges.
## XLSX what-if analysis (C13 Stage A, #1079)

[`xlsx_what_if_verify`](src/xlsx_what_if_verify.rs) uses the
[spreadsheet engine](../../spreadsheet/DOX.md#what-if-analysis-c13-1079)
in memory. `data_table` takes the first result cell, excluding headers.
The first input varies down rows. Columns hold up to 32 formulas or vary a
second input for one formula. The preview checks the 4,096-cell limit and
worksheet edges. It rejects cycles, overlap with inputs or formula dependencies
(including referenced blanks), and unresolved dependencies in the output path.
It never writes the grid.

`ScenarioManager` admits 32 changing cells and 64 named scenarios plus
`Original`. Compare scenarios or inspect a Goal Seek proposal before calling
`apply` or `confirm`. Goal Seek requires finite bounds and target and a
positive finite absolute output tolerance. An unreachable target or exhausted
search returns `NonConvergence`. Each run allows up to 65,536 iterations and
16,000,000 engine work units. Failed operations preserve the previous state.
`rollback` or dropping the manager restores the original workbook. Only
`commit` retains edits in memory. The module's unit tests use synthetic
workbooks. No runtime route, persistence or native Excel qualification is added.
## XLSX tables, names and validation (C05 Stage A, #1077)

Pass the complete decoded inventory to [`xlsx_table_validation::Engine::new`](src/xlsx_table_validation.rs).
The workbook supplies sheet indices and the date system. This check does
not import stored rules, run formulas, mutate cells or change the XLSX handoff.
Tables and static range names share one case-insensitive workbook namespace.
Table rectangles on one sheet cannot share a cell. Each table needs a header
and at least one data row. Column lookup trims and lowercases the header
and returns only data rows.

Supply resolved list entries and ordered numeric bounds. The engine checks
the complete batch before accepting edits, including aggregate header and
list budgets. Whole bounds must be integral, Decimal comparisons are exact,
Date uses Excel serials or strict `YYYY-MM-DD` input, and TextLength counts
UTF-16 units. Empty cells and empty strings require `allow_blank`.
Treat errors and any Stop violation as blocking. Present every Warning and
Information violation even when the edit is permitted. Rule indices follow
input order. Run `cargo test --locked -p setjoin-office --lib xlsx_table_validation`
in `server/` for the in-memory cases.
## X16 forecast verifier (#1090 Stage A)

[`Formula::evaluate` and `Formula::verify`](src/xlsx_stat_forecast_verify.rs)
work on decoded cells in memory. They independently check `SLOPE`, `INTERCEPT`,
`RSQ`, `CORREL`, `FORECAST.LINEAR` and single-predictor `TREND` against the
[X16 contract](../../spreadsheet/DOX.md#regression-and-forecasting-x16-1090).
Each range is limited to 65,536 cells before filtering. Input errors propagate
in argument order. Paired statistics check lengths before excluding positions
with a nonnumeric cell. `TREND` requires dense vectors and accepts an omitted
time index or target vector. Verification compares ordered numeric results
within `1e-10 * max(1, abs(expected))` and requires exact error literals.
The module's unit tests use synthetic data. Workbook recalculation, spill
placement and native Excel qualification remain separate.

## VBA and legacy macro audit (I05 Stage A, #1049)

[`vba_macro_audit::audit`](src/vba_macro_audit.rs) inventories syntax, object
model, UDF and cross-process dependencies for up to 64 named samples per
tenant and review. Supply redacted labels, a trusted scope and separate
approvals. Only isolated Windows Excel or Word and candidate captures on
distinct copies of the approved synthetic input qualify for comparison.
Both must match the pinned SHA-256, steps, lab, builds, role, language,
region and configuration. The collector attests provenance and isolation.

Findings retain ordered arguments, returns, triggers and differences.
An exception must cite a decision covering the exact pair. Missing evidence,
unknown scope, unexplained differences and outstanding cross-process, server,
second-device, peripheral or license dependencies keep the original environment.
User submissions stay inventory-only. The [synthetic tests](src/vba_macro_audit/tests.rs)
run no macros. Native comparison and end-to-end qualification remain pending.
## VSTO runtime evidence (I13 Stage A, #1126)

[`vsto_runtime::Plan::compare`](src/vsto_runtime.rs) checks independent synthetic
copies against a trusted approval, scope, original package, Windows Office and
managed runtime setup, builds and procedure. It compares initialization, open,
up to 128 ordered callbacks and close by result digest. Identifiers are limited
to 96 bytes and the versioned dependency list to 32 entries.

Missing dependencies, capability denials and abnormal exits require distinct
fallbacks with an unchanged document and usable host. Each uninstall must
restore its own baseline, remove registration and restart cleanly. Missing
probes stay pending. COM, Office.js and rewrites cannot substitute for VSTO.
No add-in runs here. Native acceptance remains pending.
Run `cargo test --locked -p setjoin-office --lib vsto_runtime` from `server/`.
## Office.js sample (I08 Stage A, #1155)

Retain one [`office_js_sample::Comparison`](src/office_js_sample.rs) per approved
isolated original package, host and build pair. The collector supplies independent
synthetic copies, matching input, script and environment, and fresh permissions.
`prepare` checks selection, read, edit and trigger order for a Word range, Excel
area or PowerPoint shape. It reserves one save per copy. Failed receipts close
the attempt and unknown outcomes keep the reservation. `settle` checks the next
revision, live file and reopened object. `review` compares both records exactly.

The [unit tests](src/office_js_sample/tests.rs) cover this in-memory guard only.
Native add-in runs, service and second-device checks, and licensing remain
unverified. There is no runtime write path or API compatibility claim.

## MS Compatibility gradient (#1535)

[`evaluate_gradient`](src/office_compat_oracle.rs) accepts WordSet (`wordcraft`),
then SlideSet (`deckcraft`), then GridSet (`gridcraft`). A run may stop after any
stage. Supply the complete Office 2024 LTSC corpus and build ID, both engine
commits and ordered observations keyed by dimension and input SHA-256. The
collector owns the input hashes and canonical representation of each check.

Each fixture scores by exact matches against LTSC. A lower score or a critical
mismatch recommends rollback. Formula values and lossless XML are always
critical. Missing evidence blocks qualification. Either outcome blocks later
stages. A passing unchanged commit keeps the current engine. Results are
in-memory recommendations only. Synthetic tests establish no native parity.

The [offline runner](../../../../scripts/qualify/office_grad_runner.py) adds
the [ARCH-048 graduation gate](../../../../docs/adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md).
Use `--captures DIR` with an optional `--stages` prefix and `--fixtures DIR`
for local copies of the pinned inputs. Both directories must be local and
free of links. Supply regular UTF-8 JSON files named `<engine>.<role>.json`.
The runner validates supplied roles even when another role is missing.
Malformed evidence fails the run. Missing files, an explicit
`{"available": false}` in place of a capture, or stale captures leave it
Pending. Run `--self-test` alone for the synthetic CLI cases.

Each capture requires `captured_at` (UTC RFC3339 with `Z` or `+00:00`),
`fixture_sha256` and `fixtures` keyed by all required dimensions.
`--max-age-hours` defaults to 24 and accepts integers from 1 through 168.
Future timestamps fail. The optional `available` flag must be true on a
populated capture. Unknown keys and non-finite JSON numbers fail.

- `golden` requires `oracle` equal to `Office 2024 LTSC` and a numeric
  `ltsc_build_id` of the form `16.0.N.N`. Each dimension contains only
  `checks` and a boolean `critical`.
- `baseline` and `candidate` require a nonzero lowercase 40-hex
  `engine_commit_sha`. Their dimension values are the check arrays directly.
  All three arrays for a dimension must have the same length, from 1 to
  4096 nonblank strings without control characters.
- Only `candidate` may include graduation evidence. The trusted collector
  supplies an integer `upstream_hits` (at most one per check) and boolean
  `upstream_hits_verified`. Its optional `previous_month` object contains
  `month` (`YYYY-MM`), `engine_commit_sha`, `fixture_sha256`, integer
  `upstream_hits`, boolean `verified`, and `checks` and `mismatches` maps of
  integer counts for every dimension. The collector must verify the source
  records before setting either flag. The runner validates counts and
  recomputes rates but cannot authenticate the collector.

Each stage requires at least 98% exact matches across all checks and at
least 98% on layout. A zero score on any dimension fails. The runner uses
integer comparisons and reports `strict_ratio` and `upstream_hit_rate` as
fractions, with null for unknown values. A passing comparison qualifies for
`graduation_eligible` only when the candidate's UTC capture month and the
immediately preceding month meet the fidelity gates and have verified
upstream rates strictly below 5% for the same revision and fixture. Missing
or unverified history leaves eligibility false. Run totals weight checks
equally and require every selected stage to qualify for graduation.

Use the [graduation gate](../../../../scripts/qualify/office_gradient_gate.py)
with the same capture files and options when a job requires graduation.
For example, run `python3 scripts/qualify/office_gradient_gate.py --captures DIR`.
Only an eligible stage allows comparison of its successor. The gate still
validates blocked captures. It reports UTC `evaluated_at` and the candidate
`captured_at` for each measured stage. Exit 0 requires every selected stage
to graduate. Invalid evidence or a failed threshold returns 1. Missing,
stale or unverified evidence, gaps and revision changes return 2 (Pending)
unless another check fails. Run `--self-test` alone for synthetic checks.
No result changes engine ownership or activation.

## Pivot chart refresh (C07 Stage A, #1162)

[`xlsx_pivot_chart_bind::verify_refresh`](src/xlsx_pivot_chart_bind.rs) checks
one complete numeric [PivotChart](../../spreadsheet/DOX.md#editable-charts-c07-1162)
before visibility filtering. Supply the live source range, refreshed pivot
and linked chart with the same workbook ID, pivot cache ID, schema epoch
and refresh revision. Fields must retain both their ID and exact header.
The cache must cover every source row. The chart must match the ordered
pivot series and their finite values, including an empty selection.
The verifier uses the engine's source and chart limits and runs in memory
without refreshing or publishing snapshots.

## Print area PDF (C08 Stage A, #1029)

[`xlsx_print_area`](src/xlsx_print_area.rs) uses the [spreadsheet CSV and PDF
engine](../../spreadsheet/DOX.md#c08-detail-import-and-print-area-pdf-print_pdf-1029)
in memory. Give each tenant, actor, space and file its own `ReportSlot`.
`preview` verifies the CSV digest, encoding and column choices. Only the
authorized importer may see the full preview, including literal formula
warnings. Limits are 1 MiB, 255 detail rows, 32 columns and 256 characters
per field.

`prepare` projects visible cells inside one rectangle, repeats row one,
remaps manual row breaks and rejects page count mismatches, clipping and
visible text outside WinAnsi. The PDF carries the CSV SHA-256 and version.
`publish` requires a fresh matching source and
visibility snapshot, the approved settings and PDF digest, and the next slot
generation. Failure preserves the previous report. [Synthetic tests](src/xlsx_print_area/tests.rs)
cover the guards. Live Drive authorization, persistence and Excel LTSC 2024
comparison with a fixed print driver remain pending.

## Workbook data model policy (C12, #1163 Stage A)

[`WorkbookDataModel::validate`](src/xlsx_data_model_policy.rs) consumes typed
tables, relationships and named expressions in memory. It uses the
[spreadsheet validator and limits](../../spreadsheet/DOX.md#data-models-relationships-and-measures-c12-1163).
`ManyToOne` filters from the target primary key to the source.
`OneToOne` requires primary keys at both ends and filters both ways.
Inactive links retain key checks. Only active links contribute to cycles
and ambiguous paths. Validation checks even unused measures and performs
no evaluation, workbook edits or I/O.

## Third-party sidecar catalog

[`craft_sidecar_catalog`](src/craft_sidecar_catalog.rs) records the 20 default-OFF
`MIT OR Apache-2.0` dual-licensed real `storytold` apps (requiring MIT) in [ARCH-048](../../../../docs/adr/ARCH-048-ten-app-suite-sidecar-engines-and-exchange-clean-room.md).
Four core engines and 15 third-party sidecars are eligible for server use.
`boxcraft` is operator-desktop-only. `Apache-2.0`-only, `AGPL-3.0-only` (`tokencraft`),
and non-app repositories are excluded.
Validation checks metadata only and never starts or enables an engine.

### Sidecar admin policy (#1536 Stage A, refs #1526)

[`SidecarAdminPolicy::default_off`](src/sidecar_admin_policy.rs) exposes a
read-only snapshot. Supply an independently trusted release pin and a complete
inventory of resolved packages, dependency classes and bundled assets.
Evaluation replaces the app's last assessment, including on missing evidence.
It checks metadata and digest formats in memory. The caller must verify the
actual bytes and inventory. Stage A accepts MIT and MIT/Apache dual licensing
for dependencies and assets. A passing decision leaves every app OFF and
performs no I/O. Desktop qualification never permits server activation.
