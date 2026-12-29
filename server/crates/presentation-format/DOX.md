# Presentation format — PPTX narrow slice (#996)

`setjoin-presentation-format` is the pure OOXML PresentationML seam for the
first independently verifiable slice of `#996`, following the accepted
ARCH-043 direction. It has no database, authentication,
migration, runtime, network or file-system dependency and is not wired into
`setjoind`, Drive, WOPI or any feature flag.

## Status and non-claims

Candidate narrow slice only. See [local copy editor](#local-copy-editor)
for the terminal workflow and pending comparison.
The D02 (#1032) master/theme/layout inheritance engine, mixed CJK/Latin text
layout diagnostics and `reapply_layout` package round-trip, the D03 (#1033)
object model slice, the D04 (#1034) pure slideshow controller and
dual-screen privacy state machine, the D05 (#1104) slide transition,
sound metadata, timing, unknown preservation and unified preview/playback
timeline, the D06 (#1141) basic/directional variant catalog
(`basic_transition_variant_catalog`), `p14:reveal` `<mc:AlternateContent>`
compatibility emission and deterministic keyframe/occlusion/black-frame
compositing model (`src/transition_render.rs`), the D07 (#1142) pattern
catalog and mask compositor, the D08 (#1143) spatial transition
catalog, preflight and CPU compositor, the D09 (#1144)
[complex transitions and gap inventory](#complex-transitions-and-gap-inventory-1144),
the D12 (#1106) object animation editor and virtual clock, the D13 (#1107)
[embedded media inspector and player](#embedded-media-1107), the D16 (#1146)
[synthetic review model](#local-review-and-version-comparison-1146), and the D17 (#1147)
[offline courseware export module](#offline-courseware-1147-d17) are implemented and tested
**inside this library only**. Native
PowerPoint LTSC 2024 re-open, round-trip, playback, timing, media,
typography, missing-font prompts, overflow prompts, layout reapplication,
desktop/web UI wiring and real dual-monitor window-system acceptance remain
**未验 / NOT RUN / UNVERIFIED** (out of scope here). The
whole ticket is not complete and no deployment or rollout decision is made
here.

## Local copy editor

The `pptx_edit` example runs the engine on a local synthetic input. From
`server/`, use `cargo run --locked -p setjoin-presentation-format --example pptx_edit -- INPUT.pptx NEW-COPY.pptx`
in an approved environment. Only the example accesses files. It reads up to
32 MiB plus one byte to detect overflow. Unsupported inputs show a read-only
notice before the first command. Recover the original at the input path.
Only `save` requests a new file. The example writes and syncs a temporary
file in the destination directory before publishing without overwrite.
Failed saves retain undo and redo for retry. EOF reports an unresolved
save error. Otherwise EOF and explicit quit discard unsaved work.
The Drive web preview stays read-only.

The terminal lists slide IDs, hidden state, sections, object IDs and text.
Use `help` for commands. Positions and paragraph numbers start at one.
`text` takes the rest of the line verbatim. For `runs`, separate the
replacement strings with literal tabs, preserving one value per run.
Commands accept up to 64 KiB excluding LF or CRLF and up to 1,024 run
values. Oversized commands are discarded without changing history.
Whole-package history is intended for small decks.

### D01 comparison record

On a GitHub-hosted runner, set `SETJOIN_PPTX_EVIDENCE_DIR` to an empty
task directory and run `cargo test --locked -p setjoin-presentation-format`.
`three_slide_session_saves_and_continues_editing_by_identity` emits
`d01-input.pptx`, `d01-copy.pptx` and `d01-session.txt` with both SHA-256
digests. The source is `Fixture::placeholders()`. The scripted sequence is
add, set title 259 to “New title”, copy 256, change the two runs of object 3
paragraph 2 on 260 to “Revised ” and “plan”, move 260 to position 4, hide
258, undo twice, redo twice and save.

Expected Opening has 256 and hidden 257. Closing has hidden 258, 260 and
259 in order. Check text, names, placeholder bindings, object IDs and
theme per slide. In PowerPoint, edit the copied title to “Continued” and
save and reopen again. Reject repair prompts, lost links and flattened text.
Repeat from an independent input copy in Windows PowerPoint LTSC 2024.
Retain sanitized steps, reference and candidate builds, role, language,
region, configuration, measured values, differences and a verdict per
criterion. Record unsupported-input recovery separately. Any unexplained
difference blocks acceptance. Native results and build metadata remain
pending an approved isolated run. No Microsoft 365 comparison is implied.

## Editable slice

`open(Vec<u8>) -> OpenOutcome` returns `Editable(PresentationDocument)` only
when the package passes every gate below. Any other input returns
`ReadOnly(ReadOnlyPresentation)` with the **unchanged original bytes**, their
SHA-256 and one or more `ReadOnlyReason`s. There is no write path on the
read-only type, so unsupported input is refused before any mutation and remains
recoverable. `PresentationDocument::original_bytes()` keeps the opened bytes for
the whole edit session.

Admitted package parts (everything else is `UnsupportedPart`):

- `[Content_Types].xml`, `_rels/.rels`, `ppt/presentation.xml` and its `.rels`;
- `ppt/slides/slideN.xml`, its `.rels`, `ppt/slideLayouts/slideLayoutN.xml`,
  its `.rels`, `ppt/slideMasters/slideMasterN.xml`, its `.rels` and
  `ppt/theme/themeN.xml`;
- `ppt/presProps.xml`, `ppt/viewProps.xml`, `ppt/tableStyles.xml`,
  `docProps/core.xml` and `docProps/app.xml`. A count-changing edit refreshes
  existing `Slides` and `HiddenSlides` in extended properties while preserving
  unrelated markup. Missing counters stay absent. Duplicate or nested counters
  block that edit before the history changes.

An optional master layout list must resolve every `r:id` to a distinct
slide layout. Two IDs targeting the same part are ambiguous. Generated
slide, section, relationship and content-type elements bind their namespaces
locally so inherited prefix assignments cannot redirect them.

Slides may contain only `p:sp` text shapes (simple or rich paragraphs), a
background, `clrMapOvr`, and at most one `p:transition` (or
`mc:AlternateContent` whose branches wrap solely `p:transition`), followed by
at most one [object timing tree](#object-animations-motion-paths-and-triggers-1106).
A `p:sp` may
be an ordinary text box or bind to a layout placeholder through exactly one
`p:ph` inside `p:nvSpPr/p:nvPr`. Only
text placeholder roles are admitted: `title`, `body`, `ctrTitle`, `subTitle`,
`dt`, `ftr`, `sldNum`, `hdr` and `obj`; `p:ph` accepts only the validated
`type`, `idx`, `orient`, `sz` and `hasCustomPrompt` attributes, and `p:nvPr`
admits no other child. Picture, chart, table, SmartArt, media and image
placeholder types, duplicate/invalid bindings and unknown `p:nvPr` content are
`UnsupportedSlide` read-only. The binding is exposed as
`ShapeSnapshot::placeholder` and is never rewritten by a narrow-slice text,
order or visibility edit. Outside the D02 methods below, layouts, masters and
themes are preserved verbatim; a non-text placeholder inside a layout does not
make an otherwise text-only deck read-only because layout content is not part
of the general edit surface.

No pictures, groups, tables, charts, SmartArt,
media, OLE, comments, notes, thumbnail/printer settings, custom XML, macros,
digital signatures, unknown presentation children or unknown extension
lists outside the preserved transition and timing subtrees. External relationships, broken/unsupported
relationships, non-UTF-8 XML, DTDs, comments/PIs and inconsistent slides or
sections are read-only; inconsistent slides include multiple `p:sldId`
entries resolving to the same slide part. `pptm`/VBA and OLE compound
containers are read-only
(`MacroEnabled`, `EncryptedOrLegacy`); a non-ZIP or non-presentation package is
`Archive`/`NotPresentation`. Limits: 32 MiB compressed, 64 MiB decompressed,
1024 ZIP entries, 100:1 ratio above 64 KiB, 16 MiB per XML part, 250,000 XML
nodes, depth 64, 1000 slides. Duplicate, unsafe or non-canonical ZIP entry
names and encrypted ZIP entries are refused. ZIP and XML parsing therefore
cannot be treated as unbounded work; all failures return the original, never a
partial write.

## Edits, identity and associations

- **Identity.** `SlideId` is `p:sldId/@id`; `ObjectId` is a top-level
  `p:cNvPr/@id`; `(SlideId, ObjectId)` addresses a top-level `p:sp`. Names
  (`p:cNvPr/@name`) are preserved. Reorder, hide and paragraph edits never
  rewrite existing slide or object IDs. `duplicate_slide` mints a fresh slide
  ID, slide part, content-type override and presentation relationship and
  inserts the copy after the source; the source part is byte-identical. The
  copy's shape IDs are the copied objects inside the new slide identity
  (OOXML shape IDs are slide-scoped). The editor and media inspector require
  unique slide IDs from 256 through 2,147,483,647. New IDs follow the highest
  used ID. Exhaustion rejects the edit.
- **Display numbering.** A read-only `slidenum` field shows `firstSlideNum`
  (default 1) plus the zero-based position, counting hidden slides. Reordering
  changes the displayed numbers. A negative start or a number above
  2,147,483,647 makes the package read-only.
- **Sections.** PowerPoint 2010 `p14:sectionLst` is admitted only when its
  ordered `p14:sldIdLst` lists exactly partition the slide list in display
  order. Section order, names and IDs are preserved. `add_slide` appends to the
  last section; `duplicate_slide` inserts the copy after its source in the same
  section; `move_slide(from, to)` places the moved slide into the destination
  gap's section (first section for index 0, otherwise the section of the slide
  immediately before the gap) and re-sorts membership to remain a contiguous
  partition. Empty sections may remain.
- **New slides and layouts.** `add_slide` appends after the last slide and,
  when sections exist, to the last section. It uses the first slide's layout:
  when that layout exposes content text placeholders (`title`, `body`,
  `ctrTitle`, `subTitle`, `obj`; an omitted `type` is materialized as `obj`),
  the new slide materializes them in layout order as empty, editable
  placeholder-bound `p:sp` shapes with object ids starting at 2 and inherited
  geometry/style. Date/footer/slide-number/header chrome is never cloned.
  When the layout has no content text placeholder, has any placeholder that is
  not a text `p:sp` (picture/chart/table/...), or has a binding outside the
  validated text placeholder slice, `add_slide` falls back to the previous
  single empty text box (`TextBox 1`, object 2). Layouts, masters and themes
  are never rewritten. `duplicate_slide` keeps placeholder bindings because it
  copies the slide bytes. Two content placeholders sharing the same effective
  index (default 0) block insertion. Large layouts retain all admitted
  placeholders or fail the XML limits before history changes.
- **Hidden slides.** `set_slide_hidden` updates `p:sld/@show`
  (`0`/`false`/`off` hidden, `1`/`true`/`on` visible). An equivalent boolean
  spelling is a no-op that adds no revision and changes no byte; a changed
  value is written canonically as `0` or `1`.
- **Hidden text shapes.** `ShapeSnapshot::hidden` includes the root group's
  `p:cNvPr/@hidden`. A child cannot override a hidden group. A malformed
  boolean makes the package read-only. The editor retains IDs, placeholder
  bindings and editable runs across save and reopen. Showing a duplicated
  slide preserves hidden placeholders and their local transforms. Snapshot
  playback and Morph matching exclude those shapes. See [visibility tests](src/slide.rs).
- **Text.** `set_paragraph_text(slide, object, paragraph, text)` accepts a
  paragraph with exactly one plain `a:r` (one text-only `a:t`, optional
  `a:rPr`) plus optional `pPr`/`endParaRPr`, or an empty paragraph (no runs,
  fields or breaks); a non-empty text inserts its first run in place, while an
  empty string on an empty paragraph is a no-op that inserts no run and adds
  no revision. The inserted run
  carries no explicit formatting, inherits layout/paragraph style and reuses
  the paragraph's own DrawingML prefix. The method replaces/inserts only the
  target `a:t`, keeps run formatting, object identity and placeholder binding,
  escapes XML text, uses `&#13;` for CR and adds or upgrades
  `xml:space="preserve"` when whitespace needs it. Multi-run paragraphs are
  refused by this method with `UnsupportedParagraph`.
- **Mixed runs.** `set_paragraph_runs(slide, object, paragraph, run_texts)`
  rewrites every plain `a:r` of a paragraph, taking one text per run in
  paragraph order exactly as `ParagraphSnapshot::run_texts` lists them. Each
  `a:t` is rewritten in place; every `a:rPr`, paragraph property, end marker,
  placeholder binding and other byte is untouched. An empty paragraph accepts
  one text for its first run, or an empty slice as a no-op. A wrong count is
  `ParagraphRunCountMismatch`; invalid XML 1.0 characters are `InvalidText`;
  paragraphs containing `a:fld`, `a:br` or other content remain
  `UnsupportedParagraph`. Snapshots expose `editable` (single text or first-run
  insertion), `run_editable` and `run_texts` (empty for field/break/empty
  paragraphs). A refused or identical edit adds no history revision and changes
  no byte.
- **Undo/redo.** Each successful, changed edit commits a validated snapshot of
  the whole OPC part map. `undo`/`redo` restore slide order, section lists,
  relationships, content types, slide/object IDs and untouched bytes together;
  a new edit after undo discards the redo branch. Snapshots are whole-package
  copies: simple for this slice, not a memory strategy for huge decks.
- **Relationship IDs.** New slides use the lowest unused `rIdN` in
  `ppt/_rels/presentation.xml.rels`, including after a hostile
  `rId4294967295`; if no ID remains, `add_slide`/`duplicate_slide` return
  `EditError::RelationshipIdSpaceExhausted` and never hang during `open`.
- **Save.** `to_bytes` re-validates, then emits a deterministic ZIP (sorted
  names, fixed 1980-01-01 timestamps, deflate except for parts exceeding
  the reader's compression ratio, which use ZIP Store). Edits exceeding
  the entry or expanded-size budget fail before history changes. An output
  over 32 MiB fails save and leaves undo available. Untouched part payloads are
  byte-identical to the opened archive; `p:sldIdLst`/`p14:sldIdLst` formatting
  may be normalized. The D02 methods (`set_theme_color`,
  `set_theme_font_family`, `set_placeholder_geometry`, `reapply_layout`) splice
  only the targeted bytes of standard OOXML parts and commit through the same
  whole-revision history. [Round-trip tests](tests/slide_d01_pptx_roundtrip_e2e.rs)
  check slide counts and relationships alongside untouched parts.

## D03 object model slice (#1033)

`src/objects/` (`setjoin_presentation_format::objects`, re-exported at the
crate root) is a pure-library slide object model for D03 (`Refs #1033`),
independent of the `.pptx` byte editor above. It provides slide-scoped
`ObjectRegistry` identity (`ObjectId`), `SlideObject` shape/group/connector/
table/chart/formula/`UnsupportedEmbedded` variants carrying alt text,
decorative flag, z-order and explicit reading order; checked EMU `Bounds`;
move/align, nested group/ungroup, connector binding with cross-slide endpoint
rejection and structured detach diagnostics, reading-order permutation and
traversal, and fail-closed `validate_slide_objects` (unique ids/orders, exact
group child-union bounds, no cycles/duplicate parents/orphans/depth overflow,
same-slide anchor targets, table span coverage, chart lengths/finiteness,
non-empty formula text). `copy_selection_to_slide` and
`duplicate_slide_objects` mint fresh target ids disjoint from source ids,
preserve hierarchy, metadata and relative orders, remap internal connector
anchors and detach endpoints outside the selection to absolute free points
with diagnostics. Partial copies compose omitted ancestor transforms once
before detaching external endpoints in slide coordinates. The source registry
stays unchanged. A move or alignment checks the whole requested group box
after all connector targets settle. A mismatch rejects the entire operation.
Splitting a table validates span ownership and empty covered cells before
changing the grid. The origin keeps its text. Grids whose
dimensions or cell product exceed `MAX_TABLE_CELLS` (100,000) are refused with
`TableError::GridTooLarge` before allocating the cell vector; charts support
category/series add/update/rename/remove validation; formulas stay
structured text with display mode and optional cached preview (never
rasterized); unsupported embedded objects remain present and report
`DegradationDiagnostic { editable: false, ... }`.

`tests/objects_d03.rs` covers nested groups, ungroup coordinate preservation,
cycle/self-group/depth rejection, all six align modes, checked overflow
rollback, connector cross-slide rejection and delete/ungroup detach,
copy/duplicate with fresh ids and source immutability, table/chart/formula
editing across copy, alt text/decorative/reading-order preservation,
degradation diagnostics and a bounded operation sequence validating after each
step. This slice is not yet wired into `open`/`to_bytes`, WOPI, Drive,
`setjoind` or desktop/web UI, and has no native PowerPoint LTSC 2024
comparative verification; those downstream items remain open on `#1033`.

## Slideshow controller and dual-screen privacy (#1034)

`SlideshowController` is a pure, deterministic session state machine over a
`SlideshowDeck` (slides with stable `SlideId`, hidden flag, public lines and
`SpeakerNotes`). `SlideshowDeck::from_snapshot` projects a
`PresentationSnapshot`; notes default to empty because notes parts remain
read-only in the PPTX slice and are supplied by the caller.

`DeckPlayback::from_pptx` reads each slide's notes body placeholders for
`presenter_notes`, including on hidden slides. At each `mc:AlternateContent`
from shape tree through text, use the first choice requiring only core
PresentationML or DrawingML. Otherwise read `mc:Fallback` if present.
Selected text and separators share a 64 KiB limit. The entire notes XML
part is limited to 1 MiB.

- **Session and navigation.** `enter_fullscreen` starts at the first visible
  slide, resets the presenter timer and captures a `FocusTarget`; `exit_fullscreen`,
  `cancel` and Escape restore that capture exactly once and record the exit
  reason. `next_slide` skips builds and hidden slides. `manual_click` honors
  builds. `previous_slide` rewinds a build before leaving the slide and
  skips hidden slides. Advancing past the last visible slide, including
  by timer, stops animation and sound, clears the current slide and blanks
  the audience display (`EndOfShow`). Focus stays captured and there is no
  presenter frame. Next then exits fullscreen and restores focus once.
  Previous reopens the last visible slide. `jump_to(index)` checks bounds
  and refuses hidden targets with `SlideHidden`. `first_slide` and `last_slide`
  resolve visible edges. Refused commands mutate nothing and emit no frames.
  `KeyboardCommand` and `PresentationKey` map F5, Escape, arrows, Space,
  PageUp/PageDown, Home/End, P (Previous) and R (timer reset). `JumpToSlide`
  and `ToggleTimerPause` are explicit.
- **Presenter timer and preview.** `PresenterTimer` tracks elapsed time through
  explicit `tick` calls, `pause_timer`/`resume_timer`/`toggle_timer` and
  `reset_timer`; elapsed time saturates instead of overflowing, pauses stop
  accumulation, and a new fullscreen session resets to zero running. The
  presenter frame and `next_preview_index` resolve the next visible slide
  while skipping hidden slides. Dual-screen verification checks each preview's
  index, slide ID and ordered lines against that slide in the trusted deck.
  The last visible slide must have no preview, even with hidden slides after it.
- **Typed frames.** `AudienceFrame` contains only an `AudienceDisplay`
  destination, a monotonic sequence and `AudienceContent` (`Blank(reason)` or
  public `AudienceSlide` lines); its field list structurally cannot carry
  speaker notes, presenter timer, next-slide preview or presenter metadata.
  `PresenterFrame` carries the current public slide plus `SpeakerNotes`,
  `SlidePreview`, `PresenterTimer` and presenter-only metadata, and is
  addressed to a distinct `PresenterDisplay` type. No presenter frame is
  emitted while shielded or on the single-screen fallback.
- **Builds.** Snapshot playback tracks all paragraphs of a shape together.
  An entrance reveals them at its start. An exit hides them after the final
  repeat. A tick applies changes by timestamp, then authored step order.
  Redraw on a visibility change even when the visible count stays constant.
  [Dual-screen verification](src/ltsc_2024_transitions.rs) checks the exact
  ordered build on both displays, including duplicate lines, and scans
  public projections for private note text.
- **Fail-closed topology.** `DisplayAttached`, `DisplayDetached`,
  `PrimaryDisplaySwapped` and `DisplayReconnected` are all boundary events.
  Every attached/reconnected display is always retained in topologies,
  including a conflicting-primary attach/reconnect. For every such event while
  presenting, the emitted audience frame stream starts with a blank/shield
  frame to the previously bound audience display; a newly selected audience
  display is likewise blanked before it receives a slide. Ambiguous events
  (duplicate attach/reconnect, conflicting primary, unknown detach/swap) and
  incomplete topologies (no displays, missing primary, multiple audience
  candidates) enter `OutputLayout::Shielded`: every retained attached display,
  including the conflicting display, receives a blank audience frame and no
  presenter frame is emitted. Conflicting-primary ambiguity is sticky across
  unrelated valid events until the conflicting display is detached or the
  primary is explicitly reassigned. Any `PrimaryDisplaySwapped` shields every
  display and suppresses all presenter frames — a former audience display is
  never automatically promoted to the presenter surface. The same sticky
  confirmation shield applies when a different display becomes primary
  mid-session after a primary detach/reconnect (including after a full
  detach/reconnect cycle) or when a previously bound non-primary audience
  display reconnects as primary; the confirmed presenter and seen-audience
  sets are session-scoped and reset on clean exit, but
  `presenter_confirmation_required` is intentionally retained across
  exit/re-enter so Escape+F5 cannot bypass an unresolved
  `PrimaryDisplaySwapped`, and the pre-present dual-screen topology on
  fullscreen entry is the initial confirmed presenter only when that shield
  is clear. A display's confirmed presenter authorization is revoked whenever
  that display detaches or falls back to sole-primary audience-only output, so
  reconnecting it alone and then attaching a second display requires explicit
  fresh confirmation before any presenter frame or speaker note is emitted.
  A single-screen entry or a sole primary display attached during
  an active slideshow is audience-only and is never implicitly confirmed as
  presenter: attaching a second display later (including zero displays → one
  projector → laptop secondary, or hot-plugging after a primary change) stays
  shielded with zero presenter frames until explicit confirmation. Only an
  explicit
  `SlideshowController::confirm_presenter_display(display)` call (while
  presenting, with an attached display) clears the confirmation shield,
  rebinds the topology and confirms/reassigns the private presenter display
  only when exactly two displays are attached (a single-display confirmation
  resumes `SingleScreenAudienceOnly` without arming a presenter), refusing
  an unattached display with `SlideshowError::DisplayNotAttached`. A single
  attached primary display uses `SingleScreenAudienceOnly` (audience output
  only, never presenter view on that display); attaching or detaching the
  second display blanks the old and new destinations in order before
  rebinding.

## Zoom and nonlinear navigation (#1105)

`src/zoom/` implements D11 in memory. **Zoom navigation is excluded from
the slide-transition catalog.** A host supplies `SummaryZoom` tiles and
`ZoomLink` settings, one `ZoomNavigator` per show and the current
`PresentationSnapshot::sections` alongside its `SlideshowController`.
Summary and slide links use `SlideId`. Section links use the exact
`p14:section/@id` and follow visible members in current display order.
Anonymous sections keep their place in the partition without becoming
link targets. A summary projection preserves authored tile order and
reports a typed error in place of each broken destination. Selection
resolves the identity again against the live deck.

- Next (Right, Space or PageDown) first cancels an active transition, then
  consumes one main animation group per click, including delayed builds.
  Only after those groups are consumed and click advance is enabled can
  Next change slides. With `return_to_zoom`, it proceeds through the visible
  section members and returns one level after the final member or single
  destination. A click that stays on the slide preserves the return stack.
- Back pops one level and exits fullscreen at the root. Left/PageUp/P act as
  Back inside Zoom. Escape exits the show and restores focus. A successful
  one-way jump or Home/End clears the stack. A self-jump emits no frames
  and leaves the transition, sound and return stack unchanged.
  At `EndOfShow`, Next exits with focus restored and Previous reopens the last
  visible slide. Both discard any returns left pending by a timed advance.
- Missing or hidden destinations and return slides, ambiguous identities,
  inconsistent partitions and stale current slides fail without changing
  the slide or stack. Limits are 32 return levels, 1,000 each of slides,
  sections and summary tiles, and 256 bytes per section ID.
- Projections and return frames contain identities and diagnostics only.
  The existing controller routes output. Only `audience_frames` go to
  audience displays. Speaker notes stay in the private presenter path.

`tests/zoom_d11.rs` and `tests/slide_d11_zoom_e2e.rs` cover keyboard and
explicit navigation, reordering, broken links, limits and display isolation.
Route Next through `advance` or `handle_key`. The controller's independent
timer and manual-click paths do not process Zoom returns. PPTX Zoom
persistence, visual rendering, host wiring and native PowerPoint LTSC 2024
comparison remain unverified.

## Slide transitions, sound, timing and unknown preservation (#1104)

`src/transition.rs` adds the pure D05 per-slide transition slice (`SlideTransition`,
separate from object animations `p:timing` and from
Morph `p159:morph`, which is preserved verbatim as `TransitionEffect::Unknown`).

- **Supported profile.** `None`, `Fade` (`thruBlk`), `Push` (`l`/`r`/`u`/`d`),
  `Wipe` (`l`/`r`/`u`/`d`), `Split` (`horz`/`vert`, `in`/`out`), `Cut`
  (`thruBlk`), `Cover` (`p:cover`, 8-way), `Uncover` (`p:pull`, 8-way),
  `Reveal` (`p14:reveal`, `l`/`r`, `thruBlk`), `Dissolve`, `Blinds`/`Checker`/
  `Comb`/`RandomBar` (`horz`/`vert`), `Strips` (`lu`/`ru`/`ld`/`rd`), `Circle`,
  `Diamond`, `Plus` and `Wheel` (`spokes` 1..=8, default 4). Speed (`spd`:
  `slow`/`med`/`fast`, ECMA-376 default `fast`), explicit duration (`p14:dur`:
  1..=600,000 ms), sound action metadata (`p:sndAc`: `None`,
  `StopPreviousSound`/`<p:endSnd/>`, `StartSound`/`<p:stSnd>` with `rel_id`,
  optional `name`, `loop_sound` — no binary `ppt/media/*` payload decoding),
  and advance timing (`advClick` bool, `advTm`: 0..=86,400,000 ms).
- **Choice order.** Validate every `mc:AlternateContent` branch as one
  `p:transition`. D05 and Morph use the first supported choice in document
  order, resolving every `Requires` prefix in that choice's own scope.
  D05 reads timing and sound from the selected branch. It keeps the whole
  wrapper verbatim as `Unknown` if that choice requires the Morph namespace,
  the selected effect is opaque or no choice qualifies.
- **Preservation.** Ordinary edits can rewrite a wrapper only for one
  reproducible extension choice and its matching compatibility fade.
  Playback can recognize a choice even when rewriting would discard
  branches. Lossy changes require explicit `replace_slide_transition`.
  Inserted or replaced opaque XML must reproduce the supplied speed,
  duration, advance and sound under the destination slide's bindings.
  Authored transitions supply any required local namespace bindings.
  Failure preserves bytes and undo history.
- **Undo/redo & apply-to-all.** `apply_transition_to_all` updates every slide
  in one atomic revision (no-op when already equal). `duplicate_slide` copies
  slide bytes verbatim including transitions.
- **Unified preview/playback timeline.** `TransitionTimeline` in
  `src/slideshow.rs` is shared identically by `TransitionTimeline::start_preview`
  / `SlideshowController::preview_transition` and actual playback inside
  `SlideshowController` (explicitly tagged `TransitionLayerKind::SlideTransition`,
  separate from object animation). Cancel the prior transition before
  `TransitionStarted`, then issue the incoming sound cue. A looping sound
  continues across ordinary slide changes in the same mode if the next
  slide has no cue. A stop or replacement ends it before the new transition.
  Cancellation, jumps, exit and replay clear previous audio.
  A click cancels an active transition without advancing. Subsequent clicks
  consume main builds before `advClick` can advance. Actual playback and
  compatibility replay wait for the transition and automatic entry group
  before arming `advTm`, even at zero delay. Standalone preview has no builds.
- **Unverified / out of scope.** Native PowerPoint LTSC 2024 playback, easing
  curves, ±100 ms device start-time accuracy, Morph rendering,
  binary audio embedding/playback (`ppt/media/*`), and desktop/web
  UI wiring remain **未验 / UNVERIFIED**.

### Basic transition variants and keyframe/occlusion model (#1141)

- **Enumerable catalog.** `basic_transition_variant_catalog()` in
  `src/transition.rs` exposes 50 unique `TransitionVariantDescriptor` entries
  across `none` (1), `cut` (2: default/`thruBlk`), `fade` (2: smooth/`thruBlk`),
  `push` (4: `l`/`r`/`u`/`d`), `wipe` (4: `l`/`r`/`u`/`d`), `split` (4:
  `horz`/`vert` × `out`/`in`), `reveal` (`p14:reveal`, 4: `l`/`r` ×
  `thruBlk`), `cover` (`p:cover`, 8-way), `uncover` (`p:pull`, 8-way),
  `dissolve` (1), `blinds` (2), `checker` (2), `comb` (2), `strips` (4:
  `lu`/`ru`/`ld`/`rd`) and `randomBar` (2). Each entry records its canonical
  OOXML element tag, namespace URI, unique variant key, OOXML default flag,
  `thru_blk` flag and concrete `TransitionEffect` so D14 inventory checks can
  confirm zero omissions. `SlideTransition::to_alternate_content_xml()` emits
  `<mc:AlternateContent>` with `<mc:Choice Requires="p14">` and a
  `<p:fade/>` `<mc:Fallback>` (preserving `thruBlk`, speed, advance settings
  and sound) for `p14:reveal`; reopening a canonical matching wrapper parses
  it back into structured `TransitionEffect::Reveal`. Other wrappers follow
  the D05 choice and preservation rules.
- **Deterministic keyframes (`src/transition_render.rs`).**
  `evaluate_transition_frame(effect, t)` and
  `evaluate_transition_keyframes(effect)` (`[0.0, 0.5, 1.0]`) produce a pure,
  `NaN`/range-clamped `TransitionFrameDescriptor` (`outgoing`, `incoming`,
  `black_backdrop_opacity`, `uses_pattern_mask`, `pattern_param`, tagged
  `TransitionLayerKind::SlideTransition`). Smooth `Fade` uses source-over
  compositing (`outgoing.opacity == 1.0`, `incoming.opacity == t`) to avoid
  midpoint darkening; non-black `Reveal` keeps stationary opaque `incoming`
  underneath (`z_index < outgoing.z_index`, `offset == (0, 0)`, `opacity == 1.0`)
  while `outgoing` fades out and drifts above it so the uncovered edge strip
  stays opaque. Occlusion invariants hold across
  every direction: `Cover` moves incoming over stationary outgoing
  (`incoming.z_index > outgoing.z_index`); `Uncover` (`p:pull`) moves
  outgoing off revealing stationary incoming
  (`outgoing.z_index > incoming.z_index`); `Push` translates both slides with
  an exact unit non-overlapping seam; `Wipe` and `Split` animate `clip_rect`
  on stationary slides (`Split Out` expands incoming from center, `Split In`
  shrinks outgoing toward center); `Fade(thru_blk=true)` and
  `Reveal(thru_blk=true)` keep an opaque `black_backdrop_opacity == 1.0` base
  underneath while fading outgoing down and incoming up (total composited
  opacity always `1.0`, both slides hidden at `t = 0.5`), and
  `Cut(thru_blk=true)` flashes `black_backdrop_opacity == 1.0` with both
  slides hidden at `t = 0.5`.
  `TransitionTimeline::frame_descriptor` and
  `SlideshowController::current_transition_frame` (returns `None` when not
  presenting or `Idle`) expose read-only descriptors
  without mutating state or leaking `SpeakerNotes` into `AudienceFrame`.
  Patterned/radial effects mark `uses_pattern_mask = true` and populate
  `pattern_param` (`TransitionPatternParam::Orientation`, `Corner`, or
  `WheelSpokes`) so distinct variants remain distinguishable without claiming
  single-rect geometry. The low-level D06 evaluator retains a neutral
  cross-fade for `Unknown` diagnostics. The controller refuses unknown
  transitions before preview or presentation.
- **Unverified / out of scope (D06).** Visual parity against PowerPoint LTSC
  2024 rendered frames, exact motion easing/drift curves, ±100 ms start-time
  accuracy and host UI wiring remain **未验 / UNVERIFIED**.

### Mask, pattern and texture transitions (#1142)

`pattern_transition_variant_catalog()` exposes 59 choices. It reuses the 13
D06 entries for blinds, checker, comb and random bars (horizontal or vertical),
four diagonal strips and dissolve. Input accepts `horiz` as an alias for the
canonical `horz`. Additional choices are circle, diamond, plus, wedge,
newsflash, wheel and reverse wheel (1 to 8 spokes each), shred (strip or
rectangle, in or out), glitter (hexagon or diamond, four directions),
ripple (center or four corners), vortex (four directions), honeycomb,
fracture, crush and curtains. The catalog describes library support. Native
menu availability and extension interoperability remain unverified.

`src/transition_patterns.rs` owns texture parameters. New extension effects
use a locally bound choice and matching fade fallback. Fracture, crush and
curtains use `p15:prstTrans` with the corresponding `prst` value and
`Requires="p15"`. Explicit durations still use `p14:dur`. Other extension
effects use `p14`. Shred defaults to strip/in and glitter to diamond/left.
Unknown presets, invalid inversions and extra effect attributes remain
opaque. A mismatched fallback prevents an ordinary rewrite. Pattern parameters are limited to 32 bytes each, with up to
three attributes for presets (`prst`, `invX`, `invY`) and two otherwise.

Fracture, crush and curtains appear in D07, D08 and D09. To preserve the renderer
on reopening, the pattern writer omits both inversion attributes and the
spatial writer always emits both as numeric flags. For these three presets,
either enabled inversion or the explicit pair `invX="0" invY="0"` selects
spatial rendering. Other accepted false spellings and omitted flags retain
the pattern default. This is a library round-trip convention. OOXML has no
separate renderer field. Preflight never substitutes a pattern for a spatial
effect when 3D support is missing.

For D07 mask frames from preview or `current_transition_frame()`,
call `TransitionFrameDescriptor::composite_pattern` with two audience-only
`SlideSurface` buffers. It selects each opaque page pixel after source-over
on that page's RGB background. Incoming descriptor opacity is the fallback
fade progress and must not multiply the result. Sampling uses pixel centers,
fixed-seed cell ordering and constant auxiliary space. Dimensions are limited
to 8192 per axis and 16 Mi pixels total. Invalid sizes leave output untouched.
Notes parts remain read-only and the compositor has no presenter input.
Synthetic coverage in `src/tests/transition_patterns.rs` checks variant identity,
scaling, opacity, timing edits and preview/playback after reopening. The texture
masks are procedural approximations. Frame-by-frame visual and timing comparison
against PowerPoint LTSC 2024 in an isolated environment remains pending.

### Dynamic content and 3D slide transitions (#1143)

`spatial_transition_variant_catalog()` exposes 86 entries alongside the D06
and D07 catalogs. The seven Dynamic Content families have 22 variants with fixed
backgrounds. The other 64 variants move whole slides. Pass the selected
`effect` to `SlideTransition::new` and the existing document edit APIs.

| OOXML | Options | Capability | Count |
| --- | --- | --- | ---: |
| `p14:flip`, `p14:switch` | l, r | Perspective3d | 4 |
| `p14:gallery` (Exciting) | l, r | Perspective3d | 2 |
| `p14:doors` | horz, vert | Perspective3d | 2 |
| `p14:prism`, isContent=0 | Cube or Box (isInverted=1), l/r/u/d | Perspective3d | 8 |
| `p14:prism`, isContent=1 | Rotate or Orbit (isInverted=1), l/r/u/d | DynamicContent | 8 |
| `p14:pan` | l/r/u/d | DynamicContent | 4 |
| `p14:ferris`, `p14:conveyor` | l, r | DynamicContent | 4 |
| `p14:window` | horz, vert | DynamicContent | 2 |
| `p14:flythrough` | in/out × hasBounce | DynamicContent | 4 |
| `p15:prstTrans` | fallOver, drape, curtains, wind, prestige, fracture, crush, peelOff, pageCurlDouble, pageCurlSingle, airplane, origami × invX × invY | Perspective3d | 48 |

Direct elements and canonical `mc:AlternateContent` are readable. Spatial
edits emit a locally bound choice requiring p14 or p15, with `p14:dur` on
the choice transition when set. The compatibility fade follows D06 and
preserves speed, advance settings and sound. The controller never plays
that fallback. Unrecognized presets (including `fold` and `paper`), extra
effect attributes and `p159:morph` remain verbatim `Unknown`. A mismatched
fallback prevents an ordinary rewrite.
Structured transition option values are limited to 32 bytes and sound names
and IDs to 4096 bytes each.

`SlideshowController::new` defaults to basic effects. Use
`with_transition_capabilities` to declare an available perspective/depth
renderer, including any hardware it needs. DynamicContent additionally
requires separate background and object surfaces. `preflight_transitions`
checks every visible slide before fullscreen changes focus, audio or display
state. `preview_transition` checks its target, including hidden slides.
Missing support returns `SlideshowError::UnsupportedCapability` with the
index, effect and requirement. Low-level timelines are pure clocks and
perform no device detection.

For a spatial `current_transition_frame()` or preview descriptor call
`project_spatial(width, height)` and `SpatialFrame::render`. Supply clean
`SpatialSlideSurface` inputs for `outgoing_slide_id()` and `current_slide_id()` with
opaque RGB backgrounds and straight-alpha RGBA objects already in paint
order. The host supplies the starting surface for the first slide. Dynamic
motion composites only objects over the stationary outgoing background until
the exact incoming endpoint. Gallery projects each slide's background and
foreground together over an opaque black backdrop. At most two
layers use up to 193 total quads, a 16 × 12 paper grid, bounded reciprocal depth
from 2/3 to 2, and a canvas of at most 8192 per side and 4096 × 2160 total
pixels. Each render resolves self-occlusion before source-over composition.
No mesh, pixels, depth buffer or speaker notes enter the transition timeline.
Active `seek_transition` stops sound and repositions the effect independently
of the presenter clock. A jump starts with clean slide surfaces. Jumping to
the same active slide cancels the effect and sound with `JumpToSlide`.
A manual click that finishes an active transition discards fractional
milliseconds before the auto-advance countdown starts. Completion, cancel
and exit release the outgoing slide ID.

`src/spatial_tests.rs` uses synthetic slides and surfaces. The library accepts
the 12 [MS-PPTX] preset names above for `p15:prstTrans/@prst`. The native gallery
inventory, preset and direction mappings, frame-by-frame visual and timing
parity, and hardware acceleration still require isolated PowerPoint LTSC
2024 comparison. UI integration and rasterizing slide objects into host
surfaces remain outside this library.

### Complex transitions and gap inventory (#1144)

`complex_transition_variant_catalog()` in `src/complex_transition.rs` exposes
32 typed `TransitionEffect::Complex` variants for inspection, editing and
playback through the existing slide transition API.

The D07 and D09 catalogs share 26 choices with identical OOXML. `SlideTransition::new`
and the reader use `TransitionEffect::Texture` or `TransitionEffect::Newsflash`
for these choices. `TransitionEffect::as_complex()` recovers the D09 parameters
from either representation. Shared frames support both `composite_pattern`
and `complex_frame()` during playback. The six variants without a D07 mask use the RGB
sampler and `composite_pattern` returns false without writing.

| XML | Options |
| --- | --- |
| `p14:ripple` | `dir` of `center`, `lu`, `ru`, `ld` or `rd` |
| `p14:vortex` | `dir` of `l`, `r`, `u` or `d` |
| `p14:shred` | `strip` or `rectangle` × `in` or `out` (default `strip` and `in`) |
| `p14:glitter` | `diamond` or `hexagon` × `l`, `r`, `u` or `d` |
| `p14:warp` | `in` or `out` (default `out`) |
| `p14:honeycomb`, `p14:flash`, `p:newsflash`, `p:random` | No attributes |
| `p15:prstTrans` | `prst` of `fracture`, `crush`, `fallOver`, `curtains` or `wind` |

Direct elements and canonical compatibility wrappers preserve sound references,
advance settings and explicit `p14:dur`. To rewrite a wrapper, require one
choice naming its effect's namespace and a matching fade fallback.
For fallOver and wind, enabled inversions or an
explicit pair of numeric zero axes select D08, as for the three shared D07
presets. Otherwise these two effects select D09. Unrecognized presets,
invalid inversions, unknown effects in any namespace
(including `p159:morph`) remain verbatim D05 unknowns.
`PresentationSnapshot::transition_inventory()` and the same method on
`SlideshowDeck` return one borrowed `UnknownTransitionRecord` per opaque
block, including hidden slides and duplicates. Each record identifies its
slide, complete raw XML and namespace hints. Any gap blocks whole-group
acceptance through `blocks_group_pass()`. An empty list gives no native parity
verdict. Transition blocks exceeding 128 KiB, 256 elements, 32 attributes or
64 in-scope namespaces per element, or 4096-byte attribute names, values or
namespace URIs leave the package read-only with original bytes. The D07
wheel and reverse wheel `spokes` tokens over 32 bytes remain opaque within
the block limit, including tokens longer than 4096 bytes.

`TransitionFrameDescriptor::complex_frame()` supplies the same seeded sampler
for preview and playback between endpoints. `ComplexTransition::frame(t)`
also supports direct seeking and exact endpoint copies. The caller supplies
opaque row-major RGB slides and an equal output buffer to `render_rgb`
in `src/complex_transition_render.rs`. Each side is capped at 4096 pixels.
Fixed grids (up to 32 × 14 shred pieces or 12 × 8 × 2 fracture shards)
and coordinate hashing require no per-particle storage. Cancel, jump and
exit use the D05 timeline with no other retained pixels, timers or notes.
Rendering is a deterministic approximation. Native PowerPoint LTSC 2024
menu enumeration, preset spellings, imagery and timing remain unverified.

## Object animations, motion paths and triggers (#1106)

`src/animation/` contains the D12 object timeline, PresentationML codec and
deterministic player. Use `PresentationDocument::slide_animations` to obtain a
copy-on-write `AnimationTimeline`. Insert, replace, remove or reorder steps by
zero-based index, then call `set_slide_animations` to commit one revision.
An unchanged or rejected edit adds no history. An empty timeline clears the
authored timing tree, retaining the container when needed to preserve other
content. The snapshot and slideshow deck carry the typed timeline. Each
target and optional trigger must identify an actual shape on that slide.
The standalone D03 model can check both with `validate_objects`. After
ungrouping a copied group, verify its trigger and target against the copied
object IDs and check that each trigger starts only its own effects.

- **Playback.** An initial with/after group runs on slide entry. Each
  `advance_click` consumes one main click group. `fire_trigger(ObjectId)`
  launches all groups for that shape once per visit. Deck playback requires
  both the effect target and any click trigger on that slide. With/after steps
  follow the preceding step in their group, including in triggered groups.
  Delay is added to the previous start or the end of all repetitions.
  `tick` visits crossed starts in timestamp and step order. `starts` records
  slide, step, object and virtual milliseconds. Synthetic checks require
  zero drift and test both edges of the inclusive 100 ms observation limit.
- **Rendering.** `awaiting_entrance` identifies initially hidden targets.
  `active_frames` gives the current iteration, progress and sampled effect.
  `render_frames` includes held end values. The supported presets are
  appear, fade, fly in, zoom, pulse, spin, grow/shrink, RGB color change,
  disappear, fade out, fly out and absolute normalized motion. Paths use
  an initial M, explicit L or cubic C segments, optional closing Z and
  optional OOXML E. Coordinates are decimals in [0,1]. Segments receive
  equal time. Cubics use de Casteljau interpolation.
- **Lifecycle.** Pause suppresses active output and ignores input and
  elapsed time. Resume retains delayed work and consumed triggers. Cancel
  drops the visit. `jump_to_slide` starts a fresh visit in either direction.
  The slideshow controller exposes `animations`, `fire_trigger`,
  `pause_animations` and `resume_animations` separately from the presenter
  timer. Its manual click first cancels an active transition, then on
  subsequent clicks consumes main animation groups before slide advance.
  Every slide change, replay, exit and cancel clears the previous visit.
  Animation events never enter transition counts. The player accepts only
  slide identities and typed timelines, with no notes or raw XML.
- **OOXML.** `AnimationTimeline::to_xml` emits `p:timing/p:tnLst` with a
  main sequence and independent interactive sequences. `p:cond` click
  targets are separate from `p:cBhvr` effect targets. Restore interleaving
  from reserved time-node IDs only for sequences matching the writer's
  structure. Validate both axes of scale presets. Only a supported pulse
  can auto-reverse. Accept either `repeatCount` in thousandths or
  `repeatDur` in milliseconds for 1–100
  whole cycles, counting both halves of a reversing pulse. The parser caps
  `repeatDur` at 3,600,000 ms. A complete `TimelinePlan` also has a separate
  3,600,000 ms limit. Reject conflicting or partial repeats. After-previous
  followers start after the full repeated span. Resolve `onBegin` and
  `onEnd` against the referenced preceding sibling. Parallel groups end
  at the latest branch finish, including delays and repeats. An empty group
  keeps its timing but leaves the main or shape click for the first
  effect. `TimingXml::parse` and `with_timeline` support standalone round
  trips. Edits replace only recognized sequences and preserve surrounding
  bytes, including build lists and unknown extension siblings. Timing lists
  admit only parallel and sequential containers, with recognized behaviors
  inside preset effects. The root time list requires a container. Extension lists and
  foreign markup remain inert. Unsupported PresentationML children and
  additional click groups within one interactive sequence make the package
  read-only. Relative followers keep their shape trigger. Noncanonical imported sequences
  can be replayed when understood, but a rewrite that cannot verify the
  entire sequence is refused. Invalid targets, malformed trees and
  unsupported presets fail package admission with the original bytes.
- **Limits.** Per slide, 256 steps, 1–100 repeats, 0–3,600,000 ms delay,
  1–600,000 ms duration, 4,096 bytes and 128 segments per path. Timing XML
  is capped at 2 MiB, 24,000 nodes and depth 32 inside the shared XML limits.

`tests/animation_d12.rs` exercises the clock, XML, D03 identity, keyframes
and controller. `src/animation/animation_tests.rs` covers synthetic PPTX revisions,
save/reopen and duplication. Native LTSC 2024 comparison, device start
times, pixel rendering and UI integration remain unverified.

## Embedded media (#1107)

`media::inspect(&bytes)` is a separate read-only path. The editor's `open`
gate still refuses media decks. Show `diagnostics()` before starting a
controller. A structural error blocks the deck. A clip error identifies its
slide and object and excludes that clip from playback. `original_bytes()`
always borrows the complete original ZIP. `payload(id)` supplies the exact
decompressed part for an admitted clip. No save, fetch or transcoding occurs.

- Inspection follows presentation order, slide-local relationships and
  content-type overrides/defaults. A `p14:media` or `a:wavAudioFile` embed
  must resolve to a local file directly under `ppt/media/`. An accompanying
  compatibility link must resolve to the same internal part. Linked-only
  media and external MP4 data references are refused. Clips sharing a
  poster keep independent triggers and playback positions. If a movie is
  missing, retain the poster and allow valid audio to play independently.
- The [metadata check](src/media/codec.rs) admits mono/stereo PCM WAV,
  MPEG Layer III and a narrow nonfragmented MP4 subset with H.264 (`avc1`)
  and optional AAC-LC, or AAC-LC audio alone. MP4 sample counts and decode
  deltas must cover the exact media duration. Each track spans the movie
  on its own clock. Check `tkhd` when present. Fragment markers, edit lists
  and composition offsets are refused. Codec configuration, sample tables
  and chunk bounds cannot establish that every frame decodes on a host.
  The archive/XML limits above apply, plus 256 media items, 16 MiB per
  admitted part and 24 hours per playback window.
- `p14:trim` and in-memory `set_trim` use absolute source milliseconds in
  `[st, end)`. `p:cMediaNode` binds volume, mute, slide span, indefinite
  repeat and direct start conditions. Entering a slide or clicking a slide
  or shape triggers all matching clips together. A missing timing node
  defaults to clicking the media shape. Duplicate `cTn` or `stCondLst`
  children give `InvalidTiming` and withhold the affected clip.
  The controller's `advance` uses
  caller-supplied elapsed milliseconds. Pause, resume and seek operate on
  active positions. Use `enter_slide` directly for sequential continuation
  within the span, including the origin slide. Jumps and re-entry reset
  playback. Explicit exit, stop-all and close discard all active positions.

`tests/media_d13.rs` uses in-memory synthetic packages and a virtual clock.
The inspector reads only media timing in a mixed tree. Transitions, object
animations and shape triggers remain in the unchanged original package.
Media authoring, arbitrary animation command sequences, device decoding,
native PowerPoint timing and host integration remain unverified.

## Local review and version comparison (#1146)

`review::DeckVersion` holds a synthetic revision of ordered slides, text shapes
and comment threads. `export` and `reopen` use the crate's versioned SJR1
in-memory snapshot format. Native PPTX comment parts still trigger the
read-only package gate. Saving a PPTX has no collaboration dependency.

- The host supplies a trusted `Member` on each call and manages revision
  numbering across branches. Owner and Editor can create decks, edit shape
  text, start, edit, reply to and resolve threads, and select copies. ReadOnly
  can read, reopen, export and compare. Removed cannot write and can only
  access revisions strictly below `revoked_at_revision`. Comparison checks
  both inputs before inspecting slide or thread content. Reopen requires a
  separate trusted revision and rejects a mismatched header. Snapshots carry
  no access grants. The host must authenticate membership and protect stored
  bytes and revision metadata against substitution.
- Successful edits increment the revision once. Invalid edits and revision
  overflow leave it unchanged. Slides and threads have unique nonzero IDs.
  Anchors use stable `SlideId`, optional slide-scoped `ObjectId` (at least 2)
  and optional x/y coordinates from 0 to 10,000 in slide-relative basis points.
  Each reply references an earlier message by index, with the root at zero.
  Author, last editor and resolver use actor IDs and YYYY-MM-DD dates.
- Limits are 1–128 slides, 32 shapes per slide, 128 threads per deck, 32
  replies per thread, depth 8 below the root, 2,048 UTF-8 bytes per shape
  or message, 128 bytes per actor and 32 MiB per input snapshot. Reopen
  enforces these bounds, parent order, valid anchors and exact consumption.
- `compare_versions` reports slide and thread changes by ID, display index
  shifts and shape text before and after. `select_copy` takes either whole
  source or an ordered list of slide/source pairs. Each picked slide carries
  its source threads. Missing slides, duplicate slide IDs and thread ID
  collisions fail the selection. The independent copy has revision
  `max(A, B) + 1`. Its receipt records the selection, reviewer, date, revision
  and SHA-256 digests of both source snapshots and the result. Hashes cover
  the exported revision numbers as well as content.

`tests/d16_review.rs` checks synthetic sequential edits, refusal boundaries,
copy provenance and unchanged inputs. `src/proptest_test.rs` checks canonical
re-export after byte mutations. Native PowerPoint LTSC 2024 and isolated live
collaboration service parity, concurrent editing and real revocation across
clients remain **pending / 未验**.

## Offline courseware (#1147, D17)

`courseware::Courseware::new(original_bytes, &deck)` borrows the original
package and its caller-supplied `SlideshowDeck` projection. Use
`SlideshowDeck::from_snapshot` and supply any presenter notes separately.
The caller owns the correspondence between the projection and package.
The PPTX admission rules for embedded media and notes parts are unchanged.
`tests/media_d13.rs` verifies that attaching narration to a slide with embedded
audio leaves the original clip intact and the PPTX read-only.

- The host owns device permission, capture and storage. Both
  `start_recording` and `attach_recording` require an explicit
  `RecordingPermission::Granted`. Missing, denied and revoked decisions return
  `RecordingError::Refused` before any change. Only one visible slide can have
  an active session. A failed replacement preserves both session and old take.
  Cancel explicitly to discard the session. Successful attachment stores
  audio SHA-256, length and caller-supplied duration. No audio is retained or
  decoded. Offline export needs no device access and refuses active sessions.
- Supply one `Rehearsal` per visible slide, keyed by stable ID. Deck order
  determines the cumulative timeline. Cues use slide-local milliseconds.
  `CaptionFormat` reads UTF-8 WebVTT and sequential SRT with optional BOM,
  LF or CRLF, and writes canonical LF. WebVTT accepts short timestamps and
  discards cue identifiers. The subset has plain text and no cue settings,
  style, region or comment blocks. WebVTT escapes `&`, `<` and `>` on format,
  decodes W3C WebVTT named references (`&amp;`, `&lt;`, `&gt;`, `&lrm;`,
  `&rlm;`, `&nbsp;`) on parse, and rejects unescaped `<`, `>` or invalid `&`
  sequences. Empty, reversed, overlapping and unordered
  cues fail. Adjacent cues are valid. Export checks language tag syntax,
  cue end against audio or rehearsal duration, and a maximum of 20 Unicode
  scalar values per second excluding LF. Narration requires closed captions.
  Additional subtitle tracks can carry translations.
- `export` returns a complete `ExportBundle` or only structured `ExportChecks`.
  Narration, captions, rehearsal, video manifest, handouts and PDF each report
  readiness with counts, failure with a typed issue, or an unrun check.
  The plan includes the original SHA-256. The UTF-8 storyboard lists scene
  start and duration, audio references, and byte-length-prefixed page and cue
  text. Handouts include rehearsal times and transcripts. The PDF bundle
  contains UTF-8 page sources, transcripts and an ordered manifest with
  slide IDs, byte lengths and SHA-256 digests. Rendering PDF files or encoding
  playable video requires a downstream implementation.
- `ExportOptions::include_speaker_notes` defaults to false. Hidden slides
  are always excluded. Before release, literal scans check each excluded
  nonblank trimmed note line against the source hash, generated manifests,
  handouts and every PDF page. The line budget and privacy scan recognize
  CR, LF, CRLF, U+2028 and U+2029. Count CRLF once and omit an extra line
  after a trailing separator. A collision, even in public content or generated
  metadata, fails closed. No original package bytes enter an artifact.
- Limits are 32 MiB source, 256 slides, one hour per slide and 24 hours total.
  Each recording is at most 32 MiB. Referenced audio requires an explicit
  aggregate byte budget capped at 256 MiB. Allow up to eight tracks per slide,
  1,024 cues per track, 8,192 cues total, 4 KiB per cue and 256 KiB per caption
  file. Slide text and notes share 1 MiB and 8,192 line entries. Cue text has
  a separate 1 MiB budget. Each artifact is limited to 2 MiB. The scan budget
  is 512 MiB summed over `output.len() * excluded.len()` across outputs.

`tests/d17_courseware.rs` exercises synthetic permissions, timings, captions,
output contents, redaction and atomic failures. `src/proptest_test.rs` checks
caption round trips and original package preservation on synthetic PPTX
exports. Native PowerPoint LTSC 2024 parity, capture hardware, online
captioning, rendered PDF comparison and video playback remain **unverified**.

## Microsoft 365 and legacy playback (D19, #1035)

`compat_365::Catalog::compare(M365)` compares synthetic in-memory observations
against an independent `LTSC_2024` fixture. `group` separates `Added`, `Changed`,
`Preview` and `LegacyPlayOnly` across fonts, media, object animations and exact
slide transition variants. Only explicit baseline absence can establish an
addition. Missing observations stay pending in `rows` and duplicate keys fail
the comparison. Playback alone grants neither selection nor re-editing.

`tests/d19_compat_365.rs` pins the baseline across candidate revisions. These
fixtures do not change package admission or playback. Live wiring, complete
build inventories, approved legacy decks and isolated LTSC 2024 versus 365
operation, keyframe and timing checks remain **未验 / NOT RUN**.

## Verification

```powershell
cd server
cargo fmt -p setjoin-presentation-format -- --check
cargo test --locked -p setjoin-presentation-format
cargo clippy --locked -p setjoin-presentation-format --all-targets -- -D warnings -D clippy::disallowed_methods
```

## Master, theme and layout inheritance (#1032)

`src/master_theme.rs` adds the pure D02 seam: a theme model (twelve-slot color
scheme with ordered tint, shade, alpha and HSL transforms and major/minor Latin/EA/CS
font scheme), slide master → layout → slide-element inheritance, and a
deterministic resolver for effective color, font, background, placeholder
geometry and visibility. Updating a theme, replacing a master's theme or
editing a master/layout property propagates to inheriting slides while
explicit slide-level overrides remain intact. Broken theme/master/layout
references, unresolved placeholder bindings, kind mismatches, missing
geometry and duplicate placeholder IDs produce explicit `Diagnostic` codes
instead of silent fallbacks.

- **DrawingML color transforms (ECMA-376).** `a:tint` uses `100_000` = unchanged
  base color and `0` = white (half-up integer rounding). `ColorTransform::Alpha`
  mirrors `a:alpha` (sets opacity directly) while a separate
  `ColorTransform::AlphaMod` mirrors `a:alphaMod` (multiplicative opacity
  scale). `Shade` keeps `0` = black and `100_000` = unchanged. Out-of-range
  values for these transforms are `invalid-color`. In HSL, `LumMod` scales
  lightness, `LumOff` offsets lightness and `SatMod` scales saturation.
- **Independent per-script fonts.** `TextStyle.font` remains an all-script
  convenience override and `TextStyle.font_overrides: FontOverride` sets
  `latin`, `east_asian` and `complex_script` independently. Each script is
  resolved separately through slide element → layout placeholder → master
  placeholder → master default style → theme default, so an override for one
  script leaves the others inheriting. `resolve_font` returns per-script
  provenance and `ResolvedElement::font_sources` exposes all three; the legacy
  `font_source` field reports the Latin source.
- **Text layout and diagnostics (`src/master_layout.rs`).** Deterministic
  script segmentation splits mixed Latin / CJK / Complex Script text into
  `ResolvedTextRun`s, each carrying its family from the per-script
  `ResolvedFontSet`. A caller-supplied `FontCatalog` (explicit available-family
  set plus per-script deterministic fallbacks) resolves availability:
  syntactically invalid families stay `invalid-font`; valid families absent
  from the catalog emit `missing-font` diagnostics and use the deterministic
  fallback. Fixed-point integer EMU wrapping measures lines and boxes and emits
  `text-overflow` when wrapped width or height exceeds the placeholder geometry.
  `InheritanceEngine::layout_element` ties inherited fonts/geometry/size to this
  layout. These are pure, deterministic library diagnostics, not a renderer.
- **OOXML persistence and `reapply_layout` (`src/master_package.rs`).** All D02
  state is persisted in existing standard parts (`ppt/theme/themeN.xml`,
  `ppt/slideMasters/slideMasterN.xml`, `ppt/slideLayouts/slideLayoutN.xml`,
  `ppt/slides/_rels/slideN.xml.rels`); no additive part or repository schema
  change is needed. `PresentationDocument::set_theme_color` and
  `set_theme_font_family` persist theme color/font schemes,
  `set_placeholder_geometry` persists layout or master placeholder geometry
  overrides, and `inheritance_engine` / `resolve_slide_element` extract the D02
  subset (theme color/font schemes, text placeholders and level-1 default
  styles, slide bindings/geometry/first-run style) for verification after
  reopen. Track occupied layout IDs per slide after resolving aliases and
  defaults. Each slot can serve one shape. On reapply, reserve existing
  bindings before assigning free chrome slots in layout order.
  Extraction applies OOXML `CT_Placeholder` defaults (`obj`/`idx=0`) to
  bare `p:ph` on masters/layouts (an omitted layout `type` never becomes
  `title`), lets an omitted slide `type` inherit the matched layout
  placeholder's role at the same `idx`, and synthesizes absent master
  placeholders with an empty text style and slide-bounds geometry instead of
  borrowing any layout's local style or geometry. It matches title
  (`title`/`ctrTitle`) and body
  (`body`/`subTitle`/`obj`) families separately while chrome (`dt`/`ftr`/
  `sldNum`/`hdr`) matches only by exact chrome kind instead of raw `idx`
  (standard Office Theme masters store chrome at idx 2..4 while layouts store
  content there and chrome at 10..12); incompatible title/body families and
  genuinely incompatible roles still fail explicitly, a present malformed
  `idx` fails as `InvalidEdit` instead of coercing to `0` (including
  `reapply_layout` layout scans), and non-text/unknown `type` placeholders stay
  unbound (slide elements) or skipped (layouts/masters). `reapply_layout(slide, layout_part)`
  rewrites the slide's `slideLayout` relationship, materializes missing
  target-layout content placeholders as structured empty `p:sp` placeholder
  shapes, and preserves compatible bindings byte-for-byte. Unbinding writes
  inherited defaults beneath the existing runs and retains user text, local
  formatting and geometry overrides. A slide binding only counts
  as present when its effective `idx` matches and either its
  omitted type inherits the layout role or its explicit type stays in the
  layout placeholder's family, so a slide `dt idx=2` never suppresses
  materializing a layout `obj idx=2`. Any content placeholder whose effective
  `idx` (including an omitted `idx` defaulting to `0`) collides with an
  incompatible target-layout placeholder kind fails closed as `InvalidEdit`
  (`placeholder-kind-mismatch`), matching `inheritance_engine()`. A chrome
  placeholder (`dt`/`ftr`/`sldNum`/`hdr`) whose `idx` collides with an
  incompatible layout placeholder or is absent from the target layout is
  rebound to the layout's matching chrome placeholder when one exists and is
  unoccupied, or unbound to an ordinary text shape with explicit geometry from
  the previous layout (falling back to slide bounds). A content placeholder
  whose effective `idx` is absent from the target layout is unbound to an
  ordinary text shape with explicit geometry from the previous layout (falling
  back to slide bounds), preserving its text, runs and local formatting.
  Extraction and unbinding select the East Asian theme font from the first
  run's `lang`, falling back to the paragraph default if absent. Later runs
  keep their own formatting. Validate candidate parts before commit with
  the same inheritance extraction used on reopen. A failed reapply leaves
  every part unchanged. Reapply skips non-text layout placeholders,
  retains unbound and ordinary shapes and never creates `p:pic` elements
  or whole-page images.

The engine and layout diagnostics are pure and deterministic. The package
bridge is narrow and honest: it edits/reads the listed DrawingML/PresentationML
subset only, preserves unknown sibling markup byte-for-byte, does not implement
full PowerPoint theme/style authoring (for example effects, full `fmtScheme`,
slide background authoring or multi-level `lvl2..9` styles), does not refresh
`docProps/app.xml`, and has no runtime, renderer, OS font enumeration or native
PowerPoint verification. Native PowerPoint LTSC 2024 comparative verification
and desktop/web UI host wiring remain **UNVERIFIED / 未验**. Tests live in the
module plus `tests/master_d02.rs`:

```powershell
cd server
cargo test --locked -p setjoin-presentation-format --test master_d02
```

`tests/master_d02.rs` covers ECMA-376 tint/alpha/alphaMod semantics,
independent Latin/East Asian/Complex Script override inheritance, mixed
CJK/Latin/Complex Script segmentation and line wrapping, `missing-font` vs
`invalid-font` diagnostics, `text-overflow` warnings, and a synthetic package
save → reopen → theme/master/layout mutation → `reapply_layout` → save/reopen
round-trip that asserts inherited styles update while user text, local
overrides and placeholder bindings remain structured `p:sp` elements with no
`p:pic` fallback.

`src/tests/` builds a synthetic four-slide deck (two sections, one hidden
slide, theme, stable shape IDs, one rich paragraph) and a synthetic three-slide
placeholder deck (two sections, one hidden slide, a "Title and Content" layout
with title/body/date/footer/slide-number placeholders, empty PowerPoint-style
placeholder paragraphs, a mixed two-run paragraph, a line break and a
slide-number field). It checks open topology, add/duplicate/reorder/hide/text
round trips, placeholder admission and bindings, mixed-run editing, first-run
insertion into empty placeholders, layout-materialized new slides and the
text-box fallback, section semantics, byte-preserving untouched parts (theme,
master, layout, core/app, unedited slides), undo/redo of every revision and
read-only gates. `src/proptest_test.rs` adds deterministic proptest suites (256
cases each, fixed seed, no persistence): arbitrary bytes never panic and keep
the original when read-only; random single-text edits round-trip or change
nothing; random mixed-run edits round-trip or change nothing; random edit
sequences save/reopen and undo/redo every revision; and arbitrary slideshow
command/display-event sequences assert that the synthetic canary speaker notes
  `SECRET-CANARY-NOTES-XYZ` are absent from every `AudienceFrame`, that every
  audience slide frame's lines exactly equal the current build's public
  lines (no next-slide preview or notes), that display
  events blank audience output first and shield every retained display, that
  every attach/reconnect retains its display with conflicting primaries kept
  sticky, that any `PrimaryDisplaySwapped` emits no presenter frame to any
  display until explicit confirmation, that an independent oracle tracks the
  confirmed presenter and previously bound non-primary audience displays so no
  former audience display or unconfirmed replacement primary receives a
  presenter frame without an intervening confirmation, that slide frames never target the
  presenter display, and that single-screen/shielded output never carries a
  presenter frame. `src/tests/slideshow.rs` covers fullscreen enter/exit,
  hidden-skip next/previous, bounds-checked jump, keyboard mapping, focus
  restoration on exit/escape/cancel, timer elapsed/paused/reset, preview
  resolution, single-screen fallback and display attach/detach/primary-swap/
  reconnect/ambiguity/confirmation transitions, including dedicated P1
regressions proving that a projector swapped to primary receives zero
presenter frames or canary until confirmed and that a conflicting primary
third display stays recorded and shielded until detached, scanning every
emitted audience frame for the canary and exact public-line equality. Setting
`SETJOIN_PPTX_EVIDENCE_DIR` makes the test suite write `fixture-original.pptx`,
`edited-slice.pptx`, `placeholder-original.pptx` and `placeholder-edited.pptx`
for external inspection.

Independent synthetic checks (not native PowerPoint): `zipfile` + `lxml` +
`python-pptx 1.0.2` reopen the saved outputs and check ZIP CRC, all XML parts,
internal relationship targets, content types, sections, hidden flags, theme/
layout/master digests, placeholder ids/types/bindings and run formatting. The
standard deck is seen as six slides in the expected order; the placeholder deck
is seen as a three-slide source and a five-slide edited result with copied,
materialized and empty placeholders in the expected order. This only supports
structural validity; it does not qualify native PowerPoint.

## Out of scope / not yet verified

- Native PowerPoint LTSC 2024 open, edit, save and re-open; dual-screen
  playback on real Windows monitors, timings, transitions, embedded media,
  animations, window-system presenter privacy, and native comparative checks of
  mixed CJK/Latin typography, missing-font prompts and overflow prompts. The
  pure fail-closed controller is unit/property tested, but no native display
  integration or PowerPoint LTSC 2024 hardware evidence exists. **未验 /
  UNVERIFIED** (no authorization in this slice).
- Real user files, legacy `.ppt`, encrypted-protected packages, macro-enabled
  documents, native PPTX notes/comments, embedded objects, charts, pictures, tables,
  groups, SmartArt, non-text placeholders, full layout/master/theme authoring,
  selecting a layout other than the first slide's for a new slide, date/footer/
  slide-number field insertion, slide deletion, slide size changes, PPTX
  conflict copies or Drive versioning.
- Text edits still refuse paragraphs with line breaks or fields; mixed runs are
  edited one text per existing plain run, not by adding/removing runs or
  changing run formatting. `add_slide` materialization is derived only from the
  first slide's layout, reuses the layout's geometry/style by inheritance and
  has not been rendered by native PowerPoint; layouts with non-text placeholders
  fall back to a text box. Exotic `p:ph` attributes outside the validated set
  are refused read-only rather than guessed.
- Server and graphical UI wiring, browser read-only prompts and recovery,
  authentication, tenancy, desktop/web UI layout reapplication controls,
  persistence and deployment; font availability is caller-supplied via
  `FontCatalog` rather than enumerated from the host OS, and line metrics are
  deterministic synthetic EMU advances rather than PowerPoint font shaping.
  These would be a separate reviewed change; none is part of this crate.

Consumers must keep the original alongside any edited copy and surface
`ReadOnlyPresentation::reasons()` before offering an edit action.
