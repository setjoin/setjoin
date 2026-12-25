# Presentation format — PPTX narrow slice (#996)

`setjoin-presentation-format` is the pure OOXML PresentationML seam for the
first independently verifiable slice of `#996`, following the accepted
ARCH-043 direction (2026-12-23; that ADR is in the orchestrator's root working
tree, not this baseline worktree). It has no database, authentication,
migration, runtime, network or file-system dependency and is not wired into
`setjoind`, Drive, WOPI or any feature flag.

## Status and non-claims

Candidate narrow slice only. Synthetic fixtures and unit/property tests pass;
the issue's native PowerPoint LTSC 2024 re-open, round-trip, playback, timing,
media and real dual-monitor window-system acceptance remains **未验 / NOT RUN**.
The pure slideshow controller and its privacy state machine are implemented and
unit/property tested below, but no native PowerPoint or Windows display-topology
integration is wired into this crate. The D03 object model slice below is also
pure-library only: desktop/web UI wiring and native PowerPoint LTSC 2024
comparative verification remain open on `#1033`. The whole ticket is not complete
and no deployment or rollout decision is made here.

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
  `docProps/core.xml` and `docProps/app.xml`, all preserved verbatim.

Slides may contain only `p:sp` text shapes (simple or rich paragraphs) plus a
background and `clrMapOvr`. A `p:sp` may be an ordinary text box or bind to a
layout placeholder through exactly one `p:ph` inside `p:nvSpPr/p:nvPr`. Only
text placeholder roles are admitted: `title`, `body`, `ctrTitle`, `subTitle`,
`dt`, `ftr`, `sldNum`, `hdr` and `obj`; `p:ph` accepts only the validated
`type`, `idx`, `orient`, `sz` and `hasCustomPrompt` attributes, and `p:nvPr`
admits no other child. Picture, chart, table, SmartArt, media and image
placeholder types, duplicate/invalid bindings and unknown `p:nvPr` content are
`UnsupportedSlide` read-only. The binding is exposed as
`ShapeSnapshot::placeholder` and is never rewritten by an edit. Layouts and
masters remain preserved verbatim, not edited; a non-text placeholder inside a
layout does not make an otherwise text-only deck read-only because layout
content is not part of the edit surface.

No pictures, groups, tables, charts, SmartArt,
media, OLE, comments, notes, thumbnail/printer settings, custom XML, macros,
digital signatures, animations, transitions, unknown presentation children or
unknown extension lists. External relationships, broken/unsupported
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
  (OOXML shape IDs are slide-scoped).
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
  copies the slide bytes.
- **Hidden slides.** `set_slide_hidden` changes only `p:sld/@show`
  (`0`/`false`/`off` hidden, `1`/`true`/`on` visible). An equivalent boolean
  spelling is a no-op that adds no revision and changes no byte; a changed
  value is written canonically as `0` or `1`.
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
  names, fixed 1980-01-01 timestamps, deflate). Untouched part payloads are
  byte-identical to the opened archive; `p:sldIdLst`/`p14:sldIdLst` formatting
  may be normalized. Known limitation: `docProps/app.xml` extended properties
  are preserved verbatim and its slide counts are not refreshed; it is not part
  of the acceptance evidence.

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
with diagnostics; the source registry is never mutated. Editable tables
validate merged-span coverage and support merge/split/text edits; grids whose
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

- **Session and navigation.** `enter_fullscreen` starts at the first visible
  slide, resets the presenter timer and captures a `FocusTarget`; `exit_fullscreen`,
  `cancel` and Escape restore that capture exactly once and record the exit
  reason. `next_slide`/`previous_slide` skip hidden slides and clamp at the
  ends. `jump_to(index)` is bounds-checked and refuses hidden targets with
  `SlideHidden`; `first_slide`/`last_slide` resolve visible edges. Refused
  commands mutate nothing and emit no frames. `KeyboardCommand` and
  `PresentationKey` map F5, Escape, arrows, Space, PageUp/PageDown, Home/End,
  P (timer pause/resume) and R (timer reset); `JumpToSlide` is explicit.
- **Presenter timer and preview.** `PresenterTimer` tracks elapsed time through
  explicit `tick` calls, `pause_timer`/`resume_timer`/`toggle_timer` and
  `reset_timer`; elapsed time saturates instead of overflowing, pauses stop
  accumulation, and a new fullscreen session resets to zero running. The
  presenter frame and `next_preview_index` resolve the next visible slide
  while skipping hidden slides.
- **Typed frames.** `AudienceFrame` contains only an `AudienceDisplay`
  destination, a monotonic sequence and `AudienceContent` (`Blank(reason)` or
  public `AudienceSlide` lines); its field list structurally cannot carry
  speaker notes, presenter timer, next-slide preview or presenter metadata.
  `PresenterFrame` carries the current public slide plus `SpeakerNotes`,
  `SlidePreview`, `PresenterTimer` and presenter-only metadata, and is
  addressed to a distinct `PresenterDisplay` type. No presenter frame is
  emitted while shielded or on the single-screen fallback.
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

## Verification

```powershell
cd server
cargo test --locked -p setjoin-presentation-format
cargo clippy --locked -p setjoin-presentation-format --all-targets -- -D warnings -D clippy::disallowed_methods
```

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
  audience slide frame's lines exactly equal the current slide's public lines
  (no next-slide preview or notes), that display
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
  animations and window-system presenter privacy. The pure fail-closed
  controller is unit/property tested, but no native display integration or
  PowerPoint LTSC 2024 hardware evidence exists. **未验** (no authorization in
  this slice).
- Real user files, legacy `.ppt`, encrypted-protected packages, macro-enabled
  documents, notes/comments, embedded objects, charts, pictures, tables,
  groups, SmartArt, fonts, non-text placeholders, layout/master editing,
  selecting a layout other than the first slide's for a new slide, date/footer/
  slide-number field insertion, slide deletion, slide size changes, conflict
  copies or Drive versioning.
- Text edits still refuse paragraphs with line breaks or fields; mixed runs are
  edited one text per existing plain run, not by adding/removing runs or
  changing run formatting. `add_slide` materialization is derived only from the
  first slide's layout, reuses the layout's geometry/style by inheritance and
  has not been rendered by native PowerPoint; layouts with non-text placeholders
  fall back to a text box. Exotic `p:ph` attributes outside the validated set
  are refused read-only rather than guessed.
- Runtime/UI wiring, read-only prompt presentation, download/recovery UX,
  authentication, tenancy, persistence and deployment. These would be a
  separate reviewed change; none is part of this crate.

Consumers must keep the original alongside any edited copy and surface
`ReadOnlyPresentation::reasons()` before offering an edit action.
