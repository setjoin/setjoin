# Presentation format — PPTX narrow slice (#996)

`setjoin-presentation-format` is the pure OOXML PresentationML seam for the
first independently verifiable slice of `#996`, following the accepted
ARCH-043 direction (2026-12-23; that ADR is in the orchestrator's root working
tree, not this baseline worktree). It has no database, authentication,
migration, runtime, network or file-system dependency and is not wired into
`setjoind`, Drive, WOPI or any feature flag.

## Status and non-claims

Candidate narrow slice only. Synthetic fixtures and unit/property tests pass.
The D02 (#1032) master/theme/layout inheritance engine, mixed CJK/Latin text
layout diagnostics and `reapply_layout` package round-trip are implemented and
tested **inside this library only**. Native PowerPoint LTSC 2024 comparative
verification of typography, missing-font prompts, overflow prompts and layout
reapplication, plus desktop/web UI host wiring, remain **未验 / UNVERIFIED**
(out of scope here). The whole ticket is not complete and no deployment or
rollout decision is made here.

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
`ShapeSnapshot::placeholder` and is never rewritten by a narrow-slice text,
order or visibility edit. Outside the D02 methods below, layouts, masters and
themes are preserved verbatim; a non-text placeholder inside a layout does not
make an otherwise text-only deck read-only because layout content is not part
of the general edit surface.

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
  may be normalized. The D02 methods (`set_theme_color`,
  `set_theme_font_family`, `set_placeholder_geometry`, `reapply_layout`) splice
  only the targeted bytes of standard OOXML parts and commit through the same
  whole-revision history. Known limitation: `docProps/app.xml` extended
  properties are preserved verbatim and its slide counts are not refreshed; it
  is not part of the acceptance evidence.

## Verification

```powershell
cd server
cargo test --locked -p setjoin-presentation-format
cargo clippy --locked -p setjoin-presentation-format --all-targets -- -D warnings -D clippy::disallowed_methods
```

## Master, theme and layout inheritance (#1032)

`src/master_theme.rs` adds the pure D02 seam: a theme model (twelve-slot color
scheme with ordered tint/shade/alpha transforms and major/minor Latin/EA/CS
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
  values are `invalid-color`.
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
  reopen. Extraction applies OOXML `CT_Placeholder` defaults (`obj`/`idx=0`) to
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
  shapes, and preserves every existing slide shape byte-for-byte (user text,
  local formatting and local geometry overrides). A slide binding only counts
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
  back to slide bounds), preserving its text, runs and local formatting. Before
  commit, the candidate parts are validated with the same inheritance
  extraction used on reopen, so a failed reapply is atomic and leaves every
  part unchanged. It never creates a `p:pic` or whole-page image; non-text
  layout placeholders are skipped, and non-placeholder shapes or unbound former
  placeholders absent from the new layout are preserved rather than deleted.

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
sequences save/reopen and undo/redo every revision. Setting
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
  playback, timings, transitions, embedded media, animations and presenter
  privacy; native comparative checks of mixed CJK/Latin typography,
  missing-font prompts and overflow prompts. **未验 / UNVERIFIED** (no
  authorization in this slice).
- Real user files, legacy `.ppt`, encrypted-protected packages, macro-enabled
  documents, notes/comments, embedded objects, charts, pictures, tables,
  groups, SmartArt, non-text placeholders, full layout/master/theme authoring,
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
  authentication, tenancy, desktop/web UI layout reapplication controls,
  persistence and deployment; font availability is caller-supplied via
  `FontCatalog` rather than enumerated from the host OS, and line metrics are
  deterministic synthetic EMU advances rather than PowerPoint font shaping.
  These would be a separate reviewed change; none is part of this crate.

Consumers must keep the original alongside any edited copy and surface
`ReadOnlyPresentation::reasons()` before offering an edit action.
