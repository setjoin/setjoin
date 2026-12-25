# Office DOCX narrow slice (#993, B01)

`crates/office-docx` (`setjoin-office-docx`) is the first pure, independently
testable slice of the native Office engine direction in accepted ADR-043
(`docs/adr/ARCH-043-native-office-engine-ownership.md`, not yet merged into
this worktree's baseline). It is not wired into the server, Drive, the Office
control plane, a feature toggle, or any runtime. It depends only on ZIP/XML/
compression primitives (`zip`, `flate2`, `roxmltree`); there is no
authentication, database, migration, network, or filesystem authority beyond
Save As to an explicit new path.

## Contract

**Editable subset.** `Document::open` accepts only a `word/document.xml` whose
root is `w:document` with one `w:body`; body children are `w:p` paragraphs plus
an optional final `w:sectPr`. Paragraph children are an optional leading
`w:pPr` (allowlisted paragraph formatting, no lists/frames/paragraph section
breaks) and `w:r` runs. Run children are an optional leading `w:rPr`, `w:t`
text, `w:tab`, plain `w:br`, and `w:cr`. `w:pPr` and `w:rPr` are preserved as
raw validated XML fragments, so paragraph style ids, run style ids,
bold/italic/underline/strike/colour/size, font slots and unimplemented
formatting survive edits. `RunStyle` exposes the common subset for callers and
tests.

The root must bind WordprocessingML to an explicit XML prefix, as Word writes
`w:`. A default-namespace-only root is read-only because WordprocessingML
attributes would be unqualified and could not be written faithfully. A
default-namespace root that also declares a non-empty prefix bound to the
WordprocessingML namespace is accepted; generated elements and attributes use
that prefix, while an explicitly prefixed root keeps its own prefix. Each
accepted `w:body`, `w:p`, and `w:r` must still resolve the chosen generation
prefix to the WordprocessingML namespace at that element; a descendant
namespace declaration that shadows the prefix makes the document read-only
(`UnsupportedStructure`) so generated markup cannot land in a foreign
namespace.

**Whitespace and text.** `w:t` leading/trailing XML whitespace requires an
effective `xml:space="preserve"`; without it the document is read-only because
the value would be ambiguous. Literal tabs/newlines inside `w:t`, `w:tab`/`w:br`
attributes, and non-whitespace text where the schema does not allow it are also
read-only. Text replacement maps `\t` to `w:tab`, `\n` to `w:br`, normalizes
`\r\n`/`\r` to a break, escapes XML text, and rejects characters invalid in
XML 1.0. Text is read as the concatenation of runs; tabs and plain line breaks
are exposed as `\t` and `\n`.

**Text edits.** `set_run_text` changes one run and keeps its raw `w:rPr` and raw
run/paragraph start tags. `set_paragraph_text` updates an empty or one-run
paragraph, or collapses runs whose raw `w:rPr` is byte-identical; it returns
`EditError::MixedRunStyles` without mutating anything when styles differ, so
callers edit those runs individually or rewrite the paragraph explicitly with
`set_paragraph_runs`. Out-of-range and invalid-character edits are atomic
errors.

**Structural edits.** Paragraphs and runs can be inserted, deleted, and
rewritten from `RunDraft` values. A draft is `Plain` (no `w:rPr`),
`Keep(original_run)` (copy that original run's raw `w:rPr` byte-for-byte,
including properties `RunStyle` does not expose), or `Styled(RunStyle)` (render
a fresh `w:rPr` from the exposed subset only). `Keep` indices refer to the
paragraph's runs before the edit; a new paragraph has no original runs, so
`Keep` is rejected there. All paragraph/run indices address the current
in-memory model; an insertion or deletion shifts later indices, so callers
re-read `paragraphs()` before the next edit.

- `insert_paragraph(index, runs, &ParagraphFormat)` inserts before `index`, or
  appends when `index == paragraphs().len()`, always before a final `w:sectPr`.
  `ParagraphFormat` exposes only `w:pStyle w:val` (`None` leaves the default
  style); other paragraph formatting comes from the style or document defaults.
  An empty run slice inserts an empty paragraph. A pure-whitespace adjacent
  separator is reused for readability; a separator carrying comments or
  processing instructions is never duplicated onto the new paragraph.
- `delete_paragraph(index)` removes the paragraph. Pure-whitespace layout in
  its separator goes with it; a separator carrying comments or processing
  instructions is kept by merging it into the following separator (or into the
  tail after the last paragraph), so no non-paragraph content is dropped. The
  final `w:sectPr` stays raw and final; deleting all paragraphs leaves an
  editable empty body, which can be saved and edited again (including insertion
  into an originally self-closing `w:body/`, which is normalized to an explicit
  open/close pair only when rendered).
- `insert_run(paragraph, run_index, &RunDraft)` inserts at `0..=runs().len()`.
  Existing runs and the paragraph's raw `w:pPr` and start tag are preserved.
- `delete_run(paragraph, run_index)` removes one run; a paragraph may be left
  with zero runs and remains editable.
- `set_paragraph_runs(paragraph, runs)` replaces all runs while keeping the raw
  `w:pPr` and paragraph start tag. It is the explicit mixed-format path:
  every written run is named by the caller, `Keep` may reuse an original run
  more than once, and an empty slice clears the paragraph to zero runs. It
  never guesses run boundaries or formatting.

New explicit run formatting is validated before any mutation: style ids and
font slots must be non-empty, trimmed XML 1.0 text without tabs/newlines/CR;
colour is the exact lowercase `auto` keyword (case-sensitive, so `AUTO` is
rejected) or six hex digits; size is `1..=1638` half-points. A new
`w:rPr` is written in schema order `rStyle`, `rFonts`, `b`, `i`, `strike`,
`color`, `sz`, `u`; `w:u` is `single` and `w:szCs`/`w:lang`/other unexposed
properties are not synthesized (`Keep` is the lossless choice for existing raw
formatting). Style ids are written XML-escaped and are not resolved against
`word/styles.xml`; the engine does not validate that a referenced style exists.

Insertion and deletion range errors, `Keep` out-of-range references, invalid
style fields, invalid XML characters and read-only documents are atomic errors:
the model, modification flag, input bytes and existing files are unchanged.
Existing paragraphs, untouched runs, raw `w:pPr`/`w:rPr`, separators and
`w:sectPr` are byte-preserved; only a touched paragraph is re-rendered.

**Read-only before modification.** Any unsupported part (headers, footers,
comments, footnotes/endnotes, media, charts, embeddings, custom XML, VBA,
ActiveX, other unknown entries), macro/template content type, unsupported or
external relationship, tracked change, editing restriction, unsupported body/
paragraph/run element or property, or a default-namespace-only root without a
WordprocessingML prefix makes the whole document read-only. In
`word/settings.xml`, `w:trackRevisions`, enforced `w:documentProtection`,
`w:writeProtection`, and enabled `w:readOnlyRecommended` mark the document
read-only (`EditingRestriction`/`TrackedChanges`); explicitly disabled
`w:trackRevisions`, `w:documentProtection`, and `w:readOnlyRecommended` stay
editable. A read-only
`Document` exposes no partial paragraph model; text edits, structural edits and
`save` return `ReadOnly` reasons and change nothing. Opening the package does
not alter the input bytes.

**Independent copy save.** `Document::save` returns bytes. With no edits it
returns the exact input bytes. After text or structural edits it rebuilds only
`word/document.xml`: untouched paragraphs, raw separators, `w:sectPr`, and the
document head/tail are byte-preserved; every other ZIP entry is raw-copied
(compressed bytes, CRC, timestamps, extra fields unchanged). The rebuilt
document part keeps its compression method/time/permissions but not entry-local
comments/extra fields. `Document::save_as_new_file` (and `Document::save`)
never overwrite: the file helper uses `create_new`, refuses an existing
destination (including the original path) before writing, and removes a file it
partially created on write failure. Rejected edits/saves leave the input and
existing files unchanged. Edited XML or final ZIP exceeding `Limits` is
rejected without output.

**Resource bounds.** Default `Limits` cap the compressed package (32 MiB),
entry count (512), summed declared uncompressed size (64 MiB) and
`word/document.xml` (8 MiB, also applied to rendered XML). DTDs are rejected by
the XML parser; duplicate, unsafe (`..`, absolute, backslash) and encrypted
entries fail closed. Every part read during inspection draws from one shared
actual-decompressed-bytes budget bounded by the summed-uncompressed limit, so a
forged declared size cannot expand past the budget; metadata buffers are
dropped as soon as their XML is inspected. A rebuilt package must also fit the
package limit.

## Dual-author review slice (B04 / #1025)

`setjoin_office_docx::review` is a separate pure, deterministic model for
dual-author Word review: it is **not** wired into `Document` (whose B01 package
parser still marks comments and tracked changes read-only), the server, Drive
or any runtime.

- Threaded comments carry immutable `(author, timestamp_utc, id)` attribution,
  multiline bodies, root-anchored text ranges, replies (which inherit the
  thread anchor and resolved state), thread-wide resolve/reopen, and subtree
  deletion. Comment range markers survive accept/reject; sibling comments are
  never dropped, and a range whose text is removed collapses to an empty
  anchor.
- Comment threading and resolved state use the standard MS-DOCX extension
  representation instead of auxiliary attributes on `w:comment`. Each
  `w:comment`'s final `<w:p>` carries `w14:paraId`
  (`http://schemas.microsoft.com/office/word/2010/wordml`), and a separate
  `<w15:commentsEx>` fragment (`word/commentsExtended.xml` equivalent,
  namespace `http://schemas.microsoft.com/office/word/2012/wordml`) carries
  `<w15:commentEx w15:paraId="..." [w15:paraIdParent="..."] [w15:done="1"|"0"]/>`
  (`w15:done` defaults to `0`). ParaIds are non-zero 31-bit values in
  `0x00000001..=0x7FFFFFFF` assigned sequentially in sorted comment-id order,
  decoupled from the raw `w:comment/@w:id`; ids `0` and above `0x7FFFFFFF`
  round-trip, and serialization fails closed only if the comment count exceeds
  `0x7FFFFFFF`.
  Non-standard `w:parent`/`w:resolved` attributes on `w:comment` are rejected
  fail-closed (`ReviewError::NonStandardCommentAttribute`). Every comment
  including threaded replies emits a `w:commentReference` run anchored after
  its thread root's range end, and parsing requires exactly one such reference
  per comment. Parsing rejects malformed, zero or high-bit `w14:paraId` values,
  duplicate `paraId`s, `w15:commentEx` entries naming unknown comments,
  dangling `w15:paraIdParent` references, and invalid `w15:done` values.
- All four tracked-change kinds carry revision ids, author and UTC timestamp
  attribution: insertions (`w:ins`), deletions (`w:del`), formatting changes
  (`w:rPrChange`/`w:pPrChange`), and moves (`w:moveFrom`/`w:moveTo` with
  paired `w:moveFromRangeStart`/`End` and `w:moveToRangeStart`/`End` range
  markers matched by `w:name`). Revision ranges must be contiguous in one
  paragraph and disjoint-or-nested (laminar); crossing ranges are rejected
  atomically. Inserting strictly inside an existing revision range is allowed
  only when every enclosing revision has the same author; the new text inherits
  only those same-author annotations, keeping nested revisions contiguous.
  Inserting strictly inside another author's revision is rejected atomically
  with `ReviewError::OverlappingRevisions` and leaves the document unchanged;
  newly inserted text is never annotated with another author's insertion or
  deletion revisions. Cross-author nested text revisions, including a deletion
  covering or nested with another author's pending insertion, are rejected
  atomically so accepting or rejecting one author's change can never orphan
  another author's pending revision.
- Formatting changes store the current canonical inner `w:rPr`/`w:pPr`
  property XML on the target run range or paragraph and the previous snapshot
  in the revision. Accepting keeps the current formatting and removes the
  `*PrChange` element; rejecting restores the previous snapshot. Run-level
  changes require uniform properties over one contiguous run; paragraph-level
  changes target one paragraph. Malformed `w:rPrChange`/`w:pPrChange` markup,
  invalid snapshots, mixed properties and overlapping formatting changes fail
  closed. A logical run format revision split across `w:ins`/`w:del` (or
  move) boundaries without an intervening comment marker emits a fresh unique
  deterministic auxiliary `w:id` on each continuation run and re-merges the
  segments on parse so accept/reject still targets one logical revision.
  Comment start/end/reference markers break continuation tracking, so distinct
  formatting revisions separated by a comment marker keep separate ids and
  independent accept/reject operations.
  Formatting property
  snapshots enforce a 32-level nesting bound and a 64 KiB canonical output cap
  (including a pre-parse input byte check) instead of recursing or amplifying
  memory without bound; run properties are shared across character tokens and
  document fragments enforce a cumulative inline character token cap plus a
  cumulative weighted revision-membership entry cap checked before cloning
  revision sets or emitting tokens.
- Move revisions preserve source and destination ranges and moved text, with
  distinct deterministic OOXML annotation ids for the paired `w:moveFrom` /
  `w:moveTo` elements and their range markers. Accepting keeps the destination
  and removes the source; rejecting keeps the source and removes the
  destination. `w:moveFrom` uses `w:t` per ECMA-376 (never `w:delText`, which
  belongs only to `w:del`). Unpaired or mismatched move ranges, duplicate move
  range ids,
  duplicate revision ids, attribution mismatches and source/destination text
  mismatches fail closed (`ReviewError::UnpairedMoveRange`,
  `DuplicateMoveRangeId`, `MoveAttributionMismatch`, `MoveTextMismatch`).
  Moving content to a destination position adjacent to a comment range start
  places the moved text before that comment marker, keeping unrelated comment
  anchors stable. Ordinary runs, `w:ins`/`w:del` and stray content between
  move range markers outside `w:moveFrom`/`w:moveTo` fail closed as
  `ReviewError::MalformedDocument`.
- Accept/reject work per revision, per author, and for all revisions,
  producing clean final text with no orphaned revision metadata or markers.
  Author isolation is strict: rejecting author A's revision preserves author
  B's disjoint revisions. A nested revision whose entire text disappears is
  removed transparently and reported in `ApplyOutcome::cascade_removed`;
  cross-author nested text revisions are rejected so cascades cannot discard
  another author's pending decision.
- `to_ooxml_fragments` / `from_ooxml_fragments` serialize and strictly parse
  canonical `<w:body>`, `<w:comments>` and `<w15:commentsEx>` fragments with
  escaped text and attributes; `from_ooxml_with_extended` accepts the third
  fragment explicitly and `from_ooxml` parses without `w15:commentsEx`.
  Parsing rejects malformed XML/DTD, unknown elements/attributes, duplicate
  ids, empty revisions, missing/duplicate/misplaced comment ranges or
  references, reply range markers, unknown parents/cycles, and
  `w:ins`/`w:del` nesting deeper than 64 levels instead of silently dropping
  revisions; serialization enforces the same 64-level nesting bound.

`src/review/tests.rs` and `tests/review_b04.rs` cover validation, nested and
crossing revisions, cross-author nested-insertion rejection, revision nesting
depth bounds, comment/golden fragment escaping, malformed fragment rejection, a
two-author contract-review relay, a fixed-seed mixed-operation round-trip
sequence, `w15:commentsEx` threading/resolved round trips and fail-closed
`w:parent`/`w:resolved`/paraId rejections, formatting-change
round-trip/accept/reject and malformed snapshot rejection, and move
round-trip/accept/reject plus unpaired-range and duplicate-id rejection.
Regression coverage pins split `w:rPrChange` round trips with unique ids,
31-bit `w14:paraId` round trips for comment ids `0` and `u32::MAX`, property
nesting/size caps, shared large run properties, the document token cap, linear
chained-reply parse/serialize, weighted revision-membership amplification
rejection, `w:moveFrom` `w:t` text, and threaded reply
`w:commentReference` round trips.
Native Microsoft Word LTSC 2024 reopen/rendering comparison of these review
fragments and runtime/UI wiring remain **NOT** covered or verified.

## Verification

```text
cd server
cargo test --locked --offline -p setjoin-office-docx
cargo clippy --locked --offline -p setjoin-office-docx --all-targets -- -D warnings -D clippy::disallowed_methods
```

The file-based synthetic demos are
`cargo run --locked --offline -p setjoin-office-docx --example b01_roundtrip -- <input.docx> <authored.docx> <colleague.docx>`
(text edits) and
`cargo run --locked --offline -p setjoin-office-docx --example b01_structural_roundtrip -- <input.docx> <authored.docx> <colleague.docx>`
(insert/delete paragraph and run, rewrite mixed runs, handoff). Both refuse
read-only input and never overwrite a destination.

`tests/support` builds deterministic synthetic DOCX packages only.
`tests/acceptance_b01.rs` covers mixed Chinese/English paragraphs, text edits,
raw run/paragraph styles, whitespace (`xml:space`, `w:tab`, `w:br`, XML
escaping, Unicode), save/reopen, colleague handoff, Save As refusal and
identity of untouched parts. `tests/structural_b01.rs` covers plain/styled/kept
paragraph and run insertion, deletion of first/middle/last/all paragraphs and
runs, self-closing/empty/section-only bodies, explicit mixed-run rewriting,
schema-ordered new `w:rPr`, style validation and atomic failures, read-only
refusal of structural edits, custom/default-namespace prefixes, comment
preservation, save-limit rejection and Save As non-overwrite with structural
edits.
`tests/boundaries_b01.rs` covers read-only elements/parts/relationships/
settings/content types (including structural-edit refusal for each read-only
case), default-namespace-only root, shadowed `w:`-prefix declarations on
`w:body`/`w:p`/`w:r`, `w:writeProtection`/`w:readOnlyRecommended`, forged
declared uncompressed sizes, malformed/ZIP/limit rejections and
duplicate/unsafe entry handling. `tests/structural_b01.rs` also verifies
case-sensitive `auto` colour validation, and `tests/acceptance_b01.rs` pins the
`SaveError::PackageTooLarge` boundary. `src/package.rs` unit tests cover the
shared decompression budget, and `src/proptest_test.rs` holds fixed-seed,
`failure_persistence: None` properties: arbitrary bytes and mutated synthetic
packages never panic on open, accepted text edits round-trip through a saved
copy, and inserted/deleted paragraphs plus mixed-run rewrites round-trip
through a saved copy. The proptest admission guard lists this crate.

## Not covered / unverified

- No native Microsoft Word / Office LTSC 2024 reopen, rendering, pagination,
  spacing, font shaping, print, revision, comment, table, header/footer, field,
  hyperlink, footnote, list, equation, image, embedded object, macro or custom
  XML behavior. Those inputs are marked read-only; no native-machine result is
  claimed and no original-Word check has been run.
- No paragraph or run moves/reordering, no style-definition/theme/numbering
  editing, no changes to an existing paragraph's properties (only the style
  reference of an inserted paragraph), and no in-place change of an existing
  run's `w:rPr` (replace runs via `set_paragraph_runs` / insert+delete or edit
  its text). `RunFormat::Styled` intentionally writes only the exposed
  `RunStyle` subset and drops unexposed raw properties; use `RunFormat::Keep`
  for lossless reuse of an existing run's raw `w:rPr`. Style references are not
  resolved against `word/styles.xml`.
- The B01 `Document` package parser still treats comments and tracked changes
  (including formatting and move revisions) as read-only; only the separate
  pure `review` model creates and accepts them. Fields, lists, page breaks,
  section editing, and non-body parts (headers/footers/comments/footnotes/
  tables remain read-only in `Document`).
- No runtime/HTTP/Drive/version/conflict-copy/auth/tenant/migration/toggle/
  deployment wiring; no production data, real documents, credentials or logs.
- No claim that a saved copy opens in Word without repair; only the synthetic
  package/XML checks above have been run. Real-machine comparison remains a
  separately approved verification item for the owning ticket.
- Native Microsoft Word LTSC 2024 reopen/render comparison: **NOT RUN**
  (separately approved isolation required).
