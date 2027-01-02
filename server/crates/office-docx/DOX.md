# Office DOCX library

`crates/office-docx` (`setjoin-office-docx`) is the first pure, independently
testable slice of the native Office engine direction in accepted ADR-043
(`docs/adr/ARCH-043-native-office-engine-ownership.md`, not yet merged into
this worktree's baseline). It is not wired into the server, Drive, the Office
control plane, a feature toggle, or any runtime. It depends only on ZIP/XML/
compression primitives (`zip`, `flate2`, `roxmltree`); there is no
authentication, database, migration, network, or filesystem authority beyond
Save As to an explicit new path.

The B01 package editor and [B02 fixed-font pagination](#b02-deterministic-cjklatin-pagination-engine-1024)
share parsing and layout primitives with the opt-in [B03 mixed body editor](#b03-tables-and-pictures-1069).
The text-only B01 and B02 entry points retain their original contracts.
The [B02 layout engine](#b02-deterministic-cjklatin-pagination-engine-1024)
also supplies pagination for [B05 heading navigation and TOCs](#b05-heading-navigation-and-tocs-1070).
For organization styles and long documents use the separate
[B14 template editor](#b14-templates-and-long-documents-1073).
For grouped shapes, text boxes, equations and embedded resources, use the
separate [B15 inventory and editor](#b15-complex-objects-1132).

## Contract

**Package bindings.** Require one internal `officeDocument` relationship
in `_rels/.rels` resolving to `word/document.xml`. Package relationship IDs
are unique, nonempty and whitespace-free. Missing `_rels/.rels` returns
`MissingPart`. Invalid package relationship bindings make the package
read-only. OPC elements may use prefixes, but their binding attributes
must be unqualified on the declaring element. A malformed content-type
override or duplicate absolute part name (ASCII case-insensitive) causes
an XML error on open.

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
XML 1.0. Text concatenates visible runs, with `\t` for tabs and `\n` for
plain line breaks. Even in hidden runs, whitespace elements must be empty.

**Run visibility.** [Visibility](src/style_cascade.rs) starts with the
document default. Each enabled `w:vanish` in the applicable table (Flow),
paragraph and character style chains toggles visibility. A missing base
ends that chain. Direct run formatting overrides the result, including
explicit off. Paragraph marks and historical formatting do not contribute.
Invalid visibility or ambiguous inheritance blocks projection or editing.

Hidden text remains in the package and counts against input limits.
Run and paragraph text, B02 layout and clean PDF output omit it. Run indices
still include hidden runs. Editing a hidden run or reusing its formatting
with `Keep` preserves visibility across save and reopen. See
[visibility tests](tests/visibility.rs).

**Text edits.** `set_run_text` changes one run and keeps its raw `w:rPr` and raw
run/paragraph start tags. `set_paragraph_text` updates an empty or one-run
paragraph, or collapses runs with byte-identical raw `w:rPr` and matching
visibility. A mismatch returns `EditError::MixedRunStyles` without mutation.
Edit those runs individually or rewrite the paragraph explicitly with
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
formatting). The editor XML-escapes style IDs and consults `word/styles.xml`
for visibility. It does not require every referenced style to exist.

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

**Independent copy save.** `Document::save` returns the exact input bytes
until edited. It then rebuilds only `word/document.xml`, preserving untouched
paragraphs, separators, `w:sectPr`, head and tail verbatim. Other entries retain
compressed bytes, CRC, timestamps and extra fields. The rebuilt part retains
compression, time and permissions but loses entry comments and extra fields.
Save reparses rendered XML under the 1,000,000-node limit and checks
total uncompressed size (replacement plus unchanged entries) and final
ZIP size before returning bytes. `Document::save_as_new_file`
uses `create_new` after these checks and removes partial writes on failure.
Rejected edits and saves preserve the input and all existing files.

**Resource bounds.** Default `Limits` cap the compressed package (32 MiB),
entry count (512), summed declared uncompressed size (64 MiB) and
each of `word/document.xml` and optional `word/styles.xml` (8 MiB per part,
also applied to rendered document XML). Both share the decompression budget.
The visibility parser limits style sheets to 262,144 nodes, 4,096 styles and
32 levels of inheritance. The XML parser rejects DTDs.
Duplicate, unsafe (`..`, absolute, backslash) and encrypted
entries fail closed. Every part read during inspection draws from one shared
actual-decompressed-bytes budget bounded by the summed-uncompressed limit, so a
forged declared size cannot expand past the budget; metadata buffers are
dropped as soon as their XML is inspected. A rebuilt package must also fit the
package limit.

## B02 deterministic CJK/Latin pagination engine (#1024)

`setjoin_office_docx::pagination` is a pure, deterministic, fixed-font layout
engine for Word-family auto-pagination. It is **not** wired into any server
binary, route, Drive flow, feature toggle or deployment, and does not parse or
write DOCX pagination markup: B01 header/footer parts, section-break paragraphs
and manual page breaks still open read-only for package edits. `LayoutDocument`
is built from editable B01 body paragraphs with `from_document` (which
preserves exposed run formatting and parses the allowlisted `w:pPr` properties
`spacing`, `ind`, `keepNext`, `keepLines`, `widowControl`, `pageBreakBefore`,
`jc`, `kinsoku` without changing raw XML preservation) or authored directly.
Read-only B01 documents are refused with `LayoutError::ReadOnlyDocument`.

**Font metrics.** `FontMetricsTable` maps exact family names to `FontMetrics`
(design units per em, ascent, descent, line gap, default advance, explicit
glyph advances), ordered in a `BTreeMap`. `FontMetricsTable::synthetic` loads
`SYNTHETIC_LATIN_FONT` (proportional synthetic metrics) and
`SYNTHETIC_CJK_FONT` (fixed full-width 1 em metrics); `FontMetricsTable::parse`
loads a line-based deterministic metric table (`font <family> units <u32>
ascent <u32> descent <u32> gap <u32> default <u32>` in any key order, plus
`glyph <family> U+HEX <advance>`; malformed directives fail with a 1-based
line number). Conversion to twips is deterministic integer ceiling arithmetic
`ceil(font_units * size_half_points * 10 / units_per_em)`, clamped to `i32`
for extreme generated input; zero `units_per_em` is normalized in `new` and
rejected by `parse`. `LayoutConfig` supplies default font size, default
Latin/East Asian requested families, optional fallback family and default tab
stop; defaults use the synthetic families at 10.5 pt and zero diagnostics with
`FontMetricsTable::synthetic`.

**Line breaking and Kinsoku.** Wide CJK/full-width characters may break
between characters; Latin/other words break at spaces and after explicit
`-`/`U+2010`/`U+2013`/`/`; words wider than a line break at character
boundaries and a single oversized glyph always advances. Kinsoku shori is
enabled per paragraph (`kinsoku: bool`, default true) and exposed as
`kinsoku_forbids_line_start` (no leading closing punctuation/brackets such as
`。、，」）！？〉,.;:?!)]}`) and `kinsoku_forbids_line_end` (no trailing opening
punctuation/brackets such as `（「《【“([{` plus full-width currency prefixes
`＄￥`). Kinsoku line-start/line-end and ASCII closing/opening rules also apply
immediately after a space so a break at a space never starts the next line with
forbidden punctuation or strands opening punctuation at the line end. Trailing
spaces hang outside measured line width; leading spaces count once content
follows. `\n` forces a
soft line break. A tab advances to the next stop in integer twips, even
when already on a stop. Combining kana marks U+3099 and U+309A share the
base cell across runs and retain their own vertical metrics. PDF text and
link positions use the same advances. `\r` is ordinary text unless
normalized by the caller. Alignment shifts line
`x` (center/right) without expanding justified spaces.

**Paragraph layout.** `LayoutParagraph` carries runs (`LayoutRun`), spacing
before/after (negative rejected), left/right/first-line indents (hanging first
line allowed; non-positive line width is `InvalidParagraph`), `LineSpacing`
(`Percent` > 0, `AtLeastTwips` >= 0, `ExactTwips` > 0), `Alignment`,
`keep_with_next`, `keep_lines_together`, `widow_orphan_control` (default true),
`page_break_before` and `kinsoku`. Natural line height is the maximum scaled
ascent+descent+gap over the line's glyphs; empty/hard-broken lines use the
configured default Latin line metrics, including `LayoutConfig::fallback_font`
when the default Latin family is absent from the table. Spacing before a
paragraph is suppressed at page top and spacing after is dropped at page
bottom; between two paragraphs on one page both previous after and current
before apply.

**Pagination invariants.** Break opportunities are legal unless: an internal
break violates `keep_lines_together`; an internal break violates widow/orphan
control (each page fragment keeps at least two lines and the remaining
paragraph stays splittable across later pages without single-line fragments, so
paragraphs of three or fewer lines stay together unless taller than a page); or
a boundary break exits a paragraph whose `keep_with_next` is set. Explicit
`page_break_before` forces a new page with `PageStartCause::PageBreakBefore`
when not already at page top. Greedy page filling chooses the latest legal
break that fits the body height; if no legal break exists on an otherwise
empty page (for example a keep-with-next chain or kept paragraph taller than a
page), the engine places as many fitting lines as possible (at least one) so
pagination always terminates deterministically. Each section starts a new
page (`SectionBreak` after the first) and occupies at least one page even when
it has no paragraphs. `Layout` exposes `pages` (`PageLayout` with geometry,
start cause, placed lines, rendered header/footer), `paragraphs`
(`ParagraphPlacement` first/last page index and line count), `diagnostics`,
and `page_count`/`paragraph_first_page`/`paragraph_page_range`/
`lines_for_paragraph`/`missing_fonts`/`has_missing_fonts`/`text_by_page`.

**Sections, orientation, margins, headers/footers.** `Section` holds
`PaperSize` (`A4`, `Letter`, `Custom`), `Orientation` (`Portrait` resolves
short x long twips, `Landscape` long x short), `Margins`, header/footer
distances and reserved heights, `different_first_page`, `different_odd_even`,
`HeaderFooterBinding { odd, even, first }`, and `PageNumbering`
(`PageNumberStart::Continue` or `StartAt(n)`). A displayed restart at zero
uses even parity unless the distinct first page takes precedence. Reserved
header/footer heights shrink the body rectangle:
`body_top = max(top_margin, header_distance + header_height)` and
`body_bottom = min(page_height - bottom_margin, page_height - footer_distance -
footer_height)`; non-positive body width/height is `InvalidSection`.
`HeaderFooterContent` is ordered `HeaderFooterSegment::Text` and
`PageField` (`PageNumber`, `TotalPages`, `SectionPageNumber`, `SectionPages`),
rendered after final pagination. Selection uses `First` for the first page of
a section when `different_first_page`, and `Even` for an even displayed page
when `different_odd_even`. When the enabled distinct binding is absent, that
first/even page intentionally renders blank (`None`) rather than falling back
to `Odd`; the odd binding is the fallback only when the corresponding distinct
flag is off. `HeaderFooterLayout` records the selected variant, rendered text and
box `Rect`; `PageLayout` records physical dimensions, orientation, margins,
body rect and header/footer boxes. Only `Continue` requires a successor to
the previous section's last displayed number. After `u32::MAX`, continuing
fails with `LayoutError::InvalidSection` and an explicit restart remains
valid. Section-relative page numbers always start at one.

**Missing fonts and no manual page breaks.** Font selection uses the
`eastAsia` slot (or `default_east_asian_font`) for wide CJK characters and
`ascii`, then `hAnsi`, then `default_latin_font` for other characters. A
requested family absent from the table emits one structured
`LayoutDiagnostic::MissingFont(MissingFont { paragraph_index, run_index, slot,
family, fallback })` per `(paragraph, run, slot, family)` in deterministic
encounter order and measures that reference with `LayoutConfig::fallback_font`
when present in the table, else built-in synthetic Latin/CJK metrics labeled
`BUILTIN_FALLBACK_LABEL`. The engine **never** substitutes a synthesized
manual page break for a missing font; tests compare a missing-font document
against an identical reference document using the fallback metrics directly
and require identical pages, lines and paragraph mappings with only
diagnostics differing.

**Determinism and edits.** Layout uses only integer twips arithmetic,
`BTreeMap`/`BTreeSet` ordering, and full recomputation from the document
model. Same document + same metric table + same section geometry yields
identical page count, line breaks, paragraph-to-page mappings and rendered
header/footer fields. `LayoutDocument::append_paragraph`,
`append_paragraph_in_section`, `insert_paragraph`,
`insert_paragraph_in_section` and `delete_paragraph` maintain nondecreasing
section assignment (out-of-order assignment is `DocumentEditError::SectionOrder`
and failed edits are atomic); calling `layout` after any edit reflows every
section, page number, total-pages field and paragraph mapping. Geometry/
configuration errors are structured `LayoutError` variants; malformed font
metric text is `FontTableError`.

## B03 tables and pictures (#1069)

Use `flow::FlowDocument::open` and `save` for independent DOCX copies.
Unmodified copies preserve the input bytes. Edits patch the original
`word/document.xml` and validate the complete candidate before publishing it.
Media, relationships and other ZIP parts pass through B01 raw copy. The
package reader additionally admits internal raster pictures under
`word/media/` with unique document relationship IDs and bound `r:embed`
references. It never fetches or decodes images. Unsupported packages return
an error before editing. For standalone parts, `from_xml` and `xml` leave
relationship resolution and packaging to the caller.

Block indices count body paragraphs and tables together. Re-read `blocks()`
after each structural edit. `set_text` uses source order including hidden
text nodes. Picture offsets use visible content. Flow rejects hidden drawings
and refuses row promotion that could rebind property prefixes.
`set_cell_text` replaces the selected cell's paragraphs, and deleting an
anchor paragraph requires moving its pictures first. Inserted rows supply
one value per grid column with empty values inside existing vertical merges.
Deleting a restart promotes its next continuation and carries the label.
Horizontal and vertical merge commands combine simple cells and retain their
paragraphs in source order. Splitting leaves collected content in the first
cell. The parser checks complete rows against a fixed positive-width grid
and requires matching column and span for every vertical continuation.

`layout` takes a caller-supplied B02 `Section`, font metrics and configuration.
It recomputes ordered page fragments in integer twips. The section's body
excludes margin, header and footer reservations. Table columns use cumulative
grid proportions across that width. Each row breaks on whole line bands.
Minimum height padding can split at any twip. A fitting `cantSplit` row
moves intact and an oversized one uses the same bounded fragmentation.
For a row starting a new page, omit each cell's leading gap when checking
fit, including gaps carried by vertical merges. This applies below repeated
headers. The original header group retains the gap before the first body row.
Only a contiguous leading header group repeats, only on overflow and only
when the copies leave room for the next line or kept row. Repeated rows
and continuations reference source indices and never enter saved XML.

Inline pictures occupy run width and line height. Floating pictures use
signed EMU offsets from page, body margin, column or paragraph origins.
Line-relative offsets use the paragraph origin. `set_anchor_offset`,
`move_image`, `set_wrap` and `set_alt_text` address the unique `wp:docPr` ID.
Source offsets and extents survive visual clamping and proportional fitting.
Square and tight wrap choose one available side per line, honoring the
requested side and clearance. Tight wrap projects the supplied polygon,
falling back to a rectangle. Top-and-bottom wrap clears the full width.
Unwrapped objects carry `behindDoc` and `relativeHeight` for painting.
Following tables clear wrapping floats. Layering and drawing payloads
remain separate from text reading order.

Limits include 8 MiB document XML, 262,144 tree nodes, depth 64, 1 MiB
body and cell text, 32,768 blocks, 16,384 total rows, 128 columns per
table, 65,536 cells, 512 drawings and image relationships each, 128
polygon points, 16,384 pages, 262,144 pagination work units and 8 MiB
of materialized cell text including repeated headers. Exhaustion fails
the operation. The subset requires a stable `w` binding, one explicit
body, and offset-based pictures in body runs. Nested tables, drawings
inside cells, aligned anchors, automatic column sizing, multi-section
flow, native font shaping, full Word keep/widow behavior and mixed
PDF rendering remain outside this model.

`tests/flow_b03.rs` exercises the synthetic two-row insertion and anchor
shift, raw ZIP part identity, reopen and subsequent edits, all four wrap
modes, inline reading order, malformed input and resource ceilings.
`src/proptest_test.rs` checks generated grid admission and layout after
reopen. The flow integration tests also check that image admission stays
separate from TOC style inspection and that write protection blocks edits
through the body, flow, caption, TOC, template and exchange APIs.
Native Word LTSC 2024 comparison remains pending isolated review.

## Captions and cross-references (B06 / #1130)

Use `captions::CaptionDocument::open` and `save` for an independent DOCX
copy, or `from_xml` and `xml` for a standalone part. B06 uses the B03
package reader, image bindings and layout with field results projected
as ordinary runs. B01 and B03 retain their separate input rules.

- `insert_caption` adds a paragraph after a table or a body paragraph
  with one picture. `insert_object` inserts one B03 XML block and its
  caption together. Pictures must reuse existing media relationships.
  Block indices include caption paragraphs. `move_object` moves the table
  or whole picture paragraph with its caption before a pre-edit block.
  `delete_object` removes both, retaining other text and bookmarks in a
  shared picture paragraph. Keep the returned document-local `Target`
  across edits. Re-read block indices after each successful edit.
- `SEQ` counts each label separately in body order. Supply one consistent
  heading level per label to add `STYLEREF` and restart at each matching
  `Heading1` through `Heading9` paragraph. The prefix counts occurrences
  of that style, independent of any custom list numbering. Missing headings
  reject the edit. `index(label)` returns an owned snapshot in reading order.
- `insert_reference` appends a simple field to a body paragraph. Paired
  `_Ref` bookmarks span the label and number or the caption text. `REF`
  resolves each independently. `PAGEREF` uses the first line of the number
  bookmark. `paginate` uses B03 with B02 metrics and section numbering,
  allowing up to eight layout passes for page field widths to stabilize.
  `resolve` reports `MissingLayout` until pagination and after edits.
  Reopen retains numeric caches, including zero, for copying only.
  Deleted targets render a visible error and return `BrokenReference` for
  every kind. Their references still reserve the IDs after reopen.
- The writable field subset is the generated `w:fldSimple` and caption
  markup. Other fields, ambiguous pairs and bookmarks spanning blocks
  fail closed. Unrelated same-paragraph bookmarks survive edits. Limits
  are 2,048 captions, 4,096 bookmarks, 4,096 references, 40 Unicode
  characters per label and 4,096 UTF-8 bytes of single-line caption text,
  plus B03 resource limits. Labels start with a letter and exclude double
  quotes, backslashes, control characters and trailing whitespace.

`tests/captions_b06.rs` covers synthetic package handoff, repeated moves
with identical captions, chapter numbering, field updates, broken targets,
pagination, malformed input and resource limits. Native Microsoft Word
LTSC 2024 comparison remains pending.

## Notes and bibliography (B07 / #1071)

[`ReferenceDocument`](src/references/mod.rs) can delete a paragraph inside
a bookmark span or remove a complete pair. It rejects a section boundary,
a partial pair or a reused bookmark ID, comparing decimal IDs across wrappers.
Note replacement requires one direct paragraph containing all text and no
table. It replaces all text slots together. Source and citation edits retain
other contributor roles when reading personal or corporate authors.
See [reference edit tests](tests/references_b07.rs).

## B15 complex objects (#1132)

`complex_objects::ObjectDocument::open(&bytes)` accepts a bounded DOCX copy.
Use `objects()` to present each object's `kind`, `editability` and `reason`.
The inventory lists package markers and relationships in part-name order,
then the main document in XML preorder, followed by conventional header,
footer, footnote, endnote and comment parts. A payload part, a relationship
and its visible reference can have separate entries. IDs are document-local
indices stable across B15 edits. Never reuse them across unrelated packages
or structural changes. Each entry records its part, native and relationship
IDs when available, parent and ordered children. Anchors include the enclosing
paragraph ordinal and optional ID, inline or floating placement, drawing IDs,
extent, position bases, offsets in EMUs and alignment when present.

- `Editable` exposes existing `values` in source order. `ShapeName` replaces
  the local nonvisual name or the enclosing drawing name for a top-level
  group or shape. `TextRuns` replaces individual plain `w:p/w:r/w:t` leaves
  inside `w:txbxContent`. The surrounding `wps:txbx` counts as the same box.
  `MathRuns` replaces direct `m:r/m:t` leaves in `m:oMath`. For
  `EditableChildren`, follow the child IDs of a group, shape or
  `m:oMathPara` to the editable leaves.
- `PreservedReadOnly` covers unsupported structures such as fractions,
  rich text boxes, alternate-content branches, other stories, protected
  contexts and internal chart or picture data. B15 does not edit geometry,
  layout, formula structure, relationships or payloads.
- `NativeOnly` flags items requiring native tooling, including embedded
  objects, OLE, ActiveX, field instructions (including DDE), unresolved or
  external references and macros. No helper launches, field evaluation,
  network access, disk extraction or external file reads occur. Relationship
  lookup uses only package keys, including chart parts with external links.
  The original payloads remain untrusted in every output. Native-only status
  grants no permission to open or activate them.

An external relationship can also carry a VBA or ActiveX marker. The
inventory retains both signals. Legacy VML pictures expose `r:pict` and
`o:relid` IDs and flag `o:href` as a link. VBA parts and macro
relationships block all edits regardless of target mode.
Macro and ActiveX content type declarations also block editing. A quarantined
shape retains its claim to the drawing name, so a sibling cannot edit it.

Relationship parts must use the exact `_rels` directory and `.rels` suffix.
The package uses `_rels/.rels`. A source file uses `_rels/<file>.rels` in
its own directory, including at the package root. Repeated suffixes are
invalid. Source and target part names compare without regard to ASCII
case, while relationship IDs remain case-sensitive. Complex field boundaries
are local to each story, including nested text boxes. Field delimiters in
deleted text, fallback branches or content controls cannot change the
surrounding field state.

Pass `ObjectEdit { id, slot, value }` entries to `apply`. The slot indexes
`values`. A batch replaces distinct ranges in the original main XML with
escaped strings. Values must be nonempty single-line XML text without edge
whitespace. The editor raw-copies other ZIP entries, reopens the candidate,
and compares the entire main XML and expected inventory including edited
values before publishing the new state. Any error leaves the previous copy
intact. `save()` returns those verified bytes or the exact unedited input.
Malformed packages, DTDs, duplicate relationship IDs, ambiguous labels and
limit violations fail closed. B01 and B03 admission policies are unchanged.

B15 applies the default ZIP limits above and charges all entries against
the actual decompression budget. Each inspected XML part is limited to
8 MiB, 262,144 nodes and depth 64. A conservative lexical check caps tag
fragments at 64 KiB, 128 equals signs per fragment and 256 occurrences of
`xmlns` across fragments. Metadata fields are capped at 256 bytes. Package
limits are 8,192 relationships, 4,096 inventory entries and 16,384 editable
values. A batch accepts up to 256 edits of at most 16 KiB each.

`tests/b15_complex_objects.rs` uses synthetic packages for two successive
edit and reopen cycles, byte preservation, inert resources, rollback and
resource limits. The fixed-seed parser properties also exercise B15.
Native Word LTSC 2024 reopen, re-editing and rendering parity remain
**pending**. No runtime integration or rollout is included.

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
  anchor. The comment guards allow only `w:ins` and `w:del` between a
  paragraph and its range markers or reference runs. `w:delText` carries
  deleted body text, including insertions nested in a deletion. Keep comment
  bodies in `w:t` and preserve pending revisions when renumbering notes.
- [`CommentThreads`](src/comment_threads.rs) binds a thread to the final
  paragraph ID and reserves IDs from earlier comment paragraphs too.
  A reply cannot reuse any of them.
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
  closed. Run-level formatting changes maintain a strict 1-to-1 bijection with
  OOXML `w:rPrChange` elements: each `FormatRun` keeps its exact `w:id` with no
  continuation splitting or merging, and cannot span `w:ins`/`w:del`, move, or
  comment anchor boundaries (apply separate format revisions per run segment
  instead).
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
  and removes the source (relocating wholly-contained comment anchors,
  including strictly interior collapsed anchors, to the destination);
  rejecting keeps the source and removes the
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
Regression coverage pins per-segment 1-to-1 `w:rPrChange` round trips,
31-bit `w14:paraId` round trips for comment ids `0` and `u32::MAX`, property
nesting/size caps, shared large run properties, the document token cap, linear
chained-reply parse/serialize, weighted revision-membership amplification
rejection, `w:moveFrom` `w:t` text, and threaded reply
`w:commentReference` round trips.
Native Microsoft Word LTSC 2024 reopen/rendering comparison of these review
fragments and runtime/UI wiring remain **NOT** covered or verified.

## Three-way review merge (B17 / #1074)

Use `branch_merge::BranchMerge::compare` with a B04 base and two tracked
copies in the same paragraph order. A change on one side carries forward
automatically. When both sides change a paragraph, choose left, right,
both in order, or a plain replacement of up to 4,096 UTF-8 bytes. Review
attribution and comments stay with each retained paragraph. Choices can be
undone until confirmation. Paired moves and unresolved merges are refused.

The host binds the three distinct version IDs to immutable inputs.
`BranchReadAuthority` must check live access to all three before and after
each operation, failing closed on lookup errors. Confirmation returns an
independent snapshot with a fresh ID. The host must reauthorize publication.
Each input allows 1,024 paragraphs, 4,096 characters per paragraph, 512
revisions and comments combined, and 4 MiB of expanded content. A separate
work limit bounds repeated scans. See `tests/branch_merge_b17.rs`.

## Mail merge slice (B09 / #1026, Refs only)

`src/mail_merge/` is a pure-library CSV/XLSX data-table, mapping and
per-recipient preview slice. It adds no dependency (`flate2`, `roxmltree`,
`zip`, `std` only), no UI wiring, no outbound email/SMTP/network path and no
filesystem authority. `MailMergeError` and the data types are re-exported
minimally from `lib.rs`; every operation is a pure transformation over
in-memory bytes/text.

**Shared data model.** `DataTable` records `format` (`Csv`/`Xlsx`), a SHA-256
`DataVersion` of the exact original source bytes (pure-Rust helper, no new
crate), explicit `SourceEncoding`, the optional selected sheet name, validated
headers (non-empty, unique exact and ASCII case-insensitive) and `DataRow`s
with 1-based source row indices (header row is row 1). `CellValue` preserves
text/leading zeros/date strings verbatim (`"00123"`, `"010-1234"`,
`"2024-06-15"`), numeric raw lexemes, booleans, spreadsheet date serials plus
resolved ISO string and `DateSystem` (`Excel1900`, `Excel1904` from
`workbookPr/@date1904`), literal errors and empty cells. `FormulaStatus` is
`Literal`, `ConfirmedValue { formula, value }`,
`UnconfirmedFormula { formula, reason }` or `FormulaError { formula, code }`.

**B09-W01 CSV.** `parse_csv` accepts only explicit `Utf8` or `Utf8Bom`
encoding: invalid bytes, a BOM mismatching the selected variant, unsupported
encoding labels (`SourceEncoding::parse_label`) and invalid delimiters fail
closed with diagnostics; no lossy decoding is attempted. Parsing is strict
RFC-4180 (quoted delimiters, `""` escapes, embedded CR/LF, configurable ASCII
delimiter; unclosed quotes, stray quotes and text after closing quotes are
errors). Empty fields become `Empty` cells; ragged rows (column-count mismatch)
are preserved for per-row diagnostics. Limits bound input bytes, data rows,
columns and per-cell UTF-8 bytes.

**B09-W02 XLSX.** `parse_xlsx` reads `xl/workbook.xml`,
`xl/_rels/workbook.xml.rels`, optional `sharedStrings` and `styles` parts
resolved via workbook relationships (minimal built-in/custom date, time and
text `@` numFmt detection; time-only and bracketed elapsed `[h]`/`[m]`/`[s]`
duration codes are distinct from calendar formats requiring `y`/`d`), and only
the caller-selected worksheet resolved through its
relationship. Sheet selection is explicit; empty/missing/ambiguous
(case-insensitive) names, unsafe/external relationship targets, missing parts
and duplicate/invalid cell references fail closed. Shared strings (including
rich-text runs), inline strings and text-formatted numeric cells preserve
leading zeros. Numeric date-formatted cells keep their original serial text and
format an ISO date/datetime using the workbook date system; invalid/fictitious
serials (for example 1900 serial 60) error instead of inventing a date, and
second rounding carries across midnight into the next day. Time-only and
elapsed-duration cells preserve their serial and format as `HH:MM:SS` without
fabricating calendar dates: time-only formats wrap modulo 86,400 seconds
(`0.999999` -> `00:00:00`, `45458.5` -> `12:00:00`) while elapsed-duration
formats stay unwrapped (`1.5` -> `36:00:00`). Built-in formats 32–35 and
55–56 are clocks. Formats 31, 36, 54 and 57 remain calendar formats. Formula
cells classify cached scalar values as `ConfirmedValue` only when fresh and
non-error; missing/empty caches, `t="str"` cached strings and workbooks with
`calcPr/@fullCalcOnLoad="1"` or `forceFullCalc="1"` are
`UnconfirmedFormula`, cells with `f/@ca="1"`/`"true"` are `UnconfirmedFormula`,
`t="e"` is `FormulaError`, and
`FormulaPolicy::RequireConfirmation` flags every formula. ZIP input/entry/
uncompressed/part-size limits, duplicate/unsafe/encrypted entry checks, the
shared actual-decompressed-byte budget, DTD rejection, XML node/depth limits
and row/column/cell limits (including formula and date-serial cell text) plus a
cumulative materialized-cell-byte budget (shared/inline strings, formulas and
raw text; default 64 MiB) mirror the B01 guard style.
Numeric formula caches (including cells formatted as Text) must still be valid
finite numbers, and ISO date cells (`t="d"`, literal or cached formula result)
must be valid ISO 8601 dates or datetimes (valid Gregorian calendar date,
optional `T` time with bounds and optional `Z`/`±HH:MM` offset); malformed
values fail closed with `InvalidXlsx`. For zero-padded scientific notation,
check the original digits of literals and numeric formula caches. Only exact
integers of magnitude at most 2^53 receive padding. Preserve other lexemes
without floating-point rounding or expanding the exponent.

**Mapping and isolated preview.** One `MergeMapping` (template,
`recipient_column`, `FieldMapping { placeholder, column, required }`) works
identically over CSV and XLSX tables. Templates use `{{placeholder}}`;
extraction/substitution is single-pass (inserted values are never rescanned as
placeholders, escaping-safe) and each preview builds a fresh per-row snapshot,
so switching records cannot leak fields from the prior recipient. Per-row
diagnostics cover `RaggedRow`, `MissingRequiredValue`,
`MissingPlaceholderField`, `DuplicateRecipient`, `InvalidEmailAddress` (strict
ASCII syntax), `UnconfirmedFormula`, `FormulaError` and
`OutputBudgetExceeded`. Any diagnostic blocks the row:
`PreviewOutcome::Blocked { row, diagnostics }` carries no generated text, and
`preview_batch` / `render_valid_records` never emit a blocked row. Rendered
output is bounded before allocation: each row's exact rendered length plus
recipient and snapshot field key/value bytes must fit 512 KiB, and the
cumulative charge across one batch must fit 32 MiB (checked arithmetic; either
overflow or excess blocks the row with `OutputBudgetExceeded`). Styles
classification memoizes each custom `<numFmt>` code once per `numFmtId`, and a
cell `<c>` with more than one `<f>`, `<v>` or `<is>` child fails closed with
`InvalidXlsx`.
Optional missing fields substitute an empty string; previews never send mail.
`preview_record` accepts only a row present in the supplied table (by
reference or exact value equality) and blocks any foreign row with
`ForeignRow` instead of rendering it under the table's `DataVersion`/version.
Diagnostic retention is bounded per row (at most 256 entries and 256 KiB) and
per batch (at most 16,384 entries and 2 MiB), counting fixed diagnostic slots
plus cloned text; diagnostics beyond the budget are omitted (their headers or
formulas are never cloned) and folded into one `DiagnosticsTruncated`
summary per affected row, which still blocks the row.

[Field evaluation](src/mail_merge_eval.rs) follows accepted revisions.
Deleted and moved-from fields consume no result slot and cannot advance
the record. Discarded markers cannot separate or close a live field.
For B10 [review templates](src/mail_merge/generate.rs), carry accepted
page breaks before paragraphs, keep and widow controls, kinsoku, alignment,
spacing and indents into the generated DOCX. Count the resulting XML against
the byte limit and select PDF pages from that layout. See the
[reopen and page selection tests](tests/docx_b10_mailmerge_pdf_e2e.rs).

## B05 heading navigation and TOCs (#1070)

[`toc::Engine`](src/toc/mod.rs) operates on immutable DOCX bytes. Use
`inspect` to read the outline and cached fields, `insert` to prepend a TOC
with a Word instruction, and `refresh` after editing the source DOCX. The
last two return an independent `Refreshed.docx` and the final `report`.
The B01 `Document` editor still treats fields and bookmarks as read-only.
The TOC path reuses B01 ZIP and package protection checks, includes
`word/styles.xml` in the shared decompression budget when present, and
replaces only `word/document.xml`.

- Headings use paragraph style IDs or names (`Heading1` through `Heading9`),
  style and direct `w:outlineLvl` (0 through 8, with 9 meaning body text),
  and `Engine.custom_styles`. A field's `\t "Custom Title,1,SubTitle,2"`
  selects additional styles and overrides their entry levels. `\o "1-3"`
  restricts the style range, `\u` uses direct outline levels, `\h` adds
  hyperlinks and `\z` is retained for Word web view. A lone style list
  selects only those styles. All generated entries have a nested PAGEREF
  with a cached decimal number and a TOC1 through TOC9 paragraph style.
- `Report::at(section, paragraph)` uses zero-based section and global XML
  paragraph indices, including TOC paragraphs. `by_bookmark` resolves
  paired, unambiguous `_Toc` bookmarks. Refresh installs missing targets
  in document order outside inherited content locks. Refresh of an editable
  field fails when a locked heading needs a new bookmark. Reserve names
  across bookmarks, hyperlink anchors and field references, including
  split instructions and uncached targets. Reservations and duplicate checks
  trim names and fold ASCII case. Bookmark lookup still uses exact names.
  The page number follows the first visible title text. Reuse a `_Toc`
  start only in that segment, bounded by page or column breaks. Place new
  targets outside hyperlinks and preserved fields in the same segment.
  Fail refresh if no such position exists. Splitting a run there keeps its formatting.
  Generated XML reuses in-scope WordprocessingML bindings. Each pass counts
  preserved bytes, bookmarks and generated fields together against 8 MiB.
  Hidden runs consume the source text budget but contribute no headings,
  breaks, link labels or cached text. Field markers still count.
  Each heading carries a physical page index and a displayed page number.
  Missing, broken, conflicting or stale results identify the field,
  paragraph and XML byte offset. `input_diagnostics` preserves original
  locations even after a deleted chapter disappears from the saved TOC.
- B02 measures actual result paragraphs, direct paragraph/run formatting,
  manual page breaks, next-page section boundaries, page size, margins and
  decimal numbering restarts. Refresh repeats until the measured XML and
  regenerated XML match. It clears dirty on rebuilt fields. A lock on any
  field marker, including a nested PAGEREF, preserves the entire enclosing
  TOC verbatim and emits `Problem::Locked`. Failures return no partial copy.
- Bounds include 8 MiB per document or style part, XML body depth 64,
  50,000 paragraphs, 1,000,000 layout text bytes, 10,000 headings,
  32 TOCs, 20,000 total entries, levels 1 through 9, 4,096 instruction
  bytes per field, 256 caller mappings and eight pagination passes.
  Complex TOCs must occupy dedicated consecutive paragraphs, optionally
  inside a block content control. Preserve supported outer DATE, REF and SEQ
  fields. Unsupported switches or fields, tables and unsupported section
  breaks fail closed. General style inheritance beyond visibility, theme
  formatting and native Word layout remain unverified.

`tests/toc_b05.rs` exercises synthetic DOCX edits, reflow of a multi-page
TOC, locked and deleted results, section restarts, custom styles, bounded
failures, idempotence and save/reopen. Word LTSC 2024 comparison remains
pending separate approval and an isolated reference environment.

## Mail merge approval (B11 / #1160)

`mail_merge::BatchApproval` starts with a complete B10 batch and a trusted
`ApprovalContext`. Show the snapshot context, current status and the batch
verified by `check_current` to the operator. `SelfConfirm` requires the
initiator's confirmation. `DualReview` then requires approval from the
designated, distinct reviewer. Missing grants, unknown policy and zero
versions fail closed. Rejection, revocation and detected drift permanently
close that gate. Start a new review to regain approval.

Every decision and `check_release` revalidates the current inputs within
default `BatchOutputLimits`, including actual DOCX/PDF bytes and edited draft
sizes. The v1 SHA-256 snapshot binds batch ID and revision, initiator, sender
ID and address, send permission, reviewer, permissions revision, policy mode
and version, the ordered B10 generation seal and each ordered draft digest
(including version, subject, body and attachment metadata and hashes).
Numeric fields use fixed-width big-endian encoding and strings have u64
byte-length prefixes.

The caller supplies authenticated IDs and current grants, keeps one gate per
batch and advances revisions on every upstream change, including reversions.
The gate is in memory only. Restart requires fresh approval. B10 provides
attachment metadata only, so any future delivery must verify payload bytes
against those digests. `tests/mail_merge_b11.rs` uses synthetic batches.
Native Word comparison and the isolated approval service remain unverified.

## Synthetic mail merge delivery (B12 / #1172)

`mail_merge::delivery::BatchDelivery` owns the B11 gate and exclusively
borrows one `SyntheticSink` per batch. The trusted caller supplies the original
approval deadline when creating the sink, current time in the same units
and fresh grants and revisions. B11 has no clock. At or after the deadline
the ledger closes. The authenticated initiator must separately confirm the
displayed B11 digest under either policy. The digest covers the complete
binding above. B12 adds no new approval format.

Each wave checks B11 before the first submission and borrows the batch
immutably. The caller samples controls, time and authority before every
recipient. Changed facts go back through B11. Pause and stop preserve the
queue. Resume requires the initiator and a fresh release check. Cancellation,
revocation, expiry and invalidation prevent further dispatch. Keep the
session alive to reconcile outstanding items even after a terminal halt.
Inspect `recipients()` and `counts()` after interrupted waves, including errors.

Only Pending rows can submit. Keys hash the v1 delivery domain, then the
length-prefixed snapshot digest, ASCII-lowercase recipient address and draft
digest. The private sink records keys and outcomes only. InFlight stays
separate from Unknown. A lost reply, timeout or disconnect requires a
ledger lookup. Late evidence must match key and attempt. Only verified
non-acceptance allows a retry. A rejection or third verified miss is final.
The B11 ceiling is 1,000 rows. Ledger capacity must cover the full batch,
with no eviction. A wave and the combined outstanding queue each cap at 64.

`tests/mail_merge_b12.rs` checks both policies and reconciles synthetic
acceptances against independently encoded approved keys. Duplicate requests
must reuse the same ledger and snapshot. State is in memory only. Loss of
the ledger requires independent reconciliation and fresh review before any
replay. No mail, attachment bytes or network traffic leave the crate.
Word and Outlook Classic LTSC 2024 comparison and end-to-end testing with
a real isolated SMTP sink remain **UNVERIFIED / NOT RUN**.

## Document exchange (B16 / #1027)

`exchange::plan(&bytes)` inspects the supplied slice in memory. Show
`Plan::preview()` and `Preview::policy(choice)` before calling
`Plan::execute(choice)`. The plan borrows that exact source. There is no
caller-supplied filename, replacement input or policy override. The preview
reports font, field and content-control fidelity plus a set of independent
protection, signature, active-content and unsupported-structure findings.
Unknown means the payload is opaque. NotDetected is limited to the markers
this reader recognizes.

| Source | Import and convert-to-copy policy |
| --- | --- |
| Editable B01 DOCX with no findings | Import an editable model or return an independent byte-identical DOCX, including font definitions. |
| Supported RTF 1 or ODT | Import or generate a plain-text DOCX. Formatting, font choices, styles and metadata are lost. |
| Binary Word CFB | Preserve only. The reader recognizes ASCII and UTF-16LE stream markers including WordDocument, EncryptionInfo, EncryptedPackage and DRMEncryptedDataSpace. It does not traverse allocation tables or recover binary text. |
| DOCM, protected, signed, encrypted, IRM, active or unsupported content | Refuse both operations. Fields and SDTs also require the original. |

`PreserveOriginal` always returns the exact borrowed bytes of a planned
input. Treat them as potentially active. A refusal returns a receipt and
`Output::Refused` without an artifact. Unknown, malformed or over-budget
inputs may fail planning with `ExchangeError`. No code opens a native
application, extracts files, fetches templates, executes VBA, ActiveX, scripts
or DDE, evaluates fields, decrypts data or validates signatures. Detection is
conservative, including disabled editing restriction markers. It provides
neither a malware verdict nor a determination of access rights.

The RTF subset accepts ASCII syntax, basic formatting controls, font tables,
escaped delimiters, paragraphs, tabs, line breaks and printable single-unit
Unicode escapes with one question-mark fallback. ODT requires the text
mimetype and standard office/text namespaces. The text body supports direct
paragraphs and headings, spans, explicit spaces, tabs and line breaks.
Generated packages use fresh XML and three stored ZIP entries dated
2024-06-15. Import returns an independent editable `Document`.

Receipts include the request, applied policy, full preview, original SHA-256
and a content-addressed `sha256:<hex>` original ID. Store the receipt with
the exported copy and retain its original separately. Only a successful
conversion has a copy digest. `exchange::verify_copy` repeats the deterministic
export and compares the complete receipt and payload. It checks consistency,
without authenticating a publisher or storing a lookup record.

The default 32 MiB input, 512 entries and 64 MiB total declared ZIP limits
apply. Inspected entries must match their bounded declared sizes. XML parts
are limited to 8 MiB, 100,000 nodes and depth 64 with DTDs disabled and
conservative namespace and attribute budgets. RTF has a 256 KiB input limit
and depth 64. Text conversion allows at most 256 KiB of decoded text,
4,096 paragraphs and 8,192 tabs or breaks.

`tests/b16_exchange.rs` covers synthetic classifications, independent reopen
and edit, deterministic receipts, tampering, combined risks and limits.
`src/proptest_test.rs` exercises arbitrary and mutated inputs. Native Word
LTSC 2024 reopen, fidelity, signatures, protection and remote-licence
comparisons remain pending. This library adds no rollout or runtime wiring.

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
`tests/pagination_b02.rs` covers Kinsoku closing/opening boundary cases and
per-paragraph disabling, CJK/Latin mixed wraps and oversized word breaks,
line/paragraph spacing, indents and alignment geometry, widow/orphan,
keep-lines-together and keep-with-next behavior, exact widow/orphan boundary
splits and linear-time large `ExactTwips(1)` paragraphs, missing-font
diagnostics and identical pagination without substituted page breaks, loaded
metric tables,
multi-section orientation/margin/header/footer/page-number switches with
distinct first/even/odd bindings and body/footer geometry, header/footer
default fallback with distinct flags off and blank absent first/even
bindings, Kinsoku space-adjacent closing punctuation and full-width currency
prefixes, continuous and restarted numbering reflow after paragraph
insert/delete, B01 contract save/reopen/reflow after mixed CJK/Latin paragraph
insertion/deletion, and deterministic repeated layout. Pagination unit tests
in `src/pagination/*` cover metric parsing, section orientation, line breaking,
invalid geometry/configuration, and binding selection. `src/proptest_test.rs`
adds fixed-seed `failure_persistence: None` properties: generated mixed
documents lay out deterministically with well-formed placements, paragraph
insert/delete reflows back to the identical layout, and extreme font sizes or
page-number starts never panic.
`tests/mail_merge_b09.rs` covers CSV UTF-8/BOM/invalid-UTF-8/unsupported
encoding, Unicode, quoted commas/newlines/`""`, leading zeros, dates, ragged
rows, strict RFC-4180 errors, delimiter and resource limits, header checks;
synthetic XLSX explicit/missing/ambiguous sheet selection, shared/inline/rich
strings, text-format leading zeros, 1900/1904 date serials, confirmed/
unconfirmed/error formulas, `fullCalcOnLoad`/`f/@ca` and confirmation policy,
midnight rounding carry, time/duration formats, ZIP/size/depth/DTD guards and
shared-string materialized-budget rejection and missing/unsafe parts; identical
mapping output across
CSV and XLSX, record-switch isolation, single-pass substitution, per-row
diagnostics excluding blocked rows from generation, mapping validation and
SHA-256 provenance, foreign-row `preview_record` rejection, strict text/numeric
and ISO-date formula-cache validation, and bounded diagnostic retention under
repeated long headers. `src/mail_merge/mod.rs` unit tests pin SHA-256 vectors
and encoding labels.

## Contract PDF export slice (B08 / #1072, Refs only)

`setjoin_office_docx::export_pdf` is a pure-Rust, zero-new-dependency PDF 1.5
exporter layered over B01 `Document`, B02 `pagination::LayoutDocument`, and B04
`review::ReviewDocument`. It adds no Cargo dependencies, no filesystem/network/
database/auth/Drive/runtime wiring, and borrows every input immutably (`&`) so
any failed export leaves the caller's document bit-for-bit identical for retry.

- **Entry points:** `export_document_pdf`, `export_layout_pdf`,
  `export_review_pdf`, and `validate_hyperlink_uri`.
- **`CleanCopy` vs `WithMarkup`:** `PdfMarkupMode::CleanCopy` clones and
  accepts the review document (`accept_all()`), strips every comment, reply,
  revision record, deleted/moved-from span, author name, timestamp and format
  snapshot before layout/PDF emission, emits zero `/Subtype /Text` annotations,
  zero XMP metadata, a minimal `/Info` dictionary (`Producer` plus optional
  caller-provided `Title` only), and a `/ToUnicode` CMap containing only glyphs
  actually drawn on the exported pages. Both modes paginate accepted text
  with supported direct paragraph properties. `PdfMarkupMode::WithMarkup(MarkupOptions)`
  preserves the same body pages, line wraps, headers, footers and page numbers.
  It renders filtered revisions
  (`revision_ids`) and comments (`CommentFilter::{All, UnresolvedOnly,
  Selected, None}`) anchored to their exact accepted character offset's
  `PlacedLine` across multi-page paragraphs, as margin change bars, compact
  callouts and printable `/Subtype /Text` annotations (`/F 4`). On reopen,
  check the note author and multiline `/Contents` separately from `/Info`
  title metadata, including supplementary Unicode characters. Collapsed
  anchors distinguish empty lines after hard breaks, even when earlier
  multibyte text wrapped. When callout lines exceed the originating page's
  margin or strip space, printable continuation
  markup page(s) are emitted so no selected revision or comment is dropped from
  print output. Wrap callouts to each print region and fail export if
  a continuation cannot fit the text. Excluded revisions (including nested `Insert`/`Delete` inside
  a visible parent revision) and unselected comments are stripped completely.
- **Page selection:** `PdfPageSelection::All` or `Ranges(Vec<PageRange>)` /
  `PdfPageSelection::parse("1-3,5")` with strict 1-based validation (empty,
  zero, malformed, reversed and out-of-bounds return
  `PdfExportError::InvalidPageRange`). Pagination runs on the full document
  first so page breaks and displayed page numbers match the full export, while
  only selected pages, glyphs, links and annotations are emitted.
- **Text encoding, tabs, and font boundary:** Standard-14 Helvetica Type1 fonts
  (`/F1`-`/F4`) encode ASCII/WinAnsi text natively with explicit `/Widths`.
  Non-WinAnsi/CJK Unicode text (including supplementary-plane surrogate pairs)
  is emitted via a Type0 composite font (`/F5`, `/BaseFont /STSong-Light`,
  `/Encoding /UniGB-UTF16-H`, `/Subtype /CIDFontType0`,
  `/CIDSystemInfo Adobe-GB1-4`, `/DW 1000`, explicit `/FontDescriptor`) plus a
  per-export `/ToUnicode` CMap (supplementary codespace `<D800DC00> <DBFFDFFF>`)
  restricted to emitted glyphs so text stays selectable and extractable without
  adding font crates or bundled font binaries. Body lines honor resolved
  paragraph run font sizes and `LayoutConfig::default_tab_stop_twips` tab
  stops. Split text spans when the resolved font metrics change, even
  within one PDF face, so each span retains its measured advance.
  The writer reads bold and italic from the layout runs for each
  line, using Helvetica faces for WinAnsi and simulated styles for Type0. No
  TrueType/OpenType outline embedding or font subsetting is performed; visual
  glyph substitution relies on host PDF viewer CJK fonts.
- **Safe hyperlinks:** Clickable `/Subtype /Link` `/URI` annotations are
  emitted for explicit `PdfHyperlink` entries (strictly validated upfront) and
  `O(N)` auto-detected URLs (`http://`, `https://`, `mailto:` only, capturing
  non-ASCII paths before percent-encoding and stopping at CJK/ASCII prose
  punctuation). Unsafe schemes (`javascript:`, `data:`, `file:`, `vbscript:`,
  `ftp:`), spaces and control bytes are rejected/ignored; PDF literal delimiters
  (`\`, `(`, `)`) are escaped to prevent PDF injection.
  Detect links across runs and soft wraps up to a hard break. Each visible line fragment on a selected
  page links to the full target. Explicit labels suppress overlapping
  automatic links. Bound rectangles to the measured label without minimum
  width padding. Omit fragments with no horizontal extent after clipping.

`src/export_pdf.rs` unit tests and `tests/export_pdf_b08.rs` cover `CleanCopy`
zero-byte leakage (including after FlateDecode decompression if present) across
deleted text, moved-from text, format snapshots, comment bodies, hidden
revisions (including nested `Delete`-in-`Insert` and `Insert`-in-`Delete`),
unselected comments, reviewer authors and `/Info`/XMP/`/ToUnicode`,
`WithMarkup` reading order, identical body pagination, multi-page paragraph
markup anchoring, printable continuation overflow pages, `/F 4` annotation
print flag, non-default font sizes and tab-stop alignment, page ranges and
retry-after-error immutability, exact PDF 1.5 `xref` offsets and balanced
objects, selectable ASCII + CJK + supplementary-plane `/ToUnicode`, multi-section
B02 headers/footers/page numbers, `O(N)` URL scanning on large whitespace,
non-ASCII auto-detected URLs, and hyperlink escaping plus unsafe-scheme
refusal.

The [B13 offline relay proof](src/ltsc_2024_roundtrip.rs) checks a fixed
review package and exports two clean pages. Only the `Handoff` heading
uses bold. The [relay tests](tests/ext_b13_word_relay_print_e2e.rs) check
the font selected for each text run after reopening the review thread and
compare individual page exports with the full proof. Native Word LTSC 2024
editing and print comparison remain unverified.

## B14 templates and long documents (#1073)

`templates::TemplateDocument::open(&bytes)` opens a bounded in-memory DOCX
or non-macro DOTX with an existing, related `word/styles.xml`. No Word
process, script engine, extraction, network access or runtime wiring is
involved. The caller retains both input packages. On `Error::Missing { kind,
id }`, keep the original and donor bytes, surface the unresolved dependency
and retry with a complete package. An unsafe or unrecognized part blocks the
operation. There is no partial import or stripped fallback copy.

Use `styles().chain` for root-first inheritance, `styles().resolve` for an
individual style plus direct properties and `effective(paragraph, run)` for
body previews. Indices are zero-based and include paragraphs and runs in
tables and controls. The cascade covers document defaults, the containing
table, list paragraph properties, paragraph and character styles, and direct
formatting. Keys include `rPr.sz`, `pPr.spacing.after` and `tblPr.tblW.w`.
Default selection is per style type. Only `basedOn` inherits. The editor
checks `link` and `next` separately and rejects cycles, invalid types and
missing references. Style-level bold toggles inherited bold, while direct
bold sets an absolute value.

`preview(Change)` returns a separate candidate. `apply` replaces state only
after the candidate ZIP has been saved and reopened successfully. `save`
returns exact current bytes and `undo` restores up to eight prior packages
within 32 MiB. A failed edit leaves undo history intact. Template switching
copies the validated style sheet including defaults, keeping the destination
body, sections, controls, numbering, relationships and other parts. Styles
that depend on numbering or a theme require matching XML in both packages.
Other changes patch one selected part and raw-copy all other entries.
They support style or direct run bold and size, list start overrides, section
break type and equal column count/spacing. Content locks prevent direct
run changes. Edits refuse to discard extra properties on a replaced leaf.

`structure()` records half-open section paragraph ranges, including an
implicit final section, signed vertical margins in twips, column widths and
spacing, explicit header/footer relationship IDs by type, and SDT IDs,
aliases, tags and locks. Omitted header/footer slots link to the preceding
section. `numbering()` exposes abstract levels and instance overrides.
Paragraph counter snapshots are keyed by list instance. A section break
continues the same instance unless `w15:restartNumberingAfterBreak` is set.
Direct levels precede style associations. `startOverride` precedes the
replacement or abstract level start. Advancing the ancestor selected by
`lvlRestart` or any higher ancestor clears the deeper counter immediately.
The default selects the parent. Zero disables restarts from ancestor advances.

Default package limits apply, with 8 MiB per XML part, 262,144 nodes per
part, XML depth 64, bounded attributes and namespace declarations, 4,096
styles, 32 inheritance steps, 65,536 paragraphs, nine list levels and 45
columns. Only the admitted UTF-8 XML parts and internal relationship targets
are supported. Refusals include DTDs, processing instructions, fields,
external links, attached templates, macros, ActiveX, scripts, embedded
objects, secondary relationship files, custom XML bindings and alternate
style sheets. Only DrawingML fonts in `word/theme/theme1.xml` may carry an
unqualified `script` attribute with a four-letter ASCII writing-system tag.
This is a formatting subset. Unsupported nested formatting
such as conditional table rules stays in the XML without contributing to
preview. There is no theme color computation, list label rendering, section
pagination, SDT content editing or general Word schema validation.

`tests/b14_templates.rs` exercises synthetic DOCX/DOTX switching, preview,
undo, hostile inputs, missing dependencies, locked controls, section and list
changes and reopen. Fixed-seed parser properties also exercise arbitrary and
mutated packages. Native Word LTSC 2024 comparison remains **pending**
separate approval and isolation. These tests establish no native parity.

## Not covered / unverified

- No native Microsoft Word / Office LTSC 2024 reopen, rendering, pagination,
  spacing, font shaping, print, revision, comment, table, header/footer, field,
  hyperlink, footnote, list, equation, image, embedded object, macro or custom
  XML behavior in the B01 DOCX package slice. Those inputs are marked
  read-only; no native-machine result is claimed and no original-Word check has
  been run. The B02 engine is a synthetic fixed-font layout candidate only: its
  page count, line breaks, font metrics, headers/footers, section switches and
  print range have **not** been compared against real Word LTSC 2024. B02 does
  not parse or write DOCX header/footer parts, section-break paragraphs,
  manual page breaks or pagination fields into a package; callers supply the
  `LayoutDocument`/`Section` model explicitly.
- B01 has no paragraph or run moves/reordering, no style-definition/theme/numbering
  editing, no changes to an existing paragraph's properties (only the style
  reference of an inserted paragraph), and no in-place change of an existing
  run's `w:rPr` (replace runs via `set_paragraph_runs` / insert+delete or edit
  its text). `RunFormat::Styled` intentionally writes only the exposed
  `RunStyle` subset and drops unexposed raw properties; use `RunFormat::Keep`
  for lossless reuse of an existing run's raw `w:rPr`. B01 resolves visibility
  without applying a general style cascade.
- The B01 `Document` package parser still treats comments and tracked changes
  (including formatting and move revisions) as read-only; only the separate
  pure `review` model creates and accepts them. Fields, lists, page breaks,
  section editing, and non-body parts (headers/footers/comments/footnotes/
  tables) remain read-only in `Document`. The B02 layout model supports
  explicit paragraph `page_break_before`, sections, headers/footers and page
  fields only in its own pure layout inputs, not as DOCX package edits or saved
  WordprocessingML fields.
- No runtime/HTTP/Drive/version/conflict-copy/auth/tenant/migration/toggle/
  deployment wiring; no production data, real documents, credentials or logs.
- No claim that a saved copy opens in Word without repair; only the synthetic
  package/XML checks above have been run. Real-machine comparison remains a
  separately approved verification item for the owning ticket.
- Native Microsoft Word LTSC 2024 reopen/render and B02 pagination comparison:
  **NOT RUN** (separately approved isolation required).
- B09 (#1026): native Microsoft Word/Excel LTSC 2024 comparative verification
  of mail-merge templates/workbooks is **UNVERIFIED / NOT RUN**; downstream UI
  wiring and delivery integration remain open on `#1026`. This
  slice is library-only: no UI, no outbound mail sending, no SMTP/network, no
  database/auth/Drive/runtime integration, and no change outside
  `server/crates/office-docx/`.
- B10 (#1131): `src/mail_merge/generate.rs` and `tests/mail_merge_b10.rs`
  add pure-library per-recipient generation (one row -> one independent,
  reopenable `.docx` + one `PdfMarkupMode::CleanCopy` `%PDF-1.5` + one
  protected editable `MailMergeDraft` bound to `(template_sha256,
  data_source_sha256, row_index, attachment_digests)`), fail-closed mismatch
  and drift refusal (`expected_template_sha256`/`expected_data_source_sha256`,
  bad/mismatched email, missing merge field, invalid attachment digest/ref,
  non-`CleanCopy` PDF request, bounded output budgets), surgical
  `retry_failed_rows` (requiring exact `template_sha256`, `data_source_sha256`,
  `source_content_sha256`, `config_sha256` including PDF export options, exact
  row-set equality with zero absent/orphan rows, non-contradictory `Failed`
  and `SkippedUserModified` rows, unblocked previews for preserved rows, per-row
  email/artifact/manifest/config/attachment-count/unmodified subject-and-body
  checks, and preserved-item output budgets; re-running only `Failed` rows while
  preserving succeeded rows identically without duplicates), and
  `apply_user_draft_edit` plus `draft_version` / `user_modified` /
  `content_sha256` tamper protection (`SkippedUserModified`, verifying
  row/template/source/config/recipient binding on `existing_drafts` in
  `generate_batch`). `BatchGenerationConfig::expected_source_content_sha256`
  (via `compute_data_table_content_sha256`) pins in-memory table contents in
  both `generate_batch` and `retry_failed_rows`, and
  `MailMergeBatchResult::batch_state_sha256` seals immutable per-row
  generation state (`row_index`, `status`, `attempt`, `has_item`,
  `recipient_email`, `docx.sha256`, `pdf.sha256`) while excluding mutable
  draft edits so `apply_user_draft_edit` between generate and retry passes.
  In-process callers holding `&mut` ownership of these structs are a trusted
  boundary; runtime persistence owns cryptographic authentication (HMAC/DB
  integrity). B09's bounded `preview_batch`
  (`MAX_RENDERED_ROW_BYTES = 512 KiB/row`) runs before B10's per-row/cumulative
  DOCX/PDF artifact budget checks; B10's `render_single_pass` pre-computes
  subject/DOCX/Review expanded lengths with `checked_add` against per-row,
  remaining-batch, and 8 MiB document XML caps before allocating, coalesces
  run-level template parts to catch split opening `{{` braces across runs, and
  normalizes `\r\n`/`\r` to `\n` for review templates. Review document templates accept/strip all
  revisions, comments, authors, and timestamps before DOCX and `CleanCopy` PDF
  emission. Native Microsoft Word,
  Excel, and Outlook Classic LTSC 2024 comparative verification, UI wiring, and
  end-to-end delivery remain **UNVERIFIED / NOT RUN**; zero real email sending,
  SMTP/network, DB, or runtime wiring is included.
- B08 (#1072): native Microsoft Word LTSC 2024 + host PDF reader visual
  comparison (page count, fonts, clickable links, selection order, CleanCopy vs
  WithMarkup parity) is **UNVERIFIED / NOT RUN**. Without external crates or
  bundled font binaries, CJK/non-WinAnsi text uses unembedded Type0
  `UniGB-UTF16-H` + `/ToUnicode` rather than embedded font subsetting. No UI,
  print dialog, B10/B13 handoff, or runtime wiring is included.
