# Spreadsheet engine slice (C01, #994)

`setjoin-spreadsheet` is the first pure-library seam for Setjoin's native
spreadsheet work (ARCH-043 direction, accepted 2026-12-23 in the root
workspace; that ADR is a read-only reference and is not part of this baseline):
it owns workbook structure, worksheet identity and reference rewriting,
value/date/format classification, and safe XLSX serialization. It has no
authentication, database, migration, network or runtime-switch dependencies and
is **not wired into any binary, route or flag**. Its only authority is its
caller; Drive/version authority and conflict handling remain outside it.

The direction is ARCH-043: own the core workbook/reference semantics, use a
general ZIP/XML primitive (`zip`, `roxmltree`), promise only the explicit
profile below, and keep the original when preservation is uncertain. This
slice is a candidate implementation for review, not a rollout or compatibility
claim. Native Excel/LibreOffice reopen of its output has **not** been verified
in this worktree; see [Unverified and next owners](#unverified-and-next-owners).

## Supported profile (v1)

Runtime dependencies are only `zip`, `roxmltree` and the pure-Rust `flate2`
backend that `zip`'s `deflate-flate2` feature leaves to the graph when this
crate is built alone (`proptest`/`tempfile` are dev-only). No workspace
database, auth, HTTP or protocol crate is linked; see `cargo tree -p
setjoin-spreadsheet --edges normal`.

A package opens only when every entry, relationship and supported element is
inside this profile. Otherwise `Workbook::open`/`from_bytes` returns
`Error::Unsupported`, and the caller keeps the original read-only.

- Plain `.xlsx` (`spreadsheetml.sheet.main+xml`, not macro-enabled, not a
  template) with canonical parts: `[Content_Types].xml`, `_rels/.rels`,
  `xl/workbook.xml`, `xl/_rels/workbook.xml.rels`, `xl/worksheets/sheetN.xml`,
  optional `xl/styles.xml`, `xl/sharedStrings.xml`, `xl/theme/themeN.xml`,
  `docProps/core.xml`, `docProps/app.xml`. Any other ZIP entry is refused.
- One or more **visible** worksheets, each selected by `sheetId`, `r:id`, and
  canonical part name. Hidden/veryHidden sheets, duplicate names (case
  insensitive), duplicate ids and missing relationships are refused.
- Values: plain text (shared or inline strings; normalized to shared strings
  on write), finite numbers, 1900-system dates/times (numeric cells with a
  date number format), booleans, the supported error literals in `value.rs`,
  empty cells and explicit blanks. Rich-text runs, phonetic runs, ISO
  `t="d"` cells, the 1904 date system and unknown cell types are refused.
- Formulas: plain `normal` `<f>` only (`shared`, `array`, `dataTable` are
  refused). Sheet qualifiers may be unquoted or quoted (with `''` escaping);
  quoted names may contain `!`. 3D (`Sheet1:Sheet3!A1`), external
  (`[Book]Sheet!A1`), structured (`Table1[Col]`) and references to missing
  sheets are refused. String literals and error literals are skipped. A
  row/column insert or delete translates cell, range, whole-row and
  whole-column references (anchors preserved) as described under
  [Row and column edits and reference semantics](#row-and-column-edits-and-reference-semantics).
  Formulas are **not evaluated**.
- Workbook-scoped `definedNames` are preserved verbatim (raw XML) for
  non-grid edits. A row/column edit rewrites explicitly sheet-qualified cell
  and range references inside them (element/attribute order and other names
  stay; rewritten text is re-escaped), while constants, string literals and
  names without cell references are untouched. A defined name with an
  unqualified cell/range reference is sheet-relative in Excel and refuses
  grid edits (`Unsupported`). Sheet-scoped names (`localSheetId`) are refused
  at open; names are never copied or evaluated.
- Preserved worksheet layout/row details: `sheetPr`, `dimension` (regenerated
  from explicit cells), `sheetViews`, `sheetFormatPr`, `cols`, `mergeCells`,
  `printOptions`, `pageMargins`, `pageSetup`, `headerFooter`, row attributes
  (except the derived `spans` hint) and root namespace declarations such as
  `mc:Ignorable`/`x14ac`. Row/column edits translate `mergeCells` ranges and
  column groups as described in the grid-edit section; all other layout
  fragments stay verbatim. Unsupported worksheet children, worksheet
  relationship parts, `sheetProtection`, autofilters, conditional formatting,
  data validation, tables, drawings, comments, extensions and any dangling
  `r:` attributes are refused.
- Refused workbook features include protection, external references, pivot
  caches, macros/VBA, calculation chains, additional views, hidden sheets and
  unknown elements. `xl/calcChain.xml` is refused rather than dropped. Theme
  and `docProps` parts are preserved opaque; `docProps/app.xml` containing
  `TitlesOfParts`/`HeadingPairs` blocks sheet-structure edits (see below).

Read limits (`Limits`) bound compressed bytes, ZIP entries, per-part and total
uncompressed bytes, sheets and explicit cells. XML parsing rejects DTDs and
bounds nodes. ZIP encryption and duplicate entry names are refused. Entries are
never extracted to disk. Decompression is capped by both the remaining total
and per-part allowance; actual decompressed bytes are accumulated with checked
arithmetic and a stream that grows past its declared size is refused as
`LimitExceeded`.

## Model and API

`Workbook::{open, open_with_limits, from_bytes, from_bytes_with_limits}` parse;
`to_bytes` validates and builds a deterministic package (default ZIP metadata
is fixed: DEFLATE, 1980 timestamp, `0644`). `save_new` writes only to a path
that does not already exist.

`Workbook` owns `sheets: Vec<Sheet>`, the active index, preserved metadata and
the style table. `Sheet::name()`, `sheet_id()`, `cells()`, `cell(addr)` and
`used_range()` are read-only views. `Cell` fields (`value`, `formula`, `cached`,
`style`) are public read views; mutate only through `Workbook`:

- `new()`, `with_sheet_name(name)`; `insert_sheet(index, name)`,
  `add_sheet(name)`; `copy_sheet(source, new_name)` (always inserts directly
  after the source); `move_sheet(from, to)` (final index).
- `set_active_sheet(index)`; `active_sheet_index()`, `active_sheet()`,
  `sheet_index(name)` / `sheet_by_name(name)` (case-insensitive lookup).
- `set_cell_value(sheet, addr, value)` clears any formula. Setting a date in a
  cell without a date format derives the default `yyyy-mm-dd` format (other
  style facets are cloned); setting a number in a date-formatted cell derives
  `General`. The type read after reopen equals the type set.
- `set_formula(sheet, addr, text)` stores text without a leading `=`, validates
  qualifiers against current sheets and clears the literal/cache.
- `set_cell_format(sheet, addr, &CellFormat)` applies the settable format
  vocabulary; `set_number_format(sheet, addr, code)` changes only the number
  format by cloning the current `xf` so font/fill/border/alignment stay.
  Formatting an absent cell creates an explicit empty styled cell.
  `cell_format(sheet, addr)` resolves the supported format view.
- `clear_cell(sheet, addr)` removes an entry, and an otherwise empty row that
  has no attributes; a row with attributes stays and is written self-closing
  when it has no cells.
- `insert_rows(sheet, before_row, count)`,
  `delete_rows(sheet, first_row, count)`,
  `insert_columns(sheet, before_column, count)` and
  `delete_columns(sheet, first_column, count)` perform atomic structural grid
  edits (1-based row/column positions) and translate every formula, merged
  range, column group and defined-name reference they affect. See the
  dedicated section below.

Names are validated against Excel's rules (1–31 characters, forbidden
`:\/?*[]`, no leading/trailing apostrophe, non-control). Auto copy names use
`"name (n)"`, truncate to 31 characters and stay unique. `validate_sheet_name`
is public.

## Sheet operations and reference semantics

- Every sheet has a stable `sheetId`, relationship id and canonical part path.
  **Insert** and **move** keep existing names, ids, parts, relationships and
  formula text unchanged; references are by name, so they stay valid. New
  sheets take `max(sheetId)+1`, the next unused `sheetN.xml` and a fresh
  relationship id.
- **Copy** duplicates cells, styles by shared style index, row tags, layout
  fragments and (after stripping `tabSelected` from the copied `sheetViews`)
  view content into a new part/relationship/id. In the copy only:
  - unqualified references stay unqualified (they point at the copy);
  - explicit qualifiers equal to the source name (case-insensitive) are
    rewritten to the quoted new name, including range endpoints and quoted
    names with escaped apostrophes;
  - qualifiers to other sheets are unchanged;
  - rewritten formulas lose their cached `<v>`; unchanged formulas keep caches;
  - workbook-scoped defined names are not duplicated and keep pointing at the
    original sheet; a rewritten/copied name is handled as a formula string.
  - a copy is refused (`Conflict`) when rewriting a formula would exceed the
    formula length limit.
- The **active sheet follows its object** through insert, copy and move. When
  `set_active_sheet` changes the active sheet, `tabSelected` markers are removed
  from every `sheetViews` so they cannot keep the old tab selected alongside the
  new `activeTab`. Copy strips `tabSelected` from the new sheet. `activeTab` is
  always written from the model.
- When `docProps/app.xml` contains `TitlesOfParts` or `HeadingPairs`, insert,
  copy and move return `Error::Unsupported` so preserved sheet-title metadata
  cannot go stale; content edits and active-tab changes remain allowed.
  `docProps/app.xml` is otherwise preserved byte-for-byte and is never updated.
- **Not in this slice:** deleting or renaming sheets, copying sheet-scoped
  names, copying/moving relationships of unsupported objects and rewriting
  defined names for sheet copy.

## Row and column edits and reference semantics

`insert_rows`, `delete_rows`, `insert_columns` and `delete_columns` address one
worksheet (0-based `sheet_index`) with 1-based grid coordinates. They insert
before `at`, or delete starting at `at`, for `count` rows/columns; `at` must be
at least 1 and `at + count - 1` must fit the worksheet grid (1..=1,048,576
rows, 1..=16,384 columns). Bad arguments, a non-empty cell/row/column, merged
range, column definition, formula reference or defined-name reference that
would be pushed past a grid edge, and a translated formula over the formula
length limit all refuse the edit with `Error::Conflict`. Refusals do not mutate
the model, source file or existing destinations.

- **Cells, styles and row attributes move with their data.** Row elements keep
  their attributes (`hidden`, `ht`, `customHeight`, `s`, `x14ac:*`, ...); the
  writer regenerates `r`/`spans` and `dimension`. Dates keep their date number
  format. Column edits shift cells within each row; a row left empty without
  attributes is dropped. Sheet names, ids, relationships, active sheet and
  other sheets' identities are unchanged.
- **Formula references** in every sheet are tokenized and translated; anchors
  keep their `$`, and function names/defined names are not references:
  - insertion before or at a reference moves it by `count`; insertion strictly
    inside a range extends the range end;
  - deletion moves references below the band up, turns a reference to a
    deleted cell and a range wholly inside the band into `#REF!` (the whole
    sheet-qualified token is replaced), and shrinks ranges overlapping the
    band;
  - whole-row ranges (`2:4`) follow these rules for row edits and whole-column
    ranges (`B:D`) for column edits; the other axis leaves them alone;
  - only references resolving to the edited sheet are translated. Unqualified
    references resolve to the formula's own sheet. A qualifier on the first
    range endpoint applies to the whole range; a range whose endpoints name
    different sheets is left alone when neither endpoint is the edited sheet,
    otherwise the edit is refused (`Unsupported`);
  - string literals, error literals (including an existing `#REF!`), function
    names that look like addresses (`LOG10`) and defined-name-like identifiers
    (`Rate`, `A1_total`) keep their bytes;
  - dynamic-array spill postfix references (`A1#`) and R1C1-shaped tokens are
    outside the translation profile and refuse the edit (`Unsupported`).
- **Merged ranges** follow the range rules: insertion at/before a merge moves
  it, insertion strictly inside grows it, deletion shrinks or removes it, and
  a merge that collapses to one cell is dropped. The `mergeCells` fragment is
  rebuilt (with a correct `count`) only when at least one merge changes;
  otherwise it is kept verbatim. A `mergeCell` with attributes other than
  `ref` or nested content refuses the edit (`Unsupported`); a reversed range
  (`start.row() > end.row()` or `start.column() > end.column()`) is refused as
  `Invalid` on open and before rewriting.
- **Column groups** (`<cols>`) translate for column edits: insertion at/before
  a group moves it, insertion strictly inside grows it; deletion removes
  covered columns, shrinks the group, or splits it into two intervals when the
  deleted band sits strictly inside. Only `min`/`max` change; other attributes
  (width, style, hidden, customWidth, ...) keep their order. A `<col>` without
  both valid `min` and `max`, or a namespaced attribute on `<cols>`/`<col>`,
  refuses column edits (`Unsupported`). Row edits leave `<cols>` verbatim.
- **Workbook-scoped defined names** with qualified references are translated
  (`Total`/`Single` in the grid fixture); constants and string literals are
  untouched. A defined name containing any unqualified cell/range reference is
  sheet-relative in Excel, so grid edits are refused (`Unsupported`) rather
  than guessing a sheet. A translated defined-name formula over the formula
  length limit refuses the edit (`Conflict`).
- **Caches:** every successful grid edit sets `drop_caches_on_save` and
  `fullCalcOnLoad`; all formula results are omitted on save and the consuming
  application is asked to recalculate. Rewritten formula cells lose their
  in-memory `cached` value. The engine never evaluates the new references.
- **Atomicity:** the edit runs on a clone after argument validation; any
  refusal or overflow returns `Err` and leaves the model, the source file and
  existing destinations untouched. `save_new` remains no-clobber.
- **Not covered by translation:** `sheetViews` selections/active cells are
  preserved verbatim (view hints, not data), row/column outline grouping
  attributes are not resized, and no sheet rename/delete or defined-name
  creation beyond translated references is offered. Excel's exact
  recalculate/merge/outline behaviour for these edits is not cross-checked
  against a native build here.

## Values, dates and formats

Dates use the Excel 1900 system: serial 1 = 1900-01-01, 59 = 1900-02-28, 60 is
the non-calendar 1900-02-29 and 61 = 1900-03-01; `ExcelDate::to_ymd` returns
`None` for serial 60 and out-of-range values. `from_ymd` accepts 1900..=9999
real dates; `from_ymd_hms` adds a time fraction. Time-only formats (for example
`hh:mm`) stay numeric rather than being reported as dates. Format classification
ignores quoted/escaped literals and colour/condition/locale brackets; see
`format.rs`.

Existing styles are never rewritten. If no new style is requested,
`xl/styles.xml` is emitted byte-for-byte. Setting a format appends only:
custom `numFmt` when no built-in/existing code matches, `font` when no
matchable existing font matches, a solid `fill`, and an `xf`; container counts
are updated and the original entries stay at their indices. `CellFormat`
covers the number format, bold/italic/single underline, font name/size/RGB
colour, solid RGB fill, horizontal/vertical alignment and wrap text. Fonts with
properties outside that vocabulary are marked unmatchable so appending never
silently adopts strikethrough etc. Borders, diagonals, protection, theme/indexed
colours and other existing style facets survive by untouched style index but
are not represented by `cell_format` and are not set by `CellFormat`.

## Formula caches and recalculation handoff

`Cell.value` is a literal (or `Empty` on a formula cell). `Cell.cached` is the
file's cached formula result and is never treated as a calculated value.

- Clean save (no value/formula edit): caches and `calcPr` are preserved.
- Formatting or active-sheet edits: caches and `calcPr` are preserved.
- `set_cell_value`, `set_formula`, `clear_cell` or a formula rewrite: every
  cached result is omitted on save and `fullCalcOnLoad="1"` is set/added in
  `calcPr`; other `calcPr` attributes are kept. A sheet copy clears the caches
  only of rewritten formulas and sets `fullCalcOnLoad` when any changed.
- A successful `insert_rows`/`delete_rows`/`insert_columns`/`delete_columns`
  edit drops every cached result on save and sets/keeps `fullCalcOnLoad="1"`;
  rewritten formula cells also lose their in-memory `cached` value.
- A clean save preserves a source `fullCalcOnLoad` request (and other `calcPr`
  attributes) instead of silently dropping it, so a reopen followed by save
  cannot lose a pending recalculation while caches are absent. It still keeps
  existing caches when no value/formula/grid edit happened.
- The engine never calculates. A consumer that needs values must recalculate;
  `cached` is absent after an edit-induced save. This is the C01 slice's
  explicit boundary, not a calculation result.

On write, literal `Date` cells require a date format and literal `Number`
cells require a non-date format (the setters maintain this invariant). Formula
cached values must be number/text/boolean/error; cached dates are refused.
Text supports XML 1.0 characters (including CR/LF/tab) up to 32,767 UTF-16
units, with CR written as `&#13;`. Invalid XML controls and over-long
text/formulas are refused.

## Safe save and failure boundaries

`Error` distinguishes `Invalid` (corrupt/malformed/inconsistent),
`Unsupported` (well-formed outside the profile; keep the original),
`LimitExceeded`, `Conflict` (bad edit/destination exists) and `Io`.

`Workbook::open` and `from_bytes` never write. `to_bytes` does not touch the
filesystem. `save_new(dest)`:

1. validates and builds the complete package in memory before any file I/O;
2. refuses an existing destination (`Conflict`) and a missing parent (`Io`);
3. writes a same-directory temp file with `create_new`, `write_all` + `sync_all`,
   then publishes it no-clobber with a hard link (rename fallback after
   re-checking the destination);
4. removes the temp file on failure.

The input path/bytes are never written through; overwriting an opened file is
refused because the destination exists. Callers that need replacement (for
example Drive version commits) must stage a new file at the higher layer.

Corrupt ZIP/CRC, missing parts, malformed XML, out-of-range shared-string or
style indices, invalid numbers, duplicate names and out-of-range `activeTab`
all return `Invalid` before any edit. Unsupported objects (`vbaProject`,
`calcChain`, charts, macro content types, unknown relationships/parts, hidden
or protected sheets, 3D/external/structured/shared formulas, rich text, 1904
dates, sheet-scoped names, `sheetProtection`, conditional formatting and
extensions, etc.) return `Unsupported`; tests assert the input bytes and any
existing destination are unchanged and no temp file remains. ZIP entries are
never extracted. Failure-path tests cover a CRC flip in stored data, truncated
ZIP, malformed XML, missing parts, unknown parts/relationships, macro content
type, shared formula, 3D/external formulas, rich text, hidden/protected sheets,
1904 dates, `calcChain`, extension lists, resource limits and existing
destinations. Failure-path tests also cover forged ZIP uncompressed-size
headers, explicit DTD/XXE rejection, reversed-column merge refs, attributed
empty-row round trips and overlong rewritten formulas/defined names.

## Verification

Fixtures and generators live in `tests/fixtures/` (see its README for
provenance and SHA-256 values). All inputs are synthetic; the crate also reads
the repository's synthetic `docs/verification/meet-m0-corpus/m0corpus-xlsx-sheets3.xlsx`.

From `server/`:

```bash
cargo test --locked --offline -p setjoin-spreadsheet
cargo clippy --locked --offline -p setjoin-spreadsheet --all-targets -- -D warnings
cargo fmt -p setjoin-spreadsheet -- --check
```

The suite has unit tests (addresses, 1900 dates, format classification,
formula scanner/rewriter/translator, grid range arithmetic, defined-name/
merge/column-group fragment rewriting, styles, XML helpers), integration tests
(`tests/roundtrip.rs`, `tests/grid_edits.rs`, `tests/safety.rs`) and
deterministic `proptest` properties in `src/proptest_test.rs` (256 cases,
fixed seed, `failure_persistence: None`; `check-proptest-admission.sh`
requires this crate). The current suite is 37 unit tests (including 8 proptest
properties), 16 `roundtrip`, 14 `grid_edits` and 13 `safety` = 80 passed, 0
failed, 0 ignored; doc-tests 0. Round-trip tests assert values/types, formats,
active sheet, formula caches and full snapshots across save/reopen, and inspect
raw parts for layout, defined names and recalculation flags. `grid_edits` uses
the independent `grid_edit_workbook.xlsx` fixture to assert row/column
insert/delete translation for single references, ranges, anchors, whole-row/
column ranges, cross-sheet and quoted qualifiers, literals, functions,
defined names, merges, column groups and row attributes, plus refusal/
atomicity/overflow/no-clobber cases. Safety tests assert refusal and unchanged
originals. The independent `openpyxl` read of saved output is a workstream
evidence step, not a checked-in test; it does not establish native Excel
reopen.

Run from the repository root (WSL bash):

```bash
bash scripts/guards/check-proptest-admission.sh
bash scripts/guards/check-rust-unwrap-ratchet.sh
bash scripts/guards/check-agent-docs.sh
```

## C08 detail import and print-area PDF (`print_pdf`, #1029)

`src/print_pdf.rs` (pure library, no new dependencies, no runtime wiring) adds
deterministic C08 capabilities:

- **Strict CSV/detail import** (`parse_csv`, `CsvOptions`, `CsvImport`):
  RFC 4180 quoting, UTF-8/UTF-16 BOM decoding, explicit delimiter, bounded
  input/rows/columns/fields, row/column diagnostics, leading-zero preservation,
  explicit column types (`Text`, `Number`, `Integer`, `Date`, `Boolean`) and
  per-column previews. A leading `=` stays literal text with a warning unless
  `allow_formulas` is explicitly enabled; `+`/`-`/`@`/whitespace injection-like
  prefixes also stay literal text. `to_workbook` writes header/data cells and
  only creates formulas on explicit opt-in; cached formula values are never
  treated as calculated results.
- **Print-area layout and PDF export** (`export_workbook_pdf`,
  `PrintSettings`, `PdfExport`): explicit `CellRange` print area (or used
  range), A4/Letter portrait/landscape, margins, percent or fit-to-pages
  scaling, manual row/column breaks, repeated header rows/columns, header/
  footer templates with `{page}`/`{pages}`/`{sheet}`, page numbering, and
  hidden-row/hidden-column omission from preserved XLSX layout. The writer
  emits deterministic `%PDF-1.4` bytes with an exact xref table and standard
  Helvetica family fonts (embedded ASCII/WinAnsi width metrics). Text that
  overflows or is clipped by a page edge is still emitted in full and reported
  in structured `OverflowDiagnostic` entries; cells are never silently dropped.
  `PdfExport::save_new` publishes no-clobber like `Workbook::save_new` and
  fails closed: an existing target (including a dangling symlink) is a
  `Conflict`, and if the filesystem cannot hard-link the same-directory temp
  file the call returns `Io` instead of falling back to an overwriting rename.
  Fit-to-pages scaling searches for the largest scale at which the exact
  layout paginator's floored whole-item capacity (including repeated bands and
  manual row/column breaks) satisfies the requested page bound, and returns a
  `Layout` error if even `MIN_EFFECTIVE_SCALE` cannot fit. The feasibility
  search counts pages without allocating chunk vectors and requires repeated
  bands to fit the page extent even for all-repeated areas, and at least one
  body item to fit when body content exists; `max_pages` and
  `max_printed_cells` are enforced against the exact, zero-allocation chunk
  counts and rendered grid cells before chunk vectors are materialized.
- **Source binding metadata** (`SourceBinding`, `PrintSettings::source_binding`,
  `PrintDiagnostics::source_binding`, `PdfExport::source_binding`): callers
  may supply `SourceBinding { label, revision, sha256 }` (label/revision are
  optional; `sha256` must be non-empty). When omitted, the exporter computes a
  canonical SHA-256 digest of the resolved sheet name, print settings, hidden
  row/column sets, effective breaks and every workbook sheet's cells, values,
  formulas, caches and resolved cell formats, and returns it with empty
  label/revision. The effective binding is written deterministically into the
  PDF `/Info` dictionary (`/Producer`, `/Title`, `/Subject` and `/Keywords`):
  text strings made only of printable ASCII (`0x20..=0x7E`, which matches
  PDFDocEncoding) are literal strings, while all other metadata is encoded as
  UTF-16BE hex (`<FEFF...>`) per ISO 32000-1 §7.9.2.2, never raw WinAnsi/
  CP1252 bytes. The effective binding is returned on both diagnostics and the
  export result. This is a content/settings binding only: authoritative
  upstream server/Drive document version/revision binding is **deferred to the
  Drive/Office integration owner**, because this pure crate has no server,
  authentication, Drive or persistence authority and cannot attest to an
  upstream revision itself.

**Font boundary:** the pure-crate writer has no TrueType/OpenType parser or
font bytes, so CJK text (and any other character outside WinAnsi/CP1252)
returns a structured `PrintPdfError::UnsupportedText` naming the sheet, cell
and code point instead of emitting a corrupt PDF or silently replacing text.
Cells outside the print area or in hidden rows/columns do not trigger this
error because they are not printed. Real CJK support needs an approved font
embedding dependency/profile in a later slice.

**Deferred C08 boundaries (not promised by this slice):**

- CJK font embedding/TrueType subsetting (text outside WinAnsi is refused, not
  substituted).
- Excel LTSC 2024 print/layout parity and native Excel/LibreOffice reopen
  verification of PDF output.
- Raw `f64` formatting, number-format/currency/percent rendering, merged-cell
  layout, and per-column/per-row width/height preservation (all columns/rows
  use `PrintSettings::column_width`/`row_height`; merges are ignored).
- GBK/GB18030 CSV decoding and locale-specific date parsing/formatting
  (import accepts UTF-8/UTF-16 BOM with ISO `YYYY-MM-DD` dates and explicit
  column types).
- Formula evaluation: formula cells print their formula text, never cached or
  calculated values.
- Workbook-embedded print configuration: `_xlnm.Print_Area`, print titles
  (`_xlnm.Print_Titles`), worksheet `pageSetup`/`pageMargins` and header/footer
  XML are not read; only the explicit `PrintSettings` fields above apply.

Regression tests live in `tests/print_pdf_c08.rs` (52 tests: CSV quoting/BOM/
formula safety/typing/bounds, print-area clipping, hidden row/column omission,
repeat headers, scaling/fit-to-width, exact fit-to-width/fit-to-height
capacity with repeats/manual breaks, page breaks, numbering, overflow
diagnostics, CJK refusal, valid PDF structure/xref/Info metadata and
ASCII/UTF-16BE encoding, computed and caller-supplied source binding,
deterministic bytes and fail-closed no-clobber save), plus the
`print_pdf::tests::sha256_matches_known_vectors` unit test.
Run the same crate commands listed under Verification.

## Unverified and next owners

- **Native Excel / LibreOffice reopen of edited output: UNVERIFIED.** C01's
  cross-application acceptance still needs the approved isolated reference
  environment, the synthetic input copy, recorded build/locale/config, and
  independent reopen/edit/recalc evidence. No simulation here substitutes for
  that. Excel's exact reference/merge/column-group adjustment for row/column
  insert/delete is implemented from the documented rules here and is not
  cross-checked against a native build.
- **Formula calculation, dynamic arrays, recalculation parity and date locale
  behavior** are out of scope (C01 only carries references). Cached values are
  deliberately absent after value or grid edits; do not report them as
  recalculated.
- Refused outside this slice: shared/array formulas, sheet rename/delete,
  defined-name copying (sheet copy) and creation, rich text, comments,
  charts/drawings, tables/pivots, autofilters, data validation/conditional
  formatting, protection, macros, external links, `calcChain`, 1904 dates,
  custom XML/metadata parts, hidden sheets, templates and non-canonical package
  layouts. Grid edits additionally refuse spill (`A1#`) and R1C1-shaped
  references, ranges spanning different sheets on an edited sheet, defined
  names with unqualified cell/range references, `mergeCell` attributes beyond
  `ref`, and `<col>` definitions without valid `min`/`max`; each refusal leaves
  the model and original untouched. Real Excel-authored files usually contain
  some of the refused objects and are therefore refused until a later slice
  explicitly adds them; the caller keeps the original.
- ZIP metadata/compression, `docProps`/theme bytes (except app stale-title
  guard) and unused shared strings are not preserved as authored; shared
  strings and `dimension` are regenerated, `spans` is dropped, and inline
  strings become shared strings. On grid edits, rewritten merged-range and
  column-group fragments are rebuilt with their supported attributes (the
  original is kept verbatim when nothing in that fragment changes) and
  rewritten defined-name text is re-escaped. These are documented
  content-preserving normalizations, not byte-identical round trips.
- No runtime wiring, HTTP/Drive version handoff, P01 read-only triage UX,
  persistence, concurrency or authentication is included; those need their
  owning owners' approval. The pure crate has no I/O beyond explicit
  `open`/`save_new` paths.

Next owner actions: (1) review the profile and semantics against C01/Excel
LTSC 2024 on the approved isolated reference environment; (2) decide whether to
keep the append-only style table and cache-handoff contract; (3) wire a Drive
version writer around `save_new` only in a separately approved slice; (4) add
the next explicit unsupported object families based on real qualification
evidence; (5) qualify the grid-edit reference rules against native Excel and
decide whether sheet rename/delete, defined-name creation or formula evaluation
comes next.
