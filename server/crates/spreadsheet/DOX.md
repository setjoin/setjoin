# Spreadsheet engine (C01–C09, C11–C16, X01–X29, X31, I01–I02)

`setjoin-spreadsheet` is the first pure-library seam for Setjoin's native
spreadsheet work (ARCH-043 direction, accepted in the root
workspace; that ADR is a read-only reference and is not part of this baseline):
it owns workbook structure, worksheet identity and reference rewriting,
value/date/format classification, and safe XLSX serialization. It has no
authentication, database, migration, network or runtime-switch dependencies and
is **not wired into any binary, route or flag**. Its only authority is its
caller. Drive/version authority remains external. [C16](#offline-co-authoring-c16-1173)
compares immutable revisions locally and leaves resolution to the caller. C02
adds the pure in-memory expression parser/evaluator, dependency graph,
dirty-propagation incremental recalculation, full recalculation, defined-name
API and relative copy shifting under the same library-only boundary. C03 adds
[calculation modes, iteration and volatile inputs](#calculation-modes-c03-1075).

The direction is ARCH-043: own the core workbook/reference semantics, use a
general ZIP/XML primitive (`zip`, `roxmltree`), promise only the explicit
profile below, and keep the original when preservation is uncertain. This
slice is a candidate implementation for review, not a rollout or compatibility
claim. Native Excel/LibreOffice reopen of its output has **not** been verified
in this worktree; see [Unverified and next owners](#unverified-and-next-owners).

## Supported profile (v1)

Runtime dependencies are `zip`, `roxmltree`, `regex` and the pure-Rust `flate2`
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
  `docProps/core.xml`, `docProps/app.xml`, and the table, internal pivot, chart
  and annotation parts below. Other ZIP entries are refused.
- One or more **visible** worksheets, each selected by `sheetId`, `r:id`, and
  canonical part name. Hidden/veryHidden sheets, duplicate names (case
  insensitive), duplicate ids and missing relationships are refused.
- Values: plain text (shared or inline strings; normalized to shared strings
  on write), finite numbers, 1900/1904-system dates/times (numeric cells with a
  date number format), booleans, the supported error literals in `value.rs`,
  empty cells and explicit blanks. Rich-text runs, phonetic runs, ISO
  `t="d"` worksheet cells and unknown cell types are refused.
- Formulas: plain `normal` `<f>` and single-anchor dynamic array
  `<f t="array" ref="...">` formulas (`shared` and `dataTable` are refused;
  non-anchor `ref` is refused as `Unsupported`, reversed/invalid `ref` as
  `Invalid`). Sheet qualifiers may be unquoted or quoted (with `''` escaping);
  quoted names may contain `!`. Single-cell spill references (`A1#`, `$A$1#`,
  `Sheet1!A1#`, `'My Sheet'!A1#`) and structured table references
  (`Table1[Col]`, `[@Col]`, `[#Headers]`, `[#Data]`, `[#Totals]`, `[#All]`)
  are supported; range spill syntax (`A1:B2#`, `A:A#`, `1:1#`), 3D
  (`Sheet1:Sheet3!A1`), external (`[Book]Sheet!A1`) and references to missing
  sheets are refused.
  String literals and error literals are skipped by the reference scanner. A
  row/column insert or delete translates cell, range, single-cell spill
  (`A1#`), whole-row and whole-column references (anchors preserved) as
  described under [Row and column edits and reference
  semantics](#row-and-column-edits-and-reference-semantics); copy-paste offsets
  use [Relative copy shifting](#relative-copy-shifting). C02/C04 parse and
  evaluate the supported expression profile described under [Formula evaluation
  and recalculation](#formula-evaluation-and-recalculation-c02-1028) and
  [Dynamic array spill and `#SPILL!` recovery
  (C04, #1076)](#dynamic-array-spill-and-spill-recovery-c04-1076); cached `<v>`
  values from a file are never authoritative calculation inputs.
- Workbook-scoped `definedNames` are preserved verbatim (raw XML) for
  non-grid edits unless the explicit defined-name API rewrites them. A
  row/column edit rewrites explicitly sheet-qualified cell and range
  references inside them (element/attribute order and other names stay;
  rewritten text is re-escaped), while constants, string literals and names
  without cell references are untouched. A defined name with an unqualified
  cell/range reference is sheet-relative in Excel and refuses grid edits
  (`Unsupported`); evaluation resolves such references against the sheet of
  the formula that uses the name. Sheet-scoped names (`localSheetId`),
  structured tables, data validation, and conditional formatting (with minimal
  `<dxfs>`) are supported in the C05 profile below.
- Preserved worksheet layout/row details: `sheetPr`, `dimension` (regenerated
  from explicit cells), `sheetViews`, `sheetFormatPr`, `cols`, `mergeCells`,
  `printOptions`, `pageMargins`, `pageSetup`, `headerFooter`, row attributes
  (except the derived `spans` hint) and root namespace declarations such as
  `mc:Ignorable`/`x14ac`. Row/column edits translate `mergeCells` ranges and
  column groups as described in the grid-edit section; all other layout
  fragments stay verbatim. Unsupported worksheet children, worksheet relationships
  other than tables, internal pivots, C07 drawings and C16 annotation links,
  `sheetProtection`, worksheet-level autofilters outside tables, other drawings
  and comments, extensions and dangling `r:` attributes are refused.
- Refused workbook features include protection, external references, external
  pivot caches, macros/VBA, calculation chains, additional views, hidden sheets and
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
- `evaluate_cell(sheet, addr) -> Result<CellValue>` computes one cell without
  trusting `Cell.cached` (literal cells return their stored value; formula
  cells are evaluated by a full calculation of a clone).
- `recalculate() -> Result<RecalcReport>` is the explicit full recalculation
  mode; `recalculate_incremental() -> Result<RecalcReport>` recalculates the
  dirty closure since the previous calculation (falling back to full on a
  workbook that has not been calculated yet, including every workbook opened
  from XLSX). `RecalcReport` reports `total_formulas`, `recalculated`, `dirty`,
  `cycle_cells: Vec<CellLocation>` and `has_cycles()`; `CellLocation` carries
  `sheet_index` and `address`.
- `defined_names() -> Result<Vec<DefinedName>>`, `defined_name(name) ->
  Result<Option<String>>`, `set_defined_name(name, formula) ->
  Result<()>` and `remove_defined_name(name) -> Result<bool>` expose the
  workbook-scoped defined-name table; `validate_defined_name(name)` validates
  Excel naming rules. These APIs and `Workbook::copy_cells` mark dirty seeds
  for incremental recalculation.
- `copy_cells(source_sheet, source_first, source_last, dest_sheet,
  dest_first) -> Result<()>` atomically copies a rectangular cell range,
  including literal values, styles and formulas shifted by the destination
  offset (blank source cells clear destination cells). `shift_formula_references`
  is the public formula-text half of the copy-offset rewrite.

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
  - rewritten formulas lose their cached `<v>`. Unchanged formulas retain
    compatible caches under the [save rules](#formula-caches-and-recalculation-handoff).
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
- C05 covers sheet deletion and local name copying. Sheet renaming and
  copying relationships of unsupported objects remain outside the profile.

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
- **Caches** follow the selected calculation mode. A successful grid edit
  requests `fullCalcOnLoad` and marks translated dependencies dirty.
- **Atomicity:** the edit runs on a clone after argument validation; any
  refusal, overflow or dependency-graph budget exhaustion returns `Err` and
  leaves the model, pending dirty seeds/calculation state, the source file and
  existing destinations untouched. `save_new` remains no-clobber.
- **Not covered by translation:** `sheetViews` selections/active cells are
  preserved verbatim (view hints, not data), row/column outline grouping
  attributes are not resized, and grid edits do not create names or
  rename or delete sheets. Excel's exact
  recalculate/merge/outline behaviour for these edits is not cross-checked
  against a native build here.

## Formula evaluation and recalculation (C02, #1028)

The expression parser and evaluator live in `eval.rs`, the defined-name
fragment/API in `names.rs`, and the dependency graph plus full/incremental
recalculation engine in `recalc.rs`. They are pure in-memory calculations over
the supported workbook model; no runtime, network or database boundary is
added.

### Expression syntax and precedence

Formulas are parsed from the stored text (an optional leading `=` is
normalized). From highest to lowest precedence the profile supports:
parentheses, unary `+`/`-`, postfix `%` (chainable, dividing by 100), `^`
(left-associative; unary binds tighter so `-2^2` is `4` and `2^3^2` is `64`),
`*`/`/`, `+`/`-`, `&` text concatenation and comparisons `= <> < <= > >=`
(left-associative). Numeric literals must be finite decimal/exponent values;
text literals use doubled `""` escaping; error literals come from
`ERROR_LITERALS`; `TRUE`/`FALSE` literals and zero-argument `TRUE()`/`FALSE()`
are supported. Calls preserve omitted arguments for defaults and lambda
parameters. The parser uses precedence climbing. Parser and evaluator recursion is bounded to 256
expression levels, including nested defined-name expansion and iterative
binary/postfix chains counted while wrapping AST nodes, and AST drops are
iterative; a formula over the bound or with invalid syntax evaluates to
`#VALUE!` instead of overflowing the stack.

### References, ranges and defined names

Cell references accept relative, absolute and mixed `$` anchors (`A1`, `$A$1`,
`$A1`, `A$1`), ranges (`A1:B5`), whole-row (`2:4`, `$2:$4`) and whole-column
(`B:D`, `$B:D`) ranges, unquoted or quoted sheet qualifiers (with `''`
escaping), and workbook-scoped defined names. A qualifier on the first range
endpoint applies to the whole range. Two qualified endpoints compare sheet
names using Unicode lowercase keys. Different sheets give `#REF!`, as does
a reference to a missing sheet or a
shifted out-of-grid target. Named expressions are case-insensitive; unknown
names and functions produce `#NAME?`. Literal date cells take part in formulas
as their numeric workbook-system serial.

An unqualified reference inside a defined name resolves against the sheet of
the formula using the name (the same deterministic caller-sheet context used
by dependency extraction), while qualified references keep their sheet target.
Ordinary defined-name recursion is detected internally
and resolves to the native error `#VALUE!` while `RecalcReport::cycle_cells`
reports the affected cells. X10 handles recursive lambda bodies separately.
Defined-name evaluation is memoized per caller
sheet and runs under a bounded work budget for each formula cell. Each
recalculation run enforces per-cell work, materialized-value-element and
defined-name cache-byte budgets plus overall work and element budgets across all
evaluated cells; budget or combined formula/defined-name depth exhaustion
returns `Error::LimitExceeded` before committing any `Cell.cached` result or
clearing dirty/calculation state, rather than caching a bogus `#VALUE!` that a
downstream `IFERROR` could mask. Per-cell budgets also cap materialized value
elements across range cells and cached name ranges, and defined-name cache
insertions additionally charge exact text/error payload bytes plus per-element
overhead against a dedicated cache-byte cap (`MAX_NAME_CACHE_BYTES`), so alias
chains over text-heavy ranges fail closed rather than retaining unbounded
clones. String literals and text transforms charge work proportional to their
length. Within one evaluation, exceeding a budget or depth bound yields
`#VALUE!` rather than being masked by `IFERROR`, `ISERROR`, `ISNA`, `ISBLANK`
or `COUNTA`; malformed-arity calls to those special-cased error-handling
functions still evaluate their provided arguments in order for the same
cycle/truncation propagation. Unbounded CPU or memory work is refused.

### Value typing, coercion and errors

Each output cell holds a scalar `CellValue`. Empty references produce zero
at the top level. C04 places rectangular results and supports explicit
`@` intersection. Scalar coercion of a multi-cell range gives `#VALUE!`.
Binary operators propagate errors from left to right. X09 selects branches
lazily. Malformed calls to conditionals, information predicates, `ERROR.TYPE`
and `SUBTOTAL` still check arguments for internal cycles before returning
an arity error.

- Arithmetic (`+ - * / ^` and unary `+/-`, `%`) coerces empty to 0, booleans to
  1/0, and text to a trimmed finite decimal/exponent number (including an
  optional single trailing `%`; repeated `%` suffixes are rejected);
  non-numeric text yields `#VALUE!`. Unary plus applies the same coercion to
  every array element. Division by zero
  and `0` raised to a negative exponent yield `#DIV/0!`; negative bases with
  fractional exponents and non-finite results yield `#NUM!`.
- Concatenation (`&`) coerces empty to `""`, numbers to their shortest Rust
  decimal display, and booleans to `TRUE`/`FALSE`; results over the 32,767
  UTF-16 code unit cell text limit (including `CONCAT`/`CONCATENATE`) yield
  `#VALUE!`; `UPPER`/`LOWER` outputs over the same limit also yield `#VALUE!`;
  errors propagate.
- Comparisons rank types Number < Text < Boolean; text compares
  case-insensitively; empty is coerced to the other operand's type (0, `""`,
  `FALSE`) for comparison; errors propagate. `#NULL!` is supported as a literal
  error value (no intersection operator is parsed).
- Canonical errors are the native Excel literals in `value.rs`: `#NULL!`,
  `#DIV/0!`, `#VALUE!`, `#REF!`, `#NAME?`, `#NUM!`, `#N/A` and the other
  supported native error literals. Circular dependencies are tracked as
  internal engine state (and listed by `RecalcReport::cycle_cells`) and cached
  as the native error `#VALUE!` when iteration is off. The non-native `#CYCLE!` literal is not an
  accepted error literal, is not parsed, is never cached and never appears in
  saved OOXML.

The core evaluator supports `SUM`, `PRODUCT`, `AVERAGE`, `MIN`, `MAX`, `COUNT`,
`COUNTA`, `AND`, `OR`, `NOT`, `ROUND`, `CONCAT`, `CONCATENATE`, `LEN`, `UPPER`, `LOWER`, `TRIM`,
`LEFT`, `RIGHT`, `MID`, `VALUE`, `TRUE`, `FALSE`, `IF`, `IFERROR`, `IFNA`,
`ISERROR`, `ISNA`, `ISBLANK`, `NOW`, `TODAY`, `RAND` and `RANDBETWEEN`. Numeric aggregation over
ranges and single-cell references ignores empty, text and boolean items; `COUNT` also ignores error
items inside references without propagating them, while `SUM`/`AVERAGE`
propagate errors stored in referenced cells. Direct scalar literals use the
coercion rules above (`COUNT` counts direct booleans and numeric text, and
direct errors propagate). `AVERAGE` over references with no numeric item
returns `#DIV/0!`. Unknown functions evaluate to `#NAME?`.

### Defined-name API

`Workbook::{defined_names, defined_name, set_defined_name,
remove_defined_name}` expose workbook-scoped defined names; C05 also supports
sheet-scoped names (`localSheetId`). `validate_defined_name` enforces Excel's
naming shape (1–255 characters; starts with a letter, `_` or `\`; remaining
letters/digits/`_`/`.`/`\`; not `TRUE`/`FALSE`; not an A1 cell reference;
XML-safe) and `set_defined_name` validates the formula length, XML safety and
sheet qualifiers before mutation. Import rejects duplicate names by parsed
scope and Unicode lowercase key, including equivalent numeric spellings of
`localSheetId`. A local name can shadow a workbook name. Updates retain
the original spelling and unrelated unqualified attributes in order.

The editor reserves storage prefixes such as `_xlfn.` and admits the
listed [built-in names](src/model.rs) under `_xlnm.`. Imported definitions
can include prefixed names. In call position the graph and evaluator
choose a supported worksheet function even if a competing imported name
is cyclic. In value position the name still resolves and can report a cycle.
See [import checks](tests/safety.rs) and [call precedence](tests/x10_lambda.rs).
Updating an existing name changes only its formula text;
adding/removing entries serializes a canonical `<definedNames>` fragment
(comments/processing instructions and namespaced attributes are refused rather
than dropped, and removing the last name removes the element). Failed name
edits leave the workbook unchanged.

### Relative copy shifting

`shift_formula_references(formula, row_offset, column_offset)` shifts relative
reference axes while preserving `$` anchors, sheet qualifiers, string/error
literals, function names and defined-name identifiers. If either endpoint of a
range or the referenced cell leaves the worksheet grid, the whole qualified
token becomes `#REF!`. Whole-row ranges shift only on the row axis and
whole-column ranges only on the column axis, honoring each endpoint's anchor.
A zero offset returns the validated formula unchanged. Spill references
(`A1#`), R1C1-shaped identifiers and ranges whose endpoints name different
sheets return `Error::Unsupported`.

`Workbook::copy_cells` snapshots the source rectangle before writing, copies
literal values, cell styles and formulas (with formula caches cleared and
relative references shifted by the destination offset), clears destination
cells corresponding to blank source cells, and validates reversed source
ranges, grid overflow and the formula length limit atomically. It copies cells
only; merges, column definitions, rows' layout attributes and other objects
are not duplicated into the destination. Copies mark destination cells dirty
for incremental recalculation; sheet copy remains governed by its existing
qualifier-rewrite contract. Snapshot and destination-clearing walks visit only
explicit `BTreeMap` cells, so a large empty rectangle never allocates a dense
`rows * columns` buffer.

### Dependency graph and incremental recalculation

Every formula cell is a graph node whose dependencies are extracted from its
parsed AST: single cells, cell ranges, whole-row/whole-column ranges,
cross-sheet references and defined names expanded transitively in the caller
sheet context. Each defined name's resolved regions and referenced names are
reused within a caller sheet when expansion completes without a caller-stack
cycle or a caller-specific region such as `[@Col]`. Implicit intersection
(`@`) and `ROW()` can reuse the same regions while their values depend on the
caller's position. Moving the caller invalidates those values even through
nested names. Self-contained cycles retain a cycle flag. Depth-truncated
expansions are never cached. Expansion work is
bounded by a hard budget that is shared across the entire graph build with
range-edge materialization; formula text is parsed and dependency-collected one
formula at a time under that collector, charging each formula's character
length, AST nodes and literal/identifier metadata before retaining its AST, so
a large collection of wide formulas fails closed with `Error::LimitExceeded`
without parsing all formulas first. Every formula-index entry inspected and
every inserted dependency edge is charged, and hard edge-count and cumulative
reverse-index caps fail closed with `Error::LimitExceeded` before overlapping
whole-column/whole-row ranges or many range references can allocate unbounded
memory or reach sorting. Case-folded defined-name identifiers are interned to
compact IDs under a dedicated byte ceiling, and per-node name sets are folded
directly into the reverse index instead of being retained on graph nodes. The
formula index is maintained in both row and column order and each range walks
the dimension with the smaller coordinate span, so off-column whole-column/
whole-row ranges do not scan unrelated formula rows. Shared DAG-style defined
names expand linearly instead of exponentially during graph build and
grid-edit seed collection. Reverse maps track single-cell dependencies, range
containment and case-folded name use; incremental dirty-selection range scans
are comparison-budgeted and fall back to a full recalculation when the budget
is exceeded.
Mutations add dirty seeds: `set_cell_value`,
`set_formula`, `clear_cell`, changed/removed defined names, destination cells
of `copy_cells`, copied formula cells of `copy_sheet`, and translated formula
cells plus changed defined names on grid edits. Grid edits additionally seed
every formula node and defined name whose resolved references intersect the
inserted/deleted row or column band, so whole-column/whole-row references such
as `SUM(A:A)` or `SUM(1:1)` are recalculated even when their formula text is
unchanged. Pending dirty seeds are moved or dropped with row/column edits,
shifted on worksheet insert and remapped on worksheet move; if a pending seed
cannot fit after a grid edit the engine falls back to a full recalculation.

`recalculate_incremental` propagates seeds forward through formula dependents
and evaluates only the dirty closure in Kahn topological order; clean formula
cells keep their previously computed results. Evaluation reads formula-cell
values only from the run overlay: dirty results are inserted as they are
computed and, only for a workbook with `has_calculated` set, clean non-dirty
formula caches from the prior valid calculation are pre-seeded explicitly.
`read_cell_value` never falls back to `Cell.cached`, so a missing overlay entry
fails closed as `#VALUE!` instead of reading an imported `<v>`. A workbook that
has not yet been calculated (including every workbook opened from XLSX) treats
every formula as dirty on the first run, so stale file caches can never satisfy
a dependency. `recalculate` always marks every formula cell dirty. With iteration off, nodes that
cannot be ordered (self-reference, multi-cell cycle, cross-sheet cycle,
defined-name cycle) and their affected downstream nodes deterministically
receive the native error `#VALUE!`; `RecalcReport::cycle_cells` lists them in
workbook order as the internal cycle report.
Cycle closure (cycle members and their downstream dependents) is computed from
the full dependency graph in both modes, so incremental recalculation after an
edit that reaches a formula downstream of a clean cycle member produces the
same cycle-error state as full recalculation and save/reopen. Breaking a cycle
seeds the changed cell/name and the same topological run recomputes the
recovered chain. Each recalculation overwrites `Cell.cached` with the real
result. See [cache serialization](#formula-caches-and-recalculation-handoff).
Evaluation gives each cell a bounded budget and tracks the overall run
budget. Per-cell or overall budget exhaustion and combined
formula/defined-name depth truncation
return `Error::LimitExceeded` without mutating caches, dirty seeds or flags.
Formula and defined-name depth truncation is checked for every graph node
before any node is evaluated or assigned cycle-blocked `#VALUE!`, so a
self-referencing formula that also expands an over-depth name still fails
closed atomically, and a heavy cell cannot leave permanent clean `#VALUE!`
caches that downstream `IFERROR` formulas could mask.

## Values, dates and formats

The default date base is Excel 1900. Serial 1 = 1900-01-01, 59 = 1900-02-28, 60 is
the non-calendar 1900-02-29 and 61 = 1900-03-01; `ExcelDate::to_ymd` returns
`None` for serial 60 and out-of-range values. `from_ymd` accepts 1900..=9999
real dates. `from_ymd_hms` adds a time fraction. In either epoch,
`to_ymd_hms` rounds to the nearest second and carries midnight into the next
day. It returns `None` if either day lacks a valid Gregorian date.
Time-only formats such as `hh:mm` stay numeric. Format classification
ignores quoted/escaped literals and colour/condition/locale brackets; see
`format.rs`. The reader preserves `workbookPr@date1904` and raw serials.
Use `Workbook::serial_day` for a workbook-aware date. `set_date_1904` changes
interpretation without converting the numbers. C08 calendar formatting and
text-date validation have no 1904 parity claim.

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

## Calculation modes (C03, #1075)

`src/calc_mode.rs` owns the policy and limits. `Workbook::set_calc_mode`
selects a mode that also survives save and reopen. Switching to `Automatic`
or `AutomaticExceptTables` recalculates and refreshes `INFO("recalc")`
immediately before publishing the change. Switching to `Manual` marks
`INFO("recalc")` and its dependents stale without triggering recalculation
or consuming volatile draws.

- `Automatic` (`auto`) and `AutomaticExceptTables` (`autoNoTable`) calculate
  immediately on selection and on subsequent cell, formula, name, table,
  format, date system, visibility and grid edits. Sheet insertion and movement
  refresh position and count formulas. Hiding rows refreshes visibility-aware
  totals and current chart projections. The exception applies to Excel
  what-if data tables, which the reader still refuses. Ordinary C05 structured
  references recalculate in both.
  An unsuccessful mode switch or automatic calculation leaves the previous
  workbook, diagnostics and random stream intact.
- `Manual` (`manual`) leaves the previous formula and spill display values
  visible. Pair `effective_value` with `is_stale(sheet, address)` or obtain
  `dirty_cells()` once for a whole view. The graph expands pending edits
  through names, ranges, cross-sheet references, known spill followers and
  their consumers. A formula can be stale without a prior display value.
  Manual saves retain [compatible display caches](#formula-caches-and-recalculation-handoff)
  and request recalculation on edits, including changes to sheet order,
  sheet count or referenced formats.
  Row and column insertions move intact spill displays with their anchors.
  Discard displays split by the insertion or pushed past the grid edge.
  Followers can remain visible and stale after an anchor is replaced.
  Validation and conditional formatting use fresh results even after the
  last formula is removed. When saving stale extents, only explicit arrays
  keep `t="array"` with an anchor-only `ref`. A formula entered over a
  follower can keep its display through reopen and block the spill on
  recalculation. On reopen every imported formula cache is unverified.
- New workbooks and packages without explicit `calcMode` keep C02 batch
  editing. `calc_mode()` reports the OOXML default `Automatic`, while
  `calculates_on_edit()` is false until an automatic mode is selected.
  Batch saves omit dirty caches. In every mode `calculate_now()` runs
  incremental calculation and `recalculate()` runs full calculation.
  `evaluate_cell` remains a separate fresh evaluation on a clone.

### Circular components

`set_iteration_settings` takes `IterationSettings`. Defaults are off, 100
sweeps and a maximum change of 0.001. The API and XML reader reject counts
outside 1..=10,000 and non-finite or negative tolerances. With iteration
enabled, iterative DFS splits the residual graph after Kahn ordering into
strongly connected components. [Gauss–Seidel iteration](src/calc_mode.rs)
visits members in workbook order. Each reads the new values of earlier
members and the previous values of later members. Only finite numeric
values from the calculation overlay can seed a cycle. Other seeds start
at zero, including on first calculation after import. Downstream cells
run once against the final values. Per run, each component is limited
to 1,024 members and all sweeps together to 1,000,000 cell evaluations.
The existing per-cell, 64,000,000-unit total evaluation and spill budgets
also apply. Limit errors publish no partial calculation.

`last_recalc_report()` includes automatic runs. In iterative mode
`RecalcReport::cycle_cells` lists evaluated cycle members and
`iterations` records each component's coordinates, `iterations_run`,
`max_delta_observed` (the last sweep's largest absolute change),
`converged` and `failure`. Equality with the tolerance succeeds. A larger
change on the final sweep retains the last iterate with `IterationLimit`.
Errors, nonnumeric results, recursive names and array cycles cannot establish
numeric convergence and report `NonNumericResult`. Reports are in-memory
snapshots. XLSX preserves the settings and display caches. Unknown `calcPr`
attributes including qualified attributes survive, with a 65,536-byte XML
limit on read and write. The reader also enforces the package part limits.

### Volatile inputs and date bases

`set_volatile_context(VolatileContext::fixed(now, seed))` accepts an
`ExcelDate` and a u64 seed for replay. Supply them again after reopening.
The default clock samples UTC once per volatile run. X05 supplies the
random stream. Each successful volatile run advances an explicit seed once.
SplitMix64 streams depend on the cell location and generation. Retries and
sweeps reuse the same sample. Incremental calculations refresh volatile
calls, including those inside names, and their dependents even with no edits.
Manual edits and display reads consume no draws. `RAND()` returns [0, 1).
`RANDBETWEEN` samples the inclusive integral interval from ceil(bottom) through
floor(top). Empty intervals and endpoints outside ±2⁵³ return `#NUM!`.

`NOW()` returns a serial including time and `TODAY()` its floor.
`Workbook::with_date1904()` starts a workbook with 1904-01-01 at serial zero.
The reader honors `workbookPr date1904`. Date literals and the clock use the
same workbook base. `ExcelDate::from_workbook_serial` accepts either base.
For 2024-06-15 at noon the serials are 45458.5 and 43996.5 respectively.
Native Excel LTSC 2024 comparison of iteration, refresh and rounding is pending.

## Formula caches and recalculation handoff

`Cell.value` is a literal (or `Empty` on a formula cell). `Cell.cached` carries
the file's cached formula result until the engine calculates the cell, and the
engine's computed result afterwards. A `<v>` cache read from XLSX is never
treated as authoritative: `evaluate_cell` and both recalculation modes ignore
it as an input, and `recalculate`/`recalculate_incremental` overwrite it with
the true result. Only a workbook's first calculation is always full (its
`has_calculated` state starts false on open), so stale file caches cannot
satisfy dependencies during incremental work either.

- The [XLSX writer](src/xlsx/write.rs) keeps the formula and omits the
  standard scalar cache for errors beyond `#NULL!`, `#DIV/0!`, `#VALUE!`,
  `#REF!`, `#NAME?`, `#NUM!` and `#N/A`. Extended errors such as `#SPILL!`,
  `#GETTING_DATA` and `#BLOCKED!` request `fullCalcOnLoad="1"` even on
  clean saves. Before the first calculation, a manual import retaining
  caches writes these displays as `t="str"` and still requests recalculation.
  Recalculate after reopen to recover typed results.
- X28 and X31 replace impossible success caches on directly blocked external
  calls during import. Other clean saves preserve compatible caches and `calcPr`.
- Active-sheet changes preserve caches. Formatting marks the styled cell
  dirty. Sheet layout changes invalidate `SHEET`, `SHEETS`, `INFO` and
  affected `INDIRECT` calls, including consumers in defined names. Before
  recalculation, `write_hints` detects
  potential `CELL` calls after formatting and sheet metadata calls after
  layout changes. In batch mode it omits caches and requests recalculation.
  C03 manual edits retain stale display values as described above.
- In batch mode, `set_cell_value`, `set_formula`, `clear_cell` or a formula rewrite causes every
  cached result to be omitted on save and `fullCalcOnLoad="1"` is set/added in
  `calcPr`; other `calcPr` attributes are kept. A sheet copy clears the caches
  only of rewritten formulas and sets `fullCalcOnLoad` when any changed.
- In batch mode a successful `insert_rows`/`delete_rows`/`insert_columns`/`delete_columns`
  edit drops every cached result on save and sets/keeps `fullCalcOnLoad="1"`;
  rewritten formula cells also lose their in-memory `cached` value.
- A clean save preserves a source `fullCalcOnLoad` request (and other `calcPr`
  attributes) instead of silently dropping it, so a reopen followed by save
  cannot lose a pending recalculation while caches are absent. It still keeps
  compatible caches when no value/formula/grid edit happened.
- `recalculate` / `recalculate_incremental` compute results in memory, replace
  `Cell.cached` for the evaluated cells, and clear the pending cache-drop flag
  so a subsequent save writes compatible caches (with `fullCalcOnLoad`
  preserved if a prior edit had requested it). A batch edit followed by save
  without a recalculation still omits formula caches and requests
  recalculation, matching C01.
- Deliberately stale or wrong XLSX `<v>` values must never override a
  recalculation result. Tests poison caches in independent fixtures and in
  saved packages, verify `evaluate_cell` ignores them, and compare incremental,
  full and save-reopen recalculation cell by cell (formula text, value/type,
  cached result and error).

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
`calcChain`, unsupported drawings, macro content types, unknown relationships/parts, hidden
or protected sheets, 3D/external/shared formulas, rich text,
`sheetProtection` and unsupported extensions) return `Unsupported`; tests assert the input bytes and any
existing destination are unchanged and no temp file remains. ZIP entries are
never extracted. Failure-path tests cover a CRC flip in stored data, truncated
ZIP, malformed XML, missing parts, unknown parts/relationships, macro content
type, shared formula, 3D/external formulas, rich text, hidden/protected sheets,
invalid date flags, `calcChain`, extension lists, resource limits and existing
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
formula scanner/rewriter/translator/copy shift, expression parser/evaluator and
coercion, defined-name parsing/validation, dependency graph dirty transforms,
grid range arithmetic, merge/column-group fragment rewriting, styles, XML
helpers), integration tests (`tests/roundtrip.rs`, `tests/grid_edits.rs`,
`tests/formula_recalc.rs`, `tests/c03_calc_modes.rs`, `tests/safety.rs`,
C04–C09, C11–C16, X01–X29, X31 and I01–I02 suites under `tests/`) and deterministic `proptest`
properties in `src/proptest_test.rs` (256 cases, fixed seed,
`failure_persistence: None`; `check-proptest-admission.sh` requires this
crate). The feature sections below describe additional integration suites.
`tests/card_interactions.rs` covers chart and note drawings on the same sheet,
manual and automatic what-if trials, X02 goal seeking, X10 dependencies,
receipt consistency, model admission and exchange refusals.
See [What-if analysis](#what-if-analysis-c13-1079) for the C13 integration suite.
C03 tests use synthetic fixed inputs and exact binary fractions for
the convergence boundary. They compare incremental, full and reopened runs,
including a poisoned cache, budget failures and qualified XML attributes.
The calculation mode unit tests cover format-dependent formulas, manual
staleness and calendar recalculation when the workbook epoch changes.
Round-trip tests assert
values/types, formats, active sheet, formula caches and full snapshots across
save/reopen, and inspect raw parts for layout, defined names and recalculation
flags. `grid_edits` uses the independent `grid_edit_workbook.xlsx` fixture to
assert row/column insert/delete translation for single references, ranges,
anchors, whole-row/column ranges, cross-sheet and quoted qualifiers, literals,
functions, defined names, merges, column groups and row attributes, plus
refusal/atomicity/overflow/no-clobber cases. `formula_recalc` covers operator
precedence, absolute/relative/mixed/cross-sheet/named references, strict
coercion and error propagation, single-cell aggregate reference semantics
versus direct literals, deliberately stale/poisoned `<v>` caches, imported
formula caches never used as evaluator inputs,
incremental vs full vs save-reopen cell-by-cell comparison (formula text,
value/type, cached result and error), cross-sheet row insertion and
row/column deletion with `#REF!`, whole-row/whole-column deletion cache
invalidation, copy-paste offsets, defined-name updates, deterministic
single/cross-sheet/named cycles and incremental/full parity for downstream
cycle dependents, deep non-cyclic defined-name chains bounded by expansion
depth, fail-closed budget/depth truncation for work, materialized elements,
name-cache bytes and combined formula/name depth, and malformed-arity cycle
propagation, plus atomic depth truncation of cycle-blocked formulas. Safety
tests assert refusal and unchanged
originals, overlapping whole-column dependency-graph edge/budget limits,
off-column wide-range graph builds, atomic rollback of grid edits after graph
budget exhaustion, large collections of wide formulas failing closed during
incremental graph parsing, bounded defined-name alias chains over text-heavy
ranges, long undefined-identifier name graphs with reverse-index/dirty-scan
fallback bounds, and capped range-expansion reverse indexes. The independent `openpyxl`
read of saved output is a
workstream evidence step, not a checked-in test; it does not establish native
Excel reopen.

Run from the repository root (WSL bash):

```bash
bash scripts/guards/check-proptest-admission.sh
bash scripts/guards/check-rust-unwrap-ratchet.sh
bash scripts/guards/check-agent-docs.sh
```

## Dynamic array spill and `#SPILL!` recovery (C04, #1076)

`src/spill.rs` adds workbook-level dynamic array spill behavior on top of C02
(individual Excel functions remain owned by the X series):

- **Values and operators:** 2D array literals (`{1,2;3,4}`, empty `{}`),
  range expressions (`=A1:B3`), element-wise unary (`-`, `+`, `%`) and binary
  arithmetic/concat/comparison operators with `(1,1)`/`(1,C)`/`(R,1)`
  broadcasting (`#N/A` on mismatched extents), explicit implicit intersection
  (`@` prefix: row-match for single column, column-match for single row,
  top-left for constant literals, `#VALUE!` for 2D ranges or out-of-range
  callers), and spill-range references (`A1#`, `$A$1#`, `Sheet1!A1#`,
  `'My Sheet'!A1#`). Empty inputs inside a spilled range evaluate to `0`;
  empty arrays (`{}`) evaluate to `#CALC!` without inventing stale values.
  Dense spill materialization is capped at `MAX_SPILL_CELLS` (65,536).
- **SpillRange and ghost separation:** live spilled ghost cell values live in
  `CalcState::spill` rather than as authored `Sheet::rows` entries, keeping
  user values/formulas distinct from ghosts and ensuring XLSX saves never emit
  ghosts as fake literal cells that could block their own anchor on reopen.
  Read views on `Workbook` are `spill_range`, `spill_ranges`,
  `spill_anchor_of`, `is_spilled_cell`, `spill_diagnostic`, `spilled_value`,
  `effective_value` and `is_array_formula`; `set_array_formula` marks explicit
  `t="array"` metadata.
- **Obstructions (`#SPILL!`):** before populating a multi-cell target, the
  recalculator checks `Boundary` (overflow past `MAX_ROW`/`MAX_COLUMN`, caught
  without materializing full columns), `Merged` (overlap with `<mergeCells>`),
  `Occupied` (non-empty literal value or formula; formatted blank cells do not
  block), and `Overlap` (collision with another live spill range). On any
  obstruction the anchor evaluates to `#SPILL!`, `spill_diagnostic` records
  the `SpillBlockerKind`, target shape, concrete blocker coordinates and
  message, and no blocking or target cell is overwritten.
- Merge ranges use the worksheet's namespace bindings during edits, spill
  checks, recalculation and comparison. Repeated scans charge those bindings
  to the byte budget. Invalid or unreadable ranges abort recalculation
  before cache publication.
- **Recovery and propagation:** clearing blockers, modifying source ranges,
  shrinking/expanding spills, clearing/overwriting live ghost cells, or
  removing an overlapping spill anchor automatically clears stale ghosts and
  propagates recalculation to downstream `A1#` dependents (including
  cross-sheet `Sheet1!A1#`), direct ghost-cell consumers and recovered
  blocked anchors.
- **OOXML round-trip profile:** anchors with live spills write
  `<f t="array" ref="A1:B2">`, blocked anchors write `<f t="array" ref="A1">`,
  and explicit `array_anchors` preserve `t="array"` metadata. Cached `<v>`
  values remain untrusted file caches (`has_calculated` starts `false` on
  open); when opening a package whose `<f t="array" ref="A1:B2">` contains
  formula-less follower cells inside `ref`, those follower literals are
  cleared as cached outputs rather than treated as user-authored blockers
  (cells carrying their own `<f>` formula or lying outside any imported `ref`
  remain blockers). Reopening and recalculating reproduces identical live spill
  ranges, ghost values, `#SPILL!` diagnostics and `A1#` dependents. Non-spilling
  cells referenced with `#` return `#REF!` (only genuinely blocked spill
  anchors propagate `#SPILL!`). External/3D/structured dynamic array formulas,
  overlapping imported `t="array" ref="..."` ranges, `shared`/`dataTable`
  formulas, range spill syntax (`A1:B2#`, `A:A#`, `1:1#`), `ref` on non-array
  formulas and non-anchor `ref` ranges return `Error::Unsupported`.

## Structured tables, scoped names, validation, conditional formatting & undo (C05, #1077)

C05 adds pure workbook-level table, scope, validation, formatting-priority and
undo capabilities with zero new runtime dependencies or binary/DB/UI wiring:

- **Structured tables (`src/table.rs`):** `TableDef`, `TableColumn`,
  `TotalsRowFunction` (`none`, `sum`, `average`, `count`, `countNums`, `min`,
  `max`, `custom`), `StructuredRef`/`StructuredRefSpecifier`, and canonical
  OOXML round-trip for `xl/tables/tableN.xml` (plus worksheet `<tableParts>`,
  `xl/worksheets/_rels/sheetN.xml.rels`, and `[Content_Types].xml` overrides),
  preserving `<autoFilter>` children and `<tableStyleInfo>`. Preserve
  inherited and filter-local namespaces when translating `colId`.
  The 64 KiB filter child limit includes copied declarations and rewritten
  IDs. `SUBTOTAL` interprets supported rules in the spreadsheet namespace.
  Generating `r:id` with a conflicting `xmlns:r` fails the save.
  Supports `Table1[Col]`, `Table1[[#Headers],[Col]]`, `Table1[[#Data],[Col]]`,
  `Table1[[#Totals],[Col]]`, `Table1[[#All],[Col1]:[Col2]]`, `Table1[#All]`,
  `Table1[#Headers]`, `Table1[#Data]`, `Table1[#Totals]`, and unqualified
  `[@Col]`, including dependency tracking (without cross-row memoization of
  caller-cell-dependent expansions) and dynamic incremental recalculation.
  Built-in totals emit `SUBTOTAL(101..109, ...)` so hidden/filtered rows are
  excluded during evaluation. `append_table_row` refuses to absorb occupied
  cells beneath a table without a totals row and validates empty/omitted cells
  against `allow_blank = false` `Stop` rules, staging the full candidate row
  (including `calculated_column_formula` cells) before evaluating cross-column
  `CustomFormula` rules. `insert_rows` expands affected tables and filters,
  moves totals and fills new body cells from the translated first-row
  templates. Existing overrides move with their rows. Explicit append
  values override templates in that table while adjacent expanding tables
  still fill. Check combined cell and XML limits before materializing rows.
  Failed formula shifts or totals changes leave the workbook and undo
  history intact. Deleting data rows shrinks the table. Deleting just the
  header fails with `Error::Conflict`. Removing the whole table leaves
  references returning `#REF!`. External workbook references (`[Book.xlsx]Sheet1!A1`), R1C1-style
  `R[1]C[1]`, malformed/overlapping/duplicate tables, and external table
  relationships are rejected (`Error::Unsupported` / `Error::Invalid`).
- **Scoped defined names (`src/names.rs`):** supports worksheet-scoped
  (`localSheetId: Some(usize)`) alongside workbook-scoped (`None`) names
  without collision (`ScopedDefinedName`, `all_defined_names`,
  `sheet_defined_names`, `defined_name_in_scope`, `resolve_defined_name`,
  `set_scoped_defined_name`, `remove_scoped_defined_name`). Lookup precedence
  is caller worksheet local scope first, then workbook scope. `insert_sheet`,
  `copy_sheet` (which clones source sheet DV/CF rules and local names),
  `move_sheet`, `delete_sheet` (which refuses deletion when referenced by
  remaining formulas/names so `to_bytes()` stays valid), grid edits,
  `copy_cells`, and XLSX save/reopen preserve and update `localSheetId`
  accurately. Out-of-range or non-integer `localSheetId` values give
  `Error::Invalid`.
  `DefinedNameRegistry::rename_sheet` preserves authored qualifiers when
  the name is unchanged. A case-only rename rewrites them in both scopes.
- **Data validation (`src/validation.rs`):** `Whole`, `Decimal`, `List`
  (inline comma-separated or cell/range/name/table source), `Date`,
  `TextLength`, `CustomFormula`, and `None` rules with `Stop`, `Warning`, and
  `Information` styles (`add_data_validation`, `validate_cell_input`,
  `set_cell_value_validated`). `Stop` rejects invalid writes without mutating
  the cell; `Warning`/`Information` write and return structured diagnostics.
  Rules round-trip via `<dataValidations>` (`allowBlank` defaults to `false`
  per ECMA-376 §18.3.1.32, invalid booleans fail closed, `showErrorMessage`
  round-trips), shift relative refs per candidate cell, and translate both
  `sqref` and rule formulas on grid edits. Only a complete quoted literal
  stays fixed as an inline list. Split its choices on commas and decode
  doubled quotes. A formula yielding one string with commas supplies one
  choice. Dialog text must be XML-safe even when alerts are hidden.
  Uncalculated `<v>` caches never drive rule evaluation.
- **Conditional formatting (`src/conditional_format.rs`, `src/styles.rs`):**
  `CellIs`, `Expression`, `ContainsText`, `NotContainsText`, `BeginsWith`, and
  `EndsWith` rules evaluated in ascending `(priority, id)` order with
  `stop_if_true` halt and highest-priority-wins facet merging
  (`evaluate_conditional_formatting`). Rules round-trip via
  `<conditionalFormatting>` with bounded per-sheet rule and `sqref` limits,
  minimal `<dxfs>` differential styling (`bold`, `italic`, `font_color`,
  `fill_color`, `number_format`), relative ref shifting per candidate cell, and
  formula/`sqref` translation on grid edits. Both validation and formatting
  reject the whole edit if a rule cannot translate or exceeds the formula
  limit. Reuse an imported `dxfId` only while the modeled style matches.
  Changing the style registers a matching format. Clearing it removes the ID.
- **Atomic Undo/Redo (`src/undo.rs`):** bounded snapshot history
  (`MAX_UNDO_DEPTH = 64`) exposed via `save_undo_point`,
  `with_undo_transaction` (automatic rollback of both workbook state and undo
  history on `Err`), `undo`, `redo`, `can_undo`, `can_redo`, `undo_depth`,
  `redo_depth`, and `clear_undo_history`. Snapshots revert/reapply cells,
  styles, tables, validations, conditional formats, scoped names, and
  calculation state atomically.

**Unverified native Excel LTSC 2024 items for C05:**

- Native Excel LTSC 2024 reopen and visual styling of generated
  `xl/tables/tableN.xml`, `<autoFilter>`, `<dataValidations>`,
  `<conditionalFormatting>` (differential `<dxfs>` styling beyond in-memory
  `CfStyle` facets), and `localSheetId` defined names.
- Excel's `SUBTOTAL(109, ...)` vs direct `SUM(Table[Col])` totals semantics
  when auto-filter rows are hidden by a user in Excel UI.
- Real Excel table auto-expansion on direct cell typing directly below a table
  without a totals row (this engine expands deterministically on
  `insert_rows` / `append_table_row` only so standalone summary formulas below
  a table never accidentally self-reference).

## Internal pivots (C06, #1133)

Use `pivot::PivotDefinition::new(name, source, sheet, anchor)` with an internal
`PivotSource::Range` (inclusive with a text header) or `Table` (C05 body,
excluding headers and totals). Set `rows`, `columns`, `pages` and ordered
`values` using exact field names. Call `Workbook::add_pivot`, then
`refresh_pivot(name)`. Use `pivot(name)`, `pivot_tables()`, `update_pivot`
and `remove_pivot` to inspect and change reports. Sheet names follow workbook
lookup. Structural edits translate range endpoints and report anchors.
Deleting the report sheet removes its reports. A missing source or changed
header fails refresh. For an intentional schema replacement, rebind to a
new source or recreate the report.

- `src/pivot/mod.rs` owns refresh. Editing cells, formulas, names, tables,
  sheets or the date system conservatively invalidates reports. Explicit
  `refresh_pivot` runs full C02 recalculation, including spill cells, then builds the cache,
  results and display from live rows. Only a complete success advances
  `version()`, publishes `current()` and clears `stale()` and `last_error()`.
  Failure returns a typed crate error and retains the last successful
  definition, records, totals and revision through `previous()`. The
  length-framed FNV-1a fingerprint identifies source location, schema, date
  system, body formula text and typed values for diagnostics. Never use it
  to admit cached data. Undo and redo restore the report with its workbook.
- `aggregate.rs` builds a sparse ordered grid keyed by row and column paths.
  Short prefixes select subtotals and empty paths select grand totals.
  Every intersection aggregates source records in order with compensated
  summation. Count includes all non-empty values, including empty strings.
  CountNums includes numbers and serial dates. Sum, average, min and max
  skip boolean and text inputs, propagate the first error, and return
  `#NUM!` for arithmetic overflow. Empty average gives `#DIV/0!`. Other
  empty numeric aggregates give zero. Records preserve original types.
- Typed items distinguish errors, numbers, dates, booleans and text. Empty
  strings and missing values share a filterable blank bucket. Worksheet
  reports and [standalone aggregation](src/pivot_aggregator.rs) group text
  case-insensitively, keeping each field's first source spelling even if
  that row is filtered out. Signed zeros share a key. Year, quarter,
  month, day and hour include the year. Numeric groups use half-open bins.
  Filters and slicer selections intersect. `items` lists each placed field's
  domain and `available` applies the other fields' selections. Selections
  survive item deletion and reinsertion.
- `calculate.rs` validates the whole reference graph, including unused
  calculations. Arithmetic supports exact bare identifiers, constants,
  parentheses, unary signs, percent, addition, subtraction, multiplication
  and division. Calculated fields use grouped sums. Calculated items use
  text members of one ungrouped row or column field, require sum measures,
  and contribute to totals. Missing, ambiguous or cyclic references fail.
- `display.rs` isolates the imported location as `imported_display()` for a
  labelled stale preview. Display cells are outside the formula graph.
  Inspect `current().display` for the fresh projection. Saving requires every
  report to be current and writes display cells on a staged copy. Overlap
  with live inputs, other reports, table bodies or spill ranges fails closed.
- `package.rs` and `package/{encode,decode}.rs` link worksheet reports,
  workbook caches, cache records, relationships and content type overrides.
  Each report owns one internal cache. Native discrete groups and hidden
  items carry the current selection. A Setjoin extension records bucket rules,
  filters, slicer selections, revision and fingerprint. It does not create
  graphical Excel slicer controls. Unknown root children and extension payloads
  are retained. Unsupported nested constructs, external or shared caches and
  invalid links are refused. Reopening requires refresh. C07 calculation
  refreshes linked reports automatically.
- Limits include 32 reports, 100,000 records, 128 fields including derived
  ones, 32,768 items per field, 8,192 buckets, 16 axis fields, 32 measures,
  500,000 source cells and display positions per report, 2,000,000 retained
  source and display cells per workbook, 16 MiB per pivot XML part, 64 MiB
  combined on save, and 32 levels and 512 bytes per calculated expression.

Run `cargo test --locked --offline -p setjoin-spreadsheet --test c06_pivots`
from `server/` for the synthetic departmental ledger, edit and reopen cases,
forged caches, errors and limits. Native Excel LTSC 2024 comparison of the
same operations remains pending in an authorized isolated environment.

## Editable charts (C07, #1162)

Use `charts::ChartDefinition::new(name, sheet, anchor, source)` and
`Workbook::add_chart`. Inspect `charts()`, `chart(name).definition()` and
`Chart::current()`. Edit a cloned definition with `update_chart` or remove
the drawing with `remove_chart`. Names are unique across the workbook under
the worksheet lookup rules. The library builds series and drawing parts.
Rendering and native Excel LTSC 2024 comparison remain pending.

- `ChartSource::Ranges` holds ordered `ChartSeries` with a literal or
  single-cell title and equal-length category and value vectors. Use
  `ChartRange::parse` with sheet-qualified A1 references. Saving normalizes
  them to absolute addresses. Grid edits translate endpoints and anchors,
  refusing deleted or misaligned references atomically. Deleting a sheet
  removes its charts and refuses broken links from surviving charts.
- Category and date axes use line charts. A value X axis uses an XY scatter
  chart with lines and markers. The Y axis is numeric. Dates retain fractional
  serials and use `serial_day` for ISO day captions. Numeric and date pivot
  axis items also keep their types in the worksheet display. Choose a legend
  position or hide it. Data labels combine series, category and value in
  that order. Captions use deterministic text and numeric formatting.
- True blanks produce `Gap`, `Zero` or `Connect` (span between adjacent
  markers). Errors remain distinct. Text values including formula empty
  strings and booleans plot as zero. `plot_visible_only` defaults to true.
  It skips a pair if either source row is hidden and retains source indices.
  `set_row_hidden` and imported row visibility also drive SUBTOTAL 10x.
  C05 preserves filter criteria. C07 reads the materialized hidden flags,
  which do not distinguish filter results from manual hiding.
- `ChartSource::Pivot(name)` reads C06 after filters and slicers. Each leaf
  column path and measure produces a series. Prefix the displayed measure
  caption with the column path when present. The default caption combines
  the aggregate with the field caption or source name. Leaf row paths supply
  categories.
  Reference unions skip subtotal rows. An unplaced axis contributes its
  aggregate. An empty selection can yield zero series while keeping the pivot
  link. Published sources and series formulas use the report worksheet's
  exact name, including case, across reopen. Date axes require a single
  numeric or date row field. XY PivotCharts are refused. Remove or rebind
  dependent charts before removing a report.
- With charts present, `recalculate`, `recalculate_incremental` and
  `refresh_pivot` stage one formula pass, rebuild linked pivots and publish
  their snapshots and every chart at one revision. Failure withholds current
  charts and linked reports and preserves the previous successful pivot
  revision. Undo and redo restore the complete state. Unlinked reports
  retain C06's explicit refresh requirement.
- `recalculate_with_limits` withholds chart snapshots after publishing new
  formula results. Run `recalculate_incremental` before saving a charted
  workbook to rebuild its projections.
- Save requires current snapshots. The supported package has one chart-only
  drawing per host sheet with fixed-size `oneCellAnchor` frames, internal
  relationships and `xl/charts/chartN.xml` with live formulas. PivotCharts
  include `c:pivotSource`. On reopen the reader validates the canonical C07
  shape, discards chart caches and requires calculation before serving points.
  Other layouts, external sources and unsupported drawing content fail closed.
- Limits are 32 charts, 64 series and 32,768 source positions per chart,
  131,072 positions per workbook, 1,024 bytes per label, 2 MiB of category
  and label text per chart, 8 KiB per generated reference, 8 MiB per XML
  part and 32 MiB across chart and drawing parts.

Run `cargo test --locked --offline -p setjoin-spreadsheet --test charts_c07`
from `server/` for the synthetic ledger, visibility, spill, rollback, cache
tampering, reference translation, resource limits and editable reopen checks.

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
  hidden-row/hidden-column omission from preserved XLSX layout. Column
  parsing honors worksheet namespace declarations and rejects invalid
  visibility flags or invalid hidden spans. Result view prints fresh
  calculated values and includes spill followers in used bounds, printed
  text and the computed source digest. Show Formulas and stale or unverified
  results display the formula source and omit followers. Refresh stale
  pivots before printing. A report's measure format takes precedence over
  the sheet cell's number format. The writer
  emits deterministic `%PDF-1.4` bytes with an exact xref table and standard
  Helvetica family fonts (embedded ASCII/WinAnsi width metrics). Text that
  overflows or is clipped by a page edge is still emitted in full and reported
  in structured `OverflowDiagnostic` entries; cells are never silently dropped.
  `PdfExport::save_new` publishes no-clobber like `Workbook::save_new` and
  fails closed: an existing target (including a dangling symlink) is a
  `Conflict`, and if the filesystem cannot hard-link the same-directory temp
  file the call returns `Io` instead of falling back to an overwriting rename.
  Print-area admission and fit-to-pages checks count whole rows and columns
  after margins, then subtract repeated titles once per page. Allow for
  roundoff at exact fits. Fit-to-pages chooses the largest scale satisfying
  the page bound and manual breaks, returning `Layout` if even
  `MIN_EFFECTIVE_SCALE` cannot fit. The feasibility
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
  formulas, caches and resolved cell formats, including the selected sheet's
  projected pivot values and spill followers, and returns it with empty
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
- General Excel number-format parity, merged-cell layout and individual
  column widths and row heights. All cells use `PrintSettings::column_width`
  and `row_height`. Merges are ignored.
- GBK/GB18030 CSV decoding and locale-specific date parsing/formatting
  (import accepts UTF-8/UTF-16 BOM with ISO `YYYY-MM-DD` dates and explicit
  column types).
- Workbook-embedded print configuration: `_xlnm.Print_Area`, print titles
  (`_xlnm.Print_Titles`), worksheet `pageSetup`/`pageMargins` and header/footer
  XML are not read; only the explicit `PrintSettings` fields above apply.

Regression tests live in `tests/print_pdf_c08.rs` (CSV quoting/BOM/
formula safety/typing/bounds, print-area clipping, hidden row/column omission,
repeat headers, scaling/fit-to-width, exact fit-to-width/fit-to-height
capacity with repeats/manual breaks, page breaks, numbering, overflow
diagnostics, CJK refusal, valid PDF structure/xref/Info metadata and
ASCII/UTF-16BE encoding, computed and caller-supplied source binding,
deterministic bytes and fail-closed no-clobber save), plus the
`print_pdf::tests::sha256_matches_known_vectors` unit test.
Run the same crate commands listed under Verification.

## Monthly report PDF draft (I01, #1178)

[`monthly_report`](src/monthly_report.rs) prepares **one personal draft**
for the entire recipient list. Keep a separate `MonthlyReportStore` per
mailbox and call `prepare(original_xlsx, &request)`. The caller owns approval,
access checks and the [P10 version pin](../domains/office/DOX.md#pinned-xlsx-handoff-1067).
The library checks the pin against the original bytes. It cannot establish
who approved a revision or whether it is still current in Drive.

- Supply a `SourceBinding` with nonblank revision and lowercase SHA-256
  (`print_pdf::sha256_hex`), an ISO `as_of` day such as `2024-06-15`, and
  1–32 distinct ASCII dot-atom mailboxes with dotted domains. Duplicate
  detection ignores case. The date identifies the month and fixes the
  calculation clock at midnight. The caller selects that month's data
  through workbook formulas and the explicit print sheet, area and settings.
  I01 performs no implicit filtering. A supplied print binding must match.
- A private workbook undergoes full recalculation. With pivots, a first pass
  builds every C06 snapshot for `GETPIVOTDATA`. The final full pass updates
  formulas, linked pivots and all C07 charts together. Unlinked pivots use
  those same recalculated values. Both passes restart the random stream at
  seed zero. Cycles, worksheet errors, changed pivot input records and failed
  projections block publication. C08 prints a staged copy with formula
  results, spill followers and current pivot displays. C07 refreshes chart
  data, but C08 does **not draw chart graphics**.
- Require at least one visible numeric total within the print area. Compare
  each cell exactly as a finite `f64` without a tolerance. Use workbook
  rounding or integer minor units for currency. Verify the page count and
  source binding, and reject clipped output. Package limits are 4 MiB input
  and per part, 12 MiB expanded, 128 entries, 32 sheets and 8,192 cells.
  C08 is capped at 100 pages and 8,192 rendered cells. In-scope text is
  limited to 1,024 bytes per cell with at most seven CR or LF characters,
  and 1,024 bytes per header or footer template. The PDF cap is 8 MiB.
- `MonthlyReportDraft` retains the original pin, verified totals and pages,
  editable message, exact PDF bytes and their SHA-256. Its deterministic
  key binds the pin, day, ordered recipients, print settings and expectations.
  An exact retry returns the same stored receipt. Taking `edit` access blocks
  replay with `DraftModified`. `mark_deleted` and `mark_sent` record external
  observations as tombstones and return `DraftDeleted` or `DraftAlreadySent`
  on retry. Keep the store alive across retries. It has no durable backing.

`send_allowed` is always false. There is no send hook, B12 bulk mail merge,
SQL or runtime integration. Live server wiring and native Excel LTSC 2024
and Outlook Classic parity remain **pending**. Run
`cargo test --locked -p setjoin-spreadsheet --test i01_monthly_report`
from `server/` for the synthetic poisoned-cache, PDF and lifecycle cases.

## Monthly report recovery (I02, #1185)

[`monthly_report_recovery`](src/monthly_report_recovery.rs) splits I01
generation into four steps. Use `RunInputs::start` to bind a run in the
personal `MonthlyReportStore`. Keep that store and the returned run ID across
interruptions. The ID is also the final draft key. It binds I01's workbook
SHA-256 and revision, day, ordered recipients, layout, totals and pages to
the initiating actor, policy revision, one PDF and one personal draft.
An optional lowercase `expected_pdf_sha256` pins the exact export. Changed
inputs return `NewRunRequired` on recovery. Only an explicit start can create
a run. Identical starts preserve the existing record. I01's one-call
`prepare` uses a separate key and cannot resume an I02 run.

Supply fresh caller-verified `Access` on every operation. Stale credentials,
expired tokens, revoked permissions and B11/B12 batch approvals stop the
operation before lookup. The caller owns authentication and live policy
checks. The library retains no credentials.

After a timeout, `read_back` inspects the committed output without advancing.
`resume` reads that same record and performs at most one missing step.

| Stored state | What the next successful resume does |
| --- | --- |
| `Bound` | Open the pinned XLSX under I01 limits and refresh calculations. |
| `SourceAdmitted` | Export and verify the PDF, including any digest pin. |
| `PdfExported` | Attach those bytes to a private message for all recipients. |
| `ArtifactAttached` | Publish the single personal draft with `send_allowed: false`. |
| `Confirmed` | Return the same stored draft without rebuilding it. |

Failed steps keep their previous output. Taking edit access blocks replay
with `DraftModified`. Deleted and sent tombstones also block recreation.
Recovery is in memory only. Losing the store loses its checkpoints. There
is no SQL, transport or send operation. Live server wiring and native Excel
LTSC 2024 and Outlook Classic parity remain **pending**.
Run `cargo test --locked -p setjoin-spreadsheet --test i02_monthly_report_recovery`
from `server/` for interruption, refusal and replay coverage.

## Worksheet functions

### Conditional sums, rounding and aggregation (X01)

The per-function matrix and synthetic ledger in [x01_sum_round.rs](tests/x01_sum_round.rs)
cover scalar finite numbers and native error literals. The suite checks all
eleven functions after an edit, full and incremental recalculation, XLSX save
and reopen, including deliberately wrong numeric and error caches in the
inputs and outputs. It checks rounded currency and integer examples exactly
and uses absolute or relative tolerance 1e-12 for other floating comparisons.
Windows Excel LTSC 2024 comparison remains unverified.

- `SUM` and `SUMSQ` follow the reference and literal coercions above.
  `SUMPRODUCT` requires equal dimensions and treats nonnumeric array entries
  as zero. Sparse ranges retain positions, including spill followers. Empty
  ranges return a blank at every position, even across an entire worksheet.
- `SUMIF` and `SUMIFS` support numeric and text comparisons, case-insensitive
  `*`, `?` and `~` escapes. Only selected amounts contribute errors.
  A truly blank cell matches `""` and `"<>0"`. It fails `0`, `"=0"` and
  `"<>"`. Numeric zero has the opposite results for these criteria.
  Direct A1 `SUMIF` sum ranges use the criteria shape from their top-left
  cell in both evaluation and dependency collection. Other range sources
  and all `SUMIFS` pairs require matching dimensions.
- `ROUND`, `ROUNDDOWN` and `ROUNDUP` truncate the digit argument and keep
  the C02 limit of -15 through 15, returning `#NUM!` for unsupported precision
  or scaling overflow. They round ties away from zero, truncate toward zero
  and round away from zero respectively. `MROUND` rounds to a same-sign
  multiple, returns zero for a zero multiple and `#NUM!` for opposite signs.
  Remainders use the shortest decimal representation of the f64 inputs.
- `SUBTOTAL` codes 1–11 include manually hidden rows and 101–111 exclude
  them. Both skip filtered rows and nested totals, including totals inside
  invoked lambda expressions and their arguments. Only codes 1–11 need
  filter-column values to distinguish the two kinds of hidden rows.
  Use the decoded row visibility for both dependency tracking and totals,
  including `hidden="on"` and `hidden="&#49;"`.
  Saved table value lists and custom comparisons treat blanks as distinct
  from zero. A hidden row passing the filter counts as manually hidden.
  The engine does not reapply filters to visible rows or implement
  worksheet-level AutoFilter, color, icon or dynamic filters.
- `AGGREGATE` (also `_xlfn.AGGREGATE`) implements selectors 1–19. Options
  0, 2, 4 and 6 include filtered and manually hidden rows. Options 1, 3,
  5 and 7 omit both. Options 0–3 skip nested totals and 4–7 retain them.
  Options 2, 3, 6 and 7 omit errors. Option 4 ignores nothing. Direct
  calculated arrays lose row visibility. The 255-argument limit allows
  253 references for `AGGREGATE` and 254 for `SUBTOTAL`.

### Numeric bounds and transforms (X02, #1081)

`src/functions_x02.rs` handles 26 case-insensitive names, including their
`_xlfn.` spellings. Results are scalar numbers except for the text returned
by `BASE` and `ROMAN`. Numeric zeros have a positive sign. Errors keep their
native type through recalculation.

- `CEILING.MATH`, `CEILING.PRECISE`, `ISO.CEILING`, `FLOOR.MATH` and
  `FLOOR.PRECISE` use absolute significance. Zero significance returns zero.
  Nonzero mode reverses rounding for negative inputs in the two MATH variants.
  If division by the step overflows, the step is too small to change the
  represented input. The five rounding functions return that input. Overflow
  in the final rounded product still returns `#NUM!`.
  `EVEN` and `ODD` round away from zero, `INT` rounds down, and `TRUNC`
  drops decimal places toward zero, including positions left of the point.
- `EXP`, `LN`, `LOG`, `LOG10`, `POWER`, `SQRT` and `SQRTPI` return `#NUM!`
  for non-real or non-finite results. `POWER(0,0)` returns `#NUM!`.
  Zero to a negative power and a logarithm base of one return `#DIV/0!`.
- `ABS`, `SIGN`, `PI`, `MOD` (divisor sign), `QUOTIENT` (toward zero)
  and `PRODUCT` share the evaluator's coercion rules. Both division functions
  reject zero divisors. `PRODUCT` uses the aggregate reference rules above.
  Rounding to a step, `MOD` and `QUOTIENT` check apparent decimal multiples
  by multiplying the shortest decimal representation of the step by the
  candidate integer and comparing exactly with the input's decimal value.
  This keeps `0.3/0.1` at three steps and preserves the remainder in
  `MOD(1+2^-52,0.5)`.
- `BASE` accepts nonnegative numbers below 2^53 and padding up to 255 digits.
  `DECIMAL` accepts up to 255 characters and skips leading ASCII spaces.
  Both support radices 2–36.
- `ROMAN` emits forms 0–4 for 1–3999 and empty text for zero. `ARABIC`
  checks the 255 UTF-16 code unit limit before trimming outer ASCII spaces.
  It accepts case-insensitive Roman symbols, optionally preceded by a single
  minus sign. It subtracts each symbol smaller than the largest to its right,
  so `IIV` is 3, `CMIC` is 999 and 255 consecutive `M` symbols give 255000.
  Empty or all-space input yields zero. Excess length, invalid symbols and a
  bare minus sign yield `#VALUE!`.

`tests/x02_math_bounds.rs` uses synthetic inputs and checks every function
through clean and deliberately incorrect XLSX caches, input edits, incremental
and full recalculation, and save/reopen. The seven exponential, logarithmic,
power and root functions above use relative tolerance 2e-15 and absolute
tolerance zero. All other results, types and errors compare exactly.
Native Excel LTSC 2024 comparison remains pending X32, including sign and
whitespace handling, noncanonical Roman spellings and rounding near adjacent
floating-point values.

### X03 trigonometric and hyperbolic functions

`src/functions_x03.rs` (#1082) uses C02 scalar numeric coercion and returns
a finite number or a worksheet error. Angles use radians unless converted
by `DEGREES` or `RADIANS`. All functions take one argument except `ATAN2`.
Wrong arity and nonnumeric text yield `#VALUE!`. Domain violations and
non-finite results yield `#NUM!` before an enclosing function runs.

- `ACOS` and `ASIN` accept [-1, 1], `ACOSH` accepts x ≥ 1, `ATANH` requires
  |x| < 1 and `ACOTH` requires |x| > 1. `ACOT` uses the branch from 0 to π.
  `ATAN` and `ASINH` accept any finite scalar.
- `ATAN2(x, y)` returns an angle in (-π, π] with the negative x-axis at π.
  The origin gives `#DIV/0!`.
- `SIN`, `COS`, `TAN`, `SINH`, `COSH` and `TANH` use binary64 inputs.
  `COT`, `COTH`, `CSC`, `CSCH`, `SEC` and `SECH` require |x| < 2²⁷.
  Zero gives `#DIV/0!` for the first four. Near-pole inputs retain their
  finite results without snapping to zero. These six functions plus
  `ACOT` and `ACOTH` also accept the OOXML `_xlfn.` prefix.

`tests/x03_trig.rs` records a synthetic input, edit and expected values for
each name. It compares numbers within max(1e-15, 2e-14 × |expected|) and
checks types and errors exactly. Each case uses both absent and deliberately
wrong XLSX caches, exercises an upstream formula and a dependent through
incremental and full recalculation, and checks saved and reopened values.
Native Windows Excel LTSC 2024 comparison remains unverified.

### X04 worksheet functions

`src/functions_x04.rs` (#1083) receives evaluated C02 arguments. C04 places
the resulting arrays. Errors propagate from inputs and non-finite numeric
results yield `#NUM!`. Work and output cells count against the evaluator
budgets, including intermediate results consumed by other functions.

- `MDETERM` returns a number. `MINVERSE`, `MMULT` and `MUNIT` return rectangular
  arrays in row-major order. A 1×1 result displays as a scalar. For singular
  inputs including `{0}`, `{0,0;0,0}`, `{1,2;2,4}` and `{1,2,3;4,5,6;7,8,9}`,
  `MDETERM` returns numeric zero and `MINVERSE` returns `#NUM!`. Elimination
  uses scaled partial pivoting with a relative threshold of matrix order
  times binary64 epsilon. Nonsquare determinant or inverse arguments and
  incompatible products yield `#VALUE!` before the 100-per-axis limit is
  checked. Oversize compatible inputs yield `#NUM!` before dense expansion.
  Blank, text or logical matrix entries yield `#VALUE!`. `MUNIT` truncates
  its dimension toward zero and returns `#VALUE!` below 1 or `#NUM!` above 100.
- `COMBIN`, `COMBINA`, `FACT`, `FACTDOUBLE`, `GCD`, `LCM` and `MULTINOMIAL`
  truncate numeric inputs toward zero. Negative arguments yield `#NUM!`
  except that `FACTDOUBLE` accepts values down to −1. Factorial limits are
  170 and 300 respectively. Integer operands, binomial totals and LCM
  results must be below 2^53. Combinations use the smaller symmetric index
  and reject 1,024 or more iterations. Multinomials multiply binomials.
  `GCD`, `LCM` and `MULTINOMIAL` charge work for stored range entries and
  keep whole columns sparse. `LCM` treats blank references, explicit blanks
  and missing range cells as zero while still validating populated entries
  for errors, invalid text and negative or out-of-range numbers.
  The evaluator accepts the OOXML aliases `_xlfn.COMBINA` and `_xlfn.MUNIT`.
- `SERIESSUM` uses numeric coefficients in row-major order starting at
  exponent `n` with step `m`. `SUMX2MY2`, `SUMX2PY2` and `SUMXMY2` require
  identical shapes (`#N/A` on mismatch). They skip a whole pair if either
  entry is blank, text or logical. Input errors still propagate. These four
  functions cap each dense input at 65,536 cells (`#VALUE!` beyond the cap).

`tests/x04_matrix_comb.rs` records synthetic inputs and expected numbers for
each function before and after editing A1. It checks clean and deliberately
poisoned XLSX caches, incremental and full recalculation, inverse products,
save/reopen and error transitions. Types, errors and spill dimensions are
exact. Each numeric comparison allows absolute and relative tolerances of
1e-12. Native Windows Excel LTSC 2024 verification remains pending for all 15.

### Random and sequence functions (X05, #1135)

`src/eval/random_seq.rs` accepts case-insensitive calls, including
`_xlfn.RANDARRAY` and `_xlfn.SEQUENCE` in XLSX. Written formulas keep the
authored spelling. Omitted optional slots use defaults, including between
commas. Explicit blank references use C02 coercion. Missing required slots
and wrong arity return `#VALUE!`. Scalar errors propagate in argument order.

- `RAND()` draws a uniform multiple of 2⁻⁵³ in `[0, 1)`.
- `RANDBETWEEN(bottom, top)` draws uniformly from the integers from
  `ceil(bottom)` through `floor(top)`, inclusive, including negative bounds.
  Reversed bounds or an interval containing no integer return `#NUM!`.
- `RANDARRAY([rows], [columns], [min], [max], [whole_number])` defaults to
  `1, 1, 0, 1, FALSE`. Decimal samples use `[min, max)`, clamping rounded
  upper endpoints to the previous representable number. Equal bounds return
  that constant. Reversed bounds return `#NUM!`. The flag accepts booleans
  and numbers (zero is false). Whole mode requires integral endpoints and
  samples inclusively. Both integer functions reject integer endpoints
  outside ±2⁵³ with `#NUM!` and use rejection sampling to avoid modulo bias.
- `SEQUENCE(rows, [columns], [start], [step])` defaults to one column,
  start 1 and step 1. Each row-major element uses binary64 fused
  `step * index + start` from index zero. Steps can be zero, fractional or
  negative. A non-finite numeric argument or generated result returns
  `#NUM!` for the formula without publishing a partial spill. C02 still
  rejects non-finite literal syntax at parse time with `#VALUE!`.

Both arrays require positive integral dimensions (`#VALUE!`, or `#NUM!`
above the unsigned 32-bit shape limit). A 1×1 result is scalar. C04 handles
larger spills, obstructions, `#SPILL!` recovery, ghosts and `A1#`. An
oversized target crossing a sheet edge reports a boundary obstruction.
Otherwise more than 65,536 generated cells fails with `Error::LimitExceeded`.
Generation charges work and materialized elements before allocation, plus
work per rejected integer draw. Budget failures bypass `IFERROR` and commit
neither caches, spill state nor seed advancement.

The default run seed comes from a fresh standard-library `RandomState`
hash. `Workbook::set_random_seed(u64)` starts reproducible replay. Each
successful recalculation with a volatile formula increments an explicit
seed modulo 2⁶⁴. The seed belongs to in-memory calculation state and is
absent from XLSX. Each formula starts a SplitMix64 stream derived from the
run seed, sheet index and cell address. This keeps draws stable across C04
spill discovery retries. These draws are unsuitable for security purposes.
Use `effective_value` after recalculation to inspect the committed draw.
`evaluate_cell` can recalculate on a clone without advancing the original.

The three random functions are volatile even inside a nested or scoped
defined name or a syntactically present conditional branch. Each incremental
run selects them and their dependents without an edit. C02 memoizes a name
within a formula. `SEQUENCE` itself is nonvolatile. Changed pivot inputs,
including spill followers, invalidate the affected C06 reports. A volatile
recalculation also marks a report stale if its sheet is missing or a live
spill intersects any part of its display rectangle. Saving independently
checks that rectangle for spills before writing the report. Once the spill
clears, refresh the report before saving.

Run `cargo test -p setjoin-spreadsheet --test x05_random_seq` from `server/`.
Tests check exact integer results, shapes, errors, seeded replay and
interval membership, with absolute tolerance 1e-12 for fractional sequence
and aggregate comparisons. Unseeded recalculations have no equality or
inequality requirement. Clean and forged XLSX fixtures exercise save,
reopen and recalculation. Native Windows Excel LTSC 2024 parity remains
pending, including fractional bounds, error codes, spill metadata and
volatile recalculation. No cross-engine random stream identity is claimed.

### Lookup and reference functions (X06, #1164)

`src/functions_x06.rs` owns the following synthetic worksheet profile.
`tests/x06_lookup.rs` compares exact types, numbers, text, error literals and
spill coordinates on fresh calculation, altered XLSX formula caches, source
edits, incremental and full calculation, and save/reopen. The numeric samples
use exactly representable integers. Run `cargo test --locked --offline -p
setjoin-spreadsheet --test x06_lookup` from `server/`. Windows Excel LTSC
2024 comparison remains pending.

| Function | Result and boundary |
| --- | --- |
| GETPIVOTDATA | C06 measure or aggregate error at the visible grid intersection. Missing, ambiguous or stale data gives `#REF!`. |
| HLOOKUP | First row keys, one-based result row. An excessive row gives `#REF!`. |
| VLOOKUP | First column keys, one-based result column. A nonpositive column gives `#VALUE!`. |
| LOOKUP | Approximate vector or last row/column result. Incompatible vectors give `#N/A`. |
| MATCH | One-based position, exact or sorted ascending/descending approximation. A miss gives `#N/A`. |
| XMATCH | One-based position. Invalid search modes give `#VALUE!`. |
| XLOOKUP | Selected value, row or column. Only a miss selects the optional fallback. |
| ADDRESS | A1 or R1C1 text with four anchor styles and sheet quoting. Invalid coordinates give `#VALUE!`. |
| AREAS | Reference count for a single reference or parenthesized union of up to 255 areas. |
| ROW | First row of a reference or caller row. |
| COLUMN | First column of a reference or caller column. |
| ROWS | Height of a reference or rectangular array, including whole columns. |
| COLUMNS | Width of a reference or rectangular array, including whole rows. |
| CHOOSE | Selected argument only. Index outside the candidates gives `#VALUE!`. |
| FORMULATEXT | Stored top-left formula prefixed by `=`. Other cells give `#N/A`. |
| HYPERLINK | Display value only for HTTP(S), mailto or local fragment targets. Other schemes give `#VALUE!`. No execution, network request or link relationship. |
| INDEX | One-based element or area. Zero preserves an axis. Out-of-range coordinates give `#REF!`. |
| INDIRECT | Single internal A1 reference, direct reference name or absolute/relative R1C1 cell rectangle. Invalid or external text gives `#REF!`. |
| OFFSET | Shifted reference. Nonpositive dimensions give `#VALUE!` and grid overflow gives `#REF!`. |

Long linear searches for nonblank keys visit explicit key positions and
intersecting live spills on the referenced sheet. Positions retain their
original offsets across gaps. A blank key matches the first real blank in
the scan direction. Zero, empty text and FALSE are distinct from blanks.
Searches skip ordinary errors in key vectors, including computed arrays.
Errors in the requested key or the selected result still propagate.
Classic approximate lookups select the last matching duplicate. XLOOKUP and
XMATCH support exact, next smaller, next larger and wildcard modes (`*`,
`?`, `~` escape). In either direction `?` consumes one original Unicode
scalar even when lowercasing expands it, as with `İ`. Lowercase the whole
string to preserve contextual forms such as Greek final sigma.
Binary searches require sorted keys in the requested direction, allow
trailing blanks and can return any equal probe. Scans,
wildcard retries and cell reads consume the C02 budget.

`recalc.rs` tracks computed addresses and pivot reads through the parsed
expressions and expanded names. Incremental runs seed those formulas and
their dependents even without a cell edit. A literal A1 `INDIRECT` target
keeps its graph edges, including spill followers. Structural edits leave
the quoted coordinates unchanged but recheck the result when data moves
or a missing sheet appears. C09 checks the authored call's nesting and
arguments before checking the bound target against grid limits. Grid edits
also recalculate `ROW()`, `COLUMN()` and `@` at the new caller position.
Direct geometry arguments retain sheet validation without value dependencies.

When a computed address is active, the scheduler runs ready static formulas
first and retains all non-cycle formula results under the cache byte budget.
This includes final spill errors and clean results from a previous valid
calculation. A consumer that reads an unpublished formula waits for its
producer and retries under the remaining per-cell and run budgets. Iterative
components release waiting consumers after publishing their final sweep to
the calculation overlay. This also covers lookups of downstream cells.
Dynamic chains over `MAX_FORMULA_DEPTH` fail the run atomically.
Unresolved cycles and their dependents give `#VALUE!` and appear in
`cycle_cells`. For spill children of other computed-address formulas, use
explicit references so C04 can order those anchors.

Refresh the pivot and then recalculate its consumers. GETPIVOTDATA locates
the report by its worksheet rectangle and reads only `current().grid`.
Match the source field name, the aggregate caption built from that name
or the displayed measure caption without regard to ASCII case. Multiple
matching measures give `#REF!`. Field/item pairs select row and column
prefixes in any order. Page filters already constrain the grid.
Unsupported selectors and missing intersections give `#REF!`.
Imported previews and previous revisions are never lookup inputs.

### Dynamic filter, sort and unique (X07, #1136)

`src/eval/filter_sort.rs` accepts ranges, array expressions, spill references
and scalars. The evaluator recognizes bare function names case-insensitively,
`_xlfn.` forms and the `_xlfn._xlws.FILTER` and `_xlfn._xlws.SORT` spellings.
Saving preserves the formula spelling. C04 handles placement, blockers,
recovery and ghost dependencies. A one-cell selection behaves as a scalar
in operators, error handlers, validation and conditional formatting. Aggregates
apply single-cell reference rules, so `SUM` ignores selected text and `COUNT`
ignores selected errors. An empty source array produces `#CALC!`. Omitted
optional positions use their defaults.

- `FILTER(array, include, [if_empty])` selects whole rows with an R×1 mask
  or whole columns with a 1×C mask for an R×C source. TRUE and nonzero
  numbers select a row or column. FALSE, zero and blanks skip it. Text and
  mismatched shapes give `#VALUE!`. An error in the mask propagates. Only
  selected data cells carry their errors into the output. With no matches,
  `FILTER` evaluates `if_empty` (including array results) or returns
  `#CALC!` when omitted. A match leaves the fallback unevaluated.
- `UNIQUE(array, [by_col], [exactly_once])` defaults both flags to FALSE.
  It compares complete rows or, with `by_col=TRUE`, complete columns. First
  occurrences retain their order and original casing. Numbers, text, logicals,
  error codes and blanks compare by type and value. Signed zeros compare
  equal. Blanks form one group distinct from zero and empty text.
  `exactly_once=TRUE` removes all occurrences of repeated
  records and returns `#CALC!` if none remain.
- `SORT(array, [sort_index], [sort_order], [by_col])` defaults to column 1
  ascending, moving rows. With `by_col=TRUE` it moves columns using a row
  index. The index must be an integer from 1 through the number of columns
  or, when moving columns, the number of rows. Invalid indices give `#VALUE!`.
- `SORTBY(array, by_array1, [sort_order1], ...)` takes one or more key
  vectors in priority order. All must be R×1 to move rows or all 1×C to move
  columns. Missing keys, mixed axes and mismatches give `#VALUE!`. Each
  key can have its own ascending or descending order.

Both sorts use stable ordering. Each order defaults to 1 (ascending) and
accepts only 1 or −1 (descending) after numeric coercion, else `#VALUE!`.
Ascending rank is numbers, text, logicals (FALSE before TRUE), then errors.
Errors within a key vector tie regardless of code. Scalar argument errors
propagate. Descending reverses the nonblank order. **Blanks sort last in
both directions** at each key. Ties advance to the next key and complete ties
preserve input order. Sorting and uniqueness use the evaluator's Unicode
lowercase comparison without locale-specific collation.

All four functions keep source blanks intact during comparisons. They turn
blank result cells into numeric zeros before passing them to another formula
or spilling them onto the sheet. This also applies to a range returned by
`FILTER` as `if_empty`. For example, `SORT(UNIQUE(A1:A3))` sorts a returned
zero numerically, just like `SORT(C1#)` when C1 spills that `UNIQUE` result.

Dense reads use C04's 65,536-cell cap. Output cells and normalized keys
charge the evaluator's element budget. `UNIQUE` hashes each record once
and emits retained indices in source order. Sorting precharges every key
element and its text/error bytes for `1 + ceil(log2(record count))` passes,
then stably sorts indices. Work or element budget exhaustion aborts
recalculation with `Error::LimitExceeded` before cache changes, even under
`IFERROR`.

`tests/x07_filter_sort.rs` checks both axes, empty matches, typed duplicates,
ties, invalid arguments, budget failures, spill obstruction and recovery.
It checks one-cell results in scalar functions, aggregates, validation and
conditional formatting, and compares nested results with spill references.
It exercises a chain of all four functions on clean XLSX and on a copy with
poisoned formula caches and a forged follower. It checks incremental and
full results after editing A1, then saves, reopens and shrinks the spills.
**Native Windows Excel LTSC 2024 parity is pending**, including collation,
blank and error behavior, spill metadata and recalculation on reopen.

### Array slicing, stacking and reshaping (X08, #1137)

`src/eval/array_shape.rs` evaluates scalars, rectangular literals, ranges,
spill references and nested arrays through C02 and C04. Calls are
case-insensitive and accept the XLSX `_xlfn.` prefix. Formula text survives
save/reopen. Only the final array needs space on the worksheet. C04 places
multi-cell results, reports `#SPILL!` for obstructions and removes stale
followers on resize. A one-cell result becomes a scalar reference before
the enclosing formula evaluates. Scalar functions, error handlers, data
validation and conditional formatting see the cell value. Aggregates keep
reference semantics and a selected blank remains an explicit argument.
Empty arrays give `#CALC!`. Blank cells become zero on output. Errors in
the input grid stay in their corresponding cells unless filtered out.

Counts, dimensions, indices and ignore flags use scalar numeric coercion
and must be integral. Invalid arity and failed numeric coercion give
`#VALUE!`. Errors in scalar controls propagate. A missing optional argument
uses its default.

- `CHOOSECOLS` and `CHOOSEROWS` accept one or more selectors, including
  row or column vectors. Positive indices start at 1 and -1 selects the
  last column or row. Order and duplicates are preserved. Zero or an
  absolute index greater than the dimension gives `#VALUE!`.
- `DROP` and `TAKE` count from the start for positive counts and from the
  end for negative counts. An omitted axis stays intact. At least one
  count is required. X08 checks an explicit zero on either supplied axis
  before slicing that axis and returns `#VALUE!`. For example,
  `TAKE(A1:B2,,1)` selects the first column and `TAKE(A1:B2,0,1)` gives
  `#VALUE!`. The same distinction applies to `DROP`. Taking beyond the
  dimension clamps to the full extent. Dropping the full extent or more
  gives `#CALC!`.
- `EXPAND(array,rows,[columns],[pad_with])` keeps the source at the top
  left. Omitted dimensions keep their original size. A smaller dimension
  gives `#VALUE!`. Padding defaults to `#N/A`.
- `HSTACK` appends columns at the maximum input height. `VSTACK` appends
  rows at the maximum input width. Both fill uncovered cells with `#N/A`.
- `TOCOL` and `TOROW` scan rows first unless `scan_by_column` is true.
  Ignore flags 0 (default), 1, 2 and 3 retain everything, skip blanks,
  skip errors or skip both, respectively. Zero and empty text survive
  blank filtering. An empty result gives `#CALC!`.
- `TRANSPOSE` maps each input (row, column) to (column, row).
  `WRAPCOLS` fills down each column and `WRAPROWS` fills across each row.
  Both require a vector and a positive integer wrap count. A two-dimensional
  input or a non-numeric or fractional count gives `#VALUE!`. An integer
  count below 1 gives `#NUM!`. The last group is padded to the count with
  the supplied scalar or `#N/A`.

Dense buffers are limited to 65,536 cells. Saturating size arithmetic,
work and element checks precede allocation. Repeated text is charged
before copying. Limit failures abort recalculation atomically with
`Error::LimitExceeded`, including inside `IFERROR`. Range slices read only
selected coordinates from the live calculation overlay and literal cells.
When ignoring blanks, row-order scans and vector scans can reuse sparse
range items. Other flattening scans require a bounded dense input.

Run `cargo test -p setjoin-spreadsheet --test x08_array_shape` from
`server/`. The synthetic suite checks all twelve functions on clean and
cache-poisoned XLSX data, incremental updates after editing A1, full
recalculation, save/reopen, blockers and recovery. It also covers a forged
follower, resizing, grid edges and resource limits. **Native Windows Excel
LTSC 2024 parity remains pending**, including zero versus omitted counts
and native reopen of the generated files.

### Conditionals and logical values (X09, #1084)

`src/eval.rs` accepts case-insensitive function names, including the XLSX
spellings `_xlfn.IFS`, `_xlfn.SWITCH`, `_xlfn.IFNA` and `_xlfn.XOR`. Saving
preserves the authored spelling. Invalid argument counts yield `#VALUE!`.

- `IF(test, yes[, no])` evaluates only the selected result. A false test with
  two arguments returns boolean `FALSE`. An explicitly empty result slot
  such as the last argument in `IF(FALSE,1,)` gives zero as a cell result.
- `IFS` accepts 1–127 test/result pairs. It stops at the first true test,
  returns `#N/A` if all tests fail and rejects odd counts before selection.
- `SWITCH` evaluates its selector once and checks 1–126 value/result pairs
  in order using worksheet equality. Text comparison is case-insensitive
  and literal, with no wildcards. Numbers, text and booleans stay distinct.
  A blank compares as zero, empty text or false according to the other
  operand. The first match wins. An optional final default runs only on a
  miss. A miss without a default gives `#N/A`.
- Errors in a visited test, selector, comparison value or selected result
  propagate. Skipped results and later tests consume no evaluation work.
  Static dependency collection still sees every branch for invalidation,
  cycle detection and depth limits.
- `IFERROR(value, fallback)` catches supported worksheet errors, including
  `#GETTING_DATA`. `IFNA` catches only `#N/A`. Error-looking text stays text.
  Both replace matching elements in bounded ranges and arrays. Evaluate
  the fallback once only if needed, broadcasting it over the result.
  A 1×1 result is scalar. Larger results use C04 spill placement.
  `IFERROR(A:A,99)` gives `#VALUE!` at the materialization limit.
  `IFNA` retains a boundary `#SPILL!` diagnostic. Internal cycles and
  resource limits remain outside both handlers. See [X09 tests](tests/x09_logic_errors.rs).
- `TRUE()` and `FALSE()` take no arguments. `NOT` takes one. Scalar tests
  and `NOT` treat blanks and zero as false, nonzero numbers as true and
  accept booleans and case-insensitive text `"TRUE"` and `"FALSE"`. Other
  text, including numeric strings and `""`, yields `#VALUE!`.
- `AND`, `OR` and `XOR` take 1–255 arguments. Direct scalars follow the
  preceding coercions. Single-cell references, ranges and arrays contribute
  numbers and booleans only. They skip blanks and all text, even logical
  text. No contributing value yields `#VALUE!`. Errors propagate in order
  even after a decisive true or false value. `XOR` returns true for an odd
  count of true values.

The conditional profile covers scalar selection and error handling.
Element-wise array conditions and replacements remain unqualified.
`tests/x09_logic_errors.rs` checks clean and poisoned XLSX inputs, an `A1`
edit, incremental and full recalculation and save/reopen before and after
the edit. Evaluator unit tests enforce branch laziness with a constrained
work budget and cover every supported error and the argument limits.
**Native Windows Excel LTSC 2024 parity remains pending** for these cases.

### Lexical functions and array callbacks (X10, #1138)

`src/eval/lambda.rs` evaluates closures in memory for one formula. The parser
accepts immediate and chained application such as
`LAMBDA(x,LAMBDA(y,x+y))(2)(3)`. A closure captures its lexical bindings at
construction. It can be passed, called by name or returned by another call.
Returning an unapplied closure to a cell gives `#CALC!`. C09 counts each
invocation toward call depth and checks the callee and arguments against
the same grid and argument limits as ordinary functions.

- `LET` takes 1–126 name/value pairs and a final expression. It evaluates
  each value once in order. Bindings are case-insensitive and shadow earlier
  ones. A defined name starts with a fresh lexical scope on the caller's
  sheet. The graph and evaluator share one lookup for worksheet calls,
  including accepted OOXML prefixes. Built-ins take precedence over local
  bindings and defined names in call position. Ordinary value references
  continue to use lexical scope.
- `LAMBDA` takes 0–253 distinct parameters and a body. Both binders use the
  defined-name validator and reject R1C1 identifiers. A cell reference such
  as `A1` in a declaration, duplicate parameters and arity errors yield
  `#VALUE!`. Invalid identifier strings give `#NAME?`. LET reserves `r` and
  `c`. Parameters permit those index names and reject periods.
- An explicit empty slot counts toward arity, as in
  `LAMBDA(x,y,ISOMITTED(y))(1,)`. Only a reference to an omitted parameter
  yields true. A blank cell, empty string, LET binding or unrelated
  expression yields false. Too few or too many slots give `#VALUE!`.
- `BYROW` and `BYCOL` pass a single horizontal or vertical slice and return
  one column or row respectively. Each callback must produce a scalar,
  single-cell reference or 1×1 array. The engine unwraps 1×1 arrays, keeps
  individual error values and rejects empty or larger arrays, multi-cell
  ranges and closures with `#CALC!` for the whole call. The same rule
  applies to each output position of `MAKEARRAY`, `MAP` and `SCAN`.
- `MAKEARRAY` accepts positive integral row and column counts and calls a
  two-parameter function with one-based row and column indices. Invalid
  dimensions give `#VALUE!`. `MAP` accepts 1–253 inputs and one parameter
  per input. Each axis must match or have extent one for broadcasting.
  Incompatible shapes give `#VALUE!`. Dense range inputs include blanks.
- `REDUCE` and `SCAN` pass the accumulator and current value in row-major
  order. With a missing leading slot or the two-argument form, the first
  item seeds the fold and becomes the first prefix. An explicit seed starts
  processing at the first item. REDUCE returns the final value, including
  a rectangular accumulator. SCAN returns all prefixes in the input shape.
  Empty matrices give `#CALC!`.

`src/recalc.rs` tracks named callees, free names and cell references in
arguments and bodies. Declaration sites and shadowed locals add no external
edges. Only loops made entirely of `LAMBDA` definitions use the recursion
budget. A loop through any ordinary name retains C02 cycle reporting, even
when another caller already expanded the same names. Referenced callback
errors keep their literals. Unused bindings, arguments, fold seeds and array
inputs cannot hide an internal cycle from error handlers.
Each formula allows 32 simultaneous invocations, 64 expression levels for
X10 calls and active callback evaluation, 1,024 closures and 65,536 retained
parameter and capture entries. Exhaustion stops evaluation with `#NUM!`
even under `IFERROR`. Closure indices avoid recursive ownership. Generated
matrices check the 65,536-cell C04 ceiling before allocation (`#VALUE!` on
excess). Calls, scope copies, input reads and output allocation also consume
C02 work and element budgets. Exhausting those aborts recalculation with
`Error::LimitExceeded` before committing partial results.

Array outputs use C04 placement, `#SPILL!` diagnostics, recovery and ghost
invalidation. Formula parsing recognizes `_xlfn.` on calls and `_xlpm.` on
identifiers and callable parameters. The writer preserves authored spellings
and adds no compatibility prefixes or Excel metadata parts.
`cargo test --locked --offline -p setjoin-spreadsheet --test x10_lambda`
covers the nine functions, recursion, limits, blocking, clean and poisoned
XLSX caches, incremental A1 and name edits, full recalculation and save/reopen.
**Native Windows Excel LTSC 2024 parity remains pending**, including the
error, omission, broadcasting, prefix and dynamic-array round-trip cases.

### X11 text and DBCS functions

`src/functions_x11.rs` handles 26 scalar names for #1085. The profile is
fixed across hosts. Native Windows Excel LTSC 2024 comparison, regional
settings and the availability of `JIS` on the reference build remain unverified.
The engine has no workbook language, IME or phonetic-run data.

- `LEN`, `LEFT`, `MID`, `RIGHT`, `FIND` and `SEARCH` count UTF-16 code units.
  A slice that would produce a lone surrogate returns `#VALUE!`. Positions
  start at 1. Omitted end counts and search starts default to 1. Nonnegative
  numeric arguments truncate toward zero. Invalid positions, negative counts
  and missing matches return `#VALUE!`. A slice past the end returns empty text.
- `LENB`, `LEFTB`, `MIDB`, `RIGHTB`, `FINDB` and `SEARCHB` use a deterministic
  DBCS approximation. ASCII and U+FF61–FF9F use one byte, every other Unicode
  scalar uses two. A partial double-byte character yields a space on slicing.
  This convention does not encode the string in a system code page.
- `EXACT` compares coerced strings case-sensitively without normalization.
  Both FIND variants are literal and case-sensitive. Both SEARCH variants
  compare the first lowercase scalar of each character and support `*`,
  `?` and escapes `~*`, `~?`, `~~`. A question mark consumes one UTF-16
  unit in `SEARCH` and one character in `SEARCHB`. Comparisons count against
  the evaluator work budget.
- `ASC` narrows fullwidth printable ASCII, ideographic space and supported
  katakana and punctuation. `DBCS` and `JIS` widen the inverse set, combining
  halfwidth voiced and semi-voiced pairs. Other characters pass through.
  `PHONETIC` returns `#N/A` for nonempty single-cell references because
  readings are unavailable. Empty references return empty text. Literals and
  multi-cell inputs return `#VALUE!`. Input errors propagate.
- `CHAR` and `CODE` use Windows-1252 bytes 1–255, preserving unassigned C1
  controls. Unrepresentable characters return `#VALUE!`. `UNICHAR` accepts
  nonzero Unicode scalars except U+FFFE and U+FFFF. `UNICODE` reads the
  first scalar. Invalid codes and empty input to either code reader return
  `#VALUE!`. The reader also accepts the OOXML `_xlfn.` spellings of
  `DBCS`, `UNICHAR` and `UNICODE`.
- `CLEAN` removes ASCII 0–31. NUL cannot enter a workbook or be generated by
  either character constructor. Other XML-unsafe controls can occur inside
  expressions such as `CLEAN(CHAR(1))`. A final XML-unsafe cache becomes
  `#VALUE!`. `TRIM` collapses and strips only U+0020. `LOWER` and `UPPER`
  use Unicode casing. `PROPER` uppercases the first letter and letters after
  nonletters and lowercases the rest. Text outputs over 32,767 UTF-16 units
  return `#VALUE!` before another function can consume them.

`tests/x11_text_dbcs.rs` supplies synthetic examples and exact typed expectations
for each name. Each runs from a new workbook and a copy with every formula
cache set to -9001. Tests check the dependent result, dirty counts after a
source edit, full recalculation, saved caches and recalculation after reopen.
Separate cases cover expansion limits and atomic work-budget exhaustion.

### X12 text functions

`src/functions_x12.rs` is a private child of the evaluator (#1086).
The same dispatch accepts case-insensitive names with an optional `_xlfn.`
prefix. The following deterministic profile never reads host locale settings.
Examples and expected results come from synthetic workbook tests.

| Function | Result and supported behavior |
| --- | --- |
| ARRAYTOTEXT | One text value. Mode 0 joins row-major entries with comma-space. Mode 1 uses braces, commas between columns and semicolons between rows. |
| BAHTTEXT | Thai baht and satang words, including zero and negative amounts. Absolute value must stay below one trillion baht before and after rounding. |
| DOLLAR | Text with a dollar sign, grouped thousands and parentheses for negative numbers. |
| FIXED | Text with optional grouping suppression. Both FIXED and DOLLAR default to two decimals and truncate the places argument to an integer in −308…308. |
| NUMBERVALUE | Finite number. Defaults to decimal point and grouping comma when both are omitted. An explicit decimal separator alone disables grouping. Uses the first scalar of each separator, including an explicit space. Ignores other whitespace and applies each trailing percent sign. Equal or empty separators and grouping after the decimal fail. |
| T | Text unchanged, other non-error values become empty text. Maps over arrays. |
| VALUE | Finite number from decimal or exponent text with optional US grouping, dollar sign, parentheses or one trailing percent. ISO calendar dates and 24-hour times with optional seconds require ASCII digits in each field and yield 1900-system serials or day fractions. |
| VALUETOTEXT | Text per element. Both conversion functions render error values as text and in mode 1 surround strings with quotes and double embedded quotes. Other modes outside 0 and 1 fail. |
| CONCAT | Text from up to 253 arguments, including sparse ranges and arrays in row-major order. |
| CONCATENATE | Legacy text join for up to 255 scalar arguments. |
| TEXTAFTER | Text after the requested non-overlapping delimiter, or the typed fallback (default `#N/A`). |
| TEXTBEFORE | Text before the same match. Negative instances search from the end. Mode 1 compares uppercase Unicode scalars. Match-end adds the search boundary as a final match. An empty delimiter matches immediately. Both functions apply these rules and the fallback to empty input, where only instances 1 and −1 are valid. |
| TEXTJOIN | Text from up to 252 inputs, cycling a delimiter list. Ignoring empty entries skips blanks and empty text. Keeping them preserves absent cells. |
| TEXTSPLIT | Rectangular spill with optional row delimiters. Row matches precede column matches, with list order breaking ties. Empty delimiters fail. Empty fields are retained by default. Ignoring all fields yields `#CALC!`. Short rows use the supplied scalar pad or `#N/A`. |
| REPLACE | Text with a one-based Unicode scalar span replaced. Positions beyond the end append. |
| REPLACEB | Deterministic DBCS approximation. ASCII and half-width katakana U+FF61…U+FF9F occupy one byte, other scalars two. Each retained half of a cut character becomes one ASCII space. |
| REPT | Text repeated a nonnegative number of times, dropping fractional repetitions. |
| SUBSTITUTE | Case-sensitive literal replacement of all non-overlapping matches or one positive occurrence. Empty search text leaves the source intact. |
| TEXT | Text rendered using the bounded format profile below. |

Numbers use the evaluator's shortest decimal display. Fixed-point rounding
uses decimal digits with ties away from zero, including baht to satang.
`TEXT` accepts up to 255 UTF-16 units and four semicolon-separated sections
(positive, negative, zero and text), quoted literals, backslash escapes,
`General`, `@`, one contiguous numeric mask with `0`, `#`, grouping comma,
decimal point and percent scaling. Each trailing comma after the integer
or fractional placeholders divides the displayed value by 1,000 before
rounding. The fourth section preserves literal case. Square brackets must
be quoted or escaped in every section. Date/time tokens cover `y` through
`yyyy`, `m` through `mmmm`, `d` through `dddd`, `h`/`hh`, `s`/`ss` and
`AM/PM`. Names are English. Minutes follow hours or precede seconds.
Rounding to the nearest second carries midnight into the next serial day
and rejects overflow past serial 2,958,465. Serial 60 retains Excel's
fictitious leap day. Scientific, fraction,
conditional, color, elapsed-time and locale-specific masks are outside
this profile. Invalid formats and arguments return `#VALUE!`.

Input errors propagate except when rendered as data, supplied as a pad or
in an unused fallback. Text growth is checked against 32,767 UTF-16 units
per cell, with overflow yielding `#VALUE!`. Repetition checks the product
before allocation. Joins check each append. Split borrows slices from the
bounded source and checks the rectangle against 65,536 cells and repeated
padding against 1 MiB before allocating output. Delimiter comparisons and
expanded array text consume the C02 work budget. Budget exhaustion aborts
recalculation without committing partial caches.

`tests/x12_text_format.rs` checks exact values, types, errors and spill
coordinates. Numeric examples use zero absolute and relative tolerance.
For each function the suite calculates a clean workbook, replaces each
formula cache with 999999, reopens, evaluates, runs incremental calculation,
edits the source, compares incremental and full results, then saves, reopens
and recalculates. **Native Windows Excel LTSC 2024 applicability, locale
parity and independent reopen remain pending** for all 19 functions.

### Date and time functions (X13, #1087)

`src/functions_x13.rs` evaluates the following scalar worksheet functions,
including case-insensitive names and the OOXML `_xlfn.` prefix. Each returns
a numeric value or an Excel error. Formatting stays with the cell.

| Functions | Result and boundaries |
| --- | --- |
| DATE, DATEVALUE, YEAR, MONTH, DAY | Whole serial or component. DATE adds 1900 to years 0–1899 and normalizes months and days. DATEVALUE validates calendar fields. |
| TIME, TIMEVALUE, HOUR, MINUTE, SECOND | Fraction of a day or component. TIME wraps nonnegative totals at midnight. Components use the nearest whole second. |
| TODAY, NOW | Whole day or day plus time from one clock sample. |
| WEEKDAY, WEEKNUM, ISOWEEKNUM | Weekday or week number. Types 1, 2 and 11–17 select week starts. WEEKDAY also supports zero-based type 3. WEEKNUM type 21 uses ISO weeks. |
| NETWORKDAYS, NETWORKDAYS.INTL | Signed inclusive count. Reversing endpoints negates the count. |
| WORKDAY, WORKDAY.INTL | Serial after a signed workday shift excluding the starting day. Zero keeps the starting day. |
| DATEDIF, DAYS, DAYS360 | Complete intervals (Y, M, D, YD, YM, MD), signed calendar days or US/European 30/360 days. DATEDIF rejects reversed inputs and borrows from the previous month for MD. |
| EDATE, EOMONTH | Shift by truncated months and clamp to the target month or select its last day. |
| YEARFRAC | Nonnegative year fraction for bases 0–4. Actual/actual uses the average year length across the calendar years touched for spans over a year. |

**Epoch and parsing.** `Workbook::with_date_system(DateSystem::Excel1904)`
creates a 1904 workbook. `date_system()` reports the epoch, including the
validated `workbookPr@date1904` flag preserved on save. Date-formatted
literal cells carry raw workbook serials. `ExcelDate::from_serial` accepts
a raw serial in the destination workbook’s system. Calendar constructors
and `from_workbook_serial` identify the source epoch so assigning a date
converts it once. Changing the workbook epoch reinterprets stored serials.
The formula evaluator treats serial zero as January day zero in 1900 and
1904-01-01 in 1904. Only the 1900 system includes 1900-02-29 (serial 60)
and the continuous Excel weekday sequence through that day. Serial inputs
outside zero through the end of 9999-12-31 produce `#NUM!`.

Parsing is locale-independent. Supported forms include year-first or
US month-first numeric dates with four-digit years, English month names
(`29-Feb-2024`, `February 29, 2024`), and `h:mm[:ss[.fraction]]` with optional
AM/PM. Date and time may be joined with a space or `T`. Invalid text and
wrong arity return `#VALUE!`. Host locale inference is outside this profile.

**Work limits.** Default weekends are Saturday and Sunday. INTL accepts
codes 1–7 and 11–17 or seven Monday-first bits (1 means weekend). Invalid
codes yield `#NUM!`. Invalid strings including `1111111` yield `#VALUE!`.
Holiday ranges and arrays are limited to 65,536 positions per call
(`#NUM!` above that), subject to the evaluator's work and materialization
budgets. Blank cells, duplicate dates and weekend holidays do not reduce
the count. Whole weeks and two searches in sorted holidays leave at most
six individual days per count. WORKDAY searches at most 22 times.

**Volatility.** Every full or incremental recalculation samples the clock
once for all TODAY and NOW calls, including defined names and spill retries.
These formulas and their dependents recalculate even without edits. Cached
values stay unchanged between calls. The default civil timezone is UTC.
For another local timezone, the caller resolves timezone and daylight saving
rules and supplies `set_local_clock(Some(local_date_time))` using a civil
`ExcelDate::from_ymd_hms` reading before calculation.
The reading is fixed until replaced or reset with
`None`. It is never serialized. No background timer runs.

`tests/x13_dates_workdays.rs` checks all 25 functions in both systems with
synthetic inputs, poisoned caches, incremental edits, full recalculation and
save/reopen. Types, errors and whole numbers are exact. Fractional results
use absolute tolerance 1e-10 and zero relative tolerance. Native Windows
Excel LTSC 2024 comparison, including locale and clock behavior, remains pending.

### Descriptive statistics and conditional counts (X14, #1088)

`src/eval.rs` retains reference types and sparse cell coordinates, including
live spill followers. `src/criteria.rs` adapts the X01 `SUMIF`/`SUMIFS` matcher
from revision `86c51dfd2`. `src/functions_x14.rs` evaluates the conditional
aggregates and statistics. This profile adds no workbook API or runtime
dependency.

- `COUNT` counts numbers and date serials in references and arrays. It
  ignores referenced errors and counts direct logical values and numeric
  text. `COUNTA` counts every non-empty value, including errors and `""`.
  `COUNTBLANK` counts absent cells, explicit blanks and `""`. The two counts
  therefore overlap on empty strings.
- `AVERAGE`, `MIN`, `MAX`, `MEDIAN`, `GEOMEAN`, `HARMEAN`, `TRIMMEAN`, `AVEDEV`,
  `DEVSQ`, `MODE.SNGL` and `MODE.MULT` skip referenced or array text,
  logicals and blanks. They coerce direct numeric text and logicals and
  propagate sample errors. `AVERAGEA`, `MINA` and `MAXA` skip blanks, count
  text in references and arrays as zero and use 1/0 for true/false. Direct
  numeric text converts to its number. Other direct text yields `#VALUE!`.
  Variadic calls accept up to 255 arguments.
- `COUNTIF`, `COUNTIFS`, `AVERAGEIF`, `AVERAGEIFS`, `MAXIFS` and `MINIFS`
  align references by relative row and column. All ranges must have the
  same shape, including an explicit `AVERAGEIF` result range. Bad shapes or
  argument lists give `#VALUE!`. The plural forms combine 1–127 range and
  criterion pairs with AND. Only selected numeric results contribute, and
  a selected result error propagates. Without a separate result range,
  `AVERAGEIF` averages its matching criteria cells.
- Criteria support `=`, `<>`, `<`, `<=`, `>` and `>=`. Text matching ignores
  case. Equality and inequality accept `*` for any sequence, `?` for one
  character and `~` to escape `*`, `?` or `~`. Numeric equality also compares
  numeric text. A blank criterion cell supplies zero. An empty string or
  `"="` matches blanks and empty strings, while `"<>"` excludes both.
  The criteria `">="` and `"<="` both match empty strings and exclude blank cells.
  Whole-column counts include implicit blanks without materializing them.
  Wildcard retries consume the evaluation work budget.
- `GEOMEAN` averages logarithms and `HARMEAN` scales reciprocals by the
  minimum. Either returns `#NUM!` for any nonpositive sample. `AVEDEV` and
  `DEVSQ` shift and scale inputs before measuring absolute and squared
  deviations from the mean. Sums use compensation. Nonfinite statistics
  return `#NUM!`. `TRIMMEAN` removes `floor(n * percent / 2)` sorted values
  from each end and returns `#NUM!` unless `0 <= percent < 1`.
- Empty numeric samples give zero for all extrema and `#DIV/0!` for
  `AVERAGE`, `AVERAGEA`, `AVERAGEIF` and `AVERAGEIFS`. They give `#NUM!` for
  `GEOMEAN`, `HARMEAN`, `TRIMMEAN`, `MEDIAN`, `AVEDEV` and `DEVSQ`.
- Both modes return `#N/A` without repeats. `MODE.SNGL` chooses the smallest
  tied mode. `MODE.MULT` returns distinct tied modes in ascending order in
  one column through C04. One mode produces a scalar even in nested calls.
  The evaluator accepts the OOXML `_xlfn.` prefix on both modes and on
  `MINIFS` and `MAXIFS`.

Run `cargo test -p setjoin-spreadsheet --test x14_stats_desc` from `server/`.
The synthetic suite checks all 23 functions with clean and poisoned XLSX
caches, incremental A1 edits, full calculation, spill recovery and save/reopen.
**Native Windows Excel LTSC 2024 parity is pending**, including per-function
empty-sample errors, tie order, criteria coercion and spilled XLSX results.

### Statistics (X15, #1089)

`src/eval/stats_var.rs` evaluates 23 functions using C02 arguments and C04
arrays. Names are case-insensitive and accept an imported `_xlfn.` prefix.
Numeric aggregates ignore referenced and array text, logicals and blanks.
`VARA`, `VARPA`, `STDEVA` and `STDEVPA` count referenced and array text as
zero and logicals as 1 or 0, skipping blanks. Direct scalar arguments follow
C02 numeric coercion across both groups. Numeric text is parsed, other text
gives `#VALUE!`, logicals become 1 or 0 and omitted arguments count as zero.
Errors propagate in argument order. Non-finite numeric results give `#NUM!`.

- `VAR.S`, `VARA`, `STDEV.S` and `STDEVA` divide the sum of squared deviations
  by `n-1`. `VAR.P`, `VARPA`, `STDEV.P` and `STDEVPA` divide by `n`. Standard
  deviations take the square root. Empty samples and fewer than two values
  for sample estimates give `#DIV/0!`. Constant data otherwise gives zero.
- The engine shifts by the midpoint of the extrema and scales by the maximum
  distance from it. It sums the normalized mean and then centered powers with
  compensation. With `m_j` the mean centered power of degree `j`, `SKEW.P`
  returns `m3 / m2^(3/2)`. `SKEW` multiplies this by `sqrt(n*(n-1))/(n-2)`.
  `KURT` returns adjusted excess kurtosis
  `(n-1)*((n+1)*m4/m2^2 - 3*(n-1))/((n-2)*(n-3))`.
  Both skew functions require at least three values and `KURT` requires four.
  Insufficient counts or zero variance give `#DIV/0!`.
  `STANDARDIZE(x,mean,sigma)` returns `(x-mean)/sigma` for positive sigma
  and `#NUM!` for zero or negative sigma.
- `PERCENTILE.INC` linearly interpolates at one-based position `1+(n-1)*k`
  for `0 <= k <= 1`. `PERCENTILE.EXC` uses `(n+1)*k` for `0 < k < 1`.
  `QUARTILE.INC` and `QUARTILE.EXC` use the corresponding rule with
  `k = trunc(quart)/4`. Negative quartiles give `#NUM!` before truncation.
  Empty data, invalid fractions and positions outside `[1,n]` give `#NUM!`.
- `PERCENTRANK.INC` uses zero-based position divided by `n-1` (zero for a
  singleton match). `PERCENTRANK.EXC` divides one-based position by `n+1`.
  Both take the first exact tie and interpolate in gaps. Outside values give
  `#N/A`. Empty data or significance below 1 gives `#NUM!`. Results truncate
  to the requested decimal places (default 3, fractional counts truncated,
  above 15 retains the binary64 result). Positions and scaled ranks within
  one relative binary64 epsilon of an integer snap to that integer.
- `RANK.EQ` gives the first rank in a tie and `RANK.AVG` the mean tied rank.
  Omitted or zero order sorts descending, any other number ascending.
  Missing values give `#N/A`. `LARGE` and `SMALL` count from the largest and
  smallest respectively. Truncated `k` outside `1..=n` gives `#NUM!`.
- `FREQUENCY(data,bins)` returns one column with one row per numeric bin
  plus a final row for values above all bins. Each observation goes to the
  smallest inclusive upper bound that contains it. Results follow input bin
  order and the first duplicate gets the count. Empty data gives zeros.
  With no numeric bins the result is a scalar count of numeric observations,
  including in nested calls. C04 owns the 65,536-cell spill limit,
  obstructions, recovery, ghost cells and `#` consumers.

`tests/x15_stats_var.rs` checks numeric results within
`1e-12 * max(1, abs(expected))`, exact errors, spill coordinates and saved
cache equality. It exercises large-offset and rescaled samples, clean and
deliberately poisoned XLSX formula caches including the input formula, an A1
edit with incremental and full recalculation, and save/reopen for all 23.
Native Windows Excel LTSC 2024 parity remains **pending**.

### Regression and forecasting (X16, #1090)

`src/eval/regression.rs` dispatches all 18 names case-insensitively, including
the OOXML `_xlfn.` prefix. The evaluator reads the current calculation overlay.
It materializes rectangular arguments in row-major order so blanks and spill
followers retain their coordinates. Date inputs use serial numbers. Errors
propagate, invalid arity gives `#VALUE!`, unequal paired lengths or incompatible
predictor dimensions give `#N/A`, and non-finite arithmetic gives `#NUM!`.

#### Paired samples and least squares

- `CORREL`, `PEARSON`, `RSQ`, `COVARIANCE.P`, `COVARIANCE.S`, `SLOPE`,
  `INTERCEPT`, `STEYX`, `FORECAST` and `FORECAST.LINEAR` keep a position
  only when both entries are numeric. Each series is shifted by its first
  observation and then the mean difference. Compensated sums accumulate
  centered products. Covariance divides by n or n−1. Correlation is clamped
  to [−1, 1] before squaring for `RSQ`. Both forecast names use the same line.
  `STEYX` sums squared residuals directly and divides by n−2 before taking the
  square root.
- Empty or all-text samples and insufficient observations give `#DIV/0!`.
  Population covariance needs one pair, `STEYX` needs three, and the other
  paired functions need two. Zero predictor variance fails division in a
  fitted line. Correlation and `RSQ` also require nonzero response variance.
  Covariance with a constant series is zero.
- `regression/least_squares.rs` implements `LINEST`, `LOGEST`, `TREND` and
  `GROWTH`. Omitted known x defaults to 1 through n. A response column takes
  predictor columns, a response row takes predictor rows, and equal-size
  inputs form a single predictor. Mixed nonnumeric matrices give `#VALUE!`.
  Log fits require positive y (`#NUM!` otherwise) and regress ln(y).
  `const` defaults to TRUE. FALSE skips centering and fixes the intercept
  at zero (a factor of one after exponentiation).
- Single-predictor fits use the centered product ratio when fitting an
  intercept. Multiple predictors use Householder QR with unit-norm columns
  and triangular back substitution. A zero column or normalized trailing
  column norm at most 32 × f64 epsilon × n fails with `#DIV/0!`. The fit needs
  at least two observations and at least as many observations as estimated
  coefficients. Redundant columns fail closed.
- `LINEST` and `LOGEST` spill slopes in reverse predictor order followed by
  the intercept. `stats` defaults to FALSE. TRUE adds four rows containing
  coefficient standard errors, R² and response standard error, F and residual
  degrees of freedom, then regression and residual sums of squares. Standard
  errors use row norms of the inverse triangular factor. `LOGEST` exponentiates
  only row one. Unused positions and the fixed intercept's standard error
  are `#N/A`. Undefined divisions are `#DIV/0!`. Residual sums of squares
  within (32 × f64 epsilon)² times the total are treated as zero.
- `TREND` and `GROWTH` predict at known x by default. Single-predictor
  predictions preserve the supplied new x shape. Multiple predictors produce
  one result per observation along the original response axis. A single
  prediction returns a scalar. C04 handles multi-cell spill placement,
  obstruction, recovery, follower invalidation and XLSX save.

#### Additive exponential smoothing

`regression/ets.rs` shares timeline preparation and a deterministic additive
error, additive trend, additive seasonality model across `FORECAST.ETS`,
`FORECAST.ETS.CONFINT`, `FORECAST.ETS.SEASONALITY` and `FORECAST.ETS.STAT`.

1. Sort numeric timestamps and combine duplicates using aggregation 1–7
   (average by default, count, count nonempty, maximum, median, minimum,
   sum). Use the smallest positive spacing as the step. Each timestamp must
   lie within 1e−7 step of its grid position. This is a fixed serial-number
   grid with no calendar-month inference. At least two observed slots are
   required. Over 30% missing slots gives `#NUM!`. Completion 1 (default)
   linearly interpolates internal gaps and extends endpoint values.
   Completion 0 fills gaps with zeros.
2. Seasonality 0 disables the seasonal term. An integer period 2–4,380
   requires two complete cycles. Mode 1 (default) and `SEASONALITY` scan
   lags 2 through min(4,380, floor(n/2)). Compare first differences at
   each lag using mean squared differences over up to 256 evenly spaced
   positions. Start with half the first-difference variance as the cutoff.
   Keep improvements greater than 1e−12 times that variance, favoring the
   shorter lag on ties. Variance at most (1e−12 × mean difference)² or
   no qualifying lag disables seasonality. `SEASONALITY` then reports 1.
3. Initialize nonseasonal level and trend from the first value and first
   difference. For period p, use the change in mean between the first two
   cycles divided by p as trend. Detrend the first cycle and use deviations
   about its mean as seasonal offsets. Start scoring after the first cycle
   (one point without seasonality). For error e = actual − (level + trend +
   seasonal offset), update level by trend + αe, trend by βe and that
   seasonal offset by γe.
4. Minimize one-step RMSE starting with the better of (0.2, 0.05, 0.1)
   and (0.8, 0.2, 0), with γ fixed at zero without seasonality. Try each
   coordinate in turn at ±0.25, halving the step after each round without
   improvement. Constrain 0 ≤ α ≤ 1, 0 ≤ β ≤ α and 0 ≤ γ ≤ 1−α. Keep only
   strict improvements. Stop at zero RMSE or 12 rounds (at most 74 fits).
5. Forecast h positive steps ahead as final level + h × trend + the
   corresponding seasonal offset. Fractional steps interpolate offsets.
   Horizons within 1e−7 of a positive integer snap to it. `CONFINT` returns
   a two-sided radius for confidence c in (0, 1), default 0.95. Multiply
   RMSE by Φ⁻¹((1+c)/2) and by the square root of
   1 + Σ(α + jβ + γ × I[p divides j])² for j from 1 to ceil(h)−1.
   The sum uses closed-form arithmetic. `ets/normal.rs` implements the
   inverse standard normal with Wichura AS 241, preserving tail precision.
6. `STAT` types 1–8 return α, β, γ, MASE, SMAPE, MAE, RMSE and timeline step.
   MASE divides MAE by mean absolute change at lag p (one without seasonality).
   Zero scale with zero error returns zero. SMAPE averages
   2 × |error| / (|actual| + |prediction|) as a fraction, counting zero/zero
   as zero. Invalid numeric options, irregular spacing and out-of-range
   horizons return `#NUM!`.

#### Bounds and evidence

Each dense input and spill is capped at 65,536 cells (`#VALUE!` for oversized
input ranges). Fits allow at most 64 predictors. ETS allows 16,384 raw and
completed slots and a horizon up to 1,000,000 steps. Exceeding these model
caps gives `#NUM!`. QR work is charged before factorization as n × p × (p+8)
plus p³ for statistics, where p is the predictor count. ETS charges for
sorting, grid expansion, lag comparisons and worst-case optimizer passes.
The existing C02 formula and run budgets still apply. Exhaustion aborts
recalculation atomically with `Error::LimitExceeded`.

Run `cargo test -p setjoin-spreadsheet --test x16_regression_forecast` from
`server/`. Synthetic numeric checks allow absolute error up to
1e−10 × max(1, |expected|). The inverse-normal unit test uses absolute error
below 1e−13. Error types, spill shapes and recalculated workbook comparisons
are exact. The integration suite corrupts every formula cache and inserts a
spurious array follower, compares clean and poisoned imports, edits A1,
compares incremental and full results and repeats after save/reopen.

**Native Windows Excel LTSC 2024 parity remains pending.** In particular,
initialization, season detection, optimizer convergence, error metrics and
confidence radii need comparison against a recorded native build. These
tolerances describe synthetic tests only.

### Continuous distributions (X17, #1091)

`src/eval/continuous.rs` accepts scalar arguments through C02 coercion,
including numeric or boolean cumulative flags. TRUE selects the CDF and
FALSE selects the density. Evaluation also recognizes the OOXML `_xlfn.`
prefix on these functions and preserves the stored formula spelling.
`src/eval/continuous/special.rs` implements the binary64 methods locally.

- `GAMMA` uses a factorial product for positive integers through 171 and
  reflection with a reduced sine argument for negative nonintegers. Zero
  and negative integers are poles. `GAMMALN` and `GAMMALN.PRECISE` require
  positive arguments. Both use the same nine-term Lanczos log gamma
  (g = 7) with one recurrence step below 0.5.
- `BETA.DIST` and `BETA.INV` use optional lower and upper bounds (defaults
  0 and 1) with lower strictly below upper. The density includes the
  reciprocal interval width. The CDF uses a modified Lentz continued
  fraction for the regularized incomplete beta, swapping shapes and
  complementing above (a+1)/(a+b+2). The inverse reflects upper tails
  before rescaling unless the quantile lies in the lower half.
- `GAMMA.DIST` and `GAMMA.INV` use shape and scale. The regularized
  incomplete gamma uses the lower power series for scaled x below
  shape + 1 and a modified Lentz fraction for the upper tail otherwise.
  Both families form densities in log space. For large arguments the
  kernels use Stirling corrections through the inverse fifteenth power
  starting at 8 and a series for ln(1+d) minus d near zero.
- Beta and gamma inverses use bracketed Newton steps with bisection on
  ordered positive floating-point representations at least every third
  step. Beta starts on [0,1]. Gamma brackets above by
  a + sqrt(2at) + t for shape a and t = -ln(1-p), evaluating the upper
  tail directly for p above 0.5. Solvers stop at adjacent floats or a
  residual within four machine epsilons of the target tail in relative
  terms. The limit is 192 steps. Series and fractions use four machine
  epsilons and at most 16,384 iterations per call. Their iterations
  count against the existing evaluation work budget.
- `NORM.S.DIST`, `NORM.DIST` and `LOGNORM.DIST` use the normal density
  `PHI` or the erfc identity with upper gamma Q(1/2,z²/2). `GAUSS` uses
  half the signed lower ratio to retain precision near zero. `NORM.S.INV`,
  `NORM.INV` and `LOGNORM.INV` use Acklam's rational approximation with
  one Halley refinement in the smaller tail. The lognormal pair applies
  the natural logarithm and its Jacobian or exponentiates the quantile.
- `EXPON.DIST` takes a rate. `WEIBULL.DIST` takes shape and scale. Both
  CDFs use `exp_m1` for small arguments. `FISHER` and `FISHERINV` use
  inverse hyperbolic tangent and hyperbolic tangent.

All five distribution inverses require 0 < p < 1, including `BETA.INV`.
Shapes, scales, rates and standard deviations must be positive. Beta
observations must lie within their bounds, lognormal observations must
be positive and gamma, exponential and Weibull observations must be
nonnegative. `FISHER` requires |x| < 1. Domain errors, poles, singular
endpoint densities, nonconvergence and nonfinite outputs give `#NUM!`.
Invalid scalar coercions give `#VALUE!`. Input errors propagate.

`tests/x17_dist_continuous.rs` checks closed forms, reference values,
symmetry, inverse round-trips and seven-point CDF derivatives with an
absolute error limit of 1e-12 times max(1, |reference|). Selected tail
and inverse checks require relative error at most 1e-12, including
p = 1e-10 and a normal round-trip at 1e-100. Upper-tail references use
the represented binary64 input. These targets cover the tested values.
Underflow or rounding to an endpoint can lose a tail entirely, so the
round-trip tolerance does not extend past representable quantiles.
Clean and deliberately poisoned XLSX packages exercise all 19 functions,
first evaluation, incremental recalculation after an A1 edit, full
recalculation and save/reopen. Native Windows Excel LTSC 2024 comparison
of values, errors and saved formulas remains pending.

### X18 statistical functions

For #1092, `src/eval/statistics.rs` accepts bare and OOXML `_xlfn.` names
case-insensitively. Calls produce scalar results. Numeric inputs and cumulative
flags use the evaluator's number and boolean coercions. Fractional worksheet
degrees of freedom and confidence sample sizes truncate toward zero and must
be at least one. Chi-square degrees may be at most 10^10 and both F degrees
must be below 10^10. Invalid numeric domains and non-finite outputs give
`#NUM!`. The cumulative flag selects the left CDF when true and density
when false. Right tails are evaluated directly when small.

- `CHISQ.DIST`, `CHISQ.DIST.RT`, `CHISQ.INV` and `CHISQ.INV.RT` use
  regularized gamma P and Q at shape df/2 and argument x/2.
  `CHISQ.TEST` sums (observed − expected)² / expected over numeric pairs
  and returns Q. Degrees are (rows − 1)(columns − 1) or length − 1 for
  a vector. Unequal shapes, empty shapes and singleton tables give `#N/A`.
  Nonpositive numeric expectations give `#DIV/0!`.
- `F.DIST`, `F.DIST.RT`, `F.INV` and `F.INV.RT` use regularized beta
  with shapes d1/2 and d2/2 and odds x·d1/d2. When the odds or their
  reciprocal would be subnormal, the density and smaller tail use the
  leading beta term in log space. Both F and chi-square
  require x ≥ 0. Their left inverses accept [0,1) and right inverses
  (0,1]. `F.TEST` uses the ratio of sample variances and twice the smaller
  tail. Either zero variance or fewer than two observations gives `#DIV/0!`.
- `T.DIST`, `T.DIST.RT`, `T.DIST.2T`, `T.INV` and `T.INV.2T` use
  symmetry and regularized beta with shapes df/2 and 1/2 and odds df/x².
  At df = 1 the Cauchy atan2 formula avoids underflow. At df ≥ 10²⁰ the
  density and tails use the standard normal limit. The two-tailed
  distribution requires x ≥ 0. The signed inverse accepts (0,1) and
  the two-tailed inverse accepts (0,1] and solves the right tail at p/2.
  `T.TEST` multiplies the right probability at |t| by the tail count
  (1 or 2). Type 1 pairs positions, skipping incomplete pairs and giving
  `#N/A` for unequal lengths. Type 2 pools sums of squared deviations.
  Type 3 uses Welch's variance and fractional Welch–Satterthwaite degrees.
  Top-level sample errors propagate before selector or length checks.
  Tail count and type truncate before validation. Insufficient samples and
  zero standard error give `#DIV/0!`.
- `CONFIDENCE.NORM` and `CONFIDENCE.T` return the right quantile at
  alpha/2 times sigma/√n for 0 < alpha < 1 and sigma > 0. Student's law
  uses n − 1 degrees and returns `#DIV/0!` at n = 1. `Z.TEST` returns the
  normal right tail at (mean − x)/(sigma/√n). An omitted sigma uses
  the sample standard deviation, giving `#DIV/0!` for one observation.
  An empty numeric sample gives `#N/A` after explicit sigma coercion.
  Nonpositive sigma gives `#NUM!`. The normal tails use gamma Q at
  shape 1/2 and argument z²/2 with sign reflection.

Samples use Welford updates relative to the first observation and divide
the sum of squared deviations by n − 1. Range and array samples ignore
text, blanks and booleans and propagate cell errors. Sparse positional
pairs use the calculation overlay so absent cells preserve alignment.

`src/eval/statistics/distribution.rs` uses binary64 and log densities.
The log-gamma kernel uses Lanczos (g = 7) below shape 12 and a Stirling
remainder through z⁻⁹ above it. Near the mode it evaluates log(1+d) − d
by series for |d| < 0.01. Gamma uses the lower series below a+1 and a
modified Lentz fraction above it. For a ≥ 10⁷ within 2% of a it uses
Temme's normal expansion with the leading correction. Beta selects the
complement above odds (a+1)/(b+1) and contracts successive even and odd
terms before modified Lentz iteration. Series and fractions stop at
4 machine epsilons relative change or 65,536 iterations. Inversion solves
the smaller tail with bracketed Newton steps and geometric or arithmetic
bisection, stopping at 8 machine epsilons relative probability error or
floating-point bracket resolution. The limit is 128 steps. Nonconvergence
gives `#NUM!` and evaluator work budget exhaustion retains C02's atomic
`LimitExceeded` behavior.

Run `cargo test -p setjoin-spreadsheet --test x18_stat_tests` from
`server/`. Synthetic references and distribution identities use 2e−12
relative tolerance, exact zeros and errors, and 2e−12 absolute tolerance
for the difference between equivalent t quantiles near zero. Clean and
poisoned XLSX caches, incremental edits to A1, full calculation and
save/reopen comparisons require identical formula text, types and values.
**Native Windows Excel LTSC 2024 parity remains pending**, including
reopen, edge-domain errors and recalculation against the same inputs.

### Discrete distributions and probability (X19, #1093)

`src/eval/discrete.rs` accepts case-insensitive names with an optional
`_xlfn.` prefix and returns scalar results. Scalar arguments use C02 number
and boolean coercion. Negative counts, including negative fractions, give
`#NUM!`. Nonnegative counts truncate toward zero before further checks.
Wrong arity and failed coercion give `#VALUE!`, input errors propagate,
and invalid domains and numeric overflow give `#NUM!`. Probabilities lie
in [0, 1] except for the stricter `BINOM.INV` bounds below. A false cumulative
flag requests the mass at the given count. A true flag sums through that count
inclusively. An omitted optional upper bound defaults to the lower bound.

- `BINOM.DIST(k,n,p,cumulative)` requires `0 <= k <= n`.
  `BINOM.DIST.RANGE(n,p,lo,[hi])` sums the inclusive interval with
  `0 <= lo <= hi <= n`. The mass is concentrated at zero when `n=0`
  or `p=0`, and at `n` when `p=1`.
- `BINOM.INV(n,p,alpha)` requires `n >= 0`, `0 < p < 1` and `0 < alpha < 1`.
  Binary search returns the smallest count whose computed CDF is at
  least alpha, with no tolerance added to the comparison.
- `POISSON.DIST(x,mean,cumulative)` requires nonnegative x and mean.
  For zero mean, the mass is 1 at x=0 and 0 at x>0. The cumulative
  probability is 1 for every nonnegative x.
- `HYPGEOM.DIST(k,m,s,n,cumulative)` draws m items from a population of
  n containing s successes. Both m and s must be in [1, n]. Even for a
  CDF, k must lie between `max(0,m+s-n)` and `min(m,s)` inclusive.
- `NEGBINOM.DIST(f,s,p,cumulative)` counts `f >= 0` failures before
  `s >= 1` successes. At p=0 every finite count has zero probability.
  At p=1 all mass is at zero failures.
- `PERMUT(n,k)` multiplies k descending factors for `0 <= k <= n`.
  `PERMUTATIONA(n,k)` computes `n^k` for nonnegative counts, including
  k greater than n. Both return 1 for zero choices, including `0^0`.
- `PROB(xs,ps,lo,[hi])` pairs numeric ranges or arrays in row order.
  Dimensions must match exactly (`#N/A`). Scalars count as 1 by 1.
  Blanks and nonnumeric items give `#VALUE!`. Every probability is checked
  even outside the selected interval. The compensated total must satisfy
  `abs(sum(ps) - 1) <= 1e-12` or the result is `#NUM!`. The result sums
  all matching probabilities without normalization, including duplicates
  and both endpoints. Reversed or empty selections return zero.

Distribution counts through `2^53 - 1` are supported (including f+s).
Binomials with `n <= 50` and `1e-5 <= p <= 1 - 1e-5` use integer
coefficients and direct powers. Other nondegenerate binomials,
Poisson, hypergeometric and negative binomial use log masses, a Stirling
expansion and compensated log-sum-exp starting at the largest included
mass. Each side stops at a log mass more than 50 below that peak. A peak
below -800 rounds the entire sum to zero. Upper binomial CDFs use the
complementary tail. Distribution sums exceeding 100,000 terms across all
probes in one call return `#NUM!`. Counts beyond the supported limit also give
`#NUM!`. The existing per-cell and recalculation budgets apply independently.

`tests/x19_dist_discrete.rs` checks numerical references at 5e-12 relative
tolerance (exact integer and error checks), bounds, cache poisoning, A1
edits, incremental and full calculation, and XLSX save/reopen. **Native
Windows Excel LTSC 2024 parity remains pending**, including the zero-mean
case, coercion, numerical rounding and file interchange.

### Cash flows, loans and rates (X20, #1094)

`src/eval/finance.rs` consumes evaluated scalar, array and reference arguments
through the ordinary dependency graph. Results are finite `f64` scalars or
worksheet errors. Scalar arguments use C02 number coercion. Bad arity and
uncoercible scalars give `#VALUE!`. Input errors propagate. Invalid numeric
domains and nonfinite results give `#NUM!` unless specified below.

- `NPV` discounts the first value by one period, then the second by two,
  across argument boundaries. A rate of −1 gives `#DIV/0!`. `IRR` and
  `MIRR` start at period zero. These three skip text, logical and blank
  entries in references and arrays, retaining numeric zero periods.
  `NPV` skips the discount calculation for a zero amount so an overflowing
  factor cannot invalidate that period. Input errors still propagate.
  Sums use Neumaier compensation. For `MIRR`, discount negative flows
  to time zero at the finance rate and compound positives to the final
  period at the reinvestment rate. Take the growth rate of the ratio
  of those magnitudes over length minus one periods. Both rates must
  exceed −1. Missing either sign gives `#DIV/0!`. `FVSCHEDULE` compounds
  the principal in order with fused multiply-add. Blanks leave the
  balance unchanged and nonnumeric schedule entries give `#VALUE!`.
- `XNPV` and `XIRR` pair numeric amounts and serials in row-major order.
  Validate truncated days with `Workbook::serial_day`, combine amounts
  on the same day and use actual days from the **first input date**
  divided by 365. Later entries can be unordered. Invalid serials give
  `#VALUE!`. Earlier days, unequal lengths, missing positions in sparse
  ranges and missing signs give `#NUM!`. `XNPV` requires a positive rate.
  `XIRR` takes an optional guess and can solve for a negative return.
- `src/eval/finance/tvm.rs` uses positive receipts and negative payments.
  For rate r, periods n and timing d, set x = ln_1p(r), q = exp(x) and
  A(n) = exp_m1(n x) / r with A(n) = n at zero. `FV`, `PV`, `PMT`,
  `NPER` and `RATE` solve
  `pv * q^n + pmt * (1 + d*r) * A(n) + fv = 0`.
  Timing must be exactly 0 (end, default) or 1 (beginning). Omitted
  balances default to zero. These functions require r > −1. `NPER`
  uses ln_1p of the relative change near unity and the linear limit
  at zero. Zero periods in `PMT` or zero rate and payment in `NPER`
  give `#DIV/0!`.
- `IPMT` and `PPMT` require a period in 1 through n. An advance payment
  has zero interest in period one. Other periods use the forward balance
  for negative rates and discounted remaining payments otherwise.
  `ISPMT` uses zero-based equal principal, `-pv*r*(n-period)/n`, with
  `#DIV/0!` for zero periods. `CUMIPMT` and `CUMPRINC` require positive
  rate, periods and present value plus `1 <= start <= end <= n`.
  Truncate validated endpoints and sum the geometric principal factors
  `q^-(n-k+1)` for ordinary payments k in constant time. Below a maximum
  log discount of 1e-4, sum the cubic expansion of one minus each
  discount for interest to avoid cancellation.
- `EFFECT` and `NOMINAL` convert positive rates with ln_1p and exp_m1
  after truncating annual frequency to an integer of at least one.
  `PDURATION` divides log(fv/pv) by ln_1p(rate). `RRI` applies exp_m1
  to log(fv/pv) divided by periods. Both require positive inputs and
  accept their XLSX `_xlfn.` spellings.

`src/eval/finance/solver.rs` solves `IRR`, `XIRR` and `RATE` in log space
from a default 10% guess. Reject guesses at or below −1, same-sign
flows, nonpositive `RATE` periods and unsolved roots with `#NUM!`.
Shift the valuation to the first or last flow to bound exponentials.
`RATE` nets endpoint payments and differentiates the geometric sum,
using its log derivative through the linear term for
`abs(x) * max(1, payment count) < 1e-5`. Try 16 Newton steps capped at
one log unit. Then search both sides of the guess for a sign change,
doubling a 0.01 log radius up to 18 times, and bisect up to 80 times.
Accept a positive finite gross magnitude with absolute residual at most
16 times machine epsilon times the sum of absolute scaled terms, and
either zero residual or a Newton correction of at most 1e-13 log units.
Try one final correction and keep it only if it improves the residual.
Each sample charges the evaluator per retained flow or once for `RATE`.
The existing atomic work limits still apply. Root selection can depend
on the guess when several solutions exist.

`cargo test -p setjoin-spreadsheet --test x20_finance_cf` exercises
synthetic reference values, sign and domain errors, tiny rates,
financial identities and clean and poisoned XLSX caches through an A1
edit, incremental and full calculation, save and reopen. Numeric checks
use `1e-10 * max(1, abs(expected))` with tiny results scaled explicitly.
Cache and formula snapshots must match exactly. Native Windows Excel
LTSC 2024 parity, including multiple-root selection and error cases,
remains pending in the authorized isolated environment.

### X21 securities functions (#1095)

`src/eval/bonds.rs` accepts scalar arguments through the existing evaluator.
Numeric dates and date cells use the workbook's epoch. Dates, frequency and
basis truncate toward zero. Negative serials, non-calendar dates (including
1900 serial 60), out-of-range schedule dates, settlement on or after maturity,
invalid domains and nonfinite results return `#NUM!`. Wrong arity and failed
numeric coercion return `#VALUE!`. Existing formula errors propagate.

`src/eval/bonds/calendar.rs` anchors `COUPPCD`, `COUPNCD`, `COUPNUM`,
`COUPDAYBS`, `COUPDAYSNC` and `COUPDAYS` at maturity. Frequency 1, 2 or 4
gives steps of 12, 6 or 3 months. A month-end anchor always selects month
end. Other anchors clip the original day only in months that require it.
The previous coupon includes settlement itself. The next coupon and the
count of remaining payments exclude settlement.

| Basis | Day count | Days per coupon period |
| --- | --- | --- |
| 0 (default) | US 30/360. Change a starting 31 or last day of February to 30. Change an ending 31 to 30 if the adjusted start is 30. Change the end to 30 when both dates end February. | 360 / frequency |
| 1 | Actual/actual | Actual serial difference between adjacent coupons |
| 2 | Actual/360 | 360 / frequency |
| 3 | Actual/365 | 365 / frequency |
| 4 | European 30/360. Cap both days at 30. | 360 / frequency |

For bases 0 and 4 the day count is 30 times the month difference plus the
adjusted day difference. Count each side of settlement directly using the
selected basis. Month-end adjustments on bases 0 and 4 and actual days on
bases 2 and 3 can make the sum differ from the nominal coupon length. A
single payment with zero days remaining has zero duration and no unique
yield (`#NUM!`).

For annual fractions without a coupon schedule, basis 1 uses the calendar year's length
within one year, 366 for a cross-year interval of at most a year containing
February 29 (365 otherwise), and the mean length of all calendar years
touched for longer terms. Other bases use 360 except basis 3, which uses 365.

- `PRICE` and `YIELD` use clean prices per 100 face value, compound coupon
  discounting and simple interest for a single remaining payment. `DURATION`
  weights payment times in years by present value. `MDURATION` divides that
  result by `1 + yield / frequency`.
- `ODDFPRICE` and `ODDFYIELD` require issue before settlement and a first
  coupon after settlement on the maturity schedule, strictly before maturity.
  `ODDLPRICE` and `ODDLYIELD` anchor at the last interest date before
  settlement and discount one final payment using simple interest. For
  coupon amounts, accrued interest and odd-last payment time, basis 1 sums
  each interval's actual days divided by its quasi-coupon length. Each full
  period contributes one. Bases 0, 2, 3 and 4 divide the entire interval's
  day count by the fixed coupon length. Odd-first discount time uses
  `N_q + DSC/E`, the whole periods from the next scheduled coupon to first
  interest plus days to the next coupon divided by the current period length.
- `src/eval/bonds/valuation.rs` inverts all three price functions on
  nonnegative yields. A zero-yield price bounds the target. At most 64
  upper-bound probes starting at 1 and doubling bracket the root, followed
  by at most 100 bisections. An exact price match ends the search. Otherwise
  the best candidate must reprice within `1e-13 * target`. Unbracketed or
  unconverged solves return `#NUM!`. Iterations and duration payments charge
  the evaluator's work budget.
- `PRICEDISC`, `YIELDDISC`, `DISC`, `INTRATE`, `RECEIVED` and `ACCRINTM`
  use annual fractions. For distinct dates with zero 30/360 days,
  `PRICEDISC` returns redemption and `RECEIVED` returns investment.
  `YIELDDISC`, `DISC` and `INTRATE` return `#NUM!` because they divide by
  the year fraction. `PRICEMAT` and `YIELDMAT` use the settlement-to-maturity
  year denominator for all three intervals. `ACCRINT` anchors at first
  interest and accrues from issue unless the method is false and settlement
  follows first interest, in which case accrual starts at first interest.
  Both accrued-interest functions default omitted par to 1,000.
- `TBILLPRICE` and `TBILLYIELD` use actual days over 360, with maturity
  through the first calendar anniversary. `TBILLEQ` annualizes on 365 days
  through day 182. Longer terms use the positive semiannual equivalent root
  on 365 days (366 for a 366-day bill).

Run `cargo test -p setjoin-spreadsheet --test x21_bonds` from `server/`.
The tests check repricing at the solver tolerance, other numeric examples
within `1e-10 * max(1, abs(expected))`, and exact error and workbook
snapshots. They compare clean and poisoned XLSX caches, A1 edits, incremental
and full recalculation, and save/reopen for all 26 functions. **Native
Windows Excel LTSC 2024 parity remains pending**, including month ends,
odd coupons, day-count boundaries, errors and the cache handoff.

### Depreciation and currency conversion (X22, #1096)

`src/eval/financial.rs` and `src/eval/financial/french.rs` use the existing
scalar conversions, error propagation and dependency graph. Calls with invalid
arity, multi-cell arguments or failed coercion return `#VALUE!`. Non-finite
results return `#NUM!`. Omitted optional parameters take their defaults.
Each iterative VDB or AMORDEGRC step consumes evaluation work. Exceeding the
budget aborts recalculation before any cache is committed.

- `SLN(cost,salvage,life)` divides the depreciable amount by life, with
  `#DIV/0!` for zero life. `SYD(cost,salvage,life,per)` weights that amount
  by `2*(life-per+1)/(life*(life+1))`. Nonpositive life or period and
  periods past life return `#NUM!` for SYD.
- DB, DDB and VDB coerce arguments left to right before checking numeric
  domains, so a later argument error takes precedence over an invalid cost,
  salvage or life. Negative cost or salvage, nonpositive life or factor
  and invalid schedules return `#NUM!`.
  `DB(cost,salvage,life,period,[month])` rounds
  `1-(salvage/cost)^(1/life)` to three decimals before applying it to book
  value. Zero cost returns zero. Period and month truncate to integers.
  Month defaults to 12 and must be 1 through 12. Period 1 uses month/12.
  Only a partial first year permits the extra period through life + 1,
  which uses (12-month)/12.
- `DDB(cost,salvage,life,period,[factor])` uses the opening book value for
  period 1 through life times the lesser of factor/life and 1, limited to
  the nonnegative balance above salvage. Factor defaults to 2 here and in
  `VDB(cost,salvage,life,start,end,[factor],[no_switch])`. VDB uses
  `0 <= start <= end <= life`, prorates each period by its overlap with
  the interval and carries the full charge into the next period. Unless
  no_switch is true, the first higher straight-line charge fixes the
  remaining schedule at the balance above salvage divided by remaining life.
- `AMORLINC(cost,purchase,first_close,salvage,period,rate,[basis])` and
  `AMORDEGRC` with the same arguments take whole workbook serial days.
  Invalid dates, reversed dates, salvage outside zero through cost, negative
  periods, nonpositive rates and unsupported bases or coefficient tiers
  return `#NUM!`. Period and basis truncate to integers. Period 0 uses
  the fraction from purchase to first close. Bases are US 30/360 (0,
  default), actual/actual (1), actual/365 (3) and European 30/360 (4).
  Both functions reject actual/360 (2) with `#NUM!`.
  Actual/actual uses calendar year length, leap-day inclusion
  across a year boundary or mean year length for spans over a year.
  Changing `date1904` dirties all formulas and drops caches on save until
  recalculation.
- AMORLINC uses cost times rate, retaining fractional amounts and limiting
  the last charge to the residual above salvage. AMORDEGRC multiplies rate
  by 1.5 for lives of 3 through 4, 2 for 5 through 6 and 2.5 above 6,
  using life = 1/rate. After period 0, each rounded declining charge
  reduces the balance above salvage. If the charge would make that balance
  negative, that period returns half its opening book value rounded to
  whole units, even if this exceeds the balance. Later periods return zero.
  With zero salvage, declining charges continue until they round to zero.
- `DOLLARDE(amount,fraction)` and `DOLLARFR(amount,fraction)` keep the
  integer part and rescale the signed remainder between the truncated
  denominator and the smallest power of ten at least that large. Negative
  fractions give `#NUM!` and a truncated zero gives `#DIV/0!`.
- `EUROCONVERT(amount,source,target,[full_precision],[triangulation_precision])`
  uses case-insensitive codes and fixed units per EUR under EC 2866/98
  and subsequent accessions. The table in `currency` covers EUR, DEM, FRF,
  ITL, ESP, NLG, BEF, ATS, PTE, FIM, IEP, LUF, GRD, SIT, CYP, MTL, SKK, EEK,
  LVL, LTL and HRK. Unknown codes or a supplied precision other than an
  integer of at least 3 give `#VALUE!`. Equal codes preserve the amount.
  Divide by the source rate, then multiply by the target rate. Only between
  two non-EUR currencies does a supplied precision round the intermediate
  EUR amount to that many decimal places. By default the intermediate stays
  unrounded. Full precision skips final rounding only. Otherwise round to
  whole units for BEF, LUF, ITL, ESP, PTE and GRD and two decimals for all others.
  Rounding uses nearest with ties away from zero.

`tests/x22_deprec_currency.rs` compares numbers within
`max(1e-10, abs(expected)*1e-12)` and checks formula text, value types and
error literals exactly. It covers monetary identities, all fixed rates,
clean and forged XLSX caches, A1 edits, incremental and full recalculation,
save/reopen and work limits. **Native Windows Excel LTSC 2024 parity remains
pending** on the isolated reference host, including French terminal periods,
day-count edge cases, fractional schedules and triangulation. Excel may
require the Euro Currency Tools add-in for EUROCONVERT. Its activation and
supported code list can vary by installation. Setjoin evaluates the plain
function locally without loading an add-in or fetching rates.

### X23 engineering functions

`src/eval/engineering.rs` implements 20 scalar functions for #1097. They use
the C02 dependency graph, argument evaluation and cache rules. Function names
are case-insensitive, including XLSX `_xlfn.BIT*` calls. Wrong argument counts
and multi-cell scalar arguments give `#VALUE!`.

| Input | Functions | Signed range |
| --- | --- | --- |
| Binary | `BIN2DEC BIN2HEX BIN2OCT` | −512 through 511 |
| Octal | `OCT2BIN OCT2DEC OCT2HEX` | −536870912 through 536870911 |
| Hexadecimal | `HEX2BIN HEX2DEC HEX2OCT` | −549755813888 through 549755813887 |
| Decimal | `DEC2BIN DEC2HEX DEC2OCT` | Truncate toward zero, then enforce the destination range |

For binary, octal and hexadecimal inputs, blank cell references count as zero
and explicit empty text gives `#NUM!`.
Base strings take one through ten digits, including leading zeros. Hex input
accepts either case. The sign bit belongs to the full 10-, 30- or 40-bit
word. Invalid digits, length or narrowing give `#NUM!`. Decimal results are
numbers. Other results are uppercase text. Errors in `places` propagate and
multi-cell ranges give `#VALUE!` even for negative results. Negative results
always use ten two's-complement digits regardless of the scalar width.
For zero or positive results, `places` truncates toward zero before validation.
The zero-padded width must be 1 through 10 and fit all digits or the result
is `#NUM!`.

`BITAND BITOR BITXOR BITLSHIFT BITRSHIFT` take unsigned integers from 0
through 281474976710655. Shift counts are integers from −53 through 53.
Negative counts reverse direction. Fractional operands, out-of-range inputs
and results exceeding 48 bits give `#NUM!`.

`DELTA` tests exact equality and `GESTEP` tests greater than or equal. Both
return numeric 1 or 0 and default the second argument to zero. Numeric text
uses C02 number parsing. Booleans and nonnumeric text give `#VALUE!` for
these comparisons.

#### CONVERT unit table

`CONVERT(number, from_unit, to_unit)` matches the following case-sensitive
symbols without trimming. Whole symbols take precedence over prefixes.
Unknown units and incompatible families give `#N/A`, even when both unknown
names are identical. A non-finite result gives `#NUM!`. The first column
names each reference scale used by `src/eval/engineering/units.rs`.

| Family (reference) | Symbols accepting decimal prefixes | Unprefixed only |
| --- | --- | --- |
| Mass (g) | `g u` | `sg lbm ozm grain cwt shweight uk_cwt lcwt hweight stone ton uk_ton LTON brton` |
| Distance (m) | `m ang ly pc parsec` | `mi survey_mi Nmi in ft yd ell Picapt Pica pica` |
| Time (s) | `s sec` | `yr day d hr mn min` |
| Pressure (Pa) | `Pa p atm at mmHg Torr` | `psi` |
| Force (N) | `N dyn dy pond` | `lbf` |
| Energy (J) | `J e c cal eV ev Wh wh` | `HPh hh flb BTU btu` |
| Power (W) | `W w` | `HP h PS` |
| Magnetism (T) | `T ga` | |
| Temperature (K) | `K kel` | `C cel F fah Rank Reau` |
| Volume (m³) | `l L lt` and cubes of `m ang ly` | `tsp tspm tbs oz cup pt us_pt uk_pt qt uk_qt gal uk_gal barrel bushel` and cubes of `ft in mi Nmi Picapt Pica pica yd` |
| Area (m²) | `ar` and squares of `m ang ly` | `uk_acre us_acre ha Morgen` and squares of `ft in mi Nmi Picapt Pica pica yd` |
| Information (bit) | `bit byte` | |
| Speed (m/s) | `m/h m/hr m/s m/sec` | `admkn kn mph` |

Append `2` or `^2` for squares and `3` or `^3` for cubes. The exponent
includes the prefix, so `cm3` means 10⁻⁶ m³. Liter prefixes apply once.
One year is 365.25 days. `Pica` and `Picapt` are 1/72 inch and `pica` is
1/6 inch. `gal` is the US liquid gallon. At 0 °C the readings are 32 °F,
273.15 K, 491.67 Rank and 0 Reau.

Use at most one prefix. Decimal prefixes in descending powers of ten are
`Y Z E P T G M k h da d c m u n p f a z y` with exponents
`24 21 18 15 12 9 6 3 2 1 -1 -2 -3 -6 -9 -12 -15 -18 -21 -24`.
`e` also denotes 10. Information alone accepts binary prefixes
`ki` or `Ki`, then `Mi Gi Ti Pi Ei Zi Yi` for powers of two from 10 to
80 in steps of 10.

Run `cargo test -p setjoin-spreadsheet --test x23_eng_conv` from `server/`.
The suite checks reference values and nested inverse conversions with
absolute error at most `1e-12 * max(1, abs(expected))`. Tests near absolute
zero use a relative error limit of `1e-12` for nonzero Kelvin and Rankine
conversions so rounding to zero fails. Base text, integer results, errors
and workbook cache comparisons are exact. All 20 functions run against clean
and deliberately poisoned XLSX caches, an A1 edit, incremental and full
recalculation, and save/reopen. Native Windows Excel LTSC 2024 parity remains
pending, including unit factors, aliases, prefix acceptance, coercion and
saved workbook recalculation.

### X24 engineering functions (#1098)

`src/eval/engineering.rs` and its `bessel.rs` and `complex.rs` children use
Rust `f64` arithmetic with no new dependencies. Formula names are case
insensitive and the 34 functions accept the OOXML `_xlfn.` prefix. The core
evaluator also accepts zero-argument `PI()` for radian expressions.
Normal scalar coercion applies to numeric arguments. Errors propagate,
wrong arity returns `#VALUE!` and non-finite results return `#NUM!`.

- `ERF`, `ERF.PRECISE`, `ERFC` and `ERFC.PRECISE` share a kernel.
  Only `ERF(a,b)` accepts a second argument and subtracts `ERF(a)` from
  `ERF(b)` in that order. For `a = abs(x) < 1.25`, sum the positive
  lower incomplete gamma series starting at 1 with multiplier
  `a²/(k+1/2)`, then multiply by `2a exp(-a²)/sqrt(pi)`. Stop below
  one machine epsilon relative to the sum or after 64 terms. From 1.25
  to 28 compute the complement directly by modified Lentz iteration for
  the upper incomplete gamma fraction. Its denominators start at
  `a²+1/2` and increase by 2, with numerators `k(1/2-k)`. Stop within
  two epsilons of unit update or after 256 steps. A fused multiply-add
  retains the square's rounding residual in the exponential. The positive
  tail rounds to zero at and above 28. Use odd symmetry for erf and
  `erfc(-a) = 2-erfc(a)`.
- `BESSELI`, `BESSELJ`, `BESSELK` and `BESSELY` reject negative orders
  before truncation. The implementation bounds truncated orders at 100,000
  and charges `128+4n` work units for nonzero arguments. Larger orders and
  nonpositive K/Y arguments return `#NUM!`. I and J use integer parity
  for negative arguments and return 1 at zero only for order zero.
  For `x = abs(argument) > 2n+750`, I overflows and K underflows.
  I and small-argument J (`x < 2`) use the series starting at
  `(x/2)^n/n!` with successive factor `±x²/(4k(n+k))`, positive for I.
  Rescale the prefactor in powers of 2^512 and stop at relative machine
  epsilon or `floor(x)+64` updates. Below 2, Y and K use logarithmic
  order-zero series with harmonic-number corrections and their negative
  derivatives for order one.
- For `x >= 2` the order-zero and order-one seeds come from the Laplace
  integral for `exp(z) sqrt(2z/pi) K_v(z)`. Integrate
  `exp(-t) t^(v-1/2) (1+t/(2z))^(v-1/2) / Gamma(v+1/2)` after substituting
  `t=u²`, with trapezoidal spacing 1/8 from 0 through 6.5 and half weight
  at zero. Use `z=x` for K and `z=-ix` for the Hankel function J+iY,
  rotating the phase after evaluating sin and cos of x. Recur forward
  for K, Y and J with `n <= x`. K defers `exp(-x)` and transfers factors
  of `exp(-350)` during scaling. For J above the turning point, use
  Miller backward recurrence starting at `n+32+ceil(16 cbrt(x))`,
  rescaling by 2^512 and normalizing against the larger absolute seed.
- `COMPLEX` defaults to lower-case `i` and also accepts `j`. Complex
  operands accept numbers, blanks as zero, and finite decimal or exponent
  text with no whitespace. A sign after e/E belongs to the exponent.
  Bare `i`, `+j` and `-i` denote signed units. Invalid text gives `#NUM!`.
  An invalid constructor suffix or conflicting explicit units give
  `#VALUE!`. Pure reals have no unit preference. Results use shortest
  round-tripping decimal text for both components, suppress zero parts
  and unit coefficients, and render zero as `0`. `IMSUM` and `IMPRODUCT` fold 1–255 arguments
  including ranges and arrays, skipping empty range elements. `IMSUB`,
  `IMCONJUGATE` and `IMDIV` use rectangular arithmetic, with division
  normalized by the larger absolute divisor component.
- `IMREAL`, `IMAGINARY`, `IMABS` (hypot) and `IMARGUMENT` (atan2 in
  `(-pi,pi]`) return numbers. `IMLN`, `IMLOG2` and `IMLOG10` use
  the principal argument and log modulus divided by the natural log of
  the base. For largest absolute component in [0.5,1.25], use
  `log1p(re²+im²-1)/2` with fused subtraction on the larger square.
  Otherwise factor out the larger component. `IMEXP` uses polar form.
  `IMSQRT` scales before computing the larger root component and recovers
  the other by division. `IMPOWER` uses that root for 0.5, repeated
  squaring for integer magnitude through u32::MAX and principal polar
  powers otherwise. Division by zero, argument or log of zero and zero
  raised to a nonpositive exponent return `#NUM!`.
- `IMSIN`, `IMCOS`, `IMSINH` and `IMCOSH` use the rectangular sine
  and cosine identities, rotating by i for hyperbolic functions.
  `IMTAN`, `IMCOT`, `IMSEC`, `IMCSC`, `IMSECH` and `IMCSCH` use
  quotients or reciprocals. Above imaginary magnitude 350 after rotation,
  factor out the growing exponential and omit the negligible decaying
  term. Exact zero denominators give `#NUM!`. On the pole axis at
  absolute angles of at least one radian, treat absolute sine or cosine
  within eight machine epsilons of zero as singular.

`tests/x24_eng_complex.rs` checks error-function references through
`ERFC(26)` at 1e-14 relative tolerance and the complement identity within
two machine epsilons. Bessel reference tolerances are 2e-13 relative,
5e-13 for large I/K and 5e-13 absolute for the normalized order-100,000
Wronskian. Complex transcendental components at 1+2j use 2e-14 absolute
and the five complex identity residuals use 5e-14 absolute. Near-pole
checks allow up to 1e-12 relative. Strings, errors, formula text and
stored caches compare exactly. The synthetic XLSX covers all 34 functions,
clean and deliberately poisoned caches, direct evaluation, an A1 edit,
incremental and full recalculation and save/reopen. **Native Windows
Excel LTSC 2024 parity remains pending**, including text formatting,
domain errors and numerical agreement on these fixtures.

### Information and sheet attributes (X25, #1099)

`src/eval/info.rs` uses the workbook, formula location and current calculation
overlay. It never reads the filesystem, environment, OS, user identity, machine
name, memory statistics or server configuration. Selectors are case-insensitive.
Imported formula caches remain untrusted until recalculation.

- `CELL(key, reference)` uses the upper-left cell. `address` gives absolute
  A1 text such as `$AA$7` without any sheet, workbook or path prefix.
  `row` and `col` are one-based. `contents` gives the evaluated value, with
  blanks as zero and dates as serials. `type` gives `b` for a blank, `l` for
  text and `v` otherwise. `filename` always gives empty text, including after
  open, save and reopen. This models an unsaved workbook.
- `CELL("format", reference)` returns a classification only. Supported codes
  include fixed (`F0`, `F2`), grouped (`,0`, `,2`), dollar currency (`C0`,
  `C2`), percent (`P0`, `P2`), scientific (`S2`) and common date and time
  patterns (`D1`–`D9`). A red negative section adds `-`, and parentheses
  add `()`. General and unrecognized formats give `G`. Custom and localized
  format parity is limited to the patterns in `format_code`.
- Without a reference, `CELL` uses the formula cell for coordinates and
  formatting because there is no interactive selection. `filename` still
  gives empty text. Omitted-reference `contents` and `type`, unsupported
  selectors and non-reference arguments give `#VALUE!`. A broken reference
  gives `#REF!`.
- `INFO("numfile")` counts worksheets in this workbook alone.
  `INFO("recalc")` returns `Manual` for the active manual mode and
  `Automatic` otherwise. All other selectors, including `directory`, `origin`,
  `osversion`, `release`, `system`, `memavail`, `memused` and `totmem`, give
  `#VALUE!`. No host fallback exists.
- `SHEET()` gives the caller's one-based position. A reference selects its
  sheet and a text name uses case-insensitive lookup (unknown gives `#N/A`).
  `SHEETS()` counts workbook sheets. A valid single-sheet reference gives
  one and an invalid reference gives `#REF!`. The existing external and 3D
  reference restrictions still apply. `ISREF` recognizes cells, ranges and
  live spill references, including named references. Computed arrays and
  literals give false. `ISFORMULA` inspects the first referenced cell's
  formula and rejects non-references with `#VALUE!`.
- `NA()` returns `#N/A`. `ERROR.TYPE` assigns 1 through 9 in order to
  `#NULL!`, `#DIV/0!`, `#VALUE!`, `#REF!`, `#NAME?`, `#NUM!`, `#N/A`,
  `#GETTING_DATA` and `#SPILL!`. Other inputs give `#N/A`. `ISERROR` recognizes all
  supported errors, `ISERR` excludes `#N/A`, and `ISNA` recognizes only
  `#N/A`. Internal cycles bypass these handlers and retain C02 reporting.
- `TYPE` returns 1 for numbers and blanks, 2 for text, 4 for logicals,
  16 for errors and 64 for arrays and multi-cell ranges. `N` preserves
  numbers, serials and errors, converts true to one and other values to
  zero. `ISBLANK`, `ISLOGICAL`, `ISNUMBER`, `ISTEXT` and `ISNONTEXT` inspect
  the value without coercion. Empty text is text. `ISEVEN` and `ISODD`
  reject logicals with `#VALUE!` and truncate numeric inputs toward zero.

`tests/x25_info.rs` covers clean and deliberately poisoned XLSX caches,
A1 edits, incremental and full recalculation, metadata edits, cycle recovery
and save/reopen. **Native Windows Excel LTSC 2024 parity is pending.**

### Database functions (X26, #1100)

`src/eval/database.rs` implements `DCOUNT`, `DCOUNTA`, `DGET`, `DAVERAGE`, `DMAX`,
`DMIN`, `DSUM`, `DPRODUCT`, `DSTDEV`, `DSTDEVP`, `DVAR` and `DVARP`. Each call
requires exactly `(database, field, criteria)`. Both ranges must have a header
row and at least one further row. Scalars or array constants in place of
ranges, missing arguments, header-only ranges and invalid fields give
`#VALUE!`. Database headers must be nonempty text. A field is an integer
from 1 through the database width or a case-insensitive header name. Duplicate
labels resolve to the **first** column for both field selection and criteria.
An index can select a later duplicate. The evaluator reads actual coordinates
through the calculation overlay, including absent cells, and tracks the
entire input ranges.

For whole columns and bounded databases, evaluation visits the sorted union
of stored worksheet rows and rows covered by intersecting live spills below
the header. Each row contributes at most once. The work budget covers spill
inspection, row visits and cell comparisons. Only `DGET` needs the count of
remaining absent records. It tests one all-empty record against the criteria
and applies the result to all gaps. A single matching absent record alone
returns a blank. Two such matches, or one alongside a stored or spilled match,
give `#NUM!`.

Criteria are compiled once per call, with a limit of 65,536 grid cells
(`#VALUE!` beyond it). Each row after the labels is an alternative. All
nonblank tests in that row must pass, including repeated columns for bounds
on the same field. Blank tests impose no constraint, so a wholly blank row
accepts every record. A record counts once even if several rows match.
Unknown labels return `#VALUE!`. An empty label is allowed over unused cells.
Formulas producing ordinary criteria such as `="<="&A1` under known labels
work. Excel's computed criteria that rebind relative formula references per
record under a blank or unrelated label are unsupported. Nonempty tests under
an empty label return `#VALUE!`.

- Numbers and booleans test equality by type. Numeric text uses the evaluator's
  finite number and percent parser. Comparisons accept `=`, `<>`, `<`, `<=`,
  `>` and `>=`. Ordering requires matching types, so an empty cell never passes
  `>=0` or `<=0`. A different type compares unequal. Bare `=` and `<>` test
  blank and nonblank respectively, treating zero-length text as blank.
- A boolean cell tests boolean equality. After a comparison operator, the
  evaluator trims the operand and recognizes `TRUE` and `FALSE` regardless of
  ASCII case. This also applies to formula results such as `="="&A2` when A2
  is boolean. `FALSE` sorts before `TRUE`. For example, `<>TRUE` matches false,
  numbers, text and blanks, and excludes true and errors. Without an operator,
  the text strings `TRUE` and `FALSE` remain text prefixes.
- Plain text matches a case-insensitive prefix. Use `=Apple` for equality
  or `<>Apple` to exclude that exact value. Wildcard patterns match the
  entire text with `*` for zero or more characters, `?` for one and
  `~*`, `~?`, `~~` for literals. Folding uses Unicode lowercase and ordering
  uses lexical comparison without locale rules. Wildcard retries and record
  comparisons consume the normal work budget. Exhaustion aborts recalculation
  atomically.
- Errors in headers, the field or criteria propagate. Errors in a record's
  filter column fail ordinary tests but count as nonblank. Unselected
  target errors are ignored. `DCOUNT` counts numbers including date serials.
  `DCOUNTA` counts every present value including booleans, empty text and
  errors. Both return zero on no matches.
- `DGET` returns the unique target value, including errors (a blank gives
  zero as a final result). No matching record gives `#VALUE!`. Multiple
  matching records give `#NUM!`, regardless of target type.
- Numeric aggregates skip blanks, text and booleans and propagate matching
  target errors. With no numbers, `DSUM`, `DMIN`, `DMAX` and **`DPRODUCT`
  return zero**, including when no rows match. `DAVERAGE`, `DVARP` and
  `DSTDEVP` require one number. Sample `DVAR` and `DSTDEV` require two.
  Insufficient numbers give `#DIV/0!` and nonfinite results give `#NUM!`.

`tests/x26_database.rs` covers synthetic clean and poisoned XLSX caches,
incremental recalculation after editing A1, full recalculation and save/reopen.
**Native Windows Excel LTSC 2024 parity remains pending**, including empty
`DPRODUCT`, `DGET` errors, computed criteria, wildcard and error-cell behavior.

### Legacy statistics and rounding (X27, #1101)

`eval/legacy.rs` dispatches these compatibility names after normal argument
evaluation. The successor names below identify the intended semantics.
The implementation does not require those functions to exist on this branch.

| Legacy signature | Successor and compatibility behavior |
| --- | --- |
| `BETADIST(x,alpha,beta,[A],[B])` | `BETA.DIST` with cumulative fixed to TRUE. Arguments four and five are bounds, defaulting to 0 and 1. There is no PDF flag. |
| `BETAINV(p,alpha,beta,[A],[B])` | `BETA.INV` on the same optional interval. |
| `BINOMDIST(k,n,p,cumulative)` | `BINOM.DIST` with integer successes and trials. FALSE selects mass and TRUE selects cumulative probability. |
| `CRITBINOM(n,p,alpha)` | `BINOM.INV`, the smallest success count whose CDF reaches alpha. Both p and alpha must be strictly between 0 and 1 or the result is `#NUM!`. |
| `EXPONDIST(x,lambda,cumulative)` | `EXPON.DIST` with rate lambda and a required density/CDF flag. |
| `GAMMADIST(x,alpha,beta,cumulative)`, `GAMMAINV(p,alpha,beta)` | `GAMMA.DIST` and `GAMMA.INV` with shape alpha and scale beta. Only the forward call takes a density/CDF flag. |
| `HYPGEOMDIST(sample_s,number_sample,pop_s,number_pop)` | Four arguments only. `HYPGEOM.DIST` with cumulative fixed to FALSE (mass). |
| `NEGBINOMDIST(number_f,number_s,prob_s)` | Three arguments only. `NEGBINOM.DIST` with cumulative fixed to FALSE (mass). |
| `POISSON(x,mean,cumulative)` | `POISSON.DIST` with the required mass/CDF flag. |
| `LOGINV(p,mean,sd)`, `LOGNORMDIST(x,mean,sd)` | `LOGNORM.INV` and CDF-only `LOGNORM.DIST`. Mean and SD describe the logarithm. |
| `NORMDIST(x,mean,sd,cumulative)`, `NORMINV(p,mean,sd)` | `NORM.DIST` with a required density/CDF flag and `NORM.INV` for the lower-tail quantile. |
| `NORMSDIST(z)`, `NORMSINV(p)` | One argument each. Standard normal CDF only (`NORM.S.DIST` with TRUE) and `NORM.S.INV`. |
| `WEIBULL(x,alpha,beta,cumulative)` | `WEIBULL.DIST` with shape, scale and a required density/CDF flag. |
| `CHIDIST(x,df)`, `CHIINV(p,df)` | Right-tail `CHISQ.DIST.RT` and `CHISQ.INV.RT`. |
| `FDIST(x,df1,df2)`, `FINV(p,df1,df2)` | Right-tail `F.DIST.RT` and `F.INV.RT` in numerator/denominator order. |
| `TDIST(x,df,tails)` | Negative x gives `#NUM!`. One tail means `T.DIST.RT`, two means `T.DIST.2T`. |
| `TINV(p,df)` | `T.INV.2T`, with `0 < p <= 1` and nonnegative result. `T.INV` uses a different tail. |
| `CONFIDENCE(alpha,sd,size)` | `CONFIDENCE.NORM`, the normal interval half-width using population SD. |
| `CHITEST(actual,expected)`, `FTEST(a,b)` | `CHISQ.TEST` uses rectangular dimensions for degrees of freedom. Matching ranges with no numeric pairs give `#DIV/0!`. `F.TEST` compares sample variances with a two-sided probability. |
| `TTEST(a,b,tails,type)` | `T.TEST` with one or two tails. Types 1, 2 and 3 select paired, pooled and Welch tests respectively. |
| `ZTEST(array,x,[sigma])` | `Z.TEST` gives a one-sided upper-tail probability. Explicit sigma ≤ 0 gives `#NUM!`. Omitting sigma uses sample SD, so a singleton or zero sample variance gives `#DIV/0!`. An empty sample gives `#N/A`. |
| `COVAR(a,b)` | `COVARIANCE.P` divides by the number of numeric pairs. |
| `MODE(values...)` | `MODE.SNGL` returns the first tied mode or `#N/A` without repeats. |
| `PERCENTILE(array,k)`, `QUARTILE(array,quart)` | `PERCENTILE.INC` and `QUARTILE.INC` interpolate with both endpoints included. |
| `PERCENTRANK(array,x,[significance])` | `PERCENTRANK.INC` uses the first matching position and truncates to three decimals by default. |
| `RANK(number,ref,[order])` | `RANK.EQ` gives ties the same rank. Default or zero order ranks largest first. |
| `STDEV(values...)`, `VAR(values...)` | `STDEV.S` and `VAR.S` use the sample divisor n−1. |
| `STDEVP(values...)`, `VARP(values...)` | `STDEV.P` and `VAR.P` use the population divisor n. |
| `CEILING(number,significance)`, `FLOOR(number,significance)` | Two required arguments. The sign of significance controls direction, unlike `.PRECISE` and the optional mode of `.MATH`. |

The rounding profile returns zero for a zero number, including (0,0).
For nonzero numbers, zero significance gives zero for `CEILING` and
`#DIV/0!` for `FLOOR`. Positive numbers with negative significance give
`#NUM!`. For −3 and +2, ceiling gives −2 and floor gives −4. For −3 and
−2, ceiling gives −4 and floor gives −2.

Negative counts and negative `QUARTILE` indices give `#NUM!` before
truncation, including fractions between −1 and 0. Nonnegative counts,
quartile indices and worksheet degrees of freedom truncate toward zero. Array
statistics use the evaluator's numeric reference filtering. Paired operations
materialize both rectangles under the existing array limits to retain blank
positions. The incomplete beta and gamma routines have a 4,096-step limit.
`BINOMDIST` and `CRITBINOM` use incomplete beta for the CDF when either
power at the cutoff falls below 1e-290, even for 53 or fewer trials. This
preserves subnormal probabilities when a power alone would underflow.
Student t and F right tails use log ratios and evaluate the leading
incomplete beta term in log space when the correction is below machine
precision. `TINV` and `FINV` use the same tails across the full finite
positive range. Inverse searches bisect ordered floats in at most 63 steps.
Nonconvergence and nonfinite results give `#NUM!`. Any consolidation with X14–X20 must
preserve these signature and tail checks.

Run `cargo test --locked --offline -p setjoin-spreadsheet --test x27_legacy_compat`
for synthetic clean and forged XLSX caches, edits to A1, incremental and full
recalculation and save/reopen. **Native Windows Excel LTSC 2024 parity is
pending**, including rounding at zero, distribution boundaries and test errors.

### Web, network and external add-in formulas (X28, #1102)

`src/eval/external.rs` handles these case-insensitive names, including the
OOXML `_xlfn.` prefix. The evaluator has no transport, DNS, host command,
native loader, COM, RTD server or market-data provider. Only the first two
rows calculate local data. The six blocked functions are unsupported for
external execution and do not count as calculated parity passes.

| Function | Classification | Result for supported argument shapes |
| --- | --- | --- |
| `ENCODEURL(text)` | Local | RFC 3986 percent-encoded text |
| `FILTERXML(xml, xpath)` | Local subset | Text or one column of text |
| `CALL` | Native add-in disabled | `#VALUE!` |
| `REGISTER.ID` | Native registration disabled | `#VALUE!` |
| `RTD` | Real-time server unavailable | `#N/A` |
| `WEBSERVICE` | Fetch disabled | `#VALUE!` |
| `IMAGE` | External image blocked | `#BLOCKED!` |
| `STOCKHISTORY` | Microsoft 365 linked data, tracked separately from LTSC | `#BLOCKED!` |

Arguments use scalar semantics. Errors propagate in argument order and
ranges or arrays in scalar positions give `#VALUE!`. Invalid shapes give
`#VALUE!`. `RTD` takes 3–255 arguments. `IMAGE` takes 1–5 arguments with an
HTTPS prefix and nonempty suffix without whitespace, optional text
alternative and integer sizing 0–3. Only sizing 3 accepts dimensions and
requires at least one positive integer dimension. `STOCKHISTORY` takes
2–11 arguments with a nonempty symbol, start and optional end as numbers
or nonempty text, optional interval and header codes 0–2 and up to six
property codes 0–5. Optional slots may be empty. These checks do not
establish URL, date or symbol validity.

`ENCODEURL` uses concatenation's text coercion. It preserves ASCII letters,
digits and `-_.~`, emits uppercase `%XX` for every other UTF-8 byte and
preserves empty text. Input over 32,767 bytes or encoded output over
32,767 ASCII characters gives `#VALUE!` before output allocation.

`src/eval/external/xpath.rs` uses the existing `roxmltree` parser with
DTDs disabled, no entity resolver and a 4,096-node limit including the
document node. Literal `<!DOCTYPE` and `<!ENTITY` anywhere are rejected
before parsing. Only predefined XML escapes and character references are
decoded. An iterative scan limits element nesting to 64 before the
recursive parser runs. XML and combined result text each have a 32,767
UTF-8 byte limit. XPath has a 1,024-byte and 32-step limit. Extracting
element string values allows 65,536 total node visits, including repeated
visits to nested matches. Normal work and array budgets also apply.

- All paths start at the XPath 1.0 document node (`/`). The document
  element is its child, so `root/g`, `./root/g` and `/root/g` are equivalent.
  `/` selects children and `//` selects children of each descendant-or-self
  context. Both `//r` and `.//r` can match the document element itself.
  Matches are unique in document order.
- Use `*` or case-sensitive ASCII names matching `[A-Za-z_][A-Za-z0-9_.-]*`.
  An element step may have one exact attribute test `[@id='abc']` (either
  quote style, whitespace allowed around `=` and before the closing bracket)
  followed by an optional positive one-based position `[n]`. Positions
  apply per parent, so `//v[1]` selects the first matching child of each
  parent.
- A final `@name` returns attribute values. A final `text()` with optional
  position selects individual direct text nodes. An element returns its
  concatenated descendant text, including whitespace, as a string. Multiple
  results spill vertically under C04. Empty elements yield empty text.
- Malformed XML, namespace-qualified elements or attributes, no matches,
  local limit violations and unsupported syntax (including prefixes, axes,
  parent steps, unions and other functions or predicates) give `#VALUE!`.

`tests/x28_external.rs` covers forged caches, A1 edits, spills and XLSX
save/reopen. Native Windows Excel LTSC 2024 comparison remains pending.
The error choices above are local offline policy. Microsoft 365 stock
data parity is also unverified.

### Offline OLAP and cube functions (X29, #1103)

`src/eval/cube.rs` recognizes the following calls case-insensitively, including
the optional `_xlfn.` prefix. Setjoin has no approved OLAP, Analysis Services
or Power Pivot connection. The evaluator treats connection names and MDX as
inert input. It never contacts a provider, runs a command or invents cube data.
**X29 verifies fail-closed behavior only. It establishes no computed cube
results or native Windows Excel LTSC 2024 parity.** Native comparison is pending.

| Call | Arguments | Additional checks |
| --- | --- | --- |
| `CUBEMEMBER(connection, member_expression, [caption])` | 2–3 | Member or tuple |
| `CUBEMEMBERPROPERTY(connection, member_expression, property)` | 3 | Nonblank property name |
| `CUBEKPIMEMBER(connection, kpi_name, kpi_property, [caption])` | 3–4 | Nonblank KPI name and integer property 1–6 |
| `CUBERANKEDMEMBER(connection, set_expression, rank, [caption])` | 3–4 | Integer rank ≥ 1 |
| `CUBESET(connection, set_expression, [caption], [sort_order], [sort_by])` | 2–5 | Integer order 0–6 when supplied. Orders 1 and 2 require a nonblank sort key |
| `CUBESETCOUNT(set)` | 1 | Requires a resolved set |
| `CUBEVALUE(connection, [member_expression1], …)` | ≥ 1 | Checks every supplied member expression |

Connections, names and sort keys require nonblank text. Member and set
expressions accept nonblank text or a fully populated range of such text.
Captions may be text or omitted. Numeric slots reject booleans and numeric
strings. The evaluator checks input types without parsing or executing MDX.

- Internal cycles take priority even on malformed calls. The graph reports
  cycle cells and writes only the native `#VALUE!` to XLSX.
- Wrong arity gives `#VALUE!`. At valid arity the first argument error
  propagates before type checks, including errors in references and ranges.
  Invalid types, missing required values and invalid numeric domains give
  `#VALUE!` (`ERROR.TYPE` 3). No ordinary cell value represents a resolved
  set, so `CUBESETCOUNT` rejects even a text caption. It propagates `#N/A`
  from a well-formed `CUBESET`.
- Valid connection-dependent calls give `#N/A` (`ERROR.TYPE` 7) because data is
  unavailable. No retrieval is pending, so `#GETTING_DATA` would be misleading.
  X25 supplies the complete `ERROR.TYPE` mapping, including code 8 for
  `#GETTING_DATA`. Wrong arity gives `#VALUE!`.

`tests/x29_cube.rs` poisons numeric and string XLSX caches for all seven
functions. It checks fresh evaluation, full and incremental replacement,
dirty propagation after editing A1, saved error caches and reopen. Imported
caches remain untrusted until recalculation under the usual C02 contract.

### Entity fields (X30, #1139)

Windows Excel LTSC 2024 16.0.17932 returned #FIELD! (COM -2146826239)
for =FIELDVALUE(B1,"Name") with a non-entity input. The C15 baseline
covers this case and the _xlfn.FIELDVALUE alias. A missing field or invalid
dot path also gives #FIELD!. Wrong arity and non-text selectors give #VALUE!.

Use Workbook::evaluate_formula_with_entities for a single expression with
in-memory bindings keyed by sheet index and cell address. FIELDVALUE reads
these references without installing rich values in XLSX or recalculation
caches. The entity_fields resolver preserves nested values and date serials.
Use a dot path such as "HQ.City" to reach a scalar in formulas. Dates evaluate
as numbers. Null and unprojected nested values give #VALUE! in formulas.

Each tree has one source, at most 256 fields across eight levels and 64 KiB
of name and value payload. Names retain their spelling and use lowercase
keys for lookup. Each name is limited to 255 UTF-8 bytes. SyntheticLocal
fixtures work offline. LinkedService requires caller-attested OnlineEntitled
access or returns #BLOCKED!. Only resolve_cached_readonly permits explicit
offline or unentitled snapshots, flagged stale_readonly. Revocation blocks
both paths. No provider calls or live Microsoft 365 verification are included.

### Microsoft 365 increment (X31, #1140)

`src/functions_x31.rs` registers ten Microsoft 365 names separately from
the Excel LTSC 2024 baseline. All accept case-insensitive names and the
OOXML `_xlfn.` prefix. Eight have local implementations. **DETECTLANGUAGE
and TRANSLATE remain unavailable for live service use.** Native Microsoft
365 comparison is pending. These tests establish no LTSC coverage.

- `TRIMRANGE(range, [rows], [columns])` trims outer blank lines on each
  axis independently. Modes 0, 1, 2 and 3 mean neither, leading, trailing
  and both (default). Zero, FALSE, errors and empty text count as occupied.
  Sparse references are trimmed before dense reads. Empty results and
  rectangles over 65,536 cells return `#CALC!`.
- `PERCENTOF(subset, all)` divides the two worksheet SUM results. Reference
  and array text, blanks and booleans are ignored. Input errors propagate,
  a zero divisor gives `#DIV/0!` and non-finite arithmetic gives `#NUM!`.
- `GROUPBY(row_fields, values, function, [field_headers], [total_depth],
  [sort_order], [filter_array])` accepts multiple key and value columns.
  `PIVOTBY(row_fields, col_fields, values, function, [field_headers],
  [row_total_depth], [row_sort_order], [col_total_depth], [col_sort_order],
  [filter_array])` supports one column field and one measure. The first
  output row contains column keys. Absent intersections have empty text.
  Both require equal input heights and an optional one-column mask of that
  height. No selected records or a result over 65,536 cells gives `#CALC!`.
  - Each group accepts SUM, COUNT, COUNTA, AVERAGE, MIN, MAX, MEDIAN or
    PRODUCT as a bare name or text, or a one-argument LAMBDA producing a
    scalar. Totals aggregate the selected source records. Keys use X07
    case-insensitive comparisons and preserve the first spelling.
  - Header modes 0–3 mean absent, present but hidden, generate names, and
    present and displayed. Omission chooses 3 when the first measure starts
    with text followed by a number, otherwise 0. A single signed one-based
    sort index selects a key or following aggregate, negative for descending,
    default 1. Depth 0 suppresses totals, 1 (default) appends a total and
    −1 prepends it. Row depths ±2 also subtotal by the first key with
    multiple row fields and sort index ±1. Multiple callbacks, sort vectors
    and deeper hierarchies are outside this profile.
- `REGEXTEST(text, pattern, [case])`, `REGEXEXTRACT(text, pattern, [mode],
  [case])` and `REGEXREPLACE(text, pattern, replacement, [occurrence],
  [case])` use Rust regex syntax. Case 0 is sensitive (default), 1 ignores
  case. Extraction returns the first match (0), all matches (1), or the
  first match's capture groups (2). Arrays spill horizontally. No match or
  no requested groups gives `#N/A`. Replacement handles all matches (0),
  one from the start (positive) or end (negative), numeric `$n` captures
  and literal `$$`. Missing occurrences leave the input unchanged.
  - Searches use the non-backtracking regex engine. Limits are 512 pattern
    bytes, nesting 32, 32 capture groups, 128 KiB compiled size, 256 KiB
    DFA cache and 32,767 input bytes. Iteration caps matches at 1,024 and
    cumulative search suffixes at 2 MiB. Replacement checks the cell limit
    before each append. Invalid syntax, lookaround, pattern backreferences
    and local limit violations give `#VALUE!`. C02 work limits still apply.
- `FORMATNUMBER(value, format, [locale])` uses X12 decimal rounding with
  invariant en-US separators. Masks up to 64 bytes support General, zeros
  with optional leading # placeholders, grouping via `#,##0`, fractional
  zeros followed by optional # placeholders, and a dollar prefix or percent
  suffix. Other locales, dates, sections and unknown tokens give `#VALUE!`.
- `DETECTLANGUAGE(text)` and `TRANSLATE(text, [source], [target])` require
  nonblank text. Valid calls default to `CellValue::Error("#BLOCKED!")`.
  The import guard replaces success caches on direct calls.
  `Workbook::evaluate_cell_with_language_stub` accepts exact `LanguageRequest`
  responses for one full evaluation of a disposable clone. Omitted codes
  stay distinct from explicit codes. A missing approval gives `#BLOCKED!`.
  No command, provider or network runs. Fixtures and results never enter
  the caller's workbook or saved caches.

`tests/x31_m365_increment.rs` checks spills, errors, work bounds, offline
fixtures, refusal and forged XLSX caches across full and incremental
calculation, edits, save and reopen. Fixture and refusal checks provide
no evidence of live detection or translation.

## Controlled external data and Power Query preview (C11, #1134)

`power_query::Query` is a standalone in-memory candidate. It never opens
hosts or files, edits sheets, evaluates formulas or changes XLSX admission.
Native connection parts and external links remain unsupported. The caller
supplies a trusted `SnapshotProvider`, an independent `Policy` and Unix
timestamps in seconds. `MemoryStore` holds synthetic snapshots or availability
errors keyed by exact source. Providers must check credential availability
on each request, including incremental refresh.

### Preview and approval

`Query::parse` accepts a closed UTF-8 text representation of M-style
operations. Separate fields with one tab and records with LF. The records
below appear in order. The final LF is optional.

| Record | Fields after the record name |
| --- | --- |
| `Target` | Sheet name, inclusive A1 rectangle including the header row |
| `Source` | `Csv`, `Web` or `OData`, HTTPS endpoint, credential owner label, privacy level, estimated row count |
| `Column` | Unique case-sensitive name, `Text`, `Integer`, `Logical` or `Date` |
| `Table.SelectColumns` | One or more distinct names in output order |
| `Table.RenameColumns` | Existing name, new name |
| `Table.TransformColumnTypes` | Name, type for validation or conversion to or from text |
| `Table.SelectRows` | Name, `=`, `<` or `>`, literal of the current column type |
| `Table.Sort` | Name, `Ascending` or `Descending` |
| `Table.FirstN` | Nonnegative row count |

Declare one target, then one or more sources, then their shared input
schema. Transformations are optional and run in the specified order.
Compilation resolves each column against the schema at that step.
Unknown operations, dynamic expressions, invalid types and unsupported
endpoint syntax fail before any lookup. Text literals are inert data.
There is no general M interpreter. Only lowercase dotted ASCII hosts
with optional simple paths are accepted. Ports, userinfo, URL escapes,
traversal, query strings and fragments are refused.

`definition()` retains the named instructions. `preview(policy)` returns
sources, compiled steps, input and output schemas, destination, prior row
count, last success, stale status and approval. Estimated rows sum the
source estimates capped by row limits. Estimated cells include headers.
An overflow warning leaves actual capacity enforcement to refresh.
The default policy denies all sources. Approval binds source kind, exact
endpoint, owner and privacy. Mixed levels and combinations involving
`Private` or `None` warn and require explicit `allow_cross_boundary`.
Homogeneous `Public` or `Organizational` inputs need only source approval.
Every refresh checks the entire policy before the first provider call.
Refusals leave data and status untouched.

### Refresh and reopen

- Full refresh requests complete snapshots. Incremental refresh supplies
  the last successful revision per source. A provider may return a full
  replacement or a newer revision with a matching base, a retained prefix
  length and all replacement suffix rows. All sources are staged together.
  The pipeline runs over the combined raw rows in declaration order. Sort
  is stable, with ordinal text order, exact signed 64-bit integers,
  `false` before `true` and validated Gregorian dates such as `2024-06-15`.
- A successful refresh publishes the table, source revisions and timestamp
  together. Offline, revoked, schema drift, invalid delta, conversion,
  limit and target overflow failures retain the previous table and bases.
  Inspect `preview(policy).stale` and
  `Failure::recovery()` for the attempt time, reason and next action.
- `to_bytes()` and `Query::reopen(bytes, policy)` round-trip the definition,
  status and typed display result in a versioned C11 format. Reopen checks
  approvals, shape, types and budgets. Saved output has no authenticity
  guarantee. `Preview::reopened` identifies unconfirmed display data.
  Raw input rows, approvals and revisions are omitted. The next refresh
  requests full snapshots even in incremental mode.
- Caps are 64 KiB per plan, 8 sources, 32 transforms, 64 columns, 10,000
  combined rows and 4,096 UTF-8 bytes per field. Control characters in
  fields are refused. The combined row budget is 4 MiB before filtering,
  charging the larger of 32 bytes or text length plus two per value.
  Restore also caps the entire input at 4 MiB plus 64 KiB and 128 bytes.

Run `cargo test --locked --offline -p setjoin-spreadsheet --test c11_power_query`
for synthetic preview, refusal, rollback, full versus incremental and reopen
checks. Native Excel LTSC 2024 and isolated live datasource parity remain
pending. No live connector, native Power Query package import, deployment
or rollout is included.

## Data models, relationships and measures (C12, #1163)

`data_model::Definition` holds typed tables, relationships and named measure
expressions. Call `validate()` to borrow a read-only `Model`. Inspect the
definition, `diagnostics()`, `related_path`, `related` and `visible_rows` to
trace a result. Call `evaluate` for one measure or `report` for a sorted
single-axis pivot with named measures, independent grand totals and model-wide
diagnostics. After editing the source definition, validate and evaluate again.
There is no persisted cache, workbook mutation, model export or external I/O.

- `src/data_model.rs` uses C06 `Item` keys. Names and text are exact and
  case-sensitive. Empty strings share the blank bucket and signed zeros match.
  Columns admit finite numbers, text, booleans or Excel dates, plus blanks.
  Use one consistent date system across tables. A declared primary key must
  exist, contain no blanks and be unique, even on an inactive relationship.
  A duplicate fails with the table, column and typed key. Row and relationship
  indices are zero-based in declaration order.
- `data_model/relationships.rs` normalizes either cardinality to matching
  primary and foreign key types. Single filtering runs from one to many.
  Both allows reverse filtering with no immediate return along the same edge.
  Inactive links receive integrity checks only. A second active filter path
  or cycle fails validation. RELATED follows active many-to-one hops only.
  Empty tables, no active links, zero matches and every unmatched foreign key
  (including blanks) have explicit diagnostics. Unfiltered totals retain
  unmatched facts. A dimension selection includes only matching keys, so the
  sum of displayed groups can differ from the total. No synthetic row is added.
- `data_model/evaluate.rs` intersects equality filters before propagating
  them. CALCULATE replaces filters on the specified fields and preserves
  the others. A RELATED expression aggregates one lookup per visible source
  row. Missing lookups yield blank. Numeric SUM, AVERAGE, MIN and MAX skip
  blanks and return blank on empty input. COUNT counts nonblank numbers,
  dates or text. COUNTA also supports booleans. DISTINCTCOUNT includes blank
  once when present. Counts on no rows give zero. Named arithmetic supports
  addition, subtraction, multiplication and DIVIDE. Blank operands and zero
  denominators yield blank (`None`). Nonfinite results fail. Validation checks
  every measure, including unused dependencies and cycles.
- `data_model/admission.rs` accepts only a complete single aggregate such
  as `SUM(Sale[amount])` with simple ASCII identifiers via `parse_dax`.
  Build compound expressions with `Expr`. Unsupported text returns a
  structured refusal. `open_xlsx` and ordinary workbook admission reject
  `xl/model/` and all `customXml/` streams before decompression. Use
  `open_xlsx` for a structured diagnosis. Both C12 entry points return
  immutable original bytes and their lowercase SHA-256 on failure, using
  the crate's existing hash implementation without print metadata framing.
  No binary PowerPivot import, simulated refresh or conversion to cells occurs.

Limits are 32 tables, 128 columns per table, 100,000 rows and 500,000 cells
combined, 64 relationships and 500,000 indexed foreign rows combined,
128 bytes per name, 4,096 bytes per text item and 16 MiB of table text.
Measures have up to 256 named nodes, 32 levels and 32 filters per context.
Text admission allows 512 bytes. Reports have at most 4,096 groups and
256 measures. A shared 8,000,000-unit budget bounds measure expansion and
row scans per evaluation or report. Errors publish no partial report.

Run `cargo test --locked -p setjoin-spreadsheet --test c12_data_model`
from `server/` for synthetic evidence. The three-table sales example gives
West 10, East 8 and North blank, with a grand total of 20 including an
unmatched sale of 2. Changing the first amount from 4 to 40 yields 56.
Native Excel LTSC 2024 data-model parity, refresh, incremental calculation
and save/reopen comparison remain pending in an authorized reference environment.

## What-if analysis (C13, #1079)

`whatif` is an in-memory API. Saved workbooks contain confirmed values and
normal recalculated formula results. Named scenarios, data tables and solver
models live only in the caller's session. OOXML `<f t="dataTable">` remains
unsupported. There is no runtime wiring or add-in execution.

- `ScenarioManager::new` borrows a workbook exclusively and takes an ordered
  set of 1–32 distinct changing cells. Each must be an existing, populated
  literal. Formula cells, spill followers, blanks, errors and cells covered
  by worksheet validation rules are refused. Custom validation expressions
  have a separate evaluator budget. `validate` and `create` accept one valid
  nonblank, non-error value per cell in that order. Names are case-insensitive,
  up to 128 UTF-8 bytes. `list` includes the immutable `Original` and up to 64
  named scenarios. Use `compare` with one or several names to preview the
  inputs and typed formula outputs without editing the workbook.
- `data_table` varies the first axis down rows. A single axis can evaluate
  1–32 formulas across columns. A second distinct input varies across columns
  for one formula. At most 4,096 result cells are returned. Each records
  the source location, formula text and exact `CellValue`, including worksheet
  errors. A failed calculation returns no partial grid.
- `goal_seek` works on one numeric changing cell. It samples both finite
  endpoints and the quarter, half and three-quarter points, brackets the
  target and bisects. Each observation must respect the sampled monotone
  order. This does not establish monotonicity between samples. A target
  outside the observed range or a bracket with no representable interior
  point fails as infeasible unless the absolute output tolerance is met.
- `solve` handles up to six continuous, finite, box-bounded numeric changing
  cells and 32 linear constraints. Coefficients follow variable order.
  Supported relations are ≤, = and ≥. The objective must be a numeric
  formula. The affine check follows arithmetic, signs, percentages, scalar
  references across sheets and `SUM` over numeric cells or finite rectangles
  to depth 32. Multiplication requires a constant factor and division a
  constant denominator. Nonlinear objectives, names, other functions and
  integer optimization are outside this profile.

  After the affine check the solver uses `n + 1` full recalculations to
  sample the lower corner and each single-axis upper endpoint. It shifts
  variables by their lower bounds, adds upper-bound rows, and scales the
  constraint rows. Phase I of primal simplex minimizes the sum of artificial
  variables to find a feasible basis. Phase II optimizes the sampled linear
  objective. Both use Bland's rule for entering variables and minimum-ratio
  ties. A target can be interpolated between feasible extrema.

  The solver checks the proposed point against the original bounds and
  unscaled constraints, then fully recalculates its objective. Tolerance is
  positive, finite and absolute. Non-finite arithmetic, an unstable equality
  basis or an unbounded direction in a supposedly finite box produces
  `InvalidModel`. An infeasible model or unreachable target produces
  `Infeasible`. Exhausting the budget never returns a partial solution.
- Both searches return `Solved`, `Infeasible`, `LimitExceeded`, `Cancelled`
  or `InvalidModel`. Only `Solved` carries a single-use proposal. Inspect
  `changes()` and `value()` before calling `confirm`. The manager rejects a
  foreign, superseded or cancelled proposal. Scenario `apply` and solution
  `confirm` swap in a fully staged workbook while preserving undo history.
  Formula errors, including errors in spill followers even when the anchor
  is clean, block publication. `restore` reinstates the exact initial
  state, including styles, dirty flags and any untrusted file caches, even
  when another calculation would fail. Dropping the manager ends restoration
  and keeps the last applied state.
- Every trial stages all inputs before one strict full recalculation on a
  scratch workbook, including in automatic modes. No
  imported `<v>` supplies an answer. `RunLimits` shares a `CancelToken` and
  at most 16,000,000 work units across the operation. Before cloning, the
  engine charges for cells, text, extra parts, defined-name XML, sheet layout,
  spill values, chart and pivot definitions, annotation messages, preserved
  XML, imported display values and retained cache cells. Tableau work and full recalculations draw from
  the same budget. The hard iteration ceiling is 65,536 scenario rows,
  table trials, objective samples or simplex pivots, including final search
  verification. Copies admit at most 256 sheets and
  100,000 explicit cells. Engine memory and calculation limits also apply.
- `describe` accepts 1–100,000 finite numeric observations and up to 255
  increasing finite bin boundaries. It returns count, mean, population
  variance, minimum, maximum, median and histogram counts with inclusive
  upper edges and a final overflow bucket. It shares compensated summation
  with pivot aggregation and rejects overflow.

`tests/c13_whatif.rs` exercises synthetic poisoned intermediate and objective
caches, typed tables and errors, scenario restoration, increasing and
decreasing goals, fractional equality targets, extrema, parallel and
dependent constraints, cycling, six-variable models through the 32-row
constraint cap, spill errors, invalid models, infeasibility, snapshot and
search budgets, cancellation, stale confirmation, statistics and
save/reopen with source edits. **Native Excel LTSC 2024 parity is pending.**
No isolated reference build or native Solver comparison was used.

## Read-only workbook exchange (C14, #1030)

Use `exchange::inspect(bytes)` before considering a conversion. The returned
`Exchange` borrows the immutable source. `inspection()` gives the whole-file
SHA-256, length, inferred format, risk set and protection boundaries.
`original()` returns the exact input even after a refusal. Compare an
independent original or exported preservation copy with `verify_original`.
The receipt uses the same SHA-256 implementation as C08 and covers raw bytes,
including ZIP metadata. Keep the original under its existing access controls.

- `plan(target)` lists source risks, the requested format change and all
  boundaries to preserve. `verify_copy(target, candidate_bytes)` independently
  inspects the candidate. Review both receipts, `missing_risks()`,
  `added_risks()`, changed part paths and both directions of the boundary
  difference. An incomplete scan gives partial evidence and blocks approval.
- Only `verified_copy()` releases a checked candidate. The supported operation
  is lossless XLSX repackaging. Both scans must identify XLSX without risks,
  and every member path, uncompressed SHA-256 and protection boundary must
  agree. This also binds sheet relationships, styles, names, hidden data
  and unrecognized XML attributes. A stronger-looking change is refused too.
  Cross-format requests, active content, signatures, encryption, IRM,
  unsupported edit ranges and any fidelity difference require preservation.
  This library supplies no cross-format encoder, password prompt, signature
  validation, macro execution, link fetch, formula evaluation or disk extraction.
  The editable XLSX reader and its refusal rules remain separate. C16 thread
  and person XML participate in exact member verification. Legacy note VML
  remains opaque. The conservative macro check also flags the empty `macro`
  attribute on C07 graphic frames. Either risk blocks copy approval.
- `src/exchange/package.rs` and `xml.rs` identify canonical workbook parts
  and content-type overrides for XLSX, XLSM and XLSB, and the ODS media type
  and spreadsheet root. Other `mimetype` payloads are opaque. Override part
  names require a leading slash and compare without ASCII case distinctions.
  Macro-enabled MIME types in defaults and overrides always block verification.
  Path, relationship, element and formula indicators flag VBA, XLM, ActiveX,
  DDE, external links and data connections, embedded objects and signatures.
  Detection is conservative. A clean inventory cannot certify a file safe to
  execute. Opaque streams and encrypted content are never interpreted as cells.
  `legacy.rs` recognizes standalone BIFF headers and OLE directory entries
  such as Book, Workbook, EncryptedPackage, EncryptionInfo and digital
  signature streams. Standalone BIFF sheet records flag hidden sheets,
  macro sheets and VB modules. OLE stream bodies, XLSB records and ODS
  protection semantics remain unverified.
- OOXML boundaries include file sharing and read-only recommendation,
  workbook and sheet flags, hidden and very hidden sheets, hidden rows,
  column intervals, default hidden rows, scoped hidden names and edit-range
  names and references. Full protection element digests detect credential and
  ACL changes without printing the values. Hidden workbook views and
  `DocSecurity` flag unsupported protection. Reports may contain private names
  and coordinates. Keep them with the source.
- Inputs over 16 MiB return `Error::LimitExceeded` before hashing. The caller
  retains those bytes. Smaller malformed or unsupported inputs receive a
  preservation-only receipt. Limits include 512 ZIP entries, 256-byte paths,
  8 MiB per member, 32 MiB expanded, UTF-8 XML without DTDs, 250,000 nodes,
  depth 64, 64 KiB per protection element, 16,384 boundaries, 128 OLE
  directory sectors and 65,536 raw BIFF records.
  Before DOM allocation each XML part is limited to 500,000 occurrences
  each of `<` and `=`, 128 `xmlns` occurrences and 256 equals signs per tag
  header. Text content counts only toward the part-wide equals limit.

Run `cargo test --locked --package setjoin-spreadsheet --test c14_exchange`
from `server/` for synthetic classification, protection changes, source
receipts, repackaging, corruption and limit cases. Native Excel LTSC 2024
open, protection behavior, conversion and reopen parity remain pending in
an authorized isolated environment with active content disabled.

## Microsoft 365 compatibility catalog (C15, #1031)

`compat_365::load` selects an exact Windows target. `LTSC_2024` (2408)
owns independent array, lambda, lookup, entity and text controls. `MICROSOFT_365`
(Current Channel 2508, build 19127.20264) lists candidate additions,
changed behavior and separate preview probes. `lookup` matches only listed
names and aliases. Unknown targets and names return `None`. Use `by_class`
to keep previews out of release counts. Each row records license, version
and service conditions. No catalog operation opens or modifies a workbook,
changes evaluation, requests a service or authorizes an edit.

`tests/c15_compat_365.rs` uses a fresh synthetic sheet per build and name
(A1 = 2, A2 = 4, formula in D1). `formula_sha256` identifies the formula
bytes only. Tests cover [X31](#microsoft-365-increment-x31-1140), offline
refusals, regex lookup mode 3, Unicode Compatibility Version 2 probes and
a TRIMRANGE edit across incremental and full calculation and save/reopen.

**Beyond the X30 scalar observation, native evidence is pending.** The proposed targets and classifications,
including FORMATNUMBER's preview status, need confirmation against the
[alphabetical](https://support.microsoft.com/en-us/excel/excel-functions-alphabetical)
and [category](https://support.microsoft.com/en-us/excel/excel-functions-by-category)
indexes and approved isolated builds. Record exact builds, workbook digests,
locale, role, settings, read-only opening and per-case results separately.
Service and license availability remain unverified.

## Offline co-authoring (C16, #1173)

`collab` is an in-memory candidate for two-author comparison. It performs no
I/O. Use `Workbook::set_threaded_comment` or `set_legacy_note` with a worksheet
index, a validated `CellAddr` and the complete replacement, or `None` for
explicit removal. `Sheet::threaded_comments` and `legacy_notes` are independent
maps. The same cell can carry both, even when it has no value. A thread has
one root, ordered direct replies and a resolved flag. Each message and note
retains its author, text and Gregorian calendar day such as `2024-06-15`.
Sheet copy, move, undo and redo carry the annotations. Grid edits translate anchors
atomically and refuse deletion or overflow of an annotated cell. Cell clearing
and range copying leave annotations in place.

- `collab/package.rs` and `package/decode.rs` handle canonical
  `xl/threadedComments/threadedCommentN.xml`, `xl/persons/person.xml`,
  `xl/commentsN.xml`, `xl/drawings/vmlDrawingN.vml`, relationships and content
  types. N is the sheet ID. The workbook person relationship requires the
  ID `sjPeople`. Thread dates use midnight UTC. Legacy note dates
  use an ignorable Setjoin attribute since native notes lack a date field.
  Person and message IDs are deterministic package-local links regenerated
  on save. Reopening requires exact regeneration of these annotation parts.
  Keep other inputs read-only, including arbitrary Excel-generated markup,
  rich text, mentions, nested replies and custom VML.
- Per sheet, allow 256 threads, 256 notes, 64 replies per thread, 1,024
  messages total and 512 KiB of combined UTF-8 author, date and body data.
  Annotation and revision author labels are at most 256 bytes and reject
  leading or trailing whitespace. Each body is at most 16 KiB. Annotation
  parts are capped at 4 MiB each and 16 MiB combined. The XML reader limits
  each parsed annotation document to 65,536 nodes and five element levels.
  VML is compared directly to the generated shapes.
- Capture each author's exact XLSX with `Revision::new(author, base, bytes)`.
  `collab::compare(base, &left, &right)` verifies the declared common base
  SHA-256 and distinct author labels. `Comparison::versions()` retains both
  immutable packages in input order for either classification. Use
  `Revision::verify_original` to check exact bytes and the receipt in
  `sha256()`. These hashes cannot authenticate labels or prove ancestry.
  The caller owns durable storage and must retain inputs on any error.
- `collab/compare.rs` compares authored cell values, formulas, styles, array
  anchors, merges and complete annotations against the base, including
  removals. It follows transitive formula inputs, including scoped names and
  table references. Recalculated and blocked spill rectangles determine the
  affected range, independently of the cached XML `ref`. A spill that appears,
  disappears or changes size counts as an edit at its formula anchor even
  when only an input changed. Merge edits and spill anchors expand against
  both the original and revised ranges. For explicit array anchors, comparison
  also reserves the calculated shape selected by a top-level `IFERROR` or
  `IFNA` in case an earlier revision spills it. X09 still returns `#VALUE!`
  for these arrays. Comparison creates no spill cells or display caches.
  Any shared rectangle on the same sheet, including a shared input or
  same-anchor edit, yields `Conflict`. `conflicts()` enumerates the target and
  affected range for each side of every overlap. `conflict_notice()` names
  both authors and formats those locations. Otherwise the result is
  `Disjoint`. Neither outcome merges, selects a winner or overwrites a file.
- Comparison requires stable sheet identities/order, names, tables and date
  system. Unparseable formulas, dynamic `INDIRECT` or `OFFSET` references
  (including literal targets folded by X06 and calls inside lambdas) and runtime pivot dependencies
  (`GETPIVOTDATA`) refuse comparison. Layout, view, calculation settings,
  validation, conditional formatting, chart and pivot metadata are outside
  the classifier. The exact packages retain them.
  Each input is limited to 16 MiB compressed, 32 MiB expanded, 100,000 cells,
  100,000 formula references and 2,048 merge and array rectangles each.
  Each side allows 2,048 affected regions, depth 64 and 2,000,000 scan units.
  More than 8,192 conflict pairs or any exhausted budget returns a typed
  error without publishing a partial comparison.

Run `cargo test --locked -p setjoin-spreadsheet --test c16_collab` from
`server/` for synthetic two-author cases. The crate property suite also
checks annotation round trips. Native Excel LTSC 2024 reopen and isolated
live collaboration service parity remain pending, including concurrent
sorting, permission revocation and verification from a second terminal.
There is no live merge, access control, deployment or rollout here.

## Unverified and next owners

- **Native Excel / LibreOffice reopen of edited output: UNVERIFIED.** C01's
  cross-application acceptance still needs the approved isolated reference
  environment, the synthetic input copy, recorded build/locale/config, and
  independent reopen/edit/recalc evidence. No simulation here substitutes for
  that. Excel's exact reference/merge/column-group adjustment for row/column
  insert/delete is implemented from the documented rules here and is not
  cross-checked against a native build.
- **Formula calculation parity on native Excel LTSC 2024 is UNVERIFIED.**
  C02's evaluator is a synthetic-tested profile, not a full Excel engine.
  C03, X05 and X13 cover volatile functions and C04 covers the dynamic array
  profile above. The X series owns full per-function semantics. Locale and
  date formatting parity, General-format text rendering and accounting
  rounding remain unverified. With iteration disabled circular dependencies
  cache the native error `#VALUE!`. The non-native `#CYCLE!` is never written.
  Row/column edit, copy offset and dependency rules are implemented from the
  documented profile and are not cross-checked against a native build.
- Refused outside this slice: `shared`/`dataTable` formulas, sheet rename,
  rich text, comments and drawings outside C07/C16, external pivots, worksheet-level
  autofilters outside tables, protection, macros, external links,
  `calcChain`, custom XML/metadata parts, hidden sheets, templates
  and non-canonical package layouts. (C05 adds structured tables with table
  `autoFilter`, sheet-scoped defined names, `delete_sheet`, `copy_sheet`
  rule/local-name cloning, data validation, and conditional formatting with
  minimal `<dxfs>`.) Grid edits additionally refuse range spill
  syntax (`A1:B2#`, `A:A#`, `1:1#`) and R1C1-shaped references, ranges spanning
  different sheets on an edited sheet, defined names with unqualified
  cell/range references, `mergeCell` attributes beyond `ref`, and `<col>`
  definitions without valid `min`/`max`; copy shifting refuses range spill/R1C1
  and mixed-sheet ranges. Single-cell spill references (`A1#`, `$A$1#`,
  `Sheet1!A1#`, `'My Sheet'!A1#`) translate in both grid edits and copy
  shifting. Each refusal leaves the model and original untouched. Real
  Excel-authored files usually contain some of the refused objects and are
  therefore refused until a later slice explicitly adds them; the caller keeps
  the original.
- ZIP metadata/compression, `docProps`/theme bytes (except app stale-title
  guard) and unused shared strings are not preserved as authored; shared
  strings and `dimension` are regenerated, `spans` is dropped, and inline
  strings become shared strings. On grid edits, rewritten merged-range and
  column-group fragments are rebuilt with their supported attributes (the
  original is kept verbatim when nothing in that fragment changes) and
  rewritten defined-name text is re-escaped. Adding/removing a defined name
  through the name API serializes a canonical `<definedNames>` fragment
  (comments/processing instructions and namespaced attributes are refused
  instead of silently dropped). `copy_cells` duplicates cell values, styles
  and shifted formulas only; worksheet layout, merges, column groups and
  row-layout attributes are not copied. These are documented
  content-preserving normalizations, not byte-identical round trips.
- No runtime wiring, HTTP/Drive version handoff, P01 read-only triage UX,
  persistence, live concurrency or authentication is included; those need their
  owning owners' approval. The pure crate has no I/O beyond explicit
  `open`/`save_new` paths.

Next owner actions: (1) review the C01/C02 profile and formulas against
Excel LTSC 2024 on the approved isolated reference environment with poisoned
caches, row insertion, cross-sheet names and copy-paste; (2) decide whether to
keep the append-only style table and cache-handoff contract; (3) wire a Drive
version writer around `save_new` only in a separately approved slice; (4) add
further object families and worksheet functions based on real qualification evidence; (5) qualify grid-edit/copy
reference rules and dynamic-array/spill behaviour against native Excel.
