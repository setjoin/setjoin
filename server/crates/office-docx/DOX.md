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
`"2026-12-23"`), numeric raw lexemes, booleans, spreadsheet date serials plus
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
`xl/_rels/workbook.xml.rels`, optional `xl/sharedStrings.xml` and
`xl/styles.xml` (minimal built-in/custom date, time and text `@` numFmt
detection; time-only and bracketed elapsed `[h]`/`[m]`/`[s]` duration codes
are distinct from calendar formats requiring `y`/`d`), and only the
caller-selected worksheet resolved through its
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
(`0.999999` -> `00:00:00`, `46379.5` -> `12:00:00`) while elapsed-duration
formats stay unwrapped (`1.5` -> `36:00:00`). Formula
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
values fail closed with `InvalidXlsx`.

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
- No tracked-change creation or acceptance, fields, lists, page breaks, section
  editing, or non-body parts (headers/footers/comments/footnotes/tables remain
  read-only).
- No runtime/HTTP/Drive/version/conflict-copy/auth/tenant/migration/toggle/
  deployment wiring; no production data, real documents, credentials or logs.
- No claim that a saved copy opens in Word without repair; only the synthetic
  package/XML checks above have been run. Real-machine comparison remains a
  separately approved verification item for the owning ticket.
- Native Microsoft Word LTSC 2024 reopen/render comparison: **NOT RUN**
  (separately approved isolation required).
- B09 (#1026): native Microsoft Word/Excel LTSC 2024 comparative verification
  of mail-merge templates/workbooks is **UNVERIFIED / NOT RUN**; downstream UI
  wiring and B10-B12 delivery/version wiring remain open on `#1026`. This
  slice is library-only: no UI, no outbound mail sending, no SMTP/network, no
  database/auth/Drive/runtime integration, and no change outside
  `server/crates/office-docx/`.
