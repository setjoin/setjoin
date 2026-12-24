# Synthetic XLSX fixtures

These workbooks are **synthetic test inputs** for the `setjoin-spreadsheet`
C01 slice. They contain no user data, credentials or production content. Each
file is small, checked in, and reproducible from the adjacent generator.

## `handcrafted_shared_strings.xlsx`

Built directly from OOXML text with Python's standard library
(`generate_handcrafted_fixture.py`), independent of the Rust writer. It
exercises shared strings, relative relationship targets, a non-first active
sheet, a custom date format, cached formula results, a formula string literal
containing `!`, an error literal, merged cells, column widths, row attributes,
a hidden explicit row, compatibility namespace declarations (`mc:Ignorable`,
`x14ac`, `x15`) and a `t="str"` cached formula whose sheet self-reference is
`Second!A2` (used to verify copy-time rewrite + cache clearing).

It deliberately has no `docProps` parts, theme or `calcChain`: that also makes
it a minimal package for corrupt/unsupported mutation tests.

SHA-256: `76d45a3d049e6a8d7681ad8c31f48c64022a3b0af758736eb3e2d8b10bc46d34`

## `openpyxl_workbook.xlsx`

Produced by openpyxl 3.1.5 on Python 3.12.14
(`generate_openpyxl_fixture.py`). It is an independently authored workbook
with three sheets (`Summary`, `Data Set`, `Lookup's`), a non-first active
sheet, text/numbers/dates/datetimes/booleans/empty states, number formats,
bold/fill/alignment, a workbook-scoped defined name (`Rate`), cross-sheet and
quoted-sheet formulas, and a padded text value. It exercises reading a real
third-party OOXML layout (inline strings, absolute relationship targets,
theme, `docProps`, style table with indexed colours) and append-only style
registration on top of it.

SHA-256: `91b935c3bef30be1f938887e3d94f6e09cc368319bd887e953c134ea84514bd2`

## `grid_edit_workbook.xlsx`

Built directly from OOXML text with Python's standard library
(`generate_grid_fixture.py`), independent of the Rust writer. It is the
synthetic input for `tests/grid_edits.rs`: two sheets (`Grid`, `Data`),
text/numbers/a styled date/cached formula results, a bold header, shared
strings, row attributes (height and a hidden row), column width groups
`B:D`/`F`, merged ranges `F2:G2`, `A8:A9`, `B10:C11`, `B12:C12`, and four
workbook-scoped defined names:

- `Total` -> `'Grid'!$B$2:$B$5` (qualified absolute range)
- `Single` -> `Grid!$B$3` (qualified cell)
- `Answer` -> `42` (constant)
- `Label` -> `"Grid!A1"` (string literal, not a reference)

Formulas cover unqualified and qualified single references, `$` anchors,
ranges, a qualified self range, quoted sheet references, whole-column
(`Grid!B:B`) and cross-sheet references, a function name ending in digits
(`LOG10`), string literals that look like references (`"A1:B2"`), error
literals and `IF`. The grid-edit tests insert/delete rows and columns, then
compare formulas, values, active sheet, defined names, merges, column widths
and row attributes before and after an independent openpyxl readback.

SHA-256: `78bc414bae66b650c12e6f74ab4caa67b9cf78f64fc8b403f084140dcc56f8c2`

## Regenerating

```bash
python tests/fixtures/generate_handcrafted_fixture.py tests/fixtures/handcrafted_shared_strings.xlsx
python tests/fixtures/generate_grid_fixture.py tests/fixtures/grid_edit_workbook.xlsx
python tests/fixtures/generate_openpyxl_fixture.py tests/fixtures/openpyxl_workbook.xlsx
```

The generators pin document timestamps and ZIP entry timestamps to
2026-12-23T00:00:00 so the SHA-256 values above are reproducible with the
pinned openpyxl version. Regeneration with a different openpyxl version can
change the XML; re-run the crate tests and refresh this README if so.

The repository's own synthetic Meet M0 corpus file
`docs/verification/meet-m0-corpus/m0corpus-xlsx-sheets3.xlsx` is also read
(read-only) by `tests/roundtrip.rs` as an inline-string fixture. It is not
copied here.
