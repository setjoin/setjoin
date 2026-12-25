//! Row/column insert and delete semantics for plain XLSX worksheets.
//!
//! These tests are driven by `tests/fixtures/grid_edit_workbook.xlsx`, an
//! independent raw-OOXML fixture (see its generator for the exact content),
//! plus small workbooks built through the public API for whole-row/whole-
//! column references and overflow boundaries. Synthetic data only.

mod support;

use std::fs;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::{a1, fixture, replace_part_text, xlsx_entries};

fn grid_workbook() -> Workbook {
    Workbook::open(fixture("grid_edit_workbook.xlsx")).expect("open grid fixture")
}

fn formula(workbook: &Workbook, sheet: usize, address: &str) -> Option<String> {
    workbook
        .cell(sheet, a1(address))
        .and_then(|cell| cell.formula.clone())
}

fn assert_formula(workbook: &Workbook, sheet: usize, address: &str, expected: &str) {
    assert_eq!(
        formula(workbook, sheet, address).as_deref(),
        Some(expected),
        "formula at sheet {sheet} {address}"
    );
}

fn value(workbook: &Workbook, sheet: usize, address: &str) -> CellValue {
    workbook
        .cell(sheet, a1(address))
        .map(|cell| cell.value.clone())
        .unwrap_or(CellValue::Empty)
}

fn assert_number(workbook: &Workbook, sheet: usize, address: &str, expected: f64) {
    assert_eq!(
        value(workbook, sheet, address),
        CellValue::Number(expected),
        "value at sheet {sheet} {address}"
    );
}

fn assert_text(workbook: &Workbook, sheet: usize, address: &str, expected: &str) {
    assert_eq!(
        value(workbook, sheet, address),
        CellValue::Text(expected.to_owned()),
        "value at sheet {sheet} {address}"
    );
}

fn sheet_xml<'a>(entries: &'a std::collections::BTreeMap<String, Vec<u8>>, part: &str) -> &'a str {
    std::str::from_utf8(&entries[part]).expect("utf8 sheet xml")
}

fn workbook_xml(entries: &std::collections::BTreeMap<String, Vec<u8>>) -> &str {
    std::str::from_utf8(&entries["xl/workbook.xml"]).expect("utf8 workbook xml")
}

fn assert_rejected_without_mutation(
    workbook: &mut Workbook,
    edit: impl FnOnce(&mut Workbook) -> setjoin_spreadsheet::Result<()>,
    expected_unsupported: bool,
) {
    let before = workbook.to_bytes().expect("snapshot before rejected edit");
    let result = edit(workbook);
    let error = result.expect_err("edit must be refused");
    if expected_unsupported {
        assert!(
            error.is_unsupported(),
            "expected Unsupported, got {error:?}"
        );
    } else {
        assert!(
            matches!(error, setjoin_spreadsheet::Error::Conflict(_)),
            "expected Conflict, got {error:?}"
        );
    }
    assert_eq!(
        workbook.to_bytes().expect("snapshot after rejected edit"),
        before,
        "a rejected edit must not mutate the model"
    );
}

#[test]
fn inserting_rows_translates_formulas_defined_names_and_layout() {
    let path = fixture("grid_edit_workbook.xlsx");
    let original_bytes = fs::read(&path).expect("fixture readable");
    let mut workbook = grid_workbook();

    workbook
        .insert_rows(0, 3, 2)
        .expect("insert rows into Grid");

    // Cells and row attributes move down together; new rows 3-4 stay empty.
    assert_text(&workbook, 0, "A5", "Beta");
    assert_number(&workbook, 0, "B5", 20.0);
    assert_number(&workbook, 0, "B6", 30.0);
    assert_number(&workbook, 0, "B7", 40.0);
    assert_number(&workbook, 0, "B8", 50.0);
    assert_number(&workbook, 0, "B9", 60.0);
    assert_text(&workbook, 0, "A8", "Gap");
    assert_eq!(workbook.cell(0, a1("A3")), None);
    assert_eq!(workbook.cell(0, a1("B3")), None);
    assert_eq!(workbook.cell(0, a1("C4")), None);
    assert!(matches!(value(&workbook, 0, "F1"), CellValue::Date(_)));

    // Same-sheet formulas: single references, absolute ranges, quoted names
    // inside string literals, function names ending in digits and other-sheet
    // references.
    assert_formula(&workbook, 0, "E1", "SUM(B1:D1)");
    assert_formula(&workbook, 0, "C2", "SUM(B2:B7)");
    assert_formula(&workbook, 0, "D2", "\"A1:B2\"");
    assert_formula(&workbook, 0, "E2", "LOG10(B2)");
    assert_formula(&workbook, 0, "C5", "B2+B5");
    assert_formula(&workbook, 0, "D5", "'Data'!B2*2");
    assert_formula(&workbook, 0, "E5", "IF(B5>0,\"A1\",\"B2\")");
    assert_formula(&workbook, 0, "C6", "SUM($B$2:$B$6)");
    assert_formula(&workbook, 0, "D6", "A2&\"!\"");
    assert_formula(&workbook, 0, "E6", "$B$2+$B$6");
    assert_formula(&workbook, 0, "C7", "$B$2+$B$6");
    assert_formula(&workbook, 0, "D7", "SUM(B2:B6)");
    assert_formula(&workbook, 0, "E7", "SUM(B1:D1)");
    assert_formula(&workbook, 0, "C8", "SUM(B2:B7)");
    assert_formula(&workbook, 0, "D8", "\"x\"&A8");
    assert_formula(&workbook, 0, "C9", "B2*2");
    assert_formula(&workbook, 0, "D9", "SUM(Grid!B2:B6)");
    assert_formula(&workbook, 0, "E9", "B9");

    // Qualified references from the other sheet shift; unqualified references
    // on that sheet point at its own cells and stay put.
    assert_formula(&workbook, 1, "A1", "'Grid'!B2+Grid!B6");
    assert_formula(&workbook, 1, "A2", "SUM(Grid!B$2:B$7)");
    assert_formula(&workbook, 1, "A3", "Grid!C2");
    assert_formula(&workbook, 1, "A4", "'Grid'!B2");
    assert_formula(&workbook, 1, "A5", "42");
    assert_formula(&workbook, 1, "A6", "A1+B1");
    for (address, formula_text) in [
        ("B1", "Total"),
        ("B2", "Single"),
        ("B3", "Answer"),
        ("B4", "Label"),
    ] {
        assert_formula(&workbook, 1, address, formula_text);
    }

    // In memory, rewritten formulas lose the stale cache; untouched formulas
    // and literals keep what was read.
    assert_eq!(
        workbook.cell(0, a1("C2")).and_then(|c| c.cached.clone()),
        None
    );
    assert_eq!(
        workbook.cell(0, a1("E1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(0.0))
    );
    assert_eq!(
        workbook.cell(0, a1("D2")).and_then(|c| c.cached.clone()),
        Some(CellValue::Text("A1:B2".to_owned()))
    );

    let bytes = workbook.to_bytes().expect("serialize after row insert");
    assert_eq!(
        fs::read(&path).expect("fixture readable"),
        original_bytes,
        "grid edits never write the source fixture"
    );
    let entries = xlsx_entries(&bytes);
    let wb_xml = workbook_xml(&entries);
    assert!(wb_xml.contains("<calcPr calcId=\"191029\" fullCalcOnLoad=\"1\"/>"));
    assert!(wb_xml.contains(
        "<definedNames><definedName name=\"Total\">'Grid'!$B$2:$B$7</definedName>\
         <definedName name=\"Single\">Grid!$B$5</definedName>\
         <definedName name=\"Answer\">42</definedName>\
         <definedName name=\"Label\">\"Grid!A1\"</definedName></definedNames>"
    ));
    let grid = sheet_xml(&entries, "xl/worksheets/sheet1.xml");
    assert!(grid.contains(
        "<mergeCells count=\"4\"><mergeCell ref=\"F2:G2\"/><mergeCell ref=\"A10:A11\"/>\
         <mergeCell ref=\"B12:C13\"/><mergeCell ref=\"B14:C14\"/></mergeCells>"
    ));
    assert!(grid.contains(
        "<cols><col min=\"2\" max=\"4\" width=\"12\" customWidth=\"1\"/>\
         <col min=\"6\" max=\"6\" width=\"20\" customWidth=\"1\"/></cols>"
    ));
    assert!(grid.contains("hidden=\"1\" ht=\"22\" customHeight=\"1\" r=\"8\""));
    assert!(!grid.contains("<f>SUM(B2:B7)</f><v>"), "caches are dropped");
    assert!(grid.contains("<c r=\"C2\"><f>SUM(B2:B7)</f></c>"));
    assert!(grid.contains("<c r=\"D2\"><f>\"A1:B2\"</f></c>"));
    let data = sheet_xml(&entries, "xl/worksheets/sheet2.xml");
    assert!(data.contains("<c r=\"C1\"><f>SUM(Grid!B:B)</f></c>"));
    assert!(!data.contains("<f>SUM(Grid!B:B)</f><v>"));

    let reopened = Workbook::from_bytes(&bytes).expect("reopen after row insert");
    assert_eq!(
        reopened.active_sheet().map(|sheet| sheet.name()),
        Some("Grid")
    );
    assert_eq!(formula(&reopened, 0, "C2").as_deref(), Some("SUM(B2:B7)"));
    assert_eq!(formula(&reopened, 0, "E9").as_deref(), Some("B9"));
    assert_eq!(
        formula(&reopened, 1, "A1").as_deref(),
        Some("'Grid'!B2+Grid!B6")
    );
    assert_eq!(
        formula(&reopened, 1, "A2").as_deref(),
        Some("SUM(Grid!B$2:B$7)")
    );
    assert_number(&reopened, 0, "B5", 20.0);
    assert_number(&reopened, 0, "B9", 60.0);
    assert_text(&reopened, 0, "A8", "Gap");
    for (sheet, address) in [
        (0, "E1"),
        (0, "C2"),
        (0, "C5"),
        (0, "C6"),
        (0, "C8"),
        (1, "A1"),
    ] {
        assert_eq!(
            reopened
                .cell(sheet, a1(address))
                .and_then(|cell| cell.cached.clone()),
            None,
            "saved caches must be dropped at {sheet}!{address}"
        );
    }
    assert_eq!(
        reopened.cell(1, a1("B4")).and_then(|c| c.cached.clone()),
        None
    );

    // A clean reopen/resave keeps the recalculation request and does not
    // resurrect caches.
    let resaved = reopened.to_bytes().expect("clean resave");
    let resaved_wb = workbook_xml(&xlsx_entries(&resaved)).to_owned();
    assert!(resaved_wb.contains("fullCalcOnLoad=\"1\""));
    assert_eq!(resaved, bytes, "clean resave is deterministic");
}

#[test]
fn deleting_rows_shrinks_ranges_emits_ref_errors_and_keeps_row_attributes() {
    let path = fixture("grid_edit_workbook.xlsx");
    let original_bytes = fs::read(&path).expect("fixture readable");
    let mut workbook = grid_workbook();

    workbook
        .delete_rows(0, 3, 2)
        .expect("delete rows 3-4 from Grid");

    // Rows 3-4 and their formulas vanish; old row 5 becomes row 3, old row 6
    // (hidden, 22pt) becomes row 4, and so on.
    assert_eq!(
        workbook.cell(0, a1("A3")).map(|c| c.value.clone()),
        Some(CellValue::Text("Delta".to_owned()))
    );
    assert_text(&workbook, 0, "A4", "Gap");
    assert_text(&workbook, 0, "A5", "Tail");
    assert_text(&workbook, 0, "A6", "M1");
    assert_text(&workbook, 0, "A7", "M2");
    assert_text(&workbook, 0, "A8", "Block1");
    assert_text(&workbook, 0, "A9", "Block2");
    assert_text(&workbook, 0, "A10", "Solo");
    assert_number(&workbook, 0, "B3", 40.0);
    assert_number(&workbook, 0, "B4", 50.0);
    assert_number(&workbook, 0, "B5", 60.0);
    assert!(matches!(value(&workbook, 0, "F1"), CellValue::Date(_)));

    // Ranges overlapping the deleted rows shrink; references to deleted cells
    // become #REF! (the whole qualified token is replaced, not left dangling).
    assert_formula(&workbook, 0, "E1", "SUM(B1:D1)");
    assert_formula(&workbook, 0, "C2", "SUM(B2:B3)");
    assert_formula(&workbook, 0, "D2", "\"A1:B2\"");
    assert_formula(&workbook, 0, "E2", "LOG10(B2)");
    assert_formula(&workbook, 0, "C3", "$B$2+#REF!");
    assert_formula(&workbook, 0, "D3", "SUM(B2:B2)");
    assert_formula(&workbook, 0, "E3", "SUM(B1:D1)");
    assert_formula(&workbook, 0, "C4", "SUM(B2:B3)");
    assert_formula(&workbook, 0, "D4", "\"x\"&A4");
    assert_formula(&workbook, 0, "C5", "B2*2");
    assert_formula(&workbook, 0, "D5", "SUM(Grid!B2:B2)");
    assert_formula(&workbook, 0, "E5", "B5");
    // Old row 3/4 formulas are gone with their rows.
    assert_eq!(formula(&workbook, 0, "C6"), None);
    assert_eq!(
        workbook.cell(0, a1("C4")).map(|c| c.formula.clone()),
        Some(Some("SUM(B2:B3)".to_owned()))
    );

    assert_formula(&workbook, 1, "A1", "'Grid'!B2+#REF!");
    assert_formula(&workbook, 1, "A2", "SUM(Grid!B$2:B$3)");
    assert_formula(&workbook, 1, "A3", "Grid!C2");
    assert_formula(&workbook, 1, "A4", "'Grid'!B2");
    assert_formula(&workbook, 1, "A5", "42");
    assert_formula(&workbook, 1, "A6", "A1+B1");
    assert_formula(&workbook, 1, "B1", "Total");
    assert_formula(&workbook, 1, "B2", "Single");

    let bytes = workbook.to_bytes().expect("serialize after row delete");
    assert_eq!(fs::read(&path).expect("fixture readable"), original_bytes);
    let entries = xlsx_entries(&bytes);
    let wb_xml = workbook_xml(&entries);
    assert!(wb_xml.contains("<definedName name=\"Total\">'Grid'!$B$2:$B$3</definedName>"));
    assert!(wb_xml.contains("<definedName name=\"Single\">#REF!</definedName>"));
    assert!(wb_xml.contains("<definedName name=\"Answer\">42</definedName>"));
    assert!(wb_xml.contains("<definedName name=\"Label\">\"Grid!A1\"</definedName>"));
    assert!(wb_xml.contains("<calcPr calcId=\"191029\" fullCalcOnLoad=\"1\"/>"));
    let grid = sheet_xml(&entries, "xl/worksheets/sheet1.xml");
    assert!(grid.contains(
        "<mergeCells count=\"4\"><mergeCell ref=\"F2:G2\"/><mergeCell ref=\"A6:A7\"/>\
         <mergeCell ref=\"B8:C9\"/><mergeCell ref=\"B10:C10\"/></mergeCells>"
    ));
    assert!(grid.contains("hidden=\"1\" ht=\"22\" customHeight=\"1\" r=\"4\""));
    assert!(grid.contains("<c r=\"C3\"><f>$B$2+#REF!</f></c>"));
    assert!(!grid.contains("<f>SUM(B2:B3)</f><v>"));

    let reopened = Workbook::from_bytes(&bytes).expect("reopen after row delete");
    assert_eq!(formula(&reopened, 0, "C3").as_deref(), Some("$B$2+#REF!"));
    assert_eq!(formula(&reopened, 0, "D4").as_deref(), Some("\"x\"&A4"));
    assert_eq!(
        formula(&reopened, 0, "D5").as_deref(),
        Some("SUM(Grid!B2:B2)")
    );
    assert_eq!(
        formula(&reopened, 1, "A1").as_deref(),
        Some("'Grid'!B2+#REF!")
    );
    assert_number(&reopened, 0, "B3", 40.0);
    assert_number(&reopened, 0, "B4", 50.0);
    assert_number(&reopened, 0, "B5", 60.0);
    assert_text(&reopened, 0, "A4", "Gap");
    assert_eq!(
        reopened.cell(0, a1("C3")).and_then(|c| c.cached.clone()),
        None
    );
}

#[test]
fn inserting_columns_translates_references_and_shifts_dates_columns_and_merges() {
    let path = fixture("grid_edit_workbook.xlsx");
    let original_bytes = fs::read(&path).expect("fixture readable");
    let mut workbook = grid_workbook();

    workbook
        .insert_columns(0, 3, 1)
        .expect("insert one column before Grid column C");

    // Old C..G shift right to D..H; the date at F1 keeps its date format.
    assert_text(&workbook, 0, "A1", "Item");
    assert_number(&workbook, 0, "B2", 10.0);
    assert!(matches!(value(&workbook, 0, "G1"), CellValue::Date(_)));
    assert_eq!(value(&workbook, 0, "F1"), CellValue::Empty);
    assert_eq!(
        workbook
            .cell_format(0, a1("G1"))
            .map(|format| format.number_format),
        Some("yyyy-mm-dd".to_owned())
    );

    assert_formula(&workbook, 0, "F1", "SUM(B1:E1)");
    assert_formula(&workbook, 0, "D2", "SUM(B2:B5)");
    assert_formula(&workbook, 0, "E2", "\"A1:B2\"");
    assert_formula(&workbook, 0, "F2", "LOG10(B2)");
    assert_formula(&workbook, 0, "D3", "B2+B3");
    assert_formula(&workbook, 0, "E3", "'Data'!B2*2");
    assert_formula(&workbook, 0, "F3", "IF(B3>0,\"A1\",\"B2\")");
    assert_formula(&workbook, 0, "D4", "SUM($B$2:$B$4)");
    assert_formula(&workbook, 0, "E4", "A2&\"!\"");
    assert_formula(&workbook, 0, "F4", "$B$2+$B$4");
    assert_formula(&workbook, 0, "D5", "$B$2+$B$4");
    assert_formula(&workbook, 0, "E5", "SUM(B2:B4)");
    assert_formula(&workbook, 0, "F5", "SUM(B1:E1)");
    assert_formula(&workbook, 0, "D6", "SUM(B2:B5)");
    assert_formula(&workbook, 0, "E6", "\"x\"&A6");
    assert_formula(&workbook, 0, "D7", "B2*2");
    assert_formula(&workbook, 0, "E7", "SUM(Grid!B2:B4)");
    assert_formula(&workbook, 0, "F7", "B7");

    // Qualified references into the shifted sheet follow the column; the
    // unqualified local reference and the whole-column reference do not move.
    assert_formula(&workbook, 1, "A1", "'Grid'!B2+Grid!B4");
    assert_formula(&workbook, 1, "A2", "SUM(Grid!B$2:B$5)");
    assert_formula(&workbook, 1, "A3", "Grid!D2");
    assert_formula(&workbook, 1, "A4", "'Grid'!B2");
    assert_formula(&workbook, 1, "C1", "SUM(Grid!B:B)");

    let bytes = workbook.to_bytes().expect("serialize after column insert");
    assert_eq!(fs::read(&path).expect("fixture readable"), original_bytes);
    let entries = xlsx_entries(&bytes);
    let wb_xml = workbook_xml(&entries);
    // Defined names all point at column B, which did not move.
    assert!(wb_xml.contains("<definedName name=\"Total\">'Grid'!$B$2:$B$5</definedName>"));
    assert!(wb_xml.contains("<definedName name=\"Single\">Grid!$B$3</definedName>"));
    assert!(wb_xml.contains("<calcPr calcId=\"191029\" fullCalcOnLoad=\"1\"/>"));
    let grid = sheet_xml(&entries, "xl/worksheets/sheet1.xml");
    assert!(grid.contains(
        "<cols><col min=\"2\" max=\"5\" width=\"12\" customWidth=\"1\"/>\
         <col min=\"7\" max=\"7\" width=\"20\" customWidth=\"1\"/></cols>"
    ));
    assert!(grid.contains(
        "<mergeCells count=\"4\"><mergeCell ref=\"G2:H2\"/><mergeCell ref=\"A8:A9\"/>\
         <mergeCell ref=\"B10:D11\"/><mergeCell ref=\"B12:D12\"/></mergeCells>"
    ));
    assert!(grid.contains("<c r=\"F1\"><f>SUM(B1:E1)</f></c>"));
    assert!(!grid.contains("<f>SUM(B1:E1)</f><v>"));

    let reopened = Workbook::from_bytes(&bytes).expect("reopen after column insert");
    assert_eq!(formula(&reopened, 0, "F5").as_deref(), Some("SUM(B1:E1)"));
    assert_eq!(formula(&reopened, 1, "A3").as_deref(), Some("Grid!D2"));
    assert!(matches!(value(&reopened, 0, "G1"), CellValue::Date(_)));
    assert_eq!(
        reopened
            .cell_format(0, a1("G1"))
            .map(|format| format.number_format),
        Some("yyyy-mm-dd".to_owned())
    );
    assert_eq!(
        reopened.cell(0, a1("F1")).and_then(|c| c.cached.clone()),
        None
    );
}

#[test]
fn deleting_columns_splits_column_definitions_and_collapses_merges_safely() {
    let path = fixture("grid_edit_workbook.xlsx");
    let original_bytes = fs::read(&path).expect("fixture readable");
    let mut workbook = grid_workbook();

    workbook
        .delete_columns(0, 3, 1)
        .expect("delete Grid column C");

    // Old C is gone; old D..G shift left to C..F, including the date at F1 -> E1.
    assert_text(&workbook, 0, "A3", "Beta");
    assert!(matches!(value(&workbook, 0, "E1"), CellValue::Date(_)));
    assert_eq!(workbook.cell(0, a1("F1")), None);

    assert_formula(&workbook, 0, "D1", "SUM(B1:C1)");
    assert_formula(&workbook, 0, "C2", "\"A1:B2\"");
    assert_formula(&workbook, 0, "D2", "LOG10(B2)");
    assert_formula(&workbook, 0, "C3", "'Data'!B2*2");
    assert_formula(&workbook, 0, "D3", "IF(B3>0,\"A1\",\"B2\")");
    assert_formula(&workbook, 0, "C4", "A2&\"!\"");
    assert_formula(&workbook, 0, "D4", "$B$2+$B$4");
    assert_formula(&workbook, 0, "C5", "SUM(B2:B4)");
    assert_formula(&workbook, 0, "D5", "SUM(B1:C1)");
    assert_formula(&workbook, 0, "C6", "\"x\"&A6");
    assert_formula(&workbook, 0, "C7", "SUM(Grid!B2:B4)");
    assert_formula(&workbook, 0, "D7", "B7");
    // The old C-column formulas were deleted with their column.
    assert_eq!(formula(&workbook, 0, "B2"), None);

    assert_formula(&workbook, 1, "A1", "'Grid'!B2+Grid!B4");
    assert_formula(&workbook, 1, "A2", "SUM(Grid!B$2:B$5)");
    assert_formula(&workbook, 1, "A3", "#REF!");
    assert_formula(&workbook, 1, "A4", "'Grid'!B2");

    let bytes = workbook.to_bytes().expect("serialize after column delete");
    assert_eq!(fs::read(&path).expect("fixture readable"), original_bytes);
    let entries = xlsx_entries(&bytes);
    let grid = sheet_xml(&entries, "xl/worksheets/sheet1.xml");
    // The B:D column group splits around the deleted C column; F moves to E.
    assert!(grid.contains(
        "<cols><col min=\"2\" max=\"2\" width=\"12\" customWidth=\"1\"/>\
         <col min=\"3\" max=\"3\" width=\"12\" customWidth=\"1\"/>\
         <col min=\"5\" max=\"5\" width=\"20\" customWidth=\"1\"/></cols>"
    ));
    // B10:C11 shrinks to B10:B11; B12:C12 collapses to a single cell and is
    // dropped; F2:G2 becomes E2:F2.
    assert!(grid.contains(
        "<mergeCells count=\"3\"><mergeCell ref=\"E2:F2\"/><mergeCell ref=\"A8:A9\"/>\
         <mergeCell ref=\"B10:B11\"/></mergeCells>"
    ));
    assert!(grid.contains("<c r=\"D1\"><f>SUM(B1:C1)</f></c>"));

    let reopened = Workbook::from_bytes(&bytes).expect("reopen after column delete");
    assert_eq!(formula(&reopened, 0, "D1").as_deref(), Some("SUM(B1:C1)"));
    assert_eq!(
        formula(&reopened, 0, "C7").as_deref(),
        Some("SUM(Grid!B2:B4)")
    );
    assert_eq!(formula(&reopened, 1, "A3").as_deref(), Some("#REF!"));
    assert!(matches!(value(&reopened, 0, "E1"), CellValue::Date(_)));
    assert_number(&reopened, 0, "B5", 40.0);
    assert_eq!(
        reopened.cell(0, a1("D1")).and_then(|c| c.cached.clone()),
        None
    );
}

#[test]
fn deleting_column_b_rewrites_defined_names_and_whole_column_ranges_to_ref_errors() {
    let mut workbook = grid_workbook();

    workbook
        .delete_columns(0, 2, 1)
        .expect("delete Grid column B");

    // Values and formulas originally in B are gone; C..G shift left to B..F.
    assert_eq!(
        workbook.cell(0, a1("A1")).map(|c| c.value.clone()),
        Some(CellValue::Text("Item".to_owned()))
    );
    assert_text(&workbook, 0, "A2", "Alpha");
    assert_formula(&workbook, 0, "B2", "SUM(#REF!)");
    assert_formula(&workbook, 0, "C2", "\"A1:B2\"");
    assert_formula(&workbook, 0, "D2", "LOG10(#REF!)");
    assert_formula(&workbook, 0, "B3", "#REF!+#REF!");
    assert_formula(&workbook, 0, "C3", "'Data'!B2*2");
    assert_formula(&workbook, 0, "D3", "IF(#REF!>0,\"A1\",\"B2\")");
    assert_formula(&workbook, 0, "B4", "SUM(#REF!)");
    assert_formula(&workbook, 0, "C4", "A2&\"!\"");
    assert_formula(&workbook, 0, "D4", "#REF!+#REF!");
    assert_formula(&workbook, 0, "B5", "#REF!+#REF!");
    assert_formula(&workbook, 0, "C5", "SUM(#REF!)");
    assert_formula(&workbook, 0, "D5", "SUM(B1:C1)");
    assert_formula(&workbook, 0, "B6", "SUM(#REF!)");
    assert_formula(&workbook, 0, "C6", "\"x\"&A6");
    assert_formula(&workbook, 0, "B7", "#REF!*2");
    assert_formula(&workbook, 0, "C7", "SUM(#REF!)");
    assert_formula(&workbook, 0, "D7", "#REF!");

    assert_formula(&workbook, 1, "A1", "#REF!+#REF!");
    assert_formula(&workbook, 1, "A2", "SUM(#REF!)");
    assert_formula(&workbook, 1, "A3", "Grid!B2");
    assert_formula(&workbook, 1, "A4", "#REF!");
    assert_formula(&workbook, 1, "A5", "42");
    assert_formula(&workbook, 1, "A6", "A1+B1");
    assert_formula(&workbook, 1, "B1", "Total");
    assert_formula(&workbook, 1, "B2", "Single");

    let bytes = workbook
        .to_bytes()
        .expect("serialize after column B delete");
    let entries = xlsx_entries(&bytes);
    let wb_xml = workbook_xml(&entries);
    assert!(wb_xml.contains(
        "<definedNames><definedName name=\"Total\">#REF!</definedName>\
         <definedName name=\"Single\">#REF!</definedName>\
         <definedName name=\"Answer\">42</definedName>\
         <definedName name=\"Label\">\"Grid!A1\"</definedName></definedNames>"
    ));
    let grid = sheet_xml(&entries, "xl/worksheets/sheet1.xml");
    assert!(grid.contains(
        "<cols><col min=\"2\" max=\"3\" width=\"12\" customWidth=\"1\"/>\
         <col min=\"5\" max=\"5\" width=\"20\" customWidth=\"1\"/></cols>"
    ));
    assert!(grid.contains(
        "<mergeCells count=\"3\"><mergeCell ref=\"E2:F2\"/><mergeCell ref=\"A8:A9\"/>\
         <mergeCell ref=\"B10:B11\"/></mergeCells>"
    ));

    let reopened = Workbook::from_bytes(&bytes).expect("reopen after column B delete");
    assert_eq!(formula(&reopened, 0, "B7").as_deref(), Some("#REF!*2"));
    assert_eq!(formula(&reopened, 1, "A4").as_deref(), Some("#REF!"));
    assert_eq!(formula(&reopened, 1, "A3").as_deref(), Some("Grid!B2"));
    assert!(matches!(value(&reopened, 0, "E1"), CellValue::Date(_)));
}

#[test]
fn whole_row_and_column_references_translate_and_insert_delete_round_trip() {
    let mut workbook = Workbook::with_sheet_name("S").expect("fresh sheet");
    for (address, number) in [("A1", 1.0), ("A2", 2.0), ("A3", 3.0)] {
        workbook
            .set_cell_value(0, a1(address), CellValue::Number(number))
            .expect("value");
    }
    workbook
        .set_formula(0, a1("B1"), "SUM(A:A)")
        .expect("whole-column formula");
    workbook
        .set_formula(0, a1("C1"), "SUM(1:2)")
        .expect("whole-row formula");

    workbook
        .insert_rows(0, 1, 1)
        .expect("insert one row at the top");
    assert_number(&workbook, 0, "A2", 1.0);
    assert_number(&workbook, 0, "A3", 2.0);
    assert_number(&workbook, 0, "A4", 3.0);
    assert_formula(&workbook, 0, "B2", "SUM(A:A)");
    assert_formula(&workbook, 0, "C2", "SUM(2:3)");
    let bytes = workbook.to_bytes().expect("serialize row insert");
    let reopened = Workbook::from_bytes(&bytes).expect("reopen row insert");
    assert_eq!(formula(&reopened, 0, "B2").as_deref(), Some("SUM(A:A)"));
    assert_eq!(formula(&reopened, 0, "C2").as_deref(), Some("SUM(2:3)"));

    // Deleting the inserted row restores the original formulas and values.
    let mut restored = reopened;
    restored.delete_rows(0, 1, 1).expect("delete inserted row");
    assert_number(&restored, 0, "A1", 1.0);
    assert_number(&restored, 0, "A2", 2.0);
    assert_number(&restored, 0, "A3", 3.0);
    assert_formula(&restored, 0, "B1", "SUM(A:A)");
    assert_formula(&restored, 0, "C1", "SUM(1:2)");

    // A column insert shifts the whole-column range (A:A -> B:B) and the
    // formula cell itself, but leaves the whole-row range alone.
    restored
        .insert_columns(0, 1, 1)
        .expect("insert one column at the left");
    assert_number(&restored, 0, "B1", 1.0);
    assert_number(&restored, 0, "B2", 2.0);
    assert_number(&restored, 0, "B3", 3.0);
    assert_formula(&restored, 0, "C1", "SUM(B:B)");
    assert_formula(&restored, 0, "D1", "SUM(1:2)");

    // Deleting that column restores the state before the insert.
    restored
        .delete_columns(0, 1, 1)
        .expect("delete inserted column");
    assert_number(&restored, 0, "A1", 1.0);
    assert_number(&restored, 0, "A2", 2.0);
    assert_number(&restored, 0, "A3", 3.0);
    assert_formula(&restored, 0, "B1", "SUM(A:A)");
    assert_formula(&restored, 0, "C1", "SUM(1:2)");

    // Deleting the referenced column produces #REF! for the whole-column
    // range; the whole-row range is unaffected by a column edit.
    restored
        .delete_columns(0, 1, 1)
        .expect("delete referenced column A");
    assert_formula(&restored, 0, "A1", "SUM(#REF!)");
    assert_formula(&restored, 0, "B1", "SUM(1:2)");

    let bytes = restored.to_bytes().expect("serialize column delete");
    let reopened = Workbook::from_bytes(&bytes).expect("reopen column delete");
    assert_eq!(formula(&reopened, 0, "A1").as_deref(), Some("SUM(#REF!)"));
    assert_eq!(formula(&reopened, 0, "B1").as_deref(), Some("SUM(1:2)"));
}

#[test]
fn whole_row_deletion_uses_range_rules() {
    let mut workbook = Workbook::with_sheet_name("S").expect("fresh sheet");
    workbook
        .set_formula(0, a1("B1"), "SUM(2:4)")
        .expect("whole-row formula");
    workbook
        .set_formula(0, a1("C1"), "SUM(1:2)")
        .expect("whole-row formula at the boundary");
    workbook.delete_rows(0, 2, 1).expect("delete row 2");
    assert_formula(&workbook, 0, "B1", "SUM(2:3)");
    assert_formula(&workbook, 0, "C1", "SUM(1:1)");
    workbook
        .delete_rows(0, 6, 1)
        .expect("delete row 6 (no overlap)");
    assert_formula(&workbook, 0, "B1", "SUM(2:3)");
    assert_formula(&workbook, 0, "C1", "SUM(1:1)");
    workbook.insert_rows(0, 2, 1).expect("insert row 2");
    assert_formula(&workbook, 0, "B1", "SUM(3:4)");
    assert_formula(&workbook, 0, "C1", "SUM(1:1)");
}

#[test]
fn deleting_columns_drops_rows_left_empty_without_attributes() {
    let mut workbook = Workbook::with_sheet_name("S").expect("fresh sheet");
    workbook
        .set_cell_value(0, a1("B2"), CellValue::Number(7.0))
        .expect("only cell");
    workbook
        .delete_columns(0, 2, 1)
        .expect("delete the only populated column");
    assert_eq!(workbook.sheet(0).map(|sheet| sheet.cell_count()), Some(0));
    let bytes = workbook.to_bytes().expect("serialize empty sheet");
    let entries = xlsx_entries(&bytes);
    let grid = sheet_xml(&entries, "xl/worksheets/sheet1.xml");
    assert!(
        grid.contains("<sheetData/>"),
        "an empty default row should not be emitted after its only cell is deleted"
    );
    assert!(!grid.contains("<row"));
    let reopened = Workbook::from_bytes(&bytes).expect("reopen empty sheet");
    assert_eq!(reopened.sheet(0).map(|sheet| sheet.cell_count()), Some(0));
}

#[test]
fn deleting_columns_keeps_attributed_empty_row_and_writes_closed_xml() {
    let original = fs::read(fixture("handcrafted_shared_strings.xlsx")).expect("fixture readable");
    let with_cell = replace_part_text(&original, "xl/worksheets/sheet2.xml", |xml| {
        xml.replace(
            "<row r=\"3\" hidden=\"1\"/>",
            "<row r=\"3\" hidden=\"1\"><c r=\"D3\"><v>5</v></c></row>",
        )
    });
    let mut workbook = Workbook::from_bytes(&with_cell).expect("open attributed-row fixture");
    workbook
        .delete_columns(1, 4, 1)
        .expect("delete the only column with cells in hidden row 3");
    assert_eq!(
        workbook.cell(1, a1("D3")).map(|cell| cell.value.clone()),
        None
    );
    assert_eq!(
        workbook
            .cell(1, a1("C1"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("\"x!\"&\"y\"")
    );

    let bytes = workbook
        .to_bytes()
        .expect("serialize after deleting attributed row cells");
    let entries = xlsx_entries(&bytes);
    let sheet2 = sheet_xml(&entries, "xl/worksheets/sheet2.xml");
    assert!(sheet2.contains("<row hidden=\"1\" r=\"3\"/>"));
    assert!(!sheet2.contains("<row hidden=\"1\" r=\"3\">"));
    let reopened = Workbook::from_bytes(&bytes).expect("reopen after attributed row edit");
    assert_eq!(reopened.cell(1, a1("D3")), None);
    assert_eq!(formula(&reopened, 1, "C2").as_deref(), Some("Second!A2"));
}

#[test]
fn overlong_translated_defined_name_refuses_the_edit() {
    let original = fs::read(fixture("grid_edit_workbook.xlsx")).expect("fixture readable");
    let long_defined_name = vec!["Grid!A9"; 1023].join("+");
    assert_eq!(long_defined_name.len(), 8_183);
    let with_long_name = replace_part_text(&original, "xl/workbook.xml", |xml| {
        xml.replace(
            "<definedName name=\"Answer\">42</definedName>",
            &format!("<definedName name=\"Long\">{long_defined_name}</definedName>"),
        )
    });
    let mut workbook = Workbook::from_bytes(&with_long_name).expect("read long defined name");
    assert_rejected_without_mutation(&mut workbook, |wb| wb.insert_rows(0, 1, 10), false);
}

#[test]
fn rejected_grid_edits_are_atomic_and_keep_the_original_bytes() {
    let path = fixture("grid_edit_workbook.xlsx");
    let original_bytes = fs::read(&path).expect("fixture readable");

    // Out-of-range sheet indexes and invalid counts/ranges are edit conflicts.
    let mut workbook = grid_workbook();
    assert_rejected_without_mutation(&mut workbook, |wb| wb.insert_rows(2, 1, 1), false);
    assert_rejected_without_mutation(&mut workbook, |wb| wb.delete_rows(0, 0, 1), false);
    assert_rejected_without_mutation(&mut workbook, |wb| wb.insert_columns(0, 1, 0), false);
    assert_rejected_without_mutation(&mut workbook, |wb| wb.insert_rows(0, 1_048_576, 2), false);
    assert_rejected_without_mutation(&mut workbook, |wb| wb.delete_rows(0, 1_048_576, 2), false);
    assert_rejected_without_mutation(&mut workbook, |wb| wb.insert_columns(0, 16_384, 2), false);
    assert_rejected_without_mutation(&mut workbook, |wb| wb.delete_columns(0, 16_384, 2), false);
    assert_eq!(fs::read(&path).expect("fixture readable"), original_bytes);

    // A mergeCell/column definition that cannot be parsed safely refuses the
    // whole edit instead of dropping or corrupting it.
    let malformed_cols = replace_part_text(&original_bytes, "xl/worksheets/sheet1.xml", |xml| {
        xml.replace(
            "<col min=\"2\" max=\"4\" width=\"12\" customWidth=\"1\"/>",
            "<col width=\"12\" customWidth=\"1\"/>",
        )
    });
    let mut cols_workbook =
        Workbook::from_bytes(&malformed_cols).expect("read malformed-cols fixture");
    assert_rejected_without_mutation(&mut cols_workbook, |wb| wb.insert_columns(0, 3, 1), true);
    // Row edits leave `cols` untouched and remain available.
    cols_workbook
        .insert_rows(0, 1, 1)
        .expect("row edit does not depend on column definitions");

    // Defined names with sheet-relative (unqualified) references cannot be
    // translated safely by this slice.
    let relative_names = replace_part_text(&original_bytes, "xl/workbook.xml", |xml| {
        let start = xml.find("<definedNames>").expect("definedNames start");
        let end = xml.find("</definedNames>").expect("definedNames end") + "</definedNames>".len();
        format!(
            "{}<definedNames><definedName name=\"Rel\">A1</definedName></definedNames>{}",
            &xml[..start],
            &xml[end..]
        )
    });
    let mut relative_workbook =
        Workbook::from_bytes(&relative_names).expect("read relative-name fixture");
    assert_rejected_without_mutation(&mut relative_workbook, |wb| wb.insert_rows(0, 1, 1), true);
    assert_rejected_without_mutation(
        &mut relative_workbook,
        |wb| wb.delete_columns(0, 1, 1),
        true,
    );

    // Single-cell spill references translate while preserving `#`; range spill
    // syntax and R1C1 reference shapes are outside the translation profile:
    let mut spill = Workbook::with_sheet_name("S").expect("fresh sheet");
    spill
        .set_formula(0, a1("C1"), "A1#")
        .expect("set spill formula");
    spill
        .insert_rows(0, 1, 1)
        .expect("insert shifts A1# to A2#");
    assert_formula(&spill, 0, "C2", "A2#");
    spill
        .delete_columns(0, 1, 1)
        .expect("deleting anchor turns A2# into #REF!");
    assert_formula(&spill, 0, "B2", "#REF!");

    let mut range_spill = Workbook::with_sheet_name("S").expect("fresh sheet");
    range_spill
        .set_formula(0, a1("C1"), "SUM(A1:B2#)")
        .expect("set range spill formula");
    assert_rejected_without_mutation(&mut range_spill, |wb| wb.insert_rows(0, 1, 1), true);

    let mut r1c1 = Workbook::with_sheet_name("S").expect("fresh sheet");
    r1c1.set_formula(0, a1("C1"), "R1C1+1")
        .expect("set R1C1 formula");
    assert_rejected_without_mutation(&mut r1c1, |wb| wb.insert_rows(0, 1, 1), true);

    // A range whose endpoints name different sheets cannot be translated for a
    // single-sheet edit.
    let mut mixed = Workbook::with_sheet_name("Sheet1").expect("fresh sheet");
    mixed.add_sheet("Other").expect("second sheet");
    mixed
        .set_formula(0, a1("C1"), "SUM(Sheet1!A1:Other!B2)")
        .expect("set mixed-sheet range");
    assert_rejected_without_mutation(&mut mixed, |wb| wb.insert_rows(0, 1, 1), true);
    assert_rejected_without_mutation(&mut mixed, |wb| wb.delete_columns(0, 1, 1), true);

    // Data and reference overflows at the outer grid edges are conflicts, not
    // silently truncated edits.
    let mut bottom = Workbook::with_sheet_name("S").expect("fresh sheet");
    bottom
        .set_cell_value(0, a1("A1048576"), CellValue::Number(1.0))
        .expect("bottom cell");
    assert_rejected_without_mutation(&mut bottom, |wb| wb.insert_rows(0, 1, 1), false);

    let mut right = Workbook::with_sheet_name("S").expect("fresh sheet");
    right
        .set_cell_value(0, a1("XFD1"), CellValue::Number(1.0))
        .expect("right cell");
    assert_rejected_without_mutation(&mut right, |wb| wb.insert_columns(0, 1, 1), false);

    let mut row_ref = Workbook::with_sheet_name("S").expect("fresh sheet");
    row_ref
        .set_formula(0, a1("A1"), "A1048576")
        .expect("bottom reference");
    assert_rejected_without_mutation(&mut row_ref, |wb| wb.insert_rows(0, 1, 1), false);

    let mut column_ref = Workbook::with_sheet_name("S").expect("fresh sheet");
    column_ref
        .set_formula(0, a1("A1"), "XFD1")
        .expect("right reference");
    assert_rejected_without_mutation(&mut column_ref, |wb| wb.insert_columns(0, 1, 1), false);
}

#[test]
fn save_new_after_grid_edit_keeps_the_source_and_clean_resave_keeps_recalc_flag() {
    let path = fixture("grid_edit_workbook.xlsx");
    let original_bytes = fs::read(&path).expect("fixture readable");
    let temp = tempfile::tempdir().expect("tempdir");
    let destination = temp.path().join("grid-edited.xlsx");

    let mut workbook = grid_workbook();
    workbook.insert_rows(0, 3, 2).expect("insert rows");
    workbook.save_new(&destination).expect("save new output");
    assert_eq!(fs::read(&path).expect("fixture readable"), original_bytes);
    let saved = fs::read(&destination).expect("saved output readable");
    assert_ne!(saved, original_bytes);
    assert!(workbook
        .save_new(&destination)
        .expect_err("existing output")
        .to_string()
        .contains("never overwritten"));
    assert_eq!(
        fs::read(&destination).expect("saved output readable"),
        saved
    );

    let reopened = Workbook::from_bytes(&saved).expect("reopen saved output");
    assert_eq!(formula(&reopened, 0, "C2").as_deref(), Some("SUM(B2:B7)"));
    let clean_resave = reopened.to_bytes().expect("clean resave");
    assert_eq!(clean_resave, saved);
    assert!(workbook_xml(&xlsx_entries(&clean_resave)).contains("fullCalcOnLoad=\"1\""));
}

#[test]
fn clean_resave_preserves_full_calc_on_load_and_existing_caches() {
    let original = fs::read(fixture("grid_edit_workbook.xlsx")).expect("fixture readable");
    let flagged = replace_part_text(&original, "xl/workbook.xml", |xml| {
        xml.replace(
            "<calcPr calcId=\"191029\"/>",
            "<calcPr calcId=\"191029\" forceFullCalc=\"1\" fullCalcOnLoad=\"1\"/>",
        )
    });
    let workbook = Workbook::from_bytes(&flagged).expect("read fullCalcOnLoad fixture");
    let bytes = workbook.to_bytes().expect("clean resave");
    let entries = xlsx_entries(&bytes);
    let wb_xml = workbook_xml(&entries);
    assert!(
        wb_xml.contains("fullCalcOnLoad=\"1\""),
        "a clean save must not silently drop the source recalculation request"
    );
    assert!(wb_xml.contains("forceFullCalc=\"1\""));
    let grid = sheet_xml(&entries, "xl/worksheets/sheet1.xml");
    assert!(
        grid.contains("<f>SUM(B2:B5)</f><v>40</v>"),
        "the flag must not cause existing caches to be dropped by a clean save"
    );
    let reopened = Workbook::from_bytes(&bytes).expect("reopen clean resave");
    assert_eq!(
        reopened.cell(0, a1("C2")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(40.0))
    );
}

#[test]
fn insert_delete_rows_and_columns_do_not_touch_other_sheets_or_sheet_identity() {
    let mut workbook = grid_workbook();
    let before: Vec<(String, u32)> = workbook
        .sheets()
        .iter()
        .map(|sheet| (sheet.name().to_owned(), sheet.sheet_id()))
        .collect();
    workbook.insert_rows(1, 2, 1).expect("insert row in Data");
    workbook
        .delete_columns(1, 1, 1)
        .expect("delete column in Data");

    let after: Vec<(String, u32)> = workbook
        .sheets()
        .iter()
        .map(|sheet| (sheet.name().to_owned(), sheet.sheet_id()))
        .collect();
    assert_eq!(after, before);
    assert_eq!(workbook.sheet_count(), 2);
    assert_eq!(
        workbook.active_sheet().map(|sheet| sheet.name()),
        Some("Grid")
    );
    // Grid is untouched by edits on Data.
    assert_formula(&workbook, 0, "C2", "SUM(B2:B5)");
    assert_formula(&workbook, 0, "D7", "SUM(Grid!B2:B4)");
    // Data: row insert at 2 moved rows 2.. down by one, then deleting column A
    // moved the defined-name formulas in old column B to column A.
    assert_formula(&workbook, 1, "A1", "Total");
    assert_formula(&workbook, 1, "B1", "SUM(Grid!B:B)");
    assert_eq!(workbook.cell(1, a1("A2")), None);
    assert_formula(&workbook, 1, "A3", "Single");
    assert_formula(&workbook, 1, "A4", "Answer");
    assert_formula(&workbook, 1, "A5", "Label");
    assert_eq!(workbook.cell(1, a1("A6")), None);
    assert_eq!(workbook.cell(1, a1("A7")), None);
    // Other edits remain available on the second sheet after its own edits.
    workbook
        .insert_rows(1, 1, 1)
        .expect("second row insert into Data");
    assert_formula(&workbook, 1, "A2", "Total");
}
