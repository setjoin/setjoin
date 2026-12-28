//! Integration tests for C04 (#1076) dynamic array spill, implicit
//! intersection, `#SPILL!` obstruction/recovery, dependency propagation and
//! XLSX round-trip persistence.

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use setjoin_spreadsheet::{CellAddr, CellFormat, CellValue, Error, SpillBlockerKind, Workbook};
use zip::ZipArchive;

fn a1(text: &str) -> CellAddr {
    CellAddr::from_a1(text).expect("valid A1 address")
}

fn xlsx_entries(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("open zip");
    let mut out = BTreeMap::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).expect("entry");
        let name = entry.name().expect("entry name").into_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).expect("read entry");
        out.insert(name, data);
    }
    out
}

fn sheet_xml(bytes: &[u8], sheet_num: usize) -> String {
    let entries = xlsx_entries(bytes);
    let path = format!("xl/worksheets/sheet{sheet_num}.xml");
    String::from_utf8(entries[&path].clone()).expect("utf8 sheet xml")
}

fn replace_zip_entry(bytes: &[u8], target: &str, new_contents: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("open zip");
    let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options =
        zip::write::SimpleFileOptions::DEFAULT.compression_method(zip::CompressionMethod::Deflated);
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).expect("entry");
        let name = entry.name().expect("entry name").into_owned();
        out.start_file(&name, options).expect("start file");
        if name == target {
            out.write_all(new_contents).expect("write replaced");
        } else {
            let mut data = Vec::new();
            entry.read_to_end(&mut data).expect("read entry");
            out.write_all(&data).expect("write copied");
        }
    }
    out.finish().expect("finish zip").into_inner()
}

fn add_merge_cells(bytes: &[u8], merge_xml: &str) -> Vec<u8> {
    let xml = sheet_xml(bytes, 1);
    let updated = xml.replace("</worksheet>", &format!("{merge_xml}</worksheet>"));
    replace_zip_entry(bytes, "xl/worksheets/sheet1.xml", updated.as_bytes())
}

#[test]
fn multi_row_col_array_literal_and_range_spill_populate_ghost_cells() {
    let mut wb = Workbook::with_sheet_name("Spill").expect("wb");
    wb.set_array_formula(0, a1("A1"), "={1,2,3;4,5,6}")
        .expect("array literal");
    wb.set_formula(0, a1("A4"), "=A1:C2*10")
        .expect("range arithmetic");
    wb.set_formula(0, a1("A7"), "=-{1,2;3,4}")
        .expect("unary negate array");
    wb.set_formula(0, a1("D7"), "={50,100}%")
        .expect("percent array");
    wb.set_formula(0, a1("A10"), "={1,2;3,4}+{10,20,30}")
        .expect("broadcast + mismatch");
    wb.set_formula(0, a1("D1"), "=\"x\"&{1;2}")
        .expect("concat array");
    wb.set_formula(0, a1("E1"), "={1,2}={1,3}")
        .expect("compare array");

    let report = wb.recalculate().expect("recalc");
    assert_eq!(report.total_formulas, 7);
    assert!(!report.has_cycles());

    let range = wb.spill_range(0, a1("A1")).expect("A1 spill range");
    assert_eq!(range.rows, 2);
    assert_eq!(range.cols, 3);
    assert_eq!(range.end, a1("C2"));
    assert_eq!(range.to_a1_ref(), "A1:C2");
    assert_eq!(wb.spill_ranges(0).len(), 7);
    assert_eq!(wb.spill_anchor_of(0, a1("A1")), None);
    assert!(!wb.is_spilled_cell(0, a1("A1")));
    assert_eq!(wb.spill_anchor_of(0, a1("C2")), Some(a1("A1")));
    assert!(wb.is_spilled_cell(0, a1("C2")));
    assert_eq!(wb.spilled_value(0, a1("B2")), Some(&CellValue::Number(5.0)));
    assert_eq!(
        wb.effective_value(0, a1("A1")),
        Some(&CellValue::Number(1.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("C2")),
        Some(&CellValue::Number(6.0))
    );
    assert_eq!(
        wb.evaluate_cell(0, a1("C2")).expect("eval ghost"),
        CellValue::Number(6.0)
    );
    assert!(wb.is_array_formula(0, a1("A1")));

    // Range arithmetic spill (A4:C5).
    assert_eq!(
        wb.effective_value(0, a1("A4")),
        Some(&CellValue::Number(10.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("B4")),
        Some(&CellValue::Number(20.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("C5")),
        Some(&CellValue::Number(60.0))
    );

    // Unary negate and postfix percent on arrays.
    assert_eq!(
        wb.effective_value(0, a1("A7")),
        Some(&CellValue::Number(-1.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("B8")),
        Some(&CellValue::Number(-4.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D7")),
        Some(&CellValue::Number(0.5))
    );
    assert_eq!(
        wb.effective_value(0, a1("E7")),
        Some(&CellValue::Number(1.0))
    );

    // Broadcasting (1x3 across 2 rows) and out-of-bounds mismatch -> #N/A.
    assert_eq!(
        wb.effective_value(0, a1("A10")),
        Some(&CellValue::Number(11.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("B10")),
        Some(&CellValue::Number(22.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("C10")),
        Some(&CellValue::Error("#N/A".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("A11")),
        Some(&CellValue::Number(13.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("C11")),
        Some(&CellValue::Error("#N/A".to_owned()))
    );

    // Concatenation and comparisons.
    assert_eq!(
        wb.effective_value(0, a1("D1")),
        Some(&CellValue::Text("x1".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("D2")),
        Some(&CellValue::Text("x2".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("E1")),
        Some(&CellValue::Boolean(true))
    );
    assert_eq!(
        wb.effective_value(0, a1("F1")),
        Some(&CellValue::Boolean(false))
    );
}

#[test]
fn implicit_intersection_operator_covers_vertical_horizontal_2d_and_spill_refs() {
    let mut wb = Workbook::with_sheet_name("Imp").expect("wb");
    for (r, v) in [(1, 10.0), (2, 20.0), (3, 30.0)] {
        wb.set_cell_value(0, CellAddr::new(r, 1).unwrap(), CellValue::Number(v))
            .expect("col A");
    }
    for (c, v) in [(1, 100.0), (2, 200.0), (3, 300.0)] {
        wb.set_cell_value(0, CellAddr::new(5, c).unwrap(), CellValue::Number(v))
            .expect("row 5");
    }
    // Vertical @ on matching row and out-of-range row.
    wb.set_formula(0, a1("B2"), "=@A1:A3+5").expect("B2");
    wb.set_formula(0, a1("B4"), "=@A1:A3").expect("B4 OOB");
    // Horizontal @ on matching col and out-of-range col.
    wb.set_formula(0, a1("B6"), "=@A5:C5").expect("B6");
    wb.set_formula(0, a1("D6"), "=@A5:C5").expect("D6 OOB");
    // 2D @ -> #VALUE!.
    wb.set_formula(0, a1("C1"), "=@A1:B3").expect("C1 2D");
    // Single cell @ and constant array literal @ and empty array @.
    wb.set_formula(0, a1("C2"), "=@A1").expect("C2 single");
    wb.set_formula(0, a1("C3"), "=@{7,8,9}").expect("C3 const");
    wb.set_formula(0, a1("C4"), "=@{}").expect("C4 empty");
    // @ applied to vertical and horizontal spill ranges.
    wb.set_formula(0, a1("E1"), "={11;22;33}")
        .expect("E1 vert spill");
    wb.set_formula(0, a1("F2"), "=@E1#").expect("F2 vert @#");
    wb.set_formula(0, a1("F4"), "=@E1#")
        .expect("F4 vert OOB @#");
    wb.set_formula(0, a1("A8"), "={41,42,43}")
        .expect("A8 horiz spill");
    wb.set_formula(0, a1("B9"), "=@A8#").expect("B9 horiz @#");
    wb.set_formula(0, a1("D9"), "=@A8#")
        .expect("D9 horiz OOB @#");

    wb.recalculate().expect("recalc");
    assert_eq!(
        wb.effective_value(0, a1("B2")),
        Some(&CellValue::Number(25.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("B4")),
        Some(&CellValue::Error("#VALUE!".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("B6")),
        Some(&CellValue::Number(200.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D6")),
        Some(&CellValue::Error("#VALUE!".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("C1")),
        Some(&CellValue::Error("#VALUE!".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("C2")),
        Some(&CellValue::Number(10.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("C3")),
        Some(&CellValue::Number(7.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("C4")),
        Some(&CellValue::Error("#VALUE!".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("F2")),
        Some(&CellValue::Number(22.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("F4")),
        Some(&CellValue::Error("#VALUE!".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("B9")),
        Some(&CellValue::Number(42.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D9")),
        Some(&CellValue::Error("#VALUE!".to_owned()))
    );
}

#[test]
fn spill_refs_work_same_sheet_cross_sheet_and_in_aggregates() {
    let mut wb = Workbook::with_sheet_name("My Sheet").expect("wb");
    wb.add_sheet("Summary").expect("add Summary");
    wb.set_formula(0, a1("A1"), "={1,2;3,4}").expect("A1");
    wb.set_formula(0, a1("D1"), "=A1#*2").expect("D1 chain");
    wb.set_formula(0, a1("D4"), "=SUM($A$1#)").expect("D4 SUM");
    wb.set_formula(0, a1("D5"), "=AVERAGE(A1#)")
        .expect("D5 AVG");
    wb.set_formula(0, a1("D6"), "=COUNT(A1#)")
        .expect("D6 COUNT");
    wb.set_formula(0, a1("D7"), "=COUNTA(A1#)")
        .expect("D7 COUNTA");
    wb.set_formula(0, a1("D8"), "=MIN(A1#)").expect("D8 MIN");
    wb.set_formula(0, a1("D9"), "=MAX(A1#)").expect("D9 MAX");
    wb.set_formula(0, a1("D10"), "=CONCAT(A1#)")
        .expect("D10 CONCAT");
    wb.set_formula(0, a1("D11"), "=AND(A1#)").expect("D11 AND");
    wb.set_formula(0, a1("D12"), "=OR(A1#)").expect("D12 OR");
    wb.set_cell_value(0, a1("G1"), CellValue::Number(42.0))
        .expect("G1 scalar");
    wb.set_formula(0, a1("G2"), "=G1#")
        .expect("G2 scalar spill ref");
    wb.set_formula(0, a1("G3"), "=H1#")
        .expect("G3 empty spill ref");
    wb.set_formula(1, a1("A1"), "=SUM('My Sheet'!A1#)")
        .expect("cross-sheet sum");
    wb.set_formula(1, a1("B1"), "=SUM('My Sheet'!$D$1#)")
        .expect("cross-sheet chain sum");

    wb.recalculate().expect("recalc");
    assert_eq!(
        wb.effective_value(0, a1("D1")),
        Some(&CellValue::Number(2.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("E2")),
        Some(&CellValue::Number(8.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D4")),
        Some(&CellValue::Number(10.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D5")),
        Some(&CellValue::Number(2.5))
    );
    assert_eq!(
        wb.effective_value(0, a1("D6")),
        Some(&CellValue::Number(4.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D7")),
        Some(&CellValue::Number(4.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D8")),
        Some(&CellValue::Number(1.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D9")),
        Some(&CellValue::Number(4.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D10")),
        Some(&CellValue::Text("1234".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("D11")),
        Some(&CellValue::Boolean(true))
    );
    assert_eq!(
        wb.effective_value(0, a1("D12")),
        Some(&CellValue::Boolean(true))
    );
    assert_eq!(
        wb.effective_value(0, a1("G2")),
        Some(&CellValue::Error("#REF!".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("G3")),
        Some(&CellValue::Error("#REF!".to_owned()))
    );
    assert_eq!(
        wb.effective_value(1, a1("A1")),
        Some(&CellValue::Number(10.0))
    );
    assert_eq!(
        wb.effective_value(1, a1("B1")),
        Some(&CellValue::Number(20.0))
    );
}

#[test]
fn empty_inputs_empty_array_and_styled_blank_cells_behave_cleanly() {
    let mut wb = Workbook::with_sheet_name("Empty").expect("wb");
    wb.set_cell_value(0, a1("A1"), CellValue::Number(7.0))
        .expect("A1");
    // B1 and A2 are empty; B2 is formatted blank (must NOT block spill!).
    let bold = CellFormat::general().with_bold();
    wb.set_cell_format(0, a1("D1"), &bold)
        .expect("styled blank");
    wb.set_formula(0, a1("C1"), "=A1:B2")
        .expect("range with blanks");
    wb.set_formula(0, a1("A4"), "={}")
        .expect("empty array literal");
    wb.set_formula(0, a1("A5"), "=A10:A10")
        .expect("single empty range");

    wb.recalculate().expect("recalc");
    assert_eq!(
        wb.spill_range(0, a1("C1")).map(|r| (r.rows, r.cols)),
        Some((2, 2))
    );
    assert_eq!(
        wb.effective_value(0, a1("C1")),
        Some(&CellValue::Number(7.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D1")),
        Some(&CellValue::Number(0.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("C2")),
        Some(&CellValue::Number(0.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D2")),
        Some(&CellValue::Number(0.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("A4")),
        Some(&CellValue::Error("#CALC!".to_owned()))
    );
    assert!(wb.spill_range(0, a1("A4")).is_none());
    assert_eq!(
        wb.effective_value(0, a1("A5")),
        Some(&CellValue::Number(0.0))
    );
}

#[test]
fn obstructions_report_accurate_diagnostics_without_overwriting_blockers() {
    let mut wb = Workbook::with_sheet_name("Block").expect("wb");
    // 1. Occupied by literal value.
    wb.set_cell_value(0, a1("B2"), CellValue::Text("KEEP".to_owned()))
        .expect("B2 blocker");
    wb.set_array_formula(0, a1("A1"), "={1,2;3,4}")
        .expect("A1 blocked by lit");
    // 2. Occupied by formula cell.
    wb.set_formula(0, a1("E1"), "=99")
        .expect("E1 formula blocker");
    wb.set_array_formula(0, a1("D1"), "={1,2}")
        .expect("D1 blocked by formula");
    // 3. Boundary overflow (col, row, and whole-column range without OOM).
    wb.set_formula(0, a1("XFD1"), "={1,2}")
        .expect("col boundary");
    wb.set_formula(0, a1("A1048576"), "={1;2}")
        .expect("row boundary");
    wb.set_formula(0, a1("G2"), "=Z:Z")
        .expect("whole-col boundary");
    // 4. Overlap with another live spill range.
    wb.set_formula(0, a1("J1"), "={1,2;3,4;5,6}")
        .expect("J1:K3 live");
    wb.set_formula(0, a1("I2"), "={10,20,30;40,50,60}")
        .expect("I2:K3 overlaps J1:K3");

    wb.recalculate().expect("recalc");
    // Literal blocker preserved.
    assert_eq!(
        wb.effective_value(0, a1("A1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    let diag = wb.spill_diagnostic(0, a1("A1")).expect("A1 diag");
    assert_eq!(diag.kind, SpillBlockerKind::Occupied);
    assert_eq!(diag.blockers, vec![a1("B2")]);
    assert_eq!(
        wb.effective_value(0, a1("B2")),
        Some(&CellValue::Text("KEEP".to_owned()))
    );
    assert!(!wb.is_spilled_cell(0, a1("B1")));
    assert!(!wb.is_spilled_cell(0, a1("A2")));

    // Formula blocker preserved.
    assert_eq!(
        wb.effective_value(0, a1("D1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    let d1_diag = wb.spill_diagnostic(0, a1("D1")).expect("D1 diag");
    assert_eq!(d1_diag.kind, SpillBlockerKind::Occupied);
    assert_eq!(d1_diag.blockers, vec![a1("E1")]);
    assert_eq!(
        wb.effective_value(0, a1("E1")),
        Some(&CellValue::Number(99.0))
    );

    // Boundary diagnostics.
    for addr in [a1("XFD1"), a1("A1048576"), a1("G2")] {
        assert_eq!(
            wb.effective_value(0, addr),
            Some(&CellValue::Error("#SPILL!".to_owned()))
        );
        let d = wb.spill_diagnostic(0, addr).expect("boundary diag");
        assert_eq!(d.kind, SpillBlockerKind::Boundary);
    }

    // Overlap diagnostic.
    assert_eq!(wb.spill_range(0, a1("J1")).map(|r| r.end), Some(a1("K3")));
    assert_eq!(
        wb.effective_value(0, a1("I2")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    let ov_diag = wb.spill_diagnostic(0, a1("I2")).expect("I2 diag");
    assert_eq!(ov_diag.kind, SpillBlockerKind::Overlap);
    assert!(ov_diag.blockers.contains(&a1("J2")));

    // Recover overlap by clearing J1 incrementally.
    wb.clear_cell(0, a1("J1")).expect("clear J1");
    wb.recalculate_incremental().expect("recover overlap");
    assert!(wb.spill_diagnostic(0, a1("I2")).is_none());
    assert_eq!(wb.spill_range(0, a1("I2")).map(|r| r.end), Some(a1("K3")));
    assert_eq!(
        wb.effective_value(0, a1("K3")),
        Some(&CellValue::Number(60.0))
    );
}

#[test]
fn merged_cell_collision_reports_merged_spill_error_and_preserves_merge() {
    let base = Workbook::with_sheet_name("Merged").expect("wb");
    let bytes = add_merge_cells(
        &base.to_bytes().expect("bytes"),
        "<mergeCells count=\"1\"><mergeCell ref=\"B2:C3\"/></mergeCells>",
    );
    let mut wb = Workbook::from_bytes(&bytes).expect("open merged");
    wb.set_array_formula(0, a1("A1"), "={1,2;3,4}").expect("A1");
    wb.recalculate().expect("recalc");
    assert_eq!(
        wb.effective_value(0, a1("A1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    let diag = wb.spill_diagnostic(0, a1("A1")).expect("merged diag");
    assert_eq!(diag.kind, SpillBlockerKind::Merged);
    assert_eq!(diag.blockers, vec![a1("B2")]);
    assert!(diag.message.contains("merged"));
    let saved_xml = sheet_xml(&wb.to_bytes().expect("save"), 1);
    assert!(saved_xml.contains("<mergeCell ref=\"B2:C3\"/>"));
}

#[test]
fn inherited_merge_prefixes_follow_grid_edits() -> setjoin_spreadsheet::Result<()> {
    use setjoin_spreadsheet::{
        spill_dependency_guard::{analyze_spill, SpillAnalysis},
        CellLocation,
    };

    let mut source = Workbook::new();
    source.set_array_formula(0, a1("A1"), "{1,2;3,4}")?;
    source.set_formula(0, a1("E1"), "SUM(A1#)")?;
    let bytes = source.to_bytes()?;
    let main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let sheet = sheet_xml(&bytes, 1).replace(
        "<worksheet ",
        &format!(r#"<worksheet xmlns:m="{main}" xmlns:other="urn:x&amp;y" "#),
    );
    let package = |fragment: &str| {
        let xml = sheet.replace("</worksheet>", &format!("{fragment}</worksheet>"));
        replace_zip_entry(&bytes, "xl/worksheets/sheet1.xml", xml.as_bytes())
    };
    let anchor = CellLocation {
        sheet_index: 0,
        address: a1("A1"),
    };
    let check = |book: &Workbook| -> setjoin_spreadsheet::Result<()> {
        let diagnostic = book
            .spill_diagnostic(0, anchor.address)
            .expect("merged blocker");
        assert_eq!(diagnostic.kind, SpillBlockerKind::Merged);
        assert_eq!(diagnostic.blockers, [a1("B2")]);
        assert_eq!(
            analyze_spill(book, anchor, 2, 2)?,
            SpillAnalysis::Blocked(diagnostic.clone())
        );
        assert!(book.spill_range(0, anchor.address).is_none());
        assert!(book.spilled_value(0, a1("B2")).is_none());
        for address in ["A1", "E1"] {
            assert_eq!(
                book.effective_value(0, a1(address)),
                Some(&CellValue::Error("#SPILL!".into()))
            );
        }
        Ok(())
    };
    for fragment in [
        r#"<m:mergeCells count="1"><m:mergeCell ref="B2:C3"/></m:mergeCells>"#,
        r#"<mergeCells><m:mergeCell ref="B2:C3"/></mergeCells>"#,
        r#"<m:mergeCells><mergeCell ref="B2:C3"/></m:mergeCells>"#,
    ] {
        let mut book = Workbook::from_bytes(&package(fragment))?;
        book.recalculate_incremental()?;
        check(&book)?;
        let saved = book.to_bytes()?;
        assert!(sheet_xml(&saved, 1).contains(fragment));
        let mut reopened = Workbook::from_bytes(&saved)?;
        reopened.recalculate()?;
        check(&reopened)?;

        // Inserting between the anchor and the merge frees the whole spill.
        reopened.insert_rows(0, 2, 1)?;
        reopened.recalculate_incremental()?;
        assert_eq!(
            reopened.spilled_value(0, a1("B2")),
            Some(&CellValue::Number(4.))
        );
        assert_eq!(
            reopened.effective_value(0, a1("E1")),
            Some(&CellValue::Number(10.))
        );
        let shifted = reopened.to_bytes()?;
        assert!(sheet_xml(&shifted, 1).contains(r#"<mergeCell ref="B3:C4"/>"#));
        let mut moved = Workbook::from_bytes(&shifted)?;
        moved.recalculate()?;
        assert_eq!(
            moved.spilled_value(0, a1("B2")),
            Some(&CellValue::Number(4.))
        );
        moved.delete_rows(0, 2, 1)?;
        moved.recalculate_incremental()?;
        check(&moved)?;
    }
    for fragment in [
        r#"<m:mergeCells><m:mergeCell ref="C3:B2"/></m:mergeCells>"#,
        r#"<m:mergeCells><m:mergeCell ref="B2:??"/></m:mergeCells>"#,
        r#"<m:mergeCells><m:mergeCell/></m:mergeCells>"#,
        r#"<m:mergeCells><unknown:mergeCell ref="B2:C3"/></m:mergeCells>"#,
    ] {
        assert!(
            matches!(
                Workbook::from_bytes(&package(fragment)),
                Err(Error::Invalid(_))
            ),
            "{fragment}"
        );
    }
    assert!(matches!(
        Workbook::from_bytes(&package(
            r#"<m:mergeCells><other:mergeCell ref="B2:C3"/></m:mergeCells>"#
        )),
        Err(Error::Unsupported(_))
    ));
    Ok(())
}

#[test]
fn clearing_blocker_shrink_expand_and_cross_sheet_dependencies_recover_atomically() {
    let mut wb = Workbook::with_sheet_name("Main").expect("wb");
    wb.add_sheet("Other").expect("add Other");
    wb.set_cell_value(0, a1("B2"), CellValue::Number(999.0))
        .expect("blocker");
    wb.set_array_formula(0, a1("A1"), "={1,2;3,4}")
        .expect("A1 spill");
    wb.set_formula(1, a1("A1"), "=SUM(Main!A1#)")
        .expect("cross-sheet A1#");
    wb.set_formula(0, a1("D1"), "=B2+100")
        .expect("direct ghost ref");

    wb.recalculate().expect("initial recalc");
    assert_eq!(
        wb.effective_value(0, a1("A1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    assert_eq!(
        wb.effective_value(1, a1("A1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("D1")),
        Some(&CellValue::Number(1099.0))
    );

    // Clear blocker -> A1 spills, cross-sheet A1# and direct D1 recover!
    wb.clear_cell(0, a1("B2")).expect("clear blocker");
    wb.recalculate_incremental().expect("recover");
    assert!(wb.spill_diagnostic(0, a1("A1")).is_none());
    assert_eq!(
        wb.effective_value(0, a1("A1")),
        Some(&CellValue::Number(1.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("B2")),
        Some(&CellValue::Number(4.0))
    );
    assert_eq!(
        wb.effective_value(1, a1("A1")),
        Some(&CellValue::Number(10.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D1")),
        Some(&CellValue::Number(104.0))
    );

    // Shrink A1 from 2x2 to 1x2 -> stale ghosts A2, B2 cleared & dependents updated.
    wb.set_array_formula(0, a1("A1"), "={5,6}")
        .expect("shrink A1");
    wb.recalculate_incremental().expect("shrink recalc");
    assert_eq!(wb.spill_range(0, a1("A1")).map(|r| r.end), Some(a1("B1")));
    assert!(!wb.is_spilled_cell(0, a1("A2")));
    assert!(!wb.is_spilled_cell(0, a1("B2")));
    assert_eq!(wb.spilled_value(0, a1("B2")), None);
    assert_eq!(
        wb.effective_value(1, a1("A1")),
        Some(&CellValue::Number(11.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D1")),
        Some(&CellValue::Number(100.0))
    );

    // Writing into live ghost cell B1 blocks A1 again and clears ghosts.
    wb.set_cell_value(0, a1("B1"), CellValue::Number(77.0))
        .expect("block live ghost");
    wb.recalculate_incremental().expect("re-block");
    assert_eq!(
        wb.effective_value(0, a1("A1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    assert!(!wb.is_spilled_cell(0, a1("B1")));
    assert_eq!(
        wb.effective_value(0, a1("B1")),
        Some(&CellValue::Number(77.0))
    );
    assert_eq!(
        wb.effective_value(1, a1("A1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
}

#[test]
fn xlsx_roundtrip_preserves_array_metadata_and_never_trusts_poisoned_caches() {
    let mut wb = Workbook::with_sheet_name("Data").expect("wb");
    wb.add_sheet("Out").expect("add Out");
    wb.set_cell_value(0, a1("B2"), CellValue::Number(50.0))
        .expect("blocker");
    wb.set_array_formula(0, a1("A1"), "={1,2;3,4}")
        .expect("A1 blocked");
    wb.set_array_formula(0, a1("D1"), "={10,20;30,40}")
        .expect("D1 live");
    wb.set_formula(1, a1("A1"), "=SUM(Data!D1#)")
        .expect("Out A1");
    wb.recalculate().expect("recalc");

    let saved = wb.to_bytes().expect("save");
    let xml = sheet_xml(&saved, 1);
    assert!(
        xml.contains("<f t=\"array\" ref=\"D1:E2\">{10,20;30,40}</f>"),
        "{xml}"
    );
    assert!(
        xml.contains("<f t=\"array\" ref=\"A1\">{1,2;3,4}</f>"),
        "{xml}"
    );
    // Ghost cells MUST NOT be emitted as fake literal cells.
    assert!(
        !xml.contains("r=\"E1\""),
        "ghost E1 must not be written: {xml}"
    );
    assert!(
        !xml.contains("r=\"D2\""),
        "ghost D2 must not be written: {xml}"
    );
    assert!(
        !xml.contains("r=\"E2\""),
        "ghost E2 must not be written: {xml}"
    );

    // Poison D1's cached <v> with a bogus number before reopening.
    let poisoned_xml = xml.replace("<v>10</v>", "<v>999999</v>");
    let poisoned = replace_zip_entry(&saved, "xl/worksheets/sheet1.xml", poisoned_xml.as_bytes());
    let mut reopened = Workbook::from_bytes(&poisoned).expect("reopen poisoned");
    assert!(reopened.is_array_formula(0, a1("D1")));
    assert_eq!(
        reopened
            .evaluate_cell(0, a1("D1"))
            .expect("eval ignores poison"),
        CellValue::Number(10.0)
    );
    assert_eq!(
        reopened
            .evaluate_cell(0, a1("E2"))
            .expect("eval ghost before recalc"),
        CellValue::Number(40.0)
    );

    reopened
        .recalculate_incremental()
        .expect("first recalc is full");
    assert_eq!(
        reopened.effective_value(0, a1("A1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    assert_eq!(
        reopened.spill_diagnostic(0, a1("A1")).map(|d| d.kind),
        Some(SpillBlockerKind::Occupied)
    );
    assert_eq!(
        reopened.spill_range(0, a1("D1")).map(|r| r.end),
        Some(a1("E2"))
    );
    assert_eq!(
        reopened.effective_value(0, a1("D1")),
        Some(&CellValue::Number(10.0))
    );
    assert_eq!(
        reopened.effective_value(0, a1("E2")),
        Some(&CellValue::Number(40.0))
    );
    assert_eq!(
        reopened.effective_value(1, a1("A1")),
        Some(&CellValue::Number(100.0))
    );

    // Unsupported array formula metadata fails safely as Unsupported/Invalid.
    let bad_3d = xml.replace("{10,20;30,40}", "Data:Out!A1");
    let err = Workbook::from_bytes(&replace_zip_entry(
        &saved,
        "xl/worksheets/sheet1.xml",
        bad_3d.as_bytes(),
    ))
    .expect_err("3D array formula refused");
    assert!(matches!(err, Error::Unsupported(_)), "{err:?}");
}

#[test]
fn grid_edits_copy_cells_and_sheet_ops_keep_array_metadata_and_spills_consistent() {
    let mut wb = Workbook::with_sheet_name("Src").expect("wb");
    wb.set_array_formula(0, a1("A1"), "={1,2;3,4}").expect("A1");
    wb.set_formula(0, a1("D1"), "=SUM(A1#)").expect("D1");
    wb.recalculate().expect("recalc");
    assert_eq!(
        wb.effective_value(0, a1("D1")),
        Some(&CellValue::Number(10.0))
    );

    wb.insert_rows(0, 1, 2).expect("insert 2 rows");
    assert!(wb.is_array_formula(0, a1("A3")));
    assert_eq!(
        wb.cell(0, a1("D3")).and_then(|c| c.formula.as_deref()),
        Some("SUM(A3#)")
    );
    wb.recalculate_incremental().expect("recalc after insert");
    assert_eq!(wb.spill_range(0, a1("A3")).map(|r| r.end), Some(a1("B4")));
    assert_eq!(
        wb.effective_value(0, a1("D3")),
        Some(&CellValue::Number(10.0))
    );

    // Copy array formula + spill ref formula down by 5 rows.
    wb.copy_cells(0, a1("A3"), a1("D3"), 0, a1("A8"))
        .expect("copy_cells");
    assert!(wb.is_array_formula(0, a1("A8")));
    assert_eq!(
        wb.cell(0, a1("D8")).and_then(|c| c.formula.as_deref()),
        Some("SUM(A8#)")
    );
    wb.recalculate_incremental().expect("recalc after copy");
    assert_eq!(
        wb.effective_value(0, a1("D8")),
        Some(&CellValue::Number(10.0))
    );

    // Insert & move sheet keeps live spill state aligned.
    wb.insert_sheet(0, "Prefix").expect("insert sheet");
    assert_eq!(wb.spill_range(1, a1("A3")).map(|r| r.end), Some(a1("B4")));
    assert!(wb.is_array_formula(1, a1("A3")));
    wb.copy_sheet(1, Some("SrcCopy")).expect("copy sheet");
    assert!(wb.is_array_formula(2, a1("A3")));
    wb.move_sheet(1, 0).expect("move sheet");
    assert_eq!(wb.spill_range(0, a1("A3")).map(|r| r.end), Some(a1("B4")));
    wb.move_sheet(0, 2).expect("move sheet forward");
    assert_eq!(wb.spill_range(2, a1("A3")).map(|r| r.end), Some(a1("B4")));
    wb.move_sheet(2, 2).expect("move sheet no-op");

    // Delete & insert columns and delete rows update/remove array anchors cleanly.
    wb.insert_columns(2, 1, 2).expect("insert 2 cols");
    assert!(wb.is_array_formula(2, a1("C3")));
    wb.delete_columns(2, 1, 1)
        .expect("delete 1 col before anchor");
    assert!(wb.is_array_formula(2, a1("B3")));
    wb.delete_rows(2, 1, 1).expect("delete 1 row above anchor");
    assert!(wb.is_array_formula(2, a1("B2")));
    wb.delete_rows(2, 2, 1).expect("delete anchor row");
    assert!(!wb.is_array_formula(2, a1("B2")));
}

#[test]
fn edge_cases_cover_array_errors_broadcasting_range_consumers_and_read_variants() {
    let mut wb = Workbook::with_sheet_name("Edges").expect("wb");
    // 1x1 array literal stays scalar with no spill range.
    wb.set_formula(0, a1("A1"), "={42}").expect("1x1");
    // Empty array arithmetic / unary / percent.
    wb.set_formula(0, a1("A2"), "={}+1").expect("empty add");
    wb.set_formula(0, a1("A3"), "=-{}").expect("empty neg");
    wb.set_formula(0, a1("A4"), "={}%").expect("empty pct");
    // Column-vector broadcasting + scalar-on-left broadcasting.
    wb.set_formula(0, a1("B1"), "={1;2}+{10,20}")
        .expect("outer sum");
    wb.set_formula(0, a1("E1"), "=1+{1,2}")
        .expect("scalar + array");
    // Parse errors for malformed array literals and range spill syntax.
    wb.set_formula(0, a1("A5"), "={,1}").expect("missing elem");
    wb.set_formula(0, a1("A6"), "={1,2;3}").expect("jagged");
    wb.set_formula(0, a1("A7"), "={1,2").expect("unterminated");
    wb.set_formula(0, a1("A8"), "=SUM(A1:B2#)")
        .expect("range spill");
    wb.set_formula(0, a1("A9"), "=SUM(A:A#)")
        .expect("whole col spill");
    wb.set_formula(0, a1("A10"), "=SUM(1:1#)")
        .expect("whole row spill");
    // 2D spill referenced with @ -> #VALUE!.
    wb.set_formula(0, a1("H1"), "={1,2;3,4}").expect("H1 2D");
    wb.set_formula(0, a1("H4"), "=@H1#").expect("H4 2D @#");
    // Direct range consumer over a ghost cell (woken on shrink).
    wb.set_formula(0, a1("K1"), "=SUM(I2:I2)")
        .expect("range consumer of ghost I2");
    // Evaluate empty cell when workbook has formulas (before recalc).
    assert_eq!(
        wb.evaluate_cell(0, a1("Z99")).expect("blank eval"),
        CellValue::Empty
    );

    wb.recalculate().expect("recalc");
    assert!(wb.spill_range(0, a1("A1")).is_none());
    assert_eq!(
        wb.effective_value(0, a1("A1")),
        Some(&CellValue::Number(42.0))
    );
    for cell in ["A2", "A3", "A4"] {
        assert_eq!(
            wb.effective_value(0, a1(cell)),
            Some(&CellValue::Error("#CALC!".to_owned())),
            "{cell}"
        );
    }
    for cell in ["A5", "A6", "A7", "A8", "A9", "A10", "H4"] {
        assert_eq!(
            wb.effective_value(0, a1(cell)),
            Some(&CellValue::Error("#VALUE!".to_owned())),
            "{cell}"
        );
    }
    assert_eq!(
        wb.effective_value(0, a1("B1")),
        Some(&CellValue::Number(11.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("C2")),
        Some(&CellValue::Number(22.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("E1")),
        Some(&CellValue::Number(2.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("F1")),
        Some(&CellValue::Number(3.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("K1")),
        Some(&CellValue::Number(4.0))
    );

    // Shrink H1 -> ghost I2 disappears -> range consumer K1 updates to 0.
    wb.set_formula(0, a1("H1"), "={9}").expect("shrink H1");
    wb.recalculate_incremental().expect("shrink recalc");
    assert_eq!(
        wb.effective_value(0, a1("K1")),
        Some(&CellValue::Number(0.0))
    );

    // Clearing a blocked anchor clears its diagnostic cleanly.
    wb.set_cell_value(0, a1("M2"), CellValue::Number(5.0))
        .expect("blocker");
    wb.set_formula(0, a1("M1"), "={1;2}").expect("blocked M1");
    wb.recalculate_incremental().expect("block M1");
    assert!(wb.spill_diagnostic(0, a1("M1")).is_some());
    wb.clear_cell(0, a1("M1")).expect("clear blocked anchor");
    wb.recalculate_incremental().expect("clean stale blocked");
    assert!(wb.spill_diagnostic(0, a1("M1")).is_none());

    // Whole-column range at row 1 hits MAX_SPILL_CELLS and fails closed.
    let mut huge = Workbook::with_sheet_name("Huge").expect("huge");
    huge.set_formula(0, a1("B1"), "=A:A").expect("B1=A:A");
    assert!(matches!(huge.recalculate(), Err(Error::LimitExceeded(_))));

    // XLSX t="array" without ref, single-cell ref, and invalid ref.
    let mut arr_wb = Workbook::with_sheet_name("Arr").expect("arr");
    arr_wb
        .set_array_formula(0, a1("A1"), "={1,2;3,4}")
        .expect("set arr");
    let saved = arr_wb.to_bytes().expect("save");
    let xml = sheet_xml(&saved, 1);

    let no_ref = xml.replace("<f t=\"array\" ref=\"A1\">", "<f t=\"array\">");
    let reopened = Workbook::from_bytes(&replace_zip_entry(
        &saved,
        "xl/worksheets/sheet1.xml",
        no_ref.as_bytes(),
    ))
    .expect("t=array without ref");
    assert!(reopened.is_array_formula(0, a1("A1")));

    let bad_ref = xml.replace("ref=\"A1\"", "ref=\"NOT_A_CELL\"");
    assert!(matches!(
        Workbook::from_bytes(&replace_zip_entry(
            &saved,
            "xl/worksheets/sheet1.xml",
            bad_ref.as_bytes(),
        )),
        Err(Error::Invalid(_))
    ));
    let bad_end = xml.replace("ref=\"A1\"", "ref=\"A1:BAD\"");
    assert!(matches!(
        Workbook::from_bytes(&replace_zip_entry(
            &saved,
            "xl/worksheets/sheet1.xml",
            bad_end.as_bytes(),
        )),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn multi_cell_range_aggregates_include_live_spilled_ghost_cells() {
    let mut wb = Workbook::with_sheet_name("Agg").expect("wb");
    let bold = CellFormat::general().with_bold();
    wb.set_cell_format(0, a1("B1"), &bold)
        .expect("styled blank shadowed by ghost");
    wb.set_formula(0, a1("A1"), "={1,2;3,4}").expect("A1 spill");
    wb.set_formula(0, a1("D1"), "=SUM(A1:B2)").expect("SUM all");
    wb.set_formula(0, a1("D2"), "=SUM(A2:B2)")
        .expect("SUM row 2");
    wb.set_formula(0, a1("D3"), "=AVERAGE(A1:B2)").expect("AVG");
    wb.set_formula(0, a1("D4"), "=COUNTA(A1:B2)")
        .expect("COUNTA");

    wb.recalculate().expect("recalc");
    assert_eq!(
        wb.effective_value(0, a1("D1")),
        Some(&CellValue::Number(10.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D2")),
        Some(&CellValue::Number(7.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("D3")),
        Some(&CellValue::Number(2.5))
    );
    assert_eq!(
        wb.effective_value(0, a1("D4")),
        Some(&CellValue::Number(4.0))
    );
}

#[test]
fn ghost_cell_dependency_ordering_converges_for_full_cross_sheet_unblock_and_cycles() {
    // (a) A1=B2+100, B1={1;2} -> A1=102 (A1 precedes B1 in workbook order).
    let mut wb_a = Workbook::with_sheet_name("A").expect("wb_a");
    wb_a.set_formula(0, a1("A1"), "=B2+100").expect("A1");
    wb_a.set_formula(0, a1("B1"), "={1;2}").expect("B1");
    wb_a.recalculate().expect("full recalc a");
    assert_eq!(
        wb_a.effective_value(0, a1("A1")),
        Some(&CellValue::Number(102.0))
    );

    // (b) Cross-sheet Sheet1!A1=Sheet2!A2*10, Sheet2!A1={1;2} -> 20.
    let mut wb_b = Workbook::with_sheet_name("Sheet1").expect("wb_b");
    wb_b.add_sheet("Sheet2").expect("Sheet2");
    wb_b.set_formula(0, a1("A1"), "=Sheet2!A2*10")
        .expect("Sheet1 A1");
    wb_b.set_formula(1, a1("A1"), "={1;2}").expect("Sheet2 A1");
    wb_b.recalculate().expect("full recalc b");
    assert_eq!(
        wb_b.effective_value(0, a1("A1")),
        Some(&CellValue::Number(20.0))
    );

    // (c) B1=E1+{1;2}, D1=B2+100, E1=10 -> 112; incremental edit E1=20 -> 122.
    let mut wb_c = Workbook::with_sheet_name("C").expect("wb_c");
    wb_c.set_formula(0, a1("B1"), "=E1+{1;2}").expect("B1");
    wb_c.set_formula(0, a1("D1"), "=B2+100").expect("D1");
    wb_c.set_cell_value(0, a1("E1"), CellValue::Number(10.0))
        .expect("E1");
    wb_c.recalculate().expect("full recalc c");
    assert_eq!(
        wb_c.effective_value(0, a1("D1")),
        Some(&CellValue::Number(112.0))
    );
    wb_c.set_cell_value(0, a1("E1"), CellValue::Number(20.0))
        .expect("E1=20");
    wb_c.recalculate_incremental().expect("inc recalc c");
    assert_eq!(
        wb_c.effective_value(0, a1("D1")),
        Some(&CellValue::Number(122.0))
    );

    // (c2) Range consumer before anchor in workbook order: A1=SUM(B1:B2), B1={1;2} -> 3.
    let mut wb_r = Workbook::with_sheet_name("R").expect("wb_r");
    wb_r.set_formula(0, a1("A1"), "=SUM(B1:B2)").expect("A1");
    wb_r.set_formula(0, a1("B1"), "={1;2}").expect("B1");
    wb_r.recalculate().expect("full recalc r");
    assert_eq!(
        wb_r.effective_value(0, a1("A1")),
        Some(&CellValue::Number(3.0))
    );

    // (d) Incremental unblock clearing B2=999 -> A1=102.
    let mut wb_d = Workbook::with_sheet_name("D").expect("wb_d");
    wb_d.set_formula(0, a1("A1"), "=B2+100").expect("A1");
    wb_d.set_formula(0, a1("B1"), "={1;2}").expect("B1");
    wb_d.set_cell_value(0, a1("B2"), CellValue::Number(999.0))
        .expect("blocker");
    wb_d.recalculate().expect("initial blocked");
    assert_eq!(
        wb_d.effective_value(0, a1("B1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    assert_eq!(
        wb_d.effective_value(0, a1("A1")),
        Some(&CellValue::Number(1099.0))
    );
    wb_d.clear_cell(0, a1("B2")).expect("clear blocker");
    wb_d.recalculate_incremental().expect("unblock recalc");
    assert_eq!(
        wb_d.effective_value(0, a1("B1")),
        Some(&CellValue::Number(1.0))
    );
    assert_eq!(
        wb_d.effective_value(0, a1("A1")),
        Some(&CellValue::Number(102.0))
    );

    // (e) Ghost-cell self-cycle: A1={1,B1} -> #VALUE! and reported in cycle_cells.
    let mut wb_cycle = Workbook::with_sheet_name("Cyc").expect("wb_cycle");
    wb_cycle
        .set_formula(0, a1("A1"), "={1,B1}")
        .expect("self ghost cycle");
    let report = wb_cycle.recalculate().expect("cycle recalc");
    assert!(report.has_cycles());
    assert_eq!(
        wb_cycle.effective_value(0, a1("A1")),
        Some(&CellValue::Error("#VALUE!".to_owned()))
    );
    assert!(wb_cycle.spill_range(0, a1("A1")).is_none());
}

#[test]
fn evaluate_cell_never_returns_stale_ghost_values_after_dirty_edits() {
    let mut wb = Workbook::with_sheet_name("Fresh").expect("wb");
    wb.set_cell_value(0, a1("Z1"), CellValue::Number(1.0))
        .expect("Z1=1");
    wb.set_formula(0, a1("A1"), "=Z1+{0,1}")
        .expect("A1 spills A1:B1");
    wb.recalculate().expect("initial recalc");
    assert_eq!(
        wb.evaluate_cell(0, a1("B1")).expect("B1=2"),
        CellValue::Number(2.0)
    );

    // Edit source Z1 -> evaluate_cell(B1) must reflect 101 without recalculate().
    wb.set_cell_value(0, a1("Z1"), CellValue::Number(100.0))
        .expect("Z1=100");
    assert_eq!(
        wb.evaluate_cell(0, a1("B1")).expect("B1 updated"),
        CellValue::Number(101.0)
    );

    // Clear anchor A1 -> evaluate_cell(B1) must return Empty without recalculate().
    wb.clear_cell(0, a1("A1")).expect("clear anchor");
    assert_eq!(
        wb.evaluate_cell(0, a1("B1")).expect("B1 empty after clear"),
        CellValue::Empty
    );

    // Put blocker then clear blocker -> evaluate_cell(B1) recovers live ghost.
    wb.set_formula(0, a1("A1"), "={10;20}")
        .expect("A1 spills A1:A2");
    wb.set_cell_value(0, a1("A2"), CellValue::Number(999.0))
        .expect("blocker");
    wb.recalculate().expect("blocked");
    assert_eq!(
        wb.effective_value(0, a1("A2")),
        Some(&CellValue::Number(999.0))
    );
    wb.clear_cell(0, a1("A2")).expect("clear blocker");
    assert_eq!(
        wb.evaluate_cell(0, a1("A2")).expect("A2 recovered ghost"),
        CellValue::Number(20.0)
    );
}

#[test]
fn overlapping_spill_conflict_matches_across_incremental_full_and_reopen() {
    let mut wb = Workbook::with_sheet_name("Ov").expect("wb");
    wb.set_formula(0, a1("J1"), "={1,2}").expect("J1 initial");
    wb.set_formula(0, a1("I2"), "={10,20,30;40,50,60}")
        .expect("I2 initial");
    wb.recalculate().expect("initial");
    assert_eq!(wb.spill_range(0, a1("J1")).map(|r| r.end), Some(a1("K1")));
    assert_eq!(wb.spill_range(0, a1("I2")).map(|r| r.end), Some(a1("K3")));

    // Expand J1 so it overlaps I2; J1 precedes I2 in workbook order so J1 wins.
    wb.set_formula(0, a1("J1"), "={1,2;3,4;5,6}")
        .expect("expand J1");
    wb.recalculate_incremental().expect("inc");

    let mut full = wb.clone();
    full.recalculate().expect("full");

    let bytes = wb.to_bytes().expect("save");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen");
    reopened.recalculate().expect("reopen recalc");

    for (label, candidate) in [("incremental", &wb), ("full", &full), ("reopen", &reopened)] {
        assert_eq!(
            candidate.spill_range(0, a1("J1")).map(|r| r.end),
            Some(a1("K3")),
            "{label}: J1 wins"
        );
        assert_eq!(
            candidate.effective_value(0, a1("I2")),
            Some(&CellValue::Error("#SPILL!".to_owned())),
            "{label}: I2 blocked"
        );
        assert_eq!(
            candidate.spill_diagnostic(0, a1("I2")).map(|d| d.kind),
            Some(SpillBlockerKind::Overlap),
            "{label}: I2 overlap diag"
        );
    }
}

#[test]
fn wide_text_broadcast_and_boundary_overflow_fail_safely_within_budget() {
    // 32,767-char text broadcast over a huge range fails safely (no hang/OOM).
    let mut wb = Workbook::with_sheet_name("Dos").expect("wb");
    wb.set_cell_value(0, a1("A1"), CellValue::Text("a".repeat(32_767)))
        .expect("max text");
    wb.set_formula(0, a1("B1"), "=A1=C1:YZ100")
        .expect("wide text cmp");
    let result = wb.recalculate();
    assert!(
        matches!(result, Err(Error::LimitExceeded(_)))
            || wb.effective_value(0, a1("B1")) == Some(&CellValue::Error("#VALUE!".to_owned()))
            || wb.effective_value(0, a1("B1")) == Some(&CellValue::Error("#SPILL!".to_owned())),
        "unexpected result: {result:?}"
    );

    // Smaller text broadcast still exceeds EVAL_WORK_BUDGET and fails closed.
    let mut wb2 = Workbook::with_sheet_name("Dos2").expect("wb2");
    wb2.set_cell_value(0, a1("A1"), CellValue::Text("b".repeat(32_767)))
        .expect("max text");
    wb2.set_formula(0, a1("B1"), "=A1=C1:F50")
        .expect("200x32k cmp");
    assert!(matches!(wb2.recalculate(), Err(Error::LimitExceeded(_))));

    // Boundary overflow in `B2: =A:A+1` yields #SPILL! (Boundary), not LimitExceeded.
    let mut wb3 = Workbook::with_sheet_name("Bnd").expect("wb3");
    wb3.set_formula(0, a1("B2"), "=A:A+1").expect("B2=A:A+1");
    wb3.recalculate().expect("boundary recalc");
    assert_eq!(
        wb3.effective_value(0, a1("B2")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    assert_eq!(
        wb3.spill_diagnostic(0, a1("B2")).map(|d| d.kind),
        Some(SpillBlockerKind::Boundary)
    );
}

#[test]
fn imported_array_follower_cache_cells_do_not_self_block() {
    let base = Workbook::with_sheet_name("ArrCache").expect("wb");
    let base_bytes = base.to_bytes().expect("bytes");
    let raw_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
<sheetData><row r=\"1\">\
<c r=\"A1\"><f t=\"array\" ref=\"A1:B1\">{1,2}</f><v>1</v></c>\
<c r=\"B1\"><v>2</v></c>\
</row></sheetData></worksheet>";
    let bytes = replace_zip_entry(&base_bytes, "xl/worksheets/sheet1.xml", raw_xml.as_bytes());
    let mut wb = Workbook::from_bytes(&bytes).expect("open raw array with follower cache");
    wb.recalculate().expect("recalc");
    assert_eq!(wb.spill_range(0, a1("A1")).map(|r| r.end), Some(a1("B1")));
    assert_eq!(
        wb.effective_value(0, a1("A1")),
        Some(&CellValue::Number(1.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("B1")),
        Some(&CellValue::Number(2.0))
    );

    // Placing an authored literal in B1 afterwards DOES block with #SPILL!.
    wb.set_cell_value(0, a1("B1"), CellValue::Number(99.0))
        .expect("author B1");
    wb.recalculate_incremental().expect("re-block");
    assert_eq!(
        wb.effective_value(0, a1("A1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    assert_eq!(
        wb.effective_value(0, a1("B1")),
        Some(&CellValue::Number(99.0))
    );

    // A follower cell carrying its own formula remains a real blocker.
    let formula_follower = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
<sheetData><row r=\"1\">\
<c r=\"A1\"><f t=\"array\" ref=\"A1:B1\">{1,2}</f><v>1</v></c>\
<c r=\"B1\"><f>50</f><v>50</v></c>\
</row></sheetData></worksheet>";
    let bytes2 = replace_zip_entry(
        &base_bytes,
        "xl/worksheets/sheet1.xml",
        formula_follower.as_bytes(),
    );
    let mut wb2 = Workbook::from_bytes(&bytes2).expect("open formula follower");
    wb2.recalculate().expect("recalc formula follower");
    assert_eq!(
        wb2.effective_value(0, a1("A1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    assert_eq!(
        wb2.effective_value(0, a1("B1")),
        Some(&CellValue::Number(50.0))
    );

    // Overlapping imported t="array" ranges are refused fail-closed.
    let overlapping_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
<sheetData>\
<row r=\"1\"><c r=\"A1\"><f t=\"array\" ref=\"A1:B2\">{1,2;3,4}</f><v>1</v></c></row>\
<row r=\"2\"><c r=\"B2\"><f t=\"array\" ref=\"B2:C3\">{5,6;7,8}</f><v>5</v></c></row>\
</sheetData></worksheet>";
    let bytes3 = replace_zip_entry(
        &base_bytes,
        "xl/worksheets/sheet1.xml",
        overlapping_xml.as_bytes(),
    );
    let err = Workbook::from_bytes(&bytes3).expect_err("overlapping imported array refs");
    assert!(matches!(err, Error::Unsupported(_)), "{err:?}");
}

#[test]
fn v2_dynamic_edges_safe_overlap_eviction_edge_scalars_and_strict_spill_ref() {
    // 1. Dynamic edges rebuilt fresh per wave (Astra repro).
    let mut astra_edge = Workbook::with_sheet_name("AE").expect("wb");
    astra_edge
        .set_formula(0, a1("B1"), "=Z3+{1;2}")
        .expect("B1");
    astra_edge
        .set_formula(0, a1("A2"), "=C2+{1,2}")
        .expect("A2");
    astra_edge.set_formula(0, a1("C2"), "=B2+1").expect("C2");
    astra_edge
        .set_cell_value(0, a1("Z3"), CellValue::Number(0.0))
        .expect("Z3");
    let rep = astra_edge.recalculate().expect("recalc AE");
    assert!(!rep.has_cycles());
    assert_eq!(
        astra_edge.spill_range(0, a1("B1")).map(|r| r.end),
        Some(a1("B2"))
    );
    assert_eq!(
        astra_edge.effective_value(0, a1("C2")),
        Some(&CellValue::Number(3.0))
    );
    assert_eq!(
        astra_edge.effective_value(0, a1("A2")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );

    // 2. Dynamic edges NOT seeded from dirty/removed anchor (Neon repro).
    let mut neon_edge = Workbook::with_sheet_name("NE").expect("wb");
    neon_edge.set_formula(0, a1("A1"), "={1,2}").expect("A1");
    neon_edge.set_formula(0, a1("C1"), "=B1+10").expect("C1");
    neon_edge.set_formula(0, a1("Z9"), "=1+1").expect("Z9");
    neon_edge.recalculate().expect("initial NE");
    neon_edge
        .set_formula(0, a1("A1"), "=C1+5")
        .expect("edit A1");
    let rep = neon_edge.recalculate_incremental().expect("inc NE");
    assert!(!rep.has_cycles());
    assert_eq!(
        neon_edge.effective_value(0, a1("C1")),
        Some(&CellValue::Number(10.0))
    );
    assert_eq!(
        neon_edge.effective_value(0, a1("A1")),
        Some(&CellValue::Number(15.0))
    );

    // 3. Safe overlap eviction (Astra): D1:D2, A3:B3, expand B2:C2 -> B2:D3.
    let mut ov_astra = Workbook::with_sheet_name("OA").expect("wb");
    ov_astra.set_formula(0, a1("D1"), "={1;2}").expect("D1:D2");
    ov_astra.set_formula(0, a1("A3"), "={3,4}").expect("A3:B3");
    ov_astra.set_formula(0, a1("B2"), "={5,6}").expect("B2:C2");
    ov_astra.recalculate().expect("initial OA");
    ov_astra
        .set_formula(0, a1("B2"), "={5,6,7;8,9,10}")
        .expect("expand B2");
    ov_astra.recalculate_incremental().expect("inc OA");
    let mut ov_astra_full = ov_astra.clone();
    ov_astra_full.recalculate().expect("full OA");
    assert_eq!(
        ov_astra.spill_range(0, a1("A3")).map(|r| r.end),
        Some(a1("B3"))
    );
    assert_eq!(
        ov_astra_full.spill_range(0, a1("A3")).map(|r| r.end),
        Some(a1("B3"))
    );
    assert_eq!(
        ov_astra.effective_value(0, a1("B2")),
        ov_astra_full.effective_value(0, a1("B2"))
    );

    // 4. Safe overlap eviction (Neon 1): I1={1;2}, H2=1, G3={1,2,3,4,5}, expand H2.
    let mut ov_n1 = Workbook::with_sheet_name("ON1").expect("wb");
    ov_n1.set_formula(0, a1("I1"), "={1;2}").expect("I1");
    ov_n1.set_formula(0, a1("H2"), "=1").expect("H2");
    ov_n1.set_formula(0, a1("G3"), "={1,2,3,4,5}").expect("G3");
    ov_n1.recalculate().expect("initial ON1");
    ov_n1
        .set_formula(0, a1("H2"), "={1,2,3,4;5,6,7,8}")
        .expect("expand H2");
    ov_n1.recalculate_incremental().expect("inc ON1");
    let mut ov_n1_full = ov_n1.clone();
    ov_n1_full.recalculate().expect("full ON1");
    let mut ov_n1_reopen = Workbook::from_bytes(&ov_n1.to_bytes().expect("save")).expect("reopen");
    ov_n1_reopen.recalculate().expect("reopen ON1");
    for (label, cand) in [
        ("inc", &ov_n1),
        ("full", &ov_n1_full),
        ("reopen", &ov_n1_reopen),
    ] {
        assert_eq!(
            cand.spill_range(0, a1("G3")).map(|r| r.end),
            Some(a1("K3")),
            "{label}: G3:K3 stays live"
        );
        assert_eq!(
            cand.effective_value(0, a1("H2")),
            Some(&CellValue::Error("#SPILL!".to_owned())),
            "{label}: H2 blocked"
        );
    }

    // 5. Safe overlap eviction (Neon 2): C1=B2+{1;2}, B2={10,20;30,40}.
    let mut ov_n2 = Workbook::with_sheet_name("ON2").expect("wb");
    ov_n2.set_formula(0, a1("C1"), "=B2+{1;2}").expect("C1");
    ov_n2
        .set_formula(0, a1("B2"), "={10,20;30,40}")
        .expect("B2");
    ov_n2.recalculate().expect("recalc ON2");
    assert_eq!(
        ov_n2.spill_range(0, a1("B2")).map(|r| r.end),
        Some(a1("C3"))
    );
    assert_eq!(
        ov_n2.effective_value(0, a1("C1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );

    // 6. Edge-cell intermediate arrays & IFERROR/ISERROR around boundary overflow.
    let mut edge = Workbook::with_sheet_name("Edge").expect("wb");
    edge.set_cell_value(0, a1("A1"), CellValue::Number(1.0))
        .expect("A1");
    edge.set_cell_value(0, a1("A2"), CellValue::Number(2.0))
        .expect("A2");
    edge.set_cell_value(0, a1("B1"), CellValue::Number(2.0))
        .expect("B1");
    edge.set_formula(0, a1("XFD1"), "=SUM(A1:B1*2)")
        .expect("XFD1");
    edge.set_formula(0, a1("XFD2"), "=SUM({1,2}+{3,4})")
        .expect("XFD2");
    edge.set_formula(0, a1("A1048576"), "=SUM(A1:A2*10)")
        .expect("A1048576");
    edge.set_formula(0, a1("B1048576"), "=SUM(A1:A2+1)")
        .expect("B1048576");
    edge.set_formula(0, a1("D2"), "=IFERROR(A:A+1, 42)")
        .expect("IFERROR boundary");
    edge.set_formula(0, a1("E2"), "=ISERROR(A:A+1)")
        .expect("ISERROR boundary");
    edge.set_formula(0, a1("F2"), "=A:A+1")
        .expect("direct boundary");
    // 7. Non-spilling scalar error referenced with `#` returns `#REF!`.
    edge.set_formula(0, a1("H1"), "=1/0")
        .expect("H1 scalar error");
    edge.set_formula(0, a1("I1"), "=H1#")
        .expect("I1 spill ref to scalar error");
    edge.recalculate().expect("recalc Edge");
    assert_eq!(
        edge.effective_value(0, a1("XFD1")),
        Some(&CellValue::Number(6.0))
    );
    assert_eq!(
        edge.effective_value(0, a1("XFD2")),
        Some(&CellValue::Number(10.0))
    );
    assert_eq!(
        edge.effective_value(0, a1("A1048576")),
        Some(&CellValue::Number(30.0))
    );
    assert_eq!(
        edge.effective_value(0, a1("B1048576")),
        Some(&CellValue::Number(5.0))
    );
    assert_eq!(
        edge.effective_value(0, a1("D2")),
        Some(&CellValue::Number(42.0))
    );
    assert_eq!(
        edge.effective_value(0, a1("E2")),
        Some(&CellValue::Boolean(true))
    );
    assert_eq!(
        edge.effective_value(0, a1("F2")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    assert_eq!(
        edge.spill_diagnostic(0, a1("F2")).map(|d| d.kind),
        Some(SpillBlockerKind::Boundary)
    );
    assert_eq!(
        edge.effective_value(0, a1("I1")),
        Some(&CellValue::Error("#REF!".to_owned()))
    );

    // 8. All-or-none dependency protection: C1 depends on B2:C2 and also
    //    overlaps independent A4:C4; NEITHER may be evicted.
    let mut aon = Workbook::with_sheet_name("AON").expect("wb");
    aon.set_formula(0, a1("B2"), "={1,2}").expect("B2:C2");
    aon.set_formula(0, a1("A4"), "={3,4,5}").expect("A4:C4");
    aon.set_formula(0, a1("C1"), "=B2+{1;2;3;4}")
        .expect("C1:C4");
    aon.recalculate().expect("recalc AON");
    assert_eq!(aon.spill_range(0, a1("B2")).map(|r| r.end), Some(a1("C2")));
    assert_eq!(aon.spill_range(0, a1("A4")).map(|r| r.end), Some(a1("C4")));
    assert_eq!(
        aon.effective_value(0, a1("C1")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );

    // 9. Caught boundary overflow in IFERROR does not leak onto fallback #SPILL!.
    let mut leak = Workbook::with_sheet_name("Leak").expect("wb");
    leak.set_cell_value(0, a1("C1"), CellValue::Number(99.0))
        .expect("blocker for B1");
    leak.set_formula(0, a1("B1"), "={1,2}").expect("B1 blocked");
    leak.set_formula(0, a1("D2"), "=IFERROR(A:A+1, B1#)")
        .expect("D2 fallback to blocked B1");
    leak.recalculate().expect("recalc Leak");
    assert_eq!(
        leak.effective_value(0, a1("D2")),
        Some(&CellValue::Error("#SPILL!".to_owned()))
    );
    assert!(
        leak.spill_diagnostic(0, a1("D2")).is_none(),
        "D2 propagated B1's #SPILL! rather than overflowing its own boundary"
    );
}
