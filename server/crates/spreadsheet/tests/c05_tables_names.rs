//! Integration tests for C05 (#1077): structured tables, structured references,
//! workbook vs worksheet-scoped defined names, data validation, conditional
//! formatting priority, copy-paste scope safety, and atomic undo/redo.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use setjoin_spreadsheet::{
    AppliedCfRule, CellAddr, CellValue, CfOperator, CfRuleKind, CfStyle, ConditionalFormatRule,
    DataValidationRule, DefinedName, ExcelDate, Rgb, ScopedDefinedName, TotalsRowFunction,
    ValidationErrorStyle, ValidationOperator, ValidationResult, ValidationType, Workbook,
};
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

fn a1(text: &str) -> CellAddr {
    CellAddr::from_a1(text).expect("valid A1 address")
}

fn read_zip_entries(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("open zip");
    let mut map = BTreeMap::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).expect("entry");
        let name = entry.name().expect("name").into_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).expect("read");
        map.insert(name, data);
    }
    map
}

fn write_zip_entries(entries: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        for (name, data) in entries {
            writer
                .start_file(name, SimpleFileOptions::DEFAULT)
                .expect("start file");
            writer.write_all(data).expect("write");
        }
        writer.finish().expect("finish");
    }
    cursor.into_inner()
}

fn build_sales_workbook() -> Workbook {
    let mut wb = Workbook::with_sheet_name("Sales").expect("wb");
    wb.add_sheet("Summary").expect("summary sheet");

    // Header row
    wb.set_cell_value(0, a1("A1"), CellValue::Text("Item".to_owned()))
        .expect("A1");
    wb.set_cell_value(0, a1("B1"), CellValue::Text("Qty".to_owned()))
        .expect("B1");
    wb.set_cell_value(0, a1("C1"), CellValue::Text("Price".to_owned()))
        .expect("C1");
    wb.set_cell_value(0, a1("D1"), CellValue::Text("Amount".to_owned()))
        .expect("D1");

    // Data rows
    wb.set_cell_value(0, a1("A2"), CellValue::Text("Pen".to_owned()))
        .expect("A2");
    wb.set_cell_value(0, a1("B2"), CellValue::Number(2.0))
        .expect("B2");
    wb.set_cell_value(0, a1("C2"), CellValue::Number(5.0))
        .expect("C2");
    wb.set_formula(0, a1("D2"), "=[@Qty]*[@Price]").expect("D2");

    wb.set_cell_value(0, a1("A3"), CellValue::Text("Book".to_owned()))
        .expect("A3");
    wb.set_cell_value(0, a1("B3"), CellValue::Number(3.0))
        .expect("B3");
    wb.set_cell_value(0, a1("C3"), CellValue::Number(10.0))
        .expect("C3");
    wb.set_formula(0, a1("D3"), "=[@Qty]*[@Price]").expect("D3");

    // Totals row label at A4
    wb.set_cell_value(0, a1("A4"), CellValue::Text("Total".to_owned()))
        .expect("A4");

    let id = wb
        .add_table(0, "SalesTbl", a1("A1"), a1("D4"), 1, 1, true)
        .expect("add table");
    assert_eq!(id, 1);
    wb.set_table_calculated_column_formula("SalesTbl", "Amount", "=[@Qty]*[@Price]")
        .expect("calc col");
    wb.set_table_totals_function("SalesTbl", "Amount", TotalsRowFunction::Sum)
        .expect("totals sum");
    wb.set_table_totals_function("SalesTbl", "Qty", TotalsRowFunction::CountNums)
        .expect("totals countNums");

    // Cross-sheet summary referencing structured table columns and specifiers.
    wb.set_formula(1, a1("A1"), "=SUM(SalesTbl[Amount])")
        .expect("sum");
    wb.set_formula(1, a1("A2"), "=SUM(SalesTbl[[#Data],[Qty]])")
        .expect("qty sum");
    wb.set_formula(1, a1("A3"), "=SalesTbl[[#Headers],[Amount]]")
        .expect("header");
    wb.set_formula(1, a1("A4"), "=SalesTbl[[#Totals],[Amount]]")
        .expect("total");
    wb.set_formula(1, a1("A5"), "=COUNTA(SalesTbl[#All])")
        .expect("all count");
    wb.set_formula(1, a1("A6"), "=COUNTA(SalesTbl[#Headers])")
        .expect("headers count");
    wb.set_formula(1, a1("A7"), "=COUNTA(SalesTbl[#Totals])")
        .expect("totals count");
    wb.set_formula(1, a1("A8"), "=SUM(SalesTbl[[#Data],[Qty]:[Price]])")
        .expect("multi col");
    wb
}

#[test]
fn structured_table_expansion_recalculation_and_xlsx_round_trip() {
    let mut wb = build_sales_workbook();
    wb.recalculate().expect("initial recalc");

    assert_eq!(
        wb.cell(0, a1("D2")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(10.0))
    );
    assert_eq!(
        wb.cell(0, a1("D3")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(30.0))
    );
    assert_eq!(
        wb.cell(0, a1("D4")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(40.0))
    );
    assert_eq!(
        wb.cell(1, a1("A1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(40.0))
    );
    assert_eq!(
        wb.cell(1, a1("A3")).and_then(|c| c.cached.clone()),
        Some(CellValue::Text("Amount".to_owned()))
    );
    assert_eq!(
        wb.cell(1, a1("A4")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(40.0))
    );
    assert_eq!(
        wb.cell(1, a1("A5")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(15.0))
    );
    assert_eq!(
        wb.cell(1, a1("A6")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(4.0))
    );
    assert_eq!(
        wb.cell(1, a1("A7")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(3.0))
    );
    assert_eq!(
        wb.cell(1, a1("A8")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(20.0))
    );

    // Append row directly beneath data (shifts totals row down from 4 to 5).
    let row = wb
        .append_table_row(
            "SalesTbl",
            &[
                CellValue::Text("Bag".to_owned()),
                CellValue::Number(4.0),
                CellValue::Number(20.0),
            ],
        )
        .expect("append row");
    assert_eq!(row, 4);
    let tbl = wb.table_by_name("salestbl").expect("case-insensitive");
    assert_eq!(tbl.ref_string(), "A1:D5");
    assert_eq!(tbl.auto_filter_string().as_deref(), Some("A1:D4"));
    assert_eq!(tbl.totals_row(), Some(5));

    // Incremental recalc updates calculated column, totals row, and cross-sheet summary.
    let report = wb.recalculate_incremental().expect("incremental");
    assert!(!report.has_cycles());
    assert_eq!(
        wb.cell(0, a1("D4")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(80.0))
    );
    assert_eq!(
        wb.cell(0, a1("D5")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(120.0))
    );
    assert_eq!(
        wb.cell(0, a1("B5")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(3.0))
    );
    assert_eq!(
        wb.cell(1, a1("A1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(120.0))
    );
    assert_eq!(
        wb.cell(1, a1("A4")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(120.0))
    );

    // Save to XLSX bytes and reopen; verify table XML, rels, content types, and recalc parity.
    let bytes = wb.to_bytes().expect("save xlsx");
    let entries = read_zip_entries(&bytes);
    assert!(entries.contains_key("xl/tables/table1.xml"));
    assert!(entries.contains_key("xl/worksheets/_rels/sheet1.xml.rels"));
    let ct = String::from_utf8(entries["[Content_Types].xml"].clone()).expect("ct utf8");
    assert!(ct.contains("/xl/tables/table1.xml"));
    let s1 = String::from_utf8(entries["xl/worksheets/sheet1.xml"].clone()).expect("s1 utf8");
    assert!(s1.contains("<tableParts count=\"1\">"));

    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen");
    assert_eq!(reopened.tables().len(), 1);
    let rt = reopened.table_by_name("SalesTbl").expect("table");
    assert_eq!(rt.ref_string(), "A1:D5");
    assert_eq!(rt.auto_filter_string().as_deref(), Some("A1:D4"));
    assert_eq!(rt.totals_row(), Some(5));
    reopened.recalculate().expect("reopened recalc");
    assert_eq!(
        reopened.cell(1, a1("A1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(120.0))
    );
}

#[test]
fn table_without_totals_row_expands_and_grid_edits_maintain_invariants() {
    let mut wb = Workbook::with_sheet_name("Data").expect("wb");
    wb.set_cell_value(0, a1("A1"), CellValue::Text("Name".to_owned()))
        .expect("A1");
    wb.set_cell_value(0, a1("B1"), CellValue::Text("Val".to_owned()))
        .expect("B1");
    wb.set_cell_value(0, a1("A2"), CellValue::Text("a".to_owned()))
        .expect("A2");
    wb.set_cell_value(0, a1("B2"), CellValue::Number(10.0))
        .expect("B2");
    wb.add_table(0, "Items", a1("A1"), a1("B2"), 1, 0, true)
        .expect("table");
    wb.set_formula(0, a1("D1"), "=SUM(Items[Val])")
        .expect("sum");

    let row = wb
        .append_table_row(
            "Items",
            &[CellValue::Text("b".to_owned()), CellValue::Number(25.0)],
        )
        .expect("append");
    assert_eq!(row, 3);
    assert_eq!(wb.table_by_name("Items").expect("t").ref_string(), "A1:B3");
    assert_eq!(
        wb.table_by_name("Items")
            .expect("t")
            .auto_filter_string()
            .as_deref(),
        Some("A1:B3")
    );

    // Insert row above shifts table down cleanly.
    wb.insert_rows(0, 1, 2).expect("insert above");
    assert_eq!(wb.table_by_name("Items").expect("t").ref_string(), "A3:B5");

    // Insert column inside table expands width and adds a new column definition.
    wb.insert_columns(0, 2, 1).expect("insert col");
    assert_eq!(wb.table_by_name("Items").expect("t").ref_string(), "A3:C5");
    assert_eq!(wb.table_by_name("Items").expect("t").columns.len(), 3);

    // Delete column inside table shrinks cleanly.
    wb.delete_columns(0, 2, 1).expect("delete col");
    assert_eq!(wb.table_by_name("Items").expect("t").ref_string(), "A3:B5");

    // Delete header alone fails closed atomically.
    let err = wb
        .delete_rows(0, 3, 1)
        .expect_err("header deletion blocked");
    assert!(matches!(err, setjoin_spreadsheet::Error::Conflict(_)));
    assert_eq!(wb.table_by_name("Items").expect("t").ref_string(), "A3:B5");

    // Remove table marks structured ref dirty -> #REF!.
    assert!(wb.remove_table("Items"));
    assert!(!wb.remove_table("Items"));
    wb.recalculate().expect("recalc after remove");
    assert_eq!(
        wb.cell(0, a1("D3")).and_then(|c| c.cached.clone()),
        Some(CellValue::Error("#REF!".to_owned()))
    );
}

#[test]
fn table_xml_malformed_overlapping_and_external_packages_are_rejected() {
    let wb = build_sales_workbook();
    let base = wb.to_bytes().expect("base");

    // 1. Reversed table ref -> Invalid.
    let mut entries = read_zip_entries(&base);
    let table_xml = String::from_utf8(entries["xl/tables/table1.xml"].clone()).expect("utf8");
    entries.insert(
        "xl/tables/table1.xml".to_owned(),
        table_xml
            .replace("ref=\"A1:D4\"", "ref=\"D4:A1\"")
            .into_bytes(),
    );
    assert!(Workbook::from_bytes(&write_zip_entries(&entries)).is_err());

    // 2. External worksheet relationship -> Unsupported.
    let mut entries = read_zip_entries(&base);
    let rels =
        String::from_utf8(entries["xl/worksheets/_rels/sheet1.xml.rels"].clone()).expect("utf8");
    entries.insert(
        "xl/worksheets/_rels/sheet1.xml.rels".to_owned(),
        rels.replace(
            "Target=\"../tables/table1.xml\"",
            "Target=\"https://example.invalid/t.xml\" TargetMode=\"External\"",
        )
        .into_bytes(),
    );
    assert!(Workbook::from_bytes(&write_zip_entries(&entries))
        .expect_err("external rel")
        .is_unsupported());

    // 3. Missing table rels part -> Invalid.
    let mut entries = read_zip_entries(&base);
    entries.remove("xl/worksheets/_rels/sheet1.xml.rels");
    assert!(Workbook::from_bytes(&write_zip_entries(&entries)).is_err());

    // 4. Duplicate/overlapping tables refused on add_table.
    let mut dup = wb.clone();
    assert!(dup
        .add_table(0, "SalesTbl", a1("F1"), a1("G3"), 1, 0, false)
        .is_err());
    assert!(dup
        .add_table(0, "Overlap", a1("C2"), a1("E5"), 1, 0, false)
        .is_err());

    // 5. TotalsRowFunction round-trip + rejection of unknown xml values.
    for func in [
        TotalsRowFunction::None,
        TotalsRowFunction::Sum,
        TotalsRowFunction::Average,
        TotalsRowFunction::Count,
        TotalsRowFunction::CountNums,
        TotalsRowFunction::Min,
        TotalsRowFunction::Max,
        TotalsRowFunction::Custom,
    ] {
        assert!(!func.as_xml().is_empty());
    }
    let mut entries = read_zip_entries(&base);
    entries.insert(
        "xl/tables/table1.xml".to_owned(),
        table_xml
            .replace("totalsRowFunction=\"sum\"", "totalsRowFunction=\"bogus\"")
            .into_bytes(),
    );
    assert!(Workbook::from_bytes(&write_zip_entries(&entries))
        .expect_err("bogus totals func")
        .is_unsupported());
}

#[test]
fn workbook_and_worksheet_scoped_defined_names_do_not_collide_or_leak() {
    let mut wb = Workbook::with_sheet_name("North").expect("wb");
    wb.add_sheet("South").expect("south");
    wb.add_sheet("West").expect("west");

    // Define Rate independently in workbook scope, North (0), and South (1).
    wb.set_defined_name("Rate", "0.1").expect("global");
    wb.set_scoped_defined_name("Rate", "0.2", Some(0))
        .expect("north local");
    wb.set_scoped_defined_name("Rate", "0.3", Some(1))
        .expect("south local");
    // Unqualified sheet-relative ref inside sheet-scoped name.
    wb.set_scoped_defined_name("BaseCell", "A2", Some(0))
        .expect("basecell");
    wb.set_cell_value(0, a1("A2"), CellValue::Number(100.0))
        .expect("A2");

    assert_eq!(
        wb.defined_names().expect("global list"),
        vec![DefinedName {
            name: "Rate".to_owned(),
            formula: "0.1".to_owned(),
        }]
    );
    assert_eq!(wb.all_defined_names().expect("all").len(), 4);
    assert_eq!(
        wb.sheet_defined_names(0).expect("north"),
        vec![
            ScopedDefinedName {
                name: "Rate".to_owned(),
                formula: "0.2".to_owned(),
                local_sheet_id: Some(0),
            },
            ScopedDefinedName {
                name: "BaseCell".to_owned(),
                formula: "A2".to_owned(),
                local_sheet_id: Some(0),
            },
        ]
    );
    assert_eq!(
        wb.resolve_defined_name("Rate", 0)
            .expect("r0")
            .unwrap()
            .formula,
        "0.2"
    );
    assert_eq!(
        wb.resolve_defined_name("Rate", 1)
            .expect("r1")
            .unwrap()
            .formula,
        "0.3"
    );
    assert_eq!(
        wb.resolve_defined_name("Rate", 2)
            .expect("r2")
            .unwrap()
            .formula,
        "0.1"
    );

    wb.set_formula(0, a1("B1"), "=Rate*100").expect("n");
    wb.set_formula(0, a1("B2"), "=BaseCell+5").expect("n base");
    wb.set_formula(1, a1("B1"), "=Rate*100").expect("s");
    wb.set_formula(2, a1("B1"), "=Rate*100").expect("w");
    wb.recalculate().expect("recalc");
    assert_eq!(
        wb.cell(0, a1("B1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(20.0))
    );
    assert_eq!(
        wb.cell(0, a1("B2")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(105.0))
    );
    assert_eq!(
        wb.cell(1, a1("B1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(30.0))
    );
    assert_eq!(
        wb.cell(2, a1("B1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(10.0))
    );

    // Copy formula from North (0) to South (1): no cross-sheet scope leakage!
    wb.copy_cells(0, a1("B1"), a1("B1"), 1, a1("C1"))
        .expect("copy scoped formula");
    wb.recalculate_incremental().expect("recalc copy");
    assert_eq!(
        wb.cell(1, a1("C1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(30.0))
    );

    // Grid edit on North translates sheet-scoped unqualified BaseCell (A2 -> A4).
    wb.insert_rows(0, 1, 2).expect("insert rows on north");
    assert_eq!(
        wb.defined_name_in_scope("BaseCell", Some(0))
            .expect("basecell moved"),
        Some("A4".to_owned())
    );

    // Sheet insert shifts localSheetId accurately.
    wb.insert_sheet(0, "Cover").expect("insert cover");
    assert_eq!(
        wb.defined_name_in_scope("Rate", Some(1)).expect("r1"),
        Some("0.2".to_owned())
    );
    assert_eq!(
        wb.defined_name_in_scope("Rate", Some(2)).expect("r2"),
        Some("0.3".to_owned())
    );
    assert_eq!(wb.defined_name_in_scope("Rate", Some(0)).expect("r0"), None);

    // Move South (2) before North (1).
    wb.move_sheet(2, 1).expect("move south");
    assert_eq!(
        wb.defined_name_in_scope("Rate", Some(1)).expect("south"),
        Some("0.3".to_owned())
    );
    assert_eq!(
        wb.defined_name_in_scope("Rate", Some(2)).expect("north"),
        Some("0.2".to_owned())
    );

    // Save and reopen preserves localSheetId cleanly.
    let bytes = wb.to_bytes().expect("save");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen");
    assert_eq!(
        reopened
            .defined_name_in_scope("Rate", Some(1))
            .expect("reopened south"),
        Some("0.3".to_owned())
    );
    assert_eq!(
        reopened
            .defined_name_in_scope("Rate", Some(2))
            .expect("reopened north"),
        Some("0.2".to_owned())
    );

    // Deleting South removes its local Rate and shifts North from 2 -> 1.
    reopened.delete_sheet(1).expect("delete south");
    assert_eq!(
        reopened
            .defined_name_in_scope("Rate", Some(1))
            .expect("north shifted"),
        Some("0.2".to_owned())
    );
    assert!(reopened
        .remove_scoped_defined_name("BaseCell", Some(1))
        .expect("remove local"));
    assert!(!reopened
        .remove_scoped_defined_name("BaseCell", Some(1))
        .expect("already gone"));

    // Out-of-range localSheetId in XLSX fails closed as Invalid.
    let mut entries = read_zip_entries(&bytes);
    let wb_xml = String::from_utf8(entries["xl/workbook.xml"].clone()).expect("utf8");
    entries.insert(
        "xl/workbook.xml".to_owned(),
        wb_xml
            .replace("localSheetId=\"1\"", "localSheetId=\"99\"")
            .into_bytes(),
    );
    assert!(Workbook::from_bytes(&write_zip_entries(&entries))
        .expect_err("bad localSheetId")
        .is_invalid());
}

#[test]
fn data_validation_enforces_stop_warning_info_and_round_trips() {
    let mut wb = Workbook::with_sheet_name("Entry").expect("wb");
    wb.set_cell_value(0, a1("F1"), CellValue::Text("Open".to_owned()))
        .expect("F1");
    wb.set_cell_value(0, a1("F2"), CellValue::Text("Closed".to_owned()))
        .expect("F2");

    // 1. Whole between 1..100 (Stop)
    wb.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("A1"), a1("A5"))],
            kind: ValidationType::Whole,
            operator: ValidationOperator::Between,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("1".to_owned()),
            formula2: Some("100".to_owned()),
            error_title: Some("Out of range".to_owned()),
            error_message: Some("Enter 1..100".to_owned()),
            show_error_message: true,
        },
    )
    .expect("whole");

    // 2. Decimal >= 0 (Warning)
    wb.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("B1"), a1("B5"))],
            kind: ValidationType::Decimal,
            operator: ValidationOperator::GreaterThanOrEqual,
            error_style: ValidationErrorStyle::Warning,
            allow_blank: true,
            formula1: Some("0".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("decimal");

    // 3. Inline List (Information)
    wb.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("C1"), a1("C1"))],
            kind: ValidationType::List,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Information,
            allow_blank: true,
            formula1: Some("\"Low,Med,High\"".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("inline list");

    // 4. Range List
    wb.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("C2"), a1("C2"))],
            kind: ValidationType::List,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: false,
            formula1: Some("F1:F2".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("range list");

    // 5. Date between 2024-01-01 and 2024-12-31
    wb.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("D1"), a1("D1"))],
            kind: ValidationType::Date,
            operator: ValidationOperator::Between,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("2024-01-01".to_owned()),
            formula2: Some("2024-12-31".to_owned()),
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("date");

    // 6. TextLength <= 5
    wb.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("E1"), a1("E1"))],
            kind: ValidationType::TextLength,
            operator: ValidationOperator::LessThanOrEqual,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("5".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("text length");

    // 7. Custom formula (even number)
    wb.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("A6"), a1("A6"))],
            kind: ValidationType::CustomFormula,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("=MOD(A6,2)=0".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("custom");

    // Enforce Stop rejection without mutating cell.
    wb.set_cell_value(0, a1("A1"), CellValue::Number(50.0))
        .expect("seed A1");
    let rejected = wb
        .set_cell_value_validated(0, a1("A1"), CellValue::Number(150.0))
        .expect("validate");
    assert!(!rejected.is_allowed());
    assert!(matches!(rejected, ValidationResult::Rejected(_)));
    assert!(rejected.diagnostic().expect("diag").blocked);
    assert_eq!(
        wb.cell(0, a1("A1")).map(|c| c.value.clone()),
        Some(CellValue::Number(50.0))
    );
    // Reject fractional number on Whole.
    assert!(!wb
        .validate_cell_input(0, a1("A1"), &CellValue::Number(10.5))
        .expect("frac")
        .is_allowed());
    // Allow valid blank.
    assert_eq!(
        wb.validate_cell_input(0, a1("A1"), &CellValue::Empty)
            .expect("blank"),
        ValidationResult::Valid
    );

    // Warning allows write with diagnostic.
    let warn = wb
        .set_cell_value_validated(0, a1("B1"), CellValue::Number(-5.0))
        .expect("warn");
    assert!(warn.is_allowed());
    assert!(matches!(warn, ValidationResult::Warning(_)));
    assert_eq!(
        wb.cell(0, a1("B1")).map(|c| c.value.clone()),
        Some(CellValue::Number(-5.0))
    );

    // Information allows write with diagnostic.
    let info = wb
        .set_cell_value_validated(0, a1("C1"), CellValue::Text("Unknown".to_owned()))
        .expect("info");
    assert!(info.is_allowed());
    assert!(matches!(info, ValidationResult::Information(_)));

    // Range list accepts case-insensitive match and rejects others.
    assert!(wb
        .validate_cell_input(0, a1("C2"), &CellValue::Text("open".to_owned()))
        .expect("list ok")
        .is_allowed());
    assert!(!wb
        .validate_cell_input(0, a1("C2"), &CellValue::Text("Deleted".to_owned()))
        .expect("list bad")
        .is_allowed());

    // Date validation with safe historical date.
    assert!(wb
        .validate_cell_input(
            0,
            a1("D1"),
            &CellValue::Date(ExcelDate::from_ymd(2024, 6, 15).expect("date"))
        )
        .expect("date ok")
        .is_allowed());
    assert!(!wb
        .validate_cell_input(
            0,
            a1("D1"),
            &CellValue::Date(ExcelDate::from_ymd(2023, 12, 31).expect("date"))
        )
        .expect("date bad")
        .is_allowed());

    // TextLength & CustomFormula.
    assert!(wb
        .validate_cell_input(0, a1("E1"), &CellValue::Text("hello".to_owned()))
        .expect("len ok")
        .is_allowed());
    assert!(!wb
        .validate_cell_input(0, a1("E1"), &CellValue::Text("toolong".to_owned()))
        .expect("len bad")
        .is_allowed());
    assert!(wb
        .validate_cell_input(0, a1("A6"), &CellValue::Number(4.0))
        .expect("even")
        .is_allowed());
    assert!(!wb
        .validate_cell_input(0, a1("A6"), &CellValue::Number(5.0))
        .expect("odd")
        .is_allowed());

    // Save/reopen round-trip keeps all 7 rules active.
    let bytes = wb.to_bytes().expect("save");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen");
    assert_eq!(reopened.data_validations(0).len(), 7);
    assert!(!reopened
        .validate_cell_input(0, a1("A1"), &CellValue::Number(999.0))
        .expect("reopened stop")
        .is_allowed());
    reopened.clear_data_validations(0).expect("clear");
    assert!(reopened.data_validations(0).is_empty());
}

#[test]
fn conditional_formatting_priority_and_stop_if_true_order() {
    let mut wb = Workbook::with_sheet_name("CF").expect("wb");
    wb.set_cell_value(0, a1("A1"), CellValue::Number(150.0))
        .expect("A1");
    wb.set_cell_value(0, a1("A2"), CellValue::Text("Urgent task".to_owned()))
        .expect("A2");
    wb.set_formula(0, a1("A3"), "=100+50").expect("A3");
    wb.recalculate().expect("recalc");

    let red = Rgb::from_hex("FFFF0000").expect("red");
    let yellow = Rgb::from_hex("FFFFFF00").expect("yellow");
    let blue = Rgb::from_hex("FF0000FF").expect("blue");

    // Priority 3 (lowest): bold=true, fill=blue (no stop)
    wb.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("A1"), a1("A3"))],
            3,
            false,
            CfRuleKind::CellIs {
                operator: CfOperator::GreaterThan,
                formulas: vec!["50".to_owned()],
            },
            CfStyle {
                bold: Some(true),
                fill_color: Some(blue),
                ..CfStyle::default()
            },
        ),
    )
    .expect("r1");

    // Priority 1 (highest): fill=red, stop_if_true=true when > 100
    let stop_id = wb
        .add_conditional_format(
            0,
            ConditionalFormatRule::new(
                vec![(a1("A1"), a1("A3"))],
                1,
                true,
                CfRuleKind::CellIs {
                    operator: CfOperator::GreaterThan,
                    formulas: vec!["100".to_owned()],
                },
                CfStyle {
                    fill_color: Some(red),
                    ..CfStyle::default()
                },
            ),
        )
        .expect("r2");

    // Priority 2: italic=true, fill=yellow (should be skipped when priority 1 stops!)
    wb.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("A1"), a1("A3"))],
            2,
            false,
            CfRuleKind::Expression {
                formula: "=A1>10".to_owned(),
            },
            CfStyle {
                italic: Some(true),
                fill_color: Some(yellow),
                ..CfStyle::default()
            },
        ),
    )
    .expect("r3");

    // Text rules
    wb.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("A2"), a1("A2"))],
            1,
            false,
            CfRuleKind::ContainsText {
                text: "urgent".to_owned(),
            },
            CfStyle {
                font_color: Some(red),
                ..CfStyle::default()
            },
        ),
    )
    .expect("r4");
    wb.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("A2"), a1("A2"))],
            2,
            false,
            CfRuleKind::BeginsWith {
                text: "urg".to_owned(),
            },
            CfStyle {
                bold: Some(true),
                ..CfStyle::default()
            },
        ),
    )
    .expect("r5");
    wb.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("A2"), a1("A2"))],
            3,
            false,
            CfRuleKind::EndsWith {
                text: "task".to_owned(),
            },
            CfStyle {
                italic: Some(true),
                ..CfStyle::default()
            },
        ),
    )
    .expect("r6");
    wb.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("A2"), a1("A2"))],
            4,
            false,
            CfRuleKind::NotContainsText {
                text: "zzz".to_owned(),
            },
            CfStyle {
                number_format: Some("@".to_owned()),
                ..CfStyle::default()
            },
        ),
    )
    .expect("r7");

    let eff_a1 = wb
        .evaluate_conditional_formatting(0, a1("A1"))
        .expect("eff A1");
    assert_eq!(eff_a1.stopped_at_rule, Some(stop_id));
    assert_eq!(eff_a1.matched_rules.len(), 1);
    assert_eq!(eff_a1.resolved_style.fill_color, Some(red));
    assert_eq!(eff_a1.resolved_style.bold, None);

    let eff_a3 = wb
        .evaluate_conditional_formatting(0, a1("A3"))
        .expect("eff A3");
    assert_eq!(eff_a3.stopped_at_rule, Some(stop_id));

    let eff_a2 = wb
        .evaluate_conditional_formatting(0, a1("A2"))
        .expect("eff A2");
    // 4 text rules + r3 expression `=A1>10` (A1 is 150).
    assert_eq!(eff_a2.matched_rules.len(), 5);
    assert_eq!(eff_a2.resolved_style.font_color, Some(red));
    assert_eq!(eff_a2.resolved_style.bold, Some(true));
    assert_eq!(eff_a2.resolved_style.italic, Some(true));
    assert_eq!(eff_a2.resolved_style.number_format.as_deref(), Some("@"));
    let _: &AppliedCfRule = &eff_a2.matched_rules[0];

    // Save/reopen round-trip preserves CF rules.
    let bytes = wb.to_bytes().expect("save");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen");
    assert_eq!(reopened.conditional_formats(0).len(), 7);
    reopened.clear_conditional_formats(0).expect("clear");
    assert!(reopened.conditional_formats(0).is_empty());
}

#[test]
fn atomic_undo_redo_reverts_table_insert_names_validation_and_cf_together() {
    let mut wb = build_sales_workbook();
    wb.set_scoped_defined_name("Tax", "0.1", Some(0))
        .expect("tax");
    wb.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("B2"), a1("B3"))],
            kind: ValidationType::Whole,
            operator: ValidationOperator::GreaterThan,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("0".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("dv");
    wb.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("D2"), a1("D3"))],
            1,
            true,
            CfRuleKind::CellIs {
                operator: CfOperator::GreaterThan,
                formulas: vec!["50".to_owned()],
            },
            CfStyle {
                bold: Some(true),
                ..CfStyle::default()
            },
        ),
    )
    .expect("cf");
    wb.recalculate().expect("initial");

    assert!(!wb.can_undo());
    assert!(!wb.can_redo());

    // Transaction 1: fails due to Stop validation rule -> rolls back atomically!
    let err = wb
        .with_undo_transaction("bad append", |w| {
            w.append_table_row(
                "SalesTbl",
                &[
                    CellValue::Text("Bad".to_owned()),
                    CellValue::Number(-5.0),
                    CellValue::Number(10.0),
                ],
            )
        })
        .expect_err("negative qty blocked");
    assert!(matches!(err, setjoin_spreadsheet::Error::Conflict(_)));
    assert_eq!(
        wb.table_by_name("SalesTbl").expect("t").ref_string(),
        "A1:D4"
    );
    assert_eq!(wb.undo_depth(), 0);

    // Transaction 2: combined row insert + name update + calc.
    wb.with_undo_transaction("insert and update", |w| {
        w.insert_rows(0, 3, 1)?;
        w.set_cell_value(0, a1("A3"), CellValue::Text("Folder".to_owned()))?;
        w.set_cell_value(0, a1("B3"), CellValue::Number(5.0))?;
        w.set_cell_value(0, a1("C3"), CellValue::Number(8.0))?;
        w.set_formula(0, a1("D3"), "=[@Qty]*[@Price]")?;
        w.set_scoped_defined_name("Tax", "0.15", Some(0))?;
        w.recalculate()?;
        Ok(())
    })
    .expect("tx2");

    assert!(wb.can_undo());
    assert_eq!(wb.undo_depth(), 1);
    assert_eq!(
        wb.table_by_name("SalesTbl").expect("t").ref_string(),
        "A1:D5"
    );
    assert_eq!(wb.data_validations(0)[0].sqref, vec![(a1("B2"), a1("B4"))]);
    assert_eq!(
        wb.conditional_formats(0)[0].sqref,
        vec![(a1("D2"), a1("D4"))]
    );
    assert_eq!(
        wb.defined_name_in_scope("Tax", Some(0)).expect("tax"),
        Some("0.15".to_owned())
    );
    assert_eq!(
        wb.cell(1, a1("A1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(80.0))
    );

    // Undo restores everything atomically.
    assert_eq!(wb.undo().as_deref(), Some("insert and update"));
    assert!(wb.can_redo());
    assert_eq!(wb.redo_depth(), 1);
    assert_eq!(
        wb.table_by_name("SalesTbl").expect("t").ref_string(),
        "A1:D4"
    );
    assert_eq!(wb.data_validations(0)[0].sqref, vec![(a1("B2"), a1("B3"))]);
    assert_eq!(
        wb.conditional_formats(0)[0].sqref,
        vec![(a1("D2"), a1("D3"))]
    );
    assert_eq!(
        wb.defined_name_in_scope("Tax", Some(0)).expect("tax"),
        Some("0.1".to_owned())
    );
    assert_eq!(
        wb.cell(1, a1("A1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(40.0))
    );

    // Redo reapplies everything atomically.
    assert_eq!(wb.redo().as_deref(), Some("insert and update"));
    assert_eq!(
        wb.table_by_name("SalesTbl").expect("t").ref_string(),
        "A1:D5"
    );
    assert_eq!(
        wb.cell(1, a1("A1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(80.0))
    );

    // Explicit checkpoint + clear_undo_history.
    wb.save_undo_point("cp");
    assert_eq!(wb.undo_depth(), 2);
    assert_eq!(wb.redo_depth(), 0);
    wb.clear_undo_history();
    assert!(!wb.can_undo());
    assert!(!wb.can_redo());

    // Bounded history cap (64 checkpoints).
    for i in 0..70 {
        wb.save_undo_point(&format!("step-{i}"));
    }
    assert_eq!(wb.undo_depth(), 64);
    wb.undo();
    wb.redo();
}

#[test]
fn table_validation_cf_and_sheet_rels_edge_cases_cover_error_paths() {
    // Table column / totals / calc formula / sheet-index edge cases.
    let mut wb = Workbook::with_sheet_name("T1").expect("wb");
    wb.add_sheet("T2").expect("t2");
    wb.set_cell_value(0, a1("A1"), CellValue::Text("ColA".to_owned()))
        .expect("A1");
    wb.set_cell_value(0, a1("B1"), CellValue::Text("ColB".to_owned()))
        .expect("B1");
    wb.set_cell_value(0, a1("A2"), CellValue::Number(10.0))
        .expect("A2");
    wb.set_cell_value(0, a1("B2"), CellValue::Number(20.0))
        .expect("B2");
    wb.set_cell_value(0, a1("A3"), CellValue::Number(30.0))
        .expect("A3");
    wb.set_cell_value(0, a1("B3"), CellValue::Number(40.0))
        .expect("B3");
    wb.add_table(0, "Tbl", a1("A1"), a1("B3"), 1, 0, true)
        .expect("tbl");

    // Reversed range / bad totals / bad calc formula.
    assert!(wb
        .add_table(0, "Bad", a1("B3"), a1("A1"), 1, 0, false)
        .is_err());
    assert!(wb
        .set_table_totals_function("Missing", "ColA", TotalsRowFunction::Sum)
        .is_err());
    assert!(wb
        .set_table_totals_function("Tbl", "MissingCol", TotalsRowFunction::Sum)
        .is_err());
    assert!(wb
        .set_table_calculated_column_formula("Tbl", "ColB", "")
        .is_err());
    assert!(wb
        .set_table_calculated_column_formula("Missing", "ColB", "=1")
        .is_err());
    assert!(wb
        .set_table_calculated_column_formula("Tbl", "MissingCol", "=1")
        .is_err());
    assert!(wb.append_table_row("Missing", &[]).is_err());

    // Sheet insert/move/delete remap table sheet_index cleanly.
    wb.insert_sheet(0, "Lead").expect("lead");
    assert_eq!(wb.table_by_name("Tbl").expect("t").sheet_index, 1);
    wb.move_sheet(1, 2).expect("move");
    assert_eq!(wb.table_by_name("Tbl").expect("t").sheet_index, 2);
    wb.move_sheet(2, 1).expect("move back");
    assert_eq!(wb.table_by_name("Tbl").expect("t").sheet_index, 1);
    wb.move_sheet(1, 1).expect("noop move");
    assert_eq!(wb.table_by_name("Tbl").expect("t").sheet_index, 1);

    // Table with totals row, column edits left/right/inside/all, row edits above/delete totals.
    wb.set_cell_value(1, a1("A4"), CellValue::Text("Sum".to_owned()))
        .expect("A4");
    wb.insert_columns(1, 1, 1).expect("insert col left");
    assert_eq!(wb.table_by_name("Tbl").expect("t").ref_string(), "B1:C3");
    wb.delete_columns(1, 1, 1).expect("delete col left");
    assert_eq!(wb.table_by_name("Tbl").expect("t").ref_string(), "A1:B3");
    wb.insert_rows(1, 1, 1).expect("insert row above");
    assert_eq!(wb.table_by_name("Tbl").expect("t").ref_string(), "A2:B4");
    wb.delete_rows(1, 1, 1).expect("delete row above");
    assert_eq!(wb.table_by_name("Tbl").expect("t").ref_string(), "A1:B3");

    // Structured table XML validation errors via XLSX tampering.
    let base = wb.to_bytes().expect("save");
    let entries = read_zip_entries(&base);
    let table_xml = String::from_utf8(entries["xl/tables/table1.xml"].clone()).expect("utf8");
    let rels_xml =
        String::from_utf8(entries["xl/worksheets/_rels/sheet1.xml.rels"].clone()).expect("utf8");
    let s1_xml = String::from_utf8(entries["xl/worksheets/sheet1.xml"].clone()).expect("utf8");

    for bad_table in [
        table_xml.replace("id=\"1\"", "id=\"0\""),
        table_xml.replace("name=\"Tbl\"", "name=\"1Bad\""),
        table_xml.replace("displayName=\"Tbl\"", "displayName=\"\""),
        table_xml.replace("headerRowCount=\"1\"", "headerRowCount=\"2\""),
        table_xml.replace("ref=\"A1:B3\"", "ref=\"A1:C3\""),
        table_xml.replace("ref=\"A1:B3\"", "ref=\"A1:B1\" totalsRowCount=\"1\""),
        table_xml.replace("<tableColumn id=\"2\"", "<tableColumn id=\"1\""),
        table_xml.replace("name=\"ColB\"", "name=\"ColA\""),
        table_xml.replace("name=\"ColB\"", "name=\"\""),
        table_xml.replace("autoFilter ref=\"A1:B3\"", "autoFilter ref=\"A1:Z9\""),
        table_xml.replace("</tableColumns>", "</tableColumns><unknown/>"),
        table_xml
            .replace("<table ", "<table xmlns:q=\"urn:q\" ")
            .replace("</tableColumns>", "</tableColumns><q:bad/>"),
        table_xml.replace("<tableColumn ", "<badCol "),
        table_xml.replace("<table ", "<notTable "),
    ] {
        let mut e = entries.clone();
        e.insert("xl/tables/table1.xml".to_owned(), bad_table.into_bytes());
        assert!(Workbook::from_bytes(&write_zip_entries(&e)).is_err());
    }

    // Bad table rels / tableParts.
    for (part, content) in [
        (
            "xl/worksheets/_rels/sheet1.xml.rels",
            rels_xml.replace("relationships/table", "relationships/hyperlink"),
        ),
        (
            "xl/worksheets/_rels/sheet1.xml.rels",
            rels_xml.replace("../tables/table1.xml", "../other/x.xml"),
        ),
        (
            "xl/worksheets/sheet1.xml",
            s1_xml.replace("<tablePart r:id=\"rId1\"/>", "<tablePart r:id=\"rId9\"/>"),
        ),
        (
            "xl/worksheets/sheet1.xml",
            s1_xml.replace(
                "<tablePart r:id=\"rId1\"/>",
                "<tablePart r:id=\"rId1\"/><tablePart r:id=\"rId1\"/>",
            ),
        ),
        (
            "xl/worksheets/sheet1.xml",
            s1_xml.replace(
                "<tableParts count=\"1\"><tablePart r:id=\"rId1\"/></tableParts>",
                "",
            ),
        ),
    ] {
        let mut e = entries.clone();
        e.insert(part.to_owned(), content.into_bytes());
        assert!(Workbook::from_bytes(&write_zip_entries(&e)).is_err());
    }

    // Deleting sheet owning table removes table cleanly and refusing last-sheet delete.
    wb.delete_sheet(1).expect("delete sheet with table");
    assert!(wb.tables().is_empty());
    wb.delete_sheet(0).expect("delete lead");
    assert!(wb.delete_sheet(0).is_err());

    // Add a headerless table, delete totals/columns/rows.
    wb.add_table(0, "NoHdr", a1("A1"), a1("B3"), 0, 1, false)
        .expect("nohdr");
    wb.delete_rows(0, 3, 1).expect("delete totals row");
    assert_eq!(wb.table_by_name("NoHdr").expect("nh").totals_row_count, 0);
    wb.delete_columns(0, 1, 2).expect("delete all table cols");
    assert!(wb.table_by_name("NoHdr").is_none());

    // Data validation validation-error & operator branches.
    let mut dvwb = Workbook::with_sheet_name("DV").expect("dv");
    dvwb.set_cell_value(0, a1("A1"), CellValue::Number(5.0))
        .expect("A1");
    for bad in [
        DataValidationRule {
            sqref: vec![],
            kind: ValidationType::Whole,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("1".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
        DataValidationRule {
            sqref: vec![(a1("B2"), a1("A1"))],
            kind: ValidationType::Whole,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("1".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
        DataValidationRule {
            sqref: vec![(a1("A1"), a1("A1"))],
            kind: ValidationType::Whole,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: None,
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
        DataValidationRule {
            sqref: vec![(a1("A1"), a1("A1"))],
            kind: ValidationType::Whole,
            operator: ValidationOperator::Between,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("1".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
        DataValidationRule {
            sqref: vec![(a1("A1"), a1("A1"))],
            kind: ValidationType::None,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("bad\u{0007}".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    ] {
        assert!(dvwb.add_data_validation(0, bad).is_err());
    }
    dvwb.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("A1"), a1("C3"))],
            kind: ValidationType::None,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Information,
            allow_blank: true,
            formula1: None,
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("none rule");
    assert_eq!(
        dvwb.validate_cell_input(0, a1("A1"), &CellValue::Text("ok".to_owned()))
            .expect("ok"),
        ValidationResult::Valid
    );
    dvwb.insert_columns(0, 2, 1).expect("dv insert col");
    assert_eq!(
        dvwb.data_validations(0)[0].sqref,
        vec![(a1("A1"), a1("D3"))]
    );
    dvwb.delete_columns(0, 2, 1).expect("dv delete col");
    assert_eq!(
        dvwb.data_validations(0)[0].sqref,
        vec![(a1("A1"), a1("C3"))]
    );

    // Validation XML error branches.
    let dv_bytes = dvwb.to_bytes().expect("save dv");
    let dv_entries = read_zip_entries(&dv_bytes);
    let dv_s1 = String::from_utf8(dv_entries["xl/worksheets/sheet1.xml"].clone()).expect("utf8");
    for bad_xml in [
        dv_s1.replace("type=\"none\"", "type=\"bogus\""),
        dv_s1.replace("operator=\"equal\"", "operator=\"bogus\""),
        dv_s1.replace("errorStyle=\"information\"", "errorStyle=\"bogus\""),
        dv_s1.replace("sqref=\"A1:C3\"", ""),
        dv_s1.replace("<dataValidation ", "<badDv "),
    ] {
        let mut e = dv_entries.clone();
        e.insert("xl/worksheets/sheet1.xml".to_owned(), bad_xml.into_bytes());
        assert!(Workbook::from_bytes(&write_zip_entries(&e)).is_err());
    }

    // Conditional formatting operators & error branches.
    let mut cfwb = Workbook::with_sheet_name("CF2").expect("cf2");
    cfwb.set_cell_value(0, a1("A1"), CellValue::Number(50.0))
        .expect("A1");
    cfwb.set_cell_value(0, a1("A2"), CellValue::Text("Alpha".to_owned()))
        .expect("A2");
    for (op, f1, f2, expected) in [
        (CfOperator::Equal, "50", None, true),
        (CfOperator::NotEqual, "49", None, true),
        (CfOperator::LessThan, "60", None, true),
        (CfOperator::LessThanOrEqual, "50", None, true),
        (CfOperator::GreaterThanOrEqual, "50", None, true),
        (CfOperator::Between, "10", Some("60"), true),
        (CfOperator::NotBetween, "10", Some("20"), true),
    ] {
        let mut formulas = vec![f1.to_owned()];
        if let Some(second) = f2 {
            formulas.push(second.to_owned());
        }
        cfwb.clear_conditional_formats(0).expect("clear");
        cfwb.add_conditional_format(
            0,
            ConditionalFormatRule::new(
                vec![(a1("A1"), a1("A1"))],
                1,
                false,
                CfRuleKind::CellIs {
                    operator: op,
                    formulas,
                },
                CfStyle {
                    bold: Some(true),
                    ..CfStyle::default()
                },
            ),
        )
        .expect("add op");
        assert_eq!(
            !cfwb
                .evaluate_conditional_formatting(0, a1("A1"))
                .expect("eval")
                .matched_rules
                .is_empty(),
            expected,
            "{op:?}"
        );
    }
    // Text CellIs Equal / NotEqual
    cfwb.clear_conditional_formats(0).expect("clear");
    cfwb.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("A2"), a1("A2"))],
            1,
            false,
            CfRuleKind::CellIs {
                operator: CfOperator::Equal,
                formulas: vec!["\"alpha\"".to_owned()],
            },
            CfStyle::default(),
        ),
    )
    .expect("text eq");
    assert_eq!(
        cfwb.evaluate_conditional_formatting(0, a1("A2"))
            .expect("eval")
            .matched_rules
            .len(),
        1
    );
    // Validation errors for CF rules.
    for bad in [
        ConditionalFormatRule::new(
            vec![],
            1,
            false,
            CfRuleKind::Expression {
                formula: "1".to_owned(),
            },
            CfStyle::default(),
        ),
        ConditionalFormatRule::new(
            vec![(a1("B2"), a1("A1"))],
            1,
            false,
            CfRuleKind::Expression {
                formula: "1".to_owned(),
            },
            CfStyle::default(),
        ),
        ConditionalFormatRule::new(
            vec![(a1("A1"), a1("A1"))],
            1,
            false,
            CfRuleKind::CellIs {
                operator: CfOperator::Equal,
                formulas: vec![],
            },
            CfStyle::default(),
        ),
        ConditionalFormatRule::new(
            vec![(a1("A1"), a1("A1"))],
            1,
            false,
            CfRuleKind::CellIs {
                operator: CfOperator::Between,
                formulas: vec!["1".to_owned()],
            },
            CfStyle::default(),
        ),
        ConditionalFormatRule::new(
            vec![(a1("A1"), a1("A1"))],
            1,
            false,
            CfRuleKind::Expression {
                formula: "".to_owned(),
            },
            CfStyle::default(),
        ),
    ] {
        assert!(cfwb.add_conditional_format(0, bad).is_err());
    }
    // CF XML round-trip for text rules + error branches.
    let cf_bytes = cfwb.to_bytes().expect("save cf");
    let cf_entries = read_zip_entries(&cf_bytes);
    let cf_s1 = String::from_utf8(cf_entries["xl/worksheets/sheet1.xml"].clone()).expect("utf8");
    for bad_xml in [
        cf_s1.replace("operator=\"equal\"", "operator=\"bogus\""),
        cf_s1.replace("operator=\"equal\"", ""),
        cf_s1.replace("priority=\"1\"", "priority=\"x\""),
        cf_s1.replace("sqref=\"A2\"", ""),
    ] {
        let mut e = cf_entries.clone();
        e.insert("xl/worksheets/sheet1.xml".to_owned(), bad_xml.into_bytes());
        assert!(Workbook::from_bytes(&write_zip_entries(&e)).is_err());
    }
}

#[test]
fn extra_headroom_covers_dirty_sheet_delete_formula_bounds_and_cf_text_xml() {
    // 1. Delete middle sheet while dirty cells and array anchors exist on lower/higher sheets.
    let mut wb = Workbook::with_sheet_name("S0").expect("s0");
    wb.add_sheet("S1").expect("s1");
    wb.add_sheet("S2").expect("s2");
    wb.set_cell_value(0, a1("A1"), CellValue::Number(1.0))
        .expect("s0 a1");
    wb.set_cell_value(1, a1("A1"), CellValue::Number(2.0))
        .expect("s1 a1");
    wb.set_cell_value(2, a1("A1"), CellValue::Number(3.0))
        .expect("s2 a1");
    wb.set_array_formula(0, a1("B1"), "={1,2}").expect("s0 arr");
    wb.set_array_formula(1, a1("B1"), "={3,4}").expect("s1 arr");
    wb.set_array_formula(2, a1("B1"), "={5,6}").expect("s2 arr");
    wb.delete_sheet(1).expect("delete middle sheet");
    assert_eq!(wb.sheet_count(), 2);
    assert!(wb.is_array_formula(0, a1("B1")));
    assert!(wb.is_array_formula(1, a1("B1")));

    // 2. Data validation formula bounds, Date text, TextLength, CustomFormula number, non-blank empty.
    let mut dv = Workbook::with_sheet_name("DV2").expect("dv2");
    dv.set_cell_value(0, a1("G1"), CellValue::Number(10.0))
        .expect("g1");
    dv.set_cell_value(0, a1("G2"), CellValue::Number(20.0))
        .expect("g2");
    dv.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("A1"), a1("A1"))],
            kind: ValidationType::Decimal,
            operator: ValidationOperator::Between,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: false,
            formula1: Some("=G1".to_owned()),
            formula2: Some("=G2".to_owned()),
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("dv dec");
    assert!(dv
        .validate_cell_input(0, a1("A1"), &CellValue::Number(15.0))
        .expect("ok")
        .is_allowed());
    assert!(!dv
        .validate_cell_input(0, a1("A1"), &CellValue::Number(25.0))
        .expect("hi")
        .is_allowed());
    assert!(!dv
        .validate_cell_input(0, a1("A1"), &CellValue::Empty)
        .expect("blank")
        .is_allowed());
    assert!(!dv
        .validate_cell_input(0, a1("A1"), &CellValue::Text("abc".to_owned()))
        .expect("text")
        .is_allowed());
    dv.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("B1"), a1("B1"))],
            kind: ValidationType::Date,
            operator: ValidationOperator::GreaterThanOrEqual,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("2024-06-01".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("dv date");
    assert!(dv
        .validate_cell_input(0, a1("B1"), &CellValue::Text("2024-06-15".to_owned()))
        .expect("iso ok")
        .is_allowed());
    assert!(!dv
        .validate_cell_input(0, a1("B1"), &CellValue::Text("bad-date".to_owned()))
        .expect("iso bad")
        .is_allowed());
    assert!(!dv
        .validate_cell_input(0, a1("B1"), &CellValue::Boolean(true))
        .expect("bool bad")
        .is_allowed());

    // 3. Conditional formatting text rule XML round-trip + invalid XML cases.
    let mut cf = Workbook::with_sheet_name("CF3").expect("cf3");
    for (p, kind) in [
        (
            1,
            CfRuleKind::ContainsText {
                text: "a".to_owned(),
            },
        ),
        (
            2,
            CfRuleKind::NotContainsText {
                text: "b".to_owned(),
            },
        ),
        (
            3,
            CfRuleKind::BeginsWith {
                text: "c".to_owned(),
            },
        ),
        (
            4,
            CfRuleKind::EndsWith {
                text: "d".to_owned(),
            },
        ),
        (
            5,
            CfRuleKind::Expression {
                formula: "1".to_owned(),
            },
        ),
    ] {
        cf.add_conditional_format(
            0,
            ConditionalFormatRule::new(
                vec![(a1("A1"), a1("A1"))],
                p,
                false,
                kind,
                CfStyle::default(),
            ),
        )
        .expect("cf add");
    }
    let bytes = cf.to_bytes().expect("save");
    let reopened = Workbook::from_bytes(&bytes).expect("reopen");
    assert_eq!(reopened.conditional_formats(0).len(), 5);
    let entries = read_zip_entries(&bytes);
    let s1 = String::from_utf8(entries["xl/worksheets/sheet1.xml"].clone()).expect("utf8");
    for bad in [
        s1.replace("type=\"containsText\"", "type=\"badType\""),
        s1.replace("<cfRule ", "<badRule "),
        s1.replace(
            "<cfRule type=\"expression\" priority=\"5\"><formula>1</formula>",
            "<cfRule type=\"expression\" priority=\"5\"><bad/>",
        ),
        s1.replace(
            "<cfRule type=\"expression\" priority=\"5\"><formula>1</formula>",
            "<cfRule type=\"expression\" priority=\"5\">",
        ),
        s1.replace("priority=\"1\"", "priority=\"1\" dxfId=\"abc\""),
    ] {
        let mut e = entries.clone();
        e.insert("xl/worksheets/sheet1.xml".to_owned(), bad.into_bytes());
        assert!(Workbook::from_bytes(&write_zip_entries(&e)).is_err());
    }

    // 4. Grid edit on sheet-scoped name with invalid localSheetId fails closed via XML.
    let mut ns_wb = Workbook::with_sheet_name("NS").expect("ns");
    ns_wb
        .set_scoped_defined_name("LocalRef", "A1", Some(0))
        .expect("local");
    ns_wb.insert_rows(0, 1, 1).expect("shift ok");
    assert_eq!(
        ns_wb
            .defined_name_in_scope("LocalRef", Some(0))
            .expect("get"),
        Some("A2".to_owned())
    );
    // Out-of-scope workbook name with unqualified ref still refuses grid edits.
    ns_wb
        .set_defined_name("GlobalRel", "A1")
        .expect("global rel");
    assert!(ns_wb.insert_rows(0, 1, 1).is_err());
}

#[test]
fn review_blockers_regression_suite_covers_all_p0_p1_fixes() {
    // 1. Cumulative CF rule cap and sqref cap (#1).
    let cap_wb = Workbook::with_sheet_name("Cap").expect("cap");
    let mut too_many_sqref = String::new();
    for row in 1..=260u32 {
        if !too_many_sqref.is_empty() {
            too_many_sqref.push(' ');
        }
        too_many_sqref.push_str(&format!("A{row}"));
    }
    let base_bytes = cap_wb.to_bytes().expect("base");
    let mut entries = read_zip_entries(&base_bytes);
    let s1 = String::from_utf8(entries["xl/worksheets/sheet1.xml"].clone()).expect("utf8");
    entries.insert(
        "xl/worksheets/sheet1.xml".to_owned(),
        s1.replace(
            "<sheetData/>",
            &format!(
                "<sheetData/><conditionalFormatting sqref=\"{too_many_sqref}\"><cfRule type=\"expression\" priority=\"1\"><formula>1</formula></cfRule></conditionalFormatting>"
            ),
        )
        .into_bytes(),
    );
    assert!(matches!(
        Workbook::from_bytes(&write_zip_entries(&entries)),
        Err(setjoin_spreadsheet::Error::LimitExceeded(_))
    ));
    let mut cf_blocks = String::new();
    for i in 1..=2_049u32 {
        cf_blocks.push_str(&format!(
            "<conditionalFormatting sqref=\"A1\"><cfRule type=\"expression\" priority=\"{i}\"><formula>1</formula></cfRule></conditionalFormatting>"
        ));
    }
    entries.insert(
        "xl/worksheets/sheet1.xml".to_owned(),
        s1.replace("<sheetData/>", &format!("<sheetData/>{cf_blocks}"))
            .into_bytes(),
    );
    assert!(matches!(
        Workbook::from_bytes(&write_zip_entries(&entries)),
        Err(setjoin_spreadsheet::Error::LimitExceeded(_))
    ));

    // 2. CF `<dxfs>` styling round-trip (#12) + multi-row relative formula shifting (#11).
    let mut cf_wb = Workbook::with_sheet_name("Styles").expect("styles");
    cf_wb
        .set_cell_value(0, a1("A1"), CellValue::Number(5.0))
        .expect("a1");
    cf_wb
        .set_cell_value(0, a1("A2"), CellValue::Number(50.0))
        .expect("a2");
    cf_wb
        .set_cell_value(0, a1("B1"), CellValue::Number(10.0))
        .expect("b1");
    cf_wb
        .set_cell_value(0, a1("B2"), CellValue::Number(20.0))
        .expect("b2");
    let red = Rgb::from_hex("FFFF0000").expect("red");
    let yellow = Rgb::from_hex("FFFFFF00").expect("yellow");
    cf_wb
        .add_conditional_format(
            0,
            ConditionalFormatRule::new(
                vec![(a1("A1"), a1("A2"))],
                1,
                false,
                CfRuleKind::Expression {
                    formula: "=A1>B1".to_owned(),
                },
                CfStyle {
                    bold: Some(true),
                    italic: Some(true),
                    font_color: Some(red),
                    fill_color: Some(yellow),
                    number_format: Some("0.00".to_owned()),
                },
            ),
        )
        .expect("add cf");
    // Row 1: 5 > 10 is false. Row 2: 50 > 20 is true (shifted from A1>B1 -> A2>B2!).
    assert!(cf_wb
        .evaluate_conditional_formatting(0, a1("A1"))
        .expect("r1")
        .matched_rules
        .is_empty());
    let eff2 = cf_wb
        .evaluate_conditional_formatting(0, a1("A2"))
        .expect("r2");
    assert_eq!(eff2.matched_rules.len(), 1);
    assert_eq!(eff2.resolved_style.fill_color, Some(yellow));
    let cf_bytes = cf_wb.to_bytes().expect("save cf");
    let reopened_cf = Workbook::from_bytes(&cf_bytes).expect("reopen cf");
    let eff2_re = reopened_cf
        .evaluate_conditional_formatting(0, a1("A2"))
        .expect("r2 reopened");
    assert_eq!(eff2_re.matched_rules.len(), 1);
    assert_eq!(eff2_re.resolved_style.bold, Some(true));
    assert_eq!(eff2_re.resolved_style.italic, Some(true));
    assert_eq!(eff2_re.resolved_style.font_color, Some(red));
    assert_eq!(eff2_re.resolved_style.fill_color, Some(yellow));
    assert_eq!(
        eff2_re.resolved_style.number_format.as_deref(),
        Some("0.00")
    );

    // 3. Grid edit translates CF & DV rule formulas (#11).
    let mut tr_wb = reopened_cf;
    tr_wb.insert_columns(0, 2, 1).expect("insert col B");
    assert_eq!(
        tr_wb.conditional_formats(0)[0].kind,
        CfRuleKind::Expression {
            formula: "=A1>C1".to_owned(),
        }
    );

    // 4. Uncalculated poisoned `<v>` cache is NEVER trusted by CF (#2).
    let mut poison = Workbook::with_sheet_name("Poison").expect("poison");
    poison.set_formula(0, a1("A1"), "=10+5").expect("formula");
    poison.recalculate().expect("calc");
    poison
        .add_conditional_format(
            0,
            ConditionalFormatRule::new(
                vec![(a1("A1"), a1("A1"))],
                1,
                false,
                CfRuleKind::CellIs {
                    operator: CfOperator::GreaterThan,
                    formulas: vec!["10".to_owned()],
                },
                CfStyle {
                    bold: Some(true),
                    ..CfStyle::default()
                },
            ),
        )
        .expect("cf");
    let p_bytes = poison.to_bytes().expect("save");
    let mut p_entries = read_zip_entries(&p_bytes);
    let ps1 = String::from_utf8(p_entries["xl/worksheets/sheet1.xml"].clone()).expect("utf8");
    p_entries.insert(
        "xl/worksheets/sheet1.xml".to_owned(),
        ps1.replace("<v>15</v>", "<v>1</v>").into_bytes(),
    );
    let p_reopened = Workbook::from_bytes(&write_zip_entries(&p_entries)).expect("reopen poison");
    assert_eq!(
        p_reopened
            .evaluate_conditional_formatting(0, a1("A1"))
            .expect("eval")
            .resolved_style
            .bold,
        Some(true)
    );

    // 5. `append_table_row` refuses occupied cell beneath no-totals table & enforces allow_blank=false (#6).
    let mut tbl_wb = Workbook::with_sheet_name("NoTot").expect("nt");
    tbl_wb
        .set_cell_value(0, a1("A1"), CellValue::Text("Item".to_owned()))
        .expect("h");
    tbl_wb
        .set_cell_value(0, a1("A2"), CellValue::Text("Pen".to_owned()))
        .expect("d");
    tbl_wb
        .add_table(0, "Items", a1("A1"), a1("A2"), 1, 0, true)
        .expect("table");
    tbl_wb
        .set_formula(0, a1("A3"), "=COUNTA(Items[Item])")
        .expect("summary below");
    assert!(matches!(
        tbl_wb.append_table_row("Items", &[CellValue::Text("Book".to_owned())]),
        Err(setjoin_spreadsheet::Error::Conflict(_))
    ));
    tbl_wb.clear_cell(0, a1("A3")).expect("clear A3");
    tbl_wb
        .add_data_validation(
            0,
            DataValidationRule {
                sqref: vec![(a1("A2"), a1("A2"))],
                kind: ValidationType::TextLength,
                operator: ValidationOperator::GreaterThan,
                error_style: ValidationErrorStyle::Stop,
                allow_blank: false,
                formula1: Some("0".to_owned()),
                formula2: None,
                error_title: None,
                error_message: Some("Required".to_owned()),
                show_error_message: true,
            },
        )
        .expect("required");
    assert!(matches!(
        tbl_wb.append_table_row("Items", &[]),
        Err(setjoin_spreadsheet::Error::Conflict(_))
    ));
    assert_eq!(
        tbl_wb.table_by_name("Items").expect("t").ref_string(),
        "A1:A2"
    );

    // 6. `autoFilter` children & `tableStyleInfo` survive XLSX round-trip (#8) + u32::MAX id (#4).
    let t_bytes = tbl_wb.to_bytes().expect("save tbl");
    let mut t_entries = read_zip_entries(&t_bytes);
    let t_xml = String::from_utf8(t_entries["xl/tables/table1.xml"].clone()).expect("utf8");
    let enriched = t_xml
        .replace("id=\"1\"", "id=\"4294967295\"")
        .replace(
            "<autoFilter ref=\"A1:A2\"/>",
            "<autoFilter ref=\"A1:A2\"><filterColumn colId=\"0\"/></autoFilter>",
        )
        .replace(
            "</table>",
            "<tableStyleInfo name=\"TableStyleMedium2\" showRowStripes=\"1\"/></table>",
        );
    t_entries.insert("xl/tables/table1.xml".to_owned(), enriched.into_bytes());
    let mut t_re = Workbook::from_bytes(&write_zip_entries(&t_entries)).expect("reopen enriched");
    assert_eq!(t_re.table_by_name("Items").expect("t").id, u32::MAX);
    // Adding another table allocates id = 1 without overflowing u32::MAX!
    t_re.set_cell_value(0, a1("C1"), CellValue::Text("Other".to_owned()))
        .expect("c1");
    t_re.set_cell_value(0, a1("C2"), CellValue::Number(1.0))
        .expect("c2");
    let next_id = t_re
        .add_table(0, "OtherTbl", a1("C1"), a1("C2"), 1, 0, false)
        .expect("next id");
    assert_eq!(next_id, 1);
    let saved_again = read_zip_entries(&t_re.to_bytes().expect("save again"));
    let t_out = String::from_utf8(saved_again["xl/tables/table1.xml"].clone()).expect("utf8");
    assert!(t_out.contains("<filterColumn colId=\"0\"/>"), "{t_out}");
    assert!(t_out.contains("TableStyleMedium2"), "{t_out}");

    // 7. `SUBTOTAL(109, ...)` excludes hidden rows while `SUBTOTAL(9, ...)` includes them (#9).
    let mut sub_wb = Workbook::with_sheet_name("Sub").expect("sub");
    sub_wb
        .set_cell_value(0, a1("A1"), CellValue::Number(10.0))
        .expect("a1");
    sub_wb
        .set_cell_value(0, a1("A2"), CellValue::Number(20.0))
        .expect("a2");
    sub_wb
        .set_cell_value(0, a1("A3"), CellValue::Number(30.0))
        .expect("a3");
    sub_wb
        .set_formula(0, a1("B1"), "=SUBTOTAL(109,A1:A3)")
        .expect("109");
    sub_wb
        .set_formula(0, a1("B2"), "=SUBTOTAL(9,A1:A3)")
        .expect("9");
    let sub_bytes = sub_wb.to_bytes().expect("save sub");
    let mut sub_entries = read_zip_entries(&sub_bytes);
    let ss1 = String::from_utf8(sub_entries["xl/worksheets/sheet1.xml"].clone()).expect("utf8");
    sub_entries.insert(
        "xl/worksheets/sheet1.xml".to_owned(),
        ss1.replace("<row r=\"2\">", "<row r=\"2\" hidden=\"1\">")
            .into_bytes(),
    );
    let mut sub_re = Workbook::from_bytes(&write_zip_entries(&sub_entries)).expect("reopen sub");
    sub_re.recalculate().expect("recalc sub");
    assert_eq!(
        sub_re.cell(0, a1("B1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(40.0))
    );
    assert_eq!(
        sub_re.cell(0, a1("B2")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(60.0))
    );

    // 8. `delete_sheet` refuses when referenced by remaining formula (#5).
    let mut del_wb = Workbook::with_sheet_name("Keep").expect("keep");
    del_wb.add_sheet("Target").expect("target");
    del_wb
        .set_formula(0, a1("A1"), "=Target!A1+1")
        .expect("ref");
    assert!(matches!(
        del_wb.delete_sheet(1),
        Err(setjoin_spreadsheet::Error::Conflict(_))
    ));
    del_wb.clear_cell(0, a1("A1")).expect("clear ref");
    del_wb
        .set_defined_name("RefTarget", "Target!A1")
        .expect("name ref");
    assert!(matches!(
        del_wb.delete_sheet(1),
        Err(setjoin_spreadsheet::Error::Conflict(_))
    ));
    del_wb.remove_defined_name("RefTarget").expect("rm name");
    del_wb.delete_sheet(1).expect("delete unreferenced");
    assert!(del_wb.to_bytes().is_ok());

    // 9. `copy_sheet` clones DV, CF, and sheet-scoped names (#10).
    let mut cp_wb = Workbook::with_sheet_name("Src").expect("src");
    cp_wb
        .set_scoped_defined_name("LocalRate", "0.25", Some(0))
        .expect("local");
    cp_wb
        .add_data_validation(
            0,
            DataValidationRule {
                sqref: vec![(a1("A1"), a1("A1"))],
                kind: ValidationType::Whole,
                operator: ValidationOperator::GreaterThan,
                error_style: ValidationErrorStyle::Stop,
                allow_blank: false,
                formula1: Some("0".to_owned()),
                formula2: None,
                error_title: None,
                error_message: None,
                show_error_message: true,
            },
        )
        .expect("dv");
    cp_wb
        .add_conditional_format(
            0,
            ConditionalFormatRule::new(
                vec![(a1("A1"), a1("A1"))],
                1,
                false,
                CfRuleKind::Expression {
                    formula: "=Src!A1>0".to_owned(),
                },
                CfStyle::default(),
            ),
        )
        .expect("cf");
    let copy_idx = cp_wb.copy_sheet(0, Some("Dst")).expect("copy");
    assert_eq!(
        cp_wb
            .defined_name_in_scope("LocalRate", Some(copy_idx))
            .expect("copied local"),
        Some("0.25".to_owned())
    );
    assert_eq!(cp_wb.data_validations(copy_idx).len(), 1);
    assert_eq!(cp_wb.conditional_formats(copy_idx).len(), 1);
    assert_eq!(
        cp_wb.conditional_formats(copy_idx)[0].kind,
        CfRuleKind::Expression {
            formula: "='Dst'!A1>0".to_owned(),
        }
    );

    // 10. Nested `with_undo_transaction` rolls back inner undo history on outer `Err` (#13).
    let mut undo_wb = Workbook::with_sheet_name("U").expect("u");
    undo_wb
        .set_cell_value(0, a1("A1"), CellValue::Number(1.0))
        .expect("a1");
    let err: setjoin_spreadsheet::Result<()> = undo_wb.with_undo_transaction("outer", |w| {
        w.with_undo_transaction("inner", |w2| {
            w2.set_cell_value(0, a1("A1"), CellValue::Number(2.0))?;
            Ok(())
        })?;
        Err(setjoin_spreadsheet::Error::Conflict(
            "outer fail".to_owned(),
        ))
    });
    assert!(err.is_err());
    assert_eq!(undo_wb.undo_depth(), 0);
    assert_eq!(
        undo_wb.cell(0, a1("A1")).map(|c| c.value.clone()),
        Some(CellValue::Number(1.0))
    );

    // 11. Omitted `allowBlank` defaults to `false`, invalid bool fails closed, `showErrorMessage` round-trips (#14).
    let dv_bytes = cp_wb.to_bytes().expect("save cp");
    let mut dv_e = read_zip_entries(&dv_bytes);
    let ds1 = String::from_utf8(dv_e["xl/worksheets/sheet1.xml"].clone()).expect("utf8");
    dv_e.insert(
        "xl/worksheets/sheet1.xml".to_owned(),
        ds1.replace(" allowBlank=\"0\"", "")
            .replace(" showErrorMessage=\"1\"", " showErrorMessage=\"0\"")
            .into_bytes(),
    );
    let dv_re = Workbook::from_bytes(&write_zip_entries(&dv_e)).expect("reopen omitted");
    assert!(!dv_re.data_validations(0)[0].allow_blank);
    assert!(!dv_re.data_validations(0)[0].show_error_message);
    dv_e.insert(
        "xl/worksheets/sheet1.xml".to_owned(),
        ds1.replace("allowBlank=\"0\"", "allowBlank=\"maybe\"")
            .into_bytes(),
    );
    assert!(Workbook::from_bytes(&write_zip_entries(&dv_e)).is_err());

    // 12. `[@Col]` inside a defined name resolves per caller row without cross-row memoization leak (#3).
    let mut nr_wb = Workbook::with_sheet_name("NR").expect("nr");
    nr_wb
        .set_cell_value(0, a1("A1"), CellValue::Text("Qty".to_owned()))
        .expect("h");
    nr_wb
        .set_cell_value(0, a1("B1"), CellValue::Text("Double".to_owned()))
        .expect("h2");
    nr_wb
        .set_cell_value(0, a1("A2"), CellValue::Number(3.0))
        .expect("a2");
    nr_wb
        .set_cell_value(0, a1("A3"), CellValue::Number(7.0))
        .expect("a3");
    nr_wb
        .add_table(0, "QtyTbl", a1("A1"), a1("B3"), 1, 0, false)
        .expect("tbl");
    nr_wb
        .set_defined_name("DoubleQty", "[@Qty]*2")
        .expect("name");
    nr_wb.set_formula(0, a1("B2"), "=DoubleQty").expect("b2");
    nr_wb.set_formula(0, a1("B3"), "=DoubleQty").expect("b3");
    nr_wb.recalculate().expect("recalc nr");
    assert_eq!(
        nr_wb.cell(0, a1("B2")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(6.0))
    );
    assert_eq!(
        nr_wb.cell(0, a1("B3")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(14.0))
    );

    // 13. Extra coverage: SUBTOTAL(1..5, 101..105), invalid arity/code, existing `<dxfs>` append,
    //     DV `CustomFormula` relative shift & list `#CYCLE!` sanitization, `copy_sheet` DV/CF rewrite.
    let mut sub_all = Workbook::with_sheet_name("SA").expect("sa");
    for (r, v) in [(1, 10.0), (2, 20.0), (3, 30.0)] {
        sub_all
            .set_cell_value(0, a1(&format!("A{r}")), CellValue::Number(v))
            .expect("v");
    }
    for (r, f) in [
        (1, "=SUBTOTAL(1,A1:A3)"),
        (2, "=SUBTOTAL(2,A1:A3)"),
        (3, "=SUBTOTAL(3,A1:A3)"),
        (4, "=SUBTOTAL(4,A1:A3)"),
        (5, "=SUBTOTAL(5,A1:A3)"),
        (6, "=SUBTOTAL(101,A1:A3)"),
        (7, "=SUBTOTAL(102,A1:A3)"),
        (8, "=SUBTOTAL(103,A1:A3)"),
        (9, "=SUBTOTAL(104,A1:A3)"),
        (10, "=SUBTOTAL(105,A1:A3)"),
        (11, "=SUBTOTAL(999,A1:A3)"),
        (12, "=SUBTOTAL(1)"),
        (13, "=SUBTOTAL(1.5,A1:A3)"),
    ] {
        sub_all
            .set_formula(0, a1(&format!("B{r}")), f)
            .expect("subtotal formula");
    }
    sub_all.recalculate().expect("recalc sa");
    assert_eq!(
        sub_all.cell(0, a1("B1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(20.0))
    );
    assert_eq!(
        sub_all.cell(0, a1("B11")).and_then(|c| c.cached.clone()),
        Some(CellValue::Error("#VALUE!".to_owned()))
    );
    assert_eq!(
        sub_all.cell(0, a1("B12")).and_then(|c| c.cached.clone()),
        Some(CellValue::Error("#VALUE!".to_owned()))
    );
    assert_eq!(
        sub_all.cell(0, a1("B13")).and_then(|c| c.cached.clone()),
        Some(CellValue::Error("#VALUE!".to_owned()))
    );

    // Append second `<dxf>` onto an existing `<dxfs>` container in styles.xml.
    let bytes1 = cf_wb.to_bytes().expect("save cf1");
    let mut re_cf = Workbook::from_bytes(&bytes1).expect("reopen cf1");
    re_cf
        .add_conditional_format(
            0,
            ConditionalFormatRule::new(
                vec![(a1("A1"), a1("A1"))],
                2,
                false,
                CfRuleKind::CellIs {
                    operator: CfOperator::GreaterThan,
                    formulas: vec!["=A1".to_owned()],
                },
                CfStyle {
                    bold: Some(false),
                    ..CfStyle::default()
                },
            ),
        )
        .expect("cf2");
    assert!(re_cf.to_bytes().is_ok());

    // `copy_sheet` rewrites CellIs & DV formulas cleanly.
    let mut cp2 = Workbook::with_sheet_name("Orig").expect("orig");
    cp2.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("A1"), a1("A1"))],
            kind: ValidationType::Decimal,
            operator: ValidationOperator::Between,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("=Orig!B1".to_owned()),
            formula2: Some("=Orig!C1".to_owned()),
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("dv");
    cp2.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("A1"), a1("A1"))],
            1,
            false,
            CfRuleKind::CellIs {
                operator: CfOperator::Equal,
                formulas: vec!["=Orig!B1".to_owned()],
            },
            CfStyle::default(),
        ),
    )
    .expect("cf");
    let cp2_idx = cp2.copy_sheet(0, Some("Clone")).expect("clone");
    assert_eq!(
        cp2.data_validations(cp2_idx)[0].formula1.as_deref(),
        Some("='Clone'!B1")
    );
    assert_eq!(
        cp2.data_validations(cp2_idx)[0].formula2.as_deref(),
        Some("='Clone'!C1")
    );
    assert_eq!(
        cp2.conditional_formats(cp2_idx)[0].kind,
        CfRuleKind::CellIs {
            operator: CfOperator::Equal,
            formulas: vec!["='Clone'!B1".to_owned()],
        }
    );

    // List validation over a cyclic formula cell never surfaces `#CYCLE!`.
    let mut cyc_wb = Workbook::with_sheet_name("Cyc").expect("cyc");
    cyc_wb
        .set_formula(0, a1("F1"), "=F1+1")
        .expect("self cycle");
    cyc_wb
        .add_data_validation(
            0,
            DataValidationRule {
                sqref: vec![(a1("A1"), a1("A1"))],
                kind: ValidationType::List,
                operator: ValidationOperator::Equal,
                error_style: ValidationErrorStyle::Stop,
                allow_blank: false,
                formula1: Some("F1:F1".to_owned()),
                formula2: None,
                error_title: None,
                error_message: None,
                show_error_message: true,
            },
        )
        .expect("list dv");
    assert!(!cyc_wb
        .validate_cell_input(0, a1("A1"), &CellValue::Text("#CYCLE!".to_owned()))
        .expect("check cycle")
        .is_allowed());
}

#[test]
fn v3_invariants_cover_cross_sheet_rules_colid_shift_dxfs_order_and_nested_undo() {
    // 1. Cross-sheet DV & CF rule formula translation on insert_rows (#9) + delete_sheet guard (#10).
    let mut xs = Workbook::with_sheet_name("Data").expect("data");
    xs.add_sheet("Form").expect("form");
    xs.set_cell_value(0, a1("A2"), CellValue::Number(10.0))
        .expect("a2");
    xs.add_data_validation(
        1,
        DataValidationRule {
            sqref: vec![(a1("B1"), a1("B1"))],
            kind: ValidationType::Decimal,
            operator: ValidationOperator::GreaterThan,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("=Data!A2".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("xs dv");
    xs.add_conditional_format(
        1,
        ConditionalFormatRule::new(
            vec![(a1("B1"), a1("B1"))],
            1,
            false,
            CfRuleKind::Expression {
                formula: "=Data!A2>0".to_owned(),
            },
            CfStyle::default(),
        ),
    )
    .expect("xs cf");
    // delete_sheet(0) must be blocked by DV/CF cross-sheet refs.
    assert!(matches!(
        xs.delete_sheet(0),
        Err(setjoin_spreadsheet::Error::Conflict(_))
    ));
    xs.insert_rows(0, 1, 2).expect("insert rows on Data");
    assert_eq!(
        xs.data_validations(1)[0].formula1.as_deref(),
        Some("=Data!A4")
    );
    assert_eq!(
        xs.conditional_formats(1)[0].kind,
        CfRuleKind::Expression {
            formula: "=Data!A4>0".to_owned(),
        }
    );
    xs.clear_data_validations(1).expect("clear dv");
    assert!(matches!(
        xs.delete_sheet(0),
        Err(setjoin_spreadsheet::Error::Conflict(_))
    ));
    xs.clear_conditional_formats(1).expect("clear cf");
    xs.delete_sheet(0).expect("now unreferenced");

    // 2. Multi-row CellIs CF & Decimal DV shift relative refs per candidate cell (#8).
    let mut mr = Workbook::with_sheet_name("MR").expect("mr");
    for (r, a, b) in [(1, 5.0, 10.0), (2, 25.0, 20.0)] {
        mr.set_cell_value(0, a1(&format!("A{r}")), CellValue::Number(a))
            .expect("a");
        mr.set_cell_value(0, a1(&format!("B{r}")), CellValue::Number(b))
            .expect("b");
    }
    mr.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("A1"), a1("A2"))],
            kind: ValidationType::Decimal,
            operator: ValidationOperator::GreaterThan,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: false,
            formula1: Some("=B1".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("mr dv");
    assert!(!mr
        .validate_cell_input(0, a1("A1"), &CellValue::Number(8.0))
        .expect("r1")
        .is_allowed());
    assert!(mr
        .validate_cell_input(0, a1("A2"), &CellValue::Number(25.0))
        .expect("r2")
        .is_allowed());
    mr.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("A1"), a1("A2"))],
            1,
            false,
            CfRuleKind::CellIs {
                operator: CfOperator::GreaterThan,
                formulas: vec!["=B1".to_owned()],
            },
            CfStyle {
                bold: Some(true),
                ..CfStyle::default()
            },
        ),
    )
    .expect("mr cf");
    assert!(mr
        .evaluate_conditional_formatting(0, a1("A1"))
        .expect("cf1")
        .matched_rules
        .is_empty());
    assert_eq!(
        mr.evaluate_conditional_formatting(0, a1("A2"))
            .expect("cf2")
            .matched_rules
            .len(),
        1
    );

    // 3. `append_table_row` stages full row before cross-column CustomFormula validation (#11).
    let mut tr = Workbook::with_sheet_name("TR").expect("tr");
    tr.set_cell_value(0, a1("A1"), CellValue::Text("Min".to_owned()))
        .expect("h1");
    tr.set_cell_value(0, a1("B1"), CellValue::Text("Max".to_owned()))
        .expect("h2");
    tr.set_cell_value(0, a1("A2"), CellValue::Number(1.0))
        .expect("a2");
    tr.set_cell_value(0, a1("B2"), CellValue::Number(5.0))
        .expect("b2");
    tr.add_table(0, "Bounds", a1("A1"), a1("B2"), 1, 0, false)
        .expect("tbl");
    tr.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("A2"), a1("A2"))],
            kind: ValidationType::CustomFormula,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: false,
            formula1: Some("=A2<=B2".to_owned()),
            formula2: None,
            error_title: None,
            error_message: Some("Min must be <= Max".to_owned()),
            show_error_message: true,
        },
    )
    .expect("dv cross col");
    assert!(tr
        .append_table_row(
            "Bounds",
            &[CellValue::Number(10.0), CellValue::Number(20.0)]
        )
        .is_ok());
    assert!(matches!(
        tr.append_table_row(
            "Bounds",
            &[CellValue::Number(30.0), CellValue::Number(20.0)]
        ),
        Err(setjoin_spreadsheet::Error::Conflict(_))
    ));

    // 4. Nested successful `with_undo_transaction` collapses inner checkpoints into one (#13).
    let mut uw = Workbook::with_sheet_name("UW").expect("uw");
    uw.set_cell_value(0, a1("A1"), CellValue::Number(1.0))
        .expect("seed");
    uw.with_undo_transaction("outer", |w| {
        w.with_undo_transaction("inner", |w2| {
            w2.set_cell_value(0, a1("A1"), CellValue::Number(2.0))?;
            Ok(())
        })?;
        w.set_cell_value(0, a1("A1"), CellValue::Number(3.0))?;
        Ok(())
    })
    .expect("nested ok");
    assert_eq!(uw.undo_depth(), 1);
    assert_eq!(uw.undo().as_deref(), Some("outer"));
    assert_eq!(
        uw.cell(0, a1("A1")).map(|c| c.value.clone()),
        Some(CellValue::Number(1.0))
    );

    // 5. `filterColumn/@colId` shifts on in-table `insert_columns` and drops on `delete_columns` (#4),
    //    plus `<table>` root namespace preservation (#3).
    let mut fc = Workbook::with_sheet_name("FC").expect("fc");
    for (col, label) in [("A", "C0"), ("B", "C1"), ("C", "C2")] {
        fc.set_cell_value(0, a1(&format!("{col}1")), CellValue::Text(label.to_owned()))
            .expect("hdr");
    }
    fc.add_table(0, "FilterTbl", a1("A1"), a1("C2"), 1, 0, true)
        .expect("tbl");
    let fc_bytes = fc.to_bytes().expect("save");
    let mut fc_entries = read_zip_entries(&fc_bytes);
    let fc_xml = String::from_utf8(fc_entries["xl/tables/table1.xml"].clone()).expect("utf8");
    let with_filter = fc_xml
        .replace(
            "<table ",
            "<table xmlns:x14=\"http://schemas.microsoft.com/office/spreadsheetml/2009/9/main\" ",
        )
        .replace(
            "<autoFilter ref=\"A1:C2\"/>",
            "<autoFilter ref=\"A1:C2\"><filterColumn colId=\"0\"/><filterColumn colId=\"2\"/></autoFilter>",
        );
    fc_entries.insert("xl/tables/table1.xml".to_owned(), with_filter.into_bytes());
    let mut fc_re = Workbook::from_bytes(&write_zip_entries(&fc_entries)).expect("reopen fc");
    fc_re.insert_columns(0, 2, 1).expect("insert col B");
    let after_ins = read_zip_entries(&fc_re.to_bytes().expect("save ins"));
    let t_ins = String::from_utf8(after_ins["xl/tables/table1.xml"].clone()).expect("utf8");
    assert!(t_ins.contains("xmlns:x14="), "{t_ins}");
    assert!(t_ins.contains("colId=\"0\""), "{t_ins}");
    assert!(t_ins.contains("colId=\"3\""), "{t_ins}");
    fc_re.delete_columns(0, 1, 1).expect("delete col A");
    let after_del = read_zip_entries(&fc_re.to_bytes().expect("save del"));
    let t_del = String::from_utf8(after_del["xl/tables/table1.xml"].clone()).expect("utf8");
    assert!(!t_del.contains("colId=\"0\""), "{t_del}");
    assert!(t_del.contains("colId=\"2\""), "{t_del}");

    // 6. `<dxfs>` inserts BEFORE `<extLst>` in styles.xml (#6) & caps formatCode (#2).
    let mut dx = Workbook::with_sheet_name("DX").expect("dx");
    dx.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(a1("A1"), a1("A1"))],
            1,
            false,
            CfRuleKind::Expression {
                formula: "1".to_owned(),
            },
            CfStyle {
                bold: Some(true),
                ..CfStyle::default()
            },
        ),
    )
    .expect("cf");
    let mut dx_entries = read_zip_entries(&dx.to_bytes().expect("save dx"));
    let styles_xml = String::from_utf8(dx_entries["xl/styles.xml"].clone()).expect("utf8");
    let styles_with_ext = styles_xml.replace(
        &styles_xml[styles_xml.find("<dxfs").expect("dxfs")
            ..styles_xml.find("</styleSheet>").expect("end")],
        "<extLst/>",
    );
    dx_entries.insert("xl/styles.xml".to_owned(), styles_with_ext.into_bytes());
    let mut dx_re = Workbook::from_bytes(&write_zip_entries(&dx_entries)).expect("reopen dx");
    dx_re
        .add_conditional_format(
            0,
            ConditionalFormatRule::new(
                vec![(a1("A2"), a1("A2"))],
                2,
                false,
                CfRuleKind::Expression {
                    formula: "1".to_owned(),
                },
                CfStyle {
                    italic: Some(true),
                    ..CfStyle::default()
                },
            ),
        )
        .expect("add italic cf");
    let dx_out = read_zip_entries(&dx_re.to_bytes().expect("resave dx"));
    let out_styles = String::from_utf8(dx_out["xl/styles.xml"].clone()).expect("utf8");
    assert!(
        out_styles.find("<dxfs").expect("dxfs") < out_styles.find("<extLst").expect("extLst"),
        "{out_styles}"
    );
    let oversized_code = "0".repeat(1_100);
    dx_entries.insert(
        "xl/styles.xml".to_owned(),
        out_styles
            .replace(
                "<dxf>",
                &format!("<dxf><numFmt numFmtId=\"0\" formatCode=\"{oversized_code}\"/>"),
            )
            .into_bytes(),
    );
    assert!(matches!(
        Workbook::from_bytes(&write_zip_entries(&dx_entries)),
        Err(setjoin_spreadsheet::Error::LimitExceeded(_))
    ));

    // 7. Extra `<formula>` inside `<cfRule>` fails closed (#7).
    let cf_xml_bytes = dx_re.to_bytes().expect("dx bytes");
    let mut cf_e = read_zip_entries(&cf_xml_bytes);
    let cs1 = String::from_utf8(cf_e["xl/worksheets/sheet1.xml"].clone()).expect("utf8");
    cf_e.insert(
        "xl/worksheets/sheet1.xml".to_owned(),
        cs1.replace(
            "<formula>1</formula>",
            "<formula>1</formula><formula>2</formula>",
        )
        .into_bytes(),
    );
    assert!(Workbook::from_bytes(&write_zip_entries(&cf_e)).is_err());

    // 8. List validation skips empty styled blanks instead of coercing them to "0" (#14b).
    let mut lv = Workbook::with_sheet_name("LV").expect("lv");
    lv.set_cell_value(0, a1("F1"), CellValue::Text("Yes".to_owned()))
        .expect("f1");
    lv.set_cell_value(0, a1("F2"), CellValue::Empty)
        .expect("f2 blank");
    lv.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("A1"), a1("A1"))],
            kind: ValidationType::List,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: false,
            formula1: Some("F1:F2".to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .expect("lv dv");
    assert!(!lv
        .validate_cell_input(0, a1("A1"), &CellValue::Text("0".to_owned()))
        .expect("blank must not coerce to 0")
        .is_allowed());

    // 9. Cumulative per-sheet 8,192 sqref cap on public add_data_validation / add_conditional_format (#12)
    //    and extra <formula> rejections for text/cellIs cfRules (#7).
    let mut sq_wb = Workbook::with_sheet_name("SQ").expect("sq");
    let big_sqref: Vec<(CellAddr, CellAddr)> = (1..=256u32)
        .map(|r| (a1(&format!("A{r}")), a1(&format!("A{r}"))))
        .collect();
    for _ in 0..32 {
        sq_wb
            .add_data_validation(
                0,
                DataValidationRule {
                    sqref: big_sqref.clone(),
                    kind: ValidationType::None,
                    operator: ValidationOperator::Equal,
                    error_style: ValidationErrorStyle::Information,
                    allow_blank: true,
                    formula1: None,
                    formula2: None,
                    error_title: None,
                    error_message: None,
                    show_error_message: false,
                },
            )
            .expect("within dv cap");
        sq_wb
            .add_conditional_format(
                0,
                ConditionalFormatRule::new(
                    big_sqref.clone(),
                    1,
                    false,
                    CfRuleKind::Expression {
                        formula: "1".to_owned(),
                    },
                    CfStyle::default(),
                ),
            )
            .expect("within cf cap");
    }
    assert!(matches!(
        sq_wb.add_data_validation(
            0,
            DataValidationRule {
                sqref: vec![(a1("B1"), a1("B1"))],
                kind: ValidationType::None,
                operator: ValidationOperator::Equal,
                error_style: ValidationErrorStyle::Information,
                allow_blank: true,
                formula1: None,
                formula2: None,
                error_title: None,
                error_message: None,
                show_error_message: false,
            },
        ),
        Err(setjoin_spreadsheet::Error::LimitExceeded(_))
    ));
    assert!(matches!(
        sq_wb.add_conditional_format(
            0,
            ConditionalFormatRule::new(
                vec![(a1("B1"), a1("B1"))],
                1,
                false,
                CfRuleKind::Expression {
                    formula: "1".to_owned(),
                },
                CfStyle::default(),
            ),
        ),
        Err(setjoin_spreadsheet::Error::LimitExceeded(_))
    ));

    let base_cf = dx_re.to_bytes().expect("cf base");
    let base_e = read_zip_entries(&base_cf);
    let bs1 = String::from_utf8(base_e["xl/worksheets/sheet1.xml"].clone()).expect("utf8");
    for extra in [
        "<cfRule type=\"cellIs\" operator=\"equal\" priority=\"9\"><formula>1</formula><formula>2</formula></cfRule>",
        "<cfRule type=\"cellIs\" operator=\"between\" priority=\"9\"><formula>1</formula><formula>2</formula><formula>3</formula></cfRule>",
        "<cfRule type=\"containsText\" text=\"x\" priority=\"9\"><formula>1</formula><formula>2</formula></cfRule>",
        "<cfRule type=\"notContainsText\" text=\"x\" priority=\"9\"><formula>1</formula><formula>2</formula></cfRule>",
        "<cfRule type=\"beginsWith\" text=\"x\" priority=\"9\"><formula>1</formula><formula>2</formula></cfRule>",
        "<cfRule type=\"endsWith\" text=\"x\" priority=\"9\"><formula>1</formula><formula>2</formula></cfRule>",
        "<cfRule type=\"expression\" priority=\"9\"></cfRule>",
    ] {
        let mut e = base_e.clone();
        e.insert(
            "xl/worksheets/sheet1.xml".to_owned(),
            bs1.replace(
                "</worksheet>",
                &format!("<conditionalFormatting sqref=\"A1\">{extra}</conditionalFormatting></worksheet>"),
            )
            .into_bytes(),
        );
        assert!(Workbook::from_bytes(&write_zip_entries(&e)).is_err(), "{extra}");
    }
}
