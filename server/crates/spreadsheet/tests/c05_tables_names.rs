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
