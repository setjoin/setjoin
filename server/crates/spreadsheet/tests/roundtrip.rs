//! Synthetic XLSX round-trip tests for the C01 narrow slice.
//!
//! All inputs are synthetic files committed in `tests/fixtures/`, the
//! repository's synthetic Meet M0 corpus, or workbooks created through the
//! public model API. No real user file is read.

mod support;

use std::fs;

use setjoin_spreadsheet::{
    CellFormat, CellValue, ExcelDate, HorizontalAlignment, Rgb, VerticalAlignment, Workbook,
};
use support::{a1, fixture, replace_part_text, repo_fixture, xlsx_entries};

#[derive(Debug, PartialEq)]
struct SheetSnapshot {
    name: String,
    sheet_id: u32,
    active: bool,
    cells: Vec<(String, setjoin_spreadsheet::Cell, Option<CellFormat>)>,
}

#[derive(Debug, PartialEq)]
struct Snapshot {
    sheets: Vec<SheetSnapshot>,
}

fn snapshot(workbook: &Workbook) -> Snapshot {
    let mut sheets = Vec::new();
    for (index, sheet) in workbook.sheets().iter().enumerate() {
        let mut cells = Vec::new();
        for (address, cell) in sheet.cells() {
            cells.push((
                address.to_a1(),
                cell.clone(),
                workbook.cell_format(index, address),
            ));
        }
        sheets.push(SheetSnapshot {
            name: sheet.name().to_owned(),
            sheet_id: sheet.sheet_id(),
            active: index == workbook.active_sheet_index(),
            cells,
        });
    }
    Snapshot { sheets }
}

fn value_at(workbook: &Workbook, sheet: usize, address: &str) -> CellValue {
    workbook
        .cell(sheet, a1(address))
        .map(|cell| cell.value.clone())
        .unwrap_or_else(|| panic!("missing cell {address} in sheet {sheet}"))
}

#[test]
fn openpyxl_fixture_recovers_values_formats_and_active_sheet() {
    let path = fixture("openpyxl_workbook.xlsx");
    let original_bytes = fs::read(&path).expect("fixture readable");
    let workbook = Workbook::open(&path).expect("openpyxl fixture is inside the supported profile");

    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| sheet.name())
            .collect::<Vec<_>>(),
        vec!["Summary", "Data Set", "Lookup's"]
    );
    assert_eq!(workbook.active_sheet_index(), 1);
    assert_eq!(
        workbook.active_sheet().map(|sheet| sheet.name()),
        Some("Data Set")
    );

    // Text, numbers, dates, datetimes, booleans and empty values.
    assert_eq!(
        value_at(&workbook, 0, "A1"),
        CellValue::Text("Region".into())
    );
    assert_eq!(value_at(&workbook, 0, "B2"), CellValue::Number(1234.5));
    assert_eq!(value_at(&workbook, 0, "E1"), CellValue::Number(0.15));
    assert_eq!(value_at(&workbook, 0, "G1"), CellValue::Boolean(true));
    assert_eq!(
        value_at(&workbook, 0, "D2"),
        CellValue::Text("Café & <tag> 中文".into())
    );
    assert_eq!(
        value_at(&workbook, 0, "D4"),
        CellValue::Text("  padded  ".into())
    );
    assert_eq!(value_at(&workbook, 0, "D3"), CellValue::Empty);
    assert_eq!(
        value_at(&workbook, 0, "A3"),
        CellValue::Text("EmptyStyled".into())
    );

    match value_at(&workbook, 0, "C2") {
        CellValue::Date(date) => assert_eq!(date.to_ymd(), Some((2026, 12, 23))),
        other => panic!("C2 must be a date, got {other:?}"),
    }
    match value_at(&workbook, 0, "F1") {
        CellValue::Date(date) => {
            assert_eq!(date.to_ymd_hms(), Some((2026, 12, 23, 12, 30, 0)));
            assert!(date.has_time());
        }
        other => panic!("F1 must be a datetime, got {other:?}"),
    }

    // Formulas and caches: openpyxl wrote empty caches; formulas stay plain text.
    let expected_formulas = [
        ("A5", "Rate*2"),
        ("B5", "'Data Set'!B2*2"),
        ("C5", "SUM(B2:B3)"),
        ("D5", "'Lookup''s'!A1"),
    ];
    for (address, expected) in expected_formulas {
        let cell = workbook.cell(0, a1(address)).expect("formula cell");
        assert_eq!(cell.formula.as_deref(), Some(expected), "{address}");
        assert_eq!(cell.value, CellValue::Empty, "{address}");
        assert_eq!(cell.cached, None, "{address}");
    }
    assert_eq!(
        workbook
            .cell(1, a1("C2"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("Summary!B2+1")
    );
    assert_eq!(
        workbook
            .cell(2, a1("A2"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("'Summary'!B2")
    );

    // Formats recovered from the openpyxl style table.
    let header = workbook.cell_format(0, a1("A1")).expect("A1 format");
    assert!(header.bold);
    assert_eq!(header.font_size, Some(12.0));
    assert_eq!(header.fill_color, Some(Rgb::new(255, 255, 0)));
    assert_eq!(header.horizontal, Some(HorizontalAlignment::Center));
    assert_eq!(header.vertical, Some(VerticalAlignment::Center));
    assert!(header.wrap_text);
    assert_eq!(header.number_format, "General");

    let amount = workbook.cell_format(0, a1("B2")).expect("B2 format");
    assert_eq!(amount.number_format, "#,##0.00");
    assert!(!amount.bold);

    let date = workbook.cell_format(0, a1("C2")).expect("C2 format");
    assert_eq!(date.number_format, "yyyy-mm-dd");

    let empty_styled = workbook.cell_format(0, a1("D3")).expect("D3 format");
    assert_eq!(empty_styled.fill_color, Some(Rgb::new(0xEE, 0xEE, 0xEE)));
    assert_eq!(value_at(&workbook, 0, "D3"), CellValue::Empty);

    let percent = workbook.cell_format(0, a1("E1")).expect("E1 format");
    assert_eq!(percent.number_format, "0.00%");
    let datetime = workbook.cell_format(0, a1("F1")).expect("F1 format");
    assert_eq!(datetime.number_format, "yyyy-mm-dd hh:mm:ss");

    // Serializing without edits is deterministic and preserves the style part verbatim.
    let bytes = workbook.to_bytes().expect("serialize");
    assert_eq!(bytes, workbook.to_bytes().expect("serialize again"));
    let input_entries = xlsx_entries(&original_bytes);
    let output_entries = xlsx_entries(&bytes);
    assert_eq!(
        output_entries["xl/styles.xml"],
        input_entries["xl/styles.xml"]
    );
    let workbook_xml = std::str::from_utf8(&output_entries["xl/workbook.xml"]).expect("utf8");
    assert!(workbook_xml.contains("activeTab=\"1\""));
    assert!(workbook_xml.contains(
        "<definedNames><definedName name=\"Rate\">'Data Set'!$B$2</definedName></definedNames>"
    ));
    assert!(workbook_xml.contains("<workbookProtection/>"));
    assert!(workbook_xml.contains("firstSheet=\"0\""));
    // The copied sheet-level namespace declaration is not needed at the root,
    // and the writer declares r once on the workbook.
    assert!(workbook_xml.contains(
        "xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\""
    ));

    // Save through the no-clobber path and reopen the independent copy.
    let directory = tempfile::tempdir().expect("tempdir");
    let output_path = directory.path().join("copy.xlsx");
    workbook
        .save_new(&output_path)
        .expect("save_new to a fresh path");
    assert_eq!(
        fs::read(&path).expect("input still readable"),
        original_bytes
    );
    let reopened = Workbook::open(&output_path).expect("reopen saved copy");
    assert_eq!(snapshot(&workbook), snapshot(&reopened));
    assert_eq!(
        fs::read(&path).expect("input still readable"),
        original_bytes
    );
}

#[test]
fn handcrafted_shared_strings_round_trip_preserves_layout_and_caches() {
    let path = fixture("handcrafted_shared_strings.xlsx");
    let original_bytes = fs::read(&path).expect("fixture readable");
    let workbook = Workbook::open(&path).expect("handcrafted fixture is supported");

    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| (sheet.name(), sheet.sheet_id()))
            .collect::<Vec<_>>(),
        vec![("First", 5), ("Second", 9)]
    );
    assert_eq!(workbook.active_sheet_index(), 1);

    assert_eq!(
        value_at(&workbook, 0, "A1"),
        CellValue::Text("Alpha".into())
    );
    assert_eq!(
        value_at(&workbook, 0, "A2"),
        CellValue::Text("  padded text  ".into())
    );
    assert_eq!(value_at(&workbook, 0, "E2"), CellValue::Text(String::new()));
    assert_eq!(value_at(&workbook, 0, "B1"), CellValue::Number(42.5));
    assert_eq!(value_at(&workbook, 0, "C2"), CellValue::Boolean(true));
    assert_eq!(
        value_at(&workbook, 0, "D2"),
        CellValue::Error("#N/A".into())
    );
    assert_eq!(value_at(&workbook, 0, "C1"), {
        CellValue::Date(ExcelDate::from_ymd(2026, 12, 23).expect("date"))
    });
    // A styled empty cell and a plain explicit empty cell stay distinct entries.
    let styled_empty = workbook.cell(0, a1("D1")).expect("D1 cell");
    assert_eq!(styled_empty.value, CellValue::Empty);
    assert_eq!(styled_empty.style, Some(2));
    let plain_empty = workbook.cell(0, a1("E1")).expect("E1 cell");
    assert_eq!(plain_empty.value, CellValue::Empty);
    assert_eq!(plain_empty.style, None);
    assert!(workbook
        .cell_format(0, a1("D1"))
        .is_some_and(|format| format.bold));
    assert!(workbook.cell(0, a1("F1")).is_none());

    // Formula caches read from <v> are kept as cached values, never as literals.
    let self_formula = workbook.cell(1, a1("C2")).expect("C2 formula");
    assert_eq!(self_formula.formula.as_deref(), Some("Second!A2"));
    assert_eq!(self_formula.value, CellValue::Empty);
    assert_eq!(
        self_formula.cached,
        Some(CellValue::Text("Café & <tag>".into()))
    );
    assert_eq!(
        workbook
            .cell(1, a1("D2"))
            .and_then(|cell| cell.cached.clone()),
        Some(CellValue::Number(14.0))
    );
    assert_eq!(
        workbook
            .cell(1, a1("D1"))
            .and_then(|cell| cell.cached.clone()),
        Some(CellValue::Error("#DIV/0!".into()))
    );
    assert_eq!(
        workbook
            .cell(0, a1("B2"))
            .and_then(|cell| cell.cached.clone()),
        Some(CellValue::Number(85.0))
    );
    // The formula string literal containing `!` is not mistaken for a sheet ref.
    assert_eq!(
        workbook
            .cell(1, a1("C1"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("\"x!\"&\"y\"")
    );

    // A clean save preserves formula caches, calculation settings and raw layout.
    let bytes = workbook.to_bytes().expect("serialize");
    let entries = xlsx_entries(&bytes);
    let workbook_xml = std::str::from_utf8(&entries["xl/workbook.xml"]).expect("utf8");
    assert!(workbook_xml.contains("mc:Ignorable=\"x15\""));
    assert!(workbook_xml.contains("<calcPr calcId=\"191029\"/>"));
    assert!(!workbook_xml.contains("fullCalcOnLoad"));
    assert!(workbook_xml.contains("firstSheet=\"0\""));
    let sheet1 = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("utf8");
    assert!(sheet1.contains("mc:Ignorable=\"x14ac\""));
    assert!(sheet1.contains("x14ac:dyDescent=\"0.25\""));
    assert!(sheet1.contains("ht=\"20\""));
    assert!(sheet1.contains("customHeight=\"1\""));
    assert!(sheet1.contains("<cols>"));
    assert!(sheet1.contains("width=\"18\""));
    assert!(sheet1.contains("<mergeCell ref=\"E1:F1\"/>"));
    assert!(sheet1.contains("ht=\"20\""));
    assert!(sheet1.contains("customHeight=\"1\""));
    assert!(sheet1.contains(" r=\"1\""));
    assert!(sheet1.contains("<c r=\"B2\"><f>B1*2</f><v>85</v></c>"));
    let sheet2 = std::str::from_utf8(&entries["xl/worksheets/sheet2.xml"]).expect("utf8");
    assert!(sheet2.contains("tabSelected=\"1\""));
    assert!(sheet2.contains("<row hidden=\"1\" r=\"3\"/>"));
    assert!(sheet2.contains("<c r=\"A1\"><f>First!B1*2</f><v>85</v></c>"));
    assert!(
        sheet2.contains("<c r=\"C2\" t=\"str\"><f>Second!A2</f><v>Café &amp; &lt;tag&gt;</v></c>")
    );
    assert_eq!(
        entries["xl/styles.xml"],
        xlsx_entries(&original_bytes)["xl/styles.xml"]
    );

    let reopened = Workbook::from_bytes(&bytes).expect("reopen handcrafted fixture bytes");
    assert_eq!(snapshot(&workbook), snapshot(&reopened));
    assert_eq!(
        reopened.active_sheet().map(|sheet| sheet.name()),
        Some("Second")
    );
    assert_eq!(
        reopened
            .cell(1, a1("C2"))
            .and_then(|cell| cell.cached.clone()),
        Some(CellValue::Text("Café & <tag>".into()))
    );

    // The same clean round trip through the filesystem keeps the input intact.
    let directory = tempfile::tempdir().expect("tempdir");
    let output_path = directory.path().join("copy.xlsx");
    workbook.save_new(&output_path).expect("save_new");
    assert_eq!(
        fs::read(&path).expect("fixture still readable"),
        original_bytes
    );
    assert_eq!(
        snapshot(&workbook),
        snapshot(&Workbook::open(&output_path).expect("reopen"))
    );
}

#[test]
fn repository_synthetic_inline_fixture_reads_and_round_trips() {
    let path = repo_fixture("m0corpus-xlsx-sheets3.xlsx");
    let original_bytes = fs::read(&path).expect("repo synthetic fixture readable");
    let workbook = Workbook::open(&path).expect("repository synthetic fixture is supported");
    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| sheet.name())
            .collect::<Vec<_>>(),
        vec!["Seed 1", "Seed 2", "Seed 3"]
    );
    assert_eq!(workbook.active_sheet_index(), 0);
    for (index, sheet) in workbook.sheets().iter().enumerate() {
        assert!(sheet.cell_count() > 0, "sheet {index} has cells");
        let first = value_at(&workbook, index, "A1");
        match first {
            CellValue::Text(text) => {
                assert!(text.starts_with("MEET M0 synthetic seed sheet "));
            }
            other => panic!("A1 must be inline text, got {other:?}"),
        }
    }
    let bytes = workbook
        .to_bytes()
        .expect("inline strings are normalized to shared strings");
    assert_eq!(bytes, workbook.to_bytes().expect("deterministic"));
    let reopened = Workbook::from_bytes(&bytes).expect("reopen converted inline fixture");
    assert_eq!(snapshot(&workbook), snapshot(&reopened));
    assert_eq!(
        fs::read(&path).expect("repo fixture still readable"),
        original_bytes
    );
    let directory = tempfile::tempdir().expect("tempdir");
    let output_path = directory.path().join("copy.xlsx");
    workbook.save_new(&output_path).expect("save_new");
    assert_eq!(
        snapshot(&workbook),
        snapshot(&Workbook::open(&output_path).expect("reopen"))
    );
}

#[test]
fn generated_workbook_round_trips_values_types_formats_and_active_sheet() {
    let mut workbook = Workbook::with_sheet_name("Summary").expect("workbook");
    workbook.add_sheet("Data Set").expect("Data Set");
    workbook.add_sheet("Lookup's").expect("Lookup's");
    workbook.set_active_sheet(1).expect("active Data Set");

    // Text: escaping, unicode, whitespace preservation, newline/tab/CR and empty string.
    let texts = [
        ("A1", "Café & <tag> \"quoted\" 中文"),
        ("A2", "  padded  "),
        ("A3", "line1\r\nline2\ttab"),
        ("A4", ""),
        ("A5", "plain"),
    ];
    for (address, text) in texts {
        workbook
            .set_cell_value(0, a1(address), CellValue::Text(text.to_owned()))
            .expect("text");
    }
    // Numbers.
    for (address, number) in [
        ("B1", 1234.5),
        ("B2", -0.000001),
        ("B3", 1.0e15),
        ("B4", 0.1),
        ("B5", -42.0),
    ] {
        workbook
            .set_cell_value(0, a1(address), CellValue::Number(number))
            .expect("number");
    }
    // Dates: both 1900-system leap-bug boundaries and modern leap days.
    let dates = [
        ("C1", ExcelDate::from_ymd(1900, 1, 1).expect("date")),
        ("C2", ExcelDate::from_ymd(1900, 2, 28).expect("date")),
        ("C3", ExcelDate::from_ymd(1900, 3, 1).expect("date")),
        ("C4", ExcelDate::from_ymd(2024, 2, 29).expect("date")),
        ("C5", ExcelDate::from_ymd(2026, 12, 23).expect("date")),
        (
            "C6",
            ExcelDate::from_ymd_hms(2026, 12, 23, 12, 30, 0).expect("datetime"),
        ),
    ];
    for (address, date) in dates {
        workbook
            .set_cell_value(0, a1(address), CellValue::Date(date))
            .expect("date value");
    }
    workbook
        .set_number_format(0, a1("C6"), "yyyy-mm-dd hh:mm:ss")
        .expect("datetime format");
    // Booleans, error literals, explicit empty value and absent cell.
    workbook
        .set_cell_value(0, a1("D1"), CellValue::Boolean(true))
        .expect("bool");
    workbook
        .set_cell_value(0, a1("D2"), CellValue::Boolean(false))
        .expect("bool");
    workbook
        .set_cell_value(0, a1("D3"), CellValue::Error("#DIV/0!".into()))
        .expect("error");
    workbook
        .set_cell_value(0, a1("D4"), CellValue::Error("#N/A".into()))
        .expect("error");
    workbook
        .set_cell_value(0, a1("D5"), CellValue::Empty)
        .expect("explicit empty");
    assert!(workbook.cell(0, a1("D6")).is_none());
    // Type reconciliation: Date -> Number on the same cell switches the format.
    workbook
        .set_cell_value(
            0,
            a1("E1"),
            CellValue::Date(ExcelDate::from_ymd(2026, 1, 1).expect("date")),
        )
        .expect("date");
    workbook
        .set_cell_value(0, a1("E1"), CellValue::Number(5.0))
        .expect("number");
    assert_eq!(value_at(&workbook, 0, "E1"), CellValue::Number(5.0));

    // Formats: all settable attributes, a number format, and an empty styled cell.
    let rich = CellFormat::general()
        .with_bold()
        .with_italic()
        .with_underline()
        .with_font_name("Arial")
        .with_font_size(14.0)
        .with_font_color(Rgb::new(0x12, 0x34, 0x56))
        .with_fill_color(Rgb::new(0xAB, 0xCD, 0xEF))
        .with_horizontal(HorizontalAlignment::Right)
        .with_vertical(VerticalAlignment::Top)
        .with_wrap_text();
    workbook
        .set_cell_format(0, a1("A5"), &rich)
        .expect("rich format");
    workbook
        .set_number_format(0, a1("B1"), "#,##0.00")
        .expect("number format");
    workbook
        .set_cell_format(
            0,
            a1("F1"),
            &CellFormat::general()
                .with_bold()
                .with_fill_color(Rgb::new(0xEE, 0xEE, 0xEE)),
        )
        .expect("empty styled");
    assert_eq!(value_at(&workbook, 0, "F1"), CellValue::Empty);
    workbook
        .set_cell_format(0, a1("G1"), &CellFormat::general().with_italic())
        .expect("italic");
    workbook
        .set_number_format(0, a1("G1"), "0.000")
        .expect("numeric format on empty cell");

    // Formulas: cross-sheet, unqualified, quoted apostrophe name, string/error literals.
    workbook
        .set_cell_value(1, a1("B2"), CellValue::Number(10.5))
        .expect("data");
    workbook
        .set_cell_value(1, a1("A1"), CellValue::Text("Amount".into()))
        .expect("data");
    workbook
        .set_cell_value(2, a1("A1"), CellValue::Text("x".into()))
        .expect("lookup");
    workbook
        .set_formula(0, a1("H1"), "='Data Set'!B2*2")
        .expect("formula");
    workbook
        .set_formula(0, a1("H2"), "=SUM(B1:B2)")
        .expect("formula");
    workbook
        .set_formula(0, a1("H3"), "='Lookup''s'!A1")
        .expect("formula");
    workbook
        .set_formula(0, a1("H4"), "=IF(B1>0,\"ok!\",\"no\")")
        .expect("formula");
    workbook
        .set_formula(0, a1("H5"), "=IFERROR(B1/0,#DIV/0!)")
        .expect("formula");
    workbook.set_formula(0, a1("H6"), "=C5+1").expect("formula");
    workbook
        .set_formula(1, a1("C2"), "=Summary!B1+1")
        .expect("formula");

    let bytes = workbook.to_bytes().expect("serialize generated workbook");
    assert_eq!(bytes, workbook.to_bytes().expect("deterministic bytes"));
    let reopened = Workbook::from_bytes(&bytes).expect("reopen generated workbook");

    // Value types and exact payloads.
    assert_eq!(value_at(&reopened, 0, "A1"), value_at(&workbook, 0, "A1"));
    assert_eq!(
        value_at(&reopened, 0, "A2"),
        CellValue::Text("  padded  ".into())
    );
    assert_eq!(
        value_at(&reopened, 0, "A3"),
        CellValue::Text("line1\r\nline2\ttab".into())
    );
    assert_eq!(value_at(&reopened, 0, "A4"), CellValue::Text(String::new()));
    assert_eq!(value_at(&reopened, 0, "B1"), CellValue::Number(1234.5));
    assert_eq!(value_at(&reopened, 0, "B2"), CellValue::Number(-0.000001));
    assert_eq!(value_at(&reopened, 0, "B3"), CellValue::Number(1.0e15));
    assert_eq!(value_at(&reopened, 0, "B4"), CellValue::Number(0.1));
    assert_eq!(value_at(&reopened, 0, "B5"), CellValue::Number(-42.0));
    for (address, year, month, day) in [
        ("C1", 1900, 1, 1),
        ("C2", 1900, 2, 28),
        ("C3", 1900, 3, 1),
        ("C4", 2024, 2, 29),
        ("C5", 2026, 12, 23),
    ] {
        match value_at(&reopened, 0, address) {
            CellValue::Date(date) => {
                assert_eq!(date.to_ymd(), Some((year, month, day)), "{address}")
            }
            other => panic!("{address} must be a date, got {other:?}"),
        }
    }
    match value_at(&reopened, 0, "C6") {
        CellValue::Date(date) => assert_eq!(date.to_ymd_hms(), Some((2026, 12, 23, 12, 30, 0))),
        other => panic!("C6 must be a datetime, got {other:?}"),
    }
    assert_eq!(value_at(&reopened, 0, "D1"), CellValue::Boolean(true));
    assert_eq!(value_at(&reopened, 0, "D2"), CellValue::Boolean(false));
    assert_eq!(
        value_at(&reopened, 0, "D3"),
        CellValue::Error("#DIV/0!".into())
    );
    assert_eq!(
        value_at(&reopened, 0, "D4"),
        CellValue::Error("#N/A".into())
    );
    assert_eq!(value_at(&reopened, 0, "D5"), CellValue::Empty);
    assert!(reopened.cell(0, a1("D6")).is_none());
    assert_eq!(value_at(&reopened, 0, "E1"), CellValue::Number(5.0));

    // Format views survive as the same resolved attributes.
    assert_eq!(reopened.cell_format(0, a1("A5")), Some(rich));
    let amount = reopened.cell_format(0, a1("B1")).expect("B1 format");
    assert_eq!(amount.number_format, "#,##0.00");
    assert_eq!(amount.font_name.as_deref(), Some("Calibri"));
    assert_eq!(
        reopened
            .cell_format(0, a1("F1"))
            .and_then(|format| format.fill_color),
        Some(Rgb::new(0xEE, 0xEE, 0xEE))
    );
    assert_eq!(
        reopened
            .cell_format(0, a1("G1"))
            .map(|format| (format.number_format, format.italic)),
        Some(("0.000".to_owned(), true))
    );
    assert_eq!(
        reopened
            .cell_format(0, a1("C6"))
            .map(|format| format.number_format),
        Some("yyyy-mm-dd hh:mm:ss".to_owned())
    );
    assert_eq!(
        reopened
            .cell_format(0, a1("E1"))
            .map(|format| format.number_format),
        Some("General".to_owned())
    );

    // Formulas and active sheet.
    for (address, expected) in [
        ("H1", "'Data Set'!B2*2"),
        ("H2", "SUM(B1:B2)"),
        ("H3", "'Lookup''s'!A1"),
        ("H4", "IF(B1>0,\"ok!\",\"no\")"),
        ("H5", "IFERROR(B1/0,#DIV/0!)"),
        ("H6", "C5+1"),
    ] {
        let cell = reopened.cell(0, a1(address)).expect("formula cell");
        assert_eq!(cell.formula.as_deref(), Some(expected), "{address}");
        assert_eq!(cell.value, CellValue::Empty, "{address}");
        assert_eq!(cell.cached, None, "{address}");
    }
    assert_eq!(
        reopened
            .cell(1, a1("C2"))
            .and_then(|cell| cell.formula.as_deref()),
        Some("Summary!B1+1")
    );
    assert_eq!(reopened.active_sheet_index(), 1);
    assert_eq!(
        reopened.active_sheet().map(|sheet| sheet.name()),
        Some("Data Set")
    );
    assert_eq!(
        reopened
            .sheets()
            .iter()
            .map(|sheet| sheet.name())
            .collect::<Vec<_>>(),
        vec!["Summary", "Data Set", "Lookup's"]
    );
    assert_eq!(snapshot(&workbook), snapshot(&reopened));

    // The active sheet and rows are visible where an independent spreadsheet
    // application expects them (raw XML spot checks alongside the openpyxl run).
    let entries = xlsx_entries(&bytes);
    let workbook_xml = std::str::from_utf8(&entries["xl/workbook.xml"]).expect("utf8");
    assert!(workbook_xml.contains("activeTab=\"1\""));
    assert!(workbook_xml.contains("fullCalcOnLoad=\"1\""));
    let sheet1 = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("utf8");
    assert!(sheet1.contains("<dimension ref=\"A1:H6\"/>"));
    assert!(sheet1.contains("<c r=\"C6\" s=\""));
    assert!(
        sheet1.contains("<v>46379.520833333336</v>") || sheet1.contains("<v>46379.52083333334</v>")
    );
    let shared = std::str::from_utf8(&entries["xl/sharedStrings.xml"]).expect("utf8");
    assert!(shared.contains("line1&#13;\nline2\ttab"));
    assert!(shared.contains("<t xml:space=\"preserve\">  padded  </t>"));
    assert!(shared.contains("<t xml:space=\"preserve\"></t>"));

    // Saving the same workbook through save_new and reopening keeps the snapshot.
    let directory = tempfile::tempdir().expect("tempdir");
    let output_path = directory.path().join("generated.xlsx");
    workbook.save_new(&output_path).expect("save_new");
    let from_disk = Workbook::open(&output_path).expect("reopen from disk");
    assert_eq!(snapshot(&workbook), snapshot(&from_disk));
}

#[test]
fn rounded_midnight_survives_reopen_in_both_epochs() -> setjoin_spreadsheet::Result<()> {
    for (date1904, serial) in [(false, 45_351.999_999), (true, 43_889.999_999)] {
        let mut book = Workbook::new();
        book.set_date_1904(date1904)?;
        book.set_cell_value(0, a1("A1"), CellValue::Number(serial))?;
        book.set_number_format(0, a1("A1"), "yyyy-mm-dd hh:mm:ss")?;
        book.set_formula(0, a1("B1"), r#"TEXT(A1,"yyyy-mm-dd hh:mm:ss")"#)?;

        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(reopened.date1904(), date1904);
        let CellValue::Date(date) = value_at(&reopened, 0, "A1") else {
            panic!("expected a date-formatted numeric cell");
        };
        assert_eq!(date.serial(), serial);
        assert_eq!(date.to_ymd(), Some((2024, 2, 29)));
        assert_eq!(date.to_ymd_hms(), Some((2024, 3, 1, 0, 0, 0)));
        assert_eq!(
            reopened.evaluate_cell(0, a1("B1"))?,
            CellValue::Text("2024-03-01 00:00:00".into())
        );

        reopened.set_number_format(0, a1("A1"), "0.000000")?;
        let numeric = Workbook::from_bytes(&reopened.to_bytes()?)?;
        assert_eq!(value_at(&numeric, 0, "A1"), CellValue::Number(serial));
    }
    Ok(())
}

#[test]
fn format_edits_append_styles_and_keep_existing_formats() {
    let path = fixture("openpyxl_workbook.xlsx");
    let original = fs::read(&path).expect("fixture readable");
    let mut workbook = Workbook::open(&path).expect("open fixture");

    // Plain cell -> date: derive a new xf reusing the existing custom `yyyy-mm-dd` numFmt.
    workbook
        .set_cell_value(
            0,
            a1("A6"),
            CellValue::Date(ExcelDate::from_ymd(2024, 2, 29).expect("date")),
        )
        .expect("date");
    assert_eq!(
        workbook
            .cell_format(0, a1("A6"))
            .map(|format| format.number_format),
        Some("yyyy-mm-dd".to_owned())
    );
    // Full format on a plain text cell.
    workbook
        .set_cell_value(0, a1("B6"), CellValue::Text("Styled".into()))
        .expect("text");
    let styled = CellFormat::general()
        .with_bold()
        .with_italic()
        .with_underline()
        .with_font_color(Rgb::new(0x12, 0x34, 0x56))
        .with_fill_color(Rgb::new(0xAB, 0xCD, 0xEF))
        .with_horizontal(HorizontalAlignment::Right)
        .with_wrap_text();
    workbook
        .set_cell_format(0, a1("B6"), &styled)
        .expect("rich format");
    // Number format only on a plain number cell.
    workbook
        .set_number_format(1, a1("B2"), "0.000")
        .expect("number format");
    // Restyle an existing date cell; other facets stay supported and the date type stays.
    workbook
        .set_cell_format(
            0,
            a1("C2"),
            &CellFormat::general()
                .with_number_format("yyyy-mm-dd")
                .with_bold()
                .with_fill_color(Rgb::new(0xEE, 0xEE, 0xEE)),
        )
        .expect("date restyle");
    assert!(matches!(value_at(&workbook, 0, "C2"), CellValue::Date(_)));

    let bytes = workbook.to_bytes().expect("serialize appended styles");
    assert_eq!(fs::read(&path).expect("fixture still readable"), original);
    let reopened = Workbook::from_bytes(&bytes).expect("reopen appended styles");

    assert_eq!(
        value_at(&reopened, 0, "A6"),
        CellValue::Date(ExcelDate::from_ymd(2024, 2, 29).expect("date"))
    );
    let resolved = reopened.cell_format(0, a1("B6")).expect("B6 format");
    assert!(resolved.bold && resolved.italic && resolved.underline);
    assert_eq!(resolved.font_color, Some(Rgb::new(0x12, 0x34, 0x56)));
    assert_eq!(resolved.fill_color, Some(Rgb::new(0xAB, 0xCD, 0xEF)));
    assert_eq!(resolved.horizontal, Some(HorizontalAlignment::Right));
    assert!(resolved.wrap_text);
    assert_eq!(reopened.cell_format(0, a1("B6")), Some(styled));
    assert_eq!(
        reopened
            .cell_format(1, a1("B2"))
            .map(|format| format.number_format),
        Some("0.000".to_owned())
    );
    let c2 = reopened.cell_format(0, a1("C2")).expect("C2 format");
    assert_eq!(c2.number_format, "yyyy-mm-dd");
    assert!(c2.bold);
    assert_eq!(c2.fill_color, Some(Rgb::new(0xEE, 0xEE, 0xEE)));
    assert!(matches!(value_at(&reopened, 0, "C2"), CellValue::Date(_)));
    // Unrelated existing styles on the same sheet survive.
    let header = reopened.cell_format(0, a1("A1")).expect("A1 format");
    assert!(header.bold);
    assert_eq!(header.fill_color, Some(Rgb::new(255, 255, 0)));
    assert_eq!(
        reopened
            .cell_format(0, a1("B2"))
            .map(|format| format.number_format),
        Some("#,##0.00".to_owned())
    );
    assert_eq!(
        reopened
            .cell_format(0, a1("E1"))
            .map(|format| format.number_format),
        Some("0.00%".to_owned())
    );
    // Defined names and all pre-existing cell values are untouched.
    let edited_entries = xlsx_entries(&bytes);
    let workbook_xml = std::str::from_utf8(&edited_entries["xl/workbook.xml"]).expect("utf8");
    assert!(workbook_xml.contains(
        "<definedNames><definedName name=\"Rate\">'Data Set'!$B$2</definedName></definedNames>"
    ));
    assert_eq!(
        snapshot(&workbook),
        snapshot(&Workbook::from_bytes(&bytes).expect("reopen again"))
    );
}

#[test]
fn copying_a_sheet_rewrites_only_explicit_self_references() {
    let path = fixture("handcrafted_shared_strings.xlsx");
    let original_bytes = fs::read(&path).expect("fixture readable");
    let mut workbook = Workbook::open(&path).expect("open handcrafted fixture");

    // Copy Second: contains explicit self references (Second!A2) and caches.
    let copy_index = workbook.copy_sheet(1, None).expect("copy Second");
    assert_eq!(copy_index, 2);
    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| sheet.name())
            .collect::<Vec<_>>(),
        vec!["First", "Second", "Second (2)"]
    );
    assert_eq!(
        workbook.active_sheet().map(|sheet| sheet.name()),
        Some("Second")
    );
    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| sheet.sheet_id())
            .collect::<Vec<_>>(),
        vec![5, 9, 10]
    );

    let original = workbook.sheet(1).expect("Second");
    let copy = workbook.sheet(copy_index).expect("Second (2)");
    // Original sheet formulas and caches are untouched.
    assert_eq!(
        original.cell(a1("C2")).and_then(|c| c.formula.as_deref()),
        Some("Second!A2")
    );
    assert_eq!(
        original.cell(a1("C2")).and_then(|c| c.cached.clone()),
        Some(CellValue::Text("Café & <tag>".into()))
    );
    // Copy: explicit self reference retargets to the copy; cache cleared.
    assert_eq!(
        copy.cell(a1("C2")).and_then(|c| c.formula.as_deref()),
        Some("'Second (2)'!A2")
    );
    assert_eq!(copy.cell(a1("C2")).and_then(|c| c.cached.clone()), None);
    // Other qualifiers stay, and their cached results stay valid.
    assert_eq!(
        copy.cell(a1("A1")).and_then(|c| c.formula.as_deref()),
        Some("First!B1*2")
    );
    assert_eq!(
        copy.cell(a1("A1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(85.0))
    );
    assert_eq!(
        copy.cell(a1("B1")).and_then(|c| c.formula.as_deref()),
        Some("'First'!A1")
    );
    assert_eq!(
        copy.cell(a1("B1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Text("Alpha".into()))
    );
    assert_eq!(
        copy.cell(a1("D1")).and_then(|c| c.cached.clone()),
        Some(CellValue::Error("#DIV/0!".into()))
    );
    // Unqualified copy formulas remain unqualified (they point at the copy) and keep their caches.
    assert_eq!(
        copy.cell(a1("D2")).and_then(|c| c.formula.as_deref()),
        Some("B2*2")
    );
    assert_eq!(
        copy.cell(a1("D2")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(14.0))
    );
    // Literal cells and styles are duplicated.
    assert_eq!(
        copy.cell(a1("A1")).map(|c| c.value.clone()),
        Some(CellValue::Empty)
    );
    assert_eq!(
        value_at(&workbook, copy_index, "A2"),
        CellValue::Text("Café & <tag>".into())
    );
    assert_eq!(
        copy.cell(a1("B2")).map(|c| c.value.clone()),
        Some(CellValue::Number(7.0))
    );

    let bytes = workbook.to_bytes().expect("serialize after copy");
    assert_eq!(fs::read(&path).expect("fixture readable"), original_bytes);
    let entries = xlsx_entries(&bytes);
    let workbook_xml = std::str::from_utf8(&entries["xl/workbook.xml"]).expect("utf8");
    assert!(workbook_xml.contains("<sheet name=\"Second (2)\" sheetId=\"10\" r:id=\"rId5\"/>"));
    assert!(workbook_xml.contains("<calcPr calcId=\"191029\" fullCalcOnLoad=\"1\"/>"));
    let copy_xml = std::str::from_utf8(&entries["xl/worksheets/sheet3.xml"]).expect("utf8");
    assert!(copy_xml.contains("<f>'Second (2)'!A2</f>"));
    assert!(!copy_xml.contains("tabSelected"));
    assert!(
        !copy_xml.contains("<v>Café"),
        "rewritten formula cache must be removed"
    );
    assert!(copy_xml.contains("<c r=\"A1\"><f>First!B1*2</f><v>85</v></c>"));
    assert!(copy_xml.contains("<c r=\"D2\"><f>B2*2</f><v>14</v></c>"));
    let original_xml = std::str::from_utf8(&entries["xl/worksheets/sheet2.xml"]).expect("utf8");
    assert!(original_xml.contains("tabSelected=\"1\""));
    assert!(original_xml.contains("<f>Second!A2</f>"));

    let reopened = Workbook::from_bytes(&bytes).expect("reopen copied workbook");
    assert_eq!(
        reopened.active_sheet().map(|sheet| sheet.name()),
        Some("Second")
    );
    let reopened_copy = reopened.sheet(2).expect("copy");
    assert_eq!(
        reopened_copy
            .cell(a1("C2"))
            .and_then(|c| c.formula.as_deref()),
        Some("'Second (2)'!A2")
    );
    assert_eq!(
        reopened_copy.cell(a1("C2")).and_then(|c| c.cached.clone()),
        None
    );
    assert_eq!(
        reopened
            .sheet(1)
            .and_then(|s| s.cell(a1("C2")))
            .and_then(|c| c.formula.as_deref()),
        Some("Second!A2")
    );
    assert_eq!(
        reopened
            .sheet(1)
            .and_then(|s| s.cell(a1("C2")))
            .and_then(|c| c.cached.clone()),
        Some(CellValue::Text("Café & <tag>".into()))
    );
}

#[test]
fn copying_a_sheet_duplicates_layout_and_only_invalidates_caches_when_refs_change() {
    // Copy First: no rewritten formulas, so caches and calcPr stay as-is.
    let path = fixture("handcrafted_shared_strings.xlsx");
    let mut workbook = Workbook::open(&path).expect("open fixture");
    let copy_index = workbook.copy_sheet(0, None).expect("copy First");
    assert_eq!(copy_index, 1);
    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| sheet.name())
            .collect::<Vec<_>>(),
        vec!["First", "First (2)", "Second"]
    );
    // Active Second shifted from 1 to 2 and stays the same object.
    assert_eq!(workbook.active_sheet_index(), 2);
    assert_eq!(
        workbook.active_sheet().map(|sheet| sheet.name()),
        Some("Second")
    );
    let copy = workbook.sheet(copy_index).expect("First (2)");
    assert_eq!(
        copy.cell(a1("B2")).and_then(|c| c.formula.as_deref()),
        Some("B1*2")
    );
    assert_eq!(
        copy.cell(a1("B2")).and_then(|c| c.cached.clone()),
        Some(CellValue::Number(85.0))
    );

    let bytes = workbook.to_bytes().expect("serialize copy First");
    let entries = xlsx_entries(&bytes);
    let workbook_xml = std::str::from_utf8(&entries["xl/workbook.xml"]).expect("utf8");
    assert!(workbook_xml.contains("<calcPr calcId=\"191029\"/>"));
    assert!(!workbook_xml.contains("fullCalcOnLoad"));
    let copy_xml = std::str::from_utf8(&entries["xl/worksheets/sheet3.xml"]).expect("utf8");
    // Merged range, column width and row attributes are duplicated with the sheet.
    assert!(copy_xml.contains("<mergeCell ref=\"E1:F1\"/>"));
    assert!(copy_xml.contains("width=\"18\""));
    assert!(copy_xml.contains("x14ac:dyDescent=\"0.25\""));
    assert!(copy_xml.contains("ht=\"20\""));
    assert!(copy_xml.contains("customHeight=\"1\""));
    assert!(copy_xml.contains(" r=\"1\""));
    assert!(copy_xml.contains("<c r=\"B2\"><f>B1*2</f><v>85</v></c>"));
    // The source sheet keeps its values, formula cache and layout (its
    // `<dimension>` is the one derived element the writer regenerates).
    let source_xml = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("utf8");
    assert!(source_xml.contains("<c r=\"B2\"><f>B1*2</f><v>85</v></c>"));
    assert!(source_xml.contains("<mergeCell ref=\"E1:F1\"/>"));
    assert!(source_xml.contains("x14ac:dyDescent=\"0.25\""));
    let reopened = Workbook::from_bytes(&bytes).expect("reopen");
    assert_eq!(
        reopened.active_sheet().map(|sheet| sheet.name()),
        Some("Second")
    );
    assert_eq!(
        reopened
            .sheet(1)
            .and_then(|s| s.cell(a1("B2")))
            .and_then(|c| c.cached.clone()),
        Some(CellValue::Number(85.0))
    );
}

#[test]
fn copying_summary_preserves_workbook_defined_names_and_styles() {
    let path = fixture("openpyxl_workbook.xlsx");
    let mut workbook = Workbook::open(&path).expect("open fixture");
    let copy_index = workbook.copy_sheet(0, None).expect("copy Summary");
    assert_eq!(copy_index, 1);
    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| sheet.name())
            .collect::<Vec<_>>(),
        vec!["Summary", "Summary (2)", "Data Set", "Lookup's"]
    );
    // Active Data Set was index 1; the copy was inserted before it and it follows its object.
    assert_eq!(workbook.active_sheet_index(), 2);
    assert_eq!(
        workbook.active_sheet().map(|sheet| sheet.name()),
        Some("Data Set")
    );
    let copy = workbook.sheet(copy_index).expect("Summary (2)");
    // Formulas are unchanged: none explicitly names Summary.
    assert_eq!(
        copy.cell(a1("A5")).and_then(|c| c.formula.as_deref()),
        Some("Rate*2")
    );
    assert_eq!(
        copy.cell(a1("B5")).and_then(|c| c.formula.as_deref()),
        Some("'Data Set'!B2*2")
    );
    assert_eq!(
        copy.cell(a1("D5")).and_then(|c| c.formula.as_deref()),
        Some("'Lookup''s'!A1")
    );
    assert_eq!(
        value_at(&workbook, copy_index, "A1"),
        CellValue::Text("Region".into())
    );
    assert!(workbook
        .cell_format(copy_index, a1("A1"))
        .is_some_and(|format| format.bold));
    assert_eq!(
        workbook
            .cell_format(copy_index, a1("B2"))
            .map(|format| format.number_format),
        Some("#,##0.00".to_owned())
    );
    assert!(matches!(
        value_at(&workbook, copy_index, "C2"),
        CellValue::Date(_)
    ));

    let bytes = workbook.to_bytes().expect("serialize copy Summary");
    let copied_entries = xlsx_entries(&bytes);
    let workbook_xml = std::str::from_utf8(&copied_entries["xl/workbook.xml"]).expect("utf8");
    // Workbook-scoped defined names are not duplicated and keep pointing at the original.
    assert_eq!(workbook_xml.matches("definedName name=\"Rate\"").count(), 1);
    assert!(workbook_xml.contains(
        "<definedNames><definedName name=\"Rate\">'Data Set'!$B$2</definedName></definedNames>"
    ));
    assert!(workbook_xml.contains("activeTab=\"2\""));
    let reopened = Workbook::from_bytes(&bytes).expect("reopen");
    assert_eq!(
        reopened.active_sheet().map(|sheet| sheet.name()),
        Some("Data Set")
    );
    assert_eq!(
        reopened
            .sheet(1)
            .and_then(|s| s.cell(a1("A1")))
            .map(|c| c.value.clone()),
        Some(CellValue::Text("Region".into()))
    );
}

#[test]
fn insert_and_move_keep_names_ids_formulas_and_active_sheet() {
    let path = fixture("handcrafted_shared_strings.xlsx");
    let original_bytes = fs::read(&path).expect("fixture readable");
    let mut workbook = Workbook::open(&path).expect("open fixture");
    let before_formulas: Vec<(usize, String, String)> = workbook
        .sheets()
        .iter()
        .enumerate()
        .flat_map(|(sheet_index, sheet)| {
            sheet.cells().filter_map(move |(address, cell)| {
                cell.formula
                    .clone()
                    .map(|formula| (sheet_index, address.to_a1(), formula))
            })
        })
        .collect();

    // Insert at 0 before active Second: active follows Second to index 2.
    let inserted = workbook.insert_sheet(0, "Intro").expect("insert");
    assert_eq!(inserted, 0);
    assert_eq!(workbook.active_sheet_index(), 2);
    assert_eq!(
        workbook.active_sheet().map(|sheet| sheet.name()),
        Some("Second")
    );
    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| (sheet.name(), sheet.sheet_id()))
            .collect::<Vec<_>>(),
        vec![("Intro", 10), ("First", 5), ("Second", 9)]
    );
    // Move First (1) after Second (2): active Second follows to index 1.
    assert_eq!(workbook.move_sheet(1, 2).expect("move First"), 2);
    assert_eq!(workbook.active_sheet_index(), 1);
    assert_eq!(
        workbook.active_sheet().map(|sheet| sheet.name()),
        Some("Second")
    );
    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| sheet.name())
            .collect::<Vec<_>>(),
        vec!["Intro", "Second", "First"]
    );
    // Move the active sheet Second to the front: active follows to 0.
    assert_eq!(workbook.move_sheet(1, 0).expect("move Second"), 0);
    assert_eq!(workbook.active_sheet_index(), 0);
    assert_eq!(
        workbook.active_sheet().map(|sheet| sheet.name()),
        Some("Second")
    );
    // Move another sheet (First, 2) to the front: active Second shifts to 1.
    assert_eq!(workbook.move_sheet(2, 0).expect("move First"), 0);
    assert_eq!(workbook.active_sheet_index(), 1);
    assert_eq!(
        workbook.active_sheet().map(|sheet| sheet.name()),
        Some("Second")
    );

    // Formula text is independent of sheet position.
    for (sheet_index, address, formula) in &before_formulas {
        let name = ["First", "Second"][*sheet_index];
        let current_index = workbook.sheet_index(name).expect("sheet still exists");
        let cell = workbook
            .cell(current_index, a1(address))
            .expect("formula cell");
        assert_eq!(
            cell.formula.as_deref(),
            Some(formula.as_str()),
            "{name}!{address}"
        );
    }

    let bytes = workbook.to_bytes().expect("serialize after insert/move");
    assert_eq!(fs::read(&path).expect("fixture readable"), original_bytes);
    let entries = xlsx_entries(&bytes);
    let workbook_xml = std::str::from_utf8(&entries["xl/workbook.xml"]).expect("utf8");
    assert!(workbook_xml.contains("activeTab=\"1\""));
    assert!(workbook_xml.contains("<sheet name=\"First\" sheetId=\"5\" r:id=\"rId1\"/>"));
    assert!(workbook_xml.contains("<sheet name=\"Second\" sheetId=\"9\" r:id=\"rId2\"/>"));
    assert!(workbook_xml.contains("<sheet name=\"Intro\" sheetId=\"10\" r:id=\"rId5\"/>"));
    assert!(!workbook_xml.contains("fullCalcOnLoad"));
    let second_xml = std::str::from_utf8(&entries["xl/worksheets/sheet2.xml"]).expect("utf8");
    assert!(second_xml.contains("<f>Second!A2</f>"));
    assert!(second_xml.contains("<f>First!B1*2</f>"));

    let reopened = Workbook::from_bytes(&bytes).expect("reopen after insert/move");
    assert_eq!(
        reopened.active_sheet().map(|sheet| sheet.name()),
        Some("Second")
    );
    assert_eq!(
        reopened
            .sheets()
            .iter()
            .map(|sheet| sheet.name())
            .collect::<Vec<_>>(),
        vec!["First", "Second", "Intro"]
    );
    assert_eq!(
        reopened
            .sheet(1)
            .and_then(|s| s.cell(a1("C2")))
            .and_then(|c| c.formula.as_deref()),
        Some("Second!A2")
    );
    // No formula caches were dropped by pure structural edits.
    assert_eq!(
        reopened
            .sheet(1)
            .and_then(|s| s.cell(a1("C2")))
            .and_then(|c| c.cached.clone()),
        Some(CellValue::Text("Café & <tag>".into()))
    );
    let reopened_first = reopened.sheet(0).expect("First");
    assert_eq!(value_at(&reopened, 0, "A1"), value_at(&workbook, 0, "A1"));
    let _ = reopened_first;
    assert_eq!(
        snapshot(&Workbook::from_bytes(&bytes).expect("snapshot reopen")),
        snapshot(&reopened)
    );
}

#[test]
fn set_active_sheet_moves_the_tab_marker_and_keeps_caches() {
    let path = fixture("handcrafted_shared_strings.xlsx");
    let mut workbook = Workbook::open(&path).expect("open fixture");
    workbook.set_active_sheet(0).expect("activate First");
    assert_eq!(
        workbook.active_sheet().map(|sheet| sheet.name()),
        Some("First")
    );
    let bytes = workbook.to_bytes().expect("serialize active change");
    let entries = xlsx_entries(&bytes);
    let workbook_xml = std::str::from_utf8(&entries["xl/workbook.xml"]).expect("utf8");
    assert!(workbook_xml.contains("activeTab=\"0\""));
    assert!(!workbook_xml.contains("fullCalcOnLoad"));
    for sheet in ["xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml"] {
        let xml = std::str::from_utf8(&entries[sheet]).expect("utf8");
        assert!(
            !xml.contains("tabSelected"),
            "{sheet} must not keep a stale tab selection"
        );
    }
    // Changing the active tab does not invalidate formula caches.
    let sheet2 = std::str::from_utf8(&entries["xl/worksheets/sheet2.xml"]).expect("utf8");
    assert!(sheet2.contains("<c r=\"A1\"><f>First!B1*2</f><v>85</v></c>"));
    let reopened = Workbook::from_bytes(&bytes).expect("reopen");
    assert_eq!(
        reopened.active_sheet().map(|sheet| sheet.name()),
        Some("First")
    );
    assert_eq!(
        reopened
            .sheet(1)
            .and_then(|s| s.cell(a1("C2")))
            .and_then(|c| c.cached.clone()),
        Some(CellValue::Text("Café & <tag>".into()))
    );

    // Setting the same sheet again is a no-op on markers and active state.
    workbook.set_active_sheet(0).expect("same active");
    assert_eq!(
        workbook.active_sheet().map(|sheet| sheet.name()),
        Some("First")
    );
}

#[test]
fn value_or_formula_edits_drop_formula_caches_and_request_full_recalculation() {
    let path = fixture("handcrafted_shared_strings.xlsx");
    let original_bytes = fs::read(&path).expect("fixture readable");
    let mut workbook = Workbook::open(&path).expect("open fixture");

    // Editing a literal value must invalidate every cached formula result.
    workbook
        .set_cell_value(0, a1("B1"), CellValue::Number(50.0))
        .expect("edit value");
    let bytes = workbook.to_bytes().expect("serialize edited value");
    assert_eq!(fs::read(&path).expect("fixture readable"), original_bytes);
    let entries = xlsx_entries(&bytes);
    let workbook_xml = std::str::from_utf8(&entries["xl/workbook.xml"]).expect("utf8");
    assert!(workbook_xml.contains("fullCalcOnLoad=\"1\""));
    let sheet1 = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("utf8");
    assert!(sheet1.contains("<c r=\"B2\"><f>B1*2</f></c>"));
    assert!(!sheet1.contains("<v>85</v>"));
    let sheet2 = std::str::from_utf8(&entries["xl/worksheets/sheet2.xml"]).expect("utf8");
    assert!(sheet2.contains("<f>Second!A2</f>"));
    assert!(!sheet2.contains("<v>85</v>"));
    assert!(!sheet2.contains("<v>14</v>"));
    assert!(!sheet2.contains("<v>#DIV/0!</v>"));
    let reopened = Workbook::from_bytes(&bytes).expect("reopen edited workbook");
    assert_eq!(value_at(&reopened, 0, "B1"), CellValue::Number(50.0));
    assert_eq!(
        reopened
            .sheet(0)
            .and_then(|s| s.cell(a1("B2")))
            .and_then(|c| c.cached.clone()),
        None
    );
    assert_eq!(
        reopened
            .sheet(1)
            .and_then(|s| s.cell(a1("C2")))
            .and_then(|c| c.formula.as_deref()),
        Some("Second!A2")
    );

    // A format-only edit does not invalidate caches.
    let mut format_only = Workbook::open(&path).expect("open fixture");
    format_only
        .set_number_format(0, a1("B1"), "0.000")
        .expect("number format");
    let bytes = format_only.to_bytes().expect("serialize format-only edit");
    let entries = xlsx_entries(&bytes);
    let workbook_xml = std::str::from_utf8(&entries["xl/workbook.xml"]).expect("utf8");
    assert!(!workbook_xml.contains("fullCalcOnLoad"));
    let sheet1 = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("utf8");
    assert!(sheet1.contains("<c r=\"B2\"><f>B1*2</f><v>85</v></c>"));
    let reopened = Workbook::from_bytes(&bytes).expect("reopen format-only");
    assert_eq!(
        reopened
            .sheet(0)
            .and_then(|s| s.cell(a1("B2")))
            .and_then(|c| c.cached.clone()),
        Some(CellValue::Number(85.0))
    );

    // Replacing a literal by a formula (or the reverse) updates type and drops caches.
    let mut formula_edit = Workbook::open(&path).expect("open fixture");
    formula_edit
        .set_formula(0, a1("A1"), "=B1*2")
        .expect("set formula over literal");
    assert!(formula_edit
        .cell(0, a1("A1"))
        .is_some_and(|cell| cell.value == CellValue::Empty));
    formula_edit
        .set_cell_value(0, a1("A1"), CellValue::Text("back".into()))
        .expect("literal over formula");
    let cell = formula_edit.cell(0, a1("A1")).expect("A1");
    assert_eq!(cell.formula, None);
    assert_eq!(cell.cached, None);
    assert_eq!(cell.value, CellValue::Text("back".into()));
}

#[test]
fn auto_copy_names_are_unique_bounded_and_explicit_names_are_validated() {
    let mut workbook = Workbook::with_sheet_name("Summary").expect("wb");
    let first = workbook.copy_sheet(0, None).expect("copy 1");
    assert_eq!(
        workbook.sheet(first).map(|sheet| sheet.name()),
        Some("Summary (2)")
    );
    let second = workbook.copy_sheet(0, None).expect("copy 2");
    assert_eq!(
        workbook.sheet(second).map(|sheet| sheet.name()),
        Some("Summary (3)")
    );
    let explicit = workbook
        .copy_sheet(0, Some("Named Copy"))
        .expect("explicit copy");
    assert_eq!(
        workbook.sheet(explicit).map(|sheet| sheet.name()),
        Some("Named Copy")
    );
    // Copies always insert directly after their source, so the later copies sit
    // between Summary and the earlier copies.
    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| sheet.name())
            .collect::<Vec<_>>(),
        vec!["Summary", "Named Copy", "Summary (3)", "Summary (2)"]
    );

    // Names are truncated to Excel's 31-character limit and stay unique.
    let long = "L".repeat(31);
    let mut long_book = Workbook::with_sheet_name(&long).expect("long name");
    let copy_one = long_book.copy_sheet(0, None).expect("copy long 1");
    let name_one = long_book.sheet(copy_one).expect("copy").name().to_owned();
    let copy_two = long_book.copy_sheet(0, None).expect("copy long 2");
    let name_two = long_book.sheet(copy_two).expect("copy").name().to_owned();
    assert_eq!(name_one.chars().count(), 31);
    assert_eq!(name_two.chars().count(), 31);
    assert_ne!(name_one, name_two);
    assert!(name_one.ends_with(" (2)"));
    assert!(name_two.ends_with(" (3)"));

    // Rejected operations leave the workbook unchanged.
    let before: Vec<String> = workbook
        .sheets()
        .iter()
        .map(|sheet| sheet.name().to_owned())
        .collect();
    assert!(
        workbook.copy_sheet(0, Some("summary")).is_err(),
        "case-insensitive duplicate"
    );
    assert!(
        workbook.copy_sheet(0, Some("bad/name")).is_err(),
        "forbidden sheet-name character"
    );
    assert!(workbook.copy_sheet(0, Some("")).is_err(), "empty name");
    assert!(workbook.copy_sheet(99, None).is_err(), "missing source");
    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| sheet.name().to_owned())
            .collect::<Vec<_>>(),
        before
    );
    assert!(workbook.insert_sheet(0, "summary").is_err());
    assert!(workbook.insert_sheet(99, "x").is_err());
    assert!(workbook.insert_sheet(0, "bad:name").is_err());
    assert!(workbook.move_sheet(0, 99).is_err());
    assert!(workbook.move_sheet(99, 0).is_err());
    assert!(workbook.set_active_sheet(99).is_err());
    assert_eq!(
        workbook
            .sheets()
            .iter()
            .map(|sheet| sheet.name().to_owned())
            .collect::<Vec<_>>(),
        before
    );
}

#[test]
fn formulas_with_unsupported_or_unknown_sheet_references_are_rejected_without_mutation() {
    let mut workbook = Workbook::with_sheet_name("A").expect("wb");
    workbook.add_sheet("B").expect("B");
    let cell = a1("C1");
    let rejected = [
        "=SUM(A:B!A1)",
        "='A:B'!A1",
        "=[Book.xlsx]A!A1",
        "='[Book.xlsx]A'!A1",
        "=Table1[Amount]!A1",
        "=Missing!A1",
        "=SUM(\"unterminated)",
    ];
    for formula in rejected {
        let error = workbook
            .set_formula(0, cell, formula)
            .expect_err("formula must be rejected");
        assert!(
            error.is_unsupported()
                || error.is_invalid()
                || matches!(error, setjoin_spreadsheet::Error::Invalid(_)),
            "{formula}: unexpected error {error:?}"
        );
        assert!(
            workbook.cell(0, cell).is_none(),
            "{formula} must not create a cell"
        );
    }
    // Supported shapes: quoted apostrophes, error literals, sheet names appearing
    // only in string literals and range endpoints that name different sheets.
    for (address, formula) in [
        ("C1", "=SUM('A'!A1:'B'!B2)"),
        ("C2", "=IFERROR(A!A1/B!A1,#DIV/0!)"),
        ("C3", "=IF(A!A1>0,\"A!B\",\"no!\")"),
        ("C4", "=A!A1+B!B2"),
    ] {
        workbook
            .set_formula(0, a1(address), formula)
            .expect("supported formula");
    }
    // A sheet name containing `!` is only a qualifier when quoted.
    workbook.insert_sheet(0, "A!B").expect("quoted name sheet");
    workbook
        .set_formula(0, a1("C5"), "='A!B'!A1")
        .expect("quoted bang sheet");
    let bytes = workbook.to_bytes().expect("serialize");
    let reopened = Workbook::from_bytes(&bytes).expect("reopen");
    assert_eq!(
        reopened
            .sheet(0)
            .and_then(|sheet| sheet.cell(a1("C5")))
            .and_then(|cell| cell.formula.as_deref()),
        Some("'A!B'!A1")
    );
}

#[test]
fn escape_heavy_text_keeps_exact_characters_after_save_and_reopen() {
    let mut workbook = Workbook::with_sheet_name("Text").expect("wb");
    let samples = [
        "ampersand & <angle> \"quote\" 'apostrophe'",
        "leading and trailing spaces  ",
        "  ",
        "tab\tinside",
        "line\nbreak",
        "crlf\r\nline",
        "unicode: 中文 日本語 한국어 Ελληνικά 😀",
    ];
    for (index, sample) in samples.iter().enumerate() {
        workbook
            .set_cell_value(
                0,
                a1(&format!("A{}", index + 1)),
                CellValue::Text((*sample).to_owned()),
            )
            .expect("text");
    }
    let bytes = workbook.to_bytes().expect("serialize");
    let reopened = Workbook::from_bytes(&bytes).expect("reopen");
    for (index, sample) in samples.iter().enumerate() {
        assert_eq!(
            value_at(&reopened, 0, &format!("A{}", index + 1)),
            CellValue::Text((*sample).to_owned()),
            "sample {index}"
        );
    }
}

#[test]
fn clearing_last_cell_keeps_attributed_row_and_writes_closed_xml() {
    let path = fixture("handcrafted_shared_strings.xlsx");
    let mut workbook = Workbook::open(&path).expect("open fixture");
    for address in ["A1", "B1", "C1", "D1", "E1"] {
        workbook
            .clear_cell(0, a1(address))
            .expect("clear attributed row cell");
    }
    assert_eq!(workbook.sheet(0).map(|sheet| sheet.cell_count()), Some(6));

    let bytes = workbook
        .to_bytes()
        .expect("serialize cleared attributed row");
    let entries = xlsx_entries(&bytes);
    let sheet1 = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("utf8");
    assert!(sheet1.contains("<row ht=\"20\" customHeight=\"1\" x14ac:dyDescent=\"0.25\" r=\"1\"/>"));
    assert!(!sheet1.contains("<row ht=\"20\" customHeight=\"1\" x14ac:dyDescent=\"0.25\" r=\"1\">"));
    let reopened = Workbook::from_bytes(&bytes).expect("reopen closed attributed row");
    assert_eq!(reopened.sheet(0).map(|sheet| sheet.cell_count()), Some(6));
    assert_eq!(reopened.cell(0, a1("A1")), None);
    assert_eq!(
        value_at(&reopened, 0, "A2"),
        CellValue::Text("  padded text  ".into())
    );
    let resaved = reopened.to_bytes().expect("resave reopened workbook");
    let resaved_entries = xlsx_entries(&resaved);
    let resaved_sheet = std::str::from_utf8(&resaved_entries["xl/worksheets/sheet1.xml"])
        .expect("utf8 resaved sheet");
    assert!(resaved_sheet
        .contains("<row ht=\"20\" customHeight=\"1\" x14ac:dyDescent=\"0.25\" r=\"1\"/>"));

    // A self-closing row without attributes is still dropped by clear_cell.
    let original = fs::read(&path).expect("fixture readable");
    let with_empty_row = replace_part_text(&original, "xl/worksheets/sheet1.xml", |xml| {
        xml.replace("</sheetData>", "<row r=\"4\"/></sheetData>")
    });
    let mut plain = Workbook::from_bytes(&with_empty_row).expect("open empty-row fixture");
    plain
        .clear_cell(0, a1("A4"))
        .expect("clear cell in empty row");
    let plain_bytes = plain.to_bytes().expect("serialize without empty row");
    let plain_entries = xlsx_entries(&plain_bytes);
    let plain_sheet =
        std::str::from_utf8(&plain_entries["xl/worksheets/sheet1.xml"]).expect("utf8 plain sheet");
    assert!(!plain_sheet.contains("<row r=\"4\""));
}

#[test]
fn copying_a_sheet_refuses_overlong_rewritten_formulas() {
    let mut workbook = Workbook::with_sheet_name("A").expect("workbook");
    let source_formula = vec!["A!A1"; 300].join("+");
    assert!(source_formula.len() <= 8_192);
    workbook
        .set_formula(0, a1("B1"), &source_formula)
        .expect("source formula");
    let before = workbook.to_bytes().expect("snapshot before copy");
    let new_name = "B".repeat(31);
    let error = workbook
        .copy_sheet(0, Some(&new_name))
        .expect_err("copy must refuse an overlong rewritten formula");
    assert!(
        matches!(error, setjoin_spreadsheet::Error::Conflict(_)),
        "expected Conflict, got {error:?}"
    );
    assert_eq!(workbook.sheets().len(), 1);
    assert_eq!(workbook.to_bytes().expect("snapshot after copy"), before);
    assert_eq!(
        workbook
            .cell(0, a1("B1"))
            .and_then(|cell| cell.formula.as_deref()),
        Some(source_formula.as_str())
    );
}
