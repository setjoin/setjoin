//! B09 (#1026) integration tests: CSV/XLSX data tables, mapping, validation
//! and isolated per-recipient previews. All XLSX fixtures are synthetic in-test
//! packages; no network, SMTP or real documents are involved.

use std::io::{Cursor, Write};

use setjoin_office_docx::mail_merge::{
    parse_csv, parse_xlsx, CellValue, CsvOptions, DataSourceFormat, DataVersion, DateSystem,
    FieldMapping, FormulaPolicy, FormulaStatus, MailMergeError, MergeMapping, PreviewOutcome,
    RowDiagnostic, SourceEncoding, TableLimits, XlsxOptions,
};
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

const SPREADSHEET_NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const RELS_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const OFFICE_REL_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default();
        for (name, bytes) in entries {
            writer.start_file(*name, options).expect("start entry");
            writer.write_all(bytes).expect("write entry");
        }
        writer.finish().expect("finish zip");
    }
    cursor.into_inner()
}

fn inline_cell(reference: &str, text: &str) -> String {
    format!("<c r=\"{reference}\" t=\"inlineStr\"><is><t>{text}</t></is></c>")
}

fn row_xml(index: usize, cells: &[String]) -> String {
    format!("<row r=\"{index}\">{}</row>", cells.join(""))
}

fn worksheet_xml(rows: &[String]) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><worksheet xmlns=\"{SPREADSHEET_NS}\"><sheetData>{}</sheetData></worksheet>",
        rows.join("")
    )
}

fn shared_strings_xml(items: &[&str]) -> String {
    let items_xml: String = items
        .iter()
        .map(|item| format!("<si><t>{item}</t></si>"))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><sst xmlns=\"{SPREADSHEET_NS}\" count=\"{}\" uniqueCount=\"{}\">{items_xml}</sst>",
        items.len(),
        items.len()
    )
}

fn styles_xml(num_fmt_ids: &[u32]) -> String {
    let xfs: String = num_fmt_ids
        .iter()
        .map(|id| format!("<xf numFmtId=\"{id}\"/>"))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><styleSheet xmlns=\"{SPREADSHEET_NS}\"><cellXfs count=\"{}\">{xfs}</cellXfs></styleSheet>",
        num_fmt_ids.len()
    )
}

fn make_xlsx(
    date1904: bool,
    full_calc_on_load: bool,
    sheets: &[(String, String)],
    shared_strings: Option<&str>,
    styles: Option<&str>,
) -> Vec<u8> {
    let mut sheet_nodes = String::new();
    let mut rel_nodes = String::new();
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for (index, (name, sheet_xml)) in sheets.iter().enumerate() {
        let number = index + 1;
        let rel_id = format!("rId{number}");
        sheet_nodes.push_str(&format!(
            "<sheet name=\"{name}\" sheetId=\"{number}\" r:id=\"{rel_id}\"/>"
        ));
        rel_nodes.push_str(&format!(
            "<Relationship Id=\"{rel_id}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet{number}.xml\"/>"
        ));
        entries.push((
            format!("xl/worksheets/sheet{number}.xml"),
            sheet_xml.as_bytes().to_vec(),
        ));
    }
    let mut next_rel = sheets.len() + 1;
    if let Some(shared) = shared_strings {
        rel_nodes.push_str(&format!(
            "<Relationship Id=\"rId{next_rel}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings\" Target=\"sharedStrings.xml\"/>"
        ));
        next_rel += 1;
        entries.push((
            "xl/sharedStrings.xml".to_string(),
            shared.as_bytes().to_vec(),
        ));
    }
    if let Some(styles) = styles {
        rel_nodes.push_str(&format!(
            "<Relationship Id=\"rId{next_rel}\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"/>"
        ));
        entries.push(("xl/styles.xml".to_string(), styles.as_bytes().to_vec()));
    }
    let mut workbook = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><workbook xmlns=\"{SPREADSHEET_NS}\" xmlns:r=\"{OFFICE_REL_NS}\">"
    );
    if date1904 {
        workbook.push_str("<workbookPr date1904=\"1\"/>");
    }
    workbook.push_str("<sheets>");
    workbook.push_str(&sheet_nodes);
    workbook.push_str("</sheets>");
    if full_calc_on_load {
        workbook.push_str("<calcPr fullCalcOnLoad=\"1\"/>");
    }
    workbook.push_str("</workbook>");
    let rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"{RELS_NS}\">{rel_nodes}</Relationships>"
    );
    entries.push(("xl/workbook.xml".to_string(), workbook.into_bytes()));
    entries.push(("xl/_rels/workbook.xml.rels".to_string(), rels.into_bytes()));
    entries.push((
        "[Content_Types].xml".to_string(),
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>".to_vec(),
    ));
    let references: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    build_zip(&references)
}

fn custom_xlsx(workbook_calc_pr: &str, worksheet_calc_pr: &str, rows: &[String]) -> Vec<u8> {
    let sheet_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><worksheet xmlns=\"{SPREADSHEET_NS}\">{worksheet_calc_pr}<sheetData>{}</sheetData></worksheet>",
        rows.join("")
    );
    let workbook = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><workbook xmlns=\"{SPREADSHEET_NS}\" xmlns:r=\"{OFFICE_REL_NS}\"><sheets><sheet name=\"Recipients\" sheetId=\"1\" r:id=\"rId1\"/></sheets>{workbook_calc_pr}</workbook>"
    );
    let rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"{RELS_NS}\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>"
    );
    build_zip(&[
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        (
            "[Content_Types].xml",
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>",
        ),
    ])
}

fn csv_bytes(text: &str) -> Vec<u8> {
    text.as_bytes().to_vec()
}

#[test]
fn csv_utf8_bom_preserves_unicode_leading_zeros_dates_and_quoted_content() {
    let mut input = vec![0xef, 0xbb, 0xbf];
    input.extend_from_slice(b"email,name,code,date,note\r\n");
    input.extend_from_slice(
        "alice@example.com,\"张三\",\"00123\",2026-12-23,\"Doe, Jane\"\r\n".as_bytes(),
    );
    input.extend_from_slice(
        b"bob@example.com,\"Bob \"\"B\"\"\",010-1234,2026-12-24,\"line1\nline2\"\r\n",
    );
    let table = parse_csv(&input, &CsvOptions::with_encoding(SourceEncoding::Utf8Bom))
        .expect("valid UTF-8 BOM CSV parses");
    assert_eq!(table.format, DataSourceFormat::Csv);
    assert_eq!(table.encoding, SourceEncoding::Utf8Bom);
    assert_eq!(table.sheet, None);
    assert_eq!(table.version, DataVersion::from_bytes(&input));
    assert_eq!(table.format.label(), "csv");
    assert_eq!(table.headers, ["email", "name", "code", "date", "note"]);
    assert_eq!(table.header_index("code"), Some(2));
    assert_eq!(table.rows.len(), 2);
    assert_eq!(table.rows[0].row_index, 2);
    assert_eq!(table.rows[1].row_index, 3);
    assert_eq!(
        table.rows[0].cells[0].value,
        CellValue::Text("alice@example.com".to_string())
    );
    assert_eq!(table.rows[0].cells[0].formula, FormulaStatus::Literal);
    assert_eq!(
        table.rows[0].cells[1].display_text().as_deref(),
        Some("张三")
    );
    assert_eq!(
        table.rows[0].cells[2].display_text().as_deref(),
        Some("00123")
    );
    assert_eq!(
        table.rows[0].cells[3].display_text().as_deref(),
        Some("2026-12-23")
    );
    assert_eq!(
        table.rows[0].cells[4].display_text().as_deref(),
        Some("Doe, Jane")
    );
    assert_eq!(
        table.rows[1].cells[1].display_text().as_deref(),
        Some("Bob \"B\"")
    );
    assert_eq!(
        table.rows[1].cells[2].display_text().as_deref(),
        Some("010-1234")
    );
    assert_eq!(
        table.rows[1].cells[3].display_text().as_deref(),
        Some("2026-12-24")
    );
    assert_eq!(
        table.rows[1].cells[4].display_text().as_deref(),
        Some("line1\nline2")
    );
}

#[test]
fn csv_encoding_validation_is_explicit_and_never_lossy() {
    let invalid_utf8 = b"email,name\n\xff\xfe@example.com,Bob\n";
    let error = parse_csv(invalid_utf8, &CsvOptions::default()).expect_err("invalid UTF-8 fails");
    assert!(matches!(
        error,
        MailMergeError::InvalidEncoding {
            encoding: SourceEncoding::Utf8,
            ..
        }
    ));
    assert!(error.to_string().contains("byte"));

    let mut with_bom = vec![0xef, 0xbb, 0xbf];
    with_bom.extend_from_slice(b"email,name\na@example.com,Bob\n");
    let error = parse_csv(&with_bom, &CsvOptions::default()).expect_err("BOM needs Utf8Bom");
    assert!(matches!(
        error,
        MailMergeError::InvalidEncoding {
            encoding: SourceEncoding::Utf8,
            ..
        }
    ));

    let error = parse_csv(
        b"email,name\na@example.com,Bob\n",
        &CsvOptions::with_encoding(SourceEncoding::Utf8Bom),
    )
    .expect_err("Utf8Bom requires a BOM");
    assert!(matches!(
        error,
        MailMergeError::InvalidEncoding {
            encoding: SourceEncoding::Utf8Bom,
            ..
        }
    ));

    let mut bad_after_bom = vec![0xef, 0xbb, 0xbf];
    bad_after_bom.extend_from_slice(b"email,name\n\xc3\x28,Bob\n");
    let error = parse_csv(
        &bad_after_bom,
        &CsvOptions::with_encoding(SourceEncoding::Utf8Bom),
    )
    .expect_err("invalid UTF-8 after BOM fails");
    assert!(matches!(
        error,
        MailMergeError::InvalidEncoding {
            encoding: SourceEncoding::Utf8Bom,
            ..
        }
    ));

    assert_eq!(
        SourceEncoding::parse_label("utf-8"),
        Ok(SourceEncoding::Utf8)
    );
    assert_eq!(
        SourceEncoding::parse_label("utf-8-bom"),
        Ok(SourceEncoding::Utf8Bom)
    );
    assert_eq!(
        SourceEncoding::parse_label("utf-8-sig"),
        Ok(SourceEncoding::Utf8Bom)
    );
    for unsupported in ["gb18030", "latin1", "utf-16le", "windows-1252"] {
        let error = SourceEncoding::parse_label(unsupported).expect_err("unsupported label fails");
        assert!(matches!(error, MailMergeError::UnsupportedEncoding(_)));
        assert_eq!(error.code(), "unsupported_encoding");
    }
}

#[test]
fn csv_rfc4180_strict_errors_and_configurable_delimiters() {
    let options = CsvOptions {
        delimiter: b';',
        ..CsvOptions::default()
    };
    let table = parse_csv(
        csv_bytes("email;name\nalice@example.com;\"A;B\"\n").as_slice(),
        &options,
    )
    .expect("semicolon-delimited CSV");
    assert_eq!(table.headers, ["email", "name"]);
    assert_eq!(
        table.rows[0].cells[1].display_text().as_deref(),
        Some("A;B")
    );

    let tab_options = CsvOptions {
        delimiter: b'\t',
        ..CsvOptions::default()
    };
    let table = parse_csv(
        csv_bytes("email\tname\nalice@example.com\tAlice\n").as_slice(),
        &tab_options,
    )
    .expect("tab-delimited CSV");
    assert_eq!(
        table.rows[0].cells[1].display_text().as_deref(),
        Some("Alice")
    );

    let trailing = parse_csv(
        csv_bytes("email,name\nalice@example.com,\n").as_slice(),
        &CsvOptions::default(),
    )
    .expect("trailing delimiter is an empty final field");
    assert_eq!(trailing.rows[0].cells.len(), 2);
    assert_eq!(trailing.rows[0].cells[1].display_text(), None);
    assert_eq!(trailing.rows[0].cells[1].value, CellValue::Empty);

    let unclosed = parse_csv(
        csv_bytes("email,name\n\"alice@example.com,Alice\n").as_slice(),
        &CsvOptions::default(),
    )
    .expect_err("unclosed quote fails");
    assert!(matches!(
        unclosed,
        MailMergeError::MalformedCsv {
            row: 2,
            column: 1,
            ..
        }
    ));

    let quote_in_unquoted = parse_csv(
        csv_bytes("email,name\nalice@example.com,Al\"ice\n").as_slice(),
        &CsvOptions::default(),
    )
    .expect_err("quote in unquoted field fails");
    assert!(matches!(
        quote_in_unquoted,
        MailMergeError::MalformedCsv { row: 2, .. }
    ));

    let after_close = parse_csv(
        csv_bytes("email,name\n\"alice@example.com\"x,Alice\n").as_slice(),
        &CsvOptions::default(),
    )
    .expect_err("text after closing quote fails");
    assert!(matches!(
        after_close,
        MailMergeError::MalformedCsv {
            row: 2,
            column: 1,
            ..
        }
    ));

    for delimiter in [b'"', b'\r', b'\n', 0, 0x80] {
        let bad = CsvOptions {
            delimiter,
            ..CsvOptions::default()
        };
        let error = parse_csv(b"email\n", &bad).expect_err("invalid delimiter fails");
        assert!(matches!(error, MailMergeError::InvalidDelimiter(_)));
    }
}

#[test]
fn csv_headers_reject_empty_and_duplicate_names_and_ragged_rows_are_preserved() {
    let error = parse_csv(b"", &CsvOptions::default()).expect_err("empty source fails");
    assert_eq!(error, MailMergeError::EmptyHeaders);

    let error = parse_csv(
        csv_bytes("email,\nalice@example.com,x\n").as_slice(),
        &CsvOptions::default(),
    )
    .expect_err("empty header fails");
    assert_eq!(error, MailMergeError::EmptyHeader { column: 2 });

    let error = parse_csv(
        csv_bytes("email,Email\nalice@example.com,x\n").as_slice(),
        &CsvOptions::default(),
    )
    .expect_err("duplicate case-insensitive header fails");
    assert_eq!(
        error,
        MailMergeError::DuplicateHeader {
            name: "Email".to_string()
        }
    );

    let table = parse_csv(
        csv_bytes(
            "email,name,code,date\nalice@example.com,Alice\nbob@example.com,Bob,00123,2026-12-23,extra\n",
        )
        .as_slice(),
        &CsvOptions::default(),
    )
    .expect("ragged rows are parsed and preserved for per-row diagnostics");
    assert_eq!(table.headers.len(), 4);
    assert_eq!(table.rows[0].cells.len(), 2);
    assert_eq!(table.rows[1].cells.len(), 5);
    assert_eq!(
        table.rows[1].cells[2].display_text().as_deref(),
        Some("00123")
    );
}

#[test]
fn csv_limits_reject_oversized_input_rows_columns_and_cells() {
    let input = b"email,name\nalice@example.com,Alice\n";

    let options = CsvOptions {
        limits: TableLimits {
            max_input_bytes: 8,
            ..TableLimits::default()
        },
        ..CsvOptions::default()
    };
    let error = parse_csv(input, &options).expect_err("input too large");
    assert!(matches!(
        error,
        MailMergeError::InputTooLarge { limit: 8, .. }
    ));

    let options = CsvOptions {
        limits: TableLimits {
            max_rows: 1,
            ..TableLimits::default()
        },
        ..CsvOptions::default()
    };
    let error = parse_csv(
        csv_bytes("email,name\na@example.com,A\nb@example.com,B\n").as_slice(),
        &options,
    )
    .expect_err("too many data rows");
    assert_eq!(error, MailMergeError::TooManyRows { rows: 2, limit: 1 });

    let options = CsvOptions {
        limits: TableLimits {
            max_columns: 2,
            ..TableLimits::default()
        },
        ..CsvOptions::default()
    };
    let error = parse_csv(
        csv_bytes("email,name,extra\na@example.com,A,x\n").as_slice(),
        &options,
    )
    .expect_err("too many columns");
    assert_eq!(
        error,
        MailMergeError::TooManyColumns {
            columns: 3,
            limit: 2
        }
    );

    let options = CsvOptions {
        limits: TableLimits {
            max_cell_bytes: 5,
            ..TableLimits::default()
        },
        ..CsvOptions::default()
    };
    let error = parse_csv(
        csv_bytes("email,name\nalice@example.com,A\n").as_slice(),
        &options,
    )
    .expect_err("cell too large");
    assert_eq!(
        error,
        MailMergeError::CellTooLarge {
            row: 2,
            column: 1,
            bytes: 17,
            limit: 5
        }
    );
}

#[test]
fn xlsx_selects_explicit_worksheet_and_reports_missing_or_ambiguous_names() {
    let recipients_rows = [
        row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "name")]),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                inline_cell("B2", "Alice"),
            ],
        ),
    ];
    let other_rows = [
        row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "name")]),
        row_xml(
            2,
            &[
                inline_cell("A2", "bob@example.com"),
                inline_cell("B2", "Bob"),
            ],
        ),
    ];
    let sheets = [
        ("Recipients".to_string(), worksheet_xml(&recipients_rows)),
        ("Other".to_string(), worksheet_xml(&other_rows)),
    ];
    let bytes = make_xlsx(false, false, &sheets, None, None);

    let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients")).expect("select Recipients");
    assert_eq!(table.format, DataSourceFormat::Xlsx);
    assert_eq!(table.encoding, SourceEncoding::Utf8);
    assert_eq!(table.sheet.as_deref(), Some("Recipients"));
    assert_eq!(table.version, DataVersion::from_bytes(&bytes));
    assert_eq!(table.headers, ["email", "name"]);
    assert_eq!(
        table.rows[0].cells[0].display_text().as_deref(),
        Some("alice@example.com")
    );

    let case_insensitive =
        parse_xlsx(&bytes, &XlsxOptions::new("recipients")).expect("case-insensitive selection");
    assert_eq!(case_insensitive.sheet.as_deref(), Some("Recipients"));
    assert_eq!(
        case_insensitive.rows[0].cells[1].display_text().as_deref(),
        Some("Alice")
    );

    let other = parse_xlsx(&bytes, &XlsxOptions::new("Other")).expect("select Other");
    assert_eq!(
        other.rows[0].cells[1].display_text().as_deref(),
        Some("Bob")
    );

    let missing = parse_xlsx(&bytes, &XlsxOptions::new("Ghost")).expect_err("missing sheet fails");
    assert_eq!(
        missing,
        MailMergeError::MissingSheet {
            requested: "Ghost".to_string(),
            available: vec!["Recipients".to_string(), "Other".to_string()],
        }
    );

    let empty = parse_xlsx(&bytes, &XlsxOptions::new("  ")).expect_err("empty sheet fails");
    assert!(matches!(empty, MailMergeError::InvalidSheetName(_)));

    let duplicate_sheets = [
        ("Data".to_string(), worksheet_xml(&recipients_rows)),
        ("data".to_string(), worksheet_xml(&other_rows)),
    ];
    let ambiguous_bytes = make_xlsx(false, false, &duplicate_sheets, None, None);
    let ambiguous =
        parse_xlsx(&ambiguous_bytes, &XlsxOptions::new("Data")).expect_err("ambiguous sheet");
    assert_eq!(
        ambiguous,
        MailMergeError::AmbiguousSheet("Data".to_string())
    );
}

#[test]
fn xlsx_preserves_shared_inline_rich_text_leading_zeros_and_text_format() {
    let shared = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" count=\"3\" uniqueCount=\"3\">\
<si><t>00123</t></si>\
<si><t>张三</t></si>\
<si><r><t>王</t></r><r><t>五</t></r></si>\
</sst>";
    let styles = styles_xml(&[0, 49]);
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "code"),
                inline_cell("C1", "phone"),
                inline_cell("D1", "postal"),
                inline_cell("E1", "name"),
                inline_cell("F1", "amount"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" t=\"s\"><v>0</v></c>".to_string(),
                inline_cell("C2", "010-1234"),
                "<c r=\"D2\" s=\"1\"><v>00123</v></c>".to_string(),
                "<c r=\"E2\" t=\"s\"><v>1</v></c>".to_string(),
                "<c r=\"F2\"><v>42</v></c>".to_string(),
            ],
        ),
        row_xml(
            3,
            &[
                inline_cell("A3", "bob@example.com"),
                inline_cell("B3", "002"),
                inline_cell("C3", "021-5555"),
                inline_cell("D3", "00001"),
                "<c r=\"E3\" t=\"s\"><v>2</v></c>".to_string(),
                "<c r=\"F3\"><v>100.5</v></c>".to_string(),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, Some(shared), Some(&styles));
    let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients")).expect("parse shared strings");
    assert_eq!(
        table.rows[0].cells[1].value,
        CellValue::Text("00123".to_string())
    );
    assert_eq!(
        table.rows[0].cells[1].display_text().as_deref(),
        Some("00123")
    );
    assert_eq!(
        table.rows[0].cells[2].display_text().as_deref(),
        Some("010-1234")
    );
    assert_eq!(
        table.rows[0].cells[3].value,
        CellValue::Text("00123".to_string())
    );
    assert_eq!(
        table.rows[0].cells[4].display_text().as_deref(),
        Some("张三")
    );
    assert_eq!(
        table.rows[0].cells[5].value,
        CellValue::Number {
            raw: "42".to_string()
        }
    );
    assert_eq!(
        table.rows[1].cells[1].display_text().as_deref(),
        Some("002")
    );
    assert_eq!(
        table.rows[1].cells[3].display_text().as_deref(),
        Some("00001")
    );
    assert_eq!(
        table.rows[1].cells[4].display_text().as_deref(),
        Some("王五")
    );
    assert_eq!(table.rows[1].cells[4].formula, FormulaStatus::Literal);
}

#[test]
fn xlsx_1900_and_1904_date_serials_keep_serial_and_iso() {
    let styles = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
<numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"yyyy-mm-dd\"/></numFmts>\
<cellXfs count=\"3\"><xf numFmtId=\"0\"/><xf numFmtId=\"14\"/><xf numFmtId=\"164\"/></cellXfs>\
</styleSheet>";

    let rows_1900 = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "date"),
                inline_cell("C1", "when"),
                inline_cell("D1", "custom"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" s=\"1\"><v>46379</v></c>".to_string(),
                "<c r=\"C2\" s=\"1\"><v>46379.520833333336</v></c>".to_string(),
                "<c r=\"D2\" s=\"2\"><v>46379</v></c>".to_string(),
            ],
        ),
    ];
    let sheets_1900 = [("Recipients".to_string(), worksheet_xml(&rows_1900))];
    let bytes_1900 = make_xlsx(false, false, &sheets_1900, None, Some(styles));
    let table_1900 =
        parse_xlsx(&bytes_1900, &XlsxOptions::new("Recipients")).expect("parse 1900 dates");
    assert_eq!(
        table_1900.rows[0].cells[1].value,
        CellValue::Date {
            serial: Some("46379".to_string()),
            iso: "2026-12-23".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table_1900.rows[0].cells[2].value,
        CellValue::Date {
            serial: Some("46379.520833333336".to_string()),
            iso: "2026-12-23T12:30:00".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table_1900.rows[0].cells[3].value,
        CellValue::Date {
            serial: Some("46379".to_string()),
            iso: "2026-12-23".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table_1900.rows[0].cells[1].display_text().as_deref(),
        Some("2026-12-23")
    );

    let rows_1904 = [
        row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "date")]),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" s=\"1\"><v>44917</v></c>".to_string(),
            ],
        ),
    ];
    let sheets_1904 = [("Recipients".to_string(), worksheet_xml(&rows_1904))];
    let bytes_1904 = make_xlsx(true, false, &sheets_1904, None, Some(styles));
    let table_1904 =
        parse_xlsx(&bytes_1904, &XlsxOptions::new("Recipients")).expect("parse 1904 dates");
    assert_eq!(
        table_1904.rows[0].cells[1].value,
        CellValue::Date {
            serial: Some("44917".to_string()),
            iso: "2026-12-23".to_string(),
            system: Some(DateSystem::Excel1904),
        }
    );

    let invalid_rows = [
        row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "date")]),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" s=\"1\"><v>60</v></c>".to_string(),
            ],
        ),
    ];
    let invalid_sheets = [("Recipients".to_string(), worksheet_xml(&invalid_rows))];
    let invalid_bytes = make_xlsx(false, false, &invalid_sheets, None, Some(styles));
    let error = parse_xlsx(&invalid_bytes, &XlsxOptions::new("Recipients"))
        .expect_err("fictitious 1900-02-29 serial fails closed");
    assert!(matches!(error, MailMergeError::InvalidDateSerial { .. }));
}

#[test]
fn xlsx_formula_status_distinguishes_confirmed_unconfirmed_and_error_results() {
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "amount"),
                inline_cell("C1", "missing"),
                inline_cell("D1", "note"),
                inline_cell("E1", "broken"),
                inline_cell("F1", "flag"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\"><f>1+1</f><v>2</v></c>".to_string(),
                "<c r=\"C2\"><f>\"hi\"&amp;\"!\"</f></c>".to_string(),
                "<c r=\"D2\" t=\"str\"><f>\"x\"</f><v>x</v></c>".to_string(),
                "<c r=\"E2\" t=\"e\"><f>1/0</f><v>#DIV/0!</v></c>".to_string(),
                "<c r=\"F2\" t=\"b\"><f>1=1</f><v>1</v></c>".to_string(),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, None);

    let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients")).expect("parse formulas");
    assert_eq!(
        table.rows[0].cells[1].formula,
        FormulaStatus::ConfirmedValue {
            formula: "1+1".to_string(),
            value: "2".to_string(),
        }
    );
    assert_eq!(
        table.rows[0].cells[1].value,
        CellValue::Number {
            raw: "2".to_string()
        }
    );
    assert!(matches!(
        &table.rows[0].cells[2].formula,
        FormulaStatus::UnconfirmedFormula { formula, reason }
            if formula == "\"hi\"&\"!\"" && reason.contains("no cached value")
    ));
    assert_eq!(table.rows[0].cells[2].value, CellValue::Empty);
    assert!(matches!(
        &table.rows[0].cells[3].formula,
        FormulaStatus::UnconfirmedFormula { formula, reason }
            if formula == "\"x\"" && reason.contains("string")
    ));
    assert_eq!(table.rows[0].cells[3].value, CellValue::Empty);
    assert_eq!(
        table.rows[0].cells[4].formula,
        FormulaStatus::FormulaError {
            formula: "1/0".to_string(),
            code: "#DIV/0!".to_string(),
        }
    );
    assert_eq!(table.rows[0].cells[4].value, CellValue::Empty);
    assert_eq!(
        table.rows[0].cells[5].formula,
        FormulaStatus::ConfirmedValue {
            formula: "1=1".to_string(),
            value: "TRUE".to_string(),
        }
    );
    assert_eq!(table.rows[0].cells[5].value, CellValue::Boolean(true));

    let strict_options = XlsxOptions {
        formula_policy: FormulaPolicy::RequireConfirmation,
        ..XlsxOptions::new("Recipients")
    };
    let strict = parse_xlsx(&bytes, &strict_options).expect("strict formula policy parse");
    assert!(matches!(
        &strict.rows[0].cells[1].formula,
        FormulaStatus::UnconfirmedFormula { reason, .. }
            if reason.contains("explicit confirmation")
    ));
    assert!(matches!(
        &strict.rows[0].cells[5].formula,
        FormulaStatus::UnconfirmedFormula { .. }
    ));
    assert_eq!(
        strict.rows[0].cells[4].formula,
        FormulaStatus::FormulaError {
            formula: "1/0".to_string(),
            code: "#DIV/0!".to_string(),
        }
    );

    let mapping = MergeMapping::new(
        "{{email}}:{{amount}}",
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("amount", "amount", true),
        ],
    )
    .expect("valid mapping");
    let outcomes = mapping.preview_batch(&table);
    assert_eq!(outcomes.len(), 1);
    let PreviewOutcome::Blocked { row, diagnostics } = &outcomes[0] else {
        panic!("formula error/unconfirmed row must be blocked");
    };
    assert_eq!(*row, 2);
    assert!(diagnostics
        .iter()
        .any(|diagnostic| matches!(diagnostic, RowDiagnostic::UnconfirmedFormula { column, .. } if column == "missing")));
    assert!(diagnostics
        .iter()
        .any(|diagnostic| matches!(diagnostic, RowDiagnostic::UnconfirmedFormula { column, .. } if column == "note")));
    assert!(diagnostics
        .iter()
        .any(|diagnostic| matches!(diagnostic, RowDiagnostic::FormulaError { column, code, .. } if column == "broken" && code == "#DIV/0!")));
}

#[test]
fn xlsx_full_calc_on_load_flags_cached_formula_as_unconfirmed() {
    let rows = [
        row_xml(
            1,
            &[inline_cell("A1", "email"), inline_cell("B1", "amount")],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\"><f>1+1</f><v>2</v></c>".to_string(),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, true, &sheets, None, None);
    let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients")).expect("parse stale workbook");
    assert!(matches!(
        &table.rows[0].cells[1].formula,
        FormulaStatus::UnconfirmedFormula { formula, reason }
            if formula == "1+1" && reason.contains("full recalculation")
    ));
    let mapping = MergeMapping::new(
        "{{email}} {{amount}}",
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("amount", "amount", true),
        ],
    )
    .expect("valid mapping");
    let outcomes = mapping.preview_batch(&table);
    assert!(matches!(
        &outcomes[0],
        PreviewOutcome::Blocked { row: 2, diagnostics }
            if diagnostics.iter().any(|diagnostic| matches!(diagnostic, RowDiagnostic::UnconfirmedFormula { column, .. } if column == "amount"))
    ));
    assert!(mapping.render_valid_records(&table).is_empty());
}

#[test]
fn xlsx_formula_cell_ca_flag_marks_cached_value_unconfirmed_and_blocks_row() {
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "updated"),
                inline_cell("C1", "volatile"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\"><f ca=\"1\">TODAY()</f><v>46379</v></c>".to_string(),
                "<c r=\"C2\"><f ca=\"true\">NOW()</f><v>46379.5</v></c>".to_string(),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, None);
    let table =
        parse_xlsx(&bytes, &XlsxOptions::new("Recipients")).expect("parse volatile formulas");
    assert!(matches!(
        &table.rows[0].cells[1].formula,
        FormulaStatus::UnconfirmedFormula { formula, reason }
            if formula == "TODAY()" && reason.contains("recalculation")
    ));
    assert_eq!(table.rows[0].cells[1].value, CellValue::Empty);
    assert!(matches!(
        &table.rows[0].cells[2].formula,
        FormulaStatus::UnconfirmedFormula { formula, reason }
            if formula == "NOW()" && reason.contains("recalculation")
    ));
    assert_eq!(table.rows[0].cells[2].value, CellValue::Empty);

    let mapping = MergeMapping::new(
        "{{email}} {{updated}}",
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("updated", "updated", true),
        ],
    )
    .expect("valid mapping");
    let outcomes = mapping.preview_batch(&table);
    assert!(matches!(
        &outcomes[0],
        PreviewOutcome::Blocked { row: 2, diagnostics }
            if diagnostics.iter().any(|diagnostic| matches!(diagnostic, RowDiagnostic::UnconfirmedFormula { column, .. } if column == "updated"))
    ));
    assert!(mapping.render_valid_records(&table).is_empty());
}

#[test]
fn xlsx_date_serials_round_midnight_forward_with_carry() {
    let styles = styles_xml(&[0, 14]);
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "date"),
                inline_cell("C1", "date2"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" s=\"1\"><v>25569.999995</v></c>".to_string(),
                "<c r=\"C2\" s=\"1\"><v>25569.99999999</v></c>".to_string(),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, Some(&styles));
    let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients")).expect("parse midnight dates");
    for (cell, serial) in [
        (&table.rows[0].cells[1], "25569.999995"),
        (&table.rows[0].cells[2], "25569.99999999"),
    ] {
        assert_eq!(
            cell.value,
            CellValue::Date {
                serial: Some(serial.to_string()),
                iso: "1970-01-02T00:00:00".to_string(),
                system: Some(DateSystem::Excel1900),
            }
        );
        assert_eq!(cell.display_text().as_deref(), Some("1970-01-02T00:00:00"));
    }
}

#[test]
fn xlsx_time_and_duration_formats_do_not_fabricate_dates() {
    let styles = styles_xml(&[0, 20, 21, 46]);
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "start"),
                inline_cell("C1", "time"),
                inline_cell("D1", "elapsed"),
                inline_cell("E1", "wrap"),
                inline_cell("F1", "datetime"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" s=\"1\"><v>0</v></c>".to_string(),
                "<c r=\"C2\" s=\"2\"><v>0.5</v></c>".to_string(),
                "<c r=\"D2\" s=\"3\"><v>1.5</v></c>".to_string(),
                "<c r=\"E2\" s=\"1\"><v>0.999999</v></c>".to_string(),
                "<c r=\"F2\" s=\"2\"><v>46379.5</v></c>".to_string(),
            ],
        ),
    ];
    let sheets_1900 = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes_1900 = make_xlsx(false, false, &sheets_1900, None, Some(&styles));
    let table_1900 =
        parse_xlsx(&bytes_1900, &XlsxOptions::new("Recipients")).expect("parse 1900 times");
    assert_eq!(
        table_1900.rows[0].cells[1].value,
        CellValue::Date {
            serial: Some("0".to_string()),
            iso: "00:00:00".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table_1900.rows[0].cells[2].value,
        CellValue::Date {
            serial: Some("0.5".to_string()),
            iso: "12:00:00".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table_1900.rows[0].cells[2].display_text().as_deref(),
        Some("12:00:00")
    );
    assert_eq!(
        table_1900.rows[0].cells[3].value,
        CellValue::Date {
            serial: Some("1.5".to_string()),
            iso: "36:00:00".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table_1900.rows[0].cells[3].display_text().as_deref(),
        Some("36:00:00")
    );
    assert_eq!(
        table_1900.rows[0].cells[4].value,
        CellValue::Date {
            serial: Some("0.999999".to_string()),
            iso: "00:00:00".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table_1900.rows[0].cells[5].value,
        CellValue::Date {
            serial: Some("46379.5".to_string()),
            iso: "12:00:00".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table_1900.rows[0].cells[5].display_text().as_deref(),
        Some("12:00:00")
    );

    let rows_1904 = [
        row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "time")]),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" s=\"2\"><v>0.5</v></c>".to_string(),
            ],
        ),
    ];
    let sheets_1904 = [("Recipients".to_string(), worksheet_xml(&rows_1904))];
    let bytes_1904 = make_xlsx(true, false, &sheets_1904, None, Some(&styles));
    let table_1904 =
        parse_xlsx(&bytes_1904, &XlsxOptions::new("Recipients")).expect("parse 1904 times");
    assert_eq!(
        table_1904.rows[0].cells[1].value,
        CellValue::Date {
            serial: Some("0.5".to_string()),
            iso: "12:00:00".to_string(),
            system: Some(DateSystem::Excel1904),
        }
    );
    assert_eq!(
        table_1904.rows[0].cells[1].display_text().as_deref(),
        Some("12:00:00")
    );
}

#[test]
fn xlsx_shared_string_amplification_is_bounded_by_materialized_budget() {
    let shared_value = "A".repeat(1024);
    let shared = shared_strings_xml(&[shared_value.as_str()]);
    let rows = [
        row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "note")]),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" t=\"s\"><v>0</v></c>".to_string(),
                "<c r=\"C2\" t=\"s\"><v>0</v></c>".to_string(),
                "<c r=\"D2\" t=\"s\"><v>0</v></c>".to_string(),
                "<c r=\"E2\" t=\"s\"><v>0</v></c>".to_string(),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, Some(&shared), None);
    let options = XlsxOptions {
        limits: TableLimits {
            max_materialized_bytes: 2 * 1024,
            ..TableLimits::default()
        },
        ..XlsxOptions::new("Recipients")
    };
    let error = parse_xlsx(&bytes, &options).expect_err("shared string reuse exceeds budget");
    assert_eq!(error.code(), "materialized_too_large");
    assert!(matches!(
        error,
        MailMergeError::MaterializedTooLarge {
            bytes,
            limit: 2048
        } if bytes > 2048
    ));
    assert_eq!(
        TableLimits::default().max_materialized_bytes,
        64 * 1024 * 1024
    );
}

#[test]
fn xlsx_zip_size_part_xml_depth_and_dtd_guards_fail_closed() {
    let rows = [
        row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "name")]),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                inline_cell("B2", "Alice"),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, None);

    let options = XlsxOptions {
        limits: TableLimits {
            max_input_bytes: 16,
            ..TableLimits::default()
        },
        ..XlsxOptions::new("Recipients")
    };
    let error = parse_xlsx(&bytes, &options).expect_err("oversized package");
    assert!(matches!(
        error,
        MailMergeError::PackageTooLarge { limit: 16, .. }
    ));

    let options = XlsxOptions {
        limits: TableLimits {
            max_uncompressed_bytes: 64,
            ..TableLimits::default()
        },
        ..XlsxOptions::new("Recipients")
    };
    let error = parse_xlsx(&bytes, &options).expect_err("uncompressed budget");
    assert!(matches!(
        error,
        MailMergeError::UncompressedTooLarge { limit: 64, .. }
    ));

    let options = XlsxOptions {
        limits: TableLimits {
            max_part_bytes: 16,
            ..TableLimits::default()
        },
        ..XlsxOptions::new("Recipients")
    };
    let error = parse_xlsx(&bytes, &options).expect_err("part size limit");
    assert!(matches!(
        error,
        MailMergeError::PartTooLarge {
            part,
            limit: 16,
            ..
        } if part == "xl/workbook.xml"
    ));

    let options = XlsxOptions {
        limits: TableLimits {
            max_zip_entries: 1,
            ..TableLimits::default()
        },
        ..XlsxOptions::new("Recipients")
    };
    let error = parse_xlsx(&bytes, &options).expect_err("entry count limit");
    assert!(matches!(
        error,
        MailMergeError::TooManyEntries { limit: 1, .. }
    ));

    let options = XlsxOptions {
        limits: TableLimits {
            max_xml_depth: 2,
            ..TableLimits::default()
        },
        ..XlsxOptions::new("Recipients")
    };
    let error = parse_xlsx(&bytes, &options).expect_err("XML depth limit");
    assert!(matches!(
        error,
        MailMergeError::XmlTooDeep {
            part,
            limit: 2,
            ..
        } if part == "xl/workbook.xml"
    ));

    let unsafe_zip = build_zip(&[("../evil.xml", b"bad")]);
    let error =
        parse_xlsx(&unsafe_zip, &XlsxOptions::new("Recipients")).expect_err("unsafe entry name");
    assert!(matches!(error, MailMergeError::UnsafeEntryName(_)));

    let dtd_workbook = "<?xml version=\"1.0\"?><!DOCTYPE workbook [<!ENTITY x \"y\">]>\
<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheets/></workbook>";
    let dtd_zip = build_zip(&[("xl/workbook.xml", dtd_workbook.as_bytes())]);
    let error = parse_xlsx(&dtd_zip, &XlsxOptions::new("Recipients")).expect_err("DTD rejected");
    assert!(matches!(
        error,
        MailMergeError::InvalidXml { part, .. } if part == "xl/workbook.xml"
    ));
}

#[test]
fn xlsx_missing_parts_and_unsafe_relationship_targets_fail_closed() {
    let empty_zip = build_zip(&[]);
    let error =
        parse_xlsx(&empty_zip, &XlsxOptions::new("Recipients")).expect_err("missing workbook part");
    assert_eq!(
        error,
        MailMergeError::MissingPart("xl/workbook.xml".to_string())
    );

    let only_workbook = "<?xml version=\"1.0\"?><workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets><sheet name=\"Recipients\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>";
    let zip = build_zip(&[("xl/workbook.xml", only_workbook.as_bytes())]);
    let error = parse_xlsx(&zip, &XlsxOptions::new("Recipients")).expect_err("missing rels part");
    assert_eq!(
        error,
        MailMergeError::MissingPart("xl/_rels/workbook.xml.rels".to_string())
    );

    let rels_unsafe = "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"../evil.xml\"/></Relationships>";
    let zip = build_zip(&[
        ("xl/workbook.xml", only_workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", rels_unsafe.as_bytes()),
    ]);
    let error = parse_xlsx(&zip, &XlsxOptions::new("Recipients")).expect_err("unsafe target fails");
    assert!(matches!(error, MailMergeError::InvalidXlsx(_)));

    let rels_missing_sheet = "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>";
    let zip = build_zip(&[
        ("xl/workbook.xml", only_workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", rels_missing_sheet.as_bytes()),
    ]);
    let error = parse_xlsx(&zip, &XlsxOptions::new("Recipients"))
        .expect_err("missing worksheet part fails");
    assert_eq!(
        error,
        MailMergeError::MissingPart("xl/worksheets/sheet1.xml".to_string())
    );
}

#[test]
fn same_mapping_produces_identical_preview_across_csv_and_xlsx() {
    let mapping = MergeMapping::new(
        "Dear {{name}} <{{email}}>: code={{code}}, date={{date}}.",
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("name", "name", true),
            FieldMapping::new("code", "code", true),
            FieldMapping::new("date", "date", true),
        ],
    )
    .expect("valid mapping");

    let csv = parse_csv(
        csv_bytes("email,name,code,date\nalice@example.com,张三,00123,2026-12-23\n").as_slice(),
        &CsvOptions::default(),
    )
    .expect("CSV parses");

    let shared = shared_strings_xml(&["张三", "00123"]);
    let styles = styles_xml(&[0, 14]);
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "name"),
                inline_cell("C1", "code"),
                inline_cell("D1", "date"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" t=\"s\"><v>0</v></c>".to_string(),
                "<c r=\"C2\" t=\"s\"><v>1</v></c>".to_string(),
                "<c r=\"D2\" s=\"1\"><v>46379</v></c>".to_string(),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let xlsx_bytes = make_xlsx(false, false, &sheets, Some(&shared), Some(&styles));
    let xlsx = parse_xlsx(&xlsx_bytes, &XlsxOptions::new("Recipients")).expect("XLSX parses");

    let csv_outcomes = mapping.preview_batch(&csv);
    let xlsx_outcomes = mapping.preview_batch(&xlsx);
    assert_eq!(csv_outcomes.len(), 1);
    assert_eq!(xlsx_outcomes.len(), 1);
    let PreviewOutcome::Preview(csv_preview) = &csv_outcomes[0] else {
        panic!("CSV row must preview");
    };
    let PreviewOutcome::Preview(xlsx_preview) = &xlsx_outcomes[0] else {
        panic!("XLSX row must preview");
    };
    assert_eq!(csv_preview.row_index, 2);
    assert_eq!(xlsx_preview.row_index, csv_preview.row_index);
    assert_eq!(csv_preview.recipient, "alice@example.com");
    assert_eq!(xlsx_preview.recipient, csv_preview.recipient);
    assert_eq!(
        csv_preview.rendered,
        "Dear 张三 <alice@example.com>: code=00123, date=2026-12-23."
    );
    assert_eq!(xlsx_preview.rendered, csv_preview.rendered);
    assert_eq!(xlsx_preview.fields, csv_preview.fields);
    assert_eq!(csv_preview.data_version, csv.version);
    assert_eq!(xlsx_preview.data_version, xlsx.version);
    assert_ne!(csv_preview.data_version, xlsx_preview.data_version);
    assert_eq!(csv_preview.data_version.as_str().len(), 64);
    assert_eq!(xlsx_preview.data_version.as_str().len(), 64);
}

#[test]
fn switching_records_does_not_leak_optional_fields_and_substitution_is_single_pass() {
    let table = parse_csv(
        csv_bytes("email,name,note\nalice@example.com,Alice,VIP\nbob@example.com,Bob,\n")
            .as_slice(),
        &CsvOptions::default(),
    )
    .expect("CSV parses");
    let mapping = MergeMapping::new(
        "{{name}}|{{note}}",
        "email",
        vec![
            FieldMapping::new("name", "name", true),
            FieldMapping::new("note", "note", false),
        ],
    )
    .expect("valid mapping");
    let outcomes = mapping.preview_batch(&table);
    assert_eq!(outcomes.len(), 2);
    let PreviewOutcome::Preview(first) = &outcomes[0] else {
        panic!("first record previews");
    };
    let PreviewOutcome::Preview(second) = &outcomes[1] else {
        panic!("second record previews");
    };
    assert_eq!(first.row_index, 2);
    assert_eq!(second.row_index, 3);
    assert_eq!(first.rendered, "Alice|VIP");
    assert_eq!(second.rendered, "Bob|");
    assert!(!second.rendered.contains("VIP"));
    assert_eq!(first.fields.get("note").map(String::as_str), Some("VIP"));
    assert_eq!(second.fields.get("note").map(String::as_str), Some(""));
    assert_eq!(mapping.render_valid_records(&table).len(), 2);

    let escaping_table = parse_csv(
        csv_bytes("email,name,note\nalice@example.com,{{note}},secret\n").as_slice(),
        &CsvOptions::default(),
    )
    .expect("CSV parses");
    let escaping_mapping = MergeMapping::new(
        "Hello {{name}} / {{note}}",
        "email",
        vec![
            FieldMapping::new("name", "name", true),
            FieldMapping::new("note", "note", true),
        ],
    )
    .expect("valid mapping");
    let outcomes = escaping_mapping.preview_batch(&escaping_table);
    let PreviewOutcome::Preview(preview) = &outcomes[0] else {
        panic!("row previews");
    };
    assert_eq!(preview.rendered, "Hello {{note}} / secret");
    assert!(!preview.rendered.contains("Hello secret"));
}

#[test]
fn invalid_rows_are_flagged_per_row_and_excluded_from_generation() {
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "name"),
                inline_cell("C1", "amount"),
                inline_cell("D1", "note"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                inline_cell("B2", "Alice"),
                "<c r=\"C2\"><v>10</v></c>".to_string(),
                inline_cell("D2", "ok"),
            ],
        ),
        row_xml(
            3,
            &[
                inline_cell("A3", "bob@example.com"),
                inline_cell("B3", ""),
                "<c r=\"C3\"><v>20</v></c>".to_string(),
                inline_cell("D3", "ok"),
            ],
        ),
        row_xml(
            4,
            &[
                inline_cell("A4", "alice@example.com"),
                inline_cell("B4", "Alice2"),
                "<c r=\"C4\"><v>30</v></c>".to_string(),
                inline_cell("D4", "ok"),
            ],
        ),
        row_xml(
            5,
            &[
                inline_cell("A5", "not-an-email"),
                inline_cell("B5", "Carol"),
                "<c r=\"C5\"><v>40</v></c>".to_string(),
                inline_cell("D5", "ok"),
            ],
        ),
        row_xml(
            6,
            &[
                inline_cell("A6", "carol@example.com"),
                inline_cell("B6", "Carol"),
                "<c r=\"C6\"><f>1+1</f></c>".to_string(),
                inline_cell("D6", "ok"),
            ],
        ),
        row_xml(
            7,
            &[
                inline_cell("A7", "dave@example.com"),
                inline_cell("B7", "Dave"),
                "<c r=\"C7\" t=\"e\"><f>1/0</f><v>#DIV/0!</v></c>".to_string(),
                inline_cell("D7", "ok"),
            ],
        ),
        row_xml(
            8,
            &[
                inline_cell("A8", "eve@example.com"),
                inline_cell("B8", "Eve"),
                "<c r=\"C8\"><v>50</v></c>".to_string(),
                inline_cell("D8", "ok"),
                inline_cell("E8", "extra"),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, None);
    let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients")).expect("parse rows");
    let mapping = MergeMapping::new(
        "{{name}} <{{email}}> amount={{amount}} note={{note}}",
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("name", "name", true),
            FieldMapping::new("amount", "amount", true),
            FieldMapping::new("note", "note", false),
        ],
    )
    .expect("valid mapping");
    let outcomes = mapping.preview_batch(&table);
    assert_eq!(outcomes.len(), 7);
    let PreviewOutcome::Preview(valid) = &outcomes[0] else {
        panic!("row 2 is valid");
    };
    assert_eq!(valid.row_index, 2);
    assert_eq!(
        valid.rendered,
        "Alice <alice@example.com> amount=10 note=ok"
    );

    let PreviewOutcome::Blocked { row, diagnostics } = &outcomes[1] else {
        panic!("missing name blocks row 3");
    };
    assert_eq!(*row, 3);
    assert!(diagnostics.iter().any(|diagnostic| matches!(
        diagnostic,
        RowDiagnostic::MissingRequiredValue { field, column }
            if field == "name" && column == "name"
    )));

    let PreviewOutcome::Blocked { row, diagnostics } = &outcomes[2] else {
        panic!("duplicate recipient blocks row 4");
    };
    assert_eq!(*row, 4);
    assert!(diagnostics.iter().any(|diagnostic| matches!(
        diagnostic,
        RowDiagnostic::DuplicateRecipient { email, first_row }
            if email == "alice@example.com" && *first_row == 2
    )));

    let PreviewOutcome::Blocked { row, diagnostics } = &outcomes[3] else {
        panic!("invalid email blocks row 5");
    };
    assert_eq!(*row, 5);
    assert!(diagnostics.iter().any(|diagnostic| matches!(
        diagnostic,
        RowDiagnostic::InvalidEmailAddress { column, value }
            if column == "email" && value == "not-an-email"
    )));

    let PreviewOutcome::Blocked { row, diagnostics } = &outcomes[4] else {
        panic!("unconfirmed formula blocks row 6");
    };
    assert_eq!(*row, 6);
    assert!(diagnostics.iter().any(|diagnostic| matches!(
        diagnostic,
        RowDiagnostic::UnconfirmedFormula { column, formula, .. }
            if column == "amount" && formula == "1+1"
    )));

    let PreviewOutcome::Blocked { row, diagnostics } = &outcomes[5] else {
        panic!("formula error blocks row 7");
    };
    assert_eq!(*row, 7);
    assert!(diagnostics.iter().any(|diagnostic| matches!(
        diagnostic,
        RowDiagnostic::FormulaError { column, code, .. }
            if column == "amount" && code == "#DIV/0!"
    )));

    let PreviewOutcome::Blocked { row, diagnostics } = &outcomes[6] else {
        panic!("ragged row blocks row 8");
    };
    assert_eq!(*row, 8);
    assert!(diagnostics.iter().any(|diagnostic| matches!(
        diagnostic,
        RowDiagnostic::RaggedRow {
            expected: 4,
            found: 5
        }
    )));

    let rendered = mapping.render_valid_records(&table);
    assert_eq!(rendered.len(), 1);
    assert_eq!(rendered[0].row_index, 2);
    assert_eq!(rendered[0].recipient, "alice@example.com");
    assert!(!rendered
        .iter()
        .any(|preview| preview.rendered.contains("Bob")));
    assert!(!rendered
        .iter()
        .any(|preview| preview.rendered.contains("Carol")));
    assert!(!rendered
        .iter()
        .any(|preview| preview.rendered.contains("Dave")));
    assert!(!rendered
        .iter()
        .any(|preview| preview.rendered.contains("Eve")));
}

#[test]
fn mapping_rejects_malformed_templates_duplicates_and_reports_missing_fields() {
    let error = MergeMapping::new(
        "Hello {{name",
        "email",
        vec![FieldMapping::new("name", "name", true)],
    )
    .expect_err("unclosed template placeholder");
    assert!(matches!(error, MailMergeError::MalformedTemplate { .. }));

    let error = MergeMapping::new(
        "{{name}} {{name}}",
        "email",
        vec![
            FieldMapping::new("name", "name", true),
            FieldMapping::new("name ", "other", false),
        ],
    )
    .expect_err("duplicate placeholder mapping");
    assert_eq!(
        error,
        MailMergeError::DuplicateFieldMapping {
            placeholder: "name".to_string()
        }
    );

    let error = MergeMapping::new(
        "{{name}}",
        "email",
        vec![FieldMapping::new("bad{name}", "name", true)],
    )
    .expect_err("invalid placeholder name");
    assert!(matches!(error, MailMergeError::InvalidMapping(_)));

    let error = MergeMapping::new("x", " ", Vec::new()).expect_err("empty recipient column");
    assert!(matches!(error, MailMergeError::InvalidMapping(_)));

    let table = parse_csv(
        csv_bytes("email,name\nalice@example.com,Alice\n").as_slice(),
        &CsvOptions::default(),
    )
    .expect("CSV parses");

    let unknown_mapping = MergeMapping::new(
        "{{name}} / {{unknown}}",
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("name", "name", true),
        ],
    )
    .expect("mapping allows static missing placeholder to be reported per row");
    let outcomes = unknown_mapping.preview_batch(&table);
    assert!(matches!(
        &outcomes[0],
        PreviewOutcome::Blocked { row: 2, diagnostics }
            if diagnostics.iter().any(|diagnostic| matches!(
                diagnostic,
                RowDiagnostic::MissingPlaceholderField { placeholder, column: None }
                    if placeholder == "unknown"
            ))
    ));

    let missing_column_mapping = MergeMapping::new(
        "{{name}} / {{club}}",
        "email",
        vec![
            FieldMapping::new("name", "name", true),
            FieldMapping::new("club", "missing_column", true),
        ],
    )
    .expect("mapping validation is header-independent");
    let outcomes = missing_column_mapping.preview_batch(&table);
    assert!(matches!(
        &outcomes[0],
        PreviewOutcome::Blocked { row: 2, diagnostics }
            if diagnostics.iter().any(|diagnostic| matches!(
                diagnostic,
                RowDiagnostic::MissingPlaceholderField {
                    placeholder,
                    column: Some(column)
                } if placeholder == "club" && column == "missing_column"
            ))
    ));
}

#[test]
fn ragged_csv_rows_are_blocked_and_never_rendered() {
    let table = parse_csv(
        csv_bytes("email,name,code\nalice@example.com,Alice\nbob@example.com,Bob,001\n").as_slice(),
        &CsvOptions::default(),
    )
    .expect("ragged CSV parses");
    let mapping = MergeMapping::new(
        "{{name}}:{{code}}",
        "email",
        vec![
            FieldMapping::new("name", "name", true),
            FieldMapping::new("code", "code", false),
        ],
    )
    .expect("valid mapping");
    let outcomes = mapping.preview_batch(&table);
    assert!(matches!(
        &outcomes[0],
        PreviewOutcome::Blocked { row: 2, diagnostics }
            if diagnostics.iter().any(|diagnostic| matches!(
                diagnostic,
                RowDiagnostic::RaggedRow {
                    expected: 3,
                    found: 2
                }
            ))
    ));
    assert_eq!(mapping.render_valid_records(&table).len(), 1);
    let rendered = mapping.render_valid_records(&table);
    assert_eq!(rendered[0].row_index, 3);
    assert_eq!(rendered[0].rendered, "Bob:001");
}

#[test]
fn preview_record_uses_dataset_duplicate_recipient_context() {
    let table = parse_csv(
        csv_bytes(
            "email,name\nalice@example.com,Alice\nALICE@example.com,Alice Again\nbob@example.com,Bob\n",
        )
        .as_slice(),
        &CsvOptions::default(),
    )
    .expect("CSV parses");
    let mapping = MergeMapping::new(
        "{{name}} <{{email}}>",
        "email",
        vec![
            FieldMapping::new("name", "name", true),
            FieldMapping::new("email", "email", true),
        ],
    )
    .expect("valid mapping");

    let batch = mapping.preview_batch(&table);
    assert_eq!(batch.len(), 3);
    assert!(matches!(&batch[0], PreviewOutcome::Preview(preview) if preview.row_index == 2));
    assert!(matches!(
        &batch[1],
        PreviewOutcome::Blocked { row: 3, diagnostics }
            if diagnostics.iter().any(|diagnostic| matches!(
                diagnostic,
                RowDiagnostic::DuplicateRecipient { email, first_row }
                    if email.eq_ignore_ascii_case("alice@example.com") && *first_row == 2
            ))
    ));
    assert!(matches!(&batch[2], PreviewOutcome::Preview(preview) if preview.row_index == 4));

    let first = mapping.preview_record(&table, &table.rows[0]);
    assert!(matches!(
        first,
        PreviewOutcome::Preview(preview)
            if preview.row_index == 2 && preview.rendered == "Alice <alice@example.com>"
    ));
    let duplicate = mapping.preview_record(&table, &table.rows[1]);
    assert!(matches!(
        &duplicate,
        PreviewOutcome::Blocked { row: 3, diagnostics }
            if diagnostics.iter().any(|diagnostic| matches!(
                diagnostic,
                RowDiagnostic::DuplicateRecipient { first_row, .. } if *first_row == 2
            ))
    ));
    let unique = mapping.preview_record(&table, &table.rows[2]);
    assert!(matches!(
        unique,
        PreviewOutcome::Preview(preview)
            if preview.row_index == 4 && preview.rendered == "Bob <bob@example.com>"
    ));
}

#[test]
fn xlsx_calc_completed_false_and_sheet_full_calc_on_load_are_stale() {
    let rows = [
        row_xml(
            1,
            &[inline_cell("A1", "email"), inline_cell("B1", "amount")],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\"><f>1+1</f><v>2</v></c>".to_string(),
            ],
        ),
    ];
    let mapping = MergeMapping::new(
        "{{email}} {{amount}}",
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("amount", "amount", true),
        ],
    )
    .expect("valid mapping");

    for calc_completed in ["0", "false"] {
        let calc_pr = format!("<calcPr calcCompleted=\"{calc_completed}\"/>");
        let bytes = custom_xlsx(&calc_pr, "", &rows);
        let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
            .expect("parse incomplete-calculation workbook");
        assert!(
            matches!(
                &table.rows[0].cells[1].formula,
                FormulaStatus::UnconfirmedFormula { formula, reason }
                    if formula == "1+1" && reason.contains("recalculation")
            ),
            "calcCompleted={calc_completed} must mark cached formulas stale"
        );
        let outcomes = mapping.preview_batch(&table);
        assert!(matches!(
            &outcomes[0],
            PreviewOutcome::Blocked { row: 2, diagnostics }
                if diagnostics.iter().any(|diagnostic| matches!(
                    diagnostic,
                    RowDiagnostic::UnconfirmedFormula { column, .. } if column == "amount"
                ))
        ));
        assert!(mapping.render_valid_records(&table).is_empty());
    }

    let fresh_bytes = custom_xlsx("<calcPr calcCompleted=\"1\"/>", "", &rows);
    let fresh = parse_xlsx(&fresh_bytes, &XlsxOptions::new("Recipients"))
        .expect("parse completed-calculation workbook");
    assert!(matches!(
        &fresh.rows[0].cells[1].formula,
        FormulaStatus::ConfirmedValue { formula, value }
            if formula == "1+1" && value == "2"
    ));

    for full_calc in ["1", "true"] {
        let sheet_calc = format!("<sheetCalcPr fullCalcOnLoad=\"{full_calc}\"/>");
        let bytes = custom_xlsx("", &sheet_calc, &rows);
        let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
            .expect("parse full-recalc worksheet");
        assert!(
            matches!(
                &table.rows[0].cells[1].formula,
                FormulaStatus::UnconfirmedFormula { formula, reason }
                    if formula == "1+1" && reason.contains("recalculation")
            ),
            "sheetCalcPr fullCalcOnLoad={full_calc} must mark cached formulas stale"
        );
        let outcomes = mapping.preview_batch(&table);
        assert!(matches!(
            &outcomes[0],
            PreviewOutcome::Blocked { row: 2, diagnostics }
                if diagnostics.iter().any(|diagnostic| matches!(
                    diagnostic,
                    RowDiagnostic::UnconfirmedFormula { column, .. } if column == "amount"
                ))
        ));
        assert!(mapping.render_valid_records(&table).is_empty());
    }
}

#[test]
fn xlsx_array_formula_ref_range_marks_non_anchor_cells_as_formula_derived() {
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "amount"),
                inline_cell("C1", "total"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\"><f t=\"array\" ref=\"B2:B3\">SUM(1,2)</f><v>3</v></c>".to_string(),
                inline_cell("C2", "literal"),
            ],
        ),
        row_xml(
            3,
            &[
                inline_cell("A3", "bob@example.com"),
                "<c r=\"B3\"><v>7</v></c>".to_string(),
                inline_cell("C3", "literal"),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, None);
    let strict_options = XlsxOptions {
        formula_policy: FormulaPolicy::RequireConfirmation,
        ..XlsxOptions::new("Recipients")
    };
    let strict = parse_xlsx(&bytes, &strict_options).expect("parse array formula");
    assert_eq!(
        strict.rows[0].cells[2].formula,
        FormulaStatus::Literal,
        "cells outside the array range stay literal"
    );
    assert!(matches!(
        &strict.rows[0].cells[1].formula,
        FormulaStatus::UnconfirmedFormula { .. }
    ));
    assert!(matches!(
        &strict.rows[1].cells[1].formula,
        FormulaStatus::UnconfirmedFormula { formula, reason }
            if formula == "SUM(1,2)" && reason.contains("formula range")
    ));
    assert_eq!(strict.rows[1].cells[1].value, CellValue::Empty);
    assert_eq!(
        strict.rows[1].cells[1].formula.label(),
        "unconfirmed_formula"
    );

    let mapping = MergeMapping::new(
        "{{email}} {{amount}}",
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("amount", "amount", true),
        ],
    )
    .expect("valid mapping");
    let outcomes = mapping.preview_batch(&strict);
    assert!(matches!(
        &outcomes[0],
        PreviewOutcome::Blocked { row: 2, .. }
    ));
    assert!(matches!(
        &outcomes[1],
        PreviewOutcome::Blocked { row: 3, diagnostics }
            if diagnostics.iter().any(|diagnostic| matches!(
                diagnostic,
                RowDiagnostic::UnconfirmedFormula { column, .. } if column == "amount"
            ))
    ));
    assert!(mapping.render_valid_records(&strict).is_empty());

    let shared_rows = [
        row_xml(
            1,
            &[inline_cell("A1", "email"), inline_cell("B1", "amount")],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\"><f t=\"shared\" ref=\"B2:B3\" si=\"0\">1+1</f><v>2</v></c>"
                    .to_string(),
            ],
        ),
        row_xml(
            3,
            &[
                inline_cell("A3", "bob@example.com"),
                "<c r=\"B3\"><v>4</v></c>".to_string(),
            ],
        ),
    ];
    let shared_sheets = [("Recipients".to_string(), worksheet_xml(&shared_rows))];
    let shared_bytes = make_xlsx(false, false, &shared_sheets, None, None);
    let shared = parse_xlsx(&shared_bytes, &strict_options).expect("parse shared formula");
    assert!(matches!(
        &shared.rows[1].cells[1].formula,
        FormulaStatus::UnconfirmedFormula { reason, .. } if reason.contains("formula range")
    ));
    assert_eq!(shared.rows[1].cells[1].value, CellValue::Empty);

    for reference in [
        "not-a-range",
        "B2:B3:extra",
        "B3:B2",
        "A1:XFD1048576",
        "A1:ZZ10000",
    ] {
        let bad_rows = [
            row_xml(
                1,
                &[inline_cell("A1", "email"), inline_cell("B1", "amount")],
            ),
            row_xml(
                2,
                &[
                    inline_cell("A2", "alice@example.com"),
                    format!(
                        "<c r=\"B2\"><f t=\"array\" ref=\"{reference}\">SUM(1)</f><v>1</v></c>"
                    ),
                ],
            ),
        ];
        let bad_sheets = [("Recipients".to_string(), worksheet_xml(&bad_rows))];
        let bad_bytes = make_xlsx(false, false, &bad_sheets, None, None);
        let error = parse_xlsx(&bad_bytes, &XlsxOptions::new("Recipients"))
            .expect_err("invalid or oversized formula ref must fail closed");
        assert!(
            matches!(error, MailMergeError::InvalidXlsx(_)),
            "formula ref {reference} must be rejected"
        );
    }
}

#[test]
fn xlsx_formula_range_propagation_is_bounded_by_materialized_budget() {
    let formula = "A".repeat(30 * 1024);
    let mut rows = vec![row_xml(
        1,
        &[inline_cell("A1", "email"), inline_cell("B1", "amount")],
    )];
    for row_index in 2..=11 {
        let mut cells = Vec::with_capacity(256);
        if row_index == 2 {
            cells.push(format!(
                "<c r=\"A2\"><f t=\"array\" ref=\"A2:IV11\">{formula}</f></c>"
            ));
            cells.extend(vec!["<c/>".to_string(); 255]);
        } else {
            cells.extend(vec!["<c/>".to_string(); 256]);
        }
        rows.push(row_xml(row_index, &cells));
    }
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, None);
    let error = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
        .expect_err("formula range propagation must exhaust the materialized budget");
    assert_eq!(error.code(), "materialized_too_large");
    assert!(matches!(
        error,
        MailMergeError::MaterializedTooLarge { bytes, limit }
            if bytes > limit && limit == TableLimits::default().max_materialized_bytes
    ));
}

#[test]
fn xlsx_sparse_formula_range_cells_are_unconfirmed_and_block_output() {
    let mapping = MergeMapping::new(
        "{{email}} {{first}} {{second}}",
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("first", "first", true),
            FieldMapping::new("second", "second", true),
        ],
    )
    .expect("valid mapping");
    for kind in ["array", "shared"] {
        let si = if kind == "shared" { " si=\"0\"" } else { "" };
        let rows = [
            row_xml(
                1,
                &[
                    inline_cell("A1", "anchor"),
                    inline_cell("B1", "first"),
                    inline_cell("C1", "second"),
                    inline_cell("D1", "email"),
                ],
            ),
            row_xml(
                2,
                &[
                    format!(
                        "<c r=\"A2\"><f t=\"{kind}\" ref=\"A2:C2\"{si}>SUM(1,2)</f><v>3</v></c>"
                    ),
                    inline_cell("D2", "alice@example.com"),
                ],
            ),
        ];
        let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
        let bytes = make_xlsx(false, false, &sheets, None, None);
        let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
            .expect("parse sparse formula range");
        assert_eq!(table.headers, ["anchor", "first", "second", "email"]);
        for column in [1usize, 2] {
            let cell = &table.rows[0].cells[column];
            assert!(
                matches!(
                    &cell.formula,
                    FormulaStatus::UnconfirmedFormula { formula, reason }
                        if formula == "SUM(1,2)" && reason.contains("formula range")
                ),
                "{kind} sparse column {column} must be an unconfirmed formula, got {:?}",
                cell.formula
            );
            assert_ne!(cell.formula.label(), "literal");
            assert_eq!(cell.value, CellValue::Empty);
        }
        let outcomes = mapping.preview_batch(&table);
        assert!(matches!(
            &outcomes[0],
            PreviewOutcome::Blocked { row: 2, diagnostics }
                if diagnostics.iter().any(|diagnostic| matches!(
                    diagnostic,
                    RowDiagnostic::UnconfirmedFormula { column, .. } if column == "first"
                ))
                && diagnostics.iter().any(|diagnostic| matches!(
                    diagnostic,
                    RowDiagnostic::UnconfirmedFormula { column, .. } if column == "second"
                ))
        ));
        assert!(mapping.render_valid_records(&table).is_empty());
        let record = mapping.preview_record(&table, &table.rows[0]);
        assert!(matches!(record, PreviewOutcome::Blocked { row: 2, .. }));
    }
}

#[test]
fn data_version_is_sha256_provenance_of_exact_input_bytes() {
    assert_eq!(
        DataVersion::from_bytes(b"abc").as_str(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        DataVersion::from_bytes(b"").as_str(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let input = csv_bytes("email,name\na@example.com,A\n");
    let first = parse_csv(&input, &CsvOptions::default()).expect("parse first");
    let second = parse_csv(&input, &CsvOptions::default()).expect("parse second");
    assert_eq!(first.version, second.version);
    assert_eq!(first.version, DataVersion::from_bytes(&input));
    assert_eq!(first.version.to_string(), first.version.as_str());
    let other = parse_csv(
        csv_bytes("email,name\na@example.com,B\n").as_slice(),
        &CsvOptions::default(),
    )
    .expect("parse other");
    assert_ne!(first.version, other.version);
    let xlsx_rows = [
        row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "name")]),
        row_xml(
            2,
            &[inline_cell("A2", "a@example.com"), inline_cell("B2", "A")],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&xlsx_rows))];
    let xlsx_bytes = make_xlsx(false, false, &sheets, None, None);
    let xlsx = parse_xlsx(&xlsx_bytes, &XlsxOptions::new("Recipients")).expect("parse xlsx");
    assert_eq!(xlsx.version, DataVersion::from_bytes(&xlsx_bytes));
    assert_ne!(xlsx.version, first.version);
}
