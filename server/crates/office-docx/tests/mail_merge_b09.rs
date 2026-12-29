//! B09 (#1026) integration tests: CSV/XLSX data tables, mapping, validation
//! and isolated per-recipient previews. All XLSX fixtures are synthetic in-test
//! packages; no network, SMTP or real documents are involved.

use std::io::{Cursor, Write};

use setjoin_office_docx::mail_merge::{
    parse_csv, parse_xlsx, Cell, CellValue, CsvOptions, DataRow, DataSourceFormat, DataTable,
    DataVersion, DateSystem, FieldMapping, FormulaPolicy, FormulaStatus, MailMergeError,
    MergeMapping, PreviewOutcome, RowDiagnostic, SourceEncoding, TableLimits, XlsxOptions,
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
        "alice@example.com,\"张三\",\"00123\",2024-06-15,\"Doe, Jane\"\r\n".as_bytes(),
    );
    input.extend_from_slice(
        b"bob@example.com,\"Bob \"\"B\"\"\",010-1234,2024-06-16,\"line1\nline2\"\r\n",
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
        Some("2024-06-15")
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
        Some("2024-06-16")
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
            "email,name,code,date\nalice@example.com,Alice\nbob@example.com,Bob,00123,2024-06-15,extra\n",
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
                "<c r=\"B2\" s=\"1\"><v>45458</v></c>".to_string(),
                "<c r=\"C2\" s=\"1\"><v>45458.520833333336</v></c>".to_string(),
                "<c r=\"D2\" s=\"2\"><v>45458</v></c>".to_string(),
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
            serial: Some("45458".to_string()),
            iso: "2024-06-15".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table_1900.rows[0].cells[2].value,
        CellValue::Date {
            serial: Some("45458.520833333336".to_string()),
            iso: "2024-06-15T12:30:00".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table_1900.rows[0].cells[3].value,
        CellValue::Date {
            serial: Some("45458".to_string()),
            iso: "2024-06-15".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table_1900.rows[0].cells[1].display_text().as_deref(),
        Some("2024-06-15")
    );

    let rows_1904 = [
        row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "date")]),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" s=\"1\"><v>43996</v></c>".to_string(),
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
            serial: Some("43996".to_string()),
            iso: "2024-06-15".to_string(),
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
                "<c r=\"B2\"><f ca=\"1\">TODAY()</f><v>45458</v></c>".to_string(),
                "<c r=\"C2\"><f ca=\"true\">NOW()</f><v>45458.5</v></c>".to_string(),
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
                "<c r=\"F2\" s=\"2\"><v>45458.5</v></c>".to_string(),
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
            serial: Some("45458.5".to_string()),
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
fn xlsx_localized_clocks_survive_repeated_fields_and_docx_retry() {
    use setjoin_office_docx::review::ReviewDocument;
    use setjoin_office_docx::{
        compute_data_table_content_sha256, generate_batch, retry_failed_rows,
        BatchGenerationConfig, Document, MailMergeTemplate,
    };
    use std::collections::BTreeMap;

    // The spreadsheet engine's built-in formats 32–35 and 55–56 show only
    // the clock. Neighboring formats 31 and 57 still represent calendar dates.
    let styles = styles_xml(&[0, 32, 33, 34, 35, 55, 56, 31, 57]);
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "邮箱"),
                inline_cell("B1", "日期"),
                inline_cell("C1", "签到"),
                inline_cell("D1", "开始"),
                inline_cell("E1", "结束"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "lin@example.org"),
                r#"<c s="7"><v>45292</v></c>"#.into(),
                r#"<c s="1"><v>0.25</v></c>"#.into(),
                r#"<c s="2"><v>0.375</v></c>"#.into(),
                r#"<c s="3"><f>D2+1/8</f><v>0.5</v></c>"#.into(),
            ],
        ),
        row_xml(
            3,
            &[
                inline_cell("A3", "mei@example.org"),
                r#"<c s="8"><v>45293</v></c>"#.into(),
                r#"<c s="4"><v>45293.5</v></c>"#.into(),
                r#"<c s="5"><v>0.75</v></c>"#.into(),
                r#"<c s="6"><f>D3+1/8</f><v>0.875</v></c>"#.into(),
            ],
        ),
    ];
    let sheets = [("日程".into(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, Some(&styles));
    let table = parse_xlsx(&bytes, &XlsxOptions::new("日程")).expect("schedule");
    let body = "{{日期}} 签到 {{签到}}，{{开始}}-{{结束}}，{{开始}} 准时开始";
    let fields = ["日期", "签到", "开始", "结束"]
        .into_iter()
        .map(|name| FieldMapping::new(name, name, true))
        .collect();
    let mapping = MergeMapping::new(body, "邮箱", fields).expect("mapping");
    let previews = mapping.render_valid_records(&table);
    let review = ReviewDocument::from_paragraphs([body]).expect("schedule template");
    let template = MailMergeTemplate::from_review_document(&review).expect("template");
    let mut config = BatchGenerationConfig::new("开始 {{开始}}", mapping);
    config.expected_source_content_sha256 = compute_data_table_content_sha256(&table);
    let batch = generate_batch(&template, &table, &config, &BTreeMap::new()).expect("merge");
    let retry = retry_failed_rows(&batch, &template, &table, &config).expect("retry");
    assert_eq!(previews.len(), 2);
    assert_eq!(batch.generated_count(), 2);
    assert_eq!(retry.skipped_already_succeeded_count(), 2);
    let schedules = [
        (
            "lin@example.org",
            "开始 09:00:00",
            "2024-01-01 签到 06:00:00，09:00:00-12:00:00，09:00:00 准时开始",
        ),
        (
            "mei@example.org",
            "开始 18:00:00",
            "2024-01-02 签到 12:00:00，18:00:00-21:00:00，18:00:00 准时开始",
        ),
    ];
    for (index, (email, subject, expected)) in schedules.into_iter().enumerate() {
        assert_eq!(previews[index].rendered, expected);
        let item = batch.rows[index].item.as_ref().expect("recipient copy");
        assert_eq!(item.draft.recipient_email, email);
        assert_eq!(item.draft.subject, subject);
        assert_eq!(item.draft.body_text, expected);
        let doc = Document::open(&item.docx.bytes).expect("reopen schedule");
        assert_eq!(doc.paragraphs().expect("body")[0].text(), expected);
        assert_eq!(retry.rows[index].item.as_ref(), Some(item));
    }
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
        csv_bytes("email,name,code,date\nalice@example.com,张三,00123,2024-06-15\n").as_slice(),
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
                "<c r=\"D2\" s=\"1\"><v>45458</v></c>".to_string(),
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
        "Dear 张三 <alice@example.com>: code=00123, date=2024-06-15."
    );
    assert_eq!(xlsx_preview.rendered, csv_preview.rendered);
    assert_eq!(xlsx_preview.fields, csv_preview.fields);
    assert_eq!(csv_preview.data_version, csv.version);
    assert_eq!(xlsx_preview.data_version, xlsx.version);
    assert_ne!(csv_preview.data_version, xlsx_preview.data_version);
    assert_eq!(csv_preview.data_version.as_str().len(), 64);
    assert_eq!(xlsx_preview.data_version.as_str().len(), 64);
}

fn dated_recipients(date1904: bool, serial: &str) -> DataTable {
    let styles = format!(
        r#"<styleSheet xmlns="{SPREADSHEET_NS}">
            <numFmts count="1"><numFmt numFmtId="164" formatCode="00000"/></numFmts>
            <cellXfs count="3"><xf numFmtId="0"/><xf numFmtId="164"/><xf numFmtId="14"/></cellXfs>
        </styleSheet>"#
    );
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "id"),
                inline_cell("C1", "date"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "ada@example.org"),
                r#"<c r="B2" s="1"><v>7</v></c>"#.into(),
                format!(r#"<c r="C2" s="2"><v>{serial}</v></c>"#),
            ],
        ),
        row_xml(
            3,
            &[
                inline_cell("A3", "ben@example.org"),
                inline_cell("B3", "00008"),
                inline_cell("C3", "2024-03-01"),
                inline_cell("D3", "extra"),
            ],
        ),
        row_xml(
            4,
            &[
                inline_cell("A4", "cy@example.org"),
                inline_cell("B4", "00009"),
                r#"<c r="C4" t="d"><v>2024-03-02</v></c>"#.into(),
            ],
        ),
    ];
    let sheets = [("Guests".into(), worksheet_xml(&rows))];
    let bytes = make_xlsx(date1904, false, &sheets, None, Some(&styles));
    parse_xlsx(&bytes, &XlsxOptions::new("Guests")).expect("dated recipients")
}

#[test]
fn csv_and_xlsx_keep_padded_ids_and_dates_in_docx_and_exclude_ragged_rows() {
    use setjoin_office_docx::review::ReviewDocument;
    use setjoin_office_docx::{
        compute_data_table_content_sha256, generate_batch, BatchGenerationConfig, BatchRowError,
        BatchRowStatus, Document, MailMergeTemplate,
    };
    use std::collections::BTreeMap;

    let csv = parse_csv(
        b"email,id,date\nada@example.org,00007,2024-02-29\n\
          ben@example.org,00008,2024-03-01,extra\ncy@example.org,00009,2024-03-02\n",
        &CsvOptions::default(),
    )
    .expect("dated CSV");
    let body = "Pass {{id}} on {{date}}";
    let mapping = MergeMapping::new(
        body,
        "email",
        vec![
            FieldMapping::new("id", "id", true),
            FieldMapping::new("date", "date", true),
        ],
    )
    .expect("pass mapping");
    let review = ReviewDocument::from_paragraphs([body]).expect("pass paragraph");
    let template = MailMergeTemplate::from_review_document(&review).expect("pass template");
    let mut config = BatchGenerationConfig::new("Pass {{id}}", mapping);
    let ragged = RowDiagnostic::RaggedRow {
        expected: 3,
        found: 4,
    };
    // The same leap day has different serials in the 1900 and 1904 systems.
    for table in [
        csv,
        dated_recipients(false, "45351"),
        dated_recipients(true, "43889"),
    ] {
        let previews = config.body_mapping.render_valid_records(&table);
        assert_eq!(previews.len(), 2);
        assert_eq!(
            config.body_mapping.preview_record(&table, &table.rows[1]),
            PreviewOutcome::Blocked {
                row: 3,
                diagnostics: vec![ragged.clone()],
            }
        );
        config.expected_source_content_sha256 = compute_data_table_content_sha256(&table);
        let batch = generate_batch(&template, &table, &config, &BTreeMap::new()).expect("merge");
        assert_eq!(batch.rows.len(), 3);
        assert_eq!(batch.generated_count(), 2);
        let rejected = &batch.rows[1];
        assert_eq!(rejected.row_index, 3);
        assert_eq!(rejected.status, BatchRowStatus::Failed);
        assert_eq!(
            rejected.errors,
            [BatchRowError::PreviewDiagnostic(ragged.clone())]
        );
        assert!(rejected.item.is_none());
        assert!(!batch.artifact_digests.contains_key(&3));

        for (preview, row, email, id, date) in [
            (&previews[0], 2, "ada@example.org", "00007", "2024-02-29"),
            (&previews[1], 4, "cy@example.org", "00009", "2024-03-02"),
        ] {
            let expected = format!("Pass {id} on {date}");
            assert_eq!(preview.row_index, row);
            assert_eq!(preview.recipient, email);
            assert_eq!(preview.fields["id"], id);
            assert_eq!(preview.fields["date"], date);
            assert_eq!(preview.rendered, expected);
            let result = &batch.rows[row - 2];
            assert_eq!(result.row_index, row);
            let item = result.item.as_ref().expect("recipient copy");
            assert_eq!(item.draft.recipient_email, email);
            assert_eq!(item.draft.subject, format!("Pass {id}"));
            assert_eq!(item.draft.body_text, expected);
            let doc = Document::open(&item.docx.bytes).expect("reopen pass");
            let paragraphs = doc.paragraphs().expect("pass body");
            assert_eq!(paragraphs.len(), 1);
            assert_eq!(paragraphs[0].text(), expected);
        }
    }
}

#[test]
fn csv_and_xlsx_formula_like_literals_are_escaped_once_for_csv_export() {
    use setjoin_office_docx::mail_merge_sanitizer::sanitize_csv_cell;

    let csv = parse_csv(
        b"email,note\na@example.org,\"=SUM(1,2)&\"\"x\"\"\"\nb@example.org, +A1\n\
          c@example.org,-A1\nd@example.org,@A1\ne@example.org,'=A1\n",
        &CsvOptions::default(),
    )
    .expect("literal CSV");
    let note_row = |row, email: &str, note: &str| {
        row_xml(
            row,
            &[
                inline_cell(&format!("A{row}"), email),
                inline_cell(&format!("B{row}"), note),
            ],
        )
    };
    let rows = [
        row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "note")]),
        note_row(2, "a@example.org", "=SUM(1,2)&amp;\"x\""),
        note_row(3, "b@example.org", " +A1"),
        note_row(4, "c@example.org", "-A1"),
        note_row(5, "d@example.org", "@A1"),
        note_row(6, "e@example.org", "'=A1"),
    ];
    let sheets = [("Notes".into(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, None);
    let xlsx = parse_xlsx(&bytes, &XlsxOptions::new("Notes")).expect("literal sheet");
    let mapping = MergeMapping::new(
        "{{note}}",
        "email",
        vec![FieldMapping::new("note", "note", true)],
    )
    .expect("note mapping");
    // B09 previews preserve literals. The CSV encoder neutralizes formula prefixes.
    let cases = [
        ("=SUM(1,2)&\"x\"", "\"'=SUM(1,2)&\"\"x\"\"\""),
        (" +A1", "\"' +A1\""),
        ("-A1", "\"'-A1\""),
        ("@A1", "\"'@A1\""),
        ("'=A1", "\"'=A1\""),
    ];
    for table in [csv, xlsx] {
        let previews = mapping.render_valid_records(&table);
        assert_eq!(previews.len(), cases.len());
        for (preview, (literal, encoded)) in previews.iter().zip(cases) {
            assert_eq!(preview.rendered, literal);
            let cell = sanitize_csv_cell(&preview.rendered).expect("encode note");
            assert_eq!(cell, encoded);
        }
    }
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
fn preview_record_blocks_foreign_row_with_matching_row_index() {
    let table = parse_csv(
        csv_bytes("email,name\nalice@example.com,Alice\nbob@example.com,Bob\n").as_slice(),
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

    let foreign = DataRow {
        row_index: 2,
        cells: vec![
            Cell::literal_text("mallory@example.com"),
            Cell::literal_text("Mallory"),
        ],
    };
    let outcome = mapping.preview_record(&table, &foreign);
    assert_eq!(
        outcome,
        PreviewOutcome::Blocked {
            row: 2,
            diagnostics: vec![RowDiagnostic::ForeignRow { row_index: 2 }],
        }
    );
    assert!(matches!(
        &outcome,
        PreviewOutcome::Blocked { diagnostics, .. }
            if diagnostics.iter().any(|diagnostic| matches!(
                diagnostic,
                RowDiagnostic::ForeignRow { row_index } if *row_index == 2
            ))
    ));

    let foreign_other_index = DataRow {
        row_index: 99,
        cells: table.rows[0].cells.clone(),
    };
    assert_eq!(
        mapping.preview_record(&table, &foreign_other_index),
        PreviewOutcome::Blocked {
            row: 99,
            diagnostics: vec![RowDiagnostic::ForeignRow { row_index: 99 }],
        }
    );

    let cloned = table.rows[1].clone();
    let cloned_outcome = mapping.preview_record(&table, &cloned);
    assert!(matches!(
        cloned_outcome,
        PreviewOutcome::Preview(preview)
            if preview.row_index == 3
                && preview.data_version == table.version
                && preview.recipient == "bob@example.com"
                && preview.rendered == "Bob <bob@example.com>"
    ));
}

#[test]
fn xlsx_formula_cached_text_number_and_iso_date_are_strictly_validated() {
    let styles = styles_xml(&[0, 49]);
    let valid_rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "code"),
                inline_cell("C1", "day"),
                inline_cell("D1", "when"),
                inline_cell("E1", "stamp"),
                inline_cell("F1", "offset"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" s=\"1\"><f>1+2</f><v>00123</v></c>".to_string(),
                "<c r=\"C2\" t=\"d\"><f>TODAY()</f><v>2024-06-15</v></c>".to_string(),
                "<c r=\"D2\" t=\"d\"><f>NOW()</f><v>2024-06-15T12:30:45</v></c>".to_string(),
                "<c r=\"E2\" t=\"d\"><f>NOW()</f><v>2024-02-29T12:30:45.123Z</v></c>".to_string(),
                "<c r=\"F2\" t=\"d\"><f>NOW()</f><v>2024-06-15T12:30:45+08:00</v></c>".to_string(),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&valid_rows))];
    let bytes = make_xlsx(false, false, &sheets, None, Some(&styles));
    let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
        .expect("valid numeric and ISO date formula caches parse");
    assert_eq!(
        table.rows[0].cells[1].value,
        CellValue::Text("00123".to_string())
    );
    assert_eq!(
        table.rows[0].cells[1].formula,
        FormulaStatus::ConfirmedValue {
            formula: "1+2".to_string(),
            value: "00123".to_string(),
        }
    );
    for (index, expected_iso) in [
        (2usize, "2024-06-15"),
        (3, "2024-06-15T12:30:45"),
        (4, "2024-02-29T12:30:45.123Z"),
        (5, "2024-06-15T12:30:45+08:00"),
    ] {
        assert_eq!(
            table.rows[0].cells[index].value,
            CellValue::Date {
                serial: None,
                iso: expected_iso.to_string(),
                system: None,
            }
        );
        assert!(matches!(
            &table.rows[0].cells[index].formula,
            FormulaStatus::ConfirmedValue { value, .. } if value == expected_iso
        ));
    }

    for bad_number in ["not-a-number", "NaN", "infinity", "1e999", "1,5", "0x10"] {
        let rows = [
            row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "code")]),
            row_xml(
                2,
                &[
                    inline_cell("A2", "alice@example.com"),
                    format!("<c r=\"B2\" s=\"1\"><f>1+2</f><v>{bad_number}</v></c>"),
                ],
            ),
        ];
        let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
        let bytes = make_xlsx(false, false, &sheets, None, Some(&styles));
        let error = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
            .expect_err("text-formatted numeric formula cache must be numeric");
        assert!(
            matches!(error, MailMergeError::InvalidXlsx(_)),
            "numeric formula cache {bad_number:?} must be rejected"
        );
    }

    for bad_date in [
        "not-a-date",
        "2024-06-15T",
        "2024-13-01",
        "2024-02-30",
        "2023-02-29",
        "0000-01-01",
        "2024-1-1",
        "2024-06-15 12:00:00",
        "2024-06-15Z",
        "2024-06-15T24:00:00",
        "2024-06-15T12:60:00",
        "2024-06-15T12:00:60",
        "2024-06-15T12:00:00.",
        "2024-06-15T12:00:00+24:00",
        "2024-06-15T12:00:00+08:60",
        "2024-06-15T12:00:00z",
    ] {
        let rows = [
            row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "when")]),
            row_xml(
                2,
                &[
                    inline_cell("A2", "alice@example.com"),
                    format!("<c r=\"B2\" t=\"d\"><f>TODAY()</f><v>{bad_date}</v></c>"),
                ],
            ),
        ];
        let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
        let bytes = make_xlsx(false, false, &sheets, None, Some(&styles));
        let error = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
            .expect_err("malformed ISO formula cache must be rejected");
        assert!(
            matches!(error, MailMergeError::InvalidXlsx(_)),
            "ISO date formula cache {bad_date:?} must be rejected"
        );
    }

    for bad_literal_date in ["not-a-date", "2024-02-30"] {
        let rows = [
            row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "when")]),
            row_xml(
                2,
                &[
                    inline_cell("A2", "alice@example.com"),
                    format!("<c r=\"B2\" t=\"d\"><v>{bad_literal_date}</v></c>"),
                ],
            ),
        ];
        let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
        let bytes = make_xlsx(false, false, &sheets, None, Some(&styles));
        let error = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
            .expect_err("malformed ISO literal date must be rejected");
        assert!(
            matches!(error, MailMergeError::InvalidXlsx(_)),
            "ISO literal date {bad_literal_date:?} must be rejected"
        );
    }
}

#[test]
fn preview_batch_bounds_retained_diagnostics_for_long_headers() {
    const COLUMN_COUNT: usize = 32;
    const ROW_COUNT: usize = 200;
    const LONG_HEADER_BYTES: usize = 16 * 1024;

    let headers: Vec<String> = (0..COLUMN_COUNT)
        .map(|column| {
            if column == 0 {
                "email".to_string()
            } else {
                let mut header = format!("h{column:02}");
                header.push_str(&"H".repeat(LONG_HEADER_BYTES - header.len()));
                header
            }
        })
        .collect();
    let mut rows = Vec::with_capacity(ROW_COUNT);
    for row_offset in 0..ROW_COUNT {
        let mut cells = Vec::with_capacity(COLUMN_COUNT);
        cells.push(Cell::literal_text(format!("user{row_offset}@example.com")));
        for _ in 1..COLUMN_COUNT {
            cells.push(Cell {
                value: CellValue::Empty,
                formula: FormulaStatus::FormulaError {
                    formula: "1/0".to_string(),
                    code: "#DIV/0!".to_string(),
                },
            });
        }
        rows.push(DataRow {
            row_index: row_offset + 2,
            cells,
        });
    }
    let table = DataTable {
        format: DataSourceFormat::Xlsx,
        version: DataVersion::from_bytes(b"bounded-diagnostics"),
        encoding: SourceEncoding::Utf8,
        sheet: Some("Recipients".to_string()),
        headers,
        rows,
    };
    let mapping = MergeMapping::new(
        "{{email}}",
        "email",
        vec![FieldMapping::new("email", "email", true)],
    )
    .expect("valid mapping");

    let outcomes = mapping.preview_batch(&table);
    assert_eq!(outcomes.len(), ROW_COUNT);
    let mut retained_string_bytes = 0usize;
    let mut retained_diagnostics = 0usize;
    let mut truncated = 0usize;
    let mut first_column_exact = false;
    for outcome in &outcomes {
        let PreviewOutcome::Blocked { row, diagnostics } = outcome else {
            panic!("row with formula errors must block");
        };
        for diagnostic in diagnostics {
            retained_diagnostics += 1;
            match diagnostic {
                RowDiagnostic::FormulaError {
                    column,
                    formula,
                    code,
                } => {
                    retained_string_bytes += column.len() + formula.len() + code.len();
                    if *row == 2
                        && column == &table.headers[1]
                        && formula == "1/0"
                        && code == "#DIV/0!"
                    {
                        first_column_exact = true;
                    }
                }
                RowDiagnostic::UnconfirmedFormula {
                    column,
                    formula,
                    reason,
                } => {
                    retained_string_bytes += column.len() + formula.len() + reason.len();
                }
                RowDiagnostic::MissingRequiredValue { field, column } => {
                    retained_string_bytes += field.len() + column.len();
                }
                RowDiagnostic::MissingPlaceholderField {
                    placeholder,
                    column,
                } => {
                    retained_string_bytes +=
                        placeholder.len() + column.as_ref().map_or(0, String::len);
                }
                RowDiagnostic::DuplicateRecipient { email, .. } => {
                    retained_string_bytes += email.len();
                }
                RowDiagnostic::InvalidEmailAddress { column, value } => {
                    retained_string_bytes += column.len() + value.len();
                }
                RowDiagnostic::RaggedRow { .. }
                | RowDiagnostic::ForeignRow { .. }
                | RowDiagnostic::OutputBudgetExceeded { .. } => {}
                RowDiagnostic::DiagnosticsTruncated { omitted } => {
                    truncated += *omitted;
                }
            }
        }
    }
    assert!(
        truncated > 0,
        "amplified diagnostics must be folded into truncation summaries"
    );
    assert!(
        first_column_exact,
        "diagnostics within budget must keep the exact column header"
    );
    assert!(
        retained_string_bytes <= 2 * 1024 * 1024,
        "retained diagnostic text must stay within the batch byte budget, got {retained_string_bytes}"
    );
    assert!(
        retained_diagnostics <= 16 * 1024 + ROW_COUNT,
        "retained diagnostic count must stay bounded, got {retained_diagnostics}"
    );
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

#[test]
fn xlsx_dense_row_materialization_is_bounded_before_allocation() {
    let header = row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "name")]);

    let empty_rows = [header.clone(), "<row r=\"2\"/>".to_string()];
    let bytes = custom_xlsx("", "", &empty_rows);
    let options = XlsxOptions {
        limits: TableLimits {
            max_materialized_bytes: 64,
            ..TableLimits::default()
        },
        ..XlsxOptions::new("Recipients")
    };
    let error = parse_xlsx(&bytes, &options).expect_err("dense empty row exceeds budget");
    assert_eq!(error.code(), "materialized_too_large");
    assert!(matches!(
        error,
        MailMergeError::MaterializedTooLarge {
            bytes,
            limit: 64
        } if bytes > 64
    ));

    let sparse_rows = [header, "<row r=\"2\"><c r=\"CV2\"/></row>".to_string()];
    let bytes = custom_xlsx("", "", &sparse_rows);
    let options = XlsxOptions {
        limits: TableLimits {
            max_materialized_bytes: 1024,
            ..TableLimits::default()
        },
        ..XlsxOptions::new("Recipients")
    };
    let error = parse_xlsx(&bytes, &options).expect_err("sparse wide row exceeds budget");
    assert_eq!(error.code(), "materialized_too_large");
    assert!(matches!(
        error,
        MailMergeError::MaterializedTooLarge {
            bytes,
            limit: 1024
        } if bytes > 1024
    ));
}

#[test]
fn xlsx_calc_mode_and_calc_on_save_mark_formula_caches_stale() {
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

    for (calc_pr, label) in [
        ("<calcPr calcMode=\"manual\"/>", "calcMode=manual"),
        ("<calcPr calcMode=\"autoNoTable\"/>", "calcMode=autoNoTable"),
        ("<calcPr calcOnSave=\"0\"/>", "calcOnSave=0"),
        ("<calcPr calcOnSave=\"false\"/>", "calcOnSave=false"),
    ] {
        let bytes = custom_xlsx(calc_pr, "", &rows);
        let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
            .expect("parse workbook with stale calculation settings");
        assert!(
            matches!(
                &table.rows[0].cells[1].formula,
                FormulaStatus::UnconfirmedFormula { formula, reason }
                    if formula == "1+1" && reason.contains("recalculation")
            ),
            "{label} must mark cached formulas unconfirmed under AcceptFreshCachedValues"
        );
    }

    let fresh_bytes = custom_xlsx("<calcPr calcMode=\"auto\" calcOnSave=\"1\"/>", "", &rows);
    let fresh =
        parse_xlsx(&fresh_bytes, &XlsxOptions::new("Recipients")).expect("parse fresh workbook");
    assert!(matches!(
        &fresh.rows[0].cells[1].formula,
        FormulaStatus::ConfirmedValue { formula, value }
            if formula == "1+1" && value == "2"
    ));

    for calc_pr in [
        "<calcPr calcMode=\"parallel\"/>",
        "<calcPr calcOnSave=\"sometimes\"/>",
    ] {
        let bytes = custom_xlsx(calc_pr, "", &rows);
        let error = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
            .expect_err("invalid calcPr attribute must fail closed");
        assert_eq!(error.code(), "invalid_xlsx");
        assert!(matches!(error, MailMergeError::InvalidXlsx(_)));
    }
}

#[test]
fn xlsx_row_index_increment_overflow_is_rejected() {
    let rows = [
        row_xml(1, &[inline_cell("A1", "email")]),
        "<row r=\"18446744073709551615\"></row>".to_string(),
        "<row></row>".to_string(),
    ];
    let bytes = custom_xlsx("", "", &rows);
    let error = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
        .expect_err("row index overflow must fail closed");
    assert_eq!(error.code(), "invalid_xlsx");
    assert!(matches!(
        error,
        MailMergeError::InvalidXlsx(message) if message.contains("row index overflow")
    ));
}

#[test]
fn preview_output_budget_blocks_repeated_placeholder_amplification_before_allocation() {
    // Single-row budget: one 64 KiB field repeated 16,384 times would render
    // ~1 GiB if allocated. The per-row charge must block before allocation.
    let long_value = "A".repeat(64 * 1024);
    let table = DataTable {
        format: DataSourceFormat::Csv,
        version: DataVersion::from_bytes(b"amplified-output"),
        encoding: SourceEncoding::Utf8,
        sheet: None,
        headers: vec!["email".to_string(), "name".to_string()],
        rows: vec![DataRow {
            row_index: 2,
            cells: vec![
                Cell::literal_text("alice@example.com"),
                Cell::literal_text(long_value.clone()),
            ],
        }],
    };
    let mapping = MergeMapping::new(
        "{{name}}".repeat(16_384),
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("name", "name", true),
        ],
    )
    .expect("valid amplified mapping");

    let record_outcome = mapping.preview_record(&table, &table.rows[0]);
    let PreviewOutcome::Blocked { row, diagnostics } = &record_outcome else {
        panic!("single-row output amplification must be blocked");
    };
    assert_eq!(*row, 2);
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code(), "output_budget_exceeded");
    assert!(
        matches!(
            &diagnostics[0],
            RowDiagnostic::OutputBudgetExceeded { bytes, limit }
                if *bytes > *limit && *limit == 512 * 1024
        ),
        "unexpected single-row diagnostic: {diagnostics:?}"
    );
    let batch_outcomes = mapping.preview_batch(&table);
    assert_eq!(batch_outcomes.len(), 1);
    assert!(
        matches!(
            &batch_outcomes[0],
            PreviewOutcome::Blocked { row: 2, diagnostics }
                if diagnostics.iter().any(|diagnostic| matches!(
                    diagnostic,
                    RowDiagnostic::OutputBudgetExceeded { bytes, limit }
                        if *bytes > *limit && *limit == 512 * 1024
                ))
        ),
        "batch preview must apply the same per-row budget: {batch_outcomes:?}"
    );
    assert!(mapping.render_valid_records(&table).is_empty());

    // Batch budget: 70 rows individually under the 512 KiB per-row limit would
    // cumulatively exceed the 32 MiB batch budget; later rows block while
    // earlier rows still preview.
    let row_value = "B".repeat(1_000);
    let mut csv = String::from("email,name\n");
    for index in 0..70 {
        csv.push_str(&format!("user{index}@example.com,{row_value}\n"));
    }
    let batch_table = parse_csv(csv.as_bytes(), &CsvOptions::default()).expect("70-row CSV parses");
    let batch_mapping = MergeMapping::new(
        "{{name}}".repeat(500),
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("name", "name", true),
        ],
    )
    .expect("valid batch amplification mapping");
    let outcomes = batch_mapping.preview_batch(&batch_table);
    assert_eq!(outcomes.len(), 70);
    let mut previews = 0usize;
    let mut blocked = 0usize;
    let mut rendered_bytes = 0usize;
    for outcome in &outcomes {
        match outcome {
            PreviewOutcome::Preview(preview) => {
                previews += 1;
                rendered_bytes += preview.rendered.len();
            }
            PreviewOutcome::Blocked { row, diagnostics } => {
                blocked += 1;
                assert_eq!(diagnostics.len(), 1);
                assert!(
                    matches!(
                        &diagnostics[0],
                        RowDiagnostic::OutputBudgetExceeded { bytes, limit }
                            if *bytes > *limit && *limit == 32 * 1024 * 1024
                    ),
                    "row {row} must be blocked by the batch budget: {diagnostics:?}"
                );
            }
        }
    }
    assert!(previews > 0, "rows within the batch budget still preview");
    assert!(blocked > 0, "rows past the batch budget must block");
    assert!(rendered_bytes <= 32 * 1024 * 1024);
    assert_eq!(blocked, 70 - previews);
    assert!(batch_mapping.render_valid_records(&batch_table).len() <= previews);
}

#[test]
fn xlsx_reused_long_custom_num_fmt_across_many_cell_xfs_parses_cleanly() {
    let long_format = format!("\"{}\"yyyy-mm-dd", "x".repeat(64 * 1024));
    let escaped_format = long_format.replace('"', "&quot;");
    const XF_COUNT: usize = 4_096;
    let mut styles = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><styleSheet xmlns=\"{SPREADSHEET_NS}\"><numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"{escaped_format}\"/></numFmts><cellXfs count=\"{XF_COUNT}\">"
    );
    for _ in 0..XF_COUNT {
        styles.push_str("<xf numFmtId=\"164\"/>");
    }
    styles.push_str("</cellXfs></styleSheet>");

    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "date"),
                inline_cell("C1", "last"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" s=\"1\"><v>45458</v></c>".to_string(),
                format!("<c r=\"C2\" s=\"{}\"><v>45459</v></c>", XF_COUNT - 1),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, Some(&styles));
    let started = std::time::Instant::now();
    let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
        .expect("reused long custom numFmt parses");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "custom numFmt classification must not rescan the format per xf entry"
    );
    assert_eq!(
        table.rows[0].cells[1].value,
        CellValue::Date {
            serial: Some("45458".to_string()),
            iso: "2024-06-15".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
    assert_eq!(
        table.rows[0].cells[2].value,
        CellValue::Date {
            serial: Some("45459".to_string()),
            iso: "2024-06-16".to_string(),
            system: Some(DateSystem::Excel1900),
        }
    );
}

#[test]
fn xlsx_rejects_duplicate_f_v_and_is_children_inside_cell() {
    for (label, cell_xml) in [
        ("f", "<c r=\"B2\"><f>1</f><f>2</f><v>3</v></c>"),
        ("v", "<c r=\"B2\"><v>1</v><v>2</v></c>"),
        (
            "is",
            "<c r=\"B2\" t=\"inlineStr\"><is><t>a</t></is><is><t>b</t></is></c>",
        ),
    ] {
        let rows = [
            row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "value")]),
            row_xml(
                2,
                &[inline_cell("A2", "alice@example.com"), cell_xml.to_string()],
            ),
        ];
        let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
        let bytes = make_xlsx(false, false, &sheets, None, None);
        let error = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
            .expect_err("duplicate cell child must fail closed");
        assert!(
            matches!(error, MailMergeError::InvalidXlsx(_)),
            "duplicate <{label}> must return InvalidXlsx, got {error:?}"
        );
        assert_eq!(error.code(), "invalid_xlsx");
    }
}

#[test]
fn preview_output_budget_blocks_distinct_placeholder_snapshot_amplification_before_allocation() {
    // 32,768 distinct placeholders mapped to one 32 KiB cell would clone
    // ~1 GiB into `snapshot` if values were cloned before checking the output
    // budget. Even with a tiny template, the per-row budget must fail closed
    // before allocating snapshot clones.
    let payload = "X".repeat(32 * 1024);
    let table = DataTable {
        format: DataSourceFormat::Csv,
        version: DataVersion::from_bytes(b"snapshot-amplified-output"),
        encoding: SourceEncoding::Utf8,
        sheet: None,
        headers: vec!["email".to_string(), "payload".to_string()],
        rows: vec![DataRow {
            row_index: 2,
            cells: vec![
                Cell::literal_text("alice@example.com"),
                Cell::literal_text(payload),
            ],
        }],
    };
    let mut fields = Vec::with_capacity(32_769);
    fields.push(FieldMapping::new("email", "email", true));
    for index in 0..32_768 {
        fields.push(FieldMapping::new(format!("f{index}"), "payload", true));
    }
    let mapping = MergeMapping::new("{{email}}", "email", fields).expect("valid snapshot mapping");

    let record_outcome = mapping.preview_record(&table, &table.rows[0]);
    assert!(
        matches!(
            &record_outcome,
            PreviewOutcome::Blocked { row: 2, diagnostics }
                if diagnostics.len() == 1
                    && matches!(
                        &diagnostics[0],
                        RowDiagnostic::OutputBudgetExceeded { bytes, limit }
                            if *bytes > *limit && *limit == 512 * 1024
                    )
        ),
        "single-row snapshot amplification must fail closed with OutputBudgetExceeded: {record_outcome:?}"
    );
    let batch_outcomes = mapping.preview_batch(&table);
    assert_eq!(batch_outcomes.len(), 1);
    assert!(
        matches!(
            &batch_outcomes[0],
            PreviewOutcome::Blocked { row: 2, diagnostics }
                if diagnostics.len() == 1
                    && matches!(
                        &diagnostics[0],
                        RowDiagnostic::OutputBudgetExceeded { bytes, limit }
                            if *bytes > *limit && *limit == 512 * 1024
                    )
        ),
        "batch preview must apply the same per-row snapshot budget: {batch_outcomes:?}"
    );
    assert!(mapping.render_valid_records(&table).is_empty());

    // Batch snapshot budget: 70 rows each under the 512 KiB per-row limit
    // (~480 KiB snapshot with a tiny rendered template) cumulatively exceed
    // the 32 MiB batch budget; later rows must block.
    let batch_payload = "Y".repeat(30 * 1024);
    let rows = (0..70)
        .map(|index| DataRow {
            row_index: index + 2,
            cells: vec![
                Cell::literal_text(format!("user{index}@example.com")),
                Cell::literal_text(batch_payload.clone()),
            ],
        })
        .collect();
    let batch_table = DataTable {
        format: DataSourceFormat::Csv,
        version: DataVersion::from_bytes(b"snapshot-batch-budget"),
        encoding: SourceEncoding::Utf8,
        sheet: None,
        headers: vec!["email".to_string(), "payload".to_string()],
        rows,
    };
    let mut batch_fields = Vec::with_capacity(17);
    batch_fields.push(FieldMapping::new("email", "email", true));
    for index in 0..16 {
        batch_fields.push(FieldMapping::new(format!("p{index}"), "payload", true));
    }
    let batch_mapping =
        MergeMapping::new("{{email}}", "email", batch_fields).expect("valid batch mapping");
    let outcomes = batch_mapping.preview_batch(&batch_table);
    assert_eq!(outcomes.len(), 70);
    let mut previews = 0usize;
    let mut blocked = 0usize;
    let mut total_bytes = 0usize;
    for outcome in &outcomes {
        match outcome {
            PreviewOutcome::Preview(preview) => {
                previews += 1;
                total_bytes += preview.recipient.len() + preview.rendered.len();
                for (key, value) in &preview.fields {
                    total_bytes += key.len() + value.len();
                }
            }
            PreviewOutcome::Blocked { row, diagnostics } => {
                blocked += 1;
                assert_eq!(diagnostics.len(), 1);
                assert!(
                    matches!(
                        &diagnostics[0],
                        RowDiagnostic::OutputBudgetExceeded { bytes, limit }
                            if *bytes > *limit && *limit == 32 * 1024 * 1024
                    ),
                    "row {row} must be blocked by the batch snapshot budget: {diagnostics:?}"
                );
            }
        }
    }
    assert!(previews > 0, "rows within the batch budget still preview");
    assert!(blocked > 0, "rows past the batch budget must block");
    assert!(total_bytes <= 32 * 1024 * 1024);
    assert_eq!(blocked, 70 - previews);
}

#[test]
fn xlsx_formula_range_demotes_confirmed_formula_cells_to_unconfirmed() {
    for kind in ["array", "shared"] {
        let si = if kind == "shared" { " si=\"0\"" } else { "" };
        let rows = [
            row_xml(
                1,
                &[
                    inline_cell("A1", "email"),
                    inline_cell("B1", "amount"),
                    inline_cell("C1", "outside"),
                ],
            ),
            row_xml(
                2,
                &[
                    inline_cell("A2", "alice@example.com"),
                    format!(
                        "<c r=\"B2\"><f t=\"{kind}\" ref=\"B2:B3\"{si}>SUM(1,2)</f><v>3</v></c>"
                    ),
                    "<c r=\"C2\"><f>4+5</f><v>9</v></c>".to_string(),
                ],
            ),
            row_xml(
                3,
                &[
                    inline_cell("A3", "bob@example.com"),
                    "<c r=\"B3\"><f>1+2</f><v>3</v></c>".to_string(),
                    "<c r=\"C3\"><f>6+7</f><v>13</v></c>".to_string(),
                ],
            ),
        ];
        let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
        let bytes = make_xlsx(false, false, &sheets, None, None);
        let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients"))
            .expect("parse formula range covering a confirmed formula cell");

        assert!(
            matches!(
                &table.rows[0].cells[2].formula,
                FormulaStatus::ConfirmedValue { formula, value }
                    if formula == "4+5" && value == "9"
            ),
            "{kind}: formula cell outside range must stay confirmed"
        );
        assert!(
            matches!(
                &table.rows[1].cells[2].formula,
                FormulaStatus::ConfirmedValue { formula, value }
                    if formula == "6+7" && value == "13"
            ),
            "{kind}: formula cell outside range on covered row must stay confirmed"
        );
        assert!(
            matches!(
                &table.rows[1].cells[1].formula,
                FormulaStatus::UnconfirmedFormula { formula, reason }
                    if formula == "SUM(1,2)" && reason.contains("formula range")
            ),
            "{kind}: confirmed formula cell inside range must be demoted to UnconfirmedFormula, got {:?}",
            table.rows[1].cells[1].formula
        );
        assert_eq!(table.rows[1].cells[1].value, CellValue::Empty);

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
            PreviewOutcome::Blocked { row: 2, .. }
        ));
        assert!(
            matches!(
                &outcomes[1],
                PreviewOutcome::Blocked { row: 3, diagnostics }
                    if diagnostics.iter().any(|diagnostic| matches!(
                        diagnostic,
                        RowDiagnostic::UnconfirmedFormula { column, .. } if column == "amount"
                    ))
            ),
            "{kind}: covered row must be blocked as UnconfirmedFormula, got {:?}",
            outcomes[1]
        );
        assert!(mapping.render_valid_records(&table).is_empty());
    }
}

#[test]
fn preview_output_budget_charges_snapshot_entry_overhead_for_empty_values() {
    // Astra P1: 1,500 distinct two-byte placeholders mapped to one empty
    // optional column across 10,000 recipients must hit the 32 MiB batch
    // output budget via per-entry BTreeMap structural overhead instead of
    // retaining 15 million entries.
    let mut fields = Vec::with_capacity(1_500);
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for index in 0..1_500 {
        let first = ALPHABET[index / ALPHABET.len()] as char;
        let second = ALPHABET[index % ALPHABET.len()] as char;
        let name = format!("{first}{second}");
        assert_eq!(name.len(), 2);
        fields.push(FieldMapping::new(name, "opt", false));
    }

    let rows: Vec<DataRow> = (0..10_000)
        .map(|index| DataRow {
            row_index: index + 2,
            cells: vec![
                Cell::literal_text(format!("r{index}@example.com")),
                Cell::empty(),
            ],
        })
        .collect();
    let table = DataTable {
        format: DataSourceFormat::Csv,
        version: DataVersion::from_bytes(b"empty-wide-snapshot-batch"),
        encoding: SourceEncoding::Utf8,
        sheet: None,
        headers: vec!["email".to_string(), "opt".to_string()],
        rows,
    };
    let mapping = MergeMapping::new("{{aa}}", "email", fields).expect("valid wide mapping");
    let outcomes = mapping.preview_batch(&table);
    assert_eq!(outcomes.len(), 10_000);
    let mut previews = 0usize;
    let mut blocked = 0usize;
    for outcome in &outcomes {
        match outcome {
            PreviewOutcome::Preview(_) => previews += 1,
            PreviewOutcome::Blocked { diagnostics, .. } => {
                blocked += 1;
                assert_eq!(diagnostics.len(), 1);
                assert!(
                    matches!(
                        &diagnostics[0],
                        RowDiagnostic::OutputBudgetExceeded { bytes, limit }
                            if *bytes > *limit && *limit == 32 * 1024 * 1024
                    ),
                    "wide empty snapshot row must block with batch OutputBudgetExceeded: {diagnostics:?}"
                );
            }
        }
    }
    assert!(
        previews > 0 && previews < 600,
        "expected per-entry overhead to cap previews well below 600 rows, got {previews}"
    );
    assert_eq!(blocked, 10_000 - previews);

    // Single row with 8,200 distinct empty placeholders also hits the 512 KiB
    // per-row budget before allocating the snapshot map.
    let mut row_fields = Vec::with_capacity(8_200);
    for index in 0..8_200 {
        row_fields.push(FieldMapping::new(format!("p{index}"), "opt", false));
    }
    let single_table = DataTable {
        format: DataSourceFormat::Csv,
        version: DataVersion::from_bytes(b"empty-wide-snapshot-row"),
        encoding: SourceEncoding::Utf8,
        sheet: None,
        headers: vec!["email".to_string(), "opt".to_string()],
        rows: vec![DataRow {
            row_index: 2,
            cells: vec![Cell::literal_text("alice@example.com"), Cell::empty()],
        }],
    };
    let single_mapping =
        MergeMapping::new("ok", "email", row_fields).expect("valid single-row wide mapping");
    let outcome = single_mapping.preview_record(&single_table, &single_table.rows[0]);
    assert!(
        matches!(
            &outcome,
            PreviewOutcome::Blocked { row: 2, diagnostics }
                if diagnostics.len() == 1
                    && matches!(
                        &diagnostics[0],
                        RowDiagnostic::OutputBudgetExceeded { bytes, limit }
                            if *bytes > *limit && *limit == 512 * 1024
                    )
        ),
        "single-row wide empty snapshot must block with per-row OutputBudgetExceeded: {outcome:?}"
    );
}

#[test]
fn xlsx_resolves_shared_strings_and_styles_via_workbook_relationships() {
    let custom_shared = shared_strings_xml(&["Alice Relocated"]);
    let decoy_shared = shared_strings_xml(&["WRONG DECOY"]);
    let custom_styles = styles_xml(&[0, 14]);
    let decoy_styles = styles_xml(&[0, 0]);
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "name"),
                inline_cell("C1", "date"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" t=\"s\"><v>0</v></c>".to_string(),
                "<c r=\"C2\" s=\"1\"><v>45458</v></c>".to_string(),
            ],
        ),
    ];
    let sheet_xml = worksheet_xml(&rows);
    let workbook_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><workbook xmlns=\"{SPREADSHEET_NS}\" xmlns:r=\"{OFFICE_REL_NS}\"><sheets><sheet name=\"Recipients\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>"
    );

    // 1. Transitional rels with relocated relative + absolute targets; decoys
    // at default xl/sharedStrings.xml and xl/styles.xml must be ignored.
    let transitional_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"{RELS_NS}\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings\" Target=\"custom/strings.xml\"/>\
<Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"/xl/custom/styles.xml\"/>\
</Relationships>"
    );
    let relocated_zip = build_zip(&[
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", transitional_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        ("xl/custom/strings.xml", custom_shared.as_bytes()),
        ("xl/custom/styles.xml", custom_styles.as_bytes()),
        ("xl/sharedStrings.xml", decoy_shared.as_bytes()),
        ("xl/styles.xml", decoy_styles.as_bytes()),
    ]);
    let table = parse_xlsx(&relocated_zip, &XlsxOptions::new("Recipients"))
        .expect("relocated parts resolve via workbook.xml.rels");
    assert_eq!(
        table.rows[0].cells[1].display_text().as_deref(),
        Some("Alice Relocated")
    );
    assert_eq!(
        table.rows[0].cells[2].display_text().as_deref(),
        Some("2024-06-15")
    );

    // 2. Strict OOXML relationship URIs also resolve.
    let strict_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"{RELS_NS}\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
<Relationship Id=\"rId2\" Type=\"http://purl.oclc.org/ooxml/officeDocument/relationships/sharedStrings\" Target=\"custom/strings.xml\"/>\
<Relationship Id=\"rId3\" Type=\"http://purl.oclc.org/ooxml/officeDocument/relationships/styles\" Target=\"custom/styles.xml\"/>\
</Relationships>"
    );
    let strict_zip = build_zip(&[
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", strict_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        ("xl/custom/strings.xml", custom_shared.as_bytes()),
        ("xl/custom/styles.xml", custom_styles.as_bytes()),
    ]);
    let strict_table =
        parse_xlsx(&strict_zip, &XlsxOptions::new("Recipients")).expect("strict rels resolve");
    assert_eq!(
        strict_table.rows[0].cells[1].display_text().as_deref(),
        Some("Alice Relocated")
    );
    assert_eq!(
        strict_table.rows[0].cells[2].display_text().as_deref(),
        Some("2024-06-15")
    );

    // 3. Missing declared relationship target fails closed even if default path exists.
    let missing_shared_zip = build_zip(&[
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", transitional_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        ("xl/custom/styles.xml", custom_styles.as_bytes()),
        ("xl/sharedStrings.xml", decoy_shared.as_bytes()),
    ]);
    let error = parse_xlsx(&missing_shared_zip, &XlsxOptions::new("Recipients"))
        .expect_err("missing declared sharedStrings target must fail closed");
    assert_eq!(
        error,
        MailMergeError::MissingPart("xl/custom/strings.xml".to_string())
    );

    let missing_styles_zip = build_zip(&[
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", transitional_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        ("xl/custom/strings.xml", custom_shared.as_bytes()),
        ("xl/styles.xml", decoy_styles.as_bytes()),
    ]);
    let error = parse_xlsx(&missing_styles_zip, &XlsxOptions::new("Recipients"))
        .expect_err("missing declared styles target must fail closed");
    assert_eq!(
        error,
        MailMergeError::MissingPart("xl/custom/styles.xml".to_string())
    );

    // 4. Duplicate/conflicting relationships fail closed.
    let dup_shared_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"{RELS_NS}\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings\" Target=\"custom/strings.xml\"/>\
<Relationship Id=\"rId3\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings\" Target=\"sharedStrings.xml\"/>\
</Relationships>"
    );
    let dup_zip = build_zip(&[
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", dup_shared_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        ("xl/custom/strings.xml", custom_shared.as_bytes()),
        ("xl/sharedStrings.xml", decoy_shared.as_bytes()),
    ]);
    let error = parse_xlsx(&dup_zip, &XlsxOptions::new("Recipients"))
        .expect_err("duplicate sharedStrings relationships must fail closed");
    assert!(matches!(error, MailMergeError::InvalidXlsx(_)));

    // 5. External TargetMode fails closed.
    let external_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"{RELS_NS}\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings\" Target=\"https://evil.example/strings.xml\" TargetMode=\"External\"/>\
</Relationships>"
    );
    let external_zip = build_zip(&[
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", external_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
    ]);
    let error = parse_xlsx(&external_zip, &XlsxOptions::new("Recipients"))
        .expect_err("external sharedStrings relationship must fail closed");
    assert!(matches!(error, MailMergeError::InvalidXlsx(_)));

    // 6. Traversal outside xl/*.xml fails closed.
    let traversal_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"{RELS_NS}\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
<Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"../../etc/styles.xml\"/>\
</Relationships>"
    );
    let traversal_zip = build_zip(&[
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", traversal_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
    ]);
    let error = parse_xlsx(&traversal_zip, &XlsxOptions::new("Recipients"))
        .expect_err("traversal styles relationship must fail closed");
    assert!(matches!(error, MailMergeError::InvalidXlsx(_)));

    // 7. Absent relationship must NOT fall back to hardcoded default paths.
    let no_extra_rels = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"{RELS_NS}\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
</Relationships>"
    );
    let unreferenced_shared_zip = build_zip(&[
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", no_extra_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes()),
        ("xl/sharedStrings.xml", decoy_shared.as_bytes()),
        ("xl/styles.xml", decoy_styles.as_bytes()),
    ]);
    let error = parse_xlsx(&unreferenced_shared_zip, &XlsxOptions::new("Recipients"))
        .expect_err("unreferenced xl/sharedStrings.xml must not be loaded");
    assert!(matches!(error, MailMergeError::InvalidXlsx(_)));

    let only_styled_rows = [
        row_xml(1, &[inline_cell("A1", "email"), inline_cell("B1", "date")]),
        row_xml(
            2,
            &[
                inline_cell("A2", "alice@example.com"),
                "<c r=\"B2\" s=\"1\"><v>45458</v></c>".to_string(),
            ],
        ),
    ];
    let unreferenced_styles_zip = build_zip(&[
        ("xl/workbook.xml", workbook_xml.as_bytes()),
        ("xl/_rels/workbook.xml.rels", no_extra_rels.as_bytes()),
        (
            "xl/worksheets/sheet1.xml",
            worksheet_xml(&only_styled_rows).as_bytes(),
        ),
        ("xl/styles.xml", custom_styles.as_bytes()),
    ]);
    let error = parse_xlsx(&unreferenced_styles_zip, &XlsxOptions::new("Recipients"))
        .expect_err("unreferenced xl/styles.xml must not be loaded");
    assert!(matches!(error, MailMergeError::InvalidXlsx(_)));
}

#[test]
fn xlsx_zero_padded_scientific_values_keep_exact_literals_and_formula_caches() {
    let styles = format!(
        r#"<styleSheet xmlns="{SPREADSHEET_NS}">
            <numFmts count="1"><numFmt numFmtId="164" formatCode="00000"/></numFmts>
            <cellXfs count="3"><xf numFmtId="0"/><xf numFmtId="164"/><xf numFmtId="49"/></cellXfs>
        </styleSheet>"#
    );
    let cases = [
        ("9007199254740993E0", None),
        ("-9007199254740993e0", None),
        ("9.007199254740992E+15", Some("9007199254740992")),
        ("9007199254740991.9E0", None),
        ("1.00000000000000001E0", None),
        ("1E-999", None),
        ("1E-99999999999999999999999", None),
        ("1E20", None),
        ("+1.20e1", Some("00012")),
        ("-12300E-2", Some("-00123")),
        ("-0.00E-999", Some("00000")),
        (".5e+1", Some("00005")),
        ("001200000000000000000000e-20", Some("00012")),
        ("9007199254740993", Some("9007199254740993")),
    ];
    let mut rows = vec![row_xml(
        1,
        &[
            inline_cell("A1", "email"),
            inline_cell("B1", "literal"),
            inline_cell("C1", "cached"),
            inline_cell("D1", "text"),
        ],
    )];
    for (offset, (raw, _)) in cases.iter().enumerate() {
        let i = offset + 2;
        rows.push(row_xml(
            i,
            &[
                inline_cell(&format!("A{i}"), &format!("row{i}@example.org")),
                format!(r#"<c r="B{i}" s="1"><v>{raw}</v></c>"#),
                format!(r#"<c r="C{i}" s="1" t="n"><f>B{i}</f><v>{raw}</v></c>"#),
                format!(r#"<c r="D{i}" s="2"><v>{raw}</v></c>"#),
            ],
        ));
    }
    let sheets = [("Recipients".into(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, Some(&styles));
    let table = parse_xlsx(&bytes, &XlsxOptions::new("Recipients")).expect("numeric identifiers");
    let mapping = MergeMapping::new(
        "{{literal}} {{cached}} {{text}}",
        "email",
        ["literal", "cached", "text"]
            .into_iter()
            .map(|name| FieldMapping::new(name, name, true))
            .collect(),
    )
    .expect("mapping");
    assert_eq!(table.rows.len(), cases.len());
    for (row, (raw, padded)) in table.rows.iter().zip(cases) {
        let display = padded.unwrap_or(raw);
        let expected = match padded {
            Some(value) => CellValue::Text(value.into()),
            None => CellValue::Number { raw: raw.into() },
        };
        assert_eq!(row.cells[1].value, expected, "{raw}");
        assert_eq!(row.cells[2].value, expected, "{raw}");
        assert_eq!(
            row.cells[2].formula,
            FormulaStatus::ConfirmedValue {
                formula: format!("B{}", row.row_index),
                value: display.into(),
            }
        );
        assert_eq!(row.cells[3].value, CellValue::Text(raw.into()));
        let PreviewOutcome::Preview(preview) = mapping.preview_record(&table, row) else {
            panic!("expected an isolated preview for {raw}");
        };
        assert_eq!(preview.rendered, format!("{display} {display} {raw}"));
    }
}

#[test]
fn xlsx_zero_padded_custom_number_formats_preserve_leading_zeros() {
    let styles = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><styleSheet xmlns=\"{SPREADSHEET_NS}\">\
<numFmts count=\"4\">\
<numFmt numFmtId=\"164\" formatCode=\"00000\"/>\
<numFmt numFmtId=\"165\" formatCode=\"00000;-00000;00000;@\"/>\
<numFmt numFmtId=\"166\" formatCode=\"00000;(00000)\"/>\
<numFmt numFmtId=\"167\" formatCode=\"0\"/>\
</numFmts>\
<cellXfs count=\"5\">\
<xf numFmtId=\"0\"/>\
<xf numFmtId=\"164\"/>\
<xf numFmtId=\"165\"/>\
<xf numFmtId=\"166\"/>\
<xf numFmtId=\"167\"/>\
</cellXfs>\
</styleSheet>"
    );
    let rows = [
        row_xml(
            1,
            &[
                inline_cell("A1", "email"),
                inline_cell("B1", "zip"),
                inline_cell("C1", "multi"),
                inline_cell("D1", "parens"),
                inline_cell("E1", "single_zero"),
            ],
        ),
        row_xml(
            2,
            &[
                inline_cell("A2", "a@example.com"),
                "<c r=\"B2\" s=\"1\"><v>123</v></c>".to_string(),
                "<c r=\"C2\" s=\"2\"><v>123</v></c>".to_string(),
                "<c r=\"D2\" s=\"3\"><v>123</v></c>".to_string(),
                "<c r=\"E2\" s=\"4\"><v>123</v></c>".to_string(),
            ],
        ),
        row_xml(
            3,
            &[
                inline_cell("A3", "b@example.com"),
                "<c r=\"B3\" s=\"1\"><v>-123</v></c>".to_string(),
                "<c r=\"C3\" s=\"2\"><v>-7</v></c>".to_string(),
                inline_cell("D3", "ok"),
                inline_cell("E3", "ok"),
            ],
        ),
        row_xml(
            4,
            &[
                inline_cell("A4", "c@example.com"),
                "<c r=\"B4\" s=\"1\"><v>123456</v></c>".to_string(),
                "<c r=\"C4\" s=\"2\"><v>0</v></c>".to_string(),
                inline_cell("D4", "ok"),
                inline_cell("E4", "ok"),
            ],
        ),
        row_xml(
            5,
            &[
                inline_cell("A5", "d@example.com"),
                "<c r=\"B5\" s=\"1\"><v>0</v></c>".to_string(),
                "<c r=\"C5\" s=\"2\"><v>-0.0</v></c>".to_string(),
                inline_cell("D5", "ok"),
                inline_cell("E5", "ok"),
            ],
        ),
        row_xml(
            6,
            &[
                inline_cell("A6", "e@example.com"),
                "<c r=\"B6\" s=\"1\"><v>123.0</v></c>".to_string(),
                "<c r=\"C6\" s=\"2\"><v>123.45</v></c>".to_string(),
                inline_cell("D6", "ok"),
                inline_cell("E6", "ok"),
            ],
        ),
        row_xml(
            7,
            &[
                inline_cell("A7", "f@example.com"),
                "<c r=\"B7\" s=\"1\"><f>123</f><v>123</v></c>".to_string(),
                "<c r=\"C7\" s=\"2\"><v>1.2E+2</v></c>".to_string(),
                inline_cell("D7", "ok"),
                inline_cell("E7", "ok"),
            ],
        ),
    ];
    let sheets = [("Recipients".to_string(), worksheet_xml(&rows))];
    let bytes = make_xlsx(false, false, &sheets, None, Some(&styles));
    let table =
        parse_xlsx(&bytes, &XlsxOptions::new("Recipients")).expect("parse zero-padded formats");

    // 00000: positive, negative, overflow without truncation, zero, decimal-zero, formula
    assert_eq!(
        table.rows[0].cells[1].value,
        CellValue::Text("00123".to_string())
    );
    assert_eq!(
        table.rows[1].cells[1].value,
        CellValue::Text("-00123".to_string())
    );
    assert_eq!(
        table.rows[2].cells[1].value,
        CellValue::Text("123456".to_string())
    );
    assert_eq!(
        table.rows[3].cells[1].value,
        CellValue::Text("00000".to_string())
    );
    assert_eq!(
        table.rows[4].cells[1].value,
        CellValue::Text("00123".to_string())
    );
    assert_eq!(
        table.rows[5].cells[1].value,
        CellValue::Text("00123".to_string())
    );
    assert!(matches!(
        &table.rows[5].cells[1].formula,
        FormulaStatus::ConfirmedValue { value, .. } if value == "00123"
    ));

    // Multi-section 00000;-00000;00000;@, negative zero, non-integer preserved, scientific int
    assert_eq!(
        table.rows[0].cells[2].value,
        CellValue::Text("00123".to_string())
    );
    assert_eq!(
        table.rows[1].cells[2].value,
        CellValue::Text("-00007".to_string())
    );
    assert_eq!(
        table.rows[2].cells[2].value,
        CellValue::Text("00000".to_string())
    );
    assert_eq!(
        table.rows[3].cells[2].value,
        CellValue::Text("00000".to_string())
    );
    assert_eq!(
        table.rows[4].cells[2].value,
        CellValue::Number {
            raw: "123.45".to_string()
        }
    );
    assert_eq!(
        table.rows[5].cells[2].value,
        CellValue::Text("00120".to_string())
    );

    // Unsupported parentheses negative section and single "0" stay General.
    assert_eq!(
        table.rows[0].cells[3].value,
        CellValue::Number {
            raw: "123".to_string()
        }
    );
    assert_eq!(
        table.rows[0].cells[4].value,
        CellValue::Number {
            raw: "123".to_string()
        }
    );

    // Preview merge preserves leading zeros.
    let mapping = MergeMapping::new(
        "ZIP={{zip}}",
        "email",
        vec![
            FieldMapping::new("email", "email", true),
            FieldMapping::new("zip", "zip", true),
        ],
    )
    .expect("valid mapping");
    let PreviewOutcome::Preview(preview) = mapping.preview_record(&table, &table.rows[0]) else {
        panic!("first row must preview");
    };
    assert_eq!(preview.rendered, "ZIP=00123");

    // Zero-padded width exceeding max_cell_bytes fails closed before allocation.
    let options = XlsxOptions {
        limits: TableLimits {
            max_cell_bytes: 4,
            ..TableLimits::default()
        },
        ..XlsxOptions::new("Recipients")
    };
    let error =
        parse_xlsx(&bytes, &options).expect_err("zero-padded output exceeding max_cell_bytes");
    assert!(matches!(error, MailMergeError::CellTooLarge { .. }));
}
