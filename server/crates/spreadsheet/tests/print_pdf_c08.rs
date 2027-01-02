//! Regression tests for C08 detail import and print-area PDF export (#1029).
//!
//! All inputs are synthetic strings or synthetic workbooks built through the
//! public API. No real user file is read.

mod support;

use std::collections::BTreeSet;

use setjoin_spreadsheet::print_pdf::{
    export_workbook_pdf, import_csv_to_workbook, parse_csv, CellKind, CellRange, ColumnKind,
    ColumnType, CsvDiagnosticKind, CsvImport, CsvOptions, ImportWarningKind, Margins, Orientation,
    OverflowKind, PageNumbering, PaperSize, PdfExport, PrintPdfError, PrintSettings, Scaling,
    SourceBinding, SourceEncoding,
};
use setjoin_spreadsheet::{CellAddr, CellFormat, CellValue, ExcelDate, Workbook};
use support::{a1, fixture, replace_part_text};

fn parse(input: &str, options: &CsvOptions) -> CsvImport {
    parse_csv(input.as_bytes(), options).expect("CSV should parse")
}

fn parse_err(input: &str, options: &CsvOptions) -> PrintPdfError {
    parse_csv(input.as_bytes(), options).expect_err("CSV must be rejected")
}

fn set_text(workbook: &mut Workbook, sheet: usize, address: &str, text: &str) {
    workbook
        .set_cell_value(sheet, a1(address), CellValue::Text(text.to_owned()))
        .expect("set text");
}

fn set_number(workbook: &mut Workbook, sheet: usize, address: &str, number: f64) {
    workbook
        .set_cell_value(sheet, a1(address), CellValue::Number(number))
        .expect("set number");
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle).is_some()
}

fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let mut count = 0;
    let mut index = 0;
    while index + needle.len() <= haystack.len() {
        if &haystack[index..index + needle.len()] == needle {
            count += 1;
            index += needle.len();
        } else {
            index += 1;
        }
    }
    count
}

fn pdf_streams(bytes: &[u8]) -> Vec<&[u8]> {
    let mut streams = Vec::new();
    let mut position = 0usize;
    while let Some(relative) = find_subslice(&bytes[position..], b"stream\n") {
        let start = position + relative + b"stream\n".len();
        let end_relative = find_subslice(&bytes[start..], b"\nendstream").expect("endstream");
        let end = start + end_relative;
        streams.push(&bytes[start..end]);
        position = end + b"\nendstream".len();
    }
    streams
}

fn assert_valid_pdf_structure(bytes: &[u8], expected_pages: usize) -> Vec<Vec<u8>> {
    assert!(bytes.starts_with(b"%PDF-1.4\n"), "missing PDF header");
    assert!(bytes.ends_with(b"%%EOF\n"), "missing %%EOF");

    let startxref_relative =
        find_subslice(bytes, b"startxref\n").expect("startxref marker must exist");
    let tail = &bytes[startxref_relative + b"startxref\n".len()..];
    let line_end = tail
        .iter()
        .position(|byte| *byte == b'\n')
        .expect("startxref line terminator");
    let xref_offset: usize = std::str::from_utf8(&tail[..line_end])
        .expect("startxref offset is ASCII")
        .parse()
        .expect("startxref offset is numeric");
    assert!(
        bytes[xref_offset..].starts_with(b"xref\n"),
        "startxref must point at xref"
    );

    let after_xref = &bytes[xref_offset + b"xref\n".len()..];
    let header_end = after_xref
        .iter()
        .position(|byte| *byte == b'\n')
        .expect("xref subsection header");
    let header = std::str::from_utf8(&after_xref[..header_end]).expect("ASCII xref header");
    let mut parts = header.split_whitespace();
    assert_eq!(parts.next(), Some("0"));
    let entry_count: usize = parts.next().expect("entry count").parse().expect("numeric");
    // Catalog, Pages, four fonts, Info object, then two objects per page.
    assert_eq!(entry_count, 8 + expected_pages * 2);

    let mut cursor = xref_offset + b"xref\n".len() + header_end + 1;
    assert_eq!(&bytes[cursor..cursor + 20], b"0000000000 65535 f \n");
    cursor += 20;
    let mut object_offsets: Vec<usize> = Vec::new();
    for object_number in 1..entry_count {
        let entry = &bytes[cursor..cursor + 20];
        assert_eq!(entry.len(), 20);
        assert_eq!(&entry[10..11], b" ");
        assert_eq!(&entry[16..17], b" ");
        assert_eq!(&entry[17..18], b"n");
        assert_eq!(&entry[18..20], b" \n");
        let offset: usize = std::str::from_utf8(&entry[..10])
            .expect("ASCII offset")
            .parse()
            .expect("numeric offset");
        let expected = format!("{object_number} 0 obj\n");
        assert!(
            bytes[offset..].starts_with(expected.as_bytes()),
            "xref entry {object_number} points at the wrong object"
        );
        object_offsets.push(offset);
        cursor += 20;
    }
    assert!(
        bytes[cursor..].starts_with(b"trailer\n"),
        "xref table followed by trailer"
    );
    assert!(contains_bytes(
        &bytes[cursor..],
        format!("/Size {entry_count}").as_bytes()
    ));
    assert!(
        contains_bytes(&bytes[cursor..], b"/Info 7 0 R"),
        "trailer must reference the Info object"
    );
    assert!(
        contains_bytes(bytes, b"7 0 obj\n<< /Producer "),
        "Info object must carry Producer metadata"
    );
    assert!(contains_bytes(bytes, b"/Subject "));
    assert!(contains_bytes(bytes, b"/Keywords "));
    assert_eq!(
        count_occurrences(bytes, b"/Type /Page "),
        expected_pages,
        "page object count must match"
    );
    assert!(contains_bytes(
        bytes,
        format!("/Count {expected_pages}").as_bytes()
    ));
    // Every stream object's /Length must match the exact bytes up to
    // `endstream`, and content streams must be one per page.
    for (index, &offset) in object_offsets.iter().enumerate() {
        let end = object_offsets.get(index + 1).copied().unwrap_or(cursor);
        let object = &bytes[offset..end];
        let Some(stream_relative) = find_subslice(object, b"\nstream\n") else {
            continue;
        };
        let dictionary = &object[..stream_relative];
        let length_relative =
            find_subslice(dictionary, b"/Length ").expect("stream dictionary has /Length");
        let length_start = length_relative + b"/Length ".len();
        let length_end = dictionary[length_start..]
            .iter()
            .position(|byte| !byte.is_ascii_digit())
            .expect("terminated length")
            + length_start;
        let length: usize = std::str::from_utf8(&dictionary[length_start..length_end])
            .expect("ASCII length")
            .parse()
            .expect("numeric length");
        let data_start = stream_relative + b"\nstream\n".len();
        let data_end = data_start + length;
        assert!(
            object.len() >= data_end + b"\nendstream".len(),
            "stream length runs past object end"
        );
        assert_eq!(
            &object[data_end..data_end + b"\nendstream".len()],
            b"\nendstream"
        );
    }
    let streams = pdf_streams(bytes);
    assert_eq!(streams.len(), expected_pages, "one content stream per page");
    streams.into_iter().map(<[u8]>::to_vec).collect()
}

fn default_settings() -> PrintSettings {
    PrintSettings {
        sheet_name: Some("Sheet1".to_owned()),
        page_numbering: PageNumbering::None,
        ..PrintSettings::default()
    }
}

fn export(workbook: &Workbook, settings: &PrintSettings) -> PdfExport {
    export_workbook_pdf(workbook, settings).expect("PDF export should succeed")
}

fn utf16_bytes(text: &str, little_endian: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    if little_endian {
        bytes.extend_from_slice(&[0xFF, 0xFE]);
    } else {
        bytes.extend_from_slice(&[0xFE, 0xFF]);
    }
    for unit in text.encode_utf16() {
        if little_endian {
            bytes.extend_from_slice(&unit.to_le_bytes());
        } else {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
    }
    bytes
}

fn pdf_utf16be_hex(text: &str) -> String {
    let mut hex = String::from("FEFF");
    for unit in text.encode_utf16() {
        hex.push_str(&format!("{unit:04X}"));
    }
    hex
}

// ---------------------------------------------------------------------------
// CSV / detail importer
// ---------------------------------------------------------------------------

#[test]
fn csv_comma_quoting_bom_and_crlf_follow_rfc4180() {
    let mut input = vec![0xEF, 0xBB, 0xBF];
    input.extend_from_slice(
        b"Name,Note,Amount\r\n\"Alice, A.\",\"He said \"\"hi\"\"\",10\r\nBob,\"line1\r\nline2\",20.5\r\n",
    );
    let options = CsvOptions::new(b',').expect("comma delimiter");
    let import = parse_csv(&input, &options).expect("quoted CSV should parse");

    assert_eq!(import.encoding, SourceEncoding::Utf8Bom);
    assert_eq!(import.delimiter, b',');
    assert!(import.has_header);
    assert_eq!(import.headers, vec!["Name", "Note", "Amount"]);
    assert_eq!(import.row_count(), 2);
    assert_eq!(import.column_count(), 3);
    assert!(import.warnings.is_empty());

    let first = &import.rows[0];
    assert_eq!(first.source_row, 2);
    assert_eq!(first.cells[0].raw, "Alice, A.");
    assert_eq!(first.cells[0].kind, CellKind::Text);
    assert_eq!(first.cells[1].raw, "He said \"hi\"");
    assert_eq!(first.cells[2].kind, CellKind::Integer);
    assert_eq!(first.cells[2].value, CellValue::Number(10.0));

    let second = &import.rows[1];
    assert_eq!(second.source_row, 3);
    assert_eq!(second.cells[1].raw, "line1\nline2");
    assert_eq!(second.cells[2].kind, CellKind::Decimal);
    assert_eq!(second.cells[2].value, CellValue::Number(20.5));

    // TRAILING NEWLINE does not create an extra empty row.
    assert_eq!(import.columns[0].inferred, ColumnKind::Text);
    assert_eq!(import.columns[2].inferred, ColumnKind::Decimal);
    assert_eq!(import.columns[2].samples, vec!["10", "20.5"]);
}

#[test]
fn csv_supports_explicit_semicolon_and_tab_delimiters() {
    let semicolon = CsvOptions::semicolon();
    let import = parse("name;value\r\nfoo;1\r\nbar;2\r\n", &semicolon);
    assert_eq!(import.delimiter, b';');
    assert_eq!(import.headers, vec!["name", "value"]);
    assert_eq!(import.row_count(), 2);
    assert_eq!(import.rows[0].cells[1].value, CellValue::Number(1.0));

    let tab = CsvOptions::tab();
    let import = parse("name\tvalue\nfoo\t1\nbar\t2\n", &tab);
    assert_eq!(import.delimiter, b'\t');
    assert_eq!(import.headers, vec!["name", "value"]);
    assert_eq!(import.rows[1].cells[0].raw, "bar");
    assert_eq!(import.rows[1].cells[1].value, CellValue::Number(2.0));

    let apostrophe = CsvOptions::new(b'\'').expect("apostrophe delimiter");
    let import = parse("name'value\nfoo'1\n", &apostrophe);
    assert_eq!(import.headers, vec!["name", "value"]);
    assert_eq!(import.rows[0].cells[1].value, CellValue::Number(1.0));
}

#[test]
fn csv_rejects_invalid_delimiter_options() {
    for delimiter in [b'"', b'\n', b'\r', 0, b' ', 0x7F, 0x80, 0xE9] {
        let error = CsvOptions::new(delimiter).expect_err("invalid delimiter must be rejected");
        assert!(
            matches!(error, PrintPdfError::Invalid(_)),
            "delimiter 0x{delimiter:02X} gave {error:?}"
        );
    }
}

#[test]
fn csv_decodes_utf16_boms_and_rejects_unsupported_encodings() {
    let options = CsvOptions::semicolon();
    for little_endian in [true, false] {
        let bytes = utf16_bytes("name;value\r\ncafé;1\r\n", little_endian);
        let import = parse_csv(&bytes, &options).expect("UTF-16 BOM input should decode");
        assert_eq!(
            import.encoding,
            if little_endian {
                SourceEncoding::Utf16Le
            } else {
                SourceEncoding::Utf16Be
            }
        );
        assert_eq!(import.headers, vec!["name", "value"]);
        assert_eq!(import.rows[0].cells[0].raw, "café");
        assert_eq!(import.rows[0].cells[1].value, CellValue::Number(1.0));
    }

    // UTF-32 BOM is outside the supported encodings.
    let utf32 = [0xFF, 0xFE, 0x00, 0x00, b'a', 0, 0, 0];
    let error = parse_csv(&utf32, &options).expect_err("UTF-32 must be rejected");
    match error {
        PrintPdfError::Csv(diagnostic) => {
            assert_eq!(diagnostic.kind, CsvDiagnosticKind::Encoding);
            assert_eq!(diagnostic.row, 0);
            assert_eq!(diagnostic.column, 0);
        }
        other => panic!("expected CSV Encoding diagnostic, got {other:?}"),
    }

    // Odd UTF-16LE byte count.
    let odd = [0xFF, 0xFE, b'a'];
    let error = parse_csv(&odd, &options).expect_err("odd UTF-16 must be rejected");
    assert!(matches!(
        error,
        PrintPdfError::Csv(diagnostic) if diagnostic.kind == CsvDiagnosticKind::Encoding
    ));

    // Invalid UTF-8 reports the row/column of the bad byte.
    let invalid = [b'a', 0xFF, b'\n'];
    let error = parse_csv(&invalid, &options).expect_err("invalid UTF-8 must be rejected");
    match error {
        PrintPdfError::Csv(diagnostic) => {
            assert_eq!(diagnostic.kind, CsvDiagnosticKind::Encoding);
            assert_eq!(diagnostic.row, 1);
            assert_eq!(diagnostic.column, 2);
        }
        other => panic!("expected CSV Encoding diagnostic, got {other:?}"),
    }
}

#[test]
fn csv_handles_quoted_newlines_escaped_quotes_and_empty_fields() {
    let options = CsvOptions::comma().with_header(false);
    let import = parse("\"a,b\",\"c\"\"d\",\"\"\n\"1\",\"x\ny\",\"z\"\n", &options);
    assert_eq!(import.row_count(), 2);
    assert_eq!(import.column_count(), 3);
    assert_eq!(import.headers, vec!["Column 1", "Column 2", "Column 3"]);

    let first = &import.rows[0];
    assert_eq!(first.cells[0].raw, "a,b");
    assert_eq!(first.cells[1].raw, "c\"d");
    assert_eq!(first.cells[2].kind, CellKind::Empty);
    assert_eq!(first.cells[2].value, CellValue::Empty);

    let second = &import.rows[1];
    assert_eq!(second.source_row, 2);
    assert_eq!(second.cells[0].kind, CellKind::Integer);
    assert_eq!(second.cells[1].raw, "x\ny");
    assert_eq!(second.cells[2].raw, "z");
}

#[test]
fn csv_handles_empty_input_and_blank_lines() {
    let options = CsvOptions::comma();
    let empty = parse("", &options);
    assert_eq!(empty.encoding, SourceEncoding::Utf8);
    assert!(empty.headers.is_empty());
    assert!(empty.rows.is_empty());
    assert!(empty.columns.is_empty());
    let workbook = empty.to_workbook("Empty").expect("empty workbook");
    assert_eq!(workbook.sheet_count(), 1);
    assert_eq!(workbook.sheet(0).expect("sheet").cell_count(), 0);

    // A single blank line is one record with one empty field, not zero rows.
    let blank = parse("\n", &CsvOptions::comma().with_header(false));
    assert_eq!(blank.row_count(), 1);
    assert_eq!(blank.column_count(), 1);
    assert_eq!(blank.rows[0].cells[0].kind, CellKind::Empty);
}

#[test]
fn csv_formula_injection_is_literal_text_by_default() {
    let options = CsvOptions::semicolon();
    let input = "item;expr\n\
                 calc;=SUM(A1:A2)\n\
                 cmd;+cmd|' /C calc'!A0\n\
                 at;@SUM(A1)\n\
                 minus;-2+3\n\
                 neg;-42\n\
                 lead; =1+1\n";
    let import = parse(input, &options);

    let calc = &import.rows[0].cells[1];
    assert_eq!(calc.kind, CellKind::Text);
    assert_eq!(calc.value, CellValue::Text("=SUM(A1:A2)".to_owned()));
    assert!(calc.formula.is_none());

    for (row_index, expected_raw) in [
        (1usize, "+cmd|' /C calc'!A0"),
        (2, "@SUM(A1)"),
        (3, "-2+3"),
        (5, " =1+1"),
    ] {
        let cell = &import.rows[row_index].cells[1];
        assert_eq!(cell.kind, CellKind::Text, "row {row_index}");
        assert_eq!(cell.raw, expected_raw);
        assert!(cell.formula.is_none());
    }
    let negative = &import.rows[4].cells[1];
    assert_eq!(negative.kind, CellKind::Integer);
    assert_eq!(negative.value, CellValue::Number(-42.0));

    let warning_pairs: Vec<(usize, usize, ImportWarningKind)> = import
        .warnings
        .iter()
        .map(|warning| (warning.row, warning.column, warning.kind))
        .collect();
    assert_eq!(
        warning_pairs,
        vec![
            (2, 2, ImportWarningKind::FormulaInjectionDisabled),
            (3, 2, ImportWarningKind::FormulaInjectionRisk),
            (4, 2, ImportWarningKind::FormulaInjectionRisk),
            (5, 2, ImportWarningKind::FormulaInjectionRisk),
            (7, 2, ImportWarningKind::FormulaInjectionRisk),
        ]
    );
    assert_eq!(import.columns[1].formula_text_cells, 5);
    assert_eq!(import.columns[1].inferred, ColumnKind::Mixed);

    // The literal text survives conversion into a workbook.
    let workbook = import.to_workbook("Safe").expect("workbook");
    let cell = workbook.cell(0, a1("B2")).expect("B2 cell");
    assert_eq!(cell.value, CellValue::Text("=SUM(A1:A2)".to_owned()));
    assert!(cell.formula.is_none());
}

#[test]
fn csv_preview_warns_on_quoted_prefixes_even_with_formula_opt_in() {
    for raw in ["\u{feff} \u{200b}@text", "＝1", "\nplain", " \tplain"] {
        let input = format!("field\n\"{raw}\"\n");
        let import = parse(&input, &CsvOptions::comma().with_allow_formulas(true));
        assert_eq!(import.columns[0].formula_text_cells, 1);
        assert_eq!(import.warnings.len(), 1);
        assert_eq!(
            import.warnings[0].kind,
            ImportWarningKind::FormulaInjectionRisk
        );
        let cell = &import.rows[0].cells[0];
        assert_eq!(cell.value, CellValue::Text(raw.to_owned()));
        assert!(cell.formula.is_none());
    }
}

#[test]
fn csv_formula_limit_counts_the_normalized_body() {
    let options = CsvOptions::comma().with_allow_formulas(true);
    let body = format!("1{}+1", " ".repeat(8_189));
    let import = parse(&format!("formula\n\"={body}\"\n"), &options);
    let book = import.to_workbook("Calc").expect("formula at limit");
    let cell = book.cell(0, a1("A2")).expect("formula cell");
    assert_eq!(cell.formula.as_deref(), Some(body.as_str()));
    assert!(matches!(
        parse_err(&format!("formula\n\"={body}0\"\n"), &options),
        PrintPdfError::Csv(diagnostic) if diagnostic.kind == CsvDiagnosticKind::TypeConversion
    ));
}

#[test]
fn csv_formula_opt_in_imports_formula_and_workbook_holds_it() {
    let options = CsvOptions::comma().with_allow_formulas(true);
    let import = parse("id,formula\n1,=B2*2\n", &options);
    let formula_cell = &import.rows[0].cells[1];
    assert_eq!(formula_cell.kind, CellKind::Formula);
    assert_eq!(formula_cell.value, CellValue::Empty);
    assert_eq!(formula_cell.formula.as_deref(), Some("=B2*2"));
    assert_eq!(import.columns[1].inferred, ColumnKind::Formula);
    assert!(import.warnings.is_empty());

    let workbook = import.to_workbook("Calc").expect("workbook");
    let cell = workbook.cell(0, a1("B2")).expect("B2 formula cell");
    assert_eq!(cell.formula.as_deref(), Some("B2*2"));
    assert!(cell.value.is_empty());
    assert!(cell.cached.is_none());

    // An empty formula and an over-long formula are rejected with diagnostics.
    let empty_formula = parse_err("id,formula\n1,=\n", &options);
    assert!(matches!(
        empty_formula,
        PrintPdfError::Csv(diagnostic)
            if diagnostic.kind == CsvDiagnosticKind::TypeConversion
                && diagnostic.row == 2
                && diagnostic.column == 2
    ));
    let overlong = format!("id,formula\n1,={}\n", "A".repeat(8_193));
    let error = parse_csv(overlong.as_bytes(), &options).expect_err("overlong formula");
    assert!(matches!(
        error,
        PrintPdfError::Csv(diagnostic)
            if diagnostic.kind == CsvDiagnosticKind::TypeConversion
                && diagnostic.row == 2
                && diagnostic.column == 2
    ));
}

#[test]
fn csv_preserves_leading_zeros_and_infers_dates_numbers_and_text() {
    let input = "zip,amount,day,flag,qty\n00123,12.50,2026-12-23,TRUE,-42\n";
    let import = parse(input, &CsvOptions::comma());
    assert_eq!(import.rows[0].cells[0].kind, CellKind::Text);
    assert_eq!(
        import.rows[0].cells[0].value,
        CellValue::Text("00123".to_owned())
    );
    assert_eq!(import.columns[0].leading_zeros_preserved, 1);
    assert_eq!(import.columns[0].inferred, ColumnKind::Text);

    assert_eq!(import.rows[0].cells[1].kind, CellKind::Decimal);
    assert_eq!(import.rows[0].cells[1].value, CellValue::Number(12.5));
    assert_eq!(import.rows[0].cells[2].kind, CellKind::Date);
    match &import.rows[0].cells[2].value {
        CellValue::Date(date) => assert_eq!(date.to_ymd(), Some((2026, 12, 23))),
        other => panic!("expected date, got {other:?}"),
    }
    // Auto mode keeps TRUE as text; booleans require an explicit column type.
    assert_eq!(import.rows[0].cells[3].kind, CellKind::Text);
    assert_eq!(import.rows[0].cells[4].kind, CellKind::Integer);
    assert_eq!(import.rows[0].cells[4].value, CellValue::Number(-42.0));
    assert!(import.warnings.is_empty());
}

#[test]
fn csv_explicit_column_types_override_inference() {
    let input = "zip,amount,day,flag,qty\n00123,12.50,2026-12-23,TRUE,-42\n";
    let options = CsvOptions::comma().with_column_types(vec![
        ColumnType::Text,
        ColumnType::Number,
        ColumnType::Date,
        ColumnType::Boolean,
        ColumnType::Integer,
    ]);
    let import = parse(input, &options);
    let cells = &import.rows[0].cells;
    assert_eq!(cells[0].kind, CellKind::Text);
    assert_eq!(cells[0].value, CellValue::Text("00123".to_owned()));
    assert_eq!(cells[1].kind, CellKind::Decimal);
    assert_eq!(cells[1].value, CellValue::Number(12.5));
    assert_eq!(cells[2].kind, CellKind::Date);
    assert_eq!(cells[3].kind, CellKind::Boolean);
    assert_eq!(cells[3].value, CellValue::Boolean(true));
    assert_eq!(cells[4].kind, CellKind::Integer);
    assert_eq!(cells[4].value, CellValue::Number(-42.0));

    assert_eq!(import.columns[0].declared_type, ColumnType::Text);
    assert_eq!(import.columns[1].declared_type, ColumnType::Number);
    assert_eq!(import.columns[3].inferred, ColumnKind::Boolean);
    assert!(import.warnings.is_empty());

    // An explicit Number column parses leading zeros numerically.
    let numeric = parse(
        "qty\n00123\n",
        &CsvOptions::comma().with_column_types(vec![ColumnType::Number]),
    );
    assert_eq!(numeric.rows[0].cells[0].kind, CellKind::Integer);
    assert_eq!(numeric.rows[0].cells[0].value, CellValue::Number(123.0));
    assert_eq!(numeric.columns[0].leading_zeros_preserved, 0);

    // Datetime form is also accepted for Date columns.
    let datetime = parse(
        "when\n2026-12-23 12:30:00\n",
        &CsvOptions::comma().with_column_types(vec![ColumnType::Date]),
    );
    match &datetime.rows[0].cells[0].value {
        CellValue::Date(date) => {
            assert_eq!(date.to_ymd_hms(), Some((2026, 12, 23, 12, 30, 0)));
        }
        other => panic!("expected datetime, got {other:?}"),
    }
}

#[test]
fn csv_type_conversion_errors_have_row_and_column() {
    let integer = CsvOptions::comma().with_column_types(vec![ColumnType::Integer]);
    let error = parse_err("n\nabc\n", &integer);
    assert!(matches!(
        error,
        PrintPdfError::Csv(diagnostic)
            if diagnostic.kind == CsvDiagnosticKind::TypeConversion
                && diagnostic.row == 2
                && diagnostic.column == 1
    ));

    let float_integer = parse_err("n\n1.5\n", &integer);
    assert!(matches!(
        float_integer,
        PrintPdfError::Csv(diagnostic) if diagnostic.kind == CsvDiagnosticKind::TypeConversion
    ));

    let too_large = parse_err("n\n9007199254740992\n", &integer);
    assert!(matches!(
        too_large,
        PrintPdfError::Csv(diagnostic)
            if diagnostic.kind == CsvDiagnosticKind::TypeConversion
                && diagnostic.row == 2
    ));

    let date = CsvOptions::comma().with_column_types(vec![ColumnType::Date]);
    let error = parse_err("d\n2026-02-30\n", &date);
    assert!(matches!(
        error,
        PrintPdfError::Csv(diagnostic)
            if diagnostic.kind == CsvDiagnosticKind::TypeConversion
                && diagnostic.row == 2
                && diagnostic.column == 1
    ));

    let boolean =
        CsvOptions::comma().with_column_types(vec![ColumnType::Text, ColumnType::Boolean]);
    let error = parse_err("a,b\nx,maybe\n", &boolean);
    assert!(matches!(
        error,
        PrintPdfError::Csv(diagnostic)
            if diagnostic.kind == CsvDiagnosticKind::TypeConversion
                && diagnostic.row == 2
                && diagnostic.column == 2
    ));

    let number = CsvOptions::comma().with_column_types(vec![ColumnType::Number]);
    for bad in ["1e999", "NaN", "inf", "1,2"] {
        let input = format!("n\n\"{bad}\"\n");
        let error = parse_err(&input, &number);
        assert!(
            matches!(&error, PrintPdfError::Csv(diagnostic) if diagnostic.kind == CsvDiagnosticKind::TypeConversion),
            "{bad:?} should not parse as finite number: {error:?}"
        );
    }
}

#[test]
fn csv_auto_preserves_oversized_numbers_as_text_with_warning() {
    let import = parse("id,zip\n12345678901234567890,007\n", &CsvOptions::comma());
    let oversized = &import.rows[0].cells[0];
    assert_eq!(oversized.kind, CellKind::Text);
    assert_eq!(
        oversized.value,
        CellValue::Text("12345678901234567890".to_owned())
    );
    assert_eq!(import.columns[0].inferred, ColumnKind::Text);
    assert_eq!(
        import.rows[0].cells[1].value,
        CellValue::Text("007".to_owned())
    );
    assert_eq!(import.columns[1].leading_zeros_preserved, 1);

    let warnings: Vec<(usize, usize, ImportWarningKind)> = import
        .warnings
        .iter()
        .map(|warning| (warning.row, warning.column, warning.kind))
        .collect();
    assert_eq!(warnings, vec![(2, 1, ImportWarningKind::NumberKeptAsText)]);
}

#[test]
fn csv_ragged_rows_rejected_by_default_and_padded_when_allowed() {
    let strict = CsvOptions::comma();
    let error = parse_err("a,b,c\n1,2\n", &strict);
    assert!(matches!(
        error,
        PrintPdfError::Csv(diagnostic)
            if diagnostic.kind == CsvDiagnosticKind::RaggedRow
                && diagnostic.row == 2
                && diagnostic.column == 3
    ));

    let too_many = parse_err("a,b\n1,2,3\n", &strict);
    assert!(matches!(
        too_many,
        PrintPdfError::Csv(diagnostic)
            if diagnostic.kind == CsvDiagnosticKind::RaggedRow
                && diagnostic.row == 2
                && diagnostic.column == 3
    ));

    let lenient = CsvOptions::comma().with_allow_ragged(true);
    let import = parse("a,b,c\n1,2\n4,5,6,7\n", &lenient);
    assert_eq!(import.column_count(), 4);
    assert_eq!(import.headers, vec!["a", "b", "c", ""]);
    assert_eq!(import.columns[3].header, "Column 4");
    assert_eq!(import.rows[0].cells.len(), 4);
    assert_eq!(import.rows[0].cells[2].kind, CellKind::Empty);
    assert_eq!(import.rows[0].cells[3].kind, CellKind::Empty);
    assert_eq!(import.rows[1].cells[3].raw, "7");
    assert_eq!(import.columns[3].inferred, ColumnKind::Integer);
}

#[test]
fn csv_enforces_row_column_field_and_input_bounds() {
    let mut row_limited = CsvOptions::comma();
    row_limited.max_rows = 2;
    let error = parse_err("a\n1\n2\n3\n", &row_limited);
    match error {
        PrintPdfError::Csv(diagnostic) => {
            assert_eq!(diagnostic.kind, CsvDiagnosticKind::RowLimit);
            assert_eq!(diagnostic.row, 4);
            assert_eq!(diagnostic.column, 1);
        }
        other => panic!("expected row limit, got {other:?}"),
    }

    let mut column_limited = CsvOptions::comma();
    column_limited.max_columns = 2;
    let error = parse_err("a,b,c\n1,2,3\n", &column_limited);
    match error {
        PrintPdfError::Csv(diagnostic) => {
            assert_eq!(diagnostic.kind, CsvDiagnosticKind::ColumnLimit);
            assert_eq!(diagnostic.row, 1);
            assert_eq!(diagnostic.column, 3);
        }
        other => panic!("expected column limit, got {other:?}"),
    }

    let mut field_limited = CsvOptions::comma();
    field_limited.max_field_chars = 3;
    let error = parse_err("a,b\nx,abcd\n", &field_limited);
    match error {
        PrintPdfError::Csv(diagnostic) => {
            assert_eq!(diagnostic.kind, CsvDiagnosticKind::FieldLimit);
            assert_eq!(diagnostic.row, 2);
            assert_eq!(diagnostic.column, 2);
        }
        other => panic!("expected field limit, got {other:?}"),
    }

    let mut byte_limited = CsvOptions::comma();
    byte_limited.max_input_bytes = 4;
    let error = parse_err("abcde", &byte_limited);
    match error {
        PrintPdfError::Csv(diagnostic) => {
            assert_eq!(diagnostic.kind, CsvDiagnosticKind::InputTooLarge);
            assert_eq!(diagnostic.row, 0);
            assert_eq!(diagnostic.column, 0);
        }
        other => panic!("expected input size limit, got {other:?}"),
    }
}

#[test]
fn csv_syntax_errors_report_row_and_column() {
    let options = CsvOptions::comma();

    let unterminated = parse_err("a,b\n\"oops,2\n", &options);
    match unterminated {
        PrintPdfError::Csv(diagnostic) => {
            assert_eq!(diagnostic.kind, CsvDiagnosticKind::UnterminatedQuote);
            assert_eq!(diagnostic.row, 2);
            assert_eq!(diagnostic.column, 1);
        }
        other => panic!("expected unterminated quote, got {other:?}"),
    }

    let quote_in_unquoted = parse_err("a,b\nx\"y,2\n", &options);
    match quote_in_unquoted {
        PrintPdfError::Csv(diagnostic) => {
            assert_eq!(diagnostic.kind, CsvDiagnosticKind::QuoteInUnquotedField);
            assert_eq!(diagnostic.row, 2);
            assert_eq!(diagnostic.column, 1);
        }
        other => panic!("expected quote-in-unquoted, got {other:?}"),
    }

    let after_quote = parse_err("\"a\"x,b\n", &options);
    match after_quote {
        PrintPdfError::Csv(diagnostic) => {
            assert_eq!(diagnostic.kind, CsvDiagnosticKind::UnexpectedCharacter);
            assert_eq!(diagnostic.row, 1);
            assert_eq!(diagnostic.column, 1);
        }
        other => panic!("expected unexpected after quote, got {other:?}"),
    }

    let control = parse_err("a,b\n\"x\u{0}y\",2\n", &options);
    match control {
        PrintPdfError::Csv(diagnostic) => {
            assert_eq!(diagnostic.kind, CsvDiagnosticKind::InvalidCharacter);
            assert_eq!(diagnostic.row, 2);
            assert_eq!(diagnostic.column, 1);
        }
        other => panic!("expected invalid character, got {other:?}"),
    }
}

#[test]
fn csv_without_header_generates_columns_and_starts_at_row_one() {
    let options = CsvOptions::comma().with_header(false);
    let import = parse("1,2\n3,4\n", &options);
    assert!(!import.has_header);
    assert_eq!(import.headers, vec!["Column 1", "Column 2"]);
    assert_eq!(import.rows[0].source_row, 1);
    assert_eq!(import.rows[1].source_row, 2);
    assert!(import.warnings.is_empty());

    let workbook = import.to_workbook("Data").expect("workbook");
    assert_eq!(
        workbook.cell(0, a1("A1")).map(|cell| cell.value.clone()),
        Some(CellValue::Number(1.0))
    );
    assert_eq!(
        workbook.cell(0, a1("B2")).map(|cell| cell.value.clone()),
        Some(CellValue::Number(4.0))
    );
    assert_eq!(workbook.sheet(0).expect("sheet").cell_count(), 4);
}

#[test]
fn csv_column_preview_reports_mixed_types_samples_and_counts() {
    let import = parse("mix,empty\n1,\nwords,\n2026-12-23,\n", &CsvOptions::comma());
    let mix = &import.columns[0];
    assert_eq!(mix.index, 0);
    assert_eq!(mix.header, "mix");
    assert_eq!(mix.declared_type, ColumnType::Auto);
    assert_eq!(mix.inferred, ColumnKind::Mixed);
    assert_eq!(mix.non_empty, 3);
    assert_eq!(mix.samples, vec!["1", "words", "2026-12-23"]);
    assert_eq!(mix.leading_zeros_preserved, 0);
    assert_eq!(mix.formula_text_cells, 0);

    let empty = &import.columns[1];
    assert_eq!(empty.inferred, ColumnKind::Empty);
    assert_eq!(empty.non_empty, 0);
    assert!(empty.samples.is_empty());
}

#[test]
fn csv_to_workbook_keeps_text_numbers_dates_and_formulas() {
    let options = CsvOptions::comma()
        .with_allow_formulas(true)
        .with_column_types(vec![ColumnType::Text; 4]);
    let import = parse(
        "id,amount,day,formula\n00123,12.50,2026-12-23,=C2\n",
        &options,
    );
    let workbook = import.to_workbook("Sheet").expect("workbook");
    assert_eq!(
        workbook.cell(0, a1("A1")).map(|cell| cell.value.clone()),
        Some(CellValue::Text("id".to_owned()))
    );
    assert_eq!(
        workbook.cell(0, a1("A2")).map(|cell| cell.value.clone()),
        Some(CellValue::Text("00123".to_owned()))
    );
    assert_eq!(
        workbook.cell(0, a1("B2")).map(|cell| cell.value.clone()),
        Some(CellValue::Text("12.50".to_owned()))
    );
    // Explicit Text keeps the ISO date literal, and explicit Text keeps the
    // formula literal even though formula opt-in is on.
    assert_eq!(
        workbook.cell(0, a1("C2")).map(|cell| cell.value.clone()),
        Some(CellValue::Text("2026-12-23".to_owned()))
    );
    assert_eq!(
        workbook.cell(0, a1("D2")).map(|cell| cell.value.clone()),
        Some(CellValue::Text("=C2".to_owned()))
    );

    let import = parse(
        "id,amount,day\n007,12.5,2026-12-23\n",
        &CsvOptions::comma().with_column_types(vec![
            ColumnType::Text,
            ColumnType::Number,
            ColumnType::Date,
        ]),
    );
    let workbook = import.to_workbook("Typed").expect("workbook");
    assert_eq!(
        workbook.cell(0, a1("B2")).map(|cell| cell.value.clone()),
        Some(CellValue::Number(12.5))
    );
    match workbook.cell(0, a1("C2")).map(|cell| cell.value.clone()) {
        Some(CellValue::Date(date)) => assert_eq!(date.to_ymd(), Some((2026, 12, 23))),
        other => panic!("expected date cell, got {other:?}"),
    }
    // Date cells round-trip through the workbook's XLSX writer.
    let bytes = workbook.to_bytes().expect("typed workbook serializes");
    let reopened = Workbook::from_bytes(&bytes).expect("typed workbook reopens");
    assert_eq!(
        reopened.cell(0, a1("B2")).map(|cell| cell.value.clone()),
        Some(CellValue::Number(12.5))
    );
    assert!(matches!(
        reopened.cell(0, a1("C2")).map(|cell| cell.value.clone()),
        Some(CellValue::Date(date)) if date.to_ymd() == Some((2026, 12, 23))
    ));
}

// ---------------------------------------------------------------------------
// Print-area layout and PDF export
// ---------------------------------------------------------------------------

#[test]
fn pdf_basic_export_has_valid_structure_and_exact_text() {
    let mut workbook = Workbook::with_sheet_name("Report").expect("workbook");
    set_text(&mut workbook, 0, "A1", "Region");
    set_text(&mut workbook, 0, "B1", "Amount");
    set_text(&mut workbook, 0, "A2", "North");
    set_number(&mut workbook, 0, "B2", 1234.5);
    set_text(&mut workbook, 0, "A3", "Date");
    workbook
        .set_cell_value(
            0,
            a1("B3"),
            CellValue::Date(ExcelDate::from_ymd(2026, 12, 23).expect("date")),
        )
        .expect("set date");
    workbook
        .set_cell_value(0, a1("A4"), CellValue::Boolean(true))
        .expect("set bool");
    workbook
        .set_cell_value(0, a1("B4"), CellValue::Error("#N/A".to_owned()))
        .expect("set error");

    let settings = PrintSettings {
        sheet_name: Some("Report".to_owned()),
        area: Some(CellRange::parse("A1:B4").expect("range")),
        page_numbering: PageNumbering::Footer,
        header_template: Some("Monthly {sheet}".to_owned()),
        footer_template: Some("Confidential".to_owned()),
        ..PrintSettings::default()
    };
    let result = export(&workbook, &settings);
    let streams = assert_valid_pdf_structure(&result.bytes, 1);

    for expected in [
        b"(Region)".as_slice(),
        b"(Amount)",
        b"(North)",
        b"(1234.5)",
        b"(2026-12-23)",
        b"(TRUE)",
        b"(#N/A)",
        b"(Monthly Report)",
        b"(Confidential)",
        b"(Page 1 of 1)",
    ] {
        assert!(
            contains_bytes(&result.bytes, expected),
            "missing text {:?}",
            String::from_utf8_lossy(expected)
        );
    }
    assert!(contains_bytes(streams[0].as_slice(), b"(Region)"));
    assert!(contains_bytes(&result.bytes, b"/Type /Font"));
    assert!(contains_bytes(&result.bytes, b"/BaseFont /Helvetica"));
    assert!(contains_bytes(&result.bytes, b"/Widths ["));

    let diagnostics = &result.diagnostics;
    assert_eq!(diagnostics.sheet_name, "Report");
    assert_eq!(diagnostics.page_count, 1);
    assert!((diagnostics.effective_scale - 1.0).abs() < 1e-12);
    assert_eq!(
        diagnostics.print_area,
        CellRange::parse("A1:B4").expect("range")
    );
    assert_eq!(diagnostics.printed_cells, 8);
    assert_eq!(diagnostics.excluded_cells, 0);
    assert!(diagnostics.hidden_rows.is_empty());
    assert!(diagnostics.hidden_columns.is_empty());
    assert!(diagnostics.formula_cells.is_empty());
    assert!(diagnostics.overflows.is_empty());
    assert_eq!(result.page_count(), 1);
}

#[test]
fn pdf_output_is_deterministic_byte_for_byte() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut workbook, 0, "A1", "Header");
    set_number(&mut workbook, 0, "B1", 42.0);
    set_text(&mut workbook, 0, "A2", "row");
    let settings = default_settings();
    let first = export(&workbook, &settings);
    let second = export(&workbook, &settings);
    let third = export_workbook_pdf(&workbook.clone(), &settings).expect("clone export");
    assert_eq!(first.bytes, second.bytes);
    assert_eq!(first.bytes, third.bytes);
    assert_eq!(first.diagnostics, second.diagnostics);
    assert!(!contains_bytes(&first.bytes, b"CreationDate"));
    assert!(!contains_bytes(&first.bytes, b"ModDate"));
}

#[test]
fn pdf_source_binding_records_computed_digest_and_caller_metadata() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut workbook, 0, "A1", "Header");
    set_number(&mut workbook, 0, "B1", 42.0);
    let settings = default_settings();
    let result = export(&workbook, &settings);

    let computed = &result.source_binding;
    assert_eq!(computed, &result.diagnostics.source_binding);
    assert_eq!(computed.label, None);
    assert_eq!(computed.revision, None);
    assert_eq!(computed.sha256.len(), 64);
    assert!(
        computed
            .sha256
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character)),
        "digest must be lowercase hex: {}",
        computed.sha256
    );
    assert!(contains_bytes(
        &result.bytes,
        b"/Subject (source-binding sha256="
    ));
    assert!(contains_bytes(&result.bytes, computed.sha256.as_bytes()));
    assert!(contains_bytes(
        &result.bytes,
        format!("setjoin-source-sha256:{}", computed.sha256).as_bytes()
    ));
    let repeated = export(&workbook, &settings);
    assert_eq!(result.source_binding, repeated.source_binding);
    assert_eq!(result.bytes, repeated.bytes);

    let mut changed_workbook = workbook.clone();
    set_text(&mut changed_workbook, 0, "A1", "Changed");
    let changed_content = export(&changed_workbook, &settings);
    assert_ne!(
        changed_content.source_binding.sha256, computed.sha256,
        "changing workbook content must change the computed digest"
    );
    let changed_settings = export(
        &workbook,
        &PrintSettings {
            margins: Margins {
                left: 40.0,
                ..Margins::default()
            },
            ..settings.clone()
        },
    );
    assert_ne!(
        changed_settings.source_binding.sha256, computed.sha256,
        "changing print settings must change the computed digest"
    );

    let supplied = SourceBinding {
        label: Some("Drive file 42".to_owned()),
        revision: Some("rev-7".to_owned()),
        sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
    };
    let supplied_export = export(
        &workbook,
        &PrintSettings {
            source_binding: Some(supplied.clone()),
            ..settings.clone()
        },
    );
    assert_eq!(supplied_export.source_binding, supplied);
    assert_eq!(supplied_export.diagnostics.source_binding, supplied);
    assert!(contains_bytes(
        &supplied_export.bytes,
        b"source-binding sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef; revision=rev-7; label=Drive file 42"
    ));
    assert!(contains_bytes(
        &supplied_export.bytes,
        b"setjoin-source-revision:rev-7"
    ));
    let supplied_again = export(
        &workbook,
        &PrintSettings {
            source_binding: Some(supplied.clone()),
            ..settings.clone()
        },
    );
    assert_eq!(supplied_export.bytes, supplied_again.bytes);

    // Non-WinAnsi caller metadata is encoded as UTF-16BE hex, not rejected.
    let unicode = SourceBinding {
        label: Some("报告".to_owned()),
        revision: None,
        sha256: "ab".repeat(32),
    };
    let unicode_export = export(
        &workbook,
        &PrintSettings {
            source_binding: Some(unicode),
            ..settings.clone()
        },
    );
    assert_valid_pdf_structure(&unicode_export.bytes, 1);
    assert!(contains_bytes(&unicode_export.bytes, b"<FEFF"));

    let empty_digest = export_workbook_pdf(
        &workbook,
        &PrintSettings {
            source_binding: Some(SourceBinding {
                label: None,
                revision: None,
                sha256: "   ".to_owned(),
            }),
            ..settings
        },
    )
    .expect_err("empty source digest must be rejected");
    assert!(matches!(empty_digest, PrintPdfError::Layout(_)));
}

#[test]
fn pdf_info_text_strings_use_pdfdocencoding_ascii_or_utf16be_hex() {
    let sheet_name = "þÿ€—’\u{00A0}Data";
    let mut workbook = Workbook::with_sheet_name(sheet_name).expect("workbook");
    set_text(&mut workbook, 0, "A1", "value");
    let binding = SourceBinding {
        label: Some("€—’\u{00A0} label".to_owned()),
        revision: Some("þÿrev-€".to_owned()),
        sha256: "ab".repeat(32),
    };
    let result = export(
        &workbook,
        &PrintSettings {
            sheet_name: Some(sheet_name.to_owned()),
            source_binding: Some(binding.clone()),
            ..default_settings()
        },
    );
    assert_valid_pdf_structure(&result.bytes, 1);
    let info_start =
        find_subslice(&result.bytes, b"7 0 obj\n<< /Producer ").expect("Info object must exist");
    let info_length =
        find_subslice(&result.bytes[info_start..], b"\nendobj\n").expect("Info object end");
    let info = &result.bytes[info_start..info_start + info_length];
    assert!(
        info.iter().all(|byte| byte.is_ascii()),
        "all /Info bytes must be ASCII literals or UTF-16BE hex: {:?}",
        String::from_utf8_lossy(info)
    );
    let title = format!("{sheet_name} print export");
    assert!(contains_bytes(
        info,
        format!("/Title <{}>", pdf_utf16be_hex(&title)).as_bytes()
    ));
    let subject = format!(
        "source-binding sha256={}; revision={}; label={}",
        binding.sha256,
        binding.revision.as_deref().expect("revision"),
        binding.label.as_deref().expect("label")
    );
    assert!(contains_bytes(
        info,
        format!("/Subject <{}>", pdf_utf16be_hex(&subject)).as_bytes()
    ));
    let keywords = format!(
        "setjoin-source-sha256:{};setjoin-source-revision:{}",
        binding.sha256,
        binding.revision.as_deref().expect("revision")
    );
    assert!(contains_bytes(
        info,
        format!("/Keywords <{}>", pdf_utf16be_hex(&keywords)).as_bytes()
    ));
    assert!(contains_bytes(
        info,
        b"/Producer (Setjoin spreadsheet PDF writer)"
    ));
    // A leading thorn/y-diaeresis must not emit a raw 0xFE 0xFF BOM, and
    // CP1252/Latin-1 punctuation must not leak raw high bytes into literals.
    assert!(!contains_bytes(info, b"(\xFE\xFF"));
    assert!(!contains_bytes(info, b"(\\376\\377"));
    for raw in [0x80u8, 0x92, 0x97, 0xA0] {
        assert!(!info.contains(&raw), "raw CP1252 byte {raw:#04x} leaked");
    }
}

#[test]
fn pdf_print_area_clips_cells_outside_and_reports_excluded_count() {
    let mut workbook = Workbook::with_sheet_name("Data").expect("workbook");
    set_text(&mut workbook, 0, "A1", "OUTSIDE");
    set_text(&mut workbook, 0, "B2", "INSIDE");
    set_text(&mut workbook, 0, "C3", "OUTSIDE2");
    set_text(&mut workbook, 0, "A2", "LEFT");

    let settings = PrintSettings {
        sheet_name: Some("Data".to_owned()),
        area: Some(CellRange::parse("B2:B2").expect("range")),
        ..default_settings()
    };
    let result = export(&workbook, &settings);
    assert_valid_pdf_structure(&result.bytes, 1);
    assert!(contains_bytes(&result.bytes, b"(INSIDE)"));
    for hidden_text in [b"(OUTSIDE)".as_slice(), b"(OUTSIDE2)", b"(LEFT)"] {
        assert!(!contains_bytes(&result.bytes, hidden_text));
    }
    assert_eq!(
        result.diagnostics.print_area,
        CellRange::parse("B2").expect("range")
    );
    assert_eq!(result.diagnostics.printed_cells, 1);
    assert_eq!(result.diagnostics.excluded_cells, 3);
}

#[test]
fn pdf_repeats_header_rows_on_every_page() {
    let mut workbook = Workbook::with_sheet_name("Report").expect("workbook");
    set_text(&mut workbook, 0, "A1", "Month");
    set_text(&mut workbook, 0, "B1", "Amount");
    for row in 2..=61u32 {
        let address = CellAddr::new(row, 1).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("Row{row}")))
            .expect("set row");
        let amount = CellAddr::new(row, 2).expect("addr");
        workbook
            .set_cell_value(0, amount, CellValue::Number(f64::from(row)))
            .expect("set amount");
    }
    let settings = PrintSettings {
        sheet_name: Some("Report".to_owned()),
        area: Some(CellRange::parse("A1:B61").expect("range")),
        repeat_rows: Some((1, 1)),
        page_numbering: PageNumbering::Footer,
        ..PrintSettings::default()
    };
    let result = export(&workbook, &settings);
    assert_eq!(result.diagnostics.page_count, 2);
    let streams = assert_valid_pdf_structure(&result.bytes, 2);
    for (index, stream) in streams.iter().enumerate() {
        assert!(
            contains_bytes(stream, b"(Month)"),
            "page {} must repeat the header row",
            index + 1
        );
        assert!(contains_bytes(stream, b"(Amount)"));
        assert!(contains_bytes(
            stream,
            format!("(Page {} of 2)", index + 1).as_bytes()
        ));
    }
    assert_eq!(count_occurrences(&result.bytes, b"(Month)"), 2);
    assert!(contains_bytes(&streams[0], b"(Row2)"));
    assert!(!contains_bytes(&streams[0], b"(Row61)"));
    assert!(contains_bytes(&streams[1], b"(Row61)"));
    assert!(contains_bytes(&streams[1], b"(Row39)"));
    // 60 data rows x 2 cells + 2 header cells repeated on each page.
    assert_eq!(result.diagnostics.printed_cells, 120 + 4);
    assert_eq!(result.diagnostics.overflows.len(), 0);
}

#[test]
fn pdf_repeats_header_columns_across_column_pages() {
    let mut workbook = Workbook::with_sheet_name("Wide").expect("workbook");
    set_text(&mut workbook, 0, "A1", "ID");
    for column in 2..=12u32 {
        let address = CellAddr::new(1, column).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("Col{column}")))
            .expect("set header");
    }
    let settings = PrintSettings {
        sheet_name: Some("Wide".to_owned()),
        area: Some(CellRange::parse("A1:L1").expect("range")),
        repeat_columns: Some((1, 1)),
        ..default_settings()
    };
    let result = export(&workbook, &settings);
    assert_eq!(result.diagnostics.page_count, 2);
    let streams = assert_valid_pdf_structure(&result.bytes, 2);
    for stream in &streams {
        assert!(contains_bytes(stream, b"(ID)"));
    }
    assert_eq!(count_occurrences(&result.bytes, b"(ID)"), 2);
    assert!(contains_bytes(&streams[0], b"(Col2)"));
    assert!(contains_bytes(&streams[0], b"(Col7)"));
    assert!(!contains_bytes(&streams[0], b"(Col8)"));
    assert!(contains_bytes(&streams[1], b"(Col8)"));
    assert!(contains_bytes(&streams[1], b"(Col12)"));
}

#[test]
fn pdf_repeat_bands_outside_the_print_area_are_printed_as_titles() {
    let mut workbook = Workbook::with_sheet_name("Titles").expect("workbook");
    set_text(&mut workbook, 0, "A1", "TitleCol");
    set_text(&mut workbook, 0, "B1", "TitleRow");
    set_text(&mut workbook, 0, "B2", "Body");
    set_text(&mut workbook, 0, "A5", "TitleSide");
    set_text(&mut workbook, 0, "B5", "FirstBody");
    set_text(&mut workbook, 0, "B6", "LastBody");
    let settings = PrintSettings {
        sheet_name: Some("Titles".to_owned()),
        area: Some(CellRange::parse("B4:B6").expect("range")),
        repeat_rows: Some((1, 1)),
        repeat_columns: Some((1, 1)),
        row_height: 20.0,
        ..default_settings()
    };
    let result = export(&workbook, &settings);
    assert_valid_pdf_structure(&result.bytes, 1);
    // The repeated row/column bands are outside the print area but still form
    // the title corner and edges on the printed page.
    for expected in [
        b"(TitleCol)".as_slice(),
        b"(TitleRow)",
        b"(TitleSide)",
        b"(FirstBody)",
        b"(LastBody)",
    ] {
        assert!(contains_bytes(&result.bytes, expected));
    }
    // B2 is outside the print area, the repeat row and the repeat column.
    assert!(!contains_bytes(&result.bytes, b"(Body)"));
    assert_eq!(
        result.diagnostics.excluded_cells, 1,
        "only cells outside the area and title bands are clipped"
    );
}

#[test]
fn pdf_fit_to_width_and_percent_scaling_reduce_page_count() {
    let mut workbook = Workbook::with_sheet_name("Wide").expect("workbook");
    for column in 1..=10u32 {
        let address = CellAddr::new(1, column).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("C{column}")))
            .expect("set cell");
    }
    let base = PrintSettings {
        sheet_name: Some("Wide".to_owned()),
        area: Some(CellRange::parse("A1:J3").expect("range")),
        ..default_settings()
    };

    let hundred = export(&workbook, &base);
    assert_eq!(hundred.diagnostics.page_count, 2);
    assert!((hundred.diagnostics.effective_scale - 1.0).abs() < 1e-12);
    assert_valid_pdf_structure(&hundred.bytes, 2);

    let fit_one = PrintSettings {
        scaling: Scaling::fit_to_width(1),
        ..base.clone()
    };
    let fitted = export(&workbook, &fit_one);
    assert_eq!(fitted.diagnostics.page_count, 1);
    let expected_scale = (595.28 - 72.0) / (10.0 * 72.0);
    assert!(
        (fitted.diagnostics.effective_scale - expected_scale).abs() < 1e-9,
        "scale {} vs expected {expected_scale}",
        fitted.diagnostics.effective_scale
    );
    assert_valid_pdf_structure(&fitted.bytes, 1);
    for column in 1..=10u32 {
        assert!(contains_bytes(
            &fitted.bytes,
            format!("(C{column})").as_bytes()
        ));
    }

    let half = PrintSettings {
        scaling: Scaling::Percent(50.0),
        ..base.clone()
    };
    let scaled = export(&workbook, &half);
    assert_eq!(scaled.diagnostics.page_count, 1);
    assert!((scaled.diagnostics.effective_scale - 0.5).abs() < 1e-12);
    assert_valid_pdf_structure(&scaled.bytes, 1);

    // Landscape gives enough width for all 10 columns at 100%: fit-to-width
    // never enlarges beyond 100%, so the effective scale is capped at 1.0.
    let landscape = PrintSettings {
        orientation: Orientation::Landscape,
        scaling: Scaling::fit_to_width(1),
        ..base
    };
    let wide = export(&workbook, &landscape);
    assert_eq!(wide.diagnostics.page_count, 1);
    assert!((wide.diagnostics.effective_scale - 1.0).abs() < 1e-12);
}

#[test]
fn pdf_fit_to_height_packs_tall_content_onto_one_page() {
    let mut workbook = Workbook::with_sheet_name("Tall").expect("workbook");
    for row in 1..=60u32 {
        let address = CellAddr::new(row, 1).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("R{row}")))
            .expect("set row");
    }
    let base = PrintSettings {
        sheet_name: Some("Tall".to_owned()),
        area: Some(CellRange::parse("A1:A60").expect("range")),
        ..default_settings()
    };
    let unscaled = export(&workbook, &base);
    assert_eq!(unscaled.diagnostics.page_count, 2);

    let fit_height = export(
        &workbook,
        &PrintSettings {
            scaling: Scaling::fit_to_height(1),
            ..base.clone()
        },
    );
    let expected_scale = (841.89 - 72.0) / (60.0 * 20.0);
    assert_eq!(fit_height.diagnostics.page_count, 1);
    assert!(
        (fit_height.diagnostics.effective_scale - expected_scale).abs() < 1e-9,
        "scale {} vs expected {expected_scale}",
        fit_height.diagnostics.effective_scale
    );
    assert_valid_pdf_structure(&fit_height.bytes, 1);
    assert!(contains_bytes(&fit_height.bytes, b"(R60)"));

    let fit_both = export(
        &workbook,
        &PrintSettings {
            scaling: Scaling::fit_to_pages(1, 1),
            ..base
        },
    );
    assert_eq!(fit_both.diagnostics.page_count, 1);
    assert!(
        (fit_both.diagnostics.effective_scale - expected_scale).abs() < 1e-9,
        "the smaller width/height fit target wins"
    );
}

#[test]
fn pdf_fit_to_height_exact_letter_fit_reports_no_page_edge_clipping() {
    let mut workbook = Workbook::with_sheet_name("LetterFit").expect("workbook");
    for row in 1..=50u32 {
        let address = CellAddr::new(row, 1).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("R{row}")))
            .expect("set row");
    }
    let settings = PrintSettings {
        sheet_name: Some("LetterFit".to_owned()),
        area: Some(CellRange::parse("A1:A50").expect("range")),
        paper: PaperSize::Letter,
        orientation: Orientation::Portrait,
        margins: Margins::default(),
        row_height: 20.0,
        scaling: Scaling::fit_to_height(1),
        ..default_settings()
    };
    let fitted = export(&workbook, &settings);
    assert_eq!(fitted.diagnostics.page_count, 1);
    assert_eq!(fitted.diagnostics.overflows.len(), 0);
    assert_valid_pdf_structure(&fitted.bytes, 1);
    assert!(contains_bytes(&fitted.bytes, b"(R50)"));
}

#[test]
fn pdf_fit_to_width_uses_actual_floored_page_capacity() {
    let mut workbook = Workbook::with_sheet_name("Wide15").expect("workbook");
    for column in 1..=15u32 {
        let address = CellAddr::new(1, column).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("C{column}")))
            .expect("set cell");
    }
    let base = PrintSettings {
        sheet_name: Some("Wide15".to_owned()),
        area: Some(CellRange::parse("A1:O1").expect("range")),
        ..default_settings()
    };
    let unscaled = export(&workbook, &base);
    assert_eq!(
        unscaled.diagnostics.page_count, 3,
        "15 columns of 72 pt at 100% cannot fit in two A4 portrait pages"
    );

    // A4 portrait with default 36 pt margins leaves 523.28 pt of content
    // width; 15 columns at 100% give 7 columns/page (3 pages). The old
    // fractional estimate asked for ~0.969 which still floored to 7
    // columns/page; the exact search must land at <= 8 * 72 * scale <= 523.28
    // and output at most two pages wide.
    let fitted = export(
        &workbook,
        &PrintSettings {
            scaling: Scaling::fit_to_width(2),
            ..base
        },
    );
    assert_eq!(fitted.diagnostics.page_count, 2);
    let scale = fitted.diagnostics.effective_scale;
    assert!(scale <= 523.28 / (8.0 * 72.0) + 1e-9, "scale {scale}");
    assert!(scale > 523.28 / (9.0 * 72.0), "scale {scale}");
    let streams = assert_valid_pdf_structure(&fitted.bytes, 2);
    let mut seen = Vec::new();
    for stream in &streams {
        let mut columns_on_page = 0usize;
        for column in 1..=15u32 {
            let label = format!("(C{column})");
            if contains_bytes(stream, label.as_bytes()) {
                columns_on_page += 1;
                seen.push(column);
            }
        }
        assert!(
            columns_on_page <= 8,
            "each page must hold at most the floored capacity of 8 columns, got {columns_on_page}"
        );
    }
    seen.sort_unstable();
    assert_eq!(seen, (1..=15u32).collect::<Vec<_>>());
}

#[test]
fn pdf_fit_to_height_accounts_for_repeat_rows_and_manual_breaks() {
    let mut workbook = Workbook::with_sheet_name("TallBreak").expect("workbook");
    set_text(&mut workbook, 0, "A1", "HDR");
    for row in 2..=82u32 {
        let address = CellAddr::new(row, 1).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("R{row}")))
            .expect("set row");
    }
    let settings = PrintSettings {
        sheet_name: Some("TallBreak".to_owned()),
        area: Some(CellRange::parse("A1:A82").expect("range")),
        repeat_rows: Some((1, 1)),
        row_breaks: vec![43],
        scaling: Scaling::fit_to_height(2),
        ..default_settings()
    };
    let fitted = export(&workbook, &settings);
    assert_eq!(fitted.diagnostics.page_count, 2);
    assert!(fitted.diagnostics.effective_scale < 1.0);
    let streams = assert_valid_pdf_structure(&fitted.bytes, 2);
    for stream in &streams {
        assert!(contains_bytes(stream, b"(HDR)"));
    }
    assert!(contains_bytes(&streams[0], b"(R42)"));
    assert!(!contains_bytes(&streams[0], b"(R43)"));
    assert!(!contains_bytes(&streams[0], b"(R82)"));
    assert!(contains_bytes(&streams[1], b"(R43)"));
    assert!(contains_bytes(&streams[1], b"(R82)"));
    assert!(!contains_bytes(&streams[1], b"(R42)"));
}

#[test]
fn pdf_fit_to_width_accounts_for_repeat_columns() {
    let mut workbook = Workbook::with_sheet_name("RepeatFit").expect("workbook");
    for column in 1..=9u32 {
        let address = CellAddr::new(1, column).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("C{column}")))
            .expect("set cell");
    }
    let settings = PrintSettings {
        sheet_name: Some("RepeatFit".to_owned()),
        area: Some(CellRange::parse("A1:I1").expect("range")),
        repeat_columns: Some((1, 8)),
        scaling: Scaling::fit_to_width(1),
        ..default_settings()
    };
    let fitted = export(&workbook, &settings);
    assert_eq!(fitted.diagnostics.page_count, 1);
    let scale = fitted.diagnostics.effective_scale;
    let nine_columns = (595.28 - 72.0) / (9.0 * 72.0);
    assert!(
        scale <= nine_columns + 1e-9,
        "scale {scale} must fit all 9 columns within the content width"
    );
    assert!(
        scale <= 0.808,
        "scale {scale} must not stop at the 8-repeat-column boundary near 0.9085"
    );
    assert!(scale > 0.80, "scale {scale} should use the available width");
    assert_valid_pdf_structure(&fitted.bytes, 1);
    for column in 1..=9u32 {
        assert!(contains_bytes(
            &fitted.bytes,
            format!("(C{column})").as_bytes()
        ));
    }
}

#[test]
fn pdf_fit_to_width_shrinks_single_oversized_column() {
    let mut workbook = Workbook::with_sheet_name("WideOne").expect("workbook");
    set_text(&mut workbook, 0, "A1", "Wide");
    let settings = PrintSettings {
        sheet_name: Some("WideOne".to_owned()),
        area: Some(CellRange::parse("A1:A1").expect("range")),
        column_width: 600.0,
        scaling: Scaling::fit_to_width(1),
        ..default_settings()
    };
    let fitted = export(&workbook, &settings);
    assert_eq!(fitted.diagnostics.page_count, 1);
    let scale = fitted.diagnostics.effective_scale;
    let expected = (595.28 - 72.0) / 600.0;
    assert!(
        scale < 1.0,
        "an oversized single column must scale down, got {scale}"
    );
    assert!(
        (scale - expected).abs() < 1e-6,
        "scale {scale} vs expected {expected}"
    );
    assert_valid_pdf_structure(&fitted.bytes, 1);
    assert!(contains_bytes(&fitted.bytes, b"(Wide)"));
}

#[test]
fn pdf_fit_to_width_scales_all_repeated_area() {
    let mut workbook = Workbook::with_sheet_name("AllRepeat").expect("workbook");
    for column in 1..=8u32 {
        let address = CellAddr::new(1, column).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("R{column}")))
            .expect("set cell");
    }
    let settings = PrintSettings {
        sheet_name: Some("AllRepeat".to_owned()),
        area: Some(CellRange::parse("A1:H1").expect("range")),
        repeat_columns: Some((1, 8)),
        scaling: Scaling::fit_to_width(1),
        ..default_settings()
    };
    let fitted = export(&workbook, &settings);
    assert_eq!(fitted.diagnostics.page_count, 1);
    let scale = fitted.diagnostics.effective_scale;
    let expected = (595.28 - 72.0) / (8.0 * 72.0);
    assert!(
        scale <= expected + 1e-9,
        "scale {scale} must fit the all-repeated band within the content width"
    );
    assert!(
        scale < 1.0,
        "an all-repeated area wider than the page must scale down, got {scale}"
    );
    assert_valid_pdf_structure(&fitted.bytes, 1);
    for column in 1..=8u32 {
        assert!(contains_bytes(
            &fitted.bytes,
            format!("(R{column})").as_bytes()
        ));
    }
}

#[test]
fn pdf_fit_to_pages_rejects_unfittable_breaks_and_repeat_bands_at_min_scale() {
    let mut workbook = Workbook::with_sheet_name("Unfit").expect("workbook");
    set_text(&mut workbook, 0, "A1", "top");
    let break_error = export_workbook_pdf(
        &workbook,
        &PrintSettings {
            sheet_name: Some("Unfit".to_owned()),
            area: Some(CellRange::parse("A1:A10").expect("range")),
            row_breaks: vec![3, 5, 7, 9],
            scaling: Scaling::fit_to_height(1),
            ..default_settings()
        },
    )
    .expect_err("manual breaks exceed one page at every supported scale");
    assert!(
        matches!(break_error, PrintPdfError::Layout(_)),
        "{break_error:?}"
    );

    let repeat_error = export_workbook_pdf(
        &workbook,
        &PrintSettings {
            sheet_name: Some("Unfit".to_owned()),
            area: Some(CellRange::parse("A1:I1").expect("range")),
            repeat_columns: Some((1, 8)),
            column_width: 600_000.0,
            scaling: Scaling::fit_to_width(1),
            ..default_settings()
        },
    )
    .expect_err("repeat band exceeds the page width even at the minimum scale");
    assert!(
        matches!(repeat_error, PrintPdfError::Layout(_)),
        "{repeat_error:?}"
    );
}

#[test]
fn pdf_sparse_large_area_fails_max_pages_before_materializing_chunks() {
    let mut workbook = Workbook::with_sheet_name("Sparse").expect("workbook");
    set_text(&mut workbook, 0, "A1", "Top");
    let settings = PrintSettings {
        sheet_name: Some("Sparse".to_owned()),
        area: Some(CellRange::parse("A1:A1000000").expect("range")),
        row_height: 700.0,
        max_pages: 10,
        ..default_settings()
    };
    let started = std::time::Instant::now();
    let error = export_workbook_pdf(&workbook, &settings)
        .expect_err("one row per page across 1M rows must exceed max_pages");
    let elapsed = started.elapsed();
    match &error {
        PrintPdfError::LimitExceeded(message) => {
            assert!(
                message.contains("more than 10 pages") && message.contains("limit is 10"),
                "{message}"
            );
        }
        other => panic!("expected LimitExceeded, got {other:?}"),
    }
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "sparse max_pages guard took {elapsed:?}"
    );
}

#[test]
fn pdf_manual_break_and_fit_do_not_overestimate_max_pages() {
    let mut workbook = Workbook::with_sheet_name("FitBreak").expect("workbook");
    for row in 1..=10u32 {
        let address = CellAddr::new(row, 1).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("R{row}")))
            .expect("set row");
    }
    let settings = PrintSettings {
        sheet_name: Some("FitBreak".to_owned()),
        area: Some(CellRange::parse("A1:A10").expect("range")),
        row_height: 150.0,
        row_breaks: vec![6],
        scaling: Scaling::fit_to_height(2),
        max_pages: 2,
        ..default_settings()
    };
    let result = export(&workbook, &settings);
    assert_eq!(result.diagnostics.page_count, 2);
    assert_eq!(result.diagnostics.printed_cells, 10);
    assert_valid_pdf_structure(&result.bytes, 2);
}

#[test]
fn pdf_max_printed_cells_uses_exact_rendered_cell_count() {
    let mut workbook = Workbook::with_sheet_name("RenderedCells").expect("workbook");
    for row in 1..=100u32 {
        let address = CellAddr::new(row, 1).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Number(f64::from(row)))
            .expect("set cell");
    }
    let settings = PrintSettings {
        sheet_name: Some("RenderedCells".to_owned()),
        area: Some(CellRange::parse("A1:A100").expect("range")),
        row_height: 12.8,
        max_printed_cells: 100,
        ..default_settings()
    };
    let result = export(&workbook, &settings);
    assert_eq!(result.diagnostics.page_count, 2);
    assert_eq!(result.diagnostics.printed_cells, 100);
    assert_valid_pdf_structure(&result.bytes, 2);
}

#[test]
fn pdf_orientation_and_paper_sizes_update_media_box() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut workbook, 0, "A1", "Landscape");
    let landscape = export(
        &workbook,
        &PrintSettings {
            orientation: Orientation::Landscape,
            ..default_settings()
        },
    );
    assert_valid_pdf_structure(&landscape.bytes, 1);
    assert!(contains_bytes(
        &landscape.bytes,
        b"/MediaBox [0 0 841.890 595.280]"
    ));
    assert!((landscape.diagnostics.page_width - 841.89).abs() < 1e-9);
    assert!((landscape.diagnostics.page_height - 595.28).abs() < 1e-9);

    let portrait = export(&workbook, &default_settings());
    assert!(contains_bytes(
        &portrait.bytes,
        b"/MediaBox [0 0 595.280 841.890]"
    ));

    let letter = export(
        &workbook,
        &PrintSettings {
            paper: PaperSize::Letter,
            ..default_settings()
        },
    );
    assert_valid_pdf_structure(&letter.bytes, 1);
    assert!(contains_bytes(
        &letter.bytes,
        b"/MediaBox [0 0 612.000 792.000]"
    ));
}

#[test]
fn pdf_manual_row_and_column_breaks_split_pages() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    for row in 1..=12u32 {
        let address = CellAddr::new(row, 1).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("R{row}")))
            .expect("set row");
    }
    let row_broken = PrintSettings {
        area: Some(CellRange::parse("A1:A12").expect("range")),
        row_breaks: vec![5, 9],
        ..default_settings()
    };
    let result = export(&workbook, &row_broken);
    assert_eq!(result.diagnostics.page_count, 3);
    let streams = assert_valid_pdf_structure(&result.bytes, 3);
    assert!(contains_bytes(&streams[0], b"(R1)"));
    assert!(contains_bytes(&streams[0], b"(R4)"));
    assert!(!contains_bytes(&streams[0], b"(R5)"));
    assert!(contains_bytes(&streams[1], b"(R5)"));
    assert!(contains_bytes(&streams[1], b"(R8)"));
    assert!(contains_bytes(&streams[2], b"(R9)"));
    assert!(contains_bytes(&streams[2], b"(R12)"));

    let mut columns_workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    for column in 1..=4u32 {
        let address = CellAddr::new(1, column).expect("addr");
        columns_workbook
            .set_cell_value(0, address, CellValue::Text(format!("C{column}")))
            .expect("set column");
    }
    let column_broken = PrintSettings {
        area: Some(CellRange::parse("A1:D1").expect("range")),
        column_breaks: vec![3],
        ..default_settings()
    };
    let result = export(&columns_workbook, &column_broken);
    assert_eq!(result.diagnostics.page_count, 2);
    let streams = assert_valid_pdf_structure(&result.bytes, 2);
    assert!(contains_bytes(&streams[0], b"(C1)"));
    assert!(contains_bytes(&streams[0], b"(C2)"));
    assert!(!contains_bytes(&streams[0], b"(C3)"));
    assert!(contains_bytes(&streams[1], b"(C3)"));
    assert!(contains_bytes(&streams[1], b"(C4)"));
}

#[test]
fn pdf_header_footer_templates_and_page_numbering() {
    let mut workbook = Workbook::with_sheet_name("Data").expect("workbook");
    for row in 1..=5u32 {
        let address = CellAddr::new(row, 1).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("V{row}")))
            .expect("set row");
    }
    let settings = PrintSettings {
        sheet_name: Some("Data".to_owned()),
        area: Some(CellRange::parse("A1:A5").expect("range")),
        row_breaks: vec![3, 5],
        page_numbering: PageNumbering::Footer,
        header_template: Some("Report {sheet} p{page}/{pages}".to_owned()),
        footer_template: Some("Confidential".to_owned()),
        ..PrintSettings::default()
    };
    let result = export(&workbook, &settings);
    assert_eq!(result.diagnostics.page_count, 3);
    let streams = assert_valid_pdf_structure(&result.bytes, 3);
    for (index, stream) in streams.iter().enumerate() {
        let page = index + 1;
        assert!(contains_bytes(
            stream,
            format!("(Report Data p{page}/3)").as_bytes()
        ));
        assert!(contains_bytes(stream, b"(Confidential)"));
        assert!(contains_bytes(
            stream,
            format!("(Page {page} of 3)").as_bytes()
        ));
    }

    let header_numbering = PrintSettings {
        page_numbering: PageNumbering::Header,
        ..settings.clone()
    };
    let result = export(&workbook, &header_numbering);
    let streams = assert_valid_pdf_structure(&result.bytes, 3);
    for (index, stream) in streams.iter().enumerate() {
        assert!(contains_bytes(
            stream,
            format!("(Page {} of 3)", index + 1).as_bytes()
        ));
    }

    let no_numbering = PrintSettings {
        page_numbering: PageNumbering::None,
        footer_template: Some("Only footer".to_owned()),
        ..settings
    };
    let result = export(&workbook, &no_numbering);
    let streams = assert_valid_pdf_structure(&result.bytes, 3);
    for stream in &streams {
        assert!(contains_bytes(stream, b"(Only footer)"));
        assert!(!contains_bytes(stream, b"(Page 1 of 3)"));
    }
}

#[test]
fn pdf_overflow_diagnostics_clip_but_preserve_all_text() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    let long = "This is a very long cell value that will not fit in a narrow column";
    set_text(&mut workbook, 0, "A1", long);
    set_text(&mut workbook, 0, "A2", "Line one\nLine two");
    let settings = PrintSettings {
        area: Some(CellRange::parse("A1:A2").expect("range")),
        column_width: 50.0,
        row_height: 18.0,
        font_size: 10.0,
        ..default_settings()
    };
    let result = export(&workbook, &settings);
    assert_valid_pdf_structure(&result.bytes, 1);

    assert_eq!(result.diagnostics.overflows.len(), 2);
    let first = &result.diagnostics.overflows[0];
    assert_eq!(first.kind, OverflowKind::CellText);
    assert_eq!(first.sheet, "Sheet1");
    assert_eq!(first.cell, Some(a1("A1")));
    assert_eq!(first.page, 1);
    assert_eq!(first.text, long);
    assert!(first.clipped_horizontal);
    assert!(first.required_width > first.available_width);
    assert!(!first.clipped_vertical);
    assert!(!first.clipped_by_page_edge);

    let second = &result.diagnostics.overflows[1];
    assert_eq!(second.cell, Some(a1("A2")));
    assert_eq!(second.text, "Line one\nLine two");
    assert!(second.clipped_vertical);
    assert!(second.required_height > second.available_height);
    assert!(!second.clipped_horizontal, "each line fits the 50pt column");

    // Clipping is visual only: every line is still present in the stream.
    assert!(contains_bytes(&result.bytes, long.as_bytes()));
    assert!(contains_bytes(&result.bytes, b"(Line one)"));
    assert!(contains_bytes(&result.bytes, b"(Line two)"));
    assert!(contains_bytes(&result.bytes, b" re W n"));
}

#[test]
fn pdf_page_edge_clipping_is_reported_for_oversized_columns() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut workbook, 0, "A1", "Left");
    set_text(&mut workbook, 0, "B1", "Right");
    set_text(&mut workbook, 0, "A2", "L2");
    set_text(&mut workbook, 0, "B2", "R2");
    let settings = PrintSettings {
        area: Some(CellRange::parse("A1:B2").expect("range")),
        column_width: 600.0,
        row_height: 20.0,
        ..default_settings()
    };
    let result = export(&workbook, &settings);
    // One oversized column fits per page, so two column pages are produced.
    assert_eq!(result.diagnostics.page_count, 2);
    let streams = assert_valid_pdf_structure(&result.bytes, 2);
    assert!(contains_bytes(&streams[0], b"(Left)"));
    assert!(contains_bytes(&streams[0], b"(L2)"));
    assert!(contains_bytes(&streams[1], b"(Right)"));
    assert!(contains_bytes(&streams[1], b"(R2)"));
    assert_eq!(result.diagnostics.overflows.len(), 4);
    for overflow in &result.diagnostics.overflows {
        assert!(overflow.clipped_by_page_edge, "{overflow:?}");
        assert!(overflow.required_height > 0.0);
    }
}

#[test]
fn pdf_hidden_rows_and_columns_are_not_printed() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut workbook, 0, "A1", "H1");
    set_text(&mut workbook, 0, "B1", "SECRET_COL");
    set_text(&mut workbook, 0, "C1", "H3");
    set_text(&mut workbook, 0, "A2", "SECRET_ROW");
    set_text(&mut workbook, 0, "B2", "BOTH");
    set_text(&mut workbook, 0, "C2", "C2");
    set_text(&mut workbook, 0, "A3", "A3");
    set_text(&mut workbook, 0, "B3", "SECRET_COL2");
    set_text(&mut workbook, 0, "C3", "C3");

    let original = workbook.to_bytes().expect("workbook bytes");
    let patched = replace_part_text(&original, "xl/worksheets/sheet1.xml", |xml| {
        let with_row = xml.replacen("<row r=\"2\">", "<row r=\"2\" hidden=\"1\">", 1);
        assert!(with_row != xml, "row 2 start tag must exist");
        let with_cols = with_row.replacen(
            "<sheetData>",
            "<cols><col min=\"2\" max=\"2\" width=\"10\" customWidth=\"1\" hidden=\"1\"/></cols><sheetData>",
            1,
        );
        assert!(with_cols != with_row, "sheetData must exist");
        with_cols
    });
    let reopened = Workbook::from_bytes(&patched).expect("patched workbook opens");
    let settings = PrintSettings {
        sheet_name: Some("Sheet1".to_owned()),
        area: Some(CellRange::parse("A1:C3").expect("range")),
        ..default_settings()
    };
    let result = export(&reopened, &settings);
    assert_valid_pdf_structure(&result.bytes, 1);
    for visible in [b"(H1)".as_slice(), b"(H3)", b"(A3)", b"(C3)"] {
        assert!(contains_bytes(&result.bytes, visible));
    }
    for hidden in [
        b"(SECRET_COL)".as_slice(),
        b"(SECRET_ROW)",
        b"(BOTH)",
        b"(SECRET_COL2)",
        b"(C2)",
    ] {
        assert!(!contains_bytes(&result.bytes, hidden));
    }
    assert_eq!(result.diagnostics.hidden_rows, vec![2]);
    assert_eq!(result.diagnostics.hidden_columns, vec![2]);
    assert_eq!(result.diagnostics.printed_cells, 4);
    assert_eq!(result.diagnostics.excluded_cells, 5);
}

#[test]
fn pdf_formula_cells_print_formula_text_not_cached_values() {
    let path = fixture("handcrafted_shared_strings.xlsx");
    let workbook = Workbook::open(&path).expect("fixture opens");
    let settings = PrintSettings {
        sheet_name: Some("Second".to_owned()),
        area: Some(CellRange::parse("A1:D1").expect("range")),
        page_numbering: PageNumbering::None,
        ..PrintSettings::default()
    };
    let result = export(&workbook, &settings);
    assert_valid_pdf_structure(&result.bytes, 1);
    assert!(contains_bytes(&result.bytes, b"(=First!B1*2)"));
    assert!(contains_bytes(&result.bytes, b"(='First'!A1)"));
    assert!(contains_bytes(&result.bytes, b"(=\"x!\"&\"y\")"));
    // Cached values from the package must not be printed as results.
    assert!(!contains_bytes(&result.bytes, b"(85)"));
    assert!(!contains_bytes(&result.bytes, b"(Alpha)"));
    assert!(!contains_bytes(&result.bytes, b"(x!y)"));
    assert_eq!(
        result.diagnostics.formula_cells,
        vec![a1("A1"), a1("B1"), a1("C1"), a1("D1")]
    );
    assert_eq!(result.diagnostics.printed_cells, 4);
}

#[test]
fn pdf_prints_extended_winansi_and_rejects_cjk_without_corrupt_output() {
    let mut workbook = Workbook::with_sheet_name("Text").expect("workbook");
    set_text(&mut workbook, 0, "A1", "Café & <tag>");
    set_text(&mut workbook, 0, "B1", "中文");
    let base = PrintSettings {
        sheet_name: Some("Text".to_owned()),
        area: Some(CellRange::parse("A1:A1").expect("range")),
        ..default_settings()
    };
    // CJK outside the print area does not block the export.
    let latin = export(&workbook, &base);
    assert_valid_pdf_structure(&latin.bytes, 1);
    assert!(contains_bytes(&latin.bytes, b"(Caf\\351 & <tag>)"));
    assert_eq!(latin.diagnostics.excluded_cells, 1);

    let cjk_area = PrintSettings {
        area: Some(CellRange::parse("B1:B1").expect("range")),
        ..base
    };
    let error = export_workbook_pdf(&workbook, &cjk_area)
        .expect_err("CJK text must be diagnosed instead of emitted corruptly");
    match &error {
        PrintPdfError::UnsupportedText {
            sheet,
            cell,
            character,
        } => {
            assert_eq!(sheet, "Text");
            assert_eq!(*cell, Some(a1("B1")));
            assert_eq!(*character, '中');
        }
        other => panic!("expected UnsupportedText, got {other:?}"),
    }
    let message = error.to_string();
    assert!(message.contains("U+4E2D"), "{message}");
    assert!(message.contains("CJK"), "{message}");
    assert!(message.contains("B1"), "{message}");

    // Header/footer text uses the same honest WinAnsi boundary (cell: None).
    let header_cjk = PrintSettings {
        header_template: Some("标题".to_owned()),
        ..PrintSettings {
            sheet_name: Some("Text".to_owned()),
            area: Some(CellRange::parse("A1:A1").expect("range")),
            ..default_settings()
        }
    };
    match export_workbook_pdf(&workbook, &header_cjk)
        .expect_err("CJK header text must be diagnosed")
    {
        PrintPdfError::UnsupportedText {
            cell, character, ..
        } => {
            assert_eq!(cell, None);
            assert_eq!(character, '标');
        }
        other => panic!("expected UnsupportedText for header, got {other:?}"),
    }
}

#[test]
fn pdf_uses_cell_format_font_resources() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut workbook, 0, "A1", "bold");
    set_text(&mut workbook, 0, "A2", "italic");
    workbook
        .set_cell_format(0, a1("A1"), &CellFormat::general().with_bold())
        .expect("bold format");
    workbook
        .set_cell_format(0, a1("A2"), &CellFormat::general().with_italic())
        .expect("italic format");
    let result = export(&workbook, &default_settings());
    let streams = assert_valid_pdf_structure(&result.bytes, 1);
    assert!(contains_bytes(&streams[0], b"/F2 "));
    assert!(contains_bytes(&streams[0], b"/F3 "));
}

#[test]
fn pdf_header_footer_overflow_is_diagnosed() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut workbook, 0, "A1", "value");
    let long_header = "H".repeat(200);
    let settings = PrintSettings {
        header_template: Some(long_header.clone()),
        ..default_settings()
    };
    let result = export(&workbook, &settings);
    assert_valid_pdf_structure(&result.bytes, 1);
    let overflow = result
        .diagnostics
        .overflows
        .iter()
        .find(|entry| entry.kind == OverflowKind::Header)
        .expect("header overflow diagnostic");
    assert_eq!(overflow.cell, None);
    assert_eq!(overflow.page, 1);
    assert_eq!(overflow.text, long_header);
    assert!(overflow.clipped_horizontal);
    assert!(overflow.required_width > overflow.available_width);
    assert!(contains_bytes(&result.bytes, long_header.as_bytes()));
}

#[test]
fn pdf_validation_rejects_bad_settings_and_limits() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut workbook, 0, "A1", "value");
    for row in 1..=10u32 {
        let address = CellAddr::new(row, 1).expect("addr");
        workbook
            .set_cell_value(0, address, CellValue::Text(format!("R{row}")))
            .expect("set row");
    }

    let bad_settings = |settings: PrintSettings| -> PrintPdfError {
        export_workbook_pdf(&workbook, &settings).expect_err("invalid settings must not export")
    };
    let base = default_settings();

    assert!(matches!(
        bad_settings(PrintSettings {
            margins: Margins {
                left: 400.0,
                right: 400.0,
                ..Margins::default()
            },
            ..base.clone()
        }),
        PrintPdfError::Layout(_)
    ));
    assert!(matches!(
        bad_settings(PrintSettings {
            margins: Margins {
                top: 10.0,
                header: 20.0,
                ..Margins::default()
            },
            ..base.clone()
        }),
        PrintPdfError::Layout(_)
    ));
    assert!(matches!(
        bad_settings(PrintSettings {
            margins: Margins {
                footer: 50.0,
                bottom: 20.0,
                ..Margins::default()
            },
            ..base.clone()
        }),
        PrintPdfError::Layout(_)
    ));
    assert!(matches!(
        bad_settings(PrintSettings {
            margins: Margins {
                header: 0.0,
                ..Margins::default()
            },
            header_template: Some("Header".to_owned()),
            ..base.clone()
        }),
        PrintPdfError::Layout(_)
    ));
    assert!(matches!(
        bad_settings(PrintSettings {
            header_template: Some("two\nlines".to_owned()),
            ..base.clone()
        }),
        PrintPdfError::Layout(_)
    ));
    for scaling in [
        Scaling::Percent(0.0),
        Scaling::Percent(f64::NAN),
        Scaling::Percent(2_000.0),
        Scaling::FitToPages {
            wide: None,
            tall: None,
        },
        Scaling::FitToPages {
            wide: Some(0),
            tall: None,
        },
        Scaling::Percent(0.05),
    ] {
        assert!(
            matches!(
                bad_settings(PrintSettings {
                    scaling,
                    ..base.clone()
                }),
                PrintPdfError::Layout(_)
            ),
            "scaling {scaling:?} must be rejected"
        );
    }
    for settings in [
        PrintSettings {
            column_width: 0.0,
            ..base.clone()
        },
        PrintSettings {
            row_height: f64::INFINITY,
            ..base.clone()
        },
        PrintSettings {
            font_size: -1.0,
            ..base.clone()
        },
        PrintSettings {
            max_pages: 0,
            ..base.clone()
        },
        PrintSettings {
            max_printed_cells: 0,
            ..base.clone()
        },
        PrintSettings {
            row_breaks: vec![0],
            ..base.clone()
        },
        PrintSettings {
            column_breaks: vec![CellAddr::MAX_COLUMN + 1],
            ..base.clone()
        },
        PrintSettings {
            repeat_rows: Some((0, 1)),
            ..base.clone()
        },
        PrintSettings {
            repeat_rows: Some((3, 2)),
            ..base.clone()
        },
        PrintSettings {
            repeat_columns: Some((1, CellAddr::MAX_COLUMN + 1)),
            ..base.clone()
        },
        PrintSettings {
            sheet_name: Some("Missing".to_owned()),
            ..base.clone()
        },
    ] {
        assert!(matches!(bad_settings(settings), PrintPdfError::Layout(_)));
    }
    assert!(matches!(
        bad_settings(PrintSettings {
            area: Some(CellRange::parse("A1:D5").expect("range")),
            max_printed_cells: 10,
            ..base.clone()
        }),
        PrintPdfError::LimitExceeded(_)
    ));
    assert!(matches!(
        bad_settings(PrintSettings {
            area: Some(CellRange::parse("A1:A10").expect("range")),
            row_breaks: vec![3, 5, 7, 9],
            max_pages: 1,
            ..base.clone()
        }),
        PrintPdfError::LimitExceeded(_)
    ));

    for bad_range in ["", "A0", "A1:B2:C3", "ZZZZ1", "A1:"] {
        assert!(
            matches!(CellRange::parse(bad_range), Err(PrintPdfError::Invalid(_))),
            "{bad_range:?} must be rejected"
        );
    }
    assert_eq!(
        CellRange::parse("D10:B2").expect("reversed range is normalized"),
        CellRange::parse("B2:D10").expect("normalized range")
    );
}

#[test]
fn pdf_empty_sheet_prints_one_blank_page() {
    let workbook = Workbook::with_sheet_name("Empty").expect("workbook");
    let result = export(
        &workbook,
        &PrintSettings {
            sheet_name: Some("Empty".to_owned()),
            page_numbering: PageNumbering::Footer,
            ..PrintSettings::default()
        },
    );
    assert_eq!(result.diagnostics.page_count, 1);
    assert_valid_pdf_structure(&result.bytes, 1);
    assert_eq!(
        result.diagnostics.print_area,
        CellRange::parse("A1").expect("A1")
    );
    assert_eq!(result.diagnostics.printed_cells, 0);
    assert_eq!(result.diagnostics.excluded_cells, 0);
    assert!(contains_bytes(&result.bytes, b"(Page 1 of 1)"));
}

#[test]
fn pdf_save_new_never_overwrites_an_existing_report() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut workbook, 0, "A1", "Report");
    let result = export(&workbook, &default_settings());
    let directory = tempfile::tempdir().expect("tempdir");
    let destination = directory.path().join("report.pdf");
    result.save_new(&destination).expect("first save");
    let saved = std::fs::read(&destination).expect("saved bytes");
    assert_eq!(saved, result.bytes);

    let error = result
        .save_new(&destination)
        .expect_err("existing destination must be refused");
    assert!(matches!(error, PrintPdfError::Conflict(_)));
    assert_eq!(
        std::fs::read(&destination).expect("unchanged"),
        result.bytes
    );

    // A failed export (CJK) happens before any file operation and leaves an
    // existing report untouched.
    let mut cjk = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut cjk, 0, "A1", "中文");
    let marker = directory.path().join("existing.pdf");
    std::fs::write(&marker, b"previous report").expect("marker");
    assert!(export_workbook_pdf(&cjk, &default_settings()).is_err());
    assert_eq!(
        std::fs::read(&marker).expect("marker readable"),
        b"previous report".as_slice()
    );
    assert!(matches!(
        result.save_new(&marker),
        Err(PrintPdfError::Conflict(_))
    ));
    assert_eq!(
        std::fs::read(&marker).expect("marker unchanged"),
        b"previous report".as_slice()
    );

    let missing = directory.path().join("missing").join("report.pdf");
    let error = result.save_new(&missing).expect_err("missing parent");
    assert!(matches!(error, PrintPdfError::Io(_)));

    let names: BTreeSet<String> = std::fs::read_dir(directory.path())
        .expect("dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        names,
        BTreeSet::from(["existing.pdf".to_owned(), "report.pdf".to_owned(),])
    );
}

#[test]
fn pdf_save_new_fails_closed_on_preexisting_target_without_temp_leftovers() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut workbook, 0, "A1", "New report");
    let result = export(&workbook, &default_settings());
    let directory = tempfile::tempdir().expect("tempdir");
    let target = directory.path().join("existing.pdf");
    std::fs::write(&target, b"sentinel existing report").expect("seed target");

    let error = result
        .save_new(&target)
        .expect_err("pre-existing target must never be overwritten");
    assert!(matches!(error, PrintPdfError::Conflict(_)));
    assert_eq!(
        std::fs::read(&target).expect("target readable"),
        b"sentinel existing report".as_slice()
    );
    let names_after_rejection: BTreeSet<String> = std::fs::read_dir(directory.path())
        .expect("dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        names_after_rejection,
        BTreeSet::from(["existing.pdf".to_owned()]),
        "failed no-clobber save must not leave temp files"
    );

    let fresh = directory.path().join("fresh.pdf");
    result.save_new(&fresh).expect("fresh target saves");
    assert_eq!(std::fs::read(&fresh).expect("fresh bytes"), result.bytes);
    assert_eq!(
        std::fs::read(&target).expect("target unchanged"),
        b"sentinel existing report".as_slice()
    );
}

#[test]
fn csv_to_pdf_monthly_report_end_to_end() {
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(
        b"month;amount;code;note\r\n\
          2026-01;1234.50;00123;\"quoted; note\"\r\n\
          2026-02;=1+2;00777;\"line1\r\nline2\"\r\n",
    );
    let options = CsvOptions::semicolon();
    let workbook = import_csv_to_workbook(&bytes, &options, "Monthly").expect("import to workbook");
    let settings = PrintSettings {
        sheet_name: Some("Monthly".to_owned()),
        repeat_rows: Some((1, 1)),
        page_numbering: PageNumbering::Footer,
        header_template: Some("Monthly report {sheet}".to_owned()),
        row_height: 30.0,
        ..PrintSettings::default()
    };
    let result = export(&workbook, &settings);
    assert_valid_pdf_structure(&result.bytes, 1);
    for expected in [
        b"(month)".as_slice(),
        b"(amount)",
        b"(code)",
        b"(note)",
        b"(2026-01)",
        b"(1234.5)",
        b"(00123)",
        b"(quoted; note)",
        b"(=1+2)",
        b"(00777)",
        b"(Monthly report Monthly)",
        b"(Page 1 of 1)",
    ] {
        assert!(
            contains_bytes(&result.bytes, expected),
            "missing {:?}",
            String::from_utf8_lossy(expected)
        );
    }
    // The injected formula stayed literal text and is not a formula cell.
    assert!(result.diagnostics.formula_cells.is_empty());
    assert_eq!(
        workbook.cell(0, a1("B3")).map(|cell| cell.value.clone()),
        Some(CellValue::Text("=1+2".to_owned()))
    );
    assert_eq!(
        workbook
            .sheet(0)
            .expect("sheet")
            .cell(a1("C2"))
            .map(|cell| cell.value.clone()),
        Some(CellValue::Text("00123".to_owned()))
    );
    assert!(result.diagnostics.overflows.is_empty());
}

#[test]
fn pdf_hidden_rows_and_columns_in_repeat_bands_are_reported() {
    let mut workbook = Workbook::with_sheet_name("Sheet1").expect("workbook");
    set_text(&mut workbook, 0, "A1", "BODY");
    set_text(&mut workbook, 0, "A4", "HIDDEN_REPEAT_ROW");
    set_text(&mut workbook, 0, "A6", "HIDDEN_OUTSIDE");
    set_text(&mut workbook, 0, "D1", "HIDDEN_REPEAT_COL");
    set_text(&mut workbook, 0, "F1", "HIDDEN_COL_OUTSIDE");
    let original = workbook.to_bytes().expect("workbook bytes");
    let patched = replace_part_text(&original, "xl/worksheets/sheet1.xml", |xml| {
        let with_row4 = xml.replacen("<row r=\"4\">", "<row r=\"4\" hidden=\"1\">", 1);
        assert!(with_row4 != xml, "row 4 start tag must exist");
        let with_row6 = with_row4.replacen("<row r=\"6\">", "<row r=\"6\" hidden=\"1\">", 1);
        assert!(with_row6 != with_row4, "row 6 start tag must exist");
        let with_cols = with_row6.replacen(
            "<sheetData>",
            "<cols><col min=\"4\" max=\"6\" width=\"10\" customWidth=\"1\" hidden=\"1\"/></cols><sheetData>",
            1,
        );
        assert!(with_cols != with_row6, "sheetData must exist");
        with_cols
    });
    let reopened = Workbook::from_bytes(&patched).expect("patched workbook opens");
    let settings = PrintSettings {
        sheet_name: Some("Sheet1".to_owned()),
        area: Some(CellRange::parse("A1:B2").expect("range")),
        repeat_rows: Some((3, 5)),
        repeat_columns: Some((3, 5)),
        ..default_settings()
    };
    let result = export(&reopened, &settings);
    assert_valid_pdf_structure(&result.bytes, 1);
    assert_eq!(result.diagnostics.hidden_rows, vec![4]);
    assert_eq!(result.diagnostics.hidden_columns, vec![4, 5]);
    assert!(!contains_bytes(&result.bytes, b"(HIDDEN_REPEAT_ROW)"));
    assert!(!contains_bytes(&result.bytes, b"(HIDDEN_REPEAT_COL)"));
    assert!(!contains_bytes(&result.bytes, b"(HIDDEN_OUTSIDE)"));
    assert!(!contains_bytes(&result.bytes, b"(HIDDEN_COL_OUTSIDE)"));
}
