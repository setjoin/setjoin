//! C08 (#1029) exercises the same detail rows through CSV, XLSX and bounded PDF export.

use setjoin_spreadsheet::{
    print_area_cap::{admit_print_area, export_checked_pdf, parse_print_area, PrintBudget},
    print_pdf::{
        export_workbook_pdf, parse_csv, ColumnType, CsvDiagnosticKind, CsvOptions,
        ImportWarningKind, PrintPdfError, PrintSettings,
    },
    CellAddr, CellValue, Workbook,
};

const DETAILS: &str = "Batch,Code,Note,Amount,Owner\r\n\
                       L1,0007,\"red, blue\",12.50,Ann\r\n\
                       L2,0008,,3,Bea\r\n\
                       L3,0009,=D2+D3,4.25,Cal\r\n\
                       L4,0010,\u{672b},999,Dan\r\n";

fn options() -> CsvOptions {
    CsvOptions {
        max_input_bytes: DETAILS.len(),
        max_rows: 4,
        max_columns: 5,
        max_field_chars: 9,
        column_types: vec![
            ColumnType::Text,
            ColumnType::Auto,
            ColumnType::Auto,
            ColumnType::Number,
            ColumnType::Text,
        ],
        ..CsvOptions::comma()
    }
}

fn settings() -> PrintSettings {
    PrintSettings {
        sheet_name: Some("Details".into()),
        area: Some(parse_print_area("$C$2:$D$4").expect("detail area")),
        repeat_rows: Some((1, 1)),
        repeat_columns: Some((2, 2)),
        row_breaks: vec![4],
        column_breaks: vec![4],
        max_pages: 4,
        max_printed_cells: 20,
        ..PrintSettings::default()
    }
}

#[test]
fn detail_limits_report_the_first_excess_record_or_field() {
    use CsvDiagnosticKind::{ColumnLimit, FieldLimit, InputTooLarge, RowLimit};

    for (kind, row, column) in [
        (InputTooLarge, 0, 0),
        (RowLimit, 5, 1),
        (ColumnLimit, 1, 5),
        (FieldLimit, 2, 3),
    ] {
        let mut limits = options();
        match kind {
            InputTooLarge => limits.max_input_bytes -= 1,
            RowLimit => limits.max_rows -= 1,
            ColumnLimit => limits.max_columns -= 1,
            FieldLimit => limits.max_field_chars -= 1,
            _ => unreachable!(),
        }
        let error = parse_csv(DETAILS.as_bytes(), &limits).expect_err("one over the limit");
        let PrintPdfError::Csv(diagnostic) = error else {
            panic!("expected a CSV diagnostic for {kind:?}, got {error:?}");
        };
        assert_eq!(
            (diagnostic.kind, diagnostic.row, diagnostic.column),
            (kind, row, column)
        );
    }
}

#[test]
fn reopened_details_print_only_the_body_and_titles() -> Result<(), PrintPdfError> {
    let import = parse_csv(DETAILS.as_bytes(), &options())?;
    assert_eq!((import.row_count(), import.column_count()), (4, 5));
    assert_eq!(import.columns[1].leading_zeros_preserved, 4);
    assert_eq!(import.warnings.len(), 1);
    let warning = &import.warnings[0];
    assert_eq!(warning.kind, ImportWarningKind::FormulaInjectionDisabled);
    assert_eq!((warning.row, warning.column), (4, 3));

    let xlsx = import.to_workbook("Details")?.to_bytes()?;
    let book = Workbook::from_bytes(&xlsx)?;
    let note = book
        .cell(0, CellAddr::from_a1("C4")?)
        .expect("literal note");
    assert_eq!(note.value, CellValue::Text("=D2+D3".into()));
    assert!(!note.is_formula());
    let amount = book.cell(0, CellAddr::from_a1("D2")?).expect("amount");
    assert_eq!(amount.value, CellValue::Number(12.5));

    let layout = settings();
    // Three body rows plus two titles, crossed with two body columns plus two titles.
    assert_eq!(
        admit_print_area(&book, 0, &layout)?,
        PrintBudget {
            pages_down: 2,
            pages_across: 2,
            pages: 4,
            printed_cells: 20,
        }
    );
    let pdf = export_checked_pdf(&book, 0, &layout)?;
    let diagnostics = &pdf.diagnostics;
    assert_eq!(diagnostics.print_area, parse_print_area("C2:D4")?);
    assert_eq!(diagnostics.page_count, 4);
    assert_eq!(diagnostics.printed_cells, 19); // C3 is blank but consumes a grid position.
    assert_eq!(diagnostics.excluded_cells, 13); // Columns A and E, plus B5:D5.
    assert!(diagnostics.formula_cells.is_empty());
    assert!(diagnostics.overflows.is_empty());
    assert!(pdf.bytes.starts_with(b"%PDF-1.4\n"));
    assert!(pdf.bytes.ends_with(b"%%EOF\n"));

    // C08 emits one uncompressed stream per page. Check the text operators in
    // order so a missing title or a detail leaking onto another page fails.
    let document = String::from_utf8_lossy(&pdf.bytes);
    let pages: Vec<Vec<&str>> = document
        .split("\nstream\n")
        .skip(1)
        .map(|stream| {
            let (content, _) = stream.split_once("\nendstream").expect("complete page");
            content
                .lines()
                .filter_map(|line| line.split_once(" Tm (")?.1.strip_suffix(") Tj"))
                .collect()
        })
        .collect();
    assert_eq!(
        pages,
        [
            vec!["Code", "Note", "0007", "red, blue", "0008", "Page 1 of 4"],
            vec!["Code", "Note", "0009", "=D2+D3", "Page 2 of 4"],
            vec!["Code", "Amount", "0007", "12.5", "0008", "3", "Page 3 of 4"],
            vec!["Code", "Amount", "0009", "4.25", "Page 4 of 4"],
        ]
    );
    Ok(())
}

#[test]
fn preflight_and_renderer_count_titles_and_blanks() -> Result<(), PrintPdfError> {
    let book = parse_csv(DETAILS.as_bytes(), &options())?.to_workbook("Details")?;
    for (max_pages, max_printed_cells) in [(3, 20), (4, 19)] {
        let layout = PrintSettings {
            max_pages,
            max_printed_cells,
            ..settings()
        };
        assert!(matches!(
            admit_print_area(&book, 0, &layout),
            Err(PrintPdfError::LimitExceeded(_))
        ));
        assert!(matches!(
            export_workbook_pdf(&book, &layout),
            Err(PrintPdfError::LimitExceeded(_))
        ));
    }
    Ok(())
}

#[test]
fn extending_the_area_one_row_exposes_the_first_unprintable_detail() -> Result<(), PrintPdfError> {
    let book = parse_csv(DETAILS.as_bytes(), &options())?.to_workbook("Details")?;
    let layout = PrintSettings {
        area: Some(parse_print_area("C2:D5")?),
        max_printed_cells: 24,
        ..settings()
    };
    let address = CellAddr::from_a1("C5")?;
    assert!(matches!(
        export_checked_pdf(&book, 0, &layout),
        Err(PrintPdfError::UnsupportedText {
            sheet,
            cell: Some(cell),
            character: '\u{672b}',
        }) if sheet == "Details" && cell == address
    ));
    Ok(())
}
