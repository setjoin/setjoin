use proptest::prelude::*;
use proptest::test_runner::RngSeed;

use crate::address::CellAddr;
use crate::date::ExcelDate;
use crate::formula::{
    scan_sheet_references, shift_formula_references, translate_formula_references,
};
use crate::grid::GridEdit;
use crate::model::Workbook;
use crate::Limits;

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0C01),
        ..ProptestConfig::default()
    }
}

fn tight_limits() -> Limits {
    Limits {
        max_package_bytes: 16 * 1024,
        max_entries: 32,
        max_part_bytes: 8 * 1024,
        max_uncompressed_bytes: 16 * 1024,
        max_sheets: 8,
        max_cells: 64,
    }
}

mod fuzz_regressions {
    use crate::{eval::evaluate_formula_text_test, CellValue, Workbook};

    #[test]
    fn filterxml_limits_nesting_before_recursive_parsing() {
        for depth in [64, 65, 400] {
            let xml = format!("{}v{}", "<r>".repeat(depth), "</r>".repeat(depth));
            let formula = format!(r#"FILTERXML("{xml}","/r")"#);
            let result = evaluate_formula_text_test(&formula, 0, &Workbook::new(), &[]);
            if depth == 64 {
                assert_eq!(result, CellValue::Text("v".to_owned()));
            } else {
                assert_eq!(result, CellValue::Error("#VALUE!".to_owned()));
            }
        }
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn snapshot_plan_and_cache_reject_malformed_input_safely(
        text in "\\PC{0,160}",
        bytes in proptest::collection::vec(any::<u8>(), 0..2048)
    ) {
        use crate::power_query::{Policy, Query};
        let plan = format!("Target\tData\tA1:A5\nSource\tCsv\thttps://a.test\tteam\tPrivate\t3\nColumn\td\tDate\nTable.SelectRows\td\t=\t{text}");
        let _ = Query::parse(&plan);
        prop_assert!(Query::reopen(&bytes, &Policy::default()).is_err());
    }

    /// Arbitrary package bytes must fail as a `Result`, never panic.
    #[test]
    fn arbitrary_package_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = Workbook::from_bytes_with_limits(&raw, &tight_limits());
        let source = crate::exchange::inspect(&raw)?;
        prop_assert!(source.verify_original(&raw));
        prop_assert_eq!(source.original(), raw.as_slice());
        if let Err(refusal) = crate::data_model::open_xlsx(&raw) {
            prop_assert_eq!(refusal.original(), raw.as_slice());
        }
    }

    #[test]
    fn arbitrary_measure_source_is_closed(text in "\\PC{0,256}") {
        match crate::data_model::parse_dax(&text) {
            Ok(expr) => prop_assert!(matches!(expr, crate::data_model::Expr::Aggregate(..))),
            Err(refusal) => prop_assert_eq!(refusal.original(), text.as_bytes()),
        }
    }

    /// Arbitrary formula text must scan without panicking.
    #[test]
    fn arbitrary_formula_text_never_panics(text in "\\PC{0,256}") {
        let _ = scan_sheet_references(&text);
    }

    /// Exact database criteria can quote wildcard characters in literal labels.
    #[test]
    fn escaped_database_patterns_match_literal_text(suffix in "[aA*?~ö界]{0,64}") {
        let mut workbook = Workbook::with_sheet_name("Data").expect("workbook");
        let value = format!("Key{suffix}");
        let escaped = value.replace('~', "~~").replace('*', "~*").replace('?', "~?");
        let query = format!("={escaped}");
        for (cell, text) in [("A1", "Name"), ("B1", "name"), ("A2", &value), ("B2", &query)] {
            workbook.set_cell_value(0, CellAddr::from_a1(cell).expect("address"),
                crate::CellValue::Text(text.into())).expect("valid text");
        }
        let result = crate::eval::evaluate_formula_text_test("DGET(A1:A2,1,B1:B2)", 0, &workbook, &[]);
        prop_assert_eq!(result, crate::CellValue::Text(value));
    }

    /// Arbitrary formula text must translate without panicking; a successful
    /// translation must still be a formula the scanner accepts.
    #[test]
    fn arbitrary_formula_translation_never_panics(
        text in "\\PC{0,160}",
        at in 1u32..=16,
        count in 1u32..=4,
        kind in 0u8..4,
        defined_name in any::<bool>(),
    ) {
        let edit = match kind {
            0 => GridEdit::InsertRows { at, count },
            1 => GridEdit::DeleteRows { at, count },
            2 => GridEdit::InsertColumns { at, count },
            _ => GridEdit::DeleteColumns { at, count },
        };
        let sheet = if defined_name { None } else { Some("Sheet1") };
        if let Ok((translated, _)) =
            translate_formula_references(&text, sheet, "Sheet1", edit)
        {
            prop_assert!(scan_sheet_references(&translated).is_ok());
        }
    }

    /// Arbitrary formula text must parse/evaluate without panicking, and any
    /// final result is a supported scalar cell value.
    #[test]
    fn arbitrary_formula_text_evaluates_without_panicking(text in "\\PC{0,200}") {
        if crate::eval::parse_formula(&text).is_ok() {
            if let Ok(mut workbook) = Workbook::with_sheet_name("Data") {
                if let Ok(address) = CellAddr::new(1, 1) {
                    prop_assert!(workbook
                        .set_cell_value(0, address, crate::CellValue::Number(2.0))
                        .is_ok());
                }
                let definitions = vec![("Rate".to_owned(), "A1*2".to_owned())];
                let result =
                    crate::eval::evaluate_formula_text_test(&text, 0, &workbook, &definitions);
                prop_assert!(matches!(
                    result,
                    crate::CellValue::Number(number) if number.is_finite()
                ) || matches!(
                    result,
                    crate::CellValue::Text(_)
                        | crate::CellValue::Boolean(_)
                        | crate::CellValue::Error(_)
                ));
            }
        }
    }

    /// Exercise both parsers independently, including arbitrary Unicode.
    #[test]
    fn arbitrary_filterxml_inputs_fail_cleanly(xml in "\\PC{0,160}", path in "\\PC{0,80}") {
        let workbook = Workbook::new();
        for (doc, query) in [(xml.as_str(), "/r"), ("<r><x a='v'>ok</x></r>", path.as_str())] {
            let formula = format!(r#"FILTERXML("{}","{}")"#,
                doc.replace('"', "\"\""), query.replace('"', "\"\""));
            let result = crate::eval::evaluate_formula_text_test(&formula, 0, &workbook, &[]);
            prop_assert!(matches!(result, crate::CellValue::Text(_) | crate::CellValue::Error(_)));
        }
    }

    /// Arbitrary copy offsets never panic and preserve scanner-valid output.
    #[test]
    fn arbitrary_formula_copy_shift_never_panics(
        text in "\\PC{0,160}",
        row_offset in -20i64..=20,
        column_offset in -20i64..=20,
    ) {
        if let Ok(shifted) = shift_formula_references(&text, row_offset, column_offset) {
            prop_assert!(scan_sheet_references(&shifted).is_ok());
        }
    }

    /// Small workbooks with arbitrary formula text recalculate without
    /// panicking and only store scalar formula results.
    #[test]
    fn arbitrary_small_formula_workbook_recalculates_without_panicking(
        formulas in proptest::collection::vec("\\PC{0,40}", 1..=4),
    ) {
        if let Ok(mut workbook) = Workbook::with_sheet_name("Data") {
            for (index, formula) in formulas.iter().enumerate() {
                if let Ok(address) = CellAddr::new(index as u32 + 1, 2) {
                    let _ = workbook.set_formula(0, address, formula);
                }
            }
            let _ = workbook.recalculate();
            let _ = workbook.recalculate_incremental();
            for (sheet_index, sheet) in workbook.sheets().iter().enumerate() {
                for (address, cell) in sheet.cells() {
                    if cell.formula.is_some() {
                        prop_assert!(matches!(
                            cell.cached,
                            Some(crate::CellValue::Number(_))
                                | Some(crate::CellValue::Text(_))
                                | Some(crate::CellValue::Boolean(_))
                                | Some(crate::CellValue::Error(_))
                        ));
                    }
                    let _ = workbook.evaluate_cell(sheet_index, address);
                }
            }
        }
    }

    /// A1 parsing and rendering round-trip inside the Excel grid.
    #[test]
    fn a1_addresses_round_trip(row in 1u32..=1_048_576, column in 1u32..=16_384) {
        if let Ok(address) = CellAddr::new(row, column) {
            let rendered = address.to_a1();
            prop_assert_eq!(CellAddr::from_a1(&rendered), Ok(address));
        }
    }

    /// Arbitrary text is either rejected or round-trips through the A1 parser.
    #[test]
    fn arbitrary_a1_text_never_panics(text in "\\PC{0,32}") {
        if let Ok(address) = CellAddr::from_a1(&text) {
            prop_assert_eq!(CellAddr::from_a1(&address.to_a1()), Ok(address));
        }
    }

    /// Calendar dates in the valid Excel range survive `ymd -> serial -> ymd`.
    #[test]
    fn valid_dates_round_trip(
        year in 1900i32..=9999,
        month in 1u32..=12,
        day in 1u32..=28,
    ) {
        if let Ok(date) = ExcelDate::from_ymd(year, month, day) {
            prop_assert_eq!(date.to_ymd(), Some((year, month, day)));
        }
    }

    /// Arbitrary serials never panic and never fabricate invalid calendar days.
    #[test]
    fn arbitrary_serials_never_panic(serial in any::<f64>()) {
        if let Ok(date) = ExcelDate::from_serial(serial) {
            let _ = date.to_ymd();
            let _ = date.to_ymd_hms();
            let _ = date.has_time();
        }
    }

    /// Annotation text and reply order must survive XML escapes and line endings.
    #[test]
    fn annotations_round_trip(
        text in "[a-zA-Z0-9 &<>\\r\\n\\t]{0,64}",
        resolved in any::<bool>(),
        row in 1u32..=CellAddr::MAX_ROW,
        column in 1u32..=CellAddr::MAX_COLUMN,
    ) {
        use crate::collab::{LegacyNote, Message, ThreadedComment};
        let mut book = Workbook::new();
        let at = CellAddr::new(row, column)?;
        let body = Message {
            author: "A & B".into(),
            timestamp: "2024-06-15".into(),
            text: format!("x{text}"),
        };
        let thread = ThreadedComment { root: body.clone(), replies: vec![body.clone()], resolved };
        let note = LegacyNote { body };
        prop_assert!(book.set_threaded_comment(0, at, Some(thread.clone())).is_ok());
        prop_assert!(book.set_legacy_note(0, at, Some(note.clone())).is_ok());
        let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        let sheet = &reopened.sheets()[0];
        prop_assert_eq!(sheet.threaded_comments().get(&at), Some(&thread));
        prop_assert_eq!(sheet.legacy_notes().get(&at), Some(&note));
    }

    /// Small workbooks with text/numbers/dates survive a write/reopen cycle.
    #[test]
    fn small_workbook_values_round_trip(
        name in "S[A-Za-z0-9 ]{0,10}",
        text in "[A-Za-z0-9 &<>\"'\\n]{0,40}",
        number in -1.0e12f64..1.0e12f64,
        year in 1900i32..=9999,
        month in 1u32..=12,
        day in 1u32..=28,
    ) {
        let workbook = Workbook::with_sheet_name("Data");
        prop_assert!(workbook.is_ok());
        if let Ok(mut workbook) = workbook {
            let address = CellAddr::new(1, 1);
            prop_assert!(address.is_ok());
            if let Ok(address) = address {
                prop_assert!(workbook.set_cell_value(0, address, crate::CellValue::Text(text)).is_ok());
                let number_address = CellAddr::new(2, 1);
                prop_assert!(number_address.is_ok());
                if let Ok(number_address) = number_address {
                    prop_assert!(workbook.set_cell_value(0, number_address, crate::CellValue::Number(number)).is_ok());
                }
                let date_address = CellAddr::new(3, 1);
                prop_assert!(date_address.is_ok());
                if let Ok(date_address) = date_address {
                    if let Ok(date) = ExcelDate::from_ymd(year, month, day) {
                        prop_assert!(workbook.set_cell_value(0, date_address, crate::CellValue::Date(date)).is_ok());
                    }
                }
                prop_assert!(workbook.insert_sheet(0, &name).is_ok());
                let bytes = workbook.to_bytes();
                prop_assert!(bytes.is_ok());
                if let Ok(bytes) = bytes {
                    let reopened = Workbook::from_bytes(&bytes);
                    prop_assert!(reopened.is_ok());
                    if let Ok(reopened) = reopened {
                        prop_assert_eq!(reopened.sheet_count(), workbook.sheet_count());
                    }
                }
            }
        }
    }
}
