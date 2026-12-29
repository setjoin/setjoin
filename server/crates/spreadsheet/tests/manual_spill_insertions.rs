//! C03/C04 manual display caches stay separate from authored cells and calculation inputs.

mod support;

use setjoin_spreadsheet::{
    CalcMode, CellValue, DataValidationRule, Result, SpillBlockerKind, ValidationErrorStyle,
    ValidationOperator, ValidationResult, ValidationType, Workbook,
};
use support::{a1, xlsx_entries};

fn assert_number(book: &Workbook, sheet: usize, address: &str, expected: f64) {
    assert_eq!(
        book.effective_value(sheet, a1(address)),
        Some(&CellValue::Number(expected)),
        "{sheet}!{address}"
    );
}

#[test]
fn inserting_rows_keeps_manual_spill_displays_until_recalculation() -> Result<()> {
    let mut book = Workbook::with_sheet_name("Data")?;
    book.add_sheet("Report")?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_array_formula(0, a1("B2"), "SEQUENCE(3,2,10,10)")?;
    book.set_number_format(0, a1("C3"), "0.00")?;
    book.set_formula(1, a1("A1"), "SUM(Data!B2#)")?;
    book.set_formula(1, a1("A2"), "Data!C4+1")?;
    book.set_formula(1, a1("C1"), "{7;8}")?;
    book.calculate_now()?;

    // A previously calculated workbook and an imported manual display must agree.
    let imported = Workbook::from_bytes(&book.to_bytes()?)?;
    for mut edited in [book, imported] {
        edited.insert_rows(0, 2, 2)?;
        assert!(edited.spill_range(0, a1("B2")).is_none());
        assert_eq!(edited.effective_value(0, a1("C3")), None);
        assert_eq!(edited.spill_anchor_of(0, a1("C6")), Some(a1("B4")));
        assert!(edited.cell(0, a1("C6")).is_none());
        assert_number(&edited, 0, "C5", 40.0);
        assert_number(&edited, 1, "C2", 8.0);
        edited.set_array_formula(0, a1("B4"), "SEQUENCE(2,2,100,10)")?;
        assert!(edited.is_stale(0, a1("C6")));
        assert_number(&edited, 0, "C6", 60.0);
        assert_number(&edited, 1, "A1", 210.0);
        assert_eq!(edited.evaluate_cell(1, a1("A1"))?, CellValue::Number(460.0));
        assert_number(&edited, 0, "C6", 60.0);

        edited.calculate_now()?;
        assert!(edited.dirty_cells()?.is_empty());
        assert_eq!(edited.effective_value(0, a1("C6")), None);
        assert_number(&edited, 0, "C5", 130.0);
        assert_number(&edited, 1, "A1", 460.0);
        assert_number(&edited, 1, "A2", 1.0);
    }
    Ok(())
}

#[test]
fn formula_over_a_shifted_follower_retains_its_display_and_survives_manual_save() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_formula(0, a1("A1"), "SEQUENCE(3)")?;
    book.calculate_now()?;
    book.insert_columns(0, 1, 1)?;
    book.set_formula(0, a1("B3"), "6*7")?;
    assert_number(&book, 0, "B3", 3.0);
    assert!(book.is_stale(0, a1("B3")));
    assert_eq!(book.evaluate_cell(0, a1("B3"))?, CellValue::Number(42.0));

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_number(&reopened, 0, "B3", 3.0);
    assert!(!reopened.is_spilled_cell(0, a1("B3")));
    reopened.calculate_now()?;
    let blocked = reopened.spill_diagnostic(0, a1("B1")).expect("blocker");
    assert_eq!(blocked.kind, SpillBlockerKind::Occupied);
    assert_eq!(blocked.blockers, [a1("B3")]);
    assert_number(&reopened, 0, "B3", 42.0);

    reopened.clear_cell(0, a1("B3"))?;
    reopened.calculate_now()?;
    assert!(reopened.spill_diagnostic(0, a1("B1")).is_none());
    assert_eq!(reopened.spill_anchor_of(0, a1("B3")), Some(a1("B1")));
    assert_number(&reopened, 0, "B3", 3.0);
    let recovered = Workbook::from_bytes(&reopened.to_bytes()?)?;
    assert!(recovered.is_array_formula(0, a1("B1")));
    assert_number(&recovered, 0, "B3", 3.0);
    Ok(())
}

#[test]
fn insertion_discards_split_displays_and_tracks_followers_of_replaced_anchors() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_formula(0, a1("A1"), "{10;20;30}")?;
    book.set_formula(0, a1("B3"), "{40;50}")?;
    book.calculate_now()?;
    book.set_cell_value(0, a1("B3"), CellValue::Number(99.0))?;
    book.insert_rows(0, 2, 1)?;
    assert_eq!(book.effective_value(0, a1("A2")), None);
    assert!(book.spill_range(0, a1("A1")).is_none());
    assert_number(&book, 0, "B4", 99.0);
    assert_number(&book, 0, "B5", 50.0);
    assert!(book.is_stale(0, a1("B5")));
    book.calculate_now()?;
    assert_number(&book, 0, "A2", 20.0);
    assert_number(&book, 0, "A3", 30.0);
    assert_eq!(book.effective_value(0, a1("B5")), None);
    Ok(())
}

#[test]
fn insertion_past_the_last_row_does_not_leave_a_partial_spill() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_formula(0, a1("A1048574"), "SEQUENCE(3)")?;
    book.calculate_now()?;
    assert_number(&book, 0, "A1048576", 3.0);
    book.insert_rows(0, 1, 1)?;
    assert!(book.spill_ranges(0).is_empty());
    assert_eq!(book.effective_value(0, a1("A1048576")), None);
    book.calculate_now()?;
    let blocked = book.spill_diagnostic(0, a1("A1048575")).expect("boundary");
    assert_eq!(blocked.kind, SpillBlockerKind::Boundary);
    Ok(())
}

#[test]
fn a_retired_spill_cannot_satisfy_a_stop_rule_in_a_formula_free_workbook() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_formula(0, a1("A1"), "SEQUENCE(2)")?;
    book.calculate_now()?;
    book.set_cell_value(0, a1("A1"), CellValue::Number(99.0))?;
    book.insert_rows(0, 1, 1)?;
    let target = a1("C2");
    book.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(target, target)],
            kind: ValidationType::CustomFormula,
            operator: ValidationOperator::Between,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: false,
            formula1: Some("ISREF($A$2#)".into()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )?;

    let reject = |book: &mut Workbook| -> Result<()> {
        let outcome = book.set_cell_value_validated(0, target, CellValue::Number(7.0))?;
        assert!(matches!(outcome, ValidationResult::Rejected(d) if d.blocked));
        assert!(book.cell(0, target).is_none());
        assert_number(book, 0, "A2", 99.0);
        Ok(())
    };
    reject(&mut book)?;
    assert_number(&book, 0, "A3", 2.0);
    assert!(book.is_stale(0, a1("A3")));
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    reject(&mut reopened)?;
    book.calculate_now()?;
    assert_eq!(book.effective_value(0, a1("A3")), None);
    reject(&mut book)?;
    let mut calculated = Workbook::from_bytes(&book.to_bytes()?)?;
    reject(&mut calculated)?;

    // The same rule accepts the write once a real spill exists again.
    reopened.set_formula(0, a1("A2"), "SEQUENCE(2)")?;
    let outcome = reopened.set_cell_value_validated(0, target, CellValue::Number(7.0))?;
    assert_eq!(outcome, ValidationResult::Valid);
    assert_number(&reopened, 0, "C2", 7.0);
    Ok(())
}

#[test]
fn a_stale_spill_cannot_turn_a_plain_replacement_into_an_explicit_array() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    for addr in ["A1", "C1"] {
        book.set_array_formula(0, a1(addr), "SEQUENCE(2)")?;
    }
    book.calculate_now()?;
    book.insert_rows(0, 1, 1)?;
    book.set_formula(0, a1("A2"), "6*7")?;
    book.set_array_formula(0, a1("C2"), "6*7")?;
    assert_number(&book, 0, "A3", 2.0);

    let check_save = |book: &Workbook| -> Result<Workbook> {
        assert!(!book.is_array_formula(0, a1("A2")));
        assert!(book.is_array_formula(0, a1("C2")));
        let bytes = book.to_bytes()?;
        let entries = xlsx_entries(&bytes);
        let xml = std::str::from_utf8(&entries["xl/worksheets/sheet1.xml"]).expect("sheet XML");
        assert!(xml.contains("<f>6*7</f>"));
        assert!(xml.contains(r#"<f t="array" ref="C2">6*7</f>"#));
        let reopened = Workbook::from_bytes(&bytes)?;
        assert!(!reopened.is_array_formula(0, a1("A2")));
        assert!(reopened.is_array_formula(0, a1("C2")));
        Ok(reopened)
    };
    let pending = check_save(&book)?;
    assert_number(&pending, 0, "A2", 1.0);
    for mut candidate in [book, pending] {
        candidate.calculate_now()?;
        let reopened = check_save(&candidate)?;
        for addr in ["A2", "C2"] {
            assert_number(&reopened, 0, addr, 42.0);
        }
        assert!(reopened.spill_ranges(0).is_empty());
    }
    Ok(())
}
