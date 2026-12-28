//! GridSet C05 (#1077) validation against structured tables and scoped names.

mod support;

use setjoin_spreadsheet::CellValue::{Number, Text};
use setjoin_spreadsheet::ValidationErrorStyle::{Information, Stop, Warning};
use setjoin_spreadsheet::{
    DataValidationRule, Error, Result, TotalsRowFunction, ValidationErrorStyle, ValidationOperator,
    ValidationResult, ValidationType, Workbook,
};
use support::a1;

const INVENTORY: usize = 0;
const DISPATCH: usize = 1;

fn assert_number(book: &Workbook, sheet: usize, cell: &str, expected: f64) {
    assert_eq!(
        book.effective_value(sheet, a1(cell)),
        Some(&Number(expected)),
        "sheet {sheet}, cell {cell}"
    );
}

fn quantity_rule(cell: &str, limit: &str, style: ValidationErrorStyle) -> DataValidationRule {
    DataValidationRule {
        sqref: vec![(a1(cell), a1(cell))],
        kind: ValidationType::Whole,
        operator: ValidationOperator::Between,
        error_style: style,
        allow_blank: false,
        formula1: Some("1".into()),
        formula2: Some(limit.into()),
        error_title: Some("Quantity".into()),
        error_message: Some(format!("Enter a whole number from 1 to {limit}")),
        show_error_message: true,
    }
}

fn inventory() -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Inventory")?;
    book.add_sheet("Dispatch")?;
    for (cell, label) in [("B2", "Item"), ("C2", "Packs"), ("D2", "Units")] {
        book.set_cell_value(INVENTORY, a1(cell), Text(label.into()))?;
    }
    book.set_cell_value(INVENTORY, a1("B3"), Text("Pens".into()))?;
    book.set_cell_value(INVENTORY, a1("C3"), Number(2.0))?;
    book.set_cell_value(INVENTORY, a1("B4"), Text("Total".into()))?;
    book.add_table(INVENTORY, "Stock", a1("B2"), a1("D4"), 1, 1, true)?;
    book.set_formula(INVENTORY, a1("D3"), "[@Packs]*6")?;
    book.set_table_calculated_column_formula("Stock", "Units", "[@Packs]*6")?;
    book.set_table_totals_function("Stock", "Units", TotalsRowFunction::Sum)?;
    book.set_defined_name("AvailableUnits", "=Inventory!$D$4")?;
    book.add_data_validation(INVENTORY, quantity_rule("C3", "4", Stop))?;
    book.recalculate()?;
    assert_number(&book, INVENTORY, "D4", 12.0);
    Ok(book)
}

#[test]
fn append_moves_the_named_limit_and_validation_only_on_success() -> Result<()> {
    let mut book = inventory()?;
    book.add_data_validation(DISPATCH, quantity_rule("C2", "AvailableUnits", Stop))?;
    book.set_formula(DISPATCH, a1("D2"), "AvailableUnits-C2")?;
    book.recalculate()?;
    let before = book.to_bytes()?;

    // Both attempts would displace the totals row before validation runs.
    for row in [
        vec![Text("Pads".into())],
        vec![Text("Pads".into()), Number(2.5)],
    ] {
        assert!(matches!(
            book.append_table_row("Stock", &row),
            Err(Error::Conflict(message)) if message.contains("C4") && message.contains("1 to 4")
        ));
        assert_eq!(book.to_bytes()?, before);
    }

    assert_eq!(
        book.append_table_row("Stock", &[Text("Pads".into()), Number(3.0)])?,
        4
    );
    book.recalculate_incremental()?;
    let mut book = Workbook::from_bytes(&book.to_bytes()?)?;
    let stock = book.table_by_name("stock").expect("reopened stock table");
    assert_eq!(stock.ref_string(), "B2:D5");
    assert_eq!(stock.auto_filter_string().as_deref(), Some("B2:D4"));
    assert_eq!(stock.totals_row(), Some(5));
    assert_eq!(stock.columns[2].totals_row_function, TotalsRowFunction::Sum);
    assert_eq!(
        stock.columns[2].calculated_column_formula.as_deref(),
        Some("[@Packs]*6")
    );
    assert_eq!(
        book.data_validations(INVENTORY)[0].sqref,
        [(a1("C3"), a1("C4"))]
    );
    assert_eq!(
        book.defined_name("AvailableUnits")?.as_deref(),
        Some("Inventory!$D$5")
    );
    assert_number(&book, INVENTORY, "D4", 18.0);
    assert_number(&book, INVENTORY, "D5", 30.0);
    assert_number(&book, DISPATCH, "D2", 30.0);
    assert_eq!(
        book.set_cell_value_validated(DISPATCH, a1("C2"), Number(30.0))?,
        ValidationResult::Valid
    );

    // Shrinking the table must lower the limit even before the next recalc.
    book.delete_rows(INVENTORY, 4, 1)?;
    assert_eq!(
        book.defined_name("AvailableUnits")?.as_deref(),
        Some("Inventory!$D$4")
    );
    assert_eq!(
        book.data_validations(INVENTORY),
        &[quantity_rule("C3", "4", Stop)]
    );
    assert!(matches!(
        book.set_cell_value_validated(DISPATCH, a1("C2"), Number(13.0))?,
        ValidationResult::Rejected(diag) if diag.blocked && diag.address == a1("C2")
    ));
    assert_number(&book, DISPATCH, "C2", 30.0);
    assert_eq!(
        book.set_cell_value_validated(DISPATCH, a1("C2"), Number(12.0))?,
        ValidationResult::Valid
    );
    book.recalculate_incremental()?;
    assert_number(&book, DISPATCH, "D2", 0.0);
    Ok(())
}

#[test]
fn copied_list_uses_its_own_range_then_falls_back_to_the_table_body() -> Result<()> {
    let mut book = inventory()?;
    book.set_defined_name("Items", "Stock[Item]")?;
    book.set_scoped_defined_name("Items", "Dispatch!$F$2:$F$3", Some(DISPATCH))?;
    book.set_cell_value(DISPATCH, a1("F2"), Text("Paper".into()))?;
    book.set_cell_value(DISPATCH, a1("F3"), Text("Tape".into()))?;
    let list = DataValidationRule {
        sqref: vec![(a1("B2"), a1("B3"))],
        kind: ValidationType::List,
        operator: ValidationOperator::Equal,
        error_style: Stop,
        allow_blank: false,
        formula1: Some("Items".into()),
        formula2: None,
        error_title: Some("Item".into()),
        error_message: Some("Choose a listed item".into()),
        show_error_message: true,
    };
    book.add_data_validation(DISPATCH, list.clone())?;
    let copy = book.copy_sheet(DISPATCH, Some("Express Orders"))?;
    book.set_cell_value(copy, a1("F3"), Text("Ink".into()))?;
    book.move_sheet(copy, 0)?;

    let mut book = Workbook::from_bytes(&book.to_bytes()?)?;
    let express = book.sheet_index("Express Orders").expect("copy");
    let original = book.sheet_index("Dispatch").expect("source");
    assert_eq!((express, original), (0, 2));
    assert_eq!(book.table_by_name("Stock").expect("stock").sheet_index, 1);
    assert_eq!(
        book.defined_name_in_scope("items", Some(express))?
            .as_deref(),
        Some("'Express Orders'!$F$2:$F$3")
    );
    for (sheet, allowed, denied) in [(express, "Ink", "Tape"), (original, "Tape", "Ink")] {
        assert_eq!(book.data_validations(sheet), std::slice::from_ref(&list));
        assert_eq!(
            book.set_cell_value_validated(sheet, a1("B3"), Text(allowed.into()))?,
            ValidationResult::Valid
        );
        assert!(matches!(
            book.set_cell_value_validated(sheet, a1("B3"), Text(denied.into()))?,
            ValidationResult::Rejected(diag) if diag.sheet_index == sheet && diag.blocked
        ));
        assert_eq!(
            book.effective_value(sheet, a1("B3")),
            Some(&Text(allowed.into()))
        );
    }

    assert!(book.remove_scoped_defined_name("ITEMS", Some(express))?);
    assert!(matches!(
        book.validate_cell_input(express, a1("B3"), &Text("Pads".into()))?,
        ValidationResult::Rejected(_)
    ));
    book.append_table_row("Stock", &[Text("Pads".into()), Number(1.0)])?;
    for item in ["Pens", "Pads"] {
        assert_eq!(
            book.validate_cell_input(express, a1("B3"), &Text(item.into()))?,
            ValidationResult::Valid
        );
    }
    for item in ["Item", "Total", "Ink"] {
        assert!(matches!(
            book.validate_cell_input(express, a1("B3"), &Text(item.into()))?,
            ValidationResult::Rejected(diag) if diag.rule_kind == ValidationType::List
        ));
    }
    assert!(matches!(
        book.validate_cell_input(original, a1("B3"), &Text("Pads".into()))?,
        ValidationResult::Rejected(_)
    ));
    Ok(())
}

#[test]
fn overlapping_rules_use_the_highest_severity_and_fresh_totals() -> Result<()> {
    let mut book = inventory()?;
    for (style, limit) in [
        (Information, "AvailableUnits/4"),
        (Warning, "AvailableUnits/2"),
        (Stop, "AvailableUnits"),
    ] {
        book.add_data_validation(DISPATCH, quantity_rule("C2", limit, style))?;
    }
    let mut book = Workbook::from_bytes(&book.to_bytes()?)?;
    let target = a1("C2");
    assert_eq!(
        book.set_cell_value_validated(DISPATCH, target, Number(3.0))?,
        ValidationResult::Valid
    );
    assert!(matches!(
        book.set_cell_value_validated(DISPATCH, target, Number(4.0))?,
        ValidationResult::Information(diag) if !diag.blocked && diag.error_style == Information
    ));
    assert_eq!(book.effective_value(DISPATCH, target), Some(&Number(4.0)));
    assert!(matches!(
        book.set_cell_value_validated(DISPATCH, target, Number(7.0))?,
        ValidationResult::Warning(diag) if !diag.blocked && diag.error_style == Warning
    ));
    assert!(matches!(
        book.set_cell_value_validated(DISPATCH, target, Number(13.0))?,
        ValidationResult::Rejected(diag) if diag.blocked && diag.error_style == Stop
            && diag.title.as_deref() == Some("Quantity") && diag.rule_kind == ValidationType::Whole
    ));
    assert_eq!(book.effective_value(DISPATCH, target), Some(&Number(7.0)));

    // Doubling stock changes the verdict while the displayed total is still 12.
    assert_eq!(
        book.set_cell_value_validated(INVENTORY, a1("C3"), Number(4.0))?,
        ValidationResult::Valid
    );
    assert_number(&book, INVENTORY, "D4", 12.0);
    assert!(matches!(
        book.validate_cell_input(DISPATCH, target, &Number(13.0))?,
        ValidationResult::Warning(_)
    ));
    assert_eq!(book.effective_value(DISPATCH, target), Some(&Number(7.0)));
    book.recalculate_incremental()?;
    assert_number(&book, INVENTORY, "D4", 24.0);
    Ok(())
}
