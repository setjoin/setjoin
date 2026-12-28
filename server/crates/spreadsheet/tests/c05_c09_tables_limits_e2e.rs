//! GridSet C05 (#1077) table edits and validation under C09 (#1078) limits.

mod support;

use setjoin_spreadsheet::CellValue::{Number, Text};
use setjoin_spreadsheet::{
    CancelReason, CancelToken, CellAddr, DataValidationRule, Error, LimitKind, LimitProfile,
    Limits, RecalcError, RecalcMode, Result, ValidationErrorStyle, ValidationOperator,
    ValidationResult, ValidationType, Workbook,
};
use support::a1;

const ORDERS: usize = 0;
const SUMMARY: usize = 1;
const PROFILE: LimitProfile = LimitProfile::EXCEL_LTSC_2024;

fn choices(start: &str, end: &str) -> DataValidationRule {
    DataValidationRule {
        sqref: vec![(a1(start), a1(end))],
        kind: ValidationType::List,
        operator: ValidationOperator::Equal,
        error_style: ValidationErrorStyle::Stop,
        allow_blank: false,
        formula1: Some("Choices".into()),
        formula2: None,
        error_title: None,
        error_message: None,
        show_error_message: true,
    }
}

fn orders() -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Orders")?;
    book.add_sheet("Summary")?;
    book.set_cell_value(ORDERS, a1("A1"), Text("Qty".into()))?;
    book.set_cell_value(ORDERS, a1("B1"), Text("Amount".into()))?;
    book.set_cell_value(ORDERS, a1("A2"), Number(2.0))?;
    book.set_formula(ORDERS, a1("B2"), "=[@Qty]*3")?;
    book.add_table(ORDERS, "Lines", a1("A1"), a1("B2"), 1, 0, true)?;
    book.set_table_calculated_column_formula("Lines", "Amount", "=[@Qty]*3")?;

    // Orders accepts quantities from a fixed list. Summary offers only amounts
    // currently present in the calculated column, using the same rule text.
    book.set_cell_value(SUMMARY, a1("A1"), Number(2.0))?;
    book.set_cell_value(SUMMARY, a1("A2"), Number(5.0))?;
    book.set_scoped_defined_name("Choices", "=Summary!$A$1:$A$2", Some(ORDERS))?;
    book.set_defined_name("Choices", "=Lines[Amount]")?;
    book.add_data_validation(ORDERS, choices("A2", "A2"))?;
    book.add_data_validation(SUMMARY, choices("B2", "B2"))?;
    book.set_formula(SUMMARY, a1("B1"), "=SUM(Choices)")?;
    book.recalculate_with_limits(RecalcMode::Full, &PROFILE, &CancelToken::new())
        .result?;
    assert_cached(&book, SUMMARY, "B1", 6.0);
    Ok(book)
}

fn assert_cached(book: &Workbook, sheet: usize, address: &str, expected: f64) {
    let cell = book.cell(sheet, a1(address)).expect("formula cell");
    assert_eq!(cell.cached, Some(Number(expected)), "{sheet}!{address}");
}

#[test]
fn scoped_lists_follow_table_growth_and_reject_stale_amounts_after_reopen() -> Result<()> {
    let mut book = orders()?;
    let before = book.to_bytes()?;
    assert_eq!(
        book.validate_cell_input(SUMMARY, a1("B2"), &Number(6.0))?,
        ValidationResult::Valid
    );
    assert!(matches!(
        book.append_table_row("Lines", &[Number(6.0)]),
        Err(Error::Conflict(_))
    ));
    assert_eq!(book.to_bytes()?, before);
    assert_eq!(book.data_validations(ORDERS), &[choices("A2", "A2")]);
    assert!(book.cell(ORDERS, a1("B3")).is_none());

    assert_eq!(book.append_table_row("Lines", &[Number(5.0)])?, 3);
    book.recalculate_with_limits(RecalcMode::Incremental, &PROFILE, &CancelToken::new())
        .result?;
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    let table = reopened.table_by_name("Lines").expect("reopened table");
    assert_eq!(table.ref_string(), "A1:B3");
    assert_eq!(table.auto_filter_string().as_deref(), Some("A1:B3"));
    assert_eq!(reopened.data_validations(ORDERS), &[choices("A2", "A3")]);
    assert_eq!(reopened.data_validations(SUMMARY), &[choices("B2", "B2")]);
    assert_eq!(reopened.all_defined_names()?, book.all_defined_names()?);
    assert_cached(&reopened, ORDERS, "B3", 15.0);
    assert_cached(&reopened, SUMMARY, "B1", 21.0);

    assert_eq!(
        reopened.validate_cell_input(SUMMARY, a1("B2"), &Number(15.0))?,
        ValidationResult::Valid
    );
    assert_eq!(
        reopened.set_cell_value_validated(ORDERS, a1("A3"), Number(2.0))?,
        ValidationResult::Valid
    );
    // The old amount is still cached, but it has left the live list.
    assert_cached(&reopened, ORDERS, "B3", 15.0);
    assert!(matches!(
        reopened.set_cell_value_validated(SUMMARY, a1("B2"), Number(15.0))?,
        ValidationResult::Rejected(diag) if diag.blocked && diag.address == a1("B2")
    ));
    assert!(reopened.cell(SUMMARY, a1("B2")).is_none());
    reopened
        .recalculate_with_limits(RecalcMode::Incremental, &PROFILE, &CancelToken::new())
        .result?;
    assert_cached(&reopened, SUMMARY, "B1", 12.0);
    Ok(())
}

#[test]
fn expanded_table_retries_at_exact_grid_and_cell_limits_without_partial_caches() -> Result<()> {
    let mut book = orders()?;
    assert_eq!(
        book.set_cell_value_validated(ORDERS, a1("A2"), Number(5.0))?,
        ValidationResult::Valid
    );
    book.append_table_row("Lines", &[Number(2.0)])?;
    let pending = book.dirty_cells()?;
    assert_eq!(pending.len(), 3);
    let exact = LimitProfile {
        max_rows: 3,
        max_columns: 2,
        max_cells: 9, // Six table cells and three explicit summary cells.
        ..PROFILE
    };
    let token = CancelToken::new();
    for (profile, expected) in [
        (
            LimitProfile {
                max_rows: 2,
                ..exact
            },
            LimitKind::Rows,
        ),
        (
            LimitProfile {
                max_columns: 1,
                ..exact
            },
            LimitKind::Columns,
        ),
        (
            LimitProfile {
                max_cells: 8,
                ..exact
            },
            LimitKind::Cells,
        ),
    ] {
        for mode in [RecalcMode::Full, RecalcMode::Incremental] {
            let outcome = book.recalculate_with_limits(mode, &profile, &token);
            let error = outcome.result.expect_err("profile below workbook bounds");
            assert!(
                matches!(&error, RecalcError::LimitExceeded { kind, .. } if *kind == expected),
                "{mode:?} expected {expected:?}, got {error:?}"
            );
            assert_eq!(outcome.telemetry.evaluations, 0);
            assert_eq!(book.dirty_cells()?, pending);
        }
    }

    // Interrupt after both line amounts have been evaluated, before publication.
    let cancel = CancelToken::new();
    let stopped =
        book.recalculate_with_progress(RecalcMode::Incremental, &exact, &cancel, |stats| {
            if stats.evaluations == 2 {
                cancel.cancel();
            }
        });
    assert_eq!(
        stopped.result,
        Err(RecalcError::Cancelled(CancelReason::Requested))
    );
    assert_eq!(stopped.telemetry.evaluations, 2);
    assert_eq!(book.dirty_cells()?, pending);
    assert_cached(&book, ORDERS, "B2", 6.0);
    assert_eq!(
        book.cell(ORDERS, a1("B3")).expect("new amount").cached,
        None
    );
    assert_cached(&book, SUMMARY, "B1", 6.0);

    let retry = book.recalculate_with_limits(RecalcMode::Incremental, &exact, &token);
    assert_eq!(retry.result?.recalculated, 3);
    assert!(book.dirty_cells()?.is_empty());
    assert_cached(&book, ORDERS, "B2", 15.0);
    assert_cached(&book, ORDERS, "B3", 6.0);
    assert_cached(&book, SUMMARY, "B1", 21.0);
    Ok(())
}

#[test]
fn package_counts_explicit_cells_while_recalculation_checks_blank_list_endpoints() -> Result<()> {
    let mut book = orders()?;
    book.set_scoped_defined_name("Choices", "=Summary!$A$1:$A$4", Some(ORDERS))?;
    let bytes = book.to_bytes()?;
    let exact = Limits {
        max_sheets: 2,
        max_cells: 7,
        ..Limits::default()
    };
    for (max_sheets, max_cells) in [(1, 7), (2, 6)] {
        let limits = Limits {
            max_sheets,
            max_cells,
            ..Limits::default()
        };
        assert!(matches!(
            Workbook::from_bytes_with_limits(&bytes, &limits),
            Err(Error::LimitExceeded(_))
        ));
    }
    let mut reopened = Workbook::from_bytes_with_limits(&bytes, &exact)?;
    assert!(reopened.cell(SUMMARY, a1("A4")).is_none());
    let short = LimitProfile {
        max_rows: 3,
        ..PROFILE
    };
    let token = CancelToken::new();
    let outcome = reopened.recalculate_with_limits(RecalcMode::Full, &short, &token);
    assert!(matches!(
        outcome.result,
        Err(RecalcError::LimitExceeded {
            kind: LimitKind::Rows,
            ..
        })
    ));
    assert_eq!(outcome.telemetry.evaluations, 0);
    let fits = LimitProfile {
        max_rows: 4,
        ..short
    };
    reopened
        .recalculate_with_limits(RecalcMode::Full, &fits, &token)
        .result?;
    assert_cached(&reopened, SUMMARY, "B1", 6.0);
    assert!(matches!(
        reopened.append_table_row("Lines", &[Number(7.0)]),
        Err(Error::Conflict(_))
    ));
    reopened.set_cell_value(SUMMARY, a1("A4"), Number(7.0))?;
    assert_eq!(reopened.append_table_row("Lines", &[Number(7.0)])?, 3);
    reopened
        .recalculate_with_limits(RecalcMode::Incremental, &fits, &token)
        .result?;
    assert_cached(&reopened, SUMMARY, "B1", 27.0);
    Ok(())
}

#[test]
fn sparse_table_can_reach_the_last_cell_but_cannot_grow_past_it() -> Result<()> {
    let mut book = orders()?;
    book.insert_rows(ORDERS, 1, CellAddr::MAX_ROW - 3)?;
    book.insert_columns(ORDERS, 1, CellAddr::MAX_COLUMN - 2)?;
    assert_eq!(
        book.append_table_row("Lines", &[Number(5.0)])?,
        CellAddr::MAX_ROW
    );
    book.recalculate_with_limits(RecalcMode::Full, &PROFILE, &CancelToken::new())
        .result?;
    let table = book.table_by_name("Lines").expect("shifted table");
    assert_eq!(table.ref_string(), "XFC1048574:XFD1048576");
    assert_eq!(
        book.data_validations(ORDERS),
        &[choices("XFC1048575", "XFC1048576")]
    );
    assert_cached(&book, ORDERS, "XFD1048576", 15.0);
    assert_cached(&book, SUMMARY, "B1", 21.0);

    let before = book.to_bytes()?;
    assert!(matches!(
        book.append_table_row("Lines", &[Number(2.0)]),
        Err(Error::Conflict(_))
    ));
    assert_eq!(book.to_bytes()?, before);
    assert!(matches!(
        book.insert_columns(ORDERS, CellAddr::MAX_COLUMN, 1),
        Err(Error::Conflict(_))
    ));
    assert_eq!(book.to_bytes()?, before);
    Ok(())
}
