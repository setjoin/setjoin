//! C05 (#1077), C09 (#1078), C13 (#1079) and X01 (#1080) workbook regressions.

mod support;

use setjoin_spreadsheet::whatif::{
    data_table, Axis, Failure, GoalSeek, RunLimits, ScenarioManager, SolveOutcome, Variable,
    MAX_TABLE_CELLS,
};
use setjoin_spreadsheet::CellValue::{Number, Text};
use setjoin_spreadsheet::{
    CancelToken, CellAddr, CellLocation, CellValue, DataValidationRule, Error, LimitKind,
    LimitProfile, RecalcError, RecalcMode, Result, ValidationErrorStyle, ValidationOperator,
    ValidationResult, ValidationType, Workbook,
};
use support::a1;

const LINES: usize = 0;
const REPORT: usize = 1;

fn at(sheet_index: usize, address: &str) -> CellLocation {
    CellLocation {
        sheet_index,
        address: a1(address),
    }
}

fn assert_number(book: &Workbook, sheet: usize, address: &str, expected: f64) {
    assert_eq!(
        book.effective_value(sheet, a1(address)),
        Some(&Number(expected)),
        "{sheet}!{address}"
    );
}

fn ledger() -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Lines")?;
    book.add_sheet("Report")?;
    for (cell, header) in [("A1", "Region"), ("B1", "Raw"), ("C1", "Amount")] {
        book.set_cell_value(LINES, a1(cell), Text(header.into()))?;
    }
    book.set_cell_value(LINES, a1("A2"), Text("West".into()))?;
    book.set_cell_value(LINES, a1("B2"), Number(10.125))?;
    let amount = "ROUND([@Raw],2)";
    book.set_formula(LINES, a1("C2"), amount)?;
    book.add_table(LINES, "Ledger", a1("A1"), a1("C2"), 1, 0, true)?;
    book.set_table_calculated_column_formula("Ledger", "Amount", amount)?;
    book.append_table_row("Ledger", &[Text("WEST".into()), Number(-0.125)])?;
    book.append_table_row("Ledger", &[Text("East".into()), Number(4.75)])?;

    book.set_defined_name("LineLimit", "50")?;
    book.set_scoped_defined_name("LineLimit", "12.5", Some(LINES))?;
    book.add_data_validation(
        LINES,
        DataValidationRule {
            sqref: vec![(a1("B2"), a1("B4"))],
            kind: ValidationType::CustomFormula,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: false,
            formula1: Some("C2<=LineLimit".into()),
            formula2: None,
            error_title: None,
            error_message: Some("Rounded amount exceeds the line limit".into()),
            show_error_message: true,
        },
    )?;

    book.set_cell_value(REPORT, a1("A1"), Number(1.0))?;
    book.set_formula(
        REPORT,
        a1("B1"),
        r#"SUMIF(Ledger[Region],"west",Ledger[Amount])"#,
    )?;
    book.set_formula(
        REPORT,
        a1("B2"),
        r#"ROUND(SUMIFS(Ledger[Amount],Ledger[Region],"w*",Ledger[Raw],">0"),2)"#,
    )?;
    book.set_formula(REPORT, a1("B3"), "ROUND(B1*A1,2)")?;
    book.recalculate()?;
    Ok(book)
}

#[test]
fn appended_line_is_validated_after_rounding_in_the_local_scope() -> Result<()> {
    let mut book = ledger()?;
    assert_number(&book, LINES, "C2", 10.13);
    assert_number(&book, LINES, "C3", -0.13);
    assert_number(&book, REPORT, "B1", 10.0);
    assert_number(&book, REPORT, "B2", 10.13);

    let before = book.to_bytes()?;
    assert!(matches!(
        book.append_table_row("Ledger", &[Text("West".into()), Number(12.505)]),
        Err(Error::Conflict(message)) if message.contains("B5") && message.contains("Rounded amount")
    ));
    assert_eq!(book.to_bytes()?, before);
    assert!(book.dirty_cells()?.is_empty());

    // Both raw inputs exceed the local cap. Only the second rounds down to it.
    assert_eq!(
        book.append_table_row("Ledger", &[Text("West".into()), Number(12.504)])?,
        5
    );
    book.recalculate_incremental()?;
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    let table = reopened.table_by_name("Ledger").expect("saved table");
    assert_eq!(table.ref_string(), "A1:C5");
    assert_eq!(table.auto_filter_string().as_deref(), Some("A1:C5"));
    assert_eq!(
        reopened.data_validations(LINES)[0].sqref,
        [(a1("B2"), a1("B5"))]
    );
    assert_number(&reopened, LINES, "C5", 12.5);
    assert_number(&reopened, REPORT, "B1", 22.5);
    assert_number(&reopened, REPORT, "B2", 22.63);

    assert!(matches!(
        reopened.set_cell_value_validated(LINES, a1("B5"), Number(12.505))?,
        ValidationResult::Rejected(diag) if diag.blocked && diag.address == a1("B5")
            && diag.rule_kind == ValidationType::CustomFormula
    ));
    assert_number(&reopened, LINES, "B5", 12.504);
    assert!(reopened.remove_scoped_defined_name("linelimit", Some(LINES))?);
    assert_eq!(
        reopened.set_cell_value_validated(LINES, a1("B5"), Number(12.505))?,
        ValidationResult::Valid
    );
    reopened.recalculate_incremental()?;
    assert_number(&reopened, LINES, "C5", 12.51);
    assert_number(&reopened, REPORT, "B3", 22.51);
    Ok(())
}

#[test]
fn sumifs_rejects_a_fixed_criteria_range_after_table_growth() -> Result<()> {
    let mut book = ledger()?;
    book.set_defined_name("Regions", "Lines!$A$2:$A$4")?;
    book.set_formula(REPORT, a1("C1"), r#"SUMIFS(Ledger[Amount],Regions,"west")"#)?;
    book.recalculate()?;
    assert_number(&book, REPORT, "C1", 10.0);

    book.append_table_row("Ledger", &[Text("West".into()), Number(2.25)])?;
    book.recalculate_incremental()?;
    assert_number(&book, REPORT, "B1", 12.25);
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(
        reopened.effective_value(REPORT, a1("C1")),
        Some(&CellValue::Error("#VALUE!".into()))
    );
    reopened.set_defined_name("Regions", "Ledger[Region]")?;
    reopened.recalculate_incremental()?;
    assert_number(&reopened, REPORT, "C1", 12.25);
    Ok(())
}

#[test]
fn sparse_sumif_checks_implicit_grid_edges_and_retries_without_partial_caches() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Text("ok".into()))?;
    book.set_cell_value(0, a1("XFC1"), Number(1.125))?;
    // The sum range inherits the criteria shape, ending at the still empty XFD1048576.
    book.set_formula(0, a1("D1"), r#"SUMIF(A1:B1048576,"ok",XFC1)"#)?;
    book.set_formula(0, a1("D2"), "ROUND(D1,2)")?;
    let token = CancelToken::new();
    let profile = LimitProfile::EXCEL_LTSC_2024;
    for (limited, kind, message) in [
        (
            LimitProfile {
                max_rows: CellAddr::MAX_ROW - 1,
                ..profile
            },
            LimitKind::Rows,
            "Rows: 1048576 exceeds 1048575",
        ),
        (
            LimitProfile {
                max_columns: CellAddr::MAX_COLUMN - 1,
                ..profile
            },
            LimitKind::Columns,
            "Columns: 16384 exceeds 16383",
        ),
    ] {
        let run = book.recalculate_with_limits(RecalcMode::Full, &limited, &token);
        assert_eq!(
            run.result,
            Err(RecalcError::LimitExceeded {
                kind,
                message: message.into()
            })
        );
        assert_eq!(run.telemetry.evaluations, 0);
        assert_eq!(run.telemetry.peak_cells, 4);
    }
    book.set_cell_value(0, a1("B1048576"), Text("OK".into()))?;
    book.recalculate_with_limits(RecalcMode::Full, &profile, &token)
        .result?;
    assert_number(&book, 0, "D2", 1.13);
    // Edit only the implicit sum endpoint so criteria dependencies cannot mask a missed edit.
    book.set_cell_value(0, a1("XFD1048576"), Number(-2.25))?;
    let pending = book.dirty_cells()?;
    assert_eq!(
        pending,
        std::collections::BTreeSet::from([at(0, "D1"), at(0, "D2")])
    );

    let mode = RecalcMode::Incremental;
    let measured = book.clone().recalculate_with_limits(mode, &profile, &token);
    assert_eq!(measured.result?.recalculated, 2);
    let exact = LimitProfile {
        max_work_units: measured.telemetry.work_units,
        max_estimated_bytes: measured.telemetry.peak_estimated_bytes,
        max_cells: 6,
        ..profile
    };
    let low_memory = LimitProfile {
        max_estimated_bytes: exact.max_estimated_bytes - 1,
        ..exact
    };
    let refused = book.recalculate_with_limits(mode, &low_memory, &token);
    assert!(matches!(
        refused.result,
        Err(RecalcError::LimitExceeded {
            kind: LimitKind::EstimatedBytes,
            ..
        })
    ));
    assert_eq!(
        refused.telemetry.peak_estimated_bytes,
        exact.max_estimated_bytes
    );
    assert_eq!(book.dirty_cells()?, pending);

    let short = LimitProfile {
        max_work_units: exact.max_work_units - 1,
        ..exact
    };
    let failed = book.recalculate_with_limits(mode, &short, &token);
    assert!(matches!(
        failed.result,
        Err(RecalcError::LimitExceeded {
            kind: LimitKind::WorkUnits,
            ..
        })
    ));
    assert_eq!(failed.telemetry.evaluations, 2);
    assert_eq!(failed.telemetry.work_units, exact.max_work_units);
    assert_eq!(book.dirty_cells()?, pending);
    assert_number(&book, 0, "D1", 1.125);
    assert_number(&book, 0, "D2", 1.13);

    let retry = book.recalculate_with_limits(mode, &exact, &token);
    assert_eq!(retry.result?.recalculated, 2);
    assert!(book.dirty_cells()?.is_empty());
    assert_number(&book, 0, "D1", -1.125);
    assert_number(&book, 0, "D2", -1.13);
    Ok(())
}

#[test]
fn bounded_trials_vary_region_and_multiplier_without_changing_the_ledger() -> Result<()> {
    let book = ledger()?;
    let rows = Axis {
        input: at(REPORT, "A1"),
        values: &[Number(0.5), Number(2.0)],
    };
    let columns = Axis {
        input: at(LINES, "A4"),
        values: &[Text("West".into()), Text("East".into())],
    };
    let output = at(REPORT, "B3");
    let mut limits = RunLimits::default();
    let many = vec![Number(1.0); MAX_TABLE_CELLS / 2 + 1];
    assert_eq!(
        data_table(
            &book,
            Axis {
                values: &many,
                ..rows
            },
            Some(columns),
            &[output],
            &limits
        ),
        Err(Failure::LimitExceeded)
    );
    limits.max_iterations = 3;
    assert_eq!(
        data_table(&book, rows, Some(columns), &[output], &limits),
        Err(Failure::LimitExceeded)
    );
    limits.max_iterations = 4;
    let grid = data_table(&book, rows, Some(columns), &[output], &limits).expect("four trials");
    assert_eq!(grid.rows.len(), 2);
    for (row, expected) in grid.rows.iter().zip([[7.38, 5.0], [29.5, 20.0]]) {
        assert_eq!(row.len(), 2);
        for (cell, value) in row.iter().zip(expected) {
            assert_eq!(cell.source, output);
            assert_eq!(&*cell.formula, "ROUND(B1*A1,2)");
            assert_eq!(cell.value, Number(value));
        }
    }
    assert_eq!(
        book.effective_value(LINES, a1("A4")),
        Some(&Text("East".into()))
    );
    assert_number(&book, REPORT, "A1", 1.0);
    assert_number(&book, REPORT, "B3", 10.0);
    Ok(())
}

#[test]
fn goal_seek_requires_an_unvalidated_input_and_a_verified_endpoint() -> Result<()> {
    let mut book = ledger()?;
    assert!(matches!(
        ScenarioManager::new(&mut book, &[at(LINES, "B4")]),
        Err(Failure::InvalidModel(
            "input has worksheet validation rules"
        ))
    ));
    let input = at(REPORT, "A1");
    let mut manager = ScenarioManager::new(&mut book, &[input]).expect("report multiplier");
    let goal = GoalSeek {
        variable: Variable {
            input,
            lower: 0.0,
            upper: 2.0,
        },
        output: at(REPORT, "B3"),
        target: 20.0,
        tolerance: 1e-9,
    };
    let mut limits = RunLimits::default();
    assert!(matches!(
        manager.goal_seek(
            GoalSeek {
                target: 20.01,
                ..goal
            },
            &limits
        ),
        SolveOutcome::Infeasible
    ));
    // Five samples reach the endpoint. Verification needs one more calculation.
    limits.max_iterations = 5;
    assert!(matches!(
        manager.goal_seek(goal, &limits),
        SolveOutcome::LimitExceeded
    ));
    limits.max_iterations = 6;
    let SolveOutcome::Solved(solution) = manager.goal_seek(goal, &limits) else {
        panic!("expected a verified upper endpoint");
    };
    assert_eq!(solution.changes(), &[(input, 2.0)]);
    assert_eq!(solution.value(), 20.0);
    assert_number(manager.workbook(), REPORT, "B3", 10.0);
    manager.confirm(solution).expect("confirm multiplier");
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_number(&reopened, REPORT, "A1", 2.0);
    assert_number(&reopened, REPORT, "B3", 20.0);
    reopened.recalculate()?;
    assert_number(&reopened, REPORT, "B3", 20.0);
    Ok(())
}
