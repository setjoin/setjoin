//! C03 (#1075) calculation policy, display caches and circular formulas across XLSX edits.
mod support;

use setjoin_spreadsheet::{
    CalcMode, CellLocation,
    CellValue::{Error, Number},
    IterationFailure, IterationSettings, Result, Workbook,
};
use support::a1;

fn at(sheet_index: usize, address: &str) -> CellLocation {
    CellLocation {
        sheet_index,
        address: a1(address),
    }
}

fn order_book() -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Data")?;
    book.add_sheet("Report")?;
    book.set_cell_value(0, a1("A1"), Number(2.0))?;
    book.set_cell_value(0, a1("A2"), Number(5.0))?;
    book.set_formula(0, a1("B1"), "A1*3")?;
    book.set_formula(0, a1("B2"), "A2*4")?;
    book.set_formula(1, a1("A1"), "Data!B1+Data!B2")?;
    Ok(book)
}

#[test]
fn explicit_automatic_modes_resume_on_edit_after_reopen() -> Result<()> {
    for mode in [CalcMode::Automatic, CalcMode::AutomaticExceptTables] {
        let mut book = order_book()?;
        assert_eq!(book.calc_mode(), CalcMode::Automatic);
        assert!(!book.calculates_on_edit());
        assert_eq!(book.effective_value(1, a1("A1")), None);

        book.set_calc_mode(mode)?;
        assert_eq!(book.effective_value(1, a1("A1")), Some(&Number(26.0)));
        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(reopened.calc_mode(), mode);
        assert!(reopened.calculates_on_edit());
        assert!(reopened.is_stale(1, a1("A1")));

        // The first edit verifies all imported formulas, including the other line item.
        reopened.set_cell_value(0, a1("A1"), Number(4.0))?;
        let first = reopened.last_recalc_report().expect("first edit");
        assert_eq!(first.recalculated, 3);
        assert_eq!(reopened.effective_value(1, a1("A1")), Some(&Number(32.0)));

        reopened.set_cell_value(0, a1("A2"), Number(7.0))?;
        let next = reopened.last_recalc_report().expect("second edit");
        assert_eq!(next.total_formulas, 3);
        assert_eq!((next.dirty, next.recalculated), (2, 2));
        assert_eq!(reopened.effective_value(0, a1("B2")), Some(&Number(28.0)));
        assert_eq!(reopened.effective_value(1, a1("A1")), Some(&Number(40.0)));
        assert!(reopened.dirty_cells()?.is_empty());
    }
    Ok(())
}

#[test]
fn manual_formula_replacement_preserves_display_but_changes_dependencies() -> Result<()> {
    let mut book = order_book()?;
    book.set_calc_mode(CalcMode::Automatic)?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_formula(0, a1("B1"), "A2*3")?;
    assert_eq!(book.dirty_cells()?, [at(0, "B1"), at(1, "A1")].into());
    assert_eq!(book.effective_value(0, a1("B1")), Some(&Number(6.0)));

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(reopened.calc_mode(), CalcMode::Manual);
    assert!(!reopened.calculates_on_edit());
    assert_eq!(reopened.evaluate_cell(1, a1("A1"))?, Number(35.0));
    assert_eq!(reopened.effective_value(1, a1("A1")), Some(&Number(26.0)));
    assert!(reopened.is_stale(1, a1("A1")));
    assert!(reopened.last_recalc_report().is_none());

    assert_eq!(reopened.calculate_now()?.recalculated, 3);
    assert_eq!(reopened.effective_value(1, a1("A1")), Some(&Number(35.0)));
    reopened.set_cell_value(0, a1("A1"), Number(10.0))?;
    assert!(reopened.dirty_cells()?.is_empty());
    reopened.set_cell_value(0, a1("A2"), Number(6.0))?;
    assert_eq!(
        reopened.dirty_cells()?,
        [at(0, "B1"), at(0, "B2"), at(1, "A1")].into()
    );
    assert_eq!(reopened.effective_value(1, a1("A1")), Some(&Number(35.0)));
    reopened.set_calc_mode(CalcMode::Automatic)?;
    assert_eq!(reopened.effective_value(1, a1("A1")), Some(&Number(42.0)));
    assert!(reopened.dirty_cells()?.is_empty());
    Ok(())
}

#[test]
fn iterative_cycle_restarts_from_zero_and_publishes_the_last_sweep() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(8.0))?;
    book.set_formula(0, a1("B1"), "(C1+A1)/2")?;
    book.set_formula(0, a1("C1"), "B1/2")?;
    book.set_formula(0, a1("D1"), "B1+C1")?;
    book.set_calc_mode(CalcMode::Automatic)?;
    let blocked = book.last_recalc_report().expect("iteration disabled");
    assert_eq!(blocked.cycle_cells, [at(0, "B1"), at(0, "C1"), at(0, "D1")]);
    assert!(blocked.iterations.is_empty());
    assert_eq!(
        book.effective_value(0, a1("D1")),
        Some(&Error("#VALUE!".into()))
    );

    let settings = IterationSettings {
        iterate: true,
        max_iterations: 4,
        max_change: 0.5,
    };
    book.set_iteration_settings(settings)?;
    // C03 uses workbook-order Gauss-Seidel. Each sweep computes B from
    // the previous C, then C from the new B. Starting at zero gives
    // (4, 2), (5, 2.5), (5.25, 2.625), (5.3125, 2.65625).
    let early = book.last_recalc_report().expect("first tolerance");
    assert_eq!(early.iterations.len(), 1);
    assert_eq!(early.iterations[0].iterations_run, 3);
    assert_eq!(early.iterations[0].max_delta_observed, 0.25);
    assert!(early.iterations[0].converged);
    assert_eq!(book.effective_value(0, a1("D1")), Some(&Number(7.875)));

    // Tighten to the exact fourth-sweep delta. A restart from the previous
    // display caches would incorrectly report convergence after one sweep.
    let settings = IterationSettings {
        max_change: 0.0625,
        ..settings
    };
    book.set_iteration_settings(settings)?;
    let report = book.last_recalc_report().expect("iteration enabled");
    assert_eq!(report.cycle_cells, [at(0, "B1"), at(0, "C1")]);
    assert_eq!(report.iterations.len(), 1);
    let cycle = &report.iterations[0];
    assert_eq!(cycle.cells, report.cycle_cells);
    assert_eq!(cycle.iterations_run, 4);
    assert_eq!(cycle.max_delta_observed, 0.0625);
    assert!(cycle.converged);
    assert_eq!(cycle.failure, None);
    assert_eq!(book.effective_value(0, a1("D1")), Some(&Number(7.96875)));

    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(0, a1("A1"), Number(16.0))?;
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(reopened.calc_mode(), CalcMode::Manual);
    assert_eq!(reopened.iteration_settings(), settings);
    assert_eq!(reopened.effective_value(0, a1("B1")), Some(&Number(5.3125)));
    assert_eq!(
        reopened.effective_value(0, a1("C1")),
        Some(&Number(2.65625))
    );
    assert!(reopened.is_stale(0, a1("D1")));

    // Doubling the input doubles the fourth delta, exceeding the same tolerance.
    let limited = reopened.calculate_now()?;
    assert_eq!(limited.iterations.len(), 1);
    let cycle = &limited.iterations[0];
    assert_eq!(cycle.iterations_run, 4);
    assert_eq!(cycle.max_delta_observed, 0.125);
    assert!(!cycle.converged);
    assert_eq!(cycle.failure, Some(IterationFailure::IterationLimit));
    assert_eq!(reopened.effective_value(0, a1("B1")), Some(&Number(10.625)));
    assert_eq!(reopened.effective_value(0, a1("C1")), Some(&Number(5.3125)));
    assert_eq!(
        reopened.effective_value(0, a1("D1")),
        Some(&Number(15.9375))
    );
    assert_eq!(reopened.recalculate()?, limited);
    Ok(())
}

#[test]
fn automatic_iteration_recovers_when_a_zero_divisor_is_corrected() -> Result<()> {
    let mut book = Workbook::new();
    book.set_iteration_settings(IterationSettings {
        iterate: true,
        max_iterations: 8,
        max_change: 0.5,
    })?;
    book.set_cell_value(0, a1("A1"), Number(0.0))?;
    book.set_formula(0, a1("B1"), "(B1+4)/A1")?;
    book.set_formula(0, a1("C1"), "B1*2")?;
    book.set_calc_mode(CalcMode::Automatic)?;
    let failed = book.last_recalc_report().expect("zero divisor");
    assert_eq!(failed.iterations.len(), 1);
    let cycle = &failed.iterations[0];
    assert_eq!(cycle.cells, [at(0, "B1")]);
    assert_eq!(cycle.iterations_run, 1);
    assert!(!cycle.converged);
    assert_eq!(cycle.failure, Some(IterationFailure::NonNumericResult));
    assert_eq!(
        book.effective_value(0, a1("C1")),
        Some(&Error("#DIV/0!".into()))
    );

    book.set_cell_value(0, a1("A1"), Number(2.0))?;
    let repaired = book.last_recalc_report().expect("corrected divisor");
    assert_eq!(repaired.iterations.len(), 1);
    let cycle = &repaired.iterations[0];
    assert_eq!(cycle.iterations_run, 3);
    assert!(cycle.converged);
    assert_eq!(cycle.failure, None);
    assert_eq!(book.effective_value(0, a1("B1")), Some(&Number(3.5)));
    assert_eq!(book.effective_value(0, a1("C1")), Some(&Number(7.0)));
    Ok(())
}
