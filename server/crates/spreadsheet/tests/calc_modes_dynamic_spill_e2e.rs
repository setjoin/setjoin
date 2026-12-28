//! Calculation policy (#1075) and dynamic spill recovery (#1076) in the same workbook.

mod support;

use setjoin_spreadsheet::{
    CalcMode, CellLocation, CellValue,
    CellValue::{Error, Number},
    IterationFailure, IterationSettings, Result, SpillBlockerKind, Workbook,
};
use support::a1;

fn assert_value(book: &Workbook, sheet: usize, addr: &str, expected: CellValue) {
    assert_eq!(
        book.effective_value(sheet, a1(addr)),
        Some(&expected),
        "sheet {sheet}, cell {addr}"
    );
}

#[test]
fn switching_modes_collapses_a_spill_to_a_scalar_and_restores_its_readers() -> Result<()> {
    for mode in [CalcMode::Automatic, CalcMode::AutomaticExceptTables] {
        let mut book = Workbook::new();
        book.add_sheet("Totals")?;
        book.set_cell_value(0, a1("A1"), Number(3.0))?;
        book.set_array_formula(0, a1("B1"), "SEQUENCE(A1,1,10,5)")?;
        book.set_formula(1, a1("A1"), "SUM(Sheet1!B1#)")?;
        book.set_formula(1, a1("B1"), "Sheet1!B3+1")?;
        assert_eq!(book.calc_mode(), CalcMode::Automatic);
        assert!(!book.calculates_on_edit());
        assert_eq!(book.effective_value(1, a1("A1")), None);

        book.set_calc_mode(mode)?;
        assert!(book.calculates_on_edit());
        let range = book.spill_range(0, a1("B1")).expect("initial sequence");
        assert_eq!(range.to_a1_ref(), "B1:B3");
        assert_value(&book, 1, "A1", Number(45.0));
        assert_value(&book, 1, "B1", Number(21.0));

        book.set_calc_mode(CalcMode::Manual)?;
        book.set_cell_value(0, a1("A1"), Number(1.0))?;
        for (sheet, addr) in [(0, "B1"), (0, "B2"), (0, "B3"), (1, "A1"), (1, "B1")] {
            assert!(book.is_stale(sheet, a1(addr)), "{sheet}!{addr}");
        }
        // A fresh read sees the scalar without publishing it to the manual view.
        assert_eq!(book.evaluate_cell(1, a1("A1"))?, Error("#REF!".into()));
        assert_value(&book, 0, "B3", Number(20.0));
        assert_value(&book, 1, "A1", Number(45.0));
        assert_value(&book, 1, "B1", Number(21.0));

        book.set_calc_mode(mode)?;
        assert_value(&book, 0, "B1", Number(10.0));
        assert!(book.is_array_formula(0, a1("B1")));
        assert!(book.spill_range(0, a1("B1")).is_none());
        assert!(book.spill_diagnostic(0, a1("B1")).is_none());
        assert_eq!(book.spilled_value(0, a1("B3")), None);
        assert_value(&book, 1, "A1", Error("#REF!".into()));
        assert_value(&book, 1, "B1", Number(1.0));

        book.set_cell_value(0, a1("A1"), Number(4.0))?;
        assert_eq!(book.spill_anchor_of(0, a1("B4")), Some(a1("B1")));
        assert_value(&book, 0, "B4", Number(25.0));
        assert_value(&book, 1, "A1", Number(70.0));
        assert_value(&book, 1, "B1", Number(21.0));
        assert!(book.dirty_cells()?.is_empty());
    }
    Ok(())
}

#[test]
fn manual_spill_stays_blocked_until_both_literal_and_formula_are_removed() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_array_formula(0, a1("B2"), "SEQUENCE(2,2,10,10)")?;
    book.set_formula(0, a1("E2"), "SUM(B2#)")?;
    book.set_formula(0, a1("E3"), "C3+1")?;
    book.calculate_now()?;
    assert_value(&book, 0, "E2", Number(100.0));
    assert_value(&book, 0, "E3", Number(41.0));

    // Write in reverse row order. Diagnostics should identify both authored cells.
    book.set_cell_value(0, a1("B3"), Number(99.0))?;
    book.set_formula(0, a1("C2"), "6*7")?;
    assert!(book.is_stale(0, a1("C3")));
    assert!(!book.is_stale(0, a1("B3")));
    assert_value(&book, 0, "C3", Number(40.0));
    book.calculate_now()?;
    let blocked = book.spill_diagnostic(0, a1("B2")).expect("blocked B2");
    assert_eq!(blocked.kind, SpillBlockerKind::Occupied);
    assert_eq!((blocked.target_rows, blocked.target_cols), (2, 2));
    assert_eq!(blocked.blockers, [a1("C2"), a1("B3")]);
    assert_value(&book, 0, "B2", Error("#SPILL!".into()));
    assert_value(&book, 0, "E2", Error("#SPILL!".into()));
    assert_value(&book, 0, "E3", Number(1.0));
    assert!(book.spill_ranges(0).is_empty());
    assert_eq!(book.effective_value(0, a1("C3")), None);

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(reopened.calc_mode(), CalcMode::Manual);
    assert!(reopened.is_stale(0, a1("B2")));
    reopened.calculate_now()?;
    assert_eq!(reopened.spill_diagnostic(0, a1("B2")), Some(blocked));
    assert_value(&reopened, 0, "B3", Number(99.0));
    let formula = reopened.cell(0, a1("C2")).expect("authored blocker");
    assert_eq!(formula.formula.as_deref(), Some("6*7"));
    assert_value(&reopened, 0, "C2", Number(42.0));

    reopened.clear_cell(0, a1("B3"))?;
    reopened.calculate_now()?;
    let remaining = reopened
        .spill_diagnostic(0, a1("B2"))
        .expect("formula at C2");
    assert_eq!(remaining.blockers, [a1("C2")]);
    assert_eq!(reopened.spilled_value(0, a1("B3")), None);
    assert_value(&reopened, 0, "E2", Error("#SPILL!".into()));

    reopened.clear_cell(0, a1("C2"))?;
    assert!(reopened.is_stale(0, a1("E2")));
    assert_value(&reopened, 0, "E2", Error("#SPILL!".into()));
    reopened.calculate_now()?;
    assert!(reopened.spill_diagnostic(0, a1("B2")).is_none());
    for (addr, value) in [("C2", 20.0), ("B3", 30.0), ("C3", 40.0)] {
        assert!(reopened.cell(0, a1(addr)).is_none());
        assert_eq!(reopened.spill_anchor_of(0, a1(addr)), Some(a1("B2")));
        assert_value(&reopened, 0, addr, Number(value));
    }
    assert_value(&reopened, 0, "E2", Number(100.0));
    assert_value(&reopened, 0, "E3", Number(41.0));
    assert!(reopened.dirty_cells()?.is_empty());
    Ok(())
}

#[test]
fn iteration_limit_and_convergence_determine_whether_a_spill_reaches_a_blocker() -> Result<()> {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), "MIN(A1+1,4)")?;
    book.set_array_formula(0, a1("D1"), "SEQUENCE(A1)")?;
    book.set_cell_value(0, a1("D4"), Number(90.0))?;
    book.set_formula(0, a1("F1"), "SUM(D1#)")?;
    book.set_calc_mode(CalcMode::Automatic)?;
    let disabled = book.last_recalc_report().expect("initial calculation");
    assert!(disabled.has_cycles());
    assert!(disabled.iterations.is_empty());
    for addr in ["A1", "D1", "F1"] {
        assert_value(&book, 0, addr, Error("#VALUE!".into()));
    }

    // Starting from zero, the third sweep yields 3. The spill still fits.
    let settings = IterationSettings {
        iterate: true,
        max_iterations: 3,
        max_change: 0.0,
    };
    book.set_iteration_settings(settings)?;
    let limited = book.last_recalc_report().expect("limited calculation");
    let cycle = CellLocation {
        sheet_index: 0,
        address: a1("A1"),
    };
    assert_eq!(limited.cycle_cells, [cycle]);
    assert_eq!(limited.iterations.len(), 1);
    let step = &limited.iterations[0];
    assert_eq!(step.cells, [cycle]);
    assert_eq!(step.iterations_run, 3);
    assert_eq!(step.max_delta_observed, 1.0);
    assert!(!step.converged);
    assert_eq!(step.failure, Some(IterationFailure::IterationLimit));
    assert_value(&book, 0, "A1", Number(3.0));
    assert_eq!(book.spill_anchor_of(0, a1("D3")), Some(a1("D1")));
    assert_value(&book, 0, "F1", Number(6.0));

    // The fourth sweep reaches 4 and the fifth confirms the fixed point.
    book.set_iteration_settings(IterationSettings {
        max_iterations: 5,
        ..settings
    })?;
    let converged = book.last_recalc_report().expect("converged calculation");
    assert_eq!(converged.cycle_cells, [cycle]);
    assert_eq!(converged.iterations.len(), 1);
    let step = &converged.iterations[0];
    assert_eq!(step.iterations_run, 5);
    assert_eq!(step.max_delta_observed, 0.0);
    assert!(step.converged);
    assert_eq!(step.failure, None);
    assert_value(&book, 0, "A1", Number(4.0));
    let blocked = book.spill_diagnostic(0, a1("D1")).expect("fourth row");
    assert_eq!(blocked.kind, SpillBlockerKind::Occupied);
    assert_eq!((blocked.target_rows, blocked.target_cols), (4, 1));
    assert_eq!(blocked.blockers, [a1("D4")]);
    assert_value(&book, 0, "D1", Error("#SPILL!".into()));
    assert_eq!(book.spilled_value(0, a1("D3")), None);
    assert_value(&book, 0, "D4", Number(90.0));
    assert_value(&book, 0, "F1", Error("#SPILL!".into()));

    book.clear_cell(0, a1("D4"))?;
    assert!(book.spill_diagnostic(0, a1("D1")).is_none());
    assert_eq!(book.spilled_value(0, a1("D4")), Some(&Number(4.0)));
    assert_value(&book, 0, "F1", Number(10.0));
    assert!(book.dirty_cells()?.is_empty());
    Ok(())
}
