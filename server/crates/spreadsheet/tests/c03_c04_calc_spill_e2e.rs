//! GridSet calculation policy (#1075) and spill recovery (#1076) against the
//! dependency guard's view of the same workbook.

mod support;

use setjoin_spreadsheet::formula_audit::AuditError;
use setjoin_spreadsheet::spill_dependency_guard::{
    analyze_spill, plan_invalidation, SpillAnalysis,
};
use setjoin_spreadsheet::{
    CalcMode, CellLocation, CellValue, Error, ExcelDate, SpillBlockerKind, VolatileContext,
    Workbook,
};
use support::a1;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn at(sheet_index: usize, address: &str) -> CellLocation {
    CellLocation {
        sheet_index,
        address: a1(address),
    }
}

fn manual_workbook() -> setjoin_spreadsheet::Result<Workbook> {
    let mut book = Workbook::new();
    book.add_sheet("Report")?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(0, a1("A1"), CellValue::Number(3.0))?;
    book.set_array_formula(0, a1("B2"), "SEQUENCE(A1,2)")?;
    book.set_formula(1, a1("A1"), "SUM(Sheet1!B2#)")?;
    book.set_formula(1, a1("B1"), "Sheet1!C4+10")?;
    book.set_formula(1, a1("C1"), "A1+B1")?;
    book.set_formula(1, a1("D1"), "40+2")?;
    book.calculate_now()?;
    Ok(book)
}

fn assert_number(book: &Workbook, cell: CellLocation, expected: f64) {
    assert_eq!(
        book.effective_value(cell.sheet_index, cell.address),
        Some(&CellValue::Number(expected)),
        "{cell:?}"
    );
}

#[test]
fn manual_shrink_and_automatic_growth_rebuild_follower_dependencies() -> TestResult {
    let mut book = manual_workbook()?;
    let input = at(0, "A1");
    let anchor = at(0, "B2");
    let [sum, direct, total] = ["A1", "B1", "C1"].map(|addr| at(1, addr));
    book.set_cell_value(0, input.address, CellValue::Number(2.0))?;
    let plan = plan_invalidation(&book, &[input])?;
    assert_eq!(plan.order, [anchor, sum, direct, total]);
    assert!(plan.volatile_taint.is_empty());

    // The plan schedules formulas only. The stale display also includes all
    // five followers from the previous three-row result.
    let mut stale = book.dirty_cells()?;
    for addr in ["C2", "B3", "C3", "B4", "C4"] {
        assert!(stale.remove(&at(0, addr)), "{addr}");
    }
    assert_eq!(stale, plan.order.iter().copied().collect());
    assert_eq!(
        book.evaluate_cell(1, total.address)?,
        CellValue::Number(20.0)
    );
    assert_number(&book, at(0, "C4"), 6.0);
    assert_number(&book, total, 37.0);

    let report = book.calculate_now()?;
    assert_eq!(report.total_formulas, 5);
    assert_eq!(report.recalculated, plan.order.len());
    assert!(book.dirty_cells()?.is_empty());
    assert_eq!(book.spill_anchor_of(0, a1("C4")), None);
    assert_eq!(book.spilled_value(0, a1("C4")), None);
    assert_number(&book, sum, 10.0);
    assert_number(&book, direct, 10.0);
    assert_number(&book, total, 20.0);

    // C4 is outside the current footprint. Include the newly covered row
    // explicitly when planning growth from this snapshot.
    assert_eq!(
        plan_invalidation(&book, &[input])?.order,
        [anchor, sum, total]
    );
    let changes = [input, at(0, "B4"), at(0, "C4")];
    assert_eq!(plan_invalidation(&book, &changes)?, plan);
    let proposed = analyze_spill(&book, anchor, 3, 2)?;
    assert!(!book.is_spilled_cell(0, a1("C4")));
    for mode in [CalcMode::Automatic, CalcMode::AutomaticExceptTables] {
        let mut live = book.clone();
        live.set_calc_mode(mode)?;
        live.set_cell_value(0, input.address, CellValue::Number(3.0))?;
        let range = live.spill_range(0, anchor.address).expect("expanded spill");
        assert_eq!(proposed, SpillAnalysis::Clear(range.clone()));
        assert_eq!(live.spill_anchor_of(0, a1("C4")), Some(anchor.address));
        assert_eq!(plan_invalidation(&live, &[input])?, plan);
        assert_number(&live, sum, 21.0);
        assert_number(&live, direct, 16.0);
        assert_number(&live, total, 37.0);
        assert!(!live.is_stale(1, total.address));
    }
    Ok(())
}

#[test]
fn manual_save_preserves_a_blocker_and_the_guard_predicts_recovery() -> TestResult {
    let mut book = manual_workbook()?;
    let anchor = at(0, "B2");
    let blocker = at(0, "B3");
    book.set_cell_value(0, blocker.address, CellValue::Number(99.0))?;
    assert!(book.is_stale(0, anchor.address));
    assert!(!book.is_stale(0, blocker.address));
    let SpillAnalysis::Blocked(predicted) = analyze_spill(&book, anchor, 3, 2)? else {
        panic!("authored B3 must block the spill");
    };
    assert_eq!(predicted.kind, SpillBlockerKind::Occupied);
    assert_eq!(predicted.blockers, [blocker.address]);
    assert!(book.spill_diagnostic(0, anchor.address).is_none());

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(reopened.calc_mode(), CalcMode::Manual);
    assert_number(&reopened, blocker, 99.0);
    assert_number(&reopened, at(1, "A1"), 21.0);
    assert!(reopened.is_stale(1, a1("A1")));
    reopened.calculate_now()?;
    assert_eq!(
        reopened.spill_diagnostic(0, anchor.address),
        Some(&predicted)
    );
    assert!(reopened.spill_ranges(0).is_empty());
    for cell in [anchor, at(1, "A1"), at(1, "C1")] {
        assert_eq!(
            reopened.effective_value(cell.sheet_index, cell.address),
            Some(&CellValue::Error("#SPILL!".into()))
        );
    }
    assert_number(&reopened, blocker, 99.0);
    assert_number(&reopened, at(1, "B1"), 10.0);

    reopened.clear_cell(0, blocker.address)?;
    // No formula references B3. The blocked target alone requeues B2.
    assert_eq!(
        plan_invalidation(&reopened, &[blocker])?.order,
        [anchor, at(1, "A1"), at(1, "C1")]
    );
    reopened.set_calc_mode(CalcMode::Automatic)?;
    assert!(reopened.spill_diagnostic(0, anchor.address).is_none());
    assert_eq!(
        reopened.spill_anchor_of(0, blocker.address),
        Some(anchor.address)
    );
    assert_number(&reopened, blocker, 3.0);
    assert_number(&reopened, at(1, "B1"), 16.0);
    assert_number(&reopened, at(1, "C1"), 37.0);
    Ok(())
}

#[test]
fn no_edit_plan_tracks_volatile_spill_readers_without_advancing_the_stream() -> TestResult {
    let mut book = manual_workbook()?;
    book.set_volatile_context(VolatileContext::fixed(
        ExcelDate::from_serial(45_000.5)?,
        17,
    ))?;
    book.set_array_formula(0, a1("B2"), "RANDARRAY(A1,2,1,1000000,TRUE)")?;
    book.set_formula(1, a1("E1"), "SUM(Sheet1!B3:C4)")?;
    book.calculate_now()?;
    let mut control = book.clone();
    let plan = plan_invalidation(&book, &[])?;
    assert_eq!(
        plan.order,
        [
            at(0, "B2"),
            at(1, "A1"),
            at(1, "B1"),
            at(1, "C1"),
            at(1, "E1")
        ]
    );
    assert_eq!(plan.volatile_taint, plan.order.iter().copied().collect());
    assert_eq!(plan_invalidation(&book, &[])?, plan);

    let draws = |book: &Workbook| {
        ["B3", "C3", "B4", "C4"].map(|addr| match book.spilled_value(0, a1(addr)) {
            Some(CellValue::Number(value)) => *value,
            value => panic!("expected a draw at {addr}, got {value:?}"),
        })
    };
    let previous = draws(&book);
    let report = book.calculate_now()?;
    assert_eq!(report.recalculated, plan.order.len());
    assert_eq!(report.total_formulas, 6);
    let current = draws(&book);
    assert_ne!(current, previous);
    assert_number(&book, at(1, "B1"), current[3] + 10.0);
    assert_number(&book, at(1, "E1"), current.iter().sum());
    control.recalculate()?;
    assert_eq!(current, draws(&control));
    for cell in plan.order {
        assert_eq!(
            book.effective_value(cell.sheet_index, cell.address),
            control.effective_value(cell.sheet_index, cell.address),
            "{cell:?}"
        );
    }
    assert_number(&book, at(1, "D1"), 42.0);
    Ok(())
}

#[test]
fn guard_rejects_feedback_through_a_live_follower_until_the_edit_is_repaired() -> TestResult {
    let mut book = manual_workbook()?;
    let input = at(0, "A1");
    let anchor = at(0, "B2");
    let reader = at(1, "B1");
    book.set_formula(0, input.address, "Report!B1")?;
    assert_eq!(
        plan_invalidation(&book, &[input]),
        Err(AuditError::CircularReference(vec![
            input, reader, anchor, input
        ]))
    );
    assert_number(&book, reader, 16.0);
    assert!(book.is_stale(1, reader.address));
    book.set_cell_value(0, input.address, CellValue::Number(2.0))?;
    assert_eq!(
        plan_invalidation(&book, &[input])?.order,
        [anchor, at(1, "A1"), reader, at(1, "C1")]
    );
    assert!(!book.calculate_now()?.has_cycles());
    assert_number(&book, reader, 10.0);
    Ok(())
}

#[test]
fn oversized_spill_refuses_automatic_mode_without_publishing_partial_results() -> TestResult {
    let mut book = manual_workbook()?;
    let anchor = at(0, "B2");
    let previous = book.last_recalc_report().cloned();
    book.set_cell_value(0, a1("A1"), CellValue::Number(32_769.0))?;
    assert!(matches!(
        analyze_spill(&book, anchor, 32_769, 2),
        Err(Error::LimitExceeded(_))
    ));
    assert!(matches!(
        book.set_calc_mode(CalcMode::Automatic),
        Err(Error::LimitExceeded(_))
    ));
    assert_eq!(book.calc_mode(), CalcMode::Manual);
    assert_eq!(book.last_recalc_report(), previous.as_ref());
    assert!(book.is_stale(1, a1("C1")));
    assert_number(&book, at(0, "C4"), 6.0);
    assert_number(&book, at(1, "C1"), 37.0);

    book.set_cell_value(0, a1("A1"), CellValue::Number(4.0))?;
    book.set_calc_mode(CalcMode::Automatic)?;
    assert_eq!(book.spill_anchor_of(0, a1("C5")), Some(anchor.address));
    assert_number(&book, at(0, "C5"), 8.0);
    assert_number(&book, at(1, "C1"), 52.0);
    assert!(book.dirty_cells()?.is_empty());
    Ok(())
}
