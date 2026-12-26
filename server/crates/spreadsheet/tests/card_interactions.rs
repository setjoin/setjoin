//! Interactions between calculation modes, what-if trials and workbook exchange.
#![forbid(unsafe_code)]

mod support;

use setjoin_spreadsheet::{
    whatif::{GoalSeek, Objective, RunLimits, ScenarioManager, SolveOutcome, Solver, Variable},
    CalcMode, CellLocation, CellValue, Workbook,
};
use support::a1;

fn at(address: &str) -> CellLocation {
    CellLocation {
        sheet_index: 0,
        address: a1(address),
    }
}

#[test]
fn automatic_scenario_draws_once_and_restore_keeps_manual_staleness() {
    let mut book = Workbook::new();
    book.set_random_seed(42);
    book.set_cell_value(0, a1("A1"), CellValue::Number(1.))
        .unwrap();
    book.set_cell_value(0, a1("B1"), CellValue::Number(2.))
        .unwrap();
    book.set_formula(0, a1("C1"), "RAND()").unwrap();
    book.set_formula(0, a1("D1"), r#"INFO("recalc")"#).unwrap();
    book.set_calc_mode(CalcMode::Automatic).unwrap();
    let mut control = book.clone();
    control.recalculate().unwrap();
    let mut manager = ScenarioManager::new(&mut book, &[at("A1"), at("B1")]).unwrap();
    manager
        .create("Both", &[CellValue::Number(3.), CellValue::Number(4.)])
        .unwrap();
    manager.apply("Both", &RunLimits::default()).unwrap();
    assert!(book.calculates_on_edit());
    assert_eq!(
        book.effective_value(0, a1("C1")),
        control.effective_value(0, a1("C1"))
    );

    book.set_calc_mode(CalcMode::Manual).unwrap();
    assert!(book.is_stale(0, a1("D1")));
    let mut manager = ScenarioManager::new(&mut book, &[at("A1")]).unwrap();
    manager.create("One", &[CellValue::Number(6.)]).unwrap();
    manager.apply("One", &RunLimits::default()).unwrap();
    assert_eq!(
        manager.workbook().effective_value(0, a1("D1")),
        Some(&CellValue::Text("Manual".into()))
    );
    manager.restore();
    assert!(book.is_stale(0, a1("D1")));
    assert_eq!(
        book.effective_value(0, a1("D1")),
        Some(&CellValue::Text("Automatic".into()))
    );
}

#[test]
fn goal_seek_evaluates_x02_while_simplex_requires_affine_arithmetic() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), CellValue::Number(1.))
        .unwrap();
    book.set_formula(0, a1("B1"), "SQRT(A1)").unwrap();
    let mut manager = ScenarioManager::new(&mut book, &[at("A1")]).unwrap();
    let variable = Variable {
        input: at("A1"),
        lower: 0.,
        upper: 16.,
    };
    let output = at("B1");
    let limits = RunLimits::default();
    let model = Solver {
        variables: vec![variable],
        output,
        objective: Objective::Maximize,
        constraints: vec![],
        tolerance: 1e-9,
    };
    assert!(matches!(
        manager.solve(&model, &limits),
        SolveOutcome::InvalidModel(_)
    ));
    let goal = GoalSeek {
        variable,
        output,
        target: 3.,
        tolerance: 1e-9,
    };
    let SolveOutcome::Solved(solution) = manager.goal_seek(goal, &limits) else {
        panic!("expected a monotone solution")
    };
    manager.confirm(solution).unwrap();
    assert_eq!(
        book.effective_value(0, a1("A1")),
        Some(&CellValue::Number(9.))
    );
    assert_eq!(
        book.effective_value(0, a1("B1")),
        Some(&CellValue::Number(3.))
    );
}
