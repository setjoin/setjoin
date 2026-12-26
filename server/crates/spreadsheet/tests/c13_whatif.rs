//! Synthetic C13 acceptance samples. No native Excel qualification implied.
#![forbid(unsafe_code)]

mod support;
use setjoin_spreadsheet::{
    whatif::*,
    CellLocation,
    CellValue::{self, *},
    DataValidationRule, ExcelDate, ValidationErrorStyle, ValidationOperator, ValidationType,
    Workbook,
};
use support::{a1, replace_part_text};

fn at(addr: &str) -> CellLocation {
    CellLocation {
        sheet_index: 0,
        address: a1(addr),
    }
}

fn book(formula: &str) -> Workbook {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(2.)).unwrap();
    book.set_cell_value(0, a1("B1"), Number(3.)).unwrap();
    book.set_formula(0, a1("C1"), formula).unwrap();
    book
}

// Poison both an intermediate result and the downstream objective.
fn poisoned() -> Workbook {
    let mut book = book("A1*3");
    book.set_formula(0, a1("D1"), "C1+2*B1").unwrap();
    book.recalculate().unwrap();
    let bytes = replace_part_text(
        &book.to_bytes().unwrap(),
        "xl/worksheets/sheet1.xml",
        |xml| {
            xml.replace("</f><v>6</v>", "</f><v>-111</v>")
                .replace("</f><v>12</v>", "</f><v>999</v>")
        },
    );
    let book = Workbook::from_bytes(&bytes).unwrap();
    assert_eq!(book.effective_value(0, a1("C1")), Some(&Number(-111.)));
    assert_eq!(book.effective_value(0, a1("D1")), Some(&Number(999.)));
    book
}

fn inputs() -> [CellLocation; 2] {
    [at("A1"), at("B1")]
}

fn iterations(n: usize) -> RunLimits {
    RunLimits {
        max_iterations: n,
        ..RunLimits::default()
    }
}

fn work(n: usize) -> RunLimits {
    RunLimits {
        max_work_units: n,
        ..RunLimits::default()
    }
}

fn cancelled() -> RunLimits {
    let limits = RunLimits::default();
    limits.cancel.cancel();
    limits
}

fn solved(outcome: SolveOutcome) -> Solution {
    match outcome {
        SolveOutcome::Solved(solution) => solution,
        other => panic!("expected a solution, got {other:?}"),
    }
}

#[test]
fn scenarios_compare_apply_and_restore_the_immutable_original() {
    let mut book = poisoned();
    book.save_undo_point("before");
    let original = book.to_bytes().unwrap();
    let mut manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    let limits = RunLimits::default();
    assert_eq!(manager.changing_cells(), inputs());
    manager.create("Low", &[Number(1.), Number(2.)]).unwrap();
    manager.create("High", &[Number(10.), Number(4.)]).unwrap();
    assert_eq!(
        manager.list().map(|s| s.name.as_str()).collect::<Vec<_>>(),
        ["Original", "Low", "High"]
    );
    let rows = manager
        .compare(&["Original", "LOW", "High"], &[at("D1"), at("C1")], &limits)
        .unwrap();
    assert_eq!(rows[0].scenario.values, [Number(2.), Number(3.)]);
    assert_eq!(rows[0].outputs[0].value, Number(12.));
    assert_eq!(rows[1].outputs[0].value, Number(7.));
    assert_eq!(rows[2].outputs[0].value, Number(38.));
    assert_eq!(rows[2].outputs[1].value, Number(30.));
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
    for name in ["low", "High"] {
        manager.apply(name, &limits).unwrap();
    }
    assert_eq!(
        manager.workbook().effective_value(0, a1("D1")),
        Some(&Number(38.))
    );
    let preview = manager
        .compare(&["Original"], &[at("D1")], &limits)
        .unwrap();
    assert_eq!(preview[0].outputs[0].value, Number(12.));
    let mut reopened = Workbook::from_bytes(&manager.workbook().to_bytes().unwrap()).unwrap();
    reopened.recalculate_incremental().unwrap();
    assert_eq!(reopened.effective_value(0, a1("D1")), Some(&Number(38.)));
    manager.restore();
    manager.restore();
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
    assert_eq!(manager.workbook().undo_depth(), 1);
}

#[test]
fn scenario_input_and_name_validation_and_caps() {
    let mut book = book("A1+B1");
    book.set_cell_value(0, a1("E1"), Empty).unwrap();
    let mut missing_sheet = at("A1");
    missing_sheet.sheet_index = 8;
    for selection in [
        vec![],
        vec![at("A1"), at("A1")],
        vec![at("C1")],
        vec![at("E1")],
        vec![at("F1")],
        vec![missing_sheet],
        vec![at("A1"); MAX_INPUTS + 1],
    ] {
        assert!(ScenarioManager::new(&mut book, &selection).is_err());
    }
    book.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(a1("B1"), a1("B1"))],
            kind: ValidationType::Whole,
            operator: ValidationOperator::Between,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: true,
            formula1: Some("1".into()),
            formula2: Some("10".into()),
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .unwrap();
    assert!(ScenarioManager::new(&mut book, &inputs()).is_err());
    let mut manager = ScenarioManager::new(&mut book, &[at("A1")]).unwrap();
    for name in ["", " bad", "Original", "a\nb", &"x".repeat(129)] {
        assert!(manager.create(name, &[Number(1.)]).is_err());
    }
    assert!(manager.validate("one", &[]).is_err());
    for value in [
        Number(f64::NAN),
        Empty,
        Error("#REF!".into()),
        Text("\0".into()),
    ] {
        assert!(manager.validate("bad", &[value]).is_err());
    }
    for i in 0..MAX_SCENARIOS {
        manager
            .create(&format!("S{i}"), &[Number(i as f64)])
            .unwrap();
    }
    assert_eq!(
        manager.create("too many", &[Number(1.)]),
        Err(Failure::LimitExceeded)
    );
    assert!(manager.validate("s1", &[Boolean(true)]).is_err());
    assert!(manager.apply("missing", &iterations(1)).is_err());
    assert!(manager
        .compare(&["missing"], &[at("C1")], &iterations(1))
        .is_err());
    assert_eq!(
        manager.compare(&["S1", "S2"], &[at("C1")], &iterations(1)),
        Err(Failure::LimitExceeded)
    );
}

#[test]
fn scenarios_refuse_partial_writes_and_preserve_typed_values() {
    let mut book = book("10/A1");
    let original = book.to_bytes().unwrap();
    let mut manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    let date = ExcelDate::from_ymd(2024, 6, 15).unwrap();
    manager.create("bad", &[Number(0.), Date(date)]).unwrap();
    manager.create("good", &[Number(5.), Date(date)]).unwrap();
    let preview = manager
        .compare(&["bad"], &[at("C1")], &iterations(1))
        .unwrap();
    assert_eq!(preview[0].outputs[0].value, Error("#DIV/0!".into()));
    assert!(manager.apply("bad", &iterations(1)).is_err());
    assert_eq!(manager.apply("good", &work(3)), Err(Failure::LimitExceeded));
    assert_eq!(manager.apply("good", &cancelled()), Err(Failure::Cancelled));
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
    manager.apply("good", &iterations(1)).unwrap();
    assert_eq!(
        manager.workbook().effective_value(0, a1("B1")),
        Some(&Date(date))
    );
    manager.restore();
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
}

fn axis<'a>(addr: &str, values: &'a [CellValue]) -> Axis<'a> {
    Axis {
        input: at(addr),
        values,
    }
}

#[test]
fn tables_ignore_imported_caches_and_keep_types_and_formula_text() {
    let mut book = poisoned();
    let original = book.to_bytes().unwrap();
    let rows = axis("A1", &[Number(0.), Number(4.)]);
    let cols = axis("B1", &[Number(1.), Number(2.), Number(3.)]);
    let one = data_table(&book, rows, None, &[at("D1")], &iterations(2)).unwrap();
    assert_eq!(one.rows[1][0].value, Number(18.));
    let two = data_table(&book, rows, Some(cols), &[at("D1")], &iterations(6)).unwrap();
    for (r, expected) in [[2., 4., 6.], [14., 16., 18.]].iter().enumerate() {
        for (c, &value) in expected.iter().enumerate() {
            let cell = &two.rows[r][c];
            assert_eq!(cell.value, Number(value));
            assert_eq!(cell.source, at("D1"));
            assert_eq!(&*cell.formula, "C1+2*B1");
        }
    }
    assert_eq!(book.to_bytes().unwrap(), original);
    book.set_formula(0, a1("E1"), "10/A1").unwrap();
    book.set_formula(0, a1("F1"), "A1>0").unwrap();
    book.set_formula(0, a1("G1"), r#""row"&A1"#).unwrap();
    let table = data_table(
        &book,
        rows,
        None,
        &[at("E1"), at("F1"), at("G1")],
        &iterations(2),
    )
    .unwrap();
    assert_eq!(table.rows[0][0].value, Error("#DIV/0!".into()));
    assert_eq!(table.rows[1][0].value, Number(2.5));
    assert_eq!(table.rows[0][1].value, Boolean(false));
    assert_eq!(table.rows[1][2].value, Text("row4".into()));
    assert_eq!(book.cell(0, a1("F1")).unwrap().cached, None);
}

#[test]
fn tables_reject_bad_axes_cycles_and_cumulative_exhaustion() {
    let mut book = book("A1+B1");
    let rows = axis("A1", &[Number(1.), Number(2.)]);
    let out = [at("C1")];
    let run = |limits: &RunLimits| data_table(&book, rows, None, &out, limits);
    let original = book.to_bytes().unwrap();
    // Exactly enough evaluator work for one row, never two.
    let mut first = book.clone();
    first.set_cell_value(0, a1("A1"), Number(1.)).unwrap();
    let measured = first.recalculate_with_limits(
        setjoin_spreadsheet::RecalcMode::Full,
        &Default::default(),
        &Default::default(),
    );
    measured.result.unwrap();
    let namespace = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let copy_work = 3 + "A1+B1".len() + "xmlns".len() + namespace.len();
    let units = copy_work + measured.telemetry.work_units + 1;
    assert!(data_table(&book, axis("A1", &[Number(1.)]), None, &out, &work(units)).is_ok());
    for limits in [
        iterations(1),
        iterations(MAX_ITERATIONS + 1),
        work(MAX_WORK + 1),
        work(units - 1),
        work(units),
        work(0),
    ] {
        assert_eq!(run(&limits), Err(Failure::LimitExceeded));
    }
    assert_eq!(run(&cancelled()), Err(Failure::Cancelled));
    let limits = RunLimits::default();
    assert!(data_table(&book, rows, Some(rows), &out, &limits).is_err());
    assert!(data_table(&book, rows, None, &[], &limits).is_err());
    assert!(data_table(&book, rows, None, &inputs(), &limits).is_err());
    assert!(data_table(&book, rows, None, &[at("C1"); MAX_OUTPUTS + 1], &limits).is_err());
    for bad in [
        axis("C1", rows.values),
        axis("B1", &[]),
        axis("A1", &[Number(f64::INFINITY)]),
    ] {
        assert!(data_table(&book, bad, None, &out, &limits).is_err());
    }
    let huge = vec![Number(1.); MAX_TABLE_CELLS / 2 + 1];
    assert_eq!(
        data_table(&book, rows, Some(axis("B1", &huge)), &out, &limits),
        Err(Failure::LimitExceeded)
    );
    assert_eq!(book.to_bytes().unwrap(), original);
    book.set_formula(0, a1("C1"), "C1").unwrap();
    assert!(matches!(
        data_table(&book, rows, None, &out, &limits),
        Err(Failure::InvalidModel(_))
    ));
}

fn variable(input: &str) -> Variable {
    Variable {
        input: at(input),
        lower: 0.,
        upper: 10.,
    }
}

fn goal(target: f64) -> GoalSeek {
    GoalSeek {
        variable: variable("A1"),
        output: at("C1"),
        target,
        tolerance: 1e-9,
    }
}

#[test]
fn goal_seek_handles_both_directions_endpoints_and_stale_confirmation() {
    let mut book = poisoned();
    let original = book.to_bytes().unwrap();
    let mut manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    let limits = RunLimits::default();
    let first = solved(manager.goal_seek(goal(30.), &limits));
    assert_eq!(first.changes(), &[(at("A1"), 10.)]);
    let chosen = solved(manager.goal_seek(goal(10.), &limits));
    assert!((chosen.value() - 10.).abs() <= 1e-9);
    assert!((chosen.changes()[0].1 - 10. / 3.).abs() <= 1e-9);
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
    manager.confirm(chosen).unwrap();
    assert!(manager.confirm(first).is_err());
    assert!(
        matches!(manager.workbook().effective_value(0,a1("D1")),Some(Number(x)) if (x-16.).abs()<=1e-9)
    );
    manager.restore();
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
    drop(manager);
    book.set_formula(0, a1("C1"), "100-A1^2").unwrap();
    let manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    let result = solved(manager.goal_seek(goal(91.), &limits));
    assert!((result.changes()[0].1 - 3.).abs() <= 1e-9);
}

#[test]
fn goal_seek_failures_leave_original_untouched() {
    let mut book = book("A1*2");
    let original = book.to_bytes().unwrap();
    let mut manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    let limits = RunLimits::default();
    assert!(matches!(
        manager.goal_seek(goal(22.), &limits),
        SolveOutcome::Infeasible
    ));
    assert!(matches!(
        manager.goal_seek(goal(7.), &iterations(6)),
        SolveOutcome::LimitExceeded
    ));
    assert!(matches!(
        manager.goal_seek(goal(7.), &cancelled()),
        SolveOutcome::Cancelled
    ));
    for bad in [
        goal(f64::NAN),
        GoalSeek {
            tolerance: 0.,
            ..goal(2.)
        },
        GoalSeek {
            variable: variable("C1"),
            ..goal(3.)
        },
        GoalSeek {
            variable: Variable {
                lower: 11.,
                ..variable("A1")
            },
            ..goal(3.)
        },
    ] {
        assert!(matches!(
            manager.goal_seek(bad, &limits),
            SolveOutcome::InvalidModel(_)
        ));
    }
    let late = solved(manager.goal_seek(goal(5.), &limits));
    limits.cancel.cancel();
    assert_eq!(manager.confirm(late), Err(Failure::Cancelled));
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
    drop(manager);
    for formula in ["(A1-5)^2", "1/A1", "A1>5", "IF(A1=1.25,9,A1)"] {
        book.set_formula(0, a1("C1"), formula).unwrap();
        let manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
        assert!(
            matches!(
                manager.goal_seek(goal(1.), &iterations(100)),
                SolveOutcome::InvalidModel(_)
            ),
            "{formula}"
        );
    }
    book.set_formula(0, a1("C1"), "IF(A1<5,0,2)").unwrap();
    let manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    assert!(matches!(
        manager.goal_seek(goal(1.), &iterations(100)),
        SolveOutcome::Infeasible
    ));
}

fn constraint(coefficients: &[f64], relation: Relation, rhs: f64) -> Constraint {
    Constraint {
        coefficients: coefficients.to_vec(),
        relation,
        rhs,
    }
}

// Maximize 3x + 2y subject to x + y <= 8, x <= 4, y >= 1.
// The optimum is (4,4), an intersection inside the box.
fn model() -> Solver {
    Solver {
        variables: vec![variable("A1"), variable("B1")],
        output: at("D1"),
        objective: Objective::Maximize,
        constraints: vec![
            constraint(&[1., 1.], Relation::LessEqual, 8.),
            constraint(&[1., 0.], Relation::LessEqual, 4.),
            constraint(&[0., 1.], Relation::GreaterEqual, 1.),
        ],
        tolerance: 1e-9,
    }
}

#[test]
fn constrained_extrema_interpolated_target_and_confirmation() {
    let mut book = poisoned();
    let original = book.to_bytes().unwrap();
    let mut manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    let limits = RunLimits::default();
    let mut lp = model();
    let best = solved(manager.solve(&lp, &limits));
    assert_eq!(best.value(), 20.);
    assert_eq!(best.changes(), &[(at("A1"), 4.), (at("B1"), 4.)]);
    lp.objective = Objective::Minimize;
    let least = solved(manager.solve(&lp, &limits));
    assert_eq!(least.changes(), &[(at("A1"), 0.), (at("B1"), 1.)]);
    assert_eq!(least.value(), 2.);
    for target in [2., 20., 11.] {
        lp.objective = Objective::Target(target);
        let solution = solved(manager.solve(&lp, &limits));
        assert_eq!(solution.value(), target);
        if target == 11. {
            assert_eq!(solution.changes(), &[(at("A1"), 2.), (at("B1"), 2.5)]);
        }
    }
    lp.constraints
        .push(constraint(&[1., -1.], Relation::Equal, 0.));
    lp.objective = Objective::Target(13.);
    let fractional = solved(manager.solve(&lp, &limits));
    assert!((fractional.value() - 13.).abs() <= lp.tolerance);
    assert!(fractional
        .changes()
        .iter()
        .all(|(_, x)| (x - 2.6).abs() <= lp.tolerance));
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
    manager.confirm(best).unwrap();
    assert_eq!(
        manager.workbook().effective_value(0, a1("D1")),
        Some(&Number(20.))
    );
    assert!(manager.confirm(least).is_err());
    manager.restore();
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
}

#[test]
fn infeasible_cancelled_or_truncated_search_never_offers_a_partial_best() {
    let mut book = poisoned();
    let mut manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    let limits = RunLimits::default();
    manager
        .create("current", &[Number(7.), Number(2.)])
        .unwrap();
    manager.apply("current", &limits).unwrap();
    let original = manager.workbook().to_bytes().unwrap();
    let mut lp = model();
    assert!(matches!(
        manager.solve(&lp, &cancelled()),
        SolveOutcome::Cancelled
    ));
    // Three samples, three pivots and one final verification.
    assert_eq!(solved(manager.solve(&lp, &iterations(7))).value(), 20.);
    for limit in [
        iterations(1),
        iterations(4),
        iterations(6),
        work(1),
        work(85),
    ] {
        assert!(matches!(
            manager.solve(&lp, &limit),
            SolveOutcome::LimitExceeded
        ));
    }
    lp.objective = Objective::Target(21.);
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::Infeasible
    ));
    lp.objective = Objective::Maximize;
    lp.constraints
        .push(constraint(&[1., 0.], Relation::GreaterEqual, 5.));
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::Infeasible
    ));
    lp.constraints = vec![constraint(&[0., 0.], Relation::Equal, 1.)];
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::Infeasible
    ));
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
    manager.restore();
    assert_eq!(
        manager.workbook().effective_value(0, a1("A1")),
        Some(&Number(2.))
    );
}

#[test]
fn linear_search_validates_dimensions_conditioning_and_budget() {
    let mut book = poisoned();
    let manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    let limits = RunLimits::default();
    let mut lp = model();
    lp.variables = vec![variable("A1"); MAX_VARIABLES + 1];
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::LimitExceeded
    ));
    lp = model();
    lp.constraints = vec![lp.constraints[0].clone(); MAX_CONSTRAINTS + 1];
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::LimitExceeded
    ));
    for bad in [
        vec![constraint(&[1.], Relation::Equal, 0.)],
        vec![constraint(&[1., f64::NAN], Relation::LessEqual, 1.)],
        vec![constraint(&[1., 0.], Relation::GreaterEqual, f64::INFINITY)],
        vec![
            constraint(&[1., 1.], Relation::Equal, 1.),
            constraint(&[1., 1. + 1e-15], Relation::Equal, 1.),
        ],
    ] {
        lp.constraints = bad;
        assert!(matches!(
            manager.solve(&lp, &limits),
            SolveOutcome::InvalidModel(_)
        ));
    }
    lp = model();
    lp.variables[1] = lp.variables[0];
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::InvalidModel(_)
    ));
    lp = model();
    lp.variables[1].lower = f64::NEG_INFINITY;
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::InvalidModel(_)
    ));
    lp = model();
    lp.objective = Objective::Target(f64::NAN);
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::InvalidModel(_)
    ));
}

#[test]
fn solver_distinguishes_affine_references_from_unsupported_expressions() {
    let mut book = book("A1*2");
    book.add_sheet("Rates").unwrap();
    book.set_cell_value(1, a1("A1"), Number(2.)).unwrap();
    book.set_formula(0, a1("D1"), "SUM(A1:B1)+C1/Rates!A1-(-100%)")
        .unwrap();
    let limits = RunLimits::default();
    let mut lp = model();
    lp.constraints.clear();
    {
        let manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
        assert_eq!(solved(manager.solve(&lp, &limits)).value(), 31.);
    }
    for formula in [
        "A1*B1", "C1/B1", "A1^2", "A1:B1", "SUM(A:A)", "ABS(A1)", "A1/0",
    ] {
        book.set_formula(0, a1("D1"), formula).unwrap();
        let manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
        assert!(
            matches!(manager.solve(&lp, &limits), SolveOutcome::InvalidModel(_)),
            "{formula}"
        );
    }
    book.set_formula(0, a1("D1"), &format!("A1{}", "+1".repeat(40)))
        .unwrap();
    let manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::LimitExceeded
    ));
}

#[test]
fn summary_uses_compensated_arithmetic_and_inclusive_histogram_edges() {
    assert_eq!(
        describe(&[5., 2., 1., 4.], &[1., 3., 4.]).unwrap(),
        Summary {
            count: 4,
            mean: 3.,
            population_variance: 2.5,
            min: 1.,
            max: 5.,
            median: 3.,
            histogram: vec![1, 1, 1, 1]
        }
    );
    let single = describe(&[4.], &[]).unwrap();
    assert_eq!(single.histogram, [1]);
    assert_eq!(single.population_variance, 0.);
    let sum = describe(&[1e16, 1., -1e16], &[1.]).unwrap();
    assert_eq!(sum.mean, 1. / 3.);
    assert_eq!(sum.median, 1.);
    assert_eq!(sum.histogram, [2, 1]);
    for bad in [
        &[][..],
        &[f64::NAN],
        &[f64::MAX, -f64::MAX],
        &[f64::MAX, f64::MAX],
    ] {
        assert!(describe(bad, &[]).is_err());
    }
    assert!(describe(&[1.], &[1., 1.]).is_err());
    assert!(describe(&[1.], &[f64::INFINITY]).is_err());
    assert_eq!(
        describe(&vec![0.; MAX_SAMPLES + 1], &[]),
        Err(Failure::LimitExceeded)
    );
    assert_eq!(
        describe(&[1.], &[0.; MAX_BINS]),
        Err(Failure::LimitExceeded)
    );
}

#[test]
fn solved_changes_survive_reopen_and_source_edits_and_cannot_cross_sessions() {
    let mut book = poisoned();
    let mut manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    let limits = RunLimits::default();
    let foreign = solved(manager.solve(&model(), &limits));
    let chosen = solved(manager.solve(&model(), &limits));
    manager.confirm(chosen).unwrap();
    drop(manager);
    let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    let mut manager = ScenarioManager::new(&mut reopened, &inputs()).unwrap();
    assert!(matches!(
        manager.confirm(foreign),
        Err(Failure::InvalidModel(_))
    ));
    drop(manager);
    reopened.set_cell_value(0, a1("B1"), Number(5.)).unwrap();
    reopened.recalculate_incremental().unwrap();
    assert_eq!(reopened.effective_value(0, a1("D1")), Some(&Number(22.)));
    let table = data_table(
        &reopened,
        axis("A1", &[Number(3.)]),
        None,
        &[at("D1")],
        &limits,
    )
    .unwrap();
    assert_eq!(table.rows[0][0].value, Number(19.));
    reopened.recalculate().unwrap();
    assert_eq!(reopened.effective_value(0, a1("D1")), Some(&Number(22.)));
}

#[test]
fn failed_candidate_cannot_be_offered_for_confirmation() {
    let mut book = book("A1*2");
    book.set_formula(0, a1("D1"), "1/(A1-5)").unwrap();
    let original = book.to_bytes().unwrap();
    let manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    assert!(matches!(
        manager.goal_seek(goal(10.), &iterations(5)),
        SolveOutcome::LimitExceeded
    ));
    assert!(matches!(
        manager.goal_seek(goal(10.), &iterations(6)),
        SolveOutcome::InvalidModel(_)
    ));
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
}

#[test]
fn typed_axes_and_unicode_names_use_the_same_input_checks() {
    let mut book = book("A1&B1");
    let limits = RunLimits::default();
    let table = data_table(
        &book,
        axis("A1", &[Text("Unit".into())]),
        Some(axis("B1", &[Text(" price".into())])),
        &[at("C1")],
        &limits,
    )
    .unwrap();
    assert_eq!(table.rows[0][0].value, Text("Unit price".into()));
    let mut manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    manager
        .create("Été", &[Text("Unit".into()), Text(" price".into())])
        .unwrap();
    assert!(manager.validate("été", &[Number(1.), Number(2.)]).is_err());
    assert!(manager.apply(&"x".repeat(129), &limits).is_err());
    manager.apply("ÉTÉ", &limits).unwrap();
    assert_eq!(
        manager.workbook().effective_value(0, a1("C1")),
        Some(&Text("Unit price".into()))
    );
    assert!(matches!(
        manager.goal_seek(goal(1.), &limits),
        SolveOutcome::InvalidModel(_)
    ));
}

fn linear_book(
    n: usize,
    formula: &str,
    constraints: Vec<Constraint>,
) -> (Workbook, Solver, Vec<CellLocation>) {
    let mut book = Workbook::new();
    let variables: Vec<_> = ["A1", "B1", "C1", "D1", "E1", "F1"][..n]
        .iter()
        .map(|name| variable(name))
        .collect();
    let inputs: Vec<_> = variables.iter().map(|v| v.input).collect();
    for cell in &inputs {
        book.set_cell_value(0, cell.address, Number(1.)).unwrap();
    }
    book.set_formula(0, a1("G1"), formula).unwrap();
    let model = Solver {
        variables,
        constraints,
        output: at("G1"),
        objective: Objective::Maximize,
        tolerance: 1e-9,
    };
    (book, model, inputs)
}

#[test]
fn dependent_planes_do_not_invalidate_the_three_variable_optimum() {
    let (mut book, mut lp, inputs) = linear_book(
        3,
        "A1+B1+C1",
        vec![
            constraint(&[1., 1., 1.], Relation::LessEqual, 10.),
            constraint(&[1., 2., 3.], Relation::LessEqual, 20.),
            constraint(&[2., 3., 4.], Relation::GreaterEqual, 5.),
        ],
    );
    let manager = ScenarioManager::new(&mut book, &inputs).unwrap();
    let solution = solved(manager.solve(&lp, &iterations(32)));
    assert_eq!(solution.value(), 10.);
    let x = solution.changes()[0].1;
    let y = solution.changes()[1].1;
    let z = solution.changes()[2].1;
    assert_eq!(x + y + z, 10.);
    assert!(x + 2. * y + 3. * z <= 20. && 2. * x + 3. * y + 4. * z >= 5.);
    // The last plane is now exactly the sum of the other two.
    lp.constraints[2].rhs = 30.;
    for row in &mut lp.constraints {
        row.relation = Relation::Equal;
    }
    for _ in 0..3 {
        lp.constraints.rotate_left(1);
        let result = solved(manager.solve(&lp, &iterations(32)));
        assert!((result.value() - 10.).abs() <= lp.tolerance);
    }
}

#[test]
fn parallel_decimal_slab_has_both_extrema() {
    let (mut book, mut lp, inputs) = linear_book(
        2,
        "A1+B1",
        vec![
            constraint(&[0.1, 0.7], Relation::LessEqual, 1.),
            constraint(&[1., 7.], Relation::GreaterEqual, 2.),
        ],
    );
    let manager = ScenarioManager::new(&mut book, &inputs).unwrap();
    let limits = RunLimits::default();
    let max = solved(manager.solve(&lp, &limits));
    assert!((max.value() - 10.).abs() <= lp.tolerance);
    lp.objective = Objective::Minimize;
    let min = solved(manager.solve(&lp, &limits));
    assert!((min.value() - 2. / 7.).abs() <= lp.tolerance);
}

#[test]
fn six_variables_scale_through_the_constraint_cap() {
    let mut rows = Vec::new();
    for i in 0..6 {
        let mut a = [0.; 6];
        a[i] = 1.;
        rows.push(constraint(&a, Relation::GreaterEqual, 1.));
        rows.push(constraint(&a, Relation::LessEqual, 2. + i as f64));
    }
    let (mut book, mut lp, inputs) = linear_book(6, "SUM(A1:F1)", rows);
    assert_eq!(lp.constraints.len(), 12);
    assert_eq!(lp.variables.len(), MAX_VARIABLES);
    let original = book.to_bytes().unwrap();
    let manager = ScenarioManager::new(&mut book, &inputs).unwrap();
    let limits = RunLimits {
        max_iterations: 32,
        ..work(150_000)
    };
    for count in [12, MAX_CONSTRAINTS] {
        lp.constraints
            .resize(count, constraint(&[1.; 6], Relation::LessEqual, 27.));
        let result = solved(manager.solve(&lp, &limits));
        assert_eq!(result.value(), 27.);
        for (i, &(_, x)) in result.changes().iter().enumerate() {
            assert_eq!(x, 2. + i as f64);
        }
    }
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
}

#[test]
fn blands_rule_terminates_on_beales_cycling_example() {
    let (mut book, lp, inputs) = linear_book(
        4,
        "10*A1-57*B1-9*C1-24*D1",
        vec![
            constraint(&[0.5, -5.5, -2.5, 9.], Relation::LessEqual, 0.),
            constraint(&[0.5, -1.5, -0.5, 1.], Relation::LessEqual, 0.),
            constraint(&[1., 0., 0., 0.], Relation::LessEqual, 1.),
        ],
    );
    let manager = ScenarioManager::new(&mut book, &inputs).unwrap();
    let result = solved(manager.solve(&lp, &iterations(20)));
    assert!((result.value() - 1.).abs() <= lp.tolerance);
    assert_eq!(
        solved(manager.solve(&lp, &iterations(20))).changes(),
        result.changes()
    );
}

#[test]
fn shifted_bounds_fixed_inputs_and_redundant_equalities() {
    let (mut book, mut lp, inputs) = linear_book(
        3,
        "2*A1-B1+C1+10",
        vec![
            constraint(&[1., 1., 0.], Relation::Equal, -1.),
            constraint(&[2., 2., 0.], Relation::Equal, -2.),
            constraint(&[1., 0., 0.], Relation::LessEqual, -2.),
            constraint(&[0., 1., 0.], Relation::GreaterEqual, -3.),
            constraint(&[0., 0., 0.], Relation::Equal, 0.),
        ],
    );
    lp.variables[0].lower = -5.;
    lp.variables[1].lower = -1.;
    lp.variables[2].lower = 3.;
    lp.variables[2].upper = 3.;
    let manager = ScenarioManager::new(&mut book, &inputs).unwrap();
    let limits = RunLimits::default();
    let max = solved(manager.solve(&lp, &limits));
    assert_eq!(max.value(), 8.);
    assert_eq!(
        max.changes(),
        &[(at("A1"), -2.), (at("B1"), 1.), (at("C1"), 3.)]
    );
    lp.objective = Objective::Target(8. + 0.5e-9);
    assert_eq!(solved(manager.solve(&lp, &limits)).value(), 8.);
    lp.objective = Objective::Target(8. + 2e-9);
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::Infeasible
    ));
    lp.constraints
        .push(constraint(&[0., 0., 1.], Relation::Equal, 4.));
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::Infeasible
    ));
}

#[test]
fn phase_one_evicts_artificial_variables_and_rejects_nonfinite_shifts() {
    let (mut book, mut lp, inputs) = linear_book(
        2,
        "A1+B1",
        vec![
            constraint(&[-1., 1.], Relation::Equal, 0.),
            constraint(&[1., 0.], Relation::LessEqual, 5.),
        ],
    );
    let manager = ScenarioManager::new(&mut book, &inputs).unwrap();
    let limits = RunLimits::default();
    assert_eq!(solved(manager.solve(&lp, &limits)).value(), 10.);
    lp.variables[0].lower = -f64::MAX;
    lp.variables[0].upper = f64::MAX;
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::InvalidModel(_)
    ));
    lp.variables[0].upper = 0.;
    lp.constraints[0].coefficients[0] = 2.;
    assert!(matches!(
        manager.solve(&lp, &limits),
        SolveOutcome::InvalidModel(_)
    ));
}

#[test]
fn error_in_spill_follower_blocks_application_and_solution() {
    let mut book = book("A1*2");
    book.set_array_formula(0, a1("D1"), "1/(A1-{0,5})").unwrap();
    book.recalculate().unwrap();
    let original = book.to_bytes().unwrap();
    let mut probe = book.clone();
    probe.set_cell_value(0, a1("A1"), Number(5.)).unwrap();
    probe.recalculate().unwrap();
    assert_eq!(probe.effective_value(0, a1("D1")), Some(&Number(0.2)));
    assert_eq!(
        probe.spilled_value(0, a1("E1")),
        Some(&Error("#DIV/0!".into()))
    );
    let mut manager = ScenarioManager::new(&mut book, &inputs()).unwrap();
    let limits = RunLimits::default();
    manager
        .create("bad spill", &[Number(5.), Number(3.)])
        .unwrap();
    assert!(matches!(
        manager.apply("bad spill", &limits),
        Err(Failure::InvalidModel(_))
    ));
    assert!(matches!(
        manager.goal_seek(goal(10.), &limits),
        SolveOutcome::InvalidModel(_)
    ));
    assert_eq!(manager.workbook().to_bytes().unwrap(), original);
    assert_eq!(
        manager.workbook().spilled_value(0, a1("E1")),
        Some(&Number(-1. / 3.))
    );
}

fn table_with_work(book: &Workbook, units: usize) -> Result<DataTable, Failure> {
    data_table(
        book,
        axis("A1", &[Number(2.)]),
        None,
        &[at("C1")],
        &work(units),
    )
}

#[test]
fn scratch_charges_names_layout_and_spill_text_before_cloning() {
    let mut named = book("A1+B1");
    assert!(table_with_work(&named, 512).is_ok());
    let text = "x".repeat(2048);
    named
        .set_defined_name("Comment", &format!("\"{text}\""))
        .unwrap();
    assert_eq!(table_with_work(&named, 512), Err(Failure::LimitExceeded));
    assert!(table_with_work(&named, 20_000).is_ok());

    let mut spill = book("A1+B1");
    let xml = replace_part_text(
        &spill.to_bytes().unwrap(),
        "xl/worksheets/sheet1.xml",
        |xml| {
            xml.replace(
                "</worksheet>",
                &format!("<headerFooter><oddHeader>{text}</oddHeader></headerFooter></worksheet>"),
            )
        },
    );
    let layout = Workbook::from_bytes(&xml).unwrap();
    assert_eq!(table_with_work(&layout, 512), Err(Failure::LimitExceeded));
    assert!(table_with_work(&layout, 20_000).is_ok());

    // The formula text and full-recalc work are identical. Only the hot
    // workbook also retains a text ghost, with a numeric anchor cache.
    spill
        .set_formula(0, a1("D1"), &format!("{{1,\"{text}\"}}"))
        .unwrap();
    let cold = spill.clone();
    spill.recalculate().unwrap();
    assert_eq!(spill.spilled_value(0, a1("E1")), Some(&Text(text.clone())));
    let mut probe = cold.clone();
    let run = probe.recalculate_with_limits(
        setjoin_spreadsheet::RecalcMode::Full,
        &Default::default(),
        &Default::default(),
    );
    run.result.unwrap();
    let units = run.telemetry.work_units + text.len() + 512;
    assert!(table_with_work(&cold, units).is_ok());
    assert_eq!(table_with_work(&spill, units), Err(Failure::LimitExceeded));
    assert!(table_with_work(&spill, units + text.len() + 1).is_ok());
}

#[test]
fn scratch_charges_pivot_definition_imported_display_and_retained_records() {
    use setjoin_spreadsheet::pivot::{CalculatedItem, PivotDefinition, PivotSource, Selection};
    let mut book = book("A1+B1");
    book.set_cell_value(0, a1("A2"), Text("Units".into()))
        .unwrap();
    for row in 3..=502 {
        book.set_cell_value(0, a1(&format!("A{row}")), Number(2.))
            .unwrap();
    }
    let mut def = PivotDefinition::new(
        "Inventory",
        PivotSource::Range {
            sheet: "Sheet1".into(),
            start: a1("A2"),
            end: a1("A502"),
        },
        "Sheet1",
        a1("H1"),
    );
    def.values
        .push(("Units".into(), setjoin_spreadsheet::TotalsRowFunction::Sum));
    book.add_pivot(def.clone()).unwrap();
    assert!(table_with_work(&book, 1400).is_ok());
    book.refresh_pivot("Inventory").unwrap();
    assert_eq!(table_with_work(&book, 1400), Err(Failure::LimitExceeded));
    assert!(table_with_work(&book, 2000).is_ok());
    let reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    assert!(!reopened
        .pivot("Inventory")
        .unwrap()
        .imported_display()
        .is_empty());
    assert!(table_with_work(&reopened, 3000).is_ok());
    def.slicers
        .insert("Units".into(), Selection::Exclude(Default::default()));
    def.calculated_fields
        .insert("Tax".into(), "Units*0.1".into());
    def.calculated_items.push(CalculatedItem {
        field: "Units".into(),
        name: "Extra".into(),
        formula: "1+".repeat(2000),
    });
    book.update_pivot(def).unwrap();
    assert_eq!(table_with_work(&book, 3000), Err(Failure::LimitExceeded));
    assert!(table_with_work(&book, 10_000).is_ok());
}

#[test]
fn rescaled_constraints_keep_the_same_optimum_across_signs_and_order() {
    // Adding the two tight inequalities gives 3(x+y) <= 21. Both
    // equalities intersect at (2,5), independently of row scaling.
    let (mut book, mut lp, inputs) = linear_book(2, "A1+B1", vec![]);
    lp.variables[0].lower = -3.;
    lp.variables[1].lower = -4.;
    let manager = ScenarioManager::new(&mut book, &inputs).unwrap();
    for scale in [1e-6, 0.1, 1., 3., 1e5] {
        lp.constraints = vec![
            constraint(&[2. * scale, scale], Relation::LessEqual, 9. * scale),
            constraint(&[-1., -2.], Relation::GreaterEqual, -12.),
            constraint(&[-1., 0.], Relation::LessEqual, -1.),
            constraint(&[1., 1.], Relation::LessEqual, 7.),
        ];
        for _ in 0..lp.constraints.len() {
            lp.constraints.rotate_left(1);
            let result = solved(manager.solve(&lp, &iterations(32)));
            assert!((result.value() - 7.).abs() <= lp.tolerance);
            assert!((result.changes()[0].1 - 2.).abs() <= lp.tolerance);
            assert!((result.changes()[1].1 - 5.).abs() <= lp.tolerance);
        }
    }
}

#[test]
fn degenerate_decimal_cancellation_does_not_corrupt_target_or_bounds() {
    // Exact Neon R2 counterexample: true range is [-112, 0] with (0.5, 0, 0, 0) achieving -5.
    let (mut book, mut lp, inputs) = linear_book(
        4,
        "-10*A1-10*B1-100*C1-102*D1",
        vec![
            constraint(&[1., 0., 0.99, 1.], Relation::LessEqual, 1.),
            constraint(&[0., 1., 0.01, 0.], Relation::LessEqual, 1.),
            constraint(&[1., 1., 1., 1.], Relation::LessEqual, 2.),
        ],
    );
    let manager = ScenarioManager::new(&mut book, &inputs).unwrap();
    lp.objective = Objective::Minimize;
    let min_res = solved(manager.solve(&lp, &iterations(64)));
    assert!((min_res.value() - (-112.)).abs() <= lp.tolerance);
    lp.objective = Objective::Maximize;
    let max_res = solved(manager.solve(&lp, &iterations(64)));
    assert!((max_res.value() - 0.).abs() <= lp.tolerance);
    lp.objective = Objective::Target(-5.);
    let target_res = solved(manager.solve(&lp, &iterations(64)));
    assert!((target_res.value() - (-5.)).abs() <= lp.tolerance);
}

#[test]
fn fractional_reduced_cost_cancellation_terminates_without_cycling() {
    let seventh = 1. / 7.;
    let (mut book, mut lp, inputs) = linear_book(
        2,
        "A1+B1",
        vec![
            constraint(&[seventh, 0.], Relation::LessEqual, 1.),
            constraint(&[1., 1.], Relation::LessEqual, 7.),
        ],
    );
    lp.variables[0].upper = 7.;
    lp.variables[1].upper = 7.;
    lp.objective = Objective::Maximize;
    let manager = ScenarioManager::new(&mut book, &inputs).unwrap();
    let res = solved(manager.solve(&lp, &iterations(64)));
    assert!((res.value() - 7.).abs() <= lp.tolerance);
}

#[test]
fn small_objective_slope_over_wide_box_is_not_truncated() {
    let (mut book, mut lp, inputs) = linear_book(1, "A1*1e-15", vec![]);
    lp.variables[0].lower = 0.;
    lp.variables[0].upper = 1e15;
    let manager = ScenarioManager::new(&mut book, &inputs).unwrap();
    lp.objective = Objective::Maximize;
    let max_res = solved(manager.solve(&lp, &iterations(64)));
    assert!((max_res.value() - 1.).abs() <= lp.tolerance);
    lp.objective = Objective::Target(0.5);
    let target_res = solved(manager.solve(&lp, &iterations(64)));
    assert!((target_res.value() - 0.5).abs() <= lp.tolerance);
}
