//! GridSet C13 (#1079) bounded searches, scenario revisions and confirmed XLSX values.

use setjoin_spreadsheet::whatif::{
    data_table, Axis, Constraint, Failure, GoalSeek, Objective, Relation, RunLimits,
    ScenarioManager, Solution, SolveOutcome, Solver, Variable, MAX_CONSTRAINTS, MAX_VARIABLES,
};
use setjoin_spreadsheet::{CellAddr, CellLocation, CellValue::Number, Result, Workbook};

fn at(sheet_index: usize, address: &str) -> CellLocation {
    CellLocation {
        sheet_index,
        address: CellAddr::from_a1(address).expect("fixture address"),
    }
}

fn variable(input: CellLocation, lower: f64, upper: f64) -> Variable {
    Variable {
        input,
        lower,
        upper,
    }
}

fn solved(outcome: SolveOutcome) -> Solution {
    match outcome {
        SolveOutcome::Solved(solution) => solution,
        other => panic!("expected a verified proposal, got {other:?}"),
    }
}

fn assert_values(book: &Workbook, expected: &[(CellLocation, f64)]) {
    for &(cell, value) in expected {
        assert_eq!(
            book.effective_value(cell.sheet_index, cell.address),
            Some(&Number(value)),
            "{cell:?}"
        );
    }
}

#[test]
fn applied_rate_changes_the_feasible_returns_and_invalidates_the_old_proposal() -> Result<()> {
    let mut book = Workbook::new();
    let inputs = book.add_sheet("Inputs")?;
    let [x, y, rate] = ["A1", "A2", "A3"].map(|addr| at(inputs, addr));
    let output = at(0, "B3");
    for (cell, value) in [(x, 1.0), (y, 4.0), (rate, 2.0)] {
        book.set_cell_value(inputs, cell.address, Number(value))?;
    }
    book.set_formula(0, at(0, "B1").address, "Inputs!A1*Inputs!A3")?;
    book.set_formula(0, at(0, "B2").address, "Inputs!A2")?;
    book.set_formula(0, output.address, "SUM(B1:B2)")?;
    book.recalculate()?;

    let limits = RunLimits::default();
    let mut manager = ScenarioManager::new(&mut book, &[x, y, rate]).expect("scenario inputs");
    // Coefficients follow solver order (y, x), independent of scenario order.
    let mut model = Solver {
        variables: vec![variable(y, 1.0, 8.0), variable(x, -2.0, 4.0)],
        output,
        objective: Objective::Maximize,
        constraints: vec![
            Constraint {
                coefficients: vec![1.0, 1.0],
                relation: Relation::Equal,
                rhs: 5.0,
            },
            Constraint {
                coefficients: vec![1.0, 0.0],
                relation: Relation::GreaterEqual,
                rhs: 2.0,
            },
        ],
        tolerance: 1e-9,
    };
    let old = solved(manager.solve(&model, &limits));
    assert_eq!(old.value(), 8.0);
    manager
        .create("Higher rate", &[Number(1.0), Number(4.0), Number(3.0)])
        .expect("rate scenario");
    manager.apply("Higher rate", &limits).expect("apply rate");
    assert_eq!(
        manager.confirm(old),
        Err(Failure::InvalidModel("stale or foreign solution"))
    );

    // The table includes unconstrained corners. Only the anti-diagonal has x + y = 5.
    let table = data_table(
        manager.workbook(),
        Axis {
            input: x,
            values: &[Number(-2.0), Number(3.0)],
        },
        Some(Axis {
            input: y,
            values: &[Number(2.0), Number(7.0)],
        }),
        &[output],
        &limits,
    )
    .expect("two-input returns");
    let returns: Vec<_> = table
        .rows
        .into_iter()
        .map(|row| row.into_iter().map(|cell| cell.value).collect::<Vec<_>>())
        .collect();
    assert_eq!(
        returns,
        [[Number(-4.0), Number(1.0)], [Number(11.0), Number(16.0)]]
    );

    let high = solved(manager.solve(&model, &limits));
    assert_eq!(high.changes(), &[(y, 2.0), (x, 3.0)]);
    assert_eq!(high.value(), 11.0);
    model.objective = Objective::Minimize;
    let low = solved(manager.solve(&model, &limits));
    assert_eq!(low.changes(), &[(y, 7.0), (x, -2.0)]);
    assert_eq!(low.value(), 1.0);
    model.objective = Objective::Target(16.0);
    assert!(matches!(
        manager.solve(&model, &limits),
        SolveOutcome::Infeasible
    ));

    model.objective = Objective::Target(8.5);
    let target = solved(manager.solve(&model, &limits));
    assert_eq!(target.changes(), &[(y, 3.25), (x, 1.75)]);
    assert_eq!(target.value(), 8.5);
    assert_values(
        manager.workbook(),
        &[(x, 1.0), (y, 4.0), (rate, 3.0), (output, 7.0)],
    );
    manager
        .confirm(target)
        .expect("publish interpolated target");
    let mut reopened = Workbook::from_bytes(&manager.workbook().to_bytes()?)?;
    assert_values(
        &reopened,
        &[(x, 1.75), (y, 3.25), (rate, 3.0), (output, 8.5)],
    );
    reopened.set_cell_value(inputs, rate.address, Number(4.0))?;
    reopened.recalculate_incremental()?;
    assert_values(&reopened, &[(output, 10.25)]);

    manager.restore();
    assert_values(&book, &[(x, 1.0), (y, 4.0), (rate, 2.0), (output, 6.0)]);
    Ok(())
}

fn decreasing_return() -> Result<(Workbook, Solver)> {
    let mut book = Workbook::new();
    let input = at(0, "A1");
    let output = at(0, "B1");
    book.set_cell_value(0, input.address, Number(0.0))?;
    book.set_formula(0, output.address, "7-2*A1")?;
    book.recalculate()?;
    let model = Solver {
        variables: vec![variable(input, -3.0, 1.0)],
        output,
        objective: Objective::Minimize,
        constraints: Vec::new(),
        tolerance: 0.125,
    };
    Ok((book, model))
}

#[test]
fn goal_seek_and_solver_use_inclusive_absolute_output_tolerance_at_both_bounds() -> Result<()> {
    let (mut book, mut model) = decreasing_return()?;
    let decision = model.variables[0];
    let manager = ScenarioManager::new(&mut book, &[decision.input]).expect("changing cell");
    let limits = RunLimits::default();
    // All offsets are exact binary fractions, including the tolerance itself.
    for (target, bound, value) in [(4.875, 1.0, 5.0), (13.125, -3.0, 13.0)] {
        let goal = GoalSeek {
            variable: decision,
            output: model.output,
            target,
            tolerance: model.tolerance,
        };
        model.objective = Objective::Target(target);
        for proposal in [
            manager.goal_seek(goal, &limits),
            manager.solve(&model, &limits),
        ] {
            let proposal = solved(proposal);
            assert_eq!(proposal.changes(), &[(decision.input, bound)]);
            assert_eq!(proposal.value(), value);
        }
        let outside = target + (target - value);
        model.objective = Objective::Target(outside);
        assert!(matches!(
            manager.solve(&model, &limits),
            SolveOutcome::Infeasible
        ));
        assert!(matches!(
            manager.goal_seek(
                GoalSeek {
                    target: outside,
                    ..goal
                },
                &limits
            ),
            SolveOutcome::Infeasible
        ));
    }
    assert_values(&book, &[(decision.input, 0.0), (model.output, 7.0)]);
    Ok(())
}

#[test]
fn fixed_bounds_allow_one_return_but_reversed_or_nonfinite_bounds_are_invalid() -> Result<()> {
    let (mut book, mut model) = decreasing_return()?;
    let input = model.variables[0].input;
    let manager = ScenarioManager::new(&mut book, &[input]).expect("changing cell");
    let limits = RunLimits::default();
    model.variables[0] = variable(input, -1.5, -1.5);
    for objective in [
        Objective::Minimize,
        Objective::Maximize,
        Objective::Target(10.0),
    ] {
        model.objective = objective;
        let pinned = solved(manager.solve(&model, &limits));
        assert_eq!(pinned.changes(), &[(input, -1.5)]);
        assert_eq!(pinned.value(), 10.0);
    }
    model.objective = Objective::Target(9.0);
    assert!(matches!(
        manager.solve(&model, &limits),
        SolveOutcome::Infeasible
    ));

    model.objective = Objective::Maximize;
    for (lower, upper) in [
        (1.0, -1.0),
        (f64::NEG_INFINITY, 1.0),
        (-1.0, f64::INFINITY),
        (f64::NAN, 1.0),
        (-1.0, f64::NAN),
    ] {
        model.variables[0] = variable(input, lower, upper);
        assert!(
            matches!(
                manager.solve(&model, &limits),
                SolveOutcome::InvalidModel(_)
            ),
            "bounds [{lower}, {upper}]"
        );
    }
    assert_values(&book, &[(input, 0.0), (model.output, 7.0)]);
    Ok(())
}

#[test]
fn final_verification_and_late_cancellation_gate_publication() -> Result<()> {
    let (mut book, model) = decreasing_return()?;
    let input = model.variables[0].input;
    let mut manager = ScenarioManager::new(&mut book, &[input]).expect("changing cell");
    // Two endpoint samples and one pivot find the minimum. The fourth step verifies it.
    let mut limits = RunLimits {
        max_iterations: 3,
        ..RunLimits::default()
    };
    assert!(matches!(
        manager.solve(&model, &limits),
        SolveOutcome::LimitExceeded
    ));
    limits.max_iterations = 4;
    let proposal = solved(manager.solve(&model, &limits));
    assert_eq!(proposal.changes(), &[(input, 1.0)]);
    assert_eq!(proposal.value(), 5.0);
    limits.cancel.cancel();
    assert_eq!(manager.confirm(proposal), Err(Failure::Cancelled));
    assert!(matches!(
        manager.solve(&model, &limits),
        SolveOutcome::Cancelled
    ));
    assert_values(manager.workbook(), &[(input, 0.0), (model.output, 7.0)]);

    let retry = solved(manager.solve(&model, &RunLimits::default()));
    manager.confirm(retry).expect("fresh verification");
    assert_values(&book, &[(input, 1.0), (model.output, 5.0)]);
    Ok(())
}

#[test]
fn last_constraint_binds_and_each_dimension_overflow_is_refused_independently() -> Result<()> {
    let mut book = Workbook::new();
    let inputs = ["A1", "B1", "C1", "D1", "E1", "F1", "G1"].map(|addr| at(0, addr));
    for cell in inputs {
        book.set_cell_value(0, cell.address, Number(0.0))?;
    }
    let output = at(0, "H1");
    book.set_formula(0, output.address, "SUM(A1:G1)")?;
    book.recalculate()?;
    let manager = ScenarioManager::new(&mut book, &inputs).expect("seven distinct inputs");
    let limits = RunLimits::default();
    let mut model = Solver {
        variables: inputs[..6]
            .iter()
            .map(|&cell| variable(cell, 0.0, 1.0))
            .collect(),
        output,
        objective: Objective::Maximize,
        constraints: (0..31)
            .map(|extra| Constraint {
                coefficients: vec![1.0; 6],
                relation: Relation::LessEqual,
                rhs: 6.0 + f64::from(extra),
            })
            .collect(),
        tolerance: 1e-9,
    };
    assert_eq!(model.variables.len(), MAX_VARIABLES);
    assert_eq!(solved(manager.solve(&model, &limits)).value(), 6.0);
    let last = Constraint {
        coefficients: vec![0.0, 0.0, 0.0, 0.0, 0.0, 1.0],
        relation: Relation::LessEqual,
        rhs: 0.5,
    };
    model.constraints.push(last.clone());
    assert_eq!(model.constraints.len(), MAX_CONSTRAINTS);
    let capped = solved(manager.solve(&model, &limits));
    assert_eq!(capped.value(), 5.5);
    assert_eq!(capped.changes()[5], (inputs[5], 0.5));

    model.constraints.push(last);
    assert!(matches!(
        manager.solve(&model, &limits),
        SolveOutcome::LimitExceeded
    ));
    model.constraints.clear();
    model.variables.push(variable(inputs[6], 0.0, 1.0));
    assert!(matches!(
        manager.solve(&model, &limits),
        SolveOutcome::LimitExceeded
    ));
    assert_values(&book, &[(output, 0.0)]);
    Ok(())
}
