//! GridSet C13 (#1079) projections and publication on a synthetic sales workbook.

mod support;

use setjoin_spreadsheet::chart_series_plan::{ChartKind, PlannedPoint};
use setjoin_spreadsheet::eval_step_budget::{
    BudgetError, EvalStep, EvalStepBudget, EvalStepLimits,
};
use setjoin_spreadsheet::formula_audit::{AuditError, AuditLimits, DependencyGraph};
use setjoin_spreadsheet::pivot_aggregator::{Aggregation, PivotSpec};
use setjoin_spreadsheet::whatif::{
    data_table, describe, Axis, Failure, GoalSeek, RunLimits, ScenarioManager, SolveOutcome,
    Variable,
};
use setjoin_spreadsheet::workbook_analytics_facade::{
    analyze_workbook, AnalyticsReport, AnalyticsRequest, ChartRequest, PivotRequest, SourceRange,
};
use setjoin_spreadsheet::CellValue::{Error, Number};
use setjoin_spreadsheet::{
    CalcMode, CancelReason, CellLocation, LimitProfile, RecalcError, RecalcMode, Result, Workbook,
};
use support::a1;

fn at(sheet_index: usize, address: &str) -> CellLocation {
    CellLocation {
        sheet_index,
        address: a1(address),
    }
}

fn sales() -> Result<Workbook> {
    let mut book = Workbook::new();
    let inputs = book.add_sheet("Inputs")?;
    book.set_cell_value(inputs, a1("A1"), Number(3.0))?;
    book.set_cell_value(inputs, a1("A2"), Number(4.0))?;
    book.set_formula(0, a1("B1"), "Inputs!$A$1*2")?;
    book.set_formula(0, a1("B2"), "Inputs!$A$2*3")?;
    book.set_formula(0, a1("B3"), "SUM(B1:B2)")?;
    book.recalculate()?;
    Ok(book)
}

fn report(book: &Workbook) -> Result<AnalyticsReport> {
    let sales = SourceRange {
        sheet_index: 0,
        start: a1("B1"),
        end: a1("B2"),
    };
    // The pivot sums only the two lines. The chart also plots the formula total.
    let request = AnalyticsRequest {
        pivots: vec![PivotRequest {
            source: sales,
            spec: PivotSpec {
                values: vec![(0, Aggregation::Sum)],
                ..PivotSpec::default()
            },
        }],
        charts: vec![ChartRequest {
            kind: ChartKind::Column,
            series: vec![SourceRange {
                end: a1("B3"),
                ..sales
            }],
        }],
        ..AnalyticsRequest::default()
    };
    analyze_workbook(book, &request)
}

fn assert_sales(report: &AnalyticsReport, first: f64, second: f64, total: f64) {
    assert!(report.formulas.errors.is_empty());
    assert!(report.formulas.cycle.is_empty());
    assert_eq!(report.pivots[0].grand_total, [Number(total)]);
    let points: Vec<_> = [first, second, total]
        .into_iter()
        .enumerate()
        .map(|(index, value)| PlannedPoint { index, value })
        .collect();
    assert_eq!(report.charts[0].series, [points]);
}

#[test]
fn scenario_preview_and_report_agree_without_replacing_stale_caches() -> Result<()> {
    let mut book = sales()?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(1, a1("A1"), Number(5.0))?;
    let inputs = [at(1, "A1"), at(1, "A2")];
    let outputs = [at(0, "B1"), at(0, "B2"), at(0, "B3")];
    let graph = DependencyGraph::build(&book, AuditLimits::default()).expect("sales graph");
    assert_eq!(
        graph.trace_dependents(inputs[0]),
        Ok(vec![outputs[0], outputs[2]])
    );
    assert_eq!(
        graph.trace_precedents(outputs[2]),
        Ok(vec![outputs[0], outputs[1], inputs[0], inputs[1]])
    );
    let original = report(&book)?;
    assert_eq!(original.formulas.evaluation_order, outputs);
    assert_eq!(
        graph.evaluation_order().expect("acyclic"),
        original.formulas.evaluation_order
    );
    assert_sales(&original, 10.0, 12.0, 22.0);

    let limits = RunLimits::default();
    let mut manager = ScenarioManager::new(&mut book, &inputs).expect("unit counts");
    manager
        .create("Promotion", &[Number(8.0), Number(3.0)])
        .expect("promotion");
    let preview = manager
        .compare(&["Original", "Promotion"], &outputs, &limits)
        .expect("compare sales");
    assert_eq!(preview[0].outputs[2].value, Number(22.0));
    assert_eq!(preview[1].outputs[2].value, Number(25.0));
    assert_eq!(
        manager.workbook().effective_value(0, a1("B3")),
        Some(&Number(18.0))
    );
    assert!(manager.workbook().is_stale(0, a1("B3")));

    manager
        .apply("Promotion", &limits)
        .expect("publish promotion");
    let applied = report(manager.workbook())?;
    assert_eq!(applied.formulas, original.formulas);
    assert_sales(&applied, 16.0, 9.0, 25.0);
    assert_eq!(
        manager.workbook().effective_value(0, a1("B3")),
        Some(&Number(25.0))
    );
    manager.restore();
    assert_eq!(report(&book)?, original);
    assert_eq!(book.effective_value(0, a1("B3")), Some(&Number(18.0)));
    assert!(book.is_stale(0, a1("B3")));
    Ok(())
}

#[test]
fn table_median_becomes_a_verified_goal_and_survives_reopen() -> Result<()> {
    let mut book = sales()?;
    let rows = Axis {
        input: at(1, "A1"),
        values: &[Number(2.0), Number(6.0)],
    };
    let columns = Axis {
        input: at(1, "A2"),
        values: &[Number(2.0), Number(4.0)],
    };
    let output = at(0, "B3");
    let mut limits = RunLimits {
        max_iterations: 3,
        ..RunLimits::default()
    };
    assert_eq!(
        data_table(&book, rows, Some(columns), &[output], &limits),
        Err(Failure::LimitExceeded)
    );
    limits.max_iterations = 4;
    let table = data_table(&book, rows, Some(columns), &[output], &limits).expect("four trials");
    let mut samples = Vec::new();
    assert_eq!(table.rows.len(), 2);
    for row in table.rows {
        assert_eq!(row.len(), 2);
        for cell in row {
            assert_eq!(cell.source, output);
            assert_eq!(&*cell.formula, "SUM(B1:B2)");
            let Number(value) = cell.value else {
                panic!("expected numeric sales");
            };
            samples.push(value);
        }
    }
    assert_eq!(samples, [10.0, 16.0, 18.0, 24.0]);
    let summary = describe(&samples, &[16.0, 18.0]).expect("sales distribution");
    assert_eq!(summary.histogram, [2, 1, 1]);
    assert_eq!(summary.median, 17.0);
    assert_eq!(summary.population_variance, 25.0);

    let goal = GoalSeek {
        variable: Variable {
            input: rows.input,
            lower: 0.0,
            upper: 8.0,
        },
        output,
        target: summary.median,
        tolerance: 1e-9,
    };
    let mut manager = ScenarioManager::new(&mut book, &[rows.input]).expect("first product");
    // Five probes and two bisections find 2.5. Publication requires a verified result.
    limits.max_iterations = 7;
    assert!(matches!(
        manager.goal_seek(goal, &limits),
        SolveOutcome::LimitExceeded
    ));
    limits.max_iterations = 8;
    let SolveOutcome::Solved(solution) = manager.goal_seek(goal, &limits) else {
        panic!("expected a verified median target");
    };
    assert_eq!(solution.changes(), &[(rows.input, 2.5)]);
    assert_eq!(solution.value(), summary.median);
    assert_sales(&report(manager.workbook())?, 6.0, 12.0, 18.0);
    manager.confirm(solution).expect("confirm goal");
    let confirmed = report(&book)?;
    assert_sales(&confirmed, 5.0, 12.0, 17.0);
    let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(reopened.effective_value(1, a1("A1")), Some(&Number(2.5)));
    assert_eq!(reopened.effective_value(0, a1("B3")), Some(&Number(17.0)));
    assert_eq!(report(&reopened)?, confirmed);
    Ok(())
}

#[test]
fn step_refusal_cancels_recalculation_and_the_shared_scenario_run() -> Result<()> {
    let mut book = sales()?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(1, a1("A1"), Number(7.0))?;
    let before = report(&book)?;
    assert_sales(&before, 14.0, 12.0, 26.0);
    let formulas = before.formulas.evaluation_order.len();
    assert_eq!(formulas, 3);
    let limits = RunLimits::default();
    let mut budget = EvalStepBudget::new(EvalStepLimits {
        max_steps: 2,
        ..EvalStepLimits::default()
    });
    // This scalar sheet has one top-level evaluation per formula. Reserve the
    // first before starting and the next at each synchronous progress callback.
    let step = EvalStep::Cell { depth: 0 };
    assert_eq!(budget.charge(step), Ok(()));
    let run = book.recalculate_with_progress(
        RecalcMode::Full,
        &LimitProfile::default(),
        &limits.cancel,
        |stats| {
            if stats.evaluations < formulas && budget.charge(step).is_err() {
                limits.cancel.cancel();
            }
        },
    );
    assert_eq!(
        run.result,
        Err(RecalcError::Cancelled(CancelReason::Requested))
    );
    assert_eq!(run.telemetry.evaluations, 2);
    assert_eq!(budget.checkpoint(), Err(BudgetError::StepLimit));
    assert_eq!(budget.charge(step), Err(BudgetError::StepLimit));
    assert_eq!(budget.usage().cell_evaluations, 2);
    assert_eq!(book.effective_value(0, a1("B1")), Some(&Number(6.0)));
    assert!(book.is_stale(0, a1("B1")));

    let mut manager = ScenarioManager::new(&mut book, &[at(1, "A1")]).expect("unit count");
    manager
        .create("Retry", &[Number(9.0)])
        .expect("retry input");
    assert_eq!(manager.apply("Retry", &limits), Err(Failure::Cancelled));
    assert_eq!(report(manager.workbook())?, before);
    manager
        .apply("Retry", &RunLimits::default())
        .expect("fresh run");
    assert_sales(&report(&book)?, 18.0, 12.0, 30.0);
    Ok(())
}

#[test]
fn indirect_input_is_unresolved_in_the_audit_but_recalculated_in_each_trial() -> Result<()> {
    let mut book = sales()?;
    book.set_formula(0, a1("B1"), r#"24/INDIRECT("Inputs!A1")"#)?;
    let input = at(1, "A1");
    let line = at(0, "B1");
    let graph = DependencyGraph::build(&book, AuditLimits::default()).expect("indirect formula");
    assert_eq!(graph.dependents(input).next(), None);
    let initial = report(&book)?;
    let info = &initial.formulas.cells[&line];
    assert_eq!(graph.formula_info(line), Some(info));
    assert!(info.unresolved && info.volatile_functions.contains("INDIRECT"));
    assert_sales(&initial, 8.0, 12.0, 20.0);

    let limits = RunLimits::default();
    let mut manager = ScenarioManager::new(&mut book, &[input]).expect("literal input");
    manager
        .create("Four", &[Number(4.0)])
        .expect("valid divisor");
    manager
        .create("Zero", &[Number(0.0)])
        .expect("zero divisor");
    let preview = manager
        .compare(&["Four", "Zero"], &[line, at(0, "B3")], &limits)
        .expect("worksheet errors are visible in previews");
    assert_eq!(preview[0].outputs[1].value, Number(18.0));
    assert_eq!(preview[1].outputs[0].value, Error("#DIV/0!".into()));
    assert_eq!(preview[1].outputs[1].value, Error("#DIV/0!".into()));
    manager.apply("Four", &limits).expect("valid divisor");
    let applied = report(manager.workbook())?;
    assert_sales(&applied, 6.0, 12.0, 18.0);
    assert!(matches!(
        manager.apply("Zero", &limits),
        Err(Failure::InvalidModel(_))
    ));
    assert_eq!(book.effective_value(1, input.address), Some(&Number(4.0)));
    assert_eq!(report(&book)?, applied);
    Ok(())
}

#[test]
fn cycle_diagnostics_keep_the_independent_line_but_block_what_if_publication() -> Result<()> {
    let mut book = sales()?;
    book.set_formula(0, a1("B1"), "B3")?;
    let cycle = vec![at(0, "B1"), at(0, "B3"), at(0, "B1")];
    let graph = DependencyGraph::build(&book, AuditLimits::default()).expect("traceable graph");
    assert_eq!(
        graph.evaluation_order(),
        Err(AuditError::CircularReference(cycle.clone()))
    );
    let before = report(&book)?;
    assert_eq!(before.formulas.cycle, cycle);
    assert!(before.formulas.evaluation_order.is_empty());
    assert_eq!(before.formulas.errors[&at(0, "B1")], "#VALUE!");
    assert_eq!(before.formulas.errors[&at(0, "B3")], "#VALUE!");
    assert_eq!(before.pivots[0].grand_total, [Error("#VALUE!".into())]);
    assert_eq!(
        before.charts[0].series,
        [vec![PlannedPoint {
            index: 1,
            value: 12.0
        }]]
    );

    let mut manager = ScenarioManager::new(&mut book, &[at(1, "A2")]).expect("second product");
    manager
        .create("Increase", &[Number(8.0)])
        .expect("higher volume");
    let limits = RunLimits::default();
    assert!(matches!(
        manager.compare(&["Increase"], &[at(0, "B2")], &limits),
        Err(Failure::InvalidModel(_))
    ));
    assert!(matches!(
        manager.apply("Increase", &limits),
        Err(Failure::InvalidModel(_))
    ));
    assert_eq!(book.effective_value(1, a1("A2")), Some(&Number(4.0)));
    assert_eq!(report(&book)?, before);
    Ok(())
}
