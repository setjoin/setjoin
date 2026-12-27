//! Interactions between calculation modes, what-if trials and workbook exchange.
#![forbid(unsafe_code)]

mod support;

use setjoin_spreadsheet::{
    charts::{ChartDefinition, ChartRange, ChartSeries, ChartSource, SeriesName},
    collab::{compare, Classification, LegacyNote, Message, Revision, ThreadedComment},
    data_model,
    exchange::{self, Format, Risk},
    whatif::{
        Failure, GoalSeek, Objective, RunLimits, ScenarioManager, SolveOutcome, Solver, Variable,
    },
    CalcMode, CellLocation, CellValue, Error, Result, Workbook,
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

fn message(text: &str) -> Message {
    Message {
        author: "Ada".into(),
        timestamp: "2024-02-29".into(),
        text: text.into(),
    }
}

fn annotated_chart() -> Result<Workbook> {
    let mut book = Workbook::with_sheet_name("Data")?;
    book.set_cell_value(0, a1("A1"), CellValue::Number(2.))?;
    book.set_cell_value(0, a1("A2"), CellValue::Number(3.))?;
    book.set_formula(0, a1("B1"), "SQRT(A1)")?;
    book.set_formula(0, a1("B2"), "SQRT(A2)")?;
    let series = ChartSeries {
        name: SeriesName::Literal("Roots".into()),
        categories: ChartRange::parse("Data!A1:A2")?,
        values: ChartRange::parse("Data!B1:B2")?,
    };
    book.add_chart(ChartDefinition::new(
        "Plot",
        "Data",
        a1("F2"),
        ChartSource::Ranges(vec![series]),
    ))?;
    book.set_threaded_comment(
        0,
        a1("B2"),
        Some(ThreadedComment {
            root: message("Review"),
            replies: vec![],
            resolved: false,
        }),
    )?;
    book.set_legacy_note(
        0,
        a1("B2"),
        Some(LegacyNote {
            body: message("Note"),
        }),
    )?;
    book.recalculate()?;
    Ok(book)
}

#[test]
fn chart_and_annotation_drawings_shift_together_and_validate_independently() -> Result<()> {
    let bytes = annotated_chart()?.to_bytes()?;
    let mut book = data_model::open_xlsx(&bytes).unwrap();
    book.insert_rows(0, 1, 1)?;
    book.recalculate()?;
    let moved = book.to_bytes()?;
    let mut reopened = Workbook::from_bytes(&moved)?;
    assert_eq!(
        reopened.chart("Plot").unwrap().definition().anchor,
        a1("F3")
    );
    assert_eq!(
        reopened.sheets()[0].threaded_comments()[&a1("B3")].root,
        message("Review")
    );
    assert_eq!(
        reopened.sheets()[0].legacy_notes()[&a1("B3")].body,
        message("Note")
    );
    reopened.recalculate()?;
    let before = reopened.to_bytes()?;
    assert!(reopened.delete_rows(0, 3, 1).is_err());
    assert_eq!(reopened.to_bytes()?, before);
    for part in ["xl/drawings/drawing1.xml", "xl/drawings/vmlDrawing1.vml"] {
        let damaged = support::remove_part(&bytes, part);
        assert!(Workbook::from_bytes(&damaged).is_err());
    }
    Ok(())
}

#[test]
fn exchange_binds_threads_but_keeps_legacy_vml_preservation_only() -> Result<()> {
    let mut book = annotated_chart()?;
    let legacy = book.to_bytes()?;
    let source = exchange::inspect(&legacy)?;
    assert!(source.inspection().risks.contains(&Risk::OpaquePart));
    assert!(source
        .verify_copy(Format::Xlsx, &legacy)?
        .verified_copy()
        .is_none());
    // C07 graphic frames carry macro="". Exchange conservatively flags that attribute.
    assert!(source.inspection().risks.contains(&Risk::Xlm));
    assert!(book.remove_chart("Plot"));
    book.set_legacy_note(0, a1("B2"), None)?;
    let bytes = book.to_bytes()?;
    let source = exchange::inspect(&bytes)?;
    assert!(
        source.inspection().risks.is_empty(),
        "{:?}",
        source.inspection().risks
    );
    let revision = Revision::new("Ada", &legacy, &bytes)?;
    assert_eq!(revision.sha256(), source.inspection().sha256);
    assert_eq!(
        source.verify_copy(Format::Xlsx, &bytes)?.verified_copy(),
        Some(bytes.as_slice())
    );
    book.set_threaded_comment(0, a1("B2"), None)?;
    let changed = book.to_bytes()?;
    let report = source.verify_copy(Format::Xlsx, &changed)?;
    assert!(report
        .changed_parts
        .contains("xl/threadedComments/threadedComment1.xml"));
    assert!(report.verified_copy().is_none());
    let model = support::add_part(&bytes, "xl/model/item.data", b"unsupported");
    let refusal = data_model::open_xlsx(&model).unwrap_err();
    assert!(matches!(
        refusal.feature,
        data_model::Feature::BinaryModel { .. }
    ));
    assert_eq!(
        refusal.sha256(),
        exchange::inspect(&model)?.inspection().sha256
    );
    Ok(())
}

#[test]
fn manual_chart_revisions_follow_lambda_inputs_and_reject_runtime_references() -> Result<()> {
    let mut book = annotated_chart()?;
    book.set_formula(0, a1("C1"), r#"INFO("recalc")"#)?;
    book.recalculate()?;
    book.set_calc_mode(CalcMode::Manual)?;
    assert!(book.is_stale(0, a1("C1")));
    let base = book.to_bytes()?;
    let mut right = book.clone();
    right.set_cell_value(0, a1("A1"), CellValue::Number(9.))?;
    right.calculate_now()?;
    let right = Revision::new("Bo", &base, &right.to_bytes()?)?;
    for (formula, expected) in [
        ("LAMBDA(x,x+1)(B1)", Classification::Conflict),
        ("LAMBDA(x,x+1)(B2)", Classification::Disjoint),
    ] {
        book.set_formula(0, a1("D1"), formula)?;
        book.calculate_now()?;
        let left = Revision::new("Ada", &base, &book.to_bytes()?)?;
        assert_eq!(compare(&base, &left, &right)?.classification(), expected);
    }
    for formula in [
        r#"LAMBDA(x,INDIRECT(x))("A1")"#,
        "LAMBDA(x,x)(OFFSET(A1,0,0))",
        r#"GETPIVOTDATA("Sales",A1)"#,
    ] {
        book.set_formula(0, a1("D1"), formula)?;
        book.calculate_now()?;
        let left = Revision::new("Ada", &base, &book.to_bytes()?)?;
        assert!(matches!(
            compare(&base, &left, &right),
            Err(Error::Unsupported(_))
        ));
    }
    Ok(())
}

#[test]
fn annotations_count_toward_the_trial_copy_budget() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), CellValue::Number(1.))?;
    book.set_legacy_note(
        0,
        a1("A1"),
        Some(LegacyNote {
            body: message(&"x".repeat(4096)),
        }),
    )?;
    let mut manager = ScenarioManager::new(&mut book, &[at("A1")]).unwrap();
    manager.create("New", &[CellValue::Number(2.)]).unwrap();
    let limits = RunLimits {
        max_work_units: 4096,
        ..RunLimits::default()
    };
    assert_eq!(manager.apply("New", &limits), Err(Failure::LimitExceeded));
    assert_eq!(
        book.effective_value(0, a1("A1")),
        Some(&CellValue::Number(1.))
    );
    Ok(())
}

#[test]
fn comparison_reserves_computed_array_targets_without_changing_x09_results() -> Result<()> {
    let mut book = Workbook::new();
    book.set_array_formula(0, a1("A1"), "IFNA(NA(),SEQUENCE(D1,2))")?;
    book.set_cell_value(0, a1("D1"), CellValue::Number(2.))?;
    book.set_formula(0, a1("E1"), r#""INDIRECT(""A1"")""#)?;
    book.recalculate()?;
    let base = book.to_bytes()?;
    let mut left = book.clone();
    left.set_cell_value(0, a1("D1"), CellValue::Number(3.))?;
    left.recalculate()?;
    assert_eq!(
        left.effective_value(0, a1("A1")),
        Some(&CellValue::Error("#VALUE!".into()))
    );
    assert!(left.spill_range(0, a1("A1")).is_none());
    let left = Revision::new("Ada", &base, &left.to_bytes()?)?;
    for (cell, expected) in [
        ("B3", Classification::Conflict),
        ("B4", Classification::Disjoint),
    ] {
        let mut right = book.clone();
        right.set_cell_value(0, a1(cell), CellValue::Number(9.))?;
        let right = Revision::new("Bo", &base, &right.to_bytes()?)?;
        assert_eq!(compare(&base, &left, &right)?.classification(), expected);
    }
    Ok(())
}
