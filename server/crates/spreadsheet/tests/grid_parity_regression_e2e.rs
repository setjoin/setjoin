//! Synthetic GridSet observations shared by the scalar gate and live workbook edits.

mod support;

use setjoin_spreadsheet::external_link_gate::{Inventory, RefusalReceipt};
use setjoin_spreadsheet::formula_security_guard::{
    quote_csv_field, scan_formula, scan_workbook, scan_xlsx, Risk, Source,
};
use setjoin_spreadsheet::gridset_compat_gate::{Fixture, Formula, Input, Refusal, Report};
use setjoin_spreadsheet::CellValue::{Error, Number, Text};
use setjoin_spreadsheet::{
    CalcMode, CellLocation, CellValue, Error as EngineError, ExcelDate, IterationFailure,
    IterationSettings, RecalcMode, Result, SpillBlockerKind, Workbook, MAX_ITERATIONS,
};
use support::a1;

fn at(sheet_index: usize, address: &str) -> CellLocation {
    CellLocation {
        sheet_index,
        address: a1(address),
    }
}

fn amount(address: &str, initial: f64, edit: Option<f64>) -> Input {
    Input {
        cell: at(0, address),
        initial: Number(initial),
        edit: edit.map(Number),
    }
}

fn formula(cell: CellLocation, expression: &str, expected: CellValue) -> Formula<'_> {
    Formula {
        cell,
        expression,
        expected,
    }
}

fn fixture<'a>(inputs: &'a [Input], formulas: &'a [Formula<'a>]) -> Fixture<'a> {
    Fixture {
        sheets: &["Data", "Report"],
        inputs,
        formulas,
        pivot: None,
        links: Inventory {
            complete: true,
            entries: &[],
        },
    }
}

#[test]
fn scalar_gate_and_manual_reopen_agree_on_the_edited_dependency_chain() -> Result<()> {
    let now = ExcelDate::from_ymd(2024, 6, 15)?;
    let inputs = [
        amount("A1", -100.0, Some(-125.0)),
        amount("A2", 25.0, None),
        amount("A3", -10.0, None),
    ];
    // The selected sum changes from -110 to -135. The tie rounds away from zero.
    let mut formulas = [
        formula(at(0, "B1"), r#"SUMIFS(A1:A3,A1:A3,"<0")"#, Number(-135.0)),
        formula(at(0, "B2"), "ROUND(B1,-1)", Number(-140.0)),
        formula(
            at(1, "A1"),
            "IF(Data!B2<-120,1/0,Data!B2)",
            Error("#DIV/0!".into()),
        ),
        formula(at(1, "A2"), "IFNA(A1,0)", Error("#DIV/0!".into())),
        formula(
            at(1, "A3"),
            r#"IFERROR(A2,"review")"#,
            Text("review".into()),
        ),
        formula(at(1, "B1"), "IFNA(NA(),ROUND(2.675,2))", Number(2.68)),
    ];
    assert_eq!(
        fixture(&inputs, &formulas).check(now),
        Ok(Report {
            formulas: 6,
            incremental_evaluations: 5,
            pivot_checked: false,
        })
    );

    let mut book = Workbook::with_sheet_name("Data")?;
    book.add_sheet("Report")?;
    for input in &inputs {
        book.set_cell_value(0, input.cell.address, input.initial.clone())?;
    }
    for f in &formulas {
        book.set_formula(f.cell.sheet_index, f.cell.address, f.expression)?;
    }
    assert_eq!(book.calc_mode(), CalcMode::Automatic);
    assert!(!book.calculates_on_edit());
    assert_eq!(book.effective_value(1, a1("A3")), None);
    book.set_calc_mode(CalcMode::Automatic)?;
    assert!(book.calculates_on_edit());
    assert_eq!(book.effective_value(1, a1("A3")), Some(&Number(-110.0)));

    book.set_calc_mode(CalcMode::Manual)?;
    for input in &inputs {
        if let Some(edit) = &input.edit {
            book.set_cell_value(0, input.cell.address, edit.clone())?;
        }
    }
    assert_eq!(
        book.dirty_cells()?,
        [
            at(0, "B1"),
            at(0, "B2"),
            at(1, "A1"),
            at(1, "A2"),
            at(1, "A3")
        ]
        .into()
    );
    assert_eq!(book.effective_value(1, a1("A3")), Some(&Number(-110.0)));
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(reopened.calc_mode(), CalcMode::Manual);
    assert!(reopened.is_stale(1, a1("A3")));
    assert_eq!(reopened.effective_value(1, a1("A3")), Some(&Number(-110.0)));

    assert_eq!(book.calculate_now()?.recalculated, 5);
    reopened.set_calc_mode(CalcMode::AutomaticExceptTables)?;
    assert_eq!(reopened.calc_mode(), CalcMode::AutomaticExceptTables);
    for calculated in [&book, &reopened] {
        assert!(calculated.dirty_cells()?.is_empty());
        for f in &formulas {
            assert_eq!(
                calculated.effective_value(f.cell.sheet_index, f.cell.address),
                Some(&f.expected),
                "{:?}",
                f.cell
            );
        }
    }
    reopened.set_cell_value(0, a1("A1"), Number(-100.0))?;
    assert_eq!(reopened.effective_value(1, a1("A3")), Some(&Number(-110.0)));

    // Display text cannot satisfy a typed worksheet error observation.
    formulas[3].expected = Text("#DIV/0!".into());
    assert_eq!(
        fixture(&inputs, &formulas).check(now),
        Err(Refusal::FormulaMismatch {
            mode: RecalcMode::Incremental,
            index: 3,
        })
    );
    Ok(())
}

#[test]
fn gate_rejects_cycles_even_when_explicit_iteration_can_converge() -> Result<()> {
    let formulas = [formula(at(0, "A1"), "(A1+8)/2", Number(7.5))];
    assert_eq!(
        fixture(&[], &formulas).check(ExcelDate::from_ymd(2024, 6, 15)?),
        Err(Refusal::Cycle)
    );

    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_formula(0, a1("A1"), formulas[0].expression)?;
    let first = IterationSettings {
        iterate: true,
        max_iterations: 1,
        max_change: 0.0,
    };
    book.set_iteration_settings(first)?;
    let report = book.calculate_now()?;
    assert_eq!(report.cycle_cells, [at(0, "A1")]);
    assert_eq!(report.iterations.len(), 1);
    assert_eq!(report.iterations[0].iterations_run, 1);
    assert_eq!(
        report.iterations[0].failure,
        Some(IterationFailure::IterationLimit)
    );
    assert_eq!(book.effective_value(0, a1("A1")), Some(&Number(4.0)));

    for (max_iterations, max_change) in [(0, 0.0), (MAX_ITERATIONS + 1, 0.0), (1, f64::NAN)] {
        assert!(matches!(
            book.set_iteration_settings(IterationSettings {
                max_iterations,
                max_change,
                ..first
            }),
            Err(EngineError::Invalid(_))
        ));
        assert_eq!(book.iteration_settings(), first);
        assert!(book.dirty_cells()?.is_empty());
    }
    book.set_iteration_settings(IterationSettings {
        max_iterations: MAX_ITERATIONS,
        max_change: 0.5,
        ..first
    })?;
    let report = book.calculate_now()?;
    assert_eq!(report.iterations.len(), 1);
    let diag = &report.iterations[0];
    assert!(diag.converged);
    assert_eq!(diag.iterations_run, 4);
    assert_eq!(diag.max_delta_observed, 0.5);
    assert_eq!(book.effective_value(0, a1("A1")), Some(&Number(7.5)));
    Ok(())
}

#[test]
fn spill_recovery_refreshes_both_range_and_direct_followers() -> Result<()> {
    let now = ExcelDate::from_ymd(2024, 6, 15)?;
    let formulas = [formula(at(0, "B1"), "SEQUENCE(A1,A1)", Number(1.0))];
    let scalar = [amount("A1", 1.0, None)];
    assert_eq!(
        fixture(&scalar, &formulas).check(now),
        Ok(Report {
            formulas: 1,
            incremental_evaluations: 0,
            pivot_checked: false,
        })
    );
    // The anchor stays 1, but the edited grid needs three additional observations.
    let growing = [amount("A1", 1.0, Some(2.0))];
    assert_eq!(
        fixture(&growing, &formulas).check(now),
        Err(Refusal::UnsupportedFormula)
    );

    let mut book = Workbook::with_sheet_name("Data")?;
    book.add_sheet("Report")?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(0, a1("A1"), Number(2.0))?;
    book.set_cell_value(0, a1("C2"), Number(99.0))?;
    book.set_array_formula(0, a1("B1"), formulas[0].expression)?;
    book.set_formula(0, a1("D1"), "C2+1")?;
    book.set_formula(1, a1("A1"), "SUM(Data!B1#)")?;
    book.calculate_now()?;
    let diag = book
        .spill_diagnostic(0, a1("B1"))
        .expect("blocked sequence");
    assert_eq!(diag.anchor, at(0, "B1"));
    assert_eq!(diag.kind, SpillBlockerKind::Occupied);
    assert_eq!((diag.target_rows, diag.target_cols), (2, 2));
    assert_eq!(diag.blockers, [a1("C2")]);
    assert!(book.spill_range(0, a1("B1")).is_none());
    assert_eq!(book.effective_value(0, a1("C1")), None);
    assert_eq!(book.effective_value(0, a1("C2")), Some(&Number(99.0)));
    assert_eq!(book.effective_value(0, a1("D1")), Some(&Number(100.0)));
    let blocked = Error("#SPILL!".into());
    assert_eq!(book.effective_value(0, a1("B1")), Some(&blocked));
    assert_eq!(book.effective_value(1, a1("A1")), Some(&blocked));

    book.clear_cell(0, a1("C2"))?;
    assert!(book.is_stale(0, a1("B1")));
    assert!(book.is_stale(1, a1("A1")));
    assert_eq!(book.effective_value(1, a1("A1")), Some(&blocked));
    book.set_calc_mode(CalcMode::Automatic)?;
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    reopened.recalculate()?;
    for recovered in [&book, &reopened] {
        assert!(recovered.is_array_formula(0, a1("B1")));
        assert!(recovered.spill_diagnostic(0, a1("B1")).is_none());
        let range = recovered.spill_range(0, a1("B1")).expect("live sequence");
        assert_eq!(range.to_a1_ref(), "B1:C2");
        assert_eq!(range.ghost_cells(), [a1("C1"), a1("B2"), a1("C2")]);
        for (addr, value) in [("C1", 2.0), ("B2", 3.0), ("C2", 4.0)] {
            assert_eq!(recovered.spill_anchor_of(0, a1(addr)), Some(a1("B1")));
            assert_eq!(recovered.spilled_value(0, a1(addr)), Some(&Number(value)));
            assert!(recovered.cell(0, a1(addr)).is_none());
        }
        assert_eq!(recovered.effective_value(0, a1("D1")), Some(&Number(5.0)));
        assert_eq!(recovered.effective_value(1, a1("A1")), Some(&Number(10.0)));
    }

    book.set_array_formula(0, a1("B1"), "SEQUENCE(1,2)")?;
    assert_eq!(book.spilled_value(0, a1("C2")), None);
    assert_eq!(book.effective_value(0, a1("D1")), Some(&Number(1.0)));
    assert_eq!(book.effective_value(1, a1("A1")), Some(&Number(3.0)));
    book.set_cell_value(0, a1("C1"), Number(77.0))?;
    assert_eq!(book.effective_value(0, a1("C1")), Some(&Number(77.0)));
    assert_eq!(book.spill_anchor_of(0, a1("C1")), None);
    assert_eq!(book.effective_value(1, a1("A1")), Some(&blocked));
    Ok(())
}

#[test]
fn security_scan_and_gate_inspect_calls_in_unselected_branches() -> Result<()> {
    let now = ExcelDate::from_ymd(2024, 6, 15)?;
    for (expression, risk) in [
        (r#"IF(FALSE,_xlfn.WeBsErViCe("x"),7)"#, Risk::WebService),
        (r#"IF(FALSE,INDIRECT("A1"),7)"#, Risk::ExternalReference),
        ("IF(FALSE,RTD(1),7)", Risk::Rtd),
        ("IF(FALSE,CALL(1),7)", Risk::NativeCall),
    ] {
        assert_eq!(scan_formula(expression), Err(risk), "{expression}");
        let formulas = [formula(at(0, "B1"), expression, Number(7.0))];
        assert_eq!(
            fixture(&[], &formulas).check(now),
            Err(Refusal::UnsupportedFormula),
            "{expression}"
        );
    }
    // A clean security scan still leaves LTSC availability to the gate.
    let newer = r#"IF(FALSE,_xlfn.REGEXTEST("x","x"),7)"#;
    assert_eq!(scan_formula(newer), Ok(()));
    let formulas = [formula(at(0, "B1"), newer, Number(7.0))];
    assert_eq!(
        fixture(&[], &formulas).check(now),
        Err(Refusal::UnsupportedFormula)
    );

    let quoted = [formula(
        at(0, "B1"),
        r#"IF(FALSE,"WEBSERVICE()",7)"#,
        Number(7.0),
    )];
    let mut case = fixture(&[], &quoted);
    assert_eq!(
        case.check(now),
        Ok(Report {
            formulas: 1,
            incremental_evaluations: 0,
            pivot_checked: false,
        })
    );
    case.links.complete = false;
    assert_eq!(
        case.check(now),
        Err(Refusal::Links(RefusalReceipt::IncompleteInventory))
    );
    Ok(())
}

#[test]
fn recalculated_display_text_is_checked_again_at_export() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Automatic)?;
    book.set_cell_value(0, a1("A1"), Number(0.0))?;
    book.set_formula(0, a1("B1"), r#"IF(A1,"=SUM(1,2)","pending")"#)?;
    assert_eq!(
        book.effective_value(0, a1("B1")),
        Some(&Text("pending".into()))
    );
    assert!(scan_workbook(&book).is_clean());

    book.set_cell_value(0, a1("A1"), Number(1.0))?;
    for scan in [scan_workbook(&book), scan_xlsx(&book.to_bytes()?)] {
        assert_eq!(scan.findings().len(), 1);
        assert_eq!(
            scan.findings().get(&Risk::CsvInjection),
            Some(&Source::Cell(at(0, "B1")))
        );
    }
    let Some(Text(field)) = book.effective_value(0, a1("B1")) else {
        panic!("expected calculated display text");
    };
    assert_eq!(quote_csv_field(field), Ok("\"'=SUM(1,2)\"".into()));
    Ok(())
}
