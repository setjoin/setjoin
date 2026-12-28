//! Synthetic GridSet workbooks. All calculations and link checks run offline.

mod support;

use setjoin_spreadsheet::compat_365::{Classification, LTSC_2024, MICROSOFT_365};
use setjoin_spreadsheet::external_link_gate::{
    Entry, Inventory, Policy, RefreshFlags, RefusalReceipt, Source,
};
use setjoin_spreadsheet::gridset_compat_gate::{Fixture, Formula, Input, Pivot, Refusal, Report};
use setjoin_spreadsheet::pivot::Item;
use setjoin_spreadsheet::pivot_aggregator::{
    aggregate,
    Aggregation::{Count, CountNums, Sum},
    PivotSpec, MAX_CELLS,
};
use setjoin_spreadsheet::whatif::{Failure, RunLimits, ScenarioManager};
use setjoin_spreadsheet::workbook_analytics_facade::{
    analyze_workbook, AnalyticsRequest, PivotRequest, SourceRange,
};
use setjoin_spreadsheet::CellValue::{Error, Number};
use setjoin_spreadsheet::{
    CalcMode, CellLocation, Error as EngineError, ExcelDate, Result, Workbook,
};
use support::a1;

fn at(address: &str) -> CellLocation {
    CellLocation {
        sheet_index: 0,
        address: a1(address),
    }
}

fn request(start: &str, end: &str, spec: PivotSpec) -> AnalyticsRequest {
    AnalyticsRequest {
        pivots: vec![PivotRequest {
            source: SourceRange {
                sheet_index: 0,
                start: a1(start),
                end: a1(end),
            },
            spec,
        }],
        ..AnalyticsRequest::default()
    }
}

fn ratios() -> Result<Workbook> {
    let percent = MICROSOFT_365.lookup("_xlfn.PERCENTOF").expect("365 ratio");
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(2.0))?;
    book.set_cell_value(0, a1("A2"), Number(4.0))?;
    book.set_formula(0, a1("D1"), percent.formula)?;
    book.set_formula(0, a1("D2"), "D1*3")?;
    Ok(book)
}

fn ratio_request() -> AnalyticsRequest {
    request(
        "D1",
        "D2",
        PivotSpec {
            values: vec![(0, Sum), (0, CountNums)],
            ..PivotSpec::default()
        },
    )
}

#[test]
fn scenario_preview_rejection_and_restore_preserve_the_live_pivot_inputs() -> Result<()> {
    let mut book = ratios()?;
    book.recalculate()?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(0, a1("A2"), Number(8.0))?;
    let request = ratio_request();
    let original = analyze_workbook(&book, &request)?;
    assert_eq!(original.formulas.evaluation_order, [at("D1"), at("D2")]);
    assert_eq!(original.pivots[0].grand_total, [Number(1.0), Number(2.0)]);
    assert_eq!(book.effective_value(0, a1("D1")), Some(&Number(0.5)));
    assert!(book.is_stale(0, a1("D1")));

    let limits = RunLimits::default();
    let mut scenarios = ScenarioManager::new(&mut book, &[at("A2")]).expect("literal denominator");
    scenarios.create("Small", &[Number(2.0)]).expect("small");
    scenarios.create("Zero", &[Number(0.0)]).expect("zero");
    let preview = scenarios
        .compare(&["Small", "Zero"], &[at("D1"), at("D2")], &limits)
        .expect("preview includes worksheet errors");
    assert_eq!(preview[0].outputs[0].value, Number(1.0));
    assert_eq!(preview[0].outputs[1].value, Number(3.0));
    let percent = MICROSOFT_365.lookup("PERCENTOF").expect("365 ratio");
    assert!(percent.boundary.contains("#DIV/0!"));
    assert_eq!(preview[1].outputs[0].value, Error("#DIV/0!".into()));
    assert_eq!(preview[1].outputs[1].value, Error("#DIV/0!".into()));
    assert_eq!(analyze_workbook(scenarios.workbook(), &request)?, original);

    scenarios.apply("Small", &limits).expect("valid scenario");
    let applied = analyze_workbook(scenarios.workbook(), &request)?;
    assert_eq!(applied.pivots[0].grand_total, [Number(4.0), Number(2.0)]);
    assert!(matches!(
        scenarios.apply("Zero", &limits),
        Err(Failure::InvalidModel(_))
    ));
    assert_eq!(analyze_workbook(scenarios.workbook(), &request)?, applied);
    scenarios.restore();
    assert_eq!(analyze_workbook(&book, &request)?, original);
    assert_eq!(book.effective_value(0, a1("D1")), Some(&Number(0.5)));
    assert!(book.is_stale(0, a1("D1")));
    Ok(())
}

#[test]
fn catalog_degradation_warnings_match_formula_diagnostics_and_grouped_measures() -> Result<()> {
    let exact = LTSC_2024.lookup("XLOOKUP").expect("baseline lookup");
    let regex = MICROSOFT_365.lookup("XLOOKUP").expect("regex lookup");
    let stock = MICROSOFT_365.lookup("STOCKHISTORY").expect("stock sample");
    assert_eq!(exact.class, Classification::LtscBaseline);
    assert_eq!(regex.class, Classification::ChangedBehavior);
    assert!(regex.boundary.contains("#VALUE!"));
    assert_eq!(stock.class, Classification::AddedIn365);
    assert!(stock.requires.service.is_some());
    assert!(stock.boundary.contains("#BLOCKED!"));

    let mut book = Workbook::new();
    for (key, value, output, sample) in [
        ("A1", 2.0, "D1", exact),
        ("A2", 4.0, "D2", regex),
        ("A3", 6.0, "D3", stock),
    ] {
        book.set_cell_value(0, a1(key), Number(value))?;
        book.set_formula(0, a1(output), sample.formula)?;
    }
    let request = request(
        "A1",
        "D3",
        PivotSpec {
            rows: vec![0],
            values: vec![(3, Sum), (3, Count), (3, CountNums)],
            ..PivotSpec::default()
        },
    );
    let report = analyze_workbook(&book, &request)?;
    assert_eq!(report.formulas.errors.len(), 2);
    assert_eq!(report.formulas.errors[&at("D2")], "#VALUE!");
    assert_eq!(report.formulas.errors[&at("D3")], "#BLOCKED!");
    let pivot = &report.pivots[0];
    for (key, sum, numeric) in [
        (2.0, Number(4.0), 1.0),
        (4.0, Error("#VALUE!".into()), 0.0),
        (6.0, Error("#BLOCKED!".into()), 0.0),
    ] {
        assert_eq!(
            pivot.row_totals[&vec![Item::new(Number(key))?]],
            [sum, Number(1.0), Number(numeric)]
        );
    }
    assert_eq!(
        pivot.grand_total,
        [Error("#VALUE!".into()), Number(3.0), Number(1.0)]
    );
    Ok(())
}

#[test]
fn offline_gate_checks_links_before_formula_compatibility_and_pivot_parity() -> Result<()> {
    let request = ratio_request();
    let report = analyze_workbook(&ratios()?, &request)?;
    assert_eq!(report.pivots[0].grand_total, [Number(2.0), Number(2.0)]);
    let inputs = [
        Input {
            cell: at("A1"),
            initial: Number(2.0),
            edit: None,
        },
        Input {
            cell: at("A2"),
            initial: Number(8.0),
            edit: Some(Number(4.0)),
        },
    ];
    let now = ExcelDate::from_ymd(2024, 6, 15)?;
    let check = |expression: &str, links: Inventory<'_>| {
        Fixture {
            sheets: &["Data"],
            inputs: &inputs,
            formulas: &[
                Formula {
                    cell: at("D1"),
                    expression,
                    expected: Number(0.5),
                },
                Formula {
                    cell: at("D2"),
                    expression: "D1*3",
                    expected: Number(1.5),
                },
            ],
            pivot: Some(Pivot {
                request: &request.pivots[0],
                expected: &report.pivots[0],
            }),
            links,
        }
        .check(now)
    };
    let local = Inventory {
        complete: true,
        entries: &[],
    };
    let percent = MICROSOFT_365.lookup("PERCENTOF").expect("365 ratio");
    assert_eq!(
        check(percent.formula, local),
        Err(Refusal::UnsupportedFormula)
    );
    assert_eq!(
        check("A1/A2", local),
        Ok(Report {
            formulas: 2,
            incremental_evaluations: 2,
            pivot_checked: true,
        })
    );

    let source = Source::Workbook("https://files.example/ratios.xlsx");
    let entries = [Entry {
        source,
        refresh: RefreshFlags::default(),
    }];
    let linked = Inventory {
        entries: &entries,
        ..local
    };
    let policy = Policy::RequireConsent { trusted: &[source] };
    assert_eq!(policy.check(linked, &[source]), Ok(()));
    // A manual grant cannot authorize the offline compatibility check.
    for expression in ["A1/A2", percent.formula] {
        assert_eq!(
            check(expression, linked),
            Err(Refusal::Links(RefusalReceipt::BlockedByPolicy { index: 0 }))
        );
    }
    let incomplete = Inventory {
        complete: false,
        ..linked
    };
    assert_eq!(
        check("A1/A2", incomplete),
        Err(Refusal::Links(RefusalReceipt::IncompleteInventory))
    );
    Ok(())
}

#[test]
fn sparse_spill_charges_both_margins_per_measure_and_shares_the_report_cap() -> Result<()> {
    let mut book = Workbook::new();
    book.set_array_formula(0, a1("A1"), "SEQUENCE(500,2)")?;
    let spec = PivotSpec {
        rows: vec![0],
        columns: vec![1],
        values: vec![(0, Sum), (1, CountNums)],
        ..PivotSpec::default()
    };
    let records: Vec<_> = (1..=500)
        .map(|i| vec![Number(f64::from(2 * i - 1)), Number(f64::from(2 * i))])
        .collect();
    let mut exact = request("A1", "B499", spec.clone());
    let report = analyze_workbook(&book, &exact)?;
    let pivot = &report.pivots[0];
    assert_eq!(pivot, &aggregate(&records[..499], &spec)?);
    assert_eq!(pivot.cells.len(), 499);
    assert_eq!(pivot.grand_total, [Number(249_001.0), Number(499.0)]);
    assert_eq!(
        (pivot.row_totals.len() + 1) * (pivot.column_totals.len() + 1) * pivot.grand_total.len(),
        MAX_CELLS
    );

    let oversized = request("A1", "B500", spec.clone());
    assert!(matches!(
        aggregate(&records, &spec),
        Err(EngineError::LimitExceeded(reason)) if reason == "pivot output cells"
    ));
    assert!(matches!(
        analyze_workbook(&book, &oversized),
        Err(EngineError::LimitExceeded(reason)) if reason == "pivot output cells"
    ));

    exact.pivots.extend(request("A1", "B1", spec).pivots);
    assert!(matches!(
        analyze_workbook(&book, &exact),
        Err(EngineError::LimitExceeded(reason)) if reason == "workbook analytics pivot output"
    ));
    assert_eq!(book.effective_value(0, a1("B499")), None);
    Ok(())
}
