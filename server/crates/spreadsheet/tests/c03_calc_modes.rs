//! Synthetic C03 workbook behavior. No wall clock or ambient random inputs.
mod support;

use setjoin_spreadsheet::{
    CalcMode, CellAddr, CellLocation, CellValue, Error, ExcelDate, IterationFailure,
    IterationSettings, Result, VolatileContext, Workbook, MAX_ITERATIONS, MAX_ITERATION_CELLS,
};
use support::{a1, replace_part_text, xlsx_entries};

fn location(sheet_index: usize, addr: &str) -> CellLocation {
    CellLocation {
        sheet_index,
        address: a1(addr),
    }
}

fn number(book: &Workbook, sheet: usize, addr: &str) -> f64 {
    match book.effective_value(sheet, a1(addr)) {
        Some(CellValue::Number(value)) => *value,
        value => panic!("expected number at {sheet}!{addr}, got {value:?}"),
    }
}

fn settings(max_iterations: u32, max_change: f64) -> IterationSettings {
    IterationSettings {
        iterate: true,
        max_iterations,
        max_change,
    }
}

fn fixed(seed: u64) -> Result<VolatileContext> {
    Ok(VolatileContext::fixed(
        ExcelDate::from_ymd_hms(2024, 6, 15, 12, 0, 0)?,
        seed,
    ))
}

#[test]
fn manual_retains_values_and_tracks_exact_cross_sheet_closure() -> Result<()> {
    let mut book = Workbook::new();
    book.add_sheet("Output")?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(0, a1("A1"), CellValue::Number(4.0))?;
    book.set_defined_name("Inputs", "Sheet1!$A$1:$A$3")?;
    book.set_formula(1, a1("A1"), "SUM(Inputs)")?;
    book.set_formula(0, a1("B1"), "Output!A1*2")?;
    book.set_formula(1, a1("B1"), "Sheet1!B1+1")?;
    book.set_formula(1, a1("C1"), "42")?;
    assert!(book.is_stale(1, a1("C1")));
    assert_eq!(book.calculate_now()?.dirty, 4);
    assert!(book.dirty_cells()?.is_empty());
    book.set_cell_value(0, a1("A2"), CellValue::Number(3.0))?;
    assert_eq!(
        book.dirty_cells()?,
        [location(0, "B1"), location(1, "A1"), location(1, "B1")].into()
    );
    assert_eq!(number(&book, 1, "B1"), 9.0);
    assert!(!book.is_stale(0, a1("A2")));
    book.set_formula(0, a1("B1"), "Output!A1*3")?;
    assert_eq!(number(&book, 0, "B1"), 8.0);
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(reopened.calc_mode(), CalcMode::Manual);
    assert!(reopened.is_stale(1, a1("B1")));
    assert_eq!(number(&reopened, 1, "B1"), 9.0);
    assert_eq!(reopened.recalculate()?.dirty, 4);
    assert_eq!(book.calculate_now()?.dirty, 3);
    assert_eq!(number(&book, 1, "B1"), 22.0);
    assert_eq!(number(&reopened, 1, "B1"), 22.0);
    book.clear_cell(0, a1("A1"))?;
    assert!(book.is_stale(1, a1("B1")));
    book.set_calc_mode(CalcMode::Automatic)?;
    assert!(book.dirty_cells()?.is_empty());
    assert_eq!(number(&book, 1, "B1"), 10.0);
    book.set_formula(0, a1("B1"), "Output!A1*5")?;
    assert_eq!(number(&book, 1, "B1"), 16.0);
    book.set_cell_value(0, a1("A1"), CellValue::Number(2.0))?;
    assert_eq!(number(&book, 1, "B1"), 26.0);
    book.clear_cell(0, a1("A2"))?;
    assert_eq!(number(&book, 1, "B1"), 11.0);
    Ok(())
}

#[test]
fn stale_ghosts_and_direct_range_consumers_recover() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(0, a1("C1"), CellValue::Number(2.0))?;
    book.set_formula(0, a1("A1"), "{1,C1}")?;
    book.set_formula(0, a1("D1"), "B1+1")?;
    book.set_formula(0, a1("E1"), "SUM(B1:B3)")?;
    book.set_formula(0, a1("F1"), "E1+1")?;
    book.recalculate()?;
    book.set_cell_value(0, a1("C1"), CellValue::Number(7.0))?;
    for addr in ["A1", "B1", "D1", "E1", "F1"] {
        assert!(book.is_stale(0, a1(addr)), "{addr}");
    }
    assert_eq!(number(&book, 0, "B1"), 2.0);
    book.calculate_now()?;
    assert_eq!(number(&book, 0, "F1"), 8.0);
    book.clear_cell(0, a1("A1"))?;
    assert!(book.is_stale(0, a1("F1")));
    book.set_calc_mode(CalcMode::AutomaticExceptTables)?;
    assert_eq!(number(&book, 0, "D1"), 1.0);
    assert!(book.dirty_cells()?.is_empty());
    Ok(())
}

#[test]
fn manual_spill_release_marks_blocked_anchor_and_cross_sheet_dependents_stale() -> Result<()> {
    let mut book = Workbook::new();
    book.add_sheet("Out")?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_formula(0, a1("B1"), "{1;2}")?;
    book.set_formula(0, a1("A2"), "{10,20}")?;
    book.set_formula(1, a1("A1"), "Sheet1!A2+1")?;
    book.set_formula(1, a1("A2"), "A1*2")?;
    book.calculate_now()?;
    assert_eq!(number(&book, 0, "B2"), 2.0);
    assert_eq!(
        book.effective_value(0, a1("A2")),
        Some(&CellValue::Error("#SPILL!".into()))
    );
    assert!(book.dirty_cells()?.is_empty());

    for clear in [true, false] {
        let mut edited = book.clone();
        if clear {
            edited.clear_cell(0, a1("B1"))?;
        } else {
            edited.set_formula(0, a1("B1"), "1")?;
        }
        assert!(edited.is_stale(0, a1("A2")));
        assert!(edited.is_stale(1, a1("A1")));
        assert!(edited.is_stale(1, a1("A2")));
        assert_eq!(number(&edited, 0, "B2"), 2.0);

        edited.calculate_now()?;
        assert_eq!(number(&edited, 0, "A2"), 10.0);
        assert_eq!(number(&edited, 0, "B2"), 20.0);
        assert_eq!(number(&edited, 1, "A1"), 11.0);
        assert_eq!(number(&edited, 1, "A2"), 22.0);
        assert!(edited.dirty_cells()?.is_empty());
    }
    Ok(())
}

#[test]
fn cross_sheet_gauss_seidel_stops_at_exact_epsilon_and_ignores_saved_caches() -> Result<()> {
    let mut book = Workbook::new();
    book.add_sheet("Other")?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_formula(0, a1("B1"), "4*2")?;
    book.set_formula(0, a1("A1"), "(Other!A1+B1)/2")?;
    book.set_formula(1, a1("A1"), "(Sheet1!A1+Sheet1!B1)/2")?;
    book.set_formula(0, a1("C1"), "A1+Other!A1")?;
    let blocked = book.recalculate()?;
    assert_eq!(
        blocked.cycle_cells,
        [location(0, "A1"), location(0, "C1"), location(1, "A1")]
    );
    assert!(blocked.iterations.is_empty());
    assert_eq!(
        book.effective_value(0, a1("C1")),
        Some(&CellValue::Error("#VALUE!".into()))
    );
    // In each sweep, Other!A1 uses the new Sheet1!A1 value.
    // (0, 0) -> (4, 6) -> (7, 7.5) -> (7.75, 7.875).
    book.set_iteration_settings(settings(3, 0.75))?;
    let report = book.calculate_now()?;
    assert_eq!(report.cycle_cells, [location(0, "A1"), location(1, "A1")]);
    assert_eq!(report.iterations.len(), 1);
    let diag = &report.iterations[0];
    assert_eq!(diag.cells, report.cycle_cells);
    assert!(diag.converged);
    assert_eq!(diag.failure, None);
    assert_eq!(diag.iterations_run, 3);
    assert_eq!(diag.max_delta_observed, 0.75);
    assert_eq!(number(&book, 0, "C1"), 15.625);
    // Sheet1 reads Other!A1 before the first sweep overwrites it.
    let poisoned = replace_part_text(&book.to_bytes()?, "xl/worksheets/sheet2.xml", |xml| {
        xml.replace("<v>7.875</v>", "<v>999</v>")
    });
    let mut copy = Workbook::from_bytes(&poisoned)?;
    assert_eq!(number(&copy, 1, "A1"), 999.0);
    assert!(copy.is_stale(1, a1("A1")));
    assert_eq!(copy.iteration_settings(), settings(3, 0.75));
    assert_eq!(copy.calculate_now()?, report);
    assert_eq!(number(&copy, 0, "A1"), 7.75);
    assert_eq!(number(&copy, 1, "A1"), 7.875);
    copy.set_formula(0, a1("C1"), "A1+Other!A1+1")?;
    assert_eq!(copy.calculate_now()?.dirty, 1);
    assert_eq!(number(&copy, 0, "C1"), 16.625);
    copy.set_formula(0, a1("B1"), "16")?;
    let incremental = copy.calculate_now()?;
    assert_eq!(incremental, copy.recalculate()?);
    assert_eq!(number(&copy, 0, "C1"), 32.25);
    assert_eq!(incremental.iterations[0].iterations_run, 3);
    assert!(!incremental.iterations[0].converged);
    assert_eq!(
        incremental.iterations[0].failure,
        Some(IterationFailure::IterationLimit)
    );
    assert_eq!(incremental.iterations[0].max_delta_observed, 1.5);
    Ok(())
}

#[test]
fn separate_components_do_not_iterate_downstream_singletons() -> Result<()> {
    let mut book = Workbook::new();
    book.set_iteration_settings(settings(3, 0.0))?;
    book.set_formula(0, a1("A1"), "A1*0+B1")?;
    book.set_formula(0, a1("B1"), "C1*2")?;
    book.set_formula(0, a1("C1"), "C1+1")?;
    book.set_formula(0, a1("D1"), "A1+1")?;
    book.set_formula(0, a1("E1"), "E1/0")?;
    let report = book.recalculate()?;
    assert_eq!(report.iterations.len(), 3);
    let find = |addr: &str| {
        report
            .iterations
            .iter()
            .find(|d| d.cells == [location(0, addr)])
            .expect("SCC")
    };
    assert_eq!(find("C1").iterations_run, 3);
    assert_eq!(find("C1").failure, Some(IterationFailure::IterationLimit));
    assert_eq!(find("A1").iterations_run, 2);
    assert!(find("A1").converged);
    assert_eq!(number(&book, 0, "D1"), 7.0);
    assert_eq!(find("E1").failure, Some(IterationFailure::NonNumericResult));
    assert!(!find("E1").converged);
    assert_eq!(
        book.effective_value(0, a1("E1")),
        Some(&CellValue::Error("#DIV/0!".into()))
    );
    book.set_iteration_settings(IterationSettings::default())?;
    assert_eq!(book.calculate_now()?.cycle_cells.len(), 5);
    Ok(())
}

#[test]
fn invalid_settings_and_oversize_scc_fail_without_publishing() -> Result<()> {
    let mut book = Workbook::new();
    for bad in [
        settings(0, 0.0),
        settings(MAX_ITERATIONS + 1, 0.0),
        settings(1, -1.0),
        settings(1, f64::NAN),
        settings(1, f64::INFINITY),
        settings(1, f64::NEG_INFINITY),
    ] {
        assert!(matches!(
            book.set_iteration_settings(bad),
            Err(Error::Invalid(_))
        ));
        assert_eq!(book.iteration_settings(), IterationSettings::default());
    }
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_formula(0, a1("B1"), "7")?;
    book.set_formula(0, a1("C1"), r#"INFO("recalc")"#)?;
    book.calculate_now()?;
    book.set_formula(0, a1("B1"), "8")?;
    book.set_iteration_settings(settings(MAX_ITERATIONS, 0.0))?;
    for i in 1..=MAX_ITERATION_CELLS + 1 {
        let next = i % (MAX_ITERATION_CELLS + 1) + 1;
        book.set_formula(0, CellAddr::new(i as u32, 1)?, &format!("A{next}"))?;
    }
    assert!(matches!(
        book.set_calc_mode(CalcMode::Automatic),
        Err(Error::LimitExceeded(_))
    ));
    assert_eq!(book.calc_mode(), CalcMode::Manual);
    assert_eq!(number(&book, 0, "B1"), 7.0);
    assert_eq!(
        book.effective_value(0, a1("C1")),
        Some(&CellValue::Text("Manual".into()))
    );
    assert!(book.is_stale(0, a1("B1")));
    book.set_iteration_settings(IterationSettings::default())?;
    book.set_calc_mode(CalcMode::Automatic)?;
    assert_eq!(number(&book, 0, "B1"), 8.0);
    assert_eq!(
        book.effective_value(0, a1("C1")),
        Some(&CellValue::Text("Automatic".into()))
    );
    assert!(book.set_iteration_settings(settings(10, 0.0)).is_err());
    assert_eq!(book.iteration_settings(), IterationSettings::default());
    assert!(book.dirty_cells()?.is_empty());
    Ok(())
}

#[test]
fn volatile_refresh_is_replayable_and_propagates_through_names() -> Result<()> {
    let mut book = Workbook::new();
    book.add_sheet("Remote")?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_volatile_context(fixed(42)?)?;
    book.set_defined_name("Draw", "rAnD()")?;
    book.set_formula(0, a1("A1"), "Draw")?;
    book.set_formula(0, a1("B1"), "RAND()")?;
    book.set_formula(0, a1("C1"), "RANDBETWEEN(-3,4)")?;
    book.set_formula(0, a1("D1"), "11")?;
    book.set_formula(1, a1("A1"), "Sheet1!A1*2")?;
    book.set_formula(1, a1("B1"), "RAND()-RAND()")?;
    book.set_formula(1, a1("C1"), "RAND()")?;
    assert_eq!(book.recalculate()?.dirty, 7);
    let first = number(&book, 0, "A1");
    assert_ne!(first, number(&book, 0, "B1"));
    assert_ne!(number(&book, 1, "B1"), 0.0);
    assert_ne!(number(&book, 0, "C1"), number(&book, 1, "C1"));
    book.set_cell_value(0, a1("D3"), CellValue::Number(1.0))?;
    assert_eq!(first, number(&book, 0, "A1"));
    assert_eq!(first * 2.0, number(&book, 1, "A1"));
    assert!(!book.is_stale(0, a1("D1")));
    let mut replay = Workbook::from_bytes(&book.to_bytes()?)?;
    replay.set_volatile_context(fixed(42)?)?;
    replay.recalculate()?;
    assert_eq!(first, number(&replay, 0, "A1"));
    let mut previous = first;
    let mut endpoints = [false; 2];
    for _ in 0..128 {
        assert_eq!(book.calculate_now()?.dirty, 6);
        replay.recalculate()?;
        let draw = number(&book, 0, "A1");
        assert_ne!(draw, previous);
        assert!((0.0..1.0).contains(&draw));
        assert_eq!(draw, number(&replay, 0, "A1"));
        assert_eq!(2.0 * draw, number(&book, 1, "A1"));
        let integer = number(&book, 0, "C1");
        assert_eq!(integer, number(&replay, 0, "C1"));
        assert_eq!(integer.fract(), 0.0);
        assert!((-3.0..=4.0).contains(&integer));
        endpoints[0] |= integer == -3.0;
        endpoints[1] |= integer == 4.0;
        previous = draw;
    }
    assert_eq!(endpoints, [true, true]);
    book.set_calc_mode(CalcMode::AutomaticExceptTables)?;
    let old = number(&book, 0, "A1");
    book.set_cell_value(0, a1("D3"), CellValue::Number(7.0))?;
    assert_ne!(old, number(&book, 0, "A1"));
    book.set_volatile_context(fixed(42)?)?;
    assert_eq!(first, number(&book, 0, "A1"));
    book.set_volatile_context(fixed(43)?)?;
    assert_ne!(first, number(&book, 0, "A1"));
    Ok(())
}

#[test]
fn bounds_arity_and_non_numeric_inputs_have_native_errors() -> Result<()> {
    let mut book = Workbook::new();
    book.set_volatile_context(fixed(1)?)?;
    for (addr, formula) in [
        ("A1", "RANDBETWEEN(5,5)"),
        ("A2", "RANDBETWEEN(-1.9,-0.1)"),
        ("B1", "RANDBETWEEN(3,2)"),
        ("B2", "RANDBETWEEN(1.2,1.9)"),
        ("B3", "RANDBETWEEN(-1E20,1E20)"),
        ("C1", "RAND(1)"),
        ("C2", "TODAY(0)"),
        ("C3", "NOW(1)"),
        ("C4", "RANDBETWEEN(7)"),
        ("C5", "RANDBETWEEN(\"x\",3)"),
        ("D1", "RANDBETWEEN(1,1/0)"),
    ] {
        book.set_formula(0, a1(addr), formula)?;
    }
    book.recalculate()?;
    assert_eq!(number(&book, 0, "A1"), 5.0);
    assert_eq!(number(&book, 0, "A2"), -1.0);
    for (addr, error) in [
        ("B1", "#NUM!"),
        ("B2", "#NUM!"),
        ("B3", "#NUM!"),
        ("C1", "#VALUE!"),
        ("C2", "#VALUE!"),
        ("C3", "#VALUE!"),
        ("C4", "#VALUE!"),
        ("C5", "#VALUE!"),
        ("D1", "#DIV/0!"),
    ] {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(&CellValue::Error(error.into())),
            "{addr}"
        );
    }
    Ok(())
}

#[test]
fn noon_and_midnight_use_the_workbook_calendar_even_after_reopen() -> Result<()> {
    let date = ExcelDate::from_ymd(2024, 6, 15)?;
    for (mut book, base) in [
        (Workbook::new(), 45458.0),
        (Workbook::with_date1904(), 43996.0),
    ] {
        book.set_calc_mode(CalcMode::Manual)?;
        book.set_volatile_context(fixed(7)?)?;
        book.set_cell_value(0, a1("A1"), CellValue::Date(date))?;
        book.set_formula(0, a1("B1"), "TODAY()")?;
        book.set_formula(0, a1("C1"), "NOW()")?;
        book.set_formula(0, a1("D1"), "NOW()-A1")?;
        book.recalculate()?;
        let mut copy = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(copy.date1904(), book.date1904());
        copy.set_volatile_context(fixed(7)?)?;
        copy.calculate_now()?;
        assert_eq!(number(&copy, 0, "B1"), base);
        assert_eq!(number(&copy, 0, "C1"), base + 0.5);
        assert_eq!(number(&copy, 0, "D1"), 0.5);
        let Some(CellValue::Date(value)) = copy.effective_value(0, a1("A1")) else {
            panic!("missing date")
        };
        assert_eq!(value.to_ymd(), Some((2024, 6, 15)));
        assert_eq!(value.serial(), base);
        copy.set_volatile_context(VolatileContext::fixed(date, 7))?;
        assert_eq!(number(&copy, 0, "C1"), base + 0.5);
        assert!(copy.is_stale(0, a1("C1")));
        copy.calculate_now()?;
        assert_eq!(number(&copy, 0, "C1"), base);
    }
    assert_eq!(
        ExcelDate::from_workbook_serial(0.0, true)?.to_ymd(),
        Some((1904, 1, 1))
    );
    assert_eq!(
        ExcelDate::from_workbook_serial(-1402.0, true)?.to_ymd(),
        Some((1900, 2, 28))
    );
    assert_eq!(
        ExcelDate::from_workbook_serial(-1401.0, true)?.to_ymd(),
        Some((1900, 3, 1))
    );
    Ok(())
}

fn patch_calc(attrs: &str) -> Result<Vec<u8>> {
    Ok(replace_part_text(
        &Workbook::new().to_bytes()?,
        "xl/workbook.xml",
        |xml| {
            xml.replace(
                "<calcPr fullCalcOnLoad=\"1\"/>",
                &format!("<calcPr {attrs}/>"),
            )
        },
    ))
}

#[test]
fn preserve_unknown_and_qualified_attributes_and_explicit_false() -> Result<()> {
    let bytes = patch_calc("calcId=\"42\" odd=\"a&amp;b\" xmlns:x=\"urn:calc\" x:calcMode=\"outside\" x:extra=\"v\" fullCalcOnLoad=\"0\" calcMode=\"manual\" iterate=\"true\" iterateCount=\"17\" iterateDelta=\"0.125\"")?;
    let mut book = Workbook::from_bytes(&bytes)?;
    assert_eq!(book.iteration_settings(), settings(17, 0.125));
    for (mode, value) in [
        (CalcMode::Manual, "manual"),
        (CalcMode::Automatic, "auto"),
        (CalcMode::AutomaticExceptTables, "autoNoTable"),
    ] {
        book.set_calc_mode(mode)?;
        let bytes = book.to_bytes()?;
        let parts = xlsx_entries(&bytes);
        let xml = std::str::from_utf8(&parts["xl/workbook.xml"]).expect("XML");
        let doc = roxmltree::Document::parse(xml).expect("workbook");
        let calc = doc
            .descendants()
            .find(|n| n.tag_name().name() == "calcPr")
            .expect("calcPr");
        for (key, expected) in [
            ("calcMode", value),
            ("fullCalcOnLoad", "0"),
            ("calcId", "42"),
            ("odd", "a&b"),
            ("iterate", "1"),
            ("iterateCount", "17"),
            ("iterateDelta", "0.125"),
        ] {
            let attribute = calc
                .attributes()
                .find(|a| a.namespace().is_none() && a.name() == key);
            assert_eq!(attribute.map(|a| a.value()), Some(expected), "{key}");
        }
        assert_eq!(calc.attribute(("urn:calc", "calcMode")), Some("outside"));
        assert_eq!(calc.attribute(("urn:calc", "extra")), Some("v"));
        book = Workbook::from_bytes(&bytes)?;
        assert_eq!(book.calc_mode(), mode);
        assert_eq!(book.iteration_settings(), settings(17, 0.125));
    }
    book.set_formula(0, a1("A1"), "1+1")?;
    assert_eq!(number(&book, 0, "A1"), 2.0);
    Ok(())
}

#[test]
fn malformed_or_excessive_calculation_metadata_fails_closed() -> Result<()> {
    for attrs in [
        "calcMode='table'",
        "iterate='maybe'",
        "iterateCount='1.5'",
        "iterateCount='0'",
        "iterateCount='10001'",
        "iterateDelta='NaN'",
        "iterateDelta='inf'",
        "iterateDelta='-1'",
        "iterateDelta='bad'",
        "fullCalcOnLoad='sometimes'",
    ] {
        assert!(
            matches!(
                Workbook::from_bytes(&patch_calc(attrs)?),
                Err(Error::Invalid(_))
            ),
            "{attrs}"
        );
    }
    let bytes = patch_calc(&format!("extra='{}'", "a".repeat(65_536)))?;
    assert!(matches!(
        Workbook::from_bytes(&bytes),
        Err(Error::LimitExceeded(_))
    ));
    let bytes = patch_calc(&format!("extra='{}'", "\"".repeat(15_000)))?;
    let book = Workbook::from_bytes(&bytes)?;
    assert!(matches!(book.to_bytes(), Err(Error::LimitExceeded(_))));
    Ok(())
}

#[test]
fn automatic_edit_publishes_diagnostics_and_undo_restores_replay() -> Result<()> {
    let mut book = Workbook::new();
    assert!(book.last_recalc_report().is_none());
    book.set_volatile_context(fixed(17)?)?;
    book.set_calc_mode(CalcMode::Automatic)?;
    book.set_iteration_settings(settings(2, 0.0))?;
    book.set_formula(0, a1("A1"), "RAND()")?;
    book.save_undo_point("before cycle");
    book.set_formula(0, a1("B1"), "B1+1")?;
    let draw = number(&book, 0, "A1");
    let report = book.last_recalc_report().expect("automatic run");
    assert_eq!(
        report.iterations[0].failure,
        Some(IterationFailure::IterationLimit)
    );
    assert_eq!(number(&book, 0, "B1"), 2.0);
    assert_eq!(book.undo().as_deref(), Some("before cycle"));
    assert!(book
        .last_recalc_report()
        .expect("prior run")
        .iterations
        .is_empty());
    book.set_formula(0, a1("B1"), "B1+1")?;
    assert_eq!(number(&book, 0, "A1"), draw);
    book.set_defined_name("Factor", "2")?;
    book.set_formula(0, a1("C1"), "B1*Factor")?;
    assert_eq!(number(&book, 0, "C1"), 4.0);
    book.set_defined_name("Factor", "3")?;
    assert_eq!(number(&book, 0, "C1"), 6.0);
    assert!(book.remove_defined_name("Factor")?);
    assert_eq!(
        book.effective_value(0, a1("C1")),
        Some(&CellValue::Error("#NAME?".into()))
    );
    book.copy_cells(0, a1("B1"), a1("B1"), 0, a1("D1"))?;
    assert_eq!(number(&book, 0, "D1"), 2.0);
    book.insert_rows(0, 1, 1)?;
    assert_eq!(number(&book, 0, "D2"), 2.0);
    let copy = book.copy_sheet(0, Some("Copy"))?;
    assert_eq!(number(&book, copy, "D2"), 2.0);
    book.delete_sheet(copy)?;
    assert!(book.dirty_cells()?.is_empty());
    Ok(())
}

#[test]
fn automatic_except_tables_still_recalculates_structured_references() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::AutomaticExceptTables)?;
    book.set_cell_value(0, a1("A1"), CellValue::Text("Qty".into()))?;
    book.set_cell_value(0, a1("B1"), CellValue::Text("Amount".into()))?;
    book.set_cell_value(0, a1("A2"), CellValue::Number(3.0))?;
    book.add_table(0, "Sales", a1("A1"), a1("B3"), 1, 1, true)?;
    book.set_table_calculated_column_formula("Sales", "Amount", "[@Qty]*2")?;
    book.set_table_totals_function("Sales", "Qty", setjoin_spreadsheet::TotalsRowFunction::Sum)?;
    book.set_formula(0, a1("D1"), "SUM(Sales[Qty])")?;
    assert_eq!(number(&book, 0, "D1"), 3.0);
    book.append_table_row("Sales", &[CellValue::Number(4.0)])?;
    assert_eq!(number(&book, 0, "D1"), 7.0);
    assert_eq!(number(&book, 0, "B3"), 8.0);
    book.set_formula(0, a1("D2"), "B3+1")?;
    assert_eq!(number(&book, 0, "D2"), 9.0);
    assert!(book.remove_table("Sales"));
    for addr in ["D1", "B3", "D2"] {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(&CellValue::Error("#REF!".into())),
            "{addr}"
        );
    }
    Ok(())
}

#[test]
fn manual_literal_to_formula_keeps_an_explicit_display_cache() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(0, a1("A1"), CellValue::Number(3.0))?;
    book.set_cell_value(
        0,
        a1("B1"),
        CellValue::Date(ExcelDate::from_ymd(2024, 6, 15)?),
    )?;
    for addr in ["A1", "B1"] {
        book.set_formula(0, a1(addr), "42")?;
        assert!(book.is_stale(0, a1(addr)));
    }
    assert_eq!(number(&book, 0, "A1"), 3.0);
    assert_eq!(number(&book, 0, "B1"), 45458.0);
    book.set_formula(0, a1("C1"), "A1+1")?;
    book.recalculate()?;
    book.insert_rows(0, 1, 1)?;
    assert!(book.is_stale(0, a1("C2")));
    assert_eq!(number(&book, 0, "C2"), 43.0);
    book.calculate_now()?;
    assert!(book.dirty_cells()?.is_empty());
    Ok(())
}

#[test]
fn failed_automatic_cycle_edit_keeps_the_old_workbook_and_random_stream() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_iteration_settings(settings(2, 0.0))?;
    book.set_volatile_context(fixed(50)?)?;
    book.set_formula(0, a1("B1"), "RAND()")?;
    for i in 1..=MAX_ITERATION_CELLS {
        book.set_formula(0, CellAddr::new(i as u32, 1)?, &format!("A{}+1", i + 1))?;
    }
    book.set_calc_mode(CalcMode::Automatic)?;
    let mut control = book.clone();
    let target = CellAddr::new(MAX_ITERATION_CELLS as u32 + 1, 1)?;
    assert!(matches!(
        book.set_formula(0, target, "A1"),
        Err(Error::LimitExceeded(_))
    ));
    assert_eq!(book.to_bytes()?, control.to_bytes()?);
    assert_eq!(book.last_recalc_report(), control.last_recalc_report());
    assert!(book.dirty_cells()?.is_empty());
    book.calculate_now()?;
    control.calculate_now()?;
    assert_eq!(number(&book, 0, "B1"), number(&control, 0, "B1"));
    Ok(())
}

#[test]
fn manual_save_does_not_erase_a_new_literal_inside_a_stale_spill() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_array_formula(0, a1("A1"), "{1,2}")?;
    book.recalculate()?;
    book.set_cell_value(0, a1("B1"), CellValue::Number(17.0))?;
    assert!(book.is_stale(0, a1("A1")));
    assert!(!book.is_stale(0, a1("B1")));
    let mut copy = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(number(&copy, 0, "B1"), 17.0);
    copy.calculate_now()?;
    assert_eq!(
        copy.effective_value(0, a1("A1")),
        Some(&CellValue::Error("#SPILL!".into()))
    );
    assert_eq!(number(&copy, 0, "B1"), 17.0);
    Ok(())
}

#[test]
fn info_uses_the_mode_being_published_in_both_directions() -> Result<()> {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), r#"INFO("recalc")"#)?;
    book.set_formula(0, a1("B1"), "A1")?;
    book.recalculate()?;
    for mode in [CalcMode::Automatic, CalcMode::AutomaticExceptTables] {
        book.set_calc_mode(CalcMode::Manual)?;
        for addr in ["A1", "B1"] {
            assert_eq!(
                book.effective_value(0, a1(addr)),
                Some(&CellValue::Text("Automatic".into()))
            );
            assert!(book.is_stale(0, a1(addr)));
        }
        book.calculate_now()?;
        for addr in ["A1", "B1"] {
            assert_eq!(
                book.effective_value(0, a1(addr)),
                Some(&CellValue::Text("Manual".into()))
            );
            assert!(!book.is_stale(0, a1(addr)));
        }
        book = Workbook::from_bytes(&book.to_bytes()?)?;
        book.calculate_now()?;
        assert_eq!(
            book.effective_value(0, a1("A1")),
            Some(&CellValue::Text("Manual".into()))
        );
        book.set_calc_mode(mode)?;
        for addr in ["A1", "B1"] {
            assert_eq!(
                book.effective_value(0, a1(addr)),
                Some(&CellValue::Text("Automatic".into()))
            );
            assert!(!book.is_stale(0, a1(addr)));
        }
    }
    let mut volatile = Workbook::new();
    volatile.set_random_seed(42);
    volatile.set_formula(0, a1("A1"), "RAND()")?;
    volatile.set_formula(0, a1("B1"), r#"INFO("recalc")"#)?;
    volatile.set_calc_mode(CalcMode::Manual)?;
    assert_eq!(volatile.effective_value(0, a1("A1")), None);
    assert_eq!(volatile.effective_value(0, a1("B1")), None);
    assert!(volatile.is_stale(0, a1("A1")));
    volatile.calculate_now()?;
    let first = number(&volatile, 0, "A1");
    let mut control = Workbook::new();
    control.set_random_seed(42);
    control.set_formula(0, a1("A1"), "RAND()")?;
    control.recalculate()?;
    assert_eq!(first, number(&control, 0, "A1"));
    Ok(())
}

#[test]
fn manual_metadata_edits_keep_display_caches_and_mark_dependents_stale() -> Result<()> {
    let mut book = Workbook::new();
    book.set_calc_mode(CalcMode::Manual)?;
    book.set_cell_value(0, a1("A1"), CellValue::Number(1.))?;
    for (address, expr) in [
        ("B1", r#"CELL("format",A1)"#),
        ("C1", "SHEET()"),
        ("D1", "SHEETS()"),
        ("E1", r#"INFO("numfile")"#),
        ("F1", "C1+D1"),
    ] {
        book.set_formula(0, a1(address), expr)?;
    }
    book.calculate_now()?;
    book.add_sheet("Extra")?;
    assert!(book.is_stale(0, a1("D1")));
    assert!(book.is_stale(0, a1("F1")));
    book.calculate_now()?;
    book.insert_sheet(0, "First")?;
    assert!(book.is_stale(1, a1("C1")));
    assert!(book.is_stale(1, a1("E1")));
    book.calculate_now()?;
    book.move_sheet(1, 2)?;
    assert!(book.is_stale(2, a1("C1")));
    assert!(book.is_stale(2, a1("F1")));
    book.add_sheet("Last")?;
    book.set_number_format(2, a1("A1"), "0.00%")?;
    assert!(book.is_stale(2, a1("B1")));
    let bytes = book.to_bytes()?;
    let parts = xlsx_entries(&bytes);
    assert!(std::str::from_utf8(&parts["xl/workbook.xml"])
        .expect("xml")
        .contains("fullCalcOnLoad=\"1\""));
    let mut copy = Workbook::from_bytes(&bytes)?;
    for (address, value) in [
        ("B1", CellValue::Text("G".into())),
        ("C1", CellValue::Number(2.)),
        ("D1", CellValue::Number(3.)),
        ("E1", CellValue::Number(3.)),
        ("F1", CellValue::Number(5.)),
    ] {
        assert_eq!(
            copy.cell(2, a1(address)).and_then(|c| c.cached.as_ref()),
            Some(&value),
            "{address}"
        );
    }
    copy.calculate_now()?;
    assert_eq!(
        copy.effective_value(2, a1("B1")),
        Some(&CellValue::Text("P2".into()))
    );
    assert_eq!(number(&copy, 2, "F1"), 7.);
    assert_eq!(number(&copy, 2, "E1"), 4.);
    Ok(())
}

#[test]
fn computed_addresses_wait_for_iterative_components_and_their_consumers() -> Result<()> {
    let mut book = Workbook::new();
    book.set_iteration_settings(settings(80, 0.0))?;
    book.set_formula(0, a1("A1"), "(A1+B1)/2")?;
    book.set_formula(0, a1("A2"), "A1*2")?;
    for (addr, expr) in [
        ("C1", r#"INDIRECT("A"&1)"#),
        ("C2", r#"INDIRECT("A"&2)"#),
        ("D1", "OFFSET(B1,0,-1)"),
        ("D2", "OFFSET(B1,1,-1)"),
        ("E1", "C1+D2"),
    ] {
        book.set_formula(0, a1(addr), expr)?;
    }
    for input in [8., 16.] {
        book.set_cell_value(0, a1("B1"), CellValue::Number(input))?;
        let report = book.recalculate_incremental()?;
        assert_eq!(report.cycle_cells, [location(0, "A1")]);
        assert!(report.iterations[0].converged);
        for (addr, multiplier) in [("C1", 1.), ("D1", 1.), ("C2", 2.), ("D2", 2.), ("E1", 3.)] {
            assert_eq!(number(&book, 0, addr), multiplier * input, "{addr}");
        }
    }
    Ok(())
}

#[test]
fn grid_edits_recalculate_zero_argument_geometry_at_the_new_caller() -> Result<()> {
    for mode in [CalcMode::Manual, CalcMode::Automatic] {
        let mut book = Workbook::new();
        book.set_formula(0, a1("A1"), "rOw()")?;
        book.set_formula(0, a1("B1"), "CoLuMn()")?;
        book.set_defined_name("Place", "ROW()*100+COLUMN()")?;
        book.set_formula(0, a1("C1"), "Place")?;
        book.set_calc_mode(mode)?;
        book.insert_rows(0, 1, 2)?;
        if mode == CalcMode::Manual {
            assert!(book.is_stale(0, a1("A3")));
            book.recalculate_incremental()?;
        }
        assert_eq!(number(&book, 0, "A3"), 3.);
        book.insert_columns(0, 1, 3)?;
        if mode == CalcMode::Manual {
            assert!(book.is_stale(0, a1("E3")));
            book.recalculate_incremental()?;
        }
        assert_eq!(number(&book, 0, "E3"), 5.);
        assert_eq!(number(&book, 0, "F3"), 306.);
    }
    Ok(())
}
