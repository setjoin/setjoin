//! X22 worksheet results, error literals, dirty dependencies and XLSX caches.
mod support;

use setjoin_spreadsheet::{CellValue, Error, Workbook};
use support::{a1, replace_part_text};

fn evaluate(formula: &str) -> CellValue {
    let mut book = Workbook::with_sheet_name("Calc").unwrap();
    book.set_formula(0, a1("B1"), formula).unwrap();
    book.evaluate_cell(0, a1("B1")).unwrap()
}

fn close(actual: CellValue, expected: f64, label: &str) {
    let CellValue::Number(value) = actual else {
        panic!("{label}: expected {expected}, got {actual:?}");
    };
    assert!(
        (value - expected).abs() <= 1e-10_f64.max(expected.abs() * 1e-12),
        "{label}: expected {expected}, got {value}"
    );
}

fn numbers(cases: &[(&str, f64)]) {
    for &(formula, expected) in cases {
        close(evaluate(formula), expected, formula);
    }
}

#[test]
fn depreciation_examples_and_fractional_boundaries() {
    numbers(&[
        ("sln(30000,7500,10)", 2250.0),
        ("SLN(10,20,-2)", 5.0),
        ("SYD(30000,7500,10,1)", 4090.909090909091),
        ("SYD(30000,7500,10,10)", 409.0909090909091),
        // The six-year example rounds the fixed rate to .319 before proration.
        ("DB(1000000,100000,6,1,7)", 186083.33333333334),
        ("DB(1000000,100000,6,2,7)", 259639.41666666666),
        ("DB(1000000,100000,6,7,7)", 15845.098473848075),
        ("DB(1000000,100000,6,1)", 319000.0),
        ("DB(2000,1999,1,1)", 2.0),
        ("DB(1000,250,2,3,1)", 219.61805555555554),
        ("DB(0,0,1,1)", 0.0),
        ("DDB(2400,300,10,2)", 384.0),
        ("DDB(1000,400,4,2)", 100.0),
        ("DDB(1000,400,4,3)", 0.0),
        ("DDB(1000,400,4,1,8)", 600.0),
        ("DDB(1000,400,4,2,8)", 0.0),
        ("VDB(2400,300,10,0,0.875,1.5)", 315.0),
        ("VDB(1000,0,5,0.25,0.75)", 200.0),
        ("VDB(1000,0,5,0.5,1.25)", 260.0),
        ("VDB(1000,0,5,2.5,4.25)", 207.0),
        ("VDB(1000,0,5,2.5,4.25,,TRUE)", 171.36),
        ("VDB(1000,0,5,4,5,2,FALSE)", 108.0),
        ("VDB(1000,0,5,4,5,2,TRUE)", 51.84),
        ("VDB(1000,400,4,1.5,3)", 50.0),
        ("VDB(1000,0,5,2,2)", 0.0),
    ]);
}

#[test]
fn monetary_identities_across_complete_schedules() {
    for (cost, salvage, life) in [(3500, 100, 1), (17311, 43, 7), (10000, 9000, 12)] {
        let terms = format!("{cost},{salvage},{life}");
        let amount = f64::from(cost - salvage);
        let sln = vec![format!("SLN({terms})"); life];
        let syd: Vec<_> = (1..=life).map(|p| format!("SYD({terms},{p})")).collect();
        for formula in [
            format!("SUM({})", sln.join(",")),
            format!("SUM({})", syd.join(",")),
            format!("VDB({terms},0,{life})"),
            format!("VDB({terms},0,0.25)+VDB({terms},0.25,{life},2,FALSE)"),
        ] {
            close(evaluate(&formula), amount, &formula);
        }
    }
}

#[test]
fn french_proration_acceleration_and_residuals() {
    numbers(&[
        // Purchase 19 August 2008 and close 31 December 2008, 134 days.
        (
            "AMORLINC(2400,39679,39813,300,0,0.15,1)",
            131.80327868852459,
        ),
        ("AMORLINC(2400,39679,39813,300,1,0.15,1)", 360.0),
        (
            "AMORLINC(2400,39679,39813,300,6,0.15,1)",
            168.19672131147541,
        ),
        ("AMORLINC(2400,39679,39813,300,7,0.15,1)", 0.0),
        // Half-year on the 30/360 calendar. Lives 4, 5 and 8.
        ("AMORDEGRC(1000,43831,44013,0,0,0.25)", 188.0),
        ("AMORDEGRC(1000,43831,44013,0,0,0.2)", 200.0),
        ("AMORDEGRC(1000,43831,44013,0,0,0.125)", 156.0),
        ("AMORDEGRC(1000,43831,44013,0,1,0.25)", 305.0),
        // End of February to end of March distinguishes the 30/360 bases.
        ("AMORLINC(3600,43524,43555,0,0,0.1,0)", 30.0),
        ("AMORLINC(3600,43524,43555,0,0,0.1,4)", 32.0),
        (
            "AMORLINC(3600,43831.9,44013,0,0,0.1,1)",
            360.0 * 182.0 / 366.0,
        ),
        (
            "AMORLINC(3600,43831,44013,0,0,0.1,3)",
            360.0 * 182.0 / 365.0,
        ),
        ("AMORLINC(3600,43830,44196,0,0,0.1,1)", 360.0),
        (
            "AMORLINC(3600,43466,44196,0,0,0.1,1)",
            360.0 * 730.0 / 365.5,
        ),
    ]);
}

#[test]
fn amordegrc_terminal_charge_depends_on_salvage() {
    let schedule = [330.0, 776.0, 485.0, 303.0, 190.0, 158.0, 0.0, 0.0];
    for (period, expected) in schedule.into_iter().enumerate() {
        let formula = format!("AMORDEGRC(2400,39679,39813,300,{period},0.15,1)");
        close(evaluate(&formula), expected, &formula);
    }
    numbers(&[
        ("AMORDEGRC(1000,43831,44013,700,1,0.2)", 400.0),
        ("AMORDEGRC(1000,43831,44013,700,2,0.2)", 0.0),
        // With no salvage threshold, declining charges continue until they round to zero.
        ("AMORDEGRC(1000,43831,44013,0,3,0.2)", 115.0),
        ("AMORDEGRC(1000,43831,44013,0,4,0.2)", 69.0),
        ("AMORDEGRC(1000,43831,44013,0,5,0.2)", 42.0),
        ("AMORDEGRC(1000,43831,44013,0,6,0.2)", 25.0),
        ("AMORDEGRC(1000,43831,44013,0,1e9,0.2)", 0.0),
    ]);
}

#[test]
fn french_functions_reject_actual_360() {
    for formula in [
        "AMORLINC(3600,43831,44013,0,0,0.1,2)",
        "AMORDEGRC(3600,43831,44013,0,0,0.1,2)",
    ] {
        assert_eq!(
            evaluate(formula),
            CellValue::Error("#NUM!".into()),
            "{formula}"
        );
    }
}

#[test]
fn fractional_dollars_preserve_sign_and_truncate_denominators() {
    numbers(&[
        ("DOLLARDE(1.02,16.99)", 1.125),
        ("DOLLARDE(-1.02,32)", -1.0625),
        ("DOLLARFR(-1.125,16)", -1.02),
        ("DOLLARFR(0.5,8)", 0.4),
        ("DOLLARDE(0.25,100)", 0.25),
        ("DOLLARFR(1.25,128)", 1.032),
        ("DOLLARDE(DOLLARFR(1.25,1.5e308),1.5e308)", 1.25),
    ]);
    for f in [1, 2, 8, 10, 16, 32, 64, 100, 128, 256] {
        for x in [-234.567, -0.125, 0.0, 0.75, 1.0625, 987.25] {
            let formula = format!("DOLLARDE(DOLLARFR({x},{f}),{f})");
            close(evaluate(&formula), x, &formula);
        }
    }
}

#[test]
fn fixed_rates_and_triangulation() {
    // Published rates as exact integer millionths, independent of the implementation table.
    for (code, millionths) in [
        ("EUR", 1000000),
        ("DEM", 1955830),
        ("FRF", 6559570),
        ("ITL", 1936270000),
        ("ESP", 166386000),
        ("NLG", 2203710),
        ("BEF", 40339900),
        ("ATS", 13760300),
        ("PTE", 200482000),
        ("FIM", 5945730),
        ("IEP", 787564),
        ("LUF", 40339900),
        ("GRD", 340750000),
        ("SIT", 239640000),
        ("CYP", 585274),
        ("MTL", 429300),
        ("SKK", 30126000),
        ("EEK", 15646600),
        ("LVL", 702804),
        ("LTL", 3452800),
        ("HRK", 7534500),
    ] {
        let rate = f64::from(millionths) / 1e6;
        let forward = format!(r#"EUROCONVERT(1,"EUR","{code}",TRUE)"#);
        let reverse = format!(r#"EUROCONVERT({rate},"{code}","EUR",TRUE)"#);
        close(evaluate(&forward), rate, &forward);
        close(evaluate(&reverse), 1.0, &reverse);
    }
    numbers(&[
        (r#"EUROCONVERT(1,"eur","dem")"#, 1.96),
        (r#"EUROCONVERT(-1,"EUR","ITL")"#, -1936.0),
        (r#"EUROCONVERT(1,"EUR","BEF")"#, 40.0),
        (r#"EUROCONVERT(1,"EUR","PTE")"#, 200.0),
        (r#"EUROCONVERT(1,"EUR","HRK")"#, 7.53),
        (r#"EUROCONVERT(1.234,"DEM","DEM")"#, 1.234),
        (r#"EUROCONVERT(100,"DEM","FRF")"#, 335.39),
        (r#"EUROCONVERT(100,"DEM","FRF",,3)"#, 335.38),
        (r#"EUROCONVERT(100,"DEM","FRF",TRUE,3)"#, 335.38425453),
        (r#"EUROCONVERT(100,"DEM","FRF",TRUE)"#, 335.3854885138279),
        (r#"EUROCONVERT(100,"DEM","EUR",TRUE,3)"#, 51.12918811962185),
    ]);
}

#[test]
fn declining_balance_coercion_precedes_domain_checks() {
    for (formula, expected) in [
        ("DDB(-1,0,4,#N/A)", "#N/A"),
        (r#"DB(-1,0,4,1,"bad")"#, "#VALUE!"),
        ("VDB(-1,0,4,0,1,2,#REF!)", "#REF!"),
        ("VDB(1,-1,4,0,#DIV/0!,#N/A)", "#DIV/0!"),
        ("DDB(1,0,0,1,#REF!)", "#REF!"),
    ] {
        assert_eq!(
            evaluate(formula),
            CellValue::Error(expected.into()),
            "{formula}"
        );
    }
}

#[test]
fn invalid_domains_arity_and_propagated_errors() {
    for (expected, formulas) in [
        (
            "#DIV/0!",
            &["SLN(1,0,0)", "DOLLARDE(1,0)", "DOLLARFR(1,0.99)"][..],
        ),
        (
            "#NUM!",
            &[
                "SYD(10,0,0,1)",
                "SYD(10,0,4,0)",
                "SYD(10,0,4,5)",
                "DB(10,0,4,5)",
                "DB(10,0,4,6,6)",
                "DB(10,0,4,1,0)",
                "DB(10,0,4,1,13)",
                "DDB(-1,0,4,1)",
                "DDB(10,0,4,1,0)",
                "DDB(10,0,4,0)",
                "DDB(10,0,4,5)",
                "VDB(10,0,4,2,1)",
                "VDB(10,0,4,-1,1)",
                "VDB(10,0,4,0,5)",
                "VDB(10,0,4,0,4,-1)",
                "AMORLINC(10,39813,39679,1,0,0.2)",
                "AMORLINC(10,39679,39813,1,0,0.2,5)",
                "AMORLINC(10,-1,39813,1,0,0.2)",
                "AMORDEGRC(10,39679,39813,1,0,0.4)",
                "AMORDEGRC(10,39679,39813,1,-1,0.2)",
                "AMORDEGRC(10,39679,39813,1,0,0)",
                "DOLLARDE(1,-0.5)",
                "DOLLARFR(1,-1)",
                "SLN(1e308,-1e308,1)",
            ][..],
        ),
        (
            "#VALUE!",
            &[
                "SLN(1,2)",
                "SYD(1,2,3,4,5)",
                "VDB(1,2,3,4)",
                "DOLLARFR(A1:A2,16)",
                r#"DOLLARDE("bad",16)"#,
                r#"EUROCONVERT(1,"EUR","USD")"#,
                r#"EUROCONVERT(1,"XYZ","EUR")"#,
                r#"EUROCONVERT(1,"DEM","FRF",FALSE,2)"#,
                r#"EUROCONVERT(1,"DEM","FRF",TRUE,3.5)"#,
            ][..],
        ),
        (
            "#N/A",
            &[
                "DDB(#N/A,#REF!,1,1)",
                "VDB(10,0,4,0,4,,#N/A)",
                "AMORLINC(1,2,3,0,0,0.1,#N/A)",
                r#"EUROCONVERT(1,#N/A,"EUR")"#,
            ][..],
        ),
    ] {
        for &formula in formulas {
            assert_eq!(
                evaluate(formula),
                CellValue::Error(expected.into()),
                "{formula}"
            );
        }
    }
    numbers(&[
        ("SLN(\"100\",FALSE,TRUE)", 100.0),
        ("IFERROR(DOLLARFR(5,0),42)", 42.0),
    ]);
}

#[test]
fn extreme_schedules_cannot_bypass_the_recalculation_budget() {
    for formula in [
        "IFERROR(VDB(1000,0,1e20,0,1e20,2,TRUE),0)",
        "IFERROR(AMORDEGRC(1e20,43831,44013,0,1e9,1e-10),0)",
    ] {
        let mut book = Workbook::with_sheet_name("Calc").unwrap();
        book.set_formula(0, a1("A1"), "SLN(8,0,2)").unwrap();
        book.set_formula(0, a1("B1"), formula).unwrap();
        assert!(matches!(book.recalculate(), Err(Error::LimitExceeded(_))));
        for addr in ["A1", "B1"] {
            assert!(book.cell(0, a1(addr)).unwrap().cached.is_none());
        }
    }
}

#[test]
fn date_system_changes_invalidate_saved_and_incremental_results() {
    let mut book = Workbook::with_sheet_name("Calc").unwrap();
    book.set_formula(0, a1("B1"), "AMORLINC(3660,1,31,0,0,0.1,1)")
        .unwrap();
    book.recalculate().unwrap();
    close(
        book.evaluate_cell(0, a1("B1")).unwrap(),
        366.0 * 30.0 / 365.0,
        "1900",
    );
    book.set_date_1904(true).unwrap();
    let saved = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    assert!(saved.cell(0, a1("B1")).unwrap().cached.is_none());
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 1);
    close(book.evaluate_cell(0, a1("B1")).unwrap(), 30.0, "1904");
}

// Initial and edited values for A1 = 1000 and 2000. B9 consumes another
// formula's result. B11 is deliberately outside A1's dirty closure.
const ROWS: [(&str, f64, f64); 11] = [
    ("SLN(A1,0,4)", 250.0, 500.0),
    ("SYD(A1,0,4,1)", 400.0, 800.0),
    ("DB(A1,A1/4,2,1)", 500.0, 1000.0),
    ("DDB(A1,0,4,2)", 250.0, 500.0),
    ("VDB(A1,0,4,0.5,1.5)", 375.0, 750.0),
    ("AMORLINC(A1,43831,44013,0,0,0.2)", 100.0, 200.0),
    ("AMORDEGRC(A1,43831,44013,0,0,0.2)", 200.0, 400.0),
    ("DOLLARFR(A1/640,16)", 1.09, 3.02),
    ("DOLLARDE(B8,16)", 1.5625, 3.125),
    (r#"EUROCONVERT(A1,"EUR","DEM")"#, 1955.83, 3911.66),
    ("SLN(90,0,3)", 30.0, 30.0),
];

fn check_rows(book: &Workbook, edited: bool) {
    for (index, (formula, initial, changed)) in ROWS.iter().enumerate() {
        let addr = a1(&format!("B{}", index + 1));
        let cell = book.cell(0, addr).unwrap();
        assert_eq!(cell.formula.as_deref(), Some(*formula));
        assert_eq!(cell.value, CellValue::Empty);
        let expected = if edited { *changed } else { *initial };
        close(cell.cached.clone().unwrap(), expected, formula);
    }
}

#[test]
fn clean_and_poisoned_workbooks_recalculate_edit_and_round_trip() {
    let mut book = Workbook::with_sheet_name("Calc").unwrap();
    book.set_cell_value(0, a1("A1"), CellValue::Number(1000.0))
        .unwrap();
    for (index, (formula, _, _)) in ROWS.iter().enumerate() {
        book.set_formula(0, a1(&format!("B{}", index + 1)), formula)
            .unwrap();
    }
    book.recalculate().unwrap();
    check_rows(&book, false);
    let clean = book.to_bytes().unwrap();
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        let mut parts = xml.split("</f><v>");
        let mut forged = parts.next().unwrap().to_owned();
        for part in parts {
            forged.push_str("</f><v>-99999</v>");
            forged.push_str(part.split_once("</v>").unwrap().1);
        }
        forged
    });
    for bytes in [&clean, &poisoned] {
        let mut full = Workbook::from_bytes(bytes).unwrap();
        assert_eq!(full.recalculate().unwrap().recalculated, ROWS.len());
        check_rows(&full, false);
        let mut reopened = Workbook::from_bytes(bytes).unwrap();
        for (index, (formula, initial, _)) in ROWS.iter().enumerate() {
            let addr = a1(&format!("B{}", index + 1));
            if bytes == &poisoned {
                assert_eq!(
                    reopened.cell(0, addr).unwrap().cached,
                    Some(CellValue::Number(-99999.0))
                );
            }
            close(reopened.evaluate_cell(0, addr).unwrap(), *initial, formula);
        }
        assert_eq!(
            reopened.recalculate_incremental().unwrap().recalculated,
            ROWS.len()
        );
        check_rows(&reopened, false);
        reopened
            .set_cell_value(0, a1("A1"), CellValue::Number(2000.0))
            .unwrap();
        let report = reopened.recalculate_incremental().unwrap();
        assert_eq!(report.dirty, ROWS.len() - 1);
        assert_eq!(report.recalculated, ROWS.len() - 1);
        check_rows(&reopened, true);
        let mut saved = Workbook::from_bytes(&reopened.to_bytes().unwrap()).unwrap();
        check_rows(&saved, true);
        assert_eq!(saved.recalculate().unwrap().recalculated, ROWS.len());
        check_rows(&saved, true);
    }
}
