//! X21 synthetic securities, serial dates and cache handoff.
mod support;

use setjoin_spreadsheet::{CellValue, ExcelDate, Workbook};
use support::{a1, replace_part_text};

fn evaluate(formula: &str) -> CellValue {
    let mut book = Workbook::new();
    book.set_formula(0, a1("B1"), formula).unwrap();
    book.evaluate_cell(0, a1("B1")).unwrap()
}

fn number(value: CellValue, label: &str) -> f64 {
    match value {
        CellValue::Number(n) => n,
        other => panic!("{label} returned {other:?}"),
    }
}

fn close(value: f64, expected: f64, label: &str) {
    assert!(
        (value - expected).abs() <= 1e-10 * expected.abs().max(1.0),
        "{label} returned {value}, expected {expected}"
    );
}

fn check(formula: &str, expected: f64) {
    close(number(evaluate(formula), formula), expected, formula);
}

#[test]
fn cash_flows_match_reference_examples_and_single_payment_math() {
    // Microsoft Support examples, using their settlement and payment dates
    // as serials. Compare the unrounded discounted cash flows.
    check("PRICE(39493,43054,5.75%,6.5%,100,2)", 94.63436162132213);
    check("YIELD(39493,43054,5.75%,94.63436162132213,100,2)", 0.065);
    check("DURATION(39448,42370,8%,9%,2,1)", 5.993774955545185);
    check("MDURATION(39448,42370,8%,9%,2,1)", 5.735669813918838);
    // Discounting the only cash flow to today would underflow.
    check("DURATION(367,44197,0,2000%,4,1)", 120.0);
    check(
        "ODDFPRICE(39763,44256,39736,39873,7.85%,6.25%,100,2,1)",
        113.59771747407883,
    );
    check(
        "ODDLPRICE(39485,39614,39370,3.75%,4.05%,100,2)",
        99.87828601472134,
    );
    // One remaining coupon uses simple interest, even between payment dates.
    check("PRICE(43922,44013,6%,4%,100,2)", 103.0 / 1.01 - 1.5);
    check("PRICE(43922,44013,0,0,98,2)", 98.0);
    check("YIELD(43922,44013,0,98,98,2)", 0.0);
    // Long first period, March issue to January coupon. Three payments.
    check(
        "ODDFPRICE(43922,44562,43891,44197,6%,4%,100,2)",
        5.0 / 1.02_f64.powf(1.5) + 3.0 / 1.02_f64.powf(2.5) + 103.0 / 1.02_f64.powf(3.5) - 0.5,
    );
}

#[test]
fn schedules_preserve_month_end_and_restore_clipped_days() {
    // February EOM maturity, semiannual with an August EOM coupon.
    for (name, expected) in [
        ("COUPPCD", 43890.0),
        ("COUPNCD", 44074.0),
        ("COUPNUM", 2.0),
        ("COUPDAYBS", 32.0),
        ("COUPDAYSNC", 152.0),
        ("COUPDAYS", 184.0),
    ] {
        check(&format!("{name}(43922.9,44255,2,1)"), expected);
    }
    // August 30 is not EOM. Clipping into February keeps August 30.
    check("COUPPCD(43922,44073,2)", 43890.0);
    check("COUPNCD(43922,44073,2)", 44073.0);
    check("COUPPCD(43890,44255,2)", 43890.0);
    check("COUPDAYBS(43890,44255,2)", 0.0);
    check("COUPNUM(44074,44255,2)", 1.0);
    check("COUPDAYBS(43921,44255,2,0)", 30.0);
    check("COUPDAYBS(43921,44255,2,4)", 31.0);
    check("COUPDAYSNC(43921,44255,2,4)", 150.0);
    check("COUPDAYS(43922,44255,2,2)", 180.0);
    check("COUPDAYS(43922,44255,2,3)", 182.5);
    check("COUPDAYSNC(43922,44255,2,3)", 152.0);
    check("COUPPCD(44013,44561,4)", 44012.0);
    check("COUPNCD(44013,44561,4)", 44104.0);
    check("COUPNUM(44013,44561,4)", 6.0);
}

#[test]
fn month_end_days_to_payment_drive_price_and_duration() {
    // February 28 to August 31 spans 182 European days, despite nominal E = 180.
    for (settle, maturity, basis, accrued, days) in [
        (44437, 44439, 4, 181.0, 1.0),
        (44438, 44439, 4, 182.0, 0.0),
        (44439, 44440, 0, 180.0, 1.0),
    ] {
        let dates = format!("{settle},{maturity}");
        check(&format!("COUPDAYBS({dates},2,{basis})"), accrued);
        check(&format!("COUPDAYSNC({dates},2,{basis})"), days);
        check(&format!("DURATION({dates},6%,4%,2,{basis})"), days / 360.0);
        check(
            &format!("MDURATION({dates},6%,4%,2,{basis})"),
            days / 360.0 / 1.02,
        );
        let price = 103.0 / (1.0 + 0.04 * days / 360.0) - 6.0 * accrued / 360.0;
        check(&format!("PRICE({dates},6%,4%,100,2,{basis})"), price);
        let yld = format!("YIELD({dates},6%,{price},100,2,{basis})");
        if days == 0.0 {
            // A single payment at zero discount time has no unique yield.
            assert_eq!(evaluate(&yld), CellValue::Error("#NUM!".into()));
        } else {
            check(&yld, 0.04);
        }
    }
}

#[test]
fn accrual_does_not_drop_at_quasi_coupon_boundaries() {
    // Actual/actual still splits partial periods at the August coupon.
    check(
        "ACCRINT(43921,44074,44104,6%,1000,2,1)",
        30.0 * (153.0 / 184.0 + 30.0 / 181.0),
    );
    // From leap February month end through two August month ends.
    for (basis, year) in [(2, 360.0), (3, 365.0), (4, 360.0)] {
        for (settle, actual, european) in [
            (44073, 183.0, 181.0),
            (44074, 184.0, 181.0),
            (44438, 548.0, 541.0),
            (44439, 549.0, 541.0),
        ] {
            let days = if basis == 4 { european } else { actual };
            check(
                &format!("ACCRINT(43890,44074,{settle},6%,1000,2,{basis})"),
                60.0 * days / year,
            );
        }
    }
}

#[test]
fn odd_coupon_amounts_use_day_counts_but_first_discount_counts_whole_periods() {
    // March 31 settlement, two whole periods after the next August 31.
    for (basis, year, total, to_next) in [
        (2, 360.0, 549.0, 153.0),
        (3, 365.0, 549.0, 153.0),
        (4, 360.0, 541.0, 150.0),
    ] {
        let coupon = 6.0 * total / year;
        let accrued = 6.0 * 31.0 / year;
        let time = 2.0 + to_next / (year / 2.0);
        let first = (coupon + 103.0 / 1.02) / 1.02_f64.powf(time) - accrued;
        let last = (100.0 + coupon) / (1.0 + 0.04 * (total - 31.0) / year) - accrued;
        for (prefix, dates, price) in [
            ("ODDF", "43921,44620,43890,44439", first),
            ("ODDL", "43921,44439,43890", last),
        ] {
            check(
                &format!("{prefix}PRICE({dates},6%,4%,100,2,{basis})"),
                price,
            );
            check(
                &format!("{prefix}YIELD({dates},6%,{price},100,2,{basis})"),
                0.04,
            );
        }
    }
}

#[test]
fn zero_day_count_allows_discount_amounts_but_not_annualized_rates() {
    for basis in [0, 4] {
        check(&format!("PRICEDISC(44073,44074,4%,100,{basis})"), 100.0);
        check(&format!("RECEIVED(44073,44074,99,4%,{basis})"), 99.0);
        for name in ["YIELDDISC", "INTRATE", "DISC"] {
            let formula = format!("{name}(44073,44074,99,100,{basis})");
            assert_eq!(
                evaluate(&formula),
                CellValue::Error("#NUM!".into()),
                "{formula}"
            );
        }
    }
}

#[test]
fn repricing_and_duration_across_all_frequencies_and_bases() {
    for freq in [1, 2, 4] {
        for basis in 0..=4 {
            let terms = format!("{freq},{basis}");
            for (prefix, dates) in [
                ("", "43922,44562"),
                ("ODDF", "43922,44562,43891,44197"),
                ("ODDL", "43922,44104,43831"),
            ] {
                let yld = format!("{prefix}YIELD({dates},6%,97.25,100,{terms})");
                let repriced = format!("{prefix}PRICE({dates},6%,{yld},100,{terms})");
                let actual = number(evaluate(&repriced), &repriced);
                assert!(
                    (actual - 97.25).abs() <= 97.25 * 1e-13,
                    "{repriced} = {actual}"
                );
            }
            let args = format!("43922,44562,6%,4%,{terms}");
            check(
                &format!("MDURATION({args})-DURATION({args})/(1+4%/{freq})"),
                0.0,
            );
            let args = format!("43922,44562,{terms}");
            // First-of-month anchors here avoid 30/360 month-end adjustments.
            let span = if matches!(basis, 2 | 3) {
                format!("COUPNCD({args})-COUPPCD({args})")
            } else {
                format!("COUPDAYS({args})")
            };
            check(
                &format!("COUPDAYBS({args})+COUPDAYSNC({args})-({span})"),
                0.0,
            );
        }
    }
    check(
        "YIELD(43922,44013,6%,PRICE(43922,44013,6%,500%,100,2),100,2)",
        5.0,
    );
}

#[test]
fn accrual_discount_maturity_and_bills_have_independent_anchors() {
    check("accrint(43831,44013,43922,6%,,2)", 15.0);
    check("ACCRINT(43831,44013,44197,6%,1000,2,0,TRUE)", 60.0);
    check("ACCRINT(43831,44013,44197,6%,1000,2,0,FALSE)", 30.0);
    check("ACCRINTM(43831,43922,6%)", 15.0);
    check(
        "ACCRINTM(43831,44562,6%,1000,1)",
        60.0 * 731.0 / (365.0 + 1.0 / 3.0),
    );
    check(
        "PRICEMAT(44197,44378,43831,6%,4%,1)",
        (100.0 + 6.0 * 547.0 / 365.0) / (1.0 + 0.04 * 181.0 / 365.0) - 6.0 * 366.0 / 365.0,
    );
    for (basis, years) in [
        (0, 0.25),
        (1, 91.0 / 366.0),
        (2, 91.0 / 360.0),
        (3, 91.0 / 365.0),
        (4, 0.25),
    ] {
        check(
            &format!("ACCRINTM(43831,43922,6%,1000,{basis})"),
            60.0 * years,
        );
        check(
            &format!("PRICEDISC(43831,43922,4%,100,{basis})"),
            100.0 - 4.0 * years,
        );
    }
    check("DISC(43831,43922,99,100)", 0.04);
    check("INTRATE(43831,43922,99,100)", 4.0 / 99.0);
    check("YIELDDISC(43831,43922,99,100)", 4.0 / 99.0);
    check("RECEIVED(43831,43922,99,4%)", 100.0);
    check("PRICEMAT(43922,44013,43831,6%,4%)", 103.0 / 1.01 - 1.5);
    check(
        "YIELDMAT(43922,44013,43831,6%,99)",
        (103.0 / 100.5 - 1.0) * 4.0,
    );
    check(
        "TBILLPRICE(43831,43922,4%)",
        100.0 * (1.0 - 0.04 * 91.0 / 360.0),
    );
    check(
        "TBILLYIELD(43831,43922,TBILLPRICE(43831,43922,4%))",
        0.04 / (1.0 - 0.04 * 91.0 / 360.0),
    );
    check(
        "TBILLEQ(43831,43922,4%)",
        3.65 * 4.0 / (360.0 - 0.04 * 91.0),
    );
    check(
        "TBILLEQ(43831,44197,4%)",
        2.0 * ((1.0_f64 - 0.04 * 366.0 / 360.0).sqrt().recip() - 1.0),
    );
    check(
        "TBILLEQ(43831,44013,4%)",
        365.0 * 0.04 / (360.0 - 0.04 * 182.0),
    );
    let y = number(evaluate("TBILLEQ(43831,44014,4%)"), "183-day equivalent");
    close(
        (1.0 + y / 2.0) * (1.0 + y * (183.0 / 365.0 - 0.5)),
        360.0 / (360.0 - 0.04 * 183.0),
        "long bill proceeds",
    );
}

#[test]
fn invalid_domains_fail_closed_and_scalar_errors_propagate() {
    for formula in [
        "COUPDAYBS(44013,44013,2)",
        "COUPPCD(44013,43922,2)",
        "COUPDAYS(43922,44013,3)",
        "COUPNUM(43922,44013,0)",
        "COUPDAYSNC(43922,44013,4,-1)",
        "COUPNCD(43922,44013,4,5)",
        "COUPNCD(60,44013,2)",
        "COUPNCD(43922,1E100,2)",
        "PRICE(43922,44013,-1,4%,100,2)",
        "PRICE(43922,44013,6%,-1,100,2)",
        "YIELD(43922,44013,6%,0,100,2)",
        "YIELD(43922,44013,6%,99,-1,2)",
        "YIELD(43922,44013,0,101,100,2)",
        "YIELD(43922,44013,0,1E-200,100,2)",
        "PRICEDISC(43922,44013,-1,100)",
        "YIELDDISC(43922,44013,-1,100)",
        "PRICEMAT(43922,44013,43923,6%,4%)",
        "YIELDMAT(43922,44013,43831,6%,0)",
        "ODDFPRICE(43922,44562,43891,44196,6%,4%,100,2)",
        "ODDFYIELD(43922,44562,43922,44197,6%,97,100,2)",
        "ODDFYIELD(43922,44562,43891,44197,6%,200,100,2)",
        "ODDLPRICE(43922,44104,43922,6%,4%,100,2)",
        "ODDLYIELD(43922,44104,43831,6%,-1,100,2)",
        "ODDLYIELD(43922,44104,43831,6%,200,100,2)",
        "INTRATE(43922,44013,0,100)",
        "DISC(43922,44013,99,0)",
        "RECEIVED(43922,44013,100,4)",
        "ACCRINTM(43922,44013,0)",
        "ACCRINT(43831,44013,43922,6%,0,2)",
        "DURATION(43922,44013,6%,4%,3)",
        "MDURATION(43922,44013,6%,-1,2)",
        "TBILLPRICE(43831,44197,2)",
        "TBILLYIELD(43831,43922,-3)",
        "TBILLEQ(43831,43831,4%)",
        "TBILLPRICE(43831,44198,4%)",
        "TBILLYIELD(44197,44563,98)",
        "TBILLEQ(43831,44198,4%)",
    ] {
        assert_eq!(
            evaluate(formula),
            CellValue::Error("#NUM!".into()),
            "{formula}"
        );
    }
    for formula in [
        "PRICE(1)",
        "TBILLPRICE(43831,43922,\"bad\")",
        "COUPDAYS(A1:A2,44013,2)",
    ] {
        assert_eq!(
            evaluate(formula),
            CellValue::Error("#VALUE!".into()),
            "{formula}"
        );
    }
    assert_eq!(
        evaluate("YIELD(43922,44013,#N/A,99,100,2)"),
        CellValue::Error("#N/A".into())
    );
}

// Each row depends on A1. Inverses also depend on earlier calculated prices.
const FORMULAS: [&str; 26] = [
    "COUPDAYBS(A1,44562,2,1)",
    "COUPDAYS(A1,44562,2,1)",
    "COUPDAYSNC(A1,44562,2,1)",
    "COUPNCD(A1,44562,2,1)",
    "COUPNUM(A1,44562,2,1)",
    "COUPPCD(A1,44562,2,1)",
    "PRICE(A1,44562,6%,4%,100,2,1)",
    "PRICEDISC(A1,44013,4%,100,2)",
    "PRICEMAT(A1,44013,43831,6%,4%,2)",
    "YIELD(A1,44562,6%,B7,100,2,1)",
    "YIELDDISC(A1,44013,B8,100,2)",
    "YIELDMAT(A1,44013,43831,6%,B9,2)",
    "ODDFPRICE(A1,44562,43891,44197,6%,4%,100,2,1)",
    "ODDFYIELD(A1,44562,43891,44197,6%,B13,100,2,1)",
    "ODDLPRICE(A1,44104,43831,6%,4%,100,2,1)",
    "ODDLYIELD(A1,44104,43831,6%,B15,100,2,1)",
    "DISC(A1,44013,B8,100,2)",
    "INTRATE(A1,44013,B8,100,2)",
    "RECEIVED(A1,44013,B8,4%,2)",
    "ACCRINT(43831,44013,A1,6%,1000,2,1)",
    "ACCRINTM(43831,A1,6%,1000,2)",
    "DURATION(A1,44562,6%,4%,2,1)",
    "MDURATION(A1,44562,6%,4%,2,1)",
    "TBILLEQ(A1,44013,4%)",
    "TBILLPRICE(A1,44013,4%)",
    "TBILLYIELD(A1,44013,B25)",
];

fn settlement(book: &mut Workbook, month: u32) {
    let day = ExcelDate::from_ymd(2020, month, 1).unwrap();
    book.set_cell_value(0, a1("A1"), CellValue::Date(day))
        .unwrap();
}

fn cached(book: &Workbook, addr: &str) -> f64 {
    number(
        book.cell(0, a1(addr)).unwrap().cached.clone().unwrap(),
        addr,
    )
}

fn compare_books(expected: &Workbook, actual: &Workbook) {
    assert_eq!(
        expected.active_sheet().unwrap().cells().collect::<Vec<_>>(),
        actual.active_sheet().unwrap().cells().collect::<Vec<_>>()
    );
    for (i, formula) in FORMULAS.iter().enumerate() {
        let addr = format!("B{}", i + 1);
        assert_eq!(
            actual.cell(0, a1(&addr)).unwrap().formula.as_deref(),
            Some(*formula)
        );
        assert!(cached(actual, &addr).is_finite());
    }
    for addr in ["B10", "B12", "B14", "B16", "B17"] {
        close(cached(actual, addr), 0.04, addr);
    }
    close(cached(actual, "B19"), 100.0, "redemption");
    close(cached(actual, "B11"), cached(actual, "B26"), "bill yield");
}

#[test]
fn clean_and_poisoned_packages_recalculate_and_save_all_26_functions() {
    let mut baseline = Workbook::new();
    settlement(&mut baseline, 4);
    for (i, formula) in FORMULAS.iter().enumerate() {
        baseline
            .set_formula(0, a1(&format!("B{}", i + 1)), formula)
            .unwrap();
    }
    baseline.set_formula(0, a1("C1"), "1+1").unwrap();
    assert_eq!(baseline.recalculate().unwrap().recalculated, 27);
    let clean = baseline.to_bytes().unwrap();
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        let mut parts = xml.split("</f><v>");
        let mut result = parts.next().unwrap().to_owned();
        for part in parts {
            result.push_str("</f><v>-777</v>");
            result.push_str(part.split_once("</v>").unwrap().1);
        }
        assert_eq!(result.matches("<v>-777</v>").count(), 27);
        result
    });
    for bytes in [&clean, &poisoned] {
        let mut book = Workbook::from_bytes(bytes).unwrap();
        if bytes == &poisoned {
            for i in 1..=26 {
                assert_eq!(cached(&book, &format!("B{i}")), -777.0);
            }
        } else {
            compare_books(&baseline, &book);
        }
        close(
            number(book.evaluate_cell(0, a1("B14")).unwrap(), "B14"),
            0.04,
            "B14",
        );
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 27);
        compare_books(&baseline, &book);
        let mut full = Workbook::from_bytes(bytes).unwrap();
        full.recalculate().unwrap();
        compare_books(&baseline, &full);

        settlement(&mut book, 5);
        settlement(&mut full, 5);
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 26);
        assert_eq!(full.recalculate().unwrap().recalculated, 27);
        close(cached(&book, "B1"), 121.0, "edited accrual days");
        assert_ne!(cached(&book, "B7"), cached(&baseline, "B7"));
        compare_books(&full, &book);
        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        compare_books(&full, &reopened);
        reopened.recalculate().unwrap();
        compare_books(&full, &reopened);
    }
}

#[test]
fn changing_epoch_invalidates_formula_caches_and_returns_local_serials() {
    let mut book = Workbook::new();
    book.set_formula(0, a1("B1"), "COUPNCD(42460,42734,2)")
        .unwrap();
    book.recalculate().unwrap();
    book.set_date_1904(true).unwrap();
    let saved = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    assert!(saved.cell(0, a1("B1")).unwrap().cached.is_none());
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 1);
    assert_eq!(cached(&book, "B1"), 44012.0 - 1462.0);
    let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    assert!(reopened.date_1904());
    reopened.recalculate().unwrap();
    assert_eq!(cached(&reopened, "B1"), cached(&book, "B1"));
}
