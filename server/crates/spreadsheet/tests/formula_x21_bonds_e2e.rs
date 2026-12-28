//! X21 (#1095) valuation chains across edits to a separate terms sheet.

mod support;

use setjoin_spreadsheet::{CellValue, ExcelDate, Workbook};
use support::a1;
use CellValue::{Date, Error, Number, Text};

fn check_number(book: &Workbook, addr: &str, expected: f64) {
    let value = book.effective_value(0, a1(addr));
    let Some(Number(actual)) = value else {
        panic!("{addr}: expected {expected}, got {value:?}");
    };
    assert!(
        (actual - expected).abs() <= 1e-10 * expected.abs().max(1.0),
        "{addr}: expected {expected}, got {actual}"
    );
}

// Each row gives the formula and its independently valued results before and
// after the edit. Check saved caches before a fresh calculation can replace them.
fn revalue(
    initial: CellValue,
    edited: CellValue,
    affected: usize,
    rows: &[(&str, &str, f64, f64)],
) {
    let mut book = Workbook::new();
    let terms = book.add_sheet("Terms").unwrap();
    book.set_cell_value(terms, a1("A1"), initial).unwrap();
    for &(addr, formula, _, _) in rows {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let full = book.recalculate().unwrap();
    assert!(!full.has_cycles());
    assert_eq!(full.recalculated, rows.len());
    for &(addr, _, before, _) in rows {
        check_number(&book, addr, before);
    }

    book.set_cell_value(terms, a1("A1"), edited).unwrap();
    let delta = book.recalculate_incremental().unwrap();
    assert!(!delta.has_cycles());
    assert_eq!(delta.recalculated, affected);
    let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    for &(addr, formula, _, after) in rows {
        check_number(&book, addr, after);
        let cell = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(formula), "{addr}");
        check_number(&reopened, addr, after);
    }
    assert_eq!(reopened.recalculate().unwrap().recalculated, rows.len());
    for &(addr, _, _, after) in rows {
        check_number(&reopened, addr, after);
    }
}

#[test]
fn leap_day_settlement_removes_the_paid_coupon_from_price_and_duration() {
    // The two actual/actual periods around Feb 29 have 182 and 184 days.
    // On Feb 28 the payments are one day and one coupon plus one day away.
    let t = 1.0 / 182.0;
    let first = 3.0 / 1.02_f64.powf(t);
    let last = 103.0 / 1.02_f64.powf(1.0 + t);
    let price = first + last - 3.0 * 181.0 / 182.0;
    let duration = (t * first + (1.0 + t) * last) / (2.0 * (first + last));
    let accrued = 30.0 * 181.0 / 182.0;
    revalue(
        Date(ExcelDate::from_ymd(2024, 2, 28).unwrap()),
        Date(ExcelDate::from_ymd(2024, 2, 29).unwrap()),
        12,
        &[
            ("A2", "DATE(2024,8,31)", 45535.0, 45535.0),
            ("B1", "COUPPCD(Terms!A1,A2,2,1)", 45169.0, 45351.0),
            ("B2", "COUPNCD(Terms!A1,A2,2,1)", 45351.0, 45535.0),
            ("B3", "COUPNUM(Terms!A1,A2,2,1)", 2.0, 1.0),
            ("B4", "COUPDAYBS(Terms!A1,A2,2,1)", 181.0, 0.0),
            ("B5", "COUPDAYSNC(Terms!A1,A2,2,1)", 1.0, 184.0),
            ("B6", "COUPDAYS(Terms!A1,A2,2,1)", 182.0, 184.0),
            (
                "C1",
                "PRICE(Terms!A1,A2,6%,4%,100,2,1)",
                price,
                103.0 / 1.02,
            ),
            ("C2", "YIELD(Terms!A1,A2,6%,C1,100,2,1)", 0.04, 0.04),
            ("C3", "DURATION(Terms!A1,A2,6%,C2,2,1)", duration, 0.5),
            (
                "C4",
                "MDURATION(Terms!A1,A2,6%,C2,2,1)",
                duration / 1.02,
                0.5 / 1.02,
            ),
            // Issued Feb 28, 2023 with first interest Aug 31. Omitted par is 1,000.
            (
                "D1",
                "ACCRINT(44985,45169,Terms!A1,6%,,2,1)",
                30.0 + accrued,
                60.0,
            ),
            (
                "D2",
                "ACCRINT(44985,45169,Terms!A1,6%,,2,1,FALSE)",
                accrued,
                30.0,
            ),
        ],
    );
}

#[test]
fn odd_coupons_recover_zero_and_positive_yields_with_non_par_redemption() {
    // Settle Feb 29, 2024. The odd first coupon runs from Nov 30 to Aug 31,
    // the odd last from Aug 31 to May 31. Both pay 1.5 coupons of interest,
    // with half a coupon accrued on the first bond and one on the second.
    let first = 4.5 / 1.04 + 101.0 / (1.04 * 1.04) - 1.5;
    let last = 102.5 / 1.02 - 3.0;
    revalue(
        Number(0.0),
        Number(0.08),
        4,
        &[
            ("A1", "DATE(2024,2,29)", 45351.0, 45351.0),
            (
                "B1",
                "ODDFPRICE(A1,45716,45260,45535,6%,Terms!A1,98,2,1)",
                104.0,
                first,
            ),
            (
                "B2",
                "ODDFYIELD(A1,45716,45260,45535,6%,B1,98,2,1)",
                0.0,
                0.08,
            ),
            (
                "C1",
                "ODDLPRICE(A1,45443,45169,6%,Terms!A1,98,2,1)",
                99.5,
                last,
            ),
            ("C2", "ODDLYIELD(A1,45443,45169,6%,C1,98,2,1)", 0.0, 0.08),
        ],
    );
}

#[test]
fn discount_and_maturity_quotes_extend_from_a_quarter_to_a_leap_year() {
    // Jan 1 settlement, 90 then 366 actual days to maturity. The security
    // paying interest at maturity was issued 30 days earlier (0.50 accrued).
    let short = 0.99;
    let long: f64 = 1.0 - 0.04 * 366.0 / 360.0;
    let short_yield = 0.04 / short;
    let long_yield = 0.04 / long;
    revalue(
        Date(ExcelDate::from_ymd(2024, 3, 31).unwrap()),
        Date(ExcelDate::from_ymd(2025, 1, 1).unwrap()),
        11,
        &[
            ("A1", "DATE(2024,1,1)", 45292.0, 45292.0),
            ("B1", "PRICEDISC(A1,Terms!A1,4%,100,2)", 99.0, 100.0 * long),
            ("B2", "DISC(A1,Terms!A1,B1,100,2)", 0.04, 0.04),
            (
                "B3",
                "YIELDDISC(A1,Terms!A1,B1,100,2)",
                short_yield,
                long_yield,
            ),
            ("B4", "RECEIVED(A1,Terms!A1,B1,B2,2)", 100.0, 100.0),
            (
                "B5",
                "INTRATE(A1,Terms!A1,B1,B4,2)",
                short_yield,
                long_yield,
            ),
            ("C1", "ACCRINTM(A1,Terms!A1,6%,,2)", 15.0, 61.0),
            (
                "C2",
                "PRICEMAT(A1,Terms!A1,45262,6%,4%,2)",
                102.0 / 1.01 - 0.5,
                106.6 / (1.0 + 0.04 * 366.0 / 360.0) - 0.5,
            ),
            ("C3", "YIELDMAT(A1,Terms!A1,45262,6%,C2,2)", 0.04, 0.04),
            ("D1", "TBILLPRICE(A1,Terms!A1,B2)", 99.0, 100.0 * long),
            ("D2", "TBILLYIELD(A1,Terms!A1,D1)", short_yield, long_yield),
            (
                "D3",
                "TBILLEQ(A1,Terms!A1,B2)",
                short_yield * 365.0 / 360.0,
                2.0 * (1.0 / long.sqrt() - 1.0),
            ),
        ],
    );
}

#[test]
fn invalid_frequency_propagates_through_quotes_and_recovers_after_correction() {
    let mut book = Workbook::new();
    for (addr, formula) in [
        ("B1", "PRICE(45351,45535,6%,6%,100,A1,1)"),
        ("B2", "YIELD(45351,45535,6%,B1,100,2,1)"),
        ("B3", "MDURATION(45351,45535,6%,B2,2,1)"),
        // One payment of 103 cannot support a price of 104 at nonnegative yield.
        ("C1", "YIELD(45351,45535,6%,104,100,2,1)"),
    ] {
        book.set_formula(0, a1(addr), formula).unwrap();
    }
    for (input, literal) in [
        (Number(3.0), "#NUM!"),
        (Text("monthly".into()), "#VALUE!"),
        (Error("#N/A".into()), "#N/A"),
    ] {
        book.set_cell_value(0, a1("A1"), input).unwrap();
        book.recalculate_incremental().unwrap();
        let saved = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        for addr in ["B1", "B2", "B3"] {
            let expected = Error(literal.into());
            assert_eq!(book.evaluate_cell(0, a1(addr)).unwrap(), expected, "{addr}");
            assert_eq!(
                saved.effective_value(0, a1(addr)),
                Some(&expected),
                "{addr}"
            );
        }
    }
    book.set_cell_value(0, a1("A1"), Number(2.0)).unwrap();
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 3);
    check_number(&book, "B1", 100.0);
    check_number(&book, "B2", 0.06);
    check_number(&book, "B3", 0.5 / 1.03);
    assert_eq!(
        book.effective_value(0, a1("C1")),
        Some(&Error("#NUM!".into()))
    );
}
