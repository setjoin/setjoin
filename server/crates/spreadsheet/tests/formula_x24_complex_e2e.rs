//! X24 (#1098) engineering formulas across cell edits and XLSX cache boundaries.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use std::f64::consts::{LN_10, LN_2, PI};
use support::a1;
use CellValue::{Empty, Error, Number, Text};

fn calculate(book: &mut Workbook, formulas: &[(&str, &str)]) {
    for &(addr, formula) in formulas {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let report = book.recalculate().unwrap();
    assert!(!report.has_cycles());
    assert_eq!(report.recalculated, formulas.len());
}

fn reopen(book: &Workbook) -> Workbook {
    let bytes = book.to_bytes().unwrap();
    let saved = Workbook::from_bytes(&bytes).unwrap();
    for (addr, cell) in book.sheets()[0].cells() {
        if let Some(formula) = &cell.formula {
            let stored = saved.cell(0, addr).unwrap();
            assert_eq!(stored.formula.as_ref(), Some(formula), "{addr:?}");
            assert_eq!(stored.cached, cell.cached, "{formula}");
        }
    }
    saved
}

fn result(book: &Workbook, addr: &str) -> CellValue {
    let value = book.evaluate_cell(0, a1(addr)).expect(addr);
    let cell = book.cell(0, a1(addr)).expect(addr);
    assert_eq!(
        cell.cached.as_ref(),
        Some(&value),
        "{addr} {:?}",
        cell.formula
    );
    value
}

fn near(book: &Workbook, addr: &str, expected: f64) {
    let value = result(book, addr);
    let Number(actual) = value else {
        panic!("{addr} expected a number, got {value:?}");
    };
    assert!(
        (actual - expected).abs() <= expected.abs() * 1e-14,
        "{addr} expected {expected:e}, got {actual:e}"
    );
}

#[test]
fn complementary_tail_survives_complex_text_when_erf_rounds_to_one() {
    const ERFC_9: f64 = 4.13703174651381e-37;
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(9.0)).unwrap();
    calculate(
        &mut book,
        &[
            ("B1", "_xlfn.Erf.Precise(A1)"),
            ("B2", "_xlfn.erfc.precise(A1)"),
            ("B3", "ERF(1,A1)"),
            ("B4", "ERFC(-A1)"),
            ("C1", r#"COMPLEX(B1,B2,"j")"#),
            ("C2", "IMAGINARY(C1)"),
        ],
    );
    let saved = reopen(&book);
    assert_eq!(result(&saved, "B1"), Number(1.0));
    near(&saved, "B2", ERFC_9);
    near(&saved, "B3", 0.15729920705028513);
    assert_eq!(result(&saved, "B4"), Number(2.0));
    near(&saved, "C2", ERFC_9);

    book.set_cell_value(0, a1("A1"), Number(-9.0)).unwrap();
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 6);
    assert_eq!(result(&book, "C1"), Text("-1+2j".into()));
    assert_eq!(result(&book, "C2"), Number(2.0));
    near(&book, "B3", -1.8427007929497148);
    near(&book, "B4", ERFC_9);
}

#[test]
fn bessel_pairs_preserve_odd_parity_and_propagate_domain_errors() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(2.5)).unwrap();
    book.set_cell_value(0, a1("A2"), Number(3.75)).unwrap();
    calculate(
        &mut book,
        &[
            ("B1", "COMPLEX(BESSELI(A1,A2),_xlfn.BESSELJ(A1,A2))"),
            ("B2", "COMPLEX(BESSELK(A1,A2),BESSELY(A1,A2))"),
            ("C1", "IMREAL(B1)"),
            ("C2", "IMAGINARY(B1)"),
            ("C3", "IMREAL(B2)"),
            ("C4", "IMAGINARY(B2)"),
        ],
    );
    // Order 3 at x = 2.5, from the I/J series and real K/Y integrals.
    let saved = reopen(&book);
    near(&saved, "C1", 0.4743704087780356);
    near(&saved, "C2", 0.21660039103911352);
    near(&saved, "C3", 0.2682271463934492);
    near(&saved, "C4", -0.756055496753671);

    book.set_cell_value(0, a1("A1"), Number(-2.5)).unwrap();
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 6);
    near(&book, "C1", -0.4743704087780356);
    near(&book, "C2", -0.21660039103911352);
    for addr in ["B2", "C3", "C4"] {
        assert_eq!(result(&book, addr), Error("#NUM!".into()), "{addr}");
    }

    book.set_cell_value(0, a1("A1"), Number(2.5)).unwrap();
    for order in [-0.25, 100_001.0] {
        book.set_cell_value(0, a1("A2"), Number(order)).unwrap();
        book.recalculate_incremental().unwrap();
        for addr in ["B1", "B2", "C1", "C2", "C3", "C4"] {
            assert_eq!(result(&book, addr), Error("#NUM!".into()), "{addr}");
        }
    }
}

#[test]
fn cross_sheet_range_skips_blanks_and_recovers_from_invalid_operands() {
    let mut book = Workbook::new();
    let inputs = book.add_sheet("Inputs").unwrap();
    for (addr, text) in [("A1", "1+j"), ("A3", "1-j")] {
        book.set_cell_value(inputs, a1(addr), Text(text.into()))
            .unwrap();
    }
    calculate(
        &mut book,
        &[
            ("B1", "IMSUM(Inputs!A1:A3)"),
            ("B2", "IMPRODUCT(Inputs!A1:A3)"),
            ("B3", "IMPRODUCT(Inputs!A1,Inputs!A2,Inputs!A3)"),
            ("B4", "IMDIV(B2,B1)"),
            ("B5", "IMCONJUGATE(Inputs!A1)"),
        ],
    );
    for (addr, expected) in [("B1", "2"), ("B2", "2"), ("B3", "0"), ("B4", "1")] {
        assert_eq!(result(&book, addr), Text(expected.into()), "{addr}");
    }

    for (input, expected) in [
        (Text("i".into()), "#VALUE!"),
        (Text("2e-j".into()), "#NUM!"),
        (Error("#N/A".into()), "#N/A"),
    ] {
        book.set_cell_value(inputs, a1("A2"), input).unwrap();
        let report = book.recalculate_incremental().unwrap();
        assert_eq!((report.dirty, report.recalculated), (4, 4));
        let saved = reopen(&book);
        for addr in ["B1", "B2", "B3", "B4"] {
            assert_eq!(result(&saved, addr), Error(expected.into()), "{addr}");
        }
        assert_eq!(result(&saved, "B5"), Text("1-j".into()));
    }

    book.set_cell_value(inputs, a1("A2"), Text("2e+0j".into()))
        .unwrap();
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 4);
    let saved = reopen(&book);
    for (addr, expected) in [("B1", "2+2j"), ("B2", "4j"), ("B3", "4j"), ("B4", "1+j")] {
        assert_eq!(result(&saved, addr), Text(expected.into()), "{addr}");
    }
    book.set_cell_value(inputs, a1("A2"), Empty).unwrap();
    book.recalculate_incremental().unwrap();
    assert_eq!(result(&book, "B2"), Text("2".into()));
    assert_eq!(result(&book, "B3"), Text("0".into()));
}

#[test]
fn aggregate_argument_limit_counts_a_range_once() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Text("j".into())).unwrap();
    book.set_cell_value(0, a1("A2"), Number(2.0)).unwrap();
    let args = "1,".repeat(254);
    calculate(
        &mut book,
        &[
            ("B1", &format!("IMSUM({args}A1:A2)")),
            ("B2", &format!("IMPRODUCT({args}A1:A2)")),
            ("C1", &format!("IMSUM({args}A1,A2)")),
            ("C2", &format!("IMPRODUCT({args}A1,A2)")),
        ],
    );
    let saved = reopen(&book);
    assert_eq!(result(&saved, "B1"), Text("256+j".into()));
    assert_eq!(result(&saved, "B2"), Text("2j".into()));
    for addr in ["C1", "C2"] {
        assert_eq!(result(&saved, addr), Error("#VALUE!".into()));
    }
}

#[test]
fn negative_real_axis_uses_the_positive_principal_angle_even_with_negative_zero() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Text("-4-0j".into()))
        .unwrap();
    calculate(
        &mut book,
        &[
            ("B1", "IMARGUMENT(A1)"),
            ("B2", "IMSQRT(A1)"),
            ("B3", "IMPOWER(A1,0.5)"),
            ("B4", "IMLN(A1)"),
            ("C1", "IMAGINARY(B4)"),
            ("C2", "IMAGINARY(IMLOG2(A1))"),
            ("C3", "IMAGINARY(IMLOG10(A1))"),
            ("C4", "IMABS(IMSUB(IMEXP(B4),A1))"),
        ],
    );
    let saved = reopen(&book);
    for addr in ["B2", "B3"] {
        assert_eq!(result(&saved, addr), Text("2j".into()));
    }
    for (addr, expected) in [
        ("B1", PI),
        ("C1", PI),
        ("C2", PI / LN_2),
        ("C3", PI / LN_10),
    ] {
        near(&saved, addr, expected);
    }
    assert!(matches!(result(&saved, "C4"), Number(n) if (0.0..=5e-14).contains(&n)));

    book.set_cell_value(0, a1("A1"), Text("-3-4j".into()))
        .unwrap();
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 8);
    near(&book, "B1", -2.214297435588181);
    near(&book, "C1", -2.214297435588181);
    for addr in ["B2", "B3"] {
        assert_eq!(result(&book, addr), Text("1-2j".into()));
    }
}

#[test]
fn imaginary_axis_rotates_trigonometric_and_hyperbolic_components() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Text("2j".into())).unwrap();
    calculate(
        &mut book,
        &[
            ("B1", "IMAGINARY(IMSIN(A1))"),
            ("B2", "IMREAL(IMCOS(A1))"),
            ("B3", "IMAGINARY(IMTAN(A1))"),
            ("B4", "IMAGINARY(IMCOT(A1))"),
            ("B5", "IMAGINARY(IMCSC(A1))"),
            ("B6", "IMREAL(IMSEC(A1))"),
            ("C1", "IMAGINARY(IMSINH(A1))"),
            ("C2", "IMREAL(IMCOSH(A1))"),
            ("C3", "IMAGINARY(IMCSCH(A1))"),
            ("C4", "IMREAL(IMSECH(A1))"),
        ],
    );
    let saved = reopen(&book);
    let x = 2.0_f64;
    for (addr, expected) in [
        ("B1", x.sinh()),
        ("B2", x.cosh()),
        ("B3", x.tanh()),
        ("B4", -x.tanh().recip()),
        ("B5", -x.sinh().recip()),
        ("B6", x.cosh().recip()),
        ("C1", x.sin()),
        ("C2", x.cos()),
        ("C3", -x.sin().recip()),
        ("C4", x.cos().recip()),
    ] {
        near(&saved, addr, expected);
    }

    // The quotients stay finite even when the individual terms overflow.
    book.set_cell_value(0, a1("A1"), Text("-1000j".into()))
        .unwrap();
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 10);
    for addr in ["B1", "B2"] {
        assert_eq!(result(&book, addr), Error("#NUM!".into()));
    }
    assert_eq!(result(&book, "B3"), Number(-1.0));
    assert_eq!(result(&book, "B4"), Number(1.0));
}
