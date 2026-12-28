//! X04 (#1083) through worksheet formulas, live spills and XLSX caches.

mod support;

use setjoin_spreadsheet::{CellValue, CellValue::Number, Workbook};
use support::a1;

fn error(literal: &str) -> CellValue {
    CellValue::Error(literal.into())
}

fn scalar(formula: &str, expected: CellValue) {
    let mut book = Workbook::new();
    book.set_formula(0, a1("D1"), formula).expect(formula);
    book.recalculate().expect(formula);
    assert_eq!(
        book.effective_value(0, a1("D1")),
        Some(&expected),
        "{formula}"
    );
    assert!(book.spill_ranges(0).is_empty(), "{formula}");
}

#[test]
fn integer_limit_applies_to_operands_and_derived_totals() {
    // Each valid binomial reduces by symmetry to choosing one item.
    let last = Number(9_007_199_254_740_991.0);
    for formula in [
        "COMBIN(9007199254740991,9007199254740990)",
        "_xlfn.COMBINA(2,9007199254740990)",
        "MULTINOMIAL(9007199254740990,1)",
    ] {
        scalar(formula, last.clone());
    }
    for formula in [
        "COMBIN(9007199254740992,0)",
        "COMBINA(2,9007199254740991)",
        "MULTINOMIAL(9007199254740991,1)",
        "COMBIN(-0.25,0)",
        "FACT(-0.25)",
        "FACTDOUBLE(-1.01)",
    ] {
        scalar(formula, error("#NUM!"));
    }
    scalar("FACTDOUBLE(-0.75)", Number(1.0));
    scalar("FACTDOUBLE(8.99)", Number(384.0));
}

#[test]
fn integer_aggregates_consume_the_last_allowed_argument() {
    for (name, repeated, tail, expected) in [
        ("GCD", "6", "12,8", 2.0),
        ("LCM", "6", "4,5", 60.0),
        ("MULTINOMIAL", "0", "2,3", 10.0),
    ] {
        let prefix = [repeated; 253].join(",");
        scalar(&format!("{name}({prefix},{tail})"), Number(expected));
        scalar(&format!("{name}({prefix},{tail},1)"), error("#VALUE!"));
    }
}

fn check_product(book: &Workbook, entries: [f64; 6], series: f64) {
    let range = book.spill_range(0, a1("E1")).expect("matrix product");
    assert_eq!((range.rows, range.cols, range.end), (2, 3, a1("G2")));
    for (addr, value) in ["E1", "F1", "G1", "E2", "F2", "G2"]
        .into_iter()
        .zip(entries)
    {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(&Number(value)),
            "{addr}"
        );
    }
    assert_eq!(book.effective_value(0, a1("I1")), Some(&Number(series)));
}

#[test]
fn combinatorial_coefficients_feed_a_rectangular_spill_and_row_major_series() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(3.0)).unwrap();
    for (addr, formula) in [
        ("B1", "COMBIN(A1,2)"),
        ("C1", "_xlfn.COMBINA(A1,2)"),
        ("B2", "FACT(A1)"),
        ("C2", "FACTDOUBLE(A1)"),
        ("E1", "MMULT(B1:C2,{1,2,0;0,1,1})"),
        ("I1", "SERIESSUM(2,0,1,E1#)"),
    ] {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    book.recalculate().unwrap();
    check_product(&book, [3., 12., 6., 6., 15., 3.], 435.);

    // A failed combination invalidates the product, then E1# loses its target.
    book.set_cell_value(0, a1("A1"), Number(1.0)).unwrap();
    book.recalculate_incremental().unwrap();
    assert!(book.spill_ranges(0).is_empty());
    for addr in ["B1", "E1"] {
        assert_eq!(book.effective_value(0, a1(addr)), Some(&error("#NUM!")));
    }
    for addr in ["F1", "G1", "E2", "F2", "G2"] {
        assert_eq!(book.effective_value(0, a1(addr)), None, "{addr}");
    }
    assert_eq!(book.effective_value(0, a1("I1")), Some(&error("#REF!")));

    book.set_cell_value(0, a1("A1"), Number(4.0)).unwrap();
    book.recalculate_incremental().unwrap();
    let rebuilt = [6., 22., 10., 24., 56., 8.];
    check_product(&book, rebuilt, 1434.);
    let mut saved = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    assert_eq!(saved.effective_value(0, a1("I1")), Some(&Number(1434.)));
    saved.recalculate().unwrap();
    check_product(&saved, rebuilt, 1434.);
}

#[test]
fn scaled_pivot_threshold_distinguishes_near_singular_inputs() {
    let mut book = Workbook::new();
    for addr in ["A1", "B1", "A2"] {
        book.set_cell_value(0, a1(addr), Number(1.0)).unwrap();
    }
    book.set_formula(0, a1("D1"), "MDETERM(A1:B2)").unwrap();
    book.set_formula(0, a1("E1"), "MINVERSE(A1:B2)").unwrap();
    let delta = 2.0 * f64::EPSILON;
    book.set_cell_value(0, a1("B2"), Number(1.0 + delta))
        .unwrap();
    book.recalculate().unwrap();
    assert_eq!(book.effective_value(0, a1("D1")), Some(&Number(0.0)));
    assert_eq!(book.effective_value(0, a1("E1")), Some(&error("#NUM!")));
    assert!(book.spill_ranges(0).is_empty());

    // Powers of two make both the tiny determinant and the inverse exact.
    let det = 2.0 * delta;
    book.set_cell_value(0, a1("B2"), Number(1.0 + det)).unwrap();
    book.recalculate_incremental().unwrap();
    assert_eq!(book.effective_value(0, a1("D1")), Some(&Number(det)));
    let q = 1.0 / det;
    for (addr, value) in [("E1", q + 1.0), ("F1", -q), ("E2", -q), ("F2", q)] {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(&Number(value)),
            "{addr}"
        );
    }
}

#[test]
fn matrix_shape_errors_precede_the_axis_limit() {
    scalar("MDETERM(_xlfn.MUNIT(100.9))", Number(1.0));
    scalar("MMULT(SEQUENCE(1,100),SEQUENCE(100,1,1,0))", Number(5050.0));
    scalar("MMULT(SEQUENCE(1,101),SEQUENCE(101))", error("#NUM!"));
    scalar("MMULT(SEQUENCE(1,101),SEQUENCE(100))", error("#VALUE!"));
    // A 101-square blank range must fail before numeric entry validation.
    scalar("MINVERSE(A2:CW102)", error("#NUM!"));
    scalar("MINVERSE(SEQUENCE(101,100))", error("#VALUE!"));
}

#[test]
fn dense_input_limit_counts_positions_even_for_sparse_ranges() {
    scalar(
        "SERIESSUM(1,0,1,SEQUENCE(256,256))",
        Number(2_147_516_416.0),
    );
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), error("#N/A")).unwrap();
    book.set_cell_value(0, a1("B65536"), Number(3.0)).unwrap();
    book.set_cell_value(0, a1("C65536"), Number(4.0)).unwrap();
    let cases = [
        ("D1", "SERIESSUM(1,0,1,A1:A65536)", error("#N/A")),
        ("D2", "SERIESSUM(1,0,1,A1:A65537)", error("#VALUE!")),
        ("D3", "SUMX2MY2(B1:B65536,C1:C65536)", Number(-7.0)),
        ("D4", "SUMX2PY2(B1:B65536,C1:C65536)", Number(25.0)),
        ("D5", "SUMXMY2(B1:B65536,C1:C65536)", Number(1.0)),
        ("D6", "SUMXMY2(B1:B65537,C1:C65537)", error("#VALUE!")),
        ("D7", "SUMXMY2(B1:B65536,C1:C65537)", error("#N/A")),
    ];
    for &(addr, formula, _) in &cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    book.recalculate().unwrap();
    for (addr, formula, expected) in cases {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(&expected),
            "{formula}"
        );
    }
}

#[test]
fn later_series_terms_can_cross_the_domain_or_overflow() {
    scalar("SERIESSUM(0,1,-1,{7,11})", Number(11.0));
    scalar("SERIESSUM(0,1,-1,{7,11,0})", error("#DIV/0!"));
    scalar("SERIESSUM(-4,2,-0.5,{1,2})", error("#NUM!"));
    scalar("SERIESSUM(1,0,1E308,{1,2,3})", error("#NUM!"));
    scalar("SERIESSUM(2,0,1,{1,1E308})", error("#NUM!"));
    scalar("SERIESSUM(1,0,1,{1E308,1E308,-1E308})", error("#NUM!"));
    scalar("SUMX2PY2(1E154,1E154)", error("#NUM!"));
    scalar("SUMXMY2(1E154,1E154)", Number(0.0));
}
