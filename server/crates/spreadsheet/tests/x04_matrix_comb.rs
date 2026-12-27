//! Synthetic X04 cases. Expected values are independent arithmetic examples.
//! Scalar errors and shapes are exact. For each numeric function use 1e-12
//! absolute and relative tolerance, including every entry of a spill.

mod support;

use setjoin_spreadsheet::{CellAddr, CellFormat, CellValue, Error, Workbook};
use support::{a1, replace_part_text};

fn close(actual: Option<&CellValue>, expected: f64, label: &str) {
    let Some(CellValue::Number(x)) = actual else {
        panic!("{label}: expected number {expected}, got {actual:?}");
    };
    assert!(
        (x - expected).abs() <= 1e-12 + 1e-12 * expected.abs(),
        "{label}: expected {expected}, got {x}"
    );
}

fn check_array(wb: &Workbook, anchor: &str, rows: u32, cols: u32, values: &[f64]) {
    let start = a1(anchor);
    let range = wb.spill_range(0, start).expect("spill");
    assert_eq!((range.rows, range.cols), (rows, cols), "{anchor}");
    assert_eq!(values.len(), (rows * cols) as usize);
    for r in 0..rows {
        for c in 0..cols {
            let cell = CellAddr::new(start.row() + r, start.column() + c).unwrap();
            close(
                wb.effective_value(0, cell),
                values[(r * cols + c) as usize],
                &cell.to_string(),
            );
        }
    }
}

// Input A1 changes from 3 to 4. Every function depends on that edit.
// The two expected numbers are the scalar result or top-left entry.
const CASES: [(&str, &str, f64, f64); 15] = [
    ("D1", "MDETERM(A1:B2)", 4.0, 6.0),
    ("D4", "MINVERSE(A1:B2)", 0.5, 1.0 / 3.0),
    ("D7", "MMULT(A1:B2,{1;2})", 7.0, 8.0),
    ("D10", "MUNIT(A1)", 1.0, 1.0),
    ("D15", "COMBIN(A1,2)", 3.0, 6.0),
    ("D16", "COMBINA(A1,2)", 6.0, 10.0),
    ("D17", "FACT(A1)", 6.0, 24.0),
    ("D18", "FACTDOUBLE(A1)", 3.0, 8.0),
    ("D19", "GCD(A1,6)", 3.0, 2.0),
    ("D20", "LCM(A1,6)", 6.0, 12.0),
    ("D21", "MULTINOMIAL(A1,2)", 10.0, 15.0),
    ("D22", "SERIESSUM(A1,1,2,{1,2})", 57.0, 132.0),
    ("D23", "SUMX2MY2(A1:A2,B1:B2)", 2.0, 9.0),
    ("D24", "SUMX2PY2(A1:A2,B1:B2)", 18.0, 25.0),
    ("D25", "SUMXMY2(A1:A2,B1:B2)", 2.0, 5.0),
];

fn sample() -> Workbook {
    let mut wb = Workbook::with_sheet_name("Cases").unwrap();
    for (cell, x) in [("A1", 3.0), ("A2", 1.0), ("B1", 2.0), ("B2", 2.0)] {
        wb.set_cell_value(0, a1(cell), CellValue::Number(x))
            .unwrap();
    }
    for (cell, formula, _, _) in CASES {
        wb.set_formula(0, a1(cell), formula).unwrap();
    }
    wb.set_formula(0, a1("J1"), "MMULT(A1:B2,D4#)").unwrap();
    wb.set_formula(0, a1("J5"), "SUM(D10#)").unwrap();
    wb
}

fn check_sample(wb: &Workbook, edited: bool) {
    for (cell, formula, before, after) in CASES {
        close(
            wb.effective_value(0, a1(cell)),
            if edited { after } else { before },
            formula,
        );
    }
    assert_eq!(wb.spill_ranges(0).len(), 4);
    check_array(wb, "J1", 2, 2, &[1.0, 0.0, 0.0, 1.0]);
    if edited {
        check_array(
            wb,
            "D4",
            2,
            2,
            &[1.0 / 3.0, -1.0 / 3.0, -1.0 / 6.0, 2.0 / 3.0],
        );
        check_array(wb, "D7", 2, 1, &[8.0, 5.0]);
        check_array(
            wb,
            "D10",
            4,
            4,
            &[
                1., 0., 0., 0., 0., 1., 0., 0., 0., 0., 1., 0., 0., 0., 0., 1.,
            ],
        );
    } else {
        check_array(wb, "D4", 2, 2, &[0.5, -0.5, -0.25, 0.75]);
        check_array(wb, "D7", 2, 1, &[7.0, 5.0]);
        check_array(wb, "D10", 3, 3, &[1., 0., 0., 0., 1., 0., 0., 0., 1.]);
    }
    close(
        wb.effective_value(0, a1("J5")),
        if edited { 4.0 } else { 3.0 },
        "SUM(D10#)",
    );
}

fn poison(bytes: &[u8]) -> Workbook {
    let bytes = replace_part_text(bytes, "xl/worksheets/sheet1.xml", |xml| {
        let doc = roxmltree::Document::parse(xml).unwrap();
        let mut patched = xml.to_owned();
        for cell in doc.descendants().filter(|n| n.has_tag_name("c")).rev() {
            if cell.children().any(|n| n.has_tag_name("f")) {
                let v = cell.children().find(|n| n.has_tag_name("v")).unwrap();
                patched.replace_range(v.range(), "<v>-987654</v>");
            }
        }
        patched
    });
    let wb = Workbook::from_bytes(&bytes).unwrap();
    for (cell, formula, _, _) in CASES {
        assert_eq!(
            wb.cell(0, a1(cell)).unwrap().cached,
            Some(CellValue::Number(-987654.0)),
            "{formula}"
        );
    }
    wb
}

#[test]
fn all_functions_recompute_clean_and_poisoned_packages_after_edit_and_reopen() {
    let mut clean = sample();
    clean.recalculate().unwrap();
    check_sample(&clean, false);
    let poisoned = poison(&clean.to_bytes().unwrap());
    assert_eq!(
        poisoned.evaluate_cell(0, a1("D17")).unwrap(),
        CellValue::Number(6.0)
    );
    for mut wb in [clean, poisoned] {
        wb.recalculate_incremental().unwrap();
        check_sample(&wb, false);
        wb.set_cell_value(0, a1("A1"), CellValue::Number(4.0))
            .unwrap();
        let report = wb.recalculate_incremental().unwrap();
        assert!(!report.has_cycles());
        assert_eq!(report.recalculated, 17);
        check_sample(&wb, true);
        wb.recalculate().unwrap();
        check_sample(&wb, true);
        let mut reopened = Workbook::from_bytes(&wb.to_bytes().unwrap()).unwrap();
        for (cell, formula, _, after) in CASES {
            close(
                reopened.cell(0, a1(cell)).unwrap().cached.as_ref(),
                after,
                formula,
            );
        }
        reopened.recalculate().unwrap();
        check_sample(&reopened, true);

        // Every X04 function propagates the source error. Old ghosts disappear.
        reopened
            .set_cell_value(0, a1("A1"), CellValue::Error("#DIV/0!".into()))
            .unwrap();
        reopened.recalculate_incremental().unwrap();
        assert!(reopened.spill_ranges(0).is_empty());
        let mut saved = Workbook::from_bytes(&reopened.to_bytes().unwrap()).unwrap();
        saved.recalculate().unwrap();
        for (cell, formula, _, _) in CASES {
            for book in [&reopened, &saved] {
                assert_eq!(
                    book.effective_value(0, a1(cell)),
                    Some(&CellValue::Error("#DIV/0!".into())),
                    "{formula}"
                );
            }
        }
    }
}

fn result(formula: &str) -> CellValue {
    let mut wb = Workbook::with_sheet_name("Cases").unwrap();
    wb.set_formula(0, a1("XFD1"), formula).unwrap();
    wb.evaluate_cell(0, a1("XFD1")).unwrap()
}

fn errors(literal: &str, formulas: &[&str]) {
    for formula in formulas {
        assert_eq!(
            result(formula),
            CellValue::Error(literal.into()),
            "{formula}"
        );
    }
}

fn numbers(cases: &[(&str, f64)]) {
    for &(formula, expected) in cases {
        close(Some(&result(formula)), expected, formula);
    }
}

#[test]
fn singular_matrices_have_zero_determinant_and_no_inverse() {
    for input in ["{0}", "{0,0;0,0}", "{1,2;2,4}", "{1,2,3;4,5,6;7,8,9}"] {
        assert_eq!(
            result(&format!("MDETERM({input})")),
            CellValue::Number(0.0),
            "{input}"
        );
        errors("#NUM!", &[&format!("MINVERSE({input})")]);
    }
}

#[test]
fn invalid_matrix_dimensions_take_precedence_over_resource_limits() {
    errors(
        "#VALUE!",
        &[
            "MUNIT(0)",
            "MUNIT(-1)",
            "MUNIT(0.5)",
            "MDETERM(A:A)",
            "MINVERSE(A:A)",
            "MMULT(A:A,{1;2})",
            "MMULT(1,A:A)",
        ],
    );
}

#[test]
fn pivoting_rectangular_products_spill_consumers_and_dimension_bounds() {
    let mut wb = Workbook::with_sheet_name("Matrices").unwrap();
    wb.set_formula(0, a1("A1"), "MINVERSE({0,2;4,1})").unwrap();
    wb.set_formula(0, a1("A4"), "MMULT({0,2;4,1},A1#)").unwrap();
    wb.set_formula(0, a1("D1"), "MMULT({1,2;3,4},{1,2,3;4,5,6})")
        .unwrap();
    wb.set_formula(0, a1("D5"), "_xlfn.MUNIT(2.9)").unwrap();
    wb.set_formula(
        0,
        a1("H1"),
        "MMULT({1,2,3;0,1,4;5,6,0},MINVERSE({1,2,3;0,1,4;5,6,0}))",
    )
    .unwrap();
    wb.recalculate().unwrap();
    check_array(&wb, "A1", 2, 2, &[-0.125, 0.25, 0.5, 0.0]);
    check_array(&wb, "A4", 2, 2, &[1., 0., 0., 1.]);
    check_array(&wb, "D1", 2, 3, &[9., 12., 15., 19., 26., 33.]);
    check_array(&wb, "D5", 2, 2, &[1., 0., 0., 1.]);
    check_array(&wb, "H1", 3, 3, &[1., 0., 0., 0., 1., 0., 0., 0., 1.]);

    numbers(&[
        ("MDETERM({0,2;4,1})", -8.0),
        ("MDETERM({1,2,3;0,1,4;5,6,0})", 1.0),
        ("MDETERM({-7})", -7.0),
        ("MINVERSE({0.25})", 4.0),
        ("MINVERSE({1E-20})", 1e20),
        ("MDETERM({1,1E20;0,2})", 2.0),
        ("MMULT({1,2,3},{4;5;6})", 32.0),
        ("MUNIT(1)", 1.0),
        ("SUM(MUNIT(100))", 100.0),
    ]);
    errors(
        "#NUM!",
        &[
            "MUNIT(101)",
            "MUNIT(1E300)",
            "MINVERSE(A1:CZ104)",
            "MDETERM(A1:CZ104)",
            "MMULT(A:A,1)",
            "MMULT(1,A1:CZ1)",
            "MMULT(1E300,1E300)",
            "MDETERM({1E300,0;0,1E300})",
            "MINVERSE(1E-310)",
        ],
    );
    errors(
        "#VALUE!",
        &[
            "MDETERM({1,2})",
            "MINVERSE({1;2})",
            "MMULT({1,2},{1,2})",
            "MMULT({TRUE},2)",
            "MDETERM({\"2\"})",
            "MINVERSE(A1:B2)",
            "MUNIT(\"bad\")",
            "MINVERSE({})",
            "MMULT(1)",
            "MDETERM()",
            "MUNIT(2,1)",
        ],
    );
    errors(
        "#REF!",
        &[
            "MMULT({1,#REF!},{1;2})",
            "MINVERSE({1,2;#REF!,4})",
            "MDETERM(#REF!)",
        ],
    );
}

#[test]
fn repeated_matrix_work_exhausts_the_budget_without_publishing_results() {
    let mut wb = Workbook::with_sheet_name("Bounded").unwrap();
    wb.set_formula(0, a1("A1"), "FACT(3)").unwrap();
    wb.set_formula(
        0,
        a1("A2"),
        "IFERROR(SUM(MINVERSE(MINVERSE(MUNIT(100)))),0)",
    )
    .unwrap();
    assert!(matches!(wb.recalculate(), Err(Error::LimitExceeded(_))));
    assert!(wb.cell(0, a1("A1")).unwrap().cached.is_none());
    assert!(wb.cell(0, a1("A2")).unwrap().cached.is_none());
}

#[test]
fn combinations_factorials_and_multinomials_truncate_and_stop_at_overflow() {
    numbers(&[
        ("COMBIN(0,0)", 1.0),
        ("COMBIN(5.8,2.9)", 10.0),
        ("COMBIN(1000000,999998)", 499999500000.0),
        ("COMBIN(1029,514)", 1.4298206864989018e308),
        ("COMBINA(0,0)", 1.0),
        ("COMBINA(2.9,4.1)", 5.0),
        ("_xlfn.combina(3,0)", 1.0),
        ("FACT(0)", 1.0),
        ("FACT(5.9)", 120.0),
        ("FACT(170)", 7.257415615307999e306),
        ("FACTDOUBLE(-1)", 1.0),
        ("FACTDOUBLE(0)", 1.0),
        ("FACTDOUBLE(7.9)", 105.0),
        ("FACTDOUBLE(300)", 8.154414069380588e307),
        ("MULTINOMIAL(0,0)", 1.0),
        ("MULTINOMIAL({2.5,3},4)", 1260.0),
        ("MULTINOMIAL(1000000,1)", 1000001.0),
    ]);
    errors(
        "#NUM!",
        &[
            "COMBIN(2,3)",
            "COMBIN(-1,0)",
            "COMBIN(1030,515)",
            "COMBIN(1E12,1E6)",
            "COMBINA(0,1)",
            "COMBINA(4,-1)",
            "COMBINA(1E15,1E15)",
            "FACT(-1)",
            "FACT(171)",
            "FACT(1E300)",
            "FACTDOUBLE(-2)",
            "FACTDOUBLE(301)",
            "FACTDOUBLE(1E300)",
            "MULTINOMIAL(-1,2)",
            "MULTINOMIAL(500,500,500)",
            "MULTINOMIAL(1E300)",
        ],
    );
    errors(
        "#VALUE!",
        &[
            "COMBIN(2,\"x\")",
            "COMBINA(\"x\",1)",
            "FACT(\"x\")",
            "FACTDOUBLE(\"x\")",
            "MULTINOMIAL(\"x\")",
            "MULTINOMIAL()",
            "COMBIN(1)",
            "FACT(1,2)",
        ],
    );
}

#[test]
fn gcd_and_lcm_accept_ranges_validate_every_operand_and_bound_exact_integers() {
    numbers(&[
        ("GCD(0,0)", 0.0),
        ("GCD(0,18.9,24.7)", 6.0),
        ("GCD({12,18;24,30},9)", 3.0),
        ("GCD(9007199254740991)", 9007199254740991.0),
        ("LCM({6.7,8.1},9)", 72.0),
        ("LCM(8,0,5)", 0.0),
        ("LCM(9007199254740991,9007199254740991)", 9007199254740991.0),
    ]);
    errors(
        "#NUM!",
        &[
            "GCD(-1,2)",
            "GCD(9007199254740992,2)",
            "LCM(0,-3)",
            "LCM(9007199254740992)",
            "LCM(9007199254740991,2)",
            "LCM(1E12,1000000000001)",
        ],
    );
    errors("#VALUE!", &["GCD()", "LCM()", "GCD(\"x\")", "LCM(2,\"x\")"]);
    errors(
        "#N/A",
        &["GCD(1,#N/A)", "LCM(0,#N/A)", "MULTINOMIAL({2,#N/A})"],
    );
    let mut wb = Workbook::with_sheet_name("Inputs").unwrap();
    for (cell, n) in [("A1", 4.0), ("A3", 6.0)] {
        wb.set_cell_value(0, a1(cell), CellValue::Number(n))
            .unwrap();
    }
    for (cell, formula, expected) in [
        ("B1", "GCD(A:A)", 2.0),
        ("B2", "LCM(A:A)", 0.0),
        ("B3", "MULTINOMIAL(A:A)", 210.0),
        ("B4", "LCM(A2,6)", 0.0),
        ("B5", "LCM(A2:A2,6)", 0.0),
        ("B6", "LCM(A1:A3)", 0.0),
        ("B7", "GCD(A2,6)", 6.0),
        ("B8", "MULTINOMIAL(A2,2,3)", 10.0),
        ("B9", "LCM(6,C1:C3)", 0.0),
    ] {
        wb.set_formula(0, a1(cell), formula).unwrap();
        close(
            Some(&wb.evaluate_cell(0, a1(cell)).unwrap()),
            expected,
            formula,
        );
    }
}

#[test]
fn lcm_validates_populated_cells_after_sparse_and_explicit_blanks() {
    let mut wb = Workbook::with_sheet_name("Inputs").unwrap();
    wb.set_cell_value(0, a1("A1"), CellValue::Number(4.0))
        .unwrap();
    wb.set_formula(0, a1("B1"), "LCM(A1:A3)").unwrap();
    wb.set_formula(0, a1("B2"), "LCM(A:A)").unwrap();
    for styled in [false, true] {
        if styled {
            wb.set_cell_format(0, a1("A2"), &CellFormat::general().with_bold())
                .unwrap();
        }
        for (value, expected) in [
            (CellValue::Number(6.0), CellValue::Number(0.0)),
            (
                CellValue::Error("#N/A".into()),
                CellValue::Error("#N/A".into()),
            ),
            (CellValue::Number(-1.0), CellValue::Error("#NUM!".into())),
            (
                CellValue::Text("bad".into()),
                CellValue::Error("#VALUE!".into()),
            ),
        ] {
            wb.set_cell_value(0, a1("A3"), value).unwrap();
            wb.recalculate_incremental().unwrap();
            for cell in ["B1", "B2"] {
                assert_eq!(
                    wb.effective_value(0, a1(cell)),
                    Some(&expected),
                    "{cell}, styled={styled}"
                );
            }
        }
    }
    wb.set_cell_value(0, a1("A2"), CellValue::Number(2.0))
        .unwrap();
    wb.set_cell_value(0, a1("A3"), CellValue::Number(6.0))
        .unwrap();
    wb.recalculate_incremental().unwrap();
    assert_eq!(
        wb.effective_value(0, a1("B1")),
        Some(&CellValue::Number(12.0))
    );
    assert_eq!(
        wb.effective_value(0, a1("B2")),
        Some(&CellValue::Number(0.0))
    );
}

#[test]
fn series_orders_coefficients_and_rejects_invalid_powers_or_coefficients() {
    numbers(&[
        ("SERIESSUM(2,0,1,{1,2;3,4})", 49.0),
        ("SERIESSUM(4,-1,0.5,{4,2,1})", 3.0),
        ("SERIESSUM(0,1,1,4)", 0.0),
        ("SERIESSUM(-2,1,2,{1,2})", -18.0),
    ]);
    errors(
        "#NUM!",
        &[
            "SERIESSUM(-2,0.5,1,1)",
            "SERIESSUM(1E200,2,1,2)",
            "SERIESSUM(1,0,1,{1E308,1E308})",
            "SERIESSUM(1,1E308,1E308,{1,1})",
        ],
    );
    errors("#DIV/0!", &["SERIESSUM(0,-1,1,1)"]);
    errors("#REF!", &["SERIESSUM(1,1,1,{1,#REF!})"]);
    errors(
        "#VALUE!",
        &[
            "SERIESSUM(2,1,1,{1,\"a\"})",
            "SERIESSUM(2,1,1,A1:A2)",
            "SERIESSUM(1,1,1,A:A)",
            "SERIESSUM(1,2,3)",
            "SERIESSUM(\"x\",1,1,1)",
        ],
    );
}

#[test]
fn paired_sums_skip_whole_pairs_without_compacting_sparse_references() {
    let mut wb = Workbook::with_sheet_name("Pairs").unwrap();
    for (cell, n) in [
        ("A1", 3.),
        ("B1", 4.),
        ("A2", 100.),
        ("B3", 200.),
        ("A4", 0.),
        ("B4", 2.),
    ] {
        wb.set_cell_value(0, a1(cell), CellValue::Number(n))
            .unwrap();
    }
    for (name, expected, literal) in [
        ("SUMX2MY2", -11., -7.),
        ("SUMX2PY2", 29., 25.),
        ("SUMXMY2", 5., 1.),
    ] {
        wb.set_formula(0, a1("D1"), &format!("{name}(A1:A4,B1:B4)"))
            .unwrap();
        wb.recalculate().unwrap();
        close(wb.effective_value(0, a1("D1")), expected, name);
        numbers(&[
            (
                &format!("{name}({{3,\"5\",7,TRUE}},{{4,8,FALSE,2}})"),
                literal,
            ),
            (&format!("{name}({{FALSE}},{{1}})"), 0.0),
        ]);
        errors(
            "#N/A",
            &[
                &format!("{name}({{1,2}},{{1;2}})"),
                &format!("{name}(A1:A2,B1:B3)"),
            ],
        );
        errors("#NUM!", &[&format!("{name}(1E300,1)")]);
        errors(
            "#REF!",
            &[
                &format!("{name}({{TRUE}},{{#REF!}})"),
                &format!("{name}(#REF!,1)"),
            ],
        );
        errors("#VALUE!", &[&format!("{name}(1)")]);
    }
}
