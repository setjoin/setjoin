//! X01 (#1080) synthetic worksheet matrix. All results are scalar Number
//! (finite f64) or exact Error literals. Counts, integers, rounded currency
//! and error types compare exactly. Other numeric results use 1e-12 absolute
//! or relative tolerance. Windows Excel LTSC 2024 comparison is pending.
//!
//! | Function | Locally exercised profile |
//! |---|---|
//! | SUM | signed amounts, typed literals vs references, overflow |
//! | SUMIF | operators, blanks, wildcards, A1 sum-range resizing |
//! | SUMIFS | equal shapes, blank vs zero, whole sheets, selected errors |
//! | SUMPRODUCT | positional products, empty whole sheets, non-numbers as zero |
//! | SUMSQ | scalar coercion, sparse references, overflow |
//! | ROUND | decimal half away from zero, digits -15..15 |
//! | ROUNDDOWN | toward zero, digits -15..15 |
//! | ROUNDUP | away from zero, digits -15..15 |
//! | MROUND | nearest same-sign multiple, zero and sign checks |
//! | SUBTOTAL | 1..11 and 101..111, hidden vs table-filtered |
//! | AGGREGATE | selectors 1..19, options 0..7, nested results, 255 arguments |
//!
//! Filter samples are saved table custom/value filters with hidden rows.
//! Worksheet-level AutoFilter and interactive refiltering are outside C05.

#![forbid(unsafe_code)]

mod support;

use setjoin_spreadsheet::{CellAddr, CellValue, Workbook};
use support::{a1, replace_part_text};

const SHEET: &str = "xl/worksheets/sheet1.xml";
const TABLE: &str = "xl/tables/table1.xml";

fn put(w: &mut Workbook, addr: &str, value: CellValue) {
    w.set_cell_value(0, a1(addr), value).unwrap();
}

fn amounts(w: &mut Workbook, numbers: &[f64]) {
    for (i, &n) in numbers.iter().enumerate() {
        put(w, &format!("A{}", i + 1), CellValue::Number(n));
    }
}

fn cached(w: &Workbook, addr: CellAddr) -> CellValue {
    w.cell(0, addr).unwrap().cached.clone().unwrap()
}

fn eval(w: &mut Workbook, formula: &str) -> CellValue {
    w.set_formula(0, a1("Z1"), formula).unwrap();
    w.evaluate_cell(0, a1("Z1")).unwrap()
}

fn exact(w: &mut Workbook, formula: &str, expected: f64) {
    assert_eq!(eval(w, formula), CellValue::Number(expected), "{formula}");
}

fn error(w: &mut Workbook, formula: &str, expected: &str) {
    assert_eq!(
        eval(w, formula),
        CellValue::Error(expected.into()),
        "{formula}"
    );
}

fn close(w: &mut Workbook, formula: &str, expected: f64) {
    let result = eval(w, formula);
    let CellValue::Number(n) = result else {
        panic!("{formula}: {result:?}")
    };
    assert!(
        (n - expected).abs() <= 1e-12 * expected.abs().max(1.0),
        "{formula}: {n} vs {expected}"
    );
}

#[test]
fn sum_and_sumsq_distinguish_direct_values_from_references() {
    let mut w = Workbook::new();
    amounts(&mut w, &[-4.0, 3.0]);
    put(&mut w, "A3", CellValue::Boolean(true));
    put(&mut w, "A4", CellValue::Text("9".into()));
    exact(&mut w, r#"sum(A1:A6,"4",TRUE)"#, 4.0);
    exact(&mut w, r#"SUMSQ(A:A,"4",TRUE)"#, 42.0);
    exact(&mut w, "SUMSQ({-3,4;TRUE,\"5\"})", 25.0);
    for name in ["SUM", "SUMSQ"] {
        exact(&mut w, &format!("{name}(A3,A4,A5)"), 0.0);
        error(&mut w, &format!(r#"{name}("bad")"#), "#VALUE!");
        error(&mut w, &format!("{name}()"), "#VALUE!");
        error(&mut w, &format!("{name}(1E308,1E308)"), "#NUM!");
    }
}

#[test]
fn whole_sheet_lookups_at_the_last_row_handle_an_empty_range() {
    let mut w = Workbook::new();
    let criteria = w.add_sheet("Sheet2").unwrap();
    let results = w.add_sheet("Results").unwrap();
    put(&mut w, "A1048576", CellValue::Number(5.));
    for (addr, formula) in [
        ("A1", "=SUMIFS(Sheet1!A:XFD,Sheet2!A:XFD,1)"),
        ("A2", "=SUMPRODUCT(Sheet1!A:XFD,Sheet2!A:XFD)"),
    ] {
        w.set_formula(results, a1(addr), formula).unwrap();
        assert_eq!(
            w.evaluate_cell(results, a1(addr)).unwrap(),
            CellValue::Number(0.),
            "{formula}"
        );
    }
    w.recalculate().unwrap();
    w.set_cell_value(criteria, a1("A1048576"), CellValue::Number(1.))
        .unwrap();
    assert_eq!(w.recalculate_incremental().unwrap().recalculated, 2);
    for addr in ["A1", "A2"] {
        assert_eq!(
            w.evaluate_cell(results, a1(addr)).unwrap(),
            CellValue::Number(5.)
        );
    }
}

#[test]
fn conditional_sums_distinguish_missing_cells_from_numeric_zero() {
    let mut w = Workbook::new();
    put(&mut w, "A2", CellValue::Number(0.));
    put(&mut w, "B1", CellValue::Number(10.));
    put(&mut w, "B2", CellValue::Number(20.));
    for (criterion, expected) in [
        ("0", 20.),
        ("\"=0\"", 20.),
        ("\"<>0\"", 10.),
        ("\"\"", 10.),
        ("\"<>\"", 20.),
    ] {
        exact(&mut w, &format!("SUMIF(A1:A2,{criterion},B1:B2)"), expected);
        exact(
            &mut w,
            &format!("SUMIFS(B1:B2,A1:A2,{criterion})"),
            expected,
        );
    }
}

#[test]
fn sumif_criteria_include_escapes_blank_cells_case_and_unicode() {
    let mut w = Workbook::new();
    amounts(&mut w, &[2., 4., 8., 16., 32., 64., 128., 256.]);
    for (row, text) in [
        (1, "Red"),
        (2, "red*"),
        (3, "red?"),
        (4, "red~"),
        (5, "红色"),
        (6, ""),
        (8, "REDdish"),
    ] {
        put(&mut w, &format!("B{row}"), CellValue::Text(text.into()));
    }
    for (crit, expected) in [
        ("RED", 2.),
        ("red*", 286.),
        ("Red?", 28.),
        ("red~*", 4.),
        ("red~?", 8.),
        ("red~~", 16.),
        ("红?", 32.),
        ("", 192.),
        ("<>", 318.),
        ("=r*d", 2.),
        ("<>red*", 224.),
    ] {
        exact(&mut w, &format!(r#"SUMIF(B1:B8,"{crit}",A1:A8)"#), expected);
    }
    exact(&mut w, r#"SUMIF(A1:A8,"<="&A3)"#, 14.);
    exact(&mut w, r#"SUMIF(B:B,"red*",A:A)"#, 286.);
    exact(&mut w, r#"SUMIF(B1:B8,"none",A1)"#, 0.);
    error(&mut w, r#"SUMIF(42,"*")"#, "#VALUE!");
    error(&mut w, r#"SUMIF(A1:A2,1,B1048576)"#, "#REF!");
}

#[test]
fn conditional_sums_align_sparse_cells_and_skip_unselected_errors() {
    let mut w = Workbook::new();
    amounts(&mut w, &[-12., 15., -7., 40.]);
    for row in [1, 3, 4] {
        put(&mut w, &format!("B{row}"), CellValue::Text("Paid".into()));
    }
    put(&mut w, "C2", CellValue::Number(3.));
    put(&mut w, "C3", CellValue::Number(5.));
    exact(&mut w, r#"SUMIFS(A:A,B:B,"p*",C:C,">=3")"#, -7.);
    exact(&mut w, r#"SUMIFS(A1:A4,B1:B4,"?aid",A1:A4,"<0")"#, -19.);
    exact(&mut w, r#"SUMIFS(A1:A4,B1:B4,"?aid",A1:A4,">50")"#, 0.);
    error(&mut w, "SUMIFS(A1:A4,B1:B3,1)", "#VALUE!");
    error(&mut w, "SUMIFS(A1:A4,B1:B4)", "#VALUE!");
    put(&mut w, "A2", CellValue::Error("#REF!".into()));
    for (formula, expected) in [
        (r#"SUMIF(B1:B4,"paid",A1)"#, 21.),
        (r#"SUMIFS(A1:A4,B1:B4,"paid")"#, 21.),
    ] {
        exact(&mut w, formula, expected);
    }
    put(&mut w, "B2", CellValue::Text("Paid".into()));
    error(&mut w, r#"SUMIF(B1:B4,"paid",A1)"#, "#REF!");
    error(&mut w, r#"SUMIFS(A1:A4,B1:B4,"paid")"#, "#REF!");
}

#[test]
fn sumproduct_checks_shape_and_position_before_summing() {
    let mut w = Workbook::new();
    amounts(&mut w, &[-2., 3., 4.]);
    put(&mut w, "B1", CellValue::Number(3.));
    put(&mut w, "B3", CellValue::Number(5.));
    put(&mut w, "B2", CellValue::Text("10".into()));
    exact(&mut w, "SUMPRODUCT(A1:A3,B1:B3)", 14.);
    exact(&mut w, "SUMPRODUCT({1,2;3,4},{2,0;1,-2})", -3.);
    exact(&mut w, "SUMPRODUCT(--(A1:A3>0),A1:A3)", 7.);
    exact(&mut w, "SUMPRODUCT(A1:A3)", 5.);
    exact(&mut w, "SUMPRODUCT(A:A,C:C)", 0.);
    error(&mut w, "SUMPRODUCT(A1:A3,A1:C1)", "#VALUE!");
    error(&mut w, "SUMPRODUCT(1e308,2)", "#NUM!");
    put(&mut w, "B4", CellValue::Error("#N/A".into()));
    error(&mut w, "SUMPRODUCT(A:A,B:B)", "#N/A");
}

#[test]
fn round_decimal_ties_negative_digits_and_adjacent_values() {
    let mut w = Workbook::new();
    for (x, nearest, down, up) in [
        ("1.005", 1.01, 1., 1.01),
        ("2.675", 2.68, 2.67, 2.68),
        ("1.004999999999", 1., 1., 1.01),
        ("0.005", 0.01, 0., 0.01),
        ("1.15", 1.15, 1.15, 1.15),
        ("0.07", 0.07, 0.07, 0.07),
    ] {
        for (name, y) in [("ROUND", nearest), ("ROUNDDOWN", down), ("ROUNDUP", up)] {
            exact(&mut w, &format!("{name}({x},2)"), y);
            exact(&mut w, &format!("{name}(-{x},2)"), -y);
        }
    }
    for (name, y) in [("ROUND", -130.), ("ROUNDDOWN", -120.), ("ROUNDUP", -130.)] {
        exact(&mut w, &format!("{name}(-125,-1)"), y);
        exact(&mut w, &format!("{name}(-125,-1.9)"), y);
        exact(&mut w, &format!("{name}(0,15)"), 0.);
        error(&mut w, &format!("{name}(1,-16)"), "#NUM!");
        error(&mut w, &format!("{name}(\"oops\",0)"), "#VALUE!");
        error(&mut w, &format!("{name}(1)"), "#VALUE!");
    }
}

#[test]
fn mround_sign_zero_and_half_multiple() {
    let mut w = Workbook::new();
    for (formula, expected) in [
        ("MROUND(11,3)", 12.),
        ("MROUND(-11,-3)", -12.),
        ("MROUND(-5,-2)", -6.),
        ("MROUND(5,0)", 0.),
        ("MROUND(0,-1)", 0.),
        ("MROUND(0.3,0.2)", 0.4),
        ("MROUND(0.29999999999999993,0.2)", 0.2),
        ("MROUND(1.025,0.05)", 1.05),
    ] {
        close(&mut w, formula, expected);
    }
    error(&mut w, "MROUND(-1,2)", "#NUM!");
    error(&mut w, "MROUND(1,-2)", "#NUM!");
    error(&mut w, "MROUND(1,\"bad\")", "#VALUE!");
}

const ERROR_CASES: [&str; 19] = [
    "SUM(A1)",
    "SUMIF(B1,1,A1)",
    "SUMIFS(A1,B1,1)",
    "SUMPRODUCT(A1,B1)",
    "SUMSQ(A1)",
    "ROUND(A1,2)",
    "ROUNDDOWN(A1,2)",
    "ROUNDUP(A1,2)",
    "MROUND(A1,2)",
    "SUBTOTAL(9,A1)",
    "AGGREGATE(9,0,A1)",
    "SUMIF(B1,A1)",
    "SUMIFS(B1,B1,A1)",
    "ROUND(1,A1)",
    "ROUNDUP(1,A1)",
    "ROUNDDOWN(1,A1)",
    "MROUND(1,A1)",
    "AGGREGATE(9,A1,B1)",
    "SUBTOTAL(A1,B1)",
];

#[test]
fn every_function_propagates_all_six_error_classes() {
    let mut w = Workbook::new();
    put(&mut w, "B1", CellValue::Number(1.));
    for (source, literal) in [
        ("1/0", "#DIV/0!"),
        ("1+\"x\"", "#VALUE!"),
        ("SQRT(-1)", "#NUM!"),
        ("UnknownX01()", "#NAME?"),
        ("#N/A", "#N/A"),
        ("#REF!", "#REF!"),
    ] {
        w.set_formula(0, a1("A1"), source).unwrap();
        for formula in ERROR_CASES {
            error(&mut w, formula, literal);
        }
    }
}

// Positive amounts 2, 4, 6. Row 3 (-10) is filtered out and row 4 (4)
// is hidden manually within the same filtered table.
fn filtered_book(filter: &str) -> Workbook {
    let mut w = Workbook::new();
    put(&mut w, "A1", CellValue::Text("Amount".into()));
    for (r, n) in [(2, 2.), (3, -10.), (4, 4.), (5, 6.)] {
        put(&mut w, &format!("A{r}"), CellValue::Number(n));
    }
    w.add_table(0, "Sales", a1("A1"), a1("A5"), 1, 0, true)
        .unwrap();
    let bytes = replace_part_text(&w.to_bytes().unwrap(), TABLE, |xml| {
        assert!(xml.contains(r#"<autoFilter ref="A1:A5"/>"#));
        let active = format!(
            r#"<autoFilter ref="A1:A5"><filterColumn colId="0">{filter}</filterColumn></autoFilter>"#
        );
        xml.replace(r#"<autoFilter ref="A1:A5"/>"#, &active)
    });
    let bytes = replace_part_text(&bytes, SHEET, |xml| {
        xml.replace(r#"<row r="3">"#, r#"<row r="3" hidden="1">"#)
            .replace(r#"<row r="4">"#, r#"<row r="4" hidden='true'>"#)
    });
    Workbook::from_bytes(&bytes).unwrap()
}

const POSITIVE: &str =
    r#"<customFilters><customFilter operator="greaterThan" val="0"/></customFilters>"#;

#[test]
fn imported_visibility_drives_table_totals() -> setjoin_spreadsheet::Result<()> {
    use setjoin_spreadsheet::TotalsRowFunction;

    let mut book = Workbook::new();
    put(&mut book, "A1", CellValue::Text("Stock".into()));
    put(&mut book, "B1", CellValue::Text("Amount".into()));
    for (row, stock, amount) in [(2, 1., 2.), (3, 0., 4.), (4, 1., 8.)] {
        put(&mut book, &format!("A{row}"), CellValue::Number(stock));
        put(&mut book, &format!("B{row}"), CellValue::Number(amount));
    }
    book.add_table(0, "Sales", a1("A1"), a1("B5"), 1, 1, true)?;
    book.set_table_totals_function("Sales", "Amount", TotalsRowFunction::Sum)?;
    book.set_formula(0, a1("D1"), "SUBTOTAL(9,Sales[Amount])")?;
    book.set_formula(0, a1("D2"), "AGGREGATE(9,5,Sales[Amount])")?;
    book.set_formula(0, a1("D3"), "SUM(Sales[Amount])")?;

    let bytes = replace_part_text(&book.to_bytes()?, TABLE, |xml| {
        let column = format!(r#"<filterColumn colId="0">{POSITIVE}</filterColumn>"#);
        xml.replace(
            r#"<autoFilter ref="A1:B4"/>"#,
            &format!(r#"<autoFilter ref="A1:B4">{column}</autoFilter>"#),
        )
    });
    // Both spellings import as hidden. Only row 3 fails the saved Stock > 0 filter.
    let bytes = replace_part_text(&bytes, SHEET, |xml| {
        xml.replace(r#"<row r="3">"#, r#"<row r="3" hidden="on">"#)
            .replace(r#"<row r="4">"#, r#"<row r="4" hidden="&#49;">"#)
    });
    let check = |book: &Workbook, visible, with_manual| {
        assert_eq!(cached(book, a1("B5")), CellValue::Number(visible));
        assert_eq!(cached(book, a1("D1")), CellValue::Number(with_manual));
        assert_eq!(cached(book, a1("D2")), CellValue::Number(visible));
        assert_eq!(cached(book, a1("D3")), CellValue::Number(14.));
    };
    let mut book = Workbook::from_bytes(&bytes)?;
    book.recalculate()?;
    check(&book, 2., 10.);
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    check(&reopened, 2., 10.);
    reopened.recalculate()?;
    check(&reopened, 2., 10.);

    // Only SUBTOTAL(9) needs the changed filter input. Both rows stay hidden.
    put(&mut reopened, "A3", CellValue::Number(1.));
    assert_eq!(reopened.recalculate_incremental()?.recalculated, 1);
    check(&reopened, 2., 14.);
    reopened.set_row_hidden(0, 2, true)?;
    reopened.recalculate_incremental()?;
    check(&reopened, 0., 14.);
    Ok(())
}

#[test]
fn table_zero_filters_reject_blank_hidden_rows() {
    for filter in [
        r#"<filters><filter val="0"/></filters>"#,
        r#"<customFilters><customFilter operator="equal" val="0"/></customFilters>"#,
    ] {
        let mut w = filtered_book(filter);
        w.clear_cell(0, a1("A3")).unwrap();
        put(&mut w, "A4", CellValue::Number(0.));
        put(&mut w, "B3", CellValue::Number(10.));
        put(&mut w, "B4", CellValue::Number(20.));
        let mut reopened = Workbook::from_bytes(&w.to_bytes().unwrap()).unwrap();
        exact(&mut reopened, "SUBTOTAL(9,B3:B4)", 20.);
        exact(&mut reopened, "SUBTOTAL(109,B3:B4)", 0.);
    }
}

#[test]
fn prefixed_table_filter_columns_affect_subtotal() {
    let bytes = filtered_book(POSITIVE).to_bytes().unwrap();
    let prefixed = replace_part_text(&bytes, TABLE, |xml| {
        xml.replace(
            "<filterColumn ",
            r#"<x:filterColumn xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main" "#,
        )
        .replace("</filterColumn>", "</x:filterColumn>")
        .replace("customFilters", "x:customFilters")
    });
    let mut w = Workbook::from_bytes(&prefixed).unwrap();
    exact(&mut w, "SUBTOTAL(9,A2:A5)", 12.);
    exact(&mut w, "SUBTOTAL(109,A2:A5)", 8.);
}

#[test]
fn aggregate_even_options_include_both_hidden_rows() {
    let mut w = filtered_book(POSITIVE);
    for (addr, n) in [("B2", 2.), ("B3", 10.), ("B4", 4.), ("B5", 16.)] {
        put(&mut w, addr, CellValue::Number(n));
    }
    // Row 3 fails the filter. Row 4 passes it but is manually hidden.
    exact(&mut w, "AGGREGATE(9,4,B2:B5)", 32.);
    exact(&mut w, "AGGREGATE(9,5,B2:B5)", 18.);
    exact(&mut w, "SUBTOTAL(9,B2:B5)", 22.);
    exact(&mut w, "SUBTOTAL(109,B2:B5)", 18.);
    for option in 0..=7 {
        let expected = if option % 2 == 0 { 32. } else { 18. };
        exact(&mut w, &format!("AGGREGATE(9,{option},B2:B5)"), expected);
    }
}

#[test]
fn aggregate_counts_selector_and_option_toward_the_argument_limit() {
    let mut w = Workbook::new();
    put(&mut w, "A1", CellValue::Number(1.));
    let refs = ["A1"; 253].join(",");
    exact(&mut w, &format!("AGGREGATE(9,4,{refs})"), 253.);
    error(&mut w, &format!("AGGREGATE(9,4,{refs},A1)"), "#VALUE!");
    exact(&mut w, &format!("SUBTOTAL(9,{refs},A1)"), 254.);
}

#[test]
fn subtotal_all_codes_distinguish_manual_and_filtered_rows() {
    let mut w = filtered_book(POSITIVE);
    for (i, (with_manual, visible, all)) in [
        (4., 4., 0.5),
        (3., 2., 4.),
        (3., 2., 4.),
        (6., 6., 6.),
        (2., 2., -10.),
        (48., 12., -480.),
        (2., 8f64.sqrt(), (155f64 / 3.).sqrt()),
        ((8f64 / 3.).sqrt(), 2., (155f64 / 4.).sqrt()),
        (12., 8., 2.),
        (4., 8., 155. / 3.),
        (8. / 3., 4., 155. / 4.),
    ]
    .into_iter()
    .enumerate()
    {
        close(&mut w, &format!("SUBTOTAL({},A2:A5)", i + 1), with_manual);
        close(
            &mut w,
            &format!("SUBTOTAL({},Sales[Amount])", i + 101),
            visible,
        );
        close(&mut w, &format!("AGGREGATE({},0,A2:A5)", i + 1), all);
        close(&mut w, &format!("AGGREGATE({},1,A2:A5)", i + 1), visible);
    }
    exact(&mut w, "SUBTOTAL(9,A3)", 0.);
    exact(&mut w, "SUBTOTAL(9,A4)", 4.);
    exact(&mut w, "SUBTOTAL(109,A4)", 0.);
    exact(&mut w, "SUBTOTAL(9,A2,A3,A4,A5)", 12.);
    exact(&mut w, "SUM(Sales[Amount])", 2.);
    exact(&mut w, r#"SUMIFS(A2:A5,A2:A5,"<0")"#, -10.);
    exact(&mut w, "SUBTOTAL(109,A:A)", 8.);
    let mut reopened = Workbook::from_bytes(&w.to_bytes().unwrap()).unwrap();
    exact(&mut reopened, "SUBTOTAL(9,A:A)", 12.);
    exact(&mut reopened, "AGGREGATE(9,5,A:A)", 8.);
}

#[test]
fn aggregate_all_options_separate_errors_nested_results_and_row_visibility() {
    let mut w =
        filtered_book(r#"<filters><filter val="2"/><filter val="4"/><filter val="6"/></filters>"#);
    w.set_formula(0, a1("A6"), "SUBTOTAL(9,A2:A5)").unwrap();
    w.set_formula(0, a1("A7"), "_xlfn.AGGREGATE(9,1,A2:A5)")
        .unwrap();
    w.set_formula(0, a1("A8"), "1/0").unwrap();
    exact(&mut w, "SUBTOTAL(9,A2:A7)", 12.);
    // The base sum is 2 across all rows and 8 across visible rows.
    // Options 4..7 also include A6 (12) and A7 (8).
    for (option, expected) in [2., 8., 2., 8., 22., 28., 22., 28.].into_iter().enumerate() {
        exact(&mut w, &format!("AGGREGATE(9,{option},A2:A7)"), expected);
        let formula = format!("AGGREGATE(9,{option},A2:A8)");
        if matches!(option, 2 | 3 | 6 | 7) {
            exact(&mut w, &formula, expected)
        } else {
            error(&mut w, &formula, "#DIV/0!")
        }
    }
    exact(&mut w, "AGGREGATE(2,0,A2:A8)", 4.);
    exact(&mut w, "AGGREGATE(3,0,A2:A8)", 5.);
    exact(&mut w, "AGGREGATE(3,2,A2:A8)", 4.);
    exact(&mut w, "AGGREGATE(15,2,A2:A8,1)", -10.);
    exact(&mut w, "AGGREGATE(14,3,A2:A8,2)", 2.);
}

#[test]
fn aggregate_order_statistics_and_invalid_arguments() {
    let mut w = Workbook::new();
    amounts(&mut w, &[9., 2., -4., 2., 6.]);
    for (suffix, expected) in [
        ("12,0,A1:A5", 2.),
        ("13,0,A1:A5", 2.),
        ("14,0,A1:A5,2", 6.),
        ("15,0,A1:A5,1", -4.),
        ("16,0,A1:A5,0.125", -1.),
        ("17,0,A1:A5,4", 9.),
        ("18,0,A1:A5,0.75", 7.5),
        ("19,0,A1:A5,1", -1.),
        ("14,6,{1,7,#DIV/0!,9},2", 7.),
    ] {
        close(&mut w, &format!("AGGREGATE({suffix})"), expected);
    }
    for formula in [
        "SUBTOTAL(0,A1)",
        "SUBTOTAL(12,A1)",
        "SUBTOTAL(112,A1)",
        "SUBTOTAL(9)",
        "SUBTOTAL(9,\"x\")",
        "AGGREGATE(9,8,A1)",
        "AGGREGATE(9,0,\"text\")",
        "AGGREGATE(20,0,A1)",
        "AGGREGATE(9,-1,A1)",
        "AGGREGATE(14,6,A1:A3)",
        "AGGREGATE(9,\"bad\",A1)",
    ] {
        error(&mut w, formula, "#VALUE!");
    }
    for formula in [
        "AGGREGATE(14,0,A1:A5,0)",
        "AGGREGATE(15,0,A1:A5,6)",
        "AGGREGATE(16,0,A1:A5,1.1)",
        "AGGREGATE(18,0,A1:A5,0)",
        "AGGREGATE(19,0,A1:A5,4)",
    ] {
        error(&mut w, formula, "#NUM!");
    }
    error(&mut w, "AGGREGATE(13,0,A1:A3)", "#N/A");
    for formula in [
        "SUBTOTAL(1,B1:B3)",
        "SUBTOTAL(7,A1)",
        "SUBTOTAL(110,A1)",
        "AGGREGATE(11,0,B1)",
    ] {
        error(&mut w, formula, "#DIV/0!");
    }
}

// One upstream formula, one unrelated formula and all eleven X01 consumers.
// Expectations are hand calculated from the same synthetic ledger before
// and after editing A2 from 2 to 7. B2 is itself a poisoned dependency.
const CASES: [(&str, &str, f64, f64); 13] = [
    ("B2", "-A2-0.125", -2.125, -7.125),
    ("C1", "SUM(A2:A5)", 2., 7.),
    ("C2", r#"SUMIF(A2:A5,">0",B2)"#, -2.125, -7.125),
    (
        "C3",
        r#"SUMIFS(B2:B5,A2:A5,">0",B2:B5,"<0")"#,
        -2.125,
        -7.125,
    ),
    ("C4", "SUMPRODUCT(A2:A5,B2:B5)", -4.25, -49.875),
    ("C5", "SUMSQ(B2:B5)", 4.515625, 50.765625),
    ("C6", "ROUND(B2,2)", -2.13, -7.13),
    ("C7", "ROUNDDOWN(B2,2)", -2.12, -7.12),
    ("C8", "ROUNDUP(B2,2)", -2.13, -7.13),
    ("C9", "MROUND(B2,-0.25)", -2.25, -7.25),
    ("C10", "SUBTOTAL(109,A2:A5)", 8., 13.),
    ("C11", "AGGREGATE(9,0,A2:A5)", 2., 7.),
    ("D1", "40+2", 42., 42.),
];

fn check_results(w: &Workbook, edited: bool) {
    for (addr, formula, before, after) in CASES {
        let addr = a1(addr);
        let cell = w.cell(0, addr).unwrap();
        assert_eq!(cell.formula.as_deref(), Some(formula));
        assert_eq!(cell.value, CellValue::Empty);
        assert_eq!(
            cached(w, addr),
            CellValue::Number(if edited { after } else { before }),
            "{formula}"
        );
    }
}

fn exercise_recalc(poison: bool) {
    let mut source = filtered_book(POSITIVE);
    for (addr, formula, _, _) in CASES {
        source.set_formula(0, a1(addr), formula).unwrap();
    }
    if poison {
        source.recalculate().unwrap();
        check_results(&source, false);
    }
    let mut bytes = source.to_bytes().unwrap();
    if poison {
        bytes = replace_part_text(&bytes, SHEET, |xml| {
            let mut out = String::new();
            let mut parts = xml.split("</f><v>");
            out.push_str(parts.next().unwrap());
            for part in parts {
                let (_, rest) = part.split_once("</v>").unwrap();
                out.push_str("</f><v>987654321</v>");
                out.push_str(rest);
            }
            out
        });
    }
    let mut w = Workbook::from_bytes(&bytes).unwrap();
    for (addr, formula, before, _) in CASES {
        let addr = a1(addr);
        assert_eq!(
            w.cell(0, addr).unwrap().cached,
            poison.then_some(CellValue::Number(987654321.))
        );
        assert_eq!(
            w.evaluate_cell(0, addr).unwrap(),
            CellValue::Number(before),
            "{formula}"
        );
    }
    assert_eq!(
        w.recalculate_incremental().unwrap().recalculated,
        CASES.len()
    );
    check_results(&w, false);
    assert_eq!(w.recalculate_incremental().unwrap().recalculated, 0);
    put(&mut w, "A2", CellValue::Number(7.));
    let mut full = w.clone();
    let report = w.recalculate_incremental().unwrap();
    assert!(!report.has_cycles());
    assert_eq!(report.recalculated, CASES.len() - 1);
    check_results(&w, true);
    full.recalculate().unwrap();
    check_results(&full, true);
    let mut reopened = Workbook::from_bytes(&w.to_bytes().unwrap()).unwrap();
    check_results(&reopened, true);
    assert_eq!(
        reopened.recalculate_incremental().unwrap().recalculated,
        CASES.len()
    );
    check_results(&reopened, true);
    put(&mut reopened, "A2", CellValue::Number(2.));
    assert_eq!(
        reopened.recalculate_incremental().unwrap().recalculated,
        CASES.len() - 1
    );
    check_results(&reopened, false);
}

#[test]
fn all_eleven_clean_incremental_full_and_reopen() {
    exercise_recalc(false);
}

#[test]
fn all_eleven_ignore_wrong_xlsx_formula_caches_including_upstream() {
    exercise_recalc(true);
}

#[test]
fn incremental_sumif_tracks_extended_sum_range_and_ignores_outside_edits() {
    let mut w = Workbook::new();
    amounts(&mut w, &[1., 2., 3.]);
    w.set_formula(0, a1("C1"), r#"SUMIF(A1:A3,">1",B1)"#)
        .unwrap();
    w.recalculate().unwrap();
    assert_eq!(cached(&w, a1("C1")), CellValue::Number(0.));
    put(&mut w, "B3", CellValue::Number(10.));
    assert_eq!(w.recalculate_incremental().unwrap().recalculated, 1);
    assert_eq!(cached(&w, a1("C1")), CellValue::Number(10.));
    put(&mut w, "B4", CellValue::Number(10.));
    assert_eq!(w.recalculate_incremental().unwrap().recalculated, 0);
    put(&mut w, "A3", CellValue::Number(0.));
    assert_eq!(w.recalculate_incremental().unwrap().recalculated, 1);
    assert_eq!(cached(&w, a1("C1")), CellValue::Number(0.));
}

#[test]
fn filter_inputs_in_another_column_participate_in_incremental_recalculation() {
    let mut w = filtered_book(POSITIVE);
    for (addr, n) in [("B2", 1.), ("B3", 2.), ("B4", 4.), ("B5", 8.)] {
        put(&mut w, addr, CellValue::Number(n));
    }
    w.set_formula(0, a1("C1"), "SUBTOTAL(9,B2:B5)").unwrap();
    w.set_formula(0, a1("C2"), "AGGREGATE(9,0,B2:B5)").unwrap();
    w.set_formula(0, a1("C3"), "SUBTOTAL(109,B2:B5)").unwrap();
    w.recalculate().unwrap();
    assert_eq!(cached(&w, a1("C1")), CellValue::Number(13.));
    assert_eq!(cached(&w, a1("C2")), CellValue::Number(15.));
    assert_eq!(cached(&w, a1("C3")), CellValue::Number(9.));
    // Both hidden rows now match the filter. They remain manually hidden.
    put(&mut w, "A3", CellValue::Number(10.));
    // Only SUBTOTAL(9) needs to read the filter column.
    assert_eq!(w.recalculate_incremental().unwrap().recalculated, 1);
    for addr in ["C1", "C2"] {
        assert_eq!(cached(&w, a1(addr)), CellValue::Number(15.));
    }
    w.set_formula(0, a1("A4"), "-A3").unwrap();
    assert_eq!(w.recalculate_incremental().unwrap().recalculated, 2);
    assert_eq!(cached(&w, a1("C1")), CellValue::Number(11.));
    assert_eq!(cached(&w, a1("C2")), CellValue::Number(15.));
    let mut reopened = Workbook::from_bytes(&w.to_bytes().unwrap()).unwrap();
    reopened.recalculate().unwrap();
    assert_eq!(cached(&reopened, a1("C1")), CellValue::Number(11.));
    assert_eq!(cached(&reopened, a1("C2")), CellValue::Number(15.));
    assert_eq!(cached(&reopened, a1("C3")), CellValue::Number(9.));
    assert!(reopened.remove_table("Sales"));
    reopened.recalculate_incremental().unwrap();
    assert_eq!(cached(&reopened, a1("C1")), CellValue::Number(15.));
    assert_eq!(cached(&reopened, a1("C3")), CellValue::Number(9.));
}

#[test]
fn calculated_arrays_are_values_and_spill_references_keep_row_positions() {
    let mut w = filtered_book(POSITIVE);
    exact(&mut w, "AGGREGATE(14,7,A2:A5,2)", 2.);
    exact(&mut w, "AGGREGATE(14,7,A2:A5*1,2)", 4.);
    w.set_formula(0, a1("B2"), "A2:A5*2").unwrap();
    exact(&mut w, "SUBTOTAL(109,B2#)", 16.);
    exact(&mut w, "SUMPRODUCT(A2:A5,B2#)", 312.);
    exact(&mut w, "SUMIFS(B2:B5,A2:A5,\">0\")", 24.);
    exact(&mut w, "SUMIF(A2:A5,\">0\",B2#)", 24.);
}

#[test]
fn poisoned_error_caches_are_replaced_and_error_types_survive_reopen() {
    let mut w = Workbook::new();
    w.set_formula(0, a1("A1"), "1/0").unwrap();
    put(&mut w, "B1", CellValue::Number(1.));
    for (i, formula) in ERROR_CASES.iter().enumerate() {
        w.set_formula(0, CellAddr::new(i as u32 + 1, 3).unwrap(), formula)
            .unwrap();
    }
    w.recalculate().unwrap();
    let poisoned = replace_part_text(&w.to_bytes().unwrap(), SHEET, |xml| {
        assert_eq!(xml.matches("<v>#DIV/0!</v>").count(), ERROR_CASES.len() + 1);
        xml.replace("<v>#DIV/0!</v>", "<v>#NAME?</v>")
    });
    let mut imported = Workbook::from_bytes(&poisoned).unwrap();
    let check = |book: &Workbook, literal: &str| {
        for (i, formula) in ERROR_CASES.iter().enumerate() {
            let addr = CellAddr::new(i as u32 + 1, 3).unwrap();
            assert_eq!(
                cached(book, addr),
                CellValue::Error(literal.to_owned()),
                "{formula}"
            );
        }
    };
    check(&imported, "#NAME?");
    imported.recalculate_incremental().unwrap();
    check(&imported, "#DIV/0!");
    imported.set_formula(0, a1("A1"), "#N/A").unwrap();
    assert_eq!(
        imported.recalculate_incremental().unwrap().recalculated,
        ERROR_CASES.len() + 1
    );
    check(&imported, "#N/A");
    let mut reopened = Workbook::from_bytes(&imported.to_bytes().unwrap()).unwrap();
    check(&reopened, "#N/A");
    reopened.recalculate().unwrap();
    check(&reopened, "#N/A");
}

#[test]
fn subtotal_skips_totals_in_invoked_lambda_bodies_and_arguments() {
    let mut book = Workbook::new();
    put(&mut book, "A1", CellValue::Number(5.));
    for (addr, expr) in [
        ("A2", "LAMBDA(x,SUBTOTAL(9,A1))(0)"),
        ("A3", "LAMBDA(x,x)(AGGREGATE(9,4,A1))"),
    ] {
        book.set_formula(0, a1(addr), expr).unwrap();
    }
    exact(&mut book, "SUM(A1:A3)", 15.);
    exact(&mut book, "SUBTOTAL(9,A1:A3)", 5.);
}
