//! Synthetic X14 workbooks with independent numeric and error expectations.
#![forbid(unsafe_code)]

mod support;

use setjoin_spreadsheet::{CellValue, Error, ExcelDate, Workbook};
use support::{a1, replace_part_text};

fn put(w: &mut Workbook, addr: &str, value: CellValue) {
    w.set_cell_value(0, a1(addr), value).unwrap();
}

fn formula(w: &mut Workbook, addr: &str, text: &str) {
    w.set_formula(0, a1(addr), text).unwrap();
}

fn number(w: &Workbook, addr: &str, expected: f64) {
    let cell = a1(addr);
    let actual = w.effective_value(0, cell);
    let source = w.cell(0, cell).and_then(|c| c.formula.as_deref());
    assert!(
        matches!(actual, Some(CellValue::Number(n)) if (*n - expected).abs() <= expected.abs() * 1e-12),
        "{addr} {source:?} expected {expected}, got {actual:?}"
    );
}

fn error(w: &Workbook, addr: &str, expected: &str) {
    assert_eq!(
        w.effective_value(0, a1(addr)),
        Some(&CellValue::Error(expected.into())),
        "{addr} {:?}",
        w.cell(0, a1(addr))
    );
}

fn cases(w: &mut Workbook, numbers: &[(&str, f64)], errors: &[(&str, &str)]) {
    for (i, text) in numbers
        .iter()
        .map(|p| p.0)
        .chain(errors.iter().map(|p| p.0))
        .enumerate()
    {
        formula(w, &format!("Z{}", i + 1), text);
    }
    assert!(!w.recalculate().unwrap().has_cycles());
    for (i, (_, expected)) in numbers.iter().enumerate() {
        number(w, &format!("Z{}", i + 1), *expected);
    }
    for (i, (_, expected)) in errors.iter().enumerate() {
        error(w, &format!("Z{}", numbers.len() + i + 1), expected);
    }
}

#[test]
fn direct_literals_single_references_ranges_and_arrays_keep_distinct_coercion() {
    let mut w = Workbook::new();
    put(&mut w, "A1", CellValue::Number(6.));
    put(&mut w, "A2", CellValue::Text("12".into()));
    put(&mut w, "A3", CellValue::Boolean(true));
    put(&mut w, "A4", CellValue::Boolean(false));
    formula(&mut w, "A5", r#""""#);
    put(&mut w, "A7", CellValue::Error("#N/A".into()));
    put(
        &mut w,
        "B1",
        CellValue::Date(ExcelDate::from_serial(42.).unwrap()),
    );
    cases(
        &mut w,
        &[
            (r#"COUNT(A1:A7,TRUE,"12","no")"#, 3.),
            ("COUNTA(A1:A7)", 6.),
            ("COUNTBLANK(A1:A7)", 2.),
            ("COUNTBLANK(A5)", 1.),
            ("COUNTBLANK(A6)", 1.),
            ("COUNTBLANK(A7)", 0.),
            ("COUNT(B1)", 1.),
            ("MEDIAN(A1,B1)", 24.),
            ("COUNTIF(B1,42)", 1.),
            ("AVERAGE(A1:A6)", 6.),
            ("AVERAGEA(A1:A6)", 1.4),
            ("AVERAGEA(A2,A3,A6)", 0.5),
            (r#"AVERAGEA("8",TRUE)"#, 4.5),
            ("MINA(A1:A6)", 0.),
            ("MAXA(A2:A6)", 1.),
            ("MIN(A1:A6)", 6.),
            ("MAX(A1:A6)", 6.),
            ("MEDIAN(A1:A6)", 6.),
            (r#"MEDIAN({6,TRUE,"12"},TRUE,"4")"#, 4.),
            (r#"AVERAGE("6",TRUE,FALSE,"1")"#, 2.),
            (r#"MAX(TRUE,"12",A1)"#, 12.),
            (r#"MIN(FALSE,"12",A1)"#, 0.),
            (r#"AVERAGEA({TRUE,"12",2,FALSE})"#, 0.75),
            ("GEOMEAN(A1:A6)", 6.),
            ("HARMEAN(A1:A6)", 6.),
            ("MODE.SNGL(A1:A6,6)", 6.),
        ],
        &[
            ("MEDIAN(A1:A7)", "#N/A"),
            ("AVERAGEA(A7)", "#N/A"),
            ("MAXA(A7)", "#N/A"),
            ("MINA(A7)", "#N/A"),
            (r#"MEDIAN("bad")"#, "#VALUE!"),
            ("MODE.MULT(A7,1,1)", "#N/A"),
        ],
    );
}

#[test]
fn a_functions_reject_direct_words_but_count_referenced_text_as_zero() {
    let mut w = Workbook::new();
    put(&mut w, "A1", CellValue::Text("word".into()));
    cases(
        &mut w,
        &[
            ("AVERAGEA(A1)", 0.),
            ("MAXA(A1,-1)", 0.),
            ("MINA(A1,1)", 0.),
        ],
        &[
            (r#"AVERAGEA("8","word",TRUE)"#, "#VALUE!"),
            (r#"MAXA("word")"#, "#VALUE!"),
            (r#"MINA("word")"#, "#VALUE!"),
        ],
    );
}

#[test]
fn single_mode_mult_is_scalar_in_nested_calls() {
    let mut w = Workbook::new();
    formula(&mut w, "A1", "ISNA(MODE.MULT(2,2,3))");
    formula(&mut w, "B1", "={2;2;3}");
    cases(
        &mut w,
        &[
            ("IF(TRUE,MODE.MULT(2,2,3),0)", 2.),
            ("ROUND(MODE.MULT(2.4,2.4,3),0)", 2.),
            ("COUNTIF(B1:B3,MODE.MULT(B1:B3))", 2.),
        ],
        &[],
    );
    assert_eq!(
        w.effective_value(0, a1("A1")),
        Some(&CellValue::Boolean(false))
    );
}

#[test]
fn empty_relational_criteria_distinguish_blank_cells_from_empty_text() {
    let mut w = Workbook::new();
    formula(&mut w, "B1", r#""""#);
    cases(
        &mut w,
        &[
            (r#"COUNTIF(A:A,">=")"#, 0.),
            (r#"COUNTIF(A:A,"<=")"#, 0.),
            (r#"COUNTIF(B1:B2,">=")"#, 1.),
            (r#"COUNTIF(B1:B2,"<=")"#, 1.),
            (r#"COUNTIF(B1:B2,"=")"#, 2.),
            (r#"COUNTIF(B1:B2,"<>")"#, 0.),
        ],
        &[],
    );
}

#[test]
fn empty_samples_bad_domains_and_invalid_arity() {
    cases(
        &mut Workbook::new(),
        &[
            ("COUNT(A1:A2)", 0.),
            ("COUNTA(A1:A2)", 0.),
            ("MIN(A1:A2)", 0.),
            ("MAX(A1:A2)", 0.),
            ("MINA(A1:A2)", 0.),
            ("MAXA(A1:A2)", 0.),
            ("MINIFS(A1:A2,B1:B2,1)", 0.),
            ("MAXIFS(A1:A2,B1:B2,1)", 0.),
        ],
        &[
            ("AVERAGE(A1:A2)", "#DIV/0!"),
            ("AVERAGEA(A1:A2)", "#DIV/0!"),
            ("AVERAGEIF(A1:A2,1)", "#DIV/0!"),
            ("AVERAGEIFS(A1:A2,B1:B2,1)", "#DIV/0!"),
            ("GEOMEAN(A1:A2)", "#NUM!"),
            ("HARMEAN(A1:A2)", "#NUM!"),
            ("MEDIAN(A1:A2)", "#NUM!"),
            ("AVEDEV(A1:A2)", "#NUM!"),
            ("DEVSQ(A1:A2)", "#NUM!"),
            ("TRIMMEAN(A1:A2,0)", "#NUM!"),
            ("HARMEAN(1,0)", "#NUM!"),
            ("HARMEAN(-1,2)", "#NUM!"),
            ("GEOMEAN(0)", "#NUM!"),
            ("GEOMEAN(-1,-2)", "#NUM!"),
            ("TRIMMEAN({1,2},-0.01)", "#NUM!"),
            ("TRIMMEAN({1,2},1)", "#NUM!"),
            ("MODE.SNGL(1,2)", "#N/A"),
            ("MODE.MULT(A1:A2)", "#N/A"),
            ("COUNTBLANK()", "#VALUE!"),
            ("COUNTIF(A1)", "#VALUE!"),
            ("COUNTIFS(A1,1,A1)", "#VALUE!"),
            ("AVERAGEIFS(A1)", "#VALUE!"),
            ("AVERAGEIF(A1,1,A1,1)", "#VALUE!"),
            ("MAXIFS(A1,A1)", "#VALUE!"),
            ("MINIFS(A1,A1,1,A1)", "#VALUE!"),
            ("TRIMMEAN(A1)", "#VALUE!"),
        ],
    );
}

#[test]
fn trim_even_tails_and_stable_extreme_statistics() {
    cases(
        &mut Workbook::new(),
        &[
            ("TRIMMEAN({100,4,3,2,1},0)", 22.),
            ("TRIMMEAN({100,4,3,2,1},39%)", 22.),
            ("TRIMMEAN({100,4,3,2,1},60%)", 3.),
            ("TRIMMEAN({100,4,3,2,1},99%)", 3.),
            ("TRIMMEAN({1,2,7,10,11,80},80%)", 8.5),
            ("MEDIAN(1e308,1e308)", 1e308),
            ("GEOMEAN(1e300,1e300,1e-300,1e-300)", 1.),
            ("GEOMEAN(1e-280,1e-300)", 1e-290),
            ("HARMEAN(1e-308,1e-308,1e308)", 1.5e-308),
            ("HARMEAN(1e308,1e308)", 1e308),
            ("AVEDEV(-1e308,1e308)", 1e308),
            ("AVEDEV(1e16,10000000000000002)", 1.),
            ("DEVSQ(1e16,10000000000000002)", 2.),
            ("DEVSQ(1e-150,3e-150)", 2e-300),
            ("DEVSQ(4)", 0.),
            ("AVEDEV(4)", 0.),
        ],
        &[("DEVSQ(-1e308,1e308)", "#NUM!")],
    );
}

#[test]
fn criteria_use_typed_comparisons_wildcards_and_aligned_sparse_offsets() {
    let mut w = Workbook::new();
    for (i, s) in ["Red", "red*", "red?", "RED~", "redder", ""]
        .iter()
        .enumerate()
    {
        put(&mut w, &format!("A{}", i + 1), CellValue::Text((*s).into()));
    }
    for (addr, n) in [("B2", 8.), ("B4", 4.), ("B5", 0.), ("B6", 2.), ("B7", 6.)] {
        put(&mut w, addr, CellValue::Number(n));
    }
    put(&mut w, "B3", CellValue::Error("#N/A".into()));
    put(&mut w, "C1", CellValue::Text("4".into()));
    put(&mut w, "C2", CellValue::Boolean(true));
    cases(
        &mut w,
        &[
            (r#"COUNTIF(A1:A7,"red*")"#, 5.),
            (r#"COUNTIF(A1:A7,"=red?")"#, 3.),
            (r#"COUNTIF(A1:A7,"red~*")"#, 1.),
            (r#"COUNTIF(A1:A7,"red~?")"#, 1.),
            (r#"COUNTIF(A1:A7,"red~~")"#, 1.),
            (r#"COUNTIF(A1:A7,"<>red*")"#, 2.),
            (r#"COUNTIF(A1:A7,"")"#, 2.),
            (r#"COUNTIF(A1:A7,"<>")"#, 5.),
            (r#"COUNTIF(B1:B7,">"&B4)"#, 2.),
            (r#"COUNTIF(B1:B7,"<4")"#, 2.),
            (r##"COUNTIF(B1:B7,"#N/A")"##, 1.),
            ("COUNTIF(B1:B7,A7)", 1.),
            ("COUNTIF(C1:C3,4)", 1.),
            ("COUNTIF(C1:C3,TRUE)", 1.),
            (r#"COUNTIFS(A1:A7,"red?",B1:B7,"<=4")"#, 1.),
            (r#"COUNTIFS(A:A,"",B:B,"")"#, 1048569.),
            (r#"COUNTIFS(A1:B3,"",B4:C6,"")"#, 1.),
            ("COUNTBLANK(A:A)", 1048571.),
            (r#"AVERAGEIF(A1:A7,"=",B1:B7)"#, 4.),
            (r#"AVERAGEIF(B1:B7,">=4")"#, 6.),
            (r#"AVERAGEIFS(B1:B7,A1:A7,"r*",B1:B7,">0")"#, 6.),
            (r#"_xlfn.MAXIFS(B1:B7,A1:A7,"red~*")"#, 8.),
            (r#"_xlfn.MINIFS(B1:B7,A1:A7,"red~~")"#, 4.),
        ],
        &[
            (r#"AVERAGEIF(A1:A7,"red?",B1:B7)"#, "#N/A"),
            (r#"MAXIFS(B1:B7,A1:A7,"red~?")"#, "#N/A"),
            ("COUNTIF(A1:A7,#REF!)", "#REF!"),
            ("COUNTIFS(A1:A2,1,B1:C1,2)", "#VALUE!"),
            ("AVERAGEIF(A1:A2,1,B1)", "#VALUE!"),
            ("AVERAGEIFS(A1:A2,B1:C1,1)", "#VALUE!"),
            ("MAXIFS(A1:A2,B1:B3,1)", "#VALUE!"),
            ("MINIFS(A1:A2,B1:C1,1)", "#VALUE!"),
        ],
    );
}

#[test]
fn argument_limits_and_wildcard_work_budget_are_enforced() {
    let mut w = Workbook::new();
    put(&mut w, "A1", CellValue::Number(1.));
    let args = vec!["1"; 255].join(",");
    let criteria = vec!["A1,1"; 127].join(",");
    cases(
        &mut w,
        &[
            (&format!("COUNT({args})"), 255.),
            (&format!("AVERAGEIFS(A1,{criteria})"), 1.),
        ],
        &[
            (&format!("COUNTA({args},1)"), "#VALUE!"),
            (&format!("MEDIAN({args},1)"), "#VALUE!"),
            (&format!("COUNTIFS({criteria},A1,1)"), "#VALUE!"),
        ],
    );
    put(&mut w, "B1", CellValue::Text("a".repeat(32000)));
    let near_match = "a".repeat(200);
    formula(
        &mut w,
        "C1",
        &format!(r#"IFERROR(COUNTIF(B1,"*{near_match}b"),42)"#),
    );
    assert!(matches!(
        w.recalculate_incremental(),
        Err(Error::LimitExceeded(_))
    ));
    assert!(w.effective_value(0, a1("C1")).is_none());
}

#[test]
fn whole_sheet_area_is_sparse_and_wider_than_u32() {
    let mut w = Workbook::new();
    w.add_sheet("Data").unwrap();
    w.set_cell_value(1, a1("XFD1048576"), CellValue::Number(1.))
        .unwrap();
    cases(
        &mut w,
        &[
            ("COUNTBLANK(Data!A:XFD)", 17179869183.),
            (r#"COUNTIFS(Data!A:XFD,"",Data!A:XFD,"<>1")"#, 17179869183.),
            ("COUNTIF(Data!A:XFD,1)", 1.),
        ],
        &[],
    );
}

#[test]
fn tied_modes_spill_in_ascending_order_and_recover_from_obstruction() {
    let mut w = Workbook::new();
    formula(&mut w, "A1", "_xlfn.MODE.MULT({7,2,7;2,-1,-1})");
    formula(&mut w, "B1", "_xlfn.MODE.SNGL({7,2,7;2,-1,-1})");
    formula(&mut w, "B2", r#"COUNTIF(A1#,">0")"#);
    formula(&mut w, "B3", r#"AVERAGEIF(A1:A3,">0")"#);
    formula(&mut w, "B4", "MAXIFS(A1#,A1:A3,2)");
    formula(&mut w, "C1048576", "MODE.MULT(1,2,2,1)");
    formula(&mut w, "D1048576", "SUM(MODE.MULT(1,2,2,1))");
    put(&mut w, "A3", CellValue::Number(88.));
    w.recalculate().unwrap();
    error(&w, "A1", "#SPILL!");
    error(&w, "B2", "#SPILL!");
    error(&w, "C1048576", "#SPILL!");
    number(&w, "D1048576", 3.);
    number(&w, "A3", 88.);
    w.clear_cell(0, a1("A3")).unwrap();
    w.recalculate_incremental().unwrap();
    let range = w.spill_range(0, a1("A1")).unwrap();
    assert_eq!((range.rows, range.cols), (3, 1));
    for (addr, n) in [
        ("A1", -1.),
        ("A2", 2.),
        ("A3", 7.),
        ("B1", -1.),
        ("B2", 2.),
        ("B3", 4.5),
        ("B4", 2.),
    ] {
        number(&w, addr, n);
    }
}

// Expected values for [1, 1, 3, 3, 9], then [blank, 1, 3, 3, 9].
const MATRIX: [(&str, f64, f64); 23] = [
    ("COUNT(A1:A5)", 5., 4.),
    ("COUNTA(A1:A5)", 5., 4.),
    ("COUNTBLANK(A1:A5)", 0., 1.),
    (r#"COUNTIF(A1:A5,"<3")"#, 2., 1.),
    (r#"COUNTIFS(A1:A5,1,B1:B5,">5")"#, 1., 0.),
    ("AVERAGE(A1:A5)", 3.4, 4.),
    ("AVERAGEA(A1:A5)", 3.4, 4.),
    (r#"AVERAGEIF(A1:A5,">0",B1:B5)"#, 6., 5.),
    (r#"AVERAGEIFS(B1:B5,A1:A5,1,B1:B5,">0")"#, 6., 2.),
    ("GEOMEAN(A1:A5)", 2.4082246852806923, 3.),
    ("HARMEAN(A1:A5)", 1.8, 2.25),
    ("TRIMMEAN(A1:A5,50%)", 7. / 3., 3.),
    ("MAX(A1:A5)", 9., 9.),
    ("MAXA(A1:A5)", 9., 9.),
    (r#"MAXIFS(B1:B5,A1:A5,">0")"#, 10., 8.),
    ("MIN(A1:A5)", 1., 1.),
    ("MINA(A1:A5)", 1., 1.),
    (r#"MINIFS(A1:A5,B1:B5,">5")"#, 1., 3.),
    ("AVEDEV(A1:A5)", 2.24, 2.5),
    ("DEVSQ(A1:A5)", 43.2, 36.),
    ("MEDIAN(A1:A5)", 3., 3.),
    ("MODE.SNGL(A1:A5)", 1., 3.),
    ("MODE.MULT(A1:A5)", 1., 3.),
];

fn matrix_workbook() -> Workbook {
    let mut w = Workbook::new();
    for (addr, n) in [
        ("A1", 1.),
        ("A3", 3.),
        ("A4", 3.),
        ("A5", 9.),
        ("B1", 10.),
        ("B2", 2.),
        ("B3", 4.),
        ("B4", 6.),
        ("B5", 8.),
    ] {
        put(&mut w, addr, CellValue::Number(n));
    }
    // Poison this upstream formula along with the aggregate caches.
    formula(&mut w, "A2", "1+0");
    for (i, (expression, _, _)) in MATRIX.iter().enumerate() {
        formula(&mut w, &format!("D{}", i + 1), expression);
    }
    formula(&mut w, "E1", "SUM(D23#)");
    formula(&mut w, "E2", "COUNTBLANK(D23:D24)");
    w
}

fn assert_matrix(w: &Workbook, edited: bool) {
    number(w, "A2", 1.);
    for (i, (expression, original, after)) in MATRIX.iter().enumerate() {
        let addr = format!("D{}", i + 1);
        assert_eq!(
            w.cell(0, a1(&addr)).unwrap().formula.as_deref(),
            Some(*expression)
        );
        number(w, &addr, if edited { *after } else { *original });
    }
    if edited {
        assert!(w.spill_range(0, a1("D23")).is_none());
        assert!(w.effective_value(0, a1("D24")).is_none());
        error(w, "E1", "#REF!");
        number(w, "E2", 1.);
    } else {
        assert_eq!(w.spill_range(0, a1("D23")).unwrap().end, a1("D24"));
        number(w, "D24", 3.);
        number(w, "E1", 4.);
        number(w, "E2", 0.);
    }
}

#[test]
fn all_functions_recompute_poisoned_inputs_and_results_across_edits_and_save_reopen() {
    let mut w = matrix_workbook();
    let report = w.recalculate().unwrap();
    assert_eq!(report.total_formulas, 26);
    assert_matrix(&w, false);
    let clean = w.to_bytes().unwrap();
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        assert!(xml.contains(r#"<f t="array" ref="D23:D24">MODE.MULT(A1:A5)</f>"#));
        let mut parts = xml.split("</f><v>");
        let mut output = parts.next().unwrap().to_owned();
        let mut count = 0;
        for part in parts {
            let (_, rest) = part.split_once("</v>").unwrap();
            output.push_str("</f><v>-98765</v>");
            output.push_str(rest);
            count += 1;
        }
        assert_eq!(count, 26);
        output
    });
    let mut stale = Workbook::from_bytes(&poisoned).unwrap();
    for addr in ["A2", "D1", "D23", "E1"] {
        number(&stale, addr, -98765.);
    }
    stale.recalculate().unwrap();
    assert_matrix(&stale, false);
    for bytes in [clean, poisoned] {
        let mut w = Workbook::from_bytes(&bytes).unwrap();
        let report = w.recalculate_incremental().unwrap();
        assert_eq!(report.recalculated, report.total_formulas);
        assert_matrix(&w, false);
        put(&mut w, "A1", CellValue::Empty);
        let report = w.recalculate_incremental().unwrap();
        assert!(report.recalculated < report.total_formulas);
        assert_matrix(&w, true);
        w.recalculate().unwrap();
        assert_matrix(&w, true);
        let mut reopened = Workbook::from_bytes(&w.to_bytes().unwrap()).unwrap();
        reopened.recalculate().unwrap();
        assert_matrix(&reopened, true);
        put(&mut reopened, "A1", CellValue::Number(1.));
        reopened.recalculate_incremental().unwrap();
        assert_matrix(&reopened, false);
    }
}
