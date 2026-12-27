//! X07 dynamic functions through the public workbook and XLSX APIs.

mod support;

use setjoin_spreadsheet::{CellAddr, CellValue, Error, SpillBlockerKind, Workbook};
use support::{a1, replace_part_text};
use CellValue::{Boolean as B, Number as N};

fn text(s: &str) -> CellValue {
    CellValue::Text(s.to_owned())
}

fn error(s: &str) -> CellValue {
    CellValue::Error(s.to_owned())
}

fn workbook() -> Workbook {
    Workbook::with_sheet_name("Data").unwrap()
}

fn assert_result(wb: &Workbook, address: &str, cols: usize, expected: &[CellValue]) {
    let anchor = a1(address);
    let formula = &wb.cell(0, anchor).unwrap().formula;
    let shape = wb
        .spill_range(0, anchor)
        .map(|s| (s.rows as usize, s.cols as usize));
    assert_eq!(
        shape,
        (expected.len() > 1).then_some((expected.len() / cols, cols)),
        "{formula:?}"
    );
    for (index, value) in expected.iter().enumerate() {
        let addr = CellAddr::new(
            anchor.row() + (index / cols) as u32,
            anchor.column() + (index % cols) as u32,
        )
        .unwrap();
        assert_eq!(
            wb.effective_value(0, addr),
            Some(value),
            "{formula:?} at {addr}"
        );
    }
}

fn check(formula: &str, cols: usize, expected: &[CellValue]) {
    let mut wb = workbook();
    wb.set_formula(0, a1("D1"), formula).unwrap();
    wb.recalculate().unwrap();
    assert_result(&wb, "D1", cols, expected);
}

#[test]
fn filter_rows_columns_mask_errors_and_lazy_fallback() {
    check(
        "=FILTER({1,2;3,4;5,6},{TRUE;0;-2})",
        2,
        &[N(1.), N(2.), N(5.), N(6.)],
    );
    check(
        "=FILTER({1,2,3;4,5,6},{0,1,TRUE})",
        2,
        &[N(2.), N(3.), N(5.), N(6.)],
    );
    check("=FILTER({1;2},{1;0},1/0)", 1, &[N(1.)]);
    check("=FILTER({1;2},{0;0},{7,8})", 2, &[N(7.), N(8.)]);
    check(r#"=FILTER({1;2},{0;0},"none")"#, 1, &[text("none")]);
    check("=FILTER({1;2},{FALSE;0})", 1, &[error("#CALC!")]);
    check("=FILTER({1;2},{1;#N/A},9)", 1, &[error("#N/A")]);
    check("=FILTER({1,2},{#DIV/0!,0})", 1, &[error("#DIV/0!")]);
    check(
        "=FILTER({#N/A;2;#REF!},{0;1;1})",
        1,
        &[N(2.), error("#REF!")],
    );
    check("=FILTER({1;2},TRUE)", 1, &[N(1.), N(2.)]);
}

#[test]
fn single_results_work_as_scalars_and_retain_reference_aggregate_rules() {
    for (formula, expected) in [
        (r#"=IFERROR(FILTER({#N/A;2},{1;0}),"safe")"#, text("safe")),
        (
            r#"=IFNA(FILTER({#N/A;2},{1;0}),"missing")"#,
            text("missing"),
        ),
        ("=ISERROR(FILTER({#N/A;2},{1;0}))", B(true)),
        ("=ISNA(UNIQUE({#N/A;#N/A}))", B(true)),
        (r#"=IF(FILTER({5;6},{1;0})=5,"yes","no")"#, text("yes")),
        (r#"=LEN(UNIQUE({"Écho";"éCHO"}))"#, N(4.)),
        ("=ABS(FILTER({-5;2},{1;0}))", N(5.)),
        ("=ABS(FILTER({1;2},{0;0},{-5}))", N(5.)),
        ("=ISBLANK(FILTER({1;2},{0;0},A1))", B(false)),
        (r#"=UPPER(SORT({"abc"}))"#, text("ABC")),
        ("=-SORTBY({4},{1})+2", N(-2.)),
        ("=ISBLANK(FILTER(A1:A2,{1;0}))", B(false)),
        ("=COUNT(FILTER(A1:A2,{1;0}))", N(1.)),
        (r#"=SUM(FILTER({"5";"6"},{1;0}))"#, N(0.)),
        ("=COUNT(FILTER({#N/A;2},{1;0}))", N(0.)),
        (r#"=AVERAGE(UNIQUE({"5";"5"}),10)"#, N(10.)),
        (r#"=AND(TRUE,SORT({"ignored"}))"#, B(true)),
        (r#"=OR(FALSE,SORTBY({"ignored"},{1}))"#, B(false)),
    ] {
        check(formula, 1, &[expected]);
    }
    check(
        "=SORT({1,4;2,3},FILTER({1;2},{0;1}))",
        2,
        &[N(2.), N(3.), N(1.), N(4.)],
    );
}

#[test]
fn validation_and_conditional_formatting_accept_single_results() {
    use setjoin_spreadsheet::{
        CfRuleKind, CfStyle, ConditionalFormatRule, DataValidationRule, ValidationErrorStyle,
        ValidationOperator, ValidationType,
    };

    let mut wb = workbook();
    let addr = a1("A1");
    let formula = "=FILTER({TRUE;FALSE},{1;0}=A1)";
    wb.add_data_validation(
        0,
        DataValidationRule {
            sqref: vec![(addr, addr)],
            kind: ValidationType::CustomFormula,
            operator: ValidationOperator::Equal,
            error_style: ValidationErrorStyle::Stop,
            allow_blank: false,
            formula1: Some(formula.to_owned()),
            formula2: None,
            error_title: None,
            error_message: None,
            show_error_message: true,
        },
    )
    .unwrap();
    wb.add_conditional_format(
        0,
        ConditionalFormatRule::new(
            vec![(addr, addr)],
            1,
            false,
            CfRuleKind::Expression {
                formula: formula.to_owned(),
            },
            CfStyle {
                bold: Some(true),
                ..CfStyle::default()
            },
        ),
    )
    .unwrap();
    for (number, allowed) in [(1., true), (0., false)] {
        assert_eq!(
            wb.validate_cell_input(0, addr, &N(number))
                .unwrap()
                .is_allowed(),
            allowed
        );
        wb.set_cell_value(0, addr, N(number)).unwrap();
        let result = wb.evaluate_conditional_formatting(0, addr).unwrap();
        assert_eq!(result.matched_rules.len(), usize::from(allowed));
    }
}

#[test]
fn nested_blank_results_match_spill_references() {
    let mut wb = workbook();
    for (addr, value) in [("A2", 10.), ("A3", -5.), ("B2", 0.), ("B3", 1.)] {
        wb.set_cell_value(0, a1(addr), N(value)).unwrap();
    }
    for (inner, outer, expected) in [
        ("UNIQUE(A1:A3)", "COUNTA", vec![N(3.)]),
        ("UNIQUE(A1:A3)", "COUNT", vec![N(3.)]),
        ("FILTER(A1:A2,{TRUE;TRUE})", "AVERAGE", vec![N(5.)]),
        ("FILTER({1;2},{0;0},A1:A2)", "AVERAGE", vec![N(5.)]),
        ("UNIQUE(A1:A3)", "SORT", vec![N(-5.), N(0.), N(10.)]),
        ("FILTER(B1:B3,{1;1;1})", "UNIQUE", vec![N(0.), N(1.)]),
        ("SORT(A1:A3)", "COUNT", vec![N(3.)]),
        ("SORTBY(A1:A3,B1:B3)", "COUNT", vec![N(3.)]),
    ] {
        wb.set_formula(0, a1("C1"), inner).unwrap();
        wb.set_formula(0, a1("E1"), &format!("={outer}({inner})"))
            .unwrap();
        wb.set_formula(0, a1("G1"), &format!("={outer}(C1#)"))
            .unwrap();
        wb.recalculate().unwrap();
        assert_result(&wb, "G1", 1, &expected);
        assert_result(&wb, "E1", 1, &expected);
    }
}

#[test]
fn unique_compares_typed_records_and_preserves_original_cells() {
    check(
        r#"=UNIQUE({"Écho";"éCHO";1;"1";TRUE;1;FALSE})"#,
        1,
        &[text("Écho"), N(1.), text("1"), B(true), B(false)],
    );
    check(
        r#"=UNIQUE({"a",1;"A",2;"A",1;"b",2},,TRUE)"#,
        2,
        &[text("A"), N(2.), text("b"), N(2.)],
    );
    check(
        r#"=UNIQUE({"A","B","a","A";1,2,1,3},TRUE)"#,
        3,
        &[text("A"), text("B"), text("A"), N(1.), N(2.), N(3.)],
    );
    check("=UNIQUE({1,2,1;3,4,3},TRUE,TRUE)", 1, &[N(2.), N(4.)]);
    check("=UNIQUE({0;-0},,TRUE)", 1, &[error("#CALC!")]);
    check("=UNIQUE({1,1;2,2},TRUE,TRUE)", 1, &[error("#CALC!")]);
    check(
        "=UNIQUE({#N/A;#REF!;#N/A})",
        1,
        &[error("#N/A"), error("#REF!")],
    );

    // Two true blanks form one group. Zero and empty text are separate groups.
    let mut wb = workbook();
    wb.set_cell_value(0, a1("A2"), N(0.)).unwrap();
    wb.set_formula(0, a1("A4"), "=\"\"").unwrap();
    wb.set_formula(0, a1("C1"), "=UNIQUE(A1:A4)").unwrap();
    wb.set_formula(0, a1("E1"), "=UNIQUE(A1:A4,,TRUE)").unwrap();
    wb.recalculate().unwrap();
    assert_result(&wb, "C1", 1, &[N(0.), N(0.), text("")]);
    assert_result(&wb, "E1", 1, &[N(0.), text("")]);
}

#[test]
fn sort_and_sortby_use_stable_type_ranks_and_blanks_last_in_both_directions() {
    let mut wb = workbook();
    for (i, key) in [
        text("z"),
        B(true),
        error("#N/A"),
        N(-2.),
        B(false),
        text("Z"),
        N(10.),
        error("#REF!"),
        text("a"),
    ]
    .into_iter()
    .enumerate()
    {
        wb.set_cell_value(0, CellAddr::new(i as u32 + 2, 1).unwrap(), key)
            .unwrap();
    }
    for row in 1..=11 {
        wb.set_cell_value(0, CellAddr::new(row, 2).unwrap(), N(row as f64))
            .unwrap();
    }
    for (addr, formula) in [
        ("D1", "=SORT(A1:B11)"),
        ("G1", "=SORT(A1:B11,,-1)"),
        ("J1", "=SORTBY(B1:B11,A1:A11)"),
        ("L1", "=SORTBY(B1:B11,A1:A11,-1)"),
    ] {
        wb.set_formula(0, a1(addr), formula).unwrap();
    }
    wb.recalculate().unwrap();
    for (sort, sortby, order) in [
        ("D1", "J1", [5, 8, 10, 2, 7, 6, 3, 4, 9, 1, 11]),
        ("G1", "L1", [4, 9, 3, 6, 2, 7, 10, 8, 5, 1, 11]),
    ] {
        let ids: Vec<_> = order.iter().map(|&row| N(row as f64)).collect();
        assert_result(&wb, sortby, 1, &ids);
        let mut pairs = Vec::new();
        for row in order {
            pairs.push(
                wb.effective_value(0, CellAddr::new(row, 1).unwrap())
                    .cloned()
                    .unwrap_or(N(0.)),
            );
            pairs.push(N(row as f64));
        }
        assert_result(&wb, sort, 2, &pairs);
    }
}

#[test]
fn sort_columns_and_arbitrary_key_ties_move_whole_records() {
    check(
        "=SORT({10,20,30;1,3,1},2,-1,TRUE)",
        3,
        &[N(20.), N(10.), N(30.), N(3.), N(1.), N(1.)],
    );
    check(
        "=SORT({3,1;1,2;2,1},2)",
        2,
        &[N(3.), N(1.), N(2.), N(1.), N(1.), N(2.)],
    );
    check(
        "=SORTBY({1,2,3,4;5,6,7,8},{2,1,1,1},,{0,1,2,2},-1)",
        4,
        &[N(3.), N(4.), N(2.), N(1.), N(7.), N(8.), N(6.), N(5.)],
    );
    check(
        "=SORTBY({1;2;3;4;5},{1;1;1;1;0},1,{2;1;2;2;1},-1,{3;1;2;2;1})",
        1,
        &[N(5.), N(3.), N(4.), N(1.), N(2.)],
    );
    check(
        "=SORT(UNIQUE(FILTER({4;2;2;1},{1;1;1;0})))",
        1,
        &[N(2.), N(4.)],
    );
}

#[test]
fn bad_arguments_are_rejected_and_scalar_errors_propagate() {
    for formula in [
        "=FILTER({1;2},{1,0})",
        "=FILTER({1,2;3,4},{1,0;0,1})",
        "=FILTER({1,2;3,4},TRUE)",
        "=FILTER({1;2},{})",
        "=SORTBY({1;2},{})",
        r#"=FILTER({1;2},{1;"yes"})"#,
        "=FILTER(1)",
        "=UNIQUE()",
        "=UNIQUE(1,0,0,0)",
        "=SORT({1;2},0)",
        "=SORT({1;2},2)",
        "=SORT({1,2},1.5)",
        "=SORT({1,2},2,,TRUE)",
        "=SORT({1;2},1,0)",
        "=SORT({1;2},1,2)",
        "=SORTBY({1;2})",
        "=SORTBY({1;2},{1;2},-2)",
        "=SORTBY({1;2},{1;2;3})",
        "=SORTBY({1,2;3,4},{1,2;3,4})",
        "=SORTBY({1,2;3,4},{1;2},1,{1,2})",
        "=SORTBY({1;2},{1;2},1,,1)",
    ] {
        check(formula, 1, &[error("#VALUE!")]);
    }
    for formula in [
        "=UNIQUE({1;2},#N/A)",
        "=SORT({1;2},#N/A)",
        "=SORTBY({1;2},#N/A)",
        "=SORTBY({1;2},{1;2},#N/A)",
        "=FILTER({1;2},#N/A,9)",
    ] {
        check(formula, 1, &[error("#N/A")]);
    }
    let mut wb = workbook();
    wb.set_formula(0, a1("D2"), "=FILTER({1;2},A:A)").unwrap();
    wb.set_formula(0, a1("E2"), "=SORTBY({1;2},A:A)").unwrap();
    wb.recalculate().unwrap();
    for addr in ["D2", "E2"] {
        assert_result(&wb, addr, 1, &[error("#VALUE!")]);
    }
}

#[test]
fn blockers_and_dependents_recover_incrementally() {
    for formula in [
        "=FILTER({1;2},{1;1})",
        "=UNIQUE({1;2;2})",
        "=SORT({2;1})",
        "=SORTBY({2;1},{2;1})",
    ] {
        let mut wb = workbook();
        wb.set_formula(0, a1("D1"), formula).unwrap();
        wb.set_cell_value(0, a1("D2"), N(42.)).unwrap();
        wb.set_formula(0, a1("F1"), "=SUM(D1#)").unwrap();
        wb.recalculate().unwrap();
        assert_result(&wb, "D1", 1, &[error("#SPILL!")]);
        assert_result(&wb, "F1", 1, &[error("#SPILL!")]);
        assert_eq!(wb.effective_value(0, a1("D2")), Some(&N(42.)));
        assert_eq!(
            wb.spill_diagnostic(0, a1("D1")).unwrap().kind,
            SpillBlockerKind::Occupied
        );
        wb.clear_cell(0, a1("D2")).unwrap();
        wb.recalculate_incremental().unwrap();
        assert!(wb.spill_diagnostic(0, a1("D1")).is_none());
        assert_result(&wb, "D1", 1, &[N(1.), N(2.)]);
        assert_result(&wb, "F1", 1, &[N(3.)]);
    }
}

fn assert_chain(wb: &Workbook, edited: bool) {
    if edited {
        assert_result(wb, "B1", 1, &[N(1.)]);
        assert_result(wb, "D1", 1, &[N(2.), N(3.), N(2.), N(4.)]);
        assert_result(wb, "F1", 1, &[N(2.), N(3.), N(4.)]);
        assert_result(wb, "H1", 1, &[N(4.), N(3.), N(2.)]);
        assert_result(wb, "J1", 1, &[N(2.), N(3.), N(4.)]);
        assert_result(wb, "L1", 1, &[N(9.)]);
    } else {
        assert_result(wb, "B1", 1, &[N(2.)]);
        assert_result(wb, "D1", 1, &[N(3.), N(3.), N(4.)]);
        assert_result(wb, "F1", 1, &[N(3.), N(4.)]);
        assert_result(wb, "H1", 1, &[N(4.), N(3.)]);
        assert_result(wb, "J1", 1, &[N(3.), N(4.)]);
        assert_result(wb, "L1", 1, &[N(7.)]);
        assert!(!wb.is_spilled_cell(0, a1("D4")));
        assert!(!wb.is_spilled_cell(0, a1("J3")));
    }
}

#[test]
fn clean_and_poisoned_xlsx_recompute_spill_chains_after_a1_edit_and_reopen() {
    let mut wb = workbook();
    for (row, value) in [3., 1., 3., 2., 4.].into_iter().enumerate() {
        wb.set_cell_value(0, CellAddr::new(row as u32 + 1, 1).unwrap(), N(value))
            .unwrap();
    }
    let formulas = [
        ("B1", "A1-1"),
        ("D1", "_xlfn._xlws.FILTER(A1:A5,A1:A5>B1)"),
        ("F1", "_xlfn.UNIQUE(D1#)"),
        ("H1", "_xlfn._xlws.SORT(F1#,,-1)"),
        ("J1", "_xlfn.SORTBY(H1#,H1#)"),
        ("L1", "SUM(J1#)"),
    ];
    for (addr, formula) in formulas {
        wb.set_formula(0, a1(addr), formula).unwrap();
    }
    wb.recalculate().unwrap();
    assert_chain(&wb, false);
    let clean = wb.to_bytes().unwrap();
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        assert_eq!(xml.matches("</f><v>").count(), formulas.len());
        let xml = xml.replace("</f><v>", "</f><v>999");
        // Add a bogus formula-less follower inside the imported D1:D3 ref.
        let a2 = r#"<c r="A2"><v>1</v></c>"#;
        assert!(xml.contains(a2));
        xml.replace(a2, &format!(r#"{a2}<c r="D2"><v>888</v></c>"#))
    });
    for (bytes, imported_sum) in [(&clean, 7.), (&poisoned, 9997.)] {
        let mut reopened = Workbook::from_bytes(bytes).unwrap();
        assert_eq!(
            reopened.effective_value(0, a1("L1")),
            Some(&N(imported_sum))
        );
        assert_eq!(reopened.evaluate_cell(0, a1("L1")).unwrap(), N(7.));
        reopened.recalculate_incremental().unwrap();
        assert_chain(&reopened, false);
        reopened.set_cell_value(0, a1("A1"), N(2.)).unwrap();
        let mut full = reopened.clone();
        reopened.recalculate_incremental().unwrap();
        full.recalculate().unwrap();
        assert_chain(&reopened, true);
        assert_chain(&full, true);
        let mut saved = Workbook::from_bytes(&reopened.to_bytes().unwrap()).unwrap();
        for (addr, formula) in formulas {
            let cell = saved.cell(0, a1(addr)).unwrap();
            assert_eq!(cell.formula.as_deref(), Some(formula));
            assert_eq!(cell.cached.as_ref(), full.effective_value(0, a1(addr)));
        }
        saved.recalculate().unwrap();
        assert_chain(&saved, true);
        saved.set_cell_value(0, a1("A1"), N(3.)).unwrap();
        saved.recalculate_incremental().unwrap();
        assert_chain(&saved, false);
    }
}

#[test]
fn comparison_work_and_materialized_cells_fail_closed_even_under_iferror() {
    let tied_keys = "SORTBY(A1:A65536,B1:B65536,1,B1:B65536,1,B1:B65536,1,B1:B65536)";
    // An unselected fallback must not spend its budget.
    check(
        &format!("=FILTER({{1;2}},{{1;0}},{tied_keys})"),
        1,
        &[N(1.)],
    );
    let many_arrays = format!("SUM({})", ["UNIQUE(A1:A60000)"; 9].join(","));
    for (expr, reason) in [
        (tied_keys, "work budget"),
        (many_arrays.as_str(), "materialized value element budget"),
    ] {
        let mut wb = workbook();
        wb.set_formula(0, a1("C1"), "=1+1").unwrap();
        wb.set_formula(0, a1("D1"), &format!("=IFERROR({expr},42)"))
            .unwrap();
        let failure = wb.recalculate_incremental().unwrap_err();
        assert!(
            matches!(&failure, Error::LimitExceeded(message) if message.contains(reason)),
            "{failure}"
        );
        for addr in ["C1", "D1"] {
            assert!(wb.cell(0, a1(addr)).unwrap().cached.is_none());
        }
        assert!(wb.spill_ranges(0).is_empty());
        wb.clear_cell(0, a1("D1")).unwrap();
        wb.recalculate_incremental().unwrap();
        assert_result(&wb, "C1", 1, &[N(2.)]);
    }
}
