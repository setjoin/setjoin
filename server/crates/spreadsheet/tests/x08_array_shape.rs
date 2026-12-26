//! X08 (#1137) exercises the public workbook, C04 spill engine and XLSX reader.
mod support;

use setjoin_spreadsheet::{
    CellAddr, CellValue, CfRuleKind, CfStyle, ConditionalFormatRule, DataValidationRule, Error,
    SpillBlockerKind, ValidationErrorStyle, ValidationOperator, ValidationType, Workbook,
};
use support::{a1, replace_part_text};

fn n(value: i32) -> CellValue {
    CellValue::Number(f64::from(value))
}

fn error(literal: &str) -> CellValue {
    CellValue::Error(literal.to_owned())
}

fn check(wb: &Workbook, formula: &str, cols: u32, expected: &[CellValue]) {
    let rows = expected.len() as u32 / cols;
    assert_eq!(expected.len() as u32, rows * cols);
    let shape = wb.spill_range(0, a1("D1")).map(|s| (s.rows, s.cols));
    assert_eq!(
        shape,
        (expected.len() > 1).then_some((rows, cols)),
        "{formula}"
    );
    for (i, value) in expected.iter().enumerate() {
        let addr = CellAddr::new(1 + i as u32 / cols, 4 + i as u32 % cols).unwrap();
        assert_eq!(
            wb.effective_value(0, addr),
            Some(value),
            "{formula} at {addr:?}"
        );
    }
}

fn evaluate(formula: &str, cols: u32, expected: &[CellValue]) {
    let mut wb = Workbook::new();
    wb.set_formula(0, a1("D1"), formula).unwrap();
    wb.recalculate().unwrap();
    check(&wb, formula, cols, expected);
}

fn cases(a: i32) -> Vec<(&'static str, u32, Vec<CellValue>)> {
    let b = a + 1;
    let na = || error("#N/A");
    vec![
        (
            "CHOOSECOLS(A1:B2,-1,1,-1)",
            3,
            vec![n(b), n(a), n(b), n(4), n(3), n(4)],
        ),
        (
            "CHOOSEROWS(A1:B2,2,-2,2)",
            2,
            vec![n(3), n(4), n(a), n(b), n(3), n(4)],
        ),
        ("DROP(A1:B2,-1)", 2, vec![n(a), n(b)]),
        ("TAKE(A1:B2,,-1)", 1, vec![n(b), n(4)]),
        (
            "EXPAND(A1:B2,3,3)",
            3,
            vec![n(a), n(b), na(), n(3), n(4), na(), na(), na(), na()],
        ),
        (
            "HSTACK(A1:A2,B1,8)",
            3,
            vec![n(a), n(b), n(8), n(3), na(), na()],
        ),
        (
            "VSTACK(A1:B1,A2,8)",
            2,
            vec![n(a), n(b), n(3), na(), n(8), na()],
        ),
        ("TOCOL(A1:B2)", 1, vec![n(a), n(b), n(3), n(4)]),
        ("TOROW(A1:B2,,TRUE)", 4, vec![n(a), n(3), n(b), n(4)]),
        ("TRANSPOSE(A1:B2)", 2, vec![n(a), n(3), n(b), n(4)]),
        (
            "WRAPCOLS(TOROW(A1:B2),3)",
            2,
            vec![n(a), n(4), n(b), na(), n(3), na()],
        ),
        (
            "WRAPROWS(TOCOL(A1:B2),3)",
            3,
            vec![n(a), n(b), n(3), n(4), na(), na()],
        ),
    ]
}

fn workbook(formula: &str) -> Workbook {
    let mut wb = Workbook::new();
    wb.set_cell_value(0, a1("A1"), n(1)).unwrap();
    wb.set_formula(0, a1("B1"), "A1+1").unwrap();
    wb.set_cell_value(0, a1("A2"), n(3)).unwrap();
    wb.set_cell_value(0, a1("B2"), n(4)).unwrap();
    wb.set_formula(0, a1("D1"), formula).unwrap();
    wb.set_formula(0, a1("J1"), "SUM(TOCOL(D1#,2))").unwrap();
    wb
}

fn poison(bytes: &[u8]) -> Vec<u8> {
    replace_part_text(bytes, "xl/worksheets/sheet1.xml", |xml| {
        let doc = roxmltree::Document::parse(xml).unwrap();
        let caches: Vec<_> = doc
            .descendants()
            .filter(|node| {
                node.has_tag_name("v")
                    && node
                        .parent()
                        .unwrap()
                        .children()
                        .any(|n| n.has_tag_name("f"))
            })
            .map(|node| node.range())
            .collect();
        assert_eq!(caches.len(), 3);
        let mut changed = xml.to_owned();
        for range in caches.into_iter().rev() {
            changed.replace_range(range, "<v>999999</v>");
        }
        changed
    })
}

fn verify_chain(wb: &Workbook, formula: &str, cols: u32, expected: &[CellValue]) {
    check(wb, formula, cols, expected);
    let sum = expected
        .iter()
        .filter_map(|v| match v {
            CellValue::Number(x) => Some(*x),
            _ => None,
        })
        .sum::<f64>();
    assert_eq!(
        wb.effective_value(0, a1("J1")),
        Some(&CellValue::Number(sum)),
        "{formula}"
    );
}

#[test]
fn clean_and_poisoned_caches_recalculate_all_functions_and_round_trip() {
    for ((formula, cols, before), (_, _, after)) in cases(1).into_iter().zip(cases(7)) {
        let mut clean = workbook(formula);
        clean.recalculate().unwrap();
        verify_chain(&clean, formula, cols, &before);
        let bytes = clean.to_bytes().unwrap();
        let mut poisoned = Workbook::from_bytes(&poison(&bytes)).unwrap();
        for addr in ["B1", "D1", "J1"] {
            let cell = poisoned.sheet(0).unwrap().cell(a1(addr)).unwrap();
            assert_eq!(cell.cached, Some(n(999999)));
        }
        assert_eq!(poisoned.evaluate_cell(0, a1("D1")).unwrap(), before[0]);
        poisoned.recalculate_incremental().unwrap();
        verify_chain(&poisoned, formula, cols, &before);
        for mut wb in [clean, poisoned] {
            wb.set_cell_value(0, a1("A1"), n(7)).unwrap();
            wb.recalculate_incremental().unwrap();
            verify_chain(&wb, formula, cols, &after);
            wb.recalculate().unwrap();
            verify_chain(&wb, formula, cols, &after);
            let mut reopened = Workbook::from_bytes(&wb.to_bytes().unwrap()).unwrap();
            assert_eq!(
                reopened
                    .sheet(0)
                    .unwrap()
                    .cell(a1("D1"))
                    .unwrap()
                    .formula
                    .as_deref(),
                Some(formula)
            );
            reopened.recalculate().unwrap();
            verify_chain(&reopened, formula, cols, &after);
        }
    }
}

#[test]
fn occupied_spills_clear_and_recover_for_all_functions() {
    for (formula, cols, expected) in cases(1) {
        let mut wb = workbook(formula);
        wb.recalculate().unwrap();
        let blocker = wb.spill_range(0, a1("D1")).unwrap().end;
        wb.set_cell_value(0, blocker, n(91)).unwrap();
        wb.recalculate_incremental().unwrap();
        check(&wb, formula, 1, &[error("#SPILL!")]);
        assert_eq!(
            wb.spill_diagnostic(0, a1("D1")).unwrap().kind,
            SpillBlockerKind::Occupied
        );
        assert_eq!(wb.effective_value(0, blocker), Some(&n(91)));
        wb.clear_cell(0, blocker).unwrap();
        wb.recalculate_incremental().unwrap();
        assert!(wb.spill_diagnostic(0, a1("D1")).is_none());
        verify_chain(&wb, formula, cols, &expected);
    }
}

#[test]
fn resizing_drops_poisoned_followers_and_updates_ghost_consumers() {
    let mut wb = Workbook::new();
    wb.set_cell_value(0, a1("A1"), n(3)).unwrap();
    let formula = "TAKE({1,2,3},,A1)";
    wb.set_formula(0, a1("D1"), formula).unwrap();
    wb.set_formula(0, a1("J1"), "F1+10").unwrap();
    wb.recalculate().unwrap();
    let bytes = replace_part_text(&wb.to_bytes().unwrap(), "xl/worksheets/sheet1.xml", |xml| {
        assert!(xml.contains(r#"ref="D1:F1""#));
        let changed = xml.replace(r#"<c r="J1""#, r#"<c r="F1"><v>999999</v></c><c r="J1""#);
        assert_ne!(changed, xml);
        changed
    });
    let mut wb = Workbook::from_bytes(&bytes).unwrap();
    wb.recalculate_incremental().unwrap();
    check(&wb, formula, 3, &[n(1), n(2), n(3)]);
    assert_eq!(wb.effective_value(0, a1("J1")), Some(&n(13)));
    wb.set_cell_value(0, a1("A1"), n(2)).unwrap();
    wb.recalculate_incremental().unwrap();
    check(&wb, formula, 2, &[n(1), n(2)]);
    assert!(wb.spilled_value(0, a1("F1")).is_none());
    assert_eq!(wb.effective_value(0, a1("J1")), Some(&n(10)));
}

#[test]
fn grid_boundary_applies_to_the_final_result_only() {
    let mut wb = Workbook::new();
    let edge = a1("XFD1");
    wb.set_formula(0, edge, "TRANSPOSE({1;2})").unwrap();
    wb.recalculate().unwrap();
    assert_eq!(wb.effective_value(0, edge), Some(&error("#SPILL!")));
    assert_eq!(
        wb.spill_diagnostic(0, edge).unwrap().kind,
        SpillBlockerKind::Boundary
    );
    wb.set_formula(0, edge, "TOCOL(TRANSPOSE({1;2}))").unwrap();
    wb.recalculate_incremental().unwrap();
    assert_eq!(wb.spill_range(0, edge).unwrap().end, a1("XFD2"));
    assert_eq!(wb.effective_value(0, a1("XFD2")), Some(&n(2)));
}

#[test]
fn signed_indices_and_counts_preserve_order_and_omissions() {
    evaluate(
        "_xlfn.ChooseCols({1,2,3;4,5,6},{-1,1},2)",
        3,
        &[n(3), n(1), n(2), n(6), n(4), n(5)],
    );
    evaluate("CHOOSEROWS({1;2;3},{-1;1;1})", 1, &[n(3), n(1), n(1)]);
    evaluate(
        "DROP({1,2,3;4,5,6;7,8,9},1,-1)",
        2,
        &[n(4), n(5), n(7), n(8)],
    );
    evaluate("DROP({1,2;3,4},,1)", 1, &[n(2), n(4)]);
    evaluate("TAKE({1,2,3;4,5,6},-1,2)", 2, &[n(4), n(5)]);
    evaluate("TAKE({1,2;3,4},99,-99)", 2, &[n(1), n(2), n(3), n(4)]);
    evaluate("TAKE(A:A,2)", 1, &[n(0), n(0)]);
    evaluate("CHOOSEROWS(A:B,-1)", 2, &[n(0), n(0)]);
    evaluate("TAKE({1,2;3,4},1,-1)", 1, &[n(2)]);
    evaluate("CHOOSECOLS({1,2},#REF!)", 1, &[error("#REF!")]);
}

#[test]
fn dimensions_padding_orientation_and_typed_values() {
    let text = || CellValue::Text("x".to_owned());
    evaluate("EXPAND({1,2},2,,\"x\")", 2, &[n(1), n(2), text(), text()]);
    evaluate(
        "EXPAND({1;2},,2,FALSE)",
        2,
        &[
            n(1),
            CellValue::Boolean(false),
            n(2),
            CellValue::Boolean(false),
        ],
    );
    evaluate("EXPAND(7,2)", 1, &[n(7), error("#N/A")]);
    evaluate(
        "TRANSPOSE({1,2,3;4,5,6})",
        2,
        &[n(1), n(4), n(2), n(5), n(3), n(6)],
    );
    evaluate(
        "WRAPCOLS({1;2;3;4;5},2,\"x\")",
        3,
        &[n(1), n(3), n(5), n(2), n(4), text()],
    );
    evaluate("WRAPROWS({1,2},4,0)", 4, &[n(1), n(2), n(0), n(0)]);
    evaluate(
        "HSTACK({TRUE;#DIV/0!},\"x\")",
        2,
        &[
            CellValue::Boolean(true),
            text(),
            error("#DIV/0!"),
            error("#N/A"),
        ],
    );
    evaluate("TOROW(VSTACK({1,2},3),2)", 3, &[n(1), n(2), n(3)]);
}

#[test]
fn sparse_blanks_are_distinct_from_empty_text_zero_and_errors() {
    let mut wb = Workbook::new();
    wb.set_cell_value(0, a1("A1"), n(1)).unwrap();
    wb.set_cell_value(0, a1("C1"), error("#N/A")).unwrap();
    wb.set_cell_value(0, a1("A2"), n(0)).unwrap();
    wb.set_formula(0, a1("B2"), "\"\"").unwrap();
    wb.set_cell_value(0, a1("C2"), n(6)).unwrap();
    let empty = || CellValue::Text(String::new());
    for (formula, cols, values) in [
        ("TOCOL(A:A,1,TRUE)", 1, vec![n(1), n(0)]),
        ("TOROW(A:C,3)", 4, vec![n(1), n(0), empty(), n(6)]),
        (
            "TOROW(A1:C2,0)",
            6,
            vec![n(1), n(0), error("#N/A"), n(0), empty(), n(6)],
        ),
        (
            "TOCOL(A1:C2,1)",
            1,
            vec![n(1), error("#N/A"), n(0), empty(), n(6)],
        ),
        (
            "TOROW(A1:C2,2,TRUE)",
            5,
            vec![n(1), n(0), n(0), empty(), n(6)],
        ),
        ("TOCOL(A1:C2,3,TRUE)", 1, vec![n(1), n(0), empty(), n(6)]),
        ("TOROW(A1:C2,3,FALSE)", 4, vec![n(1), n(0), empty(), n(6)]),
    ] {
        wb.set_formula(0, a1("D1"), formula).unwrap();
        wb.recalculate_incremental().unwrap();
        check(&wb, formula, cols, &values);
    }
}

#[test]
fn wrap_rejects_nonpositive_integer_counts_with_num() {
    for formula in [
        "WRAPCOLS(1,-1)",
        "WRAPCOLS(1,0)",
        "WRAPROWS(1,-1)",
        "WRAPROWS(1,0)",
    ] {
        evaluate(formula, 1, &[error("#NUM!")]);
    }
}

#[test]
fn one_cell_errors_reach_error_handlers() {
    evaluate("IFERROR(TAKE({#N/A,1},1,1),42)", 1, &[n(42)]);
    evaluate("IFNA(TAKE(EXPAND(1,2),-1),0)", 1, &[n(0)]);
    evaluate("IFNA(TRANSPOSE(#DIV/0!),0)", 1, &[error("#DIV/0!")]);
    evaluate(
        "ISERROR(TAKE({#N/A,1},1,1))",
        1,
        &[CellValue::Boolean(true)],
    );

    let mut wb = Workbook::new();
    let formula = "IFERROR(CHOOSEROWS(A1:A2,1),42)";
    wb.set_cell_value(0, a1("A1"), error("#REF!")).unwrap();
    wb.set_formula(0, a1("D1"), formula).unwrap();
    wb.recalculate().unwrap();
    check(&wb, formula, 1, &[n(42)]);
    wb.set_cell_value(0, a1("A1"), n(7)).unwrap();
    wb.recalculate_incremental().unwrap();
    check(&wb, formula, 1, &[n(7)]);
}

#[test]
fn one_cell_controls_and_padding_distinguish_blanks_from_omissions() {
    evaluate(
        "TAKE({1,2;3,4;5,6},TAKE({2,3},1,1))",
        2,
        &[n(1), n(2), n(3), n(4)],
    );
    let x = CellValue::Text("x".to_owned());
    evaluate(
        r#"EXPAND({1,2},2,2,TAKE({"x","y"},1,1))"#,
        2,
        &[n(1), n(2), x.clone(), x],
    );
    evaluate("EXPAND(7,2,,TAKE(A1:A2,1))", 1, &[n(7), n(0)]);
    evaluate("TAKE({1,2;3,4},TAKE(A1:A2,1),1)", 1, &[error("#VALUE!")]);
    evaluate("ISBLANK(TAKE(A1:A2,1))", 1, &[CellValue::Boolean(true)]);
}

#[test]
fn one_cell_results_coerce_as_scalars_and_aggregate_as_references() {
    evaluate(r#"LEN(TAKE({"abc","def"},1,1))"#, 1, &[n(3)]);
    evaluate("IF(TAKE({TRUE,FALSE},1,1),1,2)", 1, &[n(1)]);
    evaluate("ABS(TOCOL({-4,#N/A},2))", 1, &[n(4)]);
    evaluate("COUNT(HSTACK(TRUE))", 1, &[n(0)]);
    evaluate(r#"SUM(CHOOSECOLS({"5",2},1))"#, 1, &[n(0)]);
}

#[test]
fn one_cell_boolean_results_drive_validation_and_conditional_formatting() {
    let mut wb = Workbook::new();
    let addr = a1("A1");
    let formula = "TAKE(A1:A2>0,1)";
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
    for (value, expected) in [(1, true), (-1, false)] {
        assert_eq!(
            wb.validate_cell_input(0, addr, &n(value))
                .unwrap()
                .is_allowed(),
            expected
        );
        wb.set_cell_value(0, addr, n(value)).unwrap();
        let cf = wb.evaluate_conditional_formatting(0, addr).unwrap();
        assert_eq!(cf.matched_rules.len(), usize::from(expected));
    }
}

#[test]
fn invalid_parameters_and_empty_results() {
    for formula in [
        "CHOOSECOLS({1,2},0)",
        "CHOOSECOLS({1,2},-3)",
        "CHOOSEROWS({1;2},3)",
        "CHOOSEROWS({1;2},0)",
        "TAKE({1;2},0)",
        "TAKE({1,2},,0)",
        "DROP({1;2},0)",
        "DROP({1,2},,0)",
        "TAKE(1)",
        "DROP(1,,)",
        "EXPAND({1,2;3,4},1,3)",
        "EXPAND({1,2},2,1)",
        "EXPAND(1,-1)",
        "WRAPCOLS({1,2;3,4},2)",
        "WRAPROWS({1,2;3,4},2)",
        r#"WRAPCOLS(1,"bad")"#,
        r#"WRAPROWS(1,"bad")"#,
        "WRAPROWS(1,1.5)",
        "TOROW(1,-1)",
        "TOCOL(1,4)",
        "TOROW(1,0.5)",
        "TRANSPOSE(1,2)",
        "VSTACK()",
        "HSTACK()",
        "CHOOSECOLS(1)",
    ] {
        evaluate(formula, 1, &[error("#VALUE!")]);
    }
    for formula in [
        "DROP({1,2;3,4},2)",
        "DROP({1,2},,-2)",
        "DROP({1;2},-3)",
        "TOCOL(A1:B2,1)",
        "TOROW({#N/A,#DIV/0!},2)",
        "TOCOL(A1,3)",
        "TRANSPOSE({})",
    ] {
        evaluate(formula, 1, &[error("#CALC!")]);
    }
}

#[test]
fn huge_shapes_and_amplified_text_abort_atomically_before_spilling() {
    for formula in [
        "EXPAND(1,1E100,1E100)",
        "EXPAND(1,257,256)",
        "WRAPROWS(1,1E100)",
        "WRAPCOLS(1,1E100)",
        "HSTACK(A1:A65536,B1)",
        "VSTACK(A1:B32768,1)",
        "CHOOSECOLS(A1:A32769,1,1)",
        "TRANSPOSE(A1:A65537)",
        "EXPAND(1,256,256,A1)",
        "WRAPCOLS(1,5000,A1)",
    ] {
        let mut wb = Workbook::new();
        wb.set_cell_value(0, a1("A1"), CellValue::Text("a".repeat(32767)))
            .unwrap();
        wb.set_formula(0, a1("D1"), &format!("IFERROR({formula},42)"))
            .unwrap();
        let before = wb.to_bytes().unwrap();
        assert!(
            matches!(wb.recalculate(), Err(Error::LimitExceeded(_))),
            "{formula}"
        );
        assert_eq!(wb.to_bytes().unwrap(), before);
        assert!(wb.spill_ranges(0).is_empty());
    }
}
