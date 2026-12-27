//! X15 (#1089). Exercise the public workbook path including file caches and C04.
mod support;

use setjoin_spreadsheet::{CellAddr, CellValue, SpillBlockerKind, Workbook};
use support::{a1, replace_part_text};

fn assert_number(value: &CellValue, expected: f64, label: &str) {
    let CellValue::Number(actual) = value else {
        panic!("{label}: expected {expected}, got {value:?}");
    };
    assert!(
        (actual - expected).abs() <= 1e-12 * expected.abs().max(1.0),
        "{label}: expected {expected}, got {actual}"
    );
}

fn evaluate(wb: &mut Workbook, formula: &str) -> CellValue {
    wb.set_formula(0, a1("Z1"), formula).expect("valid formula");
    wb.evaluate_cell(0, a1("Z1")).expect("evaluation")
}

fn check_numbers(wb: &mut Workbook, cases: &[(&str, f64)]) {
    for &(formula, expected) in cases {
        assert_number(&evaluate(wb, formula), expected, formula);
    }
}

fn check_errors(wb: &mut Workbook, expected: &str, formulas: &[&str]) {
    for formula in formulas {
        assert_eq!(
            evaluate(wb, formula),
            CellValue::Error(expected.into()),
            "{formula}"
        );
    }
}

// Independent expected results for [1,2,3,4,10] and [7,2,3,4,10]. B1 is a
// formula so even the observations themselves have an untrusted cache.
const CASES: [(&str, f64, f64); 23] = [
    ("PERCENTILE.EXC(B1:B5,0.25)", 1.5, 2.5),
    ("PERCENTILE.INC(B1:B5,0.25)", 2.0, 3.0),
    ("PERCENTRANK.EXC(B1:B5,3.5)", 0.583, 0.416),
    ("PERCENTRANK.INC(B1:B5,3.5)", 0.625, 0.375),
    ("QUARTILE.EXC(B1:B5,3)", 7.0, 8.5),
    ("QUARTILE.INC(B1:B5,3)", 4.0, 7.0),
    ("STDEV.P(B1:B5)", 3.1622776601683795, 2.9257477676655586),
    ("STDEV.S(B1:B5)", 3.5355339059327378, 3.271085446759225),
    ("STDEVA(B1:B5)", 3.5355339059327378, 3.271085446759225),
    ("STDEVPA(B1:B5)", 3.1622776601683795, 2.9257477676655586),
    ("VAR.P(B1:B5)", 10.0, 8.56),
    ("VAR.S(B1:B5)", 12.5, 10.7),
    ("VARA(B1:B5)", 12.5, 10.7),
    ("VARPA(B1:B5)", 10.0, 8.56),
    ("KURT(B1:B5)", 3.152, -0.6664337496724597),
    ("LARGE(B1:B5,2)", 4.0, 7.0),
    ("RANK.AVG(3,B1:B5,1)", 3.0, 2.0),
    ("RANK.EQ(3,B1:B5)", 3.0, 4.0),
    ("SKEW(B1:B5)", 1.697056274847714, 0.848556535669045),
    ("SKEW.P(B1:B5)", 1.1384199576606164, 0.5692290289523128),
    ("SMALL(B1:B5,2)", 2.0, 3.0),
    ("STANDARDIZE(B1,3,2)", -1.0, 2.0),
    ("FREQUENCY(B1:B5,{2,5})", 2.0, 1.0),
];

fn example() -> Workbook {
    let mut wb = Workbook::new();
    for (addr, x) in [("A1", 1.), ("B2", 2.), ("B3", 3.), ("B4", 4.), ("B5", 10.)] {
        wb.set_cell_value(0, a1(addr), CellValue::Number(x))
            .expect("input");
    }
    wb.set_formula(0, a1("B1"), "A1").expect("source");
    for (i, &(formula, _, _)) in CASES.iter().enumerate() {
        wb.set_formula(0, CellAddr::new(i as u32 + 1, 3).expect("address"), formula)
            .expect("formula");
    }
    wb.set_formula(0, a1("D1"), "SUM(C23#)")
        .expect("spill consumer");
    wb.set_formula(0, a1("D2"), "VAR.S(B2:B3)")
        .expect("unrelated");
    wb
}

fn check_example(wb: &Workbook, edited: bool) {
    for (i, &(formula, before, after)) in CASES.iter().enumerate() {
        let cell = wb
            .cell(0, CellAddr::new(i as u32 + 1, 3).expect("address"))
            .expect("cell");
        assert_eq!(cell.formula.as_deref(), Some(formula));
        assert_number(
            cell.cached.as_ref().expect("cache"),
            if edited { after } else { before },
            formula,
        );
    }
    assert_eq!(
        wb.spill_range(0, a1("C23")).expect("spill").to_a1_ref(),
        "C23:C25"
    );
    for (address, expected) in [
        ("B1", if edited { 7. } else { 1. }),
        ("C24", 2.),
        ("C25", if edited { 2. } else { 1. }),
        ("D1", 5.),
        ("D2", 0.5),
    ] {
        assert_eq!(
            wb.effective_value(0, a1(address)),
            Some(&CellValue::Number(expected)),
            "{address}"
        );
    }
}

fn poison(bytes: &[u8]) -> Vec<u8> {
    replace_part_text(bytes, "xl/worksheets/sheet1.xml", |xml| {
        let mut corrupted = xml.to_owned();
        let doc = roxmltree::Document::parse(xml).expect("sheet XML");
        let mut changed = 0;
        for formula in doc
            .descendants()
            .rev()
            .filter(|node| node.tag_name().name() == "f")
        {
            let cache = formula.next_sibling_element().expect("cache node");
            assert_eq!(cache.tag_name().name(), "v");
            corrupted.replace_range(cache.range(), "<v>-98765</v>");
            changed += 1;
        }
        assert_eq!(changed, CASES.len() + 3);
        corrupted
    })
}

#[test]
fn all_functions_recalculate_clean_and_poisoned_files_after_edit_and_roundtrip() {
    let mut baseline = example();
    baseline.recalculate().expect("initial full");
    check_example(&baseline, false);
    let clean = baseline.to_bytes().expect("save");
    let poisoned = poison(&clean);
    for bytes in [&clean, &poisoned] {
        let mut wb = Workbook::from_bytes(bytes).expect("open");
        if bytes == &poisoned {
            for (_, cell) in wb
                .sheet(0)
                .expect("sheet")
                .cells()
                .filter(|(_, c)| c.formula.is_some())
            {
                assert_eq!(cell.cached, Some(CellValue::Number(-98765.)));
            }
            assert_number(
                &wb.evaluate_cell(0, a1("C12"))
                    .expect("fresh sample variance"),
                12.5,
                "VAR.S",
            );
        }
        let mut full = wb.clone();
        full.recalculate().expect("full from file");
        check_example(&full, false);
        let initial = wb.recalculate_incremental().expect("first incremental");
        assert_eq!(initial.recalculated, initial.total_formulas);
        check_example(&wb, false);
        wb.set_cell_value(0, a1("A1"), CellValue::Number(7.))
            .expect("edit A1");
        let report = wb.recalculate_incremental().expect("dirty closure");
        assert_eq!(report.recalculated, report.total_formulas - 1);
        check_example(&wb, true);
        let saved = wb.to_bytes().expect("save edited");
        wb.recalculate().expect("full after edit");
        check_example(&wb, true);
        assert_eq!(saved, wb.to_bytes().expect("same caches"));
        let mut reopened = Workbook::from_bytes(&saved).expect("reopen");
        for (address, cell) in wb.sheet(0).expect("sheet").cells() {
            assert_eq!(reopened.cell(0, address), Some(cell));
        }
        reopened.recalculate().expect("restore ghosts");
        check_example(&reopened, true);
    }
}

#[test]
fn small_residuals_survive_large_offsets_and_rescaling() {
    let mut wb = Workbook::new();
    for (address, x) in [("A1", 1.), ("A2", 2.), ("A3", 3.), ("A4", 5.)] {
        wb.set_cell_value(0, a1(address), CellValue::Number(1e9 + x))
            .expect("offset");
    }
    check_numbers(
        &mut wb,
        &[
            ("VAR.S(A1:A3)", 1.),
            ("VAR.P(A1:A3)", 2. / 3.),
            ("STDEV.S(A1:A3)", 1.),
            ("STDEV.P(A1:A3)", (2_f64 / 3.).sqrt()),
            ("SKEW(A1:A3)", 0.),
            ("SKEW(A1:A4)", 0.7528371991317258),
            ("SKEW.P(A1:A4)", 0.434650759574666),
            ("KURT(A1:A4)", 12. / 35.),
            ("VAR.S(10000000000000000,10000000000000002)", 2.),
            ("SKEW.P({1,2,3,5}*1E-100)", 0.434650759574666),
            ("KURT({1,2,3,5}*1E100)", 12. / 35.),
            ("STANDARDIZE(1E308,-1E308,1E308)", 2.),
        ],
    );
    check_errors(&mut wb, "#NUM!", &["VAR.S(1E308,-1E308)"]);
}

#[test]
fn references_arrays_and_direct_arguments_keep_distinct_coercion_rules() {
    let mut wb = Workbook::new();
    for (address, value) in [
        ("A1", CellValue::Number(2.)),
        ("A2", CellValue::Number(4.)),
        ("A3", CellValue::Boolean(true)),
        ("A4", CellValue::Boolean(false)),
        ("A5", CellValue::Text("9".into())),
        ("A6", CellValue::Text(String::new())),
        ("A7", CellValue::Empty),
    ] {
        wb.set_cell_value(0, a1(address), value)
            .expect("mixed inputs");
    }
    check_numbers(
        &mut wb,
        &[
            ("VAR.S(A:A)", 2.),
            ("STDEV.P(A1:A8)", 1.),
            ("VAR.P(A1,A2,A3,A4,A5,A6,A7,A8)", 1.),
            ("VAR.P(TRUE,\"3\")", 1.),
            ("VAR.P({2,4,TRUE,FALSE,\"9\"})", 1.),
            ("VARA(A:A)", 77. / 30.),
            ("VARPA(A1,A2,A3,A4,A5,A6,A7,A8)", 77. / 36.),
            ("STDEVA(A1:A8)", (77_f64 / 30.).sqrt()),
            ("STDEVPA(A1:A8)", (77_f64 / 36.).sqrt()),
            ("VARA({TRUE,FALSE,\"text\"})", 1. / 3.),
            ("VARPA(TRUE,FALSE,A5)", 2. / 9.),
            ("LARGE(A1:A8,1)", 4.),
            ("PERCENTILE.INC(A1:A8,0.5)", 3.),
            ("_xlfn.var.s(A1:A8)", 2.),
        ],
    );
    wb.set_cell_value(0, a1("A8"), CellValue::Error("#REF!".into()))
        .expect("error");
    check_errors(
        &mut wb,
        "#REF!",
        &[
            "VARA(A1:A8)",
            "STDEV.P(A1:A8)",
            "KURT(A1:A8)",
            "LARGE(A1:A8,0)",
            "RANK.AVG(2,A1:A8)",
            "PERCENTRANK.INC(A1:A8,2)",
            "FREQUENCY(A1:A8,{1})",
            "FREQUENCY({1},A1:A8)",
            "STANDARDIZE(A8,#N/A,1)",
        ],
    );
    check_errors(
        &mut wb,
        "#VALUE!",
        &[
            "VAR.P(\"not numeric\")",
            "STANDARDIZE(1,2)",
            "SMALL(A1)",
            "RANK.EQ(1,2,3,4)",
        ],
    );
}

#[test]
fn a_variants_coerce_direct_text_and_omitted_arguments() {
    let mut wb = Workbook::new();
    check_numbers(
        &mut wb,
        &[
            ("VARA(2,4,\"9\")", 13.),
            ("VARA(2,,4)", 4.),
            ("VARPA(2,4,\"9\")", 26. / 3.),
            ("VARPA(2,,4)", 8. / 3.),
            ("STDEVA(2,4,\"9\")", 13_f64.sqrt()),
            ("STDEVA(2,,4)", 2.),
            ("STDEVPA(2,4,\"9\")", (26_f64 / 3.).sqrt()),
            ("STDEVPA(2,,4)", (8_f64 / 3.).sqrt()),
        ],
    );
    check_errors(
        &mut wb,
        "#VALUE!",
        &[
            "VARA(\"text\")",
            "VARPA(TRUE,FALSE,\"text\")",
            "STDEVA(2,\"text\")",
            "STDEVPA(2,\"text\")",
        ],
    );
}

#[test]
fn sample_sizes_and_constant_samples() {
    let mut wb = Workbook::new();
    check_numbers(
        &mut wb,
        &[
            ("VAR.P(42)", 0.),
            ("STDEV.P(42)", 0.),
            ("STDEVPA(TRUE)", 0.),
            ("VAR.S(2,2)", 0.),
            ("SKEW.P(2,5,8)", 0.),
            ("KURT(1,2,3,4)", -1.2),
        ],
    );
    check_errors(
        &mut wb,
        "#DIV/0!",
        &[
            "VAR.S(2)",
            "STDEV.S(2)",
            "STDEVA(TRUE)",
            "VAR.P(A1:A4)",
            "VAR.S({})",
            "VARPA(A1)",
            "STDEV.P(A1:A4)",
            "SKEW(1,2)",
            "SKEW.P(1)",
            "SKEW.P(2,9)",
            "KURT(1,2,3)",
            "SKEW(4,4,4)",
            "SKEW.P(4,4,4)",
            "KURT(4,4,4,4)",
        ],
    );
}

#[test]
fn standardize_rejects_nonpositive_sigma() {
    check_errors(
        &mut Workbook::new(),
        "#NUM!",
        &["STANDARDIZE(5,5,0)", "STANDARDIZE(1,2,-1)"],
    );
}

#[test]
fn inclusive_exclusive_interpolation_and_order_statistic_boundaries() {
    let mut wb = Workbook::new();
    check_numbers(
        &mut wb,
        &[
            ("PERCENTILE.INC({9,1,6},0)", 1.),
            ("PERCENTILE.INC({9,1,6},1)", 9.),
            ("PERCENTILE.INC({9,1,6},0.75)", 7.5),
            ("PERCENTILE.EXC({9,1,6},0.25)", 1.),
            ("PERCENTILE.EXC({9,1,6},0.75)", 9.),
            ("PERCENTILE.EXC({1,9},0.5)", 5.),
            ("PERCENTILE.INC({-1E308,1E308},0.5)", 0.),
            ("QUARTILE.INC({4,2,9,8},0)", 2.),
            ("QUARTILE.INC({4,2,9,8},4)", 9.),
            ("QUARTILE.EXC({4,2,9,8},1.9)", 2.5),
            ("QUARTILE.EXC({4,2,9,8},2)", 6.),
            ("SMALL({7,7,2,8},2.9)", 7.),
            ("LARGE({7,7,2,8},1.9)", 8.),
            ("SMALL({7,7,2,8},4)", 8.),
            ("LARGE({7,7,2,8},4)", 2.),
        ],
    );
    check_errors(
        &mut wb,
        "#NUM!",
        &[
            "PERCENTILE.INC(A1:A3,0.5)",
            "PERCENTILE.INC({1,2},-0.1)",
            "PERCENTILE.INC({1,2},1.1)",
            "PERCENTILE.EXC({1,2,3},0)",
            "PERCENTILE.EXC({1,2,3},1)",
            "PERCENTILE.EXC({1,2,3},0.249)",
            "PERCENTILE.EXC({1,2,3},0.751)",
            "QUARTILE.EXC({1,2},1)",
            "QUARTILE.EXC({1,2},3)",
            "QUARTILE.EXC({1,2,3},4)",
            "QUARTILE.INC({4,2,9,8},-0.5)",
            "QUARTILE.INC({1,2},5)",
            "SMALL({1,2},0.9)",
            "LARGE({1,2},0)",
            "SMALL({1,2},3)",
            "LARGE({1,2},3)",
            "LARGE(A1:A2,1)",
        ],
    );
}

#[test]
fn percent_ranks_truncate_and_ranks_respect_ties_and_order() {
    let mut wb = Workbook::new();
    check_numbers(
        &mut wb,
        &[
            ("PERCENTRANK.INC({10,20,30,40},30)", 0.666),
            ("PERCENTRANK.INC({10,20,30,40},30,)", 0.666),
            ("PERCENTRANK.INC({0,1},0.29,2)", 0.29),
            ("PERCENTRANK.INC({10,20,30,40},30,2)", 0.66),
            ("PERCENTRANK.EXC({2,4,5,6,9},9,4)", 0.8333),
            ("PERCENTRANK.EXC({2,4,5,6,9},2,1)", 0.1),
            ("PERCENTRANK.INC({3,1,2,2},2)", 0.333),
            ("PERCENTRANK.INC({3,1,2},1)", 0.),
            ("PERCENTRANK.INC({3,1,2},3)", 1.),
            ("PERCENTRANK.EXC({3,1,2},2.5)", 0.625),
            ("PERCENTRANK.INC({0,10},2.5,1000)", 0.25),
            ("RANK.EQ(4,{1,4,4,6,9})", 3.),
            ("RANK.EQ(4,{1,4,4,6,9},0)", 3.),
            ("RANK.AVG(4,{1,4,4,6,9})", 3.5),
            ("RANK.EQ(4,{1,4,4,6,9},-2)", 2.),
            ("RANK.AVG(4,{1,4,4,6,9},0.5)", 2.5),
            ("RANK.EQ(1,{1,4,4,6,9})", 5.),
        ],
    );
    check_errors(
        &mut wb,
        "#NUM!",
        &[
            "PERCENTRANK.INC({1,2},1,0)",
            "PERCENTRANK.EXC({1,2},1,0.9)",
            "PERCENTRANK.INC({},1)",
        ],
    );
    check_errors(
        &mut wb,
        "#N/A",
        &[
            "PERCENTRANK.INC({1,2},0)",
            "PERCENTRANK.EXC({1,2},3)",
            "RANK.EQ(3,{1,2})",
            "RANK.AVG(0,{1,2})",
        ],
    );
}

#[test]
fn frequency_without_bins_is_scalar_in_nested_calls() {
    let mut wb = Workbook::new();
    check_numbers(
        &mut wb,
        &[
            ("IF(TRUE,FREQUENCY({1,3},{}),0)", 2.),
            ("ABS(FREQUENCY({1,3},{}))", 2.),
            ("STANDARDIZE(FREQUENCY({1,3},{}),1,2)", 0.5),
        ],
    );
    assert_eq!(
        evaluate(&mut wb, "ISERROR(FREQUENCY({1,3},{}))"),
        CellValue::Boolean(false)
    );
}

#[test]
fn frequency_uses_vertical_spills_and_recovers_from_obstructions() {
    let mut wb = Workbook::new();
    wb.set_formula(0, a1("B1"), "FREQUENCY({1,2,2;3,5,8},{5,2,5})")
        .expect("unsorted and repeated bins");
    wb.set_formula(0, a1("C1"), "SUM(B1#)").expect("dependent");
    wb.set_cell_value(0, a1("B3"), CellValue::Number(99.))
        .expect("blocker");
    wb.recalculate().expect("blocked");
    assert_eq!(
        wb.spill_diagnostic(0, a1("B1")).expect("blocked").kind,
        SpillBlockerKind::Occupied
    );
    assert_eq!(
        wb.effective_value(0, a1("B1")),
        Some(&CellValue::Error("#SPILL!".into()))
    );
    assert_eq!(
        wb.effective_value(0, a1("B3")),
        Some(&CellValue::Number(99.))
    );
    wb.clear_cell(0, a1("B3")).expect("unblock");
    wb.recalculate_incremental().expect("recover");
    for (address, count) in [("B1", 2.), ("B2", 3.), ("B3", 0.), ("B4", 1.), ("C1", 6.)] {
        assert_eq!(
            wb.effective_value(0, a1(address)),
            Some(&CellValue::Number(count)),
            "{address}"
        );
    }
    wb.set_formula(0, a1("B1"), "FREQUENCY(A1:A5,{1,2})")
        .expect("empty data");
    wb.recalculate_incremental().expect("shrink");
    for address in ["B1", "B2", "B3", "C1"] {
        assert_eq!(
            wb.effective_value(0, a1(address)),
            Some(&CellValue::Number(0.))
        );
    }
    assert!(!wb.is_spilled_cell(0, a1("B4")));
    check_numbers(&mut wb, &[("FREQUENCY({1,TRUE,\"a\",3},{})", 2.)]);
}
