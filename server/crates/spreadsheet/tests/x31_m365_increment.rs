//! X31 Microsoft 365 profile. Offline language fixtures are not service results.
mod support;

use setjoin_spreadsheet::{CellAddr, CellValue, LanguageRequest, Workbook, MAX_TEXT_UNITS};
use std::collections::BTreeMap;
use support::{a1, replace_part_text, xlsx_entries};
use CellValue::{Boolean as B, Number as N};

fn text(s: &str) -> CellValue {
    CellValue::Text(s.into())
}
fn error(s: &str) -> CellValue {
    CellValue::Error(s.into())
}

fn assert_grid(book: &Workbook, addr: &str, cols: usize, expected: &[CellValue]) {
    let anchor = a1(addr);
    let formula = &book.cell(0, anchor).unwrap().formula;
    let shape = book
        .spill_range(0, anchor)
        .map(|r| (r.rows as usize, r.cols as usize));
    assert_eq!(
        shape,
        (expected.len() > 1).then_some((expected.len() / cols, cols)),
        "{formula:?}"
    );
    for (i, value) in expected.iter().enumerate() {
        let cell = CellAddr::new(
            anchor.row() + (i / cols) as u32,
            anchor.column() + (i % cols) as u32,
        )
        .unwrap();
        assert_eq!(
            book.effective_value(0, cell),
            Some(value),
            "{formula:?} at {cell}"
        );
    }
}

fn check(formula: &str, cols: usize, expected: &[CellValue]) {
    let mut book = Workbook::new();
    book.set_formula(0, a1("F1"), formula).unwrap();
    book.recalculate().unwrap();
    assert_grid(&book, "F1", cols, expected);
}

fn scalar(formula: &str, expected: CellValue) {
    check(formula, 1, &[expected]);
}

#[test]
fn trim_sparse_edges_independently_and_recover_spills() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("B2"), N(0.)).unwrap();
    book.set_cell_value(0, a1("C3"), B(false)).unwrap();
    for (mode, rows, cols) in [(0, 4, 4), (1, 3, 3), (2, 3, 3), (3, 2, 2)] {
        book.set_formula(0, a1("F1"), &format!("TRIMRANGE(A1:D4,{mode},{mode})"))
            .unwrap();
        book.recalculate_incremental().unwrap();
        let shape = book.spill_range(0, a1("F1")).unwrap();
        assert_eq!((shape.rows, shape.cols), (rows, cols));
        let location = if mode & 1 == 1 { "G2" } else { "H3" };
        assert_eq!(book.effective_value(0, a1(location)), Some(&B(false)));
    }
    book.set_formula(0, a1("F1"), "_xlfn.trimrange(A1:D4,1,2)")
        .unwrap();
    book.recalculate_incremental().unwrap();
    assert_grid(
        &book,
        "F1",
        3,
        &[
            N(0.),
            N(0.),
            N(0.),
            N(0.),
            N(0.),
            B(false),
            N(0.),
            N(0.),
            N(0.),
        ],
    );
    book.set_formula(0, a1("F1"), "TRIMRANGE(B:B)").unwrap();
    book.recalculate_incremental().unwrap();
    assert_grid(&book, "F1", 1, &[N(0.)]);
    book.set_cell_value(0, a1("B4"), text("")).unwrap();
    book.recalculate_incremental().unwrap();
    assert_grid(&book, "F1", 1, &[N(0.), N(0.), text("")]);
    check(
        "TRIMRANGE({1,#REF!;2,3})",
        2,
        &[N(1.), error("#REF!"), N(2.), N(3.)],
    );
    scalar("TRIMRANGE(A1:B3)", error("#CALC!"));
    check("TRIMRANGE(A1:B1,0,0)", 2, &[N(0.), N(0.)]);
}

#[test]
fn percentof_matches_two_reference_aware_sums() {
    scalar(r#"PERCENTOF({1;TRUE;"2";3},{2,6})"#, N(0.5));
    scalar(r#"PERCENTOF("3",TRUE)"#, N(3.));
    scalar("PERCENTOF({-1;1},2)", N(0.));
    scalar("PERCENTOF(3,{1;-1})", error("#DIV/0!"));
    scalar("PERCENTOF({2,#N/A},#REF!)", error("#N/A"));
    scalar("PERCENTOF(1,{1,#NUM!})", error("#NUM!"));
    scalar("PERCENTOF({1E308,1E308},2)", error("#NUM!"));
    scalar("PERCENTOF(1E308,1E-308)", error("#NUM!"));
}

#[test]
fn sorted_lambda_outputs_reuse_the_actual_sort_values() {
    for (formula, column, first) in [
        (
            "GROUPBY(SEQUENCE(16),SEQUENCE(16),LAMBDA(x,RAND()),0,0,2)",
            2,
            1,
        ),
        (
            "PIVOTBY(SEQUENCE(16),SEQUENCE(16),SEQUENCE(16),LAMBDA(x,RAND()),0,0,2,1)",
            18,
            2,
        ),
    ] {
        let mut book = Workbook::new();
        book.set_random_seed(1140);
        book.set_formula(0, a1("A1"), formula).unwrap();
        book.recalculate().unwrap();
        let mut previous = 0.;
        for row in first..first + 16 {
            let address = CellAddr::new(row, column).unwrap();
            let Some(N(metric)) = book.effective_value(0, address) else {
                panic!("missing metric at {address}");
            };
            assert!(*metric >= previous, "{formula} at {address}");
            previous = *metric;
        }
    }
}

#[test]
fn groupby_headers_multiple_fields_signed_sorts_filters_and_callbacks() {
    check(
        r#"GROUPBY({"City";"b";"a";"B";"c"},{"Sales";2;3;4;9},SUM,3,1,-2,{0;1;1;1;0})"#,
        2,
        &[
            text("City"),
            text("Sales"),
            text("b"),
            N(6.),
            text("a"),
            N(3.),
            text("Total"),
            N(9.),
        ],
    );
    check(
        r#"GROUPBY({"k";"B";"A";"A"},{"v";10;1;3},AVERAGE,1,-1,-1)"#,
        2,
        &[
            text("Total"),
            N(14. / 3.),
            text("B"),
            N(10.),
            text("A"),
            N(2.),
        ],
    );
    check(
        r#"GROUPBY({1;1;2},{1,4;2,3;3,6},"MAX",2,0)"#,
        3,
        &[
            text("Field1"),
            text("Value1"),
            text("Value2"),
            N(1.),
            N(2.),
            N(4.),
            N(2.),
            N(3.),
            N(6.),
        ],
    );
    check(
        "GROUPBY({1,2;1,1},{4;5},SUM,0,2)",
        3,
        &[
            N(1.),
            N(1.),
            N(5.),
            N(1.),
            N(2.),
            N(4.),
            N(1.),
            text("Total"),
            N(9.),
            text("Total"),
            text(""),
            N(9.),
        ],
    );
    check(
        "GROUPBY({1;1;2},{4;5;9},LAMBDA(x,MAX(x)-MIN(x)),0,0)",
        2,
        &[N(1.), N(1.), N(2.), N(0.)],
    );
    check(
        "GROUPBY({1;1;2},{4;#N/A;9},SUM,0,0)",
        2,
        &[N(1.), error("#N/A"), N(2.), N(9.)],
    );
    check(
        "GROUPBY({1;1;2},{4;#N/A;9},COUNT,0,0)",
        2,
        &[N(1.), N(1.), N(2.), N(1.)],
    );
    scalar("GROUPBY({1;2},{1;2},SUM,0,0,1,{0;0})", error("#CALC!"));
    scalar("GROUPBY({1;2},{1;2},SUM,0,0,1,{1;#N/A})", error("#N/A"));
}

#[test]
fn pivotby_reduces_intersections_and_totals_from_original_members() {
    check(
        r#"PIVOTBY({"Area";"a";"a";"a";"b"},{"Q";2;1;1;1},{"Amt";9;2;4;1},AVERAGE,3,1,1,1,-1)"#,
        4,
        &[
            text("Area"),
            N(2.),
            N(1.),
            text("Total"),
            text("a"),
            N(9.),
            N(3.),
            N(5.),
            text("b"),
            text(""),
            N(1.),
            N(1.),
            text("Total"),
            N(9.),
            N(7. / 3.),
            N(4.),
        ],
    );
    check(
        "PIVOTBY({1;2;2},{2;1;2},{9;8;7},SUM,0,0,-1,0,1,{1;1;0})",
        3,
        &[
            text(""),
            N(1.),
            N(2.),
            N(2.),
            N(8.),
            text(""),
            N(1.),
            text(""),
            N(9.),
        ],
    );
    scalar(
        "PIVOTBY(SEQUENCE(256),SEQUENCE(256),SEQUENCE(256),SUM,0,0,1,0)",
        error("#CALC!"),
    );
    scalar("PIVOTBY({1;2},{1;#REF!},{4;5},COUNT)", error("#REF!"));
}

#[test]
fn regex_modes_case_and_occurrence() {
    scalar(r#"REGEXTEST("Ab12","^ab\d+$")"#, B(false));
    scalar(r#"_xlfn.RegexTest("Ab12","^ab\d+$",1)"#, B(true));
    scalar(r#"REGEXEXTRACT("A021a3","a\d+",0,1)"#, text("A021"));
    check(
        r#"REGEXEXTRACT("A021a3","a\d+",1,1)"#,
        2,
        &[text("A021"), text("a3")],
    );
    check(
        r#"REGEXEXTRACT("2024-06-15","(\d+)-(\d+)-(\d+)",2)"#,
        3,
        &[text("2024"), text("06"), text("15")],
    );
    check(
        r#"REGEXEXTRACT("a","(a)(b)?",2)"#,
        2,
        &[text("a"), text("")],
    );
    scalar(r#"REGEXEXTRACT("abc","z")"#, error("#N/A"));
    scalar(
        r#"REGEXREPLACE("a1 B2 a3","([a-z])(\d)","$2$1",0,1)"#,
        text("1a 2B 3a"),
    );
    scalar(r#"REGEXREPLACE("abc","[a-z]","$",5)"#, text("abc"));
    scalar(r#"REGEXREPLACE("a a a","a","x",2)"#, text("a x a"));
    scalar(r#"REGEXREPLACE("a A a","a","$$",-2,1)"#, text("a $ a"));
    scalar(r#"REGEXREPLACE("é","","!")"#, text("!é!"));
}

#[test]
fn regex_rejects_backreferences_lookaround_expansion_and_rescan_exhaustion() {
    scalar(r#"REGEXTEST(REPT("a",30000)&"!","^(a+)+$")"#, B(false));
    for formula in [
        r#"REGEXTEST("aa","(a)\1")"#,
        r#"REGEXTEST("aa","(?=a)")"#,
        r#"REGEXTEST("aa","a{999999999}")"#,
        r#"REGEXTEST("a",REPT("a",513))"#,
        r#"REGEXEXTRACT(REPT("a",1025),"a",1)"#,
        r#"REGEXEXTRACT(REPT("a",30000),"a.*z|a",1)"#,
        r#"REGEXREPLACE(REPT("x",1025),"x","a")"#,
        r#"REGEXREPLACE("aa","a",REPT("x",16384))"#,
        r#"REGEXREPLACE(REPT("x",20000),"(.*)","$1$1")"#,
    ] {
        scalar(formula, error("#VALUE!"));
    }
}

#[test]
fn formatnumber_is_bounded_and_locale_explicit() {
    scalar(
        r##"FORMATNUMBER(-1234.565,"#,##0.00","en-US")"##,
        text("-1,234.57"),
    );
    scalar(r#"FORMATNUMBER(0.125,"0.0%")"#, text("12.5%"));
    scalar(r#"FORMATNUMBER(5,"$000.0##")"#, text("$005.0"));
    scalar(r#"FORMATNUMBER(10,"General")"#, text("10"));
    scalar(
        r#"FORMATNUMBER(12,REPT("0",64))"#,
        text(&format!("{:064}", 12)),
    );
}

#[test]
fn malformed_calls_fail_closed() {
    for formula in [
        "TRIMRANGE(A1,4)",
        "TRIMRANGE(A1,1,-1)",
        "TRIMRANGE(A1,0.5)",
        "PERCENTOF(1)",
        "GROUPBY({1;2},{1;2},SUM,4)",
        "GROUPBY({1;2},1,SUM)",
        "GROUPBY(1,2,SUM,0,2)",
        "GROUPBY(1,2,SUM,0,0,3)",
        "GROUPBY(1,2,SUM,0,0,1,{1;0})",
        r#"GROUPBY(1,2,"EXEC")"#,
        "PIVOTBY({1;2},1,{2;3},MIN)",
        "PIVOTBY(1,2,3,MAX,0,1,1,2)",
        r#"REGEXTEST("abc","[")"#,
        r#"REGEXTEST("ab","a",2)"#,
        r#"REGEXEXTRACT("a","a",3)"#,
        r#"REGEXREPLACE("a","a","x",0.5)"#,
        r#"REGEXREPLACE("a","(a)","$2")"#,
        r#"FORMATNUMBER(1,"0.00","de-DE")"#,
        r#"FORMATNUMBER(1,"[$-409]0")"#,
        r#"FORMATNUMBER(1,"yyyy")"#,
        r#"FORMATNUMBER(1,"0.0.0")"#,
        r#"FORMATNUMBER(1,REPT("0",65))"#,
        r#"DETECTLANGUAGE("")"#,
        "DETECTLANGUAGE(42)",
        "TRANSLATE()",
        r#"TRANSLATE("a",1)"#,
    ] {
        scalar(formula, error("#VALUE!"));
    }
}

#[test]
fn language_fixtures_require_exact_approval_and_do_not_persist() {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), r#"_xlfn.DETECTLANGUAGE("bonjour")"#)
        .unwrap();
    book.set_formula(0, a1("A2"), r#"TRANSLATE("bonjour",A1,"en")"#)
        .unwrap();
    book.set_formula(0, a1("A3"), r#"TRANSLATE("bonjour",,"en")"#)
        .unwrap();
    book.recalculate().unwrap();
    let approval = BTreeMap::from([
        (LanguageRequest::Detect("bonjour".into()), "fr".into()),
        (
            LanguageRequest::Translate {
                text: "bonjour".into(),
                source: Some("fr".into()),
                target: Some("en".into()),
            },
            "hello".into(),
        ),
    ]);
    for (addr, approved) in [
        ("A1", text("fr")),
        ("A2", text("hello")),
        ("A3", error("#BLOCKED!")),
    ] {
        assert_eq!(
            book.evaluate_cell_with_language_stub(0, a1(addr), approval.clone())
                .unwrap(),
            approved
        );
        assert_eq!(book.evaluate_cell(0, a1(addr)).unwrap(), error("#BLOCKED!"));
        assert_grid(&book, addr, 1, &[error("#BLOCKED!")]);
    }
    let refused = BTreeMap::from([(LanguageRequest::Detect("other".into()), "es".into())]);
    assert_eq!(
        book.evaluate_cell_with_language_stub(0, a1("A1"), refused)
            .unwrap(),
        error("#BLOCKED!")
    );
    let excessive = BTreeMap::from([(
        LanguageRequest::Detect("bonjour".into()),
        "x".repeat(MAX_TEXT_UNITS + 1),
    )]);
    assert_eq!(
        book.evaluate_cell_with_language_stub(0, a1("A1"), excessive)
            .unwrap(),
        error("#VALUE!")
    );
    scalar(
        r#"DETECTLANGUAGE("https://example.invalid")"#,
        error("#BLOCKED!"),
    );
    scalar(r#"TRANSLATE("inert command text")"#, error("#BLOCKED!"));
    scalar("TRANSLATE(#N/A)", error("#N/A"));
    scalar("DETECTLANGUAGE(#REF!)", error("#REF!"));
}

const FORMULAS: [(&str, &str); 10] = [
    ("C1", "_xlfn.TRIMRANGE(A1:A2)"),
    ("C4", "PERCENTOF(A1,4)"),
    ("C7", "GROUPBY(A1:A2,A1:A2,SUM,0,0)"),
    ("C10", "PIVOTBY(A1:A2,A1:A2,A1:A2,SUM,0,0,1,0)"),
    ("C14", r#"REGEXTEST(A1,"2")"#),
    ("C15", r#"REGEXEXTRACT(A1,"[0-9]")"#),
    ("C16", r#"REGEXREPLACE(A1,"2","x")"#),
    ("C17", r#"FORMATNUMBER(A1,"0.0")"#),
    ("C18", r#"DETECTLANGUAGE(A1&"")"#),
    ("C19", r#"_xlfn.TRANSLATE(A1&"")"#),
];
const SHEET: &str = "xl/worksheets/sheet1.xml";

fn poisoned() -> Workbook {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), N(2.)).unwrap();
    book.set_cell_value(0, a1("A2"), N(4.)).unwrap();
    for (addr, formula) in FORMULAS {
        book.set_formula(0, a1(addr), formula).unwrap();
    }
    let bytes = replace_part_text(&book.to_bytes().unwrap(), SHEET, |xml| {
        assert_eq!(xml.matches("</f></c>").count(), 10);
        xml.replace("</f></c>", "</f><v>987654</v></c>")
    });
    Workbook::from_bytes(&bytes).unwrap()
}

fn anchors(n: f64) -> [CellValue; 10] {
    [
        N(n),
        N(n / 4.),
        N(n),
        text(""),
        B(n == 2.),
        text(&n.to_string()),
        text(if n == 2. { "x" } else { "3" }),
        text(&format!("{n:.1}")),
        error("#BLOCKED!"),
        error("#BLOCKED!"),
    ]
}

fn verify(book: &Workbook, n: f64) {
    for ((addr, formula), value) in FORMULAS.into_iter().zip(anchors(n)) {
        assert_eq!(book.effective_value(0, a1(addr)), Some(&value), "{formula}");
    }
    assert_grid(book, "C1", 1, &[N(n), N(4.)]);
    assert_grid(book, "C7", 2, &[N(n), N(n), N(4.), N(4.)]);
    assert_grid(
        book,
        "C10",
        3,
        &[
            text(""),
            N(n),
            N(4.),
            N(n),
            N(n),
            text(""),
            N(4.),
            text(""),
            N(4.),
        ],
    );
}

#[test]
fn forged_caches_for_every_function_are_replaced_on_full_incremental_and_reopen() {
    let mut book = poisoned();
    for ((addr, _), value) in FORMULAS.into_iter().zip(anchors(2.)) {
        let imported = if matches!(addr, "C18" | "C19") {
            error("#BLOCKED!")
        } else {
            N(987654.)
        };
        assert_eq!(book.effective_value(0, a1(addr)), Some(&imported));
        assert_eq!(book.evaluate_cell(0, a1(addr)).unwrap(), value);
    }
    let mut full = book.clone();
    full.recalculate().unwrap();
    verify(&full, 2.);
    book.recalculate_incremental().unwrap();
    verify(&book, 2.);
    book.set_cell_value(0, a1("A1"), N(3.)).unwrap();
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 10);
    verify(&book, 3.);
    let bytes = book.to_bytes().unwrap();
    let parts = xlsx_entries(&bytes);
    let xml = std::str::from_utf8(&parts[SHEET]).unwrap();
    assert!(!xml.contains("987654"));
    // Extended errors have no scalar XLSX cache. The language calls remain
    // intact and the first calculation must recreate both blocked results.
    assert!(!xml.contains("#BLOCKED!"));
    let metadata = std::str::from_utf8(&parts["xl/workbook.xml"]).unwrap();
    assert!(metadata.contains(r#"fullCalcOnLoad="1""#));
    let mut reopened = Workbook::from_bytes(&bytes).unwrap();
    for ((addr, formula), value) in FORMULAS.into_iter().zip(anchors(3.)) {
        let cell = reopened.cell(0, a1(addr)).expect("saved formula");
        assert_eq!(cell.formula.as_deref(), Some(formula), "{addr}");
        let expected_cache = (!matches!(addr, "C18" | "C19")).then_some(value);
        assert_eq!(cell.cached, expected_cache, "{addr}");
    }
    assert_eq!(
        reopened.recalculate_incremental().unwrap().recalculated,
        FORMULAS.len()
    );
    verify(&reopened, 3.);
}
