//! X31 (#1140) Microsoft 365 formulas across edits and in-memory XLSX round trips.

mod support;

use std::collections::BTreeMap;

use setjoin_spreadsheet::{CellAddr, CellValue, LanguageRequest, Workbook};
use support::a1;
use CellValue::{Boolean, Number as N};

fn text(s: &str) -> CellValue {
    CellValue::Text(s.into())
}

fn error(s: &str) -> CellValue {
    CellValue::Error(s.into())
}

fn put(book: &mut Workbook, addr: &str, value: CellValue) {
    book.set_cell_value(0, a1(addr), value).expect(addr);
}

fn calculate(book: &mut Workbook, formulas: &[(&str, &str)]) {
    for &(addr, formula) in formulas {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let report = book.recalculate().expect("calculate worksheet");
    assert!(!report.has_cycles());
    assert_eq!(report.recalculated, formulas.len());
}

fn check(book: &Workbook, addr: &str, expected: CellValue) {
    assert_eq!(book.effective_value(0, a1(addr)), Some(&expected), "{addr}");
}

fn check_spill<const R: usize, const C: usize>(
    book: &Workbook,
    addr: &str,
    expected: [[CellValue; C]; R],
) {
    let anchor = a1(addr);
    let range = book.spill_range(0, anchor).expect(addr);
    assert_eq!((range.rows, range.cols), (R as u32, C as u32), "{addr}");
    for (r, row) in expected.iter().enumerate() {
        for (c, value) in row.iter().enumerate() {
            let cell = CellAddr::new(anchor.row() + r as u32, anchor.column() + c as u32).unwrap();
            assert_eq!(book.effective_value(0, cell), Some(value), "{cell}");
        }
    }
}

fn reopen(book: &Workbook) -> Workbook {
    let bytes = book.to_bytes().expect("save calculated XLSX");
    let mut opened = Workbook::from_bytes(&bytes).expect("reopen XLSX");
    for (addr, cell) in book.sheet(0).unwrap().cells() {
        if cell.is_formula() {
            let saved = opened.cell(0, addr).expect("saved formula cell");
            assert_eq!(saved.formula, cell.formula, "{addr}");
            if matches!(cell.cached.as_ref(), Some(CellValue::Error(e)) if e == "#BLOCKED!") {
                assert_eq!(saved.cached, None, "saved cache at {addr}");
            } else {
                assert_eq!(saved.cached, cell.cached, "saved cache at {addr}");
            }
        }
    }
    assert!(!opened.recalculate().expect("rebuild spills").has_cycles());
    opened
}

#[test]
fn changing_the_filter_reorders_groups_and_recomputes_pivot_medians() {
    let mut book = Workbook::new();
    for (row, region, quarter, amount, include) in [
        (1, "East", "Q1", 2.0, true),
        (2, "east", "Q1", 2.0, true),
        (3, "East", "Q2", 8.0, true),
        (4, "West", "Q1", 4.0, true),
        (5, "West", "Q2", 16.0, false),
    ] {
        put(&mut book, &format!("A{row}"), text(region));
        put(&mut book, &format!("B{row}"), text(quarter));
        put(&mut book, &format!("C{row}"), N(amount));
        put(&mut book, &format!("D{row}"), Boolean(include));
    }
    calculate(
        &mut book,
        &[
            ("F1", "_xlfn.GroupBy(A1:A5,C1:C5,SUM,0,1,-2,D1:D5)"),
            ("I1", "PIVOTBY(A1:A5,B1:B5,C1:C5,MEDIAN,2,1,1,1,1,D1:D5)"),
            ("F5", "PERCENTOF(INDEX(F1#,1,2),INDEX(F1#,3,2))"),
            ("F6", r#"FORMATNUMBER(F5,"0.0%","en-US")"#),
        ],
    );
    check_spill(
        &book,
        "F1",
        [
            [text("East"), N(12.0)],
            [text("West"), N(4.0)],
            [text("Total"), N(16.0)],
        ],
    );
    // The four included amounts have median 3, even with a missing intersection.
    check_spill(
        &book,
        "I1",
        [
            [text("Field1"), text("Q1"), text("Q2"), text("Total")],
            [text("East"), N(2.0), N(8.0), N(2.0)],
            [text("West"), N(4.0), text(""), N(4.0)],
            [text("Total"), N(2.0), N(8.0), N(3.0)],
        ],
    );
    check(&book, "F5", N(0.75));
    check(&book, "F6", text("75.0%"));

    put(&mut book, "D5", Boolean(true));
    book.recalculate_incremental().unwrap();
    for result in [&book, &reopen(&book)] {
        check_spill(
            result,
            "F1",
            [
                [text("West"), N(20.0)],
                [text("East"), N(12.0)],
                [text("Total"), N(32.0)],
            ],
        );
        check_spill(
            result,
            "I1",
            [
                [text("Field1"), text("Q1"), text("Q2"), text("Total")],
                [text("East"), N(2.0), N(8.0), N(2.0)],
                [text("West"), N(4.0), N(16.0), N(10.0)],
                [text("Total"), N(2.0), N(12.0), N(4.0)],
            ],
        );
        check(result, "F5", N(0.625));
        check(result, "F6", text("62.5%"));
    }
}

#[test]
fn trimming_a_sparse_column_updates_the_share_and_releases_old_spill_cells() {
    let mut book = Workbook::new();
    put(&mut book, "B2", N(3.0));
    put(&mut book, "B3", text("9"));
    put(&mut book, "B4", Boolean(true));
    put(&mut book, "B6", N(9.0));
    calculate(
        &mut book,
        &[
            ("E1", "TRIMRANGE(A1:C7)"),
            ("G1", "_xlfn.PERCENTOF(E1,E1#)"),
            ("G2", r#"FORMATNUMBER(G1,"0%")"#),
        ],
    );
    check_spill(
        &book,
        "E1",
        [[N(3.0)], [text("9")], [Boolean(true)], [N(0.0)], [N(9.0)]],
    );
    check(&book, "G1", N(0.25));
    check(&book, "G2", text("25%"));

    book.clear_cell(0, a1("B6")).unwrap();
    book.recalculate_incremental().unwrap();
    check_spill(&book, "E1", [[N(3.0)], [text("9")], [Boolean(true)]]);
    for addr in ["E4", "E5"] {
        assert_eq!(book.spill_anchor_of(0, a1(addr)), None);
        assert_eq!(book.spilled_value(0, a1(addr)), None);
    }
    check(&book, "G1", N(1.0));
    check(&book, "G2", text("100%"));

    put(&mut book, "B2", N(0.0));
    book.recalculate_incremental().unwrap();
    for result in [&book, &reopen(&book)] {
        check_spill(result, "E1", [[N(0.0)], [text("9")], [Boolean(true)]]);
        check(result, "G1", error("#DIV/0!"));
        check(result, "G2", error("#DIV/0!"));
    }
}

#[test]
fn regex_formulas_share_a_pattern_and_recover_from_invalid_syntax() {
    let mut book = Workbook::new();
    put(&mut book, "A1", text("id-07 / ID-19 / Id-42"));
    put(&mut book, "A2", text("id-([0-9]+)"));
    calculate(
        &mut book,
        &[
            ("C1", "_xlfn.RegexTest(A1,A2,1)"),
            ("C2", "REGEXEXTRACT(A1,A2,1,1)"),
            ("C3", r#"REGEXREPLACE(A1,A2,"$$$1",-1,1)"#),
        ],
    );
    check(&book, "C1", Boolean(true));
    check_spill(&book, "C2", [[text("id-07"), text("ID-19"), text("Id-42")]]);
    check(&book, "C3", text("id-07 / ID-19 / $42"));

    put(&mut book, "A2", text("id-("));
    book.recalculate_incremental().unwrap();
    for addr in ["C1", "C2", "C3"] {
        check(&book, addr, error("#VALUE!"));
    }
    assert!(book.spill_range(0, a1("C2")).is_none());
    assert!(book.spilled_value(0, a1("E2")).is_none());

    put(&mut book, "A2", text("id-(99)"));
    book.recalculate_incremental().unwrap();
    check(&book, "C1", Boolean(false));
    check(&book, "C2", error("#N/A"));
    check(&book, "C3", text("id-07 / ID-19 / Id-42"));

    put(&mut book, "A2", text("id-([01][0-9])"));
    book.recalculate_incremental().unwrap();
    for result in [&book, &reopen(&book)] {
        check(result, "C1", Boolean(true));
        check_spill(result, "C2", [[text("id-07"), text("ID-19")]]);
        check(result, "C3", text("id-07 / $19 / Id-42"));
    }
}

#[test]
fn language_responses_are_scoped_to_the_exact_extracted_text_and_one_evaluation() {
    let mut book = Workbook::new();
    put(&mut book, "A1", text("bonjour!"));
    calculate(
        &mut book,
        &[
            ("B1", r#"REGEXEXTRACT(A1,"[a-z]+")"#),
            ("C1", "DETECTLANGUAGE(B1)"),
            ("D1", r#"_xlfn.TRANSLATE(B1,C1,"en")"#),
        ],
    );
    let mut responses = BTreeMap::from([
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
    assert_eq!(
        book.evaluate_cell_with_language_stub(0, a1("D1"), responses.clone())
            .unwrap(),
        text("hello")
    );
    for result in [&book, &reopen(&book)] {
        check(result, "B1", text("bonjour"));
        check(result, "C1", error("#BLOCKED!"));
        check(result, "D1", error("#BLOCKED!"));
    }

    put(&mut book, "A1", text("salut!"));
    book.recalculate_incremental().unwrap();
    check(&book, "B1", text("salut"));
    // Detection succeeds for both words. Only the first has a translation.
    responses.insert(LanguageRequest::Detect("salut".into()), "fr".into());
    assert_eq!(
        book.evaluate_cell_with_language_stub(0, a1("C1"), responses.clone())
            .unwrap(),
        text("fr")
    );
    assert_eq!(
        book.evaluate_cell_with_language_stub(0, a1("D1"), responses)
            .unwrap(),
        error("#BLOCKED!")
    );
}
