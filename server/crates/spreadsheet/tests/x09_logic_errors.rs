//! X09 conditional, error and logical worksheet functions.

mod support;

use setjoin_spreadsheet::{
    CellValue::{self, Boolean, Number, Text},
    SpillBlockerKind, Workbook,
};
use support::{a1, replace_part_text};

fn error(literal: &str) -> CellValue {
    CellValue::Error(literal.to_owned())
}

fn check(mut workbook: Workbook, cases: &[(&str, CellValue)]) {
    for (index, (formula, _)) in cases.iter().enumerate() {
        workbook
            .set_formula(0, a1(&format!("B{}", index + 1)), formula)
            .expect(formula);
    }
    let report = workbook.recalculate().expect("full recalc");
    assert!(!report.has_cycles());
    for (index, (formula, expected)) in cases.iter().enumerate() {
        let cell = workbook
            .cell(0, a1(&format!("B{}", index + 1)))
            .expect(formula);
        assert_eq!(cell.cached.as_ref(), Some(expected), "{formula}");
    }
}

#[test]
fn conditionals_select_only_the_first_match_and_report_visited_errors() {
    check(
        Workbook::new(),
        &[
            ("IF(TRUE(),17,1/0)", Number(17.0)),
            ("IF(FALSE(),#REF!,TRUE)", Boolean(true)),
            ("IF(#NAME?,1/0,7)", error("#NAME?")),
            ("IF(0,7,#REF!)", error("#REF!")),
            ("IF(TRUE,missing_name,0)", error("#NAME?")),
            ("IF(FALSE,1)", Boolean(false)),
            ("IF(FALSE,1,)", Number(0.0)),
            ("IF(TRUE,,2)", Number(0.0)),
            ("IF(,1,2)", Number(2.0)),
            ("IF(TRUE)", error("#VALUE!")),
            ("IF(TRUE,1,2,3)", error("#VALUE!")),
            ("IFS(0,#DIV/0!,-1,7,TRUE,#REF!,#NAME?,0)", Number(7.0)),
            ("IFS(FALSE,1,0,2)", error("#N/A")),
            ("IFS(FALSE,#REF!,1/0,2,TRUE,3)", error("#DIV/0!")),
            ("IFS(TRUE,#NUM!,TRUE,7)", error("#NUM!")),
            ("IFS(\"bad\",1,TRUE,2)", error("#VALUE!")),
            ("IFS(\"true\",FALSE)", Boolean(false)),
            ("IFS()", error("#VALUE!")),
            ("IFS(TRUE,7,FALSE)", error("#VALUE!")),
            ("SWITCH(2,1,1/0,2,7,2,#REF!,#NAME?,0,#NUM!)", Number(7.0)),
            ("SWITCH(\"Red\",\"rEd\",\"yes\",1/0)", Text("yes".into())),
            ("SWITCH(\"abc\",\"a*\",1,2)", Number(2.0)),
            ("SWITCH(1,\"1\",1,TRUE,2,3)", Number(3.0)),
            ("SWITCH(TRUE,1,2,TRUE,3)", Number(3.0)),
            ("SWITCH(A1,0,7,8)", Number(7.0)),
            ("SWITCH(A1,\"\",7,8)", Number(7.0)),
            ("SWITCH(A1,FALSE,7,8)", Number(7.0)),
            ("SWITCH(0,1,2)", error("#N/A")),
            ("SWITCH(1/0,#REF!,2,3)", error("#DIV/0!")),
            ("SWITCH(1,#REF!,2,1,3)", error("#REF!")),
            ("SWITCH(2,2,#NAME?,7)", error("#NAME?")),
            ("SWITCH(2,1,3,#NUM!)", error("#NUM!")),
            ("SWITCH(1,2)", error("#VALUE!")),
            ("IFNA(NA(),42)", Number(42.0)),
            ("NA(1)", error("#VALUE!")),
            ("IFNA(IFS(FALSE,0),42)", Number(42.0)),
            ("IFNA(1/0,42)", error("#DIV/0!")),
            ("IFNA(SQRT(-1),42)", error("#NUM!")),
            ("IFNA(missing_name,42)", error("#NAME?")),
            ("IFNA(\"x\"+1,42)", error("#VALUE!")),
            ("IFNA(#REF!,42)", error("#REF!")),
            ("IFNA(#N/A,#REF!)", error("#REF!")),
            ("IFERROR(NA(),1/0)", error("#DIV/0!")),
            ("IFERROR(0,#NAME?)", Number(0.0)),
            ("IFNA(\"#N/A\",1/0)", Text("#N/A".into())),
            ("IFNA(#N/A)", error("#VALUE!")),
            ("IFERROR(0,1,2)", error("#VALUE!")),
        ],
    );
}

#[test]
fn switch_accepts_at_most_126_pairs_without_a_default() {
    let pairs = "0,7,".repeat(125);
    check(
        Workbook::new(),
        &[
            (&format!("SWITCH(1,{pairs}1,8)"), Number(8.0)),
            (&format!("SWITCH(1,{pairs}1,8,1,9)"), error("#VALUE!")),
        ],
    );
}

#[test]
fn error_handlers_replace_matching_elements_and_bound_spill_execution() {
    // X09 replaces only matching elements. C04 keeps 1x1 results scalar,
    // spills larger arrays, and refuses to materialize a whole column.
    for (formula, first, second) in [
        ("=IFERROR({#DIV/0!},99)", Number(99.), None),
        ("=IFNA({#N/A},99)", Number(99.), None),
        ("=IFERROR(A1:A2/0,99)", Number(99.), Some(Number(99.))),
        ("=IFERROR(A1:A2,99)", Number(1.), Some(Number(2.))),
        ("=IFNA(A1:A2,99)", Number(1.), Some(Number(2.))),
        (
            "=IFNA({#N/A;#DIV/0!},99)",
            Number(99.),
            Some(error("#DIV/0!")),
        ),
        ("=IFERROR(A:A,99)", error("#VALUE!"), None),
    ] {
        let mut workbook = Workbook::new();
        workbook
            .set_cell_value(0, a1("A1"), Number(1.0))
            .expect("A1");
        workbook
            .set_cell_value(0, a1("A2"), Number(2.0))
            .expect("A2");
        let anchor = a1("B1");
        workbook.set_formula(0, anchor, formula).expect(formula);
        workbook.recalculate().expect(formula);
        let mut reopened =
            Workbook::from_bytes(&workbook.to_bytes().expect(formula)).expect(formula);
        reopened.recalculate_incremental().expect(formula);
        for book in [&workbook, &reopened] {
            assert_eq!(book.effective_value(0, anchor), Some(&first), "{formula}");
            assert_eq!(
                book.evaluate_cell(0, anchor).expect(formula),
                first,
                "{formula}"
            );
            assert!(book.spill_diagnostic(0, anchor).is_none(), "{formula}");
            assert_eq!(
                book.spill_ranges(0).len(),
                usize::from(second.is_some()),
                "{formula}"
            );
            assert_eq!(
                book.spill_range(0, anchor).map(|r| r.end),
                second.as_ref().map(|_| a1("B2")),
                "{formula}"
            );
            assert_eq!(
                book.spilled_value(0, a1("B2")),
                second.as_ref(),
                "{formula}"
            );
            assert!(book.cell(0, a1("B2")).is_none(), "{formula}");
        }
    }
}

#[test]
fn ifna_preserves_boundary_overflow_from_its_input() {
    let mut workbook = Workbook::new();
    let anchor = a1("B2");
    workbook
        .set_formula(0, anchor, "=IFNA(A:A+1,42)")
        .expect("B2");
    workbook.recalculate().expect("boundary overflow");
    assert_eq!(workbook.effective_value(0, anchor), Some(&error("#SPILL!")));
    assert_eq!(
        workbook.spill_diagnostic(0, anchor).map(|d| d.kind),
        Some(SpillBlockerKind::Boundary)
    );
}

#[test]
fn scalar_logicals_and_range_aggregates_distinguish_text_blanks_and_errors() {
    let mut workbook = Workbook::new();
    for (address, value) in [
        ("A2", Text("FALSE".into())),
        ("A3", Text("other".into())),
        ("A4", Number(-2.0)),
        ("A5", Boolean(true)),
        ("A6", Number(0.0)),
        ("A7", Boolean(false)),
        ("A8", error("#REF!")),
        ("A9", error("#N/A")),
    ] {
        workbook
            .set_cell_value(0, a1(address), value)
            .expect(address);
    }
    check(
        workbook,
        &[
            ("IF(A1,1,2)", Number(2.0)),
            ("IF(A2,1,2)", Number(2.0)),
            ("IF(A3,1,2)", error("#VALUE!")),
            ("IF(A4,1,2)", Number(1.0)),
            ("IF(A5,A1,2)", Number(0.0)),
            ("IF(\"tRuE\",1,2)", Number(1.0)),
            ("IF(\"1\",1,2)", error("#VALUE!")),
            ("IF(\"\",1,2)", error("#VALUE!")),
            ("NOT(A1)", Boolean(true)),
            ("NOT(A2)", Boolean(true)),
            ("NOT(A4)", Boolean(false)),
            ("NOT(0)", Boolean(true)),
            ("NOT(\"TrUe\")", Boolean(false)),
            ("NOT(\"0\")", error("#VALUE!")),
            ("NOT(A8)", error("#REF!")),
            ("NOT(0,1)", error("#VALUE!")),
            ("TRUE(1)", error("#VALUE!")),
            ("FALSE(1)", error("#VALUE!")),
            ("AND(A1:A5)", Boolean(true)),
            ("AND(A1,A2,A3,A4)", Boolean(true)),
            ("OR(A1:A3,A7)", Boolean(false)),
            ("XOR(A1:A5)", Boolean(false)),
            ("XOR(A1:A7,-1)", Boolean(true)),
            ("XOR(TRUE,TRUE,TRUE,0)", Boolean(true)),
            ("XOR(0,FALSE)", Boolean(false)),
            ("AND(A1:A3)", error("#VALUE!")),
            ("OR(A1)", error("#VALUE!")),
            ("XOR(A2)", error("#VALUE!")),
            ("AND(1,\"False\")", Boolean(false)),
            ("OR(0,\"true\")", Boolean(true)),
            ("XOR(\"TRUE\",\"false\")", Boolean(true)),
            ("AND(TRUE,\"1\")", error("#VALUE!")),
            ("OR(TRUE,\"other\")", error("#VALUE!")),
            ("XOR(0,\"\")", error("#VALUE!")),
            ("XOR({1,\"TRUE\",0})", Boolean(true)),
            ("AND(FALSE,1/0)", error("#DIV/0!")),
            ("OR(TRUE,#NAME?)", error("#NAME?")),
            ("AND(A4:A9)", error("#REF!")),
            ("OR(A4:A9)", error("#REF!")),
            ("XOR(A4:A9)", error("#REF!")),
            ("XOR()", error("#VALUE!")),
            ("IFERROR(A8,8)", Number(8.0)),
            ("IFNA(A8,8)", error("#REF!")),
            ("IFNA(A9,9)", Number(9.0)),
            ("IFNA(A1,9)", Number(0.0)),
            ("IFERROR(A2,1)", Text("FALSE".into())),
            ("AND(TRUE,IFERROR(A2,1))", Boolean(false)),
        ],
    );
}

#[test]
fn clean_and_poisoned_packages_recalculate_the_same_dependency_chain() {
    // Expected results before and after A1 changes from 0 to 1.
    let rows = [
        ("B1", "IF(A1,TRUE(),FALSE())", Boolean(false), Boolean(true)),
        ("B2", "_xlfn.IFS(B1,5)", error("#N/A"), Number(5.0)),
        ("B3", "_xlfn.IFNA(B2,0)", Number(0.0), Number(5.0)),
        (
            "B4",
            "_xlfn.SWITCH(B3,0,#REF!,5,7,1/0)",
            error("#REF!"),
            Number(7.0),
        ),
        ("B5", "IFERROR(B4,0)", Number(0.0), Number(7.0)),
        ("B6", "AND(B1:B5)", error("#N/A"), Boolean(true)),
        ("B7", "OR(B1,B5)", Boolean(false), Boolean(true)),
        ("B8", "NOT(B7)", Boolean(true), Boolean(false)),
        ("B9", "_xlfn.XOR(B1,B7,B8)", Boolean(true), Boolean(false)),
        (
            "B10",
            "IF(B9,\"off\",B6)",
            Text("off".into()),
            Boolean(true),
        ),
        ("C1", "TRUE()", Boolean(true), Boolean(true)),
        ("C2", "FALSE()", Boolean(false), Boolean(false)),
    ];
    let mut workbook = Workbook::new();
    workbook
        .set_cell_value(0, a1("A1"), Number(0.0))
        .expect("seed");
    for (address, formula, _, _) in &rows {
        workbook
            .set_formula(0, a1(address), formula)
            .expect(formula);
    }
    let clean = workbook.to_bytes().expect("cache-free XLSX");
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        assert_eq!(xml.matches("</f>").count(), rows.len());
        xml.replace("</f>", "</f><v>987654321</v>")
    });
    let assert_results = |book: &Workbook, edited: bool| {
        for (address, formula, before, after) in &rows {
            let cell = book.cell(0, a1(address)).expect(address);
            assert_eq!(cell.formula.as_deref(), Some(*formula), "{address}");
            let expected = if edited { after } else { before };
            assert_eq!(cell.cached.as_ref(), Some(expected), "{address} {formula}");
        }
    };

    for (bytes, imported) in [(&clean, None), (&poisoned, Some(Number(987654321.0)))] {
        let mut book = Workbook::from_bytes(bytes).expect("open");
        for (address, ..) in &rows {
            assert_eq!(book.cell(0, a1(address)).expect(address).cached, imported);
        }
        assert_eq!(
            book.evaluate_cell(0, a1("B10")).expect("fresh"),
            Text("off".into())
        );
        let initial = book.recalculate_incremental().expect("first calculation");
        assert_eq!(initial.recalculated, rows.len());
        assert_results(&book, false);
        let saved = book.to_bytes().expect("save error results");
        let mut reopened = Workbook::from_bytes(&saved).expect("reopen error results");
        assert_results(&reopened, false);
        reopened.recalculate().expect("recalculate error results");
        assert_results(&reopened, false);
        book.set_cell_value(0, a1("A1"), Number(1.0)).expect("edit");
        let incremental = book.recalculate_incremental().expect("incremental");
        assert_eq!(incremental.dirty, rows.len() - 2);
        assert_eq!(incremental.recalculated, rows.len() - 2);
        assert_results(&book, true);
        let full = book.recalculate().expect("full");
        assert_eq!(full.recalculated, rows.len());
        assert_results(&book, true);
        let saved = book.to_bytes().expect("save");
        let mut reopened = Workbook::from_bytes(&saved).expect("reopen");
        assert_results(&reopened, true);
        reopened.recalculate().expect("recalculate after reopen");
        assert_results(&reopened, true);
    }
}
