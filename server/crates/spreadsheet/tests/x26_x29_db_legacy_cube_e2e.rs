//! Worksheet compatibility across calculation, XLSX persistence and input edits.
#![forbid(unsafe_code)]

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;
use CellValue::{Error, Number, Text};

fn put(book: &mut Workbook, addr: &str, value: CellValue) {
    book.set_cell_value(0, a1(addr), value).expect(addr);
}

fn check(book: &Workbook, addr: &str, expected: CellValue) {
    assert_eq!(book.effective_value(0, a1(addr)), Some(&expected), "{addr}");
}

fn round_trip(mut book: Workbook, cases: &[(&str, &str, CellValue)]) -> Workbook {
    for (addr, formula, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    book.recalculate().expect("full calculation");
    let mut reopened = Workbook::from_bytes(&book.to_bytes().expect("save")).expect("open");
    for (addr, formula, expected) in cases {
        let cell = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(*formula), "{addr}");
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(expected),
            "{formula}"
        );
        // XLSX omits extended errors that require rich-data metadata.
        if matches!(expected, Error(literal) if literal == "#BLOCKED!") {
            assert_eq!(cell.cached, None, "{formula}");
        } else {
            assert_eq!(cell.cached.as_ref(), Some(expected), "{formula}");
        }
    }
    reopened
        .recalculate_incremental()
        .expect("initial calculation");
    for (addr, _, expected) in cases {
        check(&reopened, addr, expected.clone());
    }
    reopened
}

#[test]
fn overlapping_criteria_count_once_and_reselect_after_bound_edits() {
    let mut book = Workbook::new();
    for (addr, label) in [
        ("A1", "Item"),
        ("B1", "Rate"),
        ("C1", "Amount"),
        ("A2", "A*"),
        ("A3", "a*"),
        ("A4", "AB"),
        ("E1", "item"),
        ("F1", "Rate"),
        ("G1", "Rate"),
        ("E2", "A~*"),
        ("F2", ">=25%"),
        ("G2", "<50%"),
        ("E3", "=a~*"),
        ("F3", "=25%"),
    ] {
        put(&mut book, addr, Text(label.into()));
    }
    for (addr, n) in [
        ("B2", 0.25),
        ("B3", 0.5),
        ("B4", 0.25),
        ("C2", 10.0),
        ("C3", 20.0),
    ] {
        put(&mut book, addr, Number(n));
    }
    put(&mut book, "C4", Error("#DIV/0!".into()));
    let mut book = round_trip(
        book,
        &[
            ("I1", r#"DSUM(A1:C4,"amount",E1:G3)"#, Number(10.0)),
            ("I2", "DGET(A1:C4,3,E1:G3)", Number(10.0)),
        ],
    );

    put(&mut book, "G2", Text("<=50%".into()));
    book.recalculate_incremental().expect("include upper bound");
    check(&book, "I1", Number(30.0));
    check(&book, "I2", Error("#NUM!".into()));

    put(&mut book, "E2", Text("A*".into()));
    book.recalculate_incremental().expect("include AB");
    check(&book, "I1", Error("#DIV/0!".into()));
}

#[test]
fn legacy_statistics_follow_signed_rounding_and_ignore_text_in_references() {
    let mut book = Workbook::new();
    put(&mut book, "A1", Number(-5.0));
    put(&mut book, "A2", Number(2.0));
    put(&mut book, "B3", Text("100".into()));
    let mut book = round_trip(
        book,
        &[
            ("B1", "CEILING(A1,A2)", Number(-4.0)),
            ("B2", "FLOOR(A1,A2)", Number(-6.0)),
            ("C1", "VAR(B1:B3)", Number(2.0)),
            ("C2", "VARP(B1:B3)", Number(1.0)),
            ("C3", "RANK(B1,B1:B3)", Number(1.0)),
        ],
    );
    put(&mut book, "A2", Number(-2.0));
    book.recalculate_incremental().expect("reverse direction");
    check(&book, "B1", Number(-6.0));
    check(&book, "B2", Number(-4.0));
    check(&book, "C3", Number(2.0));

    put(&mut book, "A2", Number(0.0));
    book.recalculate_incremental().expect("zero significance");
    check(&book, "B1", Number(0.0));
    for addr in ["B2", "C1", "C2"] {
        check(&book, addr, Error("#DIV/0!".into()));
    }
}

#[test]
fn locally_constructed_url_does_not_enable_external_calls() {
    let mut book = Workbook::new();
    put(&mut book, "A1", Text("a b".into()));
    let mut book = round_trip(
        book,
        &[
            (
                "A2",
                r#""https://example.com/"&ENCODEURL(A1)"#,
                Text("https://example.com/a%20b".into()),
            ),
            ("B1", "_xlfn.WebService(A2)", Error("#VALUE!".into())),
            ("B2", "IMAGE(A2)", Error("#BLOCKED!".into())),
            ("B3", r#"RTD("example",,A1)"#, Error("#N/A".into())),
            (
                "B4",
                r#"STOCKHISTORY("ABC",45000)"#,
                Error("#BLOCKED!".into()),
            ),
            (
                "B5",
                r#"CALL("example","entry","J")"#,
                Error("#VALUE!".into()),
            ),
            (
                "B6",
                r#"REGISTER.ID("example","entry","J")"#,
                Error("#VALUE!".into()),
            ),
            ("C1", r#"IFERROR(B1,"offline")"#, Text("offline".into())),
        ],
    );
    put(&mut book, "A1", Error("#REF!".into()));
    book.recalculate_incremental().expect("invalid input");
    for addr in ["B1", "B2", "B3"] {
        check(&book, addr, Error("#REF!".into()));
    }
    put(&mut book, "A1", Text("new".into()));
    book.recalculate_incremental().expect("valid input");
    check(&book, "B1", Error("#VALUE!".into()));
    check(&book, "B2", Error("#BLOCKED!".into()));
    check(&book, "B3", Error("#N/A".into()));
}

#[test]
fn ifna_handles_missing_cube_data_only() {
    let mut book = Workbook::new();
    put(&mut book, "A1", Text("Sales".into()));
    let mut book = round_trip(
        book,
        &[
            (
                "B1",
                r#"_xlfn.CubeValue(A1,"[Measures].[Total]")"#,
                Error("#N/A".into()),
            ),
            ("B2", "CUBEUNKNOWN(A1)", Error("#NAME?".into())),
            ("C1", "ERROR.TYPE(B1)", Number(7.0)),
            ("C2", "ERROR.TYPE(B2)", Number(5.0)),
            ("D1", "IFNA(B1,42)", Number(42.0)),
            ("D2", "IFNA(B2,42)", Error("#NAME?".into())),
        ],
    );
    put(&mut book, "A1", Text(" ".into()));
    book.recalculate_incremental().expect("blank connection");
    check(&book, "B1", Error("#VALUE!".into()));
    check(&book, "C1", Number(3.0));
    check(&book, "D1", Error("#VALUE!".into()));
    check(&book, "D2", Error("#NAME?".into()));
}
