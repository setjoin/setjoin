//! X29 (#1103) validates cube arguments offline and never computes an OLAP result.

mod support;

use setjoin_spreadsheet::calculation_guard::{lookup, Status};
use setjoin_spreadsheet::formula_security_guard::{scan_formula, Risk};
use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;

fn error(literal: &str) -> CellValue {
    CellValue::Error(literal.into())
}

const RANGE_CALLS: [(&str, &str); 6] = [
    ("A1", r#"_xlfn.CubeMember("Sales",Axes!A1:B2)"#),
    (
        "A2",
        r#"_xlfn.CubeMemberProperty("Sales",Axes!A1:B2,"Caption")"#,
    ),
    ("A3", r#"_xlfn.CubeRankedMember("Sales",Axes!A1:B2,1)"#),
    (
        "A4",
        r#"_xlfn.CubeSet("Sales",Axes!A1:B2,,2,"[Measures].[Total]")"#,
    ),
    ("A5", "_xlfn.CubeSetCount(A4)"),
    (
        "A6",
        r#"_xlfn.CubeValue("Sales","[Measures].[Total]",Axes!A1:B2)"#,
    ),
];
const KPI: (&str, &str) = ("B1", r#"_xlfn.CubeKpiMember("Sales","Margin",6)"#);

fn assert_caches(book: &Workbook, range_error: &str) {
    for (addr, formula) in RANGE_CALLS.into_iter().chain([KPI]) {
        let cell = book.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(formula), "{addr}");
        let expected = if addr == KPI.0 { "#N/A" } else { range_error };
        assert_eq!(cell.cached, Some(error(expected)), "{formula}");
    }
}

#[test]
fn cross_sheet_tuples_require_every_member_and_preserve_the_first_error() {
    let mut book = Workbook::new();
    let axes = book.add_sheet("Axes").expect("axes sheet");
    for (addr, member) in [
        ("A1", "[Region].[East]"),
        ("A2", "[Region].[West]"),
        ("B2", "[Year].[2025]"),
    ] {
        book.set_cell_value(axes, a1(addr), CellValue::Text(member.into()))
            .expect(addr);
    }
    for (addr, formula) in RANGE_CALLS.into_iter().chain([KPI]) {
        let (name, _) = formula.split_once('(').expect("function call");
        let compatibility = lookup(name);
        assert!(compatibility.recognized, "{name}");
        assert_eq!(compatibility.parity, Status::Unsupported, "{name}");
        assert_eq!(
            scan_formula(formula),
            Err(Risk::ExternalReference),
            "{name}"
        );
        book.set_formula(0, a1(addr), formula).expect(formula);
    }

    // B1 is absent from the sparse input sheet. All stored members are valid text.
    book.recalculate().expect("sparse tuple");
    assert_caches(&book, "#VALUE!");

    let year = CellValue::Text("[Year].[2024]".into());
    book.set_cell_value(axes, a1("B1"), year.clone())
        .expect("fill gap");
    let report = book.recalculate_incremental().expect("complete tuple");
    assert_eq!((report.dirty, report.recalculated), (6, 6));
    assert_caches(&book, "#N/A");

    // B1 precedes A2 in row-major order, even when A2 was edited first.
    book.set_cell_value(axes, a1("A2"), error("#NUM!"))
        .expect("region error");
    book.set_cell_value(axes, a1("B1"), error("#REF!"))
        .expect("year error");
    book.recalculate_incremental().expect("two errors");
    assert_caches(&book, "#REF!");
    let bytes = book.to_bytes().expect("save");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen");
    assert_caches(&reopened, "#REF!");
    reopened.recalculate().expect("rebuild dependencies");
    assert_caches(&reopened, "#REF!");

    reopened
        .set_cell_value(axes, a1("B1"), year)
        .expect("repair year");
    let report = reopened.recalculate_incremental().expect("remaining error");
    assert_eq!((report.dirty, report.recalculated), (6, 6));
    assert_caches(&reopened, "#NUM!");
}

#[test]
fn sparse_whole_column_still_propagates_an_error_in_the_last_row() {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), r#"CUBESET("Sales",B:B)"#)
        .expect("whole-column set");
    book.set_cell_value(0, a1("B1"), CellValue::Text("[East]".into()))
        .expect("first member");
    for (last, expected) in [
        (CellValue::Text("[West]".into()), "#VALUE!"),
        (error("#DIV/0!"), "#DIV/0!"),
    ] {
        book.set_cell_value(0, a1("B1048576"), last)
            .expect("last member");
        book.recalculate_incremental().expect("column edit");
        let cell = book.cell(0, a1("A1")).expect("set");
        assert_eq!(cell.cached, Some(error(expected)));
    }
}

fn check(formula: &str, expected: &str) {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), formula).expect(formula);
    assert_eq!(
        book.evaluate_cell(0, a1("A1")).expect(formula),
        error(expected),
        "{formula}"
    );
}

#[test]
fn only_value_based_sort_orders_require_a_key() {
    for (order, without_key) in [
        (0, "#N/A"),
        (1, "#VALUE!"),
        (2, "#VALUE!"),
        (3, "#N/A"),
        (4, "#N/A"),
        (5, "#N/A"),
        (6, "#N/A"),
    ] {
        check(
            &format!(r#"CUBESET("Sales","[Region]",,{order})"#),
            without_key,
        );
        check(
            &format!(r#"CUBESET("Sales","[Region]",,{order},"[Measures].[Total]")"#),
            "#N/A",
        );
        check(
            &format!(r#"CUBESET("Sales","[Region]",,{order},"  ")"#),
            "#VALUE!",
        );
    }
}

#[test]
fn captions_accept_empty_text_but_required_names_and_numeric_slots_are_strict() {
    for formula in [
        r#"CUBEKPIMEMBER("Sales","Margin",1,"")"#,
        r#"CUBERANKEDMEMBER("Sales","[Region]",7,"")"#,
        r#"CUBESET("Sales","[Region]","",,"[Measures].[Total]")"#,
    ] {
        check(formula, "#N/A");
    }
    for formula in [
        r#"CUBEMEMBERPROPERTY("Sales","[Region]"," ")"#,
        r#"CUBEKPIMEMBER("Sales"," ",1)"#,
        r#"CUBEKPIMEMBER("Sales","Margin","1")"#,
        r#"CUBEKPIMEMBER("Sales","Margin",TRUE)"#,
        r#"CUBERANKEDMEMBER("Sales","[Region]",1,FALSE)"#,
        r#"CUBESET("Sales","[Region]",,"2","[Measures].[Total]")"#,
        r#"CUBEVALUE("Sales","[Region]","[Year]"," ")"#,
        r#"CUBEVALUE("Sales",{"[Region]","[Year]"})"#,
    ] {
        check(formula, "#VALUE!");
    }
}

#[test]
fn arity_precedes_ordinary_errors_which_precede_type_checks() {
    check("CUBEMEMBER(1/0)", "#VALUE!");
    check("CUBESETCOUNT(#REF!,#NUM!)", "#VALUE!");
    check("CUBESETCOUNT(#REF!)", "#REF!");
    check(r#"CUBEVALUE(FALSE,{"East",#NUM!,#REF!},1/0)"#, "#NUM!");
    check(r#"CUBEVALUE(FALSE,1/0,{"East",#NUM!,#REF!})"#, "#DIV/0!");
}
