//! Linked worksheet formulas across edits, recalculation and XLSX persistence.

mod support;

use setjoin_spreadsheet::{CellValue, DateSystem, RecalcReport, Workbook};
use support::a1;
use CellValue::{Boolean, Error, Number as N, Text};

fn text(s: &str) -> CellValue {
    Text(s.into())
}

fn err(s: &str) -> CellValue {
    Error(s.into())
}

fn put(book: &mut Workbook, sheet: usize, addr: &str, value: CellValue) {
    book.set_cell_value(sheet, a1(addr), value).expect(addr);
}

// Each row specifies a formula on the first sheet and its typed results
// before and after one input edit. Return the incremental report so tests
// can also check which parts of the workbook needed recalculation.
fn exercise(
    mut book: Workbook,
    edit: (usize, &str, CellValue),
    cases: &[(&str, &str, CellValue, CellValue)],
) -> RecalcReport {
    for (addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let report = book.recalculate().expect("initial calculation");
    assert!(!report.has_cycles());
    assert_eq!(report.recalculated, cases.len());
    for (addr, formula, before, _) in cases {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(before),
            "{addr} {formula}"
        );
    }

    let (sheet, input, value) = edit;
    put(&mut book, sheet, input, value);
    let incremental = book.recalculate_incremental().expect("input edit");
    assert!(!incremental.has_cycles());
    for (addr, formula, _, after) in cases {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(after),
            "edited {addr} {formula}"
        );
    }

    let bytes = book.to_bytes().expect("save calculated workbook");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen workbook");
    assert_eq!(reopened.date_system(), book.date_system());
    for (addr, formula, _, after) in cases {
        let cell = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(*formula), "{addr}");
        assert_eq!(cell.cached.as_ref(), Some(after), "saved {addr} {formula}");
    }
    reopened.recalculate().expect("rebuild from saved inputs");
    for (addr, formula, _, after) in cases {
        assert_eq!(
            reopened.effective_value(0, a1(addr)),
            Some(after),
            "rebuilt {addr} {formula}"
        );
    }
    incremental
}

#[test]
fn cross_sheet_criteria_align_amounts_and_ignore_unselected_errors() {
    let mut book = Workbook::new();
    let sales = book.add_sheet("Sales").unwrap();
    for (row, region, units, amount) in [
        (1, "N*", 2.0, N(10.0)),
        (2, "n*", 1.0, N(60.0)),
        (3, "NE", 4.0, err("#N/A")),
        (4, "N*", 3.0, N(30.0)),
    ] {
        put(&mut book, sales, &format!("A{row}"), text(region));
        put(&mut book, sales, &format!("B{row}"), N(units));
        put(&mut book, sales, &format!("C{row}"), amount);
    }

    // SUMIF expands the single C1 anchor through C4. The escaped star
    // excludes NE, whose error would otherwise reach both totals.
    exercise(
        book,
        (sales, "C4", N(50.0)),
        &[
            (
                "A1",
                r#"SUMIF(Sales!A1:A4,"n~*",Sales!C1)"#,
                N(100.0),
                N(120.0),
            ),
            (
                "A2",
                r#"SUMIFS(Sales!C1:C4,Sales!A1:A4,"n~*",Sales!B1:B4,">=2")"#,
                N(40.0),
                N(60.0),
            ),
            (
                "A3",
                r#"COUNTIFS(Sales!A1:A4,"n~*",Sales!B1:B4,">=2")"#,
                N(2.0),
                N(2.0),
            ),
            (
                "A4",
                r#"AVERAGEIFS(Sales!C1:C4,Sales!A1:A4,"n~*",Sales!B1:B4,">=2")"#,
                N(20.0),
                N(30.0),
            ),
            ("A5", "_xlfn.PERCENTOF(A2,A1)", N(0.4), N(0.5)),
        ],
    );
}

#[test]
fn localized_decimal_ties_keep_direction_and_display_across_sign_changes() {
    let mut book = Workbook::new();
    put(&mut book, 0, "A1", text("1.234,565"));
    exercise(
        book,
        (0, "A1", text("-1.234,565")),
        &[
            (
                "B1",
                r#"NUMBERVALUE(A1,",",".")"#,
                N(1234.565),
                N(-1234.565),
            ),
            ("B2", "ROUND(B1,2)", N(1234.57), N(-1234.57)),
            ("B3", "ROUNDUP(B1,1)", N(1234.6), N(-1234.6)),
            ("B4", "ROUNDDOWN(B1,1)", N(1234.5), N(-1234.5)),
            ("B5", "CEILING.MATH(B1,5)", N(1235.0), N(-1230.0)),
            ("B6", "MROUND(B1,5)", N(1235.0), err("#NUM!")),
            ("B7", "FIXED(B2,2)", text("1,234.57"), text("-1,234.57")),
        ],
    );
}

#[test]
fn text_extraction_recovers_from_a_split_utf16_pair() {
    let mut book = Workbook::new();
    put(&mut book, 0, "A1", text("  north  hub/A😀B  "));
    exercise(
        book,
        (0, "A1", text(" south/ABC ")),
        &[
            (
                "B1",
                r#"UPPER(TEXTBEFORE(TRIM(A1),"/"))"#,
                text("NORTH HUB"),
                text("SOUTH"),
            ),
            (
                "B2",
                r#"_xlfn.TEXTAFTER(TRIM(A1),"/")"#,
                text("A😀B"),
                text("ABC"),
            ),
            ("B3", "LEN(B2)", N(4.0), N(3.0)),
            ("B4", "MID(B2,2,1)", err("#VALUE!"), text("B")),
            ("B5", "IFERROR(B4,MID(B2,2,2))", text("😀"), text("B")),
            ("C4", "ISERROR(B4)", Boolean(true), Boolean(false)),
            (
                "B6",
                r#"TEXTJOIN("-",TRUE,B1,B5)"#,
                text("NORTH HUB-😀"),
                text("SOUTH-B"),
            ),
        ],
    );
}

#[test]
fn february_close_and_next_workday_follow_the_workbook_epoch() {
    for (system, offset) in [
        (DateSystem::Excel1900, 0.0),
        (DateSystem::Excel1904, 1462.0),
    ] {
        let mut book = Workbook::with_date_system(system);
        put(&mut book, 0, "A1", text("2024-01-31"));
        // February ends on Thursday in 2024 and Friday in 2025.
        exercise(
            book,
            (0, "A1", text("2025-01-31")),
            &[
                (
                    "B1",
                    "DATEVALUE(A1)",
                    N(45322.0 - offset),
                    N(45688.0 - offset),
                ),
                (
                    "B2",
                    "EOMONTH(B1,1)",
                    N(45351.0 - offset),
                    N(45716.0 - offset),
                ),
                (
                    "B3",
                    "WORKDAY(B2,1)",
                    N(45352.0 - offset),
                    N(45719.0 - offset),
                ),
                ("B4", "DAYS(B3,B2)", N(1.0), N(3.0)),
                ("B5", "DAY(EDATE(B1,1))", N(29.0), N(28.0)),
            ],
        );
    }
}

#[test]
fn sample_and_population_statistics_skip_text_and_logicals() {
    let mut book = Workbook::new();
    for (addr, value) in [
        ("A1", N(2.0)),
        ("A2", N(4.0)),
        ("A3", text("100")),
        ("A4", Boolean(true)),
        ("A6", N(6.0)),
    ] {
        put(&mut book, 0, addr, value);
    }
    // Numeric samples are [2, 4, 6] and [2, 4, 6, 8].
    exercise(
        book,
        (0, "A5", N(8.0)),
        &[
            ("B1", "COUNT(A1:A6)", N(3.0), N(4.0)),
            ("B2", "COUNTBLANK(A1:A6)", N(1.0), N(0.0)),
            ("B3", "MEDIAN(A1:A6)", N(4.0), N(5.0)),
            ("B4", "ROUND(VAR.P(A1:A6),6)", N(2.666667), N(5.0)),
            ("B5", "ROUND(VAR.S(A1:A6),6)", N(4.0), N(6.666667)),
            ("B6", "ROUND(STDEV.S(A1:A6),6)", N(2.0), N(2.581989)),
            ("B7", "PERCENTILE.INC(A1:A6,0.75)", N(5.0), N(6.5)),
        ],
    );
}

#[test]
fn moving_the_final_receipt_changes_only_dated_returns() {
    let mut book = Workbook::new();
    put(&mut book, 0, "A1", N(-100.0));
    put(&mut book, 0, "A2", N(0.0));
    put(&mut book, 0, "A3", N(121.0));
    put(&mut book, 0, "D1", N(2023.0));
    // The receipt moves from day 730 to day 365. The zero cash flow
    // still consumes a whole period for IRR and NPV.
    let incremental = exercise(
        book,
        (0, "D1", N(2022.0)),
        &[
            ("B1", "DATE(2021,1,1)", N(44197.0), N(44197.0)),
            ("B2", "DATE(2021,7,1)", N(44378.0), N(44378.0)),
            ("B3", "DATE(D1,1,1)", N(44927.0), N(44562.0)),
            ("C1", "ROUND(IRR(A1:A3),8)", N(0.1), N(0.1)),
            ("C2", "ROUND(XIRR(A1:A3,B1:B3),8)", N(0.1), N(0.21)),
            ("C3", "ROUND(A1+NPV(10%,A2:A3),2)", N(0.0), N(0.0)),
            ("C4", "ROUND(XNPV(10%,A1:A3,B1:B3),2)", N(0.0), N(10.0)),
        ],
    );
    // Only the edited date formula and its two range consumers depend on D1.
    assert_eq!(incremental.recalculated, 3);
}

#[test]
fn selected_errors_propagate_through_aggregates_rounding_and_finance() {
    let mut book = Workbook::new();
    put(&mut book, 0, "A1", text("paid"));
    put(&mut book, 0, "A2", text("held"));
    put(&mut book, 0, "B1", N(110.0));
    put(&mut book, 0, "C1", text("paid"));
    exercise(
        book,
        (0, "C1", text("held")),
        &[
            ("B2", "1/0", err("#DIV/0!"), err("#DIV/0!")),
            ("D1", "SUMIF(A1:A2,C1,B1:B2)", N(110.0), err("#DIV/0!")),
            ("D2", "AVERAGEIF(A1:A2,C1,B1:B2)", N(110.0), err("#DIV/0!")),
            ("D3", "ROUND(NPV(10%,D1),2)", N(100.0), err("#DIV/0!")),
            ("D4", "IFNA(D3,0)", N(100.0), err("#DIV/0!")),
            ("D5", r#"IFERROR(D4,"review")"#, N(100.0), text("review")),
        ],
    );
}

#[test]
fn missing_lookup_recovers_without_evaluating_the_error_fallback() {
    let mut book = Workbook::new();
    put(&mut book, 0, "A1", text("east"));
    put(&mut book, 0, "A2", text("west"));
    put(&mut book, 0, "B1", N(25.0));
    put(&mut book, 0, "B2", N(50.0));
    put(&mut book, 0, "C1", text("north"));
    exercise(
        book,
        (0, "C1", text("WEST")),
        &[
            ("D1", "XLOOKUP(C1,A1:A2,B1:B2)", err("#N/A"), N(50.0)),
            ("D2", "IFNA(D1,0)", N(0.0), N(50.0)),
            ("D3", "IFERROR(D1,1/0)", err("#DIV/0!"), N(50.0)),
            ("D4", "IF(D2=0,0,100/D2)", N(0.0), N(2.0)),
        ],
    );
}
