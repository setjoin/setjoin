//! X26 (#1100) database criteria and conditional aggregates on shared inputs.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;
use CellValue::{Error, Number, Text};

fn put(book: &mut Workbook, addr: &str, value: CellValue) {
    book.set_cell_value(0, a1(addr), value).expect(addr);
}

fn check(book: &Workbook, addr: &str, expected: CellValue) {
    let cell = book.cell(0, a1(addr)).expect(addr);
    assert_eq!(
        cell.cached.as_ref(),
        Some(&expected),
        "{addr} {:?}",
        cell.formula
    );
}

fn orders() -> Workbook {
    let mut book = Workbook::with_sheet_name("Summary").expect("summary");
    let data = book.add_sheet("Orders").expect("orders");
    for (addr, header) in [("C4", "Depot"), ("D4", "Units"), ("E4", "Amount")] {
        book.set_cell_value(data, a1(addr), Text(header.into()))
            .expect(addr);
    }
    for (row, depot, units, amount) in [
        (5, "North", 2.0, 4.0),
        (6, "NORTH", 4.0, 8.0),
        (7, "Northeast", 4.0, 12.0),
        (8, "South", 4.0, 32.0),
        (9, "North", 5.0, 64.0),
        (10, "North", 1.0, 128.0),
    ] {
        for (col, value) in [
            ('C', Text(depot.into())),
            ('D', Number(units)),
            ('E', Number(amount)),
        ] {
            book.set_cell_value(data, a1(&format!("{col}{row}")), value)
                .expect("order");
        }
    }
    for (addr, text) in [
        ("A1", "depot"),
        ("B1", "Units"),
        ("C1", "UNITS"),
        ("A2", "=north"),
        ("C2", "<5"),
    ] {
        put(&mut book, addr, Text(text.into()));
    }
    put(&mut book, "E2", Number(2.0));
    book.set_formula(0, a1("B2"), r#"">="&E2"#)
        .expect("lower bound");
    book
}

#[test]
fn both_aggregate_families_follow_a_calculated_bound_across_sheets_and_reopen() {
    let mut book = orders();
    // The first interval selects rows 5 and 6. Raising the lower bound leaves row 6.
    let cases = [
        ("F1", r#"DSUM(Orders!C4:E10,"amount",A1:C2)"#, 12.0, 8.0),
        ("F2", "DCOUNT(Orders!C4:E10,3,A1:C2)", 2.0, 1.0),
        ("F3", "DAVERAGE(Orders!C4:E10,3,A1:C2)", 6.0, 8.0),
        ("F4", "DMIN(Orders!C4:E10,3,A1:C2)", 4.0, 8.0),
        ("F5", "DMAX(Orders!C4:E10,3,A1:C2)", 8.0, 8.0),
        (
            "G1",
            "SUMIFS(Orders!E5:E10,Orders!C5:C10,A2,Orders!D5:D10,B2,Orders!D5:D10,C2)",
            12.0,
            8.0,
        ),
        (
            "G2",
            "COUNTIFS(Orders!C5:C10,A2,Orders!D5:D10,B2,Orders!D5:D10,C2)",
            2.0,
            1.0,
        ),
        (
            "G3",
            "AVERAGEIFS(Orders!E5:E10,Orders!C5:C10,A2,Orders!D5:D10,B2,Orders!D5:D10,C2)",
            6.0,
            8.0,
        ),
        (
            "G4",
            "MINIFS(Orders!E5:E10,Orders!C5:C10,A2,Orders!D5:D10,B2,Orders!D5:D10,C2)",
            4.0,
            8.0,
        ),
        (
            "G5",
            "MAXIFS(Orders!E5:E10,Orders!C5:C10,A2,Orders!D5:D10,B2,Orders!D5:D10,C2)",
            8.0,
            8.0,
        ),
    ];
    for (addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    book.recalculate().expect("initial results");
    for (addr, _, before, _) in cases {
        check(&book, addr, Number(before));
    }

    put(&mut book, "E2", Number(3.0));
    book.recalculate_incremental().expect("raise lower bound");
    check(&book, "B2", Text(">=3".into()));
    let mut opened = Workbook::from_bytes(&book.to_bytes().expect("save")).expect("reopen");
    for (addr, formula, _, after) in cases {
        check(&book, addr, Number(after));
        let cell = opened.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(formula), "{addr}");
        check(&opened, addr, Number(after));
    }
    opened.recalculate().expect("rebuild from saved inputs");
    for (addr, _, _, after) in cases {
        check(&opened, addr, Number(after));
    }
}

#[test]
fn overlapping_alternatives_contribute_each_order_once_to_the_sample() {
    let mut book = orders();
    put(&mut book, "A3", Text("n*".into()));
    put(&mut book, "B3", Number(4.0));
    // Rows 5 and 6 match the interval, rows 6 and 7 match the second clause.
    // The amounts 4, 8 and 12 have a sum of squared deviations of 32.
    for (addr, function) in [
        ("F1", "DCOUNTA"),
        ("F2", "DPRODUCT"),
        ("F3", "DVAR"),
        ("F4", "DVARP"),
        ("F5", "DSTDEV"),
        ("F6", "DSTDEVP"),
        ("F7", "DGET"),
    ] {
        let formula = format!("{function}(Orders!C4:E10,3,A1:C3)");
        book.set_formula(0, a1(addr), &formula).expect(function);
    }
    book.recalculate().expect("overlapping criteria");
    check(&book, "F1", Number(3.0));
    check(&book, "F2", Number(384.0));
    check(&book, "F3", Number(16.0));
    check(&book, "F4", Number(32.0 / 3.0));
    check(&book, "F5", Number(4.0));
    check(&book, "F6", Number((32.0_f64 / 3.0).sqrt()));
    check(&book, "F7", Error("#NUM!".into()));

    // Both alternatives now select only row 6.
    put(&mut book, "E2", Number(4.0));
    put(&mut book, "A3", Text("=north".into()));
    book.recalculate_incremental().expect("one distinct order");
    check(&book, "F1", Number(1.0));
    check(&book, "F7", Number(8.0));
    check(&book, "F3", Error("#DIV/0!".into()));
    check(&book, "F4", Number(0.0));
}

#[test]
fn prefix_and_exact_matches_control_when_an_order_error_propagates() {
    let mut book = orders();
    book.set_cell_value(1, a1("E7"), Error("#N/A".into()))
        .expect("missing Northeast amount");
    put(&mut book, "A2", Text("north".into()));
    for (addr, formula) in [
        ("F1", "DSUM(Orders!C4:E10,3,A1:A2)"),
        ("F2", "DCOUNT(Orders!C4:E10,3,A1:A2)"),
        ("F3", "DCOUNTA(Orders!C4:E10,3,A1:A2)"),
        ("G1", "SUMIF(Orders!C5:C10,A2,Orders!E5:E10)"),
    ] {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    // Only the database functions treat plain "north" as a prefix.
    book.recalculate().expect("prefix match");
    check(&book, "F1", Error("#N/A".into()));
    check(&book, "F2", Number(4.0));
    check(&book, "F3", Number(5.0));
    check(&book, "G1", Number(204.0));

    put(&mut book, "A2", Text("=north".into()));
    book.recalculate_incremental().expect("exact match");
    check(&book, "F1", Number(204.0));
    check(&book, "F3", Number(4.0));
    check(&book, "G1", Number(204.0));

    book.set_cell_value(1, a1("C7"), Text("North".into()))
        .expect("reassign order");
    book.recalculate_incremental()
        .expect("include missing amount");
    check(&book, "F1", Error("#N/A".into()));
    check(&book, "G1", Error("#N/A".into()));

    book.set_cell_value(1, a1("E7"), Number(16.0))
        .expect("supply amount");
    book.recalculate_incremental().expect("recover totals");
    check(&book, "F1", Number(220.0));
    check(&book, "F2", Number(5.0));
    check(&book, "G1", Number(220.0));
}

#[test]
fn numeric_text_zero_and_missing_keys_keep_their_row_positions() {
    let mut book = Workbook::new();
    put(&mut book, "A1", Text("Key".into()));
    put(&mut book, "B1", Text("Weight".into()));
    put(&mut book, "D1", Text("Key".into()));
    put(&mut book, "A2", Number(0.0));
    put(&mut book, "A3", Text("0".into()));
    // A4 is absent and A5 evaluates to empty text.
    book.set_formula(0, a1("A5"), r#""""#).expect("empty text");
    for (addr, weight) in [("B2", 1.0), ("B3", 2.0), ("B4", 4.0), ("B5", 8.0)] {
        put(&mut book, addr, Number(weight));
    }
    put(&mut book, "D2", Number(0.0));
    for (addr, formula) in [
        ("F1", "DSUM(A1:B5,2,D1:D2)"),
        ("F2", "DGET(A1:B5,2,D1:D2)"),
        ("G1", "SUMIF(A2:A5,D2,B2:B5)"),
        ("G2", "COUNTIF(A2:A5,D2)"),
        ("G3", "AVERAGEIF(A2:A5,D2,B2:B5)"),
    ] {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    book.recalculate().expect("numeric equality");
    // Conditional equality also accepts the numeric text in A3.
    check(&book, "F1", Number(1.0));
    check(&book, "F2", Number(1.0));
    check(&book, "G1", Number(3.0));
    check(&book, "G2", Number(2.0));
    check(&book, "G3", Number(1.5));

    put(&mut book, "D2", Text("=".into()));
    book.recalculate_incremental().expect("blank keys");
    check(&book, "F1", Number(12.0));
    check(&book, "F2", Error("#NUM!".into()));
    check(&book, "G1", Number(12.0));
    check(&book, "G2", Number(2.0));
    check(&book, "G3", Number(6.0));

    put(&mut book, "D2", Number(9.0));
    book.recalculate_incremental().expect("no matching key");
    check(&book, "F1", Number(0.0));
    check(&book, "F2", Error("#VALUE!".into()));
    check(&book, "G1", Number(0.0));
    check(&book, "G2", Number(0.0));
    check(&book, "G3", Error("#DIV/0!".into()));
}
