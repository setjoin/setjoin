//! X10 (#1138) lexical callbacks, spill dependencies and per-formula recursion limits.

mod support;

use setjoin_spreadsheet::{CellValue, Result, Workbook};
use support::a1;
use CellValue::{Error, Number};

fn check(book: &Workbook, address: &str, expected: CellValue) {
    assert_eq!(
        book.effective_value(0, a1(address)),
        Some(&expected),
        "{address}"
    );
}

#[test]
fn returned_closure_captures_before_shadowing_and_feeds_both_folds() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(2.0))?;
    book.set_defined_name("AppendDigit", "LAMBDA(acc,v,10*acc+v)")?;
    book.set_formula(
        0,
        a1("B1"),
        "LET(scale,A1,make,LAMBDA(d,LAMBDA(x,y,x*scale+y+d)),SCALE,1,MAP({1;2},{0,1},make(scale)))",
    )?;
    book.set_formula(0, a1("E1"), "SCAN(9,B1#,AppendDigit)")?;
    book.set_formula(0, a1("H1"), "REDUCE(9,B1#,AppendDigit)")?;
    book.set_formula(0, a1("H2"), "REDUCE(,B1#,AppendDigit)")?;
    assert!(!book.recalculate()?.has_cycles());
    check_digits(&book, [3, 4, 5, 6], [93, 934, 9345, 93456], 3456);

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert!(!reopened.recalculate()?.has_cycles());
    check_digits(&reopened, [3, 4, 5, 6], [93, 934, 9345, 93456], 3456);
    reopened.set_cell_value(0, a1("A1"), Number(3.0))?;
    let report = reopened.recalculate_incremental()?;
    assert!(!report.has_cycles());
    assert_eq!(report.recalculated, 4);
    check_digits(&reopened, [4, 5, 7, 8], [94, 945, 9457, 94578], 4578);
    Ok(())
}

fn check_digits(book: &Workbook, digits: [i32; 4], prefixes: [i32; 4], unseeded: i32) {
    for (cells, values) in [
        (["B1", "C1", "B2", "C2"], digits),
        (["E1", "F1", "E2", "F2"], prefixes),
    ] {
        let spill = book.spill_range(0, a1(cells[0])).expect(cells[0]);
        assert_eq!((spill.rows, spill.cols), (2, 2));
        for (addr, value) in cells.into_iter().zip(values) {
            check(book, addr, Number(value.into()));
        }
    }
    check(book, "H1", Number(prefixes[3].into()));
    check(book, "H2", Number(unseeded.into()));
}

#[test]
fn recursive_callbacks_discard_partial_spills_and_recover_on_edit() -> Result<()> {
    let mut book = Workbook::new();
    book.set_defined_name("Steps", "LAMBDA(n,IF(n=0,0,1+Steps(n-1)))")?;
    for (addr, n) in [("A1", 1.0), ("A2", 19.0), ("A3", 2.0)] {
        book.set_cell_value(0, a1(addr), Number(n))?;
    }
    // Each descent adds three levels (IF, addition, call). At n=20 the
    // deepest comparison operand is at depth 63, or 64 inside IFERROR.
    for (addr, formula) in [
        ("B1", "MAP(A1:A3,LAMBDA(v,IFERROR(Steps(v),-1)))"),
        ("C1", "SCAN(0,A1:A3,LAMBDA(acc,v,acc+IFERROR(Steps(v),-1)))"),
        (
            "D1",
            "REDUCE(0,A1:A3,LAMBDA(acc,v,acc+IFERROR(Steps(v),-1)))",
        ),
        ("E1", "Steps(20)"),
        ("F1", "IFERROR(Steps(20),-1)"),
        ("G1", "IFERROR(Steps(1/0),-1)"),
    ] {
        book.set_formula(0, a1(addr), formula)?;
    }
    assert!(!book.recalculate()?.has_cycles());
    check(&book, "E1", Number(20.0));
    check(&book, "F1", Error("#NUM!".into()));
    check(&book, "G1", Number(-1.0));
    check(&book, "B2", Number(19.0));
    check(&book, "B3", Number(2.0));
    check(&book, "C2", Number(20.0));
    check(&book, "C3", Number(22.0));
    check(&book, "D1", Number(22.0));

    book.set_cell_value(0, a1("A2"), Number(20.0))?;
    let report = book.recalculate_incremental()?;
    assert!(!report.has_cycles());
    assert_eq!(report.recalculated, 3);
    for anchor in ["B1", "C1", "D1"] {
        check(&book, anchor, Error("#NUM!".into()));
        assert!(book.spill_range(0, a1(anchor)).is_none());
    }
    for addr in ["B2", "B3", "C2", "C3"] {
        assert!(book.spilled_value(0, a1(addr)).is_none(), "{addr}");
    }

    book.set_cell_value(0, a1("A2"), Number(4.0))?;
    assert!(!book.recalculate_incremental()?.has_cycles());
    check(&book, "B1", Number(1.0));
    check(&book, "B2", Number(4.0));
    check(&book, "B3", Number(2.0));
    check(&book, "C1", Number(1.0));
    check(&book, "C2", Number(5.0));
    check(&book, "C3", Number(7.0));
    check(&book, "D1", Number(7.0));
    Ok(())
}

#[test]
fn reduce_reuses_the_last_of_32_active_call_slots() -> Result<()> {
    let mut book = Workbook::new();
    // Only one of the 40 callbacks is active at a time. Each enclosing
    // zero-argument invocation holds its slot until the fold finishes.
    for (addr, wrappers) in [("A1", 31), ("A2", 32)] {
        let formula = format!(
            "IFERROR({}REDUCE(0,SEQUENCE(40),LAMBDA(acc,v,acc+v)){},-1)",
            "LAMBDA(".repeat(wrappers),
            ")()".repeat(wrappers)
        );
        book.set_formula(0, a1(addr), &formula)?;
    }
    assert!(!book.recalculate()?.has_cycles());
    check(&book, "A1", Number(820.0));
    check(&book, "A2", Error("#NUM!".into()));
    Ok(())
}

#[test]
fn short_lived_closures_count_toward_separate_arena_and_capture_limits() -> Result<()> {
    let mut book = Workbook::new();
    // One fold callback plus one closure per item reaches 1,024 closures.
    // With 126 LET bindings and two parameters each closure retains 128
    // entries, so 512 closures instead reach the 65,536-entry limit.
    let bindings = (1..=126)
        .map(|i| format!("slot_{i},0"))
        .collect::<Vec<_>>()
        .join(",");
    for (addr, count, wide) in [
        ("A1", 1023, false),
        ("A2", 1024, false),
        ("B1", 511, true),
        ("B2", 512, true),
    ] {
        let fold = format!("REDUCE(0,SEQUENCE({count}),LAMBDA(acc,v,LAMBDA(acc+v)()))");
        let expr = if wide {
            format!("LET({bindings},{fold})")
        } else {
            fold
        };
        book.set_formula(0, a1(addr), &format!("IFERROR({expr},-1)"))?;
    }
    assert!(!book.recalculate()?.has_cycles());
    check(&book, "A1", Number(523776.0));
    check(&book, "A2", Error("#NUM!".into()));
    check(&book, "B1", Number(130816.0));
    check(&book, "B2", Error("#NUM!".into()));
    Ok(())
}
