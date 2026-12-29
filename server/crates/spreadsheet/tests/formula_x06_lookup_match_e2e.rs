//! X06 (#1164) lookup positions through recalculation, grid edits and XLSX.

mod support;

use setjoin_spreadsheet::{
    CellValue::{self, Boolean, Error, Number, Text},
    Result, Workbook,
};
use support::a1;

fn check(book: &Workbook, expected: &[(&str, CellValue)]) {
    for (addr, value) in expected {
        assert_eq!(book.effective_value(0, a1(addr)), Some(value), "{addr}");
    }
}

#[test]
fn two_axis_match_tracks_relative_positions_and_absolute_addresses() -> Result<()> {
    let mut book = Workbook::new();
    for (addr, value) in [
        ("C5", "North"),
        ("C6", "South"),
        ("C7", "West"),
        ("D4", "Jan"),
        ("E4", "Feb"),
        ("F4", "Mar"),
    ] {
        book.set_cell_value(0, a1(addr), Text(value.into()))?;
    }
    book.set_cell_value(0, a1("F6"), Number(73.0))?;
    for (addr, formula) in [
        ("A1", r#"MATCH("south",$C$5:$C$7,0)"#),
        ("A2", r#"XMATCH("MAR",$D$4:$F$4)"#),
        ("A3", "INDEX($D$5:$F$7,A1,A2)"),
        ("B1", "ROW(INDEX($D$5:$F$7,A1,A2))"),
        ("B2", "COLUMN(INDEX($D$5:$F$7,A1,A2))"),
        ("B3", "ADDRESS(B1,B2)"),
        ("A4", "ROWS(INDEX($D$5:$F$7,0,A2))"),
        ("B4", "COLUMNS(INDEX($D$5:$F$7,A1,0))"),
        ("J10", "ADDRESS(ROW(),COLUMN(),4)"),
    ] {
        book.set_formula(0, a1(addr), formula)?;
    }
    assert!(!book.recalculate()?.has_cycles());
    check(
        &book,
        &[
            ("A1", Number(2.0)),
            ("A2", Number(3.0)),
            ("A3", Number(73.0)),
            ("B3", Text("$F$6".into())),
            ("A4", Number(3.0)),
            ("B4", Number(3.0)),
            ("J10", Text("J10".into())),
        ],
    );

    // Insert inside both search ranges. The new gaps count toward each position.
    book.insert_rows(0, 6, 3)?;
    book.insert_columns(0, 5, 1)?;
    assert!(!book.recalculate_incremental()?.has_cycles());
    let moved = [
        ("A1", Number(5.0)),
        ("A2", Number(4.0)),
        ("A3", Number(73.0)),
        ("B3", Text("$G$9".into())),
        ("A4", Number(6.0)),
        ("B4", Number(4.0)),
        ("K13", Text("K13".into())),
    ];
    check(&book, &moved);
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert_eq!(
        reopened
            .cell(0, a1("A3"))
            .and_then(|c| c.formula.as_deref()),
        Some("INDEX($D$5:$G$10,A1,A2)")
    );
    check(&reopened, &moved);
    assert!(!reopened.recalculate()?.has_cycles());
    check(&reopened, &moved);
    Ok(())
}

fn check_formulas(cases: &[(&str, CellValue)]) -> Result<()> {
    let mut book = Workbook::new();
    for (formula, expected) in cases {
        book.set_formula(0, a1("A1"), formula)?;
        assert_eq!(&book.evaluate_cell(0, a1("A1"))?, expected, "{formula}");
    }
    Ok(())
}

#[test]
fn duplicate_keys_distinguish_exact_approximate_and_reverse_selection() -> Result<()> {
    check_formulas(&[
        ("MATCH(20,{10,20,20,40},0)", Number(2.0)),
        ("MATCH(25,{10,20,20,40})", Number(3.0)),
        ("MATCH(15,{40,20,20,10},-1)", Number(3.0)),
        (
            "VLOOKUP(20,{10,11;20,21;20,22;40,41},2,FALSE)",
            Number(21.0),
        ),
        ("HLOOKUP(20,{10,20,20,40;11,21,22,41},2,TRUE)", Number(22.0)),
        ("LOOKUP(25,{10;20;20;40},{11,21,22,41})", Number(22.0)),
        ("XMATCH(25,{10,20,20,40},-1)", Number(2.0)),
        ("XMATCH(25,{10,20,20,40},-1,-1)", Number(3.0)),
        (
            "XLOOKUP(15,{40,20,20,10},{41,21,22,11},,1,-1)",
            Number(22.0),
        ),
        ("XMATCH(5,{10,20,20,40},-1)", Error("#N/A".into())),
        ("XMATCH(45,{40,20,20,10},1)", Error("#N/A".into())),
    ])
}

#[test]
fn binary_search_skips_error_runs_and_only_a_miss_uses_the_fallback() -> Result<()> {
    check_formulas(&[
        ("XMATCH(25,{10,20,#N/A,#REF!,40},-1,2)", Number(2.0)),
        ("XMATCH(25,{40,30,#N/A,#REF!,10},1,-2)", Number(2.0)),
        (
            "XLOOKUP(40,{10,20,#N/A,#REF!,40},{1,2,3,4,5},1/0,0,2)",
            Number(5.0),
        ),
        (
            "XLOOKUP(25,{10,20,#N/A,#REF!,40},{1,2,3,4,5},99,0,2)",
            Number(99.0),
        ),
        ("XLOOKUP(#NUM!,{1,2},{10,20},99)", Error("#NUM!".into())),
        ("XLOOKUP(2,{1,2},{10,#N/A},99)", Error("#N/A".into())),
        ("XLOOKUP(3,{1,2},{10,20,30},99)", Error("#VALUE!".into())),
        ("XLOOKUP(3,{1,2},{10,20},99,2,2)", Error("#VALUE!".into())),
    ])
}

#[test]
fn sparse_search_counts_gaps_and_skips_typed_values_for_blank_keys() -> Result<()> {
    let mut book = Workbook::new();
    let data = book.add_sheet("Data")?;
    for (addr, value) in [
        ("D9", Number(0.0)),
        ("D10", Boolean(false)),
        ("D11", Text(String::new())),
        ("D12", Error("#N/A".into())),
        ("D308", Number(42.0)),
        ("D309", Number(42.0)),
        ("E308", Text("first".into())),
        ("E309", Text("last".into())),
    ] {
        book.set_cell_value(data, a1(addr), value)?;
    }
    for (addr, formula) in [
        ("A1", "XMATCH(,Data!D9:D309)"),
        ("A2", "XMATCH(,Data!D9:D309,0,-1)"),
        ("A3", "MATCH(42,Data!D9:D309,0)"),
        ("A4", "XMATCH(42,Data!D9:D309,0,-1)"),
        ("B3", "INDEX(Data!E9:E309,A3)"),
        ("B4", "XLOOKUP(42,Data!D9:D309,Data!E9:E309,,0,-1)"),
    ] {
        book.set_formula(0, a1(addr), formula)?;
    }
    assert!(!book.recalculate()?.has_cycles());
    check(
        &book,
        &[
            ("A1", Number(5.0)),
            ("A2", Number(299.0)),
            ("A3", Number(300.0)),
            ("A4", Number(301.0)),
            ("B3", Text("first".into())),
            ("B4", Text("last".into())),
        ],
    );

    book.set_cell_value(data, a1("D308"), CellValue::Empty)?;
    assert!(!book.recalculate_incremental()?.has_cycles());
    check(
        &book,
        &[
            ("A2", Number(300.0)),
            ("A3", Number(301.0)),
            ("B3", Text("last".into())),
        ],
    );
    Ok(())
}

#[test]
fn wildcard_lookup_retracts_its_spill_on_a_miss_and_restores_it_on_a_hit() -> Result<()> {
    let mut book = Workbook::new();
    for (addr, key) in [("A1", "part-1"), ("A2", "part-?"), ("A3", "PART-2")] {
        book.set_cell_value(0, a1(addr), Text(key.into()))?;
    }
    book.set_cell_value(0, a1("B2"), Number(22.0))?;
    book.set_cell_value(0, a1("C2"), Boolean(false))?;
    book.set_cell_value(0, a1("B3"), Number(33.0))?;
    book.set_cell_value(0, a1("C3"), Boolean(true))?;
    book.set_cell_value(0, a1("E1"), Text("part-?".into()))?;
    book.set_formula(0, a1("F1"), "XMATCH(E1,A1:A3,2,-1)")?;
    book.set_formula(0, a1("G1"), r#"XLOOKUP(E1,A1:A3,B1:C3,"absent",2,-1)"#)?;
    assert!(!book.recalculate()?.has_cycles());
    check(
        &book,
        &[
            ("F1", Number(3.0)),
            ("G1", Number(33.0)),
            ("H1", Boolean(true)),
        ],
    );
    assert_eq!(book.spill_anchor_of(0, a1("H1")), Some(a1("G1")));

    book.set_cell_value(0, a1("E1"), Text("other*".into()))?;
    assert!(!book.recalculate_incremental()?.has_cycles());
    check(
        &book,
        &[("F1", Error("#N/A".into())), ("G1", Text("absent".into()))],
    );
    assert!(book.spill_ranges(0).is_empty());
    assert_eq!(book.effective_value(0, a1("H1")), None);

    book.set_cell_value(0, a1("E1"), Text("PART-~?".into()))?;
    assert!(!book.recalculate_incremental()?.has_cycles());
    check(
        &book,
        &[
            ("F1", Number(2.0)),
            ("G1", Number(22.0)),
            ("H1", Boolean(false)),
        ],
    );
    assert_eq!(book.spill_anchor_of(0, a1("H1")), Some(a1("G1")));
    Ok(())
}

#[test]
fn reverse_wildcards_count_source_characters_and_preserve_selected_errors() -> Result<()> {
    let mut book = Workbook::new();
    for (addr, value) in [
        ("A1", Text("Ipek".into())),
        ("A2", Text("İpek".into())),
        ("B1", Number(7.0)),
        ("B2", Error("#N/A".into())),
        ("C1", Text("?PEK".into())),
        ("C2", Number(-1.0)),
    ] {
        book.set_cell_value(0, a1(addr), value)?;
    }
    book.set_formula(0, a1("D1"), "_xlfn.XMATCH(C1,A1:A2,2,C2)")?;
    book.set_formula(0, a1("E1"), "_xlfn.XLOOKUP(C1,A1:A2,B1:B2,99,2,C2)")?;
    assert!(!book.recalculate()?.has_cycles());
    let reverse = [("D1", Number(2.0)), ("E1", Error("#N/A".into()))];
    check(&book, &reverse);

    book.set_cell_value(0, a1("C2"), Number(1.0))?;
    book.recalculate_incremental()?;
    check(&book, &[("D1", Number(1.0)), ("E1", Number(7.0))]);

    book.set_cell_value(0, a1("C2"), Error("#NUM!".into()))?;
    book.recalculate_incremental()?;
    check(
        &book,
        &[("D1", Error("#NUM!".into())), ("E1", Error("#NUM!".into()))],
    );

    book.set_cell_value(0, a1("C2"), Number(-1.0))?;
    book.recalculate_incremental()?;
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    check(&reopened, &reverse);
    reopened.recalculate()?;
    check(&reopened, &reverse);

    // Neither a second '?' nor a literal I can split the expansion of İ.
    let missing = [("D1", Error("#N/A".into())), ("E1", Number(99.0))];
    for pattern in ["??PEK", "I?PEK"] {
        reopened.set_cell_value(0, a1("C1"), Text(pattern.into()))?;
        reopened.recalculate_incremental()?;
        check(&reopened, &missing);
    }

    // Appending a star that matches nothing must preserve final sigma and
    // the selected error, including after saving and recalculating.
    reopened.set_cell_value(0, a1("A1"), Text("ΝΙΚΟΣ".into()))?;
    reopened.set_cell_value(0, a1("A2"), Text("νικος".into()))?;
    for pattern in ["ΝΙΚΟΣ", "ΝΙΚΟΣ*"] {
        reopened.set_cell_value(0, a1("C1"), Text(pattern.into()))?;
        reopened.recalculate_incremental()?;
        check(&reopened, &reverse);
    }
    let mut saved = Workbook::from_bytes(&reopened.to_bytes()?)?;
    check(&saved, &reverse);
    saved.recalculate()?;
    check(&saved, &reverse);
    Ok(())
}
