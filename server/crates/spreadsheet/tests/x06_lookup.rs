//! Synthetic X06 comparisons. All values and positions here are exact.
mod support;
use setjoin_spreadsheet::{
    pivot::{PivotDefinition, PivotSource},
    CalcMode, CancelReason, CancelToken, CellAddr,
    CellValue::{self, *},
    LimitProfile, RecalcError, RecalcMode, Result,
    TotalsRowFunction::Sum,
    Workbook,
};
use support::{a1, replace_part_text};

fn err(s: &str) -> CellValue {
    Error(s.into())
}
fn text(s: &str) -> CellValue {
    Text(s.into())
}
fn num(n: i32) -> CellValue {
    Number(f64::from(n))
}

fn source() -> Result<Workbook> {
    let mut b = Workbook::with_sheet_name("Results")?;
    b.add_sheet("Data")?;
    b.add_sheet("O'Brien Data")?;
    for (i, (key, value, desc, label)) in [
        (1, 10, 9, "Alpha"),
        (3, 30, 7, "a*b"),
        (3, 31, 5, "A?b"),
        (7, 70, 3, "Too long"),
        (9, 90, 1, "Beta"),
    ]
    .into_iter()
    .enumerate()
    {
        let n = i as u32 + 1;
        for (j, v) in [num(key), num(value), num(desc), text(label)]
            .into_iter()
            .enumerate()
        {
            b.set_cell_value(1, CellAddr::new(n, j as u32 + 1)?, v)?;
        }
        b.set_cell_value(1, CellAddr::new(8, n)?, num(key))?;
        b.set_cell_value(1, CellAddr::new(9, n)?, num(value))?;
    }
    b.set_cell_value(1, a1("A7"), err("#DIV/0!"))?;
    b.set_cell_value(1, a1("B7"), Boolean(true))?;
    b.set_cell_value(2, a1("A1"), num(42))?;
    b.set_formula(1, a1("F1"), "B1+1")?;
    b.set_defined_name("Prices", "Data!$B$1:$B$5")?;
    Ok(b)
}

fn check(b: &Workbook, cases: &[(&str, CellValue)]) {
    for (i, (f, expected)) in cases.iter().enumerate() {
        let cell = b.cell(0, a1(&format!("A{}", i + 1))).expect("formula");
        assert_eq!(cell.formula.as_deref(), Some(*f));
        assert_eq!(cell.cached.as_ref(), Some(expected), "{f}");
    }
}

fn poison(bytes: &[u8], count: usize) -> Vec<u8> {
    replace_part_text(bytes, "xl/worksheets/sheet1.xml", |xml| {
        let mut out = String::new();
        let mut rest = xml;
        let mut n = 0;
        while let Some((before, after)) = rest.split_once("</f><v>") {
            let (_, tail) = after.split_once("</v>").expect("cache");
            let open = before
                .rsplit_once("<c ")
                .expect("cell")
                .1
                .split_once('>')
                .expect("tag")
                .0;
            out.push_str(before);
            out.push_str("</f><v>");
            out.push_str(if open.contains("t=\"e\"") {
                "#NULL!"
            } else if open.contains("t=\"b\"") {
                "0"
            } else {
                "98765"
            });
            out.push_str("</v>");
            rest = tail;
            n += 1;
        }
        assert_eq!(n, count);
        out.push_str(rest);
        out
    })
}

fn matrix(cases: &[(&str, CellValue)]) -> Result<()> {
    let mut b = source()?;
    for (i, (f, _)) in cases.iter().enumerate() {
        b.set_formula(0, CellAddr::new(i as u32 + 1, 1)?, f)?;
    }
    assert!(!b.recalculate()?.has_cycles());
    check(&b, cases);
    let bytes = poison(&b.to_bytes()?, cases.len());
    let mut reopened = Workbook::from_bytes(&bytes)?;
    for (i, (_, expected)) in cases.iter().enumerate() {
        assert_ne!(
            reopened
                .cell(0, CellAddr::new(i as u32 + 1, 1)?)
                .and_then(|c| c.cached.as_ref()),
            Some(expected)
        );
    }
    assert!(!reopened.recalculate_incremental()?.has_cycles());
    check(&reopened, cases);
    reopened.set_cell_value(1, a1("B1"), num(12))?;
    reopened.recalculate_incremental()?;
    let mut full = reopened.clone();
    full.recalculate()?;
    let mut clean = Workbook::from_bytes(&reopened.to_bytes()?)?;
    clean.recalculate()?;
    for (i, (f, _)) in cases.iter().enumerate() {
        let a = CellAddr::new(i as u32 + 1, 1)?;
        assert_eq!(reopened.cell(0, a), full.cell(0, a), "incremental {f}");
        assert_eq!(clean.cell(0, a), full.cell(0, a), "reopen {f}");
    }
    Ok(())
}

#[test]
fn lookup_modes_duplicates_blanks_and_errors() -> Result<()> {
    matrix(&[
        ("VLOOKUP(3,Data!A1:B5,2,FALSE)", num(30)),
        ("VLOOKUP(3,Data!A1:B5,2)", num(31)),
        ("VLOOKUP(5,Data!A1:B5,2,TRUE)", num(31)),
        ("VLOOKUP(1,Data!A:B,2,0)", num(10)),
        ("VLOOKUP(0,Data!A1:B5,2)", err("#N/A")),
        ("VLOOKUP(1,Data!A1:B5,0)", err("#VALUE!")),
        ("VLOOKUP(1,Data!A1:B5,3)", err("#REF!")),
        ("VLOOKUP(#NUM!,Data!A1:B5,1)", err("#NUM!")),
        ("HLOOKUP(3,Data!A8:E9,2,0)", num(30)),
        ("HLOOKUP(4,Data!A8:E9,2)", num(31)),
        ("HLOOKUP(9,Data!A8:E9,3)", err("#REF!")),
        ("HLOOKUP(8,Data!A8:E9,1,FALSE)", err("#N/A")),
        ("LOOKUP(8,Data!A1:A5,Prices)", num(70)),
        ("LOOKUP(1,Data!A1:B5)", num(10)),
        ("LOOKUP(3,Data!A8:E9)", num(31)),
        ("LOOKUP(3,Data!A1:A5,Data!A9:E9)", num(31)),
        ("LOOKUP(0,Data!A1:A5)", err("#N/A")),
        ("LOOKUP(3,Data!A1:A5,Data!B1:B3)", err("#N/A")),
        ("MATCH(3,Data!A1:A5,0)", num(2)),
        ("MATCH(4,Data!A1:A5)", num(3)),
        ("MATCH(6,Data!C1:C5,-1)", num(2)),
        ("MATCH(10,Data!C1:C5,-1)", err("#N/A")),
        ("MATCH(1,Data!A1:A5,3)", err("#N/A")),
        ("MATCH(\"a~*b\",Data!D1:D5,0)", num(2)),
        ("MATCH(\"A~?B\",Data!D1:D5,0)", num(3)),
        ("MATCH(5,Data!A1:B3,0)", err("#VALUE!")),
        ("MATCH(5,Data!A1:A7,0)", err("#N/A")),
        ("XLOOKUP(3,Data!A1:A5,Prices)", num(30)),
        ("_xlfn.XLOOKUP(3,Data!A1:A5,Prices,,0,-1)", num(31)),
        ("XLOOKUP(3,Data!A8:E8,Data!A9:E9,1/0)", num(30)),
        ("XLOOKUP(4,Data!A1:A5,Prices,,-1)", num(30)),
        ("XLOOKUP(4,Data!A1:A5,Prices,,1)", num(70)),
        ("XLOOKUP(4,Data!C1:C5,Prices,,-1,-2)", num(70)),
        ("XLOOKUP(4,Data!A1:A5,Prices,\"missing\")", text("missing")),
        ("XLOOKUP(4,Data!A1:A5,Prices)", err("#N/A")),
        ("XLOOKUP(4,Data!A1:A7,Data!B1:B7,42)", err("#DIV/0!")),
        ("XLOOKUP(TRUE,Data!B7,Data!A7,42)", err("#DIV/0!")),
        ("XLOOKUP(3,Data!A1:A5,Data!D1:D4)", err("#VALUE!")),
        ("XLOOKUP(,Data!A1:A6,Data!B1:B6)", num(0)),
        ("XLOOKUP(\"*?ON*\",Data!D1:D5,Prices,,2)", num(70)),
        ("XMATCH(3,Data!A1:A5,0,-1)", num(3)),
        ("XMATCH(3,Data!A1:A5,0,2)", num(3)),
        ("XMATCH(1,Data!C1:C5,0,-2)", num(5)),
        ("XMATCH(2,Data!C1:C5,1,-2)", num(4)),
        ("XMATCH(8,Data!A1:A5,-1,2)", num(4)),
        ("XMATCH(0,Data!A1:A5,-1,2)", err("#N/A")),
        ("XMATCH(3,Data!A1:A5,2,2)", err("#VALUE!")),
        ("XMATCH(3,Data!A1:A5,0,0)", err("#VALUE!")),
        ("XMATCH(3,Data!A1:A5,3)", err("#VALUE!")),
        ("XMATCH(3,{1,3,2},0,1)", num(2)),
        ("XMATCH(4,{8,5,7,1},1)", num(2)),
        ("XMATCH(\"A*\",Data!D1:D5,2,-1)", num(3)),
        ("_xlfn.XMATCH(\"alpha\",Data!D1:D5)", num(1)),
        ("XMATCH(\"*xyz\",Data!D1:D6,2)", err("#N/A")),
        ("XMATCH(,Data!A1:A6)", num(6)),
        ("XMATCH(7,Data!A1:A5)", num(4)),
    ])
}

#[test]
fn coordinates_and_reference_operators() -> Result<()> {
    matrix(&[
        ("COLUMN()", num(1)),
        ("ROW()", num(2)),
        ("COLUMN(Data!$XFD$3)", num(16384)),
        ("ROW(Data!A1048576)", num(1048576)),
        ("ROW(Data!C4:B2)", num(2)),
        ("COLUMN(Data!B:D)", num(2)),
        ("ROWS(Data!A:A)", num(1048576)),
        ("COLUMNS(Data!1:5)", num(16384)),
        ("COLUMNS(Data!A:C)", num(3)),
        ("ROWS(Data!2:4)", num(3)),
        ("ROWS(Prices)", num(5)),
        ("COLUMNS({1,2;3,4})", num(2)),
        ("COLUMN(3)", err("#VALUE!")),
        ("ROW(#REF!)", err("#REF!")),
        ("ROWS(1/0)", err("#DIV/0!")),
        ("COLUMNS(1)", err("#VALUE!")),
        ("AREAS(Data!A:A)", num(1)),
        ("AREAS((Data!A1,Data!B2:C3,Data!5:8))", num(3)),
        ("AREAS((Data!C1,#REF!))", err("#REF!")),
        ("AREAS({1,2})", err("#VALUE!")),
        ("ADDRESS(1,1)", text("$A$1")),
        ("ADDRESS(1048576,16384,2)", text("XFD$1048576")),
        ("ADDRESS(4,27,3,1,\"Data\")", text("Data!$AA4")),
        (
            "ADDRESS(3,2,4,TRUE,\"O'Brien Data\")",
            text("'O''Brien Data'!B3"),
        ),
        ("ADDRESS(2,3,1,FALSE)", text("R2C3")),
        ("ADDRESS(2,3,2,FALSE)", text("R2C[3]")),
        ("ADDRESS(2,3,3,FALSE)", text("R[2]C3")),
        ("ADDRESS(2,3,4,FALSE)", text("R[2]C[3]")),
        ("ADDRESS(0,3)", err("#VALUE!")),
        ("ADDRESS(1,16385)", err("#VALUE!")),
        ("ADDRESS(1,1,5)", err("#VALUE!")),
        ("ADDRESS(1,#N/A)", err("#N/A")),
        ("ADDRESS(1)", err("#VALUE!")),
        ("CHOOSE(2,1/0,Data!B1)", num(10)),
        ("CHOOSE(1.9,TRUE,42)", Boolean(true)),
        ("CHOOSE(0,1,2)", err("#VALUE!")),
        ("CHOOSE(3,1,2)", err("#VALUE!")),
        ("CHOOSE(2,0,#DIV/0!)", err("#DIV/0!")),
        ("FORMULATEXT(Data!F1:F3)", text("=B1+1")),
        ("_xlfn.FORMULATEXT(Data!A1)", err("#N/A")),
        ("FORMULATEXT(Data!XFD1048576)", err("#N/A")),
        ("FORMULATEXT(#REF!)", err("#REF!")),
        ("INDEX(Data!A1:B5,2,2)", num(30)),
        ("INDEX(Data!A9:E9,3)", num(31)),
        ("INDEX(Prices,1)", num(10)),
        ("INDEX((Data!A1:B2,Data!C2:D3),2,2,2)", text("A?b")),
        ("INDEX((Data!A1,Data!B2),1,1,3)", err("#REF!")),
        ("INDEX(Data!A1,1,1,0)", err("#VALUE!")),
        ("INDEX(Prices,-1)", err("#VALUE!")),
        ("INDEX(Prices,6)", err("#REF!")),
        ("INDEX(Data!A:A,1048576)", num(0)),
        ("INDEX({1,2;3,4},2,1)", num(3)),
        ("INDEX(Data!A7,1)", err("#DIV/0!")),
        ("SUM(INDEX(Data!A1:B5,0,2))", num(231)),
        ("COLUMN(INDEX(Data!A1:B5,1,2))", num(2)),
        ("SUM(OFFSET(Data!A1,0,1,2,1))", num(40)),
        ("OFFSET(Data!B2,-1,0)", num(10)),
        ("ROWS(OFFSET(Data!A:A,0,1))", num(1048576)),
        ("OFFSET(Data!A1,-1,0)", err("#REF!")),
        ("OFFSET(Data!A1,-2,0)", err("#REF!")),
        ("OFFSET(Data!XFD1,0,1)", err("#REF!")),
        ("OFFSET(Data!A1,0,0,-1,2)", err("#VALUE!")),
        ("OFFSET(Data!A1,0,0,2,0)", err("#VALUE!")),
        ("OFFSET(Data!A1,1E30,1E30,1E30)", err("#REF!")),
        ("OFFSET(Data!A1,#NUM!,0)", err("#NUM!")),
        ("INDIRECT(\"Data!$B$1\")", num(10)),
        ("INDIRECT(\"'O''Brien Data'!A1\")", num(42)),
        ("INDIRECT(ADDRESS(1,2,1,1,\"Data\"))", num(10)),
        ("SUM(INDIRECT(\"Prices\"))", num(231)),
        ("INDIRECT(\"Data!R1C2\",0)", num(10)),
        ("SUM(INDIRECT(\"Data!R1C1:R2C2\",FALSE))", num(44)),
        ("ROWS(INDIRECT(\"Data!B:B\"))", num(1048576)),
        ("INDIRECT(\"R[-999]C\",FALSE)", err("#REF!")),
        ("INDIRECT(\"A0\")", err("#REF!")),
        ("INDIRECT(\"Missing!A1\")", err("#REF!")),
        ("INDIRECT(\"[book.xlsx]Data!A1\")", err("#REF!")),
        ("INDIRECT(\"' [book.xlsx]Data'!A1\")", err("#REF!")),
        ("INDIRECT(\"https://example.invalid/A1\")", err("#REF!")),
        ("INDIRECT(\"SUM(A1)\")", err("#REF!")),
        ("INDIRECT(\"A1+1\")", err("#REF!")),
        ("INDIRECT(\"'Data!A1\")", err("#REF!")),
        ("INDIRECT(#N/A)", err("#N/A")),
        (
            "HYPERLINK(\"https://example.invalid\",\"view\")",
            text("view"),
        ),
        (
            "HYPERLINK(\"HTTP://example.invalid\")",
            text("HTTP://example.invalid"),
        ),
        ("HYPERLINK(\"#Data!A1\",Data!B1)", num(10)),
        (
            "HYPERLINK(\"mailto:a@example.invalid\",TRUE)",
            Boolean(true),
        ),
        ("HYPERLINK(\"javascript:alert(1)\",1)", err("#VALUE!")),
        ("HYPERLINK(\"dAtA:text/html,x\")", err("#VALUE!")),
        ("HYPERLINK(\"file:///tmp/f\")", err("#VALUE!")),
        ("HYPERLINK(\" https://example.invalid\")", err("#VALUE!")),
        ("HYPERLINK(\"https:///bad\")", err("#VALUE!")),
        ("HYPERLINK(\"//example.invalid\")", err("#VALUE!")),
        ("HYPERLINK(\"#Data!A1\",#DIV/0!)", err("#DIV/0!")),
    ])
}

#[test]
fn pivot_measures_visible_intersections_and_refresh() -> Result<()> {
    let mut b = Workbook::with_sheet_name("Results")?;
    b.add_sheet("Data")?;
    b.add_sheet("Report")?;
    for (i, row) in [
        [text("Dept"), text("Level"), text("Sales")],
        [text("West"), num(1), num(10)],
        [text("West"), num(2), num(20)],
        [text("East"), num(1), num(40)],
        [Empty, num(1), num(1)],
    ]
    .into_iter()
    .enumerate()
    {
        for (j, v) in row.into_iter().enumerate() {
            b.set_cell_value(1, CellAddr::new(i as u32 + 1, j as u32 + 1)?, v)?;
        }
    }
    let mut def = PivotDefinition::new(
        "Revenue",
        PivotSource::Range {
            sheet: "Data".into(),
            start: a1("A1"),
            end: a1("C5"),
        },
        "Report",
        a1("B2"),
    );
    def.rows.push("Dept".into());
    def.columns.push("Level".into());
    def.values.push(("Sales".into(), Sum));
    let cases = [
        ("GETPIVOTDATA(\"Sales\",Report!$B$2)", num(71)),
        (
            "GETPIVOTDATA(\"Sum of Sales\",Report!C3,\"dept\",\"WEST\")",
            num(30),
        ),
        (
            "GETPIVOTDATA(\"Sales\",Report!B2,\"Level\",2,\"Dept\",\"West\")",
            num(20),
        ),
        (
            "GETPIVOTDATA(\"Sales\",Report!B2,\"Dept\",\"(blank)\")",
            num(1),
        ),
        ("GETPIVOTDATA(\"Sales\",Report!A1)", err("#REF!")),
        ("GETPIVOTDATA(\"Missing\",Report!B2)", err("#REF!")),
        (
            "GETPIVOTDATA(\"Sales\",Report!B2,\"Dept\",\"Missing\")",
            err("#REF!"),
        ),
        (
            "GETPIVOTDATA(\"Sales\",Report!B2,\"Missing\",1)",
            err("#REF!"),
        ),
        (
            "GETPIVOTDATA(\"Sales\",Report!B2,\"Dept\",\"West\",\"Dept\",\"West\")",
            err("#REF!"),
        ),
        ("GETPIVOTDATA(\"Sales\",Report!B2,\"Dept\")", err("#VALUE!")),
        ("GETPIVOTDATA(#N/A,Report!B2)", err("#N/A")),
        (
            "GETPIVOTDATA(\"Sales\",Report!B2,\"Level\",2,\"Dept\",\"East\")",
            err("#REF!"),
        ),
    ];
    for (i, (f, _)) in cases.iter().enumerate() {
        b.set_formula(0, CellAddr::new(i as u32 + 1, 1)?, f)?;
    }
    let total = |b: &Workbook| b.effective_value(0, a1("A1")).cloned();
    b.recalculate()?;
    assert_eq!(total(&b), Some(err("#REF!")));
    b.add_pivot(def)?;
    b.refresh_pivot("Revenue")?;
    b.recalculate_incremental()?;
    check(&b, &cases);
    let bytes = poison(&b.to_bytes()?, cases.len());
    let mut loaded = Workbook::from_bytes(&bytes)?;
    assert_eq!(total(&loaded), Some(num(98765)));
    loaded.recalculate_incremental()?;
    assert_eq!(total(&loaded), Some(err("#REF!")));
    loaded.refresh_pivot("Revenue")?;
    loaded.recalculate()?;
    check(&loaded, &cases);
    loaded.set_cell_value(1, a1("C2"), num(11))?;
    loaded.recalculate_incremental()?;
    assert_eq!(total(&loaded), Some(err("#REF!")));
    loaded.refresh_pivot("Revenue")?;
    loaded.recalculate_incremental()?;
    assert_eq!(total(&loaded), Some(num(72)));
    let mut clean = Workbook::from_bytes(&loaded.to_bytes()?)?;
    clean.refresh_pivot("Revenue")?;
    clean.recalculate_incremental()?;
    assert_eq!(total(&clean), Some(num(72)));
    assert!(clean.remove_pivot("Revenue"));
    clean.recalculate_incremental()?;
    assert_eq!(total(&clean), Some(err("#REF!")));
    Ok(())
}

#[test]
fn selected_arrays_spill_and_recalculate() -> Result<()> {
    let mut b = source()?;
    for (addr, formula) in [
        ("A1", "XLOOKUP(3,Data!A1:A5,Data!B1:D5)"),
        ("A3", "XLOOKUP(3,Data!A8:E8,Data!A8:E9)"),
        ("A6", "INDEX({1,2;3,4},0,2)"),
        ("B6", "XLOOKUP(2,{1;2},{10,11;20,21})"),
        ("D1", "INDEX(A1#,1,2)"),
        ("E1", "CHOOSE(1,Data!B1:B2,1/0)"),
        ("G1", "OFFSET(Data!A1,0,1,2)"),
        ("H1", "INDIRECT(\"Data!B1:B2\")"),
        ("J1", "INDEX({4,5;6,7},2,0)"),
        ("K2", "INDIRECT(\"R[-1]C[-1]\",FALSE)"),
    ] {
        b.set_formula(0, a1(addr), formula)?;
    }
    b.recalculate()?;
    for (addr, value) in [
        ("B1", num(7)),
        ("C1", text("a*b")),
        ("A4", num(30)),
        ("A7", num(4)),
        ("C6", num(21)),
        ("D1", num(7)),
        ("E2", num(30)),
        ("G2", num(30)),
        ("H2", num(30)),
        ("K1", num(7)),
        ("K2", num(6)),
    ] {
        assert_eq!(b.effective_value(0, a1(addr)), Some(&value), "{addr}");
    }
    b.set_cell_value(1, a1("B2"), num(77))?;
    b.recalculate_incremental()?;
    for addr in ["A1", "E2", "G2", "H2"] {
        assert_eq!(b.effective_value(0, a1(addr)), Some(&num(77)), "{addr}");
    }
    Ok(())
}

#[test]
fn xlookup_broadcasts_fallbacks_at_missing_key_positions() -> Result<()> {
    let mut b = source()?;
    for (addr, formula) in [
        (
            "A1",
            "XLOOKUP({4,3;1,6},Data!A1:A5,Prices,{11,#REF!;13,14})",
        ),
        ("D1", "XLOOKUP({4,6;8,2},Data!A1:A5,Prices,{21,22})"),
        ("G1", "XLOOKUP({4,6;8,2},Data!A1:A5,Prices,Data!C1:C2)"),
        ("A4", "XLOOKUP({4,6,8;1,3,7},Data!A1:A5,Prices,{31,32})"),
    ] {
        b.set_formula(0, a1(addr), formula)?;
    }
    b.recalculate()?;
    for (addr, expected) in [
        ("A1", num(11)),
        ("B1", num(30)),
        ("A2", num(10)),
        ("B2", num(14)),
        ("D1", num(21)),
        ("E1", num(22)),
        ("D2", num(21)),
        ("E2", num(22)),
        ("G1", num(9)),
        ("H1", num(9)),
        ("G2", num(7)),
        ("H2", num(7)),
        ("A4", num(31)),
        ("B4", num(32)),
        ("C4", err("#N/A")),
        ("C5", num(70)),
    ] {
        assert_eq!(b.effective_value(0, a1(addr)), Some(&expected), "{addr}");
    }
    Ok(())
}

#[test]
fn binary_probes_distinguish_empty_cells_and_trailing_blanks() -> Result<()> {
    matrix(&[
        ("XMATCH(0,Data!A6,0,2)", err("#N/A")),
        ("XMATCH(FALSE,Data!A6,0,-2)", err("#N/A")),
        ("XMATCH(\"\",Data!A6,0,2)", err("#N/A")),
        ("XMATCH(,{0,FALSE,\"\"},0,2)", err("#N/A")),
        ("XMATCH(,Data!A1:A6,0,-2)", num(6)),
        ("XMATCH(9,Data!A1:A10,0,2)", num(5)),
        ("XLOOKUP(3,Data!A:A,Data!B:B,,0,2)", num(31)),
        ("XMATCH(4,Data!A1:A10,-1,2)", num(3)),
        ("XLOOKUP(0,Data!A:A,Data!B:B,,0,2)", err("#N/A")),
        ("XMATCH(1,Data!C1:C10,0,-2)", num(5)),
        ("XMATCH(6,Data!C1:C10,1,-2)", num(2)),
    ])
}

#[test]
fn lookup_error_propagation_depends_on_search_mode() -> Result<()> {
    matrix(&[
        ("VLOOKUP(3,Data!A1:B7,2,TRUE)", num(31)),
        ("XLOOKUP(3,Data!A1:A7,Data!B1:B7,,0,-1)", err("#DIV/0!")),
        ("LOOKUP(2,1/(Data!A1:A5=3),Data!B1:B5)", num(31)),
        ("HLOOKUP(3,{#N/A,3;1,7},2,FALSE)", num(7)),
        ("MATCH(3,{#REF!,3},0)", num(2)),
        ("XMATCH(3,{1,#N/A,3},0,2)", num(3)),
        ("XMATCH(3,{3,#DIV/0!,1},0,-2)", num(1)),
        ("XMATCH(4,{1,3,#N/A,#REF!,7},-1,2)", num(2)),
        ("XMATCH(4,{#N/A,#REF!},0,2)", err("#N/A")),
        ("XMATCH(#DIV/0!,Data!A1:A7)", err("#DIV/0!")),
        ("VLOOKUP(1,{1,#NUM!},2,0)", err("#NUM!")),
        ("XLOOKUP(1,{1,2},{#N/A,2},42)", err("#N/A")),
    ])
}

#[test]
fn sparse_search_includes_spills_and_preserves_gap_positions() -> Result<()> {
    let mut b = source()?;
    b.delete_rows(1, 6, 4)?;
    b.set_formula(1, a1("D20"), "{11,12;13,14}")?;
    b.set_cell_value(1, a1("H1048576"), num(101))?;
    let cases = [
        ("VLOOKUP(3,Data!A:B,2,TRUE)",num(31)),
        ("VLOOKUP(999,Data!A:B,2,FALSE)",err("#N/A")),
        ("XLOOKUP(999,Data!A:A,Data!B:B,\"miss\")",text("miss")),
        ("XMATCH(3,Data!A:A,0,-1)",num(3)),
        ("SUM(VLOOKUP(3,Data!A:B,2,TRUE),XMATCH(3,Data!A:A,0,-1),XLOOKUP(999,Data!A:A,Data!B:B,8),IFNA(VLOOKUP(999,Data!A:B,2,FALSE),10))",num(52)),
        ("XMATCH(,Data!A:A,0,-1)",num(1048576)),
        ("XMATCH(,Data!A:A,0,1)",num(6)),
        ("XMATCH(14,Data!E:E,0,-1)",num(21)),
        ("XMATCH(14,Data!21:21,0,1)",num(5)),
        ("XMATCH(101,Data!H:H)+XMATCH(101,Data!H:H)",num(2097152)),
        ("XMATCH(,Data!H:H,0,-1)",num(1048575)),
    ];
    for (i, (f, _)) in cases.iter().enumerate() {
        b.set_formula(0, CellAddr::new(i as u32 + 1, 1)?, f)?;
    }
    b.recalculate()?;
    check(&b, &cases);
    Ok(())
}

#[test]
fn depth_area_and_wildcard_work_limits() -> Result<()> {
    let mut b = source()?;
    let deep = format!("{}Data!B1{}", "OFFSET(".repeat(40), ",0,0)".repeat(40));
    let wide = format!("AREAS(({}Data!A1))", "Data!A1,".repeat(255));
    b.set_formula(0, a1("A1"), &deep)?;
    assert_eq!(b.evaluate_cell(0, a1("A1"))?, num(10));
    b.set_formula(0, a1("A2"), &wide)?;
    assert_eq!(b.evaluate_cell(0, a1("A2"))?, err("#VALUE!"));
    b.set_cell_value(1, a1("D1"), text(&"a".repeat(12000)))?;
    b.set_formula(
        0,
        a1("A3"),
        &format!("XMATCH(\"*{}b\",Data!D1,2)", "a".repeat(512)),
    )?;
    assert!(matches!(
        b.recalculate(),
        Err(setjoin_spreadsheet::Error::LimitExceeded(_))
    ));
    Ok(())
}

#[test]
fn metadata_and_dynamic_targets_do_not_depend_on_import_order() -> Result<()> {
    let mut b = source()?;
    let cases = [
        ("ROWS(A:A)", num(1048576)),
        ("COLUMNS(2:2)", num(16384)),
        ("ROW(A3)", num(3)),
        ("COLUMN(A4)", num(1)),
        ("AREAS((A1,A2:A5))", num(2)),
        ("INDIRECT(\"Data!F1\")", num(11)),
        ("OFFSET(Data!E1,0,1)", num(11)),
        ("INDIRECT(\"A\"&8)", err("#VALUE!")),
        ("INDIRECT(\"Data!R1C\",0)", num(1)),
        ("INDIRECT(\"Data!RC1\",0)", num(0)),
        ("INDIRECT(\"Data!F\"&1)+1", num(12)),
        ("ROWS(INDEX(Data!A1,1,2))", err("#REF!")),
        ("ROW(OFFSET(Data!A1))", err("#VALUE!")),
        ("XLOOKUP(1,Data!A1:A5,Data!B1:B5,1/0)", num(10)),
        ("XLOOKUP(1,{1,2},{\"x\",\"y\"})", text("x")),
        ("HYPERLINK(\"https:\")", err("#VALUE!")),
        ("HYPERLINK(\"#\")", err("#VALUE!")),
        ("HYPERLINK(\"#'[evil]Data'!A1\")", err("#VALUE!")),
        ("HYPERLINK(\"https://ex ample.invalid\")", err("#VALUE!")),
        ("XMATCH(3,{0,1,2,3},0,2)", num(4)),
        ("XMATCH(2,{1,1,3,3},1,-1)", num(4)),
        ("XMATCH(3,{\"3\",2,4},-1)", num(2)),
        ("XMATCH(\"a~~b\",{\"a~b\"},2)", num(1)),
        ("VLOOKUP(\"a*\",Data!D1:D5,1,0)", text("Alpha")),
        ("HLOOKUP(1,Data!A8:E9,#N/A,0)", err("#N/A")),
        ("LOOKUP(10,Data!C1:C5,#NUM!)", err("#NUM!")),
        ("XLOOKUP(1,{1,2},{1;2})", err("#VALUE!")),
        ("XMATCH(0,Data!A6)", err("#N/A")),
        ("MATCH(,Data!A6,0)", num(1)),
    ];
    for (i, (f, _)) in cases.iter().enumerate() {
        b.set_formula(0, CellAddr::new(i as u32 + 1, 1)?, f)?;
    }
    let cycles = b.recalculate()?.cycle_cells;
    assert_eq!(cycles.len(), 1);
    assert_eq!(cycles[0].address, a1("A8"));
    check(&b, &cases);
    let bad = replace_part_text(&b.to_bytes()?, "xl/worksheets/sheet2.xml", |xml| {
        assert!(xml.contains("</f><v>11</v>"));
        xml.replace("</f><v>11</v>", "</f><v>999</v>")
    });
    let mut loaded = Workbook::from_bytes(&bad)?;
    loaded.recalculate_incremental()?;
    check(&loaded, &cases);
    loaded.set_cell_value(1, a1("B1"), num(39))?;
    loaded.recalculate_incremental()?;
    for addr in ["A6", "A7"] {
        assert_eq!(loaded.effective_value(0, a1(addr)), Some(&num(40)));
    }
    Ok(())
}

#[test]
fn structured_references_names_and_failed_incremental_are_bounded() -> Result<()> {
    let mut b = source()?;
    b.set_cell_value(1, a1("G1"), text("ID"))?;
    b.set_cell_value(1, a1("H1"), text("Label"))?;
    b.set_cell_value(1, a1("G2"), num(1))?;
    b.set_cell_value(1, a1("H2"), text("Found"))?;
    b.add_table(1, "Catalog", a1("G1"), a1("H2"), 1, 0, true)?;
    b.set_formula(0, a1("A1"), "XLOOKUP(1,Catalog[ID],Catalog[Label])")?;
    b.set_formula(0, a1("A2"), "INDIRECT(\"Data!B1\")")?;
    b.set_formula(0, a1("A3"), "A2+10")?;
    b.set_formula(
        0,
        a1("A4"),
        &format!("XMATCH(\"*{}b\",Data!D1,2)", "a".repeat(512)),
    )?;
    b.recalculate()?;
    assert_eq!(b.effective_value(0, a1("A1")), Some(&text("Found")));
    b.set_cell_value(1, a1("B1"), num(22))?;
    b.set_cell_value(1, a1("D1"), text(&"a".repeat(12000)))?;
    assert!(matches!(
        b.recalculate_incremental(),
        Err(setjoin_spreadsheet::Error::LimitExceeded(_))
    ));
    assert_eq!(
        b.cell(0, a1("A3")).and_then(|c| c.cached.as_ref()),
        Some(&num(20))
    );
    b.set_cell_value(1, a1("D1"), text("ok"))?;
    b.recalculate_incremental()?;
    assert_eq!(b.effective_value(0, a1("A3")), Some(&num(32)));
    b.set_defined_name("CurrentPrice", "INDIRECT(\"Data!B1\")")?;
    b.set_formula(0, a1("A5"), "CurrentPrice")?;
    b.recalculate_incremental()?;
    b.set_cell_value(1, a1("B1"), num(7))?;
    b.recalculate_incremental()?;
    assert_eq!(b.effective_value(0, a1("A5")), Some(&num(7)));
    Ok(())
}

#[test]
fn literal_indirect_tracks_grid_changes_outside_the_edit_band() -> Result<()> {
    let mut book = Workbook::with_sheet_name("Report")?;
    book.add_sheet("Été d'Ouest!")?;
    for (address, value) in [("D3", 43), ("D4", 44), ("D5", 45), ("C4", 34), ("E4", 54)] {
        book.set_cell_value(1, a1(address), num(value))?;
    }
    let direct = r#"INDIRECT("'été d''ouest!'!$D$4")"#;
    let named = r#"iNdIrEcT("'Été d''Ouest!'!D4",TRUE)"#;
    book.set_defined_name("Résumé", named)?;
    book.set_scoped_defined_name("Amount", "RÉSUMÉ", Some(0))?;
    book.set_formula(0, a1("A1"), direct)?;
    book.set_formula(0, a1("A2"), "Amount")?;
    book.set_formula(0, a1("A3"), "A1+A2")?;
    book.set_formula(0, a1("A4"), "4+5")?;
    book.set_calc_mode(CalcMode::Manual)?;
    book.recalculate()?;
    assert_eq!(book.effective_value(0, a1("A3")), Some(&num(88)));

    // The quoted coordinate stays D4. Every insertion or deletion below
    // changes its contents without rewriting the formula or its name.
    for (index, expected) in [43, 44, 45, 44, 34, 44, 54, 44].into_iter().enumerate() {
        match index {
            0 | 3 => book.insert_rows(1, 2, 1)?,
            1 | 2 => book.delete_rows(1, 2, 1)?,
            4 | 7 => book.insert_columns(1, 2, 1)?,
            _ => book.delete_columns(1, 2, 1)?,
        }
        let dirty = book.dirty_cells()?;
        assert_eq!(dirty.len(), 3);
        assert!(book.is_stale(0, a1("A3")));
        assert!(!book.is_stale(0, a1("A4")));
        if index == 0 {
            let before = book.to_bytes()?;
            let token = CancelToken::new();
            let run = book.recalculate_with_progress(
                RecalcMode::Incremental,
                &LimitProfile::default(),
                &token,
                |progress| {
                    if progress.evaluations == 2 {
                        token.cancel();
                    }
                },
            );
            assert_eq!(
                run.result,
                Err(RecalcError::Cancelled(CancelReason::Requested))
            );
            assert_eq!(book.dirty_cells()?, dirty);
            assert_eq!(book.to_bytes()?, before);
            assert_eq!(book.effective_value(0, a1("A1")), Some(&num(44)));
        }
        let mut full = book.clone();
        full.recalculate()?;
        assert_eq!(book.recalculate_incremental()?.recalculated, 3);
        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        reopened.recalculate_incremental()?;
        for candidate in [&book, &full, &reopened] {
            assert_eq!(
                candidate
                    .cell(0, a1("A1"))
                    .and_then(|c| c.formula.as_deref()),
                Some(direct)
            );
            assert_eq!(candidate.defined_name("résumé")?.as_deref(), Some(named));
            for (address, value) in [
                ("A1", expected),
                ("A2", expected),
                ("A3", 2 * expected),
                ("A4", 9),
            ] {
                assert_eq!(
                    candidate.effective_value(0, a1(address)),
                    Some(&num(value)),
                    "edit {index}, {address}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn adding_a_missing_sheet_drops_stale_indirect_caches_on_batch_save() -> Result<()> {
    let mut book = Workbook::new();
    book.set_defined_name("Incoming", r#"iNdIrEcT("'New Data'!D2")"#)?;
    book.set_formula(0, a1("A1"), "IFERROR(Incoming,99)")?;
    book.set_formula(0, a1("A2"), "A1+1")?;
    book.recalculate()?;
    assert_eq!(book.effective_value(0, a1("A2")), Some(&num(100)));
    book.insert_sheet(0, "New Data")?;
    let mut pending = Workbook::from_bytes(&book.to_bytes()?)?;
    for address in ["A1", "A2"] {
        assert!(pending
            .cell(1, a1(address))
            .expect("formula")
            .cached
            .is_none());
    }
    pending.recalculate_incremental()?;
    assert_eq!(pending.effective_value(1, a1("A1")), Some(&num(0)));
    assert_eq!(pending.effective_value(1, a1("A2")), Some(&num(1)));
    Ok(())
}

#[test]
fn literal_indirect_preserves_ghost_edges_and_resolves_new_sheet_names() -> Result<()> {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), r#"INDIRECT("B4",)"#)?;
    book.set_formula(0, a1("A2"), r#"ROWS(INDIRECT("'Missing Data'!A1:A2"))"#)?;
    book.set_formula(0, a1("A3"), r#"INDIRECT("'Missing Data'!D2")"#)?;
    book.set_formula(0, a1("B3"), "{7;8}")?;
    book.recalculate()?;
    assert_eq!(book.effective_value(0, a1("A1")), Some(&num(8)));
    for address in ["A2", "A3"] {
        assert_eq!(book.effective_value(0, a1(address)), Some(&err("#REF!")));
    }
    book.insert_sheet(0, "Missing Data")?;
    book.recalculate_incremental()?;
    assert_eq!(book.effective_value(1, a1("A2")), Some(&num(2)));
    assert_eq!(book.effective_value(1, a1("A3")), Some(&num(0)));
    book.set_cell_value(0, a1("D2"), num(42))?;
    book.set_formula(1, a1("B3"), "{7;12}")?;
    book.move_sheet(0, 1)?;
    book.recalculate_incremental()?;
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    reopened.recalculate()?;
    for candidate in [&book, &reopened] {
        assert_eq!(candidate.effective_value(0, a1("A1")), Some(&num(12)));
        assert_eq!(candidate.effective_value(0, a1("A3")), Some(&num(42)));
        assert_eq!(candidate.spill_anchor_of(0, a1("B4")), Some(a1("B3")));
    }
    Ok(())
}

#[test]
fn computed_targets_follow_edits_and_bounded_chains() -> Result<()> {
    let mut b = source()?;
    b.set_cell_value(0, a1("Z1"), text("Data!F1"))?;
    b.set_formula(0, a1("A1"), "INDIRECT(Z1)")?;
    b.set_formula(0, a1("A2"), "A1+1")?;
    b.set_formula(0, a1("A3"), "INDIRECT(\"B4\")")?;
    b.set_formula(0, a1("B3"), "{8;9}")?;
    b.set_formula(0, a1("D1"), "INDIRECT(\"Data!F1:F\"&2)")?;
    b.set_formula(1, a1("F2"), "F1*2")?;
    b.set_formula(0, a1("E1"), "SUM(OFFSET(Data!E1,0,1,2,1))")?;
    b.set_formula(0, a1("E2"), "INDIRECT(\"E2\")")?;
    b.set_formula(0, a1("H1"), "{1,2}")?;
    b.set_cell_value(0, a1("I1"), num(7))?;
    b.set_formula(0, a1("H2"), "INDIRECT(\"H\"&1)")?;
    for n in 1..=10 {
        b.set_formula(
            0,
            CellAddr::new(n, 11)?,
            &format!("INDIRECT(\"K\"&{})", n + 1),
        )?;
    }
    b.set_cell_value(0, a1("K11"), num(31))?;
    assert!(b.recalculate()?.has_cycles());
    for (addr, expected) in [
        ("A1", num(11)),
        ("A2", num(12)),
        ("A3", num(9)),
        ("D1", num(11)),
        ("D2", num(22)),
        ("E1", num(33)),
        ("E2", err("#VALUE!")),
        ("K1", num(31)),
        ("K10", num(31)),
        ("H2", err("#SPILL!")),
    ] {
        assert_eq!(b.effective_value(0, a1(addr)), Some(&expected), "{addr}");
    }
    b.set_cell_value(0, a1("Z1"), text("Data!B2"))?;
    b.recalculate_incremental()?;
    assert_eq!(b.effective_value(0, a1("A2")), Some(&num(31)));
    b.set_cell_value(1, a1("B2"), num(44))?;
    b.recalculate_incremental()?;
    assert_eq!(b.effective_value(0, a1("A2")), Some(&num(45)));
    Ok(())
}

#[test]
fn dynamic_formula_names_share_the_depth_budget() -> Result<()> {
    let mut b = source()?;
    b.set_defined_name(
        "DeepTotal",
        &format!("{}1{}", "ABS(".repeat(40), ")".repeat(40)),
    )?;
    b.set_formula(1, a1("H1"), "DeepTotal")?;
    b.set_formula(0, a1("A1"), "IFERROR(OFFSET(Data!G1,0,1),99)")?;
    b.recalculate()?;
    assert_eq!(b.effective_value(0, a1("A1")), Some(&num(1)));
    for i in 1..=257 {
        b.set_formula(
            0,
            CellAddr::new(i, 2)?,
            &format!("IFERROR(INDIRECT(\"B\"&{}),99)", i + 1),
        )?;
    }
    b.set_cell_value(0, a1("B258"), num(1))?;
    assert!(matches!(
        b.recalculate(),
        Err(setjoin_spreadsheet::Error::LimitExceeded(_))
    ));
    assert_eq!(b.cell(0, a1("B1")).and_then(|c| c.cached.as_ref()), None);
    b.set_cell_value(0, a1("B257"), num(5))?;
    b.recalculate_incremental()?;
    assert_eq!(b.effective_value(0, a1("B1")), Some(&num(5)));
    b.set_formula(0, a1("B257"), "IFERROR(INDIRECT(\"B\"&258),99)")?;
    assert!(matches!(
        b.recalculate_incremental(),
        Err(setjoin_spreadsheet::Error::LimitExceeded(_))
    ));
    assert_eq!(
        b.cell(0, a1("B1")).and_then(|c| c.cached.as_ref()),
        Some(&num(5))
    );
    Ok(())
}

#[test]
fn qualified_geometry_has_no_value_dependencies() -> Result<()> {
    let mut b = Workbook::with_sheet_name("Sheet1")?;
    b.add_sheet("Data")?;
    for (formula, n) in [
        ("ROWS(Sheet1!A:A)", 1048576),
        ("ROW(Sheet1!A1)", 1),
        ("COLUMN(Sheet1!A1)", 1),
        ("COLUMNS(Sheet1!1:1)", 16384),
        ("AREAS(Sheet1!A:A)", 1),
        ("AREAS((Sheet1!A1,Sheet1!B:B))", 2),
    ] {
        b.set_formula(0, a1("A1"), formula)?;
        assert!(!b.recalculate_incremental()?.has_cycles(), "{formula}");
        assert_eq!(b.effective_value(0, a1("A1")), Some(&num(n)));
    }
    b.set_formula(0, a1("A1"), "ROWS(Data!A:A)")?;
    b.set_formula(0, a1("B1"), "AREAS((Data!A1,Data!B2))")?;
    b.set_formula(0, a1("C1"), "ROWS(INDIRECT(\"Missing!A:A\"))")?;
    b.set_formula(1, a1("A1"), "A1")?;
    assert_eq!(b.recalculate()?.cycle_cells.len(), 1);
    assert_eq!(b.effective_value(0, a1("A1")), Some(&num(1048576)));
    assert_eq!(b.effective_value(0, a1("B1")), Some(&num(2)));
    assert_eq!(b.effective_value(0, a1("C1")), Some(&err("#REF!")));
    b.set_cell_value(1, a1("A1"), num(1))?;
    assert_eq!(b.recalculate_incremental()?.recalculated, 0);
    Ok(())
}

#[test]
fn dynamic_targets_see_final_static_results_in_either_sheet_order() -> Result<()> {
    for first in ["Data", "Results"] {
        let mut b = Workbook::with_sheet_name(first)?;
        b.add_sheet(if first == "Data" { "Results" } else { "Data" })?;
        let data = b.sheet_index("Data").expect("data sheet");
        let output = 1 - data;
        b.set_formula(data, a1("G1"), "1")?;
        for i in 2..=9 {
            b.set_formula(data, CellAddr::new(i, 7)?, &format!("G{}+1", i - 1))?;
        }
        b.set_formula(data, a1("H1"), "{11,22}")?;
        b.set_cell_value(data, a1("I1"), num(7))?;
        b.set_formula(output, a1("A1"), "OFFSET(Data!F9,0,1)")?;
        b.set_formula(output, a1("A2"), "INDIRECT(\"Data!H\"&1)")?;
        b.set_formula(output, a1("A3"), "OFFSET(Data!F1,0,2)")?;
        b.set_formula(output, a1("A4"), "A1+1")?;
        b.recalculate()?;
        for _ in 0..2 {
            assert_eq!(b.effective_value(output, a1("A1")), Some(&num(9)));
            assert_eq!(b.effective_value(output, a1("A4")), Some(&num(10)));
            for addr in ["A2", "A3"] {
                assert_eq!(b.effective_value(output, a1(addr)), Some(&err("#SPILL!")));
            }
            assert_eq!(b.recalculate_incremental()?.recalculated, 4);
        }
        b.clear_cell(data, a1("I1"))?;
        b.set_formula(data, a1("G1"), "10")?;
        b.recalculate_incremental()?;
        assert_eq!(b.effective_value(output, a1("A1")), Some(&num(18)));
        assert_eq!(b.effective_value(output, a1("A2")), Some(&num(11)));
    }
    Ok(())
}

#[test]
fn dynamic_cycles_cannot_be_masked_by_fallbacks() -> Result<()> {
    let mut b = Workbook::new();
    for (cell, formula) in [
        ("A1", "IFERROR(OFFSET(C1,0,-1),999)"),
        ("B1", "B1"),
        ("D2", "IFERROR(INDIRECT(\"E\"&2),999)"),
        ("E2", "IFERROR(INDIRECT(\"D\"&2),999)"),
        ("F2", "IFERROR(D2,999)"),
        ("G1", "IFERROR(XMATCH(1,OFFSET(C1,0,-1)),999)"),
    ] {
        b.set_formula(0, a1(cell), formula)?;
    }
    for _ in 0..2 {
        assert!(b.recalculate_incremental()?.has_cycles());
        for addr in ["A1", "B1", "D2", "E2", "F2", "G1"] {
            assert_eq!(
                b.effective_value(0, a1(addr)),
                Some(&err("#VALUE!")),
                "{addr}"
            );
        }
    }
    b.set_cell_value(0, a1("B1"), num(1))?;
    b.set_cell_value(0, a1("E2"), num(1))?;
    assert!(!b.recalculate_incremental()?.has_cycles());
    for addr in ["A1", "D2", "F2", "G1"] {
        assert_eq!(b.effective_value(0, a1(addr)), Some(&num(1)));
    }
    Ok(())
}
