//! X10 (#1138) through the workbook, dependency graph and C04 spill engine.
mod support;

use setjoin_spreadsheet::{CellValue, Error, Workbook};
use support::{a1, replace_part_text, xlsx_entries, zip_bytes};

fn formula(book: &mut Workbook, address: &str, text: &str) {
    book.set_formula(0, a1(address), text).expect(text);
}

fn check(book: &Workbook, address: &str, expected: CellValue) {
    assert_eq!(
        book.effective_value(0, a1(address)),
        Some(&expected),
        "{address}"
    );
}

fn scalar(text: &str, expected: CellValue) {
    let mut book = Workbook::new();
    formula(&mut book, "D4", text);
    let report = book.recalculate().expect(text);
    assert!(!report.has_cycles(), "{text}");
    assert_eq!(book.effective_value(0, a1("D4")), Some(&expected), "{text}");
    assert!(book.spill_range(0, a1("D4")).is_none(), "{text}");
}

fn error(text: &str, literal: &str) {
    scalar(text, CellValue::Error(literal.into()));
}

#[test]
fn lexical_scope_returns_closures_and_passes_functions_as_values() {
    for (text, expected) in [
        ("LET(x,3,y,X+2,LET(x,7,x*y)+x)", 38.),
        ("LET(x,1,f,LAMBDA(y,x+y),x,10,f(2)+x)", 13.),
        ("LAMBDA(x,x+1)(5)", 6.),
        ("LAMBDA(7)()", 7.),
        ("LAMBDA(x,LAMBDA(y,x+y))(3)(4)", 7.),
        ("LET(add,LAMBDA(x,LAMBDA(y,x+y)),add(10)(4))", 14.),
        ("LAMBDA(f,x,f(f(x)))(LAMBDA(y,y*2),5)", 20.),
        ("LET(a,{2,3},SUM(MAP(a,LAMBDA(v,v+1))))", 7.),
        ("LAMBDA(x,y,IF(ISOMITTED(y),x*2,x+y))(5,)", 10.),
    ] {
        scalar(text, CellValue::Number(expected));
    }
    for (text, expected) in [
        ("LAMBDA(x,y,ISOMITTED(x))(,1)", true),
        ("LAMBDA(x,y,ISOMITTED(y))(1,)", true),
        ("LAMBDA(x,y,LAMBDA(ISOMITTED(y)))(1,)()", true),
        ("LAMBDA(x,y,ISOMITTED(y))(1,A1)", false),
        ("LAMBDA(x,y,ISOMITTED(y))(1,\"\")", false),
        ("LAMBDA(x,y,LET(y,1,ISOMITTED(y)))(1,)", false),
        ("ISOMITTED(x)", false),
    ] {
        scalar(text, CellValue::Boolean(expected));
    }
    for text in [
        "LET(x,1)",
        "LET(x,1,y,2)",
        "LET(A1,2,3)",
        "LAMBDA(A1,3)(1)",
        "LAMBDA(x,X,x)(1,2)",
        "LAMBDA(x,y,x+y)(1)",
        "LAMBDA(x,x)(1,2)",
        "ISOMITTED()",
        "LET(f,2,f(1))",
    ] {
        error(text, "#VALUE!");
    }
    error("LET(R1C1,2,3)", "#NAME?");
    error("LAMBDA(foo.bar,3)(1)", "#NAME?");
    error("LAMBDA(x,x+1)", "#CALC!");
}

#[test]
fn recursive_names_are_callable_and_ordinary_cycles_still_block() {
    let mut book = Workbook::new();
    book.set_defined_name("RecursiveFact", "LAMBDA(n,IF(n<=1,1,n*RecursiveFact(n-1)))")
        .unwrap();
    book.set_defined_name("Forever", "LAMBDA(n,Forever(n+1))")
        .unwrap();
    book.set_defined_name("x", "A1").unwrap();
    book.set_defined_name("plusX", "LAMBDA(y,x+y)").unwrap();
    book.set_cell_value(0, a1("A1"), CellValue::Number(7.))
        .unwrap();
    formula(&mut book, "B1", "RecursiveFact(6)");
    formula(&mut book, "B2", "IFERROR(Forever(0),42)");
    formula(&mut book, "B3", "RecursiveFact(100000)");
    formula(&mut book, "B4", "LET(x,5,plusX(x))");
    formula(&mut book, "B5", "LAMBDA(f,f(f))(LAMBDA(f,f(f)))");
    assert!(!book.recalculate().unwrap().has_cycles());
    check(&book, "B1", CellValue::Number(720.));
    for address in ["B2", "B3", "B5"] {
        check(&book, address, CellValue::Error("#NUM!".into()));
    }
    check(&book, "B4", CellValue::Number(12.));
    book.set_defined_name("x", "x+1").unwrap();
    formula(&mut book, "C1", "LET(x,4,x+1)");
    formula(&mut book, "C2", "LAMBDA(x,x*2)(5)");
    assert!(book.recalculate_incremental().unwrap().has_cycles());
    check(&book, "B4", CellValue::Error("#VALUE!".into()));
    check(&book, "C1", CellValue::Number(5.));
    check(&book, "C2", CellValue::Number(10.));
}

#[test]
fn x10_mixed_name_cycles_block_both_callers_in_either_order() {
    for definition in ["LAMBDA(x,Bad+x)", "LAMBDA(x,LET(y,Bad,42))"] {
        for [first, second] in [["Fn(2)", "Bad"], ["Bad", "Fn(2)"]] {
            let mut book = Workbook::new();
            book.set_defined_name("Fn", definition).unwrap();
            book.set_defined_name("Bad", "Fn(1)").unwrap();
            formula(&mut book, "B1", first);
            formula(&mut book, "B2", second);
            let report = book.recalculate().unwrap();
            assert!(report.has_cycles(), "{definition}, {first}");
            assert_eq!(report.cycle_cells.len(), 2);
            for (cell, address) in report.cycle_cells.iter().zip(["B1", "B2"]) {
                assert_eq!((cell.sheet_index, cell.address), (0, a1(address)));
                check(&book, address, CellValue::Error("#VALUE!".into()));
            }
        }
    }
}

#[test]
fn x10_recursive_cache_cannot_hide_an_ordinary_sibling_path() {
    let mut book = Workbook::new();
    // Back first closes an all-lambda loop, then closes one through Bad.
    book.set_defined_name("Fn", "LAMBDA(x,Back(x)+Bad)")
        .unwrap();
    book.set_defined_name("Back", "LAMBDA(x,Fn(x))").unwrap();
    book.set_defined_name("Bad", "Back(1)").unwrap();
    formula(&mut book, "B1", "Fn(2)");
    assert!(book.recalculate().unwrap().has_cycles());
    check(&book, "B1", CellValue::Error("#VALUE!".into()));
}

#[test]
fn callee_edits_and_mutual_recursion_track_transitive_dependencies() {
    let mut book = Workbook::new();
    book.set_defined_name("SUM", "SUM").unwrap();
    formula(&mut book, "B1", "FirstFn(2)");
    formula(&mut book, "B2", "SecondFn(1)");
    formula(&mut book, "B3", "SUM(1,2)");
    book.recalculate().unwrap();
    check(&book, "B1", CellValue::Error("#NAME?".into()));
    check(&book, "B3", CellValue::Number(3.));
    book.set_defined_name("FirstFn", "LAMBDA(n,IF(n=0,A1,SecondFn(n-1)))")
        .unwrap();
    book.set_defined_name("SecondFn", "LAMBDA(n,IF(n=0,42,FirstFn(n-1)))")
        .unwrap();
    for n in [4., 11.] {
        book.set_cell_value(0, a1("A1"), CellValue::Number(n))
            .unwrap();
        let report = book.recalculate_incremental().unwrap();
        assert!(!report.has_cycles());
        assert_eq!(report.recalculated, 2);
        check(&book, "B1", CellValue::Number(n));
        check(&book, "B2", CellValue::Number(n));
    }
}

#[test]
fn dense_range_mapping_includes_blanks_and_keeps_per_cell_errors() {
    let mut book = Workbook::new();
    formula(&mut book, "A1", "1+1");
    formula(&mut book, "A3", "1/0");
    formula(
        &mut book,
        "C1",
        "MAP(A1:A3,LAMBDA(x,IF(ISBLANK(x),-1,x*3)))",
    );
    formula(&mut book, "D1", "BYCOL(A1:A3,LAMBDA(col,SUM(col)))");
    formula(&mut book, "F1", "MAP(C1#,LAMBDA(x,IFERROR(x,100)))");
    book.recalculate().unwrap();
    check(&book, "C1", CellValue::Number(6.));
    check(&book, "C2", CellValue::Number(-1.));
    check(&book, "C3", CellValue::Error("#DIV/0!".into()));
    check(&book, "D1", CellValue::Error("#DIV/0!".into()));
    check(&book, "F3", CellValue::Number(100.));
}

#[test]
fn recursion_through_array_callbacks_and_deep_syntax_are_bounded() {
    let mut book = Workbook::new();
    book.set_defined_name("Reenter", "LAMBDA(n,MAP(n,LAMBDA(v,Reenter(v))))")
        .unwrap();
    formula(&mut book, "A1", "Reenter(1)");
    formula(
        &mut book,
        "B1",
        &format!("{}1{}", "LET(x,1,".repeat(110), ")".repeat(110)),
    );
    formula(
        &mut book,
        "C1",
        &format!("LAMBDA(x,x){}", "(1)".repeat(300)),
    );
    book.recalculate().unwrap();
    check(&book, "A1", CellValue::Error("#NUM!".into()));
    check(&book, "B1", CellValue::Error("#NUM!".into()));
    check(&book, "C1", CellValue::Error("#VALUE!".into()));
}

#[test]
fn construction_axes_broadcast_and_row_major_accumulators() {
    for (text, rows, cols, expected) in [
        (
            "MAKEARRAY(2,3,LAMBDA(r,c,r*10+c))",
            2,
            3,
            vec![11, 12, 13, 21, 22, 23],
        ),
        ("BYROW({1,2;3,4},LAMBDA(row,SUM(row)))", 2, 1, vec![3, 7]),
        ("BYCOL({1,2;3,4},LAMBDA(col,SUM(col)))", 1, 2, vec![4, 6]),
        ("BYROW({1;2},LAMBDA(row,row*2))", 2, 1, vec![2, 4]),
        (
            "MAP({1;2},{10,20},3,LAMBDA(x,y,z,x+y+z))",
            2,
            2,
            vec![14, 24, 15, 25],
        ),
        (
            "SCAN(5,{1,2;3,4},LAMBDA(acc,v,acc*10+v))",
            2,
            2,
            vec![51, 512, 5123, 51234],
        ),
        (
            "SCAN(,{2,3;4,5},LAMBDA(acc,v,acc*v))",
            2,
            2,
            vec![2, 6, 24, 120],
        ),
        (
            "SCAN({2,3;4,5},LAMBDA(acc,v,acc-v))",
            2,
            2,
            vec![2, -1, -5, -10],
        ),
        ("REDUCE({1,2},{3;4},LAMBDA(acc,v,acc+v))", 1, 2, vec![8, 9]),
    ] {
        let mut book = Workbook::new();
        formula(&mut book, "A1", text);
        book.recalculate().expect(text);
        let spill = book.spill_range(0, a1("A1")).expect(text);
        assert_eq!((spill.rows, spill.cols), (rows, cols), "{text}");
        for (i, n) in expected.into_iter().enumerate() {
            let address =
                setjoin_spreadsheet::CellAddr::new(i as u32 / cols + 1, i as u32 % cols + 1)
                    .unwrap();
            assert_eq!(
                book.effective_value(0, address),
                Some(&CellValue::Number(f64::from(n))),
                "{text} at {address:?}"
            );
        }
    }
    scalar(
        "REDUCE(,{1,2;3,4},LAMBDA(acc,v,acc*10+v))",
        CellValue::Number(1234.),
    );
    scalar("REDUCE({5,3,1},LAMBDA(acc,v,acc-v))", CellValue::Number(1.));
    scalar(
        "REDUCE(\"\",{\"a\",\"b\";\"c\",\"d\"},LAMBDA(acc,v,acc&v))",
        CellValue::Text("abcd".into()),
    );
}

#[test]
fn invalid_shapes_callbacks_and_budget_exhaustion_fail_closed() {
    for text in [
        "BYROW({1,2},LAMBDA(row,row))",
        "BYCOL({1;2},LAMBDA(col,col))",
        "BYROW({1,2},LAMBDA(row,{1,2}))",
        "BYROW({1,2},LAMBDA(row,IF(TRUE,row,0)))",
        "BYROW({1,2},LAMBDA(row,A:A))",
        "MAP({1,2},LAMBDA(v,{v,v}))",
        "SCAN(0,{1,2},LAMBDA(a,v,{1,2}))",
        "MAKEARRAY(1,1,LAMBDA(r,c,LAMBDA(x,x)))",
    ] {
        error(text, "#CALC!");
    }
    for text in [
        "BYROW({1,2},LAMBDA(a,b,a+b))",
        "BYCOL({1,2},1)",
        "MAKEARRAY(0,1,LAMBDA(r,c,1))",
        "MAKEARRAY(1,-2,LAMBDA(r,c,1))",
        "MAKEARRAY(1.5,2,LAMBDA(r,c,1))",
        "MAKEARRAY(256,257,LAMBDA(r,c,1))",
        "MAKEARRAY(1E100,1E100,LAMBDA(r,c,1))",
        "MAKEARRAY(2,2,LAMBDA(x,x))",
        "MAP({1,2},{1,2,3},LAMBDA(a,b,a+b))",
        "MAP({1;2},{1;2;3},LAMBDA(a,b,a+b))",
        "MAP({1,2},{3,4},LAMBDA(a,a))",
        "REDUCE(1,{1,2},LAMBDA(x,x))",
        "SCAN(1,{1,2},LAMBDA(x,x))",
    ] {
        error(text, "#VALUE!");
    }
    error(
        "MAKEARRAY(33,33,LAMBDA(r,c,LET(f,LAMBDA(x,x),f(r))))",
        "#NUM!",
    );
    let mut book = Workbook::new();
    // Reuse a single inner callback to isolate the cumulative work/element limits.
    formula(
        &mut book,
        "A1",
        "LET(f,LAMBDA(x,y,x*y),IFERROR(MAKEARRAY(64,64,LAMBDA(r,c,SUM(MAKEARRAY(20,20,f)))),42))",
    );
    assert!(matches!(book.recalculate(), Err(Error::LimitExceeded(_))));
    assert!(book.effective_value(0, a1("A1")).is_none());
}

#[test]
fn blocked_spill_clears_ghosts_and_recovers_consumers() {
    let mut book = Workbook::new();
    formula(&mut book, "B1", "MAKEARRAY(2,2,LAMBDA(r,c,r*10+c))");
    formula(&mut book, "F1", "SUM(B1#)");
    formula(&mut book, "G1", "C2+1");
    book.recalculate().unwrap();
    check(&book, "C2", CellValue::Number(22.));
    book.set_cell_value(0, a1("B2"), CellValue::Number(99.))
        .unwrap();
    book.recalculate_incremental().unwrap();
    for address in ["B1", "F1"] {
        check(&book, address, CellValue::Error("#SPILL!".into()));
    }
    check(&book, "B2", CellValue::Number(99.));
    check(&book, "G1", CellValue::Number(1.));
    assert!(book.spill_diagnostic(0, a1("B1")).is_some());
    assert!(book.spilled_value(0, a1("C2")).is_none());
    let mut book = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
    book.recalculate().unwrap();
    check(&book, "B1", CellValue::Error("#SPILL!".into()));
    book.clear_cell(0, a1("B2")).unwrap();
    book.recalculate_incremental().unwrap();
    assert!(book.spill_diagnostic(0, a1("B1")).is_none());
    check(&book, "C2", CellValue::Number(22.));
    check(&book, "F1", CellValue::Number(66.));
    check(&book, "G1", CellValue::Number(23.));
}

fn verify_pipeline(book: &Workbook, delta: f64) {
    for (address, expected) in [
        ("B1", delta),
        ("C2", 4. + delta),
        ("D3", 8. + delta),
        ("F2", 12. + 3. * delta),
        ("I1", 12. + 3. * delta),
        ("L3", 36. + 9. * delta),
        ("N1", 36. + 9. * delta),
    ] {
        check(book, address, CellValue::Number(expected));
    }
}

fn poison(bytes: &[u8]) -> Vec<u8> {
    let mut entries = xlsx_entries(bytes);
    let sheet = entries.get_mut("xl/worksheets/sheet1.xml").unwrap();
    let xml = String::from_utf8(sheet.clone()).unwrap();
    let mut out = String::new();
    let mut parts = xml.split("</f><v>");
    out.push_str(parts.next().unwrap());
    let mut count = 0;
    for part in parts {
        out.push_str("</f><v>-99999</v>");
        out.push_str(part.split_once("</v>").unwrap().1);
        count += 1;
    }
    assert_eq!(count, 6);
    // Also poison a follower inside the anchor's imported array rectangle.
    *sheet = out
        .replacen("</row>", "<c r=\"C1\"><v>-88888</v></c></row>", 1)
        .into_bytes();
    zip_bytes(&entries, false)
}

#[test]
fn clean_and_poisoned_xlsx_recalculate_from_source_and_round_trip_prefixes() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), CellValue::Number(2.))
        .unwrap();
    let definition =
        "_xlfn.LAMBDA(_xlpm.x,_xlpm.extra,_xlpm.x+IF(_xlfn.ISOMITTED(_xlpm.extra),A1,_xlpm.extra))";
    book.set_defined_name("OffsetBy", definition).unwrap();
    formula(&mut book,"B1","_xlfn.LET(_xlpm.grid,_xlfn.MAKEARRAY(3,3,_xlfn.LAMBDA(_xlpm.r,_xlpm.c,(_xlpm.r-1)*3+_xlpm.c-1)),_xlfn.MAP(_xlpm.grid,_xlfn.LAMBDA(_xlpm.v,OffsetBy(_xlpm.v,))))");
    formula(&mut book, "F1", "BYROW(B1#,LAMBDA(row,SUM(row)))");
    formula(&mut book, "H1", "BYCOL(B1#,LAMBDA(col,SUM(col)))");
    formula(&mut book, "L1", "SCAN(0,F1#,LAMBDA(acc,v,acc+v))");
    formula(&mut book, "N1", "REDUCE(0,H1#,LAMBDA(acc,v,acc+v))");
    formula(&mut book, "O1", "2*3");
    book.recalculate().unwrap();
    verify_pipeline(&book, 2.);
    let clean = book.to_bytes().unwrap();
    let poisoned = poison(&clean);
    for bytes in [clean, poisoned] {
        let mut book = Workbook::from_bytes(&bytes).unwrap();
        assert_eq!(
            book.evaluate_cell(0, a1("N1")).unwrap(),
            CellValue::Number(54.)
        );
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 6);
        verify_pipeline(&book, 2.);
        book.set_cell_value(0, a1("A1"), CellValue::Number(7.))
            .unwrap();
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 5);
        verify_pipeline(&book, 7.);
        book.recalculate().unwrap();
        verify_pipeline(&book, 7.);
        let saved = book.to_bytes().unwrap();
        let xml = xlsx_entries(&saved);
        assert!(std::str::from_utf8(&xml["xl/worksheets/sheet1.xml"])
            .unwrap()
            .contains("_xlfn.LET(_xlpm.grid"));
        let mut reopened = Workbook::from_bytes(&saved).unwrap();
        assert_eq!(
            reopened.defined_name("OffsetBy").unwrap().as_deref(),
            Some(definition)
        );
        reopened.recalculate().unwrap();
        verify_pipeline(&reopened, 7.);
        reopened
            .set_defined_name("OffsetBy", "LAMBDA(x,y,x+1)")
            .unwrap();
        reopened.recalculate_incremental().unwrap();
        verify_pipeline(&reopened, 1.);
    }
}

#[test]
fn worksheet_calls_ignore_cyclic_names_across_function_families() -> setjoin_spreadsheet::Result<()>
{
    use setjoin_spreadsheet::{CellLocation, ExcelDate, VolatileContext};
    use CellValue::{Error, Number, Text};
    let mut book = Workbook::new();
    for (addr, value) in [
        ("A1", Number(1.)),
        ("A2", Number(2.)),
        ("B1", Text("Score".into())),
        ("B2", Number(1.)),
        ("B3", Number(2.)),
        ("C1", Text("Score".into())),
        ("C2", Text(">1".into())),
    ] {
        book.set_cell_value(0, a1(addr), value)?;
    }
    // Each expression must resolve to its worksheet function. Looking up its
    // callee as a defined name would make the graph report a self-cycle.
    let cases = [
        ("TODAY()", Number(45458.)),
        ("SUMSQ(2,3)", Number(13.)),
        ("_xlfn.QUOTIENT(7,2)", Number(3.)),
        ("SIN(0)", Number(0.)),
        ("FACT(4)", Number(24.)),
        ("RANDBETWEEN(2,2)", Number(2.)),
        ("Index(A1:A5,2)", Number(2.)),
        ("_xlfn._xlws.FILTER(A1:A2,A1:A2=2)", Number(2.)),
        ("TAKE(A1:A2,1)", Number(1.)),
        ("_xlfn.IFNA(#N/A,3)", Number(3.)),
        ("LET(x,3,x+1)", Number(4.)),
        ("EXACT(1,1)", CellValue::Boolean(true)),
        (r#"TEXT(3,"0.00")"#, Text("3.00".into())),
        ("YEAR(1)", Number(1900.)),
        ("MEDIAN(1,3)", Number(2.)),
        ("LARGE(A1:A2,1)", Number(2.)),
        ("SLOPE(A1:A2,A1:A2)", Number(1.)),
        ("NORM.S.DIST(0,TRUE)", Number(0.5)),
        ("T.DIST(0,2,TRUE)", Number(0.5)),
        ("BINOM.DIST(2,2,0.5,FALSE)", Number(0.25)),
        ("Rate(1,-110,100)", Number(0.1)),
        ("TBILLPRICE(45000,45090,0.1)", Number(97.5)),
        ("SLN(20,5,3)", Number(5.)),
        ("DELTA(2,2)", Number(1.)),
        (r#"IMREAL("3+4i")"#, Number(3.)),
        ("ERROR.TYPE(#N/A)", Number(7.)),
        ("DSUM(B1:B3,1,C1:C2)", Number(2.)),
        ("MODE(2,2,3)", Number(2.)),
        (r#"ENCODEURL("a b")"#, Text("a%20b".into())),
        (r#"CUBEVALUE("c","m")"#, Error("#N/A".into())),
    ];
    let mut stored_names = String::new();
    let mut competitors = Vec::new();
    for (i, (call, _)) in cases.iter().enumerate() {
        let (name, _) = call.split_once('(').expect("function");
        if let Some(unprefixed) = name.strip_prefix("_xlfn.") {
            // The C05 editor reserves storage prefixes. An imported workbook
            // can still contain the exact spelling as well as the bare name.
            assert!(matches!(
                book.set_defined_name(name, name),
                Err(setjoin_spreadsheet::Error::Invalid(_))
            ));
            let bare = unprefixed.strip_prefix("_xlws.").unwrap_or(unprefixed);
            book.set_defined_name(bare, bare)?;
            competitors.push(bare);
            stored_names.push_str(&format!(
                r#"<definedName name="{name}">{name}</definedName>"#
            ));
        } else {
            book.set_defined_name(name, name)?;
        }
        competitors.push(name);
        formula(&mut book, &format!("D{}", i + 1), call);
    }
    let bytes = replace_part_text(&book.to_bytes()?, "xl/workbook.xml", |xml| {
        xml.replace("</definedNames>", &format!("{stored_names}</definedNames>"))
    });
    let mut book = Workbook::from_bytes(&bytes)?;
    book.set_volatile_context(VolatileContext::fixed(ExcelDate::from_ymd(2024, 6, 15)?, 7))?;
    assert_eq!(book.all_defined_names()?.len(), competitors.len());
    let report = book.recalculate()?;
    assert!(!report.has_cycles(), "{report:?}");
    for (i, (call, expected)) in cases.iter().enumerate() {
        let actual = book.effective_value(0, a1(&format!("D{}", i + 1)));
        match (actual, expected) {
            (Some(Number(n)), Number(want)) => {
                assert!((n - want).abs() < 1e-10, "{call}: {actual:?}")
            }
            _ => assert_eq!(actual, Some(expected), "{call}"),
        }
    }
    // Prove every competing definition really is a cycle in value position.
    // X10 gives the built-ins precedence only when they are called.
    let mut expected_cycles = Vec::new();
    for (i, name) in competitors.into_iter().enumerate() {
        assert_eq!(book.defined_name(name)?.as_deref(), Some(name));
        let address = a1(&format!("E{}", i + 1));
        book.set_formula(0, address, name)?;
        expected_cycles.push(CellLocation {
            sheet_index: 0,
            address,
        });
    }
    assert_eq!(book.recalculate_incremental()?.cycle_cells, expected_cycles);
    assert_eq!(book.recalculate()?.cycle_cells, expected_cycles);
    for cell in expected_cycles {
        assert_eq!(
            book.effective_value(0, cell.address),
            Some(&Error("#VALUE!".into()))
        );
    }
    Ok(())
}

#[test]
fn local_bindings_only_intercept_user_calls() {
    use CellValue::{Number, Text};
    scalar("LET(filter,2,FILTER({1;2},{FALSE;TRUE}))", Number(2.));
    scalar(r#"LET(text,42,TEXT(text,"0.00"))"#, Text("42.00".into()));
    scalar("LET(ifna,42,_xlfn.IFNA(#N/A,7))", Number(7.));
    scalar(
        "LET(rate,LAMBDA(x,9),ROUND(RATE(1,-110,100),2))",
        Number(0.1),
    );
    scalar("LET(cubeCustom,LAMBDA(x,x+1),cubeCustom(2))", Number(3.));
}

#[test]
fn error_handlers_preserve_array_shape_inside_callbacks() {
    for handler in ["IFERROR", "IFNA"] {
        scalar(
            &format!("BYROW({{1,2}},LAMBDA(row,SUM({handler}(row,0))))"),
            CellValue::Number(3.),
        );
        error(
            &format!("BYROW({{1,2}},LAMBDA(row,{handler}(row,0)))"),
            "#CALC!",
        );
    }
}
