//! X26 database functions, including XLSX cache handling.
mod support;

use setjoin_spreadsheet::{CellValue, Error as WorkbookError, Workbook};
use support::{a1, replace_part_text};
use CellValue::{Boolean, Error, Number, Text};

const FUNCTIONS: [&str; 12] = [
    "DCOUNT", "DCOUNTA", "DGET", "DAVERAGE", "DMAX", "DMIN", "DSUM", "DPRODUCT", "DSTDEV",
    "DSTDEVP", "DVAR", "DVARP",
];

fn put(book: &mut Workbook, address: &str, value: CellValue) {
    book.set_cell_value(0, a1(address), value).unwrap();
}

fn label(book: &mut Workbook, address: &str, text: &str) {
    put(book, address, Text(text.into()));
}

fn database() -> Workbook {
    let mut book = Workbook::with_sheet_name("Data").unwrap();
    for (cell, text) in [
        ("A1", "Name"),
        ("B1", "Score"),
        ("C1", "SCORE"),
        ("D1", "nAmE"),
        ("A2", "Apple"),
        ("A3", "Apples"),
        ("A4", "Pear"),
        ("A5", "A*"),
    ] {
        label(&mut book, cell, text);
    }
    for (cell, n) in [("B2", 2.), ("B3", 4.), ("B4", 6.), ("C2", 80.)] {
        put(&mut book, cell, Number(n));
    }
    book
}

fn check(book: &mut Workbook, formula: &str, expected: CellValue) {
    book.set_formula(0, a1("H1"), formula).unwrap();
    assert_eq!(
        book.evaluate_cell(0, a1("H1")).unwrap(),
        expected,
        "{formula}"
    );
}

#[test]
fn headers_fields_and_malformed_ranges() {
    let mut book = database();
    label(&mut book, "D2", "=apple");
    for (field, value) in [("\"sCORE\"", 2.), ("C1", 2.), ("2", 2.), ("3", 80.)] {
        check(
            &mut book,
            &format!("dget(A1:C5,{field},D1:D2)"),
            Number(value),
        );
    }
    for args in [
        "",
        "A1:C5,2",
        "A1:C5,2,D1:D2,1",
        ",2,D1:D2",
        "A1:C5,,D1:D2",
        "A1:C5,2,",
        "A1:C5,0,D1:D2",
        "A1:C5,4,D1:D2",
        "A1:C5,1.5,D1:D2",
        "A1:C5,-1,D1:D2",
        "A1:C5,\"missing\",D1:D2",
        "A1:C5,TRUE,D1:D2",
        "A1:C5,B1:C1,D1:D2",
        "A1:C1,2,D1:D2",
        "A1:C5,2,D1:E1",
        "A1:C5,2,D1",
        "A1:C5,2,5",
        "5,2,D1:D2",
        "A1:C5,2,D:D",
        "A1:C5,2,{1;2}",
    ] {
        check(&mut book, &format!("DSUM({args})"), Error("#VALUE!".into()));
    }
    label(&mut book, "D1", "Unknown");
    check(&mut book, "DSUM(A1:C5,2,D1:D2)", Error("#VALUE!".into()));
    book.clear_cell(0, a1("D1")).unwrap();
    book.set_formula(0, a1("D2"), "B2>1").unwrap();
    check(&mut book, "DSUM(A1:C5,2,D1:D2)", Error("#VALUE!".into()));
    book.clear_cell(0, a1("D2")).unwrap();
    check(&mut book, "DSUM(A1:C5,2,D1:D2)", Number(12.));
}

#[test]
fn repeated_columns_intersect_rows_union_without_double_counting() {
    let mut book = database();
    for (cell, text) in [
        ("D2", "aP"),
        ("E1", "score"),
        ("F1", "Score"),
        ("E2", ">2"),
        ("F2", "<=4"),
        ("E3", ">=4"),
    ] {
        label(&mut book, cell, text);
    }
    check(&mut book, "DSUM(A1:C5,2,D1:F2)", Number(4.));
    check(&mut book, "DSUM(A1:C5,2,D1:F3)", Number(10.));
    check(&mut book, "DSUM(A1:C5,2,D1:F4)", Number(12.));
    check(&mut book, "DGET(A1:C5,2,D1:F3)", Error("#NUM!".into()));
}

#[test]
fn whole_column_database_stays_sparse_with_multiple_criteria_rows_and_columns() {
    let mut book = database();
    for (cell, text) in [
        ("D2", "=Apple"),
        ("D3", "=Pear"),
        ("D4", "missing"),
        ("D5", "other"),
        ("E1", "Name"),
        ("E2", "<>excluded"),
        ("F1", "Score"),
        ("F2", "<>0"),
        ("G1", "Name"),
        ("G2", "<>unused"),
        ("J1", "Name"),
        ("J2", "<>"),
    ] {
        label(&mut book, cell, text);
    }
    for (cell, formula) in [
        ("H1", "DSUM(A:C,2,D1:D5)"),
        ("H2", "DSUM(A:C,2,E1:G2)"),
        ("H3", "DGET(A:C,2,D1:D2)"),
        ("H4", "DGET(A:C,2,E1:G2)"),
        ("H5", "DCOUNTA(A:C,1,J1:J2)"),
    ] {
        book.set_formula(0, a1(cell), formula).unwrap();
    }
    book.recalculate().unwrap();
    assert_eq!(cached(&book, "H1"), Number(8.));
    assert_eq!(cached(&book, "H2"), Number(12.));
    assert_eq!(cached(&book, "H3"), Number(2.));
    assert_eq!(cached(&book, "H4"), Error("#NUM!".into()));
    assert_eq!(cached(&book, "H5"), Number(4.));

    label(&mut book, "A1048576", "Apple");
    put(&mut book, "B1048576", Number(7.));
    book.recalculate_incremental().unwrap();
    assert_eq!(cached(&book, "H1"), Number(15.));
    assert_eq!(cached(&book, "H2"), Number(19.));
    assert_eq!(cached(&book, "H3"), Error("#NUM!".into()));
}

#[test]
fn dget_counts_absent_records_and_deduplicates_spill_rows() {
    let mut book = Workbook::with_sheet_name("Data").unwrap();
    for (cell, text) in [
        ("A1", "Key"),
        ("B1", "Score"),
        ("C1", "Value"),
        ("D1", "Key"),
        ("D2", "="),
        ("E1", "Key"),
        ("E2", "<>2"),
        ("F3", "outside"),
        ("F7", "after the spills"),
    ] {
        label(&mut book, cell, text);
    }
    // Two spill ranges share rows 2..4. Rows 2 and 3 also have authored cells.
    book.set_formula(0, a1("A2"), "{1,10;2,20;3,30}").unwrap();
    book.set_formula(0, a1("C2"), "{4;5;6}").unwrap();
    for (cell, formula) in [
        ("H1", "DSUM(A:C,2,E1:E2)"),
        ("I1", "DGET(A1:C5,2,D1:D2)"),
        ("J1", "DGET(A1:C6,2,D1:D2)"),
        ("K1", "DGET(A:C,2,D1:D2)"),
        ("L1", "DGET(A1:C4,2,D1:D2)"),
    ] {
        book.set_formula(0, a1(cell), formula).unwrap();
    }
    book.recalculate().unwrap();
    assert_eq!(cached(&book, "H1"), Number(40.));
    assert_eq!(cached(&book, "I1"), Number(0.));
    assert_eq!(cached(&book, "J1"), Error("#NUM!".into()));
    assert_eq!(cached(&book, "K1"), Error("#NUM!".into()));
    assert_eq!(cached(&book, "L1"), Error("#VALUE!".into()));

    // The two alternatives match key 3 and the absent row 5.
    label(&mut book, "D2", "=3");
    label(&mut book, "D3", "=");
    book.set_formula(0, a1("I1"), "DGET(A1:C5,2,D1:D3)")
        .unwrap();
    book.recalculate_incremental().unwrap();
    assert_eq!(cached(&book, "I1"), Error("#NUM!".into()));
    assert_eq!(cached(&book, "L1"), Number(30.));
}

#[test]
fn iferror_cannot_hide_a_cycle_in_a_whole_column_database() {
    let mut book = database();
    book.set_formula(0, a1("B2"), "H1").unwrap();
    book.set_formula(0, a1("H1"), "IFERROR(DSUM(A:C,2,D1:D2),0)")
        .unwrap();
    assert_eq!(book.recalculate().unwrap().cycle_cells.len(), 2);
    assert_eq!(cached(&book, "H1"), Error("#VALUE!".into()));
    put(&mut book, "B2", Number(2.));
    assert!(book
        .recalculate_incremental()
        .unwrap()
        .cycle_cells
        .is_empty());
    assert_eq!(cached(&book, "H1"), Number(12.));
}

#[test]
fn boolean_operators_preserve_type_and_exclude_errors() {
    let mut book = Workbook::with_sheet_name("Data").unwrap();
    label(&mut book, "A1", "Flag");
    label(&mut book, "B1", "Weight");
    label(&mut book, "D1", "Flag");
    // Powers of two distinguish every record in the sum. A7 is blank.
    for (row, value) in [
        (2, Boolean(true)),
        (3, Boolean(false)),
        (4, Text("TRUE".into())),
        (5, Text("false".into())),
        (6, Number(1.)),
        (8, Error("#N/A".into())),
    ] {
        put(&mut book, &format!("A{row}"), value);
    }
    for row in 2..=8 {
        put(&mut book, &format!("B{row}"), Number(2_f64.powi(row - 2)));
    }
    let sum = "DSUM(A1:B8,2,D1:D2)";
    for (flag, expected) in [(true, 1.), (false, 2.)] {
        put(&mut book, "D2", Boolean(flag));
        check(&mut book, sum, Number(expected));
    }
    for (criterion, expected) in [
        ("=TRUE", 1.),
        ("<>TRUE", 62.),
        ("=FALSE", 2.),
        ("<>FALSE", 61.),
        (">FALSE", 1.),
        ("<TRUE", 2.),
        (">=TRUE", 1.),
        ("<=FALSE", 2.),
        (">=false", 3.),
        ("<= TrUe ", 3.),
        ("= fAlSe ", 2.),
        ("TRUE", 4.),
        ("false", 8.),
    ] {
        label(&mut book, "D2", criterion);
        check(&mut book, sum, Number(expected));
    }
    for (formula, expected) in [
        (r#"="="&A2"#, 1.),
        (r#"="<>"&A2"#, 62.),
        (r#"="="&A3"#, 2.),
        (r#"="<>"&A3"#, 61.),
    ] {
        book.set_formula(0, a1("D2"), formula).unwrap();
        check(&mut book, sum, Number(expected));
    }
}

#[test]
fn text_prefix_exact_wildcards_and_blank_operators() {
    let mut book = database();
    label(&mut book, "A6", "A?");
    label(&mut book, "A7", "A~");
    for (query, matches) in [
        ("aP", 2.),
        ("=apple", 1.),
        ("<>APPLE", 5.),
        ("=A?plE", 1.),
        ("*Pl?s", 1.),
        ("a~*", 1.),
        ("A~?", 1.),
        ("A~~", 1.),
        ("A**e*", 2.),
        ("<Apple", 2.),
        (">apples", 2.),
        ("=Ω", 0.),
    ] {
        label(&mut book, "D2", query);
        check(&mut book, "DCOUNTA(A1:B7,1,D1:D2)", Number(matches));
    }
    label(&mut book, "D1", "Score");
    for (query, matches) in [
        ("=", 3.),
        ("<>", 3.),
        (">=0", 3.),
        ("<=6", 3.),
        ("<4", 1.),
        ("=4", 1.),
        ("<>4", 5.),
        ("4", 1.),
    ] {
        label(&mut book, "D2", query);
        check(&mut book, "DCOUNTA(A1:B7,1,D1:D2)", Number(matches));
    }
    put(&mut book, "D2", Number(4.));
    check(&mut book, "DGET(A1:B7,1,D1:D2)", Text("Apples".into()));
}

#[test]
fn no_matches_no_numbers_and_insufficient_samples() {
    let mut book = database();
    for criterion in ["missing", "=A~*"] {
        label(&mut book, "D2", criterion);
        for name in FUNCTIONS {
            let expected = match name {
                "DAVERAGE" | "DSTDEV" | "DVAR" | "DSTDEVP" | "DVARP" => Error("#DIV/0!".into()),
                "DGET" if criterion == "missing" => Error("#VALUE!".into()),
                _ => Number(0.),
            };
            check(&mut book, &format!("{name}(A1:C5,2,D1:D2)"), expected);
        }
    }
    label(&mut book, "D2", "=pear");
    for name in ["DSTDEV", "DVAR", "DSTDEVP", "DVARP"] {
        let expected = if name.ends_with('P') {
            Number(0.)
        } else {
            Error("#DIV/0!".into())
        };
        check(&mut book, &format!("{name}(A1:C5,2,D1:D2)"), expected);
    }
    put(&mut book, "B2", Number(1e12));
    put(&mut book, "B3", Number(1e12 + 1.));
    label(&mut book, "D2", "Ap");
    check(&mut book, "DVARP(A1:B5,2,D1:D2)", Number(0.25));
}

#[test]
fn count_types_and_propagate_only_relevant_errors() {
    let mut book = database();
    put(&mut book, "B2", Error("#N/A".into()));
    put(&mut book, "B3", Boolean(false));
    label(&mut book, "B4", "123");
    put(&mut book, "B6", Number(7.));
    put(&mut book, "A6", Error("#REF!".into()));
    book.set_formula(0, a1("B7"), "\"\"").unwrap();
    check(&mut book, "DCOUNT(A1:B7,2,D1:D2)", Number(1.));
    check(&mut book, "DCOUNTA(A1:B7,2,D1:D2)", Number(5.));
    for name in &FUNCTIONS[3..] {
        check(
            &mut book,
            &format!("{name}(A1:B7,2,D1:D2)"),
            Error("#N/A".into()),
        );
    }
    label(&mut book, "D2", "Ap");
    check(&mut book, "DGET(A1:B7,2,D1:D2)", Error("#NUM!".into()));
    label(&mut book, "D2", "=Apple");
    check(&mut book, "DGET(A1:B7,2,D1:D2)", Error("#N/A".into()));
    label(&mut book, "D2", "=Apples");
    check(&mut book, "DGET(A1:B7,2,D1:D2)", Boolean(false));
    check(&mut book, "DPRODUCT(A1:B7,2,D1:D2)", Number(0.));
    label(&mut book, "D2", "Pear");
    check(&mut book, "DSUM(A1:B7,2,D1:D2)", Number(0.));
    book.set_formula(0, a1("D2"), "1/0").unwrap();
    check(&mut book, "DCOUNT(A1:B7,2,D1:D2)", Error("#DIV/0!".into()));
    put(&mut book, "D1", Error("#REF!".into()));
    check(&mut book, "DSUM(A1:B7,2,D1:D2)", Error("#REF!".into()));
}

#[test]
fn errors_in_headers_fields_and_criteria_and_product_overflow() {
    let mut book = database();
    put(&mut book, "B2", Number(1e300));
    put(&mut book, "B3", Number(1e100));
    check(&mut book, "DPRODUCT(A1:B5,2,D1:D2)", Error("#NUM!".into()));
    put(&mut book, "E1", Error("#N/A".into()));
    check(&mut book, "DSUM(A1:B5,E1,D1:D2)", Error("#N/A".into()));
    put(&mut book, "D2", Error("#REF!".into()));
    check(&mut book, "DCOUNTA(A1:B5,2,D1:D2)", Error("#REF!".into()));
    book.clear_cell(0, a1("D2")).unwrap();
    put(&mut book, "B1", Error("#DIV/0!".into()));
    check(&mut book, "DCOUNT(A1:B5,2,D1:D2)", Error("#DIV/0!".into()));
}

#[test]
fn editing_only_a_criterion_reselects_records() {
    let mut book = database();
    book.set_formula(0, a1("H1"), "DSUM(A1:B5,2,D1:D2)")
        .unwrap();
    book.recalculate().unwrap();
    assert_eq!(cached(&book, "H1"), Number(12.));
    label(&mut book, "D2", "=Apple");
    assert_eq!(book.recalculate_incremental().unwrap().recalculated, 1);
    assert_eq!(cached(&book, "H1"), Number(2.));
    book.clear_cell(0, a1("D2")).unwrap();
    book.recalculate_incremental().unwrap();
    assert_eq!(cached(&book, "H1"), Number(12.));
}

#[test]
fn expensive_wildcard_retries_fail_atomically() {
    let mut book = database();
    label(&mut book, "A2", &"a".repeat(5000));
    label(&mut book, "D2", &format!("*{}b", "a".repeat(2000)));
    book.set_formula(0, a1("H1"), "IFERROR(DSUM(A1:B5,2,D1:D2),0)")
        .unwrap();
    assert!(matches!(
        book.recalculate(),
        Err(WorkbookError::LimitExceeded(_))
    ));
    assert_eq!(book.cell(0, a1("H1")).unwrap().cached, None);
}

fn cached(book: &Workbook, addr: &str) -> CellValue {
    book.cell(0, a1(addr)).unwrap().cached.clone().unwrap()
}

fn verify_results(book: &Workbook, factor: f64) {
    // Two accepted records, with scores 2k and 4k. DGET uses only the first.
    let expected = [
        2.,
        2.,
        2. * factor,
        3. * factor,
        4. * factor,
        2. * factor,
        6. * factor,
        8. * factor * factor,
        (2. * factor * factor).sqrt(),
        factor,
        2. * factor * factor,
        factor * factor,
    ];
    for (i, value) in expected.into_iter().enumerate() {
        let addr = format!("H{}", i + 1);
        assert_eq!(cached(book, &addr), Number(value), "{}", FUNCTIONS[i]);
    }
    assert_eq!(cached(book, "I1"), Error("#NUM!".into()));
    assert_eq!(cached(book, "I2"), Error("#VALUE!".into()));
    assert_eq!(cached(book, "I3"), Number(6. * factor + 1.));
}

#[test]
fn clean_and_poisoned_caches_incremental_full_and_reopen() {
    let mut book = Workbook::with_sheet_name("Data").unwrap();
    put(&mut book, "A1", Number(1.));
    label(&mut book, "B1", "Name");
    label(&mut book, "C1", "Score");
    label(&mut book, "B2", "Apple");
    label(&mut book, "B3", "Apples");
    label(&mut book, "B4", "Pear");
    book.set_formula(0, a1("C2"), "A1*2").unwrap();
    book.set_formula(0, a1("C3"), "A1*4").unwrap();
    put(&mut book, "C4", Number(99.));
    label(&mut book, "D1", "score");
    book.set_formula(0, a1("D2"), "\"<=\"&A1*4").unwrap();
    label(&mut book, "E1", "Name");
    label(&mut book, "E2", "=Apple");
    label(&mut book, "F1", "Name");
    label(&mut book, "F2", "none");
    for (i, name) in FUNCTIONS.iter().enumerate() {
        let criteria = if *name == "DGET" { "E1:E2" } else { "D1:D2" };
        book.set_formula(
            0,
            a1(&format!("H{}", i + 1)),
            &format!("{name}(B1:C4,2,{criteria})"),
        )
        .unwrap();
    }
    for (cell, formula) in [
        ("I1", "DGET(B1:C4,2,D1:D2)"),
        ("I2", "DGET(B1:C4,2,F1:F2)"),
        ("I3", "H7+1"),
        ("J1", "2+2"),
    ] {
        book.set_formula(0, a1(cell), formula).unwrap();
    }
    book.recalculate().unwrap();
    verify_results(&book, 1.);
    let clean = book.to_bytes().unwrap();
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        // Corrupt every formula's value, retaining valid OOXML cache types.
        let mut result = xml.to_owned();
        let doc = roxmltree::Document::parse(xml).unwrap();
        let mut edits = Vec::new();
        for cell in doc.descendants().filter(|n| n.has_tag_name("c")) {
            if cell.children().any(|n| n.has_tag_name("f")) {
                let v = cell.children().find(|n| n.has_tag_name("v")).unwrap();
                let poison = match cell.attribute("t") {
                    Some("str") => "wrong",
                    Some("e") => "#REF!",
                    _ => "-777",
                };
                edits.push((v.range(), poison));
            }
        }
        assert_eq!(edits.len(), 19);
        for (range, poison) in edits.into_iter().rev() {
            result.replace_range(range, &format!("<v>{poison}</v>"));
        }
        result
    });
    for bytes in [&clean, &poisoned] {
        let mut opened = Workbook::from_bytes(bytes).unwrap();
        if bytes == &poisoned {
            assert_eq!(cached(&opened, "H7"), Number(-777.));
            assert_eq!(cached(&opened, "C2"), Number(-777.));
            assert_eq!(cached(&opened, "D2"), Text("wrong".into()));
            assert_eq!(cached(&opened, "I1"), Error("#REF!".into()));
        }
        assert_eq!(opened.evaluate_cell(0, a1("H7")).unwrap(), Number(6.));
        let mut full = opened.clone();
        full.recalculate().unwrap();
        verify_results(&full, 1.);
        assert_eq!(opened.recalculate_incremental().unwrap().recalculated, 19);
        verify_results(&opened, 1.);
        put(&mut opened, "A1", Number(3.));
        assert_eq!(opened.recalculate_incremental().unwrap().recalculated, 18);
        verify_results(&opened, 3.);
        assert_eq!(opened.recalculate_incremental().unwrap().recalculated, 0);
        opened.recalculate().unwrap();
        verify_results(&opened, 3.);
        let mut reopened = Workbook::from_bytes(&opened.to_bytes().unwrap()).unwrap();
        verify_results(&reopened, 3.);
        reopened.recalculate().unwrap();
        verify_results(&reopened, 3.);
    }
}
