//! X12 (#1086) text flows across worksheet edits and in-memory XLSX saves.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook, MAX_TEXT_UNITS};
use support::a1;
use CellValue::{Error, Number, Text};

fn text(s: &str) -> CellValue {
    Text(s.into())
}

fn put(book: &mut Workbook, addr: &str, value: CellValue) {
    book.set_cell_value(0, a1(addr), value).expect(addr);
}

fn calculate(book: &mut Workbook, formulas: &[(&str, &str)]) {
    for &(addr, formula) in formulas {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let report = book.recalculate().expect("initial calculation");
    assert!(!report.has_cycles());
    assert_eq!(report.recalculated, formulas.len());
}

fn recalculate_edit(book: &mut Workbook, context: &str) {
    let report = book.recalculate_incremental().expect(context);
    assert!(!report.has_cycles(), "{context}");
}

fn check(book: &Workbook, expected: &[(&str, CellValue)]) {
    for (addr, value) in expected {
        assert_eq!(book.effective_value(0, a1(addr)), Some(value), "{addr}");
    }
}

fn round_trip(book: &Workbook, expected: &[(&str, CellValue)]) -> Workbook {
    check(book, expected);
    let bytes = book.to_bytes().expect("save calculated workbook");
    let mut saved = Workbook::from_bytes(&bytes).expect("reopen workbook");
    for (addr, value) in expected {
        let original = book.cell(0, a1(addr)).expect(addr);
        let cell = saved.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula, original.formula, "formula at {addr}");
        assert_eq!(cell.cached.as_ref(), Some(value), "saved {addr}");
    }
    saved.recalculate().expect("rebuild from saved inputs");
    check(&saved, expected);
    saved
}

#[test]
fn delimiter_cycle_spans_sparse_ranges_and_scalar_arguments() {
    let mut book = Workbook::new();
    put(&mut book, "A1", text("N"));
    // B1 is absent, while A2 contains an explicit empty string.
    put(&mut book, "A2", text(""));
    put(&mut book, "B2", Number(0.0));
    put(&mut book, "D1", text("/"));
    put(&mut book, "D2", text(":"));
    calculate(
        &mut book,
        &[
            ("F1", r#"TEXTJOIN(D1:D2,FALSE,A1:B2,FALSE,"Z")"#),
            ("F2", r#"TEXTJOIN(D1:D2,TRUE,A1:B2,FALSE,"Z")"#),
            ("F3", "CONCAT(A1:B2,FALSE)"),
        ],
    );
    check(
        &book,
        &[
            ("F1", text("N/:/0:FALSE/Z")),
            ("F2", text("N/0:FALSE/Z")),
            ("F3", text("N0FALSE")),
        ],
    );

    put(&mut book, "B1", text("S"));
    recalculate_edit(&mut book, "fill missing cell");
    round_trip(
        &book,
        &[
            ("F1", text("N/S:/0:FALSE/Z")),
            ("F2", text("N/S:0/FALSE:Z")),
            ("F3", text("NS0FALSE")),
        ],
    );
}

#[test]
fn row_delimiters_win_before_ordered_column_matches_and_padding_is_typed() {
    let mut book = Workbook::new();
    put(&mut book, "A1", text("a::b:c:::d::e"));
    calculate(
        &mut book,
        &[
            ("B1", r#"_xlfn.TEXTSPLIT(A1,{"::",":"},":::")"#),
            ("B4", r#"TEXTSPLIT(A1,{":","::"},":::",FALSE,0,0)"#),
            ("G1", r#"TEXTJOIN("|",TRUE,B1#)"#),
            ("G2", "ARRAYTOTEXT(B1#,1)"),
            ("G3", r#"TEXTJOIN("|",FALSE,B4#)"#),
            ("G4", r#"TEXTJOIN("|",TRUE,B4#)"#),
        ],
    );
    check(
        &book,
        &[
            ("D2", Error("#N/A".into())),
            ("C4", text("")),
            ("E5", Number(0.0)),
            ("G1", Error("#N/A".into())),
            ("G2", text(r#"{"a","b","c";"d","e",#N/A}"#)),
            ("G3", text("a||b|c|d||e|0")),
            ("G4", text("a|b|c|d|e|0")),
        ],
    );

    put(&mut book, "A1", text("x::y"));
    recalculate_edit(&mut book, "shrink both spills");
    let saved = round_trip(
        &book,
        &[
            ("G1", text("x|y")),
            ("G2", text(r#"{"x","y"}"#)),
            ("G3", text("x||y")),
            ("G4", text("x|y")),
        ],
    );
    for current in [&book, &saved] {
        for (anchor, range) in [("B1", "B1:C1"), ("B4", "B4:D4")] {
            let spill = current.spill_range(0, a1(anchor)).expect(anchor);
            assert_eq!(spill.to_a1_ref(), range);
        }
        for addr in ["D1", "B2", "D2", "E4", "B5", "E5"] {
            assert_eq!(current.effective_value(0, a1(addr)), None, "{addr}");
        }
    }
}

#[test]
fn reverse_unicode_extraction_preserves_numeric_fallback_and_recovers_from_bad_amounts() {
    let mut book = Workbook::new();
    put(&mut book, "A1", text("北Ä:🧾ä:1.999,995"));
    calculate(
        &mut book,
        &[
            ("B1", r#"TEXTBEFORE(A1,"Ä:",-1,1,0,A1)"#),
            ("B2", r#"TEXTAFTER(A1,"Ä:",-1,1,0,0)"#),
            ("B3", r#"NUMBERVALUE(B2,",",".")"#),
            ("B4", r##"TEXT(B3,"#,##0.00;(#,##0.00);""nil""")"##),
            ("B5", r#"TEXTJOIN(" = ",TRUE,B1,B4)"#),
        ],
    );
    check(
        &book,
        &[
            ("B1", text("北Ä:🧾")),
            ("B2", text("1.999,995")),
            ("B3", Number(1999.995)),
            ("B5", text("北Ä:🧾 = 2,000.00")),
        ],
    );

    put(&mut book, "A1", text("北ä:1,2.3"));
    recalculate_edit(&mut book, "invalid grouping");
    for addr in ["B3", "B4", "B5"] {
        check(&book, &[(addr, Error("#VALUE!".into()))]);
    }
    put(&mut book, "A1", text("北"));
    recalculate_edit(&mut book, "missing amount");
    check(
        &book,
        &[
            ("B2", Number(0.0)),
            ("B3", Number(0.0)),
            ("B5", text("北 = nil")),
        ],
    );

    put(&mut book, "A1", text("南Ä:-12,125"));
    recalculate_edit(&mut book, "correct amount");
    round_trip(
        &book,
        &[
            ("B2", text("-12,125")),
            ("B3", Number(-12.125)),
            ("B4", text("(12.13)")),
            ("B5", text("南 = (12.13)")),
        ],
    );
}

#[test]
fn shared_format_edit_reselects_all_four_sections_before_joining() {
    let mut book = Workbook::new();
    put(&mut book, "A1", Number(0.125));
    put(&mut book, "A2", Number(-0.125));
    put(&mut book, "A3", Number(0.0));
    put(&mut book, "A4", text("ABC"));
    put(&mut book, "D1", text(r#"0%;(0%);"zero";"ID;"@"#));
    calculate(
        &mut book,
        &[
            ("B1", "TEXT(A1,D1)"),
            ("B2", "TEXT(A2,D1)"),
            ("B3", "TEXT(A3,D1)"),
            ("B4", "TEXT(A4,D1)"),
            ("B5", r#"TEXTJOIN("|",FALSE,B1:B4)"#),
        ],
    );
    check(&book, &[("B5", text("13%|(13%)|zero|ID;ABC"))]);

    put(&mut book, "D1", text(r#"0;0;0;@;"extra""#));
    recalculate_edit(&mut book, "reject fifth section");
    check(&book, &[("B5", Error("#VALUE!".into()))]);

    put(&mut book, "D1", text(r#"0.00\%;-0.00\%;"none";Tag=@"#));
    recalculate_edit(&mut book, "literal percent");
    round_trip(
        &book,
        &[
            ("B1", text("0.13%")),
            ("B2", text("-0.13%")),
            ("B3", text("none")),
            ("B4", text("Tag=ABC")),
            ("B5", text("0.13%|-0.13%|none|Tag=ABC")),
        ],
    );
}

#[test]
fn supplementary_characters_count_twice_in_format_masks_and_joined_output() {
    let mut book = Workbook::new();
    let prefix = "🧾".repeat(126);
    let mask = format!(r#""{prefix}"0"#);
    assert_eq!(mask.encode_utf16().count(), 255);
    put(&mut book, "A1", text(&mask));
    let body = "a".repeat(MAX_TEXT_UNITS - 2);
    put(&mut book, "A2", text(&body));
    calculate(
        &mut book,
        &[
            ("B1", "TEXT(7,A1)"),
            ("B2", r#"TEXTJOIN("🧾",FALSE,A2,"")"#),
            ("B3", r#"TEXTJOIN("🧾",TRUE,A2,"")"#),
        ],
    );
    check(
        &book,
        &[
            ("B1", Text(format!("{prefix}7"))),
            ("B2", Text(format!("{body}🧾"))),
            ("B3", text(&body)),
        ],
    );

    put(&mut book, "A1", Text(format!("{mask}0")));
    let longer = format!("{body}x");
    put(&mut book, "A2", text(&longer));
    recalculate_edit(&mut book, "one unit over");
    check(
        &book,
        &[
            ("B1", Error("#VALUE!".into())),
            ("B2", Error("#VALUE!".into())),
            ("B3", Text(longer)),
        ],
    );
}
