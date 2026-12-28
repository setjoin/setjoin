//! X12 (#1086) text splits, joins and formatted fields across workbook edits.

mod support;

use setjoin_spreadsheet::{CellValue, Result, SpillBlockerKind, Workbook};
use support::a1;
use CellValue::{Boolean, Error, Number, Text};

fn text(value: &str) -> CellValue {
    Text(value.into())
}

fn check(book: &Workbook, expected: &[(&str, CellValue)]) {
    for (addr, value) in expected {
        assert_eq!(book.effective_value(0, a1(addr)), Some(value), "{addr}");
    }
}

#[test]
fn blocked_split_reopens_without_error_caches_and_recovers_the_cross_sheet_join() -> Result<()> {
    let mut book = Workbook::with_sheet_name("Raw Data")?;
    let summary = book.add_sheet("Summary")?;
    let split = r#"_xlfn.TEXTSPLIT(A1,"|",";")"#;
    let join = r#"TEXTJOIN({"="," / "},FALSE,'Raw Data'!B1#)"#;
    book.set_cell_value(0, a1("A1"), text("A&B|01;C<3|02"))?;
    book.set_cell_value(0, a1("C2"), text("reserved"))?;
    book.set_formula(0, a1("B1"), split)?;
    book.set_formula(summary, a1("A1"), join)?;
    book.recalculate()?;

    let blocked = Error("#SPILL!".into());
    check(&book, &[("B1", blocked.clone()), ("C2", text("reserved"))]);
    assert_eq!(book.effective_value(summary, a1("A1")), Some(&blocked));
    assert_eq!(book.effective_value(0, a1("C1")), None);
    assert_eq!(book.effective_value(0, a1("B2")), None);

    // XLSX omits #SPILL! caches. Recalculation must rediscover the obstruction.
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert!(reopened.is_array_formula(0, a1("B1")));
    for (sheet, addr, formula) in [(0, "B1", split), (summary, "A1", join)] {
        let cell = reopened.cell(sheet, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(formula));
        assert_eq!(cell.cached, None);
    }
    reopened.recalculate()?;
    let diagnostic = reopened.spill_diagnostic(0, a1("B1")).expect("obstruction");
    assert_eq!(diagnostic.kind, SpillBlockerKind::Occupied);
    assert_eq!((diagnostic.target_rows, diagnostic.target_cols), (2, 2));
    assert_eq!(diagnostic.blockers, [a1("C2")]);
    assert_eq!(reopened.effective_value(summary, a1("A1")), Some(&blocked));

    reopened.clear_cell(0, a1("C2"))?;
    reopened.recalculate_incremental()?;
    assert!(reopened.spill_diagnostic(0, a1("B1")).is_none());
    assert_eq!(reopened.spill_anchor_of(0, a1("C2")), Some(a1("B1")));
    check(
        &reopened,
        &[
            ("B1", text("A&B")),
            ("C1", text("01")),
            ("B2", text("C<3")),
            ("C2", text("02")),
        ],
    );
    assert_eq!(
        reopened.effective_value(summary, a1("A1")),
        Some(&text("A&B=01 / C<3=02"))
    );
    Ok(())
}

#[test]
fn ignoring_empty_fields_removes_empty_rows_but_keeps_boolean_padding() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), text("aXxXxb;;cxx"))?;
    book.set_cell_value(0, a1("A2"), Boolean(false))?;
    book.set_formula(0, a1("B1"), r#"TEXTSPLIT(A1,"xx",";",A2,1,FALSE)"#)?;
    book.set_formula(0, a1("F1"), r#"TEXTJOIN("|",FALSE,B1#)"#)?;
    book.set_formula(0, a1("F2"), r#"TEXTJOIN("|",TRUE,B1#)"#)?;
    book.recalculate()?;
    check(
        &book,
        &[
            ("C1", text("")),
            ("B2", text("")),
            ("C2", Boolean(false)),
            ("C3", text("")),
            ("F1", text("a||b||FALSE|FALSE|c||FALSE")),
            ("F2", text("a|b|FALSE|FALSE|c|FALSE")),
        ],
    );

    book.set_cell_value(0, a1("A2"), Boolean(true))?;
    book.recalculate_incremental()?;
    let spill = book.spill_range(0, a1("B1")).expect("compacted split");
    assert_eq!(spill.to_a1_ref(), "B1:C2");
    check(
        &book,
        &[
            ("C1", text("b")),
            ("B2", text("c")),
            ("C2", Boolean(false)),
            ("F1", text("a|b|c|FALSE")),
            ("F2", text("a|b|c|FALSE")),
        ],
    );
    for addr in ["D1", "D2", "B3", "C3", "D3"] {
        assert_eq!(book.effective_value(0, a1(addr)), None, "{addr}");
    }

    book.set_cell_value(0, a1("A1"), text("xx;;XX"))?;
    book.recalculate_incremental()?;
    assert!(book.spill_range(0, a1("B1")).is_none());
    check(
        &book,
        &[
            ("B1", Error("#CALC!".into())),
            ("F1", Error("#REF!".into())),
            ("F2", Error("#REF!".into())),
        ],
    );
    Ok(())
}

#[test]
fn joined_accounting_fields_split_as_text_and_parse_at_the_displayed_precision() -> Result<()> {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(-1250.125))?;
    book.set_cell_value(0, a1("A2"), Number(2.0))?;
    book.set_cell_value(0, a1("A3"), Number(0.125))?;
    book.set_formula(
        0,
        a1("B1"),
        r#"TEXTJOIN("|",FALSE,DOLLAR(A1,A2),FIXED(A1,A2,TRUE),TEXT(A3,"0.0%"))"#,
    )?;
    book.set_formula(0, a1("B2"), r#"TEXTSPLIT(B1,"|")"#)?;
    book.set_formula(0, a1("B3"), r#"VALUE(TEXTBEFORE(B1,"|"))"#)?;
    book.set_formula(0, a1("C3"), "VALUE(C2)")?;
    book.set_formula(0, a1("D3"), r#"VALUE(TEXTAFTER(B1,"|",-1))"#)?;
    book.recalculate()?;
    let expected = [
        ("B1", text("($1,250.13)|-1250.13|12.5%")),
        ("B2", text("($1,250.13)")),
        ("C2", text("-1250.13")),
        ("D2", text("12.5%")),
        ("B3", Number(-1250.13)),
        ("C3", Number(-1250.13)),
        ("D3", Number(0.125)),
    ];
    check(&book, &expected);

    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    assert!(reopened.is_array_formula(0, a1("B2")));
    assert!(reopened.cell(0, a1("C2")).is_none());
    assert!(reopened.cell(0, a1("D2")).is_none());
    for addr in ["B1", "B2", "B3", "C3", "D3"] {
        let cell = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(
            cell.cached.as_ref(),
            book.effective_value(0, a1(addr)),
            "{addr}"
        );
    }
    reopened.recalculate_incremental()?;
    check(&reopened, &expected);

    reopened.set_cell_value(0, a1("A2"), Number(-2.0))?;
    reopened.recalculate_incremental()?;
    check(
        &reopened,
        &[
            ("B1", text("($1,300)|-1300|12.5%")),
            ("B2", text("($1,300)")),
            ("C2", text("-1300")),
            ("D2", text("12.5%")),
            ("B3", Number(-1300.0)),
            ("C3", Number(-1300.0)),
            ("D3", Number(0.125)),
        ],
    );
    Ok(())
}
