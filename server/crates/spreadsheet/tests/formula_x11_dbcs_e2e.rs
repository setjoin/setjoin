//! X11 (#1085) character and DBCS formulas across edits and XLSX round trips.

mod support;

use setjoin_spreadsheet::{
    CellValue::{self, Boolean, Number},
    Workbook,
};
use support::a1;

fn text(s: &str) -> CellValue {
    CellValue::Text(s.into())
}

fn invalid() -> CellValue {
    CellValue::Error("#VALUE!".into())
}

// Each table entry depends on A1. A2 stays clean during the incremental run.
fn check_edit(initial: CellValue, edited: CellValue, cases: &[(&str, &str, CellValue, CellValue)]) {
    let mut book = Workbook::with_sheet_name("Text").expect("workbook");
    book.set_cell_value(0, a1("A1"), initial).expect("input");
    book.set_formula(0, a1("A2"), r#"LENB("漢ｶ")"#)
        .expect("independent formula");
    for (addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let first = book.recalculate().expect("initial calculation");
    assert!(!first.has_cycles());
    assert_eq!(first.recalculated, cases.len() + 1);
    for (addr, formula, before, _) in cases {
        let cell = book.cell(0, a1(addr)).expect(addr);
        assert_eq!(
            cell.cached.as_ref(),
            Some(before),
            "initial {addr} {formula}"
        );
    }

    book.set_cell_value(0, a1("A1"), edited).expect("edit");
    let changed = book.recalculate_incremental().expect("recalculate edit");
    assert!(!changed.has_cycles());
    assert_eq!(changed.dirty, cases.len());
    assert_eq!(changed.recalculated, cases.len());

    let check_results = |book: &Workbook, phase: &str| {
        assert_eq!(
            book.cell(0, a1("A2")).expect("A2").cached,
            Some(Number(3.0)),
            "{phase} A2"
        );
        for (addr, formula, _, after) in cases {
            let cell = book.cell(0, a1(addr)).expect(addr);
            assert_eq!(cell.formula.as_deref(), Some(*formula), "{phase} {addr}");
            assert_eq!(
                cell.cached.as_ref(),
                Some(after),
                "{phase} {addr} {formula}"
            );
        }
    };
    check_results(&book, "edited");
    let bytes = book.to_bytes().expect("save XLSX");
    let mut reopened = Workbook::from_bytes(&bytes).expect("reopen XLSX");
    check_results(&reopened, "saved");
    let rebuilt = reopened.recalculate().expect("rebuild from saved input");
    assert!(!rebuilt.has_cycles());
    assert_eq!(rebuilt.recalculated, cases.len() + 1);
    check_results(&reopened, "rebuilt");
}

#[test]
fn windows_bytes_and_unicode_scalars_decode_the_same_number_differently() {
    // Byte 129 is an unassigned C1 control. Byte 159 maps to U+0178.
    check_edit(
        Number(129.0),
        Number(159.0),
        &[
            ("B1", "CHAR(A1)", text("\u{81}"), text("Ÿ")),
            ("B2", "CODE(B1)", Number(129.0), Number(159.0)),
            ("B3", "UNICODE(B1)", Number(129.0), Number(376.0)),
            ("C1", "UNICHAR(A1)", text("\u{81}"), text("\u{9f}")),
            ("C2", "CODE(C1)", Number(129.0), invalid()),
            ("C3", "EXACT(B1,C1)", Boolean(true), Boolean(false)),
        ],
    );
}

#[test]
fn a_valid_supplementary_ideograph_restores_only_complete_utf16_slices() {
    check_edit(
        Number(55296.0),
        Number(134071.0),
        &[
            ("B1", "_xlfn.UNICHAR(A1)", invalid(), text("𠮷")),
            ("B2", r#"B1&"田""#, invalid(), text("𠮷田")),
            ("B3", "_xlfn.UNICODE(B2)", invalid(), Number(134071.0)),
            ("B4", "LEN(B2)", invalid(), Number(3.0)),
            ("B5", "LENB(B2)", invalid(), Number(4.0)),
            ("C1", "LEFT(B2)", invalid(), invalid()),
            ("C2", "LEFTB(B2)", invalid(), text(" ")),
            ("C3", "MID(B2,2,2)", invalid(), invalid()),
            ("C4", "MIDB(B2,2,3)", invalid(), text(" 田")),
            ("C5", "RIGHT(B2)", invalid(), text("田")),
            ("C6", "RIGHTB(B2)", invalid(), text(" ")),
            ("C7", "LEFT(B2,2)", invalid(), text("𠮷")),
        ],
    );
}

#[test]
fn cutting_both_ends_of_a_byte_window_preserves_each_partial_byte_as_a_space() {
    // The inner window cuts both ideographs before the edit and aligns after it.
    check_edit(
        text("漢ｶ字"),
        text("ｶ漢ﾎ"),
        &[
            ("B1", "LENB(A1)", Number(5.0), Number(4.0)),
            ("B2", "MIDB(A1,2,B1-2)", text(" ｶ "), text("漢")),
            ("B3", "LEFTB(A1)&B2&RIGHTB(A1)", text("  ｶ  "), text("ｶ漢ﾎ")),
            ("B4", "EXACT(A1,B3)", Boolean(false), Boolean(true)),
            ("B5", "MID(A1,2,1)", text("ｶ"), text("漢")),
        ],
    );
}

#[test]
fn searchb_and_findb_delimit_a_field_for_midb() {
    // Start 2 skips the first 東 when it lies inside that character.
    // The wildcard consumes all of 𠮷 in SEARCHB but only one unit in SEARCH.
    check_edit(
        text("東東a𠮷?z"),
        text("ｶ東A文?Z"),
        &[
            ("B1", r#"FINDB("東",A1,2)"#, Number(3.0), Number(2.0)),
            ("B2", r#"SEARCHB("a?~?z",A1,B1)"#, Number(5.0), Number(4.0)),
            ("B3", r#"FINDB("?",A1)"#, Number(8.0), Number(7.0)),
            ("B4", "MIDB(A1,B2,B3-B2)", text("a𠮷"), text("A文")),
            ("C1", r#"SEARCH("a?~?z",A1)"#, invalid(), Number(3.0)),
            ("C2", r#"FIND("?",A1)"#, Number(6.0), Number(5.0)),
            ("C3", r#"FINDB("a",A1)"#, Number(5.0), invalid()),
        ],
    );
}

#[test]
fn widening_consumes_only_marks_that_compose_with_the_preceding_kana() {
    check_edit(
        text("ｶﾞﾊﾟ ｳﾞ｡漢"),
        text("ｱﾞｶﾟ ｦﾞ｡漢"),
        &[
            (
                "B1",
                "_xlfn.DBCS(A1)",
                text("ガパ　ヴ。漢"),
                text("ア゛カ゜　ヺ。漢"),
            ),
            ("B2", "LEN(B1)", Number(6.0), Number(8.0)),
            ("B3", "LENB(B1)", Number(12.0), Number(16.0)),
            ("B4", "ASC(B1)", text("ｶﾞﾊﾟ ｳﾞ｡漢"), text("ｱﾞｶﾟ ｦﾞ｡漢")),
            ("B5", "EXACT(JIS(B4),B1)", Boolean(true), Boolean(true)),
        ],
    );
}

#[test]
fn cleaned_reference_loses_its_phonetic_error_when_only_spaces_remain() {
    check_edit(
        text("  ａＢ\t　漢  cD  "),
        text(" \t　 \n"),
        &[
            ("B1", "TRIM(CLEAN(ASC(A1)))", text("aB 漢 cD"), text("")),
            ("B2", "PROPER(B1)", text("Ab 漢 Cd"), text("")),
            ("B3", "UPPER(B1)", text("AB 漢 CD"), text("")),
            ("B4", "LOWER(B1)", text("ab 漢 cd"), text("")),
            (
                "C1",
                "PHONETIC(B1)",
                CellValue::Error("#N/A".into()),
                text(""),
            ),
            ("C2", "PHONETIC(TRIM(B1))", invalid(), invalid()),
        ],
    );
}
