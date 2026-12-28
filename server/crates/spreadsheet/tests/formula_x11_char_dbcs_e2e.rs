//! X11 (#1085) character encodings, byte boundaries and kana composition.

mod support;

use setjoin_spreadsheet::{
    CellAddr,
    CellValue::{self, Boolean, Number, Text},
    Result, Workbook,
};
use support::a1;

fn text(s: &str) -> CellValue {
    Text(s.into())
}

fn invalid() -> CellValue {
    CellValue::Error("#VALUE!".into())
}

fn check_round_trip(
    book: &Workbook,
    sheet: usize,
    expected: &[(CellAddr, CellValue)],
) -> Result<()> {
    let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
    for (addr, value) in expected {
        let original = book.cell(sheet, *addr).expect("formula cell");
        let saved = reopened.cell(sheet, *addr).expect("saved cell");
        assert_eq!(original.cached.as_ref(), Some(value), "calculated {addr}");
        assert_eq!(saved.formula, original.formula, "formula {addr}");
        assert_eq!(saved.cached.as_ref(), Some(value), "saved {addr}");
    }
    let report = reopened.recalculate()?;
    assert!(!report.has_cycles());
    assert_eq!(report.recalculated, expected.len());
    for (addr, value) in expected {
        let rebuilt = reopened.cell(sheet, *addr).expect("rebuilt cell");
        assert_eq!(rebuilt.cached.as_ref(), Some(value), "rebuilt {addr}");
    }
    Ok(())
}

#[test]
fn code_inverts_char_for_all_nonzero_bytes_even_for_xml_controls() -> Result<()> {
    // Unicode code points for Windows-1252 bytes 128..=159, including the
    // five unassigned bytes that the workbook preserves as C1 controls.
    let c1 = [
        8364, 129, 8218, 402, 8222, 8230, 8224, 8225, 710, 8240, 352, 8249, 338, 141, 381, 143,
        144, 8216, 8217, 8220, 8221, 8226, 8211, 8212, 732, 8482, 353, 8250, 339, 157, 382, 376,
    ];
    let mut book = Workbook::with_sheet_name("Bytes")?;
    let mut expected = Vec::new();
    for byte in 1_u8..=255 {
        let row = u32::from(byte);
        let scalar = match byte {
            128..=159 => c1[usize::from(byte - 128)],
            _ => row,
        };
        let number = Number(f64::from(byte));
        book.set_cell_value(0, CellAddr::new(row, 1)?, number.clone())?;
        let decoded = CellAddr::new(row, 2)?;
        let nested = CellAddr::new(row, 3)?;
        let via_cell = CellAddr::new(row, 4)?;
        book.set_formula(0, decoded, &format!("CHAR(A{row})"))?;
        book.set_formula(0, nested, &format!("CODE(CHAR(A{row}))"))?;
        book.set_formula(0, via_cell, &format!("CODE(B{row})"))?;
        expected.push((nested, number.clone()));
        if matches!(byte, 1..=8 | 11..=12 | 14..=31) {
            expected.push((decoded, invalid()));
            expected.push((via_cell, invalid()));
        } else {
            let ch = char::from_u32(scalar).expect("Windows-1252 scalar");
            expected.push((decoded, Text(ch.to_string())));
            expected.push((via_cell, number));
        }
    }
    book.recalculate()?;
    check_round_trip(&book, 0, &expected)
}

#[test]
fn byte_slices_include_both_halfwidth_endpoints_and_pad_their_neighbors() -> Result<()> {
    let mut book = Workbook::with_sheet_name("Widths")?;
    // U+FF60, U+FF61, U+FF9F, U+FFA0 occupy bytes 1–2, 3, 4, 5–6.
    let cases = [
        (
            "A1",
            "UNICHAR(65376)&UNICHAR(65377)&UNICHAR(65439)&UNICHAR(65440)",
            text("\u{ff60}｡ﾟ\u{ffa0}"),
        ),
        ("B1", "LEN(A1)", Number(4.0)),
        ("B2", "LENB(A1)", Number(6.0)),
        ("B3", "LEFTB(A1,3)", text("\u{ff60}｡")),
        ("B4", "RIGHTB(A1,3)", text("ﾟ\u{ffa0}")),
        ("C1", r#"FINDB("｡",A1)"#, Number(3.0)),
        ("C2", "SEARCHB(UNICHAR(65440),A1)", Number(5.0)),
        ("C3", "MIDB(A1,C1,C2-C1)", text("｡ﾟ")),
        ("C4", "MIDB(A1,C1-1,C2-C1+2)", text(" ｡ﾟ ")),
        ("C5", "EXACT(B3&B4,A1)", Boolean(true)),
    ];
    let mut expected = Vec::new();
    for (addr, formula, value) in cases {
        book.set_formula(0, a1(addr), formula)?;
        expected.push((a1(addr), value));
    }
    book.recalculate()?;
    check_round_trip(&book, 0, &expected)
}

#[test]
fn changing_a_combining_mark_to_a_halfwidth_mark_composes_kana_across_sheets() -> Result<()> {
    let mut book = Workbook::with_sheet_name("Codes")?;
    let sheet = book.add_sheet("Kana")?;
    // U+3099 is a combining mark. Only U+FF9E forms a pair with halfwidth ｶ.
    book.set_cell_value(0, a1("A1"), Number(12441.0))?;
    let cases = [
        ("A1", "_xlfn.UNICHAR(Codes!A1)", text("\u{3099}"), text("ﾞ")),
        (
            "B1",
            r#"_xlfn.DBCS("ｶ"&A1)"#,
            text("カ\u{3099}"),
            text("ガ"),
        ),
        ("B2", "ASC(B1)", text("ｶ\u{3099}"), text("ｶﾞ")),
        ("B3", "_xlfn.UNICODE(B1)", Number(12459.0), Number(12460.0)),
        ("B4", "LENB(B1)", Number(4.0), Number(2.0)),
        ("B5", "LENB(B2)", Number(3.0), Number(2.0)),
        ("B6", "EXACT(B1,C1)", Boolean(false), Boolean(true)),
        ("C1", r#"JIS("ｶﾞ")"#, text("ガ"), text("ガ")),
    ];
    let mut before = Vec::new();
    let mut after = Vec::new();
    for (addr, formula, initial, edited) in cases {
        book.set_formula(sheet, a1(addr), formula)?;
        before.push((a1(addr), initial));
        after.push((a1(addr), edited));
    }
    book.recalculate()?;
    check_round_trip(&book, sheet, &before)?;

    // UNICHAR rejects U+FFFE. The error must reach the dependent comparison.
    book.set_cell_value(0, a1("A1"), Number(65534.0))?;
    let failed = book.recalculate_incremental()?;
    assert!(!failed.has_cycles());
    assert_eq!((failed.dirty, failed.recalculated), (7, 7));
    for addr in ["A1", "B1", "B2", "B3", "B4", "B5", "B6"] {
        let cell = book.cell(sheet, a1(addr)).expect("dependent formula");
        assert_eq!(cell.cached, Some(invalid()), "{addr}");
    }

    book.set_cell_value(0, a1("A1"), Number(65438.0))?;
    assert_eq!(book.evaluate_cell(sheet, a1("B6"))?, Boolean(true));
    let report = book.recalculate_incremental()?;
    assert!(!report.has_cycles());
    // The independent JIS formula in C1 stays clean.
    assert_eq!((report.dirty, report.recalculated), (7, 7));
    check_round_trip(&book, sheet, &after)
}
