//! GridSet X11–X13 (#1085–#1087) across input edits and XLSX recalculation.

mod support;

use setjoin_spreadsheet::{CellValue, DateSystem, Workbook};
use support::a1;
use CellValue::{Boolean, Error, Number as N, Text};
use DateSystem::{Excel1900, Excel1904};

fn text(s: &str) -> CellValue {
    Text(s.into())
}

fn error(s: &str) -> CellValue {
    Error(s.into())
}

// Each vector gives the cell, stored formula and typed results on either side of an A1 edit.
fn exercise(
    system: DateSystem,
    original: &str,
    edited: &str,
    cases: &[(&str, &str, CellValue, CellValue)],
) -> Workbook {
    let mut book = Workbook::with_date_system(system);
    book.set_cell_value(0, a1("A1"), text(original))
        .expect("input");
    for (addr, formula, _, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let report = book.recalculate().expect("initial calculation");
    assert!(!report.has_cycles());
    for (addr, formula, before, _) in cases {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(before),
            "initial {addr} {formula}"
        );
    }

    book.set_cell_value(0, a1("A1"), text(edited))
        .expect("edit");
    let report = book
        .recalculate_incremental()
        .expect("incremental calculation");
    assert!(!report.has_cycles());
    for (addr, formula, _, after) in cases {
        assert_eq!(
            book.effective_value(0, a1(addr)),
            Some(after),
            "edited {addr} {formula}"
        );
    }

    let bytes = book.to_bytes().expect("save workbook");
    let mut reopened = Workbook::from_bytes(&bytes).expect("open workbook");
    assert_eq!(reopened.date_system(), system);
    for (addr, formula, _, after) in cases {
        let cell = reopened.cell(0, a1(addr)).expect(addr);
        assert_eq!(cell.formula.as_deref(), Some(*formula), "{addr}");
        assert_eq!(cell.cached.as_ref(), Some(after), "saved {addr} {formula}");
    }
    reopened.recalculate().expect("rebuild from saved inputs");
    for (addr, formula, _, after) in cases {
        assert_eq!(
            reopened.effective_value(0, a1(addr)),
            Some(after),
            "rebuilt {addr} {formula}"
        );
    }
    // Keep the edited workbook for checks on spill followers removed during the edit.
    book
}

#[test]
fn voiced_kana_and_supplementary_characters_use_distinct_text_and_byte_offsets() {
    exercise(
        Excel1900,
        "Ａガ漢😀ｚ",
        "Ｂポ漢カｚ",
        &[
            ("B1", "ASC(A1)", text("Aｶﾞ漢😀z"), text("Bﾎﾟ漢ｶz")),
            (
                "B2",
                "EXACT(_xlfn.DBCS(B1),A1)",
                Boolean(true),
                Boolean(true),
            ),
            ("B3", "LEN(B1)", N(7.0), N(6.0)),
            ("B4", "LENB(B1)", N(8.0), N(7.0)),
            ("B5", r#"FIND("z",B1)"#, N(7.0), N(6.0)),
            ("B6", r#"FINDB("z",B1)"#, N(8.0), N(7.0)),
            ("C1", r#"SEARCH("漢?Z",B1)"#, error("#VALUE!"), N(4.0)),
            ("C2", r#"SEARCHB("漢?Z",B1)"#, N(4.0), N(4.0)),
            ("C3", "MID(B1,5,1)", error("#VALUE!"), text("ｶ")),
            // Byte five cuts through 漢. Byte six starts the next character.
            ("C4", "MIDB(B1,5,2)", text("  "), text(" ｶ")),
            (
                "C5",
                r#"REPLACEB(B1,5,2,"!")"#,
                text("Aｶﾞ ! z"),
                text("Bﾎﾟ !z"),
            ),
            ("C6", "PHONETIC(A1)", error("#N/A"), error("#N/A")),
        ],
    );
}

#[test]
fn fullwidth_records_keep_localized_amounts_numeric_until_display() {
    exercise(
        Excel1900,
        "東京／営業／１．２３４，５０",
        "京都／経理／－９，１２５",
        &[
            (
                "B1",
                r#"TEXTBEFORE(ASC(A1),"/",-1)"#,
                text("東京/営業"),
                text("京都/経理"),
            ),
            (
                "B2",
                r#"_xlfn.TEXTAFTER(ASC(A1),"/",-1)"#,
                text("1.234,50"),
                text("-9,125"),
            ),
            ("B3", r#"NUMBERVALUE(B2,",",".")"#, N(1234.5), N(-9.125)),
            (
                "B4",
                r##"TEXT(B3,"#,##0.00;(#,##0.00)")"##,
                text("1,234.50"),
                text("(9.13)"),
            ),
            (
                "B5",
                r#"TEXTJOIN("：",TRUE,B1,B4)"#,
                text("東京/営業：1,234.50"),
                text("京都/経理：(9.13)"),
            ),
            (
                "B6",
                r#"TEXTAFTER(B1,"東京/",1,0,0,0)"#,
                text("営業"),
                N(0.0),
            ),
        ],
    );
}

#[test]
fn fullwidth_timestamps_distinguish_the_phantom_day_from_a_gregorian_leap_day() {
    exercise(
        Excel1900,
        "１９００－０２－２９Ｔ１２：００",
        "２０００－０２－２９Ｔ１８：００",
        &[
            ("B1", "DATEVALUE(ASC(A1))", N(60.0), N(36585.0)),
            ("B2", "TIMEVALUE(ASC(A1))", N(0.5), N(0.75)),
            ("B3", "B1+B2", N(60.5), N(36585.75)),
            (
                "B4",
                r#"TEXT(B3,"yyyy-mm-dd hh:mm")"#,
                text("1900-02-29 12:00"),
                text("2000-02-29 18:00"),
            ),
            ("B5", "DATE(YEAR(B3),3,0)", N(60.0), N(36585.0)),
            ("B6", "DAYS(EDATE(B1,12),B1)", N(365.0), N(365.0)),
        ],
    );
}

#[test]
fn shrinking_holiday_spill_recomputes_signed_workdays_in_both_epochs() {
    for (system, offset) in [(Excel1900, 0.0), (Excel1904, 1462.0)] {
        // Wednesday through Tuesday. The first list repeats Thursday and includes
        // Saturday. The edit makes Thursday available and closes Friday and Monday.
        let book = exercise(
            system,
            "２０２４－０２－２９，２０２４－０２－２９，２０２４－０３－０２",
            "２０２４－０３－０１，２０２４－０３－０４",
            &[
                (
                    "B1",
                    r#"_xlfn.TEXTSPLIT(ASC(A1),",")"#,
                    text("2024-02-29"),
                    text("2024-03-01"),
                ),
                ("B2", "COLUMNS(B1#)", N(3.0), N(2.0)),
                (
                    "B3",
                    "DATE(2024,2,28)",
                    N(45350.0 - offset),
                    N(45350.0 - offset),
                ),
                (
                    "B4",
                    "DATE(2024,3,5)",
                    N(45356.0 - offset),
                    N(45356.0 - offset),
                ),
                ("C3", "NETWORKDAYS(B3,B4,B1#)", N(4.0), N(3.0)),
                ("C4", "NETWORKDAYS(B4,B3,B1#)", N(-4.0), N(-3.0)),
                (
                    "C5",
                    "WORKDAY(B3,1,B1#)",
                    N(45352.0 - offset),
                    N(45351.0 - offset),
                ),
                (
                    "C6",
                    "WORKDAY(B4,-1,B1#)",
                    N(45355.0 - offset),
                    N(45351.0 - offset),
                ),
                ("C7", "NETWORKDAYS.INTL(B3,B3+4,7,B1#)", N(2.0), N(3.0)),
                (
                    "C8",
                    r#"WORKDAY.INTL(B3,1,"0000110",B1#)"#,
                    N(45354.0 - offset),
                    N(45351.0 - offset),
                ),
            ],
        );
        assert_eq!(
            book.spill_range(0, a1("B1")).expect("holidays").to_a1_ref(),
            "B1:C1"
        );
        assert_eq!(book.spilled_value(0, a1("C1")), Some(&text("2024-03-04")));
        assert_eq!(book.effective_value(0, a1("D1")), None);
    }
}

#[test]
fn correcting_a_weekend_mask_restores_dates_and_dependent_text() {
    exercise(
        Excel1900,
        "１１１１１１１",
        "００００１１０",
        &[
            (
                "B1",
                "WORKDAY.INTL(DATE(2024,2,29),1,ASC(A1))",
                error("#VALUE!"),
                N(45354.0),
            ),
            (
                "B2",
                r#"TEXT(B1,"dddd, yyyy-mm-dd")"#,
                error("#VALUE!"),
                text("Sunday, 2024-03-03"),
            ),
            (
                "B3",
                "NETWORKDAYS.INTL(B1,B1,ASC(A1))",
                error("#VALUE!"),
                N(1.0),
            ),
            (
                "B4",
                "WORKDAY.INTL(B1,1,8)",
                error("#VALUE!"),
                error("#NUM!"),
            ),
        ],
    );
}
