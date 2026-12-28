//! X13 (#1087) date serials and work calendars across XLSX saves and edits.

mod support;

use setjoin_spreadsheet::{
    CellValue::{self, Date, Error, Number},
    DateSystem::{Excel1900, Excel1904},
    ExcelDate, Workbook,
};
use support::a1;

fn calculate_and_reopen(mut book: Workbook, cases: &[(&str, &str, CellValue)]) -> Workbook {
    for &(addr, formula, _) in cases {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    let check = |book: &Workbook, stage: &str| {
        for (addr, formula, expected) in cases {
            let cell = book.cell(0, a1(addr)).expect(addr);
            assert_eq!(cell.formula.as_deref(), Some(*formula), "{stage} {addr}");
            assert_eq!(
                cell.cached.as_ref(),
                Some(expected),
                "{stage} {:?} {addr} {formula}",
                book.date_system()
            );
        }
    };

    book.recalculate().expect("calculate formulas");
    check(&book, "initial");
    let bytes = book.to_bytes().expect("save XLSX");
    let mut reopened = Workbook::from_bytes(&bytes).expect("open XLSX");
    assert_eq!(reopened.date_system(), book.date_system());
    check(&reopened, "saved");
    reopened.recalculate().expect("rebuild from saved inputs");
    check(&reopened, "rebuilt");
    reopened
}

#[test]
fn serial_sixty_at_noon_depends_on_the_workbook_epoch() {
    for (system, year, month, day, weekday, civil) in [
        (Excel1900, 1900.0, 2.0, 29.0, 3.0, None),
        (Excel1904, 1904.0, 3.0, 1.0, 2.0, Some((1904, 3, 1))),
    ] {
        let mut book = Workbook::with_date_system(system);
        let noon = ExcelDate::from_serial(60.5).expect("raw serial");
        book.set_cell_value(0, a1("A1"), Date(noon)).expect("date");
        let reopened = calculate_and_reopen(
            book,
            &[
                ("B1", "YEAR(A1)", Number(year)),
                ("B2", "MONTH(A1)", Number(month)),
                ("B3", "DAY(A1)", Number(day)),
                ("B4", "HOUR(A1)", Number(12.0)),
                ("B5", "WEEKDAY(A1,2)", Number(weekday)),
                ("B6", "DATE(B1,B2,B3)", Number(60.0)),
                ("B7", "WORKDAY(59,1)", Number(60.0)),
                ("B8", "WORKDAY(59,1,A1)", Number(61.0)),
                ("B9", "NETWORKDAYS(59,61,A1)", Number(2.0)),
            ],
        );
        // The worksheet can name the phantom day even though it has no civil date.
        let Some(Date(saved)) = reopened.effective_value(0, a1("A1")) else {
            panic!("expected a date-formatted literal in {system:?}");
        };
        assert_eq!(saved.serial(), 60.5);
        assert_eq!(saved.to_ymd(), civil);
    }
}

#[test]
fn century_years_distinguish_date_normalization_from_strict_parsing() {
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A1"), Number(2000.0))
        .expect("year");
    let mut book = calculate_and_reopen(
        book,
        &[
            ("B1", "DATE(A1,2,29)", Number(36_585.0)),
            ("B2", r#"DATEVALUE(A1&"-02-29")"#, Number(36_585.0)),
            ("B3", "EOMONTH(DATE(A1,1,1),1)", Number(36_585.0)),
            ("B4", "EDATE(DATE(A1,3,31),-1)", Number(36_585.0)),
            ("B5", "DAYS(DATE(A1,3,1),DATE(A1,2,28))", Number(2.0)),
            ("B6", "WORKDAY(B2,1)", Number(36_586.0)),
        ],
    );

    // In 2100 DATE rolls into March, while DATEVALUE rejects February 29.
    // Changing to 2400 must also clear the error in the dependent WORKDAY.
    for (year, results) in [
        (
            2100.0,
            [
                ("B1", Number(73_110.0)),
                ("B2", Error("#VALUE!".into())),
                ("B3", Number(73_109.0)),
                ("B4", Number(73_109.0)),
                ("B5", Number(1.0)),
                ("B6", Error("#VALUE!".into())),
            ],
        ),
        (
            2400.0,
            [
                ("B1", Number(182_682.0)),
                ("B2", Number(182_682.0)),
                ("B3", Number(182_682.0)),
                ("B4", Number(182_682.0)),
                ("B5", Number(2.0)),
                ("B6", Number(182_683.0)),
            ],
        ),
    ] {
        book.set_cell_value(0, a1("A1"), Number(year))
            .expect("edit year");
        book.recalculate_incremental().expect("recalculate year");
        for (addr, expected) in results {
            assert_eq!(
                book.effective_value(0, a1(addr)),
                Some(&expected),
                "{year} {addr}"
            );
        }
    }
}

#[test]
fn filling_a_holiday_gap_moves_signed_shifts_on_a_tuesday_thursday_schedule() {
    for (system, offset) in [(Excel1900, 0.0), (Excel1904, 1462.0)] {
        let mut book = Workbook::with_date_system(system);
        for (addr, month, day, hour) in [
            ("A1", 2, 28, 0),
            ("A2", 3, 7, 0),
            ("B1", 2, 29, 12),
            ("B2", 3, 2, 0),
            ("B4", 2, 29, 0),
        ] {
            let date = ExcelDate::from_ymd_hms(2024, month, day, hour, 0, 0).expect("date");
            book.set_cell_value(0, a1(addr), Date(date)).expect(addr);
        }
        // The leap day appears twice and March 2 is a Saturday. Only March 5
        // and March 7 are open on the Tuesday/Thursday calendar.
        let mut book = calculate_and_reopen(
            book,
            &[
                ("C1", "NETWORKDAYS(A1,A2,B1:B4)", Number(6.0)),
                ("C2", "WORKDAY(A1,3,B1:B4)", Number(45_356.0 - offset)),
                (
                    "C3",
                    r#"NETWORKDAYS.INTL(A2,A1,"1010111",B1:B4)"#,
                    Number(-2.0),
                ),
                (
                    "C4",
                    r#"WORKDAY.INTL(A1,1,"1010111",B1:B4)"#,
                    Number(45_356.0 - offset),
                ),
                (
                    "C5",
                    r#"WORKDAY.INTL(A2,-1,"1010111",B1:B4)"#,
                    Number(45_356.0 - offset),
                ),
                ("C6", "DAYS(C4,C5)", Number(0.0)),
            ],
        );
        let holiday = ExcelDate::from_ymd(2024, 3, 5).expect("Tuesday");
        book.set_cell_value(0, a1("B3"), Date(holiday))
            .expect("close Tuesday");
        book.recalculate_incremental()
            .expect("recalculate holidays");
        for (addr, expected) in [
            ("C1", 5.0),
            ("C2", 45_357.0 - offset), // Wednesday, March 6
            ("C3", -1.0),
            ("C4", 45_358.0 - offset), // Thursday, March 7
            ("C5", 45_349.0 - offset), // Tuesday, February 27
            ("C6", 9.0),
        ] {
            assert_eq!(
                book.effective_value(0, a1(addr)),
                Some(&Number(expected)),
                "{system:?} {addr}"
            );
        }
    }
}

#[test]
fn blocking_the_last_reachable_workday_returns_a_numeric_error() {
    for (system, last) in [(Excel1900, 2_958_465.0), (Excel1904, 2_957_003.0)] {
        calculate_and_reopen(
            Workbook::with_date_system(system),
            &[
                ("A1", "DATE(9999,12,31)", Number(last)),
                ("A2", "WORKDAY(A1-1,1)", Number(last)),
                ("A3", "WORKDAY(A1-1,1,A1)", Error("#NUM!".into())),
                ("A4", r#"WORKDAY.INTL(1,-1,"0000000")"#, Number(0.0)),
                (
                    "A5",
                    r#"WORKDAY.INTL(1,-1,"0000000",0)"#,
                    Error("#NUM!".into()),
                ),
            ],
        );
    }
}
