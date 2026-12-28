//! X13 (#1087) workday boundaries and holiday dependencies in both XLSX date systems.

mod support;

use setjoin_spreadsheet::{
    CellValue::{self, Date, Error, Number, Text},
    DateSystem::{Excel1900, Excel1904},
    ExcelDate, Result, Workbook,
};
use support::a1;

fn check(book: &Workbook, expected: &[(&str, CellValue)]) {
    for (addr, value) in expected {
        let cell = book.cell(0, a1(addr)).expect(addr);
        let formula = cell.formula.as_deref().expect("formula");
        assert_eq!(
            cell.cached.as_ref(),
            Some(value),
            "{:?} {addr} {formula}",
            book.date_system()
        );
    }
}

#[test]
fn a_new_year_holiday_blocks_backward_travel_at_the_1904_epoch() -> Result<()> {
    // A holiday imported from a 1904 workbook falls on Friday, January 1 at noon.
    let holiday = ExcelDate::from_workbook_serial(0.5, true)?;
    for (system, friday, previous) in [
        (Excel1900, 1462.0, Number(1461.0)),
        (Excel1904, 0.0, Error("#NUM!".into())),
    ] {
        let mut book = Workbook::with_date_system(system);
        book.set_cell_value(0, a1("A1"), Date(holiday))?;
        for (addr, formula) in [
            ("B1", "DATE(1904,1,1)"),
            ("B2", "WORKDAY(B1+3,-1)"),
            ("B3", "WORKDAY(B1+3,-1,A1)"),
            ("B4", "WORKDAY(A1,0,A1)"),
            ("B5", "NETWORKDAYS(B1,B1+3,A1)"),
            ("B6", "NETWORKDAYS(B1+3,B1,A1)"),
        ] {
            book.set_formula(0, a1(addr), formula)?;
        }
        let expected = [
            ("B1", Number(friday)),
            ("B2", Number(friday)),
            ("B3", previous),
            ("B4", Number(friday)),
            ("B5", Number(1.0)),
            ("B6", Number(-1.0)),
        ];
        book.recalculate()?;
        check(&book, &expected);

        let mut reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        assert_eq!(reopened.date_system(), system);
        let saved = ExcelDate::from_workbook_serial(friday + 0.5, system == Excel1904)?;
        assert_eq!(reopened.effective_value(0, a1("A1")), Some(&Date(saved)));
        check(&reopened, &expected);
        reopened.recalculate()?;
        check(&reopened, &expected);
    }
    Ok(())
}

#[test]
fn february_end_only_removes_a_workday_when_it_falls_on_a_weekday() -> Result<()> {
    // Excel's phantom Wednesday, a leap Monday, a leap Tuesday and a common-year Sunday.
    for (system, year, end, day, weekday, open, closed, prior) in [
        (Excel1900, 1900, 60, 29, 3, 3, 2, 59),
        (Excel1904, 1904, 59, 29, 1, 2, 1, 56),
        (Excel1900, 2000, 36_585, 29, 2, 3, 2, 36_584),
        (Excel1904, 2100, 71_647, 28, 7, 1, 1, 71_645),
    ] {
        let mut book = Workbook::with_date_system(system);
        book.set_cell_value(0, a1("A1"), Number(f64::from(year)))?;
        for (addr, formula) in [
            ("B1", "EOMONTH(DATE(A1,2,1),0)"),
            ("B2", "DAY(B1)"),
            ("B3", "WEEKDAY(B1,2)"),
            ("B4", "NETWORKDAYS(B1-1,B1+1)"),
            ("B5", "NETWORKDAYS(B1-1,B1+1,B1)"),
            ("B6", "WORKDAY(B1+1,-1,B1)"),
        ] {
            book.set_formula(0, a1(addr), formula)?;
        }
        book.recalculate()?;
        check(
            &book,
            &[
                ("B1", Number(f64::from(end))),
                ("B2", Number(f64::from(day))),
                ("B3", Number(f64::from(weekday))),
                ("B4", Number(f64::from(open))),
                ("B5", Number(f64::from(closed))),
                ("B6", Number(f64::from(prior))),
            ],
        );
    }
    Ok(())
}

#[test]
fn cross_sheet_holiday_errors_and_corrections_reach_both_work_calendars() -> Result<()> {
    for (system, march_first) in [(Excel1900, 45_352.0), (Excel1904, 43_890.0)] {
        let mut book = Workbook::with_date_system(system);
        let holidays = book.add_sheet("Holidays")?;
        // Both endpoints are closed. Leave A3 blank and repeat leap day at noon.
        for (addr, formula) in [
            ("A1", "DATE(2024,3,4)"),
            ("A2", "DATE(2024,2,29)+0.5"),
            ("A4", "DATE(2024,2,28)"),
            ("A5", "DATEVALUE(B1)"),
        ] {
            book.set_formula(holidays, a1(addr), formula)?;
        }
        for (addr, formula) in [
            ("A1", "DATE(2024,2,28)"),
            ("A2", "DATE(2024,3,4)"),
            ("B1", "NETWORKDAYS(A1,A2,Holidays!A1:A5)"),
            ("B2", "WORKDAY(A1,1,Holidays!A1:A5)"),
            ("B3", "WORKDAY(A2,-1,Holidays!A1:A5)"),
            ("B4", "NETWORKDAYS.INTL(A2,A1,7,Holidays!A1:A5)"),
            ("B5", r#"WORKDAY.INTL(A1,1,"0000110",Holidays!A1:A5)"#),
            ("B6", "DAYS(B2,B3)"),
        ] {
            book.set_formula(0, a1(addr), formula)?;
        }

        // Friday is the only open day on the default calendar. With a Friday/Saturday
        // weekend the only open day is Sunday, March 3.
        book.set_cell_value(holidays, a1("B1"), Text("2024-02-29".into()))?;
        book.recalculate()?;
        check(
            &book,
            &[
                ("B1", Number(1.0)),
                ("B2", Number(march_first)),
                ("B3", Number(march_first)),
                ("B4", Number(-1.0)),
                ("B5", Number(march_first + 2.0)),
                ("B6", Number(0.0)),
            ],
        );

        book.set_cell_value(holidays, a1("B1"), Text("2023-02-29".into()))?;
        let report = book.recalculate_incremental()?;
        assert!(!report.has_cycles());
        assert_eq!(
            book.effective_value(holidays, a1("A5")),
            Some(&Error("#VALUE!".into()))
        );
        for addr in ["B1", "B2", "B3", "B4", "B5", "B6"] {
            check(&book, &[(addr, Error("#VALUE!".into()))]);
        }

        // Closing Friday pushes the two default shifts outside the interval.
        book.set_cell_value(holidays, a1("B1"), Text("2024-03-01".into()))?;
        book.recalculate_incremental()?;
        check(
            &book,
            &[
                ("B1", Number(0.0)),
                ("B2", Number(march_first + 4.0)),
                ("B3", Number(march_first - 3.0)),
                ("B4", Number(-1.0)),
                ("B5", Number(march_first + 2.0)),
                ("B6", Number(7.0)),
            ],
        );
    }
    Ok(())
}
