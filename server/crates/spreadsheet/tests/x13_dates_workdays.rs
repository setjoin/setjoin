//! Synthetic X13 cases. Expected serials and clock samples are independent of
//! the formula evaluator. No native Office process or wall clock is required.
mod support;

use setjoin_spreadsheet::{CellValue, DateSystem, ExcelDate, Workbook};
use support::{a1, replace_part_text};

const SYSTEMS: [DateSystem; 2] = [DateSystem::Excel1900, DateSystem::Excel1904];

fn offset(system: DateSystem) -> f64 {
    match system {
        DateSystem::Excel1900 => 0.0,
        DateSystem::Excel1904 => 1462.0,
    }
}

fn cached(book: &Workbook, addr: &str) -> CellValue {
    book.cell(0, a1(addr)).unwrap().cached.clone().unwrap()
}

fn number(book: &Workbook, addr: &str, expected: f64, formula: &str) {
    let value = cached(book, addr);
    let CellValue::Number(actual) = value else {
        panic!("{formula} returned {value:?} instead of {expected}");
    };
    let tolerance = if expected.fract() == 0.0 { 0.0 } else { 1e-10 };
    assert!(
        (actual - expected).abs() <= tolerance,
        "{formula} = {actual}, expected {expected} in {:?}",
        book.date_system()
    );
}

fn sample(edited: bool) -> ExcelDate {
    if edited {
        ExcelDate::from_ymd_hms(2025, 1, 1, 18, 0, 1).unwrap()
    } else {
        ExcelDate::from_ymd_hms(2024, 2, 29, 12, 34, 56).unwrap()
    }
}

fn inputs(book: &mut Workbook, edited: bool) {
    let clock = sample(edited);
    book.set_local_clock(Some(clock));
    let serial = clock.serial() - offset(book.date_system());
    book.set_cell_value(
        0,
        a1("A1"),
        CellValue::Date(ExcelDate::from_serial(serial).unwrap()),
    )
    .unwrap();
    let text = if edited {
        "2025-01-01 18:00:01"
    } else {
        "2024-02-29 12:34:56"
    };
    book.set_cell_value(0, a1("A2"), CellValue::Text(text.into()))
        .unwrap();
}

// Each row supplies a normal case, an edited result and an independent
// error case. B and C are both checked after restoring the poisoned file.
fn matrix(system: DateSystem) -> [(&'static str, f64, f64, &'static str, &'static str); 25] {
    let a = 45351.0 - offset(system);
    let b = 45658.0 - offset(system);
    let t = 45296.0 / 86400.0;
    let u = 64801.0 / 86400.0;
    let num = "#NUM!";
    let val = "#VALUE!";
    [
        ("NETWORKDAYS(A1,A1+3)", 2., 3., "NETWORKDAYS(-1,1)", num),
        (
            "NETWORKDAYS.INTL(A1,A1+3,11)",
            3.,
            4.,
            "NETWORKDAYS.INTL(1,2,8)",
            num,
        ),
        ("WORKDAY(A1,2)", a + 4., b + 2., "WORKDAY(0,-1)", num),
        (
            "WORKDAY.INTL(A1,2,7)",
            a + 4.,
            b + 4.,
            "WORKDAY.INTL(1,2,\"1111111\")",
            val,
        ),
        ("WEEKDAY(A1,2)", 4., 3., "WEEKDAY(1,21)", num),
        ("WEEKNUM(A1)", 9., 1., "WEEKNUM(1,3)", num),
        ("ISOWEEKNUM(A1)", 9., 1., "ISOWEEKNUM(-1)", num),
        (
            "DATEDIF(DATE(2024,1,1),A1,\"D\")",
            59.,
            366.,
            "DATEDIF(2,1,\"D\")",
            num,
        ),
        ("DAYS(A1,DATE(2024,1,1))", 59., 366., "DAYS(1,2958466)", num),
        (
            "DAYS360(DATE(2024,1,1),A1)",
            58.,
            360.,
            "DAYS360(1,2,\"?\")",
            val,
        ),
        ("EDATE(A1,1)", a + 29., b + 31., "EDATE(0,-1)", num),
        ("EOMONTH(A1,0)", a, b + 30., "EOMONTH(1,1E99)", num),
        (
            "YEARFRAC(DATE(2024,1,1),A1,1)",
            59. / 366.,
            1.,
            "YEARFRAC(1,2,5)",
            num,
        ),
        ("HOUR(A1)", 12., 18., "HOUR(-0.1)", num),
        ("MINUTE(A1)", 34., 0., "MINUTE(2958466)", num),
        ("NOW()", a + t, b + u, "NOW(1)", val),
        ("SECOND(A1)", 56., 1., "SECOND(-1)", num),
        (
            "TIME(HOUR(A1),MINUTE(A1),SECOND(A1))",
            t,
            u,
            "TIME(10000000,0,0)",
            num,
        ),
        ("TIMEVALUE(A2)", t, u, "TIMEVALUE(\"24:00\")", val),
        ("TODAY()", a, b, "TODAY(1)", val),
        (
            "DATE(YEAR(A1),MONTH(A1),DAY(A1))",
            a,
            b,
            "DATE(-1,1,1)",
            num,
        ),
        ("DATEVALUE(A2)", a, b, "DATEVALUE(\"2023-02-29\")", val),
        ("DAY(A1)", 29., 1., "DAY(-1)", num),
        ("MONTH(A1)", 2., 1., "MONTH(2958466)", num),
        ("YEAR(A1)", 2024., 2025., "YEAR(-1)", num),
    ]
}

fn verify(book: &Workbook, system: DateSystem, edited: bool) {
    assert_eq!(book.date_system(), system);
    for (i, (formula, a, b, bad, error)) in matrix(system).iter().enumerate() {
        number(
            book,
            &format!("B{}", i + 1),
            if edited { *b } else { *a },
            formula,
        );
        assert_eq!(
            cached(book, &format!("C{}", i + 1)),
            CellValue::Error(error.to_string()),
            "{bad}"
        );
    }
}

#[test]
fn all_functions_clean_poisoned_edited_full_and_reopened() {
    for system in SYSTEMS {
        let mut clean = Workbook::with_date_system(system);
        inputs(&mut clean, false);
        for (i, (formula, _, _, bad, _)) in matrix(system).iter().enumerate() {
            clean
                .set_formula(0, a1(&format!("B{}", i + 1)), formula)
                .unwrap();
            clean
                .set_formula(0, a1(&format!("C{}", i + 1)), bad)
                .unwrap();
        }
        assert_eq!(clean.recalculate().unwrap().recalculated, 50);
        verify(&clean, system, false);
        let bytes = clean.to_bytes().unwrap();
        let poisoned = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", |xml| {
            let mut pieces = xml.split("</f><v>");
            let mut result = pieces.next().unwrap().to_owned();
            for piece in pieces {
                result.push_str("</f><v>-777");
                result.push_str(&piece[piece.find("</v>").unwrap()..]);
            }
            result.replace(" t=\"e\"", "")
        });
        let mut imported = Workbook::from_bytes(&poisoned).unwrap();
        for i in 1..=25 {
            for col in ["B", "C"] {
                assert_eq!(
                    cached(&imported, &format!("{col}{i}")),
                    CellValue::Number(-777.)
                );
            }
        }
        imported.set_local_clock(Some(sample(false)));
        assert_eq!(imported.recalculate_incremental().unwrap().recalculated, 50);
        verify(&imported, system, false);
        for book in [&mut clean, &mut imported] {
            inputs(book, true);
            let report = book.recalculate_incremental().unwrap();
            assert_eq!(report.recalculated, 27); // 25 normal and two malformed clock calls
            verify(book, system, true);
            book.recalculate().unwrap();
            verify(book, system, true);
            let saved = book.to_bytes().unwrap();
            let mut reopened = Workbook::from_bytes(&saved).unwrap();
            verify(&reopened, system, true);
            reopened.set_local_clock(Some(sample(true)));
            reopened.recalculate_incremental().unwrap();
            verify(&reopened, system, true);
        }
    }
}

fn check(system: DateSystem, cases: &[(&str, f64)], errors: &[(&str, &str)]) {
    let mut book = Workbook::with_date_system(system);
    for (i, formula) in cases
        .iter()
        .map(|x| x.0)
        .chain(errors.iter().map(|x| x.0))
        .enumerate()
    {
        book.set_formula(0, a1(&format!("B{}", i + 1)), formula)
            .unwrap();
    }
    book.recalculate().unwrap();
    for (i, (formula, value)) in cases.iter().enumerate() {
        number(&book, &format!("B{}", i + 1), *value, formula);
    }
    for (i, (formula, error)) in errors.iter().enumerate() {
        assert_eq!(
            cached(&book, &format!("B{}", cases.len() + i + 1)),
            CellValue::Error(error.to_string()),
            "{formula}"
        );
    }
}

#[test]
fn epochs_phantom_day_normalization_and_last_serial() {
    check(
        DateSystem::Excel1900,
        &[
            ("DATE(0,1,0)", 0.),
            ("YEAR(0)", 1900.),
            ("MONTH(0)", 1.),
            ("DAY(0)", 0.),
            ("DATE(1900,2,29)", 60.),
            ("DATE(1900,3,0)", 60.),
            ("DATEVALUE(\"1900-02-29\")", 60.),
            ("YEAR(60)", 1900.),
            ("MONTH(60)", 2.),
            ("DAY(60.5)", 29.),
            ("EDATE(31,1)", 60.),
            ("EOMONTH(59,0)", 60.),
            ("DAYS(61,59)", 2.),
            ("WEEKDAY(1)", 1.),
            ("WEEKDAY(60)", 4.),
            ("WEEKDAY(61)", 5.),
            ("NETWORKDAYS(59,61)", 3.),
            ("WORKDAY(59,2)", 61.),
            ("DATE(1904,1,1)", 1462.),
            ("DATE(100,2,29)", 36585.),
        ],
        &[("DATE(1900,0,30)", "#NUM!")],
    );
    check(
        DateSystem::Excel1904,
        &[
            ("DATE(1904,1,1)", 0.),
            ("DAY(0)", 1.),
            ("MONTH(0)", 1.),
            ("YEAR(0)", 1904.),
            ("WEEKDAY(0,2)", 5.),
            ("WORKDAY(0,1)", 3.),
            ("DAY(59)", 29.),
            ("MONTH(60)", 3.),
            ("DAY(60)", 1.),
            ("DATEVALUE(\"1904-02-29\")", 59.),
        ],
        &[
            ("DATE(1900,2,29)", "#NUM!"),
            ("DATEVALUE(\"1903-12-31\")", "#NUM!"),
            ("YEAR(2957004)", "#NUM!"),
        ],
    );
    for system in SYSTEMS {
        let max = 2958465. - offset(system);
        check(
            system,
            &[
                ("DATE(9999,12,31)", max),
                ("EOMONTH(DATE(9999,12,1),0)", max),
                ("YEAR(DATE(9999,12,31)+0.99)", 9999.),
                ("DATE(2023,14,29)", 45351. - offset(system)),
                ("DATE(2024,4,-31)", 45351. - offset(system)),
                ("DATEVALUE(\"2/29/2000\")", 36585. - offset(system)),
                ("DATEVALUE(\"29-Feb-2000\")", 36585. - offset(system)),
                (
                    "DATEVALUE(\"February 29, 2000 6:30 PM\")",
                    36585. - offset(system),
                ),
                ("DATEVALUE(\"2024/6/15\")", 45458. - offset(system)),
                ("MONTH(\"2024-06-15\")", 6.),
                ("EDATE(DATE(2024,3,31),-1.9)", 45351. - offset(system)),
                ("EOMONTH(DATE(2024,1,1),-1)", 45291. - offset(system)),
                ("DAYS(\"2023-12-31\",\"2024-01-01\")", -1.),
                (
                    "DAY(\"2.99\")",
                    if system == DateSystem::Excel1900 {
                        2.
                    } else {
                        3.
                    },
                ),
            ],
            &[
                ("DATE(10000,1,1)", "#NUM!"),
                ("DATE(9999,12,32)", "#NUM!"),
                ("DATE(1,1E100,1)", "#NUM!"),
                ("DATE(2024,1)", "#VALUE!"),
                ("DATEVALUE(\"2024-13-30\")", "#VALUE!"),
                ("DATEVALUE(\"2024-2-1-2\")", "#VALUE!"),
                ("DATEVALUE(\"12:34\")", "#VALUE!"),
                ("DATEVALUE(\"04/05/06\")", "#VALUE!"),
                ("DATEVALUE(\"29-Foo-2000\")", "#VALUE!"),
                ("DATEVALUE(\"2000-xx-29\")", "#VALUE!"),
                ("DATEVALUE(\"2000-002-29\")", "#VALUE!"),
                ("DATEVALUE(\"bad\")", "#VALUE!"),
                ("DATEVALUE(\"2024-01-01T99:00\")", "#VALUE!"),
                ("DATEVALUE(#N/A)", "#N/A"),
                ("EDATE(1,9999999)", "#NUM!"),
                ("EOMONTH(DATE(9999,12,31),1)", "#NUM!"),
                ("WORKDAY(DATE(9999,12,31),1)", "#NUM!"),
                ("YEAR({1,2})", "#VALUE!"),
            ],
        );
    }
}

#[test]
fn weeks_day_counts_and_all_bases() {
    for system in SYSTEMS {
        check(
            system,
            &[
                ("WEEKNUM(DATE(2021,1,1),2)", 1.),
                ("WEEKNUM(DATE(2021,1,1),21)", 53.),
                ("ISOWEEKNUM(DATE(2021,1,4))", 1.),
                ("_xlfn.ISOWEEKNUM(DATE(2024,12,30))", 1.),
                ("ISOWEEKNUM(DATE(2020,12,31))", 53.),
                ("WEEKDAY(DATE(2024,6,15),3)", 5.),
                ("WEEKDAY(DATE(2024,6,15),16)", 1.),
                ("WEEKDAY(DATE(2024,6,15),17)", 7.),
                ("WEEKNUM(DATE(2024,1,7),11)", 1.),
                ("WEEKNUM(DATE(2024,1,7),17)", 2.),
                ("DATEDIF(\"2020-02-29\",\"2021-02-28\",\"y\")", 0.),
                ("DATEDIF(\"2020-02-29\",\"2024-02-29\",\"Y\")", 4.),
                ("DATEDIF(\"2020-02-29\",\"2021-02-28\",\"M\")", 11.),
                ("DATEDIF(\"2020-12-31\",\"2024-02-29\",\"YM\")", 1.),
                ("DATEDIF(\"2020-12-31\",\"2024-02-29\",\"YD\")", 60.),
                ("DATEDIF(\"2020-12-31\",\"2024-02-29\",\"MD\")", 29.),
                ("DATEDIF(\"2020-12-15\",\"2024-02-29\",\"MD\")", 14.),
                ("DAYS360(\"2024-02-29\",\"2024-03-31\")", 30.),
                ("DAYS360(\"2024-02-29\",\"2024-02-29\")", 0.),
                ("YEARFRAC(\"2023-02-28\",\"2024-02-29\",0)", 1.),
                ("DAYS360(\"2024-02-29\",\"2024-03-31\",TRUE)", 31.),
                ("DAYS360(\"2024-01-15\",\"2024-01-31\")", 16.),
                ("YEARFRAC(\"2024-01-31\",\"2024-03-31\")", 1. / 6.),
                ("YEARFRAC(\"2023-01-01\",\"2024-01-01\",1)", 1.),
                ("YEARFRAC(\"2023-03-01\",\"2024-03-01\",1)", 1.),
                (
                    "YEARFRAC(\"2024-01-01\",\"2022-01-01\",1)",
                    730. * 3. / 1096.,
                ),
                ("YEARFRAC(\"2024-02-29\",\"2024-03-31\",2)", 31. / 360.),
                ("YEARFRAC(\"2024-03-31\",\"2024-02-29\",3)", 31. / 365.),
                ("YEARFRAC(\"2024-02-29\",\"2024-03-31\",4)", 31. / 360.),
            ],
            &[
                ("DATEDIF(1,2,\"Q\")", "#NUM!"),
                ("WEEKNUM(1,10)", "#NUM!"),
                ("ISOWEEKNUM(2958466)", "#NUM!"),
                ("DAYS360(-1,1)", "#NUM!"),
                ("YEARFRAC(1,1,-1)", "#NUM!"),
                ("DAYS(#REF!,1)", "#REF!"),
            ],
        );
    }
}

#[test]
fn bounded_workdays_masks_ranges_arrays_and_reversed_spans() {
    for system in SYSTEMS {
        let mon = 45292. - offset(system);
        check(system,&[
            ("NETWORKDAYS(\"2024-01-07\",\"2024-01-01\")",-5.),
            ("NETWORKDAYS(\"2024-01-06\",\"2024-01-06\")",0.),
            ("NETWORKDAYS(1,7)",5.),
            ("NETWORKDAYS.INTL(1,7,\"0000000\")",7.),
            ("NETWORKDAYS.INTL(1,7,\"1111110\")",1.),
            ("NETWORKDAYS.INTL(1,7,17)",6.),
            ("NETWORKDAYS.INTL(1,7,2)",5.),
            ("NETWORKDAYS.INTL(1,7,\"0000011\")",5.),
            ("WORKDAY(\"2024-01-06\",0)",mon+5.),
            ("WORKDAY(\"2024-01-06\",1)",mon+7.),
            ("WORKDAY(\"2024-01-01\",-1.9)",mon-3.),
            ("WORKDAY.INTL(\"2024-01-01\",-1,\"0000000\")",mon-1.),
            ("_xlfn.WORKDAY.INTL(\"2024-01-01\",1,12)",mon+1.),
            ("WORKDAY.INTL(\"2024-01-03\",-2,1,{\"2024-01-02\";\"2024-01-01\"})",mon-4.),
            ("WORKDAY.INTL(0,2900000,\"0000000\")",2900000.),
            ("NETWORKDAYS.INTL(0,2900000,\"0000000\")",2900001.),
            ("WORKDAY.INTL(0,1,\"0000000\",A1:A65536)",1.),
            ("NETWORKDAYS(\"2024-01-01\",\"2024-01-07\",{\"2024-01-02\",\"2024-01-02\";\"2024-01-06\",\"2024-01-05\"})",3.),
        ],&[
            ("NETWORKDAYS.INTL(1,2,\"1111111\")","#VALUE!"),
            ("WORKDAY.INTL(1,2,\"00000X1\")","#VALUE!"),
            ("WORKDAY.INTL(1,2,\"000000\")","#VALUE!"),
            ("WORKDAY.INTL(1,2,0)","#NUM!"),
            ("NETWORKDAYS(1,2,A:A)","#NUM!"),
            ("WORKDAY(1,2,C1:D32769)","#NUM!"),
            ("WORKDAY(1,9999999)","#NUM!"),
            ("WORKDAY.INTL(0,1000000,\"1111110\")","#NUM!"),
            ("WORKDAY(1,-1E99)","#NUM!"),
            ("NETWORKDAYS(1,2,{-1})","#NUM!"),
            ("NETWORKDAYS.INTL(1,2,1,{1,#DIV/0!})","#DIV/0!"),
            ("WORKDAY(1,1,\"?\")","#VALUE!"),
        ]);
        let mut book = Workbook::with_date_system(system);
        for (cell, value) in [("A1", mon + 1.), ("A2", mon + 1.75), ("A4", mon + 5.)] {
            book.set_cell_value(0, a1(cell), CellValue::Number(value))
                .unwrap();
        }
        book.set_formula(
            0,
            a1("B1"),
            "NETWORKDAYS.INTL(DATE(2024,1,1),DATE(2024,1,7),,A1:A4)",
        )
        .unwrap();
        book.set_number_format(0, a1("A3"), "yyyy-mm-dd").unwrap();
        book.set_formula(0, a1("B2"), "WORKDAY(DATE(2024,1,1),1,A1:A4)")
            .unwrap();
        book.set_formula(0, a1("B3"), "WORKDAY(DATE(2024,1,1),1,A1)")
            .unwrap();
        book.recalculate().unwrap();
        number(&book, "B1", 4., "deduplicated holiday");
        number(&book, "B2", mon + 2., "skip holiday");
        number(&book, "B3", mon + 2., "scalar holiday");
        book.set_cell_value(0, a1("A3"), CellValue::Number(mon + 2.))
            .unwrap();
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 2);
        number(&book, "B1", 3., "edited holiday");
        number(&book, "B2", mon + 3., "two holidays");
    }
}

#[test]
fn time_parsing_wrap_and_rounding() {
    for system in SYSTEMS {
        check(
            system,
            &[
                ("TIME(24,0,0)", 0.),
                ("TIME(23,59,59)", 86399. / 86400.),
                ("TIME(0,90,0)", 1.5 / 24.),
                ("TIME(1,-30,0)", 0.5 / 24.),
                ("TIMEVALUE(\"12:00 am\")", 0.),
                ("TIMEVALUE(\"12:00 PM\")", 0.5),
                ("TIMEVALUE(\"1:02:03.5 pm\")", 46923.5 / 86400.),
                ("HOUR(\"2024-02-29T23:59:59\")", 23.),
                ("MINUTE(\"11:59 PM\")", 59.),
                ("SECOND(\"23:59:59.9\")", 0.),
                ("HOUR(0)", 0.),
                ("SECOND(0)", 0.),
            ],
            &[
                ("TIME(-1,0,0)", "#NUM!"),
                ("TIME(0,32768,0)", "#NUM!"),
                ("TIMEVALUE(\"13:00PM\")", "#VALUE!"),
                ("TIMEVALUE(\"2024-06-15\")", "#VALUE!"),
                ("TIMEVALUE(\"12:60\")", "#VALUE!"),
                ("TIMEVALUE(\"00:00:60\")", "#VALUE!"),
                ("TIMEVALUE(\"12:01:02:03\")", "#VALUE!"),
                ("TIMEVALUE(\"12:01:02.z\")", "#VALUE!"),
                ("TIMEVALUE(\"12:01:.5\")", "#VALUE!"),
                ("HOUR(\"noon\")", "#VALUE!"),
                ("MINUTE(#REF!)", "#REF!"),
                ("SECOND(2958466)", "#NUM!"),
            ],
        );
    }
}

#[test]
fn clock_is_volatile_through_names_and_dependents_without_edits() {
    for system in SYSTEMS {
        let mut book = Workbook::with_date_system(system);
        book.set_defined_name("ClockReading", "nOw()").unwrap();
        for (cell, formula) in [
            ("A1", "ClockReading"),
            ("A2", "ClockReading-tOdAy()"),
            ("A3", "YEAR(A1)"),
            ("A4", "DATE(2020,1,1)"),
            ("A5", "_xlfn.TODAY()"),
            ("A6", "NOW()-NOW()"),
        ] {
            book.set_formula(0, a1(cell), formula).unwrap();
        }
        book.set_local_clock(Some(
            ExcelDate::from_ymd_hms(2024, 12, 31, 23, 59, 59).unwrap(),
        ));
        book.recalculate().unwrap();
        number(
            &book,
            "A1",
            45658. - offset(system) - 1. / 86400.,
            "before midnight",
        );
        number(&book, "A2", 86399. / 86400., "fraction");
        number(&book, "A3", 2024., "year");
        number(&book, "A5", 45657. - offset(system), "day");
        book.set_local_clock(Some(ExcelDate::from_ymd(2025, 1, 1).unwrap()));
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 5);
        number(&book, "A1", 45658. - offset(system), "midnight");
        number(&book, "A2", 0., "fraction");
        number(&book, "A3", 2025., "new year");
        number(&book, "A5", 45658. - offset(system), "new day");
        book.set_local_clock(Some(ExcelDate::from_serial(-1.).unwrap()));
        book.recalculate_incremental().unwrap();
        assert_eq!(cached(&book, "A1"), CellValue::Error("#NUM!".into()));
        assert_eq!(cached(&book, "A5"), CellValue::Error("#NUM!".into()));
        book.set_local_clock(None);
        book.recalculate_incremental().unwrap();
        number(&book, "A6", 0., "one sample per pass");
    }
}

#[test]
fn every_weekend_code_and_mask_agree_on_each_day_and_signed_shift() {
    let codes = [
        (1, "0000011"),
        (2, "1000001"),
        (3, "1100000"),
        (4, "0110000"),
        (5, "0011000"),
        (6, "0001100"),
        (7, "0000110"),
        (11, "0000001"),
        (12, "1000000"),
        (13, "0100000"),
        (14, "0010000"),
        (15, "0001000"),
        (16, "0000100"),
        (17, "0000010"),
    ];
    for system in SYSTEMS {
        let monday = 45292. - offset(system); // 2024-01-01
        let mut book = Workbook::with_date_system(system);
        let mut expected = Vec::new();
        for (code, mask) in codes {
            for option in [code.to_string(), format!("\"{mask}\"")] {
                for (day, bit) in mask.bytes().enumerate() {
                    let serial = monday + day as f64;
                    expected.push((
                        format!("NETWORKDAYS.INTL({serial},{serial},{option})"),
                        f64::from(bit == b'0'),
                    ));
                }
                for shift in [-11_i32, 11] {
                    // Independent day-by-day oracle over three weeks.
                    let delta = (1..=21)
                        .map(|i| i * shift.signum())
                        .filter(|d| mask.as_bytes()[d.rem_euclid(7) as usize] == b'0')
                        .nth(10)
                        .unwrap();
                    expected.push((
                        format!("WORKDAY.INTL({monday},{shift},{option})"),
                        monday + f64::from(delta),
                    ));
                }
            }
        }
        for (row, (formula, _)) in expected.iter().enumerate() {
            book.set_formula(0, a1(&format!("A{}", row + 1)), formula)
                .unwrap();
        }
        book.recalculate().unwrap();
        for (row, (formula, value)) in expected.iter().enumerate() {
            number(&book, &format!("A{}", row + 1), *value, formula);
        }
    }
}
