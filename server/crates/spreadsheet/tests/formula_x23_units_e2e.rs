//! X23 (#1097) signed words, 48-bit operations and unit conversions.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::a1;
use CellValue::{Error, Number, Text};

fn eval(formula: &str) -> CellValue {
    let mut book = Workbook::new();
    book.set_formula(0, a1("B1"), formula).expect(formula);
    book.evaluate_cell(0, a1("B1")).expect(formula)
}

fn check(formula: &str, expected: CellValue) {
    assert_eq!(eval(formula), expected, "{formula}");
}

#[test]
fn decimal_truncation_precedes_signed_word_bounds() {
    for (base, min, max, negative, positive) in [
        ("BIN", -512_i64, 511_i64, "1000000000", "0111111111"),
        ("OCT", -536_870_912, 536_870_911, "4000000000", "3777777777"),
        (
            "HEX",
            -549_755_813_888,
            549_755_813_887,
            "8000000000",
            "7FFFFFFFFF",
        ),
    ] {
        for (value, digits) in [(min, negative), (max, positive)] {
            let encoded = format!("DEC2{base}({value}.75,10.9)");
            check(&encoded, Text(digits.into()));
            check(&format!("{base}2DEC({encoded})"), Number(value as f64));
        }
        for outside in [min - 1, max + 1] {
            check(&format!("DEC2{base}({outside})"), Error("#NUM!".into()));
        }
        check(
            &format!(r#"{base}2DEC("0{positive}")"#),
            Error("#NUM!".into()),
        );
    }
}

#[test]
fn narrowing_checks_the_signed_value_before_padding() {
    for (formula, digits) in [
        (r#"HEX2BIN("fffffffe00",1)"#, "1000000000"),
        (r#"OCT2BIN("777",9)"#, "111111111"),
        (r#"BIN2OCT("1000000000",0)"#, "7777777000"),
        (r#"OCT2HEX("7777777000",2)"#, "FFFFFFFE00"),
        (r#"HEX2OCT("1fffffff",10)"#, "3777777777"),
        (r#"BIN2HEX("0111111111",4)"#, "01FF"),
    ] {
        check(formula, Text(digits.into()));
    }
    for formula in [
        r#"HEX2BIN("FFFFFFFDFF",10)"#,
        r#"OCT2BIN("1000",10)"#,
        r#"OCT2BIN("777",8)"#,
        r#"HEX2OCT("20000000",10)"#,
        r#"BIN2HEX("1000000002")"#,
    ] {
        check(formula, Error("#NUM!".into()));
    }
    check(r#"OCT2BIN("7777777000",1/0)"#, Error("#DIV/0!".into()));
}

#[test]
fn shifts_check_the_last_fitting_operand_in_both_directions() {
    // At 48 bits and above, only zero can still be shifted left.
    for bits in 0..=53 {
        let first_overflow = 1_u64 << 48_u32.saturating_sub(bits);
        let last = first_overflow - 1;
        let expected = (last << bits) as f64;
        check(&format!("BITLSHIFT({last},{bits})"), Number(expected));
        check(&format!("BITRSHIFT({last},-{bits})"), Number(expected));
        check(
            &format!("BITLSHIFT({first_overflow},{bits})"),
            Error("#NUM!".into()),
        );
        check(
            &format!("BITRSHIFT({first_overflow},-{bits})"),
            Error("#NUM!".into()),
        );
        let shifted = (281_474_976_710_655_u64 >> bits) as f64;
        check(
            &format!("BITLSHIFT(281474976710655,-{bits})"),
            Number(shifted),
        );
        check(
            &format!("BITRSHIFT(281474976710655,{bits})"),
            Number(shifted),
        );
    }
    check(
        "BITAND(281474976710655,140737488355328)",
        Number(140_737_488_355_328.0),
    );
    check(
        "BITOR(140737488355328,140737488355327)",
        Number(281_474_976_710_655.0),
    );
    check(
        "BITXOR(281474976710655,140737488355327)",
        Number(140_737_488_355_328.0),
    );
    for formula in [
        "BITLSHIFT(0,-54)",
        "BITRSHIFT(0,54)",
        "BITLSHIFT(0,0.5)",
        "BITAND(0,281474976710656)",
        "BITOR(-1,0)",
        "BITXOR(0,0.25)",
    ] {
        check(formula, Error("#NUM!".into()));
    }
    check("BITAND(TRUE,1)", Error("#VALUE!".into()));
}

#[test]
fn convert_resolves_whole_symbols_and_extreme_prefixes() {
    for (formula, expected) in [
        (r#"CONVERT(1,"pc","parsec")"#, 1.0_f64),
        (r#"CONVERT(1,"Yibyte","Zibit")"#, 8192.0),
        (r#"CONVERT(1,"ym^2","m2")"#, 1e-48),
        (r#"CONVERT(1,"Ym3","m^3")"#, 1e72),
        (r#"CONVERT(1,"yL","m3")"#, 1e-27),
        (r#"CONVERT(1,"yK","Rank")"#, 1.8e-24),
        (r#"CONVERT(1E300,"Ym","Zm")"#, 1e303),
    ] {
        let result = eval(formula);
        let Number(actual) = result else {
            panic!("{formula} returned {result:?}");
        };
        assert!(
            (actual - expected).abs() <= expected.abs() * 1e-12,
            "{formula} gave {actual}"
        );
    }
    for formula in [
        r#"CONVERT(1,"pc","J")"#,
        r#"CONVERT(1,"YiByte","bit")"#,
        r#"CONVERT(1,"KiMibyte","byte")"#,
        r#"CONVERT(1,"Kim^2","m2")"#,
        r#"CONVERT(1,"ym2","ym3")"#,
        r#"CONVERT(1,"mC","K")"#,
    ] {
        check(formula, Error("#N/A".into()));
    }
    check(r#"CONVERT(1E300,"Ym","ym")"#, Error("#NUM!".into()));
}

#[test]
fn unit_and_bit_errors_clear_after_edits_and_survive_xlsx_recalculation() {
    // Half a tebibit is 2^39 bits. At 256 Tibit the conversion still
    // succeeds, but the shift must reject its input before discarding bits.
    let chain = [
        ("B1", r#"CONVERT(A1,A2,"bit")"#),
        ("C1", "_xlfn.BITRSHIFT(B1,39)"),
        ("D1", "DEC2BIN(C1,10)"),
        ("E1", "BIN2DEC(D1)"),
        ("F1", "DELTA(E1,511)"),
    ];
    let mut book = Workbook::new();
    book.set_cell_value(0, a1("A2"), Text("Tibit".into()))
        .unwrap();
    for (addr, formula) in chain {
        book.set_formula(0, a1(addr), formula).expect(formula);
    }
    book.set_formula(0, a1("G1"), "GESTEP(1,2)").unwrap();
    let num = Error("#NUM!".into());
    let na = Error("#N/A".into());
    let states = [
        (
            "A1",
            Number(255.5),
            [
                Number(280_925_220_896_768.0),
                Number(511.0),
                Text("0111111111".into()),
                Number(511.0),
                Number(1.0),
            ],
        ),
        (
            "A1",
            Number(256.0),
            [
                Number(281_474_976_710_656.0),
                num.clone(),
                num.clone(),
                num.clone(),
                num,
            ],
        ),
        (
            "A2",
            Text("g".into()),
            [na.clone(), na.clone(), na.clone(), na.clone(), na],
        ),
        (
            "A2",
            Text("Gibit".into()),
            [
                Number(274_877_906_944.0),
                Number(0.0),
                Text("0000000000".into()),
                Number(0.0),
                Number(0.0),
            ],
        ),
    ];
    for (step, (input, value, expected)) in states.into_iter().enumerate() {
        book.set_cell_value(0, a1(input), value).unwrap();
        let report = book.recalculate_incremental().unwrap();
        assert_eq!(report.recalculated, chain.len() + usize::from(step == 0));
        let verify = |workbook: &Workbook| {
            for ((addr, formula), result) in chain.iter().zip(&expected) {
                let cell = workbook.cell(0, a1(addr)).expect(addr);
                assert_eq!(cell.formula.as_deref(), Some(*formula));
                assert_eq!(cell.cached.as_ref(), Some(result), "step {step} {formula}");
            }
            assert_eq!(
                workbook.cell(0, a1("G1")).unwrap().cached,
                Some(Number(0.0))
            );
        };
        verify(&book);
        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        verify(&reopened);
        reopened.recalculate().unwrap();
        verify(&reopened);
    }
}
