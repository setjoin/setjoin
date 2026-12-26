//! X23 engineering functions through the public workbook and XLSX APIs.

mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::{a1, replace_part_text};

use CellValue::Number;

fn text(s: &str) -> CellValue {
    CellValue::Text(s.into())
}

fn error(s: &str) -> CellValue {
    CellValue::Error(s.into())
}

fn eval(formula: &str) -> CellValue {
    let mut book = Workbook::new();
    book.set_formula(0, a1("B1"), formula).unwrap();
    book.evaluate_cell(0, a1("B1")).unwrap()
}

fn check(cases: &[(&str, CellValue)]) {
    for (formula, expected) in cases {
        assert_eq!(&eval(formula), expected, "{formula}");
    }
}

fn rejects(formulas: &[&str], literal: &str) {
    for formula in formulas {
        assert_eq!(eval(formula), error(literal), "{formula}");
    }
}

#[test]
fn signed_widths_padding_and_narrowing() {
    check(&[
        ("BIN2DEC(1000000000)", Number(-512.0)),
        ("BIN2DEC(111111111)", Number(511.0)),
        ("OCT2DEC(4000000000)", Number(-536870912.0)),
        ("OCT2DEC(3777777777)", Number(536870911.0)),
        ("HEX2DEC(8000000000)", Number(-549755813888.0)),
        ("HEX2DEC(\"7fffffffff\")", Number(549755813887.0)),
        ("DEC2BIN(-512,0)", text("1000000000")),
        ("DEC2OCT(-536870912,11)", text("4000000000")),
        ("DEC2HEX(-549755813888,\"ignored\")", text("8000000000")),
        ("DEC2BIN(511,10)", text("0111111111")),
        ("DEC2OCT(536870911)", text("3777777777")),
        ("DEC2HEX(549755813887)", text("7FFFFFFFFF")),
        ("DEC2HEX(0,10)", text("0000000000")),
        ("DEC2BIN(5.9,4.9)", text("0101")),
        ("BIN2HEX(1000000000,1)", text("FFFFFFFE00")),
        ("BIN2OCT(\"1111111111\")", text("7777777777")),
        ("OCT2HEX(4000000000)", text("FFE0000000")),
        ("OCT2BIN(7777777000)", text("1000000000")),
        ("HEX2BIN(\"fffffffffe\")", text("1111111110")),
        ("HEX2OCT(\"FFFFFFFFFF\")", text("7777777777")),
        ("HEX2OCT(\"FF\",5)", text("00377")),
        ("bin2hex(\"0000001010\",4)", text("000A")),
        ("HEX2BIN(\"1FF\",10)", text("0111111111")),
    ]);
    rejects(
        &[
            "DEC2BIN(-513)",
            "DEC2BIN(512)",
            "DEC2OCT(-536870913)",
            "DEC2OCT(536870912)",
            "DEC2HEX(-549755813889)",
            "DEC2HEX(549755813888)",
            "HEX2BIN(200)",
            "HEX2BIN(\"FFFFFFFDFF\")",
            "HEX2OCT(20000000)",
            "HEX2OCT(\"FFDFFFFFFF\")",
            "OCT2BIN(1000)",
            "OCT2BIN(7777776777)",
            "BIN2DEC(102)",
            "OCT2DEC(8)",
            "HEX2DEC(\"0xF\")",
            "HEX2DEC(\"G\")",
            "BIN2HEX(\"+1\")",
            "OCT2HEX(\"-1\")",
            "HEX2DEC(\" F\")",
            "BIN2OCT(1.5)",
            "HEX2DEC(\"\")",
            "BIN2DEC(\"00000000000\")",
            "HEX2OCT(\"00000000000\")",
            "OCT2DEC(\"00000000000\")",
            "DEC2OCT(0,0)",
            "DEC2HEX(1,11)",
            "DEC2BIN(2,-1)",
            "HEX2BIN(2,1)",
            "BIN2HEX(10000,1)",
        ],
        "#NUM!",
    );
    rejects(
        &[
            "DEC2HEX(\"bad\")",
            "DEC2BIN(1,\"bad\")",
            "HEX2DEC(1,2)",
            "BIN2HEX()",
            "OCT2BIN(1,2,3)",
        ],
        "#VALUE!",
    );
    rejects(&["BIN2BIN(1)", "HEX2FOO(1)"], "#NAME?");
}

#[test]
fn negative_results_still_propagate_places_errors() {
    check(&[
        ("DEC2BIN(-1,1/0)", error("#DIV/0!")),
        ("DEC2HEX(-549755813888,#N/A)", error("#N/A")),
        ("BIN2HEX(\"1000000000\",#REF!)", error("#REF!")),
        ("DEC2BIN(-1,A1:A2)", error("#VALUE!")),
    ]);
}

#[test]
fn places_truncates_before_width_validation() {
    check(&[
        ("DEC2BIN(5,10.9)", text("0000000101")),
        ("DEC2HEX(1,10.5)", text("0000000001")),
    ]);
}

#[test]
fn blank_base_inputs_are_zero_but_empty_text_is_invalid() {
    check(&[
        ("BIN2DEC(A1)", Number(0.0)),
        ("OCT2DEC(A1)", Number(0.0)),
        ("HEX2DEC(A1)", Number(0.0)),
        ("BIN2HEX(A1)", text("0")),
        ("HEX2BIN(A1,4)", text("0000")),
        ("BIN2DEC(\"\")", error("#NUM!")),
    ]);
}

#[test]
fn bit_limits_direction_and_thresholds() {
    check(&[
        ("BITAND(281474976710655,10)", Number(10.0)),
        ("BITOR(281474976710654,1)", Number(281474976710655.0)),
        ("BITXOR(281474976710655,281474976710655)", Number(0.0)),
        ("BITLSHIFT(1,47)", Number(140737488355328.0)),
        ("BITRSHIFT(1,-47)", Number(140737488355328.0)),
        ("BITLSHIFT(11,-2)", Number(2.0)),
        ("BITLSHIFT(0,53)", Number(0.0)),
        ("BITLSHIFT(1,-53)", Number(0.0)),
        ("BITRSHIFT(281474976710655,53)", Number(0.0)),
        ("BITRSHIFT(0,-53)", Number(0.0)),
        ("BITRSHIFT(281474976710655,0)", Number(281474976710655.0)),
        ("DELTA(0)", Number(1.0)),
        ("DELTA(-1)", Number(0.0)),
        ("DELTA(-1,-1)", Number(1.0)),
        ("GESTEP(0)", Number(1.0)),
        ("GESTEP(-1)", Number(0.0)),
        ("GESTEP(-1,-2)", Number(1.0)),
        ("GESTEP(-1,-1)", Number(1.0)),
        ("DELTA(1/0)", error("#DIV/0!")),
        ("GESTEP(1,#N/A)", error("#N/A")),
        ("BITOR(#REF!,1)", error("#REF!")),
        ("HEX2DEC(#N/A)", error("#N/A")),
    ]);
    rejects(
        &[
            "BITAND(-1,1)",
            "BITOR(1,-1)",
            "BITXOR(1,281474976710656)",
            "BITLSHIFT(281474976710656,0)",
            "BITAND(1.1,1)",
            "BITXOR(0,0.5)",
            "BITRSHIFT(8,-1.5)",
            "BITLSHIFT(1,54)",
            "BITRSHIFT(0,-54)",
            "BITLSHIFT(1,48)",
            "BITRSHIFT(1,-48)",
            "BITLSHIFT(140737488355328,53)",
        ],
        "#NUM!",
    );
    rejects(
        &[
            "BITAND(\"bad\",2)",
            "BITLSHIFT(1)",
            "DELTA(\"no\")",
            "DELTA(1,\"no\")",
            "GESTEP(\"no\")",
            "GESTEP(1,\"no\")",
            "GESTEP(TRUE)",
            "DELTA()",
            "GESTEP(1,2,3)",
            "DELTA(A1:A2)",
            "BITOR(1,2,3)",
        ],
        "#VALUE!",
    );
}

fn close(formula: &str, expected: f64) {
    let result = eval(formula);
    let Number(actual) = result else {
        panic!("{formula} returned {result:?}");
    };
    assert!(
        (actual - expected).abs() <= 1e-12 * expected.abs().max(1.0),
        "{formula} gave {actual}, expected {expected}"
    );
}

#[test]
fn convert_preserves_small_absolute_temperatures() {
    for (formula, expected) in [
        ("CONVERT(1,\"fK\",\"K\")", 1e-15),
        ("CONVERT(CONVERT(1,\"fK\",\"K\"),\"K\",\"fK\")", 1.0),
        ("CONVERT(1,\"pK\",\"K\")", 1e-12),
        ("CONVERT(1e-15,\"Rank\",\"K\")", 1e-15 * 5.0 / 9.0),
    ] {
        let result = eval(formula);
        let Number(actual) = result else {
            panic!("{formula} returned {result:?}");
        };
        // An absolute tolerance of 1e-12 would accept zero for these tiny readings.
        assert!(
            (actual - expected).abs() <= 1e-12 * expected,
            "{formula} gave {actual}, expected {expected}"
        );
    }
}

#[test]
fn convert_reference_values_and_inverse_formulas() {
    for (input, from, to, expected) in [
        (1.0, "lbm", "kg", 0.45359237),
        (1.0, "mi", "m", 1609.344),
        (1.0, "Nmi", "km", 1.852),
        (1.0, "min", "ms", 60000.0),
        (1.0, "day", "hr", 24.0),
        (1.0, "atm", "kPa", 101.325),
        (1.0, "atm", "Torr", 760.0),
        (1.0, "mmHg", "Pa", 133.322_387_415),
        (1.0, "lbf", "N", 4.448_221_615_260_5),
        (1.0, "N", "dyn", 100000.0),
        (1.0, "kWh", "J", 3600000.0),
        (1.0, "HP", "W", 745.699_871_582_270_2),
        (1.0, "T", "ga", 10000.0),
        (1.0, "mT", "ga", 10.0),
        (-40.0, "C", "F", -40.0),
        (32.0, "F", "K", 273.15),
        (0.0, "C", "Rank", 491.67),
        (100.0, "C", "Reau", 80.0),
        (0.0, "K", "Rank", 0.0),
        (212.0, "fah", "cel", 100.0),
        (1.0, "gal", "L", 3.785411784),
        (1.0, "uk_gal", "ml", 4546.09),
        (1.0, "m^3", "lt", 1000.0),
        (1.0, "cm3", "mL", 1.0),
        (1.0, "km2", "ha", 100.0),
        (1.0, "m^2", "cm^2", 10000.0),
        (1.0, "ft2", "in^2", 144.0),
        (1.0, "Mibyte", "bit", 8388608.0),
        (1.0, "Gibit", "Kibyte", 131072.0),
        (1.0, "kibyte", "byte", 1024.0),
        (1.0, "kbyte", "bit", 8000.0),
        (1.0, "Mbyte", "mbyte", 1e9),
        (1.0, "dam", "m", 10.0),
        (1.0, "mph", "m/s", 0.44704),
        (36.0, "km/hr", "m/sec", 10.0),
        (1.0, "kn", "km/h", 1.852),
    ] {
        let forward = format!("CONVERT({input},\"{from}\",\"{to}\")");
        close(&forward, expected);
        close(&format!("CONVERT({forward},\"{to}\",\"{from}\")"), input);
    }
}

#[test]
fn convert_rejects_invalid_symbols_and_dimensions() {
    for (from, to) in [
        ("m", "s"),
        ("m2", "m3"),
        ("N", "J"),
        ("C", "c"),
        ("byte", "g"),
        ("m", "M"),
        ("Km", "m"),
        ("pa", "Pa"),
        ("m ", "m"),
        ("c", "F"),
        ("Kibit", "Byte"),
        ("kmm", "m"),
        ("Kig", "g"),
        ("kft", "m"),
        ("unknown", "unknown"),
        ("", "s"),
        ("m^^2", "m2"),
        ("cm^3", "cm2"),
    ] {
        let formula = format!("CONVERT(1,\"{from}\",\"{to}\")");
        assert_eq!(eval(&formula), error("#N/A"), "{formula}");
    }
    check(&[
        ("CONVERT(1,\"m\")", error("#VALUE!")),
        ("CONVERT(\"bad\",\"m\",\"km\")", error("#VALUE!")),
        ("CONVERT(1,#REF!,\"km\")", error("#REF!")),
        ("CONVERT(1E308,\"km\",\"m\")", error("#NUM!")),
        ("CONVERT(1E308,\"km\",\"km\")", Number(1e308)),
    ]);
}

fn poison_caches(bytes: &[u8]) -> Vec<u8> {
    replace_part_text(bytes, "xl/worksheets/sheet1.xml", |xml| {
        let doc = roxmltree::Document::parse(xml).unwrap();
        let mut poisoned = xml.to_owned();
        // Work backwards so earlier source offsets remain valid.
        for node in doc.descendants().rev().filter(|n| n.has_tag_name("v")) {
            let cell = node.parent().unwrap();
            if cell.children().any(|n| n.has_tag_name("f")) {
                let wrong = if cell.attribute("t") == Some("e") {
                    "#REF!"
                } else {
                    "999"
                };
                poisoned.replace_range(node.range(), &format!("<v>{wrong}</v>"));
            }
        }
        poisoned
    })
}

#[test]
fn all_twenty_functions_recompute_from_clean_and_poisoned_xlsx() {
    // B1:B21 depend on A1, directly or via converted text. B22 is independent.
    let rows = [
        ("DEC2BIN(A1)", text("101"), text("1010")),
        ("DEC2HEX(A1)", text("5"), text("A")),
        ("DEC2OCT(A1)", text("5"), text("12")),
        ("BIN2DEC(B1)", Number(5.0), Number(10.0)),
        ("BIN2HEX(B1)", text("5"), text("A")),
        ("BIN2OCT(B1)", text("5"), text("12")),
        ("HEX2BIN(B2)", text("101"), text("1010")),
        ("HEX2DEC(B2)", Number(5.0), Number(10.0)),
        ("HEX2OCT(B2)", text("5"), text("12")),
        ("OCT2BIN(B3)", text("101"), text("1010")),
        ("OCT2DEC(B3)", Number(5.0), Number(10.0)),
        ("OCT2HEX(B3)", text("5"), text("A")),
        ("_xlfn.BITAND(B4,3)", Number(1.0), Number(2.0)),
        ("BITLSHIFT(A1,2)", Number(20.0), Number(40.0)),
        ("BITOR(A1,3)", Number(7.0), Number(11.0)),
        ("BITRSHIFT(A1,1)", Number(2.0), Number(5.0)),
        ("BITXOR(A1,3)", Number(6.0), Number(9.0)),
        ("CONVERT(A1,\"km\",\"m\")", Number(5000.0), Number(10000.0)),
        ("DELTA(B8,5)", Number(1.0), Number(0.0)),
        ("GESTEP(B11,8)", Number(0.0), Number(1.0)),
        ("DEC2BIN(A1,3)", text("101"), error("#NUM!")),
        ("CONVERT(1,\"m\",\"s\")", error("#N/A"), error("#N/A")),
    ];
    let addr = |index| a1(&format!("B{}", index + 1));
    let verify = |book: &Workbook, edited: bool| {
        for (i, (formula, before, after)) in rows.iter().enumerate() {
            let cell = book.cell(0, addr(i)).unwrap();
            assert_eq!(cell.formula.as_deref(), Some(*formula));
            let expected = if edited { after } else { before };
            assert_eq!(cell.cached.as_ref(), Some(expected), "{formula}");
        }
    };
    let mut clean = Workbook::new();
    clean.set_cell_value(0, a1("A1"), Number(5.0)).unwrap();
    for (i, (formula, _, _)) in rows.iter().enumerate() {
        clean.set_formula(0, addr(i), formula).unwrap();
    }
    clean.recalculate().unwrap();
    verify(&clean, false);
    let bytes = clean.to_bytes().unwrap();
    let poisoned = poison_caches(&bytes);
    let mut stale = Workbook::from_bytes(&poisoned).unwrap();
    for (i, (formula, expected, _)) in rows.iter().enumerate() {
        let wrong = match expected {
            CellValue::Text(_) => text("999"),
            CellValue::Error(_) => error("#REF!"),
            _ => Number(999.0),
        };
        assert_eq!(stale.cell(0, addr(i)).unwrap().cached, Some(wrong));
        assert_eq!(
            &stale.evaluate_cell(0, addr(i)).unwrap(),
            expected,
            "{formula}"
        );
    }
    stale.recalculate().unwrap();
    verify(&stale, false);

    for input in [&bytes, &poisoned] {
        let mut book = Workbook::from_bytes(input).unwrap();
        assert_eq!(
            book.recalculate_incremental().unwrap().recalculated,
            rows.len()
        );
        verify(&book, false);
        book.set_cell_value(0, a1("A1"), Number(10.0)).unwrap();
        let report = book.recalculate_incremental().unwrap();
        assert_eq!(report.dirty, rows.len() - 1);
        assert_eq!(report.recalculated, report.dirty);
        verify(&book, true);
        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        verify(&reopened, true);
        assert_eq!(reopened.recalculate().unwrap().recalculated, rows.len());
        verify(&reopened, true);
        book.recalculate().unwrap();
        verify(&book, true);
    }
}
