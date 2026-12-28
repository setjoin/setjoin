//! Synthetic formula and XLSX coverage for the X24 engineering functions.
mod support;

use setjoin_spreadsheet::{CellValue, Workbook};
use support::{a1, replace_part_text};

fn eval(formula: &str) -> CellValue {
    let mut book = Workbook::with_sheet_name("Engineering").unwrap();
    book.set_formula(0, a1("A1"), formula).unwrap();
    book.evaluate_cell(0, a1("A1")).unwrap()
}

fn numeric(formula: &str) -> f64 {
    match eval(formula) {
        CellValue::Number(n) => n,
        other => panic!("{formula}: expected a number, got {other:?}"),
    }
}

fn close(formula: &str, expected: f64, tolerance: f64) {
    let actual = numeric(formula);
    assert!(
        (actual - expected).abs() <= tolerance,
        "{formula}: {actual:e} vs {expected:e}, tolerance {tolerance:e}"
    );
}

#[test]
fn error_function_centers_tails_and_intervals() {
    for (x, expected) in [
        ("0", 0.0),
        ("1e-22", 1.1283791670955126e-22),
        ("-0.5", -0.5204998778130465),
        ("1", 0.8427007929497149),
        ("1.25", 0.9229001282564583),
        ("-28", -1.0),
    ] {
        for name in ["ERF", "ERF.PRECISE", "_xlfn.ERF.PRECISE"] {
            close(&format!("{name}({x})"), expected, expected.abs() * 1e-14);
        }
    }
    for (x, expected) in [
        ("-1", 1.8427007929497148),
        ("0", 1.0),
        ("0.5", 0.4795001221869535),
        ("1.25", 0.07709987174354177),
        ("2", 0.004677734981047266),
        ("5", 1.537459794428035e-12),
        ("8", 1.1224297172982926e-29),
        ("10", 2.088487583762545e-45),
        ("20", 5.395865611607901e-176),
        ("26", 5.663192408856143e-296),
        ("28", 0.0),
    ] {
        for name in ["ERFC", "ERFC.PRECISE", "_xlfn.erfc.precise"] {
            close(&format!("{name}({x})"), expected, expected * 1e-14);
        }
        close(&format!("ERF({x})+ERFC({x})"), 1.0, 2.0 * f64::EPSILON);
    }
    for (a, b) in [("-1", "2"), ("1.25", "0.5"), ("5", "6"), ("1", "1")] {
        close(
            &format!("ERF({a},{b})"),
            numeric(&format!("ERF({b})-ERF({a})")),
            0.0,
        );
    }
}

#[test]
fn cylindrical_values_and_order_boundaries() {
    // Independent decimal fixed-point series, ordered I, J, K, Y.
    for (args, values) in [
        (
            "0.001,3",
            [
                2.08333346354167e-11,
                2.0833332031250032e-11,
                7.999999000000125e+9,
                -5.092958815560503e+9,
            ],
        ),
        (
            "1,0",
            [
                1.2660658777520084e+0,
                7.651976865579666e-1,
                4.2102443824070834e-1,
                8.825696421567696e-2,
            ],
        ),
        (
            "1.9,3",
            [
                1.7819714580546067e-1,
                1.1342340663896011e-1,
                7.847323598911999e-1,
                -1.245865130829013e+0,
            ],
        ),
        (
            "2,0",
            [
                2.2795853023360673e+0,
                2.2389077914123567e-1,
                1.1389387274953344e-1,
                5.103756726497451e-1,
            ],
        ),
        (
            "2,1",
            [
                1.590636854637329e+0,
                5.767248077568734e-1,
                1.3986588181652243e-1,
                -1.0703243154093754e-1,
            ],
        ),
        (
            "10,5",
            [
                7.7718828640326e+2,
                -2.3406152818679363e-1,
                5.754184998531228e-5,
                1.3540304768936232e-1,
            ],
        ),
        (
            "50,49",
            [
                4.252502611998812e+10,
                1.5119514252147223e-1,
                1.6794801475112137e-13,
                -1.570430739714581e-1,
            ],
        ),
        (
            "50,55",
            [
                1.7638904273090264e+8,
                1.8222486377034434e-2,
                3.8135068917154696e-11,
                -7.868187255840579e-1,
            ],
        ),
        (
            "100,100",
            [
                4.641534941616199e+21,
                9.636667329586156e-2,
                7.617129630494086e-25,
                -1.669214114175765e-1,
            ],
        ),
        (
            "5,80",
            [
                1.0326843634606237e-87,
                8.850072096706068e-88,
                6.040400103156986e+84,
                -4.504673911423178e+84,
            ],
        ),
    ] {
        for (family, expected) in ["I", "J", "K", "Y"].into_iter().zip(values) {
            close(
                &format!("BESSEL{family}({args})"),
                expected,
                expected.abs() * 2e-13,
            );
        }
    }
    // Large I from fixed-point series, K from integral of exp(-x cosh t) cosh(nt).
    for (args, i, k) in [
        ("700,1", 1.5285003902339006e302, 4.6731107967079525e-306),
        ("1000,1000", 2.723453646910843e229, 1.298180251466701e-233),
        ("1500,2250", 64601.83585315314, 2.8621487388503334e-9),
    ] {
        close(&format!("BESSELI({args})"), i, i * 5e-13);
        close(&format!("BESSELK({args})"), k, k * 5e-13);
    }
    for family in ["I", "J", "K", "Y"] {
        let integer = numeric(&format!("BESSEL{family}(1,1)"));
        close(&format!("BESSEL{family}(1,1.99)"), integer, 0.0);
        if matches!(family, "I" | "J") {
            close(&format!("BESSEL{family}(-1,1.01)"), -integer, 0.0);
            close(&format!("BESSEL{family}(0,0)"), 1.0, 0.0);
            close(&format!("BESSEL{family}(0,3)"), 0.0, 0.0);
        }
    }
    close("BESSELK(1000,1)", 0.0, 0.0);
    close("BESSELJ(1,1000)", 0.0, 0.0);
    // The modified Bessel Wronskian exercises both scaling directions
    // through hundreds of rescalings close to the maximum order.
    close(
        "66274*(BESSELI(66274,99999)*BESSELK(66274,100000)+BESSELI(66274,100000)*BESSELK(66274,99999))",
        1.0,
        5e-13,
    );
}

#[test]
fn complex_syntax_units_and_arithmetic() {
    for (formula, expected) in [
        ("COMPLEX(0,0)", "0"),
        ("COMPLEX(0,-1)", "-i"),
        ("COMPLEX(2,1,\"j\")", "2+j"),
        ("COMPLEX(-2,0,\"j\")", "-2"),
        ("IMCONJUGATE(\"+i\")", "-i"),
        ("IMCONJUGATE(\"2-j\")", "2+j"),
        ("IMCONJUGATE(\".25e+2-3.5E-1j\")", "25+0.35j"),
        ("IMSUM(2,\"j\",\"-j\",3)", "5"),
        ("IMSUM({\"j\",2;3,\"2j\"})", "5+3j"),
        ("IMPRODUCT(\"1+i\",\"1-i\",2)", "4"),
        ("IMSUB(2,\"-j\")", "2+j"),
        ("IMDIV(\"3+4j\",\"1-2j\")", "-1+2j"),
        ("IMDIV(\"1e300+1e300i\",\"1e300-1e300i\")", "i"),
        ("IMDIV(\"1e-300+1e-300j\",\"1e-300-1e-300j\")", "j"),
        ("IMPOWER(\"i\",-2)", "-1"),
        ("IMPOWER(\"2+3j\",2)", "-5+12j"),
        ("IMSQRT(-4)", "2i"),
        ("IMSQRT(\"3-4j\")", "2-j"),
        ("IMTAN(\"1+1000i\")", "i"),
        ("IMCOT(\"1+1000j\")", "-j"),
    ] {
        assert_eq!(eval(formula), CellValue::Text(expected.into()), "{formula}");
    }
    close("IMABS(\"-3+4j\")", 5.0, 0.0);
    close("IMAGINARY(\"-j\")", -1.0, 0.0);
    close("IMREAL(\"-2.5E-2+3e+1i\")", -0.025, 0.0);
    close("IMARGUMENT(-3)", std::f64::consts::PI, 0.0);
    close("IMARGUMENT(\"-3-4i\")", -2.214297435588181, 1e-14);
    close("IMREAL(IMPOWER(\"1+i\",1.5))", 0.6435942529055826, 1e-14);
    close("IMAGINARY(IMPOWER(\"1+i\",1.5))", 1.5537739740300374, 1e-14);
    close("IMABS(IMCOT(1e-20))", 1e20, 1e6);
    close("IMREAL(IMLN(\"1+1e-10i\"))", 5e-21, 1e-35);
    close("IMABS(IMSEC(COMPLEX(PI()/2,1e-10)))", 1e10, 0.01);
}

#[test]
fn complex_text_round_trips_both_components_and_normalizes_signed_zero() {
    assert_eq!(
        eval("COMPLEX(PI()/2,-PI()/2,\"j\")"),
        CellValue::Text("1.5707963267948966-1.5707963267948966j".into())
    );
    assert_eq!(numeric("IMREAL(IMDIV(1,3))"), 1.0 / 3.0);
    assert_eq!(eval("IMCONJUGATE(\"-0-0j\")"), CellValue::Text("0".into()));
}

#[test]
fn complex_transcendentals_and_identities() {
    for (name, re, im) in [
        ("IMSIN", 3.165778513216168, 1.9596010414216063),
        ("IMCOS", 2.0327230070196656, -3.0518977991518),
        ("IMSINH", -0.4890562590412937, 1.4031192506220405),
        ("IMCOSH", -0.64214812471552, 1.0686074213827783),
        ("IMTAN", 0.0338128260798966, 1.0147936161466335),
        ("IMCOT", 0.0327977555337525, -0.9843292264581908),
        ("IMSEC", 0.15117629826557724, 0.2269736753937216),
        ("IMCSC", 0.22837506559968654, -0.1413630216124078),
        ("IMCSCH", -0.22150093085050945, -0.6354937992539),
        ("IMSECH", -0.41314934426694, -0.6875274386554789),
        ("IMEXP", -1.1312043837568135, 2.4717266720048188),
        ("IMLN", 0.8047189562170503, 1.1071487177940904),
        ("IMLOG2", 1.1609640474436813, 1.5972779646881088),
        ("IMLOG10", 0.3494850021680094, 0.480828578784234),
        ("IMSQRT", 1.272019649514069, 0.7861513777574233),
    ] {
        let formula = format!("{name}(\"1+2j\")");
        assert!(
            matches!(eval(&formula),CellValue::Text(t) if t.ends_with('j')),
            "{formula}"
        );
        close(&format!("IMREAL({formula})"), re, 2e-14);
        close(&format!("IMAGINARY({formula})"), im, 2e-14);
    }
    for z in ["\"1+2j\"", "\"-2.25+0.5j\"", "\"-j\"", "3", "-1"] {
        for formula in [
            format!("IMABS(IMSUB(IMDIV(IMPRODUCT({z},\"2-j\"),\"2-j\"),{z}))"),
            format!("IMABS(IMSUB(IMEXP(IMLN({z})),{z}))"),
            format!("IMABS(IMPOWER({z},0.5))^2-IMABS({z})"),
            format!("IMABS(IMSUB(IMSUM(IMPOWER(IMSIN({z}),2),IMPOWER(IMCOS({z}),2)),1))"),
            format!("IMABS(IMSUB(IMSUB(IMPOWER(IMCOSH({z}),2),IMPOWER(IMSINH({z}),2)),1))"),
        ] {
            close(&formula, 0.0, 5e-14);
        }
    }
}

#[test]
fn domain_syntax_and_argument_errors() {
    for input in [
        "", "I", "J", "2+3", "2+-i", "1 +2i", "1+2 i", "2i+3j", "1e-i", "3+4ii", "1e999j", "NaN",
        "-inf", "πi", "3%",
    ] {
        assert_eq!(
            eval(&format!("IMREAL(\"{input}\")")),
            CellValue::Error("#NUM!".into()),
            "{input}"
        );
    }
    for formula in [
        "BESSELI(1,-0.1)",
        "BESSELJ(1,-1)",
        "BESSELK(1,-1)",
        "BESSELY(1,-1)",
        "BESSELK(0,0)",
        "BESSELY(0,0)",
        "BESSELK(-1,2)",
        "BESSELY(-1,1)",
        "BESSELI(1000,0)",
        "BESSELJ(3,1e100)",
        "BESSELK(1e-100,5)",
        "IMDIV(1,\"0+0i\")",
        "IMARGUMENT(0)",
        "IMLN(0)",
        "IMLOG10(0)",
        "IMLOG2(0)",
        "IMPOWER(0,-1)",
        "IMEXP(1000)",
        "IMCOT(0)",
        "IMCSC(0)",
        "IMCSCH(0)",
        "IMSEC(PI()/2)",
        "IMTAN(-PI()/2)",
        "IMCSC(PI())",
        "IMCOT(-PI())",
        "IMSECH(COMPLEX(0,PI()/2))",
        "IMCSCH(COMPLEX(0,PI()))",
    ] {
        assert_eq!(eval(formula), CellValue::Error("#NUM!".into()), "{formula}");
    }
    for formula in [
        "COMPLEX(1,2,\"I\")",
        "COMPLEX(1,2,\"k\")",
        "IMSUM(\"i\",1,\"j\")",
        "IMPRODUCT(\"1+2j\",\"-i\")",
        "IMDIV(\"i\",\"j\")",
        "IMSUB(\"i\",\"j\")",
        "IMABS(TRUE)",
        "IMREAL(A2:A3)",
        "ERF()",
        "ERF.PRECISE(1,2)",
        "ERFC(1,2)",
        "BESSELJ(1)",
        "IMPOWER(1)",
        "IMEXP(1,2)",
        "IMSUM()",
        "IMPRODUCT()",
        "COMPLEX(1)",
        "ERF(\"x\")",
        "BESSELK(\"x\",1)",
    ] {
        assert_eq!(
            eval(formula),
            CellValue::Error("#VALUE!".into()),
            "{formula}"
        );
    }
    for formula in [
        "ERF(#N/A)",
        "BESSELJ(1,#N/A)",
        "IMREAL(#N/A)",
        "IMSUM(1,#N/A)",
        "COMPLEX(1,0,#N/A)",
    ] {
        assert_eq!(eval(formula), CellValue::Error("#N/A".into()), "{formula}");
    }
}

// A1 drives every formula in column B. C1 is an independent error control.
const ENGINEERING: [&str; 34] = [
    "COMPLEX(A1,1,\"j\")",
    "BESSELI(A1,1)",
    "BESSELJ(A1,1)",
    "BESSELK(A1,1)",
    "BESSELY(A1,1)",
    "ERF(A1)",
    "_xlfn.ERF.PRECISE(A1)",
    "ERFC(A1)",
    "_xlfn.ERFC.PRECISE(A1)",
    "IMABS(B1)",
    "IMAGINARY(B1)",
    "IMARGUMENT(B1)",
    "IMCONJUGATE(B1)",
    "IMDIV(B1,2)",
    "IMPRODUCT(B1,2)",
    "IMREAL(B1)",
    "IMSUB(B1,2)",
    "IMSUM(B1,2)",
    "IMEXP(B1)",
    "IMLN(B1)",
    "IMLOG10(B1)",
    "IMLOG2(B1)",
    "IMPOWER(B1,0.5)",
    "IMSQRT(B1)",
    "IMCOS(B1)",
    "_xlfn.IMCOSH(B1)",
    "IMCOT(B1)",
    "IMCSC(B1)",
    "IMCSCH(B1)",
    "IMSEC(B1)",
    "IMSECH(B1)",
    "IMSIN(B1)",
    "IMSINH(B1)",
    "IMTAN(B1)",
];

fn synthetic(input: f64) -> Workbook {
    let mut book = Workbook::with_sheet_name("Engineering").unwrap();
    book.set_cell_value(0, a1("A1"), CellValue::Number(input))
        .unwrap();
    for (i, formula) in ENGINEERING.into_iter().enumerate() {
        book.set_formula(0, a1(&format!("B{}", i + 1)), formula)
            .unwrap();
    }
    for (addr, formula) in [
        ("C1", "IMLN(0)"),
        ("C2", "IMSUM(B13:B14)"),
        ("C3", "IMPRODUCT(B13:B14)"),
    ] {
        book.set_formula(0, a1(addr), formula).unwrap();
    }
    let report = book.recalculate().unwrap();
    assert_eq!(report.recalculated, 37);
    assert!(!report.has_cycles());
    for (addr, cell) in book.sheets()[0].cells() {
        if addr == a1("C1") {
            assert_eq!(cell.cached, Some(CellValue::Error("#NUM!".into())));
        } else if cell.formula.is_some() {
            assert!(
                matches!(cell.cached, Some(CellValue::Number(_) | CellValue::Text(_))),
                "{addr:?}: {cell:?}"
            );
        }
    }
    book
}

fn assert_same(actual: &Workbook, expected: &Workbook) {
    assert_eq!(
        actual.sheets()[0].cell_count(),
        expected.sheets()[0].cell_count()
    );
    for (addr, cell) in expected.sheets()[0].cells() {
        let result = actual.cell(0, addr).unwrap();
        assert_eq!(result.formula, cell.formula, "{addr:?}");
        assert_eq!(result.value, cell.value, "{addr:?}");
        assert_eq!(result.cached, cell.cached, "{addr:?}");
    }
}

fn poison(xml: &str) -> String {
    let doc = roxmltree::Document::parse(xml).unwrap();
    let mut output = xml.to_string();
    let mut count = 0;
    for cell in doc
        .descendants()
        .filter(|node| node.has_tag_name("c"))
        .rev()
    {
        if cell.children().any(|node| node.has_tag_name("f")) {
            let value = cell.children().find(|node| node.has_tag_name("v")).unwrap();
            let bad = if cell.attribute("t") == Some("e") {
                "#REF!"
            } else {
                "999"
            };
            output.replace_range(value.range(), &format!("<v>{bad}</v>"));
            count += 1;
        }
    }
    assert_eq!(count, 37);
    output
}

#[test]
fn clean_and_poisoned_xlsx_recalculate_incrementally_and_round_trip() {
    let original = synthetic(2.0);
    let edited = synthetic(3.0);
    for (addr, expected) in [("C2", "3-0.5j"), ("C3", "2.5")] {
        assert_eq!(
            original.cell(0, a1(addr)).unwrap().cached,
            Some(CellValue::Text(expected.into()))
        );
    }
    let bytes = original.to_bytes().unwrap();
    let poisoned = replace_part_text(&bytes, "xl/worksheets/sheet1.xml", poison);
    for (input, is_poisoned) in [(&bytes, false), (&poisoned, true)] {
        let mut book = Workbook::from_bytes(input).unwrap();
        if is_poisoned {
            for (addr, cell) in original.sheets()[0].cells() {
                if let Some(expected) = &cell.cached {
                    assert_ne!(
                        book.cell(0, addr).unwrap().cached.as_ref(),
                        Some(expected),
                        "{addr:?}"
                    );
                    assert_eq!(book.evaluate_cell(0, addr).unwrap(), *expected, "{addr:?}");
                }
            }
        } else {
            assert_same(&book, &original);
        }
        let mut full = book.clone();
        assert_eq!(full.recalculate().unwrap().recalculated, 37);
        assert_same(&full, &original);
        assert_same(
            &Workbook::from_bytes(&full.to_bytes().unwrap()).unwrap(),
            &original,
        );
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 37);
        assert_same(&book, &original);
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 0);
        book.set_cell_value(0, a1("A1"), CellValue::Number(3.0))
            .unwrap();
        let report = book.recalculate_incremental().unwrap();
        assert_eq!((report.dirty, report.recalculated), (36, 36));
        assert_same(&book, &edited);
        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        assert_same(&reopened, &edited);
        for candidate in [&mut book, &mut reopened] {
            assert_eq!(candidate.recalculate().unwrap().recalculated, 37);
            assert_same(candidate, &edited);
        }
    }
}
