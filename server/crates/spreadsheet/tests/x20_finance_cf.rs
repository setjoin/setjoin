//! X20 synthetic worksheets, financial invariants and XLSX cache provenance.

mod support;

use setjoin_spreadsheet::{CellValue, ExcelDate, Workbook};
use support::{a1, replace_part_text};

fn eval(formula: &str) -> CellValue {
    let mut book = Workbook::new();
    book.set_formula(0, a1("A1"), formula).unwrap();
    book.evaluate_cell(0, a1("A1")).unwrap()
}

fn number(formula: &str) -> f64 {
    match eval(formula) {
        CellValue::Number(n) => n,
        other => panic!("{formula} returned {other:?}"),
    }
}

fn close(formula: &str, expected: f64) {
    let actual = number(formula);
    assert!(
        (actual - expected).abs() <= 1e-10 * expected.abs().max(1.0),
        "{formula} returned {actual}, expected {expected}"
    );
}

fn error(formula: &str, expected: &str) {
    assert_eq!(
        eval(formula),
        CellValue::Error(expected.to_owned()),
        "{formula}"
    );
}

#[test]
fn cash_flows_discount_from_the_correct_period() {
    close("NPV(10%,110)", 100.0);
    close("NPV(10%,-1000,{300,400},500)", -19.124376750222098);
    close("NPV(0,{1E16,1,-1E16})", 1.0);
    close("NPV(10%,{110,TRUE,\"skip\",121})", 200.0);
    close("IRR({-100,0,121})", 0.1);
    close("NPV(IRR({-1000,300,400,500}),300,400,500)-1000", 0.0);
    close(
        "MIRR({-120000,39000,30000,21000,37000,46000},10%,12%)",
        0.1260941303659051,
    );
    close("MIRR({-100,-110,242},10%,20%)", 0.1);
    close("FVSCHEDULE(100,{10%,20%,-50%})", 66.0);
    close("FVSCHEDULE(100,A2:A4)", 100.0);
    error("FVSCHEDULE(100,{0.1,\"bad\"})", "#VALUE!");
    error("NPV(1%,{1,#N/A})", "#N/A");
    error("IRR({-1,#REF!,3})", "#REF!");
    error("MIRR({1,2,3},5%,6%)", "#DIV/0!");
}

#[test]
fn dated_flows_truncate_times_and_allow_unordered_later_days() {
    let flows = "{-10000,2750,4250,3250,2750}";
    let dates = "{39448,39508,39751,39859,39904}";
    close(&format!("XNPV(9%,{flows},{dates})"), 2086.647602031535);
    close(&format!("XIRR({flows},{dates})"), 0.3733625335188315);
    close(&format!("XNPV(XIRR({flows},{dates}),{flows},{dates})"), 0.0);
    close("XIRR({-110,121,10},{100.8,830.2,100.2})", 0.1);
    close("XNPV(10%,{-110,121,10},{100.8,830.2,100.2})", 0.0);
    for formula in [
        "XNPV(10%,{-1,2},{20,19})",
        "XIRR({-1,2},{20,19})",
        "XNPV(10%,{-1,2},{1})",
        "XIRR({-1,2},{1,2,3})",
        "XNPV(0,{-1,2},{1,2})",
        "XNPV(-1%,{-1,2},{1,2})",
        "XIRR({-1,1},{1,1})",
        "XIRR({1,2},{1,366})",
        "XIRR({-1,1,2},{1,1,366})",
        "XIRR({-1,2},{1,366},-1)",
    ] {
        error(formula, "#NUM!");
    }
    error("XIRR({-1,2},{1,\"bad\"})", "#VALUE!");
    error("XNPV(1%,{-1,2},{1,#N/A})", "#N/A");
}

#[test]
fn roots_respect_guesses_and_fail_closed() {
    close("IRR({-100,230,-132},9%)", 0.1);
    close("IRR({-100,230,-132},21%)", 0.2);
    close("IRR({0,-100,80,0})", -0.2);
    close("IRR({-1,1})", 0.0);
    close("IRR({-100,110},1E20)", 0.1);
    close("RATE(2,0,-100,81)", -0.1);
    close("RATE(10,-100,1000)", 0.0);
    close("RATE(1,-110,100)", 0.1);
    close("RATE(2,-1,1,1,1,1E20)", 0.0);
    error("RATE(2,-1,1,0,1,1E20)", "#NUM!");
    close("RATE(12,PMT(1%,12,1000,40,1),1000,40,1,5%)", 0.01);
    for formula in [
        "IRR({0,1,2})",
        "IRR({-1,-2})",
        "IRR({0,0})",
        "IRR({1,-1,1})",
        "XIRR({1,-1,1},{1,366,731})",
        "RATE(12,1,100,5)",
        "RATE(0,-1,2)",
        "RATE(1,-100,100,0,1)",
        "RATE(2,-1,1,2)",
        "IRR({1,-2},-1)",
    ] {
        error(formula, "#NUM!");
    }
}

#[test]
fn payment_timing_sign_and_amortization_identities() {
    close("PMT(1%,12,1000)", -88.8487886783416);
    close("PMT(1%,12,-1000,,1)", 88.8487886783416 / 1.01);
    close("IPMT(1%,1,12,1000)", -10.0);
    close("PPMT(1%,1,12,1000)", -78.8487886783416);
    close("IPMT(1%,1,12,1000,,1)", 0.0);
    close(
        "IPMT(1%,2,12,1000,,1)",
        -0.01 * (1000.0 - 88.8487886783416 / 1.01),
    );
    close("ISPMT(10%,0,4,1000)", -100.0);
    close("ISPMT(10%,1,4,1000)", -75.0);
    close("ISPMT(10%,4,4,1000)", 0.0);
    close("FV(10%,2,0,-100)", 121.0);
    close("PV(10%,2,0,121)", -100.0);
    close("NPER(10%,0,-100,121)", 2.0);
    for due in [0, 1] {
        for r in ["0", "1E-14", "-1E-14", "1%", "-2%"] {
            let pmt = format!("PMT({r},12,1000,40,{due})");
            close(&format!("PV({r},12,{pmt},40,{due})"), 1000.0);
            close(&format!("FV({r},12,{pmt},1000,{due})"), 40.0);
            close(&format!("NPER({r},{pmt},1000,40,{due})"), 12.0);
            for k in [1, 2, 7, 12] {
                let args = format!("({r},{k},12,1000,40,{due})");
                close(&format!("IPMT{args}+PPMT{args}-{pmt}"), 0.0);
            }
        }
        for (start, end) in [(1, 1), (1, 12), (3, 10)] {
            let args = format!("(1%,12,1000,{start},{end},{due})");
            let count = end - start + 1;
            close(
                &format!("CUMIPMT{args}+CUMPRINC{args}-{count}*PMT(1%,12,1000,0,{due})"),
                0.0,
            );
            for (cum, part) in [("CUMIPMT", "IPMT"), ("CUMPRINC", "PPMT")] {
                let sum = (start..=end)
                    .map(|k| format!("{part}(1%,{k},12,1000,0,{due})"))
                    .collect::<Vec<_>>()
                    .join("+");
                close(&format!("{cum}{args}"), number(&sum));
            }
        }
    }
    close("CUMPRINC(1%,12,1000,1,12,1)", -1000.0);
}

#[test]
fn rates_and_tiny_growth_are_stable() {
    close("EFFECT(12%,12.9)", 0.12682503013196977);
    close("NOMINAL(EFFECT(12%,12),12.9)", 0.12);
    close("PDURATION(10%,100,121)", 2.0);
    close("_xlfn.PDURATION(10%,100,121)", 2.0);
    close("RRI(2,100,81)", -0.1);
    close("_xlfn.RRI(2,100,121)", 0.1);
    close("EFFECT(1E-16,12)*1E16", 1.0);
    close("NOMINAL(1E-16,12)*1E16", 1.0);
    close("PMT(1E-16,360,360000)", -1000.0);
    close("PMT(1E-16,1,1000,-1000)*1E16", -1000.0);
    close("FV(1E-16,1,-1000,1000)*1E16", -1000.0);
    close("IPMT(1E-16,1,12,1000)*1E16", -1000.0);
    close("CUMIPMT(1E-16,12,1000,1,12,0)*1E16", -6500.0);
    close("CUMIPMT(1E-16,12,1000,1,12,1)*1E16", -5500.0);
    close("RATE(360,PMT(1E-10,360,10000),10000)*1E8", 0.01);
    close("CUMPRINC(1%,1E10,1000,1,1E10,0)", -1000.0);
}

#[test]
fn invalid_terms_types_and_arity_propagate_native_errors() {
    for formula in [
        "EFFECT(0,2)",
        "NOMINAL(-1,12)",
        "NOMINAL(1%,0.99)",
        "EFFECT(1%,0)",
        "PDURATION(0,1,2)",
        "PDURATION(1,0,1)",
        "PDURATION(1,1,-2)",
        "RRI(0,1,2)",
        "RRI(1,-2,3)",
        "RRI(1,2,0)",
        "IPMT(1%,0,12,1)",
        "PPMT(1%,13,12,1)",
        "IPMT(1%,1,2,1,0,2)",
        "PPMT(1%,1,2,1,0,-1)",
        "PMT(0,1,2,3,0.5)",
        "PV(0,1,2,3,2)",
        "FV(0,1,2,3,-1)",
        "NPER(1%,-2,3,0,2)",
        "RATE(12,-1,10,0,1.5)",
        "FV(100%,2000,-1)",
    ] {
        error(formula, "#NUM!");
    }
    for name in ["CUMIPMT", "CUMPRINC"] {
        for args in [
            "0,2,1,1,2,0",
            "1,0,1,1,2,0",
            "1,2,-1,1,2,0",
            "1,2,1,0,2,0",
            "1,2,1,2,1,0",
            "1,2,1,1,3,0",
            "1,2,1,1,2,0.5",
        ] {
            error(&format!("{name}({args})"), "#NUM!");
        }
    }
    for formula in [
        "PMT(1,2)",
        "IRR()",
        "XIRR(1)",
        "NPV(1)",
        "RATE(1,2,3,4,5,6,7)",
        "PV(\"bad\",2,1)",
        "FV(A2:A3,1,2)",
    ] {
        error(formula, "#VALUE!");
    }
    error("PMT(1%,0,1)", "#DIV/0!");
    error("ISPMT(1%,1,0,1)", "#DIV/0!");
    error("PV(#N/A,1,2)", "#N/A");
}

const FUNCTIONS: [&str; 20] = [
    "IRR(B1:B3)",
    "MIRR(B1:B3,5%,10%)",
    "NPV(10%,B1:B3)",
    "XIRR(B1:B3,C1:C3)",
    "XNPV(10%,B1:B3,C1:C3)",
    "FVSCHEDULE(A1,{5%,10%})",
    "CUMIPMT(1%,12,A1,1,6,1)",
    "CUMPRINC(1%,12,A1,1,6,1)",
    "IPMT(1%,2,12,A1)",
    "ISPMT(1%,2,12,A1)",
    "PMT(1%,12,A1)",
    "PPMT(1%,2,12,A1)",
    "EFFECT(A1/1000,12)",
    "FV(1%,12,-A1)",
    "NOMINAL(D13,12)",
    "NPER(1%,-10,A1)",
    "_xlfn.PDURATION(1%,A1,200)",
    "PV(1%,12,D11)",
    "RATE(12,-10,A1)",
    "_xlfn.RRI(12,A1,200)",
];

fn worksheet(principal: f64) -> Workbook {
    let mut book = Workbook::new();
    for (addr, amount) in [("A1", principal), ("B2", 50.0), ("B3", 77.0)] {
        book.set_cell_value(0, a1(addr), CellValue::Number(amount))
            .unwrap();
    }
    book.set_formula(0, a1("B1"), "-A1").unwrap();
    for row in 1..=3 {
        let date = ExcelDate::from_ymd(2000 + row, 1, 1).unwrap();
        book.set_cell_value(0, a1(&format!("C{row}")), CellValue::Date(date))
            .unwrap();
    }
    for (row, formula) in FUNCTIONS.iter().enumerate() {
        book.set_formula(0, a1(&format!("D{}", row + 1)), formula)
            .unwrap();
    }
    book.set_formula(0, a1("E1"), "EFFECT(12%,12)").unwrap();
    book.recalculate().unwrap();
    book
}

fn snapshot(book: &Workbook) -> Vec<(String, String, f64)> {
    book.active_sheet()
        .unwrap()
        .cells()
        .filter_map(|(addr, cell)| {
            let formula = cell.formula.clone()?;
            let Some(CellValue::Number(n)) = cell.cached else {
                panic!("{formula} has unexpected result {:?}", cell.cached)
            };
            Some((addr.to_a1(), formula, n))
        })
        .collect()
}

#[test]
fn clean_and_poisoned_xlsx_recalculate_all_functions_and_round_trip() {
    let baseline = worksheet(100.0);
    let before = snapshot(&baseline);
    let after = snapshot(&worksheet(90.0));
    assert_eq!(before.len(), 22);
    for ((addr, _, a), (_, _, b)) in before.iter().zip(&after) {
        assert_eq!(a == b, addr == "E1", "{addr}");
    }
    let clean = baseline.to_bytes().unwrap();
    let poisoned = replace_part_text(&clean, "xl/worksheets/sheet1.xml", |xml| {
        let mut parts = xml.split("</f><v>");
        let mut rewritten = parts.next().unwrap().to_owned();
        for part in parts {
            rewritten.push_str("</f><v>99999</v>");
            rewritten.push_str(part.split_once("</v>").unwrap().1);
        }
        rewritten
    });
    for bytes in [&clean, &poisoned] {
        let mut book = Workbook::from_bytes(bytes).unwrap();
        if bytes == &poisoned {
            assert_ne!(clean, poisoned);
            assert_eq!(
                snapshot(&book)
                    .iter()
                    .filter(|(_, _, n)| *n == 99999.0)
                    .count(),
                22
            );
        } else {
            assert_eq!(snapshot(&book), before);
        }
        assert_eq!(
            book.evaluate_cell(0, a1("D1")).unwrap(),
            baseline.evaluate_cell(0, a1("D1")).unwrap()
        );
        let mut full = book.clone();
        assert_eq!(full.recalculate().unwrap().recalculated, 22);
        assert_eq!(snapshot(&full), before);
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 22);
        assert_eq!(snapshot(&book), before);
        book.set_cell_value(0, a1("A1"), CellValue::Number(90.0))
            .unwrap();
        let report = book.recalculate_incremental().unwrap();
        assert_eq!((report.dirty, report.recalculated), (21, 21));
        assert_eq!(snapshot(&book), after);
        assert_eq!(book.recalculate_incremental().unwrap().recalculated, 0);
        let mut reopened = Workbook::from_bytes(&book.to_bytes().unwrap()).unwrap();
        assert_eq!(snapshot(&reopened), after);
        assert_eq!(reopened.recalculate().unwrap().recalculated, 22);
        assert_eq!(snapshot(&reopened), after);
    }
}
