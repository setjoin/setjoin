//! Excel LTSC 2024 observations from a headless COM run (C10 #995, X32 #1174).
//! These describe the sampled calls on one build. They do not control Setjoin
//! dispatch or classify functions absent from the sample.

#![forbid(unsafe_code)]

pub const LTSC_2024_VERIFIED_BUILD: &str = "16.0.17932";

/// Baseline probes that calculated cleanly. Separate numeric probes appear below.
pub const BASELINE: &[&str] = &[
    "XLOOKUP",
    "XMATCH",
    "FILTER",
    "SORT",
    "SORTBY",
    "UNIQUE",
    "SEQUENCE",
    "RANDARRAY",
    "LET",
    "LAMBDA",
    "MAP",
    "REDUCE",
    "SCAN",
    "MAKEARRAY",
    "BYROW",
    "BYCOL",
    "VSTACK",
    "HSTACK",
    "TOCOL",
    "TOROW",
    "WRAPROWS",
    "WRAPCOLS",
    "TAKE",
    "CHOOSEROWS",
    "CHOOSECOLS",
    "EXPAND",
    "TEXTBEFORE",
    "TEXTAFTER",
    "TEXTSPLIT",
    "VALUETOTEXT",
    "ARRAYTOTEXT",
    "IFS",
    "SWITCH",
    "CONCAT",
    "TEXTJOIN",
    "FORECAST.ETS",
    "XIRR",
    "RATE",
    "NPV",
    "IRR",
    "INDEX",
    "MATCH",
    "OFFSET",
    "INDIRECT",
];

/// Probes returning Excel's `#NAME?`.
pub const NAME_ERRORS: &[&str] = &[
    "GROUPBY",
    "PIVOTBY",
    "PERCENTOF",
    "TRIMRANGE",
    "REGEXTEST",
    "REGEXEXTRACT",
    "REGEXREPLACE",
    "TRANSLATE",
    "DETECTLANGUAGE",
    "COPILOT",
    "PYTHON",
];

/// Recognized calls. Only FIELDVALUE and IMAGE had reported worksheet literals.
pub const SPECIAL_ERRORS: &[(&str, &str)] = &[
    ("FIELDVALUE", "#FIELD!"),
    ("STOCKHISTORY", "cloud blocked error"),
    ("IMAGE", "#BUSY!"),
    ("PY", "COM error"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CellAddr, CellValue, Workbook};
    use std::collections::BTreeSet;

    #[test]
    fn verified_probes_are_disjoint() {
        assert_eq!(LTSC_2024_VERIFIED_BUILD, "16.0.17932");
        assert_eq!(
            (BASELINE.len(), NAME_ERRORS.len(), SPECIAL_ERRORS.len()),
            (44, 11, 4)
        );
        let mut seen = BTreeSet::new();
        for name in BASELINE
            .iter()
            .chain(NAME_ERRORS)
            .copied()
            .chain(SPECIAL_ERRORS.iter().map(|&(name, _)| name))
        {
            assert!(seen.insert(name), "duplicate probe {name}");
        }
    }

    // The COM summary supplied results only. These formulas and worksheet
    // inputs are reconstructed examples, not a transcript of the native run.
    fn evaluate(book: &mut Workbook, formula: &str) -> f64 {
        let output = CellAddr::from_a1("B1").unwrap();
        book.set_formula(0, output, formula).unwrap();
        match book.evaluate_cell(0, output).unwrap() {
            CellValue::Number(value) => value,
            other => panic!("{formula} expected a number, got {other:?}"),
        }
    }

    #[test]
    fn conditional_aggregates_and_subtotal_are_exact() {
        let mut book = Workbook::new();
        for (address, value) in [("A1", 1.0), ("A2", 5.0), ("A3", 3.0)] {
            book.set_cell_value(
                0,
                CellAddr::from_a1(address).unwrap(),
                CellValue::Number(value),
            )
            .unwrap();
        }
        // All six results are exactly representable. The criterion excludes A2.
        for (formula, expected) in [
            (r#"MAXIFS(A1:A3,A1:A3,"<5")"#, 3.0),
            (r#"MINIFS(A1:A3,A1:A3,"<5")"#, 1.0),
            (r#"SUMIFS(A1:A3,A1:A3,"<5")"#, 4.0),
            (r#"COUNTIFS(A1:A3,"<5")"#, 2.0),
            (r#"AVERAGEIFS(A1:A3,A1:A3,"<5")"#, 2.0),
            ("SUBTOTAL(9,A1:A3)", 9.0),
        ] {
            assert_eq!(evaluate(&mut book, formula), expected, "{formula}");
        }
    }

    #[test]
    fn financial_results_round_to_six_decimals() {
        // XIRR and XNPV span 366 days (2024-01-01 to 2025-01-01).
        // Each observation has six decimal places. Round half away from
        // zero (absolute half-unit 0.0000005), with no relative allowance.
        for (formula, expected) in [
            ("XIRR({-100,110},{45292,45658})", 0.099714),
            ("XNPV(10%,{-100,110},{45292,45658})", -0.026109),
            ("RATE(10,-125,1000)", 0.042775),
            ("NPV(10%,100,100)", 173.553719),
            ("IRR({-100,60,60})", 0.130662),
        ] {
            let actual = evaluate(&mut Workbook::new(), formula);
            assert_eq!(
                (actual * 1e6).round() / 1e6,
                expected,
                "{formula} returned {actual}"
            );
        }
    }

    #[test]
    fn forecast_ets_extends_unit_trend_exactly() {
        // No rounding allowance for the reported integer forecast.
        let formula = "FORECAST.ETS(4,{1,2,3},{1,2,3})";
        assert_eq!(evaluate(&mut Workbook::new(), formula), 4.0, "{formula}");
    }
}
