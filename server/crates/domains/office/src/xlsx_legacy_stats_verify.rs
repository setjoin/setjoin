//! Offline X27 differential checks for already decoded worksheet arguments.
//! Both calls use the spreadsheet engine on a fresh sheet. Only known function
//! names and generated references enter formulas, never caller-supplied syntax.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::{CellAddr, CellValue, Error, Result, Workbook};

/// A scalar literal or one column of referenced cells. The distinction matters
/// for text and logical values in samples. An empty range denotes a blank cell.
#[derive(Clone, Copy, Debug)]
pub enum Argument<'a> {
    Number(f64),
    Boolean(bool),
    Text(&'a str),
    Range(&'a [CellValue]),
}

/// A successful calculation can still reveal a compatibility difference.
#[must_use = "check agrees() or inspect both worksheet results"]
#[derive(Debug, PartialEq)]
pub struct Verification {
    pub canonical_name: &'static str,
    pub legacy: CellValue,
    pub canonical: CellValue,
}

impl Verification {
    /// Require identical worksheet errors and exact rounded, ranked and
    /// discrete results. Independent numerical algorithms use relative
    /// tolerances, with no absolute floor that could erase tiny tails.
    pub fn agrees(&self) -> bool {
        match (&self.legacy, &self.canonical) {
            (CellValue::Error(a), CellValue::Error(b)) => a == b && a != "#NAME?",
            (CellValue::Number(a), CellValue::Number(b)) if a.is_finite() && b.is_finite() => {
                if a == b {
                    return true;
                }
                match self.canonical_name {
                    "CEILING.MATH" | "FLOOR.MATH" | "RANK.EQ" | "PERCENTRANK.INC" | "MODE.SNGL"
                    | "BINOM.INV" => false,
                    _ => {
                        let tolerance = if (1e-100..=1e100).contains(&b.abs()) {
                            2e-11
                        } else {
                            1e-12
                        };
                        (a - b).abs() <= tolerance * b.abs()
                    }
                }
            }
            _ => false,
        }
    }
}

// Arity belongs to the legacy spelling, before inserting flags or dropping
// the TDIST selector. The one-tail name is replaced for a two-tail request.
fn signature(name: &str) -> Option<(&'static str, std::ops::RangeInclusive<usize>)> {
    Some(match name {
        "BETADIST" => ("BETA.DIST", 3..=5),
        "BETAINV" => ("BETA.INV", 3..=5),
        "BINOMDIST" => ("BINOM.DIST", 4..=4),
        "CEILING" => ("CEILING.MATH", 2..=2),
        "CHIDIST" => ("CHISQ.DIST.RT", 2..=2),
        "CHIINV" => ("CHISQ.INV.RT", 2..=2),
        "CHITEST" => ("CHISQ.TEST", 2..=2),
        "CONFIDENCE" => ("CONFIDENCE.NORM", 3..=3),
        "COVAR" => ("COVARIANCE.P", 2..=2),
        "CRITBINOM" => ("BINOM.INV", 3..=3),
        "EXPONDIST" => ("EXPON.DIST", 3..=3),
        "FDIST" => ("F.DIST.RT", 3..=3),
        "FINV" => ("F.INV.RT", 3..=3),
        "FLOOR" => ("FLOOR.MATH", 2..=2),
        "FTEST" => ("F.TEST", 2..=2),
        "GAMMADIST" => ("GAMMA.DIST", 4..=4),
        "GAMMAINV" => ("GAMMA.INV", 3..=3),
        "HYPGEOMDIST" => ("HYPGEOM.DIST", 4..=4),
        "LOGINV" => ("LOGNORM.INV", 3..=3),
        "LOGNORMDIST" => ("LOGNORM.DIST", 3..=3),
        "MODE" => ("MODE.SNGL", 1..=255),
        "NEGBINOMDIST" => ("NEGBINOM.DIST", 3..=3),
        "NORMDIST" => ("NORM.DIST", 4..=4),
        "NORMINV" => ("NORM.INV", 3..=3),
        "NORMSDIST" => ("NORM.S.DIST", 1..=1),
        "NORMSINV" => ("NORM.S.INV", 1..=1),
        "PERCENTILE" => ("PERCENTILE.INC", 2..=2),
        "PERCENTRANK" => ("PERCENTRANK.INC", 2..=3),
        "POISSON" => ("POISSON.DIST", 3..=3),
        "QUARTILE" => ("QUARTILE.INC", 2..=2),
        "RANK" => ("RANK.EQ", 2..=3),
        "STDEV" => ("STDEV.S", 1..=255),
        "STDEVP" => ("STDEV.P", 1..=255),
        "TDIST" => ("T.DIST.RT", 3..=3),
        "TINV" => ("T.INV.2T", 2..=2),
        "TTEST" => ("T.TEST", 4..=4),
        "VAR" => ("VAR.S", 1..=255),
        "VARP" => ("VAR.P", 1..=255),
        "WEIBULL" => ("WEIBULL.DIST", 4..=4),
        "ZTEST" => ("Z.TEST", 2..=3),
        _ => return None,
    })
}

fn error(literal: &str) -> CellValue {
    CellValue::Error(literal.into())
}

fn evaluate(book: &mut Workbook, formula: &str) -> Result<CellValue> {
    let output = CellAddr::new(1, 1)?;
    book.set_formula(0, output, formula)?;
    match book.evaluate_cell(0, output)? {
        CellValue::Number(x) if !x.is_finite() => Ok(error("#NUM!")),
        CellValue::Number(0.0) => Ok(CellValue::Number(0.0)),
        result => Ok(result),
    }
}

fn bind(book: &mut Workbook, args: &[Argument<'_>]) -> Result<Vec<String>> {
    // Share one sample budget across all columns, including both sides of a test.
    let mut remaining = 65_536_usize;
    let mut refs = Vec::with_capacity(args.len());
    for (column, arg) in (2..=CellAddr::MAX_COLUMN).zip(args) {
        let first = CellAddr::new(1, column)?;
        let value = match arg {
            Argument::Number(x) if x.is_finite() => CellValue::Number(*x),
            Argument::Number(_) => error("#NUM!"),
            Argument::Boolean(b) => CellValue::Boolean(*b),
            Argument::Text(text) => CellValue::Text((*text).into()),
            Argument::Range(cells) => {
                remaining = remaining.checked_sub(cells.len()).ok_or_else(|| {
                    Error::LimitExceeded("X27 sample exceeds 65,536 cells".into())
                })?;
                let mut last = first;
                for (row, value) in (1..=CellAddr::MAX_ROW).zip(*cells) {
                    last = CellAddr::new(row, column)?;
                    let value = match value {
                        CellValue::Number(x) if !x.is_finite() => error("#NUM!"),
                        other => other.clone(),
                    };
                    book.set_cell_value(0, last, value)?;
                }
                refs.push(format!("{first}:{last}"));
                continue;
            }
        };
        book.set_cell_value(0, first, value)?;
        // Force scalar coercion so a direct TRUE or numeric string is included
        // in STDEV, while the same value inside a range is filtered out.
        refs.push(format!("(0+{first})"));
    }
    Ok(refs)
}

/// Compare a legacy call to its successor without opening or changing a file.
/// Accepts up to 255 arguments and 65,536 referenced cells in total.
/// Invalid signatures are worksheet #VALUE! results. Unknown names and engine
/// failures are verifier errors and cannot qualify as matching worksheet errors.
pub fn verify(name: &str, args: &[Argument<'_>]) -> Result<Verification> {
    if name.len() > 32 {
        return Err(Error::Unsupported("unknown X27 function".into()));
    }
    let name = name.to_ascii_uppercase();
    let name = name.strip_prefix("_XLFN.").unwrap_or(&name);
    let (mut canonical_name, arity) =
        signature(name).ok_or_else(|| Error::Unsupported("unknown X27 function".into()))?;
    if args.len() > 255 {
        return Err(Error::LimitExceeded("more than 255 arguments".into()));
    }
    let mut book = Workbook::with_sheet_name("X27")?;
    let refs = bind(&mut book, args)?;
    let legacy = evaluate(&mut book, &format!("{name}({})", refs.join(",")))?;
    let canonical = if arity.contains(&args.len()) {
        successor(&mut book, name, &mut canonical_name, args, refs)?
    } else {
        error("#VALUE!")
    };
    Ok(Verification {
        canonical_name,
        legacy,
        canonical,
    })
}

fn successor(
    book: &mut Workbook,
    name: &str,
    target: &mut &'static str,
    inputs: &[Argument<'_>],
    mut args: Vec<String>,
) -> Result<CellValue> {
    match name {
        "NORMSDIST" | "LOGNORMDIST" => args.push("TRUE".into()),
        "HYPGEOMDIST" | "NEGBINOMDIST" => args.push("FALSE".into()),
        "BETADIST" => {
            // The optional lower and upper bounds follow the cumulative flag.
            let Some((shape, bounds)) = args.split_at_checked(3) else {
                return Ok(error("#VALUE!"));
            };
            args = [shape, &["TRUE".into()], bounds].concat();
        }
        "TDIST" | "CEILING" | "FLOOR" => {
            // Coerce in argument order before checking domains. Only text
            // needs a separate worksheet calculation.
            let mut values = Vec::with_capacity(args.len());
            for (arg, reference) in inputs.iter().zip(&args) {
                match arg {
                    Argument::Number(n) if n.is_finite() => values.push(*n),
                    Argument::Number(_) => return Ok(error("#NUM!")),
                    Argument::Boolean(b) => values.push(f64::from(*b)),
                    Argument::Range(_) => return Ok(error("#VALUE!")),
                    Argument::Text(_) => match evaluate(book, reference)? {
                        CellValue::Number(n) => values.push(n),
                        e => return Ok(e),
                    },
                }
            }
            match values.as_slice() {
                &[x, _, tails] => {
                    *target = match tails.trunc() {
                        1.0 if x >= 0.0 => "T.DIST.RT",
                        2.0 if x >= 0.0 => "T.DIST.2T",
                        _ => return Ok(error("#NUM!")),
                    };
                    args.pop();
                }
                &[x, step] => {
                    if x == 0.0 || (step == 0.0 && name == "CEILING") {
                        return Ok(CellValue::Number(0.0));
                    }
                    if step == 0.0 {
                        return Ok(error("#DIV/0!"));
                    }
                    if (x > 0.0 && step < 0.0) || !(x / step).is_finite() {
                        return Ok(error("#NUM!"));
                    }
                    // .MATH takes an absolute step and a separate direction flag.
                    args.push(if step < 0.0 { "1" } else { "0" }.into());
                }
                _ => return Ok(error("#VALUE!")),
            }
        }
        _ => {}
    }
    evaluate(book, &format!("{target}({})", args.join(",")))
}

#[cfg(test)]
mod tests {
    use super::Argument::{Boolean, Number as N, Range, Text};
    use super::*;

    fn check(name: &str, args: &[Argument<'_>], expected: CellValue) -> Result<()> {
        let report = verify(name, args)?;
        assert_eq!(report.legacy, expected, "{name}");
        assert!(report.agrees(), "{name}: {report:?}");
        Ok(())
    }

    #[test]
    fn sample_and_population_divisors_and_reference_filtering() -> Result<()> {
        let sample = [
            CellValue::Number(1.0),
            CellValue::Boolean(true),
            CellValue::Empty,
            CellValue::Text("7".into()),
            CellValue::Number(3.0),
        ];
        for (name, target, value) in [
            ("_xlfn.StDev", "STDEV.S", 2.0_f64.sqrt()),
            ("STDEVP", "STDEV.P", 1.0),
            ("var", "VAR.S", 2.0),
            ("VARP", "VAR.P", 1.0),
        ] {
            let report = verify(name, &[Range(&sample)])?;
            assert_eq!(report.canonical_name, target);
            assert_eq!(report.legacy, CellValue::Number(value));
            assert!(report.agrees(), "{report:?}");
        }
        check(
            "VAR",
            &[N(1.0), Boolean(true), Text("4")],
            CellValue::Number(3.0),
        )?;
        check("STDEVP", &[N(42.0)], CellValue::Number(0.0))?;
        check("VARP", &[Range(&[])], error("#DIV/0!"))?;
        for name in ["STDEV", "VAR"] {
            check(name, &[N(1.0)], error("#DIV/0!"))?;
        }
        Ok(())
    }

    #[test]
    fn tied_ranks_inclusive_interpolation_and_truncated_significance() -> Result<()> {
        let values = [8.0, 2.0, 2.0, 1.0, 5.0].map(CellValue::Number);
        let data = Range(&values);
        check("RANK", &[N(2.0), data], CellValue::Number(3.0))?;
        check("RANK", &[N(2.0), data, N(1.0)], CellValue::Number(2.0))?;
        check("RANK", &[N(4.0), data], error("#N/A"))?;
        check("MODE", &[data], CellValue::Number(2.0))?;
        for (name, k, expected) in [
            ("PERCENTILE", 0.0, 1.0),
            ("PERCENTILE", 0.625, 3.5),
            ("PERCENTILE", 1.0, 8.0),
            ("QUARTILE", 3.9, 5.0),
            ("QUARTILE", 4.0, 8.0),
        ] {
            check(name, &[data, N(k)], CellValue::Number(expected))?;
        }
        check("PERCENTILE", &[data, N(1.1)], error("#NUM!"))?;
        check("QUARTILE", &[data, N(-0.1)], error("#NUM!"))?;
        let sequence = [0.0, 1.0, 2.0, 3.0].map(CellValue::Number);
        check(
            "PERCENTRANK",
            &[Range(&sequence), N(1.25), N(2.0)],
            CellValue::Number(0.41),
        )
    }

    #[test]
    fn paired_ranges_keep_holes_and_degenerate_sample_errors() -> Result<()> {
        let x = [
            CellValue::Number(1.0),
            CellValue::Empty,
            CellValue::Number(3.0),
        ];
        let y = [2.0, 100.0, 6.0].map(CellValue::Number);
        check("COVAR", &[Range(&x), Range(&y)], CellValue::Number(2.0))?;
        let flat = [2.0, 2.0, 2.0].map(CellValue::Number);
        check("FTEST", &[Range(&flat), Range(&y)], error("#DIV/0!"))?;
        check(
            "TTEST",
            &[Range(&x), Range(&y), N(3.0), N(1.0)],
            error("#NUM!"),
        )?;
        check("ZTEST", &[Range(&flat), N(2.0), N(0.0)], error("#NUM!"))?;
        let expected = [1.0, 0.0, 1.0].map(CellValue::Number);
        check("CHITEST", &[Range(&y), Range(&expected)], error("#DIV/0!"))
    }

    #[test]
    fn cumulative_flags_bounds_and_tails() -> Result<()> {
        let cases: &[(&str, &str, &[Argument<'_>], f64)] = &[
            ("NORMSDIST", "NORM.S.DIST", &[N(1.0)], 0.8413447460685429),
            ("NORMSINV", "NORM.S.INV", &[N(0.5)], 0.0),
            (
                "LOGNORMDIST",
                "LOGNORM.DIST",
                &[N(1.0), N(0.0), N(1.0)],
                0.5,
            ),
            (
                "BETADIST",
                "BETA.DIST",
                &[N(3.0), N(2.0), N(1.0), N(2.0), N(6.0)],
                0.0625,
            ),
            (
                "HYPGEOMDIST",
                "HYPGEOM.DIST",
                &[N(1.0), N(2.0), N(3.0), N(6.0)],
                0.6,
            ),
            (
                "NEGBINOMDIST",
                "NEGBINOM.DIST",
                &[N(1.0), N(2.0), N(0.5)],
                0.25,
            ),
            ("TDIST", "T.DIST.RT", &[N(1.0), N(1.0), N(1.0)], 0.25),
            ("TDIST", "T.DIST.2T", &[N(1.0), N(1.0), N(2.0)], 0.5),
            ("TINV", "T.INV.2T", &[N(0.05), N(10.9)], 2.228138851986274),
        ];
        for &(name, target, args, expected) in cases {
            let report = verify(name, args)?;
            assert_eq!(report.canonical_name, target);
            assert!(report.agrees(), "{name}: {report:?}");
            assert!(matches!(report.legacy, CellValue::Number(x) if (x - expected).abs() < 1e-12));
        }
        check("TINV", &[N(1.0), N(2.0)], CellValue::Number(0.0))?;
        check("TINV", &[N(0.0), N(2.0)], error("#NUM!"))?;
        check("TDIST", &[N(-1.0), N(2.0), N(1.0)], error("#NUM!"))?;
        check("TDIST", &[N(1.0), N(2.0), N(3.0)], error("#NUM!"))?;
        check("NORMSDIST", &[N(0.0), Boolean(true)], error("#VALUE!"))
    }

    #[test]
    fn legacy_rounding_is_exact_for_signs_zero_and_decimal_multiples() -> Result<()> {
        for (x, step, ceiling, floor) in [
            (0.0, 0.0, 0.0, 0.0),
            (3.0, 2.0, 4.0, 2.0),
            (-3.0, 2.0, -2.0, -4.0),
            (-3.0, -2.0, -4.0, -2.0),
            (0.14, 0.01, 0.14, 0.14),
            (0.3, 0.1, 0.3, 0.3),
        ] {
            let args = [N(x), N(step)];
            check("CEILING", &args, CellValue::Number(ceiling))?;
            check("FLOOR", &args, CellValue::Number(floor))?;
        }
        for name in ["CEILING", "FLOOR"] {
            check(name, &[N(3.0), N(-2.0)], error("#NUM!"))?;
            check(name, &[N(1.0)], error("#VALUE!"))?;
            check(name, &[N(f64::MAX), N(0.1)], error("#NUM!"))?;
        }
        check("CEILING", &[N(-3.0), N(0.0)], CellValue::Number(0.0))?;
        check("FLOOR", &[N(-3.0), N(0.0)], error("#DIV/0!"))?;
        check("CEILING", &[N(f64::MAX), N(1.0e308)], error("#NUM!"))?;
        // A one-ULP discrepancy must fail even inside the numerical tolerance.
        let mut report = verify("CEILING", &[N(1.0), N(1.0)])?;
        assert_eq!(report.canonical, CellValue::Number(1.0));
        report.legacy = CellValue::Number(1.0_f64.next_up());
        assert!(!report.agrees());
        Ok(())
    }

    #[test]
    fn invalid_inputs_and_mismatches_cannot_become_numeric_passes() -> Result<()> {
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            check("NORMSDIST", &[N(x)], error("#NUM!"))?;
            check("VAR", &[Range(&[CellValue::Number(x)])], error("#NUM!"))?;
        }
        check("LOGINV", &[N(0.9), N(1000.0), N(2.0)], error("#NUM!"))?;
        check("NORMSDIST", &[Text("bad")], error("#VALUE!"))?;
        assert!(verify("T.INV", &[N(0.5), N(2.0)]).is_err());
        assert!(verify("VAR(1)+SUM", &[N(1.0)]).is_err());
        assert!(verify("VAR", &[N(0.0); 256]).is_err());
        let mut report = verify("FLOOR", &[N(1.0), N(0.0)])?;
        report.canonical = error("#NUM!");
        assert!(!report.agrees());
        report.canonical = CellValue::Number(f64::INFINITY);
        report.legacy = report.canonical.clone();
        assert!(!report.agrees());
        Ok(())
    }
}
