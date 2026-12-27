//! Independent in-memory X16 checks for one predictor (#1090, Stage A).
//! Inputs are decoded cells in worksheet order. No formula caches or workbook I/O.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::{is_supported_error, CellValue, MAX_TEXT_UNITS};

/// X16 dense range and spill limit, applied before filtering or allocation.
pub const MAX_SAMPLES: usize = 65_536;

const NA: &str = "#N/A";
const DIV0: &str = "#DIV/0!";
const NUM: &str = "#NUM!";
const VALUE: &str = "#VALUE!";

type Series<'a> = &'a [CellValue];
type Numeric<T> = Result<T, &'static str>;

/// Arguments follow Excel order (known y before known x, target first for
/// FORECAST.LINEAR). TREND accepts one predictor and a vector of targets.
#[derive(Clone, Copy, Debug)]
pub enum Formula<'a> {
    Slope(Series<'a>, Series<'a>),
    Intercept(Series<'a>, Series<'a>),
    Rsq(Series<'a>, Series<'a>),
    Correl(Series<'a>, Series<'a>),
    ForecastLinear(&'a CellValue, Series<'a>, Series<'a>),
    Trend {
        known_y: Series<'a>,
        /// Omit to use the time index 1 through n.
        known_x: Option<Series<'a>>,
        /// Omit to predict at the original observations.
        new_x: Option<Series<'a>>,
        /// Excel's const argument defaults to true.
        fit_intercept: bool,
    },
}

impl<'a> Formula<'a> {
    /// Return one number per output cell, or the first Excel error literal.
    pub fn evaluate(self) -> Result<Vec<f64>, &'a str> {
        use Formula::*;
        let (ys, xs, target) = match self {
            Slope(y, x) | Intercept(y, x) | Rsq(y, x) | Correl(y, x) => (y, x, 0.0),
            ForecastLinear(t, y, x) => (y, x, scalar(t)?),
            Trend {
                known_y,
                known_x,
                new_x,
                fit_intercept,
            } => return trend(known_y, known_x, new_x, fit_intercept),
        };

        // Propagate errors in argument order, even on rows later excluded
        // from the fit. Test dimensions before dropping nonnumeric pairs.
        check_range(ys)?;
        check_range(xs)?;
        if ys.len() != xs.len() {
            return Err(NA);
        }
        let (x, y): (Vec<_>, Vec<_>) = xs
            .iter()
            .zip(ys)
            .filter_map(|(x, y)| number(x).zip(number(y)))
            .unzip();
        let fit = Fit::new(&x, &y, true)?;
        let value = match self {
            Correl(..) | Rsq(..) => {
                // Take roots separately so xx * yy cannot overflow.
                let yy = sum(y.iter().map(|&v| fit.y.delta(v).powi(2)))?;
                if yy == 0.0 {
                    return Err(DIV0);
                }
                let r = finite(fit.xy / fit.xx.sqrt() / yy.sqrt())?.clamp(-1.0, 1.0);
                if matches!(self, Rsq(..)) {
                    r * r
                } else {
                    r
                }
            }
            Slope(..) => fit.slope()?,
            _ => {
                let predict = fit.predictor()?;
                predict(target)?
            }
        };
        Ok(vec![value])
    }

    /// Compare a captured scalar or spill using the X16 synthetic fixture
    /// tolerance. Literal errors, cell types and the output count are exact.
    pub fn verify(self, observed: &[CellValue]) -> bool {
        match self.evaluate() {
            Err(error) => matches!(observed, [CellValue::Error(actual)] if actual == error),
            Ok(expected) => {
                expected.len() == observed.len()
                    && expected.iter().zip(observed).all(|(&want, cell)| {
                        matches!(cell, CellValue::Number(got) if got.is_finite()
                            && (got - want).abs() <= 1e-10 * want.abs().max(1.0))
                    })
            }
        }
    }
}

fn check_range(cells: &[CellValue]) -> Result<(), &str> {
    if cells.len() > MAX_SAMPLES {
        return Err(VALUE);
    }
    for cell in cells {
        if matches!(cell, CellValue::Number(n) if !n.is_finite()) {
            return Err(NUM);
        }
        if let CellValue::Error(error) = cell {
            return Err(if is_supported_error(error) {
                error
            } else {
                VALUE
            });
        }
    }
    Ok(())
}

fn number(cell: &CellValue) -> Option<f64> {
    match cell {
        CellValue::Number(n) => Some(*n),
        CellValue::Date(date) => Some(date.serial()),
        _ => None,
    }
}

fn scalar(cell: &CellValue) -> Result<f64, &str> {
    check_range(std::slice::from_ref(cell))?;
    match cell {
        CellValue::Empty => Ok(0.0),
        CellValue::Boolean(flag) => Ok(if *flag { 1.0 } else { 0.0 }),
        CellValue::Text(text) => {
            if text.encode_utf16().nth(MAX_TEXT_UNITS).is_some() {
                return Err(VALUE);
            }
            let text = text.trim();
            let percent = text.strip_suffix('%');
            let value = percent
                .unwrap_or(text)
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|value| value.is_finite())
                .ok_or(VALUE)?;
            Ok(if percent.is_some() {
                value / 100.0
            } else {
                value
            })
        }
        _ => finite(number(cell).ok_or(VALUE)?),
    }
}

fn dense(cells: Series<'_>) -> Numeric<Vec<f64>> {
    if cells.iter().all(|cell| number(cell).is_none()) {
        return Err(DIV0);
    }
    cells
        .iter()
        .map(|cell| finite(number(cell).ok_or(VALUE)?))
        .collect()
}

fn trend<'a>(
    ys: Series<'a>,
    xs: Option<Series<'a>>,
    targets: Option<Series<'a>>,
    fit_intercept: bool,
) -> Result<Vec<f64>, &'a str> {
    check_range(ys)?;
    if let Some(xs) = xs {
        check_range(xs)?;
    }
    if let Some(targets) = targets {
        check_range(targets)?;
    }
    if xs.is_some_and(|xs| xs.len() != ys.len()) {
        return Err(NA);
    }
    if ys.len() < 2 {
        return Err(DIV0);
    }
    let y = dense(ys)?;
    let x = match xs {
        Some(xs) => dense(xs)?,
        None => (1..=y.len()).map(|i| i as f64).collect(),
    };
    let predict = Fit::new(&x, &y, fit_intercept)?.predictor()?;
    let mut predictions = match targets {
        Some(cells) => dense(cells)?,
        None => x,
    };
    for t in &mut predictions {
        *t = predict(*t)?;
    }
    Ok(predictions)
}

fn finite(value: f64) -> Numeric<f64> {
    if value.is_finite() {
        Ok(value)
    } else {
        Err(NUM)
    }
}

// Neumaier compensation also retains small terms when cross-products cancel.
fn sum(terms: impl Iterator<Item = f64>) -> Numeric<f64> {
    let (mut total, mut correction) = (0.0_f64, 0.0);
    for term in terms {
        let next = finite(total + term)?;
        correction += if total.abs() >= term.abs() {
            (total - next) + term
        } else {
            (term - next) + total
        };
        total = next;
    }
    finite(total + correction)
}

/// Keep the mean in two parts so even a sub-ULP offset survives centering.
#[derive(Default)]
struct Center {
    origin: f64,
    offset: f64,
}

impl Center {
    fn of(values: &[f64]) -> Numeric<Self> {
        let origin = *values.first().ok_or(DIV0)?;
        let offset = sum(values.iter().map(|v| v - origin))? / values.len() as f64;
        Ok(Self { origin, offset })
    }

    fn delta(&self, value: f64) -> f64 {
        (value - self.origin) - self.offset
    }
}

struct Fit {
    x: Center,
    y: Center,
    xx: f64,
    xy: f64,
}

impl Fit {
    fn new(xs: &[f64], ys: &[f64], fit_intercept: bool) -> Numeric<Self> {
        if xs.len() < 2 {
            return Err(DIV0);
        }
        let (x, y) = if fit_intercept {
            (Center::of(xs)?, Center::of(ys)?)
        } else {
            (Center::default(), Center::default())
        };
        let xx = sum(xs.iter().map(|&v| x.delta(v).powi(2)))?;
        if xx == 0.0 {
            return Err(DIV0);
        }
        let xy = sum(xs.iter().zip(ys).map(|(&a, &b)| x.delta(a) * y.delta(b)))?;
        Ok(Self { x, y, xx, xy })
    }

    fn slope(&self) -> Numeric<f64> {
        finite(self.xy / self.xx)
    }

    fn predictor(self) -> Numeric<impl Fn(f64) -> Numeric<f64>> {
        let slope = self.slope()?;
        let correction = finite((-slope).mul_add(self.x.offset, self.y.offset))?;
        // Evaluate around the first point. Forming a rounded intercept and
        // adding slope * target would lose precision for distant time origins.
        Ok(move |target| {
            let base = slope.mul_add(target - self.x.origin, self.y.origin);
            finite(base + correction)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CellValue::{Boolean, Empty, Error, Number as N, Text};
    use Formula::*;

    #[test]
    fn noisy_series_matches_the_x16_fixture() {
        let x = [N(1.0), N(2.0), N(3.0), N(4.0)];
        let y = [N(1.0), N(3.0), N(3.0), N(5.0)];
        for (formula, expected) in [
            (Slope(&y, &x), 1.2),
            (Intercept(&y, &x), 0.0),
            (Correl(&y, &x), 0.9_f64.sqrt()),
            (Rsq(&y, &x), 0.9),
            (ForecastLinear(&N(5.0), &y, &x), 6.0),
        ] {
            assert!(formula.verify(&[N(expected)]), "{formula:?}");
        }
    }

    #[test]
    fn pairing_keeps_positions_dates_and_zeroes() -> setjoin_spreadsheet::Result<()> {
        let day = setjoin_spreadsheet::ExcelDate::from_serial(4.0)?;
        let x = [N(0.0), N(1.0), Boolean(true), Empty, CellValue::Date(day)];
        let y = [N(7.0), Text("8".into()), N(9.0), N(11.0), N(-1.0)];
        assert_eq!(Slope(&y, &x).evaluate(), Ok(vec![-2.0]));
        assert_eq!(Intercept(&y, &x).evaluate(), Ok(vec![7.0]));
        assert!(Correl(&y, &x).verify(&[N(-1.0)]));
        assert!(Rsq(&y, &x).verify(&[N(1.0)]));
        assert!(ForecastLinear(&Text(" 50% ".into()), &y, &x).verify(&[N(6.0)]));
        Ok(())
    }

    #[test]
    fn shifted_means_retain_fractional_offsets() {
        // The midpoint of these adjacent x values cannot be stored as f64.
        let origin = 4_503_599_627_370_496.0;
        let x = [N(origin), N(origin + 1.0)];
        let y = [N(10.0), N(13.0)];
        assert_eq!(Slope(&y, &x).evaluate(), Ok(vec![3.0]));
        assert_eq!(
            ForecastLinear(&N(origin + 2.0), &y, &x).evaluate(),
            Ok(vec![16.0])
        );
        let x = [N(1e12 + 1.0), N(1e12 + 2.0), N(1e12 + 3.0)];
        let y = [N(3e12 + 10.0), N(3e12 + 13.0), N(3e12 + 16.0)];
        assert_eq!(Intercept(&y, &x).evaluate(), Ok(vec![7.0]));
    }

    #[test]
    fn trend_fits_once_and_preserves_target_order() {
        let y = [N(3.0), N(5.0), N(7.0)];
        let targets = [N(5.0), N(-1.0), N(5.0)];
        let trend = Trend {
            known_y: &y,
            known_x: None,
            new_x: Some(&targets),
            fit_intercept: true,
        };
        assert!(trend.verify(&[N(11.0), N(-1.0), N(11.0)]));
        assert!(!trend.verify(&[N(11.0)]));
        assert!(!trend.verify(&[N(-1.0), N(11.0), N(11.0)]));
        let x = [N(0.0), N(1.0), N(2.0)];
        let fit = Trend {
            known_y: &y,
            known_x: Some(&x),
            new_x: None,
            fit_intercept: false,
        };
        // With the intercept fixed at zero, sum(x*y)/sum(x*x) = 19/5.
        assert!(fit.verify(&[N(0.0), N(3.8), N(7.6)]));
    }

    #[test]
    fn input_errors_precede_shape_then_count_then_arithmetic() {
        let y = [Empty, Error("#REF!".into()), Error("#NAME?".into())];
        let x = [Error("#DIV/0!".into())];
        assert_eq!(
            ForecastLinear(&Error("#NULL!".into()), &y, &x).evaluate(),
            Err("#NULL!")
        );
        assert_eq!(
            ForecastLinear(&Text("bad".into()), &y, &x).evaluate(),
            Err("#VALUE!")
        );
        assert_eq!(Slope(&y, &x).evaluate(), Err("#REF!"));
        assert_eq!(Rsq(&[], &x).evaluate(), Err("#DIV/0!"));
        let bad = [N(f64::NAN)];
        assert_eq!(Correl(&bad, &[]).evaluate(), Err("#NUM!"));
        assert_eq!(Intercept(&bad, &bad).evaluate(), Err("#NUM!"));
        assert_eq!(
            ForecastLinear(&N(1.0), &[Empty], &[Empty, Empty]).evaluate(),
            Err("#N/A")
        );
        assert_eq!(
            Slope(&[N(1.0), Empty], &[Empty, N(2.0)]).evaluate(),
            Err("#DIV/0!")
        );
        assert_eq!(Rsq(&[], &[]).evaluate(), Err("#DIV/0!"));
    }

    #[test]
    fn trend_requires_aligned_dense_samples() {
        let y = [N(1.0), N(2.0)];
        let check = |x: &[CellValue], new_x: &[CellValue]| {
            Trend {
                known_y: &y,
                known_x: Some(x),
                new_x: Some(new_x),
                fit_intercept: true,
            }
            .evaluate()
            .map_err(str::to_owned)
        };
        assert_eq!(check(&[], &[Error("#REF!".into())]), Err("#REF!".into()));
        assert_eq!(check(&[], &y), Err("#N/A".into()));
        assert_eq!(check(&[Empty, N(1.0)], &y), Err("#VALUE!".into()));
        assert_eq!(check(&y, &[Empty, N(1.0)]), Err("#VALUE!".into()));
        assert_eq!(check(&[N(1.0), N(1.0)], &y), Err("#DIV/0!".into()));
        assert_eq!(check(&y, &[]), Err("#DIV/0!".into()));
    }

    #[test]
    fn only_correlation_needs_response_variance() {
        let x = [N(1.0), N(2.0)];
        let flat = [N(4.0), N(4.0)];
        assert_eq!(Slope(&flat, &x).evaluate(), Ok(vec![0.0]));
        assert_eq!(Intercept(&flat, &x).evaluate(), Ok(vec![4.0]));
        assert_eq!(ForecastLinear(&N(8.0), &flat, &x).evaluate(), Ok(vec![4.0]));
        for formula in [
            Slope(&x, &flat),
            Intercept(&x, &flat),
            ForecastLinear(&N(8.0), &x, &flat),
            Correl(&x, &flat),
            Correl(&flat, &x),
            Rsq(&flat, &x),
        ] {
            assert!(formula.verify(&[Error("#DIV/0!".into())]));
            assert!(!formula.verify(&[Error("#NUM!".into())]));
        }
    }

    #[test]
    fn scalar_rejects_non_finite_text() {
        for text in ["NaN", "inf", "-inf", "infinity", "inf%"] {
            assert_eq!(scalar(&Text(text.into())), Err("#VALUE!"), "{text}");
        }
    }

    #[test]
    fn scalar_limits_utf16_units_before_trimming() {
        let at_limit = "\u{3000}".repeat(MAX_TEXT_UNITS - 1) + "1";
        assert_eq!(scalar(&Text(at_limit)), Ok(1.0));
        for spaces in [MAX_TEXT_UNITS, 32_768] {
            assert_eq!(scalar(&Text(" ".repeat(spaces) + "1")), Err("#VALUE!"));
        }
    }

    #[test]
    fn non_finite_numbers_fail_before_pair_filtering() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let numbers = [N(1.0), N(2.0), N(bad)];
            for other in [Empty, Text("x".into()), Boolean(true)] {
                let mixed = [N(3.0), N(5.0), other];
                for (y, x) in [(&numbers, &mixed), (&mixed, &numbers)] {
                    for formula in [
                        Slope(y, x),
                        Intercept(y, x),
                        Rsq(y, x),
                        Correl(y, x),
                        ForecastLinear(&N(4.0), y, x),
                    ] {
                        assert_eq!(formula.evaluate(), Err("#NUM!"), "{formula:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn non_finite_inputs_intermediates_and_predictions_fail_atomically() {
        let x = [N(0.0), N(1.0)];
        let y = [N(0.0), N(2.0)];
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(Slope(&[N(bad), N(1.0)], &x).evaluate(), Err("#NUM!"));
            assert_eq!(ForecastLinear(&N(bad), &y, &x).evaluate(), Err("#NUM!"));
            assert!(!Slope(&y, &x).verify(&[N(bad)]));
        }
        assert_eq!(Slope(&y, &[N(0.0), N(1e200)]).evaluate(), Err("#NUM!"));
        assert_eq!(
            ForecastLinear(&N(f64::MAX), &y, &x).evaluate(),
            Err("#NUM!")
        );
        let targets = [N(1.0), N(f64::MAX)];
        let trend = Trend {
            known_y: &y,
            known_x: Some(&x),
            new_x: Some(&targets),
            fit_intercept: true,
        };
        assert_eq!(trend.evaluate(), Err("#NUM!"));
        let large = [N(0.0), N(1e150)];
        assert!(Correl(&large, &large).verify(&[N(1.0)]));
    }

    #[test]
    fn cap_applies_to_raw_ranges_and_predictions() {
        let mut samples: Vec<_> = (0..MAX_SAMPLES).map(|i| N(i as f64)).collect();
        assert_eq!(Slope(&samples, &samples).evaluate(), Ok(vec![1.0]));
        samples.push(Empty);
        assert_eq!(Slope(&samples, &samples).evaluate(), Err("#VALUE!"));
        let y = [N(1.0), N(2.0)];
        let trend = Trend {
            known_y: &y,
            known_x: None,
            new_x: Some(&samples),
            fit_intercept: true,
        };
        assert_eq!(trend.evaluate(), Err("#VALUE!"));
    }
}
