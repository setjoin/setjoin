//! X18 Stage A (#1092). Independent reference values for numeric XLSX inputs.
//! Callers supply already-coerced samples, sizes and selectors. No workbook
//! evaluation, I/O or allocation is needed to verify a result.
#![forbid(unsafe_code)]

/// Per input array, matching the pinned XLSX handoff's cell budget.
pub const MAX_SAMPLE_SIZE: usize = 8_192;

const DIV_ZERO: &str = "#DIV/0!";
const NUM: &str = "#NUM!";
const NA: &str = "#N/A";

/// A finite reference value or an Excel error literal.
pub type StatResult<T = f64> = Result<T, &'static str>;

fn finite(x: f64) -> StatResult {
    x.is_finite().then_some(x).ok_or(NUM)
}

fn positive(x: f64) -> StatResult {
    (x.is_finite() && x > 0.0).then_some(x).ok_or(NUM)
}

fn positive_variance(x: f64) -> StatResult {
    (finite(x)? > 0.0).then_some(x).ok_or(DIV_ZERO)
}

fn degrees(df: f64) -> StatResult {
    if finite(df)? < 1.0 {
        return Err(DIV_ZERO);
    }
    Ok(df)
}

fn bounded(size: usize) -> StatResult<()> {
    (size <= MAX_SAMPLE_SIZE).then_some(()).ok_or(NUM)
}

/// CONFIDENCE.NORM returns the two-sided interval's half-width.
pub fn confidence_norm(alpha: f64, sigma: f64, size: usize) -> StatResult {
    confidence(alpha, sigma, size, false)
}

/// CONFIDENCE.T uses a Student distribution with size - 1 degrees of freedom.
pub fn confidence_t(alpha: f64, sigma: f64, size: usize) -> StatResult {
    confidence(alpha, sigma, size, true)
}

fn confidence(alpha: f64, sigma: f64, size: usize, student: bool) -> StatResult {
    bounded(size)?;
    if !(alpha > 0.0 && alpha < 1.0) || size == 0 {
        return Err(NUM);
    }
    let scale = positive(sigma)? / (size as f64).sqrt();
    let df = size as f64 - 1.0;
    if student {
        degrees(df)?;
    }

    // Positive finite binary64 bit patterns have the same ordering as their
    // values. Bisect in at most 63 steps, including for extreme quantiles.
    // Invert the two-sided tail directly so 1 - alpha/2 cannot round to 1.
    let (mut low, mut high) = (0_u64, f64::MAX.to_bits());
    while high - low > 1 {
        let mid = low.midpoint(high);
        let x = f64::from_bits(mid);
        let (outside, inside) = if student {
            student_tails(x, df)?
        } else {
            gamma_tails(0.5, 0.5 * x * x)?
        };
        let too_small = if alpha <= 0.5 {
            outside > alpha
        } else {
            inside < 1.0 - alpha
        };
        if too_small {
            low = mid;
        } else {
            high = mid;
        }
    }
    finite(f64::from_bits(high) * scale)
}

// Welford updates on offsets retain small differences at a large common
// baseline. A paired test streams the differences through the same code.
struct Sample {
    n: f64,
    origin: f64,
    offset: f64,
    m2: f64,
}

impl Sample {
    fn collect(mut values: impl ExactSizeIterator<Item = f64>) -> StatResult<Self> {
        bounded(values.len())?;
        let origin = finite(values.next().ok_or(DIV_ZERO)?)?;
        let (mut n, mut offset, mut m2) = (1.0, 0.0, 0.0);
        for value in values {
            let centered = finite(value)? - origin;
            let delta = centered - offset;
            n += 1.0;
            offset += delta / n;
            m2 += delta * (centered - offset);
        }
        Ok(Self {
            n,
            origin,
            offset: finite(offset)?,
            // A known-sigma Z test needs only the mean. Check the sum of
            // squares for overflow when a variance is actually required.
            m2,
        })
    }

    fn variance(&self) -> StatResult {
        if self.n < 2.0 {
            return Err(DIV_ZERO);
        }
        // A constant sample can still contribute to a pooled or Welch test.
        finite(self.m2 / (self.n - 1.0))
    }
}

/// Z.TEST returns the signed normal right tail. Omit sigma to estimate it
/// from the sample, or supply a known population standard deviation.
pub fn z_test(values: &[f64], x: f64, sigma: Option<f64>) -> StatResult {
    if values.is_empty() {
        return Err(NA);
    }
    let sample = Sample::collect(values.iter().copied())?;
    let sd = match sigma {
        Some(s) => positive(s)?,
        None => positive_variance(sample.variance()?)?.sqrt(),
    };
    let diff = (sample.origin - finite(x)?) + sample.offset;
    let z = finite(diff / sd * sample.n.sqrt())?;
    let tail = 0.5 * gamma_tails(0.5, 0.5 * z * z)?.0;
    Ok(if z < 0.0 { 1.0 - tail } else { tail })
}

/// T.TEST accepts one or two tails and Excel types 1 (paired), 2 (pooled)
/// and 3 (Welch). Only type 1 requires equal lengths.
pub fn t_test(a: &[f64], b: &[f64], tails: u8, kind: u8) -> StatResult {
    if !matches!(tails, 1 | 2) || !matches!(kind, 1..=3) {
        return Err(NUM);
    }
    let (diff, variance, df) = if kind == 1 {
        if a.len() != b.len() {
            return Err(NA);
        }
        let d = Sample::collect(a.iter().zip(b).map(|(x, y)| x - y))?;
        (d.origin + d.offset, d.variance()? / d.n, d.n - 1.0)
    } else {
        let a = Sample::collect(a.iter().copied())?;
        let b = Sample::collect(b.iter().copied())?;
        let (va, vb) = (a.variance()?, b.variance()?);
        let diff = (a.origin - b.origin) + (a.offset - b.offset);
        if kind == 2 {
            let df = a.n + b.n - 2.0;
            let pooled = (a.m2 + b.m2) / df;
            (diff, pooled * (a.n.recip() + b.n.recip()), df)
        } else {
            let (u, v) = (va / a.n, vb / b.n);
            let sum = positive_variance(u + v)?;
            // Normalized weights avoid squaring the scale of the variances.
            let df = ((u / sum).powi(2) / (a.n - 1.0) + (v / sum).powi(2) / (b.n - 1.0)).recip();
            (diff, sum, df)
        }
    };
    let t = finite(diff.abs() / positive_variance(variance)?.sqrt())?;
    Ok(student_tails(t, degrees(df)?)?.0 * (f64::from(tails) / 2.0))
}

/// F.TEST returns twice the smaller tail of the sample variance ratio.
pub fn f_test(a: &[f64], b: &[f64]) -> StatResult {
    let a = Sample::collect(a.iter().copied())?;
    let b = Sample::collect(b.iter().copied())?;
    let d1 = degrees(a.n - 1.0)?;
    let d2 = degrees(b.n - 1.0)?;
    // F * d1 / d2 simplifies to the ratio of centered sums of squares.
    // Put the smaller sum first to avoid overflowing the ratio.
    let (s1, s2) = (positive_variance(a.m2)?, positive_variance(b.m2)?);
    let (left, right) = if s1 <= s2 {
        beta_tails(d1 / 2.0, d2 / 2.0, s1 / s2)?
    } else {
        beta_tails(d2 / 2.0, d1 / 2.0, s2 / s1)?
    };
    Ok(2.0 * left.min(right))
}

/// CHISQ.TEST on two vectors, with length - 1 degrees of freedom.
pub fn chisq_test(observed: &[f64], expected: &[f64]) -> StatResult {
    chisq_test_table(observed, expected, 1, observed.len())
}

/// CHISQ.TEST on two row-major arrays with a shared rectangular shape.
pub fn chisq_test_table(
    observed: &[f64],
    expected: &[f64],
    rows: usize,
    columns: usize,
) -> StatResult {
    if observed.len() != expected.len() || rows.checked_mul(columns) != Some(observed.len()) {
        return Err(NA);
    }
    bounded(observed.len())?;
    let mut statistic = 0.0;
    for (&actual, &target) in observed.iter().zip(expected) {
        let actual = finite(actual)?;
        if target == 0.0 {
            return Err(DIV_ZERO);
        }
        let delta = actual - positive(target)?;
        statistic += delta * (delta / target);
    }
    // A zero expected count takes precedence even in a singleton table.
    if observed.len() < 2 {
        return Err(NA);
    }
    let df = if rows <= 1 || columns <= 1 {
        observed.len() as f64 - 1.0
    } else {
        (rows - 1) as f64 * (columns - 1) as f64
    };
    Ok(gamma_tails(degrees(df)? / 2.0, finite(statistic)? / 2.0)?.0)
}

// Distribution kernels are independent of the worksheet evaluator. Bound
// both series and continued fractions and fail closed on non-convergence.
const MAX_TERMS: usize = 4_096;
const EPS: f64 = 4.0 * f64::EPSILON;

fn probability(p: f64) -> StatResult {
    Ok(finite(p)?.clamp(0.0, 1.0))
}

// Stirling correction to (z - 1/2) log z - z + log(sqrt(2*pi)).
// Shift small shapes (>= 1/2) up by at most 12 steps via Gamma(z+1)=z Gamma(z).
// Keeping this term separate avoids cancellation of large log-gammas.
fn correction(mut z: f64) -> f64 {
    let mut shift = 0.0;
    while z < 12.0 {
        shift += (z + 0.5) * z.recip().ln_1p() - 1.0;
        z += 1.0;
    }
    let r = (z * z).recip();
    shift
        + (1.0 / 12.0 + r * (-1.0 / 360.0 + r * (1.0 / 1260.0 + r * (-1.0 / 1680.0 + r / 1188.0))))
            / z
}

// Modified Lentz iteration for the reciprocal continued fraction
// 1 / (b0 + a1 / (b1 + a2 / ...)).
struct Fraction {
    c: f64,
    d: f64,
    value: f64,
}

fn nonzero(x: f64) -> f64 {
    if x.abs() < 1e-300 {
        1e-300_f64.copysign(x)
    } else {
        x
    }
}

impl Fraction {
    fn new(b0: f64) -> Self {
        let d = nonzero(b0).recip();
        Self {
            c: 1e300,
            d,
            value: d,
        }
    }

    fn step(&mut self, a: f64, b: f64) -> bool {
        self.c = nonzero(b + a / self.c);
        self.d = nonzero(b + a * self.d).recip();
        let factor = self.c * self.d;
        self.value *= factor;
        (factor - 1.0).abs() <= EPS
    }
}

// Regularized incomplete gamma (Q, P), shared by chi-square and normal.
fn gamma_tails(a: f64, x: f64) -> StatResult<(f64, f64)> {
    if x == 0.0 {
        return Ok((1.0, 0.0));
    }
    if x == f64::INFINITY {
        return Ok((0.0, 1.0));
    }
    let log_ratio = if x > a / 2.0 && x < 2.0 * a {
        ((x - a) / a).ln_1p()
    } else {
        x.ln() - a.ln()
    };
    let log_scale =
        a * log_ratio + (a - x) + 0.5 * (a / std::f64::consts::TAU).ln() - correction(a);
    if x < a + 1.0 {
        let mut term = a.recip();
        let mut sum = term;
        for i in 1..=MAX_TERMS {
            term *= x / (a + i as f64);
            sum += term;
            if term <= EPS * sum {
                let p = probability(log_scale.exp() * sum)?;
                return Ok((1.0 - p, p));
            }
        }
    } else {
        let b = x - a + 1.0;
        let mut fraction = Fraction::new(b);
        for i in 1..=MAX_TERMS {
            let k = i as f64;
            if fraction.step(k * (a - k), b + 2.0 * k) {
                let q = probability((log_scale + fraction.value.ln()).exp())?;
                return Ok((q, 1.0 - q));
            }
        }
    }
    Err(NUM)
}

// Both tails of I_x(a,b), where odds = x/(1-x). Reflect before forming x,
// so the small tail survives even when its complement rounds to one.
fn beta_tails(a: f64, b: f64, odds: f64) -> StatResult<(f64, f64)> {
    if a == b && odds == 1.0 {
        return Ok((0.5, 0.5));
    }
    let reflect = odds > (a + 1.0) / (b + 1.0);
    let (a, b, odds) = if reflect {
        (b, a, odds.recip())
    } else {
        (a, b, odds)
    };
    let p = beta_lower(a, b, odds)?;
    Ok(if reflect { (1.0 - p, p) } else { (p, 1.0 - p) })
}

fn beta_lower(a: f64, b: f64, odds: f64) -> StatResult {
    if odds == 0.0 {
        return Ok(0.0);
    }
    let x = odds / (1.0 + odds);
    let log_x = if odds < 1.0 {
        x.ln()
    } else {
        -odds.recip().ln_1p()
    };
    // log(x^a (1-x)^b / B(a,b)), with the large shape terms combined.
    let log_scale = a * (log_x + (b / a).ln_1p())
        + b * ((a / b).ln_1p() - odds.ln_1p())
        + 0.5 * (a * b / ((a + b) * std::f64::consts::TAU)).ln()
        + correction(a + b)
        - correction(a)
        - correction(b);

    // Incomplete beta continued fraction (DLMF 8.17.22). Check convergence
    // after each even/odd pair since an individual numerator can vanish.
    let mut fraction = Fraction::new(1.0);
    fraction.step(-(a + b) * x / (a + 1.0), 1.0);
    for i in 1..=MAX_TERMS {
        let m = i as f64;
        let k = a + 2.0 * m;
        let even = m * (b - m) * x / ((k - 1.0) * k);
        let odd = -(a + m) * (a + b + m) * x / (k * (k + 1.0));
        fraction.step(even, 1.0);
        if fraction.step(odd, 1.0) {
            return probability((log_scale + (fraction.value / a).ln()).exp());
        }
    }
    Err(NUM)
}

// Student probabilities outside and inside [-t,t], retaining fractional df.
fn student_tails(t: f64, df: f64) -> StatResult<(f64, f64)> {
    if t == 0.0 {
        return Ok((1.0, 0.0));
    }
    beta_tails(df / 2.0, 0.5, (df / t) / t)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic inputs and reference values from spreadsheet/tests/x18_stat_tests.rs.
    const A: &[f64] = &[1.0, 2.0, 4.0, 8.0];
    const B: &[f64] = &[2.0, 5.0, 7.0, 10.0, 13.0];

    fn close(actual: StatResult, expected: f64) {
        assert!(
            actual.is_ok_and(|x| (x - expected).abs() <= 2e-12 * expected.abs()),
            "got {actual:?}, expected {expected:e}"
        );
    }

    #[test]
    fn confidence_returns_half_widths_and_preserves_small_alpha() {
        close(confidence_norm(0.05, 2.5, 50), 0.6929519121748389);
        close(confidence_norm(0.05, 1.0, 1), 1.959963984540054);
        close(confidence_t(0.05, 11.0_f64.sqrt(), 11), 2.228138851986275);
        close(confidence_norm(1e-20, 1.0, 1), 9.33604484923406);
        // For df = 2, the two-sided tail is 1 - t/sqrt(t² + 2).
        close(confidence_t(1e-20, 3.0_f64.sqrt(), 3), 1e10);
    }

    #[test]
    fn z_test_preserves_sign_and_accepts_known_or_estimated_sigma() {
        close(z_test(A, 2.0, None), 0.129111323870784);
        close(z_test(A, 2.0, Some(3.0)), 0.12167250457438125);
        close(z_test(&[-1.0], 0.0, Some(1.0)), 0.8413447460685429);
        close(z_test(&[10.0], 0.0, Some(1.0)), 7.619853024160526e-24);
        assert_eq!(z_test(&[2.0; 3], 2.0, Some(1.0)), Ok(0.5));
        assert_eq!(z_test(&[-1e200, 1e200], 0.0, Some(1e200)), Ok(0.5));
    }

    #[test]
    fn paired_pooled_and_fractional_welch_probabilities() {
        close(t_test(A, &B[..4], 2, 1), 0.018219854743222404);
        close(t_test(A, B, 2, 2), 0.19697412846873372);
        close(t_test(A, B, 2, 3), 0.18176815539659824);
        close(t_test(B, A, 1, 3), 0.09088407769829912);
        assert_eq!(t_test(A, A, 2, 2), Ok(1.0));
        assert_eq!(t_test(A, A, 1, 3), Ok(0.5));
    }

    #[test]
    fn one_degree_of_freedom_and_fractional_welch_below_two() {
        let a = [0.0, 2.0];
        let b = [0.0, 4.0];
        close(confidence_t(0.5, 2.0_f64.sqrt(), 2), 1.0);
        close(t_test(&a, &b, 2, 1), 0.5);
        // Welch has |t| = 1/sqrt(5) and df = 25/17.
        close(t_test(&a, &b, 2, 3), 0.7117227912336652);
        close(f_test(&a, &b), 0.590334470601733);
        close(chisq_test(&a, &[1.0; 2]), 0.15729920705028513);
        close(chisq_test_table(&a, &[1.0; 2], 2, 1), 0.15729920705028513);
        close(
            chisq_test_table(&[3.0, 1.0, 3.0, 1.0], &[2.0; 4], 2, 2),
            0.15729920705028513,
        );
        assert_eq!(degrees(0.99), Err("#DIV/0!"));
    }

    #[test]
    fn independent_t_tests_require_positive_combined_standard_error() {
        let constant = [0.0; 2];
        let varying = [0.0, 2.0];
        // Both have |t| = 1, with df = 2 for pooled and df = 1 for Welch.
        for (kind, expected) in [(2, 1.0 - 1.0 / 3.0_f64.sqrt()), (3, 0.5)] {
            close(t_test(&constant, &varying, 2, kind), expected);
            close(t_test(&varying, &constant, 2, kind), expected);
            assert_eq!(t_test(&constant, &[1.0; 2], 2, kind), Err("#DIV/0!"));
            assert_eq!(t_test(&varying, &[1.0], 2, kind), Err("#DIV/0!"));
        }
    }

    #[test]
    fn f_test_is_two_sided_and_invariant_under_translation_and_swap() {
        let shifted = [1.0, 2.0, 4.0, 8.0].map(|x| x + 1e12);
        close(f_test(A, B), 0.6220740899919361);
        close(f_test(B, &shifted), 0.6220740899919361);
        assert_eq!(f_test(A, A), Ok(1.0));
        // With both df = 2, the smaller tail is 1/(1 + F).
        close(f_test(&[0.0, 1e20, 2e20], &[0.0, 1.0, 2.0]), 2e-40);
    }

    #[test]
    fn chi_square_uses_vector_or_rectangular_degrees() {
        close(
            chisq_test(&[1.0, 2.0, 4.0], &[2.0, 2.0, 4.0]),
            0.7788007830714049,
        );
        let observed = [3.0, 1.0, 2.0, 1.0, 3.0, 2.0];
        close(
            chisq_test_table(&observed, &[2.0; 6], 2, 3),
            (-1.0_f64).exp(),
        );
        assert_eq!(chisq_test(A, A), Ok(1.0));
    }

    #[test]
    fn invalid_domains_and_selectors_return_excel_literals() {
        for alpha in [-1.0, 0.0, 1.0, 1.1, f64::NAN, f64::INFINITY] {
            assert_eq!(confidence_norm(alpha, 1.0, 4), Err("#NUM!"));
            assert_eq!(confidence_t(alpha, 1.0, 4), Err("#NUM!"));
        }
        assert_eq!(confidence_norm(0.05, 1.0, 0), Err("#NUM!"));
        assert_eq!(z_test(&[], 0.0, None), Err("#N/A"));
        assert_eq!(t_test(A, B, 0, 2), Err("#NUM!"));
        assert_eq!(t_test(A, B, 3, 2), Err("#NUM!"));
        assert_eq!(t_test(A, B, 2, 4), Err("#NUM!"));
        assert_eq!(chisq_test(A, &[-1.0; 4]), Err("#NUM!"));
        assert_eq!(chisq_test(A, &[0.0; 4]), Err("#DIV/0!"));
    }

    #[test]
    fn nonpositive_explicit_sigma_returns_num() {
        for sigma in [-1.0, 0.0] {
            assert_eq!(confidence_norm(0.05, sigma, 4), Err("#NUM!"));
            assert_eq!(confidence_t(0.05, sigma, 4), Err("#NUM!"));
            assert_eq!(z_test(A, 0.0, Some(sigma)), Err("#NUM!"));
        }
    }

    #[test]
    fn unequal_pairs_and_invalid_frequency_shapes_return_na() {
        assert_eq!(t_test(A, B, 2, 1), Err("#N/A"));
        assert_eq!(chisq_test(&[], &[]), Err("#N/A"));
        assert_eq!(chisq_test_table(&[1.0], &[1.0], 1, 1), Err("#N/A"));
        assert_eq!(chisq_test(&[1.0], &[0.0]), Err("#DIV/0!"));
        assert_eq!(chisq_test(A, B), Err("#N/A"));
        assert_eq!(chisq_test_table(A, A, 2, 3), Err("#N/A"));
        assert_eq!(chisq_test_table(A, A, usize::MAX, 2), Err("#N/A"));
    }

    #[test]
    fn insufficient_samples_or_zero_denominators_return_div_zero() {
        assert_eq!(confidence_t(0.05, 1.0, 1), Err("#DIV/0!"));
        assert_eq!(z_test(&[1.0], 1.0, None), Err("#DIV/0!"));
        assert_eq!(z_test(&[1.0; 3], 0.0, None), Err("#DIV/0!"));
        assert_eq!(t_test(A, A, 2, 1), Err("#DIV/0!"));
        assert_eq!(t_test(&[1.0], &[2.0], 2, 1), Err("#DIV/0!"));
        assert_eq!(f_test(A, &[1.0; 4]), Err("#DIV/0!"));
        assert_eq!(f_test(&[1.0], B), Err("#DIV/0!"));
    }

    #[test]
    fn rejects_non_finite_data_and_overflow() {
        let bad = [1.0, f64::NAN, 2.0, 4.0];
        assert_eq!(t_test(A, &bad, 2, 1), Err("#NUM!"));
        assert_eq!(f_test(&bad, B), Err("#NUM!"));
        assert_eq!(chisq_test(A, &bad), Err("#NUM!"));
        assert_eq!(z_test(A, f64::INFINITY, None), Err("#NUM!"));
        assert_eq!(z_test(A, 0.0, Some(f64::NAN)), Err("#NUM!"));
        assert_eq!(confidence_norm(0.05, f64::MAX, 1), Err("#NUM!"));
        assert_eq!(f_test(&[1e200, -1e200, 0.0], A), Err("#NUM!"));
    }

    #[test]
    fn sample_limit_and_probability_bounds() {
        let over = vec![1.0; MAX_SAMPLE_SIZE + 1];
        assert_eq!(confidence_t(0.05, 1.0, over.len()), Err("#NUM!"));
        assert_eq!(z_test(&over, 0.0, None), Err("#NUM!"));
        assert_eq!(t_test(&over, &over, 2, 1), Err("#NUM!"));
        assert_eq!(f_test(A, &over), Err("#NUM!"));
        assert_eq!(chisq_test(&over, &over), Err("#NUM!"));

        let full: Vec<_> = (1..=MAX_SAMPLE_SIZE).map(|i| i as f64).collect();
        for result in [
            z_test(A, 1e100, Some(1.0)),
            z_test(A, -1e100, Some(1.0)),
            t_test(A, &full, 2, 2),
            t_test(&full, B, 2, 3),
            f_test(&full, B),
            chisq_test(&full, &over[..MAX_SAMPLE_SIZE]),
        ] {
            assert!(result.is_ok_and(|p| (0.0..=1.0).contains(&p)), "{result:?}");
        }
    }
}
