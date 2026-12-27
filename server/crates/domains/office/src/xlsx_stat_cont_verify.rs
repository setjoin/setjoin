//! Independent scalar checks for X17 continuous distributions (#1091).
//! Inputs are already coerced. A true cumulative flag selects the CDF, false
//! selects the density. No workbook, formula cache or external engine is used.
#![forbid(unsafe_code)]

use std::f64::consts::TAU;

pub type DistributionResult = Result<f64, &'static str>;
const NUM: &str = "#NUM!";
const MAX_TERMS: u32 = 16_384;
const EPS: f64 = 4.0 * f64::EPSILON;
const ROUND_TRIP_TOLERANCE: f64 = 1e-9;

fn finite(value: f64) -> DistributionResult {
    value.is_finite().then_some(value).ok_or(NUM)
}

fn positive(value: f64) -> Result<(), &'static str> {
    (value.is_finite() && value > 0.0).then_some(()).ok_or(NUM)
}

/// NORM.S.DIST(z, cumulative)
pub fn norm_s_dist(z: f64, cumulative: bool) -> DistributionResult {
    norm_dist(z, 0.0, 1.0, cumulative)
}

/// NORM.DIST(x, mean, standard_dev, cumulative)
pub fn norm_dist(x: f64, mean: f64, std_dev: f64, cumulative: bool) -> DistributionResult {
    positive(std_dev)?;
    let delta = finite(x)? - finite(mean)?;
    // Opposite finite extremes can overflow the subtraction before scaling.
    let z = if delta.is_finite() {
        delta / std_dev
    } else {
        x / std_dev - mean / std_dev
    };
    if cumulative {
        normal_cdf(z)
    } else {
        finite((-0.5 * z * z - 0.5 * TAU.ln() - std_dev.ln()).exp())
    }
}

fn normal_cdf(z: f64) -> DistributionResult {
    let tail = 0.5 * normal_mass(z.abs(), true)?;
    Ok(if z < 0.0 { tail } else { 1.0 - tail })
}

// The probability outside [-z, z] is Q(1/2, z²/2), and inside it is P.
fn normal_mass(z: f64, outside: bool) -> DistributionResult {
    if z >= 40.0 {
        return Ok(if outside { 0.0 } else { 1.0 });
    }
    let t = 0.5 * z * z;
    if t == 0.0 {
        return Ok(if outside { 1.0 } else { 0.0 });
    }
    gamma_ratio(0.5, t, z.ln() - 0.5 * TAU.ln() - t, outside)
}

/// NORM.S.INV(probability)
pub fn norm_s_inv(p: f64) -> DistributionResult {
    norm_inv(p, 0.0, 1.0)
}

/// NORM.INV(probability, mean, standard_dev)
pub fn norm_inv(p: f64, mean: f64, std_dev: f64) -> DistributionResult {
    positive(std_dev)?;
    finite(mean)?;
    if !(p > 0.0 && p < 1.0) {
        return Err(NUM);
    }
    if p == 0.5 {
        return Ok(mean);
    }

    // Solve for the smaller mass to preserve precision near both the median
    // and the tails. Even the smallest positive binary64 p lies within 40σ.
    let outside = !(0.25..=0.75).contains(&p);
    let target = if outside {
        2.0 * p.min(1.0 - p)
    } else {
        (2.0 * p - 1.0).abs()
    };
    let (mut lo, mut hi) = (0.0_f64, 40.0);
    for _ in 0..112 {
        let mid = lo.midpoint(hi);
        if mid == lo || mid == hi {
            break;
        }
        let mass = normal_mass(mid, outside)?;
        if (outside && mass > target) || (!outside && mass < target) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let z = if p < 0.5 { -hi } else { hi };
    let x = finite(std_dev.mul_add(z, mean))?;
    // Check the actual returned float. A large location can erase the offset.
    let residual = norm_dist(x, mean, std_dev, true)? - p;
    (residual.abs() <= ROUND_TRIP_TOLERANCE)
        .then_some(x)
        .ok_or(NUM)
}

/// LOGNORM.DIST(x, mean, standard_dev, cumulative)
pub fn lognorm_dist(x: f64, mean: f64, std_dev: f64, cumulative: bool) -> DistributionResult {
    positive(x)?;
    positive(std_dev)?;
    let log_x = x.ln();
    let z = (log_x - finite(mean)?) / std_dev;
    if cumulative {
        normal_cdf(z)
    } else {
        finite((-0.5 * z * z - 0.5 * TAU.ln() - std_dev.ln() - log_x).exp())
    }
}

/// EXPON.DIST(x, lambda, cumulative) with rate lambda.
pub fn expon_dist(x: f64, lambda: f64, cumulative: bool) -> DistributionResult {
    positive(lambda)?;
    if finite(x)? < 0.0 {
        return Err(NUM);
    }
    let exponent = -lambda * x;
    if cumulative {
        finite(-exponent.exp_m1())
    } else if exponent < -700.0 {
        // The exponential alone can underflow before multiplication by lambda.
        finite((lambda.ln() + exponent).exp())
    } else {
        finite(lambda * exponent.exp())
    }
}

/// GAMMA.DIST(x, alpha, beta, cumulative) with shape alpha and scale beta.
pub fn gamma_dist(x: f64, alpha: f64, beta: f64, cumulative: bool) -> DistributionResult {
    positive(alpha)?;
    positive(beta)?;
    if finite(x)? < 0.0 {
        return Err(NUM);
    }
    if x == 0.0 {
        return if cumulative {
            Ok(0.0)
        } else {
            endpoint_density(alpha, 1.0, beta)
        };
    }
    let t = x / beta;
    if t.is_infinite() {
        return Ok(if cumulative { 1.0 } else { 0.0 });
    }
    let kernel = log_gamma_kernel(alpha, t, log_scaled(t, x, beta));
    if cumulative {
        gamma_ratio(alpha, t, kernel, false)
    } else {
        finite((kernel - x.ln()).exp())
    }
}

/// BETA.DIST(x, alpha, beta, cumulative) on the default unit interval.
pub fn beta_dist(x: f64, alpha: f64, beta: f64, cumulative: bool) -> DistributionResult {
    beta_dist_with_bounds(x, alpha, beta, cumulative, 0.0, 1.0)
}

/// BETA.DIST with both interval bounds specified.
pub fn beta_dist_with_bounds(
    x: f64,
    alpha: f64,
    beta: f64,
    cumulative: bool,
    lower: f64,
    upper: f64,
) -> DistributionResult {
    positive(alpha)?;
    positive(beta)?;
    let width = upper - lower;
    positive(width)?;
    if !(lower..=upper).contains(&x) {
        return Err(NUM);
    }
    if x == lower {
        return if cumulative {
            Ok(0.0)
        } else {
            endpoint_density(alpha, beta, width)
        };
    }
    if x == upper {
        return if cumulative {
            Ok(1.0)
        } else {
            endpoint_density(beta, alpha, width)
        };
    }

    let t = (x - lower) / width;
    let u = (upper - x) / width;
    if cumulative && alpha == beta && t == u {
        return Ok(0.5);
    }
    let sum = finite(alpha + beta)?;
    let (log_t, log_u) = if t < 0.5 {
        (log_scaled(t, x - lower, width), (-t).ln_1p())
    } else {
        ((-u).ln_1p(), log_scaled(u, upper - x, width))
    };
    // B(a,b) = Gamma(a) Gamma(b) / Gamma(a+b). Combining kernels at
    // complementary observations cancels their exponentials exactly.
    let kernel = log_gamma_kernel(alpha, sum * t, sum.ln() + log_t)
        + log_gamma_kernel(beta, sum * u, sum.ln() + log_u)
        - log_gamma_center(sum);
    if !cumulative {
        return finite((kernel - log_t - log_u - width.ln()).exp());
    }
    if t > (alpha + 1.0) / (sum + 2.0) {
        beta_ratio(beta, alpha, u, kernel, true)
    } else {
        beta_ratio(alpha, beta, t, kernel, false)
    }
}

// Preserve the logarithm when the scaled observation loses precision or
// rounds to zero. A fractional shape can still yield a representable CDF.
fn log_scaled(ratio: f64, observation: f64, scale: f64) -> f64 {
    if ratio < f64::MIN_POSITIVE {
        observation.ln() - scale.ln()
    } else {
        ratio.ln()
    }
}

fn endpoint_density(shape: f64, other: f64, width: f64) -> DistributionResult {
    if shape < 1.0 {
        Err(NUM)
    } else if shape == 1.0 {
        finite(other / width)
    } else {
        Ok(0.0)
    }
}

// ln(a^a exp(-a) / Gamma(a)). Shift to a >= 12 with Gamma(a+1) = a Gamma(a),
// then use Stirling's expansion through a^-11. Centering avoids subtracting
// two large log gammas when a is large and x is close to the mean.
fn log_gamma_center(mut a: f64) -> f64 {
    let mut shift = 0.0;
    for _ in 0..12 {
        if a >= 12.0 {
            break;
        }
        shift += 1.0 + (a + 1.0) * (a / (a + 1.0)).ln();
        a += 1.0;
    }
    let inv = a.recip();
    let mut correction = 0.0;
    for coefficient in [
        -691.0 / 360360.0,
        1.0 / 1188.0,
        -1.0 / 1680.0,
        1.0 / 1260.0,
        -1.0 / 360.0,
        1.0 / 12.0,
    ] {
        correction = coefficient + inv * inv * correction;
    }
    shift + 0.5 * (a.ln() - TAU.ln()) - inv * correction
}

// ln(x^a exp(-x) / Gamma(a)). Near the mean, expand ln(1+d) - d
// to retain the leading quadratic term.
fn log_gamma_kernel(a: f64, x: f64, log_x: f64) -> f64 {
    let d = (x - a) / a;
    let adjustment = if d.abs() < 0.0001 {
        a * d * d * (-0.5 + d * (1.0 / 3.0 + d * (-0.25 + d / 5.0)))
    } else if d.abs() < 0.5 {
        a * (d.ln_1p() - d)
    } else {
        a * (log_x - a.ln()) - (x - a)
    };
    log_gamma_center(a) + adjustment
}

// Evaluate a tail or its complement without subtracting nearly equal floats.
fn probability(log_tail: f64, complement: bool) -> DistributionResult {
    if log_tail.is_nan() || log_tail > 1e-12 {
        return Err(NUM);
    }
    let log_tail = log_tail.min(0.0);
    Ok(if complement {
        -log_tail.exp_m1()
    } else {
        log_tail.exp()
    })
}

// Modified Lentz iteration for a reciprocal continued fraction.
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
    fn new(denominator: f64) -> Self {
        let d = nonzero(denominator).recip();
        Self {
            c: 1e300,
            d,
            value: d,
        }
    }

    fn step(&mut self, numerator: f64, denominator: f64) -> bool {
        self.c = nonzero(denominator + numerator / self.c);
        self.d = nonzero(denominator + numerator * self.d).recip();
        let factor = self.c * self.d;
        self.value *= factor;
        (factor - 1.0).abs() <= EPS
    }
}

fn gamma_ratio(a: f64, x: f64, kernel: f64, upper: bool) -> DistributionResult {
    if x < a + 1.0 {
        // Positive power series for the regularized lower incomplete gamma.
        let (mut term, mut sum) = (1.0_f64, 1.0_f64);
        for i in 1..=MAX_TERMS {
            term *= x / (a + f64::from(i));
            sum += term;
            if term <= EPS * sum {
                return probability(kernel - a.ln() + sum.ln(), upper);
            }
        }
    } else {
        // The continued fraction computes the upper tail directly.
        let first = (x - a) + 1.0;
        let mut fraction = Fraction::new(first);
        for i in 1..=MAX_TERMS {
            let k = f64::from(i);
            if fraction.step(k * (a - k), first + 2.0 * k) {
                return probability(kernel + fraction.value.ln(), !upper);
            }
        }
    }
    Err(NUM)
}

fn beta_ratio(a: f64, b: f64, x: f64, kernel: f64, complement: bool) -> DistributionResult {
    // Incomplete beta fraction with alternating even and odd coefficients.
    let mut fraction = Fraction::new(1.0);
    fraction.step(-(a + b) * x / (a + 1.0), 1.0);
    for i in 1..=MAX_TERMS {
        let k = f64::from(i);
        let t = a + 2.0 * k;
        fraction.step(k / (t - 1.0) * ((b - k) * x / t), 1.0);
        if fraction.step(-(a + k) / t * ((a + b + k) * x / (t + 1.0)), 1.0) {
            return probability(kernel - a.ln() + fraction.value.ln(), complement);
        }
    }
    Err(NUM)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::E;

    fn close(result: DistributionResult, expected: f64) {
        let actual = result.expect("finite distribution value");
        assert!(
            (actual - expected).abs() <= 1e-12 * expected.abs(),
            "got {actual:e}, expected {expected:e}"
        );
    }

    #[test]
    fn normal_and_lognormal_reference_values() {
        close(norm_s_dist(0.0, false), 0.398_942_280_401_432_7);
        close(norm_s_dist(-10.0, true), 7.619_853_024_160_526e-24);
        close(norm_dist(42.0, 40.0, 1.5, true), 0.908_788_780_274_132_1);
        close(norm_dist(3.0, 3.0, 2.0, false), 0.5 / TAU.sqrt());
        close(lognorm_dist(E, 1.0, 2.0, true), 0.5);
        close(lognorm_dist(E, 1.0, 2.0, false), 0.5 / (E * TAU.sqrt()));
        close(norm_s_inv(0.025), -1.959_963_984_540_054);
        close(norm_inv(0.975, 10.0, 2.0), 13.919_927_969_080_108);
        close(norm_s_inv(1e-10), -6.361_340_902_404_056);
        assert_eq!(norm_s_dist(-40.0, true), Ok(0.0));
        assert_eq!(norm_s_dist(40.0, true), Ok(1.0));
    }

    #[test]
    fn inverse_round_trips_in_both_tails_and_at_the_center() {
        for p in [1e-100, 1e-10, 0.001, 0.25, 0.5, 0.75, 0.975, 1.0 - 1e-10] {
            let z = norm_s_inv(p).expect("standard quantile");
            let x = norm_inv(p, -3.0, 0.75).expect("shifted quantile");
            for cdf in [norm_s_dist(z, true), norm_dist(x, -3.0, 0.75, true)] {
                let actual = cdf.expect("CDF at quantile");
                assert!((actual - p).abs() <= 1e-9, "p={p}, CDF={actual}");
                close(Ok(actual), p);
            }
        }
        // No representable point this close to the mean yields the requested CDF.
        assert_eq!(norm_inv(0.75, 1e30, 1.0), Err(NUM));
        assert_eq!(norm_inv(0.5, 1e30, 1.0), Ok(1e30));
    }

    #[test]
    fn exponential_rate_and_gamma_scale() {
        close(expon_dist(0.5, 2.0, true), 1.0 - 1.0 / E);
        close(expon_dist(0.5, 2.0, false), 2.0 / E);
        close(expon_dist(1e-16, 2.0, true), 2e-16);
        close(gamma_dist(3.0, 2.0, 3.0, true), 1.0 - 2.0 / E);
        close(gamma_dist(3.0, 2.0, 3.0, false), 1.0 / (3.0 * E));
        close(
            gamma_dist(8.0, 2.0, 2.0, true),
            1.0 - 5.0 * (-4.0_f64).exp(),
        );
        close(gamma_dist(1e6, 1e6, 1.0, true), 0.500_132_980_760_872_5);
        assert_eq!(gamma_dist(1e12, 1e12, 1.0, true), Err(NUM));
    }

    #[test]
    fn beta_symmetry_and_interval_scaling() {
        close(beta_dist(0.25, 0.5, 0.5, true), 1.0 / 3.0);
        close(beta_dist(0.75, 0.5, 0.5, true), 2.0 / 3.0);
        close(
            beta_dist(0.5, 1000.0, 1010.0, true),
            0.588_269_827_543_727_5,
        );
        close(beta_dist(0.5, 2.0, 3.0, false), 1.5);
        close(
            beta_dist_with_bounds(2.0, 8.0, 10.0, true, 1.0, 3.0),
            0.685_470_581_054_687_5,
        );
        close(
            beta_dist_with_bounds(3.0, 2.0, 3.0, false, 2.0, 6.0),
            0.421875,
        );
        // I_t(1/2, 1) = sqrt(t), even when t itself underflows.
        close(
            beta_dist_with_bounds(1e-100, 0.5, 1.0, true, 0.0, 1e300),
            1e-200,
        );
    }

    #[test]
    fn endpoints_distinguish_cdf_from_singular_density() {
        assert_eq!(expon_dist(0.0, 2.0, false), Ok(2.0));
        assert_eq!(gamma_dist(0.0, 0.5, 4.0, true), Ok(0.0));
        assert_eq!(gamma_dist(0.0, 0.5, 4.0, false), Err(NUM));
        assert_eq!(gamma_dist(0.0, 1.0, 4.0, false), Ok(0.25));
        assert_eq!(gamma_dist(0.0, 2.0, 4.0, false), Ok(0.0));
        assert_eq!(beta_dist(0.0, 0.5, 0.5, true), Ok(0.0));
        assert_eq!(beta_dist(1.0, 0.5, 0.5, true), Ok(1.0));
        assert_eq!(beta_dist(0.0, 0.5, 2.0, false), Err(NUM));
        assert_eq!(beta_dist(1.0, 2.0, 0.5, false), Err(NUM));
        assert_eq!(beta_dist(0.0, 1.0, 4.0, false), Ok(4.0));
        assert_eq!(beta_dist(1.0, 3.0, 1.0, false), Ok(3.0));
    }

    #[test]
    fn invalid_parameters_and_nonfinite_results_return_num() {
        for bad in [-1.0, 0.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(norm_dist(0.0, 0.0, bad, true), Err(NUM));
            assert_eq!(norm_inv(0.5, 0.0, bad), Err(NUM));
            assert_eq!(lognorm_dist(1.0, 0.0, bad, false), Err(NUM));
            assert_eq!(lognorm_dist(bad, 0.0, 1.0, true), Err(NUM));
            assert_eq!(expon_dist(1.0, bad, true), Err(NUM));
            assert_eq!(gamma_dist(1.0, bad, 1.0, true), Err(NUM));
            assert_eq!(gamma_dist(1.0, 1.0, bad, false), Err(NUM));
            assert_eq!(beta_dist(0.5, bad, 1.0, false), Err(NUM));
            assert_eq!(beta_dist(0.5, 1.0, bad, true), Err(NUM));
        }
        for p in [-0.1, 0.0, 1.0, 1.1, f64::NAN, f64::INFINITY] {
            assert_eq!(norm_s_inv(p), Err(NUM));
            assert_eq!(norm_inv(p, 1.0, 1.0), Err(NUM));
        }
        assert_eq!(expon_dist(-1.0, 1.0, true), Err(NUM));
        assert_eq!(gamma_dist(-1.0, 1.0, 1.0, false), Err(NUM));
        assert_eq!(beta_dist(1.1, 1.0, 1.0, true), Err(NUM));
        assert_eq!(
            beta_dist_with_bounds(1.0, 1.0, 1.0, true, 1.0, 1.0),
            Err(NUM)
        );
        assert_eq!(norm_s_dist(f64::INFINITY, true), Err(NUM));
        assert_eq!(norm_inv(0.975, 0.0, f64::MAX), Err(NUM));
        assert_eq!(norm_dist(0.0, 0.0, f64::from_bits(1), false), Err(NUM));
    }
}
