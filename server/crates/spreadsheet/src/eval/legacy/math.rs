//! Regularized incomplete beta and gamma functions for positive parameters.
use super::{finite, num, Numeric};

const LIMIT: usize = 4096;
const EPS: f64 = 4.0 * f64::EPSILON;
const LOG_SQRT_TAU: f64 = 0.9189385332046727;

// Stirling correction through x^-15 after recurrence to x >= 8.
fn correction(x: f64) -> f64 {
    let z = x.recip().powi(2);
    let mut result = -3617.0 / 122400.0;
    for c in [
        1.0 / 156.0,
        -691.0 / 360360.0,
        1.0 / 1188.0,
        -1.0 / 1680.0,
        1.0 / 1260.0,
        -1.0 / 360.0,
        1.0 / 12.0,
    ] {
        result = c + z * result;
    }
    result / x
}

pub(super) fn log_gamma(mut x: f64) -> f64 {
    let mut shift = 0.0;
    for _ in 0..8 {
        if x >= 8.0 {
            break;
        }
        shift -= x.ln();
        x += 1.0;
    }
    (x - 0.5) * x.ln() - x + LOG_SQRT_TAU + correction(x) + shift
}

// Combine the log-gamma terms before evaluating to limit cancellation.
pub(super) fn log_beta(mut a: f64, mut b: f64) -> f64 {
    let mut shift = 0.0;
    for _ in 0..8 {
        if a < 8.0 {
            shift += (a + b).ln() - a.ln();
            a += 1.0;
        }
        if b < 8.0 {
            shift += (a + b).ln() - b.ln();
            b += 1.0;
        }
    }
    shift + LOG_SQRT_TAU + correction(a) + correction(b)
        - correction(a + b)
        - 0.5 * (a + b).ln()
        - (a - 0.5) * (b / a).ln_1p()
        - (b - 0.5) * (a / b).ln_1p()
}

// Modified Lentz continued fractions need nonzero denominators.
fn nonzero(x: f64) -> f64 {
    if x.abs() < 1e-280 {
        1e-280_f64.copysign(x)
    } else {
        x
    }
}

fn beta_fraction(x: f64, a: f64, b: f64) -> Numeric {
    let mut c = 1.0;
    let mut d = nonzero(1.0 - (a + b) * x / (a + 1.0)).recip();
    let mut result = d;
    for i in 1..=LIMIT {
        let n = i as f64;
        let m = a + 2.0 * n;
        let mut delta = 1.0;
        for term in [
            n * (b - n) * x / ((m - 1.0) * m),
            -(a + n) * (a + b + n) * x / (m * (m + 1.0)),
        ] {
            d = nonzero(1.0 + term * d).recip();
            c = nonzero(1.0 + term / c);
            delta = d * c;
            result *= delta;
        }
        if (delta - 1.0).abs() <= EPS {
            return finite(result);
        }
    }
    Err(num())
}

pub(super) fn beta(x: f64, a: f64, b: f64) -> Numeric {
    beta_tail(x, a, b, false)
}

pub(super) fn beta_tail(x: f64, a: f64, b: f64, upper: bool) -> Numeric {
    if x == 0.0 || x == 1.0 {
        return Ok(if upper { 1.0 - x } else { x });
    }
    if x == 0.5 && a == b {
        return Ok(0.5);
    }
    if a == 1.0 {
        let log = b * (-x).ln_1p();
        return Ok(if upper { log.exp() } else { -log.exp_m1() });
    }
    if b == 1.0 {
        return Ok(if upper {
            -(a * x.ln()).exp_m1()
        } else {
            x.powf(a)
        });
    }
    let scale = (a * x.ln() + b * (-x).ln_1p() - log_beta(a, b)).exp();
    let reflected = x >= (a + 1.0) / (a + b + 2.0);
    let result = if reflected {
        scale * beta_fraction(1.0 - x, b, a)? / b
    } else {
        scale * beta_fraction(x, a, b)? / a
    };
    let p = finite(result)?.clamp(0.0, 1.0);
    Ok(if reflected == upper { p } else { 1.0 - p })
}

// The series gives P and the fraction gives Q, so small right tails
// can be evaluated without subtracting nearly equal quantities.
pub(super) fn gamma(x: f64, a: f64, upper: bool) -> Numeric {
    if x == 0.0 {
        return Ok(if upper { 1.0 } else { 0.0 });
    }
    if x == f64::INFINITY {
        return Ok(if upper { 0.0 } else { 1.0 });
    }
    let scale = (a * x.ln() - x - log_gamma(a)).exp();
    let finish = |p: f64, complement: bool| {
        let p = finite(p)?.clamp(0.0, 1.0);
        Ok(if complement { 1.0 - p } else { p })
    };
    if x < a + 1.0 {
        let mut term = 1.0 / a;
        let mut sum = term;
        for i in 1..=LIMIT {
            term *= x / (a + i as f64);
            sum += term;
            if term.abs() <= EPS * sum.abs() {
                return finish(scale * sum, upper);
            }
        }
    } else {
        let mut b = x + 1.0 - a;
        let mut c = 1e280;
        let mut d = 1.0 / b;
        let mut result = d;
        for i in 1..=LIMIT {
            let n = i as f64;
            let term = n * (a - n);
            b += 2.0;
            d = nonzero(b + term * d).recip();
            c = nonzero(b + term / c);
            let delta = c * d;
            result *= delta;
            if (delta - 1.0).abs() <= EPS {
                return finish(scale * result, !upper);
            }
        }
    }
    Err(num())
}

// Positive IEEE-754 bit patterns are ordered like their values. Bisection
// reaches adjacent floats in at most 63 steps, including in the far tails.
pub(super) fn inverse(
    target: f64,
    upper: bool,
    limit: f64,
    tail: impl Fn(f64) -> Numeric,
) -> Numeric {
    let mut lo = 0;
    let mut hi = limit.to_bits();
    for _ in 0..63 {
        if hi - lo <= 1 {
            break;
        }
        let mid = lo + (hi - lo) / 2;
        let x = f64::from_bits(mid);
        let p = finite(tail(x)?)?;
        if p == target {
            return Ok(x);
        }
        if (p < target) != upper {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    if hi == f64::MAX.to_bits() {
        Err(num())
    } else {
        Ok(f64::from_bits(hi))
    }
}

pub(super) fn normal(z: f64) -> Numeric {
    let tail = 0.5 * gamma(z * z * 0.5, 0.5, true)?;
    Ok(if z > 0.0 { 1.0 - tail } else { tail })
}

pub(super) fn normal_inv(p: f64) -> Numeric {
    if !(p > 0.0 && p < 1.0) {
        return Err(num());
    }
    if p == 0.5 {
        return Ok(0.0);
    }
    let z = inverse(p.min(1.0 - p), true, 40.0, |x| normal(-x))?;
    Ok(if p < 0.5 { -z } else { z })
}

pub(super) fn normal_pdf(z: f64, sd: f64) -> f64 {
    (-0.5 * z * z - LOG_SQRT_TAU - sd.ln()).exp()
}

// I_z(a,b) for z = 1/(1+r). Keep the ratio in log space even during
// inverse searches, whose probes can be close to f64::MAX.
fn ratio_tail(log_r: f64, a: f64, b: f64) -> Numeric {
    if log_r < 0.0 {
        let r = log_r.exp();
        return beta_tail(r / (1.0 + r), b, a, true);
    }
    // When (a+b)/r <= epsilon the leading term r^-a / (a B(a,b))
    // suffices. Forming z first could round it to zero even when z^a
    // is representable, particularly for one degree of freedom.
    if log_r >= (a + b).ln() - f64::EPSILON.ln() {
        let log_p = -a * log_r - log_beta(a, b) - a.ln();
        return Ok(finite(log_p.exp())?.clamp(0.0, 1.0));
    }
    let reciprocal = (-log_r).exp();
    beta(reciprocal / (1.0 + reciprocal), a, b)
}

pub(super) fn f_tail(x: f64, d1: f64, d2: f64) -> Numeric {
    if x == 0.0 {
        return Ok(1.0);
    }
    ratio_tail(x.ln() + d1.ln() - d2.ln(), d2 * 0.5, d1 * 0.5)
}

pub(super) fn t_two_tail(x: f64, df: f64) -> Numeric {
    if x == 0.0 {
        return Ok(1.0);
    }
    ratio_tail(2.0 * x.ln() - df.ln(), df * 0.5, 0.5)
}
