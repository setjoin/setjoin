//! Positive-argument log gamma, distribution kernels and bounded tail solvers.
use super::{Calc, ERR_NUM};
use std::f64::consts::PI;

pub(super) const LN_SQRT_TAU: f64 = 0.918_938_533_204_672_8;
const EPS: f64 = 4.0 * f64::EPSILON;
const MAX_TERMS: usize = 16_384;

#[derive(Default)]
pub(super) struct Special {
    pub(super) iterations: usize,
}

pub(super) fn ln_gamma(x: f64) -> f64 {
    // Lanczos g=7, shifting small arguments once to avoid the pole at zero.
    const C: [f64; 8] = [
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        return ln_gamma(1.0 + x) - x.ln();
    }
    if x == 1.0 || x == 2.0 {
        return 0.0;
    }
    let mut sum = 0.999_999_999_999_809_9;
    for (i, coefficient) in C.iter().enumerate() {
        sum += coefficient / (x + i as f64);
    }
    let t = x + 6.5;
    LN_SQRT_TAU + (x - 0.5) * t.ln() - t + sum.ln()
}

pub(super) fn gamma(x: f64) -> f64 {
    if x < 0.0 {
        // Reduce before multiplying by pi, especially near negative poles.
        let n = x.round();
        let sine = (PI * (x - n)).sin();
        let magnitude = (PI.ln() - sine.abs().ln() - ln_gamma(1.0 - x)).exp();
        return magnitude.copysign(if n % 2.0 == 0.0 { sine } else { -sine });
    }
    if x <= 171.0 && x.fract() == 0.0 {
        return (1..x as u32).fold(1.0, |product, i| product * f64::from(i));
    }
    ln_gamma(x).exp()
}

// Stirling remainder through x^-15 for x >= 8. Avoid subtracting large,
// nearly equal log gammas when forming the beta and gamma densities.
fn correction(x: f64) -> f64 {
    let inv = 1.0 / x;
    polynomial(
        inv * inv,
        &[
            -3617.0 / 122400.0,
            1.0 / 156.0,
            -691.0 / 360360.0,
            1.0 / 1188.0,
            -1.0 / 1680.0,
            1.0 / 1260.0,
            -1.0 / 360.0,
            1.0 / 12.0,
        ],
    ) * inv
}

fn ln_beta(a: f64, b: f64) -> f64 {
    let (s, l) = (a.min(b), a.max(b));
    if l < 8.0 {
        return ln_gamma(s) + ln_gamma(l) - ln_gamma(l + s);
    }
    ln_gamma(s) - s * l.ln() + s - (l + s - 0.5) * (s / l).ln_1p() + correction(l)
        - correction(l + s)
}

// ln(1+d) - d near zero, retaining the quadratic term.
fn log_deviation(d: f64) -> f64 {
    if d.abs() < 0.001 {
        return d * d * polynomial(d, &[-1.0 / 6.0, 0.2, -0.25, 1.0 / 3.0, -0.5]);
    }
    d.ln_1p() - d
}

// ln(x^a (1-x)^b / B(a,b)).
fn beta_kernel(x: f64, a: f64, b: f64) -> f64 {
    if a.min(b) < 8.0 {
        return a * x.ln() + b * (-x).ln_1p() - ln_beta(a, b);
    }
    let sum = a + b;
    let delta = x.mul_add(sum, -a);
    let left = if delta.abs() < 0.5 * a {
        log_deviation(delta / a)
    } else {
        (x / (a / sum)).ln() - delta / a
    };
    let right = if delta.abs() < 0.5 * b {
        log_deviation(-delta / b)
    } else {
        ((1.0 - x) / (b / sum)).ln() + delta / b
    };
    a * left + b * right + 0.5 * (a.ln() + b.ln() - sum.ln())
        - LN_SQRT_TAU
        - correction(a)
        - correction(b)
        + correction(sum)
}

pub(super) fn beta_pdf(x: f64, a: f64, b: f64) -> f64 {
    if x == 0.0 {
        return b * x.powf(a - 1.0);
    }
    if x == 1.0 {
        return a * 0.0_f64.powf(b - 1.0);
    }
    (beta_kernel(x, a, b) - x.ln() - (-x).ln_1p()).exp()
}

// ln(x^a exp(-x) / Gamma(a)).
fn gamma_kernel(x: f64, a: f64) -> f64 {
    if a < 8.0 {
        return a * x.ln() - x - ln_gamma(a);
    }
    let delta = x - a;
    let deviance = if delta.abs() < 0.5 * a {
        a * log_deviation(delta / a)
    } else {
        a * (x / a).ln() - delta
    };
    deviance + 0.5 * a.ln() - LN_SQRT_TAU - correction(a)
}

pub(super) fn gamma_pdf(x: f64, a: f64) -> f64 {
    if x.is_infinite() {
        return 0.0;
    }
    if x == 0.0 {
        return x.powf(a - 1.0);
    }
    (gamma_kernel(x, a) - x.ln()).exp()
}

// Modified Lentz recurrence. Keep reciprocals finite even at a zero
// denominator, preserving its sign for the next step.
fn nonzero(x: f64) -> f64 {
    if x.abs() < 1e-300 {
        1e-300_f64.copysign(x)
    } else {
        x
    }
}

struct Fraction {
    c: f64,
    d: f64,
    value: f64,
}

impl Fraction {
    fn reciprocal(denominator: f64) -> Self {
        let d = 1.0 / nonzero(denominator);
        Self {
            c: 1e300,
            d,
            value: d,
        }
    }

    fn advance(&mut self, numerator: f64, denominator: f64) -> f64 {
        self.d = 1.0 / nonzero(denominator + numerator * self.d);
        self.c = nonzero(denominator + numerator / self.c);
        let factor = self.c * self.d;
        self.value *= factor;
        factor
    }
}

impl Special {
    pub(super) fn beta_cdf(&mut self, x: f64, a: f64, b: f64) -> Calc {
        if x == 0.0 || x == 1.0 {
            return Ok(x);
        }
        if a == b && x == 0.5 {
            return Ok(0.5);
        }
        if x > (a + 1.0) / (a + b + 2.0) {
            Ok(1.0 - self.beta_fraction(1.0 - x, b, a)?)
        } else {
            self.beta_fraction(x, a, b)
        }
    }

    fn beta_fraction(&mut self, x: f64, a: f64, b: f64) -> Calc {
        let log_factor = beta_kernel(x, a, b) - a.ln();
        // The beta fraction starts with 1/(1 + d1/(1 + ...)).
        let mut fraction = Fraction::reciprocal(1.0);
        fraction.advance(-(a + b) * x / (a + 1.0), 1.0);
        for i in 1..=MAX_TERMS {
            self.iterations += 1;
            let m = i as f64;
            let t = a + 2.0 * m;
            fraction.advance(m * (b - m) * x / ((t - 1.0) * t), 1.0);
            let factor = fraction.advance(-(a + m) * (a + b + m) * x / (t * (t + 1.0)), 1.0);
            if (factor - 1.0).abs() <= EPS {
                return Ok((log_factor + fraction.value.ln()).exp().clamp(0.0, 1.0));
            }
        }
        Err(ERR_NUM.to_owned())
    }

    pub(super) fn gamma_ratio(&mut self, a: f64, x: f64, upper: bool) -> Calc {
        if x == 0.0 {
            return Ok(if upper { 1.0 } else { 0.0 });
        }
        if x.is_infinite() {
            return Ok(if upper { 0.0 } else { 1.0 });
        }
        let log_factor = gamma_kernel(x, a);
        if x < a + 1.0 {
            // Lower regularized gamma by its positive power series.
            let mut sum = 1.0;
            let mut term = 1.0;
            for i in 1..=MAX_TERMS {
                self.iterations += 1;
                term *= x / (a + i as f64);
                sum += term;
                if term <= EPS * sum {
                    let log_p = log_factor - a.ln() + sum.ln();
                    return Ok(if upper { -log_p.exp_m1() } else { log_p.exp() }.clamp(0.0, 1.0));
                }
            }
        } else {
            // Upper regularized gamma by continued fraction.
            let mut denominator = (x - a) + 1.0;
            let mut fraction = Fraction::reciprocal(denominator);
            for i in 1..=MAX_TERMS {
                self.iterations += 1;
                let k = i as f64;
                denominator += 2.0;
                let factor = fraction.advance(k * (a - k), denominator);
                if (factor - 1.0).abs() <= EPS {
                    let log_q = log_factor + fraction.value.ln();
                    return Ok(if upper { log_q.exp() } else { -log_q.exp_m1() }.clamp(0.0, 1.0));
                }
            }
        }
        Err(ERR_NUM.to_owned())
    }

    pub(super) fn gamma_inv(&mut self, p: f64, a: f64) -> Calc {
        // Gamma concentration bound: Q(a, a + sqrt(2at) + t) <= exp(-t).
        let t = -(-p).ln_1p();
        let high = a + (2.0 * a * t).sqrt() + t;
        let upper = p > 0.5;
        let target = if upper { 1.0 - p } else { p };
        solve(target, high, a, |x| {
            let probability = self.gamma_ratio(a, x, upper)?;
            let residual = if upper {
                target - probability
            } else {
                probability - target
            };
            Ok((residual, gamma_pdf(x, a)))
        })
    }

    pub(super) fn beta_inv(&mut self, p: f64, a: f64, b: f64) -> Calc {
        solve(p, 1.0, a / (a + b), |x| {
            Ok((self.beta_cdf(x, a, b)? - p, beta_pdf(x, a, b)))
        })
    }
}

// Force a bracket contraction every third step. Positive finite binary64
// values have ordered bits, so even subnormal roots take <= 63 bisections.
fn solve(
    target: f64,
    mut high: f64,
    mut x: f64,
    mut evaluate: impl FnMut(f64) -> Result<(f64, f64), String>,
) -> Calc {
    let mut low = 0.0_f64;
    for step in 1..=192 {
        let (residual, density) = evaluate(x)?;
        if !residual.is_finite() || !high.is_finite() {
            return Err(ERR_NUM.to_owned());
        }
        if residual.abs() <= EPS * target {
            return Ok(x);
        }
        if residual > 0.0 {
            high = x;
        } else {
            low = x;
        }
        if high.to_bits() - low.to_bits() <= 1 {
            return Ok(x);
        }
        let newton = x - residual / density;
        x = if step % 3 != 0 && low < newton && newton < high {
            newton
        } else {
            f64::from_bits(low.to_bits().midpoint(high.to_bits()))
        };
    }
    Err(ERR_NUM.to_owned())
}

fn polynomial(x: f64, coefficients: &[f64]) -> f64 {
    coefficients
        .iter()
        .fold(0.0_f64, |acc, &c| acc.mul_add(x, c))
}

pub(super) fn phi(x: f64) -> f64 {
    (-0.5 * x * x - LN_SQRT_TAU).exp()
}

impl Special {
    pub(super) fn gauss(&mut self, z: f64) -> Calc {
        // Half the signed erf, avoiding cancellation near the origin.
        Ok(0.5 * self.gamma_ratio(0.5, 0.5 * z * z, false)?.copysign(z))
    }

    pub(super) fn normal_cdf(&mut self, z: f64) -> Calc {
        // erfc(|z| / sqrt(2)) = Q(1/2, z²/2).
        let tail = 0.5 * self.gamma_ratio(0.5, 0.5 * z * z, true)?;
        Ok(if z < 0.0 { tail } else { 1.0 - tail })
    }

    pub(super) fn normal_inv(&mut self, p: f64) -> Calc {
        // Acklam's rational seed, always refined in the smaller tail.
        let q = p.min(1.0 - p);
        let mut x = if q < 0.02425 {
            let t = (-2.0 * q.ln()).sqrt();
            polynomial(
                t,
                &[
                    -7.784894002430293e-3,
                    -3.223964580411365e-1,
                    -2.400758277161838,
                    -2.549732539343734,
                    4.374664141464968,
                    2.938163982698783,
                ],
            ) / polynomial(
                t,
                &[
                    7.784695709041462e-3,
                    3.224671290700398e-1,
                    2.445134137142996,
                    3.754408661907416,
                    1.0,
                ],
            )
        } else {
            let t = q - 0.5;
            let r = t * t;
            t * polynomial(
                r,
                &[
                    -3.969683028665376e1,
                    2.209460984245205e2,
                    -2.759285104469687e2,
                    1.383_577_518_672_69e2,
                    -3.066479806614716e1,
                    2.506628277459239,
                ],
            ) / polynomial(
                r,
                &[
                    -5.447609879822406e1,
                    1.615858368580409e2,
                    -1.556989798598866e2,
                    6.680131188771972e1,
                    -1.328068155288572e1,
                    1.0,
                ],
            )
        };
        let correction = (self.normal_cdf(x)? - q) / phi(x);
        x -= correction / (1.0 + 0.5 * x * correction);
        Ok(if p > 0.5 { -x } else { x })
    }
}
