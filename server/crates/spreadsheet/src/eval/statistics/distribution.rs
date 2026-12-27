//! Positive-support distributions and the symmetric t and normal laws.
//! Both tails are carried through the calculation, including inversion.

use std::f64::consts::{PI, TAU};

use super::{EvalContext, StatResult, Value, ERR_NUM};

const EPS: f64 = 4.0 * f64::EPSILON;
const MAX_TERMS: usize = 65_536;

// Lanczos, g = 7. All gamma arguments here are at least 1/2.
fn ln_gamma(z: f64) -> f64 {
    let coefficients = [
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let mut sum = 0.999_999_999_999_809_9;
    for (i, c) in coefficients.iter().enumerate() {
        sum += c / (z + i as f64);
    }
    let t = z + 6.5;
    0.5 * TAU.ln() + (z - 0.5) * t.ln() - t + sum.ln()
}

// ln Gamma(z) - z ln(z) + z. For large shapes evaluate the remainder
// directly to avoid subtracting nearly equal O(z log z) terms.
fn gamma_remainder(z: f64) -> f64 {
    if z < 12.0 {
        return ln_gamma(z) - z * z.ln() + z;
    }
    let r = 1.0 / (z * z);
    0.5 * (TAU / z).ln()
        + (1.0 / 12.0 + r * (-1.0 / 360.0 + r * (1.0 / 1260.0 + r * (-1.0 / 1680.0 + r / 1188.0))))
            / z
}

// log(1 + d) - d near the mode.
fn log_deviation(d: f64) -> f64 {
    if d.abs() >= 0.01 {
        return d.ln_1p() - d;
    }
    let mut sum = 0.0;
    for i in (2..=10).rev() {
        sum = -1.0 / i as f64 - d * sum;
    }
    d * d * sum
}

#[derive(Clone, Copy)]
pub(super) struct Tails {
    pub left: f64,
    pub right: f64,
}

impl Tails {
    fn lower(p: f64) -> Self {
        let left = p.clamp(0.0, 1.0);
        Self {
            left,
            right: 1.0 - left,
        }
    }

    fn swapped(self) -> Self {
        Self {
            left: self.right,
            right: self.left,
        }
    }

    fn symmetric(x: f64, two_sided: f64) -> Self {
        let small = Self::lower(0.5 * two_sided);
        if x < 0.0 {
            small
        } else {
            small.swapped()
        }
    }
}

// Modified Lentz recurrence for the reciprocal of a continued fraction.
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
    fn new(b: f64) -> Self {
        let d = nonzero(b).recip();
        Self {
            c: 1e300,
            d,
            value: d,
        }
    }

    fn step(&mut self, a: f64, b: f64) -> bool {
        self.c = nonzero(b + a / self.c);
        self.d = nonzero(b + a * self.d).recip();
        let ratio = self.c * self.d;
        self.value *= ratio;
        (ratio - 1.0).abs() <= EPS
    }
}

// log(x^a exp(-x) / Gamma(a)).
fn gamma_kernel(a: f64, x: f64) -> f64 {
    let d = (x - a) / a;
    let exponent = if d.abs() < 0.5 {
        a * log_deviation(d)
    } else {
        a * (x.ln() - a.ln()) + (a - x)
    };
    exponent - gamma_remainder(a)
}

fn gamma(a: f64, x: f64, ctx: &mut EvalContext<'_>) -> StatResult<Tails> {
    if x == 0.0 || x.is_infinite() {
        return Ok(Tails::lower(if x == 0.0 { 0.0 } else { 1.0 }));
    }
    let d = (x - a) / a;
    if a >= 1e7 && d.abs() < 0.02 {
        // Temme's uniform expansion near the transition. At these shapes
        // omitting the next coefficient costs < 3e-14 absolute probability.
        let eta = (-2.0 * log_deviation(d)).sqrt().copysign(d);
        let c0 = if d.abs() < 1e-4 {
            -1.0 / 3.0 + d * (1.0 / 12.0 - d * 23.0 / 540.0)
        } else {
            d.recip() - eta.recip()
        };
        let z = eta * a.sqrt();
        let correction = c0 * (-0.5 * z * z).exp() / (TAU * a).sqrt();
        let tails = normal(z, ctx)?;
        return Ok(if z < 0.0 {
            Tails::lower(tails.left - correction)
        } else {
            Tails::lower(tails.right + correction).swapped()
        });
    }
    let scale = gamma_kernel(a, x).exp();
    if x < a + 1.0 {
        let mut term = 1.0 / a;
        let mut sum = term;
        for i in 1..=MAX_TERMS {
            if !ctx.charge(1) {
                break;
            }
            term *= x / (a + i as f64);
            sum += term;
            if term <= EPS * sum {
                return Ok(Tails::lower(scale * sum));
            }
        }
    } else {
        let mut b = x - a + 1.0;
        let mut cf = Fraction::new(b);
        for i in 1..=MAX_TERMS {
            if !ctx.charge(1) {
                break;
            }
            let n = i as f64;
            b += 2.0;
            if cf.step(n * (a - n), b) {
                return Ok(Tails::lower(scale * cf.value).swapped());
            }
        }
    }
    Err(Value::error(ERR_NUM))
}

fn normal(x: f64, ctx: &mut EvalContext<'_>) -> StatResult<Tails> {
    Ok(Tails::symmetric(x, gamma(0.5, 0.5 * x * x, ctx)?.right))
}

// x and y are complementary beta arguments. Compute both from the odds,
// since 1 - x can round to zero even for an appreciable right tail.
fn fractions(odds: f64) -> (f64, f64) {
    if odds <= 1.0 {
        (odds / (1.0 + odds), 1.0 / (1.0 + odds))
    } else {
        let inv = odds.recip();
        (1.0 / (1.0 + inv), inv / (1.0 + inv))
    }
}

// log(x^a y^b / B(a,b)). The two first-order terms cancel exactly.
fn beta_kernel(a: f64, b: f64, x: f64, y: f64) -> f64 {
    let delta = b.mul_add(x, -a * y);
    let part = |shape: f64, arg: f64, change: f64| {
        let d = change / shape;
        if d.abs() < 0.5 {
            shape * log_deviation(d)
        } else {
            shape * (arg * ((a + b) / shape)).ln() - change
        }
    };
    part(a, x, delta) + part(b, y, -delta) + gamma_remainder(a + b)
        - gamma_remainder(a)
        - gamma_remainder(b)
}

fn beta(a: f64, b: f64, odds: f64, ctx: &mut EvalContext<'_>) -> StatResult<Tails> {
    let (x, y) = fractions(odds);
    if x == 0.0 || y == 0.0 {
        return Ok(Tails::lower(x));
    }
    if a == b && x == y {
        return Ok(Tails::lower(0.5));
    }
    let scale = beta_kernel(a, b, x, y).exp();
    let flip = odds > (a + 1.0) / (b + 1.0);
    let (a, b, x, y) = if flip { (b, a, y, x) } else { (a, b, x, y) };
    // Contract successive pairs of the incomplete beta fraction (DLMF
    // 8.17.22). Denominators become 1 + d[2m] + d[2m+1]. Expand the
    // cancellation with 1 algebraically for large a and x close to 1.
    let offset = a.mul_add(y, -b * x) + 1.0;
    let mut cf = Fraction::new(offset / (a + 1.0));
    let mut odd = -(a + b) * x / (a + 1.0);
    for i in 1..=MAX_TERMS {
        if !ctx.charge(2) {
            break;
        }
        let m = i as f64;
        let k = a + 2.0 * m;
        let term = m * (b - m) * x / k;
        let even = term / (k - 1.0);
        let denominator = (offset + 2.0 * m + term) / (k + 1.0) + even;
        if cf.step(-odd * even, denominator) {
            let tails = Tails::lower(scale * cf.value / a);
            return Ok(if flip { tails.swapped() } else { tails });
        }
        odd = -(a + m) * (a + b + m) * x / (k * (k + 1.0));
    }
    Err(Value::error(ERR_NUM))
}

// If the odds or their reciprocal would be subnormal, the smaller beta
// argument is below 3e-308. The relative correction to the leading term
// is then below 1e-297 for the allowed F degrees. Return the log kernel
// and the side of that small tail without forming the product or 1/x.
fn fisher_limit(n: f64, d: f64, x: f64) -> Option<(f64, bool)> {
    let ratio = n / d;
    let (a, b, log_x, right) = if x <= f64::MIN_POSITIVE / ratio {
        (n / 2.0, d / 2.0, x.ln(), false)
    } else if x >= f64::MIN_POSITIVE.recip() / ratio {
        (d / 2.0, n / 2.0, -x.ln(), true)
    } else {
        return None;
    };
    // Combine log(x*a/b) with the beta normalization analytically.
    let kernel = a * log_x + (a + b) * (a / b).ln_1p() + gamma_remainder(a + b)
        - gamma_remainder(a)
        - gamma_remainder(b);
    Some((kernel, right))
}

#[derive(Clone, Copy)]
pub(super) enum Distribution {
    Chi(f64),
    Fisher(f64, f64),
    Student(f64),
    Normal,
}

impl Distribution {
    pub fn tails(self, x: f64, ctx: &mut EvalContext<'_>) -> StatResult<Tails> {
        match self {
            Self::Chi(df) => gamma(df / 2.0, x / 2.0, ctx),
            Self::Fisher(n, d) => {
                if let Some((kernel, right)) = fisher_limit(n, d, x) {
                    let shape = if right { d / 2.0 } else { n / 2.0 };
                    let small = Tails::lower((kernel - shape.ln()).exp());
                    return Ok(if right { small.swapped() } else { small });
                }
                beta(n / 2.0, d / 2.0, (n / d) * x, ctx)
            }
            Self::Student(df) if df >= 1e20 => normal(x, ctx),
            // The Cauchy tail can remain representable even when 1/x²
            // underflows in the beta argument.
            Self::Student(1.0) => Ok(Tails::symmetric(x, 2.0 * 1.0_f64.atan2(x.abs()) / PI)),
            Self::Student(df) => {
                let two = beta(df / 2.0, 0.5, (df / x) / x, ctx)?.left;
                Ok(Tails::symmetric(x, two))
            }
            Self::Normal => normal(x, ctx),
        }
    }

    pub fn density(self, x: f64) -> f64 {
        match self {
            Self::Chi(df) if x == 0.0 => at_zero(df, 0.5),
            Self::Fisher(n, _) if x == 0.0 => at_zero(n, 1.0),
            Self::Chi(df) => (gamma_kernel(df / 2.0, x / 2.0) - x.ln()).exp(),
            Self::Fisher(n, d) => {
                if let Some((kernel, _)) = fisher_limit(n, d, x) {
                    return (kernel - x.ln()).exp();
                }
                let (u, v) = fractions((n / d) * x);
                (beta_kernel(n / 2.0, d / 2.0, u, v) - x.ln()).exp()
            }
            Self::Student(df) if df >= 1e20 => Self::Normal.density(x),
            Self::Student(df) => {
                let a = df / 2.0;
                let log_ratio =
                    a * (0.5 / a).ln_1p() + gamma_remainder(a + 0.5) - gamma_remainder(a) - 0.5;
                (log_ratio
                    - 0.5 * (PI * (df / (a + 0.5))).ln()
                    - (a + 0.5) * ((x / df) * x).ln_1p())
                .exp()
            }
            Self::Normal => (-0.5 * x * x).exp() / TAU.sqrt(),
        }
    }

    // Solve on x >= 0. For symmetric laws callers reflect negative quantiles.
    // Always solve for the smaller tail, even when the other rounds to one.
    pub fn quantile(self, p: f64, right: bool, ctx: &mut EvalContext<'_>) -> StatResult<f64> {
        if !(0.0..=1.0).contains(&p) {
            return Err(Value::error(ERR_NUM));
        }
        if (right && p == 1.0) || (!right && p == 0.0) {
            return Ok(0.0);
        }
        let target = p.min(1.0 - p);
        if target == 0.0 {
            return Err(Value::error(ERR_NUM));
        }
        let right = right ^ (p > 0.5);
        let mut lo = 0.0;
        let mut hi = f64::MAX;
        let mut x = if let Self::Chi(df) = self { df } else { 1.0 };
        for _ in 0..128 {
            if !ctx.charge(1) {
                break;
            }
            let tails = self.tails(x, ctx)?;
            let residual = if right {
                target - tails.right
            } else {
                tails.left - target
            };
            if residual.abs() <= 8.0 * f64::EPSILON * target {
                return Ok(x);
            }
            if residual < 0.0 {
                lo = x;
            } else {
                hi = x;
            }
            // Use geometric bisection across widely separated magnitudes.
            // Restrict Newton to the bracket and the local probability scale.
            let next = x - residual / self.density(x);
            x = if residual.abs() <= target && lo < next && next < hi {
                next
            } else if hi > 4.0 * lo {
                lo.max(f64::from_bits(1)).sqrt() * hi.sqrt()
            } else {
                lo + (hi - lo) * 0.5
            };
            if x <= lo || x >= hi {
                return if hi == f64::MAX {
                    Err(Value::error(ERR_NUM))
                } else {
                    Ok(x)
                };
            }
        }
        Err(Value::error(ERR_NUM))
    }
}

fn at_zero(df: f64, limit: f64) -> f64 {
    if df < 2.0 {
        f64::INFINITY
    } else if df == 2.0 {
        limit
    } else {
        0.0
    }
}
