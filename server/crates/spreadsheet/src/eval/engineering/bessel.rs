//! Integer-order cylindrical and modified Bessel functions.
use super::{EvalContext, ERR_NUM, ERR_VALUE};
use std::f64::consts::{FRAC_1_SQRT_2, FRAC_2_PI, FRAC_2_SQRT_PI, LN_2, PI};

const MAX_ORDER: usize = 100_000;
const SCALE: f64 = 1.3407807929942597e154; // 2^512

pub(super) fn evaluate(
    name: &str,
    x: f64,
    order: f64,
    ctx: &mut EvalContext<'_>,
) -> Result<f64, String> {
    if order < 0.0
        || order.trunc() > MAX_ORDER as f64
        || (x <= 0.0 && matches!(name, "BESSELK" | "BESSELY"))
    {
        return Err(ERR_NUM.into());
    }
    let n = order as usize;
    if x == 0.0 {
        return Ok(if n == 0 { 1.0 } else { 0.0 });
    }
    let a = x.abs();
    // Bound the cost of the series and recurrences even for hostile orders.
    if !ctx.charge(128 + 4 * n) {
        return Err(ERR_VALUE.into());
    }
    let value = match name {
        "BESSELI" if a > 2.0 * n as f64 + 750.0 => return Err(ERR_NUM.into()),
        "BESSELK" if a > 2.0 * n as f64 + 750.0 => return Ok(0.0),
        "BESSELI" => first_kind_series(a, n, 1.0),
        "BESSELJ" if a < 2.0 => first_kind_series(a, n, -1.0),
        "BESSELJ" => {
            let seeds = integral_seeds(a, name);
            if n as f64 > a {
                backward_j(a, n, seeds)
            } else {
                forward(a, n, seeds, false)
            }
        }
        _ => {
            let modified = name == "BESSELK";
            let seeds = if a < 2.0 {
                small_seeds(a, modified)
            } else {
                integral_seeds(a, name)
            };
            forward(a, n, seeds, modified)
        }
    };
    Ok(if x < 0.0 && n % 2 == 1 { -value } else { value })
}

// Sum (x/2)^n / n! times the hypergeometric series. Keep a separate
// binary exponent while the prefactor is tiny but later I terms can grow.
fn first_kind_series(x: f64, n: usize, sign: f64) -> f64 {
    let mut term = 1.0;
    let mut scales = 0_i32;
    for k in 1..=n {
        term *= x / (2.0 * k as f64);
        if term == 0.0 || !term.is_finite() {
            return term;
        }
        if term < SCALE.recip() {
            term *= SCALE;
            scales += 1;
        } else if term > SCALE {
            term /= SCALE;
            scales -= 1;
        }
    }
    let mut sum = term;
    for k in 1..=(x as usize + 64) {
        term *= sign * (0.25 * x * x) / (k as f64 * (n + k) as f64);
        sum += term;
        if scales > 0 && sum > SCALE {
            sum /= SCALE;
            term /= SCALE;
            scales -= 1;
        }
        if !sum.is_finite() || term.abs() <= f64::EPSILON * sum.abs() {
            break;
        }
    }
    for _ in 0..scales {
        sum /= SCALE;
    }
    for _ in 0..-scales {
        sum *= SCALE;
    }
    sum
}

// Y0 and K0 have logarithmic and harmonic-number terms. Differentiate
// the series to get Y1 = -Y0' and K1 = -K0' without numerical differencing.
fn small_seeds(x: f64, modified: bool) -> (f64, f64) {
    let log = x.ln() - LN_2 + std::f64::consts::EULER_GAMMA;
    let factor = if modified {
        0.25 * x * x
    } else {
        -0.25 * x * x
    };
    let mut term = 1.0;
    let (mut base, mut harmonic, mut sum, mut derivative) = (1.0, 0.0, 0.0, 0.0);
    for k in 1..=32 {
        let k = k as f64;
        term *= factor / (k * k);
        harmonic += 1.0 / k;
        base += term;
        sum += harmonic * term;
        derivative += 2.0 * k * harmonic * term;
        if term.abs() < 1e-19 {
            break;
        }
    }
    if modified {
        (
            sum - log * base,
            log * first_kind_series(x, 1, 1.0) + (base - derivative) / x,
        )
    } else {
        (
            FRAC_2_PI * (log * base - sum),
            FRAC_2_PI * log * first_kind_series(x, 1, -1.0) + FRAC_2_PI * (derivative - base) / x,
        )
    }
}

// The Laplace integral for exp(z)*sqrt(2z/pi)*K_v(z), with t=u²,
// has weight exp(-u²) and factor (1+t/(2z))^(v-1/2). At z=-ix the
// same integral gives H_v^(1)(x) = J_v(x) + i Y_v(x). This avoids both
// alternating-series cancellation and asymptotic truncation near x=2.
fn integral_seeds(x: f64, name: &str) -> (f64, f64) {
    let modified = name == "BESSELK";
    let (mut re0, mut im0, mut re1, mut im1) = (0.5, 0.0, 0.0, 0.0);
    const STEP: f64 = 0.125;
    for k in 1..=52 {
        let t = (STEP * k as f64).powi(2);
        let w = (-t).exp();
        let r = 0.5 * t / x;
        if modified {
            let root = (1.0 + r).sqrt();
            re0 += w / root;
            re1 += 2.0 * t * w * root;
        } else {
            // sqrt(1+i*r) and its reciprocal.
            let modulus = r.hypot(1.0);
            let real = (0.5 * (1.0 + modulus)).sqrt();
            let imag = 0.5 * r / real;
            re0 += w * real / modulus;
            im0 -= w * imag / modulus;
            re1 += 2.0 * t * w * real;
            im1 += 2.0 * t * w * imag;
        }
    }
    let weight = STEP * FRAC_2_SQRT_PI;
    if modified {
        // Defer exp(-x) until after recurrence to avoid premature underflow.
        let scale = weight * (0.5 * PI / x).sqrt();
        return (scale * re0, scale * re1);
    }
    // Form exp(i*(x-pi/4)) without subtracting a small phase from a large x.
    let (sin, cos) = x.sin_cos();
    let scale = weight * FRAC_1_SQRT_2 * FRAC_2_PI.sqrt() / x.sqrt();
    let (c, s) = (scale * (cos + sin), scale * (sin - cos));
    if name == "BESSELJ" {
        (c * re0 - s * im0, s * re1 + c * im1)
    } else {
        (s * re0 + c * im0, s * im1 - c * re1)
    }
}

fn forward(x: f64, n: usize, (mut prev, mut curr): (f64, f64), modified: bool) -> f64 {
    // Transfer exp(-350) at a time. The integer step keeps the remaining
    // exponent exact even when a large order needs hundreds of transfers.
    const STEP: f64 = 350.0;
    let shrink = (-STEP).exp();
    let mut exponent = if modified && x >= 2.0 { -x } else { 0.0 };
    for k in 1..n {
        let next = (2.0 * k as f64 / x).mul_add(curr, if modified { prev } else { -prev });
        (prev, curr) = (curr, next);
        if modified && curr > SCALE && exponent < 0.0 {
            prev *= shrink;
            curr *= shrink;
            exponent += STEP;
        }
        if !curr.is_finite() {
            return curr;
        }
    }
    let mut result = if n == 0 { prev } else { curr };
    while exponent < -STEP && result != 0.0 {
        result *= shrink;
        exponent += STEP;
    }
    result * exponent.exp()
}

// Above the turning point forward recurrence amplifies the unwanted Y
// solution. Run Miller's recurrence down and normalize at the larger seed.
fn backward_j(x: f64, n: usize, (j0, j1): (f64, f64)) -> f64 {
    let start = n + 32 + (16.0 * x.cbrt()).ceil() as usize;
    let (mut next, mut curr, mut target) = (0.0, 1.0, 0.0);
    for k in (1..=start).rev() {
        if k == n {
            target = curr;
        }
        let prev = (2.0 * k as f64 / x).mul_add(curr, -next);
        (next, curr) = (curr, prev);
        if curr.abs() > SCALE {
            next /= SCALE;
            curr /= SCALE;
            target /= SCALE;
        }
    }
    if j0.abs() >= j1.abs() {
        target * (j0 / curr)
    } else {
        target * (j1 / next)
    }
}
