//! X19 scalar worksheet functions. All distribution sums share the caller's
//! evaluation budget, including every CDF probe in an inverse search.
use super::{EvalContext, Value, ERR_NA, ERR_NAME, ERR_NUM, ERR_VALUE};

const PROB_TOLERANCE: f64 = 1e-12;
const MAX_TERMS: usize = 100_000;
const MAX_COUNT: u64 = (1 << 53) - 1;

type Number = Result<f64, String>;

pub(super) fn evaluate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    match calculate(name.strip_prefix("_XLFN.").unwrap_or(name), args, ctx) {
        Ok(number) if number.is_finite() => Value::Number(number),
        Ok(_) => Value::error(ERR_NUM),
        Err(literal) => Value::Error(literal),
    }
}

fn count(value: Value) -> Result<u64, String> {
    let n = value.coerce_number()?;
    if !(0.0..=MAX_COUNT as f64).contains(&n) {
        return Err(ERR_NUM.into());
    }
    // The cast truncates only after rejecting negative fractions.
    Ok(n as u64)
}

fn probability(p: f64) -> Number {
    if (0.0..=1.0).contains(&p) {
        Ok(p)
    } else {
        Err(ERR_NUM.into())
    }
}

fn with_optional_upper(mut args: Vec<Value>) -> Result<([Value; 3], Option<Value>), String> {
    let upper = if args.len() == 4 {
        args.pop().filter(|v| !matches!(v, Value::Empty))
    } else {
        None
    };
    Ok((args.try_into().map_err(|_| ERR_VALUE)?, upper))
}

fn calculate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Number {
    let mut terms = Terms {
        ctx,
        left: MAX_TERMS,
    };
    match name {
        "BINOM.DIST" => {
            let [k, n, p, cumulative] = args.try_into().map_err(|_| ERR_VALUE)?;
            let k = count(k)?;
            let n = count(n)?;
            let p = probability(p.coerce_number()?)?;
            binomial(
                n,
                p,
                if cumulative.coerce_bool()? { 0 } else { k },
                k,
                &mut terms,
            )
        }
        "BINOM.DIST.RANGE" => {
            let ([n, p, lower], upper) = with_optional_upper(args)?;
            let n = count(n)?;
            let p = probability(p.coerce_number()?)?;
            let lo = count(lower)?;
            let hi = upper.map(count).transpose()?.unwrap_or(lo);
            binomial(n, p, lo, hi, &mut terms)
        }
        "BINOM.INV" => {
            let [n, p, alpha] = args.try_into().map_err(|_| ERR_VALUE)?;
            let n = count(n)?;
            let p = p.coerce_number()?;
            if !(p > 0.0 && p < 1.0) {
                return Err(ERR_NUM.into());
            }
            let alpha = alpha.coerce_number()?;
            if !(alpha > 0.0 && alpha < 1.0) {
                return Err(ERR_NUM.into());
            }
            let (mut lo, mut hi) = (0, n);
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if binomial(n, p, 0, mid, &mut terms)? >= alpha {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            Ok(lo as f64)
        }
        "POISSON.DIST" => {
            let [x, mean, cumulative] = args.try_into().map_err(|_| ERR_VALUE)?;
            let x = count(x)?;
            let mean = mean.coerce_number()?;
            let cumulative = cumulative.coerce_bool()?;
            if mean < 0.0 {
                return Err(ERR_NUM.into());
            }
            if mean == 0.0 {
                return Ok(if cumulative || x == 0 { 1.0 } else { 0.0 });
            }
            terms.sum(if cumulative { 0 } else { x }, x, mean as u64, |k| {
                log_poisson(k, mean)
            })
        }
        "NEGBINOM.DIST" => {
            let [f, s, p, cumulative] = args.try_into().map_err(|_| ERR_VALUE)?;
            let f = count(f)?;
            let s = count(s)?;
            let p = probability(p.coerce_number()?)?;
            let cumulative = cumulative.coerce_bool()?;
            if s == 0 || s + f > MAX_COUNT {
                return Err(ERR_NUM.into());
            }
            if p == 0.0 || p == 1.0 {
                return Ok(if cumulative || f == 0 { p } else { 0.0 });
            }
            let mode = ((s - 1) as f64 * (1.0 - p) / p) as u64;
            terms.sum(if cumulative { 0 } else { f }, f, mode, |k| {
                // The last trial must be one of the s successes.
                log_binomial(s + k, s, p) + (s as f64 / (s + k) as f64).ln()
            })
        }
        "HYPGEOM.DIST" => {
            let [k, draws, successes, population, cumulative] =
                args.try_into().map_err(|_| ERR_VALUE)?;
            let k = count(k)?;
            let m = count(draws)?;
            let s = count(successes)?;
            let n = count(population)?;
            let cumulative = cumulative.coerce_bool()?;
            let lo = (m + s).saturating_sub(n);
            let hi = m.min(s);
            if m == 0 || s == 0 || m > n || s > n || !(lo..=hi).contains(&k) {
                return Err(ERR_NUM.into());
            }
            if lo == hi || (cumulative && k == hi) {
                return Ok(1.0);
            }
            let mode = ((m + 1) as u128 * (s + 1) as u128 / (n + 2) as u128) as u64;
            // Condition independent binomial counts on their total being s.
            let p = s as f64 / n as f64;
            let normalizer = log_binomial(n, s, p);
            terms.sum(if cumulative { lo } else { k }, k, mode, |i| {
                log_binomial(m, i, p) + log_binomial(n - m, s - i, p) - normalizer
            })
        }
        "PERMUT" | "PERMUTATIONA" => {
            let [n, chosen] = args.try_into().map_err(|_| ERR_VALUE)?;
            let n = n.coerce_number()?;
            let chosen = chosen.coerce_number()?;
            if n < 0.0 || chosen < 0.0 {
                return Err(ERR_NUM.into());
            }
            let n = n.trunc();
            let chosen = chosen.trunc();
            if name == "PERMUTATIONA" {
                return Ok(n.powf(chosen));
            }
            // Even the smallest product of 171 distinct positive factors overflows.
            if chosen > n || chosen > 170.0 {
                return Err(ERR_NUM.into());
            }
            terms.charge(chosen as usize)?;
            Ok((0..chosen as u32).map(|i| n - f64::from(i)).product())
        }
        "PROB" => prob(args),
        _ => Err(ERR_NAME.into()),
    }
}

#[derive(Default)]
struct Sum {
    total: f64,
    correction: f64,
}

impl Sum {
    fn add(&mut self, value: f64) {
        let adjusted = value - self.correction;
        let next = self.total + adjusted;
        self.correction = (next - self.total) - adjusted;
        self.total = next;
    }
}

// RangeRef items are sparse and ordered. A missing cell makes the range
// nonnumeric, so never zip sparse items until both rectangles are complete.
fn rectangle(value: Value) -> (usize, usize, Vec<Value>) {
    match value {
        Value::Array {
            rows, cols, values, ..
        } => (rows, cols, values),
        Value::RangeRef { origin, items, .. } => (
            (origin.row_end - origin.row_start + 1) as usize,
            (origin.column_end - origin.column_start + 1) as usize,
            items,
        ),
        other => (1, 1, vec![other.dereference()]),
    }
}

fn numeric_item(value: Value) -> Number {
    match value {
        Value::Number(n) => Ok(n),
        Value::Error(error) => Err(error),
        _ => Err(ERR_VALUE.into()),
    }
}

fn prob(args: Vec<Value>) -> Number {
    let ([xs, ps, lower], upper) = with_optional_upper(args)?;
    if let Some(error) = xs.error_literal().or_else(|| ps.error_literal()) {
        return Err(error.into());
    }
    let (rows, cols, xs) = rectangle(xs);
    let (p_rows, p_cols, ps) = rectangle(ps);
    if (rows, cols) != (p_rows, p_cols) {
        return Err(ERR_NA.into());
    }
    if rows.saturating_mul(cols) != xs.len() || xs.len() != ps.len() {
        return Err(ERR_VALUE.into());
    }
    let lower = lower.coerce_number()?;
    let upper = upper
        .map(Value::coerce_number)
        .transpose()?
        .unwrap_or(lower);
    let mut total = Sum::default();
    let mut selected = Sum::default();
    for (x, p) in xs.into_iter().zip(ps) {
        let x = numeric_item(x)?;
        let p = probability(numeric_item(p)?)?;
        total.add(p);
        if (lower..=upper).contains(&x) {
            selected.add(p);
        }
    }
    if (total.total - 1.0).abs() > PROB_TOLERANCE {
        return Err(ERR_NUM.into());
    }
    Ok(selected.total)
}

struct Terms<'a, 'b> {
    ctx: &'a mut EvalContext<'b>,
    left: usize,
}

impl Terms<'_, '_> {
    fn charge(&mut self, n: usize) -> Result<(), String> {
        self.left = self.left.checked_sub(n).ok_or(ERR_NUM)?;
        if !self.ctx.charge(n) {
            return Err(ERR_VALUE.into());
        }
        Ok(())
    }

    // Each distribution is unimodal. Scale by the largest included mass
    // and move away from it on both sides to avoid underflow in the tails.
    fn sum(&mut self, lo: u64, hi: u64, mode: u64, log_mass: impl Fn(u64) -> f64) -> Number {
        self.charge(1)?;
        let center = mode.clamp(lo, hi);
        let peak = log_mass(center);
        // Even 2^53 such terms together round to zero in binary64.
        if peak < -800.0 {
            return Ok(0.0);
        }
        let mut scaled = Sum::default();
        scaled.add(1.0);
        for end in [lo, hi] {
            let mut k = center;
            while k != end {
                if end < center {
                    k -= 1;
                } else {
                    k += 1;
                }
                self.charge(1)?;
                let relative = log_mass(k) - peak;
                if relative < -50.0 {
                    break;
                }
                scaled.add(relative.exp());
            }
        }
        let result = (peak + scaled.total.ln()).exp();
        if !result.is_finite() {
            return Err(ERR_NUM.into());
        }
        Ok(result.min(1.0))
    }
}

fn binomial(n: u64, p: f64, lo: u64, hi: u64, terms: &mut Terms<'_, '_>) -> Number {
    if hi < lo || hi > n {
        return Err(ERR_NUM.into());
    }
    if lo == 0 && hi == n {
        return Ok(1.0);
    }
    if p == 0.0 || p == 1.0 {
        let point = if p == 0.0 { 0 } else { n };
        return Ok(if (lo..=hi).contains(&point) { 1.0 } else { 0.0 });
    }
    // Exact integer coefficients preserve small dyadic CDF ties in BINOM.INV.
    // For n <= 50 the intermediate numerator fits u64. Bounding p keeps
    // both powers normal even at exponent 50, before scaling by choose.
    if n <= 50 && (1e-5..=1.0 - 1e-5).contains(&p) {
        terms.charge((hi + 1) as usize)?;
        let mut sum = Sum::default();
        let mut choose = 1;
        for k in 0..=hi {
            if k >= lo {
                sum.add(choose as f64 * p.powi(k as i32) * (1.0 - p).powi((n - k) as i32));
            }
            choose = choose * (n - k) / (k + 1);
        }
        return Ok(sum.total.min(1.0));
    }
    if lo == 0 && p == 0.5 && hi * 2 + 1 == n {
        return Ok(0.5);
    }
    let mode = ((n + 1) as f64 * p) as u64;
    let mass = |k| log_binomial(n, k, p);
    if lo == 0 && hi >= mode {
        // Keep the CDF accurate near one. Interior ranges always sum directly.
        return Ok(1.0 - terms.sum(hi + 1, n, mode, mass)?);
    }
    terms.sum(lo, hi, mode, mass)
}

fn log_binomial(n: u64, k: u64, p: f64) -> f64 {
    if k == 0 {
        return n as f64 * (-p).ln_1p();
    }
    if k == n {
        return n as f64 * p.ln();
    }
    // Independent Poisson counts conditioned on their sum are binomial.
    // This avoids subtracting large, nearly equal log-factorials.
    let total = n as f64;
    log_poisson(k, total * p) + log_poisson(n - k, total * (1.0 - p)) - log_poisson(n, total)
}

fn log_poisson(k: u64, mean: f64) -> f64 {
    if k == 0 {
        return -mean;
    }
    let x = k as f64;
    if k < 10 {
        let factorial: u64 = (1..=k).product();
        return x * mean.ln() - mean - (factorial as f64).ln();
    }
    // Stirling expansion through x^-11. At x >= 10 the next term is < 7e-16.
    let z = 1.0 / (x * x);
    let correction = (1.0 / 12.0
        + z * (-1.0 / 360.0
            + z * (1.0 / 1260.0
                + z * (-1.0 / 1680.0 + z * (1.0 / 1188.0 - z * 691.0 / 360360.0)))))
        / x;
    // x log(x/mean) + mean - x loses precision close to the mode.
    // Expand log(x/mean) = 2 atanh(t) and combine the linear term first.
    let t = (x - mean) / (x + mean);
    let deviance = if t.abs() < 0.1 {
        let mut sum = (x - mean) * t;
        let mut term = 2.0 * x * t;
        for i in 1..=8 {
            term *= t * t;
            sum += term / f64::from(2 * i + 1);
        }
        sum
    } else {
        x * (x.ln() - mean.ln()) + (mean - x)
    };
    -deviance - correction - 0.5 * (std::f64::consts::TAU * x).ln()
}
