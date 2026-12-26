use super::{
    collect_plain_numbers, finite, invalid, materialize_value_to_array, math, num, number,
    EvalContext, Numeric, Value, ERR_DIV0, ERR_NA,
};

fn div0() -> Value {
    Value::error(ERR_DIV0)
}
fn na() -> Value {
    Value::error(ERR_NA)
}

fn numbers(value: Value) -> Result<Vec<f64>, Value> {
    let mut data = Vec::new();
    collect_plain_numbers(value, &mut data, false)?;
    Ok(data)
}

pub(super) fn calculate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Numeric {
    let arity = match name {
        "MODE" | "STDEV" | "STDEVP" | "VAR" | "VARP" => 1..=255,
        "RANK" | "PERCENTRANK" | "ZTEST" => 2..=3,
        "TTEST" => 4..=4,
        _ => 2..=2,
    };
    if !arity.contains(&args.len()) {
        return Err(invalid());
    }
    let mut args = args.into_iter();
    let first = args.next().ok_or_else(invalid)?;
    if matches!(name, "MODE" | "STDEV" | "STDEVP" | "VAR" | "VARP") {
        let mut data = numbers(first)?;
        for v in args {
            collect_plain_numbers(v, &mut data, false)?;
        }
        if name == "MODE" {
            return mode(data);
        }
        let variance = Moments::of(&data)?.variance(matches!(name, "VAR" | "STDEV"))?;
        return Ok(if name.starts_with("STDEV") {
            variance.sqrt()
        } else {
            variance
        });
    }
    let second = args.next().ok_or_else(invalid)?;
    let optional = |v: Option<Value>, default: f64| match v {
        None | Some(Value::Empty) => Ok(default),
        Some(x) => number(x),
    };
    match name {
        "RANK" => {
            let x = number(first)?;
            let values = numbers(second)?;
            let ascending = optional(args.next(), 0.0)? != 0.0;
            if !values.contains(&x) {
                return Err(na());
            }
            Ok(1.0
                + values
                    .iter()
                    .filter(|&&v| if ascending { v < x } else { v > x })
                    .count() as f64)
        }
        "PERCENTILE" | "QUARTILE" | "PERCENTRANK" => {
            let mut values = numbers(first)?;
            let x = number(second)?;
            if values.is_empty() {
                return Err(num());
            }
            values.sort_unstable_by(f64::total_cmp);
            if name == "PERCENTRANK" {
                return percent_rank(&values, x, optional(args.next(), 3.0)?.trunc());
            }
            let p = if name == "QUARTILE" {
                if x < 0.0 {
                    return Err(num());
                }
                x.trunc() / 4.0
            } else {
                x
            };
            if !(0.0..=1.0).contains(&p) {
                return Err(num());
            }
            let pos = p * (values.len() - 1) as f64;
            let lo = values[pos.floor() as usize];
            let hi = values[pos.ceil() as usize];
            Ok(lo * (1.0 - pos.fract()) + hi * pos.fract())
        }
        "ZTEST" => {
            let data = numbers(first)?;
            let x = number(second)?;
            if data.is_empty() {
                return Err(na());
            }
            let sample = Moments::of(&data)?;
            let sigma = match args.next() {
                Some(Value::Empty) | None => {
                    let sd = sample.variance(true)?.sqrt();
                    if sd == 0.0 {
                        return Err(div0());
                    }
                    sd
                }
                Some(v) => {
                    let sd = number(v)?;
                    if sd <= 0.0 {
                        return Err(num());
                    }
                    sd
                }
            };
            math::normal((x - sample.mean) / sigma * sample.n.sqrt())
        }
        "FTEST" => {
            let a = Moments::of(&numbers(first)?)?;
            let b = Moments::of(&numbers(second)?)?;
            let (va, vb) = (a.variance(true)?, b.variance(true)?);
            if va == 0.0 || vb == 0.0 {
                return Err(div0());
            }
            let p = math::f_tail(va / vb, a.n - 1.0, b.n - 1.0)?;
            let q = math::f_tail(vb / va, b.n - 1.0, a.n - 1.0)?;
            Ok((2.0 * p.min(q)).min(1.0))
        }
        "TTEST" => {
            let tails = number(args.next().ok_or_else(invalid)?)?.trunc();
            let kind = number(args.next().ok_or_else(invalid)?)?.trunc();
            if !matches!(tails, 1.0 | 2.0) || !matches!(kind, 1.0 | 2.0 | 3.0) {
                return Err(num());
            }
            let (t, df) = if kind == 1.0 {
                let pairs = paired(first, second, false, ctx)?;
                let mut diff = Moments::default();
                for (x, y) in pairs.values {
                    diff.push(x - y)?;
                }
                let se = (diff.variance(true)? / diff.n).sqrt();
                if se == 0.0 {
                    return Err(div0());
                }
                (diff.mean / se, diff.n - 1.0)
            } else {
                independent(
                    Moments::of(&numbers(first)?)?,
                    Moments::of(&numbers(second)?)?,
                    kind == 2.0,
                )?
            };
            Ok(tails * 0.5 * math::t_two_tail(t.abs(), df)?)
        }
        "COVAR" => {
            let pairs = paired(first, second, false, ctx)?;
            let mut x = Moments::default();
            let mut y = Moments::default();
            let mut sum = 0.0;
            for (a, b) in pairs.values {
                let dx = a - x.mean;
                x.push(a)?;
                y.push(b)?;
                sum += dx * (b - y.mean);
            }
            if x.n == 0.0 {
                return Err(div0());
            }
            Ok(sum / x.n)
        }
        "CHITEST" => {
            let pairs = paired(first, second, true, ctx)?;
            if pairs.values.is_empty() {
                return Err(div0());
            }
            let df = if pairs.rows == 1 || pairs.cols == 1 {
                pairs.rows.max(pairs.cols) - 1
            } else {
                (pairs.rows - 1) * (pairs.cols - 1)
            };
            if df == 0 {
                return Err(na());
            }
            let mut chi = 0.0;
            for (observed, expected) in pairs.values {
                if expected == 0.0 {
                    return Err(div0());
                }
                if expected < 0.0 {
                    return Err(num());
                }
                chi += (observed - expected).powi(2) / expected;
            }
            math::gamma(finite(chi)? * 0.5, df as f64 * 0.5, true)
        }
        _ => Err(invalid()),
    }
}

// Welford's update avoids subtracting two large raw second moments.
#[derive(Default)]
struct Moments {
    n: f64,
    mean: f64,
    m2: f64,
}
impl Moments {
    fn push(&mut self, x: f64) -> Result<(), Value> {
        self.n += 1.0;
        let delta = x - self.mean;
        self.mean = finite(self.mean + delta / self.n)?;
        self.m2 = finite(self.m2 + delta * (x - self.mean))?;
        Ok(())
    }
    fn of(data: &[f64]) -> Result<Self, Value> {
        let mut result = Self::default();
        for &v in data {
            result.push(v)?;
        }
        Ok(result)
    }
    fn variance(&self, sample: bool) -> Numeric {
        let denominator = if sample { self.n - 1.0 } else { self.n };
        if denominator <= 0.0 {
            Err(div0())
        } else {
            Ok(self.m2 / denominator)
        }
    }
}

fn independent(a: Moments, b: Moments, pooled: bool) -> Result<(f64, f64), Value> {
    let u = a.variance(true)? / a.n;
    let v = b.variance(true)? / b.n;
    if u + v == 0.0 {
        return Err(div0());
    }
    let (se2, df) = if pooled {
        let df = a.n + b.n - 2.0;
        ((a.m2 + b.m2) / df * (1.0 / a.n + 1.0 / b.n), df)
    } else {
        // Welch-Satterthwaite degrees of freedom retain their fractional part.
        let w = u / (u + v);
        (
            u + v,
            1.0 / (w * w / (a.n - 1.0) + (1.0 - w).powi(2) / (b.n - 1.0)),
        )
    };
    Ok(((a.mean - b.mean) / finite(se2)?.sqrt(), df))
}

struct Pairs {
    rows: usize,
    cols: usize,
    values: Vec<(f64, f64)>,
}

// Read both rectangles in row-major order before dropping incomplete pairs.
// Sparse aggregation would shift observations across holes in either range.
fn paired(
    first: Value,
    second: Value,
    check_shape: bool,
    ctx: &mut EvalContext<'_>,
) -> Result<Pairs, Value> {
    let (rows, cols, x, _) = materialize_value_to_array(first, ctx)?;
    let (r, c, y, _) = materialize_value_to_array(second, ctx)?;
    if x.len() != y.len() || (check_shape && ((rows, cols) != (r, c) || x.is_empty())) {
        return Err(na());
    }
    let mut values = Vec::new();
    for (a, b) in x.into_iter().zip(y) {
        match (a, b) {
            (Value::Number(x), Value::Number(y)) => values.push((x, y)),
            (Value::Error(e), _) | (_, Value::Error(e)) => return Err(Value::Error(e)),
            _ => {}
        }
    }
    Ok(Pairs { rows, cols, values })
}

fn percent_rank(data: &[f64], x: f64, digits: f64) -> Numeric {
    if digits < 1.0 {
        return Err(num());
    }
    if x < data[0] || x > data[data.len() - 1] {
        return Err(na());
    }
    if data.len() == 1 {
        return Ok(0.0);
    }
    let i = data.partition_point(|v| *v < x);
    let pos = if data[i] == x {
        i as f64
    } else {
        let lo = data[i - 1];
        (i - 1) as f64 + (x - lo) / (data[i] - lo)
    };
    let scale = 10.0_f64.powi(digits.min(15.0) as i32);
    Ok((pos / (data.len() - 1) as f64 * scale).trunc() / scale)
}

fn mode(data: Vec<f64>) -> Numeric {
    // Equal frequencies select the first value in argument order.
    let mut sorted: Vec<_> = data.into_iter().enumerate().collect();
    sorted.sort_by(|a, b| a.1.total_cmp(&b.1));
    let mut best = None;
    let mut max = 1;
    let mut first = usize::MAX;
    for group in sorted.chunk_by(|a, b| a.1 == b.1) {
        let (index, x) = group[0];
        if group.len() > max || (group.len() == max && max > 1 && index < first) {
            best = Some(x);
            max = group.len();
            first = index;
        }
    }
    best.ok_or_else(na)
}
