//! X18 scalar distributions, confidence margins and hypothesis tests.

mod distribution;

use super::{
    collect_numbers, read_cell_value, CellAddr, EvalContext, Value, ERR_DIV0, ERR_NA, ERR_NAME,
    ERR_NUM, ERR_VALUE,
};
use distribution::Distribution::{Chi, Fisher, Normal, Student};

type StatResult<T> = Result<T, Value>;

pub(super) fn evaluate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    let name = name.strip_prefix("_XLFN.").unwrap_or(name);
    let mut args = args.into_iter();
    let result = calculate(name, &mut args, ctx);
    match result {
        Err(error) => error,
        Ok(_) if args.len() != 0 => Value::error(ERR_VALUE),
        Ok(x) if x.is_finite() => Value::Number(x),
        Ok(_) => Value::error(ERR_NUM),
    }
}

type Args = std::vec::IntoIter<Value>;

fn argument(args: &mut Args) -> StatResult<Value> {
    args.next().ok_or_else(|| Value::error(ERR_VALUE))
}

fn number(args: &mut Args) -> StatResult<f64> {
    argument(args)?.coerce_number().map_err(Value::Error)
}

fn df(args: &mut Args) -> StatResult<f64> {
    let n = number(args)?.trunc();
    if n < 1.0 {
        Err(Value::error(ERR_NUM))
    } else {
        Ok(n)
    }
}

fn calculate(name: &str, args: &mut Args, ctx: &mut EvalContext<'_>) -> StatResult<f64> {
    match name {
        "CHISQ.TEST" => chi_test(argument(args)?, argument(args)?, ctx),
        "F.TEST" => {
            let a = Sample::from_value(argument(args)?)?;
            let b = Sample::from_value(argument(args)?)?;
            let (v1, v2) = (a.variance()?, b.variance()?);
            if v1 == 0.0 || v2 == 0.0 {
                return Err(Value::error(ERR_DIV0));
            }
            let tails = Fisher(a.n - 1.0, b.n - 1.0).tails(v1 / v2, ctx)?;
            Ok(2.0 * tails.left.min(tails.right))
        }
        "T.TEST" => {
            let (a, b) = (argument(args)?, argument(args)?);
            // Sample errors take precedence over selectors and paired lengths.
            if let Some(literal) = a.error_literal().or_else(|| b.error_literal()) {
                return Err(Value::error(literal));
            }
            let tails = number(args)?.trunc();
            let kind = number(args)?.trunc();
            if !matches!(tails, 1.0 | 2.0) || !matches!(kind, 1.0 | 2.0 | 3.0) {
                return Err(Value::error(ERR_NUM));
            }
            let (diff, variance, degrees) = t_parameters(a, b, kind, ctx)?;
            if variance == 0.0 {
                return Err(Value::error(ERR_DIV0));
            }
            Ok(tails
                * Student(degrees)
                    .tails(diff.abs() / variance.sqrt(), ctx)?
                    .right)
        }
        "Z.TEST" => {
            let sample = Sample::from_value(argument(args)?)?;
            let x = number(args)?;
            let sigma = match args.next() {
                None | Some(Value::Empty) => None,
                Some(value) => Some(value.coerce_number().map_err(Value::Error)?),
            };
            if sample.n == 0.0 {
                return Err(Value::error(ERR_NA));
            }
            let sigma = match sigma {
                Some(sigma) => sigma,
                None => sample.variance()?.sqrt(),
            };
            if sigma <= 0.0 {
                return Err(Value::error(ERR_NUM));
            }
            let z = ((sample.origin - x) + sample.offset) / (sigma / sample.n.sqrt());
            Ok(Normal.tails(z, ctx)?.right)
        }
        "CONFIDENCE.NORM" | "CONFIDENCE.T" => {
            let (alpha, sigma, size) = (number(args)?, number(args)?, df(args)?);
            if alpha <= 0.0 || alpha >= 1.0 || sigma <= 0.0 {
                return Err(Value::error(ERR_NUM));
            }
            let law = if name == "CONFIDENCE.T" {
                if size == 1.0 {
                    return Err(Value::error(ERR_DIV0));
                }
                Student(size - 1.0)
            } else {
                Normal
            };
            Ok(law.quantile(alpha / 2.0, true, ctx)? * (sigma / size.sqrt()))
        }
        "CHISQ.DIST" | "CHISQ.DIST.RT" | "CHISQ.INV" | "CHISQ.INV.RT" | "F.DIST" | "F.DIST.RT"
        | "F.INV" | "F.INV.RT" | "T.DIST" | "T.DIST.RT" | "T.DIST.2T" | "T.INV" | "T.INV.2T" => {
            let x = number(args)?;
            let law = if name.starts_with("T.") {
                Student(df(args)?)
            } else if name.starts_with("F.") {
                let (n, d) = (df(args)?, df(args)?);
                if n >= 1e10 || d >= 1e10 {
                    return Err(Value::error(ERR_NUM));
                }
                Fisher(n, d)
            } else {
                let degrees = df(args)?;
                if degrees > 1e10 {
                    return Err(Value::error(ERR_NUM));
                }
                Chi(degrees)
            };
            if !matches!(law, Student(_)) && x < 0.0 {
                return Err(Value::error(ERR_NUM));
            }
            match name {
                "T.INV" => {
                    if x == 0.5 {
                        return Ok(0.0);
                    }
                    let t = law.quantile(x.min(1.0 - x), true, ctx)?;
                    Ok(if x < 0.5 { -t } else { t })
                }
                "T.INV.2T" => match x {
                    1.0 => Ok(0.0),
                    p if p > 0.0 && p < 1.0 => law.quantile(p / 2.0, true, ctx),
                    _ => Err(Value::error(ERR_NUM)),
                },
                "T.DIST.2T" if x < 0.0 => Err(Value::error(ERR_NUM)),
                "T.DIST.2T" => Ok(2.0 * law.tails(x, ctx)?.right),
                "CHISQ.INV" | "F.INV" => law.quantile(x, false, ctx),
                "CHISQ.INV.RT" | "F.INV.RT" => law.quantile(x, true, ctx),
                "CHISQ.DIST.RT" | "F.DIST.RT" | "T.DIST.RT" => Ok(law.tails(x, ctx)?.right),
                _ => {
                    if argument(args)?.coerce_bool().map_err(Value::Error)? {
                        Ok(law.tails(x, ctx)?.left)
                    } else {
                        Ok(law.density(x))
                    }
                }
            }
        }
        _ => Err(Value::error(ERR_NAME)),
    }
}

// Welford's recurrence on offsets from the first observation preserves
// small spreads even for samples with a large common baseline.
#[derive(Default)]
struct Sample {
    n: f64,
    origin: f64,
    offset: f64,
    m2: f64,
}

impl Sample {
    fn add(&mut self, x: f64) {
        if self.n == 0.0 {
            self.origin = x;
        }
        let y = x - self.origin;
        self.n += 1.0;
        let delta = y - self.offset;
        self.offset += delta / self.n;
        self.m2 += delta * (y - self.offset);
    }

    fn from_value(value: Value) -> StatResult<Self> {
        let mut sample = Self::default();
        collect_numbers(value, &mut sample, |sample, x| {
            sample.add(x);
            Ok(())
        })?;
        Ok(sample)
    }

    fn variance(&self) -> StatResult<f64> {
        if self.n < 2.0 {
            Err(Value::error(ERR_DIV0))
        } else if !self.m2.is_finite() {
            Err(Value::error(ERR_NUM))
        } else {
            Ok(self.m2 / (self.n - 1.0))
        }
    }
}

fn shape(value: &Value) -> (usize, usize) {
    match value {
        Value::Array { rows, cols, .. } => (*rows, *cols),
        Value::RangeRef { origin, .. } => (
            (origin.row_end - origin.row_start + 1) as usize,
            (origin.column_end - origin.column_start + 1) as usize,
        ),
        Value::Range(items) => (items.len(), 1),
        _ => (1, 1),
    }
}

// Sparse ranges omit absent cells. Read those by position through the
// evaluator overlay so a gap cannot shift all the following pairs.
fn observation(value: &Value, i: usize, ctx: &EvalContext<'_>) -> StatResult<Option<f64>> {
    let item = match value {
        Value::RangeRef { origin, items, .. } => {
            let (rows, cols) = shape(value);
            if items.len() == rows.saturating_mul(cols) {
                &items[i]
            } else {
                let address = CellAddr::new(
                    origin.row_start + (i / cols) as u32,
                    origin.column_start + (i % cols) as u32,
                )
                .map_err(|_| Value::error(ERR_VALUE))?;
                &read_cell_value(ctx.workbook, ctx.overlay, origin.sheet, address)
            }
        }
        Value::Array { values, .. } | Value::Range(values) => &values[i],
        Value::Reference(inner, ..) => inner,
        scalar => scalar,
    };
    match item {
        Value::Number(x) => Ok(Some(*x)),
        Value::Error(_) => Err(item.clone()),
        _ => Ok(None),
    }
}

fn chi_test(actual: Value, expected: Value, ctx: &mut EvalContext<'_>) -> StatResult<f64> {
    if let Some(literal) = actual.error_literal().or_else(|| expected.error_literal()) {
        return Err(Value::error(literal));
    }
    let (rows, cols) = shape(&actual);
    if (rows, cols) != shape(&expected) || rows == 0 || cols == 0 {
        return Err(Value::error(ERR_NA));
    }
    let degrees = if rows == 1 || cols == 1 {
        rows.max(cols) - 1
    } else {
        (rows - 1).saturating_mul(cols - 1)
    };
    let mut statistic = 0.0;
    for i in 0..rows.saturating_mul(cols) {
        if !ctx.charge(1) {
            return Err(Value::error(ERR_VALUE));
        }
        let observed = observation(&actual, i, ctx)?;
        let Some(e) = observation(&expected, i, ctx)? else {
            continue;
        };
        if e <= 0.0 {
            return Err(Value::error(ERR_DIV0));
        }
        if let Some(o) = observed {
            let delta = o - e;
            statistic += delta * (delta / e);
        }
    }
    if degrees == 0 {
        return Err(Value::error(ERR_NA));
    }
    Ok(Chi(degrees as f64).tails(statistic, ctx)?.right)
}

// Return the mean difference, its estimated variance and the effective df.
fn t_parameters(
    a: Value,
    b: Value,
    kind: f64,
    ctx: &mut EvalContext<'_>,
) -> StatResult<(f64, f64, f64)> {
    if kind == 1.0 {
        let len = |v: &Value| {
            let (rows, cols) = shape(v);
            rows.saturating_mul(cols)
        };
        if len(&a) != len(&b) {
            return Err(Value::error(ERR_NA));
        }
        let mut differences = Sample::default();
        for i in 0..len(&a) {
            if !ctx.charge(1) {
                return Err(Value::error(ERR_VALUE));
            }
            if let (Some(x), Some(y)) = (observation(&a, i, ctx)?, observation(&b, i, ctx)?) {
                differences.add(x - y);
            }
        }
        return Ok((
            differences.origin + differences.offset,
            differences.variance()? / differences.n,
            differences.n - 1.0,
        ));
    }
    let (a, b) = (Sample::from_value(a)?, Sample::from_value(b)?);
    let (va, vb) = (a.variance()?, b.variance()?);
    let diff = (a.origin - b.origin) + (a.offset - b.offset);
    if kind == 2.0 {
        let degrees = a.n + b.n - 2.0;
        let pooled = (a.m2 + b.m2) / degrees;
        Ok((diff, pooled * (a.n.recip() + b.n.recip()), degrees))
    } else {
        let (u, v) = (va / a.n, vb / b.n);
        let variance = u + v;
        if variance == 0.0 {
            return Err(Value::error(ERR_DIV0));
        }
        // Welch-Satterthwaite degrees need not be integral.
        let degrees =
            ((u / variance).powi(2) / (a.n - 1.0) + (v / variance).powi(2) / (b.n - 1.0)).recip();
        Ok((diff, variance, degrees))
    }
}
