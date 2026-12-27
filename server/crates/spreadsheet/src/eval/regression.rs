//! X16. Keep rectangular positions until all arguments have been aligned.
use super::{
    materialize_value_to_array, EvalContext, Value, ERR_DIV0, ERR_NA, ERR_NAME, ERR_NUM, ERR_VALUE,
    MAX_SPILL_CELLS,
};

mod ets;
mod least_squares;

type Calc<T> = Result<T, Value>;
type Args = std::vec::IntoIter<Value>;

pub(super) fn evaluate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Calc<Value> {
    let name = name.strip_prefix("_XLFN.").unwrap_or(name);
    let arity = match name {
        "CORREL" | "COVARIANCE.P" | "COVARIANCE.S" | "PEARSON" | "RSQ" | "INTERCEPT" | "SLOPE"
        | "STEYX" => 2..=2,
        "FORECAST" | "FORECAST.LINEAR" => 3..=3,
        "LINEST" | "LOGEST" | "TREND" | "GROWTH" => 1..=4,
        "FORECAST.ETS" | "FORECAST.ETS.STAT" => 3..=6,
        "FORECAST.ETS.CONFINT" => 3..=7,
        "FORECAST.ETS.SEASONALITY" => 2..=4,
        _ => return Err(Value::error(ERR_NAME)),
    };
    if !arity.contains(&args.len()) {
        return Err(Value::error(ERR_VALUE));
    }
    let args = args.into_iter();
    match name {
        "LINEST" | "LOGEST" | "TREND" | "GROWTH" => least_squares::evaluate(name, args, ctx),
        _ if name.starts_with("FORECAST.ETS") => ets::evaluate(name, args, ctx),
        _ => paired(name, args, ctx),
    }
}

fn required(args: &mut Args) -> Calc<Value> {
    args.next().ok_or_else(|| Value::error(ERR_VALUE))
}

fn optional(args: &mut Args) -> Option<Value> {
    args.next().filter(|v| !matches!(v, Value::Empty))
}

fn number(v: Value) -> Calc<f64> {
    v.coerce_number().map_err(Value::Error)
}

fn finite(x: f64) -> Calc<f64> {
    if x.is_finite() {
        Ok(x)
    } else {
        Err(Value::error(ERR_NUM))
    }
}

fn output(x: f64) -> Calc<Value> {
    finite(x).map(Value::Number)
}

fn charge(ctx: &mut EvalContext<'_>, work: usize) -> Calc<()> {
    if ctx.charge(work) {
        Ok(())
    } else {
        Err(Value::error(ERR_VALUE))
    }
}

struct Grid {
    rows: usize,
    cols: usize,
    data: Vec<Option<f64>>,
}

impl Grid {
    fn read(v: Value, ctx: &mut EvalContext<'_>) -> Calc<Self> {
        Self::read_for_aggregation(v, ctx, false)
    }

    fn read_for_aggregation(v: Value, ctx: &mut EvalContext<'_>, count_all: bool) -> Calc<Self> {
        // An oversized input is not a spill obstruction at the formula's anchor.
        if let Value::RangeRef { origin, .. } = &v {
            let rows = (origin.row_end - origin.row_start + 1) as usize;
            let cols = (origin.column_end - origin.column_start + 1) as usize;
            if rows.saturating_mul(cols) > MAX_SPILL_CELLS {
                return Err(Value::error(ERR_VALUE));
            }
        }
        let (rows, cols, values, _) = materialize_value_to_array(v, ctx)?;
        charge(ctx, values.len())?;
        let data = values
            .into_iter()
            .map(|v| match v {
                Value::Number(x) => Ok(Some(x)),
                Value::Text(_) | Value::Bool(_) if count_all => Ok(Some(1.0)),
                Value::Empty | Value::Text(_) | Value::Bool(_) => Ok(None),
                Value::Error(_) => Err(v),
                _ => Err(Value::error(ERR_VALUE)),
            })
            .collect::<Calc<_>>()?;
        Ok(Self { rows, cols, data })
    }

    fn numbers(self) -> Calc<Vec<f64>> {
        if self.data.iter().all(Option::is_none) {
            return Err(Value::error(ERR_DIV0));
        }
        self.data
            .into_iter()
            .collect::<Option<_>>()
            .ok_or_else(|| Value::error(ERR_VALUE))
    }
}

// Compensated summation, including cancellation between terms of unlike size.
fn sum(xs: impl Iterator<Item = f64>) -> f64 {
    let (mut total, mut correction) = (0.0_f64, 0.0);
    for x in xs {
        let next = total + x;
        correction += if total.abs() >= x.abs() {
            (total - next) + x
        } else {
            (x - next) + total
        };
        total = next;
    }
    total + correction
}

fn dot(x: &[f64], y: &[f64]) -> f64 {
    sum(x.iter().zip(y).map(|(a, b)| a * b))
}

#[derive(Clone, Copy, Default)]
struct Center {
    origin: f64,
    offset: f64,
}

impl Center {
    // Retain the fractional part of the mean even for very large offsets.
    fn shift(xs: &mut [f64]) -> Calc<Self> {
        let origin = *xs.first().ok_or_else(|| Value::error(ERR_DIV0))?;
        let offset = finite(sum(xs.iter().map(|x| x - origin)) / xs.len() as f64)?;
        let center = Self { origin, offset };
        for x in xs {
            *x = center.delta(*x);
        }
        Ok(center)
    }

    fn delta(self, x: f64) -> f64 {
        (x - self.origin) - self.offset
    }

    fn predict(self, x: Self, slope: f64, target: f64) -> f64 {
        slope.mul_add(target - x.origin, self.origin) + (-slope).mul_add(x.offset, self.offset)
    }
}

fn paired(name: &str, mut args: Args, ctx: &mut EvalContext<'_>) -> Calc<Value> {
    let target = if matches!(name, "FORECAST" | "FORECAST.LINEAR") {
        number(required(&mut args)?)?
    } else {
        0.0
    };
    let ys = Grid::read(required(&mut args)?, ctx)?;
    let xs = Grid::read(required(&mut args)?, ctx)?;
    if xs.data.len() != ys.data.len() {
        return Err(Value::error(ERR_NA));
    }
    charge(ctx, xs.data.len() * 8)?;
    let (mut x, mut y): (Vec<_>, Vec<_>) = xs
        .data
        .into_iter()
        .zip(ys.data)
        .filter_map(|(a, b)| a.zip(b))
        .unzip();
    let n = x.len();
    let minimum = match name {
        "COVARIANCE.P" => 1,
        "STEYX" => 3,
        _ => 2,
    };
    if n < minimum {
        return Err(Value::error(ERR_DIV0));
    }
    let mx = Center::shift(&mut x)?;
    let my = Center::shift(&mut y)?;
    let xy = finite(dot(&x, &y))?;
    match name {
        "COVARIANCE.P" => return output(xy / n as f64),
        "COVARIANCE.S" => return output(xy / (n - 1) as f64),
        _ => {}
    }
    let xx = finite(dot(&x, &x))?;
    if xx == 0.0 {
        return Err(Value::error(ERR_DIV0));
    }
    let slope = xy / xx;
    output(match name {
        "SLOPE" => slope,
        "INTERCEPT" | "FORECAST" | "FORECAST.LINEAR" => my.predict(mx, slope, target),
        "STEYX" => {
            let residual = sum(x
                .iter()
                .zip(&y)
                .map(|(a, b)| (-slope).mul_add(*a, *b).powi(2)));
            (residual / (n - 2) as f64).sqrt()
        }
        _ => {
            let yy = finite(dot(&y, &y))?;
            if yy == 0.0 {
                return Err(Value::error(ERR_DIV0));
            }
            let r = (xy / xx.sqrt() / yy.sqrt()).clamp(-1.0, 1.0);
            if name == "RSQ" {
                r * r
            } else {
                r
            }
        }
    })
}
