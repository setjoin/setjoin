//! X15 statistics on evaluated arguments. Keep references sparse, even for
//! whole columns, and hand the single array result back to C04.

use super::{
    check_shape_boundary, collect_plain_numbers, EvalContext, Value, ERR_DIV0, ERR_NA, ERR_NUM,
    ERR_SPILL, ERR_VALUE, MAX_SPILL_CELLS,
};

type EvalResult<T> = Result<T, Value>;

pub(super) enum Function {
    Moments(Moment),
    Standardize,
    Percentile { quartile: bool, exclusive: bool },
    PercentRank { exclusive: bool },
    Rank { average: bool },
    Order { largest: bool },
    Frequency,
}

pub(super) enum Moment {
    Dispersion {
        sample: bool,
        stddev: bool,
        include_text: bool,
    },
    Skew {
        sample: bool,
    },
    Kurtosis,
}

impl Function {
    pub(super) fn lookup(name: &str) -> Option<Self> {
        // Modern functions in imported OOXML may carry the future-function prefix.
        let name = name.strip_prefix("_XLFN.").unwrap_or(name);
        Some(match name {
            "STDEV.P" | "STDEV.S" | "STDEVA" | "STDEVPA" | "VAR.P" | "VAR.S" | "VARA" | "VARPA" => {
                Self::Moments(Moment::Dispersion {
                    sample: matches!(name, "STDEV.S" | "STDEVA" | "VAR.S" | "VARA"),
                    stddev: name.starts_with("STDEV"),
                    include_text: name.ends_with('A'),
                })
            }
            "SKEW" | "SKEW.P" => Self::Moments(Moment::Skew {
                sample: name == "SKEW",
            }),
            "KURT" => Self::Moments(Moment::Kurtosis),
            "STANDARDIZE" => Self::Standardize,
            "PERCENTILE.EXC" | "PERCENTILE.INC" | "QUARTILE.EXC" | "QUARTILE.INC" => {
                Self::Percentile {
                    quartile: name.starts_with("QUARTILE"),
                    exclusive: name.ends_with(".EXC"),
                }
            }
            "PERCENTRANK.EXC" | "PERCENTRANK.INC" => Self::PercentRank {
                exclusive: name.ends_with(".EXC"),
            },
            "RANK.EQ" | "RANK.AVG" => Self::Rank {
                average: name == "RANK.AVG",
            },
            "LARGE" | "SMALL" => Self::Order {
                largest: name == "LARGE",
            },
            "FREQUENCY" => Self::Frequency,
            _ => return None,
        })
    }

    pub(super) fn evaluate(self, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
        match self.calculate(args, ctx) {
            Ok(value) | Err(value) => value,
        }
    }

    fn calculate(self, mut args: Vec<Value>, ctx: &mut EvalContext<'_>) -> EvalResult<Value> {
        let result = match self {
            Self::Moments(moment) => moments(moment, args, ctx)?,
            Self::Standardize => {
                let [x, mean, sigma] = fixed(args)?;
                let x = scalar(x)?;
                let mean = scalar(mean)?;
                let sigma = scalar(sigma)?;
                if sigma <= 0.0 {
                    return Err(Value::error(ERR_NUM));
                }
                let diff = x - mean;
                if diff.is_finite() {
                    diff / sigma
                } else {
                    x / sigma - mean / sigma
                }
            }
            Self::Percentile {
                quartile,
                exclusive,
            } => {
                let [data, k] = fixed(args)?;
                let mut data = numbers(data)?;
                let k = scalar(k)?;
                if k < 0.0 {
                    return Err(Value::error(ERR_NUM));
                }
                let p = if quartile { k.trunc() / 4.0 } else { k };
                sort(&mut data, ctx)?;
                percentile(&data, p, exclusive)?
            }
            Self::PercentRank { exclusive } => {
                if args.len() == 2 {
                    args.push(Value::Empty);
                }
                let [data, x, significance] = fixed(args)?;
                let mut data = numbers(data)?;
                let x = scalar(x)?;
                let digits = match significance {
                    Value::Empty => 3.0,
                    other => scalar(other)?.trunc(),
                };
                sort(&mut data, ctx)?;
                percent_rank(&data, x, digits, exclusive)?
            }
            Self::Rank { average } => {
                if args.len() == 2 {
                    args.push(Value::Number(0.0));
                }
                let [x, data, order] = fixed(args)?;
                let x = scalar(x)?;
                let data = numbers(data)?;
                let ascending = scalar(order)? != 0.0;
                let mut ahead = 0;
                let mut ties = 0;
                for item in data {
                    if item == x {
                        ties += 1;
                    } else if (item < x) == ascending {
                        ahead += 1;
                    }
                }
                if ties == 0 {
                    return Err(Value::error(ERR_NA));
                }
                let adjustment = if average {
                    f64::from(ties - 1) / 2.0
                } else {
                    0.0
                };
                f64::from(ahead + 1) + adjustment
            }
            Self::Order { largest } => {
                let [data, k] = fixed(args)?;
                let mut data = numbers(data)?;
                let k = scalar(k)?.trunc();
                if !(1.0..=data.len() as f64).contains(&k) {
                    return Err(Value::error(ERR_NUM));
                }
                let index = if largest {
                    data.len() - k as usize
                } else {
                    k as usize - 1
                };
                *data.select_nth_unstable_by(index, f64::total_cmp).1
            }
            Self::Frequency => {
                let [data, bins] = fixed(args)?;
                return frequency(numbers(data)?, numbers(bins)?, ctx);
            }
        };
        if result.is_finite() {
            Ok(Value::Number(result))
        } else {
            Err(Value::error(ERR_NUM))
        }
    }
}

fn fixed<const N: usize>(args: Vec<Value>) -> EvalResult<[Value; N]> {
    args.try_into().map_err(|_| Value::error(ERR_VALUE))
}

fn scalar(value: Value) -> EvalResult<f64> {
    value.coerce_number().map_err(Value::Error)
}

fn numbers(value: Value) -> EvalResult<Vec<f64>> {
    let mut data = Vec::new();
    collect_plain_numbers(value, &mut data, false)?;
    Ok(data)
}

fn collect_a(value: Value, data: &mut Vec<f64>) -> EvalResult<()> {
    match value {
        Value::Range(items)
        | Value::RangeRef { items, .. }
        | Value::Array { values: items, .. } => {
            for item in items {
                collect_a_item(item, data)?;
            }
            Ok(())
        }
        Value::Reference(inner, ..) => collect_a_item(*inner, data),
        scalar => collect_plain_numbers(scalar, data, false),
    }
}

fn collect_a_item(item: Value, data: &mut Vec<f64>) -> EvalResult<()> {
    match item {
        Value::Empty => {}
        Value::Number(x) => data.push(x),
        Value::Bool(flag) => data.push(f64::from(flag)),
        Value::Text(_) => data.push(0.0),
        Value::Error(_) => return Err(item),
        _ => return Err(Value::error(ERR_VALUE)),
    }
    Ok(())
}

fn moments(moment: Moment, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> EvalResult<f64> {
    let include_text = matches!(
        moment,
        Moment::Dispersion {
            include_text: true,
            ..
        }
    );
    let mut data = Vec::new();
    for arg in args {
        if include_text {
            collect_a(arg, &mut data)?;
        } else {
            collect_plain_numbers(arg, &mut data, false)?;
        }
    }
    let minimum = match moment {
        Moment::Kurtosis => 4,
        Moment::Skew { .. } => 3,
        Moment::Dispersion { sample: true, .. } => 2,
        _ => 1,
    };
    if data.len() < minimum {
        return Err(Value::error(ERR_DIV0));
    }
    if !ctx.charge(5 * data.len()) {
        return Err(Value::error(ERR_VALUE));
    }
    // Work in local coordinates. Subtracting a rounded absolute mean can
    // destroy the entire residual for nearby values at a large offset.
    let n = data.len() as f64;
    let (lo, hi) = data
        .iter()
        .fold((data[0], data[0]), |(lo, hi), &x| (lo.min(x), hi.max(x)));
    let origin = lo.midpoint(hi);
    let scale = (hi - origin).max(origin - lo);
    if scale == 0.0 {
        return match moment {
            Moment::Dispersion { .. } => Ok(0.0),
            _ => Err(Value::error(ERR_DIV0)),
        };
    }
    // Scaling before taking powers also keeps skew and kurtosis defined
    // when raw squares or fourth powers would overflow or underflow.
    let mean = compensated_sum(data.iter().map(|x| (x - origin) / scale)) / n;
    for x in &mut data {
        *x = (*x - origin) / scale - mean;
    }
    let sum2 = compensated_sum(data.iter().map(|x| x * x));
    let m2 = sum2 / n;
    match moment {
        Moment::Dispersion { sample, stddev, .. } => {
            let variance = if sample { sum2 / (n - 1.0) } else { m2 };
            Ok(if stddev {
                variance.sqrt() * scale
            } else {
                variance * scale * scale
            })
        }
        Moment::Kurtosis => {
            let m4 = compensated_sum(data.iter().map(|x| x.powi(4))) / n;
            Ok(
                (n - 1.0) * ((n + 1.0) * m4 / (m2 * m2) - 3.0 * (n - 1.0))
                    / ((n - 2.0) * (n - 3.0)),
            )
        }
        Moment::Skew { sample } => {
            let m3 = compensated_sum(data.iter().map(|x| x.powi(3))) / n;
            let skew = m3 / (m2 * m2.sqrt());
            Ok(if sample {
                skew * (n * (n - 1.0)).sqrt() / (n - 2.0)
            } else {
                skew
            })
        }
    }
}

fn compensated_sum(values: impl Iterator<Item = f64>) -> f64 {
    let mut sum: f64 = 0.0;
    let mut residual = 0.0;
    for x in values {
        let next = sum + x;
        residual += if sum.abs() >= x.abs() {
            (sum - next) + x
        } else {
            (x - next) + sum
        };
        sum = next;
    }
    sum + residual
}

fn sort(data: &mut [f64], ctx: &mut EvalContext<'_>) -> EvalResult<()> {
    if !ctx.charge(data.len() * data.len().max(1).ilog2() as usize) {
        return Err(Value::error(ERR_VALUE));
    }
    data.sort_unstable_by(f64::total_cmp);
    Ok(())
}

// Decimal inputs such as 0.29 * 100 can land a single binary step below
// an integer. Correct that representation error before indexing or truncating.
fn snap_integer(x: f64) -> f64 {
    let nearest = x.round();
    if (x - nearest).abs() <= f64::EPSILON * x.abs() {
        nearest
    } else {
        x
    }
}

fn percentile(data: &[f64], p: f64, exclusive: bool) -> EvalResult<f64> {
    if data.is_empty() || !(0.0..=1.0).contains(&p) {
        return Err(Value::error(ERR_NUM));
    }
    let last = data.len() - 1;
    let position = if exclusive {
        snap_integer((data.len() + 1) as f64 * p) - 1.0
    } else {
        snap_integer(last as f64 * p)
    };
    if !(0.0..=last as f64).contains(&position) {
        return Err(Value::error(ERR_NUM));
    }
    let i = position as usize;
    let fraction = position.fract();
    let lo = data[i];
    if fraction == 0.0 {
        return Ok(lo);
    }
    let hi = data[i + 1];
    Ok(if lo < 0.0 && hi > 0.0 {
        lo * (1.0 - fraction) + hi * fraction
    } else {
        lo + (hi - lo) * fraction
    })
}

fn percent_rank(data: &[f64], x: f64, digits: f64, exclusive: bool) -> EvalResult<f64> {
    if data.is_empty() || digits < 1.0 {
        return Err(Value::error(ERR_NUM));
    }
    // Lower bound gives the first occurrence of an exact tie. In a gap
    // interpolate between the two adjacent observations.
    let i = data.partition_point(|&item| item < x);
    if i == data.len() || (i == 0 && x < data[0]) {
        return Err(Value::error(ERR_NA));
    }
    let position = if data[i] == x {
        i as f64
    } else {
        let (lo, hi) = (data[i - 1], data[i]);
        let span = hi - lo;
        let fraction = if span.is_finite() {
            (x - lo) / span
        } else {
            (x * 0.5 - lo * 0.5) / (hi * 0.5 - lo * 0.5)
        };
        (i - 1) as f64 + fraction
    };
    let (rank, denominator) = if exclusive {
        (position + 1.0, (data.len() + 1) as f64)
    } else {
        (position, (data.len() - 1).max(1) as f64)
    };
    // Truncate at the requested decimal place, without rounding up or
    // overflowing a power of ten for very large significance arguments.
    if digits > 15.0 {
        return Ok(rank / denominator);
    }
    let factor = 10_f64.powi(digits as i32);
    Ok(snap_integer(rank * factor / denominator).trunc() / factor)
}

fn frequency(data: Vec<f64>, bins: Vec<f64>, ctx: &mut EvalContext<'_>) -> EvalResult<Value> {
    if bins.is_empty() {
        return Ok(Value::Number(data.len() as f64));
    }
    let rows = bins.len() + 1;
    if rows > MAX_SPILL_CELLS {
        if check_shape_boundary(rows as u32, 1, ctx) {
            return Err(Value::error(ERR_SPILL));
        }
        return Err(Value::error(ERR_VALUE));
    }
    let comparisons = rows.ilog2() as usize + 1;
    if !ctx.charge_range_elements(rows) || !ctx.charge((data.len() + rows) * comparisons) {
        return Err(Value::error(ERR_VALUE));
    }
    // Search sorted upper bounds, then put counts back in original bin order.
    // Stable sorting makes the first duplicate own all observations at its bound.
    let mut bins: Vec<_> = bins.into_iter().enumerate().collect();
    bins.sort_by(|(_, a), (_, b)| a.total_cmp(b));
    let mut counts = vec![0usize; rows];
    for x in data {
        let i = bins.partition_point(|&(_, upper)| upper < x);
        let index = bins.get(i).map_or(rows - 1, |&(index, _)| index);
        counts[index] += 1;
    }
    Ok(Value::Array {
        rows,
        cols: 1,
        values: counts
            .into_iter()
            .map(|count| Value::Number(count as f64))
            .collect(),
        origin: None,
    })
}
