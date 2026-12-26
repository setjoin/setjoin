//! Deterministic additive innovations model for the FORECAST.ETS family.
use super::{
    charge, finite, number, optional, output, required, sum, Args, Calc, EvalContext, Grid, Value,
    ERR_DIV0, ERR_NA, ERR_NUM,
};

mod normal;

const MAX_PERIOD: usize = 4380;
const MAX_POINTS: usize = 16_384;
const SEARCH_ROUNDS: usize = 12;
const MAX_HORIZON: usize = 1_000_000;

fn integer(value: f64, low: usize, high: usize) -> Calc<usize> {
    if value.fract() != 0.0 || value < low as f64 || value > high as f64 {
        return Err(Value::error(ERR_NUM));
    }
    Ok(value as usize)
}

fn option(args: &mut Args, default: f64) -> Calc<f64> {
    optional(args).map_or(Ok(default), number)
}

pub(super) fn evaluate(name: &str, mut args: Args, ctx: &mut EvalContext<'_>) -> Calc<Value> {
    let target = if matches!(name, "FORECAST.ETS" | "FORECAST.ETS.CONFINT") {
        Some(number(required(&mut args)?)?)
    } else {
        None
    };
    let values = required(&mut args)?;
    let timeline = required(&mut args)?;
    let stat = if name == "FORECAST.ETS.STAT" {
        integer(number(required(&mut args)?)?, 1, 8)?
    } else {
        0
    };
    let confidence = if name == "FORECAST.ETS.CONFINT" {
        let level = option(&mut args, 0.95)?;
        if !(level > 0.0 && level < 1.0) {
            return Err(Value::error(ERR_NUM));
        }
        Some(level)
    } else {
        None
    };
    let detect_only = name == "FORECAST.ETS.SEASONALITY";
    let season = if detect_only {
        1
    } else {
        integer(option(&mut args, 1.0)?, 0, MAX_PERIOD)?
    };
    let fill = integer(option(&mut args, 1.0)?, 0, 1)?;
    let mode = integer(option(&mut args, 1.0)?, 1, 7)?;
    let values = Grid::read_for_aggregation(values, ctx, mode == 3)?;
    let timeline = Grid::read(timeline, ctx)?;
    let Series { y, last, step } = regularize(values, timeline, fill, mode, ctx)?;
    let horizon = if let Some(t) = target {
        let h = finite((t - last) / step)?;
        if h <= 0.0 || h > MAX_HORIZON as f64 {
            return Err(Value::error(ERR_NUM));
        }
        // A small timeline rounding error must not add a whole innovation
        // to the confidence radius at a nominally integral horizon.
        if h.round() >= 1.0 && (h - h.round()).abs() <= 1e-7 {
            h.round()
        } else {
            h
        }
    } else {
        0.0
    };
    let period = if season == 1 {
        detect(&y, ctx)?
    } else {
        season
    };
    if detect_only {
        return output(period.max(1) as f64);
    }
    if period * 2 > y.len() {
        return Err(Value::error(ERR_NUM));
    }
    if stat == 8 {
        return output(step);
    }
    let fit = optimize(&y, period, ctx)?;
    match stat {
        1..=3 => output(fit.parameters[stat - 1]),
        4 => {
            let lag = period.max(1);
            let scale = sum(y.iter().skip(lag).zip(&y).map(|(a, b)| (a - b).abs()))
                / (y.len() - lag) as f64;
            if scale == 0.0 {
                if fit.mae == 0.0 {
                    output(0.0)
                } else {
                    Err(Value::error(ERR_DIV0))
                }
            } else {
                output(fit.mae / scale)
            }
        }
        5 => output(fit.smape),
        6 => output(fit.mae),
        7 => output(fit.rmse),
        _ => match confidence {
            Some(level) => output(fit.interval(level, horizon.ceil() as usize)),
            None => output(fit.forecast(y.len(), horizon)),
        },
    }
}

struct Series {
    y: Vec<f64>,
    last: f64,
    step: f64,
}

fn aggregate(group: &[(f64, Option<f64>)], mode: usize) -> Calc<Option<f64>> {
    let xs = group.iter().filter_map(|(_, v)| *v);
    if matches!(mode, 2 | 3) {
        return Ok(Some(xs.count() as f64));
    }
    if let [(_, value)] = group {
        return Ok(*value);
    }
    let n = xs.clone().count();
    if n == 0 {
        return Ok(None);
    }
    let x = match mode {
        1 => sum(xs) / n as f64,
        4 => xs.fold(f64::NEG_INFINITY, f64::max),
        5 => {
            let mut xs: Vec<_> = xs.collect();
            xs.sort_unstable_by(f64::total_cmp);
            xs[(n - 1) / 2].midpoint(xs[n / 2])
        }
        6 => xs.fold(f64::INFINITY, f64::min),
        _ => sum(xs),
    };
    finite(x).map(Some)
}

fn regularize(
    values: Grid,
    timeline: Grid,
    fill: usize,
    mode: usize,
    ctx: &mut EvalContext<'_>,
) -> Calc<Series> {
    let n = values.data.len();
    if n != timeline.data.len() {
        return Err(Value::error(ERR_NA));
    }
    if n > MAX_POINTS {
        return Err(Value::error(ERR_NUM));
    }
    if n < 2 || values.data.iter().all(Option::is_none) {
        return Err(Value::error(ERR_DIV0));
    }
    charge(ctx, n * 32)?;
    let mut pairs: Vec<_> = timeline.numbers()?.into_iter().zip(values.data).collect();
    pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut points = Vec::new();
    let mut step = f64::INFINITY;
    let mut prev = None;
    for group in pairs.chunk_by(|a, b| a.0 == b.0) {
        let time = group[0].0;
        if let Some(last) = prev {
            step = step.min(time - last);
        }
        prev = Some(time);
        points.push((time, aggregate(group, mode)?));
    }
    if points.len() < 2 {
        return Err(Value::error(ERR_DIV0));
    }
    finite(step)?;
    let first = points[0].0;
    let last = points[points.len() - 1].0;
    // Infer the integer grid before allocating anything proportional to its span.
    let span = finite((last - first) / step)?.round();
    if span >= MAX_POINTS as f64 {
        return Err(Value::error(ERR_NUM));
    }
    let len = span as usize + 1;
    let observed = points.iter().filter(|(_, v)| v.is_some()).count();
    if observed < 2 {
        return Err(Value::error(ERR_DIV0));
    }
    if points.len() > len || (len - observed) * 10 > len * 3 {
        return Err(Value::error(ERR_NUM));
    }
    charge(ctx, len)?;
    let mut y = Vec::with_capacity(len);
    for (t, v) in points {
        let index = finite((t - first) / step)?;
        let slot = index.round();
        if slot > span || (index - slot).abs() > 1e-7 || (slot as usize) < y.len() {
            return Err(Value::error(ERR_NUM));
        }
        let Some(v) = v else { continue };
        let missing = slot as usize - y.len();
        let previous = y.last().copied().unwrap_or(v);
        for j in 1..=missing {
            let weight = j as f64 / (missing + 1) as f64;
            y.push(if fill == 0 {
                0.0
            } else {
                finite(previous * (1.0 - weight) + v * weight)?
            });
        }
        y.push(v);
    }
    y.resize(len, if fill == 0 { 0.0 } else { y[y.len() - 1] });
    Ok(Series { y, last, step })
}

// Compare successive differences to remove linear drift. Sample at most 256
// comparisons per candidate, preferring the shortest equally good period.
fn detect(y: &[f64], ctx: &mut EvalContext<'_>) -> Calc<usize> {
    let limit = MAX_PERIOD.min(y.len() / 2);
    charge(ctx, limit * 256.min(y.len()) + y.len())?;
    let d: Vec<_> = y.windows(2).map(|w| w[1] - w[0]).collect();
    let mean = sum(d.iter().copied()) / d.len() as f64;
    let variance = finite(sum(d.iter().map(|x| (x - mean).powi(2))) / d.len() as f64)?;
    if variance <= (mean.abs() * 1e-12).powi(2) {
        return Ok(0);
    }
    let mut best = variance * 0.5;
    let mut period = 0;
    for lag in 2..=limit {
        let n = d.len() - lag;
        let count = n.min(256);
        let error = sum((0..count).map(|k| {
            let i = k * n / count;
            (d[i] - d[i + lag]).powi(2)
        })) / count as f64;
        if error < best - variance * 1e-12 {
            best = error;
            period = lag;
        }
    }
    Ok(period)
}

struct Fit {
    parameters: [f64; 3],
    level: f64,
    trend: f64,
    seasonal: Vec<f64>,
    rmse: f64,
    mae: f64,
    smape: f64,
}

impl Fit {
    fn forecast(&self, n: usize, h: f64) -> f64 {
        let mut value = self.level + self.trend * h;
        let p = self.seasonal.len();
        if p > 0 {
            let i = (n - 1 + h.floor() as usize) % p;
            value += self.seasonal[i] * (1.0 - h.fract()) + self.seasonal[(i + 1) % p] * h.fract();
        }
        value
    }

    fn interval(&self, level: f64, horizon: usize) -> f64 {
        // Sum squared future innovation weights in closed form. Only multiples
        // of the seasonal lag contribute gamma.
        let [a, b, g] = self.parameters;
        let k = (horizon - 1) as f64;
        let p = self.seasonal.len().max(1) as f64;
        let m = (k / p).floor();
        let variance = 1.0
            + k * a * a
            + a * b * k * (k + 1.0)
            + b * b * k * (k + 1.0) * (2.0 * k + 1.0) / 6.0
            + m * g * (2.0 * a + g)
            + b * g * p * m * (m + 1.0);
        normal::critical_value(level) * self.rmse * variance.sqrt()
    }
}

fn simulate(y: &[f64], period: usize, parameters: [f64; 3]) -> Fit {
    let [a, b, g] = parameters;
    let start = period.max(1);
    let mut seasonal = Vec::new();
    let (mut level, mut trend) = if period == 0 {
        (y[0], y[1] - y[0])
    } else {
        let trend = sum(y[period..].iter().zip(&y[..period]).map(|(b, a)| b - a))
            / (period * period) as f64;
        let first = sum(y[..period]
            .iter()
            .enumerate()
            .map(|(i, v)| v - trend * i as f64))
            / period as f64;
        seasonal.extend(
            y[..period]
                .iter()
                .enumerate()
                .map(|(i, v)| v - (first + trend * i as f64)),
        );
        (first + trend * (period - 1) as f64, trend)
    };
    let (mut squares, mut absolute, mut symmetric) = (0.0, 0.0, 0.0);
    for (i, &v) in y.iter().enumerate().skip(start) {
        let s = if period == 0 {
            0.0
        } else {
            seasonal[i % period]
        };
        let prediction = level + trend + s;
        let error = v - prediction;
        level += trend + a * error;
        trend += b * error;
        if period > 0 {
            seasonal[i % period] += g * error;
        }
        squares += error * error;
        absolute += error.abs();
        let scale = v.abs() + prediction.abs();
        if scale > 0.0 {
            symmetric += 2.0 * error.abs() / scale;
        }
    }
    let n = (y.len() - start) as f64;
    Fit {
        parameters,
        level,
        trend,
        seasonal,
        rmse: (squares / n).sqrt(),
        mae: absolute / n,
        smape: symmetric / n,
    }
}

fn optimize(y: &[f64], period: usize, ctx: &mut EvalContext<'_>) -> Calc<Fit> {
    let dimensions = if period == 0 { 2 } else { 3 };
    charge(ctx, y.len() * (2 + SEARCH_ROUNDS * 2 * dimensions) * 2)?;
    let mut best = simulate(y, period, [0.2, 0.05, if period == 0 { 0.0 } else { 0.1 }]);
    let fast = simulate(y, period, [0.8, 0.2, 0.0]);
    if fast.rmse < best.rmse {
        best = fast;
    }
    let mut step = 0.25;
    for _ in 0..SEARCH_ROUNDS {
        if best.rmse == 0.0 {
            break;
        }
        let initial = best.rmse;
        for j in 0..dimensions {
            let base = best.parameters;
            for delta in [-step, step] {
                let mut next = base;
                next[j] = (next[j] + delta).clamp(0.0, 1.0);
                next[1] = next[1].min(next[0]);
                next[2] = next[2].min(1.0 - next[0]);
                if next == base {
                    continue;
                }
                let fit = simulate(y, period, next);
                if fit.rmse < best.rmse {
                    best = fit;
                }
            }
        }
        if best.rmse == initial {
            step *= 0.5;
        }
    }
    finite(best.rmse)?;
    Ok(best)
}
