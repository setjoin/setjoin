//! Descriptive statistics and conditional aggregates (X14).

use super::criteria::{Criterion, Grid};
use super::{
    check_shape_boundary, collect_plain_numbers, EvalContext, Value, ERR_DIV0, ERR_NA, ERR_NUM,
    ERR_SPILL, ERR_VALUE, MAX_SPILL_CELLS,
};

type Condition<'a> = (Grid<'a>, Criterion);

pub(super) fn conditional(
    name: &str,
    args: &[Value],
    ctx: &mut EvalContext<'_>,
) -> Result<Value, Value> {
    let (values, pairs) = match (name, args) {
        ("COUNTBLANK", [range]) => {
            let grid = Grid::reference(range)?;
            let filled = grid
                .items
                .iter()
                .filter(|item| match item {
                    Value::Empty => false,
                    Value::Text(s) => !s.is_empty(),
                    _ => true,
                })
                .count();
            return Ok(Value::Number((grid.area() - filled as u64) as f64));
        }
        ("COUNTIF", [_, _]) | ("COUNTIFS", _) => (None, args),
        ("AVERAGEIF", [range, _]) => (Some(range), args),
        ("AVERAGEIF", [_, _, range]) => (Some(range), &args[..2]),
        ("AVERAGEIFS" | "MAXIFS" | "MINIFS", [range, pairs @ ..]) => (Some(range), pairs),
        _ => return Err(Value::error(ERR_VALUE)),
    };
    let (pairs, remainder) = pairs.as_chunks::<2>();
    if !(1..=127).contains(&pairs.len()) || !remainder.is_empty() {
        return Err(Value::error(ERR_VALUE));
    }
    let amounts = values.map(Grid::reference).transpose()?;
    let mut shape = amounts.as_ref().map(|g| g.shape);
    let mut conditions = Vec::with_capacity(pairs.len());
    for [range, test] in pairs {
        let grid = Grid::reference(range)?;
        if *shape.get_or_insert(grid.shape) != grid.shape {
            return Err(Value::error(ERR_VALUE));
        }
        conditions.push((grid, Criterion::new(test)?));
    }
    let Some(amounts) = amounts else {
        return count_matches(&conditions, ctx);
    };
    let mut sample = Vec::new();
    for (i, item) in amounts.items.iter().enumerate() {
        if matches_all(&conditions, amounts.offset(i), ctx)? {
            match item {
                Value::Number(n) => sample.push(*n),
                Value::Error(_) => return Err(item.clone()),
                _ => {}
            }
        }
    }
    Ok(reduce(name, &sample))
}

fn matches_all(
    conditions: &[Condition<'_>],
    offset: (u32, u32),
    ctx: &mut EvalContext<'_>,
) -> Result<bool, Value> {
    if !ctx.charge(conditions.len()) {
        return Err(Value::error(ERR_VALUE));
    }
    Ok(conditions
        .iter()
        .all(|(grid, test)| test.matches(grid.at(offset), ctx)))
}

fn count_matches(conditions: &[Condition<'_>], ctx: &mut EvalContext<'_>) -> Result<Value, Value> {
    if let [(grid, test)] = conditions {
        let absent = grid.area() - grid.items.len() as u64;
        let mut count = if test.matches(&Value::Empty, ctx) {
            absent
        } else {
            0
        };
        for item in grid.items {
            if !ctx.charge(1) {
                return Err(Value::error(ERR_VALUE));
            }
            count += u64::from(test.matches(item, ctx));
        }
        return Ok(Value::Number(count as f64));
    }
    // Any criterion that rejects blanks bounds the possible matches to its
    // own occupied offsets. Use the smallest such range as the candidate list.
    let candidates = conditions
        .iter()
        .filter(|(_, test)| !test.matches(&Value::Empty, ctx))
        .map(|(grid, _)| grid)
        .min_by_key(|grid| grid.items.len());
    if let Some(grid) = candidates {
        let mut count = 0;
        for i in 0..grid.items.len() {
            if matches_all(conditions, grid.offset(i), ctx)? {
                count += 1;
            }
        }
        return Ok(Value::Number(f64::from(count)));
    }
    // All absent cells match. Subtract the union of rejected offsets once,
    // even if several criteria disqualify the same cell.
    let mut rejected = Vec::new();
    for (grid, test) in conditions {
        if !ctx.charge(grid.items.len()) {
            return Err(Value::error(ERR_VALUE));
        }
        for (i, item) in grid.items.iter().enumerate() {
            if !test.matches(item, ctx) {
                rejected.push(grid.offset(i));
            }
        }
    }
    rejected.sort_unstable();
    rejected.dedup();
    Ok(Value::Number(
        (conditions[0].0.area() - rejected.len() as u64) as f64,
    ))
}

fn number(n: f64) -> Value {
    if n.is_finite() {
        Value::Number(n)
    } else {
        Value::error(ERR_NUM)
    }
}

// Neumaier summation retains small contributions when magnitudes differ.
fn sum(terms: impl Iterator<Item = f64>) -> f64 {
    let (mut total, mut correction) = (0.0_f64, 0.0);
    for x in terms {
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

fn reduce(name: &str, sample: &[f64]) -> Value {
    match name {
        "MIN" | "MINA" | "MINIFS" => {
            Value::Number(sample.iter().copied().reduce(f64::min).unwrap_or_default())
        }
        "MAX" | "MAXA" | "MAXIFS" => {
            Value::Number(sample.iter().copied().reduce(f64::max).unwrap_or_default())
        }
        _ if sample.is_empty() => Value::error(ERR_DIV0),
        _ => number(sum(sample.iter().copied()) / sample.len() as f64),
    }
}

pub(super) fn statistic(name: &str, mut args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    if args.len() > 255 {
        return Value::error(ERR_VALUE);
    }
    let percent = if name == "TRIMMEAN" {
        if args.len() != 2 {
            return Value::error(ERR_VALUE);
        }
        args.pop()
    } else {
        None
    };
    let mut sample = Vec::new();
    let include_text_and_logicals = matches!(name, "AVERAGEA" | "MAXA" | "MINA");
    for arg in args {
        if let Err(error) = collect_plain_numbers(arg, &mut sample, include_text_and_logicals) {
            return error;
        }
    }
    let n = sample.len();
    if let Some(percent) = percent {
        let p = match percent.coerce_number() {
            Ok(p) if (0.0..1.0).contains(&p) && n > 0 => p,
            Ok(_) => return Value::error(ERR_NUM),
            Err(e) => return Value::Error(e),
        };
        let tail = (p * n as f64) as usize / 2;
        sample.sort_unstable_by(f64::total_cmp);
        return reduce(name, &sample[tail..n - tail]);
    }
    match name {
        "MODE.SNGL" | "MODE.MULT" => modes(&mut sample, name == "MODE.MULT", ctx),
        "AVERAGE" | "AVERAGEA" | "MAX" | "MAXA" | "MIN" | "MINA" => reduce(name, &sample),
        _ if n == 0 => Value::error(ERR_NUM),
        "GEOMEAN" | "HARMEAN" => {
            let min = sample.iter().copied().fold(f64::INFINITY, f64::min);
            if min <= 0.0 {
                return Value::error(ERR_NUM);
            }
            if sample.iter().all(|&x| x == min) {
                return Value::Number(min);
            }
            if name == "GEOMEAN" {
                number((sum(sample.iter().map(|x| x.ln())) / n as f64).exp())
            } else {
                // Each scaled reciprocal is in [0, 1] and at least one is 1.
                number(min * (n as f64 / sum(sample.iter().map(|x| min / x))))
            }
        }
        "MEDIAN" => {
            sample.sort_unstable_by(f64::total_cmp);
            number(sample[(n - 1) / 2].midpoint(sample[n / 2]))
        }
        "AVEDEV" | "DEVSQ" => deviation(&mut sample, name == "DEVSQ"),
        _ => Value::error(ERR_VALUE),
    }
}

fn deviation(sample: &mut [f64], squared: bool) -> Value {
    // Subtract before scaling so close numbers at a large offset keep their
    // low bits. Centering at the midrange also bounds opposite-sign deltas.
    let min = sample.iter().copied().fold(f64::INFINITY, f64::min);
    let max = sample.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if min == max {
        return Value::Number(0.0);
    }
    let origin = min.midpoint(max);
    let scale = (max - origin).max(origin - min);
    for x in &mut *sample {
        *x = (*x - origin) / scale;
    }
    let n = sample.len() as f64;
    let mean = sum(sample.iter().copied()) / n;
    let deltas = sample.iter().map(|x| x - mean);
    if squared {
        number(sum(deltas.map(|d| d * d)) * scale * scale)
    } else {
        number((sum(deltas.map(f64::abs)) / n) * scale)
    }
}

fn modes(sample: &mut [f64], multiple: bool, ctx: &mut EvalContext<'_>) -> Value {
    sample.sort_unstable_by(f64::total_cmp);
    let runs = sample.chunk_by(|a, b| a == b);
    let Some(frequency) = runs.clone().map(<[f64]>::len).max().filter(|n| *n > 1) else {
        return Value::error(ERR_NA);
    };
    let mut tied = runs
        .filter(|run| run.len() == frequency)
        .map(|run| Value::Number(run[0]));
    let rows = tied.clone().count();
    if !multiple || rows == 1 {
        return tied.next().unwrap_or_else(|| Value::error(ERR_NA));
    }
    if rows > MAX_SPILL_CELLS {
        if check_shape_boundary(rows as u32, 1, ctx) {
            return Value::error(ERR_SPILL);
        }
        ctx.truncated = true;
        ctx.budget.mark_truncated();
        return Value::error(ERR_VALUE);
    }
    if !ctx.charge_range_elements(rows) {
        return Value::error(ERR_VALUE);
    }
    Value::Array {
        rows,
        cols: 1,
        values: tied.collect(),
        origin: None,
    }
}
