//! X04 worksheet functions. Inputs are evaluated by C02, including cycle checks.
//! Only the final array is handed to C04 for spill placement.

use crate::eval::{materialize_value_to_array, EvalContext, Value};
use crate::spill::MAX_SPILL_CELLS;

type Calc<T> = Result<T, Value>;
pub(crate) type Function = fn(Vec<Value>, &mut EvalContext<'_>) -> Calc<Value>;

pub(crate) fn lookup(name: &str) -> Option<Function> {
    Some(match name {
        "MDETERM" => |args, ctx| eliminate(args, ctx, false),
        "MINVERSE" => |args, ctx| eliminate(args, ctx, true),
        "MMULT" => multiply,
        "MUNIT" | "_XLFN.MUNIT" => unit,
        "COMBIN" => |args, ctx| combinations(args, ctx, false),
        "COMBINA" | "_XLFN.COMBINA" => |args, ctx| combinations(args, ctx, true),
        "FACT" => |args, ctx| factorial(args, ctx, false),
        "FACTDOUBLE" => |args, ctx| factorial(args, ctx, true),
        "GCD" => |args, ctx| aggregate(args, ctx, Aggregate::Gcd),
        "LCM" => |args, ctx| aggregate(args, ctx, Aggregate::Lcm),
        "MULTINOMIAL" => |args, ctx| aggregate(args, ctx, Aggregate::Multinomial),
        "SERIESSUM" => series,
        "SUMX2MY2" => |args, ctx| paired(args, ctx, |x, y| x * x - y * y),
        "SUMX2PY2" => |args, ctx| paired(args, ctx, |x, y| x * x + y * y),
        "SUMXMY2" => |args, ctx| paired(args, ctx, |x, y| (x - y) * (x - y)),
        _ => return None,
    })
}

fn invalid() -> Value {
    Value::Error("#VALUE!".into())
}

fn num_error() -> Value {
    Value::Error("#NUM!".into())
}

fn arguments<const N: usize>(args: Vec<Value>) -> Calc<[Value; N]> {
    args.try_into().map_err(|_| invalid())
}

fn finite(x: f64) -> Calc<f64> {
    if x.is_finite() {
        Ok(x)
    } else {
        Err(num_error())
    }
}

fn scalar(value: Value) -> Calc<f64> {
    value.coerce_number().map_err(Value::Error)
}

fn numeric(value: Value) -> Calc<f64> {
    match value {
        Value::Number(x) => Ok(x),
        Value::Error(_) => Err(value),
        _ => Err(invalid()),
    }
}

fn charge(ctx: &mut EvalContext<'_>, work: usize) -> Calc<()> {
    if ctx.charge(work) {
        Ok(())
    } else {
        Err(invalid())
    }
}

// Sparse reference items omit absent cells. Inspect the original shape before
// expanding them, even for whole-column inputs or a scalar result near XFD.
fn shape(value: &Value) -> Calc<(usize, usize)> {
    match value {
        Value::RangeRef { origin, .. } => Ok((
            (origin.row_end - origin.row_start + 1) as usize,
            (origin.column_end - origin.column_start + 1) as usize,
        )),
        Value::Array { rows, cols, .. } => Ok((*rows, *cols)),
        Value::Reference(inner, ..) => shape(inner),
        Value::Error(_) => Err(value.clone()),
        _ => Ok((1, 1)),
    }
}

fn dense(value: Value, ctx: &mut EvalContext<'_>) -> Calc<Vec<Value>> {
    let (rows, cols) = shape(&value)?;
    let count = rows.saturating_mul(cols);
    if count == 0 || count > MAX_SPILL_CELLS {
        return Err(invalid());
    }
    charge(ctx, count)?;
    let (_, _, values, _) = materialize_value_to_array(value, ctx)?;
    if values.len() != count {
        return Err(invalid());
    }
    Ok(values)
}

// At most 10,000 cells per operand and 2,000,000 elimination updates.
// Every row-major index below is bounded by these validated dimensions.
const MATRIX_LIMIT: usize = 100;

fn matrix(value: Value, ctx: &mut EvalContext<'_>) -> Calc<Vec<f64>> {
    dense(value, ctx)?.into_iter().map(numeric).collect()
}

fn reserve_output(ctx: &mut EvalContext<'_>, count: usize) -> Calc<()> {
    charge(ctx, count)?;
    if !ctx.charge_range_elements(count) {
        return Err(invalid());
    }
    Ok(())
}

fn array(rows: usize, cols: usize, values: Vec<f64>) -> Value {
    Value::Array {
        rows,
        cols,
        values: values.into_iter().map(Value::Number).collect(),
        origin: None,
    }
}

fn identity(n: usize, ctx: &mut EvalContext<'_>) -> Calc<Vec<f64>> {
    reserve_output(ctx, n * n)?;
    let mut values = vec![0.0; n * n];
    for i in 0..n {
        values[i * n + i] = 1.0;
    }
    Ok(values)
}

fn unit(args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Calc<Value> {
    let [size] = arguments(args)?;
    let n = scalar(size)?.trunc();
    if !n.is_finite() || n > MATRIX_LIMIT as f64 {
        return Err(num_error());
    }
    if n < 1.0 {
        return Err(invalid());
    }
    let n = n as usize;
    Ok(array(n, n, identity(n, ctx)?))
}

fn multiply(args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Calc<Value> {
    let [left, right] = arguments(args)?;
    let (rows, inner) = shape(&left)?;
    let (other, cols) = shape(&right)?;
    if inner != other {
        return Err(invalid());
    }
    if rows.max(inner).max(cols) > MATRIX_LIMIT {
        return Err(num_error());
    }
    let left = matrix(left, ctx)?;
    let right = matrix(right, ctx)?;
    charge(ctx, rows * inner * cols)?;
    reserve_output(ctx, rows * cols)?;
    let mut product = Vec::with_capacity(rows * cols);
    for r in 0..rows {
        for c in 0..cols {
            let mut sum = 0.0;
            for k in 0..inner {
                sum += left[r * inner + k] * right[k * cols + c];
            }
            product.push(finite(sum)?);
        }
    }
    Ok(array(rows, cols, product))
}

// Scaled partial pivoting. Compare the remaining pivot to the original
// scaled column so a change of units in one column need not imply rank loss.
fn eliminate(args: Vec<Value>, ctx: &mut EvalContext<'_>, invert: bool) -> Calc<Value> {
    let [input] = arguments(args)?;
    let (n, cols) = shape(&input)?;
    if n != cols {
        return Err(invalid());
    }
    if n > MATRIX_LIMIT {
        return Err(num_error());
    }
    let mut a = matrix(input, ctx)?;
    charge(ctx, n * n * n * if invert { 2 } else { 1 })?;
    let mut inverse = if invert {
        Some(identity(n, ctx)?)
    } else {
        None
    };
    let singular = || {
        if invert {
            Err(num_error())
        } else {
            Ok(Value::Number(0.0))
        }
    };
    let mut scales: Vec<_> = a
        .chunks_exact(n)
        .map(|row| row.iter().fold(0.0_f64, |s, x| s.max(x.abs())))
        .collect();
    let mut column_scales = vec![0.0_f64; n];
    for (row, &scale) in a.chunks_exact(n).zip(&scales) {
        if scale == 0.0 {
            return singular();
        }
        for (column, x) in column_scales.iter_mut().zip(row) {
            *column = column.max(x.abs() / scale);
        }
    }
    let mut det = 1.0;
    for (k, column_scale) in column_scales.into_iter().enumerate() {
        let mut pivot = k;
        let mut best = 0.0;
        for r in k..n {
            let ratio = a[r * n + k].abs() / scales[r];
            if ratio > best {
                best = ratio;
                pivot = r;
            }
        }
        if best <= f64::EPSILON * n as f64 * column_scale {
            return singular();
        }
        if pivot != k {
            scales.swap(k, pivot);
            det = -det;
            for j in 0..n {
                a.swap(k * n + j, pivot * n + j);
                if let Some(b) = &mut inverse {
                    b.swap(k * n + j, pivot * n + j);
                }
            }
        }
        let diagonal = a[k * n + k];
        if let Some(b) = &mut inverse {
            for j in 0..n {
                b[k * n + j] = finite(b[k * n + j] / diagonal)?;
            }
        } else {
            det = finite(det * diagonal)?;
        }
        for j in k + 1..n {
            a[k * n + j] = finite(a[k * n + j] / diagonal)?;
        }
        // Only the trailing submatrix is needed for the determinant.
        let start = if invert { 0 } else { k + 1 };
        for r in start..n {
            if r == k {
                continue;
            }
            let factor = a[r * n + k];
            for j in k + 1..n {
                a[r * n + j] = finite(a[r * n + j] - factor * a[k * n + j])?;
            }
            if let Some(b) = &mut inverse {
                for j in 0..n {
                    b[r * n + j] = finite(b[r * n + j] - factor * b[k * n + j])?;
                }
            }
        }
    }
    Ok(match inverse {
        Some(values) => array(n, n, values),
        None => Value::Number(det),
    })
}

// Above this exclusive bound f64 cannot represent consecutive integers.
const INTEGER_LIMIT: u64 = 1 << 53;

fn natural(x: f64) -> Calc<u64> {
    if !(0.0..INTEGER_LIMIT as f64).contains(&x) {
        return Err(num_error());
    }
    Ok(x.trunc() as u64)
}

fn factorial(args: Vec<Value>, ctx: &mut EvalContext<'_>, double: bool) -> Calc<Value> {
    let [arg] = arguments(args)?;
    let x = scalar(arg)?;
    // 170! and 300!! are the last finite values in their respective series.
    let (min, max, step) = if double {
        (-1.0, 300.0, 2)
    } else {
        (0.0, 170.0, 1)
    };
    if !x.is_finite() || x < min || x.trunc() > max {
        return Err(num_error());
    }
    let n = x.max(0.0).trunc() as usize;
    charge(ctx, n)?;
    let product = (2..=n).rev().step_by(step).map(|i| i as f64).product();
    Ok(Value::Number(finite(product)?))
}

fn combinations(args: Vec<Value>, ctx: &mut EvalContext<'_>, repeat: bool) -> Calc<Value> {
    let [n, k] = arguments(args)?;
    let n = natural(scalar(n)?)?;
    let k = natural(scalar(k)?)?;
    let total = if repeat && k != 0 { n + k - 1 } else { n };
    Ok(Value::Number(binomial(total, k, ctx)?))
}

fn binomial(n: u64, k: u64, ctx: &mut EvalContext<'_>) -> Calc<f64> {
    if k > n || n >= INTEGER_LIMIT {
        return Err(num_error());
    }
    let k = k.min(n - k);
    // By symmetry n >= 2k, so C(n,k) >= 2^k. Reject impossible
    // results before a user-controlled iteration count reaches the loop.
    if k >= 1024 {
        return Err(num_error());
    }
    charge(ctx, k as usize)?;
    let mut result = 1.0;
    for i in 1..=k {
        let factor = (n - k + i) as f64;
        let numerator = result * factor;
        result = finite(if numerator.is_finite() {
            numerator / i as f64
        } else {
            result * (factor / i as f64)
        })?;
    }
    Ok(result.round())
}

fn gcd(mut a: u64, mut b: u64, ctx: &mut EvalContext<'_>) -> Calc<u64> {
    while b != 0 {
        charge(ctx, 1)?;
        (a, b) = (b, a % b);
    }
    Ok(a)
}

enum Aggregate {
    Gcd,
    Lcm,
    Multinomial,
}

fn aggregate(args: Vec<Value>, ctx: &mut EvalContext<'_>, kind: Aggregate) -> Calc<Value> {
    if args.is_empty() || args.len() > 255 {
        return Err(invalid());
    }
    let mut integer = 0;
    let mut coefficient = 1.0;
    let mut seen = false;
    for mut arg in args {
        while let Value::Reference(inner, ..) = arg {
            arg = *inner;
        }
        let (rows, cols) = shape(&arg)?;
        let items = match arg {
            Value::RangeRef { items, .. } | Value::Array { values: items, .. } => items,
            value => vec![value],
        };
        charge(ctx, items.len().max(1))?;
        // One absent cell makes the LCM zero. Still validate every stored
        // operand, without expanding sparse references such as A:A.
        if matches!(kind, Aggregate::Lcm) && items.len() < rows.saturating_mul(cols) {
            integer = 0;
            seen = true;
        }
        for item in items {
            if matches!(item, Value::Empty) && !matches!(kind, Aggregate::Lcm) {
                continue;
            }
            let n = natural(scalar(item)?)?;
            match kind {
                Aggregate::Gcd => integer = gcd(integer, n, ctx)?,
                Aggregate::Lcm => {
                    integer = if !seen {
                        n
                    } else if integer == 0 || n == 0 {
                        0
                    } else {
                        (integer / gcd(integer, n, ctx)?)
                            .checked_mul(n)
                            .filter(|&x| x < INTEGER_LIMIT)
                            .ok_or_else(num_error)?
                    };
                }
                Aggregate::Multinomial => {
                    // Telescope factorials as a product of binomials.
                    integer += n;
                    coefficient = finite(coefficient * binomial(integer, n, ctx)?)?;
                }
            }
            seen = true;
        }
    }
    Ok(Value::Number(match kind {
        Aggregate::Multinomial => coefficient,
        _ => integer as f64,
    }))
}

fn series(args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Calc<Value> {
    let [x, n, m, coefficients] = arguments(args)?;
    let x = scalar(x)?;
    let n = scalar(n)?;
    let m = scalar(m)?;
    let mut sum = 0.0;
    for (i, value) in dense(coefficients, ctx)?.into_iter().enumerate() {
        let coefficient = numeric(value)?;
        let exponent = finite(n + i as f64 * m)?;
        if x == 0.0 && exponent < 0.0 {
            return Err(Value::Error("#DIV/0!".into()));
        }
        sum = finite(sum + coefficient * x.powf(exponent))?;
    }
    Ok(Value::Number(sum))
}

fn paired(args: Vec<Value>, ctx: &mut EvalContext<'_>, term: fn(f64, f64) -> f64) -> Calc<Value> {
    let [left, right] = arguments(args)?;
    if shape(&left)? != shape(&right)? {
        return Err(Value::Error("#N/A".into()));
    }
    let left = dense(left, ctx)?;
    let right = dense(right, ctx)?;
    let mut sum = 0.0;
    for (x, y) in left.into_iter().zip(right) {
        match (x, y) {
            (Value::Error(e), _) | (_, Value::Error(e)) => return Err(Value::Error(e)),
            (Value::Number(x), Value::Number(y)) => sum = finite(sum + term(x, y))?,
            // Discard the pair as a unit, including text, booleans and blanks.
            _ => {}
        }
    }
    Ok(Value::Number(sum))
}
