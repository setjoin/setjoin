//! Centered least squares. Columns are contiguous, observations run down each column.
use super::{
    charge, dot, finite, optional, output, required, sum, Args, Calc, Center, EvalContext, Grid,
    Value, ERR_DIV0, ERR_NA, ERR_NUM, ERR_VALUE, MAX_SPILL_CELLS,
};

const MAX_PREDICTORS: usize = 64;

fn flag(args: &mut Args, default: bool) -> Calc<bool> {
    optional(args).map_or(Ok(default), |v| v.coerce_bool().map_err(Value::Error))
}

pub(super) fn evaluate(name: &str, mut args: Args, ctx: &mut EvalContext<'_>) -> Calc<Value> {
    let log = matches!(name, "LOGEST" | "GROWTH");
    let predict = matches!(name, "TREND" | "GROWTH");
    let y = Grid::read(required(&mut args)?, ctx)?;
    let x = optional(&mut args)
        .map(|v| Grid::read(v, ctx))
        .transpose()?;
    let new_x = if predict {
        optional(&mut args)
            .map(|v| Grid::read(v, ctx))
            .transpose()?
    } else {
        None
    };
    let constant = flag(&mut args, true)?;
    let stats = !predict && flag(&mut args, false)?;
    let shape = (y.rows, y.cols);
    let horizontal = y.rows == 1;
    let n = y.data.len();
    if n == 0 {
        return Err(Value::error(ERR_DIV0));
    }
    let p = match &x {
        None => 1,
        Some(x) if x.data.len() == n => 1,
        Some(x) if horizontal && x.cols == n => x.rows,
        Some(x) if y.cols == 1 && x.rows == n => x.cols,
        _ => return Err(Value::error(ERR_NA)),
    };
    if p == 0 || p > MAX_PREDICTORS {
        return Err(Value::error(ERR_NUM));
    }
    let mut y = y.numbers()?;
    if log {
        for v in &mut y {
            if *v <= 0.0 {
                return Err(Value::error(ERR_NUM));
            }
            *v = v.ln();
        }
    }
    if n < (p + usize::from(constant)).max(2) {
        return Err(Value::error(ERR_DIV0));
    }
    // Charge factorization, residuals and (only for stats) triangular inversion up front.
    charge(ctx, n * p * (p + 8) + if stats { p * p * p } else { 0 })?;
    let mut columns = match x {
        Some(x) => split(x.numbers()?, p, horizontal),
        None => vec![(1..=n).map(|i| i as f64).collect()],
    };
    let mut centers = vec![Center::default(); p];
    let mean = if constant {
        for (col, center) in columns.iter_mut().zip(&mut centers) {
            *center = Center::shift(col)?;
        }
        Center::shift(&mut y)?
    } else {
        Center::default()
    };
    let (slopes, r) = solve(&columns, &y)?;
    let fit = Fit {
        slopes,
        centers,
        mean,
        constant,
        log,
    };
    if predict {
        let (rows, cols, inputs) = match new_x {
            None => (shape.0, shape.1, columns),
            Some(x) => {
                let (rows, cols) = if p == 1 {
                    (x.rows, x.cols)
                } else if horizontal && x.rows == p {
                    (1, x.cols)
                } else if !horizontal && x.cols == p {
                    (x.rows, 1)
                } else {
                    return Err(Value::error(ERR_NA));
                };
                let mut inputs = split(x.numbers()?, p, horizontal);
                for (col, center) in inputs.iter_mut().zip(&fit.centers) {
                    for v in col {
                        *v = center.delta(*v);
                    }
                }
                (rows, cols, inputs)
            }
        };
        reserve_output(ctx, rows * cols)?;
        let values = (0..rows * cols)
            .map(|i| {
                let predicted = fit.mean.origin + (fit.mean.offset + fit.fitted(&inputs, i));
                fit.transform(predicted)
            })
            .collect::<Calc<Vec<_>>>()?;
        if rows == 1 && cols == 1 {
            return values
                .into_iter()
                .next()
                .ok_or_else(|| Value::error(ERR_VALUE));
        }
        Ok(Value::Array {
            rows,
            cols,
            values,
            origin: None,
        })
    } else {
        let rows = if stats { 5 } else { 1 };
        reserve_output(ctx, rows * (p + 1))?;
        let mut values = fit
            .slopes
            .iter()
            .rev()
            .map(|&b| fit.transform(b))
            .collect::<Calc<Vec<_>>>()?;
        values.push(fit.transform(fit.intercept())?);
        if stats {
            fit.statistics(&columns, &y, &r, &mut values)?;
        }
        Ok(Value::Array {
            rows,
            cols: p + 1,
            values,
            origin: None,
        })
    }
}

fn reserve_output(ctx: &mut EvalContext<'_>, count: usize) -> Calc<()> {
    if count > MAX_SPILL_CELLS || !ctx.charge_range_elements(count) {
        return Err(Value::error(ERR_VALUE));
    }
    charge(ctx, count)
}

fn split(data: Vec<f64>, p: usize, horizontal: bool) -> Vec<Vec<f64>> {
    let n = data.len() / p;
    if horizontal {
        data.chunks_exact(n).map(<[f64]>::to_vec).collect()
    } else {
        (0..p)
            .map(|j| data.iter().skip(j).step_by(p).copied().collect())
            .collect()
    }
}

struct Fit {
    slopes: Vec<f64>,
    centers: Vec<Center>,
    mean: Center,
    constant: bool,
    log: bool,
}

impl Fit {
    fn transform(&self, x: f64) -> Calc<Value> {
        let x = finite(x)?;
        output(if self.log { x.exp() } else { x })
    }

    fn fitted(&self, columns: &[Vec<f64>], i: usize) -> f64 {
        sum(self.slopes.iter().zip(columns).map(|(b, col)| b * col[i]))
    }

    fn intercept(&self) -> f64 {
        if self.slopes.len() == 1 {
            return self.mean.predict(self.centers[0], self.slopes[0], 0.0);
        }
        sum([self.mean.origin, self.mean.offset].into_iter().chain(
            self.slopes
                .iter()
                .zip(&self.centers)
                .flat_map(|(b, m)| [-b * m.origin, -b * m.offset]),
        ))
    }

    fn statistics(
        &self,
        columns: &[Vec<f64>],
        y: &[f64],
        r: &[Vec<f64>],
        values: &mut Vec<Value>,
    ) -> Calc<()> {
        let p = self.slopes.len();
        let df = y.len() - p - usize::from(self.constant);
        let total = finite(dot(y, y))?;
        let mut residual = finite(sum(y
            .iter()
            .enumerate()
            .map(|(i, y)| (y - self.fitted(columns, i)).powi(2))))?;
        if residual <= total * (32.0 * f64::EPSILON).powi(2) {
            residual = 0.0;
        }
        let regression = (total - residual).max(0.0);
        let div0 = || Value::error(ERR_DIV0);
        let na = || Value::error(ERR_NA);
        let mut se = div0();
        let mut f = div0();
        if df > 0 {
            let sigma = (residual / df as f64).sqrt();
            se = output(sigma)?;
            if residual > 0.0 {
                f = output((regression / p as f64) / (residual / df as f64))?;
            }
            // Covariance of slopes is sigma^2 R^-1 R^-T. Accumulate row norms
            // and the projection of each inverse column on the predictor means.
            let mut norms = vec![0.0_f64; p];
            let mut intercept_norm = 1.0 / (y.len() as f64).sqrt();
            for j in 0..p {
                let mut unit = vec![0.0; p];
                unit[j] = 1.0;
                back_substitute(r, &mut unit)?;
                for (norm, v) in norms.iter_mut().zip(&unit) {
                    *norm = norm.hypot(*v);
                }
                let projection = sum(self
                    .centers
                    .iter()
                    .zip(unit)
                    .map(|(c, v)| (c.origin + c.offset) * v));
                intercept_norm = intercept_norm.hypot(projection);
            }
            for norm in norms.into_iter().rev() {
                values.push(output(sigma * norm)?);
            }
            values.push(if self.constant {
                output(sigma * intercept_norm)?
            } else {
                na()
            });
        } else {
            values.extend((0..p).map(|_| div0()));
            values.push(if self.constant { div0() } else { na() });
        }
        let r2 = if total > 0.0 {
            output(regression / total)?
        } else {
            div0()
        };
        for row in [
            [r2, se],
            [f, output(df as f64)?],
            [output(regression)?, output(residual)?],
        ] {
            values.extend(row);
            values.extend((1..p).map(|_| na()));
        }
        Ok(())
    }
}

fn back_substitute(r: &[Vec<f64>], rhs: &mut [f64]) -> Calc<()> {
    for i in (0..rhs.len()).rev() {
        rhs[i] = finite((rhs[i] - dot(&r[i][i + 1..], &rhs[i + 1..])) / r[i][i])?;
    }
    Ok(())
}

fn solve(columns: &[Vec<f64>], y: &[f64]) -> Calc<(Vec<f64>, Vec<Vec<f64>>)> {
    let p = columns.len();
    if p == 1 {
        let x = &columns[0];
        let xx = finite(dot(x, x))?;
        if xx == 0.0 {
            return Err(Value::error(ERR_DIV0));
        }
        return Ok((vec![finite(dot(x, y) / xx)?], vec![vec![xx.sqrt()]]));
    }
    let mut a = columns.to_vec();
    let mut rhs = y.to_vec();
    let mut scales = Vec::with_capacity(p);
    for col in &mut a {
        let scale = finite(col.iter().fold(0.0_f64, |n, x| n.hypot(*x)))?;
        if scale == 0.0 {
            return Err(Value::error(ERR_DIV0));
        }
        scales.push(scale);
        for x in col {
            *x /= scale;
        }
    }
    let mut r = vec![vec![0.0; p]; p];
    for (k, row) in r.iter_mut().enumerate() {
        let (done, rest) = a.split_at_mut(k + 1);
        let v = &mut done[k][k..];
        let norm = dot(v, v).sqrt();
        if norm <= 32.0 * f64::EPSILON * y.len() as f64 {
            return Err(Value::error(ERR_DIV0));
        }
        // Choose the opposite sign to avoid cancellation in the reflector.
        let diagonal = -norm.copysign(v[0]);
        v[0] -= diagonal;
        let factor = 2.0 / dot(v, v);
        let reflect = |col: &mut [f64]| {
            let scale = factor * dot(v, &col[k..]);
            for (x, &u) in col[k..].iter_mut().zip(v.iter()) {
                *x -= scale * u;
            }
        };
        row[k] = diagonal * scales[k];
        for (j, col) in (k + 1..p).zip(rest) {
            reflect(col);
            row[j] = col[k] * scales[j];
        }
        reflect(&mut rhs);
    }
    rhs.truncate(p);
    back_substitute(&r, &mut rhs)?;
    Ok((rhs, r))
}
