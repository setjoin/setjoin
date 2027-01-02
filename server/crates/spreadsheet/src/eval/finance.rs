//! X20 financial worksheet functions. All results are scalar and finite.

mod solver;
mod tvm;

use super::{collect_plain_numbers, EvalContext, Value, ERR_DIV0, ERR_NUM, ERR_VALUE};
use solver::{solve, Sample};
use std::collections::BTreeMap;

type FinanceResult<T> = Result<T, Value>;

fn num_error() -> Value {
    Value::error(ERR_NUM)
}

fn value_error() -> Value {
    Value::error(ERR_VALUE)
}

pub(super) fn evaluate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    let name = match name {
        "_XLFN.PDURATION" => "PDURATION",
        "_XLFN.RRI" => "RRI",
        other => other,
    };
    let result = match name {
        "IRR" | "MIRR" | "NPV" | "XIRR" | "XNPV" | "FVSCHEDULE" => flows(name, args, ctx),
        _ => tvm::evaluate(name, args, ctx),
    };
    match result {
        Ok(n) if n.is_finite() => Value::Number(n),
        Ok(_) => num_error(),
        Err(error) => error,
    }
}

fn number(value: Value) -> FinanceResult<f64> {
    value.coerce_number().map_err(Value::Error)
}

fn both_signs(values: &[f64]) -> bool {
    values.iter().any(|v| *v < 0.0) && values.iter().any(|v| *v > 0.0)
}

// Keep sparse ranges sparse. Missing cells are neutral in FVSCHEDULE,
// but dropping a missing dated entry would silently realign the two series.
fn schedule(value: Value, dated: bool) -> FinanceResult<Vec<f64>> {
    let items = match value {
        Value::RangeRef { origin, items, .. } => {
            let rows = u64::from(origin.row_end - origin.row_start + 1);
            let cols = u64::from(origin.column_end - origin.column_start + 1);
            if dated && rows * cols != items.len() as u64 {
                return Err(num_error());
            }
            items
        }
        Value::Range(items) | Value::Array { values: items, .. } => items,
        other => vec![other],
    };
    items
        .into_iter()
        .map(|v| match v.dereference() {
            Value::Number(n) => Ok(n),
            Value::Empty if !dated => Ok(0.0),
            Value::Error(e) => Err(Value::Error(e)),
            _ => Err(value_error()),
        })
        .collect()
}

fn flows(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> FinanceResult<f64> {
    let mut args = args.into_iter();
    let first = args.next().ok_or_else(value_error)?;
    match name {
        "NPV" if (1..=254).contains(&args.len()) => {
            let rate = number(first)?;
            if rate == -1.0 {
                return Err(Value::error(ERR_DIV0));
            }
            let mut values = Vec::new();
            for arg in args {
                collect_plain_numbers(arg, &mut values, false)?;
            }
            let mut sum = Sum::default();
            for (i, amount) in values.into_iter().enumerate() {
                // Zero still occupies a period, but its discount factor can
                // overflow and turn a zero contribution into NaN.
                if amount == 0.0 {
                    continue;
                }
                let period = (i + 1) as f64;
                let discount = if rate > -1.0 {
                    (-period * rate.ln_1p()).exp()
                } else {
                    (1.0 + rate).powf(-period)
                };
                sum.add(amount * discount);
            }
            Ok(sum.total())
        }
        "FVSCHEDULE" if args.len() == 1 => {
            let mut balance = number(first)?;
            for rate in schedule(args.next().ok_or_else(value_error)?, false)? {
                balance = rate.mul_add(balance, balance);
            }
            Ok(balance)
        }
        "IRR" | "MIRR" => {
            let mut values = Vec::new();
            collect_plain_numbers(first, &mut values, false)?;
            if name == "IRR" {
                let guess = guess(args)?;
                let flows = values
                    .into_iter()
                    .enumerate()
                    .map(|(i, v)| (i as f64, v))
                    .collect();
                return irr(flows, guess, ctx);
            }
            if args.len() != 2 {
                return Err(value_error());
            }
            let finance = number(args.next().ok_or_else(value_error)?)?;
            let reinvest = number(args.next().ok_or_else(value_error)?)?;
            mirr(values, finance, reinvest)
        }
        "XIRR" | "XNPV" => {
            let (rate, values) = if name == "XNPV" {
                (number(first)?, args.next().ok_or_else(value_error)?)
            } else {
                (0.0, first)
            };
            let values = schedule(values, true)?;
            let dates = schedule(args.next().ok_or_else(value_error)?, true)?;
            let flows = dated_flows(values, dates, ctx)?;
            if name == "XIRR" {
                return irr(flows, guess(args)?, ctx);
            }
            if args.len() != 0 {
                return Err(value_error());
            }
            if rate <= 0.0 {
                return Err(num_error());
            }
            let mut sum = Sum::default();
            for (t, amount) in flows {
                sum.add(amount * (-t * rate.ln_1p()).exp());
            }
            Ok(sum.total())
        }
        _ => Err(value_error()),
    }
}

fn mirr(values: Vec<f64>, finance: f64, reinvest: f64) -> FinanceResult<f64> {
    if !both_signs(&values) {
        return Err(Value::error(ERR_DIV0));
    }
    if finance <= -1.0 || reinvest <= -1.0 {
        return Err(num_error());
    }
    let n = (values.len() - 1) as f64;
    let mut inflow = Sum::default();
    let mut outflow = Sum::default();
    for (i, v) in values.into_iter().enumerate() {
        let t = i as f64;
        if v > 0.0 {
            inflow.add(v * ((n - t) * reinvest.ln_1p()).exp());
        } else if v < 0.0 {
            outflow.add(-v * (-t * finance.ln_1p()).exp());
        }
    }
    Ok((log_ratio(inflow.total(), outflow.total()) / n).exp_m1())
}

fn dated_flows(
    values: Vec<f64>,
    dates: Vec<f64>,
    ctx: &EvalContext<'_>,
) -> FinanceResult<Vec<(f64, f64)>> {
    if values.len() != dates.len() || !both_signs(&values) {
        return Err(num_error());
    }
    let start = dates.first().ok_or_else(num_error)?.trunc();
    let mut by_day = BTreeMap::<i32, Sum>::new();
    for (amount, date) in values.into_iter().zip(dates) {
        let day = date.trunc();
        if day < start {
            return Err(num_error());
        }
        if ctx.workbook.serial_day(day).is_err() {
            return Err(value_error());
        }
        by_day.entry((day - start) as i32).or_default().add(amount);
    }
    Ok(by_day
        .into_iter()
        .map(|(day, sum)| (f64::from(day) / 365.0, sum.total()))
        .collect())
}

fn guess(mut args: std::vec::IntoIter<Value>) -> FinanceResult<f64> {
    match (args.next(), args.next()) {
        (None | Some(Value::Empty), None) => Ok(0.1),
        (Some(v), None) => number(v),
        _ => Err(value_error()),
    }
}

fn irr(mut flows: Vec<(f64, f64)>, guess: f64, ctx: &mut EvalContext<'_>) -> FinanceResult<f64> {
    flows.retain(|&(_, amount)| amount != 0.0);
    if !flows.iter().any(|&(_, v)| v < 0.0) || !flows.iter().any(|&(_, v)| v > 0.0) {
        return Err(num_error());
    }
    let first = flows.first().ok_or_else(num_error)?.0;
    let last = flows.last().ok_or_else(num_error)?.0;
    solve(guess, |x| {
        if !ctx.charge(flows.len()) {
            return Err(value_error());
        }
        // Shift to the nearest endpoint so at least one nonzero flow stays
        // undiscounted and no exponent is positive, even for a negative IRR.
        let origin = if x >= 0.0 { first } else { last };
        let mut value = Sum::default();
        let mut slope = Sum::default();
        let mut gross = 0.0;
        for &(t, amount) in &flows {
            let time = origin - t;
            let term = amount * (time * x).exp();
            value.add(term);
            slope.add(time * term);
            gross += term.abs();
        }
        Ok(Sample {
            value: value.total(),
            slope: slope.total(),
            gross,
        })
    })
}

// Neumaier compensation retains small flows between cancelling large flows.
#[derive(Default)]
struct Sum {
    sum: f64,
    correction: f64,
}

impl Sum {
    fn add(&mut self, term: f64) {
        let next = self.sum + term;
        self.correction += if self.sum.abs() >= term.abs() {
            (self.sum - next) + term
        } else {
            (term - next) + self.sum
        };
        self.sum = next;
    }

    fn total(self) -> f64 {
        self.sum + self.correction
    }
}

fn log_ratio(a: f64, b: f64) -> f64 {
    let change = (a - b) / b;
    if change.abs() < 0.5 {
        change.ln_1p()
    } else {
        a.ln() - b.ln()
    }
}
