//! Scalar securities functions (X21). Use the evaluator's ordinary coercions,
//! including left-to-right error propagation, before checking financial domains.
mod calendar;
mod valuation;

use super::{EvalContext, Value, ERR_NAME, ERR_NUM, ERR_VALUE};
use calendar::{Basis, Day, Schedule};
use valuation::Flows;

type Calc<T> = Result<T, Value>;

fn num_error() -> Value {
    Value::error(ERR_NUM)
}

fn numbers<const N: usize>(args: Vec<Value>, defaults: &[f64]) -> Calc<[f64; N]> {
    let required = N - defaults.len();
    if !(required..=N).contains(&args.len()) {
        return Err(Value::error(ERR_VALUE));
    }
    let mut result = [0.0; N];
    result[required..].copy_from_slice(defaults);
    for (i, arg) in args.into_iter().enumerate() {
        if i < required || !matches!(arg, Value::Empty) {
            result[i] = arg.coerce_number().map_err(Value::Error)?;
        }
    }
    Ok(result)
}

pub(super) fn evaluate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    match calculate(name, args, ctx) {
        Ok(n) if n.is_finite() => Value::Number(n),
        Ok(_) => num_error(),
        Err(error) => error,
    }
}

fn calculate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Calc<f64> {
    let offset = if ctx.workbook.date_1904() { 1462 } else { 0 };
    let date = |raw| Day::parse(raw, offset);
    let interval = |from, to| {
        let (start, end) = (date(from)?, date(to)?);
        if start >= end {
            return Err(num_error());
        }
        Ok((start, end))
    };
    match name {
        "COUPDAYBS" | "COUPDAYS" | "COUPDAYSNC" | "COUPNCD" | "COUPNUM" | "COUPPCD" => {
            let [start, end, freq, basis] = numbers(args, &[0.0])?;
            let (settlement, maturity) = interval(start, end)?;
            let period = Schedule::new(maturity, freq, basis)?.period(settlement)?;
            Ok(match name {
                "COUPDAYBS" => period.accrued,
                "COUPDAYS" => period.length,
                "COUPDAYSNC" => period.to_next,
                "COUPNCD" => period.next.number(offset),
                "COUPNUM" => f64::from(period.remaining),
                _ => period.previous.number(offset),
            })
        }
        "PRICE" | "YIELD" => {
            let [start, end, rate, quote, redemption, freq, basis] = numbers(args, &[0.0])?;
            let (settlement, maturity) = interval(start, end)?;
            let s = Schedule::new(maturity, freq, basis)?;
            Flows::regular(&s, s.period(settlement)?, rate, redemption).quote(
                quote,
                name == "YIELD",
                ctx,
            )
        }
        "DURATION" | "MDURATION" => {
            let [start, end, rate, yld, freq, basis] = numbers(args, &[0.0])?;
            let (settlement, maturity) = interval(start, end)?;
            let s = Schedule::new(maturity, freq, basis)?;
            Flows::regular(&s, s.period(settlement)?, rate, 100.0).duration(
                yld,
                name == "MDURATION",
                ctx,
            )
        }
        "ODDFPRICE" | "ODDFYIELD" => {
            let [start, end, issue, first, rate, quote, redemption, freq, basis] =
                numbers(args, &[0.0])?;
            let (settlement, maturity) = interval(start, end)?;
            let first = date(first)?;
            if first >= maturity {
                return Err(num_error());
            }
            let s = Schedule::new(maturity, freq, basis)?;
            Flows::odd_first(&s, date(issue)?, settlement, first, rate, redemption)?.quote(
                quote,
                name == "ODDFYIELD",
                ctx,
            )
        }
        "ODDLPRICE" | "ODDLYIELD" => {
            let [start, end, last, rate, quote, redemption, freq, basis] = numbers(args, &[0.0])?;
            let (settlement, maturity) = interval(start, end)?;
            let last = date(last)?;
            let s = Schedule::new(last, freq, basis)?;
            Flows::odd_last(&s, last, settlement, maturity, rate, redemption)?.quote(
                quote,
                name == "ODDLYIELD",
                ctx,
            )
        }
        "PRICEDISC" | "YIELDDISC" | "DISC" | "INTRATE" | "RECEIVED" => {
            let [start, end, a, b, basis] = numbers(args, &[0.0])?;
            let (settlement, maturity) = interval(start, end)?;
            let years = Basis::parse(basis)?.years(settlement, maturity);
            if a <= 0.0
                || b <= 0.0
                || (years <= 0.0 && matches!(name, "YIELDDISC" | "INTRATE" | "DISC"))
            {
                return Err(num_error());
            }
            match name {
                "PRICEDISC" => Ok(b * (1.0 - a * years)),
                "YIELDDISC" | "INTRATE" => Ok((b - a) / a / years),
                "DISC" => Ok((b - a) / b / years),
                _ if b * years < 1.0 => Ok(a / (1.0 - b * years)),
                _ => Err(num_error()),
            }
        }
        "PRICEMAT" | "YIELDMAT" => {
            let [start, end, issue, rate, quote, basis] = numbers(args, &[0.0])?;
            let (settlement, maturity) = interval(start, end)?;
            let issue = date(issue)?;
            let basis = Basis::parse(basis)?;
            if issue >= settlement || rate < 0.0 || quote < 0.0 {
                return Err(num_error());
            }
            // PRICEMAT and YIELDMAT use the same B for all three day counts.
            let year = basis.year_days(settlement, maturity);
            let accrued = 100.0 * rate * (basis.days(issue, settlement) / year);
            let payment = 100.0 * (1.0 + rate * (basis.days(issue, maturity) / year));
            let years = basis.days(settlement, maturity) / year;
            if name == "PRICEMAT" {
                Ok(payment / (1.0 + quote * years) - accrued)
            } else if quote > 0.0 && years > 0.0 {
                Ok((payment / (quote + accrued) - 1.0) / years)
            } else {
                Err(num_error())
            }
        }
        "ACCRINTM" => {
            let [issue, settlement, rate, par, basis] = numbers(args, &[1000.0, 0.0])?;
            let (issue, settlement) = interval(issue, settlement)?;
            if rate <= 0.0 || par <= 0.0 {
                return Err(num_error());
            }
            Ok(par * rate * Basis::parse(basis)?.years(issue, settlement))
        }
        "ACCRINT" => {
            // Par may be omitted between the required rate and frequency.
            let mut args = args;
            if let Some(par @ Value::Empty) = args.get_mut(4) {
                *par = Value::Number(1000.0);
            }
            let [issue, first, settlement, rate, par, freq, basis, method] =
                numbers(args, &[0.0, 1.0])?;
            let (issue, settlement) = interval(issue, settlement)?;
            let first = date(first)?;
            if issue >= first || rate <= 0.0 || par <= 0.0 {
                return Err(num_error());
            }
            let s = Schedule::new(first, freq, basis)?;
            let start = if method == 0.0 && settlement > first {
                first
            } else {
                issue
            };
            Ok(par * rate / s.frequency * s.accrual_units(start, settlement)?)
        }
        "TBILLEQ" | "TBILLPRICE" | "TBILLYIELD" => {
            let [start, end, input] = numbers(args, &[])?;
            let (settlement, maturity) = interval(start, end)?;
            if !settlement.within_year(maturity) || input <= 0.0 {
                return Err(num_error());
            }
            bill(name, settlement.actual(maturity), input)
        }
        _ => Err(Value::error(ERR_NAME)),
    }
}

fn bill(name: &str, days: f64, input: f64) -> Calc<f64> {
    if name == "TBILLYIELD" {
        return Ok((100.0 - input) / input * (360.0 / days));
    }
    let price = 1.0 - input * days / 360.0;
    if price <= 0.0 {
        return Err(num_error());
    }
    if name == "TBILLPRICE" {
        return Ok(100.0 * price);
    }
    if days <= 182.0 {
        return Ok(365.0 * input / (360.0 * price));
    }
    // Long bills use a semiannual equivalent. Rationalize the positive
    // quadratic root to avoid cancellation for small discounts.
    let t = days / if days == 366.0 { 366.0 } else { 365.0 };
    let gain = input * days / (360.0 * price);
    Ok(2.0 * gain / (t + (t * t + (2.0 * t - 1.0) * gain).sqrt()))
}
