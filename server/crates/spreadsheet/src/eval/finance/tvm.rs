//! Time value of money, loan payments and compounding conventions.

use super::{
    both_signs, log_ratio, num_error, number, solve, value_error, EvalContext, FinanceResult,
    Sample, Value, ERR_DIV0,
};

pub(super) fn evaluate(
    name: &str,
    args: Vec<Value>,
    ctx: &mut EvalContext<'_>,
) -> FinanceResult<f64> {
    let arity = match name {
        "EFFECT" | "NOMINAL" => 2..=2,
        "PDURATION" | "RRI" => 3..=3,
        "ISPMT" => 4..=4,
        "IPMT" | "PPMT" => 4..=6,
        "CUMIPMT" | "CUMPRINC" => 6..=6,
        "RATE" => 3..=6,
        _ => 3..=5,
    };
    if !arity.contains(&args.len()) {
        return Err(value_error());
    }
    let mut params = [0.0; 6];
    if name == "RATE" {
        params[5] = 0.1;
    }
    for (slot, arg) in params.iter_mut().zip(args) {
        if !matches!(arg, Value::Empty) {
            *slot = number(arg)?;
        }
    }
    match name {
        "EFFECT" | "NOMINAL" => {
            let [rate, periods, ..] = params;
            let n = periods.trunc();
            if rate <= 0.0 || n < 1.0 {
                return Err(num_error());
            }
            if name == "EFFECT" {
                Ok((n * (rate / n).ln_1p()).exp_m1())
            } else {
                Ok(n * (rate.ln_1p() / n).exp_m1())
            }
        }
        "PDURATION" | "RRI" => {
            let [term, pv, fv, ..] = params;
            if term <= 0.0 || pv <= 0.0 || fv <= 0.0 {
                return Err(num_error());
            }
            if name == "RRI" {
                Ok((log_ratio(fv, pv) / term).exp_m1())
            } else {
                Ok(log_ratio(fv, pv) / term.ln_1p())
            }
        }
        "ISPMT" => {
            let [r, period, n, pv, ..] = params;
            if n == 0.0 {
                return Err(Value::error(ERR_DIV0));
            }
            Ok(-pv * r * ((n - period) / n))
        }
        "RATE" => {
            let [n, pmt, pv, fv, due, guess] = params;
            rate(n, pmt, pv, fv, timing(due)?, guess, ctx)
        }
        "IPMT" | "PPMT" => {
            let [r, period, n, pv, fv, due] = params;
            let loan = Loan::new(r, n, pv, fv, timing(due)?)?;
            loan.component(period, name == "IPMT")
        }
        "CUMIPMT" | "CUMPRINC" => {
            let [r, n, pv, start, end, due] = params;
            let loan = Loan::new(r, n, pv, 0.0, timing(due)?)?;
            loan.cumulative(start, end, name == "CUMIPMT")
        }
        "PMT" => {
            let [r, n, pv, fv, due, _] = params;
            Loan::new(r, n, pv, fv, timing(due)?)?.payment()
        }
        "NPER" => {
            let [r, pmt, pv, fv, due, _] = params;
            periods(r, pmt, pv, fv, timing(due)?)
        }
        "PV" | "FV" => {
            let [r, n, pmt, value, due, _] = params;
            if r <= -1.0 {
                return Err(num_error());
            }
            let (term, signed_pmt) = if name == "FV" { (n, -pmt) } else { (-n, pmt) };
            let growth = term * r.ln_1p();
            let payments = signed_pmt * (1.0 + r * timing(due)?) * annuity(r, term);
            if growth.abs() < 0.5 {
                Ok((payments - value) - value * growth.exp_m1())
            } else {
                Ok(payments - value * growth.exp())
            }
        }
        _ => Err(value_error()),
    }
}

fn periods(r: f64, pmt: f64, pv: f64, fv: f64, due: f64) -> FinanceResult<f64> {
    if r <= -1.0 {
        return Err(num_error());
    }
    if r == 0.0 {
        return if pmt == 0.0 {
            Err(Value::error(ERR_DIV0))
        } else {
            Ok(-(pv + fv) / pmt)
        };
    }
    let payment = pmt * (1.0 + r * due);
    let numerator = payment - fv * r;
    let denominator = payment + pv * r;
    if denominator == 0.0
        || numerator == 0.0
        || numerator.is_sign_negative() != denominator.is_sign_negative()
    {
        return Err(num_error());
    }
    let change = -(pv + fv) * r / denominator;
    let growth = if change.abs() < 0.5 {
        change.ln_1p()
    } else {
        log_ratio(numerator.abs(), denominator.abs())
    };
    Ok(growth / r.ln_1p())
}

fn timing(value: f64) -> FinanceResult<f64> {
    match value {
        0.0 | 1.0 => Ok(value),
        _ => Err(num_error()),
    }
}

// ((1 + r)^n - 1) / r, including the removable singularity.
fn annuity(r: f64, n: f64) -> f64 {
    if r == 0.0 {
        n
    } else {
        (n * r.ln_1p()).exp_m1() / r
    }
}

struct Loan {
    r: f64,
    n: f64,
    pv: f64,
    fv: f64,
    due: f64,
}

impl Loan {
    fn new(r: f64, n: f64, pv: f64, fv: f64, due: f64) -> FinanceResult<Self> {
        if r <= -1.0 {
            return Err(num_error());
        }
        Ok(Self { r, n, pv, fv, due })
    }

    fn payment(&self) -> FinanceResult<f64> {
        let Self { r, n, pv, fv, due } = *self;
        if n == 0.0 {
            return Err(Value::error(ERR_DIV0));
        }
        let growth = n * r.ln_1p();
        // Use the end of the loan where discount factors are bounded by one.
        let payment = if growth.abs() < 0.5 {
            -((pv + fv) + pv * growth.exp_m1()) / annuity(r, n)
        } else if growth >= 0.0 {
            (pv + fv * (-growth).exp()) / annuity(r, -n)
        } else {
            -(pv * growth.exp() + fv) / annuity(r, n)
        };
        Ok(payment / (1.0 + due * r))
    }

    fn component(&self, period: f64, interest: bool) -> FinanceResult<f64> {
        let Self { r, n, pv, fv, due } = *self;
        if period < 1.0 || period > n {
            return Err(num_error());
        }
        let pmt = self.payment()?;
        if period == 1.0 && due == 1.0 {
            return Ok(if interest { 0.0 } else { pmt });
        }
        let x = r.ln_1p();
        let timing = 1.0 + due * r;
        let elapsed = period - 1.0;
        let remaining = n - elapsed;
        // A forward balance for negative rates and a discounted balance
        // otherwise avoid growing exponentials. Compute each component
        // directly so a small one survives cancellation against PMT.
        if r < 0.0 {
            let growth = elapsed * x;
            if interest {
                Ok(-pv * r * growth.exp() / timing - pmt * growth.exp_m1())
            } else {
                Ok(-(pv + fv) * growth.exp() / annuity(r, n) / timing)
            }
        } else {
            let discount = -remaining * x;
            if interest {
                Ok(-pmt * discount.exp_m1() + fv * r * discount.exp() / timing)
            } else {
                Ok((pv + fv) * discount.exp() / annuity(r, -n) / timing)
            }
        }
    }

    fn cumulative(&self, start: f64, end: f64, interest: bool) -> FinanceResult<f64> {
        let Self { r, n, pv, due, .. } = *self;
        if r <= 0.0 || n <= 0.0 || pv <= 0.0 || start < 1.0 || end < start || end > n {
            return Err(num_error());
        }
        let start = start.trunc();
        let end = end.trunc();
        let first_due = if due == 1.0 && start == 1.0 { 1.0 } else { 0.0 };
        let count = end - start + 1.0 - first_due;
        let x = r.ln_1p();
        let pmt = self.payment()?;
        // Each ordinary principal payment is PMT discounted by j periods,
        // j = n - end + 1 .. n - start + 1. A first advance pays no interest.
        let discounted = (-x * (n - end)).exp() * -annuity(r, -count);
        if !interest {
            return Ok(pmt * (first_due + discounted));
        }
        if (n - start + 1.0) * x < 1e-4 {
            // Sum 1-exp(-j*x) through the cubic term using the mean and
            // variance of consecutive j's instead of subtracting near equals.
            let mean = (n - end + (count + 1.0) / 2.0) * x;
            let variance = (count * count - 1.0) * x * x / 12.0;
            let second = mean * mean + variance;
            let third = mean * (mean * mean + 3.0 * variance);
            return Ok(pmt * count * (mean - second / 2.0 + third / 6.0));
        }
        Ok(pmt * (count - discounted))
    }
}

fn rate(
    n: f64,
    pmt: f64,
    pv: f64,
    fv: f64,
    due: f64,
    guess: f64,
    ctx: &mut EvalContext<'_>,
) -> FinanceResult<f64> {
    if n <= 0.0 || !both_signs(&[pmt, pv, fv]) {
        return Err(num_error());
    }
    // Net a payment at an endpoint before testing signs or discounting.
    // Otherwise exact cancellation there can look like a root at huge rates.
    let (pv, fv, count, offset) = if n >= 1.0 {
        let first = pv + due * pmt;
        let last = fv + (1.0 - due) * pmt;
        let interior = if n > 1.0 { pmt } else { 0.0 };
        if !both_signs(&[first, interior, last]) {
            return Err(num_error());
        }
        (first, last, n - 1.0, 1.0)
    } else {
        (pv, fv, n, due)
    };
    solve(guess, |x| {
        if !ctx.charge(1) {
            return Err(value_error());
        }
        let r = x.exp_m1();
        let shift = if x > 0.0 { -n } else { 0.0 };
        let present = pv * ((n + shift) * x).exp();
        let future = fv * (shift * x).exp();
        let factor = if x > 0.0 {
            -annuity(r, -count)
        } else {
            annuity(r, count)
        };
        let payment_shift = if x > 0.0 { count - n + offset } else { offset };
        let payments = pmt * (payment_shift * x).exp() * factor;
        // Log derivative of the shifted geometric sum. Its poles cancel
        // at zero, where the first two Taylor terms suffice.
        let derivative = if count == 0.0 {
            0.0
        } else if x.abs() * count.max(1.0) < 1e-5 {
            (count - 1.0) / 2.0 + shift + offset + (count * count - 1.0) * x / 12.0
        } else if x > 0.0 {
            count / (count * x).exp_m1() + 1.0 / (-x).exp_m1() + payment_shift
        } else {
            -count / (-count * x).exp_m1() + 1.0 / (-x).exp_m1() + payment_shift
        };
        Ok(Sample {
            value: present + future + payments,
            slope: (n + shift) * present + shift * future + derivative * payments,
            gross: present.abs() + future.abs() + payments.abs(),
        })
    })
}
