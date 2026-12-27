//! Independent numeric checks for X20 cash flows and loans (#1094, Stage A).
//! Arguments follow Excel order. Receipts are positive, payments negative,
//! and rates are per period (annual for dated flows). Pass zero for omitted
//! balances and `None` for the default 10% solver guess.
#![forbid(unsafe_code)]

/// Match the Office XLSX handoff cell budget. Check before allocating or scanning.
pub const MAX_CASH_FLOWS: usize = 8192;
const NUM: &str = "#NUM!";
const DIV_ZERO: &str = "#DIV/0!";

/// A finite scalar or its worksheet error.
pub type FinanceResult = Result<f64, &'static str>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Timing {
    #[default]
    End,
    Beginning,
}

impl Timing {
    fn factor(self, rate: f64) -> f64 {
        match self {
            Self::End => 1.0,
            Self::Beginning => 1.0 + rate,
        }
    }
}

fn finite(value: f64) -> FinanceResult {
    value.is_finite().then_some(value).ok_or(NUM)
}

fn log_rate(rate: f64) -> FinanceResult {
    if rate <= -1.0 {
        return Err(NUM);
    }
    finite(rate.ln_1p())
}

// (q^n - 1) / rate, including the linear limit at q = 1.
fn annuity(rate: f64, n: f64) -> f64 {
    if rate == 0.0 {
        n
    } else {
        (n * rate.ln_1p()).exp_m1() / rate
    }
}

// Solve pv*q^n + payment*timing*annuity + fv = 0 in either direction.
// Keep the small change in the balance separate near zero interest.
fn balance(rate: f64, n: f64, payment: f64, value: f64, timing: Timing) -> FinanceResult {
    let growth = finite(n * log_rate(rate)?)?;
    let payments = payment * timing.factor(rate) * annuity(rate, n);
    if growth.abs() < 0.5 {
        finite((payments - value) - value * growth.exp_m1())
    } else {
        finite(payments - value * growth.exp())
    }
}

/// Present value of a series of payments and a final balance.
pub fn pv(rate: f64, n: f64, payment: f64, future: f64, timing: Timing) -> FinanceResult {
    balance(rate, -n, payment, future, timing)
}

/// Future value of a series of payments and an opening balance.
pub fn fv(rate: f64, n: f64, payment: f64, present: f64, timing: Timing) -> FinanceResult {
    balance(rate, n, -payment, present, timing)
}

/// Fixed payment per period, including both interest and principal.
pub fn pmt(rate: f64, n: f64, present: f64, future: f64, timing: Timing) -> FinanceResult {
    let growth = finite(n * log_rate(rate)?)?;
    if n == 0.0 {
        return Err(DIV_ZERO);
    }
    // Discount from the end for positive growth to avoid overflowing q^n.
    let payment = if growth.abs() < 0.5 {
        -((present + future) + present * growth.exp_m1()) / annuity(rate, n)
    } else if growth > 0.0 {
        (present + future * (-growth).exp()) / annuity(rate, -n)
    } else {
        -(present * growth.exp() + future) / annuity(rate, n)
    };
    finite(payment / timing.factor(rate))
}

fn components(
    rate: f64,
    period: u32,
    n: f64,
    present: f64,
    future: f64,
    timing: Timing,
) -> Result<(f64, f64), &'static str> {
    if period == 0 || f64::from(period) > n {
        return Err(NUM);
    }
    let payment = pmt(rate, n, present, future, timing)?;
    if period == 1 && timing == Timing::Beginning {
        return Ok((0.0, payment));
    }

    // Evaluate both directly so a small component survives cancellation.
    let elapsed = f64::from(period) - 1.0;
    let factor = timing.factor(rate);
    let (interest, principal) = if rate < 0.0 {
        let growth = elapsed * rate.ln_1p();
        (
            -present * rate * growth.exp() / factor - payment * growth.exp_m1(),
            -(present + future) * growth.exp() / annuity(rate, n) / factor,
        )
    } else {
        let discount = (elapsed - n) * rate.ln_1p();
        (
            -payment * discount.exp_m1() + future * rate * discount.exp() / factor,
            (present + future) * discount.exp() / annuity(rate, -n) / factor,
        )
    };
    Ok((finite(interest)?, finite(principal)?))
}

/// Interest portion of a one-based payment. The first advance pays no interest.
pub fn ipmt(
    rate: f64,
    period: u32,
    n: f64,
    present: f64,
    future: f64,
    timing: Timing,
) -> FinanceResult {
    Ok(components(rate, period, n, present, future, timing)?.0)
}

/// Principal portion of a one-based payment.
pub fn ppmt(
    rate: f64,
    period: u32,
    n: f64,
    present: f64,
    future: f64,
    timing: Timing,
) -> FinanceResult {
    Ok(components(rate, period, n, present, future, timing)?.1)
}

/// Number of periods, including fractional periods.
pub fn nper(rate: f64, payment: f64, present: f64, future: f64, timing: Timing) -> FinanceResult {
    let x = log_rate(rate)?;
    if rate == 0.0 {
        if payment == 0.0 {
            return Err(DIV_ZERO);
        }
        return finite(-(present + future) / finite(payment)?);
    }
    let payment = payment * timing.factor(rate);
    let top = finite(payment - future * rate)?;
    let bottom = finite(payment + present * rate)?;
    if top == 0.0 || bottom == 0.0 || top.is_sign_negative() != bottom.is_sign_negative() {
        return Err(NUM);
    }
    let change = -(present + future) * rate / bottom;
    let growth = if change.abs() < 0.5 {
        change.ln_1p()
    } else {
        top.abs().ln() - bottom.abs().ln()
    };
    finite(growth / x)
}

// Neumaier summation preserves small payments between large opposite flows.
#[derive(Default)]
struct Sum {
    value: f64,
    correction: f64,
}

impl Sum {
    fn add(&mut self, amount: f64) {
        let next = self.value + amount;
        self.correction += if self.value.abs() >= amount.abs() {
            (self.value - next) + amount
        } else {
            (amount - next) + self.value
        };
        self.value = next;
    }

    fn total(self) -> FinanceResult {
        finite(self.value + self.correction)
    }
}

fn validate(values: &[f64]) -> Result<(), &'static str> {
    if !(1..=MAX_CASH_FLOWS).contains(&values.len()) || !values.iter().all(|v| v.is_finite()) {
        return Err(NUM);
    }
    Ok(())
}

type Flow = (f64, f64); // (elapsed periods, amount)

fn dated(values: &[f64], dates: &[i32]) -> Result<Vec<Flow>, &'static str> {
    validate(values)?;
    let &first = dates.first().ok_or(NUM)?;
    if dates.len() != values.len() || first < 1 {
        return Err(NUM);
    }
    // Group same-day amounts and keep the solver's endpoints chronological.
    let mut pairs: Vec<_> = dates.iter().zip(values).collect();
    pairs.sort_by_key(|&(date, _)| *date);
    let mut flows = Vec::with_capacity(values.len());
    let mut day = first;
    let mut sum = Sum::default();
    for (&date, &value) in pairs {
        if date < first || date > 2_958_465 {
            return Err(NUM);
        }
        if date != day {
            flows.push((f64::from(day - first) / 365.0, sum.total()?));
            day = date;
            sum = Sum::default();
        }
        sum.add(value);
    }
    flows.push((f64::from(day - first) / 365.0, sum.total()?));
    Ok(flows)
}

fn discounted(flows: impl Iterator<Item = Flow>, discount: impl Fn(f64) -> f64) -> FinanceResult {
    let mut sum = Sum::default();
    for (time, value) in flows {
        if value != 0.0 {
            sum.add(value * discount(time));
        }
    }
    sum.total()
}

/// Discount the first amount one period. Zero amounts still consume a period.
pub fn npv(rate: f64, values: &[f64]) -> FinanceResult {
    if rate == -1.0 {
        return Err(DIV_ZERO);
    }
    validate(values)?;
    let flows = values.iter().enumerate().map(|(i, &v)| (i as f64 + 1.0, v));
    if rate < -1.0 {
        let base = 1.0 + finite(rate)?;
        return discounted(flows, |period| base.powf(-period));
    }
    let x = log_rate(rate)?;
    discounted(flows, |period| (-period * x).exp())
}

/// Discount from the first date on an actual/365 basis at a positive rate.
/// Excel 1900 serials must be in 1..=2,958,465 and no earlier than the first.
pub fn xnpv(rate: f64, values: &[f64], dates: &[i32]) -> FinanceResult {
    if rate <= 0.0 {
        return Err(NUM);
    }
    let x = log_rate(rate)?;
    discounted(dated(values, dates)?.into_iter(), |t| (-t * x).exp())
}

// Relative error is independent of currency units. Zero gross means that
// every term vanished, which cannot establish a unique finite solution.
fn residual(terms: impl IntoIterator<Item = f64>) -> FinanceResult {
    let mut sum = Sum::default();
    let mut gross = 0.0;
    for term in terms {
        sum.add(term);
        gross += term.abs();
    }
    if gross == 0.0 || !gross.is_finite() {
        return Err(NUM);
    }
    finite(sum.total()? / gross)
}

fn solve_return(mut flows: Vec<Flow>, guess: Option<f64>) -> FinanceResult {
    flows.retain(|&(_, value)| value != 0.0);
    if !flows.iter().any(|&(_, v)| v > 0.0) || !flows.iter().any(|&(_, v)| v < 0.0) {
        return Err(NUM);
    }
    let first = flows.first().ok_or(NUM)?.0;
    let last = flows.last().ok_or(NUM)?.0;
    solve(guess, |x| {
        // Shift to keep all exponents nonpositive and one nonzero term unscaled.
        let origin = if x < 0.0 { last } else { first };
        residual(flows.iter().map(|&(t, v)| v * ((origin - t) * x).exp()))
    })
}

/// Periodic return, starting at time zero.
pub fn irr(values: &[f64], guess: Option<f64>) -> FinanceResult {
    validate(values)?;
    let flows = values
        .iter()
        .enumerate()
        .map(|(i, &v)| (i as f64, v))
        .collect();
    solve_return(flows, guess)
}

/// Annualized return using the same dates as [`xnpv`]. Same-day flows net first.
pub fn xirr(values: &[f64], dates: &[i32], guess: Option<f64>) -> FinanceResult {
    solve_return(dated(values, dates)?, guess)
}

/// Interest rate per period. Evaluate the geometric payment sum in constant time.
pub fn rate(
    n: f64,
    payment: f64,
    present: f64,
    future: f64,
    timing: Timing,
    guess: Option<f64>,
) -> FinanceResult {
    if !n.is_finite() || n <= 0.0 {
        return Err(NUM);
    }
    // Net the payment coinciding with a balance. Otherwise cancellation
    // at that endpoint can masquerade as a root at an extreme rate.
    let (start, end, count, offset) = match timing {
        Timing::End if n >= 1.0 => (present, future + payment, n - 1.0, 1.0),
        Timing::Beginning if n >= 1.0 => (present + payment, future, n - 1.0, 1.0),
        Timing::End => (present, future, n, 0.0),
        Timing::Beginning => (present, future, n, 1.0),
    };
    let terms = [start, end, if count > 0.0 { payment } else { 0.0 }];
    if !terms.iter().all(|v| v.is_finite())
        || !terms.iter().any(|&v| v > 0.0)
        || !terms.iter().any(|&v| v < 0.0)
    {
        return Err(NUM);
    }

    solve(guess, |x| {
        let r = x.exp_m1();
        // Value all three terms at the same endpoint, as for IRR.
        if x > 0.0 {
            let shift = if n >= 1.0 { 0.0 } else { offset };
            let series = -annuity(r, -count) * (shift * x).exp();
            residual([start, end * (-n * x).exp(), payment * series])
        } else {
            let series = annuity(r, count) * (offset * x).exp();
            residual([start * (n * x).exp(), end, payment * series])
        }
    })
}

// Test both the relative residual and the uncertainty in ln(1 + rate).
// Neither a tiny step on a steep curve nor a tiny flat residual suffices.
fn converged(value: f64, step: f64) -> bool {
    value == 0.0 || (value.abs() <= 16.0 * f64::EPSILON && step.abs() <= 1e-13)
}

fn bisect(
    mut a: f64,
    mut b: f64,
    negative_at_a: bool,
    sample: impl Fn(f64) -> FinanceResult,
) -> FinanceResult {
    for _ in 0..80 {
        let mid = a.midpoint(b);
        let value = sample(mid)?;
        if converged(value, b - a) {
            return Ok(mid.exp_m1());
        }
        if mid == a || mid == b {
            break;
        }
        if value.is_sign_negative() == negative_at_a {
            a = mid;
        } else {
            b = mid;
        }
    }
    Err(NUM)
}

// Solve in x = ln(1 + rate). Always test the residual at the representable
// rate we would return, even when exp_m1 rounds sharply near -1.
fn solve(guess: Option<f64>, evaluate: impl Fn(f64) -> FinanceResult) -> FinanceResult {
    const INITIAL_STEP: f64 = 0.0001;
    let center = log_rate(guess.unwrap_or(0.1))?;
    let min = (f64::EPSILON / 2.0).ln();
    let max = f64::MAX.ln();
    let sample = |x: f64| {
        let rate = x.exp_m1();
        evaluate(log_rate(rate)?)
    };

    let initial = sample(center)?;
    if initial == 0.0 {
        return Ok(center.exp_m1());
    }

    // Local secant steps preserve the guess's influence on multiple roots.
    let (mut previous, mut prior_value) = (center, initial);
    let mut x = (center + INITIAL_STEP).min(max);
    for _ in 0..24 {
        let value = sample(x)?;
        let step = value * (x - previous) / (value - prior_value);
        if converged(value, step) {
            return Ok(x.exp_m1());
        }
        if !step.is_finite() {
            break;
        }
        let next = (x - step.clamp(-1.0, 1.0)).clamp(min, max);
        if next == x {
            break;
        }
        (previous, prior_value) = (x, value);
        x = next;
    }

    // A flat or stalled secant can still have a nearby sign change.
    let mut sides = [center; 2];
    let mut radius = INITIAL_STEP;
    for _ in 0..24 {
        for (side, delta) in sides.iter_mut().zip([-radius, radius]) {
            let edge = (center + delta).clamp(min, max);
            if edge == *side {
                continue;
            }
            let value = sample(edge)?;
            if value == 0.0 {
                return Ok(edge.exp_m1());
            }
            if value.is_sign_negative() != initial.is_sign_negative() {
                return bisect(*side, edge, initial.is_sign_negative(), sample);
            }
            *side = edge;
        }
        radius *= 2.0;
    }
    Err(NUM)
}

#[cfg(test)]
mod tests {
    use super::Timing::{Beginning, End};
    use super::*;

    fn close(actual: FinanceResult, expected: f64) {
        let value = actual.unwrap();
        assert!(
            (value - expected).abs() <= 1e-10 * expected.abs().max(1.0),
            "got {value}, expected {expected}"
        );
    }

    #[test]
    fn loan_receipts_and_repayments_have_opposite_signs() {
        close(pv(0.1, 2.0, 0.0, 121.0, End), -100.0);
        close(fv(0.1, 2.0, 0.0, -100.0, End), 121.0);
        close(pv(0.1, -2.0, 0.0, 100.0, End), -121.0);
        close(fv(0.1, -2.0, 0.0, 121.0, End), -100.0);
        close(pmt(0.1, -2.0, 210.0, 0.0, End), 100.0);
        close(nper(0.1, 0.0, -100.0, 121.0, End), 2.0);
        close(pmt(0.01, 12.0, 1000.0, 0.0, End), -88.8487886783416);
        close(ipmt(0.01, 1, 12.0, 1000.0, 0.0, End), -10.0);
        close(ppmt(0.01, 1, 12.0, 1000.0, 0.0, End), -78.8487886783416);

        let advance = 88.8487886783416 / 1.01;
        close(pmt(0.01, 12.0, -1000.0, 0.0, Beginning), advance);
        close(ipmt(0.01, 1, 12.0, 1000.0, 0.0, Beginning), 0.0);
        close(ppmt(0.01, 1, 12.0, 1000.0, 0.0, Beginning), -advance);
        close(
            ipmt(0.01, 2, 12.0, 1000.0, 0.0, Beginning),
            -0.01 * (1000.0 - advance),
        );
    }

    #[test]
    fn balance_and_payment_identities_hold_for_both_timings() {
        for timing in [End, Beginning] {
            for r in [-0.02, -1e-14, 0.0, 1e-14, 0.01, 0.1] {
                let payment = pmt(r, 12.0, 1000.0, 40.0, timing).unwrap();
                close(pv(r, 12.0, payment, 40.0, timing), 1000.0);
                close(fv(r, 12.0, payment, 1000.0, timing), 40.0);
                close(nper(r, payment, 1000.0, 40.0, timing), 12.0);
                close(rate(12.0, payment, 1000.0, 40.0, timing, None), r);
                for k in 1..=12 {
                    let interest = ipmt(r, k, 12.0, 1000.0, 40.0, timing).unwrap();
                    let principal = ppmt(r, k, 12.0, 1000.0, 40.0, timing).unwrap();
                    close(Ok(interest + principal), payment);
                }
            }
        }
        close(
            pmt(1e-16, 1.0, 1000.0, -1000.0, End).map(|p| p * 1e16),
            -1000.0,
        );
        close(rate(10.0, -100.0, 1000.0, 0.0, End, None), 0.0);
        close(rate(2.0, 0.0, -100.0, 81.0, End, None), -0.1);
    }

    #[test]
    fn periodic_discounting_and_guess_selection() {
        close(npv(0.1, &[110.0, 121.0]), 200.0);
        close(npv(0.0, &[1e16, 1.0, -1e16]), 1.0);
        close(npv(-3.0, &[10.0, 12.0, 0.0, 16.0]), -1.0);
        assert_eq!(npv(-1.0, &[1.0]), Err(DIV_ZERO));
        assert_eq!(npv(-1.5, &[f64::MAX]), Err(NUM));
        close(irr(&[-100.0, 0.0, 121.0], None), 0.1);
        close(irr(&[0.0, -100.0, 80.0, 0.0], None), -0.2);
        close(irr(&[-100.0, 110.0], Some(1e20)), 0.1);
        let flows = [-100.0, 230.0, -132.0];
        close(irr(&flows, Some(0.09)), 0.1);
        close(irr(&flows, Some(0.21)), 0.2);
    }

    #[test]
    fn irregular_flows_use_actual_days_from_the_first_date() {
        let flows = [-10000.0, 2750.0, 4250.0, 3250.0, 2750.0];
        let dates = [39448, 39508, 39751, 39859, 39904];
        close(xnpv(0.09, &flows, &dates), 2086.647602031535);
        let r = xirr(&flows, &dates, None);
        close(r, 0.3733625335188315);
        close(xnpv(r.unwrap(), &flows, &dates), 0.0);
        close(xirr(&[-110.0, 10.0, 80.0], &[1, 1, 366], None), -0.2);
        close(xirr(&[-110.0, 80.0, 10.0], &[1, 366, 1], None), -0.2);
        close(xnpv(0.25, &[-110.0, 80.0, 10.0], &[1, 366, 1]), -36.0);
        assert_eq!(xnpv(-0.2, &flows, &dates), Err(NUM));
        assert_eq!(xnpv(0.0, &flows, &dates), Err(NUM));
    }

    #[test]
    fn invalid_dates_and_mismatched_lengths_fail_both_dated_functions() {
        let flows = [-100.0, 10.0, 100.0];
        for days in [
            &[1, 2][..],
            &[0, 1, 2],
            &[-1, 1, 2],
            &[3, 5, 1],
            &[1, 5, 2_958_466],
        ] {
            assert_eq!(xnpv(0.1, &flows, days), Err(NUM));
            assert_eq!(xirr(&flows, days, None), Err(NUM));
        }
        assert_eq!(xirr(&[-1.0, 1.0, 2.0], &[1, 1, 366], None), Err(NUM));
    }

    #[test]
    fn missing_signs_and_unsolvable_equations_fail_closed() {
        // The final series has both signs but q^2 - q + 1 has no real zero.
        for flows in [
            [1.0, 0.0, 2.0],
            [-1.0, 0.0, -2.0],
            [0.0; 3],
            [1.0, -1.0, 1.0],
            [1e-100, -1e-100, 1e-100],
        ] {
            assert_eq!(irr(&flows, None), Err("#NUM!"));
            assert_eq!(xirr(&flows, &[1, 366, 731], None), Err("#NUM!"));
        }
        assert_eq!(rate(2.0, -1.0, 1.0, 2.0, End, None), Err(NUM));
        assert_eq!(rate(1.0, -100.0, 100.0, 0.0, Beginning, None), Err(NUM));
        assert_eq!(rate(2.0, -1.0, 1.0, 0.0, Beginning, Some(1e20)), Err(NUM));
    }

    #[test]
    fn invalid_rates_guesses_periods_and_nonfinite_results_are_errors() {
        let flows = [-1.0, 2.0];
        for r in [-2.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(pv(r, 2.0, -1.0, 0.0, End), Err(NUM));
            assert_eq!(fv(r, 2.0, -1.0, 0.0, End), Err(NUM));
            assert_eq!(pmt(r, 2.0, 1.0, 0.0, End), Err(NUM));
            assert_eq!(nper(r, -1.0, 2.0, 0.0, End), Err(NUM));
            assert_eq!(rate(2.0, -1.0, 2.0, 0.0, End, Some(r)), Err(NUM));
            assert_eq!(xnpv(r, &flows, &[1, 366]), Err(NUM));
            assert_eq!(irr(&flows, Some(r)), Err(NUM));
            assert_eq!(xirr(&flows, &[1, 366], Some(r)), Err(NUM));
        }
        for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(npv(n, &flows), Err(NUM));
            assert_eq!(pv(0.1, n, -1.0, 0.0, End), Err(NUM));
            assert_eq!(fv(0.1, n, -1.0, 0.0, End), Err(NUM));
            assert_eq!(pmt(0.1, n, 1.0, 0.0, End), Err(NUM));
        }
        assert_eq!(ipmt(0.01, 0, 12.0, 1.0, 0.0, End), Err(NUM));
        assert_eq!(ppmt(0.01, 13, 12.0, 1.0, 0.0, End), Err(NUM));
        assert_eq!(rate(0.0, -1.0, 1.0, 0.0, End, None), Err(NUM));
        assert_eq!(pmt(0.0, 0.0, 1.0, 0.0, End), Err(DIV_ZERO));
        assert_eq!(nper(0.0, 0.0, 1.0, 0.0, End), Err(DIV_ZERO));
        assert_eq!(nper(0.1, -1.0, 100.0, 0.0, End), Err(NUM));
        assert_eq!(fv(1.0, 2000.0, 1.0, 1.0, End), Err(NUM));
        assert_eq!(irr(&[-1.0, 2.0, f64::NAN], None), Err(NUM));
        assert_eq!(npv(0.0, &[f64::INFINITY]), Err(NUM));
    }

    #[test]
    fn bounded_inputs_are_checked_before_solving() {
        // Appending zero changes only the input size. Both series still
        // have a root at 10% if the size check is bypassed.
        let mut flows = vec![-100.0, 110.0];
        flows.resize(MAX_CASH_FLOWS, 0.0);
        let mut dates = vec![1];
        dates.resize(MAX_CASH_FLOWS, 366);
        close(npv(0.0, &flows), 10.0);
        close(irr(&flows, None), 0.1);
        close(xnpv(0.1, &flows, &dates), 0.0);
        close(xirr(&flows, &dates, None), 0.1);
        flows.push(0.0);
        dates.push(366);
        assert_eq!(npv(0.0, &[]), Err(NUM));
        assert_eq!(npv(0.0, &flows), Err(NUM));
        assert_eq!(irr(&flows, None), Err(NUM));
        assert_eq!(xnpv(0.1, &flows, &dates), Err(NUM));
        assert_eq!(xirr(&flows, &dates, None), Err(NUM));
    }
}
