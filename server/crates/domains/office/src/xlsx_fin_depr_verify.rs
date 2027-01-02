//! Independent scalar checks for XLSX depreciation and fractional dollars (X22, #1096).
//! Stage A accepts decoded numbers only and preserves `#NUM!` and `#DIV/0!`.
//! No worksheet coercion, cached values or I/O are involved.
#![forbid(unsafe_code)]

pub const NUM: &str = "#NUM!";
const DIV0: &str = "#DIV/0!";
pub type Number = Result<f64, &'static str>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Precision {
    /// Compare nearest cents, rounding ties away from zero.
    Cents,
    /// X22 worksheet tolerance: max(1e-10, |expected| * 1e-12).
    Full,
}

/// Compare a calculated result with an observed value, preserving formula errors.
/// Use full precision for fractional quotes, which can differ by less than a cent.
pub fn verify(expected: Number, observed: f64, precision: Precision) -> Result<bool, &'static str> {
    let expected = finite(expected?)?;
    finite(observed)?;
    Ok(match precision {
        Precision::Cents => {
            use crate::xlsx_math_bounds_verify::{MathError, MathFunction};
            let cents = |n| {
                MathFunction::Round
                    .evaluate(&[n, 2.0])
                    .map_err(MathError::as_str)
            };
            // Leave headroom at the one-cent boundary and compare rounded amounts.
            expected == observed
                || ((expected - observed).abs() < 0.02 && cents(expected)? == cents(observed)?)
        }
        Precision::Full => (expected - observed).abs() <= 1e-10_f64.max(expected.abs() * 1e-12),
    })
}

fn finite(value: f64) -> Number {
    value.is_finite().then_some(value).ok_or(NUM)
}

fn validate_asset(cost: f64, salvage: f64, life: f64) -> Result<(), &'static str> {
    if finite(cost)? < 0.0 || finite(salvage)? < 0.0 || finite(life)? <= 0.0 {
        return Err(NUM);
    }
    Ok(())
}

fn validate_period(period: f64, life: f64) -> Result<(), &'static str> {
    (1.0..=life).contains(&period).then_some(()).ok_or(NUM)
}

/// Straight-line depreciation per period.
pub fn sln(cost: f64, salvage: f64, life: f64) -> Number {
    let amount = finite(cost)? - finite(salvage)?;
    if finite(life)? == 0.0 {
        return Err(DIV0);
    }
    finite(amount / life)
}

/// Sum-of-years' digits depreciation for a one-based period.
pub fn syd(cost: f64, salvage: f64, life: f64, period: f64) -> Number {
    validate_asset(cost, salvage, life)?;
    validate_period(period, life)?;
    let weight = (life - period + 1.0) / life;
    finite((cost - salvage) * weight * (2.0 / (life + 1.0)))
}

/// Fixed declining balance. A partial first year leaves a prorated final period.
pub fn db(cost: f64, salvage: f64, life: f64, period: f64, month: Option<f64>) -> Number {
    validate_asset(cost, salvage, life)?;
    let month = month.unwrap_or(12.0);
    if !(1.0..=12.0).contains(&month) {
        return Err(NUM);
    }
    let month = month.trunc();
    let period = period.trunc();
    validate_period(period, if month < 12.0 { life + 1.0 } else { life })?;
    if cost == 0.0 {
        return Ok(0.0);
    }
    // Subtract in thousandths to preserve ties such as 1 - 1999/2000.
    let retention = (salvage / cost).powf(1.0 / life);
    let rate = (1000.0 - 1000.0 * retention).round() / 1000.0;
    let first = finite(cost * rate * (month / 12.0))?;
    if period == 1.0 {
        return Ok(first);
    }
    let share = if period > life {
        (12.0 - month) / 12.0
    } else {
        1.0
    };
    finite((cost - first) * (1.0 - rate).powf(period - 2.0) * rate * share)
}

struct Declining {
    cost: f64,
    salvage: f64,
    rate: f64,
}

impl Declining {
    fn new(cost: f64, salvage: f64, life: f64, factor: Option<f64>) -> Result<Self, &'static str> {
        validate_asset(cost, salvage, life)?;
        let factor = finite(factor.unwrap_or(2.0))?;
        if factor <= 0.0 {
            return Err(NUM);
        }
        Ok(Self {
            cost,
            salvage,
            rate: (factor / life).min(1.0),
        })
    }

    // Uncapped opening book value after elapsed periods. ln_1p retains
    // very small rates even when 1 - rate would round to one.
    fn book(&self, elapsed: f64) -> f64 {
        if elapsed == 0.0 {
            return self.cost;
        }
        self.cost * (elapsed * (-self.rate).ln_1p()).exp()
    }

    fn charge(&self, elapsed: f64) -> f64 {
        let book = self.book(elapsed);
        (book * self.rate).min((book - self.salvage).max(0.0))
    }

    // Find the first straight-line period or the point of salvage exhaustion.
    // Until salvage, 1 - salvage/book - rate*(life - p) increases by
    // rate*(1 - salvage/next_book) per step. In a final partial period,
    // straight-line always beats the charge capped at the remaining balance.
    fn switch(&self, life: f64, end: f64) -> f64 {
        let finished = |p| {
            let book = self.book(p);
            let remaining = life - p;
            book <= self.salvage
                || remaining < 1.0
                || (book - self.salvage) / remaining > book * self.rate
        };
        if finished(0.0) {
            return 0.0;
        }
        let (mut lo, mut hi) = (0.0, end.ceil());
        while hi - lo > 1.0 {
            let mid = (lo + (hi - lo) * 0.5).floor();
            if mid <= lo || mid >= hi {
                break; // Adjacent representable values on very long schedules.
            }
            if finished(mid) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        hi.min(end)
    }

    // Prorate the two edges. Sum full intervening charges as a geometric
    // series, capped at salvage, without subtracting nearly equal balances.
    fn interval(&self, start: f64, end: f64) -> f64 {
        if start >= end {
            return 0.0;
        }
        if start.floor() == end.floor() {
            return self.charge(start.floor()) * (end - start);
        }
        let first = start.ceil();
        let last = end.floor();
        let mut total = self.charge(start.floor()) * (first - start);
        if last > first {
            let book = self.book(first);
            let loss = -((last - first) * (-self.rate).ln_1p()).exp_m1();
            total += (book * loss).min((book - self.salvage).max(0.0));
        }
        total + self.charge(last) * end.fract()
    }
}

/// Double declining balance, with a default factor of two and a salvage floor.
pub fn ddb(cost: f64, salvage: f64, life: f64, period: f64, factor: Option<f64>) -> Number {
    let schedule = Declining::new(cost, salvage, life, factor)?;
    validate_period(period, life)?;
    finite(schedule.charge(period - 1.0))
}

/// Variable declining balance over zero-based boundaries, including partial
/// periods. Unless disabled, switch permanently when straight-line pays more.
pub fn vdb(
    cost: f64,
    salvage: f64,
    life: f64,
    start: f64,
    end: f64,
    factor: Option<f64>,
    no_switch: bool,
) -> Number {
    let schedule = Declining::new(cost, salvage, life, factor)?;
    if !(0.0..=life).contains(&end) || !(0.0..=end).contains(&start) {
        return Err(NUM);
    }
    if start == end || cost <= salvage {
        return Ok(0.0);
    }
    let switch = if no_switch {
        end
    } else {
        schedule.switch(life, end)
    };
    let mut total = schedule.interval(start, switch);
    if switch < end {
        let balance = (schedule.book(switch) - salvage).max(0.0);
        let share = (end - start.max(switch)) / (life - switch);
        total += balance * share;
    }
    finite(total)
}

// Smallest decimal power >= fraction, divided by fraction. Divide before
// the final factor of ten so denominators above 1e308 still work.
fn quote_scale(fraction: f64) -> Number {
    if finite(fraction)? < 0.0 {
        return Err(NUM);
    }
    let fraction = fraction.trunc();
    if fraction == 0.0 {
        return Err(DIV0);
    }
    let power = 10.0_f64.powf(fraction.log10().floor());
    let ratio = power / fraction;
    Ok(if power < fraction {
        ratio * 10.0
    } else {
        ratio
    })
}

/// Decode a fractional dollar quote, e.g. 1.02 in sixteenths is 1.125.
pub fn dollarde(amount: f64, fraction: f64) -> Number {
    finite(amount)?;
    finite(amount.trunc() + amount.fract() * quote_scale(fraction)?)
}

/// Encode a decimal dollar amount, preserving the sign of the remainder.
pub fn dollarfr(amount: f64, fraction: f64) -> Number {
    finite(amount)?;
    finite(amount.trunc() + amount.fract() / quote_scale(fraction)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(result: Number, expected: f64) {
        assert!(
            result.is_ok_and(|v| (v - expected).abs() <= 1e-10_f64.max(expected.abs() * 1e-12)),
            "expected {expected}, got {result:?}"
        );
    }

    #[test]
    fn straight_line_and_sum_of_digits() {
        close(sln(30000.0, 7500.0, 10.0), 2250.0);
        close(sln(10.0, 20.0, 2.0), -5.0);
        close(sln(-10.0, -20.0, -2.0), -5.0);
        assert_eq!(sln(1.0, 0.0, 0.0), Err("#DIV/0!"));
        close(syd(30000.0, 7500.0, 10.0, 1.0), 4090.909090909091);
        close(syd(30000.0, 7500.0, 10.0, 10.0), 409.0909090909091);
        let total = (1..=10)
            .map(|p| syd(30000.0, 7500.0, 10.0, f64::from(p)))
            .sum();
        close(total, 22500.0);
    }

    #[test]
    fn db_rounds_rate_before_month_proration() {
        close(db(1e6, 1e5, 6.0, 1.0, None), 319000.0);
        close(db(1e6, 1e5, 6.0, 1.0, Some(7.0)), 186083.33333333334);
        close(db(1e6, 1e5, 6.0, 2.0, Some(7.0)), 259639.41666666666);
        close(db(2000.0, 1999.0, 1.0, 1.0, None), 2.0);
        close(db(0.0, 0.0, 1.0, 1.0, None), 0.0);
        close(db(1000.0, 250.0, 2.0, 1.9, Some(6.5)), 250.0);
        close(db(1600.0, 100.0, 4.0, 4.01, None), 100.0);
        close(db(1600.0, 100.0, 4.0, 5.0, Some(3.0)), 65.625);
        assert_eq!(db(1600.0, 100.0, 4.0, 5.0, None), Err(NUM));
    }

    #[test]
    fn ddb_caps_charges_at_salvage() {
        close(ddb(2400.0, 300.0, 10.0, 2.0, None), 384.0);
        close(ddb(1000.0, 400.0, 4.0, 2.0, None), 100.0);
        close(ddb(1000.0, 400.0, 4.0, 3.0, None), 0.0);
        close(ddb(1000.0, 400.0, 4.0, 1.0, Some(8.0)), 600.0);
        close(ddb(1000.0, 400.0, 4.0, 2.0, Some(8.0)), 0.0);
        close(ddb(1000.0, 1100.0, 4.0, 1.0, None), 0.0);
    }

    #[test]
    fn vdb_prorates_edges_and_switches_on_the_original_schedule() {
        let amount = |a, b, disabled| vdb(1000.0, 0.0, 5.0, a, b, None, disabled);
        close(amount(0.25, 0.75, false), 200.0);
        close(amount(0.5, 1.25, false), 260.0);
        close(amount(2.5, 4.25, false), 207.0);
        close(amount(2.5, 4.25, true), 171.36);
        close(amount(4.0, 5.0, false), 108.0);
        close(amount(4.0, 5.0, true), 51.84);
        close(amount(2.0, 2.0, false), 0.0);
        close(amount(0.0, 5.0, false), 1000.0);
        close(
            vdb(2400.0, 300.0, 10.0, 0.0, 0.875, Some(1.5), false),
            315.0,
        );
        close(vdb(1000.0, 400.0, 4.0, 1.5, 3.0, None, false), 50.0);
        close(vdb(1000.0, 900.0, 0.5, 0.0, 0.25, None, false), 50.0);
        close(vdb(1000.0, 900.0, 0.5, 0.0, 0.25, None, true), 25.0);
        close(vdb(1000.0, 0.0, 1e20, 0.0, 1e20, None, false), 1000.0);
    }

    #[test]
    fn dollar_quotes_preserve_signed_remainders_and_decimal_boundaries() {
        close(dollarde(1.02, 16.0), 1.125);
        close(dollarde(-1.02, 32.0), -1.0625);
        close(dollarfr(-1.125, 16.0), -1.02);
        close(dollarfr(0.5, 8.0), 0.4);
        close(dollarfr(1.25, 128.0), 1.032);
        close(dollarde(1.02, 16.99), 1.125);
        close(dollarfr(1.125, 16.99), 1.02);
        for f in [0.0, 0.5] {
            assert_eq!(dollarde(1.02, f), Err("#DIV/0!"));
            assert_eq!(dollarfr(1.125, f), Err("#DIV/0!"));
        }
        for fraction in [1.0, 10.0, 100.0] {
            close(dollarde(1.25, fraction), 1.25);
        }
        for fraction in [2.0, 16.0, 32.0, 64.0, 128.0, 1.5e308] {
            for amount in [-12.875, -0.5, 0.0, 1.25] {
                close(
                    dollarfr(amount, fraction).and_then(|x| dollarde(x, fraction)),
                    amount,
                );
            }
        }
    }

    #[test]
    fn numeric_errors_even_for_empty_schedules() {
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(sln(x, 0.0, 1.0), Err(NUM));
            assert_eq!(sln(1.0, x, 1.0), Err(NUM));
            assert_eq!(sln(1.0, 0.0, x), Err(NUM));
        }
        for x in [-1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(syd(1.0, x, 1.0, 1.0), Err(NUM));
            assert_eq!(db(0.0, x, 1.0, 1.0, None), Err(NUM));
            assert_eq!(ddb(x, 0.0, 1.0, 1.0, None), Err(NUM));
            assert_eq!(vdb(0.0, x, 1.0, 0.0, 0.0, None, false), Err(NUM));
        }
        for x in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(ddb(1.0, 0.0, 1.0, 1.0, Some(x)), Err(NUM));
            assert_eq!(vdb(0.0, 0.0, 1.0, 0.0, 0.0, Some(x), false), Err(NUM));
        }
        for p in [0.0, 0.5, 4.01, 5.0, f64::NAN, f64::INFINITY] {
            assert_eq!(syd(1.0, 0.0, 4.0, p), Err(NUM));
            assert_eq!(ddb(1.0, 0.0, 4.0, p, None), Err(NUM));
        }
        for p in [0.0, 0.5, 6.0, f64::NAN, f64::INFINITY] {
            assert_eq!(db(1.0, 0.0, 4.0, p, Some(6.0)), Err(NUM));
        }
        for m in [0.0, 13.0, f64::NAN, f64::INFINITY] {
            assert_eq!(db(0.0, 0.0, 4.0, 1.0, Some(m)), Err(NUM));
        }
        for (a, b) in [
            (-1.0, 1.0),
            (2.0, 1.0),
            (0.0, 5.0),
            (f64::NAN, 1.0),
            (0.0, f64::INFINITY),
        ] {
            assert_eq!(vdb(1.0, 0.0, 4.0, a, b, None, false), Err(NUM));
        }
        for f in [-1.0, -0.5, f64::NAN, f64::INFINITY] {
            assert_eq!(dollarde(1.02, f), Err(NUM));
            assert_eq!(dollarfr(1.125, f), Err(NUM));
        }
        assert_eq!(dollarde(f64::INFINITY, 16.0), Err(NUM));
        assert_eq!(dollarfr(f64::NAN, 16.0), Err(NUM));
        assert_eq!(sln(f64::MAX, 0.0, 0.5), Err(NUM));
    }

    #[test]
    fn cents_round_decimal_ties_away_from_zero_on_both_sides() {
        use Precision::Cents;
        for sign in [-1.0, 1.0] {
            let tie = sign * 1.005;
            let below = sign * 1.005_f64.next_down();
            assert_eq!(verify(Ok(tie), sign * 1.01, Cents), Ok(true));
            assert_eq!(verify(Ok(sign), tie, Cents), Ok(false));
            assert_eq!(verify(Ok(below), sign, Cents), Ok(true));
            assert_eq!(verify(Ok(tie), below, Cents), Ok(false));
        }
    }

    #[test]
    fn cents_compare_both_edges_of_the_same_rounding_interval() {
        use Precision::Cents;
        for sign in [-1.0, 1.0] {
            let lower = sign * 0.005;
            let upper = sign * 0.015_f64.next_down();
            assert_eq!(verify(Ok(lower), upper, Cents), Ok(true));
            assert_eq!(verify(Ok(upper), lower, Cents), Ok(true));
            assert_eq!(verify(Ok(lower), sign * 0.015, Cents), Ok(false));
            assert_eq!(
                verify(Ok(lower), sign * 0.015_f64.next_up(), Cents),
                Ok(false)
            );
        }
    }

    #[test]
    fn verification_distinguishes_mismatch_from_numeric_error() {
        use Precision::{Cents, Full};
        let charge = syd(30000.0, 7500.0, 10.0, 1.0);
        assert_eq!(verify(charge, 4090.91, Cents), Ok(true));
        assert_eq!(verify(charge, 4090.90, Cents), Ok(false));
        assert_eq!(verify(charge, 4090.91, Full), Ok(false));
        assert_eq!(verify(dollarde(1.02, 16.0), 1.125, Full), Ok(true));
        assert_eq!(verify(dollarde(1.02, 16.0), 1.126, Full), Ok(false));
        assert_eq!(verify(Ok(0.0), 1e-10, Full), Ok(true));
        assert_eq!(verify(Ok(0.0), 2e-10, Full), Ok(false));
        assert_eq!(verify(Ok(f64::MAX), f64::MAX / 2.0, Cents), Ok(false));
        assert_eq!(verify(charge, f64::NAN, Cents), Err(NUM));
        assert_eq!(verify(Ok(f64::INFINITY), 1.0, Full), Err(NUM));
        assert_eq!(verify(sln(1.0, 0.0, 0.0), 0.0, Full), Err("#DIV/0!"));
    }
}
