//! Independent X21 checks on numeric worksheet arguments. Only calendar conversion
//! is shared with the spreadsheet engine. No workbook evaluation or cached values.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::{DateSystem, ExcelDate};

const NUM: &str = "#NUM!";
const VALUE: &str = "#VALUE!";
type Calc<T> = Result<T, &'static str>;

fn finite(x: f64) -> Calc<f64> {
    x.is_finite().then_some(x).ok_or(NUM)
}

/// Recompute a security function in worksheet argument order. Dates are whole
/// workbook serials, rates are decimals and prices are per 100 face value.
/// Basis defaults to US 30/360. Supply explicit par for ACCRINT (normally 1000)
/// and optionally its calculation method as 0 or 1 after basis (default 1).
pub fn evaluate(name: &str, args: &[f64], system: DateSystem) -> Calc<f64> {
    if name.len() > 9 {
        return Err("#NAME?");
    }
    if args.len() > 8 {
        return Err(VALUE);
    }
    if args.iter().any(|x| !x.is_finite()) {
        return Err(NUM);
    }
    let date = |serial: f64| {
        if serial < 0.0 || serial.fract() != 0.0 {
            return Err(NUM);
        }
        let offset = if system == DateSystem::Excel1904 {
            1462.0
        } else {
            0.0
        };
        Day::new(ExcelDate::from_serial(serial + offset).map_err(|_| NUM)?)
    };
    let interval = |start, end| {
        let (a, b) = (date(start)?, date(end)?);
        (a.serial < b.serial).then_some((a, b)).ok_or(NUM)
    };
    let name = name.to_ascii_uppercase();
    match name.as_str() {
        "PRICE" | "YIELD" => {
            let &[s, m, rate, quote, redemption, freq, ref rest @ ..] = args else {
                return Err(VALUE);
            };
            let (settlement, maturity) = interval(s, m)?;
            let schedule = Schedule::new(maturity, freq, Basis::parse(rest)?)?;
            let bond = schedule.bond(settlement, rate, redemption)?;
            if name == "YIELD" {
                bond.solve(quote)
            } else {
                bond.price_and_slope(quote).map(|(price, _)| price)
            }
        }
        "DURATION" | "MDURATION" => {
            let &[s, m, rate, yld, freq, ref rest @ ..] = args else {
                return Err(VALUE);
            };
            let (settlement, maturity) = interval(s, m)?;
            let schedule = Schedule::new(maturity, freq, Basis::parse(rest)?)?;
            schedule
                .bond(settlement, rate, 100.0)?
                .duration(yld, name == "MDURATION")
        }
        "ACCRINT" => {
            let &[issue, first, settlement, rate, par, freq, ref rest @ ..] = args else {
                return Err(VALUE);
            };
            let (issue, settlement) = interval(issue, settlement)?;
            let first = date(first)?;
            if issue.serial >= first.serial || rate <= 0.0 || par <= 0.0 {
                return Err(NUM);
            }
            let (basis, from_issue) = match rest {
                &[basis, method] if matches!(method, 0.0 | 1.0) => {
                    (Basis::parse(&[basis])?, method == 1.0)
                }
                [_, _] => return Err(NUM),
                _ => (Basis::parse(rest)?, true),
            };
            let schedule = Schedule::new(first, freq, basis)?;
            let start = if !from_issue && settlement.serial > first.serial {
                first
            } else {
                issue
            };
            finite(par * rate * schedule.accrual_years(start, settlement)?)
        }
        "DISC" | "INTRATE" | "RECEIVED" => {
            let &[s, m, amount, term, ref rest @ ..] = args else {
                return Err(VALUE);
            };
            let (settlement, maturity) = interval(s, m)?;
            let years = Basis::parse(rest)?.years(settlement, maturity);
            if amount <= 0.0 || term <= 0.0 {
                return Err(NUM);
            }
            match name.as_str() {
                "DISC" if years > 0.0 => finite((term - amount) / term / years),
                "INTRATE" if years > 0.0 => finite((term - amount) / amount / years),
                "RECEIVED" if term * years < 1.0 => finite(amount / (1.0 - term * years)),
                _ => Err(NUM),
            }
        }
        _ => Err("#NAME?"),
    }
}

/// Compare a supplied numeric result using the X21 reference tolerance.
/// Invalid inputs and failed solves propagate their worksheet errors.
pub fn verify(name: &str, args: &[f64], system: DateSystem, observed: f64) -> Calc<bool> {
    let expected = evaluate(name, args, system)?;
    Ok((finite(observed)? - expected).abs() <= 1e-10 * expected.abs().max(1.0))
}

#[derive(Clone, Copy)]
struct Day {
    serial: i32,
    year: i32,
    month: i32,
    day: i32,
}

fn leap(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn month_end(year: i32, month: i32) -> i32 {
    match month {
        2 => 28 + i32::from(leap(year)),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl Day {
    fn new(date: ExcelDate) -> Calc<Self> {
        // Validating first excludes serial 60 and bounds all month and day
        // arithmetic below to the calendar years 1900..=9999.
        let (year, month, day) = date.to_ymd().ok_or(NUM)?;
        Ok(Self {
            serial: date.serial() as i32,
            year,
            month: month as i32,
            day: day as i32,
        })
    }

    fn months(self) -> i32 {
        self.year * 12 + self.month - 1
    }

    fn is_last(self) -> bool {
        self.day == month_end(self.year, self.month)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Basis {
    Us,
    Actual,
    Actual360,
    Actual365,
    European,
}

impl Basis {
    fn parse(args: &[f64]) -> Calc<Self> {
        match args {
            [] | [0.0] => Ok(Self::Us),
            [1.0] => Ok(Self::Actual),
            [2.0] => Ok(Self::Actual360),
            [3.0] => Ok(Self::Actual365),
            [4.0] => Ok(Self::European),
            [_] => Err(NUM),
            _ => Err(VALUE),
        }
    }

    fn days(self, a: Day, b: Day) -> f64 {
        let (start, end) = match self {
            Self::Us => {
                let feb = a.month == 2 && a.is_last();
                let start = if feb || a.day == 31 { 30 } else { a.day };
                let adjust = (start == 30 && b.day == 31) || (feb && b.month == 2 && b.is_last());
                (start, if adjust { 30 } else { b.day })
            }
            Self::European => (a.day.min(30), b.day.min(30)),
            _ => return f64::from(b.serial - a.serial),
        };
        f64::from(30 * (b.months() - a.months()) + end - start)
    }

    // Unscheduled securities use YEARFRAC. For longer ACT/ACT spans use
    // the mean length of the calendar years touched, including both ends.
    fn years(self, a: Day, b: Day) -> f64 {
        let denominator = match self {
            Self::Actual if (b.year, b.month, b.day) > (a.year + 1, a.month, a.day) => {
                let leaps = |y: i32| y / 4 - y / 100 + y / 400;
                365.0
                    + f64::from(leaps(b.year) - leaps(a.year - 1)) / f64::from(b.year - a.year + 1)
            }
            Self::Actual => {
                let has_leap = if a.year == b.year {
                    leap(a.year)
                } else {
                    (leap(a.year) && a.month <= 2) || (leap(b.year) && (b.month, b.day) >= (2, 29))
                };
                if has_leap {
                    366.0
                } else {
                    365.0
                }
            }
            Self::Actual365 => 365.0,
            _ => 360.0,
        };
        self.days(a, b) / denominator
    }
}

struct Schedule {
    anchor: Day,
    frequency: f64,
    step: i32,
    basis: Basis,
}

impl Schedule {
    fn new(anchor: Day, frequency: f64, basis: Basis) -> Calc<Self> {
        let step = match frequency {
            1.0 => 12,
            2.0 => 6,
            4.0 => 3,
            _ => return Err(NUM),
        };
        Ok(Self {
            anchor,
            frequency,
            step,
            basis,
        })
    }

    // Derive every date from the original anchor. A short February must
    // neither shift later coupons nor turn an August 30 anchor into EOM.
    fn coupon(&self, index: i32) -> Calc<Day> {
        let months = self.anchor.months() + index * self.step;
        let (year, month) = (months / 12, months % 12 + 1);
        let last = month_end(year, month);
        let day = if self.anchor.is_last() {
            last
        } else {
            self.anchor.day.min(last)
        };
        Day::new(ExcelDate::from_ymd(year, month as u32, day as u32).map_err(|_| NUM)?)
    }

    fn preceding(&self, date: Day) -> Calc<i32> {
        let index = (date.months() - self.anchor.months()).div_euclid(self.step);
        Ok(index - i32::from(self.coupon(index)?.serial > date.serial))
    }

    fn accrual_years(&self, start: Day, end: Day) -> Calc<f64> {
        if self.basis != Basis::Actual {
            return Ok(self.basis.years(start, end));
        }
        // Only the two partial periods need individual denominators.
        let first = self.preceding(start)?;
        let last = self.preceding(end)?;
        let next = self.coupon(first + 1)?;
        let mut periods = f64::from(end.serial.min(next.serial) - start.serial)
            / f64::from(next.serial - self.coupon(first)?.serial);
        if last > first {
            periods += f64::from(last - first - 1);
            let previous = self.coupon(last)?;
            if end.serial > previous.serial {
                periods += f64::from(end.serial - previous.serial)
                    / f64::from(self.coupon(last + 1)?.serial - previous.serial);
            }
        }
        Ok(periods / self.frequency)
    }

    fn bond(&self, settlement: Day, rate: f64, redemption: f64) -> Calc<Bond> {
        if rate < 0.0 || redemption <= 0.0 {
            return Err(NUM);
        }
        let index = self.preceding(settlement)?;
        let previous = self.coupon(index)?;
        let next = self.coupon(index + 1)?;
        let length = match self.basis {
            Basis::Actual => self.basis.days(previous, next),
            Basis::Actual365 => 365.0 / self.frequency,
            _ => 360.0 / self.frequency,
        };
        let coupon = finite(rate * (100.0 / self.frequency))?;
        // At month ends the two legs need not sum to the nominal length.
        Ok(Bond {
            frequency: self.frequency,
            count: -index,
            first: self.basis.days(settlement, next) / length,
            accrued: finite(coupon * (self.basis.days(previous, settlement) / length))?,
            coupon,
            redemption,
        })
    }
}

struct Bond {
    frequency: f64,
    count: i32,
    first: f64, // periods from settlement to the next coupon
    accrued: f64,
    coupon: f64,
    redemption: f64,
}

impl Bond {
    // Roll back from maturity to the first payment, accumulating both PV
    // and period-weighted PV. Each step adds one period to all later flows.
    // The Excel calendar and quarterly limit bound this to 32,400 payments.
    fn cash_flows(&self, rate: f64) -> (f64, f64) {
        // Sum undiscounted coupons directly, so accumulated rounding cannot
        // lower the zero-yield price used to admit a target.
        if rate == 0.0 {
            let coupons = f64::from(self.count) * self.coupon;
            let weighted = f64::from(self.count - 1) * (self.redemption + coupons / 2.0);
            return (self.redemption + coupons, weighted);
        }
        let base = 1.0 + rate;
        let mut value = self.redemption + self.coupon;
        let mut weighted = 0.0;
        for _ in 1..self.count {
            weighted = (weighted + value) / base;
            value = self.coupon + value / base;
        }
        (value, weighted)
    }

    fn price_and_slope(&self, yld: f64) -> Calc<(f64, f64)> {
        if yld < 0.0 || !yld.is_finite() {
            return Err(NUM);
        }
        let r = yld / self.frequency;
        let (dirty, slope) = if self.count == 1 {
            // The last payment is discounted at simple interest.
            let denominator = finite(1.0 + self.first * r)?;
            let dirty = (self.redemption + self.coupon) / denominator;
            (dirty, -dirty * self.first / denominator / self.frequency)
        } else {
            let base = 1.0 + r;
            let (value, weighted) = self.cash_flows(r);
            let discount = (-self.first * r.ln_1p()).exp();
            let slope = -(weighted + self.first * value) * discount / base / self.frequency;
            (value * discount, slope)
        };
        Ok((finite(dirty - self.accrued)?, slope))
    }

    fn duration(&self, yld: f64, modified: bool) -> Calc<f64> {
        if yld < 0.0 {
            return Err(NUM);
        }
        let r = yld / self.frequency;
        // The common first discount cancels. A zero coupon has just one
        // payment even if the discounted principal would underflow.
        let periods = if self.coupon == 0.0 {
            self.first + f64::from(self.count - 1)
        } else {
            let (value, weighted) = self.cash_flows(r);
            self.first + weighted / value
        };
        let years = periods / self.frequency;
        finite(if modified { years / (1.0 + r) } else { years })
    }

    fn solve(&self, target: f64) -> Calc<f64> {
        if target <= 0.0 || (self.count == 1 && self.first == 0.0) {
            return Err(NUM);
        }
        // Nonnegative yields and positive redemption make price decreasing.
        let maximum = self.price_and_slope(0.0)?.0;
        if target > maximum {
            return Err(NUM);
        }
        if target == maximum {
            return Ok(0.0);
        }
        let (mut low, mut high) = (0.0, 1.0);
        for _ in 0..64 {
            let price = self.price_and_slope(high)?.0;
            if price == target {
                return Ok(high);
            }
            if price < target {
                return self.refine(target, low, high);
            }
            low = high;
            high *= 2.0;
        }
        Err(NUM)
    }

    fn refine(&self, target: f64, mut low: f64, mut high: f64) -> Calc<f64> {
        let mut yld = low + (high - low) / 2.0;
        let mut best = None;
        let mut residual = f64::INFINITY;
        for iteration in 0..100 {
            let (price, slope) = self.price_and_slope(yld)?;
            let error = price - target;
            if error.abs() <= target * 1e-14 {
                return Ok(yld);
            }
            if error.abs() < residual {
                residual = error.abs();
                best = Some(yld);
            }
            if error > 0.0 {
                low = yld;
            } else {
                high = yld;
            }
            // Force a bisection every other step so even a long series of
            // tiny Newton steps cannot stall contraction of the bracket.
            let newton = yld - error / slope;
            yld = if iteration % 2 == 0
                && slope.is_finite()
                && slope < 0.0
                && low < newton
                && newton < high
            {
                newton
            } else {
                low + (high - low) / 2.0
            };
            if yld == low || yld == high {
                break;
            }
        }
        // A narrow bracket alone does not prove convergence.
        best.filter(|_| residual <= target * 1e-13).ok_or(NUM)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DateSystem::{Excel1900, Excel1904};

    fn check(name: &str, args: &[f64], expected: f64) {
        let actual = evaluate(name, args, Excel1900).unwrap();
        assert!(
            (actual - expected).abs() <= 1e-10 * expected.abs().max(1.0),
            "{name}{args:?}: got {actual}, expected {expected}"
        );
    }

    #[test]
    fn reference_quotes_and_cache_comparison() {
        // Unrounded cash flows from the X21 Microsoft Support examples.
        let args = [39493., 43054., 0.0575, 0.065, 100., 2.];
        let price = 94.63436162132213;
        check("PRICE", &args, price);
        check("YIELD", &[39493., 43054., 0.0575, price, 100., 2.], 0.065);
        let duration = [39448., 42370., 0.08, 0.09, 2., 1.];
        check("DURATION", &duration, 5.993774955545185);
        check("MDURATION", &duration, 5.735669813918838);
        assert_eq!(verify("price", &args, Excel1900, price), Ok(true));
        assert_eq!(verify("PRICE", &args, Excel1900, 94.63), Ok(false));
        assert_eq!(verify("PRICE", &args, Excel1900, f64::NAN), Err(NUM));
        let shifted = [39493. - 1462., 43054. - 1462., 0.0575, 0.065, 100., 2.];
        assert_eq!(verify("PRICE", &shifted, Excel1904, price), Ok(true));
    }

    #[test]
    fn yield_reprices_and_modified_duration_scales_for_every_schedule() {
        // Independently discount each scheduled payment from 2020-04-01
        // through 2022-01-01. Columns are the five day-count bases.
        let yields = [
            (
                1.,
                [
                    0.077133659125458,
                    0.077121895684486,
                    0.076375989697748,
                    0.076998484894875,
                    0.077133659125458,
                ],
            ),
            (
                2.,
                [
                    0.077009037933764,
                    0.077009037933764,
                    0.076772948040248,
                    0.077067380503817,
                    0.077009037933764,
                ],
            ),
            (
                4.,
                [
                    0.076946476904653,
                    0.076946476904653,
                    0.076817713755818,
                    0.076978293207165,
                    0.076946476904653,
                ],
            ),
        ];
        for (freq, expected) in yields {
            for (basis, expected_yield) in (0..=4).zip(expected) {
                let basis = f64::from(basis);
                let mut args = [43922., 44562., 0.06, 97.25, 100., freq, basis];
                let yld = evaluate("YIELD", &args, Excel1900).unwrap();
                assert!((yld - expected_yield).abs() <= 1e-12);
                args[3] = yld;
                let price = evaluate("PRICE", &args, Excel1900).unwrap();
                assert!((price - 97.25).abs() <= 97.25 * 1e-13);
                let duration_args = [43922., 44562., 0.06, yld, freq, basis];
                let years = evaluate("DURATION", &duration_args, Excel1900).unwrap();
                check("MDURATION", &duration_args, years / (1.0 + yld / freq));
            }
        }
    }

    #[test]
    fn last_payment_zero_coupons_and_zero_yield() {
        check(
            "PRICE",
            &[43922., 44013., 0.06, 0.04, 100., 2.],
            103.0 / 1.01 - 1.5,
        );
        check(
            "YIELD",
            &[43922., 44013., 0.06, 103.0 / 2.25 - 1.5, 100., 2.],
            5.0,
        );
        check("YIELD", &[43922., 44013., 0., 98., 98., 2.], 0.);
        check("PRICE", &[43831., 44197., 0.06, 0., 100., 2.], 106.);
        check("DURATION", &[367., 44197., 0., 20., 4., 1.], 120.);
    }

    #[test]
    fn february_anchor_and_zero_day_month_end() {
        // 2020-04-01 to 2021-02-28 with a 2020-08-31 coupon.
        let discount = 1.02_f64.powf(152.0 / 184.0);
        check(
            "PRICE",
            &[43922., 44255., 0.06, 0.04, 100., 2., 1.],
            (3.0 + 103.0 / 1.02) / discount - 3.0 * 32.0 / 184.0,
        );
        // 30E/360 gives zero remaining days and 182 accrued, not 180.
        let price = 103.0 - 3.0 * 182.0 / 180.0;
        check("PRICE", &[44438., 44439., 0.06, 0.04, 100., 2., 4.], price);
        check("DURATION", &[44438., 44439., 0.06, 0.04, 2., 4.], 0.);
        assert_eq!(
            evaluate(
                "YIELD",
                &[44438., 44439., 0.06, price, 100., 2., 4.],
                Excel1900
            ),
            Err(NUM)
        );
        for basis in [0., 4.] {
            let args = [44073., 44074., 99., 0.04, basis];
            check("RECEIVED", &args, 99.);
            for name in ["DISC", "INTRATE"] {
                assert_eq!(evaluate(name, &args, Excel1900), Err(NUM));
            }
        }
    }

    #[test]
    fn accrual_splits_actual_periods_and_respects_first_interest() {
        check(
            "ACCRINT",
            &[43921., 44074., 44104., 0.06, 1000., 2., 1.],
            30.0 * (153.0 / 184.0 + 30.0 / 181.0),
        );
        check("ACCRINT", &[43831., 44013., 44197., 0.06, 1000., 2.], 60.);
        check(
            "ACCRINT",
            &[43831., 44013., 44197., 0.06, 1000., 2., 0., 0.],
            30.,
        );
        check(
            "ACCRINT",
            &[43831., 44013., 43922., 0.06, 1000., 2., 0., 0.],
            15.,
        );
        for (basis, days, year) in [
            (0., 30., 360.),
            (2., 31., 360.),
            (3., 31., 365.),
            (4., 31., 360.),
        ] {
            check(
                "ACCRINT",
                &[43890., 44074., 43921., 0.06, 1000., 2., basis],
                60. * days / year,
            );
        }
    }

    #[test]
    fn accrint_rejects_zero_rate() {
        let args = [43831., 44013., 44197., 0.0, 1000., 2.];
        assert_eq!(evaluate("ACCRINT", &args, Excel1900), Err(NUM));
    }

    #[test]
    fn discount_rates_use_the_correct_principal_and_annual_fraction() {
        for (basis, years) in [
            (0., 0.25),
            (1., 91. / 366.),
            (2., 91. / 360.),
            (3., 91. / 365.),
            (4., 0.25),
        ] {
            let args = [43831., 43922., 99., 100., basis];
            check("DISC", &args, 1. / 100. / years);
            check("INTRATE", &args, 1. / 99. / years);
            check(
                "RECEIVED",
                &[43831., 43922., 99., 0.01 / years, basis],
                100.,
            );
        }
        check(
            "DISC",
            &[43831., 44562., 99., 100., 1.],
            0.01 * (365. + 1. / 3.) / 731.,
        );
        check("INTRATE", &[43831., 43922., 101., 100.], -4.0 / 101.);
    }

    #[test]
    fn invalid_arguments_are_never_repaired() {
        for freq in [-1., 0., 1.5, 3., 5.] {
            assert_eq!(
                evaluate(
                    "PRICE",
                    &[43922., 44013., 0.06, 0.04, 100., freq],
                    Excel1900
                ),
                Err(NUM)
            );
        }
        for basis in [-1., -0.5, 1.5, 4.1, 5.] {
            assert_eq!(
                evaluate(
                    "DURATION",
                    &[43922., 44013., 0.06, 0.04, 2., basis],
                    Excel1900
                ),
                Err(NUM)
            );
        }
        for args in [
            [44013., 44013., 0.06, 0.04, 100., 2.],
            [44014., 44013., 0.06, 0.04, 100., 2.],
            [43922.5, 44013., 0.06, 0.04, 100., 2.],
            [60., 44013., 0.06, 0.04, 100., 2.],
            [43922., 2958466., 0.06, 0.04, 100., 2.],
            [43922., 44013., -0.01, 0.04, 100., 2.],
            [43922., 44013., 0.06, -0.01, 100., 2.],
            [43922., 44013., 0.06, 0.04, 0., 2.],
            [43922., 44013., f64::MAX, 0.04, 100., 2.],
            [43922., 44013., 0.06, f64::INFINITY, 100., 2.],
        ] {
            assert_eq!(evaluate("PRICE", &args, Excel1900), Err(NUM));
        }
        assert_eq!(
            evaluate(
                "ACCRINT",
                &[43831., 43831., 43922., 0.06, 1000., 2.],
                Excel1900
            ),
            Err(NUM)
        );
        assert_eq!(
            evaluate(
                "ACCRINT",
                &[43831., 44013., 43922., 0.06, 0., 2.],
                Excel1900
            ),
            Err(NUM)
        );
        assert_eq!(
            evaluate("RECEIVED", &[43831., 43922., 99., 4.], Excel1900),
            Err(NUM)
        );
        assert_eq!(
            evaluate("INTRATE", &[43831., 43922., 0., 100.], Excel1900),
            Err(NUM)
        );
        assert_eq!(
            evaluate("DISC", &[43831., 43922., 99., 0.], Excel1900),
            Err(NUM)
        );
        assert_eq!(evaluate("PRICE", &[], Excel1900), Err(VALUE));
        assert_eq!(evaluate("OTHER", &[], Excel1900), Err("#NAME?"));
    }

    #[test]
    fn impossible_unbracketed_and_unconverged_yields_fail() {
        for price in [0., -1., 101., 1e-200] {
            assert_eq!(
                evaluate("YIELD", &[43922., 44013., 0., price, 100., 2.], Excel1900),
                Err(NUM)
            );
        }
        // A bracket exists, but subtracting 1.5 accrued from the dirty
        // price cannot represent this tiny positive target to tolerance.
        assert_eq!(
            evaluate("YIELD", &[43922., 44013., 0.06, 1e-20, 100., 2.], Excel1900),
            Err(NUM)
        );
    }
}
