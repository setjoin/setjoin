//! Prices per 100 face value and the inverse on nonnegative yields.
use super::calendar::{Day, Period, Schedule};
use super::{num_error, Calc, EvalContext};

pub(super) struct Flows {
    frequency: f64,
    // First payment in coupon periods from settlement, then annual frequency.
    time: f64,
    count: i32,
    first: f64,
    coupon: f64,
    redemption: f64,
    accrued: f64,
    simple: bool,
}

impl Flows {
    pub(super) fn regular(s: &Schedule, p: Period, rate: f64, redemption: f64) -> Self {
        let coupon = 100.0 * rate / s.frequency;
        Self {
            frequency: s.frequency,
            time: p.to_next / p.length,
            count: p.remaining,
            first: coupon,
            coupon,
            redemption,
            accrued: coupon * p.accrued / p.length,
            simple: p.remaining == 1,
        }
    }

    pub(super) fn odd_first(
        s: &Schedule,
        issue: Day,
        settlement: Day,
        first: Day,
        rate: f64,
        redemption: f64,
    ) -> Calc<Self> {
        if issue >= settlement || settlement >= first {
            return Err(num_error());
        }
        let count = s.count_from(first)?;
        let period = s.period(settlement)?;
        // Discount by whole quasi-coupons after the next date plus DSC/E.
        let time = f64::from(period.remaining - count) + period.to_next / period.length;
        let coupon = 100.0 * rate / s.frequency;
        Ok(Self {
            frequency: s.frequency,
            time,
            count,
            first: coupon * s.accrual_units(issue, first)?,
            coupon,
            redemption,
            accrued: coupon * s.accrual_units(issue, settlement)?,
            simple: false,
        })
    }

    pub(super) fn odd_last(
        s: &Schedule,
        last: Day,
        settlement: Day,
        maturity: Day,
        rate: f64,
        redemption: f64,
    ) -> Calc<Self> {
        if last >= settlement {
            return Err(num_error());
        }
        let coupon = 100.0 * rate / s.frequency;
        Ok(Self {
            frequency: s.frequency,
            time: s.accrual_units(settlement, maturity)?,
            count: 1,
            first: coupon * s.accrual_units(last, maturity)?,
            coupon,
            redemption,
            accrued: coupon * s.accrual_units(last, settlement)?,
            simple: true,
        })
    }

    fn price(&self, yld: f64) -> Calc<f64> {
        let r = yld / self.frequency;
        let dirty = if self.simple {
            (self.redemption + self.first) / (1.0 + self.time * r)
        } else {
            // Value all payments at the first payment date. exp_m1 and
            // ln_1p preserve the annuity factor for very small yields.
            let log = r.ln_1p();
            let n = f64::from(self.count - 1);
            let annuity = if r == 0.0 {
                n
            } else {
                -(-n * log).exp_m1() / r
            };
            (self.first + self.coupon * annuity + self.redemption * (-n * log).exp())
                * (-self.time * log).exp()
        };
        let clean = dirty - self.accrued;
        clean.is_finite().then_some(clean).ok_or_else(num_error)
    }

    pub(super) fn quote(&self, input: f64, solve: bool, ctx: &mut EvalContext<'_>) -> Calc<f64> {
        if self.redemption <= 0.0 || self.coupon < 0.0 || input < 0.0 || self.time < 0.0 {
            return Err(num_error());
        }
        if !solve {
            return self.price(input);
        }
        if input == 0.0 || (self.time <= 0.0 && self.count == 1) {
            return Err(num_error());
        }

        // Positive cash flows make price monotone. Never extrapolate
        // through zero yield or accept a narrow bracket without repricing.
        let maximum = self.price(0.0)?;
        if input == maximum {
            return Ok(0.0);
        }
        if input > maximum {
            return Err(num_error());
        }
        let mut low = 0.0;
        let mut high = 1.0;
        for _ in 0..64 {
            if !ctx.charge(1) {
                return Err(num_error());
            }
            let price = self.price(high)?;
            if price == input {
                return Ok(high);
            }
            if price < input {
                return self.bisect(low, high, input, ctx);
            }
            low = high;
            high *= 2.0;
        }
        Err(num_error())
    }

    fn bisect(
        &self,
        mut low: f64,
        mut high: f64,
        target: f64,
        ctx: &mut EvalContext<'_>,
    ) -> Calc<f64> {
        // Prefer exact repricing. At adjacent floats retain the closer
        // endpoint only if it meets the relative price tolerance.
        let mut best = None;
        let mut residual = f64::INFINITY;
        for _ in 0..100 {
            if !ctx.charge(1) {
                return Err(num_error());
            }
            let mid = low + (high - low) / 2.0;
            let price = self.price(mid)?;
            if price == target {
                return Ok(mid);
            }
            let error = (price - target).abs();
            if error < residual {
                residual = error;
                best = Some(mid);
            }
            if mid == low || mid == high {
                break;
            }
            if price < target {
                high = mid;
            } else {
                low = mid;
            }
        }
        best.filter(|_| residual <= target * 1e-13)
            .ok_or_else(num_error)
    }

    pub(super) fn duration(
        &self,
        yld: f64,
        modified: bool,
        ctx: &mut EvalContext<'_>,
    ) -> Calc<f64> {
        if self.coupon < 0.0 || yld < 0.0 || self.time < 0.0 || !ctx.charge(self.count as usize) {
            return Err(num_error());
        }
        // The first discount factor cancels out of the weighted average.
        let base = 1.0 + yld / self.frequency;
        if self.coupon == 0.0 {
            // The principal is the sole payment even when its PV underflows.
            let years = (self.time + f64::from(self.count - 1)) / self.frequency;
            return Ok(if modified { years / base } else { years });
        }
        let mut discount = 1.0;
        let mut total = 0.0;
        let mut weighted = 0.0;
        for k in 0..self.count {
            let pv = self.coupon * discount;
            total += pv;
            weighted += f64::from(k) * pv;
            if k + 1 < self.count {
                discount /= base;
            }
        }
        let principal = self.redemption * discount;
        total += principal;
        weighted += f64::from(self.count - 1) * principal;
        let duration = (self.time + weighted / total) / self.frequency;
        Ok(if modified { duration / base } else { duration })
    }
}
