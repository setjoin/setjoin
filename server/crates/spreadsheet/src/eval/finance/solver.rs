//! Root finding in x = ln(1 + rate). Scaling by gross cash flow keeps the
//! stopping criterion independent of the currency unit.

use super::{num_error, FinanceResult};

pub(super) struct Sample {
    pub value: f64,
    pub slope: f64,
    pub gross: f64,
}

impl Sample {
    fn converged(&self) -> bool {
        self.gross.is_finite()
            && self.gross > 0.0
            && self.value.abs() <= 16.0 * f64::EPSILON * self.gross
            && (self.value == 0.0 || (self.value / self.slope).abs() <= 1e-13)
    }
}

pub(super) fn solve(
    guess: f64,
    mut evaluate: impl FnMut(f64) -> FinanceResult<Sample>,
) -> FinanceResult<f64> {
    if guess <= -1.0 {
        return Err(num_error());
    }
    let min = (f64::EPSILON / 2.0).ln();
    let max = f64::MAX.ln();
    let (x, sample) = find_root(guess.ln_1p(), min, max, &mut evaluate)?;
    // A final Newton correction matters for small rates recovered from
    // rounded payments, even when bisection already met the residual bound.
    let refined = x - sample.value / sample.slope;
    if refined != x && (min..=max).contains(&refined) {
        let trial = evaluate(refined)?;
        if trial.converged() && trial.value.abs() < sample.value.abs() {
            return Ok(refined.exp_m1());
        }
    }
    Ok(x.exp_m1())
}

fn find_root(
    center: f64,
    min: f64,
    max: f64,
    evaluate: &mut impl FnMut(f64) -> FinanceResult<Sample>,
) -> FinanceResult<(f64, Sample)> {
    let mut x = center;
    // Try the caller's basin first (multiple IRRs). Bound every Newton step
    // and abandon a stalled or flat tangent for a sign-changing bracket.
    for _ in 0..16 {
        let sample = evaluate(x)?;
        let step = sample.value / sample.slope;
        if sample.converged() {
            return Ok((x, sample));
        }
        let next = x - step.clamp(-1.0, 1.0);
        if !step.is_finite() || next == x || !(min..=max).contains(&next) {
            break;
        }
        x = next;
    }

    let initial = evaluate(center)?.value;
    let mut sides = [(center, initial); 2];
    let mut radius = 0.01;
    for _ in 0..18 {
        for (side, delta) in sides.iter_mut().zip([-radius, radius]) {
            let x = (center + delta).clamp(min, max);
            if x == side.0 {
                continue;
            }
            let sample = evaluate(x)?;
            if sample.converged() {
                return Ok((x, sample));
            }
            if sample.value.is_finite()
                && side.1.is_finite()
                && sample.value.is_sign_negative() != side.1.is_sign_negative()
            {
                let mut a = side.0;
                let mut b = x;
                for _ in 0..80 {
                    let mid = a.midpoint(b);
                    let trial = evaluate(mid)?;
                    if trial.converged() {
                        return Ok((mid, trial));
                    }
                    if mid == a || mid == b || !trial.value.is_finite() {
                        break;
                    }
                    if trial.value.is_sign_negative() == side.1.is_sign_negative() {
                        a = mid;
                    } else {
                        b = mid;
                    }
                }
                return Err(num_error());
            }
            *side = (x, sample.value);
        }
        radius *= 2.0;
    }
    Err(num_error())
}
