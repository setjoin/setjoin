//! Independent X15 Stage A checks on already-resolved numeric samples.
//! No workbook parsing, cached values or calculation engine calls.
#![forbid(unsafe_code)]

/// Match the Office XLSX handoff cell budget, including for unsorted inputs.
pub const MAX_SAMPLES: usize = 8_192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatError {
    Num,
    Div0,
    NotAvailable,
}

impl StatError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Num => "#NUM!",
            Self::Div0 => "#DIV/0!",
            Self::NotAvailable => "#N/A",
        }
    }
}

pub type StatResult = Result<f64, StatError>;

/// Numeric arguments follow worksheet conventions. Pass zero for omitted
/// rank order (largest first). Any finite nonzero order ranks smallest first.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Statistic {
    VarS,
    VarP,
    StdevS,
    StdevP,
    PercentileInc(f64),
    PercentileExc(f64),
    QuartileInc(f64),
    QuartileExc(f64),
    RankEq { number: f64, order: f64 },
    RankAvg { number: f64, order: f64 },
}

impl Statistic {
    /// Recompute the expected value or worksheet error without changing the input.
    pub fn evaluate(self, samples: &[f64]) -> StatResult {
        use Statistic::*;
        if samples.len() > MAX_SAMPLES || samples.iter().any(|x| !x.is_finite()) {
            return Err(StatError::Num);
        }
        let value = match self {
            VarS | VarP | StdevS | StdevP => {
                let sample = matches!(self, VarS | StdevS);
                let stddev = matches!(self, StdevS | StdevP);
                dispersion(samples, sample, stddev)?
            }
            PercentileInc(k) => percentile(samples, k, false)?,
            PercentileExc(k) => percentile(samples, k, true)?,
            QuartileInc(q) | QuartileExc(q) => {
                if !q.is_finite() || q < 0.0 {
                    return Err(StatError::Num);
                }
                percentile(samples, q.trunc() / 4.0, matches!(self, QuartileExc(_)))?
            }
            RankEq { number, order } | RankAvg { number, order } => {
                rank(samples, number, order, matches!(self, RankAvg { .. }))?
            }
        };
        value.is_finite().then_some(value).ok_or(StatError::Num)
    }

    /// Compare with the X15 numeric tolerance and require exact error agreement.
    pub fn verify(self, samples: &[f64], observed: StatResult) -> bool {
        match (self.evaluate(samples), observed) {
            (Ok(expected), Ok(actual)) => {
                actual.is_finite() && (actual - expected).abs() <= 1e-12 * expected.abs().max(1.0)
            }
            (Err(expected), Err(actual)) => expected == actual,
            _ => false,
        }
    }
}

fn compensated_sum(values: impl Iterator<Item = f64>) -> f64 {
    let mut sum = 0.0;
    let mut correction = 0.0;
    for value in values {
        let adjusted = value - correction;
        let next = sum + adjusted;
        correction = (next - sum) - adjusted;
        sum = next;
    }
    sum
}

// VAR.S and STDEV.S use n-1. VAR.P and STDEV.P use n.
fn dispersion(samples: &[f64], sample: bool, stddev: bool) -> StatResult {
    let Some(&first) = samples.first() else {
        return Err(StatError::Div0);
    };
    if sample && samples.len() < 2 {
        return Err(StatError::Div0);
    }

    // Center before averaging to preserve small differences at large offsets.
    // Normalize before squaring so even an unrepresentable variance can
    // yield a finite standard deviation.
    let (low, high) = samples
        .iter()
        .fold((first, first), |(lo, hi), &x| (lo.min(x), hi.max(x)));
    let origin = low.midpoint(high);
    let scale = (high - origin).max(origin - low);
    if scale == 0.0 {
        return Ok(0.0);
    }
    let n = samples.len() as f64;
    let normalized = samples.iter().map(|&x| (x - origin) / scale);
    let mean = compensated_sum(normalized.clone()) / n;
    let squares = compensated_sum(normalized.map(|x| (x - mean).powi(2)));
    let variance = squares / if sample { n - 1.0 } else { n };
    Ok(if stddev {
        variance.sqrt() * scale
    } else {
        variance * scale * scale
    })
}

// QUARTILE.INC and QUARTILE.EXC share the PERCENTILE.INC and PERCENTILE.EXC positions.
fn percentile(samples: &[f64], k: f64, exclusive: bool) -> StatResult {
    if samples.is_empty() || !(0.0..=1.0).contains(&k) {
        return Err(StatError::Num);
    }
    let n = samples.len() as f64;
    let (steps, offset) = if exclusive {
        // Check k before clamping so values just outside the interval still fail.
        let denominator = n + 1.0;
        if k < 1.0 / denominator || k > n / denominator {
            return Err(StatError::Num);
        }
        (denominator, 1.0)
    } else {
        (n - 1.0, 0.0)
    };

    // Recognize exact grid fractions such as 29/100 before interpolation.
    // Even a one-ulp position error can pull in a very distant neighbor.
    let position = k.mul_add(steps, -offset).clamp(0.0, n - 1.0);
    let nearest = position.round();
    let position = if steps > 0.0 && k == (nearest + offset) / steps {
        nearest
    } else {
        position
    };
    let mut sorted = samples.to_vec();
    sorted.sort_unstable_by(f64::total_cmp);
    let &lo = sorted
        .get(position.floor() as usize)
        .ok_or(StatError::Num)?;
    let &hi = sorted.get(position.ceil() as usize).ok_or(StatError::Num)?;
    let fraction = position.fract();
    // Opposite signs can overflow hi - lo even for a finite interpolant.
    Ok(if lo < 0.0 && hi > 0.0 {
        lo * (1.0 - fraction) + hi * fraction
    } else {
        (hi - lo).mul_add(fraction, lo)
    })
}

fn rank(samples: &[f64], number: f64, order: f64, average: bool) -> StatResult {
    if !number.is_finite() || !order.is_finite() {
        return Err(StatError::Num);
    }
    let mut ahead = 0;
    let mut tied = 0;
    for &value in samples {
        if value == number {
            tied += 1;
        } else if (order == 0.0 && value > number) || (order != 0.0 && value < number) {
            ahead += 1;
        }
    }
    if tied == 0 {
        return Err(StatError::NotAvailable);
    }
    // RANK.EQ takes the first occupied position. RANK.AVG takes the midpoint.
    let first = f64::from(ahead) + 1.0;
    Ok(if average {
        first + f64::from(tied - 1) / 2.0
    } else {
        first
    })
}

#[cfg(test)]
mod tests {
    use super::{StatError::*, Statistic::*, MAX_SAMPLES};

    #[test]
    fn sample_and_population_use_different_divisors() {
        let data = [1.0, 2.0, 3.0, 4.0, 10.0];
        for (stat, expected) in [
            (VarS, 12.5),
            (VarP, 10.0),
            (StdevS, 12.5_f64.sqrt()),
            (StdevP, 10.0_f64.sqrt()),
        ] {
            assert!(stat.verify(&data, Ok(expected)), "{stat:?}");
            assert_eq!(stat.evaluate(&[7.0, 7.0]), Ok(0.0));
            assert_eq!(stat.evaluate(&[]), Err(Div0));
        }
        for stat in [VarS, StdevS] {
            assert_eq!(stat.evaluate(&[7.0]), Err(Div0));
        }
        for stat in [VarP, StdevP] {
            assert_eq!(stat.evaluate(&[7.0]), Ok(0.0));
        }
    }

    #[test]
    fn dispersion_preserves_residuals_and_rescales_after_sqrt() {
        let close = [1e16, 1e16 + 2.0];
        assert_eq!(VarS.evaluate(&close), Ok(2.0));
        assert_eq!(StdevP.evaluate(&close), Ok(1.0));
        let extremes = [-f64::MAX, f64::MAX];
        assert_eq!(VarP.evaluate(&extremes), Err(Num));
        assert_eq!(StdevS.evaluate(&extremes), Err(Num));
        assert_eq!(StdevP.evaluate(&extremes), Ok(f64::MAX));
        assert_eq!(StdevP.evaluate(&[-1e-200, 1e-200]), Ok(1e-200));
    }

    #[test]
    fn percentiles_interpolate_unsorted_samples_and_preserve_endpoints() {
        let data = [9.0, 1.0, 6.0];
        assert_eq!(PercentileInc(0.0).evaluate(&data), Ok(1.0));
        assert_eq!(PercentileInc(1.0).evaluate(&data), Ok(9.0));
        assert_eq!(PercentileInc(0.75).evaluate(&data), Ok(7.5));
        assert_eq!(PercentileExc(0.25).evaluate(&data), Ok(1.0));
        assert_eq!(PercentileExc(0.375).evaluate(&data), Ok(3.5));
        assert_eq!(PercentileExc(0.75).evaluate(&data), Ok(9.0));
        assert_eq!(PercentileInc(0.5).evaluate(&[7.0]), Ok(7.0));
        assert_eq!(PercentileExc(0.5).evaluate(&[7.0]), Ok(7.0));
        assert_eq!(PercentileInc(0.5).evaluate(&[]), Err(Num));
        assert_eq!(PercentileInc(-0.1).evaluate(&data), Err(Num));
        assert_eq!(PercentileInc(1.1).evaluate(&data), Err(Num));
        let extremes = [-f64::MAX, f64::MAX];
        assert_eq!(PercentileExc(0.5).evaluate(&extremes), Ok(0.0));
    }

    #[test]
    fn exclusive_percentiles_accept_endpoints_and_reject_adjacent_outside_values() {
        for n in [2, 3, 5, 10] {
            let data = vec![3.0; n];
            let lower = 1.0 / (n as f64 + 1.0);
            let upper = n as f64 / (n as f64 + 1.0);
            for k in [0.0, lower.next_down(), upper.next_up(), 1.0] {
                assert_eq!(PercentileExc(k).evaluate(&data), Err(Num), "n={n} k={k}");
            }
            for k in [lower, lower.next_up(), upper.next_down(), upper] {
                assert_eq!(PercentileExc(k).evaluate(&data), Ok(3.0), "n={n} k={k}");
            }
        }
    }

    #[test]
    fn exact_percentile_positions_ignore_distant_neighbors() {
        let mut data = [0.0; 101];
        data[..29].fill(-1e300);
        assert_eq!(PercentileInc(0.29).evaluate(&data), Ok(0.0));
        let data = [-1e300, 0.0, 1.0, 2.0, 3.0];
        assert_eq!(PercentileExc(1.0 / 3.0).evaluate(&data), Ok(0.0));
        assert_eq!(PercentileExc(2.0 / 3.0).evaluate(&[-1e300, 0.0]), Ok(0.0));
    }

    #[test]
    fn quartiles_truncate_and_apply_the_corresponding_percentile_bounds() {
        let data = [4.0, 2.0, 9.0, 8.0];
        assert_eq!(QuartileInc(0.0).evaluate(&data), Ok(2.0));
        assert_eq!(QuartileInc(1.0).evaluate(&data), Ok(3.5));
        assert_eq!(QuartileInc(4.0).evaluate(&data), Ok(9.0));
        assert_eq!(QuartileInc(-0.5).evaluate(&data), Err(Num));
        assert_eq!(QuartileInc(5.0).evaluate(&data), Err(Num));
        assert_eq!(QuartileExc(1.9).evaluate(&data), Ok(2.5));
        assert_eq!(QuartileExc(2.0).evaluate(&data), Ok(6.0));
        assert_eq!(QuartileExc(3.0).evaluate(&data), Ok(8.75));
        let data = [1.0, 2.0, 3.0];
        assert_eq!(QuartileExc(1.0).evaluate(&data), Ok(1.0));
        assert_eq!(QuartileExc(3.0).evaluate(&data), Ok(3.0));
        for q in [0.0, 4.0] {
            assert_eq!(QuartileExc(q).evaluate(&data), Err(Num));
        }
    }

    #[test]
    fn ties_share_first_or_average_rank_and_consume_positions() {
        let data = [4.0, 9.0, 4.0, 1.0, 6.0];
        for (order, first) in [(0.0, 3.0), (-2.0, 2.0), (0.5, 2.0)] {
            let eq = RankEq { number: 4.0, order };
            let avg = RankAvg { number: 4.0, order };
            assert_eq!(eq.evaluate(&data), Ok(first));
            assert_eq!(avg.evaluate(&data), Ok(first + 0.5));
        }
        let eq = RankEq {
            number: 1.0,
            order: 0.0,
        };
        assert_eq!(eq.evaluate(&data), Ok(5.0));
        assert_eq!(eq.evaluate(&[2.0, 3.0]), Err(NotAvailable));
        let avg = RankAvg {
            number: 0.0,
            order: 0.0,
        };
        assert_eq!(avg.evaluate(&[-0.0, 0.0, 0.0]), Ok(2.0));
        assert_eq!(avg.evaluate(&data), Err(NotAvailable));
    }

    #[test]
    fn non_finite_samples_and_arguments_are_numeric_errors() {
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let rank = RankEq {
                number: 1.0,
                order: 0.0,
            };
            for stat in [VarS, StdevP, PercentileInc(0.5), QuartileExc(2.0), rank] {
                assert_eq!(stat.evaluate(&[1.0, x]), Err(Num));
            }
            for stat in [
                PercentileInc(x),
                PercentileExc(x),
                QuartileInc(x),
                QuartileExc(x),
                RankEq {
                    number: x,
                    order: 0.0,
                },
                RankAvg {
                    number: 1.0,
                    order: x,
                },
            ] {
                assert_eq!(stat.evaluate(&[1.0, 2.0]), Err(Num));
            }
            assert!(!VarP.verify(&[1.0], Ok(x)));
        }
    }

    #[test]
    fn cap_applies_before_sorting_or_accumulation() {
        let mut data = vec![1.0; MAX_SAMPLES];
        let rank = RankEq {
            number: 1.0,
            order: 0.0,
        };
        let stats = [VarS, PercentileInc(0.5), QuartileExc(1.0), rank];
        for stat in stats {
            assert!(stat.evaluate(&data).is_ok());
        }
        data.push(1.0);
        for stat in stats {
            assert_eq!(stat.evaluate(&data), Err(Num));
        }
    }

    #[test]
    fn verification_distinguishes_values_and_exact_worksheet_errors() {
        assert_eq!(Div0.as_str(), "#DIV/0!");
        assert_eq!(Num.as_str(), "#NUM!");
        assert_eq!(NotAvailable.as_str(), "#N/A");
        assert!(VarS.verify(&[1.0], Err(Div0)));
        assert!(!VarS.verify(&[1.0], Err(Num)));
        assert!(!VarS.verify(&[1.0], Ok(0.0)));
        assert!(!VarP.verify(&[1.0], Err(Div0)));
        assert!(VarP.verify(&[0.0, 2.0], Ok(1.0 + 1e-13)));
        assert!(!VarP.verify(&[0.0, 2.0], Ok(1.0 + 1e-10)));
    }
}
