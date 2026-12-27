//! Validate an explicit numeric chart axis and its series before rendering.
//! Pass raw values before filtering or clipping so invalid points cannot disappear.
//! Bounds and points are in data units. The step is in axis units, so a step of
//! one on a base-ten log axis advances from 1 to 10 to 100.

#![forbid(unsafe_code)]

pub use crate::chart_series_plan::AxisBounds;
use crate::charts::{MAX_POINTS, MAX_SERIES};
use crate::{Error, Result};

/// Includes the first tick at the lower bound.
pub const MAX_TICKS: u32 = 4096;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AxisScale {
    Linear,
    /// Excel accepts log bases from 2 through 1000, inclusive.
    Logarithmic {
        base: f64,
    },
}

impl AxisScale {
    fn check_value(self, value: f64) -> Result<f64> {
        if !value.is_finite() {
            return Err(Error::Invalid("non-finite chart value".into()));
        }
        // Excel and flush-to-zero renderers can turn subnormals into zero.
        if matches!(self, Self::Logarithmic { .. }) && value < f64::MIN_POSITIVE {
            return Err(Error::Invalid(
                "log axis requires a positive normal value".into(),
            ));
        }
        Ok(if value == 0.0 { 0.0 } else { value })
    }

    fn project(self, value: f64) -> f64 {
        match self {
            Self::Linear => value,
            Self::Logarithmic { base: 10.0 } => value.log10(),
            Self::Logarithmic { base: 2.0 } => value.log2(),
            Self::Logarithmic { base } => value.log(base),
        }
    }
}

/// Checked bounds and a fixed iteration budget for a single value axis.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ValidatedAxis {
    scale: AxisScale,
    bounds: AxisBounds,
    tick_count: u32,
}

impl ValidatedAxis {
    pub fn new(scale: AxisScale, bounds: AxisBounds) -> Result<Self> {
        if let AxisScale::Logarithmic { base } = scale {
            if !(2.0..=1000.0).contains(&base) {
                return Err(Error::Invalid("chart log base outside 2..=1000".into()));
            }
        }
        let min = scale.check_value(bounds.min)?;
        let max = scale.check_value(bounds.max)?;
        let step = bounds.step;
        if min >= max || !(max - min).is_normal() {
            return Err(Error::Invalid("invalid chart axis span".into()));
        }
        if !step.is_normal() || step <= 0.0 {
            return Err(Error::Invalid("invalid chart tick interval".into()));
        }

        // Different positive values can round to the same exponent. Subtract
        // projected endpoints directly to avoid overflowing max / min.
        let start = scale.project(min);
        let end = scale.project(max);
        let span = end - start;
        if !span.is_normal() || span <= 0.0 {
            return Err(Error::Invalid("unusable chart scale span".into()));
        }
        let intervals = span / step;
        if !intervals.is_finite() || intervals >= f64::from(MAX_TICKS) {
            return Err(Error::LimitExceeded("chart tick count".into()));
        }
        // A small span at a large offset can pass the count check even when
        // adding the step stalls. Check the widest spacing inside the range.
        if step < (start.next_up() - start).max(end - end.next_down()) {
            return Err(Error::Invalid("chart tick interval below precision".into()));
        }
        // The finite nonnegative quotient is strictly below MAX_TICKS.
        let tick_count = (intervals.floor() as u32)
            .checked_add(1)
            .ok_or_else(|| Error::LimitExceeded("chart tick count".into()))?;
        Ok(Self {
            scale,
            bounds: AxisBounds { min, max, step },
            tick_count,
        })
    }

    pub fn scale(&self) -> AxisScale {
        self.scale
    }

    pub fn bounds(&self) -> AxisBounds {
        self.bounds
    }

    /// Iterate over `0..tick_count()` and compute each tick from its index.
    /// Repeated floating-point addition can drift past the iteration budget.
    pub fn tick_count(&self) -> u32 {
        self.tick_count
    }

    /// Validate one complete chart's numeric series and canonicalize signed
    /// zeros. Manual bounds can clip points, so preserve out-of-range values.
    pub fn validate_series(&self, series: &[&[f64]]) -> Result<Vec<Vec<f64>>> {
        if series.len() > MAX_SERIES {
            return Err(Error::LimitExceeded("chart series count".into()));
        }
        if series.is_empty() {
            return Err(Error::Invalid("missing chart series".into()));
        }
        // Charge every position before allocating output or inspecting points.
        let mut remaining = MAX_POINTS;
        for values in series {
            if values.is_empty() {
                return Err(Error::Invalid("empty chart series".into()));
            }
            remaining = remaining
                .checked_sub(values.len())
                .ok_or_else(|| Error::LimitExceeded("chart point count".into()))?;
        }
        series
            .iter()
            .map(|values| values.iter().map(|&v| self.scale.check_value(v)).collect())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AxisScale::{Linear, Logarithmic};

    const LOG: AxisScale = Logarithmic { base: 10.0 };

    fn axis(scale: AxisScale, min: f64, max: f64, step: f64) -> Result<ValidatedAxis> {
        ValidatedAxis::new(scale, AxisBounds { min, max, step })
    }

    #[test]
    fn linear_canonicalizes_zeros_and_keeps_unclipped_values() -> Result<()> {
        let positive = axis(Linear, -0.0, 1.0, 0.25)?;
        let negative = axis(Linear, -1.0, -0.0, 0.25)?;
        assert_eq!(positive.bounds().min.to_bits(), 0);
        assert_eq!(negative.bounds().max.to_bits(), 0);
        assert_eq!(positive.tick_count(), 5);
        let points = [-2.0, -0.0, 2.0];
        let series = positive.validate_series(&[&points, &[0.0, -0.0]])?;
        assert_eq!(series, [vec![-2.0, 0.0, 2.0], vec![0.0, 0.0]]);
        assert!(series
            .iter()
            .flatten()
            .filter(|&&v| v == 0.0)
            .all(|v| v.to_bits() == 0));
        assert!(points[1].is_sign_negative());
        Ok(())
    }

    #[test]
    fn nonfinite_inputs_fail_everywhere() -> Result<()> {
        for scale in [Linear, LOG] {
            let valid = axis(scale, 1.0, 10.0, 1.0)?;
            for bad in [f64::NAN, f64::NEG_INFINITY, f64::INFINITY] {
                for result in [
                    axis(scale, bad, 10.0, 1.0),
                    axis(scale, 1.0, bad, 1.0),
                    axis(scale, 1.0, 10.0, bad),
                    axis(Logarithmic { base: bad }, 1.0, 10.0, 1.0),
                ] {
                    assert!(matches!(result, Err(Error::Invalid(_))));
                }
                assert!(matches!(
                    valid.validate_series(&[&[1.0], &[2.0, bad]]),
                    Err(Error::Invalid(_))
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn logarithmic_domain_applies_before_clipping() -> Result<()> {
        let log = axis(LOG, 0.1, 1000.0, 1.0)?;
        assert_eq!(log.scale(), LOG);
        assert_eq!(log.tick_count(), 5);
        assert_eq!(log.validate_series(&[&[0.01, 1.0]])?, [vec![0.01, 1.0]]);
        for bad in [-1.0, -0.0, 0.0] {
            assert!(axis(LOG, bad, 1.0, 1.0).is_err());
            assert!(axis(LOG, -2.0, bad, 1.0).is_err());
            assert!(log.validate_series(&[&[1.0, bad]]).is_err());
        }
        for base in [-2.0, 0.0, 1.0, 2.0_f64.next_down(), 1000.0_f64.next_up()] {
            assert!(axis(Logarithmic { base }, 1.0, 10.0, 1.0).is_err());
        }
        for base in [2.0, 1000.0] {
            assert_eq!(axis(Logarithmic { base }, 1.0, base, 1.0)?.tick_count(), 2);
        }
        // The ratio of the endpoints overflows, but the log span is finite.
        let wide = axis(LOG, 1e-300, 1e300, 1.0)?;
        assert_eq!(wide.tick_count(), 601);
        Ok(())
    }

    #[test]
    fn log_bounds_and_points_require_positive_normal_values() -> Result<()> {
        let min = f64::MIN_POSITIVE;
        let log = axis(LOG, min, 1.0, 1.0)?;
        assert_eq!(log.validate_series(&[&[min]])?, [vec![min]]);
        let linear = axis(Linear, 0.0, 1.0, 1.0)?;
        for tiny in [f64::from_bits(1), min.next_down()] {
            assert!(axis(LOG, tiny, 1.0, 1.0).is_err());
            assert!(log.validate_series(&[&[tiny]]).is_err());
            assert_eq!(linear.validate_series(&[&[tiny]])?, [vec![tiny]]);
        }
        Ok(())
    }

    #[test]
    fn rejects_unusable_bounds_and_intervals() {
        let tiny = f64::from_bits(1);
        for scale in [Linear, LOG] {
            for (min, max) in [(1.0, 1.0), (2.0, 1.0), (tiny, tiny + tiny)] {
                assert!(matches!(axis(scale, min, max, 1.0), Err(Error::Invalid(_))));
            }
            for step in [-1.0, -0.0, 0.0, tiny] {
                assert!(matches!(
                    axis(scale, 1.0, 2.0, step),
                    Err(Error::Invalid(_))
                ));
            }
        }
        assert!(axis(Linear, -0.0, 0.0, 1.0).is_err());
        assert!(axis(Linear, f64::MIN, f64::MAX, 1.0).is_err());
        assert!(axis(LOG, f64::MAX.next_down(), f64::MAX, 1.0).is_err());
        let offset = 1e16_f64;
        assert!(axis(Linear, offset, offset.next_up(), 1.0).is_err());
        assert!(axis(Linear, offset, offset.next_up(), 2.0).is_ok());
    }

    #[test]
    fn tick_budget_includes_lower_bound_and_rejects_overflow() -> Result<()> {
        let cap = f64::from(MAX_TICKS);
        assert_eq!(axis(Linear, 0.0, cap - 1.0, 1.0)?.tick_count(), MAX_TICKS);
        assert_eq!(axis(Linear, 0.0, 1.0, 0.3)?.tick_count(), 4);
        assert_eq!(axis(Linear, 0.0, 1.0, 2.0)?.tick_count(), 1);
        for excessive in [
            axis(Linear, 0.0, cap, 1.0),
            axis(Linear, 0.0, f64::MAX, f64::MIN_POSITIVE),
            axis(LOG, 1.0, 10.0, 1.0 / cap),
        ] {
            assert!(matches!(excessive, Err(Error::LimitExceeded(_))));
        }
        Ok(())
    }

    #[test]
    fn preflights_whole_chart_before_reading_or_copying_points() -> Result<()> {
        let valid = axis(Linear, 0.0, 1.0, 0.1)?;
        assert!(valid.validate_series(&[]).is_err());
        assert!(valid.validate_series(&[&[1.0], &[]]).is_err());
        let one: &[f64] = &[1.0];
        assert_eq!(valid.validate_series(&[one; MAX_SERIES])?.len(), MAX_SERIES);
        assert!(matches!(
            valid.validate_series(&[one; MAX_SERIES + 1]),
            Err(Error::LimitExceeded(_))
        ));
        let points = vec![1.0; MAX_POINTS];
        let (left, right) = points.split_at(MAX_POINTS / 2);
        assert!(valid.validate_series(&[left, right]).is_ok());
        for result in [
            valid.validate_series(&[&[f64::NAN], &points]),
            valid.validate_series(&[&vec![1.0; MAX_POINTS + 1]]),
        ] {
            assert!(matches!(result, Err(Error::LimitExceeded(_))));
        }
        Ok(())
    }
}
