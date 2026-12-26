//! Numeric chart and sparkline plans from calculated values or chart snapshots.
//! Series order and source indices link the result back to names, categories
//! and blank-cell policies without copying labels or reading workbook caches.

#![forbid(unsafe_code)]

use crate::charts::{ChartPoint, PlotValue, MAX_POINTS, MAX_SERIES};
use crate::{CellValue, Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChartKind {
    Line,
    Bar,
    Column,
    WinLoss,
    Pie,
}

#[derive(Clone, Copy, Debug)]
pub enum SeriesSource<'a> {
    Values(&'a [f64]),
    /// Only numbers and date serials from an already evaluated range.
    Cells(&'a [CellValue]),
    /// Use the projected numbers and original indices of a chart series.
    Points(&'a [ChartPoint]),
}

impl SeriesSource<'_> {
    fn for_each_number(self, mut push: impl FnMut(usize, f64)) {
        match self {
            Self::Values(values) => {
                for (index, &value) in values.iter().enumerate() {
                    push(index, value);
                }
            }
            Self::Cells(cells) => {
                for (index, cell) in cells.iter().enumerate() {
                    match cell {
                        CellValue::Number(n) => push(index, *n),
                        CellValue::Date(date) => push(index, date.serial()),
                        _ => {}
                    }
                }
            }
            Self::Points(input) => {
                for point in input {
                    if let PlotValue::Number(n) = point.value {
                        push(point.index, n);
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlannedPoint {
    pub index: usize,
    /// Original value, win/loss sign (including neutral zero), or pie fraction.
    pub value: f64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChartPlan {
    pub kind: ChartKind,
    pub series: Vec<Vec<PlannedPoint>>,
    /// Shared value axis. Absent for pies and plans with no numeric points.
    pub axis: Option<AxisBounds>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AxisBounds {
    pub min: f64,
    pub max: f64,
    pub step: f64,
}

impl AxisBounds {
    /// Map to [0, 1], clipping outliers. Halve wide opposite-sign endpoints
    /// before subtraction so even the full finite range has a usable span.
    pub fn normalize(&self, value: f64) -> Option<f64> {
        let (min, max) = (self.min, self.max);
        if !value.is_finite() || !min.is_finite() || !max.is_finite() || min >= max {
            return None;
        }
        let value = value.clamp(min, max);
        let scale = if wide_span(min, max) { 0.5 } else { 1.0 };
        Some((value * scale - min * scale) / (max * scale - min * scale))
    }
}

fn wide_span(min: f64, max: f64) -> bool {
    min < 0.0 && max > 0.0 && (-min).max(max) > f64::MAX / 2.0
}

const MIN_STEP: f64 = f64::from_bits(1);

// Round up to 1, 2 or 5 times a power of ten. The target is at most
// 2 * (f64::MAX / 5), so the largest decade we need is 1e307.
fn nice_step(target: f64) -> f64 {
    let mut unit = 1.0_f64;
    if target < unit {
        for _ in 0..324 {
            if unit <= target {
                break;
            }
            unit = (unit / 10.0).max(MIN_STEP);
        }
    } else {
        for _ in 0..307 {
            if unit * 10.0 > target {
                break;
            }
            unit *= 10.0;
        }
    }
    for factor in [1.0, 2.0, 5.0] {
        let step = unit * factor;
        if step >= target {
            return step;
        }
    }
    unit * 10.0
}

// Round one endpoint outward in the positive direction. Negate the lower
// endpoint before and after calling so both ends use the same overflow guard.
fn round_up(value: f64, step: f64) -> f64 {
    let ticks = (value / step).ceil();
    if step > 1.0 && ticks.abs() >= f64::MAX / step {
        return if ticks.is_sign_positive() {
            f64::MAX
        } else {
            value
        };
    }
    (ticks * step).max(value)
}

/// Enclose finite ordered extrema using about five intervals. Constant data
/// gets 10% padding on either side, with a symmetric unit range for zero.
/// At the limits of f64 an outer tick may be clipped to a finite endpoint.
pub fn nice_axis(mut min: f64, mut max: f64) -> Option<AxisBounds> {
    if !min.is_finite() || !max.is_finite() || min > max {
        return None;
    }
    if min == max {
        let pad = if min == 0.0 {
            1.0
        } else {
            (min.abs() / 10.0).max(MIN_STEP)
        };
        min = if min <= f64::MIN + pad {
            f64::MIN
        } else {
            min - pad
        };
        max = if max >= f64::MAX - pad {
            f64::MAX
        } else {
            max + pad
        };
    }
    let target = if wide_span(min, max) {
        max / 5.0 - min / 5.0
    } else {
        (max - min) / 5.0
    };
    // A step below the local floating-point spacing could leave a tick
    // unchanged at large offsets, even when the data span is nonzero.
    let spacing = min.abs().max(max.abs()) * f64::EPSILON;
    let step = nice_step(target.max(spacing).max(MIN_STEP));
    Some(AxisBounds {
        min: -round_up(-min, step),
        max: round_up(max, step),
        step,
    })
}

/// Extract finite points without compacting their source indices. The chart
/// limits apply across all inputs before filtering, including blanks and errors.
/// Each pie series uses only positive weights and is normalized independently.
pub fn plan_series(kind: ChartKind, sources: &[SeriesSource<'_>]) -> Result<ChartPlan> {
    if sources.len() > MAX_SERIES {
        return Err(Error::LimitExceeded("chart series count".into()));
    }
    let mut remaining = MAX_POINTS;
    let mut series = Vec::with_capacity(sources.len());
    let (mut min, mut max) = (f64::INFINITY, f64::NEG_INFINITY);
    for &source in sources {
        let len = match source {
            SeriesSource::Values(values) => values.len(),
            SeriesSource::Cells(cells) => cells.len(),
            SeriesSource::Points(points) => points.len(),
        };
        remaining = remaining
            .checked_sub(len)
            .ok_or_else(|| Error::LimitExceeded("chart source positions".into()))?;
        let mut points = Vec::with_capacity(len);
        source.for_each_number(|index, value| {
            if !value.is_finite() || (kind == ChartKind::Pie && value <= 0.0) {
                return;
            }
            let value = match kind {
                ChartKind::WinLoss if value == 0.0 => 0.0,
                ChartKind::WinLoss => value.signum(),
                _ => value,
            };
            min = min.min(value);
            max = max.max(value);
            points.push(PlannedPoint { index, value });
        });
        if kind == ChartKind::Pie && !points.is_empty() {
            // Largest weight contributes exactly one, so the denominator
            // is between one and MAX_POINTS even for very large weights.
            let peak = points.iter().map(|p| p.value).fold(0.0, f64::max);
            let total: f64 = points.iter().map(|p| p.value / peak).sum();
            for point in &mut points {
                point.value = (point.value / peak) / total;
            }
        }
        series.push(points);
    }
    let axis = match kind {
        ChartKind::Pie => None,
        _ if min > max => None,
        ChartKind::WinLoss => Some(AxisBounds {
            min: -1.0,
            max: 1.0,
            step: 1.0,
        }),
        ChartKind::Bar | ChartKind::Column => nice_axis(min.min(0.0), max.max(0.0)),
        ChartKind::Line => nice_axis(min, max),
    };
    Ok(ChartPlan { kind, series, axis })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ExcelDate;
    use SeriesSource::{Cells, Points, Values};

    fn bounds(min: f64, max: f64, step: f64) -> AxisBounds {
        AxisBounds { min, max, step }
    }

    fn point(index: usize, value: f64) -> PlannedPoint {
        PlannedPoint { index, value }
    }

    #[test]
    fn line_keeps_source_indices_and_shares_one_axis() -> Result<()> {
        let cells = [
            CellValue::Empty,
            CellValue::Text("3".into()),
            CellValue::Number(f64::NAN),
            CellValue::Date(ExcelDate::from_serial(4.5)?),
            CellValue::Error("#N/A".into()),
            CellValue::Boolean(true),
            CellValue::Number(7.0),
        ];
        let projected_point = |index, value| ChartPoint {
            index,
            category: String::new(),
            x: None,
            value,
            label: None,
        };
        let projected = [
            projected_point(0, PlotValue::Gap),
            projected_point(1, PlotValue::Error("#REF!".into())),
            projected_point(2, PlotValue::Connect),
            projected_point(5, PlotValue::Number(f64::INFINITY)),
            projected_point(8, PlotValue::Number(-2.5)),
        ];
        let plan = plan_series(ChartKind::Line, &[Cells(&cells), Points(&projected)])?;
        assert_eq!(
            plan.series,
            [vec![point(3, 4.5), point(6, 7.0)], vec![point(8, -2.5)],]
        );
        assert_eq!(plan.axis, Some(bounds(-4.0, 8.0, 2.0)));
        Ok(())
    }

    #[test]
    fn bars_and_columns_include_the_baseline() -> Result<()> {
        for kind in [ChartKind::Bar, ChartKind::Column] {
            let positive = plan_series(kind, &[Values(&[12.0, 19.0])])?;
            let negative = plan_series(kind, &[Values(&[-19.0, -12.0])])?;
            assert_eq!(positive.axis, Some(bounds(0.0, 20.0, 5.0)));
            assert_eq!(negative.axis, Some(bounds(-20.0, 0.0, 5.0)));
        }
        assert_eq!(nice_axis(-19.0, -12.0), Some(bounds(-20.0, -12.0, 2.0)));
        Ok(())
    }

    #[test]
    fn win_loss_preserves_neutral_positions_and_drops_nonfinite_values() -> Result<()> {
        let values = [
            f64::INFINITY,
            -9.0,
            -0.0,
            f64::NAN,
            0.0,
            2.5,
            f64::NEG_INFINITY,
        ];
        let plan = plan_series(ChartKind::WinLoss, &[Values(&values)])?;
        assert_eq!(
            plan.series,
            [vec![
                point(1, -1.0),
                point(2, 0.0),
                point(4, 0.0),
                point(5, 1.0)
            ]]
        );
        for point in plan.series.iter().flatten().filter(|p| p.value == 0.0) {
            assert_eq!(point.value.to_bits(), 0.0_f64.to_bits());
        }
        assert_eq!(plan.axis, Some(bounds(-1.0, 1.0, 1.0)));
        Ok(())
    }

    #[test]
    fn pie_scales_each_series_and_has_no_zero_denominator() -> Result<()> {
        let plan = plan_series(
            ChartKind::Pie,
            &[
                Values(&[0.0, -1.0, f64::NAN, f64::INFINITY]),
                Values(&[f64::MAX, -2.0, f64::MAX]),
                Values(&[MIN_STEP]),
            ],
        )?;
        assert_eq!(plan.axis, None);
        assert_eq!(
            plan.series,
            [
                vec![],
                vec![point(0, 0.5), point(2, 0.5)],
                vec![point(0, 1.0)],
            ]
        );
        Ok(())
    }

    #[test]
    fn empty_series_do_not_invent_an_axis() -> Result<()> {
        for kind in [
            ChartKind::Line,
            ChartKind::Bar,
            ChartKind::Column,
            ChartKind::WinLoss,
            ChartKind::Pie,
        ] {
            let plan = plan_series(kind, &[Values(&[]), Values(&[f64::NAN, f64::NEG_INFINITY])])?;
            assert_eq!(plan.series, [vec![], vec![]]);
            assert_eq!(plan.axis, None);
        }
        assert_eq!(nice_axis(f64::NAN, 0.0), None);
        assert_eq!(nice_axis(0.0, f64::INFINITY), None);
        assert_eq!(nice_axis(1.0, -1.0), None);
        Ok(())
    }

    #[test]
    fn bounds_cover_constants_subnormals_and_extreme_spans() {
        // Check both sides of every normal binary exponent boundary.
        let powers = (1_u64..=2046).map(|exponent| f64::from_bits(exponent << 52));
        for value in powers.chain([0.0, MIN_STEP, 42.0, 1e307, f64::MAX]) {
            for (low, high) in [
                (value, value),
                (-value, -value),
                (-value, value),
                (value.next_down(), value),
                (-value, -value.next_down()),
            ] {
                let axis = nice_axis(low, high).unwrap();
                assert_eq!(nice_axis(low, high), Some(axis));
                assert!(axis.min.is_finite() && axis.min <= low);
                assert!(axis.max.is_finite() && axis.max >= high);
                assert!(axis.min < axis.max);
                assert!(axis.step.is_finite() && axis.step > 0.0);
                assert!(axis.min + axis.step > axis.min);
                assert_eq!(axis.normalize(axis.min), Some(0.0));
                assert_eq!(axis.normalize(axis.max), Some(1.0));
                assert_eq!(axis.normalize(f64::NAN), None);
            }
        }
        let full = nice_axis(f64::MIN, f64::MAX).unwrap();
        assert_eq!(full.normalize(0.0), Some(0.5));
        assert_eq!(nice_axis(0.0, 0.0), Some(bounds(-1.0, 1.0, 0.5)));
    }

    #[test]
    fn limits_count_all_source_positions_across_series() {
        let blanks = vec![f64::NAN; MAX_POINTS];
        let mut sources = vec![Values(&[]); MAX_SERIES];
        assert!(plan_series(ChartKind::Line, &sources).is_ok());
        sources.push(Values(&[]));
        assert!(matches!(
            plan_series(ChartKind::Line, &sources),
            Err(Error::LimitExceeded(_))
        ));
        assert!(plan_series(ChartKind::Line, &[Values(&blanks)]).is_ok());
        assert!(matches!(
            plan_series(ChartKind::Line, &[Values(&blanks), Values(&[0.0])]),
            Err(Error::LimitExceeded(_))
        ));
    }
}
