//! Sparkline plans for already evaluated worksheet rows or columns. Each
//! source cell occupies one slot, including leading and trailing blanks.
//! No workbook caches, labels or drawing parts are read or copied.

#![forbid(unsafe_code)]

use crate::chart_series_plan::{nice_axis, AxisBounds};
use crate::{charts, CellAddr, CellValue, Error, Result};

/// Allow up to a full worksheet row in either orientation.
pub const MAX_POINTS_PER_SPARKLINE: usize = CellAddr::MAX_COLUMN as usize;
/// Count source positions before applying the blank policy.
pub const MAX_POINTS_PER_GROUP: usize = charts::MAX_POINTS;
pub const MAX_SPARKLINES_PER_GROUP: usize = charts::MAX_SERIES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SparklineKind {
    Line,
    Column,
    WinLoss,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmptyCellMode {
    Gap,
    Zero,
    /// Connect neighboring line markers across blanks. Bars leave a gap.
    Span,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SparklinePoint {
    /// Finite value or date serial. Win/loss uses only -1, 0 and 1.
    Number(f64),
    /// Draw nothing and break any line.
    Gap,
    /// Skip the marker without breaking the line or inventing a value.
    Span,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SparklinePlan {
    pub kind: SparklineKind,
    /// The index is the zero-based offset in the input range.
    pub points: Vec<SparklinePoint>,
    /// Individual scale, absent when no points are numeric.
    pub axis: Option<AxisBounds>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SparklineGroupPlan {
    pub sparklines: Vec<SparklinePlan>,
    /// Shared scale computed from plotted values before individual rounding.
    pub axis: Option<AxisBounds>,
}

fn canonical_zero(value: f64) -> f64 {
    if value == 0.0 {
        0.0
    } else {
        value
    }
}

fn project(kind: SparklineKind, empty: EmptyCellMode, cell: &CellValue) -> SparklinePoint {
    use SparklinePoint::{Gap, Number, Span};

    let value = match cell {
        CellValue::Number(value) => *value,
        CellValue::Date(date) => date.serial(),
        CellValue::Empty => {
            return match empty {
                EmptyCellMode::Zero => Number(0.0),
                EmptyCellMode::Span if kind == SparklineKind::Line => Span,
                EmptyCellMode::Gap | EmptyCellMode::Span => Gap,
            };
        }
        CellValue::Text(_) | CellValue::Boolean(_) | CellValue::Error(_) => return Gap,
    };
    if !value.is_finite() {
        return Gap;
    }
    if kind == SparklineKind::WinLoss && value != 0.0 {
        Number(value.signum())
    } else {
        Number(canonical_zero(value))
    }
}

fn axis_for<'a>(
    kind: SparklineKind,
    points: impl Iterator<Item = &'a SparklinePoint>,
) -> Result<Option<AxisBounds>> {
    let (mut min, mut max) = (f64::MAX, f64::MIN);
    for point in points {
        if let SparklinePoint::Number(value) = *point {
            min = min.min(value);
            max = max.max(value);
        }
    }
    if min > max {
        return Ok(None);
    }
    let mut axis = match kind {
        SparklineKind::Line => nice_axis(min, max),
        SparklineKind::Column => nice_axis(min.min(0.0), max.max(0.0)),
        SparklineKind::WinLoss => Some(AxisBounds {
            min: -1.0,
            max: 1.0,
            step: 1.0,
        }),
    }
    .filter(|a| {
        a.min.is_finite()
            && a.max.is_finite()
            && a.min < a.max
            && a.min <= min
            && a.max >= max
            && a.step.is_finite()
            && a.step > 0.0
    })
    .ok_or_else(|| Error::Invalid("invalid sparkline axis".into()))?;
    // Outward rounding can negate a zero endpoint, even for positive data.
    axis.min = canonical_zero(axis.min);
    axis.max = canonical_zero(axis.max);
    Ok(Some(axis))
}

/// Plan one evaluated range. Only true blanks follow the empty-cell mode.
/// Non-numeric cells and non-finite numbers always break the series.
pub fn plan_sparkline(
    kind: SparklineKind,
    empty: EmptyCellMode,
    cells: &[CellValue],
) -> Result<SparklinePlan> {
    if cells.len() > MAX_POINTS_PER_SPARKLINE {
        return Err(Error::LimitExceeded("sparkline source positions".into()));
    }
    let mut points = Vec::new();
    points
        .try_reserve_exact(cells.len())
        .map_err(|_| Error::LimitExceeded("sparkline point allocation".into()))?;
    points.extend(cells.iter().map(|cell| project(kind, empty, cell)));
    let axis = axis_for(kind, points.iter())?;
    Ok(SparklinePlan { kind, points, axis })
}

/// Plan one sparkline per input range in order. Repeated and empty ranges
/// each count toward the group limit. No partial group is returned on error.
pub fn plan_sparkline_group(
    kind: SparklineKind,
    empty: EmptyCellMode,
    ranges: &[&[CellValue]],
) -> Result<SparklineGroupPlan> {
    if ranges.len() > MAX_SPARKLINES_PER_GROUP {
        return Err(Error::LimitExceeded("sparkline group size".into()));
    }
    let mut remaining = MAX_POINTS_PER_GROUP;
    for cells in ranges {
        remaining = remaining
            .checked_sub(cells.len())
            .ok_or_else(|| Error::LimitExceeded("sparkline group source positions".into()))?;
    }
    let mut sparklines = Vec::new();
    sparklines
        .try_reserve_exact(ranges.len())
        .map_err(|_| Error::LimitExceeded("sparkline group allocation".into()))?;
    for cells in ranges {
        sparklines.push(plan_sparkline(kind, empty, cells)?);
    }
    let axis = axis_for(kind, sparklines.iter().flat_map(|line| &line.points))?;
    Ok(SparklineGroupPlan { sparklines, axis })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ExcelDate;
    use CellValue::{Empty, Number};
    use SparklineKind::{Column, Line, WinLoss};
    use SparklinePoint::{Gap, Number as Point, Span};

    #[test]
    fn blank_modes_preserve_offsets_without_interpolating_extremes() -> Result<()> {
        let cells = [
            Empty,
            Number(f64::MIN),
            Empty,
            Empty,
            Number(f64::MAX),
            Empty,
        ];
        let low = Point(f64::MIN);
        let high = Point(f64::MAX);
        for (mode, blank) in [
            (EmptyCellMode::Gap, Gap),
            (EmptyCellMode::Zero, Point(0.0)),
            (EmptyCellMode::Span, Span),
        ] {
            let plan = plan_sparkline(Line, mode, &cells)?;
            assert_eq!(plan.points, [blank, low, blank, blank, high, blank]);
            let axis = plan.axis.unwrap();
            assert_eq!(axis.normalize(f64::MIN), Some(0.0));
            assert_eq!(axis.normalize(0.0), Some(0.5));
            assert_eq!(axis.normalize(f64::MAX), Some(1.0));
            assert!(axis.step.is_finite() && axis.step > 0.0);
        }
        Ok(())
    }

    #[test]
    fn only_true_blanks_can_be_spanned_or_zeroed() -> Result<()> {
        let cells = [
            CellValue::Date(ExcelDate::from_serial(4.5)?),
            CellValue::Text(String::new()),
            CellValue::Boolean(true),
            CellValue::Error("#N/A".into()),
            Number(f64::NAN),
            Number(f64::INFINITY),
            Number(f64::NEG_INFINITY),
            Empty,
            Number(7.0),
        ];
        for (mode, blank) in [
            (EmptyCellMode::Zero, Point(0.0)),
            (EmptyCellMode::Span, Span),
        ] {
            let plan = plan_sparkline(Line, mode, &cells)?;
            assert_eq!(
                plan.points,
                [Point(4.5), Gap, Gap, Gap, Gap, Gap, Gap, blank, Point(7.0)]
            );
        }
        Ok(())
    }

    #[test]
    fn win_loss_maps_only_finite_nonzero_values_to_signs() -> Result<()> {
        let cells = [
            Number(f64::MIN),
            Number(-0.0),
            Empty,
            Number(f64::from_bits(1)),
            Number(f64::INFINITY),
            Number(f64::NAN),
        ];
        let plan = plan_sparkline(WinLoss, EmptyCellMode::Span, &cells)?;
        assert_eq!(
            plan.points,
            [Point(-1.0), Point(0.0), Gap, Point(1.0), Gap, Gap]
        );
        assert_eq!(
            plan.axis,
            Some(AxisBounds {
                min: -1.0,
                max: 1.0,
                step: 1.0,
            })
        );
        Ok(())
    }

    #[test]
    fn canonical_zero_applies_to_all_kinds_and_column_baselines() -> Result<()> {
        for kind in [Line, Column, WinLoss] {
            let plan = plan_sparkline(kind, EmptyCellMode::Zero, &[Number(-0.0), Empty])?;
            assert_eq!(plan.points.len(), 2);
            for point in plan.points {
                assert!(matches!(point, Point(value) if value.to_bits() == 0));
            }
            assert_eq!(plan.axis.unwrap().normalize(0.0), Some(0.5));
        }
        for value in [19.0, -19.0] {
            let plan = plan_sparkline(Column, EmptyCellMode::Span, &[Number(value), Empty])?;
            assert_eq!(plan.points, [Point(value), Gap]);
            let axis = plan.axis.unwrap();
            let baseline = if value > 0.0 { axis.min } else { axis.max };
            assert_eq!(baseline.to_bits(), 0);
            assert!(axis.min <= value && value <= axis.max);
        }
        Ok(())
    }

    #[test]
    fn group_scale_uses_original_extrema_and_preserves_empty_ranges() -> Result<()> {
        let group = plan_sparkline_group(
            Line,
            EmptyCellMode::Gap,
            &[&[Number(100.0)], &[], &[Number(101.0)]],
        )?;
        assert_eq!(group.axis, nice_axis(100.0, 101.0));
        assert_eq!(group.sparklines.len(), 3);
        assert_eq!(group.sparklines[0].axis, nice_axis(100.0, 100.0));
        assert!(group.sparklines[1].points.is_empty());
        assert_eq!(group.sparklines[1].axis, None);
        assert_eq!(group.sparklines[2].axis, nice_axis(101.0, 101.0));
        Ok(())
    }

    #[test]
    fn no_axis_without_numbers_and_no_collapsed_constant_axes() -> Result<()> {
        for kind in [Line, Column, WinLoss] {
            let group = plan_sparkline_group(
                kind,
                EmptyCellMode::Span,
                &[&[Empty], &[Number(f64::NAN), Number(f64::NEG_INFINITY)]],
            )?;
            assert_eq!(group.axis, None);
            assert!(group.sparklines.iter().all(|plan| plan.axis.is_none()));
        }
        for value in [f64::MIN, -f64::from_bits(1), f64::from_bits(1), f64::MAX] {
            let plan = plan_sparkline(Line, EmptyCellMode::Gap, &[Number(value)])?;
            let axis = plan.axis.unwrap();
            assert!(axis.min.is_finite() && axis.min <= value);
            assert!(axis.max.is_finite() && axis.max >= value);
            assert!(axis.min < axis.max && axis.step.is_finite() && axis.step > 0.0);
            assert_eq!(axis.normalize(axis.min), Some(0.0));
            assert_eq!(axis.normalize(axis.max), Some(1.0));
        }
        Ok(())
    }

    #[test]
    fn caps_count_blanks_repeated_ranges_and_empty_sparklines() -> Result<()> {
        let blanks = vec![Empty; MAX_POINTS_PER_SPARKLINE];
        let mode = EmptyCellMode::Gap;
        let group = plan_sparkline_group(Line, mode, &[&blanks, &blanks])?;
        assert_eq!(
            group
                .sparklines
                .iter()
                .map(|p| p.points.len())
                .sum::<usize>(),
            MAX_POINTS_PER_GROUP
        );
        assert!(matches!(
            plan_sparkline_group(Line, mode, &[&blanks, &blanks, &[Empty]]),
            Err(Error::LimitExceeded(_))
        ));
        let oversized = vec![Empty; MAX_POINTS_PER_SPARKLINE + 1];
        assert!(matches!(
            plan_sparkline(Line, mode, &oversized),
            Err(Error::LimitExceeded(_))
        ));
        let mut ranges: Vec<&[CellValue]> = vec![&[]; MAX_SPARKLINES_PER_GROUP];
        assert!(plan_sparkline_group(Line, mode, &ranges).is_ok());
        ranges.push(&[]);
        assert!(matches!(
            plan_sparkline_group(Line, mode, &ranges),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }
}
