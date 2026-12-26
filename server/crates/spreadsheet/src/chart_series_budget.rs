//! Preflight one range-backed chart before allocating plot points. Supply the
//! original references and complete extrema from the same workbook revision.
//! Count hidden rows, blanks and repeated ranges before filtering. A cache or
//! a sample cannot establish the bounds of a series.

#![forbid(unsafe_code)]

use crate::chart_axis_bounds::{AxisScale, ValidatedAxis};
use crate::charts::{ChartRange, MAX_POINTS, MAX_SERIES};
use crate::{CellAddr, Error, Limits, Result, Workbook};

/// Allow one full worksheet row of plotted points in either orientation.
pub const MAX_POINTS_PER_SERIES: usize = CellAddr::MAX_COLUMN as usize;

#[derive(Clone, Copy, Debug)]
pub struct SeriesInput<'a> {
    /// Sheet-qualified A1 vectors, as stored in the chart formulas.
    pub categories: &'a str,
    pub values: &'a str,
    /// A single cell for a linked title. Omit for a literal title.
    pub title_ref: Option<&'a str>,
    /// Upper bound on plot points emitted per source position, normally one.
    pub points_per_position: usize,
    /// Unclipped numeric extrema in data units. Constant series are valid.
    pub min: f64,
    pub max: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct ChartInput<'a> {
    pub axis: ValidatedAxis,
    pub series: &'a [SeriesInput<'a>],
    /// Includes external data relationships even when local caches exist.
    pub has_external_data: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChartSeriesBudget {
    pub series_count: usize,
    pub source_positions: usize,
    pub expanded_points: usize,
}

/// Admit the entire chart or refuse it without publishing partial counts.
/// The renderer must stay within each declared expansion factor.
pub fn admit_chart(book: &Workbook, chart: &ChartInput<'_>) -> Result<ChartSeriesBudget> {
    if chart.has_external_data {
        return Err(Error::Unsupported("external chart data".into()));
    }
    if chart.series.is_empty() {
        return Err(Error::Invalid("missing chart series".into()));
    }
    if chart.series.len() > MAX_SERIES {
        return Err(Error::LimitExceeded("chart series count".into()));
    }
    if book.sheet_count() > Limits::default().max_sheets {
        return Err(Error::LimitExceeded("chart worksheet count".into()));
    }

    let mut source_positions = 0usize;
    let mut expanded_points = 0usize;
    for series in chart.series {
        if series.points_per_position == 0 {
            return Err(Error::Invalid("zero chart expansion".into()));
        }
        let positions = range_len(book, series.values)?;
        if range_len(book, series.categories)? != positions {
            return Err(Error::Invalid("unequal chart vector lengths".into()));
        }
        if let Some(title) = series.title_ref {
            if range_len(book, title)? != 1 {
                return Err(Error::Invalid("chart title must be a cell".into()));
            }
        }

        let points = positions
            .checked_mul(series.points_per_position)
            .filter(|&n| n <= MAX_POINTS_PER_SERIES)
            .ok_or_else(|| Error::LimitExceeded("points per chart series".into()))?;
        expanded_points = expanded_points
            .checked_add(points)
            .filter(|&n| n <= MAX_POINTS)
            .ok_or_else(|| Error::LimitExceeded("expanded chart points".into()))?;
        // Every position costs at least one expanded point.
        source_positions = source_positions
            .checked_add(positions)
            .ok_or_else(|| Error::LimitExceeded("chart source positions".into()))?;

        if !series.min.is_finite() || !series.max.is_finite() || series.min > series.max {
            return Err(Error::Invalid("invalid chart series bounds".into()));
        }
        // Match ValidatedAxis even for values clipped by manual axis limits.
        if matches!(chart.axis.scale(), AxisScale::Logarithmic { .. })
            && series.min < f64::MIN_POSITIVE
        {
            return Err(Error::Invalid("invalid logarithmic series bounds".into()));
        }
    }
    Ok(ChartSeriesBudget {
        series_count: chart.series.len(),
        source_positions,
        expanded_points,
    })
}

fn range_len(book: &Workbook, formula: &str) -> Result<usize> {
    // The C07 parser bounds bytes before scanning and accepts only a single
    // ascending row or column. Keep untrusted paths out of diagnostics.
    let range = ChartRange::parse(formula).map_err(|error| match error {
        Error::LimitExceeded(_) => error,
        _ => Error::Unsupported("expected an internal chart range".into()),
    })?;
    if book.sheet_index(&range.sheet).is_none() {
        return Err(Error::Invalid("unknown chart worksheet".into()));
    }
    let (first, last) = if range.start.row() == range.end.row() {
        (range.start.column(), range.end.column())
    } else {
        (range.start.row(), range.end.row())
    };
    last.checked_sub(first)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| Error::Invalid("invalid chart range length".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chart_axis_bounds::AxisBounds;

    const SERIES: SeriesInput<'static> = SeriesInput {
        categories: "Data!A2:A3",
        values: "Data!$B$2:$B$3",
        title_ref: Some("Data!B1"),
        points_per_position: 1,
        min: 1.0,
        max: 10.0,
    };
    const LOG: AxisScale = AxisScale::Logarithmic { base: 10.0 };

    fn chart<'a>(scale: AxisScale, series: &'a [SeriesInput<'a>]) -> Result<ChartInput<'a>> {
        let bounds = AxisBounds {
            min: 1.0,
            max: 10.0,
            step: 1.0,
        };
        Ok(ChartInput {
            axis: ValidatedAxis::new(scale, bounds)?,
            series,
            has_external_data: false,
        })
    }

    #[test]
    fn counts_full_vectors_including_blanks_hidden_rows_and_repeats() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Data")?;
        book.add_sheet("O'Brien 2")?;
        book.set_row_hidden(0, 2, true)?;
        let horizontal = SeriesInput {
            categories: "Data!C1:E1",
            values: "'O''Brien 2'!$A$4:$C$4",
            title_ref: None,
            points_per_position: 4,
            min: -2.0,
            max: -2.0,
        };
        let input = [SERIES, horizontal, SERIES];
        assert_eq!(
            admit_chart(&book, &chart(AxisScale::Linear, &input)?)?,
            ChartSeriesBudget {
                series_count: 3,
                source_positions: 7,
                expanded_points: 16,
            }
        );
        Ok(())
    }

    #[test]
    fn series_count_is_inclusive_and_checked_before_references() -> Result<()> {
        let book = Workbook::with_sheet_name("Data")?;
        assert!(matches!(
            admit_chart(&book, &chart(LOG, &[])?),
            Err(Error::Invalid(_))
        ));
        let full = [SERIES; MAX_SERIES];
        assert_eq!(
            admit_chart(&book, &chart(LOG, &full)?)?.series_count,
            MAX_SERIES
        );
        let mut excess = [SERIES; MAX_SERIES + 1];
        excess[0].values = "";
        assert!(matches!(
            admit_chart(&book, &chart(LOG, &excess)?),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn expanded_points_hit_independent_series_and_chart_limits() -> Result<()> {
        let book = Workbook::with_sheet_name("Data")?;
        let full = SeriesInput {
            categories: "Data!A1:XFD1",
            values: "Data!B1:B16384",
            ..SERIES
        };
        let expanded = SeriesInput {
            points_per_position: MAX_POINTS_PER_SERIES / 2,
            ..SERIES
        };
        let one = SeriesInput {
            categories: "Data!A1",
            values: "Data!B1",
            min: 1.0,
            max: 1.0,
            ..SERIES
        };
        let budget = admit_chart(&book, &chart(LOG, &[full, expanded])?)?;
        assert_eq!(budget.source_positions, MAX_POINTS_PER_SERIES + 2);
        assert_eq!(budget.expanded_points, MAX_POINTS);
        assert!(matches!(
            admit_chart(&book, &chart(LOG, &[full, expanded, one])?),
            Err(Error::LimitExceeded(_))
        ));
        let too_long = SeriesInput {
            categories: "Data!A1:A16385",
            values: "Data!B1:B16385",
            ..SERIES
        };
        assert!(matches!(
            admit_chart(&book, &chart(LOG, &[too_long])?),
            Err(Error::LimitExceeded(_))
        ));
        // Doubling this factor would wrap to zero with unchecked arithmetic.
        for factor in [MAX_POINTS_PER_SERIES / 2 + 1, usize::MAX / 2 + 1] {
            let large = SeriesInput {
                points_per_position: factor,
                ..SERIES
            };
            assert!(matches!(
                admit_chart(&book, &chart(LOG, &[large])?),
                Err(Error::LimitExceeded(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn refuses_external_relationships_and_all_reference_roles() -> Result<()> {
        let book = Workbook::with_sheet_name("Data")?;
        let input = ChartInput {
            has_external_data: true,
            ..chart(LOG, &[SERIES])?
        };
        assert!(matches!(
            admit_chart(&book, &input),
            Err(Error::Unsupported(_))
        ));
        for external in [
            "[1]Data!B2:B3",
            "'[Other.xlsx]Data'!B2:B3",
            "'https://example.invalid/[Other.xlsx]Data'!B2:B3",
            r"'\\host\share\[Other.xlsx]Data'!B2:B3",
        ] {
            for bad in [
                SeriesInput {
                    values: external,
                    ..SERIES
                },
                SeriesInput {
                    categories: external,
                    ..SERIES
                },
                SeriesInput {
                    title_ref: Some(external),
                    ..SERIES
                },
            ] {
                assert!(matches!(
                    admit_chart(&book, &chart(LOG, &[SERIES, bad])?),
                    Err(Error::Unsupported(_))
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn incomplete_or_inconsistent_sources_fail_closed() -> Result<()> {
        let book = Workbook::with_sheet_name("Data")?;
        let oversized = "a".repeat(513);
        for values in [
            "",
            "B2:B3",
            "Missing!B2:B3",
            "Data!B3:B2",
            "Data!A1:B2",
            "Data!B2",
            "Data!B2,B3",
            "Data!B2:B3#",
            &oversized,
        ] {
            let bad = SeriesInput { values, ..SERIES };
            assert!(admit_chart(&book, &chart(LOG, &[bad])?).is_err());
        }
        for bad in [
            SeriesInput {
                title_ref: Some("Data!A1:A2"),
                ..SERIES
            },
            SeriesInput {
                points_per_position: 0,
                ..SERIES
            },
        ] {
            assert!(matches!(
                admit_chart(&book, &chart(LOG, &[bad])?),
                Err(Error::Invalid(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn validates_both_extrema_before_axis_clipping() -> Result<()> {
        let book = Workbook::with_sheet_name("Data")?;
        for scale in [AxisScale::Linear, LOG] {
            for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
                for (min, max) in [(bad, 10.0), (1.0, bad), (2.0, 1.0)] {
                    let invalid = SeriesInput { min, max, ..SERIES };
                    assert!(matches!(
                        admit_chart(&book, &chart(scale, &[SERIES, invalid])?),
                        Err(Error::Invalid(_))
                    ));
                }
            }
        }
        for min in [-1.0, -0.0, 0.0, f64::from_bits(1)] {
            let series = [SeriesInput { min, ..SERIES }];
            admit_chart(&book, &chart(AxisScale::Linear, &series)?)?;
            assert!(matches!(
                admit_chart(&book, &chart(LOG, &series)?),
                Err(Error::Invalid(_))
            ));
        }
        let tiny = SeriesInput {
            min: f64::MIN_POSITIVE,
            ..SERIES
        };
        admit_chart(&book, &chart(LOG, &[tiny])?)?;
        Ok(())
    }
}
