//! Preflight one workbook's complete sparkline inventory before fetching
//! values or allocating render plans. Supply decoded references from the same
//! revision, including hidden series. This pass never evaluates a formula.

#![forbid(unsafe_code)]

use crate::chart_axis_bounds::{AxisBounds, AxisScale, ValidatedAxis};
use crate::charts::{ChartRange, MAX_CHARTS};
use crate::sparkline_data_plan::{
    MAX_POINTS_PER_GROUP, MAX_POINTS_PER_SPARKLINE, MAX_SPARKLINES_PER_GROUP,
};
use crate::{quote_sheet_name, Error, Limits, Result, Workbook};

/// Workbook limits for one render pass. Per-group limits come from the planner.
pub const MAX_GROUPS: usize = MAX_CHARTS;
pub const MAX_TOTAL_SERIES: usize = 1_024;
pub const MAX_REFERENCED_CELLS: usize = 131_072;
// Covers a quoted worksheet name, escaped apostrophes and two absolute addresses.
const MAX_REFERENCE_BYTES: usize = 256;
// Series, negative, axis, markers, first, last, high and low.
const MAX_COLORS: usize = 8;

#[derive(Clone, Copy, Debug)]
pub struct SparklineGroup<'a> {
    /// Zero-based worksheet containing the sparklines and any unqualified ranges.
    pub sheet: usize,
    /// One static A1 row or column per sparkline, without a leading '='.
    pub sources: &'a [&'a str],
    /// Optional shared date vector, aligned with every series.
    pub date_axis: Option<&'a str>,
    /// All explicit RGB or ARGB hex values, including marker overrides.
    pub colors: &'a [&'a str],
    /// None selects automatic scaling. Explicit bounds include the render step.
    pub axis: Option<AxisBounds>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SparklineBudget {
    pub groups: usize,
    pub series: usize,
    /// Inclusive positions before blank filtering, charging dates per series.
    pub referenced_cells: usize,
}

fn range_len(book: &Workbook, owner: &str, source: &str) -> Result<usize> {
    if source.len() > MAX_REFERENCE_BYTES {
        return Err(Error::LimitExceeded("sparkline reference bytes".into()));
    }
    // Use the chart grammar for both forms. It consumes the entire reference,
    // checks the grid and accepts only ascending, one-dimensional ranges.
    let parsed = if source.contains('!') {
        ChartRange::parse(source)
    } else {
        ChartRange::parse(&format!("{}!{source}", quote_sheet_name(owner)))
    };
    let range = parsed.map_err(|error| match error {
        Error::LimitExceeded(_) => Error::LimitExceeded("sparkline source positions".into()),
        _ => Error::Unsupported("expected a static internal sparkline range".into()),
    })?;
    if book.sheet_index(&range.sheet).is_none() {
        return Err(Error::Invalid("unknown sparkline source worksheet".into()));
    }
    let (first, last) = if range.start.row() == range.end.row() {
        (range.start.column(), range.end.column())
    } else {
        (range.start.row(), range.end.row())
    };
    last.checked_sub(first)
        .and_then(|span| span.checked_add(1))
        .and_then(|len| usize::try_from(len).ok())
        .filter(|&len| len <= MAX_POINTS_PER_SPARKLINE)
        .ok_or_else(|| Error::LimitExceeded("sparkline source positions".into()))
}

fn check_style(group: &SparklineGroup<'_>) -> Result<()> {
    if group.colors.len() > MAX_COLORS {
        return Err(Error::LimitExceeded("sparkline colors".into()));
    }
    for color in group.colors {
        if !matches!(color.len(), 6 | 8) || !color.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid("invalid sparkline color".into()));
        }
    }
    if let Some(bounds) = group.axis {
        ValidatedAxis::new(AxisScale::Linear, bounds)?;
    }
    Ok(())
}

fn charge(total: &mut usize, count: usize, limit: usize, what: &'static str) -> Result<()> {
    *total = total
        .checked_add(count)
        .filter(|&n| n <= limit)
        .ok_or_else(|| Error::LimitExceeded(what.into()))?;
    Ok(())
}

/// Validate all groups together. Repeated and overlapping references each
/// consume their full length. No partial budget is returned on failure.
pub fn validate_sparkline_groups(
    book: &Workbook,
    groups: &[SparklineGroup<'_>],
) -> Result<SparklineBudget> {
    if groups.len() > MAX_GROUPS {
        return Err(Error::LimitExceeded("sparkline group count".into()));
    }
    // Bound the linear worksheet lookup performed for each reference.
    if book.sheet_count() > Limits::default().max_sheets {
        return Err(Error::LimitExceeded("sparkline worksheet count".into()));
    }
    let mut budget = SparklineBudget {
        groups: groups.len(),
        series: 0,
        referenced_cells: 0,
    };
    for group in groups {
        let owner = book
            .sheet(group.sheet)
            .ok_or_else(|| Error::Invalid("unknown sparkline worksheet".into()))?;
        let count = group.sources.len();
        if count == 0 {
            return Err(Error::Invalid("empty sparkline group".into()));
        }
        if count > MAX_SPARKLINES_PER_GROUP {
            return Err(Error::LimitExceeded("sparkline group size".into()));
        }
        charge(
            &mut budget.series,
            count,
            MAX_TOTAL_SERIES,
            "sparkline series",
        )?;
        check_style(group)?;

        let dates = group
            .date_axis
            .map(|source| range_len(book, owner.name(), source))
            .transpose()?;
        let mut cells = dates
            .unwrap_or_default()
            .checked_mul(count)
            .ok_or_else(|| Error::LimitExceeded("sparkline date positions".into()))?;
        for source in group.sources {
            let len = range_len(book, owner.name(), source)?;
            if dates.is_some_and(|n| n != len) {
                return Err(Error::Invalid("misaligned sparkline date axis".into()));
            }
            charge(
                &mut cells,
                len,
                MAX_POINTS_PER_GROUP,
                "sparkline group positions",
            )?;
        }
        charge(
            &mut budget.referenced_cells,
            cells,
            MAX_REFERENCED_CELLS,
            "sparkline workbook positions",
        )?;
    }
    Ok(budget)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group<'a>(sources: &'a [&'a str]) -> SparklineGroup<'a> {
        SparklineGroup {
            sheet: 0,
            sources,
            date_axis: None,
            colors: &[],
            axis: None,
        }
    }

    fn assert_limit(groups: &[SparklineGroup<'_>]) {
        assert!(matches!(
            validate_sparkline_groups(&Workbook::new(), groups),
            Err(Error::LimitExceeded(_))
        ));
    }

    #[test]
    fn resolves_local_and_quoted_cross_sheet_vectors_and_counts_shared_dates() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Owner's sheet")?;
        book.add_sheet("Q1's data")?;
        book.add_sheet("Dates")?;
        let lines = SparklineGroup {
            sources: &["$A1:C$1", "'Q1''s DATA'!$XFD$1048574:$XFD$1048576"],
            date_axis: Some("Dates!A1:A3"),
            colors: &["FF0080", "ff1A2b3C"],
            axis: Some(AxisBounds {
                min: -1.0,
                max: 1.0,
                step: 0.5,
            }),
            sheet: 0,
        };
        assert_eq!(
            validate_sparkline_groups(&book, &[lines, group(&["A1", "A1"])])?,
            SparklineBudget {
                groups: 2,
                series: 4,
                referenced_cells: 14
            }
        );
        Ok(())
    }

    #[test]
    fn rejects_missing_sheets_empty_groups_and_misaligned_dates() {
        let book = Workbook::new();
        assert_eq!(
            validate_sparkline_groups(&book, &[]).map(|b| b.groups),
            Ok(0)
        );
        for bad in [
            group(&[]),
            group(&["Missing!A1"]),
            SparklineGroup {
                sheet: 1,
                ..group(&["Sheet1!A1"])
            },
            SparklineGroup {
                date_axis: Some("C1:C2"),
                ..group(&["A1:A2", "B1"])
            },
        ] {
            assert!(matches!(
                validate_sparkline_groups(&book, &[group(&["A1"]), bad]),
                Err(Error::Invalid(_))
            ));
        }
    }

    #[test]
    fn only_static_single_sheet_vectors_are_admitted_for_values_and_dates() -> Result<()> {
        let mut book = Workbook::new();
        book.add_sheet("Sheet2")?;
        for source in [
            "",
            "[1]Sheet1!A1",
            "'[Other.xlsx]Sheet1'!A1",
            "Sheet1:Sheet2!A1",
            "'Sheet1:Sheet2'!A1",
            "Sheet1!A1:Sheet2!A1",
            "Sheet1!A1#",
            "OFFSET(A1,0,0)",
            "INDIRECT(\"A1\")",
            "=Sheet1!A1",
            "A1+1",
            "A1,B1",
            "A1 B1",
            "Table1[Values]",
            "NamedRange",
            "A:A",
            "1:1",
            "A1:B2",
            "B1:A1",
            "A2:A1",
            "XFE1",
            "A1048577",
            "A0",
            "A01",
            "A1\0",
            "'Sheet1!A1",
            "A1:😀",
            "A99999999999999999999",
        ] {
            let values = [source];
            let dates = SparklineGroup {
                date_axis: Some(source),
                ..group(&["B1"])
            };
            for bad in [group(&values), dates] {
                assert!(
                    validate_sparkline_groups(&book, &[bad]).is_err(),
                    "{source:?}"
                );
            }
        }
        assert_limit(&[group(&[&"A".repeat(MAX_REFERENCE_BYTES + 1)])]);
        Ok(())
    }

    #[test]
    fn group_and_series_limits_are_independent_and_inclusive() -> Result<()> {
        let book = Workbook::new();
        let one = group(&["A1"]);
        assert_eq!(
            validate_sparkline_groups(&book, &[one; MAX_GROUPS])?.groups,
            MAX_GROUPS
        );
        assert_limit(&[one; MAX_GROUPS + 1]);
        assert_limit(&[group(&["A1"; MAX_SPARKLINES_PER_GROUP + 1])]);
        let full = group(&["A1"; MAX_SPARKLINES_PER_GROUP]);
        let mut groups = vec![full; MAX_TOTAL_SERIES / MAX_SPARKLINES_PER_GROUP];
        assert_eq!(
            validate_sparkline_groups(&book, &groups)?.series,
            MAX_TOTAL_SERIES
        );
        groups.push(one);
        assert_limit(&groups);
        Ok(())
    }

    #[test]
    fn repeated_positions_charge_each_series_group_and_workbook() -> Result<()> {
        let book = Workbook::new();
        assert_limit(&[group(&["A1:A16385"])]);
        assert_limit(&[group(&["A1:XFD1", "A1:XFD1", "A1"])]);
        let full = group(&["A1:A16384", "A1:A16384"]);
        let mut groups = vec![full; MAX_REFERENCED_CELLS / MAX_POINTS_PER_GROUP];
        assert_eq!(
            validate_sparkline_groups(&book, &groups)?.referenced_cells,
            MAX_REFERENCED_CELLS
        );
        groups.push(group(&["A1"]));
        assert_limit(&groups);
        assert_limit(&[SparklineGroup {
            date_axis: Some("B1:B16384"),
            ..full
        }]);
        let mut total = usize::MAX;
        assert!(charge(&mut total, 1, usize::MAX, "overflow").is_err());
        assert_eq!(total, usize::MAX);
        Ok(())
    }

    #[test]
    fn all_color_digits_including_alpha_must_be_ascii_hex() {
        let book = Workbook::new();
        for color in [
            "",
            "FFF",
            "#123456",
            "GG112233",
            "12345+",
            "中12345",
            "123456789",
        ] {
            let bad = SparklineGroup {
                colors: &["123456", color],
                ..group(&["A1"])
            };
            assert!(matches!(
                validate_sparkline_groups(&book, &[bad]),
                Err(Error::Invalid(_))
            ));
        }
        assert_limit(&[SparklineGroup {
            colors: &["000000"; MAX_COLORS + 1],
            ..group(&["A1"])
        }]);
    }

    #[test]
    fn rejects_non_finite_collapsed_and_unrenderable_axes() {
        let book = Workbook::new();
        for (min, max, step) in [
            (f64::NAN, 1.0, 1.0),
            (0.0, f64::INFINITY, 1.0),
            (f64::MIN, f64::MAX, 1.0),
            (1.0, 1.0, 1.0),
            (2.0, 1.0, 1.0),
            (0.0, 1.0, 0.0),
            (0.0, 1.0, -1.0),
            (0.0, 1.0, f64::NAN),
            (0.0, 1.0, 0.00001),
        ] {
            let bad = SparklineGroup {
                axis: Some(AxisBounds { min, max, step }),
                ..group(&["A1"])
            };
            assert!(validate_sparkline_groups(&book, &[bad]).is_err());
        }
    }
}
