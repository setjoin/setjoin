//! Preflight the complete set of range-backed charts for one worksheet.
//! Supply the original references, expansion factors and styles from one
//! revision. Repeated ranges, hidden rows and blanks all consume plot budget.
//! Workbook-wide limits still apply when publishing charts across sheets.

#![forbid(unsafe_code)]

use crate::chart_series_budget::{admit_chart, ChartInput};
use crate::charts::{MAX_CHARTS, MAX_SERIES};
use crate::{Error, LimitProfile, Limits, Result, Workbook};

/// Inclusive limits. Callers may lower each default to a positive value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChartSeriesBudgetCap {
    pub max_charts_per_sheet: usize,
    pub max_series_per_chart: usize,
    pub max_points_per_sheet: usize,
}

impl Default for ChartSeriesBudgetCap {
    fn default() -> Self {
        Self {
            max_charts_per_sheet: MAX_CHARTS,
            max_series_per_chart: MAX_SERIES,
            // A sheet can use at most the C07 workbook point budget.
            max_points_per_sheet: 131_072,
        }
    }
}

#[derive(Clone, Copy)]
pub struct SheetChart<'a> {
    pub chart: ChartInput<'a>,
    /// One AARRGGBB override per series, in order. None selects automatic
    /// color. An empty slice selects automatic colors for the entire chart.
    pub series_argb: &'a [Option<&'a str>],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChartUsage {
    pub charts: usize,
    pub series: usize,
    pub plotted_points: usize,
}

impl ChartSeriesBudgetCap {
    /// Check the full proposed inventory for a zero-based host sheet, including
    /// retained charts. The workbook supplies sheet identities, never cached
    /// counts. No chart is installed and no partial usage is returned.
    pub fn check_sheet(
        self,
        book: &Workbook,
        sheet: usize,
        charts: &[SheetChart<'_>],
    ) -> Result<ChartUsage> {
        let hard = Self::default();
        if !(1..=hard.max_charts_per_sheet).contains(&self.max_charts_per_sheet)
            || !(1..=hard.max_series_per_chart).contains(&self.max_series_per_chart)
            || !(1..=hard.max_points_per_sheet).contains(&self.max_points_per_sheet)
        {
            return Err(Error::Invalid("invalid chart limits".into()));
        }
        if book.sheet_count() > Limits::default().max_sheets {
            return Err(Error::LimitExceeded("chart worksheet count".into()));
        }
        let host = book
            .sheet(sheet)
            .ok_or_else(|| Error::Invalid("unknown chart worksheet".into()))?;
        if host.name().chars().any(unsafe_character) {
            return Err(Error::Invalid("unsafe chart worksheet name".into()));
        }
        if charts.len() > self.max_charts_per_sheet {
            return Err(Error::LimitExceeded("worksheet chart count".into()));
        }

        let mut usage = ChartUsage {
            charts: charts.len(),
            ..ChartUsage::default()
        };
        for input in charts {
            let series = input.chart.series;
            if series.len() > self.max_series_per_chart {
                return Err(Error::LimitExceeded("chart series count".into()));
            }
            if !input.series_argb.is_empty() && input.series_argb.len() != series.len() {
                return Err(Error::Invalid("misaligned chart colors".into()));
            }
            for color in input.series_argb.iter().flatten() {
                if color.len() != 8 || !color.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(Error::Invalid("invalid chart ARGB color".into()));
                }
            }
            for item in series {
                check_formula(item.categories)?;
                check_formula(item.values)?;
                if let Some(title) = item.title_ref {
                    check_formula(title)?;
                }
            }
            // Require complete, sheet-qualified local A1 vectors after the
            // profile check. This also rejects external data relationships,
            // unresolved sheets, dynamic calls and inconsistent vector sizes.
            let budget = admit_chart(book, &input.chart)?;
            usage.series = usage
                .series
                .checked_add(budget.series_count)
                .ok_or_else(|| Error::LimitExceeded("worksheet chart series".into()))?;
            usage.plotted_points = usage
                .plotted_points
                .checked_add(budget.expanded_points)
                .filter(|&n| n <= self.max_points_per_sheet)
                .ok_or_else(|| Error::LimitExceeded("worksheet chart points".into()))?;
        }
        Ok(usage)
    }
}

fn unsafe_character(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
}

fn check_formula(text: &str) -> Result<()> {
    // Match ChartRange::parse's byte ceiling before scanning or building an AST.
    if text.len() > 512 {
        return Err(Error::LimitExceeded("chart reference bytes".into()));
    }
    let blocked = || Error::Unsupported("expected an internal chart reference".into());
    // Reject workbook qualifiers, network paths and DDE even inside quotes.
    if text.contains(['[', ']', '\\', '/', '|']) || text.chars().any(unsafe_character) {
        return Err(blocked());
    }
    LimitProfile::EXCEL_LTSC_2024
        .check_formula(text)
        .map_err(|error| match Error::from(error) {
            Error::LimitExceeded(_) => Error::LimitExceeded("chart formula limits".into()),
            _ => blocked(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chart_axis_bounds::{AxisBounds, AxisScale, ValidatedAxis};
    use crate::chart_series_budget::SeriesInput;

    const SERIES: SeriesInput<'static> = SeriesInput {
        categories: "Data!A2:A3",
        values: "Data!$B$2:$B$3",
        title_ref: Some("Data!B1"),
        points_per_position: 2,
        min: 0.0,
        max: 1.0,
    };

    fn chart<'a>(series: &'a [SeriesInput<'a>]) -> Result<SheetChart<'a>> {
        let bounds = AxisBounds {
            min: 0.0,
            max: 1.0,
            step: 0.5,
        };
        Ok(SheetChart {
            chart: ChartInput {
                axis: ValidatedAxis::new(AxisScale::Linear, bounds)?,
                series,
                has_external_data: false,
            },
            series_argb: &[],
        })
    }

    #[test]
    fn validates_limits_and_host_even_without_charts() -> Result<()> {
        let book = Workbook::with_sheet_name("Data")?;
        let hard = ChartSeriesBudgetCap::default();
        assert_eq!(hard.check_sheet(&book, 0, &[])?, ChartUsage::default());
        assert!(hard.check_sheet(&book, 1, &[]).is_err());
        for invalid in [0, usize::MAX] {
            for cap in [
                ChartSeriesBudgetCap {
                    max_charts_per_sheet: invalid,
                    ..hard
                },
                ChartSeriesBudgetCap {
                    max_series_per_chart: invalid,
                    ..hard
                },
                ChartSeriesBudgetCap {
                    max_points_per_sheet: invalid,
                    ..hard
                },
            ] {
                assert!(matches!(
                    cap.check_sheet(&book, 0, &[]),
                    Err(Error::Invalid(_))
                ));
            }
        }
        assert!(hard.check_sheet(&book, 0, &[chart(&[])?]).is_err());
        Ok(())
    }

    #[test]
    fn counts_repeated_hidden_positions_and_expansion_across_charts() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Data")?;
        book.add_sheet("O'Brien 2")?;
        book.set_row_hidden(0, 2, true)?;
        let horizontal = SeriesInput {
            values: "'O''Brien 2'!$C$1:$D$1",
            title_ref: None,
            ..SERIES
        };
        let pair = [horizontal, SERIES];
        let charts = [chart(&pair)?, chart(&[SERIES])?];
        let cap = ChartSeriesBudgetCap {
            max_charts_per_sheet: 2,
            max_series_per_chart: 2,
            max_points_per_sheet: 12,
        };
        assert_eq!(
            cap.check_sheet(&book, 1, &charts)?,
            ChartUsage {
                charts: 2,
                series: 3,
                plotted_points: 12,
            }
        );
        for strict in [
            ChartSeriesBudgetCap {
                max_charts_per_sheet: 1,
                ..cap
            },
            ChartSeriesBudgetCap {
                max_series_per_chart: 1,
                ..cap
            },
            ChartSeriesBudgetCap {
                max_points_per_sheet: 11,
                ..cap
            },
        ] {
            assert!(matches!(
                strict.check_sheet(&book, 1, &charts),
                Err(Error::LimitExceeded(_))
            ));
        }
        let huge = SeriesInput {
            points_per_position: usize::MAX / 2 + 1,
            ..SERIES
        };
        assert!(matches!(
            cap.check_sheet(&book, 1, &[chart(&[SERIES])?, chart(&[huge])?]),
            Err(Error::LimitExceeded(_))
        ));
        assert!(book.charts().is_empty());
        Ok(())
    }

    #[test]
    fn admits_the_full_sheet_but_refuses_one_more_chart_series_or_point() -> Result<()> {
        let book = Workbook::with_sheet_name("Data")?;
        let cap = ChartSeriesBudgetCap::default();
        let full = SeriesInput {
            categories: "Data!A1:A64",
            values: "Data!B1:B64",
            points_per_position: 1,
            ..SERIES
        };
        let row = [full; MAX_SERIES];
        let mut charts = [chart(&row)?; MAX_CHARTS];
        let used = cap.check_sheet(&book, 0, &charts)?;
        assert_eq!(used.plotted_points, cap.max_points_per_sheet);
        assert!(matches!(
            cap.check_sheet(&book, 0, &[chart(&[SERIES])?; MAX_CHARTS + 1]),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            cap.check_sheet(&book, 0, &[chart(&[SERIES; MAX_SERIES + 1])?]),
            Err(Error::LimitExceeded(_))
        ));
        let mut extra = row;
        extra[0].categories = "Data!A1:A65";
        extra[0].values = "Data!B1:B65";
        charts[MAX_CHARTS - 1] = chart(&extra)?;
        assert!(matches!(
            cap.check_sheet(&book, 0, &charts),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn refuses_external_sources_in_every_role_without_echoing_input() -> Result<()> {
        let book = Workbook::with_sheet_name("Data")?;
        let cap = ChartSeriesBudgetCap::default();
        let mut external = chart(&[SERIES])?;
        external.chart.has_external_data = true;
        assert!(matches!(
            cap.check_sheet(&book, 0, &[external]),
            Err(Error::Unsupported(_))
        ));
        for text in [
            "[1]Private!A1",
            "'[Private.xlsx]Data'!A1",
            r"'\\Private\share'!A1",
            "'//Private/share'!A1",
            "Private|'topic'!item",
            "='Private|topic'!A1",
            "DdE(Private,A1,B1)",
            "INDIRECT(Private)",
            "'Private!A1",
        ] {
            for bad in [
                SeriesInput {
                    categories: text,
                    ..SERIES
                },
                SeriesInput {
                    values: text,
                    ..SERIES
                },
                SeriesInput {
                    title_ref: Some(text),
                    ..SERIES
                },
            ] {
                let err = cap.check_sheet(&book, 0, &[chart(&[bad])?]).unwrap_err();
                assert!(err.is_unsupported());
                assert!(!format!("{err} {err:?}").contains("Private"));
            }
        }
        Ok(())
    }

    #[test]
    fn refuses_invalid_values_without_disclosing_them() -> Result<()> {
        let book = Workbook::with_sheet_name("Data")?;
        let cap = ChartSeriesBudgetCap::default();
        for min in [f64::NAN, f64::INFINITY, 1234567.0] {
            let bad = SeriesInput { min, ..SERIES };
            let err = cap.check_sheet(&book, 0, &[chart(&[bad])?]).unwrap_err();
            assert!(err.is_invalid());
            assert!(!format!("{err} {err:?}").contains(&min.to_string()));
        }
        Ok(())
    }

    #[test]
    fn preserves_excel_formula_limits_before_range_validation() -> Result<()> {
        let book = Workbook::with_sheet_name("Data")?;
        let cap = ChartSeriesBudgetCap::default();
        // Omitted arguments still count and fit below the range byte ceiling.
        for text in [
            format!("SUM({}1)", ",".repeat(255)),
            format!("{}1{}", "SUM(".repeat(65), ")".repeat(65)),
            "x".repeat(8193),
        ] {
            let bad = SeriesInput {
                title_ref: Some(&text),
                ..SERIES
            };
            assert!(matches!(
                cap.check_sheet(&book, 0, &[chart(&[bad])?]),
                Err(Error::LimitExceeded(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn rejects_invisible_characters_even_on_existing_sheets() -> Result<()> {
        let cap = ChartSeriesBudgetCap::default();
        for hidden in [
            '\u{00ad}',
            '\u{034f}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let mut book = Workbook::with_sheet_name("Data")?;
            let name = format!("A{hidden}B");
            book.add_sheet(&name)?;
            assert!(cap.check_sheet(&book, 1, &[]).is_err());
            let text = format!("'{name}'!B1");
            let bad = SeriesInput {
                title_ref: Some(&text),
                ..SERIES
            };
            assert!(cap.check_sheet(&book, 0, &[chart(&[bad])?]).is_err());
        }
        Ok(())
    }

    #[test]
    fn only_aligned_eight_digit_ascii_argb_overrides_are_valid() -> Result<()> {
        let book = Workbook::with_sheet_name("Data")?;
        let cap = ChartSeriesBudgetCap::default();
        let mut input = chart(&[SERIES, SERIES])?;
        input.series_argb = &[None, Some("00aAbB07")];
        cap.check_sheet(&book, 0, &[input])?;
        input.series_argb = &[Some("FFAABBCC")];
        assert!(cap.check_sheet(&book, 0, &[input]).is_err());
        for color in [
            "",
            "AABBCC",
            "#FFAABBCC",
            " FF00F00",
            "+1234567",
            "FF00FF0G",
            "FF00FFé",
        ] {
            let colors = [Some("FF112233"), Some(color)];
            let bad = SheetChart {
                series_argb: &colors,
                ..input
            };
            assert_eq!(
                cap.check_sheet(&book, 0, &[bad]),
                Err(Error::Invalid("invalid chart ARGB color".into()))
            );
        }
        Ok(())
    }
}
