//! Check one worksheet's complete decoded sparkline inventory before reading
//! values. Include hidden and retained groups alongside proposed changes.
//! Multi-sheet renders still need the workbook-wide sparkline budget.

#![forbid(unsafe_code)]

use crate::sparkline_budget_guard::{MAX_GROUPS, MAX_REFERENCED_CELLS, MAX_TOTAL_SERIES};
use crate::sparkline_data_plan::MAX_SPARKLINES_PER_GROUP;
use crate::sparkline_ref_cap_guard::SparklineRefCap;
pub use crate::sparkline_ref_cap_guard::{SparklineBudget, SparklineGroup};
use crate::{Error, LimitProfile, Result, Workbook};

/// Inclusive sheet limits. Each default can be tightened to a positive value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SparklineBudgetCap {
    pub max_groups_per_sheet: usize,
    pub max_sparklines_per_sheet: usize,
    pub max_referenced_cells_per_sheet: usize,
}

impl Default for SparklineBudgetCap {
    fn default() -> Self {
        Self {
            max_groups_per_sheet: MAX_GROUPS,
            max_sparklines_per_sheet: MAX_TOTAL_SERIES,
            max_referenced_cells_per_sheet: MAX_REFERENCED_CELLS,
        }
    }
}

impl SparklineBudgetCap {
    /// Each source is one sparkline on the zero-based destination sheet.
    /// Supply static in-workbook A1 vectors without '=' and explicit colors
    /// as eight ASCII AARRGGBB digits. Repeated positions and shared dates
    /// count once per sparkline, including blanks. No partial usage escapes.
    pub fn check_sheet(
        self,
        book: &Workbook,
        sheet: usize,
        groups: &[SparklineGroup<'_>],
    ) -> Result<SparklineBudget> {
        if !(1..=MAX_GROUPS).contains(&self.max_groups_per_sheet)
            || !(1..=MAX_TOTAL_SERIES).contains(&self.max_sparklines_per_sheet)
            || !(1..=MAX_REFERENCED_CELLS).contains(&self.max_referenced_cells_per_sheet)
        {
            return Err(Error::Invalid("invalid sparkline sheet limits".into()));
        }
        if groups.len() > self.max_groups_per_sheet {
            return Err(Error::LimitExceeded("sparkline groups per sheet".into()));
        }

        // Bound the entire batch and verify ownership before parsing or
        // resolving any reference, even when groups are split across records.
        let mut remaining = self.max_sparklines_per_sheet;
        for group in groups {
            if group.sheet != sheet || group.sources.is_empty() {
                return Err(Error::Invalid("invalid sparkline group".into()));
            }
            if group.sources.len() > MAX_SPARKLINES_PER_GROUP {
                return Err(Error::LimitExceeded("sparklines per group".into()));
            }
            remaining = remaining
                .checked_sub(group.sources.len())
                .ok_or_else(|| Error::LimitExceeded("sparklines per sheet".into()))?;
        }
        for group in groups {
            for text in group.sources.iter().copied().chain(group.date_axis) {
                check_formula(text)?;
            }
        }

        // The reference guard checks every ARGB token and worksheet name,
        // resolves whole vectors and charges checked inclusive spans and dates.
        SparklineRefCap {
            max_groups_per_sheet: self.max_groups_per_sheet,
            max_sparklines_per_group: MAX_SPARKLINES_PER_GROUP,
            max_source_cells: self.max_referenced_cells_per_sheet,
        }
        .check_sheet(book, sheet, groups)
    }
}

fn check_formula(text: &str) -> Result<()> {
    // Match the sparkline range parser's byte ceiling before building an AST.
    if text.len() > 256 {
        return Err(Error::LimitExceeded("sparkline reference bytes".into()));
    }
    let blocked = || Error::Unsupported("expected an internal sparkline reference".into());
    if text.contains(['[', ']', '\\', '/', '|']) {
        return Err(blocked());
    }
    LimitProfile::EXCEL_LTSC_2024
        .check_formula(text)
        .map_err(|error| match Error::from(error) {
            Error::LimitExceeded(_) => Error::LimitExceeded("sparkline formula limits".into()),
            _ => blocked(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CellAddr, CellValue};

    fn group<'a>(sources: &'a [&'a str]) -> SparklineGroup<'a> {
        SparklineGroup {
            sheet: 0,
            sources,
            date_axis: None,
            colors: &[],
            axis: None,
        }
    }

    #[test]
    fn charges_each_vector_and_shared_dates_across_groups() -> Result<()> {
        let mut book = Workbook::new();
        book.add_sheet("Q1's data")?;
        let pair = SparklineGroup {
            date_axis: Some("B$1:D1"),
            colors: &["00aAbB12", "FF123456"],
            ..group(&["'Q1''s data'!$XFD$1048574:XFD1048576", "$A1:A$3"])
        };
        let groups = [pair, group(&["A1:A3"])];
        let cap = SparklineBudgetCap {
            max_groups_per_sheet: 2,
            max_sparklines_per_sheet: 3,
            max_referenced_cells_per_sheet: 15,
        };
        assert_eq!(
            cap.check_sheet(&book, 0, &groups)?,
            SparklineBudget {
                groups: 2,
                series: 3,
                referenced_cells: 15,
            }
        );
        for tighter in [
            SparklineBudgetCap {
                max_groups_per_sheet: 1,
                ..cap
            },
            SparklineBudgetCap {
                max_sparklines_per_sheet: 2,
                ..cap
            },
            SparklineBudgetCap {
                max_referenced_cells_per_sheet: 14,
                ..cap
            },
        ] {
            assert!(matches!(
                tighter.check_sheet(&book, 0, &groups),
                Err(Error::LimitExceeded(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn enforces_policy_and_scope_before_formula_parsing() -> Result<()> {
        let mut book = Workbook::new();
        let other = book.add_sheet("Other")?;
        let cap = SparklineBudgetCap::default();
        assert_eq!(cap.check_sheet(&book, other, &[])?.series, 0);
        assert!(cap.check_sheet(&book, usize::MAX, &[]).is_err());
        assert!(cap.check_sheet(&book, 0, &[group(&[])]).is_err());
        let malformed = group(&["[private]Sheet!B42"]);
        let foreign = SparklineGroup {
            sheet: other,
            ..group(&["A1"])
        };
        assert!(matches!(
            cap.check_sheet(&book, 0, &[malformed, foreign]),
            Err(Error::Invalid(_))
        ));
        for bad in [0, usize::MAX] {
            for invalid in [
                SparklineBudgetCap {
                    max_groups_per_sheet: bad,
                    ..cap
                },
                SparklineBudgetCap {
                    max_sparklines_per_sheet: bad,
                    ..cap
                },
                SparklineBudgetCap {
                    max_referenced_cells_per_sheet: bad,
                    ..cap
                },
            ] {
                assert!(matches!(
                    invalid.check_sheet(&book, 0, &[]),
                    Err(Error::Invalid(_))
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn cannot_evade_the_sheet_count_by_splitting_groups() -> Result<()> {
        let book = Workbook::new();
        let cap = SparklineBudgetCap::default();
        let full = group(&["A1"; MAX_SPARKLINES_PER_GROUP]);
        let mut groups = vec![full; MAX_TOTAL_SERIES / MAX_SPARKLINES_PER_GROUP];
        assert_eq!(cap.check_sheet(&book, 0, &groups)?.series, MAX_TOTAL_SERIES);
        groups.push(group(&["A1"]));
        assert!(matches!(
            cap.check_sheet(&book, 0, &groups),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            cap.check_sheet(&book, 0, &[group(&["A1"; MAX_SPARKLINES_PER_GROUP + 1])]),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    fn both_roles<'a>(source: &'a [&'a str; 1]) -> [SparklineGroup<'a>; 2] {
        [
            group(source),
            SparklineGroup {
                date_axis: Some(source[0]),
                ..group(&["A1"])
            },
        ]
    }

    #[test]
    fn preserves_profile_limits_before_static_range_checks() {
        let book = Workbook::new();
        let cap = SparklineBudgetCap::default();
        // 65 nested calls fit inside the stricter sparkline byte budget.
        for text in [
            format!("{}1{}", "N(".repeat(65), ")".repeat(65)),
            format!("SUM({}1)", ",".repeat(255)),
            "x".repeat(8193),
            "A1:A16385".into(),
        ] {
            for bad in both_roles(&[&text]) {
                assert!(matches!(
                    cap.check_sheet(&book, 0, &[bad]),
                    Err(Error::LimitExceeded(_))
                ));
            }
        }
    }

    #[test]
    fn rejects_external_and_nonstatic_ranges_without_echoing_inputs() -> Result<()> {
        let mut book = Workbook::new();
        book.add_sheet("Private|Topic")?;
        book.add_sheet("Private\u{e0001}")?;
        book.set_cell_value(
            0,
            CellAddr::new(1, 1)?,
            CellValue::Text("PrivateValue".into()),
        )?;
        let cap = SparklineBudgetCap::default();
        for text in [
            "'[Private.xlsx]Data'!B42",
            r"'\\Private\share'!B42",
            "'https://Private/data'!B42",
            "Private|'topic'!B42",
            "'Private|Topic'!B42",
            "'Private\u{e0001}'!B42",
            "DdE(Private,A1,B42)",
            "INDIRECT(\"B42\")",
            "'Private!B42",
            "=B42",
            "A1:B42",
            "A2:A1",
            "A:A",
            "A1,B42",
        ] {
            for bad in both_roles(&[text]) {
                let err = cap.check_sheet(&book, 0, &[bad]).unwrap_err();
                assert!(err.is_unsupported());
                let message = format!("{err} {err:?}");
                assert!(!message.contains("Private"));
                assert!(!message.contains("B42"));
            }
        }
        Ok(())
    }

    #[test]
    fn checks_every_argb_digit_and_bounds_the_color_list() {
        let book = Workbook::new();
        let cap = SparklineBudgetCap::default();
        for color in [
            "AABBCC",
            "#FF001122",
            "GG123456",
            "FF12345G",
            "+1234567",
            "FF12345\n",
            "FF1234é",
        ] {
            let bad = SparklineGroup {
                colors: &["00112233", color],
                ..group(&["A1"])
            };
            let err = cap.check_sheet(&book, 0, &[bad]).unwrap_err();
            assert!(err.is_invalid());
            assert!(!format!("{err} {err:?}").contains(color));
        }
        let excess = SparklineGroup {
            colors: &["FFFFFFFF"; 9],
            ..group(&["A1"])
        };
        assert!(matches!(
            cap.check_sheet(&book, 0, &[excess]),
            Err(Error::LimitExceeded(_))
        ));
    }
}
