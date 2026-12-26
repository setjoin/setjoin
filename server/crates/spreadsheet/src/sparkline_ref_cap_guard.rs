//! Admit a worksheet's complete decoded sparkline inventory before reading
//! cells. Include pending and hidden groups from the same workbook revision.
//! For a multi-sheet render, also apply the workbook budget to the full batch.

#![forbid(unsafe_code)]

use crate::sparkline_budget_guard::{validate_sparkline_groups, MAX_GROUPS, MAX_REFERENCED_CELLS};
pub use crate::sparkline_budget_guard::{SparklineBudget, SparklineGroup};
use crate::sparkline_data_plan::MAX_SPARKLINES_PER_GROUP;
use crate::{Error, Result, Workbook};

/// Inclusive limits. Callers may lower any default to a positive value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SparklineRefCap {
    pub max_groups_per_sheet: usize,
    pub max_sparklines_per_group: usize,
    /// Charge repeated ranges and the shared date axis for each sparkline.
    pub max_source_cells: usize,
}

impl Default for SparklineRefCap {
    fn default() -> Self {
        Self {
            max_groups_per_sheet: MAX_GROUPS,
            max_sparklines_per_group: MAX_SPARKLINES_PER_GROUP,
            max_source_cells: MAX_REFERENCED_CELLS,
        }
    }
}

impl SparklineRefCap {
    /// Bind every group to the zero-based destination sheet. Sources and
    /// dates may reference another sheet in this workbook. Supply static A1
    /// vectors without a leading '=' and explicit colors as eight ARGB digits.
    pub fn check_sheet(
        self,
        book: &Workbook,
        sheet: usize,
        groups: &[SparklineGroup<'_>],
    ) -> Result<SparklineBudget> {
        if !(1..=MAX_GROUPS).contains(&self.max_groups_per_sheet)
            || !(1..=MAX_SPARKLINES_PER_GROUP).contains(&self.max_sparklines_per_group)
            || !(1..=MAX_REFERENCED_CELLS).contains(&self.max_source_cells)
        {
            return Err(Error::Invalid("invalid sparkline limits".into()));
        }
        let owner = book
            .sheet(sheet)
            .ok_or_else(|| Error::Invalid("unknown sparkline worksheet".into()))?;
        check_reference_text(owner.name())?;
        if groups.len() > self.max_groups_per_sheet {
            return Err(Error::LimitExceeded("sparkline groups per sheet".into()));
        }
        for group in groups {
            if group.sheet != sheet {
                return Err(Error::Invalid("sparkline worksheet mismatch".into()));
            }
            if group.sources.len() > self.max_sparklines_per_group {
                return Err(Error::LimitExceeded("sparklines per group".into()));
            }
        }

        // The shared guard bounds formula bytes and color counts, resolves
        // whole A1 vectors, and uses checked inclusive spans and totals.
        let budget = validate_sparkline_groups(book, groups)?;
        if budget.referenced_cells > self.max_source_cells {
            return Err(Error::LimitExceeded(
                "sparkline source cells per sheet".into(),
            ));
        }
        for group in groups {
            // The shared guard checks every ASCII hex digit but also allows RGB.
            if group.colors.iter().any(|color| color.len() != 8) {
                return Err(Error::Invalid("expected sparkline ARGB color".into()));
            }
            for text in group.sources.iter().copied().chain(group.date_axis) {
                check_reference_text(text)?;
            }
        }
        Ok(budget)
    }
}

// Even a quoted, resolvable worksheet must not hide a DDE separator or
// invisible formatting characters. The A1 parser excludes paths and books.
fn check_reference_text(text: &str) -> Result<()> {
    if text.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '|' | '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                    | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
            )
    }) {
        return Err(Error::Unsupported("unsafe sparkline reference".into()));
    }
    Ok(())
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
    fn charges_inclusive_vectors_repeats_and_dates_across_groups() -> Result<()> {
        let mut book = Workbook::new();
        book.add_sheet("Q1's data")?;
        let lines = SparklineGroup {
            date_axis: Some("B$1:D1"),
            colors: &["00aB1234", "FFFFFFFF"],
            ..group(&["'Q1''s DATA'!$XFD$1048574:XFD1048576", "$A1:$A3"])
        };
        let cap = SparklineRefCap {
            max_groups_per_sheet: 2,
            max_sparklines_per_group: 2,
            max_source_cells: 24,
        };
        assert_eq!(
            cap.check_sheet(&book, 0, &[lines; 2])?,
            SparklineBudget {
                groups: 2,
                series: 4,
                referenced_cells: 24,
            }
        );
        for tighter in [
            SparklineRefCap {
                max_groups_per_sheet: 1,
                ..cap
            },
            SparklineRefCap {
                max_sparklines_per_group: 1,
                ..cap
            },
            SparklineRefCap {
                max_source_cells: 23,
                ..cap
            },
        ] {
            assert!(matches!(
                tighter.check_sheet(&book, 0, &[lines; 2]),
                Err(Error::LimitExceeded(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn validates_policy_and_scope_even_without_sources() -> Result<()> {
        let mut book = Workbook::new();
        let cap = SparklineRefCap::default();
        assert_eq!(cap.check_sheet(&book, 0, &[])?.groups, 0);
        assert!(cap.check_sheet(&book, 1, &[]).is_err());
        assert!(cap.check_sheet(&book, 0, &[group(&[])]).is_err());
        let other = book.add_sheet("Other")?;
        assert!(cap
            .check_sheet(&book, other, &[group(&["Other!A1"])])
            .is_err());
        for bad in [0, usize::MAX] {
            for invalid in [
                SparklineRefCap {
                    max_groups_per_sheet: bad,
                    ..cap
                },
                SparklineRefCap {
                    max_sparklines_per_group: bad,
                    ..cap
                },
                SparklineRefCap {
                    max_source_cells: bad,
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
    fn refuses_external_dynamic_and_invalid_ranges_for_values_and_dates() -> Result<()> {
        let mut book = Workbook::new();
        book.add_sheet("Other")?;
        let cap = SparklineRefCap::default();
        for source in [
            "[1]Sheet1!A1",
            "'[book.xlsx]Sheet1'!A1",
            r"'\\host\share\[book.xlsx]Sheet1'!A1",
            "'https://example.invalid/[book.xlsx]Sheet1'!A1",
            "cmd|'topic'!A1",
            "=Sheet1!A1",
            "INDIRECT(\"A1\")",
            "Sheet1:Other!A1",
            "Missing!A1",
            "'Sheet1!A1",
            "Sheet1!A1:Other!B1",
            "A1,B1",
            "A1:B2",
            "A2:A1",
            "B1:A1",
            "A:A",
            "A1#",
            "A0",
            "A01",
            "A1048577",
            "XFE1",
            "A1:A99999999999999999999999",
            "A1:A16385",
            "A1\n",
            "",
        ] {
            assert!(cap.check_sheet(&book, 0, &[group(&[source])]).is_err());
            let dates = SparklineGroup {
                date_axis: Some(source),
                ..group(&["A1"])
            };
            assert!(cap.check_sheet(&book, 0, &[dates]).is_err());
        }
        Ok(())
    }

    #[test]
    fn refuses_unsafe_names_even_when_the_sheet_exists() -> Result<()> {
        let cap = SparklineRefCap::default();
        for ch in [
            '|',
            '\u{00ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let mut book = Workbook::new();
            let name = format!("data{ch}topic");
            let other = book.add_sheet(&name)?;
            let source = format!("'{name}'!A1");
            assert!(cap.check_sheet(&book, other, &[]).is_err());
            assert!(cap.check_sheet(&book, 0, &[group(&[&source])]).is_err());
            let dates = SparklineGroup {
                date_axis: Some(&source),
                ..group(&["A1"])
            };
            assert!(cap.check_sheet(&book, 0, &[dates]).is_err());
        }
        Ok(())
    }

    #[test]
    fn requires_eight_ascii_hex_digits_for_every_color() {
        let book = Workbook::new();
        for color in [
            "",
            "123456",
            "1234567",
            "123456789",
            "#1234567",
            "G0112233",
            "AA11223 ",
            "FF12345\n",
            "中12345",
        ] {
            let bad = SparklineGroup {
                colors: &["00112233", color],
                ..group(&["A1"])
            };
            assert!(SparklineRefCap::default()
                .check_sheet(&book, 0, &[bad])
                .is_err());
        }
    }

    #[test]
    fn errors_omit_formulas_sheet_names_colors_and_cell_contents() -> Result<()> {
        let mut book = Workbook::new();
        book.set_cell_value(
            0,
            CellAddr::new(1, 1)?,
            CellValue::Text("PrivateValue".into()),
        )?;
        let cap = SparklineRefCap::default();
        for bad in [
            group(&["'[PrivateBook]Data'!B42"]),
            group(&["PrivateSheet!B42"]),
            group(&["A1", "PrivateFormula(B42)"]),
            SparklineGroup {
                colors: &["PrivateColor"],
                ..group(&["A1"])
            },
        ] {
            let error = cap.check_sheet(&book, 0, &[bad]).unwrap_err();
            for message in [error.to_string(), format!("{error:?}")] {
                assert!(!message.contains("Private"));
                assert!(!message.contains("B42"));
            }
        }
        Ok(())
    }
}
