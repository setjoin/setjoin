//! Allocation-free C09 preflight for a complete proposed workbook. Use measured
//! extents and payload sizes, including repeated shared values. Refusal applies
//! to the entire proposal. The engine still owns syntax and recalculation.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::{Cell, LimitKind, LimitProfile};
use std::mem::size_of;

const PROFILE: LimitProfile = LimitProfile::EXCEL_LTSC_2024;

#[derive(Clone, Copy, Debug, Default)]
pub struct SheetScale<'a> {
    /// Highest one-based row and column, including gaps.
    pub rows: u32,
    pub columns: u32,
    /// All cells to materialize, including formulas and styled blanks.
    pub cells: usize,
    /// One decoded source per formula cell, in input order.
    pub formulas: &'a [&'a str],
    /// Additional planned storage, including expanded values, caches and
    /// scratch space. Cell structs and formula source are charged separately.
    pub extra_bytes: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub cells: usize,
    pub estimated_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScaleError {
    /// Zero-based input positions. No formula text is retained.
    pub sheet: usize,
    pub formula: Option<usize>,
    pub reason: Refusal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    LimitExceeded {
        kind: LimitKind,
        actual: usize,
        limit: usize,
    },
    Overflow(LimitKind),
    InconsistentSheet,
    MalformedFormula,
}

impl std::fmt::Display for ScaleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "XLSX sheet {}", self.sheet)?;
        if let Some(index) = self.formula {
            write!(f, " formula {index}")?;
        }
        write!(f, " refused ({:?})", self.reason)
    }
}

impl std::error::Error for ScaleError {}

/// All ceilings are inclusive. Publish usage only after every sheet passes.
pub fn classify(sheets: &[SheetScale<'_>]) -> Result<Usage, ScaleError> {
    let mut usage = Usage::default();
    // Reuse one fixed stack up to C02's 256 expression levels. Each push
    // overwrites its slot before use, even across formulas and sheets.
    let mut parents = [Expression::default(); 256];
    for (sheet, input) in sheets.iter().enumerate() {
        usage.charge_sheet(input).map_err(|reason| ScaleError {
            sheet,
            formula: None,
            reason,
        })?;
        for (index, text) in input.formulas.iter().enumerate() {
            usage
                .charge_formula(text, &mut parents)
                .map_err(|reason| ScaleError {
                    sheet,
                    formula: Some(index),
                    reason,
                })?;
        }
    }
    Ok(usage)
}

fn check(kind: LimitKind, actual: usize, limit: usize) -> Result<(), Refusal> {
    if actual > limit {
        return Err(Refusal::LimitExceeded {
            kind,
            actual,
            limit,
        });
    }
    Ok(())
}

impl Usage {
    fn charge_sheet(&mut self, sheet: &SheetScale<'_>) -> Result<(), Refusal> {
        check(
            LimitKind::Rows,
            sheet.rows as usize,
            PROFILE.max_rows as usize,
        )?;
        check(
            LimitKind::Columns,
            sheet.columns as usize,
            PROFILE.max_columns as usize,
        )?;
        self.cells = self
            .cells
            .checked_add(sheet.cells)
            .ok_or(Refusal::Overflow(LimitKind::Cells))?;
        check(LimitKind::Cells, self.cells, PROFILE.max_cells)?;

        // The full Excel rectangle exceeds u32 even for a sparse sheet.
        let area = u64::from(sheet.rows)
            .checked_mul(u64::from(sheet.columns))
            .ok_or(Refusal::Overflow(LimitKind::Cells))?;
        if sheet.cells as u64 > area || sheet.formulas.len() > sheet.cells {
            return Err(Refusal::InconsistentSheet);
        }
        let bytes = sheet
            .cells
            .checked_mul(size_of::<Cell>())
            .and_then(|base| base.checked_add(sheet.extra_bytes))
            .ok_or(Refusal::Overflow(LimitKind::EstimatedBytes))?;
        self.charge_bytes(bytes)
    }

    fn charge_bytes(&mut self, bytes: usize) -> Result<(), Refusal> {
        self.estimated_bytes = self
            .estimated_bytes
            .checked_add(bytes)
            .ok_or(Refusal::Overflow(LimitKind::EstimatedBytes))?;
        check(
            LimitKind::EstimatedBytes,
            self.estimated_bytes,
            PROFILE.max_estimated_bytes,
        )
    }

    fn charge_formula(&mut self, source: &str, parents: &mut [Expression]) -> Result<(), Refusal> {
        // Bound even whitespace before scanning. C09 counts Unicode scalars
        // after trimming and removing one optional equals sign.
        self.charge_bytes(source.len())?;
        let trimmed = source.trim();
        let text = trimmed.strip_prefix('=').unwrap_or(trimmed);
        check(
            LimitKind::FormulaLength,
            text.chars().count(),
            PROFILE.max_formula_chars,
        )?;
        check_nesting(text, parents)
    }
}

// A call wraps both its arguments and its callee (including a preceding
// LAMBDA invocation). Grouping alone does not add a function level.
#[derive(Clone, Copy, Default)]
struct Expression {
    peak: usize,
    callee: Option<usize>,
}

fn check_nesting(text: &str, parents: &mut [Expression]) -> Result<(), Refusal> {
    use Refusal::MalformedFormula;

    let mut groups = 0usize;
    let mut expr = Expression::default();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' | '\'' => {
                // Both Excel strings and quoted sheet names double delimiters.
                loop {
                    chars.find(|&c| c == ch).ok_or(MalformedFormula)?;
                    if chars.next_if_eq(&ch).is_none() {
                        break;
                    }
                }
                expr.callee = Some(0);
            }
            '[' => {
                // Structured reference headers can contain parentheses.
                let mut brackets = 1usize;
                while brackets != 0 {
                    match chars.next().ok_or(MalformedFormula)? {
                        '\'' => {
                            chars.next().ok_or(MalformedFormula)?;
                        }
                        '[' => brackets = brackets.checked_add(1).ok_or(MalformedFormula)?,
                        ']' => brackets = brackets.checked_sub(1).ok_or(MalformedFormula)?,
                        _ => {}
                    }
                }
                expr.callee = Some(0);
            }
            '(' => {
                let next = groups.checked_add(1).ok_or(MalformedFormula)?;
                check(LimitKind::NestingDepth, next, parents.len())?;
                *parents.get_mut(groups).ok_or(MalformedFormula)? = expr;
                groups = next;
                expr = Expression::default();
            }
            ')' => {
                groups = groups.checked_sub(1).ok_or(MalformedFormula)?;
                let parent = *parents.get(groups).ok_or(MalformedFormula)?;
                let depth = match parent.callee {
                    Some(callee) => callee
                        .max(expr.peak)
                        .checked_add(1)
                        .ok_or(MalformedFormula)?,
                    None => expr.peak,
                };
                check(LimitKind::NestingDepth, depth, PROFILE.max_nesting_depth)?;
                expr.peak = parent.peak.max(depth);
                expr.callee = Some(depth);
            }
            '+' | '-' | '*' | '/' | '^' | '&' | '=' | '<' | '>' | ',' | ';' | ':' | '@' | '{' => {
                expr.callee = None
            }
            '%' => {}
            c if c.is_whitespace() => {}
            _ => expr.callee = Some(0),
        }
    }
    if groups != 0 || expr.callee.is_none() {
        return Err(MalformedFormula);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: SheetScale<'static> = SheetScale {
        rows: 1,
        columns: 1,
        cells: 1,
        formulas: &[],
        extra_bytes: 0,
    };

    fn formula(text: &str) -> Result<Usage, ScaleError> {
        classify(&[SheetScale {
            formulas: &[text],
            ..ONE
        }])
    }

    fn exceeded(kind: LimitKind, actual: usize, limit: usize) -> Refusal {
        Refusal::LimitExceeded {
            kind,
            actual,
            limit,
        }
    }

    #[test]
    fn sparse_grid_reaches_xfd1048576_without_materializing_the_rectangle() {
        assert_eq!(classify(&[SheetScale::default()]), Ok(Usage::default()));
        let edge = SheetScale {
            rows: 1_048_576,
            columns: 16_384,
            ..ONE
        };
        assert_eq!(classify(&[edge]), classify(&[ONE]));
        for (rows, columns, reason) in [
            (
                1_048_577,
                1,
                exceeded(LimitKind::Rows, 1_048_577, 1_048_576),
            ),
            (1, 16_385, exceeded(LimitKind::Columns, 16_385, 16_384)),
        ] {
            let sheet = SheetScale {
                rows,
                columns,
                ..ONE
            };
            assert_eq!(classify(&[sheet]).unwrap_err().reason, reason);
        }
    }

    #[test]
    fn explicit_cells_accumulate_across_sheets_and_cannot_wrap() {
        let dense = SheetScale {
            rows: 1_000,
            columns: 1_000,
            cells: 1_000_000,
            ..ONE
        };
        assert_eq!(classify(&[dense]).unwrap().cells, 1_000_000);
        assert_eq!(
            classify(&[dense, ONE]),
            Err(ScaleError {
                sheet: 1,
                formula: None,
                reason: exceeded(LimitKind::Cells, 1_000_001, 1_000_000),
            })
        );
        let huge = SheetScale {
            cells: usize::MAX,
            ..ONE
        };
        assert_eq!(
            classify(&[ONE, huge]).unwrap_err().reason,
            Refusal::Overflow(LimitKind::Cells)
        );
    }

    #[test]
    fn inconsistent_counts_cannot_hide_cells_or_formulas() {
        for sheet in [
            SheetScale { rows: 0, ..ONE },
            SheetScale { cells: 2, ..ONE },
            SheetScale {
                formulas: &["1", "2"],
                ..ONE
            },
        ] {
            assert_eq!(
                classify(&[sheet]).unwrap_err().reason,
                Refusal::InconsistentSheet
            );
        }
    }

    #[test]
    fn formula_length_counts_scalars_and_storage_counts_bytes() {
        let source = format!(" =\"{}\" ", "界".repeat(8_190));
        assert_eq!(
            formula(&source).unwrap().estimated_bytes,
            size_of::<Cell>() + source.len()
        );
        let long = format!("\"{}\"", "界".repeat(8_191));
        let sheet = SheetScale {
            rows: 2,
            cells: 2,
            formulas: &["=1", &long],
            ..ONE
        };
        assert_eq!(
            classify(&[ONE, sheet]),
            Err(ScaleError {
                sheet: 1,
                formula: Some(1),
                reason: exceeded(LimitKind::FormulaLength, 8_193, 8_192),
            })
        );
    }

    #[test]
    fn nesting_counts_calls_and_postfix_invocations_but_ignores_literals_and_grouping() {
        let nested = format!("{}(1){}", "SUM(".repeat(64), ")".repeat(64));
        assert!(formula(&format!("={nested}+{nested}")).is_ok());
        assert!(formula(r#"=SUM("a""(((", 'Q''1)'!A1, T[[#Data],[x(]])"#).is_ok());
        for deep in [
            format!("SUM({nested})"),
            format!("LAMBDA(x,x){}", "(1)".repeat(64)),
        ] {
            assert_eq!(
                formula(&deep).unwrap_err().reason,
                exceeded(LimitKind::NestingDepth, 65, 64)
            );
        }
    }

    #[test]
    fn malformed_delimiters_and_unbounded_grouping_fail_closed() {
        for source in ["=", ")", "SUM(1", "\"(", "'a", "T[abc", "T['"] {
            assert_eq!(
                formula(source).unwrap_err().reason,
                Refusal::MalformedFormula
            );
        }
        assert_eq!(
            formula(&"(".repeat(257)).unwrap_err().reason,
            exceeded(LimitKind::NestingDepth, 257, 256)
        );
    }

    #[test]
    fn memory_includes_every_formula_and_rejects_overflow_before_allocation() {
        const BUDGET: usize = 256 * 1024 * 1024;
        let first = SheetScale {
            extra_bytes: BUDGET - 2 * size_of::<Cell>() - 1,
            ..ONE
        };
        let last = SheetScale {
            formulas: &["1"],
            ..ONE
        };
        assert_eq!(classify(&[first, last]).unwrap().estimated_bytes, BUDGET);
        let over = SheetScale {
            formulas: &["10"],
            ..ONE
        };
        assert_eq!(
            classify(&[first, over]),
            Err(ScaleError {
                sheet: 1,
                formula: Some(0),
                reason: exceeded(LimitKind::EstimatedBytes, BUDGET + 1, BUDGET),
            })
        );
        let huge = SheetScale {
            extra_bytes: usize::MAX,
            ..ONE
        };
        assert_eq!(
            classify(&[huge]).unwrap_err().reason,
            Refusal::Overflow(LimitKind::EstimatedBytes)
        );
    }
}
