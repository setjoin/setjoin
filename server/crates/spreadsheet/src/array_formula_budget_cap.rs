//! Preflight a complete worksheet's legacy and dynamic array targets before
//! allocating followers. Supply decoded formula text and the actual proposed
//! extent. Recheck the batch on resize. A cached XLSX extent alone cannot
//! predict a dynamic result.
//!
//! This pass charges overlapping rectangles independently. It never evaluates
//! formulas, follows cell dependencies or checks placement obstructions.
//! Bare names and structured references are outside this static profile.

#![forbid(unsafe_code)]

use crate::eval::{parse_with_bindings, Expr, Reference};
use crate::formula_audit::volatile_function;
use crate::formula_security_guard::{scan_formula, Risk};
use crate::model::MAX_FORMULA_CHARS;
use crate::spill::MAX_SPILL_CELLS;
use crate::{CellAddr, Error, LimitProfile, RecalcError, Result};

const MAX_FORMULA_BYTES_PER_SHEET: usize = 16 * 1024 * 1024;
const MAX_ARRAYS_PER_SHEET: usize = 65_536;

/// One formula per anchor, with or without the leading equals sign.
#[derive(Clone, Copy)]
pub enum ArrayFormula<'a> {
    /// Inclusive top-left and bottom-right cells from the XLSX array ref.
    Legacy {
        anchor: CellAddr,
        end: CellAddr,
        text: &'a str,
    },
    /// Positive dimensions, including the anchor.
    Dynamic {
        anchor: CellAddr,
        rows: u32,
        cols: u32,
        text: &'a str,
    },
}

/// Inclusive, positive limits. Callers can tighten each default independently.
/// Each sheet is also limited to 65,536 anchors and 16 MiB of formula text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArrayFormulaBudgetCap {
    pub max_spill_cells: usize,
    pub max_sheet_cells: usize,
    /// Shared by all volatile arrays so splitting one spill cannot evade it.
    pub max_volatile_cells: usize,
}

impl Default for ArrayFormulaBudgetCap {
    fn default() -> Self {
        Self {
            max_spill_cells: MAX_SPILL_CELLS,
            max_sheet_cells: LimitProfile::EXCEL_LTSC_2024.max_cells,
            max_volatile_cells: 4_096,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArrayFormulaUsage {
    pub sheet_cells: usize,
    pub volatile_cells: usize,
}

impl ArrayFormulaBudgetCap {
    /// Include existing and proposed arrays in one call. No partial usage is
    /// published if any formula, rectangle or cumulative charge fails.
    pub fn check_sheet(self, arrays: &[ArrayFormula<'_>]) -> Result<ArrayFormulaUsage> {
        let hard = Self::default();
        if !(1..=hard.max_spill_cells).contains(&self.max_spill_cells)
            || !(1..=hard.max_sheet_cells).contains(&self.max_sheet_cells)
            || !(1..=hard.max_volatile_cells).contains(&self.max_volatile_cells)
        {
            return Err(Error::Invalid("array formula limits".into()));
        }
        if arrays.len() > MAX_ARRAYS_PER_SHEET.min(self.max_sheet_cells) {
            return Err(Error::LimitExceeded("array formula count".into()));
        }

        let mut usage = ArrayFormulaUsage::default();
        let mut bytes_left = MAX_FORMULA_BYTES_PER_SHEET;
        for &array in arrays {
            let (rows, cols, text) = match array {
                ArrayFormula::Legacy { anchor, end, text } => (
                    span(anchor.row(), end.row())?,
                    span(anchor.column(), end.column())?,
                    text,
                ),
                ArrayFormula::Dynamic {
                    anchor,
                    rows,
                    cols,
                    text,
                } => {
                    check_extent(anchor.row(), rows, CellAddr::MAX_ROW)?;
                    check_extent(anchor.column(), cols, CellAddr::MAX_COLUMN)?;
                    (rows, cols, text)
                }
            };
            let cells = rows
                .checked_mul(cols)
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n <= self.max_spill_cells)
                .ok_or_else(|| Error::LimitExceeded("array spill cells".into()))?;
            usage.sheet_cells = usage
                .sheet_cells
                .checked_add(cells)
                .filter(|&n| n <= self.max_sheet_cells)
                .ok_or_else(|| Error::LimitExceeded("worksheet array cells".into()))?;
            bytes_left = bytes_left
                .checked_sub(text.len())
                .ok_or_else(|| Error::LimitExceeded("worksheet array formula bytes".into()))?;
            if check_formula(text)? {
                usage.volatile_cells = usage
                    .volatile_cells
                    .checked_add(cells)
                    .filter(|&n| n <= self.max_volatile_cells)
                    .ok_or_else(|| Error::LimitExceeded("volatile array cells".into()))?;
            }
        }
        Ok(usage)
    }
}

fn span(first: u32, last: u32) -> Result<u32> {
    last.checked_sub(first)
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| Error::Invalid("reversed array formula range".into()))
}

fn check_extent(first: u32, count: u32, maximum: u32) -> Result<()> {
    let offset = count
        .checked_sub(1)
        .ok_or_else(|| Error::Invalid("empty array formula dimension".into()))?;
    if first.checked_add(offset).is_none_or(|end| end > maximum) {
        return Err(Error::LimitExceeded("array formula grid boundary".into()));
    }
    Ok(())
}

fn blocked() -> Error {
    Error::Unsupported("unsafe or unsupported array formula".into())
}

fn formula_limit() -> Error {
    Error::LimitExceeded("array formula complexity".into())
}

// Run the profile first so a parser depth refusal retains its limit class.
// Never forward diagnostics that could include formula text or sheet names.
fn check_formula(text: &str) -> Result<bool> {
    if text.len() > 4 * MAX_FORMULA_CHARS + 1
        || text
            .strip_prefix('=')
            .unwrap_or(text)
            .chars()
            .nth(MAX_FORMULA_CHARS)
            .is_some()
    {
        return Err(formula_limit());
    }
    LimitProfile::EXCEL_LTSC_2024
        .check_formula(text)
        .map_err(|error| match error {
            RecalcError::LimitExceeded { .. } => formula_limit(),
            _ => blocked(),
        })?;
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
    {
        return Err(blocked());
    }
    scan_formula(text).map_err(|risk| match risk {
        Risk::LimitExceeded => formula_limit(),
        _ => blocked(),
    })?;

    // Inspect authored calls in every branch, including whitespace-separated
    // invocations. No workbook bindings are available to resolve bare names.
    let root = parse_with_bindings(text, false).map_err(|_| blocked())?;
    let mut pending = vec![&root];
    let mut volatile = false;
    while let Some(node) = pending.pop() {
        let children = match node {
            Expr::Call { name, args } => {
                volatile |= check_call(name)?;
                args
            }
            Expr::Invoke { callee, args } => {
                let Expr::Name(name) = callee.as_ref() else {
                    return Err(blocked());
                };
                volatile |= check_call(name)?;
                args
            }
            Expr::Array { values, .. } => values,
            Expr::Binary { left, right, .. } => {
                pending.try_reserve(2).map_err(|_| formula_limit())?;
                pending.push(left);
                pending.push(right);
                continue;
            }
            Expr::Unary { operand, .. }
            | Expr::Percent(operand)
            | Expr::ImplicitIntersect(operand) => {
                pending.push(operand);
                continue;
            }
            Expr::Name(_) | Expr::StructuredRef(_) => return Err(blocked()),
            Expr::Error(error) if error.eq_ignore_ascii_case("#REF!") => return Err(blocked()),
            Expr::Reference(Reference { sheet, .. }) | Expr::SpillRef { sheet, .. } => {
                if sheet
                    .as_ref()
                    .is_some_and(|s| s.chars().any(unsafe_name_char))
                {
                    return Err(blocked());
                }
                continue;
            }
            Expr::Number(_) | Expr::Text(_) | Expr::Bool(_) | Expr::Error(_) | Expr::Missing => {
                continue;
            }
        };
        pending
            .try_reserve(children.len())
            .map_err(|_| formula_limit())?;
        pending.extend(children);
    }
    Ok(volatile)
}

fn check_call(name: &str) -> Result<bool> {
    // The general scanner permits literal HTTPS links. Arrays must stay local.
    let bare = name.rsplit('.').next().ok_or_else(blocked)?;
    if bare.eq_ignore_ascii_case("HYPERLINK") {
        return Err(blocked());
    }
    Ok(volatile_function(bare).is_some())
}

fn unsafe_name_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dynamic(anchor: CellAddr, rows: u32, cols: u32, text: &str) -> ArrayFormula<'_> {
        ArrayFormula::Dynamic {
            anchor,
            rows,
            cols,
            text,
        }
    }

    fn limited(result: Result<ArrayFormulaUsage>) {
        assert!(matches!(result, Err(Error::LimitExceeded(_))), "{result:?}");
    }

    #[test]
    fn validates_policy_even_for_empty_sheets() {
        let cap = ArrayFormulaBudgetCap::default();
        assert_eq!(cap.check_sheet(&[]), Ok(ArrayFormulaUsage::default()));
        for invalid in [
            ArrayFormulaBudgetCap {
                max_sheet_cells: 0,
                ..cap
            },
            ArrayFormulaBudgetCap {
                max_spill_cells: MAX_SPILL_CELLS + 1,
                ..cap
            },
            ArrayFormulaBudgetCap {
                max_volatile_cells: usize::MAX,
                ..cap
            },
        ] {
            assert!(matches!(invalid.check_sheet(&[]), Err(Error::Invalid(_))));
        }
    }

    #[test]
    fn counts_both_kinds_including_anchors_and_overlaps() -> Result<()> {
        let cap = ArrayFormulaBudgetCap {
            max_spill_cells: 6,
            max_sheet_cells: 10,
            ..ArrayFormulaBudgetCap::default()
        };
        let anchor = CellAddr::new(2, 3)?;
        let legacy = ArrayFormula::Legacy {
            anchor,
            end: CellAddr::new(4, 4)?,
            text: "A1:B3*2",
        };
        let spill = dynamic(anchor, 2, 2, "=_xlfn.SEQUENCE(2,2)");
        let single = ArrayFormula::Legacy {
            anchor,
            end: anchor,
            text: "=1",
        };
        limited(cap.check_sheet(&[legacy, spill, single]));
        limited(cap.check_sheet(&[legacy, legacy]));
        limited(cap.check_sheet(&[dynamic(anchor, 1, 7, "1")]));
        assert_eq!(cap.check_sheet(&[legacy, spill])?.sheet_cells, 10);
        assert_eq!(cap.check_sheet(&[single])?.sheet_cells, 1);
        Ok(())
    }

    #[test]
    fn grid_edges_zero_dimensions_and_overflow_are_checked_before_expansion() -> Result<()> {
        let cap = ArrayFormulaBudgetCap::default();
        let first = CellAddr::new(1, 1)?;
        let last = CellAddr::new(CellAddr::MAX_ROW, CellAddr::MAX_COLUMN)?;
        let check = |rows, cols| cap.check_sheet(&[dynamic(last, rows, cols, "1")]);
        assert_eq!(check(1, 1)?.sheet_cells, 1);
        for (rows, cols) in [(0, 1), (1, 0)] {
            assert!(matches!(check(rows, cols), Err(Error::Invalid(_))));
        }
        for (rows, cols) in [(2, 1), (1, 2), (u32::MAX, u32::MAX)] {
            limited(check(rows, cols));
        }
        for end in [CellAddr::new(1, 2)?, CellAddr::new(2, 1)?] {
            let reversed = ArrayFormula::Legacy {
                anchor: CellAddr::new(2, 2)?,
                end,
                text: "1",
            };
            assert!(matches!(
                cap.check_sheet(&[reversed]),
                Err(Error::Invalid(_))
            ));
        }
        limited(cap.check_sheet(&[ArrayFormula::Legacy {
            anchor: first,
            end: last,
            text: "1",
        }]));
        let exact = dynamic(first, 256, 256, "SEQUENCE(256,256)");
        assert_eq!(cap.check_sheet(&[exact])?.sheet_cells, MAX_SPILL_CELLS);
        limited(cap.check_sheet(&[dynamic(first, 65_537, 1, "1")]));
        limited(cap.check_sheet(&vec![exact; MAX_ARRAYS_PER_SHEET + 1]));
        Ok(())
    }

    #[test]
    fn ltsc_limits_survive_parser_and_security_refusals() -> Result<()> {
        let cap = ArrayFormulaBudgetCap::default();
        let anchor = CellAddr::new(1, 1)?;
        let check = |text: &str| cap.check_sheet(&[dynamic(anchor, 1, 1, text)]);
        let nested = |n| format!("{}1{}", "SUM(".repeat(n), ")".repeat(n));
        let args = |n| format!("=SUM({})", vec!["1"; n].join(","));
        let literal = |n| format!("=\"{}\"", "界".repeat(n));
        check(&nested(64))?;
        check(&args(255))?;
        check(&literal(8_190))?;
        limited(check(&nested(65)));
        limited(check(&"1+".repeat(500)));
        limited(check(&args(256)));
        limited(check(&literal(8_191)));
        limited(check(&format!("1{}", " ".repeat(MAX_FORMULA_CHARS))));
        let secret = format!("=\"private{}\"", "a".repeat(MAX_FORMULA_CHARS));
        assert_eq!(check(&secret), Err(formula_limit()));
        Ok(())
    }

    #[test]
    fn charges_volatile_calls_once_per_rectangle_even_in_unreachable_branches() -> Result<()> {
        let cap = ArrayFormulaBudgetCap {
            max_volatile_cells: 4,
            ..ArrayFormulaBudgetCap::default()
        };
        let anchor = CellAddr::new(1, 1)?;
        let small = dynamic(anchor, 2, 2, "=IF(FALSE,rAnD ()+TODAY(),1)");
        assert_eq!(cap.check_sheet(&[small])?.volatile_cells, 4);
        let legacy = ArrayFormula::Legacy {
            anchor,
            end: anchor,
            text: "NOW()",
        };
        limited(cap.check_sheet(&[small, legacy]));
        for text in [
            "=_xlfn.RandArray(5)",
            "=SUM(1,RANDBETWEEN(1,10))",
            "=IF(FALSE,OFFSET(A1,0,0),1)",
            r#"=CELL("address",A1)"#,
            r#"=INFO("osversion")"#,
            "=-@TODAY()%",
            "={1,NOW()}",
        ] {
            limited(cap.check_sheet(&[dynamic(anchor, 5, 1, text)]));
        }
        for text in [
            r#"="RAND() ""NOW()"" | DDE()" & 'TODAY()'!B2"#,
            "=\"first\tline\r\nnext\"",
            "=A1#",
            "=_xlfn._xlws.FILTER(A1:A5,B1:B5)",
        ] {
            assert_eq!(
                cap.check_sheet(&[dynamic(anchor, 5, 1, text)])?
                    .volatile_cells,
                0
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_external_network_dde_and_opaque_inputs_without_echoing_text() -> Result<()> {
        let cap = ArrayFormulaBudgetCap::default();
        let anchor = CellAddr::new(1, 1)?;
        for text in [
            "",
            "=   ",
            "=SUM(\"private\",",
            "=[private.xlsx]Data!A1",
            "='[private.xlsx]Data'!A1",
            r#"="\\private\share""#,
            r"='\\private\share\[Book.xlsx]Data'!A1",
            r#"="//private/share""#,
            "=private|'topic'!item",
            r#"=IF(FALSE,_xlfn.DDE("private","topic","item"),1)"#,
            r#"=HYPERLINK("https://private.example")"#,
            r#"=WEBSERVICE("https://private.example")"#,
            r#"=INDIRECT("[private.xlsx]Data!A1")"#,
            "=private()",
            "=private",
            "=private[Column]",
            "='pri\u{200b}vate'!A1",
            "='pri\u{e0061}vate'!A1",
            "='pri\tvate'!A1#",
            "=\"private\u{007f}\"",
            "=private\u{0000}",
        ] {
            let err = cap.check_sheet(&[dynamic(anchor, 1, 1, text)]).unwrap_err();
            assert_eq!(err, blocked());
            assert!(!format!("{err} {err:?}").contains("private"));
        }
        Ok(())
    }
}
