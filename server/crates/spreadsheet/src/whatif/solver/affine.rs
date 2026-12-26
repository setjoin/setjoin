//! Prove the scalar objective is affine before relying on vertex extrema.
//! Only track dependence here. All numerical results come from full recalc.

use super::*;
use crate::eval::{parse_formula, BinaryOp, Expr, RefShape};
use crate::CellAddr;

pub(super) fn check(book: &Workbook, model: &Solver, budget: &mut Budget<'_>) -> Result<()> {
    let mut check = Check {
        book,
        model,
        budget,
    };
    check.cell(model.output, 0)?;
    Ok(())
}

struct Check<'a, 'b> {
    book: &'a Workbook,
    model: &'a Solver,
    budget: &'a mut Budget<'b>,
}

const UNSUPPORTED: Failure = InvalidModel("expected scalar affine arithmetic or SUM");

impl Check<'_, '_> {
    fn cell(&mut self, at: CellLocation, depth: usize) -> Result<bool> {
        self.budget.charge(1)?;
        let cell = self
            .book
            .cell(at.sheet_index, at.address)
            .ok_or(UNSUPPORTED)?;
        if let Some(text) = &cell.formula {
            self.budget.charge(text.len())?;
            let expression = parse_formula(text).map_err(|_| UNSUPPORTED)?;
            self.depends(&expression, at.sheet_index, depth, false)
        } else if matches!(cell.value, CellValue::Number(_) | CellValue::Date(_)) {
            Ok(self.model.variables.iter().any(|v| v.input == at))
        } else {
            Err(UNSUPPORTED)
        }
    }

    fn depends(
        &mut self,
        expression: &Expr,
        sheet: usize,
        depth: usize,
        allow_range: bool,
    ) -> Result<bool> {
        if depth >= 32 {
            return Err(LimitExceeded);
        }
        self.budget.charge(1)?;
        let next = depth + 1;
        match expression {
            Expr::Number(_) => Ok(false),
            Expr::Unary { operand, .. } | Expr::Percent(operand) => {
                self.depends(operand, sheet, next, false)
            }
            Expr::Binary { op, left, right } => {
                let a = self.depends(left, sheet, next, false)?;
                let b = self.depends(right, sheet, next, false)?;
                match op {
                    BinaryOp::Add | BinaryOp::Sub => Ok(a || b),
                    BinaryOp::Mul if !(a && b) => Ok(a || b),
                    BinaryOp::Div if !b => Ok(a),
                    _ => Err(UNSUPPORTED),
                }
            }
            Expr::Call { name, args } if name.eq_ignore_ascii_case("SUM") => {
                let mut any = false;
                for arg in args {
                    any |= self.depends(arg, sheet, next, true)?;
                }
                Ok(any)
            }
            Expr::Reference(reference) => {
                let sheet_index = match &reference.sheet {
                    Some(name) => self.book.sheet_index(name).ok_or(UNSUPPORTED)?,
                    None => sheet,
                };
                let RefShape::Cells {
                    start_row,
                    start_column,
                    end_row,
                    end_column,
                } = reference.shape
                else {
                    return Err(UNSUPPORTED);
                };
                if !allow_range && (start_row != end_row || start_column != end_column) {
                    return Err(UNSUPPORTED);
                }
                let mut any = false;
                for row in start_row.min(end_row)..=start_row.max(end_row) {
                    for col in start_column.min(end_column)..=start_column.max(end_column) {
                        let address = CellAddr::new(row, col).map_err(|_| UNSUPPORTED)?;
                        any |= self.cell(
                            CellLocation {
                                sheet_index,
                                address,
                            },
                            next,
                        )?;
                    }
                }
                Ok(any)
            }
            _ => Err(UNSUPPORTED),
        }
    }
}
