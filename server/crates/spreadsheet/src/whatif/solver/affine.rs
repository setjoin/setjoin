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
    check.cell(model.output, 0, None)?;
    Ok(())
}

struct Check<'a, 'b> {
    book: &'a Workbook,
    model: &'a Solver,
    budget: &'a mut Budget<'b>,
}

const UNSUPPORTED: Failure = InvalidModel("expected scalar affine arithmetic or SUM");
const MAX_DEPTH: usize = 32;

impl Check<'_, '_> {
    fn cell(
        &mut self,
        at: CellLocation,
        depth: usize,
        sum_start: Option<(u32, u32)>,
    ) -> Result<bool> {
        self.budget.charge(1)?;
        let cell = self.book.cell(at.sheet_index, at.address);
        if let Some(text) = cell.and_then(|c| c.formula.as_deref()) {
            self.budget.charge(text.len())?;
            let expression = parse_formula(text).map_err(|_| UNSUPPORTED)?;
            return self.depends(&expression, at.sheet_index, depth, false);
        }
        match cell.map(|c| &c.value) {
            Some(CellValue::Number(_) | CellValue::Date(_)) => {
                Ok(self.model.variables.iter().any(|v| v.input == at))
            }
            None | Some(CellValue::Empty) => {
                let (top, left) = sum_start.ok_or(UNSUPPORTED)?;
                self.exclude_spill(at, top, left)?;
                Ok(false)
            }
            _ => Err(UNSUPPORTED),
        }
    }

    // A trial can create a spill even if the live workbook has none. Its
    // intersection with the SUM rectangle starts on the top or left edge,
    // unless the anchor is inside and already checked by the range walk.
    fn exclude_spill(&mut self, at: CellLocation, top: u32, left: u32) -> Result<()> {
        let row = at.address.row();
        let col = at.address.column();
        let first_row = if row == top { 1 } else { row };
        let first_col = if col == left { 1 } else { col };
        if first_row == row && first_col == col {
            return Ok(());
        }
        let sheet = self.book.sheet(at.sheet_index).ok_or(UNSUPPORTED)?;
        // Each occupied cell blocks all anchors above and to its left.
        let mut blocked = first_col - 1;
        for (_, data) in sheet.rows.range(first_row..=row).rev() {
            self.budget.charge(1)?;
            for (&column, cell) in data.cells.range(blocked + 1..=col).rev() {
                self.budget.charge(1)?;
                if let Some(text) = &cell.formula {
                    self.budget.charge(text.len())?;
                    let expression = parse_formula(text).map_err(|_| UNSUPPORTED)?;
                    if !is_scalar(&expression, 0) {
                        return Err(UNSUPPORTED);
                    }
                } else if cell.value.is_empty() {
                    continue;
                }
                blocked = column;
                break;
            }
            if blocked == col {
                break;
            }
        }
        Ok(())
    }

    fn depends(
        &mut self,
        expression: &Expr,
        sheet: usize,
        depth: usize,
        in_sum: bool,
    ) -> Result<bool> {
        if depth >= MAX_DEPTH {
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
                if !in_sum && (start_row != end_row || start_column != end_column) {
                    return Err(UNSUPPORTED);
                }
                let mut any = false;
                let top = start_row.min(end_row);
                let left = start_column.min(end_column);
                for row in top..=start_row.max(end_row) {
                    for col in left..=start_column.max(end_column) {
                        let address = CellAddr::new(row, col).map_err(|_| UNSUPPORTED)?;
                        any |= self.cell(
                            CellLocation {
                                sheet_index,
                                address,
                            },
                            next,
                            in_sum.then_some((top, left)),
                        )?;
                    }
                }
                Ok(any)
            }
            _ => Err(UNSUPPORTED),
        }
    }
}

// Only the shape of a potential spill source matters here.
fn is_scalar(expr: &Expr, depth: usize) -> bool {
    if depth >= MAX_DEPTH {
        return false;
    }
    match expr {
        Expr::Number(_) | Expr::Text(_) | Expr::Bool(_) | Expr::Error(_) => true,
        Expr::Reference(r) => matches!(r.shape, RefShape::Cells {
            start_row, start_column, end_row, end_column
        } if start_row == end_row && start_column == end_column),
        Expr::Unary { operand, .. } | Expr::Percent(operand) => is_scalar(operand, depth + 1),
        Expr::Binary { left, right, .. } => {
            is_scalar(left, depth + 1) && is_scalar(right, depth + 1)
        }
        Expr::Call { name, .. } => name.eq_ignore_ascii_case("SUM"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(address: &str) -> CellLocation {
        CellLocation {
            sheet_index: 0,
            address: CellAddr::from_a1(address).unwrap(),
        }
    }

    fn maximize(book: &mut Workbook, formula: &str) -> SolveOutcome {
        let input = at("A1");
        let output = at("C1");
        book.set_cell_value(0, input.address, CellValue::Number(1.))
            .unwrap();
        book.set_formula(0, output.address, formula).unwrap();
        let model = Solver {
            variables: vec![Variable {
                input,
                lower: 0.,
                upper: 10.,
            }],
            output,
            objective: Objective::Maximize,
            constraints: vec![],
            tolerance: 1e-9,
        };
        ScenarioManager::new(book, &[input])
            .unwrap()
            .solve(&model, &RunLimits::default())
    }

    #[test]
    fn sum_ignores_missing_and_explicit_blanks() {
        let mut book = Workbook::new();
        book.set_cell_value(0, at("A3").address, CellValue::Number(3.))
            .unwrap();
        for explicit in [false, true] {
            if explicit {
                book.set_cell_value(0, at("A2").address, CellValue::Empty)
                    .unwrap();
            }
            assert_eq!(book.cell(0, at("A2").address).is_some(), explicit);
            let outcome = maximize(&mut book, "SUM(A1:A3)");
            let SolveOutcome::Solved(solution) = outcome else {
                panic!("expected a solution, got {outcome:?}");
            };
            assert_eq!(solution.changes(), &[(at("A1"), 10.)]);
            assert_eq!(solution.value(), 13.);
        }
    }

    #[test]
    fn blank_handling_does_not_hide_scalar_blanks_or_nonlinear_formulas() {
        let mut book = Workbook::new();
        assert!(matches!(
            maximize(&mut book, "A1+A2"),
            SolveOutcome::InvalidModel(_)
        ));
        book.set_formula(0, at("A3").address, "A1*A1").unwrap();
        assert!(matches!(
            maximize(&mut book, "SUM(A1:A3)"),
            SolveOutcome::InvalidModel(_)
        ));
    }

    #[test]
    fn sum_does_not_treat_a_pending_spill_as_a_blank() {
        let mut book = Workbook::new();
        book.set_formula(0, at("B1").address, "A1*2").unwrap();
        book.set_formula(0, at("A2").address, "A1*A1").unwrap();
        assert!(matches!(
            maximize(&mut book, "SUM(B1:B2)"),
            SolveOutcome::Solved(solution) if solution.value() == 20.
        ));
        book.set_array_formula(0, at("A2").address, "A1*A1*{0,1}")
            .unwrap();
        assert!(matches!(
            maximize(&mut book, "SUM(B1:B2)"),
            SolveOutcome::InvalidModel(_)
        ));
    }
}
