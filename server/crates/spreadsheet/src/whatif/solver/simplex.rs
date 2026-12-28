//! Two-phase primal simplex for a finite box. Columns are ordered by
//! decision variable, slack/surplus, then artificial variable.

use super::*;

const PIVOT_TOL: f64 = 1e-10;
const ELIM_TOL: f64 = 4. * f64::EPSILON;
const ZERO_TOL: f64 = 64. * f64::EPSILON;

#[derive(Clone)]
struct Row {
    basic: usize,
    a: Vec<f64>,
    rhs: f64,
}

#[derive(Clone)]
struct Tableau {
    rows: Vec<Row>,
    // Artificial columns are a suffix and are removed before phase II.
    permanent: usize,
    scales: Vec<f64>,
}

fn max_abs(slice: &[f64]) -> f64 {
    slice.iter().fold(0_f64, |m, &x| m.max(x.abs()))
}

// Suppress roundoff from cancelling like-sized terms relative to the
// pre-elimination row and pivot scales.
fn subtract_scaled(x: f64, y: f64, scale: f64) -> Result<f64> {
    let difference = finite(x - y)?;
    let threshold = ELIM_TOL * scale.max(x.abs()).max(y.abs());
    Ok(if difference.abs() <= threshold {
        0.
    } else {
        difference
    })
}

fn eliminate(row: &mut [f64], factor: f64, pivot: &[f64]) -> Result<()> {
    let scale = max_abs(row).max(finite(factor.abs() * max_abs(pivot))?);
    for (x, &y) in row.iter_mut().zip(pivot) {
        *x = subtract_scaled(*x, finite(factor * y)?, scale)?;
    }
    Ok(())
}

impl Tableau {
    fn new(model: &Solver, budget: &mut Budget<'_>) -> Result<Self> {
        let n = model.variables.len();
        let m = model.constraints.len() + n;
        let permanent = n + m;
        let width = permanent + model.constraints.len();
        budget.charge(m * width)?;
        let mut rows = Vec::with_capacity(m);
        let mut scales = Vec::new();
        for (i, constraint) in model.constraints.iter().enumerate() {
            // Translate x = lower + y, then orient the equation to give
            // the initial slack or artificial basis a nonnegative RHS.
            let mut shifted = CompensatedSum::default();
            shifted.add(constraint.rhs);
            let mut scale = 0_f64;
            for (var, &c) in model.variables.iter().zip(&constraint.coefficients) {
                shifted.add(finite(-c * var.lower)?);
                scale = scale.max(c.abs());
            }
            if scale == 0. {
                scale = 1.;
            }
            scales.push(scale);
            let rhs = finite(shifted.total())?;
            let sign = if rhs < 0. { -1. } else { 1. };
            let mut a = vec![0.; width];
            for (x, c) in a.iter_mut().zip(&constraint.coefficients) {
                *x = sign * c / scale;
            }
            a[n + i] = match constraint.relation {
                Relation::LessEqual => sign,
                Relation::GreaterEqual => -sign,
                Relation::Equal => 0.,
            };
            let basic = if a[n + i] > 0. {
                n + i
            } else {
                a[permanent + i] = 1.;
                permanent + i
            };
            rows.push(Row {
                basic,
                a,
                rhs: finite(rhs.abs() / scale)?,
            });
        }
        for (i, var) in model.variables.iter().enumerate() {
            let basic = n + model.constraints.len() + i;
            let mut a = vec![0.; width];
            a[i] = 1.;
            a[basic] = 1.;
            rows.push(Row {
                basic,
                a,
                rhs: finite(var.upper - var.lower)?,
            });
        }
        Ok(Self {
            rows,
            permanent,
            scales,
        })
    }

    fn pivot(&mut self, leaving: usize, entering: usize, budget: &mut Budget<'_>) -> Result<()> {
        budget.step(self.rows.len() * (self.rows[leaving].a.len() + 1))?;
        let row = &mut self.rows[leaving];
        let divisor = row.a[entering];
        row.basic = entering;
        row.rhs = finite(row.rhs / divisor)?;
        for x in &mut row.a {
            *x = finite(*x / divisor)?;
        }
        row.a[entering] = 1.;
        let pivot = row.a.clone();
        let rhs = row.rhs;
        for (i, row) in self.rows.iter_mut().enumerate() {
            let factor = row.a[entering];
            if i != leaving && factor != 0. {
                let rhs_sub = finite(factor * rhs)?;
                let rhs_scale = row.rhs.abs().max(rhs_sub.abs());
                row.rhs = subtract_scaled(row.rhs, rhs_sub, rhs_scale)?.max(0.);
                eliminate(&mut row.a, factor, &pivot)?;
                row.a[entering] = 0.;
            }
        }
        Ok(())
    }

    fn maximize(&mut self, costs: &[f64], budget: &mut Budget<'_>) -> Result<()> {
        loop {
            budget.charge((1 + self.rows.len()) * costs.len())?;
            // Zero is the upper bound for the phase-I objective. Stop here
            // even if a degenerate pivot still has positive reduced cost.
            if costs.len() > self.permanent
                && self
                    .rows
                    .iter()
                    .all(|r| r.basic < self.permanent || r.rhs == 0.)
            {
                return Ok(());
            }
            // Bland's rule: first improving column, then smallest basic
            // variable among all rows attaining the minimum ratio.
            let mut entering = None;
            for (j, &cj) in costs.iter().enumerate() {
                let mut sum = CompensatedSum::default();
                sum.add(cj);
                // Only terms in this reduced cost can cancel. An unrelated
                // large coefficient must not mask improvement along this axis.
                let mut col_scale = cj.abs();
                for row in &self.rows {
                    let term = finite(-costs[row.basic] * row.a[j])?;
                    col_scale = col_scale.max(term.abs());
                    sum.add(term);
                }
                let reduced = finite(sum.total())?;
                if reduced > ZERO_TOL * col_scale {
                    entering = Some(j);
                    break;
                }
            }
            let Some(j) = entering else {
                return Ok(());
            };
            let mut best = None;
            let mut saw_tiny_positive = false;
            for (i, row) in self.rows.iter().enumerate() {
                let row_scale = max_abs(&row.a).max(1.);
                let entry = row.a[j];
                if entry > PIVOT_TOL * row_scale {
                    let ratio = finite(row.rhs / entry)?;
                    let candidate = (ratio, row.basic, i);
                    if best.is_none_or(|old| candidate < old) {
                        best = Some(candidate);
                    }
                } else if entry > 0. {
                    saw_tiny_positive = true;
                }
            }
            let Some((_, _, leaving)) = best else {
                return Err(InvalidModel(if saw_tiny_positive {
                    "ill-conditioned linear constraints"
                } else {
                    "unbounded linear objective"
                }));
            };
            self.pivot(leaving, j, budget)?;
        }
    }

    fn phase_one(&mut self, tolerance: f64, budget: &mut Budget<'_>) -> Result<()> {
        let mut costs = vec![0.; self.permanent + self.scales.len()];
        costs[self.permanent..].fill(-1.);
        self.maximize(&costs, budget)?;
        // Every artificial variable must vanish. Evict zero-valued ones
        // before dropping their columns, or remove a redundant equality.
        for i in (0..self.rows.len()).rev() {
            let row = &mut self.rows[i];
            if row.basic < self.permanent {
                continue;
            }
            if finite(row.rhs * self.scales[row.basic - self.permanent])? > tolerance {
                return Err(Infeasible);
            }
            row.rhs = 0.;
            let coefficients = &row.a[..self.permanent];
            let row_scale = max_abs(coefficients).max(1.);
            let best = coefficients
                .iter()
                .enumerate()
                .filter(|(_, x)| x.abs() > PIVOT_TOL * row_scale)
                .max_by(|(_, a), (_, b)| a.abs().total_cmp(&b.abs()))
                .map(|(j, _)| j);
            if let Some(j) = best {
                self.pivot(i, j, budget)?;
            } else if coefficients.iter().any(|&x| x != 0.) {
                return Err(InvalidModel("ill-conditioned equality"));
            } else {
                self.rows.remove(i);
            }
        }
        for row in &mut self.rows {
            row.a.truncate(self.permanent);
        }
        Ok(())
    }

    fn extreme(
        &mut self,
        model: &Solver,
        base: f64,
        costs: &[f64],
        direction: f64,
        budget: &mut Budget<'_>,
    ) -> Result<(f64, Vec<f64>)> {
        let mut objective = vec![0.; self.permanent];
        for (x, c) in objective.iter_mut().zip(costs) {
            *x = direction * c;
        }
        self.maximize(&objective, budget)?;
        let mut point: Vec<_> = model.variables.iter().map(|v| v.lower).collect();
        let mut value = CompensatedSum::default();
        value.add(base);
        for row in &self.rows {
            if row.basic < costs.len() {
                point[row.basic] = finite(point[row.basic] + row.rhs)?;
                value.add(finite(costs[row.basic] * row.rhs)?);
            }
        }
        Ok((finite(value.total())?, point))
    }
}

pub(super) fn solve(
    model: &Solver,
    base: f64,
    costs: &[f64],
    budget: &mut Budget<'_>,
) -> Result<(f64, Vec<f64>)> {
    let mut tableau = Tableau::new(model, budget)?;
    tableau.phase_one(model.tolerance, budget)?;
    match model.objective {
        Objective::Minimize => tableau.extreme(model, base, costs, -1., budget),
        Objective::Maximize => tableau.extreme(model, base, costs, 1., budget),
        Objective::Target(t) => {
            let mut high_tableau = tableau.clone();
            let (low, a) = tableau.extreme(model, base, costs, -1., budget)?;
            if (t - low).abs() <= model.tolerance {
                return Ok((t, a));
            }
            let (high, b) = high_tableau.extreme(model, base, costs, 1., budget)?;
            if (t - high).abs() <= model.tolerance {
                return Ok((t, b));
            }
            if t < low || t > high {
                return Err(Infeasible);
            }
            let weight = finite((t - low) / finite(high - low)?)?;
            let point = a
                .iter()
                .zip(b)
                .map(|(x, y)| (1. - weight) * x + weight * y)
                .collect();
            Ok((t, point))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_objective_coefficient_does_not_hide_an_independent_gain() -> crate::Result<()> {
        let [a, b, output] = ["A1", "B1", "C1"].map(|addr| CellLocation {
            sheet_index: 0,
            address: crate::CellAddr::from_a1(addr).expect("fixture address"),
        });
        let mut book = Workbook::new();
        for input in [a, b] {
            book.set_cell_value(0, input.address, CellValue::Number(0.))?;
        }
        book.set_formula(0, output.address, "100000000000000*A1+B1")?;
        let manager = ScenarioManager::new(&mut book, &[a, b]).expect("changing cells");
        let model = Solver {
            variables: vec![
                Variable {
                    input: a,
                    lower: 0.,
                    upper: 1.,
                },
                Variable {
                    input: b,
                    lower: 0.,
                    upper: 1e14,
                },
            ],
            output,
            objective: Objective::Maximize,
            constraints: vec![],
            tolerance: 1e-9,
        };
        let outcome = manager.solve(&model, &RunLimits::default());
        let SolveOutcome::Solved(solution) = outcome else {
            panic!("expected a verified optimum, got {outcome:?}");
        };
        assert_eq!(solution.changes(), &[(a, 1.), (b, 1e14)]);
        assert_eq!(solution.value(), 2e14);
        Ok(())
    }
}
