use super::*;
use crate::sum::CompensatedSum;

mod affine;

pub const MAX_VARIABLES: usize = 6;
pub const MAX_CONSTRAINTS: usize = 32;

#[derive(Clone, Copy, Debug)]
pub struct Variable {
    pub input: CellLocation,
    pub lower: f64,
    pub upper: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct GoalSeek {
    pub variable: Variable,
    pub output: CellLocation,
    pub target: f64,
    /// Absolute tolerance on the recalculated output.
    pub tolerance: f64,
}

#[derive(Clone, Copy, Debug)]
pub enum Objective {
    Minimize,
    Maximize,
    Target(f64),
}

#[derive(Clone, Copy, Debug)]
pub enum Relation {
    LessEqual,
    Equal,
    GreaterEqual,
}

#[derive(Clone, Debug)]
pub struct Constraint {
    /// Dot product with the decision variables in declaration order.
    pub coefficients: Vec<f64>,
    pub relation: Relation,
    pub rhs: f64,
}

#[derive(Clone, Debug)]
pub struct Solver {
    pub variables: Vec<Variable>,
    pub output: CellLocation,
    pub objective: Objective,
    pub constraints: Vec<Constraint>,
    /// Absolute tolerance for constraint residuals and target matching.
    pub tolerance: f64,
}

#[must_use]
#[derive(Debug)]
pub enum SolveOutcome {
    Solved(Solution),
    Infeasible,
    LimitExceeded,
    Cancelled,
    InvalidModel(&'static str),
}

impl From<Result<Solution>> for SolveOutcome {
    fn from(result: Result<Solution>) -> Self {
        match result {
            Ok(solution) => Self::Solved(solution),
            Err(Infeasible) => Self::Infeasible,
            Err(LimitExceeded) => Self::LimitExceeded,
            Err(Cancelled) => Self::Cancelled,
            Err(InvalidModel(reason)) => Self::InvalidModel(reason),
        }
    }
}

/// An opaque, single-use proposal tied to one manager revision.
#[derive(Debug)]
pub struct Solution {
    candidate: Box<Workbook>,
    changes: Vec<(CellLocation, f64)>,
    value: f64,
    revision: Arc<()>,
    cancel: CancelToken,
}

impl Solution {
    pub fn changes(&self) -> &[(CellLocation, f64)] {
        &self.changes
    }

    pub fn value(&self) -> f64 {
        self.value
    }
}

impl ScenarioManager<'_> {
    pub fn confirm(&mut self, solution: Solution) -> Result<()> {
        if !Arc::ptr_eq(&self.revision, &solution.revision) {
            return Err(InvalidModel("stale or foreign solution"));
        }
        self.publish(*solution.candidate, &solution.cancel)
    }

    pub fn goal_seek(&self, goal: GoalSeek, limits: &RunLimits) -> SolveOutcome {
        self.seek(goal, limits).into()
    }

    pub fn solve(&self, model: &Solver, limits: &RunLimits) -> SolveOutcome {
        self.optimize(model, limits).into()
    }

    fn validate_search(
        &self,
        vars: &[Variable],
        output: CellLocation,
        tolerance: f64,
    ) -> Result<()> {
        bounded(vars.len(), MAX_VARIABLES)?;
        formula(self.live, output)?;
        if finite(tolerance)? <= 0.0 {
            return Err(InvalidModel("expected positive tolerance"));
        }
        for (i, var) in vars.iter().enumerate() {
            if !self.inputs.contains(&var.input)
                || vars[..i].iter().any(|other| other.input == var.input)
                || !matches!(input(self.live, var.input)?, CellValue::Number(_))
                || finite(var.lower)? > finite(var.upper)?
            {
                return Err(InvalidModel("invalid decision variable"));
            }
        }
        Ok(())
    }

    fn proposal(
        &self,
        trial: Workbook,
        changes: Vec<(CellLocation, f64)>,
        value: f64,
        cancel: &CancelToken,
    ) -> Result<Solution> {
        verify_candidate(&trial)?;
        check_cancel(cancel)?;
        Ok(Solution {
            candidate: Box::new(trial),
            changes,
            value,
            revision: self.revision.clone(),
            cancel: cancel.clone(),
        })
    }

    fn seek(&self, goal: GoalSeek, limits: &RunLimits) -> Result<Solution> {
        let mut budget = Budget::new(limits)?;
        let var = goal.variable;
        self.validate_search(&[var], goal.output, goal.tolerance)?;
        let target = finite(goal.target)?;
        let mut trial = budget.scratch(self.live)?;
        let mut sample = |x: f64| {
            budget.step(1)?;
            write(&mut trial, var.input, &CellValue::Number(x))?;
            evaluate(&mut trial, goal.output, &mut budget)
        };

        // Probe both sides before accepting even an endpoint. The monotone
        // contract is checked at every observation, not inferred from signs.
        let mid = var.lower.midpoint(var.upper);
        let xs = [
            var.lower,
            var.lower.midpoint(mid),
            mid,
            mid.midpoint(var.upper),
            var.upper,
        ];
        let mut ys = [0.; 5];
        for (y, &x) in ys.iter_mut().zip(&xs) {
            *y = sample(x)?;
        }
        let increasing = ys[0] <= ys[4];
        if ys
            .windows(2)
            .any(|w| if increasing { w[0] > w[1] } else { w[0] < w[1] })
        {
            return Err(InvalidModel("non-monotone goal"));
        }
        let within = |y: f64| (y - target).abs() <= goal.tolerance;
        let x = if let Some(i) = ys.iter().position(|&y| within(y)) {
            xs[i]
        } else {
            let i = ys
                .windows(2)
                .position(|w| between(target, w[0], w[1]))
                .ok_or(Infeasible)?;
            let (mut lo, mut hi) = (xs[i], xs[i + 1]);
            let (mut left, mut right) = (ys[i], ys[i + 1]);
            loop {
                let x = lo.midpoint(hi);
                if x == lo || x == hi {
                    return Err(Infeasible);
                }
                let y = sample(x)?;
                if !between(y, left, right) {
                    return Err(InvalidModel("non-monotone goal"));
                }
                if within(y) {
                    break x;
                }
                if between(target, left, y) {
                    (hi, right) = (x, y);
                } else {
                    (lo, left) = (x, y);
                }
            }
        };
        budget.step(1)?;
        write(&mut trial, var.input, &CellValue::Number(x))?;
        let value = evaluate(&mut trial, goal.output, &mut budget)?;
        if !within(value) {
            return Err(InvalidModel("goal verification failed"));
        }
        self.proposal(trial, vec![(var.input, x)], value, budget.cancel)
    }

    fn optimize(&self, model: &Solver, limits: &RunLimits) -> Result<Solution> {
        let mut budget = Budget::new(limits)?;
        let vars = &model.variables;
        self.validate_search(vars, model.output, model.tolerance)?;
        let n = vars.len();
        if model.constraints.len() > MAX_CONSTRAINTS {
            return Err(LimitExceeded);
        }
        for row in &model.constraints {
            if row.coefficients.len() != n
                || !row.rhs.is_finite()
                || row.coefficients.iter().any(|x| !x.is_finite())
            {
                return Err(InvalidModel("invalid linear constraint"));
            }
        }
        if let Objective::Target(target) = model.objective {
            finite(target)?;
        }
        let mut trial = budget.scratch(self.live)?;
        affine::check(self.live, model, &mut budget)?;
        let mut planes = model.constraints.clone();
        for (i, var) in vars.iter().enumerate() {
            for rhs in [var.lower, var.upper] {
                let mut coefficients = vec![0.; n];
                coefficients[i] = 1.;
                planes.push(Constraint {
                    coefficients,
                    relation: Relation::Equal,
                    rhs,
                });
            }
        }

        // Every nonempty bounded polytope has vertices. Try each choice
        // of n active planes, including bounds. Never return a partial best.
        let mut active: Vec<_> = (0..n).collect();
        let mut lowest: Option<(f64, Vec<f64>)> = None;
        let mut highest: Option<(f64, Vec<f64>)> = None;
        loop {
            budget.step(n.pow(3) + n * planes.len())?;
            if let Some(mut point) = intersection(&planes, &active)? {
                if model.feasible(&mut point)? {
                    let value = model.sample(&mut trial, &point, &mut budget)?;
                    if lowest.as_ref().is_none_or(|(low, _)| value < *low) {
                        lowest = Some((value, point.clone()));
                    }
                    if highest.as_ref().is_none_or(|(high, _)| value > *high) {
                        highest = Some((value, point));
                    }
                }
            }
            let Some(i) = (0..n).rev().find(|&i| active[i] < planes.len() - n + i) else {
                break;
            };
            active[i] += 1;
            for j in i + 1..n {
                active[j] = active[j - 1] + 1;
            }
        }

        let (low, a) = lowest.ok_or(Infeasible)?;
        let (high, b) = highest.ok_or(Infeasible)?;
        let (expected, mut point) = match model.objective {
            Objective::Minimize => (low, a),
            Objective::Maximize => (high, b),
            Objective::Target(t) if (t - low).abs() <= model.tolerance => (t, a),
            Objective::Target(t) if (t - high).abs() <= model.tolerance => (t, b),
            Objective::Target(t) if between(t, low, high) => {
                // Convex combinations preserve all linear constraints.
                let weight = (t - low) / finite(high - low)?;
                (
                    t,
                    a.iter()
                        .zip(b)
                        .map(|(x, y)| (1. - weight) * x + weight * y)
                        .collect(),
                )
            }
            Objective::Target(_) => return Err(Infeasible),
        };
        budget.step(n * planes.len())?;
        if !model.feasible(&mut point)? {
            return Err(InvalidModel("constraint verification failed"));
        }
        let value = model.sample(&mut trial, &point, &mut budget)?;
        if (value - expected).abs() > model.tolerance {
            return Err(InvalidModel("objective verification failed"));
        }
        let changes = vars.iter().map(|v| v.input).zip(point).collect();
        self.proposal(trial, changes, value, budget.cancel)
    }
}

fn between(y: f64, a: f64, b: f64) -> bool {
    a.min(b) <= y && y <= a.max(b)
}

fn evaluate(book: &mut Workbook, output: CellLocation, budget: &mut Budget<'_>) -> Result<f64> {
    budget.recalculate(book)?;
    match book.effective_value(output.sheet_index, output.address) {
        Some(CellValue::Number(y)) => finite(*y),
        _ => Err(InvalidModel("objective must calculate to a number")),
    }
}

impl Solver {
    fn sample(&self, trial: &mut Workbook, point: &[f64], budget: &mut Budget<'_>) -> Result<f64> {
        for (var, &x) in self.variables.iter().zip(point) {
            write(trial, var.input, &CellValue::Number(x))?;
        }
        evaluate(trial, self.output, budget)
    }

    fn feasible(&self, point: &mut [f64]) -> Result<bool> {
        for (var, x) in self.variables.iter().zip(point.iter_mut()) {
            let bounded = finite(*x)?.clamp(var.lower, var.upper);
            if (*x - bounded).abs() > self.tolerance {
                return Ok(false);
            }
            *x = bounded;
        }
        for row in &self.constraints {
            let mut dot = CompensatedSum::default();
            for (c, x) in row.coefficients.iter().zip(point.iter()) {
                dot.add(c * x);
            }
            let residual = finite(dot.total() - row.rhs)?;
            let violation = match row.relation {
                Relation::LessEqual => residual,
                Relation::GreaterEqual => -residual,
                Relation::Equal => residual.abs(),
            };
            if violation > self.tolerance {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

// Scaled Gauss-Jordan elimination with partial pivoting. Parallel or
// redundant planes do not define a vertex. Reject unstable near-pivots.
fn intersection(planes: &[Constraint], active: &[usize]) -> Result<Option<Vec<f64>>> {
    let n = active.len();
    let mut matrix = Vec::new();
    for &index in active {
        let plane = &planes[index];
        let mut row = plane.coefficients.clone();
        let scale = row.iter().map(|v| v.abs()).fold(0., f64::max);
        if scale == 0. {
            return Ok(None);
        }
        row.push(plane.rhs);
        for x in &mut row {
            *x = finite(*x / scale)?;
        }
        matrix.push(row);
    }
    for i in 0..n {
        let mut pivot = i;
        for j in i + 1..n {
            if matrix[j][i].abs() > matrix[pivot][i].abs() {
                pivot = j;
            }
        }
        matrix.swap(i, pivot);
        let divisor = matrix[i][i];
        if divisor == 0. {
            return Ok(None);
        }
        if divisor.abs() < 64. * f64::EPSILON {
            return Err(InvalidModel("ill-conditioned linear constraints"));
        }
        for x in &mut matrix[i][i..] {
            *x = finite(*x / divisor)?;
        }
        let normalized = matrix[i].clone();
        for (j, row) in matrix.iter_mut().enumerate() {
            if i != j {
                let factor = row[i];
                for k in i..=n {
                    row[k] = finite(row[k] - factor * normalized[k])?;
                }
            }
        }
    }
    Ok(Some(matrix.iter().map(|row| row[n]).collect()))
}
