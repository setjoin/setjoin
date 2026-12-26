//! Cooperative accounting for a single recalculation. Share one budget across
//! sheets, retries and spill waves. Charge before doing the work, including
//! before descending into a dependency or reserving an array. Check again
//! before publishing results. Any failure invalidates the entire run.
//!
//! This guard does not run formulas or interrupt a running function. Split
//! long loops into bounded batches and charge each batch separately.

#![forbid(unsafe_code)]

use std::fmt;
use std::time::{Duration, Instant};

use crate::eval::{MAX_EVAL_VALUE_ELEMENTS, MAX_FORMULA_DEPTH, RECALC_EVAL_WORK_BUDGET};
use crate::{CellAddr, LimitProfile};

/// Defaults are hard ceilings. Callers can tighten each limit independently.
/// Counts are inclusive. Reaching either time limit aborts the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalStepLimits {
    pub max_steps: usize,
    pub max_cell_evaluations: usize,
    pub max_depth: usize,
    pub max_array_bytes: usize,
    pub max_volatile_calls: usize,
    pub max_elapsed: Duration,
    /// Maximum interval between charges, including the first and final checks.
    pub max_step_elapsed: Duration,
}

impl Default for EvalStepLimits {
    fn default() -> Self {
        Self {
            max_steps: RECALC_EVAL_WORK_BUDGET,
            max_cell_evaluations: LimitProfile::EXCEL_LTSC_2024.max_cells,
            max_depth: MAX_FORMULA_DEPTH,
            max_array_bytes: 64 * 1024 * 1024,
            max_volatile_calls: 100_000,
            max_elapsed: Duration::from_secs(30),
            max_step_elapsed: Duration::from_secs(1),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalStep {
    /// One invocation, including a retry. Depth counts dependency edges
    /// from the root (zero), as in the formula audit graph.
    Cell { depth: usize },
    /// One actual invocation of a volatile function, even for repeated calls
    /// of the same name. See [crate::formula_audit::volatile_function].
    VolatileCall,
    /// Dense intermediate or output. Include owned payloads in the upper
    /// bound per element. Spill placement still requires its own checks.
    Array {
        rows: usize,
        columns: usize,
        bytes_per_element: usize,
    },
    /// Additional work such as visiting expression nodes or range entries.
    /// Even an empty batch consumes one step.
    Work(usize),
}

/// Cumulative successful charges. Dropping an array does not refund its cost.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvalStepUsage {
    pub steps: usize,
    pub cell_evaluations: usize,
    pub peak_depth: usize,
    pub array_elements: usize,
    pub array_bytes: usize,
    pub volatile_calls: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetError {
    StepLimit,
    CellLimit,
    DepthLimit,
    VolatileCallLimit,
    InvalidArray,
    ArraySizeOverflow,
    ArrayElementLimit,
    ArrayByteLimit,
    StepTimeout,
    RunTimeout,
    ClockRegression,
}

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::StepLimit => "evaluation step limit exceeded",
            Self::CellLimit => "cell evaluation limit exceeded",
            Self::DepthLimit => "dependency depth limit exceeded",
            Self::VolatileCallLimit => "volatile call limit exceeded",
            Self::InvalidArray => "invalid array dimensions or element size",
            Self::ArraySizeOverflow => "array size overflow",
            Self::ArrayElementLimit => "array element limit exceeded",
            Self::ArrayByteLimit => "array byte limit exceeded",
            Self::StepTimeout => "evaluation step timed out",
            Self::RunTimeout => "recalculation timed out",
            Self::ClockRegression => "evaluation clock moved backwards",
        })
    }
}

impl std::error::Error for BudgetError {}

fn add(used: usize, amount: usize, limit: usize, error: BudgetError) -> Result<usize, BudgetError> {
    used.checked_add(amount)
        .filter(|&total| total <= limit)
        .ok_or(error)
}

impl EvalStepUsage {
    // Stage all counters in a copy so a refusal never charges a partial step.
    fn with_step(mut self, step: EvalStep, limits: &EvalStepLimits) -> Result<Self, BudgetError> {
        let units = match step {
            EvalStep::Cell { depth } => {
                if depth > limits.max_depth {
                    return Err(BudgetError::DepthLimit);
                }
                self.peak_depth = self.peak_depth.max(depth);
                self.cell_evaluations = add(
                    self.cell_evaluations,
                    1,
                    limits.max_cell_evaluations,
                    BudgetError::CellLimit,
                )?;
                1
            }
            EvalStep::VolatileCall => {
                self.volatile_calls = add(
                    self.volatile_calls,
                    1,
                    limits.max_volatile_calls,
                    BudgetError::VolatileCallLimit,
                )?;
                1
            }
            EvalStep::Array {
                rows,
                columns,
                bytes_per_element,
            } => {
                if rows == 0 || columns == 0 || bytes_per_element == 0 {
                    return Err(BudgetError::InvalidArray);
                }
                let elements = rows
                    .checked_mul(columns)
                    .ok_or(BudgetError::ArraySizeOverflow)?;
                let bytes = elements
                    .checked_mul(bytes_per_element)
                    .ok_or(BudgetError::ArraySizeOverflow)?;
                if rows > CellAddr::MAX_ROW as usize || columns > CellAddr::MAX_COLUMN as usize {
                    return Err(BudgetError::InvalidArray);
                }
                self.array_elements = add(
                    self.array_elements,
                    elements,
                    MAX_EVAL_VALUE_ELEMENTS,
                    BudgetError::ArrayElementLimit,
                )?;
                self.array_bytes = add(
                    self.array_bytes,
                    bytes,
                    limits.max_array_bytes,
                    BudgetError::ArrayByteLimit,
                )?;
                elements
            }
            EvalStep::Work(units) => units.max(1),
        };
        self.steps = add(self.steps, units, limits.max_steps, BudgetError::StepLimit)?;
        Ok(self)
    }
}

/// Allocation-free, single-run guard. The first refusal is permanent.
#[derive(Debug)]
pub struct EvalStepBudget {
    limits: EvalStepLimits,
    usage: EvalStepUsage,
    started: Instant,
    last_step: Instant,
    failure: Option<BudgetError>,
}

impl EvalStepBudget {
    /// Start both clocks now. Larger requests are capped at the hard limits.
    pub fn new(mut limits: EvalStepLimits) -> Self {
        let hard = EvalStepLimits::default();
        limits.max_steps = limits.max_steps.min(hard.max_steps);
        limits.max_cell_evaluations = limits.max_cell_evaluations.min(hard.max_cell_evaluations);
        limits.max_depth = limits.max_depth.min(hard.max_depth);
        limits.max_array_bytes = limits.max_array_bytes.min(hard.max_array_bytes);
        limits.max_volatile_calls = limits.max_volatile_calls.min(hard.max_volatile_calls);
        limits.max_elapsed = limits.max_elapsed.min(hard.max_elapsed);
        limits.max_step_elapsed = limits.max_step_elapsed.min(hard.max_step_elapsed);
        let started = Instant::now();
        Self {
            limits,
            usage: EvalStepUsage::default(),
            started,
            last_step: started,
            failure: None,
        }
    }

    pub fn usage(&self) -> EvalStepUsage {
        self.usage
    }

    /// Check deadlines without extending either of them. Call this after
    /// the last step, before committing any staged results.
    pub fn checkpoint(&mut self) -> Result<(), BudgetError> {
        self.check_at(Instant::now())
    }

    fn check_at(&mut self, now: Instant) -> Result<(), BudgetError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        let error = match (
            now.checked_duration_since(self.started),
            now.checked_duration_since(self.last_step),
        ) {
            (None, _) | (_, None) => BudgetError::ClockRegression,
            (Some(run), _) if run >= self.limits.max_elapsed => BudgetError::RunTimeout,
            (_, Some(step)) if step >= self.limits.max_step_elapsed => BudgetError::StepTimeout,
            _ => return Ok(()),
        };
        self.failure = Some(error);
        Err(error)
    }

    /// Charge one step per cell or volatile call, one per array element,
    /// or the supplied batch size. Check both clocks before admission.
    pub fn charge(&mut self, step: EvalStep) -> Result<(), BudgetError> {
        self.charge_at(step, Instant::now())
    }

    fn charge_at(&mut self, step: EvalStep, now: Instant) -> Result<(), BudgetError> {
        self.check_at(now)?;
        self.usage = self
            .usage
            .with_step(step, &self.limits)
            .inspect_err(|&error| {
                self.failure = Some(error);
            })?;
        self.last_step = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use EvalStep::{Cell, VolatileCall, Work};

    fn array(rows: usize, columns: usize, bytes_per_element: usize) -> EvalStep {
        EvalStep::Array {
            rows,
            columns,
            bytes_per_element,
        }
    }

    #[test]
    fn retries_and_siblings_consume_cells_but_depth_is_a_peak() {
        let mut budget = EvalStepBudget::new(EvalStepLimits {
            max_cell_evaluations: 3,
            max_depth: 1,
            ..Default::default()
        });
        for depth in [0, 1, 1] {
            assert_eq!(budget.charge(Cell { depth }), Ok(()));
        }
        assert_eq!(budget.usage().peak_depth, 1);
        assert_eq!(budget.usage().cell_evaluations, 3);
        assert_eq!(
            budget.charge(Cell { depth: 0 }),
            Err(BudgetError::CellLimit)
        );
    }

    #[test]
    fn depth_refusal_is_permanent_even_for_a_shallower_retry() {
        let mut budget = EvalStepBudget::new(EvalStepLimits {
            max_depth: 0,
            ..Default::default()
        });
        assert_eq!(budget.charge(Cell { depth: 0 }), Ok(()));
        let before = budget.usage();
        let refused = Err(BudgetError::DepthLimit);
        assert_eq!(budget.charge(Cell { depth: 1 }), refused);
        assert_eq!(budget.charge(Cell { depth: 0 }), refused);
        assert_eq!(budget.checkpoint(), refused);
        assert_eq!(budget.usage(), before);
    }

    #[test]
    fn volatile_quota_spans_cells_and_repeated_calls() {
        let mut budget = EvalStepBudget::new(EvalStepLimits {
            max_volatile_calls: 2,
            ..Default::default()
        });
        for step in [
            Cell { depth: 0 },
            VolatileCall,
            VolatileCall,
            Cell { depth: 0 },
        ] {
            assert_eq!(budget.charge(step), Ok(()));
        }
        assert_eq!(
            budget.charge(VolatileCall),
            Err(BudgetError::VolatileCallLimit)
        );
        assert_eq!(budget.usage().volatile_calls, 2);
        assert_eq!(budget.usage().steps, 4);
    }

    #[test]
    fn all_work_shares_steps_and_failed_charges_are_atomic() {
        let mut budget = EvalStepBudget::new(EvalStepLimits {
            max_steps: 9,
            ..Default::default()
        });
        for step in [
            Work(0),
            Work(2),
            Cell { depth: 1 },
            VolatileCall,
            array(2, 2, 8),
        ] {
            assert_eq!(budget.charge(step), Ok(()));
        }
        let before = budget.usage();
        assert_eq!(before.steps, 9);
        assert_eq!(budget.checkpoint(), Ok(()));
        assert_eq!(budget.charge(array(1, 1, 8)), Err(BudgetError::StepLimit));
        assert_eq!(budget.usage(), before);
    }

    #[test]
    fn cumulative_bytes_and_elements_are_independently_bounded() {
        let mut budget = EvalStepBudget::new(EvalStepLimits {
            max_array_bytes: 40,
            ..Default::default()
        });
        assert_eq!(budget.charge(array(2, 2, 8)), Ok(()));
        assert_eq!(budget.charge(array(1, 2, 4)), Ok(()));
        assert_eq!(
            budget.charge(array(1, 1, 1)),
            Err(BudgetError::ArrayByteLimit)
        );
        assert_eq!(budget.usage().array_elements, 6);
        assert_eq!(budget.usage().array_bytes, 40);

        let mut budget = EvalStepBudget::new(EvalStepLimits::default());
        assert_eq!(budget.charge(array(MAX_EVAL_VALUE_ELEMENTS, 1, 1)), Ok(()));
        assert_eq!(
            budget.charge(array(1, 1, 1)),
            Err(BudgetError::ArrayElementLimit)
        );
    }

    #[test]
    fn invalid_shapes_and_both_products_fail_before_allocation() {
        for step in [
            array(0, 1, 8),
            array(1, 0, 8),
            array(1, 1, 0),
            array(1, CellAddr::MAX_COLUMN as usize + 1, 1),
        ] {
            let mut budget = EvalStepBudget::new(EvalStepLimits::default());
            assert_eq!(budget.charge(step), Err(BudgetError::InvalidArray));
        }
        for step in [array(usize::MAX, 2, 1), array(1, 2, usize::MAX)] {
            let mut budget = EvalStepBudget::new(EvalStepLimits::default());
            assert_eq!(budget.charge(step), Err(BudgetError::ArraySizeOverflow));
            assert_eq!(budget.usage(), EvalStepUsage::default());
        }
    }

    #[test]
    fn huge_requests_cannot_relax_caps_or_wrap_counters() {
        let mut budget = EvalStepBudget::new(EvalStepLimits {
            max_steps: usize::MAX,
            max_array_bytes: usize::MAX,
            max_depth: usize::MAX,
            max_cell_evaluations: usize::MAX,
            max_volatile_calls: usize::MAX,
            max_elapsed: Duration::MAX,
            max_step_elapsed: Duration::MAX,
        });
        assert_eq!(budget.limits, EvalStepLimits::default());
        assert_eq!(budget.charge(Work(1)), Ok(()));
        assert_eq!(budget.charge(Work(usize::MAX)), Err(BudgetError::StepLimit));
        assert_eq!(budget.usage().steps, 1);
    }

    #[test]
    fn checkpoints_do_not_extend_steps_and_charges_do_not_extend_runs() {
        let limits = EvalStepLimits {
            max_elapsed: Duration::from_millis(15),
            max_step_elapsed: Duration::from_millis(10),
            ..Default::default()
        };
        let mut budget = EvalStepBudget::new(limits);
        let start = budget.started;
        assert_eq!(budget.check_at(start + Duration::from_millis(9)), Ok(()));
        assert_eq!(
            budget.check_at(start + limits.max_step_elapsed),
            Err(BudgetError::StepTimeout)
        );
        assert_eq!(budget.checkpoint(), Err(BudgetError::StepTimeout));

        let mut budget = EvalStepBudget::new(limits);
        let start = budget.started;
        assert_eq!(
            budget.charge_at(Work(1), start + Duration::from_millis(9)),
            Ok(())
        );
        assert_eq!(budget.check_at(start + Duration::from_millis(14)), Ok(()));
        assert_eq!(
            budget.charge_at(VolatileCall, start + limits.max_elapsed),
            Err(BudgetError::RunTimeout)
        );
        assert_eq!(budget.usage().volatile_calls, 0);
    }

    #[test]
    fn zero_deadline_and_backwards_clock_fail_closed() {
        let mut budget = EvalStepBudget::new(EvalStepLimits {
            max_elapsed: Duration::ZERO,
            ..Default::default()
        });
        assert_eq!(budget.charge(Work(1)), Err(BudgetError::RunTimeout));
        assert_eq!(budget.usage(), EvalStepUsage::default());

        let mut budget = EvalStepBudget::new(EvalStepLimits::default());
        let start = budget.started;
        assert_eq!(
            budget.charge_at(Work(1), start + Duration::from_millis(1)),
            Ok(())
        );
        assert_eq!(budget.check_at(start), Err(BudgetError::ClockRegression));
    }
}
