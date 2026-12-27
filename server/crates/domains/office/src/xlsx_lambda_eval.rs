//! X10 Stage A. Evaluate decoded numeric expressions without a workbook or I/O.
//! Expression edges are borrowed, scopes are arena indices, and a heap work list
//! drives both syntax traversal and calls. Neither evaluation nor cleanup walks
//! a recursive chain on the native stack.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;

const MAX_CELLS: usize = 65_536;
const MAX_PENDING: usize = 4096;
const MAX_BINDINGS: usize = 65_536;
const MAX_NAME_BYTES: usize = 255 * 4;
const MAX_PARAMS: usize = 253;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_call_depth: usize,
    pub max_steps: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_call_depth: 32,
            max_steps: 1_000_000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvalError {
    Num,
    Calc,
    Name,
    Value,
    DivZero,
}

impl EvalError {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Num => "#NUM!",
            Self::Calc => "#CALC!",
            Self::Name => "#NAME?",
            Self::Value => "#VALUE!",
            Self::DivZero => "#DIV/0!",
        }
    }
}

type Result<T> = std::result::Result<T, EvalError>;

#[derive(Clone, Copy, Debug)]
pub enum Op {
    Add,
    Subtract,
    Multiply,
    Divide,
    LessEqual,
}

/// Names are case-insensitive. LET values see earlier bindings. A directly
/// bound lambda also sees its own name. IF evaluates only the selected branch.
#[derive(Clone, Copy)]
pub enum Expr<'a> {
    Number(f64),
    /// Column count and dense values in row-major order.
    Array(usize, &'a [f64]),
    Name(&'a str),
    Binary(Op, &'a Self, &'a Self),
    If(&'a Self, &'a Self, &'a Self),
    Let(&'a [(&'a str, Self)], &'a Self),
    Lambda(&'a [&'a str], &'a Self),
    Call(&'a Self, &'a [Self]),
    Map(&'a [Self], &'a Self),
    /// Seed, array, callback. Without a seed the first cell seeds the fold.
    Reduce(Option<&'a Self>, &'a Self, &'a Self),
    Scan(Option<&'a Self>, &'a Self, &'a Self),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Number(f64),
    Array { columns: usize, values: Arc<[f64]> },
}

type Scope = Option<usize>;

struct Binding<'a> {
    parent: Scope,
    name: &'a str,
    value: Operand<'a>,
}

#[derive(Clone, Copy)]
struct Closure<'a> {
    params: &'a [&'a str],
    body: &'a Expr<'a>,
    scope: Scope,
}

#[derive(Clone)]
enum Operand<'a> {
    Data(Value),
    Function(Closure<'a>),
}

impl<'a> Operand<'a> {
    fn scalar(self) -> Result<f64> {
        match self {
            Self::Data(Value::Number(n)) => Ok(n),
            Self::Data(Value::Array { values, .. }) if values.len() == 1 => {
                values.first().copied().ok_or(EvalError::Calc)
            }
            _ => Err(EvalError::Calc),
        }
    }

    fn function(self, arity: usize) -> Result<Closure<'a>> {
        match self {
            Self::Function(f) if f.params.len() == arity => Ok(f),
            _ => Err(EvalError::Value),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Map,
    Reduce,
    Scan,
}

struct Grid {
    columns: usize,
    values: Arc<[f64]>,
}

impl Grid {
    fn rows(&self) -> usize {
        // Only validated, nonempty rectangular inputs reach a callback.
        self.values.len() / self.columns
    }

    fn at(&self, row: usize, col: usize) -> Result<f64> {
        let index = (row % self.rows()) * self.columns + col % self.columns;
        self.values.get(index).copied().ok_or(EvalError::Calc)
    }
}

struct Iteration<'a> {
    kind: Kind,
    function: Closure<'a>,
    inputs: Vec<Grid>,
    columns: usize,
    count: usize,
    next: usize,
    accumulator: Option<f64>,
    output: Vec<f64>,
}

enum Task<'a> {
    Eval(&'a Expr<'a>, Scope),
    Binary(Op),
    Branch(&'a Expr<'a>, &'a Expr<'a>, Scope),
    Bind(&'a [(&'a str, Expr<'a>)], &'a Expr<'a>, Scope),
    Call(usize),
    Return(usize),
    Start(Kind, usize, bool),
    Resume(Iteration<'a>),
}

struct Evaluator<'a> {
    tasks: Vec<Task<'a>>,
    values: Vec<Operand<'a>>,
    bindings: Vec<Binding<'a>>,
    depth: usize,
    max_depth: usize,
    steps: usize,
}

/// The default limits are hard ceilings. Every work item, lookup probe,
/// declaration, argument and array cell draws from the same nonrefundable
/// budget. Exhaustion aborts the whole evaluation, including partial scans.
pub fn evaluate(expr: &Expr<'_>, limits: Limits) -> Result<Value> {
    let ceiling = Limits::default();
    let mut evaluator = Evaluator {
        tasks: vec![Task::Eval(expr, None)],
        values: Vec::new(),
        bindings: Vec::new(),
        depth: 0,
        max_depth: limits.max_call_depth.min(ceiling.max_call_depth),
        steps: limits.max_steps.min(ceiling.max_steps),
    };
    while let Some(task) = evaluator.tasks.pop() {
        evaluator.charge(1)?;
        evaluator.execute(task)?;
        if evaluator.tasks.len() > MAX_PENDING || evaluator.values.len() > MAX_PENDING {
            return Err(EvalError::Calc);
        }
    }
    match evaluator.pop()? {
        Operand::Data(value) if evaluator.values.is_empty() => Ok(value),
        _ => Err(EvalError::Calc),
    }
}

fn validate_names<'a>(names: impl Iterator<Item = &'a str>, parameter: bool) -> Result<()> {
    let mut seen = BTreeSet::new();
    for name in names {
        if name.len() > MAX_NAME_BYTES
            || setjoin_spreadsheet::validate_defined_name(name).is_err()
            || (parameter && name.contains('.'))
        {
            return Err(EvalError::Name);
        }
        let key = name.to_lowercase();
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if (!parameter && matches!(key.as_str(), "r" | "c"))
            || key
                .strip_prefix('r')
                .and_then(|s| s.split_once('c'))
                .is_some_and(|(r, c)| digits(r) && digits(c))
        {
            return Err(EvalError::Name);
        }
        if !seen.insert(key) {
            return Err(EvalError::Value);
        }
    }
    Ok(())
}

impl<'a> Evaluator<'a> {
    fn charge(&mut self, units: usize) -> Result<()> {
        self.steps = self.steps.checked_sub(units).ok_or(EvalError::Calc)?;
        Ok(())
    }

    fn pop(&mut self) -> Result<Operand<'a>> {
        self.values.pop().ok_or(EvalError::Calc)
    }

    fn number(&mut self, n: f64) -> Result<()> {
        if !n.is_finite() {
            return Err(EvalError::Num);
        }
        self.values.push(Operand::Data(Value::Number(n)));
        Ok(())
    }

    fn lookup(&mut self, name: &str, mut scope: Scope) -> Result<()> {
        if name.len() > MAX_NAME_BYTES {
            return Err(EvalError::Name);
        }
        let folded = name.to_lowercase();
        while let Some(index) = scope {
            self.charge(1)?;
            let binding = self.bindings.get(index).ok_or(EvalError::Calc)?;
            let matches = if binding.name.is_ascii() {
                folded.eq_ignore_ascii_case(binding.name)
            } else {
                binding.name.to_lowercase() == folded
            };
            if matches {
                self.values.push(binding.value.clone());
                return Ok(());
            }
            scope = binding.parent;
        }
        Err(EvalError::Name)
    }

    fn bind(&mut self, parent: Scope, name: &'a str, value: Operand<'a>) -> Result<Scope> {
        let index = self.bindings.len();
        if index >= MAX_BINDINGS {
            return Err(EvalError::Calc);
        }
        self.bindings.push(Binding {
            parent,
            name,
            value,
        });
        Ok(Some(index))
    }

    fn execute(&mut self, task: Task<'a>) -> Result<()> {
        match task {
            Task::Eval(expr, scope) => self.visit(expr, scope)?,
            Task::Binary(op) => {
                let right = self.pop()?.scalar()?;
                let left = self.pop()?.scalar()?;
                self.number(match op {
                    Op::Add => left + right,
                    Op::Subtract => left - right,
                    Op::Multiply => left * right,
                    Op::Divide if right == 0.0 => return Err(EvalError::DivZero),
                    Op::Divide => left / right,
                    Op::LessEqual => f64::from(u8::from(left <= right)),
                })?;
            }
            Task::Branch(yes, no, scope) => {
                let branch = if self.pop()?.scalar()? != 0.0 {
                    yes
                } else {
                    no
                };
                self.tasks.push(Task::Eval(branch, scope));
            }
            Task::Bind(bindings, body, scope) => {
                let ((name, expr), rest) = bindings.split_first().ok_or(EvalError::Value)?;
                let mut value = self.pop()?;
                // Tie only a direct declaration to its own immutable slot.
                // Aliasing or returning a closure must preserve its capture.
                if let (Expr::Lambda(..), Operand::Function(f)) = (expr, &mut value) {
                    f.scope = Some(self.bindings.len());
                }
                let inner = self.bind(scope, name, value)?;
                if let Some((_, next)) = rest.first() {
                    self.tasks.push(Task::Bind(rest, body, inner));
                    self.tasks.push(Task::Eval(next, inner));
                } else {
                    self.tasks.push(Task::Eval(body, inner));
                }
            }
            Task::Call(arity) => {
                let start = self
                    .values
                    .len()
                    .checked_sub(arity)
                    .ok_or(EvalError::Calc)?;
                let args = self.values.split_off(start);
                let function = self.pop()?.function(arity)?;
                self.invoke(function, args)?;
            }
            Task::Return(mark) => {
                self.depth = self.depth.checked_sub(1).ok_or(EvalError::Calc)?;
                // Only a returned closure can retain slots from this invocation.
                // In particular, scalar callbacks reuse space on every iteration.
                if matches!(self.values.last(), Some(Operand::Data(_))) {
                    self.bindings.truncate(mark);
                }
            }
            Task::Start(kind, count, seeded) => self.start(kind, count, seeded)?,
            Task::Resume(mut iteration) => {
                let value = self.pop()?.scalar()?;
                if iteration.kind != Kind::Map {
                    iteration.accumulator = Some(value);
                }
                if iteration.kind != Kind::Reduce {
                    iteration.output.push(value);
                }
                self.advance(iteration)?;
            }
        }
        Ok(())
    }

    fn visit(&mut self, expr: &'a Expr<'a>, scope: Scope) -> Result<()> {
        match *expr {
            Expr::Number(n) => self.number(n)?,
            Expr::Array(columns, values) => {
                if values.is_empty() || values.len() > MAX_CELLS {
                    return Err(EvalError::Calc);
                }
                if columns == 0 || !values.len().is_multiple_of(columns) {
                    return Err(EvalError::Value);
                }
                self.charge(values.len())?;
                if values.iter().any(|n| !n.is_finite()) {
                    return Err(EvalError::Num);
                }
                self.values.push(Operand::Data(Value::Array {
                    columns,
                    values: values.into(),
                }));
            }
            Expr::Name(name) => self.lookup(name, scope)?,
            Expr::Binary(op, left, right) => {
                self.tasks.push(Task::Binary(op));
                self.tasks.push(Task::Eval(right, scope));
                self.tasks.push(Task::Eval(left, scope));
            }
            Expr::If(test, yes, no) => {
                self.tasks.push(Task::Branch(yes, no, scope));
                self.tasks.push(Task::Eval(test, scope));
            }
            Expr::Let(bindings, body) => {
                if bindings.len() > 126 {
                    return Err(EvalError::Value);
                }
                let (_, first) = bindings.first().ok_or(EvalError::Value)?;
                self.charge(bindings.len())?;
                validate_names(bindings.iter().map(|(name, _)| *name), false)?;
                self.tasks.push(Task::Bind(bindings, body, scope));
                self.tasks.push(Task::Eval(first, scope));
            }
            Expr::Lambda(params, body) => {
                if params.len() > MAX_PARAMS {
                    return Err(EvalError::Value);
                }
                self.charge(params.len())?;
                validate_names(params.iter().copied(), true)?;
                self.values.push(Operand::Function(Closure {
                    params,
                    body,
                    scope,
                }));
            }
            Expr::Call(callee, args) => {
                if args.len() > MAX_PARAMS {
                    return Err(EvalError::Value);
                }
                self.charge(args.len())?;
                self.tasks.push(Task::Call(args.len()));
                self.tasks
                    .extend(args.iter().rev().map(|arg| Task::Eval(arg, scope)));
                self.tasks.push(Task::Eval(callee, scope));
            }
            Expr::Map(inputs, callback) => {
                if inputs.is_empty() || inputs.len() > MAX_PARAMS {
                    return Err(EvalError::Value);
                }
                self.charge(inputs.len())?;
                self.tasks.push(Task::Start(Kind::Map, inputs.len(), false));
                self.tasks.push(Task::Eval(callback, scope));
                self.tasks
                    .extend(inputs.iter().rev().map(|arg| Task::Eval(arg, scope)));
            }
            Expr::Reduce(seed, input, callback) | Expr::Scan(seed, input, callback) => {
                let kind = if matches!(expr, Expr::Reduce(..)) {
                    Kind::Reduce
                } else {
                    Kind::Scan
                };
                self.tasks.push(Task::Start(kind, 1, seed.is_some()));
                self.tasks.push(Task::Eval(callback, scope));
                self.tasks.push(Task::Eval(input, scope));
                if let Some(seed) = seed {
                    self.tasks.push(Task::Eval(seed, scope));
                }
            }
        }
        Ok(())
    }

    fn invoke(&mut self, f: Closure<'a>, args: Vec<Operand<'a>>) -> Result<()> {
        if self.depth >= self.max_depth {
            return Err(EvalError::Num);
        }
        self.charge(1 + args.len())?;
        let mark = self.bindings.len();
        let mut scope = f.scope;
        for (&name, arg) in f.params.iter().zip(args) {
            scope = self.bind(scope, name, arg)?;
        }
        self.depth += 1;
        self.tasks.push(Task::Return(mark));
        self.tasks.push(Task::Eval(f.body, scope));
        Ok(())
    }

    fn start(&mut self, kind: Kind, input_count: usize, seeded: bool) -> Result<()> {
        let arity = if kind == Kind::Map { input_count } else { 2 };
        let function = self.pop()?.function(arity)?;
        let mut inputs = Vec::with_capacity(input_count);
        let (mut rows, mut columns) = (1_usize, 1_usize);
        for _ in 0..input_count {
            let grid = match self.pop()? {
                Operand::Data(Value::Array { columns, values }) => Grid { columns, values },
                Operand::Data(Value::Number(n)) => Grid {
                    columns: 1,
                    values: Arc::from([n]),
                },
                Operand::Function(_) => return Err(EvalError::Calc),
            };
            rows = rows.max(grid.rows());
            columns = columns.max(grid.columns);
            inputs.push(grid);
        }
        inputs.reverse();
        if inputs.iter().any(|g| {
            (g.rows() != 1 && g.rows() != rows) || (g.columns != 1 && g.columns != columns)
        }) {
            return Err(EvalError::Value);
        }
        let count = rows
            .checked_mul(columns)
            .filter(|n| *n <= MAX_CELLS)
            .ok_or(EvalError::Calc)?;
        self.charge(count)?;
        let mut iteration = Iteration {
            kind,
            function,
            inputs,
            columns,
            count,
            next: 0,
            accumulator: None,
            output: Vec::new(),
        };
        if seeded {
            iteration.accumulator = Some(self.pop()?.scalar()?);
        } else if kind != Kind::Map {
            let first = iteration.inputs.first().ok_or(EvalError::Calc)?.at(0, 0)?;
            iteration.accumulator = Some(first);
            iteration.next = 1;
            if kind == Kind::Scan {
                iteration.output.push(first);
            }
        }
        self.advance(iteration)
    }

    // Only schedule one callback at a time. Return unwinds its call depth
    // before Resume consumes the result and schedules the next element.
    fn advance(&mut self, mut iteration: Iteration<'a>) -> Result<()> {
        if iteration.next == iteration.count {
            if iteration.kind == Kind::Reduce {
                return self.number(iteration.accumulator.ok_or(EvalError::Calc)?);
            }
            self.values.push(Operand::Data(Value::Array {
                columns: iteration.columns,
                values: iteration.output.into(),
            }));
            return Ok(());
        }
        let row = iteration.next / iteration.columns;
        let col = iteration.next % iteration.columns;
        let function = iteration.function;
        let mut args = Vec::with_capacity(function.params.len());
        if let Some(acc) = iteration.accumulator {
            args.push(Operand::Data(Value::Number(acc)));
        }
        for grid in &iteration.inputs {
            args.push(Operand::Data(Value::Number(grid.at(row, col)?)));
        }
        iteration.next += 1;
        self.tasks.push(Task::Resume(iteration));
        self.invoke(function, args)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        evaluate, EvalError, Expr, Expr::*, Limits, Op::*, Result, Value, MAX_CELLS, MAX_PENDING,
    };

    const ADD: Expr<'static> = Lambda(&["a", "b"], &Binary(Add, &Name("a"), &Name("b")));
    const GRID: Expr<'static> = Array(2, &[1., 2., 3., 4.]);
    const FACTORIAL: Expr<'static> = Let(
        &[(
            "fact",
            Lambda(
                &["n"],
                &If(
                    &Binary(LessEqual, &Name("n"), &Number(1.)),
                    &Number(1.),
                    &Binary(
                        Multiply,
                        &Name("n"),
                        &Call(&Name("FACT"), &[Binary(Subtract, &Name("n"), &Number(1.))]),
                    ),
                ),
            ),
        )],
        &Call(&Name("fact"), &[Number(5.)]),
    );

    fn run(expr: &Expr<'_>) -> Result<Value> {
        evaluate(expr, Limits::default())
    }

    fn array(columns: usize, values: &[f64]) -> Result<Value> {
        Ok(Value::Array {
            columns,
            values: values.into(),
        })
    }

    #[test]
    fn let_is_sequential_and_closures_ignore_caller_shadowing() {
        let result = run(&Let(
            &[
                ("x", Number(2.)),
                ("base", Binary(Add, &Name("X"), &Number(3.))),
                (
                    "plus",
                    Lambda(&["x"], &Binary(Add, &Name("base"), &Name("x"))),
                ),
            ],
            &Binary(
                Add,
                &Let(
                    &[("BASE", Number(100.))],
                    &Call(&Name("plus"), &[Name("base")]),
                ),
                &Name("base"),
            ),
        ));
        assert_eq!(result, Ok(Value::Number(110.)));
        assert_eq!(
            run(&Let(
                &[("f", Lambda(&[], &Name("later"))), ("later", Number(1.))],
                &Call(&Name("f"), &[])
            )),
            Err(EvalError::Name)
        );
        assert_eq!(
            run(&Let(&[("x", Name("x"))], &Name("x"))),
            Err(EvalError::Name)
        );
    }

    #[test]
    fn returned_closure_keeps_its_parameter_and_can_be_passed_to_map() {
        let result = run(&Let(
            &[
                (
                    "adder",
                    Lambda(
                        &["x"],
                        &Lambda(&["y"], &Binary(Add, &Name("x"), &Name("y"))),
                    ),
                ),
                ("inc", Call(&Name("adder"), &[Number(1.)])),
            ],
            &Map(&[GRID], &Name("inc")),
        ));
        assert_eq!(result, array(2, &[2., 3., 4., 5.]));
        assert_eq!(run(&ADD), Err(EvalError::Calc));
    }

    #[test]
    fn reject_duplicates_before_evaluating_bindings_and_check_call_arity() {
        assert_eq!(
            run(&Let(
                &[("x", Name("missing")), ("X", Number(1.))],
                &Name("x")
            )),
            Err(EvalError::Value)
        );
        assert_eq!(
            run(&Lambda(&["n", "N"], &Number(1.))),
            Err(EvalError::Value)
        );
        assert_eq!(
            run(&Lambda(&["Δ", "δ"], &Number(1.))),
            Err(EvalError::Value)
        );
        for name in ["", "a b", "A1", "R1C1"] {
            assert_eq!(
                run(&Let(&[(name, Number(1.))], &Number(1.))),
                Err(EvalError::Name)
            );
        }
        assert_eq!(run(&Call(&ADD, &[Number(1.)])), Err(EvalError::Value));
        assert_eq!(run(&Call(&Number(2.), &[])), Err(EvalError::Value));
        assert_eq!(run(&Map(&[GRID], &ADD)), Err(EvalError::Value));
        assert_eq!(
            run(&Scan(None, &GRID, &Lambda(&[], &Number(0.)))),
            Err(EvalError::Value)
        );
    }

    #[test]
    fn recursive_calls_have_an_inclusive_hard_depth_limit_and_lazy_base_case() {
        let mut limits = Limits {
            max_call_depth: 5,
            ..Limits::default()
        };
        assert_eq!(evaluate(&FACTORIAL, limits), Ok(Value::Number(120.)));
        limits.max_call_depth = 4;
        assert_eq!(evaluate(&FACTORIAL, limits), Err(EvalError::Num));
        limits.max_call_depth = usize::MAX;
        limits.max_steps = usize::MAX;
        let forever = Let(
            &[("loop", Lambda(&[], &Call(&Name("loop"), &[])))],
            &Call(&Name("loop"), &[]),
        );
        assert_eq!(evaluate(&forever, limits), Err(EvalError::Num));
        let apply = Lambda(&["f"], &Call(&Name("f"), &[Name("f")]));
        assert_eq!(run(&Call(&apply, &[apply])), Err(EvalError::Num));
        assert_eq!(EvalError::Num.as_str(), "#NUM!");
    }

    #[test]
    fn map_broadcasts_singleton_axes_and_refuses_nested_or_incompatible_arrays() {
        assert_eq!(
            run(&Map(
                &[Array(1, &[1., 2.]), Array(3, &[10., 20., 30.])],
                &ADD
            )),
            array(3, &[11., 21., 31., 12., 22., 32.])
        );
        assert_eq!(
            run(&Map(&[GRID, Array(3, &[1., 2., 3.])], &ADD)),
            Err(EvalError::Value)
        );
        assert_eq!(
            run(&Map(&[GRID], &Lambda(&["x"], &GRID))),
            Err(EvalError::Calc)
        );
        let axis = [1.; 257];
        assert_eq!(
            run(&Map(&[Array(1, &axis), Array(axis.len(), &axis)], &ADD)),
            Err(EvalError::Calc)
        );
    }

    #[test]
    fn row_major_folds_preserve_seed_order_and_scan_shape() {
        let subtract = Lambda(
            &["acc", "item"],
            &Binary(Subtract, &Name("acc"), &Name("item")),
        );
        assert_eq!(
            run(&Reduce(Some(&Number(10.)), &GRID, &subtract)),
            Ok(Value::Number(0.))
        );
        assert_eq!(
            run(&Scan(Some(&Number(10.)), &GRID, &subtract)),
            array(2, &[9., 7., 4., 0.])
        );
        assert_eq!(run(&Reduce(None, &GRID, &subtract)), Ok(Value::Number(-8.)));
        assert_eq!(
            run(&Scan(None, &GRID, &subtract)),
            array(2, &[1., -1., -4., -8.])
        );
        assert_eq!(
            run(&Reduce(None, &Array(1, &[9.]), &ADD)),
            Ok(Value::Number(9.))
        );
    }

    #[test]
    fn callback_errors_abort_the_entire_result() {
        let reciprocal = Lambda(&["x"], &Binary(Divide, &Number(1.), &Name("x")));
        assert_eq!(
            run(&Map(&[Array(1, &[1., 0., 3.])], &reciprocal)),
            Err(EvalError::DivZero)
        );
        assert_eq!(
            run(&Binary(Multiply, &Number(f64::MAX), &Number(2.))),
            Err(EvalError::Num)
        );
        assert_eq!(run(&Array(1, &[f64::NAN])), Err(EvalError::Num));
        assert_eq!(run(&Array(0, &[1.])), Err(EvalError::Value));
        assert_eq!(run(&Array(2, &[1.])), Err(EvalError::Value));
        assert_eq!(run(&Array(1, &[])), Err(EvalError::Calc));
        assert_eq!(
            run(&Array(1, &vec![0.; MAX_CELLS + 1])),
            Err(EvalError::Calc)
        );
    }

    #[test]
    fn callbacks_share_work_but_release_their_call_depth() {
        let scan = Scan(Some(&Number(0.)), &GRID, &ADD);
        let mut limits = Limits {
            max_call_depth: 1,
            max_steps: 100,
        };
        assert_eq!(evaluate(&scan, limits), array(2, &[1., 3., 6., 10.]));
        let nested = Map(
            &[GRID],
            &Lambda(&["x"], &Call(&ADD, &[Name("x"), Number(1.)])),
        );
        assert_eq!(evaluate(&nested, limits), Err(EvalError::Num));
        limits.max_steps = 32;
        assert_eq!(evaluate(&scan, limits), Err(EvalError::Calc));
        limits.max_steps = 1;
        assert_eq!(evaluate(&Number(1.), limits), Ok(Value::Number(1.)));
        limits.max_steps = 0;
        assert_eq!(evaluate(&Number(1.), limits), Err(EvalError::Calc));
        assert_eq!(EvalError::Calc.as_str(), "#CALC!");
    }

    #[test]
    fn full_size_scan_reuses_local_parameter_slots() {
        let input = vec![1.; MAX_CELLS];
        let result = run(&Scan(Some(&Number(0.)), &Array(1, &input), &ADD));
        let prefixes: Vec<_> = (1..=MAX_CELLS).map(|n| n as f64).collect();
        assert_eq!(result, array(1, &prefixes));
    }

    #[test]
    fn deeply_nested_syntax_fails_without_recursive_evaluation_or_drop() {
        let mut nodes = vec![Number(0.); MAX_PENDING * 4];
        let mut root = &Number(1.);
        for node in &mut nodes {
            *node = Binary(Add, root, &Number(1.));
            root = node;
        }
        assert_eq!(run(root), Err(EvalError::Calc));
    }
}
