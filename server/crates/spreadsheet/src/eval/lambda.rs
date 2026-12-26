//! X10 lexical functions. Closures borrow AST nodes and capture immutable
//! values. Lambda values are arena indices so even self-application cannot
//! form ownership cycles or cause recursive closure destruction.
use std::rc::Rc;

use super::{
    contains_cycle_error, evaluate_expr, materialize_value_to_array, value_range_elements,
    value_work_units, BTreeMap, EvalContext, Expr, Value, ERR_CALC, ERR_CYCLE, ERR_NAME, ERR_NUM,
    ERR_VALUE, MAX_SPILL_CELLS,
};

const MAX_CALLS_DEEP: usize = 32;
const MAX_CALL_EXPRESSION_DEPTH: usize = 64;
const MAX_CLOSURES: usize = 1024;
const MAX_CAPTURED_BINDINGS: usize = 65_536;

type Result<T> = std::result::Result<T, Value>;
pub(super) type Scope = BTreeMap<Rc<str>, Binding>;

#[derive(Clone)]
pub(super) struct Binding {
    value: Rc<Value>,
    omitted: bool,
}

struct Closure<'a> {
    params: Vec<Rc<str>>,
    body: &'a Expr,
    captured: Scope,
}

#[derive(Default)]
pub(super) struct State<'a> {
    pub(super) scope: Scope,
    closures: Vec<Rc<Closure<'a>>>,
    retained: usize,
    active: usize,
    stopped: bool,
}

impl State<'_> {
    pub(super) fn in_callback(&self) -> bool {
        self.active != 0
    }

    pub(super) fn enter(&mut self, depth: usize) -> bool {
        self.stopped |= depth >= MAX_CALL_EXPRESSION_DEPTH;
        !self.stopped
    }

    pub(super) fn exhausted(&mut self, depth: usize) -> bool {
        self.stopped |= self.active > 0 && depth >= MAX_CALL_EXPRESSION_DEPTH;
        self.stopped
    }
}

pub(super) fn is_function(upper: &str) -> bool {
    matches!(
        upper,
        "LET"
            | "LAMBDA"
            | "ISOMITTED"
            | "BYCOL"
            | "BYROW"
            | "MAKEARRAY"
            | "MAP"
            | "REDUCE"
            | "SCAN"
    )
}

// Strip Excel's storage prefixes only in the parsed representation. The
// workbook retains the original formula text, including its spelling.
pub(super) fn identifier(text: &str, call: bool) -> String {
    if let Some(prefix) = text.get(..6) {
        if prefix.eq_ignore_ascii_case("_xlpm.")
            || (call
                && prefix.eq_ignore_ascii_case("_xlfn.")
                && is_function(&text[6..].to_ascii_uppercase()))
        {
            return text[6..].to_owned();
        }
    }
    text.to_owned()
}

fn binding_name(expr: &Expr, parameter: bool, ctx: &mut EvalContext<'_>) -> Result<Rc<str>> {
    let Expr::Name(name) = expr else {
        return Err(Value::error(ERR_VALUE));
    };
    if !ctx.charge_text(name) {
        return Err(Value::error(ERR_VALUE));
    }
    if crate::names::validate_defined_name(name).is_err()
        || crate::formula::is_r1c1_reference(name)
        || (parameter && name.contains('.'))
        || (!parameter && (name.eq_ignore_ascii_case("r") || name.eq_ignore_ascii_case("c")))
    {
        return Err(Value::error(ERR_NAME));
    }
    Ok(Rc::from(name.to_lowercase()))
}

pub(super) fn is_bound(name: &str, sheet: usize, ctx: &EvalContext<'_>) -> bool {
    let folded = name.to_lowercase();
    ctx.lambdas.scope.contains_key(folded.as_str())
        || ctx.names.contains_key(&(Some(sheet), folded.clone()))
        || ctx.names.contains_key(&(None, folded))
}

fn copy_value(value: &Value, ctx: &mut EvalContext<'_>) -> Result<Value> {
    if !ctx.charge(value_work_units(value))
        || !ctx.charge_range_elements(value_range_elements(value))
    {
        return Err(Value::error(ERR_VALUE));
    }
    Ok(value.clone())
}

pub(super) fn lookup(name: &str, ctx: &mut EvalContext<'_>) -> Option<Value> {
    let value = Rc::clone(&ctx.lambdas.scope.get(name)?.value);
    Some(copy_value(&value, ctx).unwrap_or_else(|error| error))
}

fn capture<'a>(args: &'a [Expr], ctx: &mut EvalContext<'a>) -> Result<Value> {
    let Some((body, params)) = args.split_last() else {
        return Err(Value::error(ERR_VALUE));
    };
    if params.len() > 253 {
        return Err(Value::error(ERR_VALUE));
    }
    let count = params.len() + ctx.lambdas.scope.len();
    let index = ctx.lambdas.closures.len();
    if index >= MAX_CLOSURES || ctx.lambdas.retained + count > MAX_CAPTURED_BINDINGS {
        ctx.lambdas.stopped = true;
        return Err(Value::error(ERR_NUM));
    }
    if !ctx.charge(count) {
        return Err(Value::error(ERR_VALUE));
    }
    let mut names = Vec::with_capacity(params.len());
    for param in params {
        let name = binding_name(param, true, ctx)?;
        if names.contains(&name) {
            return Err(Value::error(ERR_VALUE));
        }
        names.push(name);
    }
    ctx.lambdas.retained += count;
    ctx.lambdas.closures.push(Rc::new(Closure {
        params: names,
        body,
        captured: ctx.lambdas.scope.clone(),
    }));
    Ok(Value::Lambda(index))
}

fn function<'a>(value: Value, arity: usize, ctx: &EvalContext<'a>) -> Result<Rc<Closure<'a>>> {
    match value.dereference() {
        Value::Lambda(index) => ctx
            .lambdas
            .closures
            .get(index)
            .filter(|f| f.params.len() == arity)
            .cloned()
            .ok_or_else(|| Value::error(ERR_VALUE)),
        error @ Value::Error(_) => Err(error),
        _ => Err(Value::error(ERR_VALUE)),
    }
}

impl<'a> Closure<'a> {
    fn invoke(
        &self,
        args: impl IntoIterator<Item = Option<Value>>,
        sheet: usize,
        ctx: &mut EvalContext<'a>,
        depth: usize,
    ) -> Result<Value> {
        if ctx.lambdas.active >= MAX_CALLS_DEEP || ctx.lambdas.exhausted(depth) {
            ctx.lambdas.stopped = true;
            return Err(Value::error(ERR_NUM));
        }
        if ctx.truncated || !ctx.charge(1 + self.captured.len() + self.params.len()) {
            return Err(Value::error(ERR_VALUE));
        }
        let mut scope = self.captured.clone();
        for (name, arg) in self.params.iter().zip(args) {
            scope.insert(
                Rc::clone(name),
                Binding {
                    omitted: arg.is_none(),
                    value: Rc::new(arg.unwrap_or(Value::Empty)),
                },
            );
        }
        let caller = std::mem::replace(&mut ctx.lambdas.scope, scope);
        ctx.lambdas.active += 1;
        let result = evaluate_expr(self.body, sheet, ctx, depth + 1);
        ctx.lambdas.active -= 1;
        ctx.lambdas.scope = caller;
        if ctx.lambdas.stopped || ctx.truncated {
            return Err(Value::error(ERR_NUM));
        }
        if contains_cycle_error(&result) {
            return Err(Value::error(ERR_CYCLE));
        }
        Ok(result)
    }
}

pub(super) fn apply<'a>(
    callee: Value,
    args: &'a [Expr],
    sheet: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Value {
    let f = match function(callee, args.len(), ctx) {
        Ok(f) => f,
        Err(error) => return error,
    };
    let mut values = Vec::with_capacity(args.len());
    for expr in args {
        let arg =
            (!matches!(expr, Expr::Missing)).then(|| evaluate_expr(expr, sheet, ctx, depth + 1));
        if arg.as_ref().is_some_and(contains_cycle_error) {
            return Value::error(ERR_CYCLE);
        }
        values.push(arg);
    }
    f.invoke(values, sheet, ctx, depth)
        .unwrap_or_else(|error| error)
}

fn let_value<'a>(
    args: &'a [Expr],
    sheet: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Result<Value> {
    if !(3..=253).contains(&args.len()) || args.len().is_multiple_of(2) {
        return Err(Value::error(ERR_VALUE));
    }
    let Some((body, pairs)) = args.split_last() else {
        return Err(Value::error(ERR_VALUE));
    };
    for [id, expr] in pairs.as_chunks::<2>().0 {
        let name = binding_name(id, false, ctx)?;
        let value = evaluate_expr(expr, sheet, ctx, depth + 1);
        if contains_cycle_error(&value) {
            return Err(Value::error(ERR_CYCLE));
        }
        if ctx.truncated || ctx.lambdas.stopped {
            return Err(value);
        }
        ctx.lambdas.scope.insert(
            name,
            Binding {
                value: Rc::new(value),
                omitted: false,
            },
        );
    }
    Ok(evaluate_expr(body, sheet, ctx, depth + 1))
}

pub(super) fn evaluate<'a>(
    name: &str,
    args: &'a [Expr],
    sheet: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Result<Value> {
    match (name, args) {
        ("LET", _) => {
            if !ctx.charge(ctx.lambdas.scope.len()) {
                return Err(Value::error(ERR_VALUE));
            }
            let caller = ctx.lambdas.scope.clone();
            let value = let_value(args, sheet, ctx, depth);
            ctx.lambdas.scope = caller;
            value
        }
        ("LAMBDA", _) => capture(args, ctx),
        ("ISOMITTED", [Expr::Name(id)]) => {
            if !ctx.charge_text(id) {
                return Err(Value::error(ERR_VALUE));
            }
            let binding = ctx.lambdas.scope.get(id.to_lowercase().as_str());
            Ok(Value::Bool(binding.is_some_and(|binding| binding.omitted)))
        }
        ("ISOMITTED", [_]) => Ok(Value::Bool(false)),
        ("MAKEARRAY", [rows, cols, callback]) => {
            let rows = dimension(evaluate_expr(rows, sheet, ctx, depth + 1))?;
            let cols = dimension(evaluate_expr(cols, sheet, ctx, depth + 1))?;
            let f = function(evaluate_expr(callback, sheet, ctx, depth + 1), 2, ctx)?;
            generate(rows, cols, ctx, |row, col, ctx| {
                f.invoke(
                    [
                        Some(Value::Number((row + 1) as f64)),
                        Some(Value::Number((col + 1) as f64)),
                    ],
                    sheet,
                    ctx,
                    depth,
                )
            })
        }
        ("MAP", [inputs @ .., callback]) if (1..=253).contains(&inputs.len()) => {
            let mut arrays = Vec::with_capacity(inputs.len());
            let (mut rows, mut cols) = (1, 1);
            for input in inputs {
                let array = Matrix::new(evaluate_expr(input, sheet, ctx, depth + 1), ctx)?;
                rows = broadcast(rows, array.rows)?;
                cols = broadcast(cols, array.cols)?;
                arrays.push(array);
            }
            let f = function(
                evaluate_expr(callback, sheet, ctx, depth + 1),
                inputs.len(),
                ctx,
            )?;
            generate(rows, cols, ctx, |row, col, ctx| {
                let mut values = Vec::with_capacity(arrays.len());
                for array in &arrays {
                    let index = (row % array.rows) * array.cols + col % array.cols;
                    values.push(Some(copy_value(&array.values[index], ctx)?));
                }
                f.invoke(values, sheet, ctx, depth)
            })
        }
        ("BYROW" | "BYCOL", [input, callback]) => {
            let array = Matrix::new(evaluate_expr(input, sheet, ctx, depth + 1), ctx)?;
            let f = function(evaluate_expr(callback, sheet, ctx, depth + 1), 1, ctx)?;
            let by_row = name == "BYROW";
            let (rows, cols) = if by_row {
                (array.rows, 1)
            } else {
                (1, array.cols)
            };
            generate(rows, cols, ctx, |row, col, ctx| {
                let slice = array.slice(by_row, row + col, ctx)?;
                f.invoke([Some(slice)], sheet, ctx, depth)
            })
        }
        ("REDUCE" | "SCAN", [initial @ .., input, callback]) if initial.len() <= 1 => {
            let seed = initial
                .first()
                .filter(|expr| !matches!(expr, Expr::Missing))
                .map(|expr| evaluate_expr(expr, sheet, ctx, depth + 1));
            if seed.as_ref().is_some_and(contains_cycle_error) {
                return Err(Value::error(ERR_CYCLE));
            }
            let array = Matrix::new(evaluate_expr(input, sheet, ctx, depth + 1), ctx)?;
            let f = function(evaluate_expr(callback, sheet, ctx, depth + 1), 2, ctx)?;
            let scan = name == "SCAN";
            let mut output = if scan {
                reserve(array.rows, array.cols, ctx)?
            } else {
                Vec::new()
            };
            let mut acc = seed;
            for item in array.values {
                let next = match acc {
                    None => item,
                    Some(previous) => f.invoke([Some(previous), Some(item)], sheet, ctx, depth)?,
                };
                acc = Some(if scan {
                    let value = scalar_result(next)?;
                    output.push(copy_value(&value, ctx)?);
                    value
                } else {
                    next
                });
            }
            if scan {
                Ok(Value::Array {
                    rows: array.rows,
                    cols: array.cols,
                    values: output,
                    origin: None,
                })
            } else {
                acc.ok_or_else(|| Value::error(ERR_CALC))
            }
        }
        _ => Err(Value::error(ERR_VALUE)),
    }
}

fn dimension(value: Value) -> Result<usize> {
    let n = value.coerce_number().map_err(Value::Error)?;
    if n >= 1.0 && n.fract() == 0.0 && n <= MAX_SPILL_CELLS as f64 {
        Ok(n as usize)
    } else {
        Err(Value::error(ERR_VALUE))
    }
}

fn broadcast(a: usize, b: usize) -> Result<usize> {
    if a == b || a == 1 || b == 1 {
        Ok(a.max(b))
    } else {
        Err(Value::error(ERR_VALUE))
    }
}

struct Matrix {
    rows: usize,
    cols: usize,
    values: Vec<Value>,
}

impl Matrix {
    fn new(value: Value, ctx: &mut EvalContext<'_>) -> Result<Self> {
        if contains_cycle_error(&value) {
            return Err(Value::error(ERR_CYCLE));
        }
        let (rows, cols, values, _) = materialize_value_to_array(value, ctx)?;
        if rows == 0 || cols == 0 || rows.checked_mul(cols) != Some(values.len()) {
            return Err(Value::error(ERR_CALC));
        }
        Ok(Self { rows, cols, values })
    }

    fn slice(&self, by_row: bool, index: usize, ctx: &mut EvalContext<'_>) -> Result<Value> {
        let (rows, cols) = if by_row {
            (1, self.cols)
        } else {
            (self.rows, 1)
        };
        let mut values = reserve(rows, cols, ctx)?;
        for i in 0..rows * cols {
            let pos = if by_row {
                index * self.cols + i
            } else {
                i * self.cols + index
            };
            values.push(copy_value(&self.values[pos], ctx)?);
        }
        Ok(Value::Array {
            rows,
            cols,
            values,
            origin: None,
        })
    }
}

pub(super) fn reserve(rows: usize, cols: usize, ctx: &mut EvalContext<'_>) -> Result<Vec<Value>> {
    let total = rows.saturating_mul(cols);
    if total > MAX_SPILL_CELLS || !ctx.charge(total) || !ctx.charge_range_elements(total) {
        return Err(Value::error(ERR_VALUE));
    }
    Ok(Vec::with_capacity(total))
}

pub(super) fn aggregate(
    callee: Value,
    array: Value,
    sheet: usize,
    ctx: &mut EvalContext<'_>,
    depth: usize,
) -> Result<Value> {
    let f = function(callee, 1, ctx)?;
    scalar_result(f.invoke([Some(array)], sheet, ctx, depth)?)
}

// Each worksheet output position holds one value. A 1x1 array is fine;
// larger/empty arrays and unapplied functions cannot become nested cells.
fn scalar_result(value: Value) -> Result<Value> {
    match value {
        Value::Array {
            rows: 1,
            cols: 1,
            mut values,
            ..
        } => values.pop().ok_or_else(|| Value::error(ERR_CALC)),
        // Single-cell ranges have already become scalar references.
        Value::Lambda(_) | Value::Range(_) | Value::RangeRef { .. } | Value::Array { .. } => {
            Err(Value::error(ERR_CALC))
        }
        other => Ok(other.dereference()),
    }
}

fn generate<'a>(
    rows: usize,
    cols: usize,
    ctx: &mut EvalContext<'a>,
    mut cell: impl FnMut(usize, usize, &mut EvalContext<'a>) -> Result<Value>,
) -> Result<Value> {
    let mut values = reserve(rows, cols, ctx)?;
    for row in 0..rows {
        for col in 0..cols {
            let value = cell(row, col, ctx)?;
            values.push(scalar_result(value)?);
        }
    }
    Ok(Value::Array {
        rows,
        cols,
        values,
        origin: None,
    })
}
