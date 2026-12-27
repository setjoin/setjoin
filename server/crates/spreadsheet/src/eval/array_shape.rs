//! X08 worksheet functions. Only the final result is placed on the grid by C04.
use super::{
    lookup_cell_value, value_work_units, CellAddr, CellValue, EvalContext, Value, ERR_CALC, ERR_NA,
    ERR_NAME, ERR_NUM, ERR_VALUE, MAX_SPILL_CELLS,
};

type Args = std::vec::IntoIter<Value>;
type ShapeResult<T> = Result<T, Value>;

fn invalid() -> Value {
    Value::error(ERR_VALUE)
}

pub(super) fn arity(name: &str) -> Option<std::ops::RangeInclusive<usize>> {
    let name = name.strip_prefix("_XLFN.").unwrap_or(name);
    let arity = match name {
        "CHOOSECOLS" | "CHOOSEROWS" => 2..=255,
        "DROP" | "TAKE" | "WRAPCOLS" | "WRAPROWS" => 2..=3,
        "EXPAND" => 2..=4,
        "HSTACK" | "VSTACK" => 1..=255,
        "TOCOL" | "TOROW" => 1..=3,
        "TRANSPOSE" => 1..=1,
        _ => return None,
    };
    Some(arity)
}

pub(super) fn evaluate(
    name: &str,
    args: Vec<Value>,
    ctx: &mut EvalContext<'_>,
) -> ShapeResult<Value> {
    let arity = arity(name).ok_or_else(|| Value::error(ERR_NAME))?;
    let name = name.strip_prefix("_XLFN.").unwrap_or(name);
    if !arity.contains(&args.len()) {
        return Err(invalid());
    }
    let mut args = args.into_iter();
    let input = Grid::new(args.next().ok_or_else(invalid)?)?;
    match name {
        "CHOOSECOLS" | "CHOOSEROWS" => choose(input, args, name == "CHOOSECOLS", ctx),
        "DROP" | "TAKE" => slice(input, args, name == "TAKE", ctx),
        "EXPAND" => expand(input, args, ctx),
        "HSTACK" | "VSTACK" => stack(input, args, name == "HSTACK", ctx),
        "TOCOL" | "TOROW" => flatten(input, args, name == "TOCOL", ctx),
        "TRANSPOSE" => build(input.cols, input.rows, ctx, |r, c, ctx| input.at(c, r, ctx)),
        "WRAPCOLS" | "WRAPROWS" => wrap(input, args, name == "WRAPCOLS", ctx),
        _ => Err(Value::error(ERR_NAME)),
    }
}

// RangeRef.items is sparse. Read by coordinate from the calculation overlay so
// holes keep their positions and TAKE(A:A,2) only materializes two cells.
struct Grid {
    rows: usize,
    cols: usize,
    source: Value,
}

impl Grid {
    fn new(source: Value) -> ShapeResult<Self> {
        let source = source.dereference();
        let (rows, cols) = match &source {
            Value::RangeRef { origin, .. } => (
                (origin.row_end - origin.row_start + 1) as usize,
                (origin.column_end - origin.column_start + 1) as usize,
            ),
            Value::Array { rows, cols, .. } => (*rows, *cols),
            _ => (1, 1),
        };
        if rows == 0 || cols == 0 {
            return Err(Value::error(ERR_CALC));
        }
        Ok(Self { rows, cols, source })
    }

    fn at(&self, row: usize, col: usize, ctx: &mut EvalContext<'_>) -> ShapeResult<Value> {
        match &self.source {
            Value::RangeRef { origin, .. } => {
                let addr = CellAddr::new(
                    origin.row_start + row as u32,
                    origin.column_start + col as u32,
                )
                .map_err(|_| invalid())?;
                let cell = lookup_cell_value(ctx.workbook, ctx.overlay, origin.sheet, addr)
                    .map_err(Value::error)?;
                if let CellValue::Text(text) | CellValue::Error(text) = cell {
                    if !ctx.charge_text(text) {
                        return Err(invalid());
                    }
                }
                Ok(Value::from_cell_value(cell))
            }
            Value::Array { values, .. } => copy_cell(&values[row * self.cols + col], ctx),
            scalar => copy_cell(scalar, ctx),
        }
    }

    fn linear_at(&self, index: usize, ctx: &mut EvalContext<'_>) -> ShapeResult<Value> {
        self.at(index / self.cols, index % self.cols, ctx)
    }
}

fn copy_cell(cell: &Value, ctx: &mut EvalContext<'_>) -> ShapeResult<Value> {
    // Duplicate selectors and padding can amplify a single long string.
    if matches!(
        cell,
        Value::Array { .. } | Value::RangeRef { .. } | Value::Range(_)
    ) || !ctx.charge(value_work_units(cell))
    {
        return Err(invalid());
    }
    Ok(cell.clone())
}

fn check_size(rows: usize, cols: usize, ctx: &mut EvalContext<'_>) -> ShapeResult<usize> {
    let total = rows.saturating_mul(cols);
    if total > MAX_SPILL_CELLS {
        // A resource limit must survive IFERROR and abort the entire calculation.
        ctx.budget.value_elements_remaining = 0;
        ctx.truncated = true;
        ctx.budget.mark_truncated();
        return Err(invalid());
    }
    Ok(total)
}

fn reserve(rows: usize, cols: usize, ctx: &mut EvalContext<'_>) -> ShapeResult<Vec<Value>> {
    let total = check_size(rows, cols, ctx)?;
    if !ctx.charge(total) || !ctx.charge_range_elements(total) {
        return Err(invalid());
    }
    Ok(Vec::with_capacity(total))
}

fn array(rows: usize, cols: usize, values: Vec<Value>) -> Value {
    if rows == 1 && cols == 1 {
        // Scalar consumers can dereference the cell. Aggregates retain reference
        // semantics and an explicit blank stays distinct from an omitted argument.
        return Value::Reference(
            Box::new(values.into_iter().next().unwrap_or(Value::Empty)),
            None,
        );
    }
    Value::Array {
        rows,
        cols,
        values,
        origin: None,
    }
}

fn build(
    rows: usize,
    cols: usize,
    ctx: &mut EvalContext<'_>,
    mut cell: impl FnMut(usize, usize, &mut EvalContext<'_>) -> ShapeResult<Value>,
) -> ShapeResult<Value> {
    let mut values = reserve(rows, cols, ctx)?;
    for r in 0..rows {
        for c in 0..cols {
            values.push(cell(r, c, ctx)?);
        }
    }
    Ok(array(rows, cols, values))
}

fn integer(value: Value) -> ShapeResult<f64> {
    let n = value.coerce_number().map_err(Value::Error)?;
    if n.fract() != 0.0 {
        return Err(invalid());
    }
    Ok(n)
}

fn optional(arg: Option<Value>) -> Option<Value> {
    arg.filter(|v| !matches!(v, Value::Empty))
}

fn pad(arg: Option<Value>) -> Value {
    optional(arg).map_or_else(|| Value::error(ERR_NA), Value::dereference)
}

fn choose(input: Grid, args: Args, columns: bool, ctx: &mut EvalContext<'_>) -> ShapeResult<Value> {
    let (dim, other) = if columns {
        (input.cols, input.rows)
    } else {
        (input.rows, input.cols)
    };
    let mut indices = Vec::new();
    for arg in args {
        let selector = Grid::new(arg)?;
        if selector.rows > 1 && selector.cols > 1 {
            return Err(invalid());
        }
        let count = selector.rows.max(selector.cols);
        check_size(other, indices.len().saturating_add(count), ctx)?;
        if !ctx.charge(count) || !ctx.charge_range_elements(count) {
            return Err(invalid());
        }
        for i in 0..count {
            let n = integer(selector.linear_at(i, ctx)?)?;
            if n == 0.0 || n.abs() > dim as f64 {
                return Err(invalid());
            }
            indices.push(if n > 0.0 {
                n as usize - 1
            } else {
                dim - (-n) as usize
            });
        }
    }
    if columns {
        build(input.rows, indices.len(), ctx, |r, c, ctx| {
            input.at(r, indices[c], ctx)
        })
    } else {
        build(indices.len(), input.cols, ctx, |r, c, ctx| {
            input.at(indices[r], c, ctx)
        })
    }
}

fn span(arg: Option<Value>, dim: usize, take: bool) -> ShapeResult<(usize, usize)> {
    let Some(arg) = arg else {
        return Ok((0, dim));
    };
    let n = integer(arg)?;
    if n == 0.0 {
        return Err(invalid());
    }
    let count = (n.abs() as usize).min(dim);
    let len = if take { count } else { dim - count };
    if len == 0 {
        return Err(Value::error(ERR_CALC));
    }
    let start = if take == (n > 0.0) { 0 } else { dim - len };
    Ok((start, len))
}

fn slice(input: Grid, mut args: Args, take: bool, ctx: &mut EvalContext<'_>) -> ShapeResult<Value> {
    let row_arg = optional(args.next());
    let col_arg = optional(args.next());
    if row_arg.is_none() && col_arg.is_none() {
        return Err(invalid());
    }
    let (row, rows) = span(row_arg, input.rows, take)?;
    let (col, cols) = span(col_arg, input.cols, take)?;
    build(rows, cols, ctx, |r, c, ctx| input.at(row + r, col + c, ctx))
}

fn expand(input: Grid, mut args: Args, ctx: &mut EvalContext<'_>) -> ShapeResult<Value> {
    let rows = optional(args.next())
        .map(integer)
        .transpose()?
        .map_or(input.rows, |n| n as usize);
    let cols = optional(args.next())
        .map(integer)
        .transpose()?
        .map_or(input.cols, |n| n as usize);
    if rows < input.rows || cols < input.cols {
        return Err(invalid());
    }
    let padding = pad(args.next());
    build(rows, cols, ctx, |r, c, ctx| {
        if r < input.rows && c < input.cols {
            input.at(r, c, ctx)
        } else {
            copy_cell(&padding, ctx)
        }
    })
}

fn stack(
    first: Grid,
    args: Args,
    horizontal: bool,
    ctx: &mut EvalContext<'_>,
) -> ShapeResult<Value> {
    let mut inputs = vec![first];
    for arg in args {
        inputs.push(Grid::new(arg)?);
    }
    let (mut rows, mut cols) = (0usize, 0usize);
    for input in &inputs {
        if horizontal {
            rows = rows.max(input.rows);
            cols = cols.saturating_add(input.cols);
        } else {
            rows = rows.saturating_add(input.rows);
            cols = cols.max(input.cols);
        }
    }
    let mut values = reserve(rows, cols, ctx)?;
    values.resize(rows * cols, Value::Empty);
    let mut offset = 0;
    for input in inputs {
        let (height, width) = if horizontal {
            (rows, input.cols)
        } else {
            (input.rows, cols)
        };
        for r in 0..height {
            for c in 0..width {
                values[offset + r * cols + c] = if r < input.rows && c < input.cols {
                    input.at(r, c, ctx)?
                } else {
                    Value::error(ERR_NA)
                };
            }
        }
        offset += if horizontal { width } else { height * cols };
    }
    Ok(array(rows, cols, values))
}

fn flatten(
    input: Grid,
    mut args: Args,
    column: bool,
    ctx: &mut EvalContext<'_>,
) -> ShapeResult<Value> {
    let ignore = optional(args.next())
        .map(integer)
        .transpose()?
        .unwrap_or(0.0);
    if !(0.0..=3.0).contains(&ignore) {
        return Err(invalid());
    }
    let ignore = ignore as u8;
    let by_col = optional(args.next())
        .map(Value::coerce_bool)
        .transpose()
        .map_err(Value::Error)?
        .unwrap_or(false);
    let mut values = match input.source {
        // Sparse items already have row order. For a vector both scans agree.
        // Ignore-blanks can thus compact a whole column without a dense copy.
        Value::RangeRef { items, .. }
            if ignore & 1 != 0 && (!by_col || input.cols == 1 || input.rows == 1) =>
        {
            if !ctx.charge(items.len()) {
                return Err(invalid());
            }
            items
        }
        _ => {
            let mut values = reserve(input.rows, input.cols, ctx)?;
            for i in 0..input.rows * input.cols {
                values.push(if by_col {
                    input.at(i % input.rows, i / input.rows, ctx)?
                } else {
                    input.linear_at(i, ctx)?
                });
            }
            values
        }
    };
    values.retain(|cell| match cell {
        Value::Empty => ignore & 1 == 0,
        Value::Error(_) => ignore & 2 == 0,
        _ => true,
    });
    if values.is_empty() {
        return Err(Value::error(ERR_CALC));
    }
    check_size(values.len(), 1, ctx)?;
    let (rows, cols) = if column {
        (values.len(), 1)
    } else {
        (1, values.len())
    };
    Ok(array(rows, cols, values))
}

fn wrap(
    input: Grid,
    mut args: Args,
    columns: bool,
    ctx: &mut EvalContext<'_>,
) -> ShapeResult<Value> {
    if input.rows > 1 && input.cols > 1 {
        return Err(invalid());
    }
    let n = integer(args.next().ok_or_else(invalid)?)?;
    if n < 1.0 {
        return Err(Value::error(ERR_NUM));
    }
    let count = n as usize;
    let len = input.rows.max(input.cols);
    let groups = len.div_ceil(count);
    let (rows, cols) = if columns {
        (count, groups)
    } else {
        (groups, count)
    };
    let padding = pad(args.next());
    build(rows, cols, ctx, |r, c, ctx| {
        let index = if columns { c * rows + r } else { r * cols + c };
        if index < len {
            input.linear_at(index, ctx)
        } else {
            copy_cell(&padding, ctx)
        }
    })
}
