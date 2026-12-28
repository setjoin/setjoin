//! Dynamic selection and stable ordering of whole rows or columns (X07).

use std::cmp::Ordering;
use std::collections::{hash_map::Entry, HashMap};

use super::{
    contains_cycle_error, evaluate_expr, malformed_arity_error, materialize_value_to_array,
    EvalContext, Expr, Value, ERR_CALC, ERR_CYCLE, ERR_VALUE,
};

#[derive(Clone, Copy, PartialEq)]
enum Axis {
    Rows,
    Columns,
}

pub(super) struct Grid {
    pub(super) rows: usize,
    pub(super) cols: usize,
    pub(super) cells: Vec<Value>,
}

fn invalid() -> Value {
    Value::error(ERR_VALUE)
}

impl Grid {
    pub(super) fn read(arg: Option<Value>, ctx: &mut EvalContext<'_>) -> Result<Self, Value> {
        let value = arg.ok_or_else(invalid)?;
        if matches!(value, Value::Empty) {
            return Err(invalid());
        }
        if let Some(error) = value.error_literal() {
            return Err(Value::error(error));
        }
        let (rows, cols, cells, _) = materialize_value_to_array(value, ctx)?;
        if cells.is_empty() {
            return Err(Value::error(ERR_CALC));
        }
        Ok(Self { rows, cols, cells })
    }

    fn vector_shape(value: &Value) -> Result<(usize, usize), Value> {
        if let Some(error) = value.error_literal() {
            return Err(Value::error(error));
        }
        // Check the extent before dense reads. An unrelated whole column is
        // a shape mismatch even when it would overflow at the spill anchor.
        let (rows, cols) = match value {
            Value::RangeRef { origin, .. } => (
                (origin.row_end - origin.row_start + 1) as usize,
                (origin.column_end - origin.column_start + 1) as usize,
            ),
            Value::Array { rows, cols, .. } => (*rows, *cols),
            Value::Empty => return Err(invalid()),
            _ => (1, 1),
        };
        if (rows != 1 && cols != 1) || rows.max(cols) > super::MAX_SPILL_CELLS {
            return Err(invalid());
        }
        Ok((rows, cols))
    }

    fn vector(&self, value: Value, ctx: &mut EvalContext<'_>) -> Result<(Axis, Vec<Value>), Value> {
        let (rows, cols) = Self::vector_shape(&value)?;
        let axis = if cols == 1 && rows == self.rows {
            Axis::Rows
        } else if rows == 1 && cols == self.cols {
            Axis::Columns
        } else {
            return Err(invalid());
        };
        let (_, _, cells, _) = materialize_value_to_array(value, ctx)?;
        Ok((axis, cells))
    }

    // Number of records and fields per record in the requested direction.
    fn dimensions(&self, axis: Axis) -> (usize, usize) {
        match axis {
            Axis::Rows => (self.rows, self.cols),
            Axis::Columns => (self.cols, self.rows),
        }
    }

    fn at(&self, axis: Axis, record: usize, field: usize) -> &Value {
        match axis {
            Axis::Rows => &self.cells[record * self.cols + field],
            Axis::Columns => &self.cells[field * self.cols + record],
        }
    }

    // Each index is selected at most once. Move the original values, including
    // their casing and errors, into a new row-major array without cloning text.
    fn select(
        mut self,
        axis: Axis,
        indices: &[usize],
        ctx: &mut EvalContext<'_>,
    ) -> Result<Value, Value> {
        if indices.is_empty() {
            return Err(Value::error(ERR_CALC));
        }
        let (rows, cols) = match axis {
            Axis::Rows => (indices.len(), self.cols),
            Axis::Columns => (self.rows, indices.len()),
        };
        let total = rows * cols;
        if !ctx.charge(total) || !ctx.charge_range_elements(total) {
            return Err(invalid());
        }
        let mut values = Vec::with_capacity(total);
        for r in 0..rows {
            for c in 0..cols {
                let offset = match axis {
                    Axis::Rows => indices[r] * self.cols + c,
                    Axis::Columns => r * self.cols + indices[c],
                };
                values.push(std::mem::replace(&mut self.cells[offset], Value::Empty));
            }
        }
        Ok(Self {
            rows,
            cols,
            cells: values,
        }
        .into_output())
    }

    // Apply spill semantics only after comparisons, including when FILTER
    // returns a fallback range. Nested consumers must see the same zeros.
    fn into_output(mut self) -> Value {
        for cell in &mut self.cells {
            if matches!(cell, Value::Empty) {
                *cell = Value::Number(0.0);
            }
        }
        if let [single] = self.cells.as_mut_slice() {
            // Scalar operators dereference this, while aggregates still
            // treat text, logicals and errors as items from a range.
            return Value::Reference(Box::new(std::mem::replace(single, Value::Empty)), None);
        }
        Value::Array {
            rows: self.rows,
            cols: self.cols,
            values: self.cells,
            origin: None,
        }
    }
}

pub(super) fn filter<'a>(
    args: &'a [Expr],
    sheet: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Value {
    if !(2..=3).contains(&args.len()) {
        return malformed_arity_error(args, sheet, ctx, depth);
    }
    let array = evaluate_expr(&args[0], sheet, ctx, depth + 1);
    let mask = evaluate_expr(&args[1], sheet, ctx, depth + 1);
    if contains_cycle_error(&array) || contains_cycle_error(&mask) {
        return Value::error(ERR_CYCLE);
    }
    if ctx.truncated {
        return invalid();
    }
    match filter_matches(array, mask, ctx) {
        Ok(Some(result)) => return result,
        Err(error) => return error,
        Ok(None) => {}
    }
    let value = match args.get(2) {
        None | Some(Expr::Missing) => return Value::error(ERR_CALC),
        Some(fallback) => evaluate_expr(fallback, sheet, ctx, depth + 1),
    };
    if !super::is_array_like(&value) && !matches!(value, Value::Reference(..)) {
        return value;
    }
    match Grid::read(Some(value), ctx) {
        Ok(grid) => grid.into_output(),
        Err(error) => error,
    }
}

fn filter_matches(
    array: Value,
    mask: Value,
    ctx: &mut EvalContext<'_>,
) -> Result<Option<Value>, Value> {
    let grid = Grid::read(Some(array), ctx)?;
    let (axis, mask) = grid.vector(mask, ctx)?;
    if !ctx.charge(mask.len()) {
        return Err(invalid());
    }
    let mut indices = Vec::new();
    for (index, value) in mask.into_iter().enumerate() {
        if value.coerce_bool().map_err(Value::Error)? {
            indices.push(index);
        }
    }
    if indices.is_empty() {
        return Ok(None);
    }
    grid.select(axis, &indices, ctx).map(Some)
}

// Equality uses the actual error code and keeps blank distinct from zero.
// Floating point inputs are finite. Normalize signed zero before hashing.
#[derive(PartialEq, Eq, Hash)]
pub(super) enum Key {
    Number(u64),
    Text(String),
    Logical(bool),
    Error(String),
    Blank,
}

impl Key {
    pub(super) fn new(
        value: &Value,
        ctx: &mut EvalContext<'_>,
        passes: usize,
    ) -> Result<Self, Value> {
        let units = match value {
            Value::Text(text) | Value::Error(text) => text.len().saturating_add(1),
            _ => 1,
        };
        if !ctx.charge(units.saturating_mul(passes)) {
            return Err(invalid());
        }
        match value {
            Value::Number(n) => Ok(Self::Number(if *n == 0.0 { 0 } else { n.to_bits() })),
            Value::Text(text) => Ok(Self::Text(text.to_lowercase())),
            Value::Bool(flag) => Ok(Self::Logical(*flag)),
            Value::Error(code) => Ok(Self::Error(code.clone())),
            Value::Empty => Ok(Self::Blank),
            _ => Err(invalid()),
        }
    }

    pub(super) fn compare(&self, other: &Self, descending: bool) -> Ordering {
        use Key::*;
        let order = match (self, other) {
            (Blank, Blank) | (Error(_), Error(_)) => Ordering::Equal,
            (Blank, _) => return Ordering::Greater,
            (_, Blank) => return Ordering::Less,
            (Number(a), Number(b)) => f64::from_bits(*a).total_cmp(&f64::from_bits(*b)),
            (Text(a), Text(b)) => a.cmp(b),
            (Logical(a), Logical(b)) => a.cmp(b),
            (Number(_), _) | (Text(_), Logical(_) | Error(_)) | (Logical(_), Error(_)) => {
                Ordering::Less
            }
            _ => Ordering::Greater,
        };
        if descending {
            order.reverse()
        } else {
            order
        }
    }
}

fn flag(arg: Option<Value>) -> Result<bool, Value> {
    match arg {
        None | Some(Value::Empty) => Ok(false),
        Some(value) => value.coerce_bool().map_err(Value::Error),
    }
}

fn axis(arg: Option<Value>) -> Result<Axis, Value> {
    Ok(if flag(arg)? {
        Axis::Columns
    } else {
        Axis::Rows
    })
}

pub(super) fn unique(args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Result<Value, Value> {
    if args.len() > 3 {
        return Err(invalid());
    }
    let mut args = args.into_iter();
    let grid = Grid::read(args.next(), ctx)?;
    let axis = axis(args.next())?;
    let once = flag(args.next())?;
    let (records, fields) = grid.dimensions(axis);
    if !ctx.charge_range_elements(grid.cells.len()) {
        return Err(invalid());
    }
    let mut first = HashMap::new();
    let mut keep = vec![false; records];
    for record in 0..records {
        let key = (0..fields)
            .map(|field| Key::new(grid.at(axis, record, field), ctx, 1))
            .collect::<Result<Vec<_>, _>>()?;
        match first.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(record);
                keep[record] = true;
            }
            Entry::Occupied(slot) if once => keep[*slot.get()] = false,
            Entry::Occupied(_) => {}
        }
    }
    let indices: Vec<_> = (0..records).filter(|&i| keep[i]).collect();
    grid.select(axis, &indices, ctx)
}

fn number_or_one(arg: Option<Value>) -> Result<f64, Value> {
    match arg {
        None | Some(Value::Empty) => Ok(1.0),
        Some(value) => value.coerce_number().map_err(Value::Error),
    }
}

fn sort_numbers(arg: Option<Value>, ctx: &mut EvalContext<'_>) -> Result<Vec<f64>, Value> {
    let value = match arg {
        Some(value) if super::is_array_like(&value) => value,
        scalar => return Ok(vec![number_or_one(scalar)?]),
    };
    Grid::vector_shape(&value)?;
    let (_, _, cells, _) = materialize_value_to_array(value, ctx)?;
    if cells.is_empty() || !ctx.charge(cells.len()) {
        return Err(invalid());
    }
    cells
        .into_iter()
        .map(|cell| cell.coerce_number().map_err(Value::Error))
        .collect()
}

struct SortKey {
    keys: Vec<Key>,
    descending: bool,
}

impl SortKey {
    fn new<'a>(
        values: impl ExactSizeIterator<Item = &'a Value>,
        order: f64,
        ctx: &mut EvalContext<'_>,
    ) -> Result<Self, Value> {
        let descending = match order {
            1.0 => false,
            -1.0 => true,
            _ => return Err(invalid()),
        };
        if !ctx.charge_range_elements(values.len()) {
            return Err(invalid());
        }
        // Precharge each key for construction and log-sized comparison work
        // even when every record ties. No conversion or allocation in sort_by.
        let passes = 1 + values.len().next_power_of_two().ilog2() as usize;
        let keys = values
            .map(|value| Key::new(value, ctx, passes))
            .collect::<Result<_, _>>()?;
        Ok(Self { keys, descending })
    }
}

fn sorted(
    grid: Grid,
    axis: Axis,
    keys: &[SortKey],
    ctx: &mut EvalContext<'_>,
) -> Result<Value, Value> {
    let (records, _) = grid.dimensions(axis);
    let mut indices: Vec<_> = (0..records).collect();
    indices.sort_by(|&a, &b| {
        for key in keys {
            let order = key.keys[a].compare(&key.keys[b], key.descending);
            if !order.is_eq() {
                return order;
            }
        }
        Ordering::Equal
    });
    grid.select(axis, &indices, ctx)
}

pub(super) fn sort(args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Result<Value, Value> {
    if args.len() > 4 {
        return Err(invalid());
    }
    let mut args = args.into_iter();
    let grid = Grid::read(args.next(), ctx)?;
    let indices = sort_numbers(args.next(), ctx)?;
    let order = args.next();
    let axis = axis(args.next())?;
    let (records, fields) = grid.dimensions(axis);
    if indices
        .iter()
        .any(|index| index.fract() != 0.0 || !(1.0..=fields as f64).contains(index))
    {
        return Err(invalid());
    }
    let orders = sort_numbers(order, ctx)?;
    if orders.len() != 1 && orders.len() != indices.len() {
        return Err(invalid());
    }
    // A single order (including the default) applies to every field.
    let mut keys = Vec::with_capacity(indices.len());
    for (index, &order) in indices.into_iter().zip(orders.iter().cycle()) {
        let field = index as usize - 1;
        let values = (0..records).map(|record| grid.at(axis, record, field));
        keys.push(SortKey::new(values, order, ctx)?);
    }
    sorted(grid, axis, &keys, ctx)
}

pub(super) fn sort_by(args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Result<Value, Value> {
    let mut args = args.into_iter();
    let grid = Grid::read(args.next(), ctx)?;
    let mut keys = Vec::new();
    let mut axis = None;
    while let Some(arg) = args.next() {
        let (direction, vector) = grid.vector(arg, ctx)?;
        if axis.is_some_and(|previous| previous != direction) {
            return Err(invalid());
        }
        axis = Some(direction);
        let order = number_or_one(args.next())?;
        keys.push(SortKey::new(vector.iter(), order, ctx)?);
    }
    sorted(grid, axis.ok_or_else(invalid)?, &keys, ctx)
}

#[cfg(test)]
mod tests {
    use crate::{CellAddr, CellValue, Workbook};

    #[test]
    fn sort_uses_keys_in_priority_order_on_both_axes() -> crate::Result<()> {
        for (formula, cols, expected) in [
            (
                "=SORT({2,1;1,2;1,3},{1,2},{1,-1})",
                2,
                [1., 3., 1., 2., 2., 1.],
            ),
            (
                "=SORT({2,1,1;1,2,3},{1;2},{1;-1},TRUE)",
                3,
                [1., 1., 2., 3., 2., 1.],
            ),
            ("=SORT({2,1;1,3;1,2},{1,2})", 2, [1., 2., 1., 3., 2., 1.]),
            ("=SORT({2,1;1,2;1,3},{1,2},-1)", 2, [2., 1., 1., 3., 1., 2.]),
        ] {
            let mut book = Workbook::new();
            let anchor = CellAddr::new(1, 1)?;
            book.set_formula(0, anchor, formula)?;
            book.recalculate()?;
            assert_eq!(
                book.spill_range(0, anchor).map(|s| (s.rows, s.cols)),
                Some((expected.len() as u32 / cols, cols)),
                "{formula}"
            );
            for (i, number) in expected.into_iter().enumerate() {
                let addr = CellAddr::new(i as u32 / cols + 1, i as u32 % cols + 1)?;
                assert_eq!(
                    book.effective_value(0, addr),
                    Some(&CellValue::Number(number)),
                    "{formula} at {addr}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn sort_rejects_invalid_vectors_and_propagates_key_errors() -> crate::Result<()> {
        for (formula, error) in [
            ("=SORT({2,1;1,2},{1,2},{1,-1,1})", "#VALUE!"),
            ("=SORT({2,1;1,2},{1,2;2,1})", "#VALUE!"),
            ("=SORT({2,1;1,2},A:A)", "#VALUE!"),
            ("=SORT({2,1;1,2},{1,3})", "#VALUE!"),
            ("=SORT({2,1;1,2},{1,2},{1,0})", "#VALUE!"),
            ("=SORT({2,1;1,2},{1,#N/A})", "#N/A"),
        ] {
            let mut book = Workbook::new();
            let anchor = CellAddr::new(2, 4)?;
            book.set_formula(0, anchor, formula)?;
            book.recalculate()?;
            assert_eq!(
                book.effective_value(0, anchor),
                Some(&CellValue::Error(error.into())),
                "{formula}"
            );
            assert!(book.spill_range(0, anchor).is_none(), "{formula}");
        }
        Ok(())
    }
}
