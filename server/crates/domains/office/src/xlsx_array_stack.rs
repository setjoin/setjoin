//! X08 Stage A (#1137). Check a captured spill against decoded cells and
//! integral controls, independently of workbook evaluation and placement.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::CellValue;
use std::borrow::Cow;
use std::sync::LazyLock;

/// Matches the spreadsheet engine's dense spill budget, including padding.
pub const MAX_OUTPUT_CELLS: usize = 65_536;

static NA: LazyLock<CellValue> = LazyLock::new(|| CellValue::Error("#N/A".into()));
static ZERO: CellValue = CellValue::Number(0.0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArrayError {
    Value,
    Calc,
    Num,
    /// A hard refusal, never a worksheet error that can pass verification.
    LimitExceeded,
}

/// A rectangular row-major view. A small slice can use a larger source.
#[derive(Clone, Copy, Debug)]
pub struct Array<'a> {
    rows: usize,
    cols: usize,
    cells: &'a [CellValue],
}

impl<'a> Array<'a> {
    pub fn new(rows: usize, cols: usize, cells: &'a [CellValue]) -> Result<Self, ArrayError> {
        if rows.checked_mul(cols) != Some(cells.len()) {
            return Err(ArrayError::Value);
        }
        if cells.is_empty() {
            return Err(ArrayError::Calc);
        }
        Ok(Self { rows, cols, cells })
    }

    fn at(self, row: usize, col: usize) -> Result<&'a CellValue, ArrayError> {
        if row >= self.rows || col >= self.cols {
            return Err(ArrayError::Value);
        }
        // The constructor established that the entire product fits.
        self.cells
            .get(row * self.cols + col)
            .ok_or(ArrayError::Value)
    }
}

/// Expected row-major output. Repeated selectors and padding borrow even
/// long text cells without duplicating their contents.
#[derive(Debug, PartialEq)]
pub struct Spill<'a> {
    rows: usize,
    cols: usize,
    cells: Vec<&'a CellValue>,
}

pub type Outcome<'a> = Result<Spill<'a>, ArrayError>;

impl<'a> Spill<'a> {
    /// Row count followed by column count.
    pub fn shape(&self) -> (usize, usize) {
        (self.rows, self.cols)
    }

    pub fn cells(&self) -> &[&'a CellValue] {
        &self.cells
    }

    fn padded(rows: usize, cols: usize, pad: &'a CellValue) -> Outcome<'a> {
        let size = rows
            .checked_mul(cols)
            .filter(|&size| size <= MAX_OUTPUT_CELLS)
            .ok_or(ArrayError::LimitExceeded)?;
        if size == 0 {
            return Err(ArrayError::Calc);
        }
        let pad = displayed(pad)?;
        let mut cells = Vec::new();
        cells
            .try_reserve_exact(size)
            .map_err(|_| ArrayError::LimitExceeded)?;
        cells.resize(size, pad);
        Ok(Self { rows, cols, cells })
    }

    fn put(&mut self, row: usize, col: usize, cell: &'a CellValue) -> Result<(), ArrayError> {
        if row >= self.rows || col >= self.cols {
            return Err(ArrayError::Value);
        }
        let slot = self
            .cells
            .get_mut(row * self.cols + col)
            .ok_or(ArrayError::Value)?;
        *slot = displayed(cell)?;
        Ok(())
    }
}

fn displayed(cell: &CellValue) -> Result<&CellValue, ArrayError> {
    check_finite(cell)?;
    Ok(match cell {
        CellValue::Empty => &ZERO,
        _ => cell,
    })
}

// Keep the spill borrowed, but compare dates as worksheet numbers.
fn comparable(cell: &CellValue) -> Cow<'_, CellValue> {
    match cell {
        CellValue::Date(date) => Cow::Owned(CellValue::Number(date.serial())),
        _ => Cow::Borrowed(cell),
    }
}

fn check_finite(cell: &CellValue) -> Result<(), ArrayError> {
    if matches!(comparable(cell).as_ref(), CellValue::Number(n) if !n.is_finite()) {
        return Err(ArrayError::Num);
    }
    Ok(())
}

/// Compare a complete capture, including the single error cell for a failed
/// formula. Text that looks like an error never matches an error cell.
pub fn verify(expected: Outcome<'_>, observed: Array<'_>) -> Result<bool, ArrayError> {
    // Validate the whole capture before shape or value comparisons can short-circuit.
    observed.cells.iter().try_for_each(check_finite)?;
    let literal = match expected {
        Ok(spill) => {
            let cells = spill.cells.into_iter().map(comparable);
            return Ok(spill.rows == observed.rows
                && spill.cols == observed.cols
                && cells.eq(observed.cells.iter().map(comparable)));
        }
        Err(ArrayError::Value) => "#VALUE!",
        Err(ArrayError::Calc) => "#CALC!",
        Err(ArrayError::Num) => "#NUM!",
        Err(ArrayError::LimitExceeded) => return Err(ArrayError::LimitExceeded),
    };
    Ok(matches!(observed.cells, [CellValue::Error(error)] if error == literal))
}

/// Select leading or trailing rows and columns. None leaves an axis intact.
pub fn take(input: Array<'_>, rows: Option<isize>, cols: Option<isize>) -> Outcome<'_> {
    slice(input, rows, cols, true)
}

/// Remove leading or trailing rows and columns. None leaves an axis intact.
pub fn drop(input: Array<'_>, rows: Option<isize>, cols: Option<isize>) -> Outcome<'_> {
    slice(input, rows, cols, false)
}

fn span(
    dim: usize,
    count: Option<isize>,
    take: bool,
) -> Result<std::ops::Range<usize>, ArrayError> {
    let Some(count) = count else {
        return Ok(0..dim);
    };
    if count == 0 {
        return Err(ArrayError::Value);
    }
    let n = count.unsigned_abs().min(dim);
    if !take && n == dim {
        return Err(ArrayError::Calc);
    }
    Ok(match (take, count > 0) {
        (true, true) => 0..n,
        (true, false) => dim - n..dim,
        (false, true) => n..dim,
        (false, false) => 0..dim - n,
    })
}

fn slice(input: Array<'_>, rows: Option<isize>, cols: Option<isize>, take: bool) -> Outcome<'_> {
    if rows.is_none() && cols.is_none() {
        return Err(ArrayError::Value);
    }
    let rows = span(input.rows, rows, take)?;
    let cols = span(input.cols, cols, take)?;
    let mut out = Spill::padded(rows.len(), cols.len(), &NA)?;
    for (r, row) in rows.enumerate() {
        for (c, col) in cols.clone().enumerate() {
            out.put(r, c, input.at(row, col)?)?;
        }
    }
    Ok(out)
}

fn index(dim: usize, selector: isize) -> Result<usize, ArrayError> {
    let n = selector.unsigned_abs();
    if n == 0 || n > dim {
        return Err(ArrayError::Value);
    }
    Ok(if selector > 0 { n - 1 } else { dim - n })
}

/// One-based selectors, in order, with -1 denoting the last row.
pub fn chooserows<'a>(input: Array<'a>, selectors: &[isize]) -> Outcome<'a> {
    if selectors.is_empty() {
        return Err(ArrayError::Value);
    }
    let mut out = Spill::padded(selectors.len(), input.cols, &NA)?;
    for (r, &selector) in selectors.iter().enumerate() {
        let row = index(input.rows, selector)?;
        for c in 0..input.cols {
            out.put(r, c, input.at(row, c)?)?;
        }
    }
    Ok(out)
}

/// One-based selectors, in order, with -1 denoting the last column.
pub fn choosecols<'a>(input: Array<'a>, selectors: &[isize]) -> Outcome<'a> {
    if selectors.is_empty() {
        return Err(ArrayError::Value);
    }
    let mut out = Spill::padded(input.rows, selectors.len(), &NA)?;
    for (c, &selector) in selectors.iter().enumerate() {
        let col = index(input.cols, selector)?;
        for r in 0..input.rows {
            out.put(r, c, input.at(r, col)?)?;
        }
    }
    Ok(out)
}

/// Append rows, padding shorter rows on the right with #N/A.
pub fn vstack<'a>(inputs: &[Array<'a>]) -> Outcome<'a> {
    stack(inputs, false)
}

/// Append columns, padding shorter columns below with #N/A.
pub fn hstack<'a>(inputs: &[Array<'a>]) -> Outcome<'a> {
    stack(inputs, true)
}

fn stack<'a>(inputs: &[Array<'a>], horizontal: bool) -> Outcome<'a> {
    if !(1..=255).contains(&inputs.len()) {
        return Err(ArrayError::Value);
    }
    let (mut rows, mut cols) = (0usize, 0usize);
    for input in inputs {
        if horizontal {
            rows = rows.max(input.rows);
            cols = cols
                .checked_add(input.cols)
                .ok_or(ArrayError::LimitExceeded)?;
        } else {
            rows = rows
                .checked_add(input.rows)
                .ok_or(ArrayError::LimitExceeded)?;
            cols = cols.max(input.cols);
        }
    }
    let mut out = Spill::padded(rows, cols, &NA)?;
    // Both offsets are partial sums of the checked dimensions above.
    let (mut top, mut left) = (0, 0);
    for input in inputs {
        for r in 0..input.rows {
            for c in 0..input.cols {
                out.put(top + r, left + c, input.at(r, c)?)?;
            }
        }
        if horizontal {
            left += input.cols;
        } else {
            top += input.rows;
        }
    }
    Ok(out)
}

/// Fill across each row, padding the last row to the requested width.
pub fn wraprows<'a>(input: Array<'a>, count: isize, pad: Option<&'a CellValue>) -> Outcome<'a> {
    wrap(input, count, pad, false)
}

/// Fill down each column, padding the last column to the requested height.
pub fn wrapcols<'a>(input: Array<'a>, count: isize, pad: Option<&'a CellValue>) -> Outcome<'a> {
    wrap(input, count, pad, true)
}

fn wrap<'a>(
    input: Array<'a>,
    count: isize,
    pad: Option<&'a CellValue>,
    columns: bool,
) -> Outcome<'a> {
    if input.rows != 1 && input.cols != 1 {
        return Err(ArrayError::Value);
    }
    if count < 1 {
        return Err(ArrayError::Num);
    }
    let count = count.unsigned_abs();
    let groups = input.cells.len().div_ceil(count);
    let (rows, cols) = if columns {
        (count, groups)
    } else {
        (groups, count)
    };
    let mut out = Spill::padded(rows, cols, pad.unwrap_or(&NA))?;
    for (i, cell) in input.cells.iter().enumerate() {
        let (group, offset) = (i / count, i % count);
        if columns {
            out.put(offset, group, cell)?;
        } else {
            out.put(group, offset, cell)?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ArrayError::{Calc, LimitExceeded, Num, Value};
    use CellValue::{Boolean, Empty, Error, Number, Text};

    fn grid(cols: usize, cells: &[CellValue]) -> Array<'_> {
        Array::new(cells.len() / cols, cols, cells).unwrap()
    }

    fn numbers(n: u32) -> Vec<CellValue> {
        (1..=n).map(|i| Number(f64::from(i))).collect()
    }

    fn check(result: Outcome<'_>, cols: usize, expected: &[CellValue]) {
        let spill = result.unwrap();
        assert_eq!(spill.shape(), (expected.len() / cols, cols));
        assert!(spill.cells().iter().copied().eq(expected));
        assert_eq!(verify(Ok(spill), grid(cols, expected)), Ok(true));
    }

    #[test]
    fn slices_count_from_either_end_and_preserve_omitted_axes() {
        let cells = numbers(6);
        let a = grid(3, &cells);
        check(take(a, Some(-1), Some(2)), 2, &[Number(4.), Number(5.)]);
        check(take(a, None, Some(-1)), 1, &[Number(3.), Number(6.)]);
        check(take(a, Some(isize::MAX), Some(isize::MIN)), 3, &cells);
        check(
            super::drop(a, Some(1), Some(-1)),
            2,
            &[Number(4.), Number(5.)],
        );
        check(super::drop(a, Some(-1), None), 3, &numbers(3));
        check(
            super::drop(a, None, Some(1)),
            2,
            &[Number(2.), Number(3.), Number(5.), Number(6.)],
        );
    }

    #[test]
    fn omitted_zero_and_exhausted_axes_are_distinct() {
        let cells = numbers(6);
        let a = grid(3, &cells);
        for (rows, cols) in [
            (None, None),
            (Some(0), None),
            (None, Some(0)),
            (Some(1), Some(0)),
        ] {
            assert_eq!(take(a, rows, cols), Err(Value));
            assert_eq!(super::drop(a, rows, cols), Err(Value));
        }
        assert_eq!(super::drop(a, Some(2), None), Err(Calc));
        assert_eq!(super::drop(a, None, Some(-3)), Err(Calc));
        assert_eq!(super::drop(a, Some(isize::MIN), None), Err(Calc));
    }

    #[test]
    fn selectors_are_one_based_and_keep_order_and_duplicates() {
        let cells = numbers(6);
        let a = grid(3, &cells);
        check(
            chooserows(a, &[-1, -2, 2]),
            3,
            &[4., 5., 6., 1., 2., 3., 4., 5., 6.].map(Number),
        );
        check(
            choosecols(a, &[3, -3, -1]),
            3,
            &[3., 1., 3., 6., 4., 6.].map(Number),
        );
        assert_eq!(chooserows(a, &[]), Err(Value));
        assert_eq!(choosecols(a, &[]), Err(Value));
        for i in [0, 4, -4, isize::MIN, isize::MAX] {
            assert_eq!(chooserows(a, &[1, i]), Err(Value));
            assert_eq!(choosecols(a, &[1, i]), Err(Value));
        }
    }

    #[test]
    fn stacks_pad_each_short_input_and_preserve_typed_source_errors() {
        let tall = [Boolean(true), Error("#DIV/0!".into())];
        let wide = [Empty, Text(String::new())];
        let single = [Text("#N/A".into())];
        let inputs = [grid(1, &tall), grid(2, &wide), grid(1, &single)];
        let na = || Error("#N/A".into());
        check(
            vstack(&inputs),
            2,
            &[
                Boolean(true),
                na(),
                Error("#DIV/0!".into()),
                na(),
                Number(0.),
                Text(String::new()),
                Text("#N/A".into()),
                na(),
            ],
        );
        check(
            hstack(&inputs),
            4,
            &[
                Boolean(true),
                Number(0.),
                Text(String::new()),
                Text("#N/A".into()),
                Error("#DIV/0!".into()),
                na(),
                na(),
                na(),
            ],
        );
        assert_eq!(hstack(&[]), Err(Value));
        assert_eq!(vstack(&[]), Err(Value));
        assert_eq!(vstack(&[grid(1, &single); 256]), Err(Value));
    }

    #[test]
    fn wraps_accept_either_vector_orientation_and_pad_only_the_last_group() {
        let cells = numbers(5);
        for a in [grid(1, &cells), grid(5, &cells)] {
            check(
                wraprows(a, 3, None),
                3,
                &[
                    Number(1.),
                    Number(2.),
                    Number(3.),
                    Number(4.),
                    Number(5.),
                    Error("#N/A".into()),
                ],
            );
            check(
                wrapcols(a, 2, Some(&Boolean(false))),
                3,
                &[
                    Number(1.),
                    Number(3.),
                    Number(5.),
                    Number(2.),
                    Number(4.),
                    Boolean(false),
                ],
            );
            check(wraprows(a, 5, Some(&Empty)), 5, &cells);
        }
        let one = [Number(1.)];
        check(
            wrapcols(grid(1, &one), 3, None),
            1,
            &[Number(1.), Error("#N/A".into()), Error("#N/A".into())],
        );
        check(
            wraprows(grid(1, &one), 2, Some(&Text("#N/A".into()))),
            2,
            &[Number(1.), Text("#N/A".into())],
        );
    }

    #[test]
    fn invalid_shapes_and_wrap_counts_fail_without_partial_output() {
        let cells = numbers(4);
        assert_eq!(Array::new(0, 2, &[]).unwrap_err(), Calc);
        assert_eq!(Array::new(2, 3, &cells).unwrap_err(), Value);
        assert_eq!(Array::new(usize::MAX, 2, &cells).unwrap_err(), Value);
        assert_eq!(wraprows(grid(2, &cells), 2, None), Err(Value));
        assert_eq!(wrapcols(grid(2, &cells), 2, None), Err(Value));
        for count in [0, -1, isize::MIN] {
            assert_eq!(wraprows(grid(1, &cells), count, None), Err(Num));
            assert_eq!(wrapcols(grid(4, &cells), count, None), Err(Num));
        }
    }

    #[test]
    fn cap_includes_repeats_and_padding_but_allows_small_slices_of_large_sources() {
        let cells = vec![Empty; MAX_OUTPUT_CELLS + 1];
        let a = grid(1, &cells);
        assert_eq!(take(a, Some(1), None).unwrap().cells, [&Number(0.)]);
        assert_eq!(take(a, Some(isize::MAX), None), Err(LimitExceeded));
        assert_eq!(
            super::drop(a, Some(-1), None).unwrap().cells.len(),
            MAX_OUTPUT_CELLS
        );
        let half = &cells[..MAX_OUTPUT_CELLS / 2 + 1];
        let tall = grid(1, half);
        let wide = grid(half.len(), half);
        assert_eq!(choosecols(tall, &[1, 1]), Err(LimitExceeded));
        assert_eq!(chooserows(wide, &[1, 1]), Err(LimitExceeded));
        assert_eq!(vstack(&[tall, wide]), Err(LimitExceeded));
        assert_eq!(hstack(&[wide, tall]), Err(LimitExceeded));
        let vector = grid(1, &cells[..MAX_OUTPUT_CELLS]);
        assert_eq!(wrapcols(vector, 3, None), Err(LimitExceeded));
        assert_eq!(wraprows(vector, isize::MAX, None), Err(LimitExceeded));
        assert_eq!(Spill::padded(usize::MAX, 2, &Empty), Err(LimitExceeded));
    }

    #[test]
    fn non_finite_numbers_fail_in_selected_cells_padding_and_captures() {
        let cells = numbers(2);
        let a = grid(2, &cells);
        for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let invalid = [Number(0.), Number(n)];
            let b = grid(2, &invalid);
            check(choosecols(b, &[1]), 1, &[Number(0.)]);
            assert_eq!(choosecols(b, &[2]), Err(Num));
            assert_eq!(wraprows(a, 3, Some(&Number(n))), Err(Num));
            assert_eq!(verify(take(a, Some(1), None), b), Err(Num));
            assert_eq!(verify(Err(Num), grid(1, &[Number(n)])), Err(Num));
        }
    }

    #[test]
    fn dates_compare_as_numeric_serials_in_sources_padding_and_captures() {
        let date = CellValue::Date(setjoin_spreadsheet::ExcelDate::from_serial(42.5).unwrap());
        let dates = grid(1, std::slice::from_ref(&date));
        let cells = [Number(42.5), Number(42.5)];
        let serials = grid(2, &cells);
        assert_eq!(verify(wraprows(dates, 2, Some(&date)), serials), Ok(true));
        assert_eq!(verify(choosecols(serials, &[1]), dates), Ok(true));
        let truncated = [Number(42.)];
        assert_eq!(
            verify(choosecols(dates, &[1]), grid(1, &truncated)),
            Ok(false)
        );
    }

    #[test]
    fn verification_compares_shape_types_and_exact_error_literals() {
        let cells = numbers(2);
        let a = grid(1, &cells);
        assert_eq!(verify(take(a, Some(2), None), grid(2, &cells)), Ok(false));
        assert_eq!(verify(chooserows(a, &[2, 1]), a), Ok(false));
        for (error, literal) in [(Value, "#VALUE!"), (Calc, "#CALC!"), (Num, "#NUM!")] {
            assert_eq!(
                verify(Err(error), grid(1, &[Error(literal.into())])),
                Ok(true)
            );
            assert_eq!(
                verify(Err(error), grid(1, &[Text(literal.into())])),
                Ok(false)
            );
            assert_eq!(
                verify(Err(error), grid(1, &[Error("#N/A".into())])),
                Ok(false)
            );
        }
        assert_eq!(verify(Err(LimitExceeded), a), Err(LimitExceeded));
    }
}
