//! X07 Stage A reference results for decoded, row-major arrays. No workbook
//! evaluation, spill placement or I/O. A scalar is a one-row, one-column array.
#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::{hash_map::Entry, HashMap};

pub use setjoin_spreadsheet::CellValue;
use setjoin_spreadsheet::{
    array_formula_budget_cap::ArrayFormulaBudgetCap, is_supported_error, LimitProfile,
    MAX_TEXT_UNITS,
};

pub type Array = Vec<Vec<CellValue>>;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// A worksheet error, including an error propagated from a mask.
    Formula(String),
    /// Refuse the entire operation without returning a partial spill.
    LimitExceeded,
}

fn invalid() -> Error {
    Error::Formula("#VALUE!".into())
}

fn empty() -> Error {
    Error::Formula("#CALC!".into())
}

/// A single SORTBY vector. Use 1 for ascending or -1 for descending.
#[derive(Debug, Clone, Copy)]
pub struct SortKey<'a> {
    pub by_array: &'a [Vec<CellValue>],
    pub order: i8,
}

const PROFILE: LimitProfile = LimitProfile::EXCEL_LTSC_2024;
const MAX_TEXT_BYTES: usize = 16 * 1024 * 1024;

// Charge all operands together, even when many keys borrow the same vector.
#[derive(Default)]
struct Budget {
    cells: usize,
    bytes: usize,
}

impl Budget {
    fn read<'a>(&mut self, rows: &'a [Vec<CellValue>]) -> Result<Grid<'a>, Error> {
        let cols = rows.first().ok_or_else(empty)?.len();
        let count = rows.len().checked_mul(cols).ok_or(Error::LimitExceeded)?;
        let caps = ArrayFormulaBudgetCap::default();
        self.cells = self.cells.saturating_add(count);
        if rows.len() > caps.max_spill_cells
            || cols > PROFILE.max_columns as usize
            || count > caps.max_spill_cells
            || self.cells > caps.max_sheet_cells
        {
            return Err(Error::LimitExceeded);
        }
        if rows.iter().any(|row| row.len() != cols) {
            return Err(invalid());
        }
        if cols == 0 {
            return Err(empty());
        }
        for cell in rows.iter().flatten() {
            match cell {
                CellValue::Number(n) if !n.is_finite() => {
                    return Err(Error::Formula("#NUM!".into()));
                }
                CellValue::Text(s) | CellValue::Error(s) => {
                    self.bytes = self.bytes.saturating_add(s.len());
                    if self.bytes > MAX_TEXT_BYTES || s.encode_utf16().count() > MAX_TEXT_UNITS {
                        return Err(Error::LimitExceeded);
                    }
                    if matches!(cell, CellValue::Error(_)) && !is_supported_error(s) {
                        return Err(invalid());
                    }
                }
                _ => {}
            }
        }
        Ok(Grid { rows, cols })
    }
}

#[derive(Clone, Copy)]
struct Grid<'a> {
    rows: &'a [Vec<CellValue>],
    cols: usize,
}

impl<'a> Grid<'a> {
    // Check vector extent before reading cells. A short or long vector must
    // never truncate a selection or be mistaken for a resource failure.
    fn vector_axis(self, vector: &[Vec<CellValue>]) -> Result<bool, Error> {
        if vector.len() == self.rows.len() && vector.iter().all(|row| row.len() == 1) {
            Ok(false)
        } else if matches!(vector, [row] if row.len() == self.cols) {
            Ok(true)
        } else {
            Err(invalid())
        }
    }

    fn dimensions(self, by_col: bool) -> (usize, usize) {
        if by_col {
            (self.cols, self.rows.len())
        } else {
            (self.rows.len(), self.cols)
        }
    }

    fn cell(self, by_col: bool, record: usize, field: usize) -> Result<&'a CellValue, Error> {
        let (r, c) = if by_col {
            (field, record)
        } else {
            (record, field)
        };
        self.rows
            .get(r)
            .and_then(|row| row.get(c))
            .ok_or_else(invalid)
    }

    // Every result is a subset or permutation of one capped grid. Convert
    // blanks only here so they remain distinct from zero in comparisons.
    fn select(self, by_col: bool, indices: &[usize]) -> Result<Array, Error> {
        let (records, fields) = self.dimensions(by_col);
        if indices.is_empty() {
            return Err(empty());
        }
        if indices.len() > records {
            return Err(Error::LimitExceeded);
        }
        if by_col {
            (0..fields)
                .map(|r| {
                    indices
                        .iter()
                        .map(|&c| self.cell(true, c, r).map(output))
                        .collect()
                })
                .collect()
        } else {
            indices
                .iter()
                .map(|&r| {
                    (0..fields)
                        .map(|c| self.cell(false, r, c).map(output))
                        .collect()
                })
                .collect()
        }
    }
}

fn output(cell: &CellValue) -> CellValue {
    match cell {
        CellValue::Empty => CellValue::Number(0.0),
        CellValue::Date(date) => CellValue::Number(date.serial()),
        other => other.clone(),
    }
}

/// FILTER selects rows with an R×1 mask or columns with a 1×C mask.
/// Only a valid mask with no matches consults the optional fallback.
pub fn filter(
    array: &[Vec<CellValue>],
    include: &[Vec<CellValue>],
    if_empty: Option<&[Vec<CellValue>]>,
) -> Result<Array, Error> {
    let mut budget = Budget::default();
    let grid = budget.read(array)?;
    let by_col = grid.vector_axis(include)?;
    budget.read(include)?;
    let mut indices = Vec::new();
    for (i, cell) in include.iter().flatten().enumerate() {
        let keep = match cell {
            CellValue::Boolean(b) => *b,
            CellValue::Number(n) => *n != 0.0,
            CellValue::Date(date) => date.serial() != 0.0,
            CellValue::Empty => false,
            CellValue::Text(_) => return Err(invalid()),
            CellValue::Error(code) => return Err(Error::Formula(code.clone())),
        };
        if keep {
            indices.push(i);
        }
    }
    if indices.is_empty() {
        let fallback = budget.read(if_empty.ok_or_else(empty)?)?;
        return Ok(fallback
            .rows
            .iter()
            .map(|row| row.iter().map(output).collect())
            .collect());
    }
    grid.select(by_col, &indices)
}

#[derive(PartialEq, Eq, Hash)]
enum Key<'a> {
    Number(u64),
    Text(String),
    Logical(bool),
    Error(&'a str),
    Blank,
}

impl<'a> Key<'a> {
    fn new(cell: &'a CellValue) -> Self {
        let number = |n: f64| Self::Number(if n == 0.0 { 0 } else { n.to_bits() });
        match cell {
            CellValue::Number(n) => number(*n),
            CellValue::Date(date) => number(date.serial()),
            CellValue::Text(s) => Self::Text(s.to_lowercase()),
            CellValue::Boolean(b) => Self::Logical(*b),
            CellValue::Error(code) => Self::Error(code),
            CellValue::Empty => Self::Blank,
        }
    }

    // Error codes distinguish UNIQUE records but tie in both sorts.
    fn compare(&self, other: &Self, order: i8) -> Ordering {
        use Key::*;
        let cmp = match (self, other) {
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
        if order == -1 {
            cmp.reverse()
        } else {
            cmp
        }
    }
}

/// UNIQUE preserves first occurrence order and compares complete records.
/// With exactly_once, all copies of any repeated record disappear.
pub fn unique(array: &[Vec<CellValue>], by_col: bool, exactly_once: bool) -> Result<Array, Error> {
    let grid = Budget::default().read(array)?;
    let (records, fields) = grid.dimensions(by_col);
    let mut groups = HashMap::new();
    let mut first = Vec::new();
    for i in 0..records {
        let key = (0..fields)
            .map(|field| grid.cell(by_col, i, field).map(Key::new))
            .collect::<Result<Vec<_>, _>>()?;
        match groups.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(first.len());
                first.push(Some(i));
            }
            Entry::Occupied(entry) if exactly_once => {
                *first.get_mut(*entry.get()).ok_or_else(invalid)? = None;
            }
            Entry::Occupied(_) => {}
        }
    }
    let indices: Vec<_> = first.into_iter().flatten().collect();
    grid.select(by_col, &indices)
}

/// SORT uses a one-based column index, or row index when moving columns.
/// The default worksheet arguments are 1, 1, false.
pub fn sort(
    array: &[Vec<CellValue>],
    sort_index: usize,
    sort_order: i8,
    by_col: bool,
) -> Result<Array, Error> {
    let grid = Budget::default().read(array)?;
    let (_, fields) = grid.dimensions(by_col);
    if !(1..=fields).contains(&sort_index) {
        return Err(invalid());
    }
    sorted(grid, by_col, &[(grid, sort_index - 1, sort_order)])
}

/// SORTBY takes key vectors in decreasing priority. Every key must select
/// the same axis, even for square arrays.
pub fn sort_by(array: &[Vec<CellValue>], keys: &[SortKey<'_>]) -> Result<Array, Error> {
    let mut budget = Budget::default();
    let grid = budget.read(array)?;
    let by_col = grid.vector_axis(keys.first().ok_or_else(invalid)?.by_array)?;
    if keys.len() > (PROFILE.max_arguments - 1) / 2 {
        return Err(Error::LimitExceeded);
    }
    let mut fields = Vec::with_capacity(keys.len());
    for key in keys {
        if grid.vector_axis(key.by_array)? != by_col {
            return Err(invalid());
        }
        fields.push((budget.read(key.by_array)?, 0, key.order));
    }
    sorted(grid, by_col, &fields)
}

fn sorted(grid: Grid<'_>, by_col: bool, fields: &[(Grid<'_>, usize, i8)]) -> Result<Array, Error> {
    if fields.iter().any(|&(_, _, order)| !matches!(order, 1 | -1)) {
        return Err(invalid());
    }
    let (records, _) = grid.dimensions(by_col);
    let mut keyed = Vec::with_capacity(records);
    for i in 0..records {
        let keys = fields
            .iter()
            .map(|&(source, field, _)| source.cell(by_col, i, field).map(Key::new))
            .collect::<Result<Vec<_>, _>>()?;
        keyed.push((i, keys));
    }
    keyed.sort_by(|(_, left), (_, right)| {
        for ((a, b), &(_, _, order)) in left.iter().zip(right).zip(fields) {
            let cmp = a.compare(b, order);
            if !cmp.is_eq() {
                return cmp;
            }
        }
        Ordering::Equal
    });
    let indices: Vec<_> = keyed.into_iter().map(|(i, _)| i).collect();
    grid.select(by_col, &indices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use CellValue::{Boolean as B, Empty, Error as E, Number as N, Text as T};

    fn column(values: &[i32]) -> Array {
        values.iter().map(|&n| vec![N(f64::from(n))]).collect()
    }

    fn key(by_array: &[Vec<CellValue>], order: i8) -> SortKey<'_> {
        SortKey { by_array, order }
    }

    #[test]
    fn filter_whole_records_and_skip_unused_fallback() {
        let data = vec![
            vec![N(1.), Empty, N(3.)],
            vec![E("#N/A".into()), N(5.), N(6.)],
        ];
        let unused = vec![vec![N(f64::NAN)]];
        assert_eq!(
            filter(&data, &[vec![B(true)], vec![Empty]], Some(&unused)),
            Ok(vec![vec![N(1.), N(0.), N(3.)]])
        );
        assert_eq!(
            filter(&data, &[vec![N(-2.), N(0.), B(true)]], None),
            Ok(vec![vec![N(1.), N(3.)], vec![E("#N/A".into()), N(6.)]])
        );
    }

    #[test]
    fn filter_fallback_requires_a_valid_empty_selection() {
        let data = column(&[1, 2]);
        let none = column(&[0, 0]);
        let fallback = vec![vec![T("none".into()), Empty]];
        assert_eq!(
            filter(&data, &none, None),
            Err(Error::Formula("#CALC!".into()))
        );
        assert_eq!(
            filter(&data, &none, Some(&fallback)),
            Ok(vec![vec![T("none".into()), N(0.)]])
        );
        assert_eq!(
            filter(
                &data,
                &[vec![B(true)], vec![E("#REF!".into())]],
                Some(&fallback)
            ),
            Err(Error::Formula("#REF!".into()))
        );
        assert_eq!(
            filter(
                &data,
                &[vec![N(0.)], vec![T("yes".into())]],
                Some(&fallback)
            ),
            Err(Error::Formula("#VALUE!".into()))
        );
    }

    #[test]
    fn masks_and_all_keys_must_match_exactly() {
        let data = vec![vec![N(1.), N(2.)]; 3];
        let valid = column(&[1, 2, 3]);
        let value = Err(Error::Formula("#VALUE!".into()));
        for bad in [
            vec![],
            column(&[1, 2]),
            column(&[1, 2, 3, 4]),
            vec![vec![N(1.)]],
            vec![vec![N(1.); 3]],
            vec![vec![N(1.); 2]; 3],
            vec![vec![N(1.)], vec![], vec![N(3.)]],
        ] {
            assert_eq!(filter(&data, &bad, Some(&valid)), value);
            assert_eq!(sort_by(&data, &[key(&valid, 1), key(&bad, -1)]), value);
        }
        let horizontal = vec![vec![N(1.), N(2.)]];
        assert_eq!(
            sort_by(&data, &[key(&valid, 1), key(&horizontal, 1)]),
            value
        );
        assert_eq!(sort_by(&data, &[]), value);
        assert_eq!(sort_by(&data, &[key(&valid, 0)]), value);
    }

    #[test]
    fn sort_is_stable_in_both_directions_and_blanks_stay_last() -> Result<(), Error> {
        let keys = vec![
            vec![Empty],
            vec![T("z".into())],
            vec![E("#N/A".into())],
            vec![B(false)],
            vec![N(2.)],
            vec![T("Z".into())],
            vec![E("#REF!".into())],
            vec![N(-1.)],
            vec![Empty],
        ];
        let ids = column(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let data: Array = ids
            .iter()
            .zip(&keys)
            .map(|(id, k)| [id.clone(), k.clone()].concat())
            .collect();
        for (order, expected) in [
            (1, [8, 5, 2, 6, 4, 3, 7, 1, 9]),
            (-1, [3, 7, 4, 2, 6, 5, 8, 1, 9]),
        ] {
            let mut sorted = sort(&data, 2, order, false)?;
            for row in &mut sorted {
                row.truncate(1);
            }
            assert_eq!(sorted, column(&expected));
            assert_eq!(sort_by(&ids, &[key(&keys, order)]), Ok(sorted));
        }
        Ok(())
    }

    #[test]
    fn sort_columns_by_one_based_row_and_reject_invalid_arguments() {
        let data = vec![vec![N(10.), N(20.), N(30.)], vec![N(1.), N(3.), N(1.)]];
        assert_eq!(
            sort(&data, 2, -1, true),
            Ok(vec![
                vec![N(20.), N(10.), N(30.)],
                vec![N(3.), N(1.), N(1.)]
            ])
        );
        for (index, order, by_col) in [
            (0, 1, false),
            (4, 1, false),
            (3, 1, true),
            (1, 0, true),
            (1, 2, false),
        ] {
            assert_eq!(
                sort(&data, index, order, by_col),
                Err(Error::Formula("#VALUE!".into()))
            );
        }
    }

    #[test]
    fn sortby_breaks_ties_in_priority_order_then_preserves_input_order() {
        let rows = column(&[1, 2, 3, 4, 5]);
        let a = column(&[1, 1, 1, 1, 0]);
        let b = column(&[2, 1, 2, 2, 1]);
        let c = column(&[3, 1, 2, 2, 1]);
        assert_eq!(
            sort_by(&rows, &[key(&a, 1), key(&b, -1), key(&c, 1)]),
            Ok(column(&[5, 3, 4, 1, 2]))
        );
        let cols = vec![vec![N(1.), N(2.), N(3.)], vec![N(4.), N(5.), N(6.)]];
        let primary = vec![vec![N(2.), N(1.), N(1.)]];
        let secondary = vec![vec![N(0.), N(1.), N(2.)]];
        assert_eq!(
            sort_by(&cols, &[key(&primary, 1), key(&secondary, -1)]),
            Ok(vec![vec![N(3.), N(2.), N(1.)], vec![N(6.), N(5.), N(4.)]])
        );
    }

    #[test]
    fn unique_preserves_types_and_first_spelling_before_spill_conversion() {
        let data = vec![
            vec![T("Écho".into())],
            vec![N(-0.)],
            vec![B(false)],
            vec![T("éCHO".into())],
            vec![N(0.)],
            vec![Empty],
            vec![T("".into())],
            vec![E("#N/A".into())],
            vec![E("#REF!".into())],
            vec![E("#N/A".into())],
        ];
        assert_eq!(
            unique(&data, false, false),
            Ok(vec![
                vec![T("Écho".into())],
                vec![N(0.)],
                vec![B(false)],
                vec![N(0.)],
                vec![T("".into())],
                vec![E("#N/A".into())],
                vec![E("#REF!".into())]
            ])
        );
        assert_eq!(
            unique(&data, false, true),
            Ok(vec![
                vec![B(false)],
                vec![N(0.)],
                vec![T("".into())],
                vec![E("#REF!".into())]
            ])
        );
    }

    #[test]
    fn unique_compares_whole_columns_and_drops_every_repetition() {
        let data = vec![
            vec![N(1.), N(1.), N(1.), N(1.)],
            vec![N(3.), N(4.), N(3.), N(3.)],
        ];
        assert_eq!(
            unique(&data, true, false),
            Ok(vec![vec![N(1.), N(1.)], vec![N(3.), N(4.)]])
        );
        assert_eq!(unique(&data, true, true), Ok(column(&[1, 4])));
        assert_eq!(
            unique(&column(&[1, 1]), false, true),
            Err(Error::Formula("#CALC!".into()))
        );
    }

    #[test]
    fn nested_results_compare_complete_rows_after_blank_conversion() -> Result<(), Error> {
        let data = vec![
            vec![N(2.), Empty],
            vec![N(2.), N(1.)],
            vec![N(2.), N(0.)],
            vec![N(3.), N(4.)],
        ];
        let filtered = filter(&data, &column(&[1, 1, 1, 0]), None)?;
        let distinct = unique(&filtered, false, false)?;
        assert_eq!(
            sort(&distinct, 2, -1, false)?,
            vec![vec![N(2.), N(1.)], vec![N(2.), N(0.)]]
        );
        assert_eq!(unique(&filtered, false, true)?, vec![vec![N(2.), N(1.)]]);
        Ok(())
    }

    #[test]
    fn nonfinite_data_masks_keys_and_used_fallbacks_fail_before_comparison() {
        let data = column(&[1, 2]);
        for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let bad = vec![vec![N(0.)], vec![N(n)]];
            let num = Err(Error::Formula("#NUM!".into()));
            assert_eq!(sort(&bad, 1, 1, false), num);
            assert_eq!(sort_by(&data, &[key(&bad, 1)]), num);
            assert_eq!(unique(&bad, false, false), num);
            assert_eq!(filter(&data, &bad, None), num);
            assert_eq!(filter(&data, &column(&[0, 0]), Some(&bad)), num);
        }
    }

    #[test]
    fn bounded_spills_include_fallbacks_and_reject_ragged_grids() {
        let mut data = vec![vec![N(1.); 256]; 256];
        let mask = vec![vec![B(true)]; 256];
        assert_eq!(filter(&data, &mask, None).as_ref(), Ok(&data));
        data.push(vec![N(1.); 256]);
        assert_eq!(sort(&data, 1, 1, false), Err(Error::LimitExceeded));
        assert_eq!(
            filter(&column(&[1]), &column(&[0]), Some(&data)),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            unique(&[vec![T("x".repeat(MAX_TEXT_UNITS + 1))]], false, false),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            sort(&[vec![N(1.)], vec![]], 1, 1, false),
            Err(Error::Formula("#VALUE!".into()))
        );
        assert_eq!(
            unique(&[], false, false),
            Err(Error::Formula("#CALC!".into()))
        );
    }

    #[test]
    fn sortby_charges_reused_keys_and_checks_extent_before_size() {
        let data = column(&[1, 2]);
        let too_wide = vec![vec![Empty; 16_385]];
        assert_eq!(
            sort_by(&data, &[key(&too_wide, 1)]),
            Err(Error::Formula("#VALUE!".into()))
        );
        assert_eq!(sort(&too_wide, 1, 1, false), Err(Error::LimitExceeded));

        let records = vec![vec![N(1.)]; 8_000];
        let keys = vec![key(&records, 1); 125];
        assert_eq!(sort_by(&records, &keys), Err(Error::LimitExceeded));
    }
}
