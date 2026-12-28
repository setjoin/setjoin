//! Group an in-memory, headerless table without creating or refreshing a workbook.
//! Axis items, filters and numeric results follow the [worksheet pivot](crate::pivot)
//! conventions. Invalid input (including NaN and infinity) fails the whole request.
//! Arithmetic overflow in a result produces the spreadsheet error `#NUM!`.
//!
//! Inputs support up to 100,000 records, 128 fields, 16 distinct axis/filter
//! fields and 32 measures. Selected row and column labels share a 16 MiB
//! text budget across records. Exceeding a budget returns [`Error::LimitExceeded`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::pivot::{Item, PivotGrid, Selection, MAX_FIELDS, MAX_RECORDS};
use crate::sum::CompensatedSum;
use crate::{CellValue, Error, Result};

/// Maximum number of distinct row tuples after filtering.
pub const MAX_ROWS: usize = crate::pivot::MAX_ITEMS;
/// Maximum number of distinct column tuples after filtering.
pub const MAX_COLUMNS: usize = 8_192;
/// Includes all measures, both total margins and the grand total, even for sparse data.
pub const MAX_CELLS: usize = 500_000;
const MAX_AXIS_FIELDS: usize = 16;
const MAX_MEASURES: usize = 32;
const MAX_KEY_BYTES: usize = 16 * 1024 * 1024;

/// Count includes every nonblank cell, including empty strings and errors.
/// CountNums counts only numbers and date serials. The other functions skip
/// nonnumeric values and propagate the first spreadsheet error in source order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Aggregation {
    Sum,
    Count,
    Average,
    Min,
    Max,
    CountNums,
}

/// All field positions are zero-based. Row and column fields form ordered
/// tuples. Filters intersect and may also select fields outside those tuples.
#[derive(Clone, Debug, Default)]
pub struct PivotSpec {
    pub rows: Vec<usize>,
    pub columns: Vec<usize>,
    pub filters: BTreeMap<usize, Selection>,
    /// Output order. One field may supply several different measures.
    pub values: Vec<(usize, Aggregation)>,
}

/// The sorted keys of each margin are the corresponding axis labels.
/// An unused axis has one empty tuple when at least one record matches.
/// Absent intersections have no entry. All vectors follow [`PivotSpec::values`].
#[derive(Clone, Debug, PartialEq)]
pub struct PivotResult {
    pub cells: PivotGrid,
    pub row_totals: BTreeMap<Vec<Item>, Vec<CellValue>>,
    pub column_totals: BTreeMap<Vec<Item>, Vec<CellValue>>,
    pub grand_total: Vec<CellValue>,
}

fn limit(what: &str) -> Error {
    Error::LimitExceeded(format!("pivot {what}"))
}

impl PivotSpec {
    fn validate(&self, width: usize) -> Result<()> {
        if self.values.is_empty() {
            return Err(Error::Invalid("pivot needs a measure".into()));
        }
        if self.values.len() > MAX_MEASURES {
            return Err(limit("measures"));
        }
        let mut axes = BTreeSet::new();
        for &field in self.rows.iter().chain(&self.columns) {
            if !axes.insert(field) {
                return Err(Error::Invalid("duplicate pivot axis field".into()));
            }
            if axes.len() > MAX_AXIS_FIELDS {
                return Err(limit("axis fields"));
            }
        }
        for &field in self.filters.keys() {
            axes.insert(field);
            if axes.len() > MAX_AXIS_FIELDS {
                return Err(limit("axis fields"));
            }
        }
        if axes.iter().any(|&i| i >= width) || self.values.iter().any(|&(i, _)| i >= width) {
            return Err(Error::Invalid("pivot field outside source".into()));
        }
        Ok(())
    }

    fn matches(&self, record: &[CellValue]) -> Result<bool> {
        for (&field, selection) in &self.filters {
            let item = Item::new(value_at(record, field)?.clone())?;
            if !selection.allows(&item) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn value_at(record: &[CellValue], field: usize) -> Result<&CellValue> {
    record
        .get(field)
        .ok_or_else(|| Error::Invalid("pivot field outside source".into()))
}

fn key(
    record: &[CellValue],
    fields: &[usize],
    captions: &mut [BTreeSet<Item>],
) -> Result<Vec<Item>> {
    fields
        .iter()
        .map(|&field| {
            let item = Item::new(value_at(record, field)?.clone())?;
            Ok(item.canonical(&mut captions[field]))
        })
        .collect()
}

// A filtered record can supply the first spelling of a selected label.
// Restrict that lookup to selected text so discarded labels cannot build
// an unbounded dictionary or consume the selected-key budget.
fn selected_records(
    records: &[Vec<CellValue>],
    spec: &PivotSpec,
    width: usize,
    mut bytes_left: usize,
) -> Result<(Vec<bool>, Vec<BTreeSet<Item>>)> {
    let mut selected = Vec::with_capacity(records.len());
    let mut wanted = vec![BTreeSet::new(); width];
    let mut saw_filtered = false;
    for record in records {
        if record.len() != width {
            return Err(Error::Invalid("ragged pivot source".into()));
        }
        for value in record {
            value.validate()?;
        }
        let matches = spec.matches(record)?;
        selected.push(matches);
        if !matches {
            saw_filtered = true;
            continue;
        }
        for &field in spec.rows.iter().chain(&spec.columns) {
            let value = value_at(record, field)?;
            let CellValue::Text(text) = value else {
                continue;
            };
            // Charge the original UTF-8 bytes on every occurrence.
            bytes_left = bytes_left
                .checked_sub(text.len())
                .ok_or_else(|| limit("axis text"))?;
            if saw_filtered && !text.is_empty() {
                let labels = &mut wanted[field];
                Item::new(value.clone())?.canonical(labels);
                // Each distinct label requires at least one output tuple.
                if spec.rows.contains(&field) {
                    check_size(labels.len(), 1, spec.values.len())?;
                } else {
                    check_size(1, labels.len(), spec.values.len())?;
                }
            }
        }
    }
    Ok((selected, wanted))
}

fn projected_len<T>(axis: &BTreeMap<Vec<Item>, T>, key: &[Item]) -> Result<usize> {
    axis.len()
        .checked_add(usize::from(!axis.contains_key(key)))
        .ok_or_else(|| limit("axis size"))
}

fn check_size(rows: usize, columns: usize, measures: usize) -> Result<()> {
    if rows > MAX_ROWS {
        return Err(limit("row keys"));
    }
    if columns > MAX_COLUMNS {
        return Err(limit("column keys"));
    }
    let cells = rows
        .checked_add(1)
        .and_then(|r| r.checked_mul(columns.checked_add(1)?))
        .and_then(|n| n.checked_mul(measures));
    if cells.is_none_or(|n| n > MAX_CELLS) {
        return Err(limit("output cells"));
    }
    Ok(())
}

#[derive(Clone, Default)]
struct Accumulator<'a> {
    count: u32,
    sum: CompensatedSum,
    extreme: f64,
    error: Option<&'a str>,
}

impl<'a> Accumulator<'a> {
    fn push(&mut self, function: Aggregation, value: &'a CellValue) -> Result<()> {
        let number = match value {
            CellValue::Number(n) => Some(*n),
            CellValue::Date(date) => Some(date.serial()),
            CellValue::Error(error) => {
                self.error.get_or_insert(error);
                None
            }
            CellValue::Text(_) | CellValue::Boolean(_) => None,
            CellValue::Empty => return Ok(()),
        };
        if let Some(n) = number {
            match function {
                Aggregation::Sum | Aggregation::Average => self.sum.add(n),
                Aggregation::Min if self.count == 0 || n < self.extreme => self.extreme = n,
                Aggregation::Max if self.count == 0 || n > self.extreme => self.extreme = n,
                _ => {}
            }
        } else if function != Aggregation::Count {
            return Ok(());
        }
        self.count = self.count.checked_add(1).ok_or_else(|| limit("count"))?;
        Ok(())
    }

    fn finish(self, function: Aggregation) -> CellValue {
        if matches!(function, Aggregation::Count | Aggregation::CountNums) {
            return CellValue::Number(f64::from(self.count));
        }
        if let Some(error) = self.error {
            return CellValue::Error(error.into());
        }
        let result = match function {
            Aggregation::Average if self.count == 0 => return CellValue::Error("#DIV/0!".into()),
            Aggregation::Average => self.sum.total() / f64::from(self.count),
            Aggregation::Min | Aggregation::Max => self.extreme,
            _ => self.sum.total(),
        };
        if result.is_finite() {
            CellValue::Number(result)
        } else {
            CellValue::Error("#NUM!".into())
        }
    }
}

/// Aggregate rectangular records in source order. Each field retains its first
/// source spelling, including records that filters exclude from the totals.
/// Totals consume the original observations, so averages are weighted correctly.
/// Empty or fully filtered input returns empty maps and a grand total of zero
/// for each measure except Average, which yields `#DIV/0!`.
pub fn aggregate(records: &[Vec<CellValue>], spec: &PivotSpec) -> Result<PivotResult> {
    let width = records.first().map_or(MAX_FIELDS, Vec::len);
    if width > MAX_FIELDS || records.len() > MAX_RECORDS {
        return Err(limit("source dimensions"));
    }
    spec.validate(width)?;
    let (selected, wanted) = selected_records(records, spec, width, MAX_KEY_BYTES)?;
    let mut captions = vec![BTreeSet::new(); width];
    let measures = spec.values.len();
    let empty = || vec![Accumulator::default(); measures];
    let mut rows = BTreeMap::new();
    let mut columns = BTreeMap::new();
    let mut cells = BTreeMap::new();
    let mut grand = empty();
    for (record, matches) in records.iter().zip(selected) {
        if !matches {
            for &field in spec.rows.iter().chain(&spec.columns) {
                let value = value_at(record, field)?;
                if !wanted[field].is_empty() && matches!(value, CellValue::Text(_)) {
                    let item = Item::new(value.clone())?;
                    if item.pivot_match(&wanted[field]).is_some() {
                        item.canonical(&mut captions[field]);
                    }
                }
            }
            continue;
        }
        let row = key(record, &spec.rows, &mut captions)?;
        let column = key(record, &spec.columns, &mut captions)?;
        check_size(
            projected_len(&rows, &row)?,
            projected_len(&columns, &column)?,
            measures,
        )?;
        let row_total = rows.entry(row.clone()).or_insert_with(empty);
        let column_total = columns.entry(column.clone()).or_insert_with(empty);
        let cell = cells.entry((row, column)).or_insert_with(empty);
        for group in [cell, row_total, column_total, &mut grand] {
            for (acc, &(field, function)) in group.iter_mut().zip(&spec.values) {
                acc.push(function, value_at(record, field)?)?;
            }
        }
    }

    let finish = |group: Vec<Accumulator<'_>>| {
        group
            .into_iter()
            .zip(&spec.values)
            .map(|(acc, &(_, function))| acc.finish(function))
            .collect()
    };
    Ok(PivotResult {
        cells: cells.into_iter().map(|(k, v)| (k, finish(v))).collect(),
        row_totals: rows.into_iter().map(|(k, v)| (k, finish(v))).collect(),
        column_totals: columns.into_iter().map(|(k, v)| (k, finish(v))).collect(),
        grand_total: finish(grand),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ExcelDate;
    use Aggregation::{Average, Count, CountNums, Max, Min, Sum};
    use CellValue::{Boolean, Date, Empty, Number, Text};

    fn all_measures() -> PivotSpec {
        PivotSpec {
            values: [Sum, Count, Average, Min, Max, CountNums]
                .map(|op| (0, op))
                .into(),
            ..PivotSpec::default()
        }
    }

    #[test]
    fn sparse_axes_filters_and_weighted_totals() -> Result<()> {
        let spec = PivotSpec {
            rows: vec![0, 1],
            columns: vec![2],
            filters: BTreeMap::from([
                (
                    3,
                    Selection::Include(BTreeSet::from([Item::new(Boolean(true))?])),
                ),
                (1, Selection::Exclude(BTreeSet::from([Item::new(Empty)?]))),
            ]),
            values: vec![(4, Sum), (4, Average), (5, Max)],
        };
        let line = |name: &str, q, active, amount, units| {
            vec![
                Text("A".into()),
                Text(name.into()),
                Number(q),
                Boolean(active),
                Number(amount),
                Number(units),
            ]
        };
        let records = vec![
            line("z", 10., true, 12., 3.),
            line("a", 2., true, 2., 5.),
            line("a", 2., true, 4., 1.),
            line("a", 10., true, 9., 2.),
            line("b", 1., false, 99., 99.),
            line("", 1., true, 99., 99.),
        ];
        let report = aggregate(&records, &spec)?;
        let a = vec![Item::new(Text("A".into()))?, Item::new(Text("a".into()))?];
        let z = vec![Item::new(Text("A".into()))?, Item::new(Text("z".into()))?];
        let q2 = vec![Item::new(Number(2.))?];
        let q10 = vec![Item::new(Number(10.))?];
        assert_eq!(report.row_totals.keys().collect::<Vec<_>>(), [&a, &z]);
        assert_eq!(report.column_totals.keys().collect::<Vec<_>>(), [&q2, &q10]);
        assert_eq!(report.cells.len(), 3);
        assert!(!report.cells.contains_key(&(z, q2.clone())));
        assert_eq!(
            report.cells[&(a.clone(), q2)],
            [Number(6.), Number(3.), Number(5.)]
        );
        assert_eq!(report.row_totals[&a], [Number(15.), Number(5.), Number(5.)]);
        assert_eq!(
            report.column_totals[&q10],
            [Number(21.), Number(10.5), Number(3.)]
        );
        assert_eq!(report.grand_total, [Number(27.), Number(6.75), Number(5.)]);
        Ok(())
    }

    #[test]
    fn counts_distinguish_blanks_text_booleans_and_serial_dates() -> Result<()> {
        let data = [
            vec![Empty],
            vec![Text(String::new())],
            vec![Text("42".into())],
            vec![Boolean(false)],
            vec![Number(-2.)],
            vec![Date(ExcelDate::from_serial(8.)?)],
        ];
        let result = aggregate(&data, &all_measures())?;
        assert_eq!(result.grand_total, [6., 5., 3., -2., 8., 2.].map(Number));
        assert_eq!(result.cells[&(vec![], vec![])], result.grand_total);
        Ok(())
    }

    #[test]
    fn typed_keys_merge_signed_zeros_blanks_and_text_case_variants() -> Result<()> {
        let data = [
            Text("0".into()),
            Number(-0.),
            Empty,
            Number(0.),
            Text(String::new()),
            Text("Zero".into()),
            Text("ZERO".into()),
        ]
        .map(|v| vec![v, Number(1.)]);
        let spec = PivotSpec {
            rows: vec![0],
            values: vec![(1, Count)],
            ..PivotSpec::default()
        };
        let result = aggregate(&data, &spec)?;
        assert_eq!(result.row_totals.len(), 4);
        assert_eq!(
            result.row_totals[&vec![Item::new(Number(0.))?]],
            [Number(2.)]
        );
        assert_eq!(result.row_totals[&vec![Item::new(Empty)?]], [Number(2.)]);
        assert_eq!(
            result.row_totals[&vec![Item::new(Text("Zero".into()))?]],
            [Number(2.)]
        );
        assert_eq!(result.column_totals[&vec![]], [Number(7.)]);
        Ok(())
    }

    #[test]
    fn no_matches_and_empty_source_have_the_same_grand_total() -> Result<()> {
        let spec = PivotSpec {
            filters: BTreeMap::from([(0, Selection::Include(BTreeSet::new()))]),
            ..all_measures()
        };
        let report = aggregate(&[], &spec)?;
        assert_eq!(report, aggregate(&[vec![Number(1.)]], &spec)?);
        assert!(matches!(
            aggregate(&[vec![Number(f64::NAN)]], &spec),
            Err(Error::Invalid(_))
        ));
        assert!(report.cells.is_empty());
        assert!(report.row_totals.is_empty());
        assert!(report.column_totals.is_empty());
        assert_eq!(
            report.grand_total,
            [
                Number(0.),
                Number(0.),
                CellValue::Error("#DIV/0!".into()),
                Number(0.),
                Number(0.),
                Number(0.)
            ]
        );
        Ok(())
    }

    #[test]
    fn errors_propagate_in_source_order_except_for_counts() -> Result<()> {
        let first = CellValue::Error("#REF!".into());
        let data = [
            vec![first.clone()],
            vec![Number(2.)],
            vec![CellValue::Error("#N/A".into())],
        ];
        let result = aggregate(&data, &all_measures())?;
        assert_eq!(
            result.grand_total,
            [
                first.clone(),
                Number(3.),
                first.clone(),
                first.clone(),
                first,
                Number(1.)
            ]
        );
        Ok(())
    }

    #[test]
    fn compensated_sum_and_overflow_are_local_to_the_measure() -> Result<()> {
        let data = [1e16, 1., -1e16].map(|n| vec![Number(n)]);
        let result = aggregate(&data, &all_measures())?;
        assert_eq!(result.grand_total.first(), Some(&Number(1.)));
        let result = aggregate(
            &[vec![Number(f64::MAX)], vec![Number(f64::MAX)]],
            &all_measures(),
        )?;
        let error = CellValue::Error("#NUM!".into());
        assert_eq!(
            result.grand_total,
            [
                error.clone(),
                Number(2.),
                error,
                Number(f64::MAX),
                Number(f64::MAX),
                Number(2.)
            ]
        );
        Ok(())
    }

    #[test]
    fn invalid_records_and_fields_are_rejected() {
        for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(matches!(
                aggregate(&[vec![Number(n)]], &all_measures()),
                Err(Error::Invalid(_))
            ));
        }
        let records = [vec![Number(1.)]];
        assert!(aggregate(&records, &PivotSpec::default()).is_err());
        assert!(aggregate(&[vec![Empty], vec![]], &all_measures()).is_err());
        let mut spec = all_measures();
        spec.rows.push(usize::MAX);
        assert!(aggregate(&records, &spec).is_err());
        spec.rows = vec![0];
        spec.columns = vec![0];
        assert!(aggregate(&records, &spec).is_err());
    }

    #[test]
    fn label_budget_is_shared_across_axes_and_counts_utf8_bytes() -> Result<()> {
        let spec = PivotSpec {
            rows: vec![0],
            columns: vec![1],
            filters: BTreeMap::from([(2, Selection::Include([Item::new(Boolean(true))?].into()))]),
            values: vec![(2, Count)],
        };
        let data = [
            vec![Text("excluded".into()), Text("É".into()), Boolean(false)],
            vec![Text("abc".into()), Text("é".into()), Boolean(true)],
            vec![Text("ABC".into()), Text("É".into()), Boolean(true)],
        ];
        let (selected, wanted) = selected_records(&data, &spec, 3, 10)?;
        assert_eq!(selected, [false, true, true]);
        assert_eq!(wanted[0].len(), 1);
        assert_eq!(wanted[1].len(), 1);
        let report = aggregate(&data, &spec)?;
        let row = vec![Item::new(Text("abc".into()))?];
        let column = vec![Item::new(Text("É".into()))?];
        assert_eq!(report.cells[&(row, column)], [Number(2.)]);
        assert!(matches!(
            selected_records(&data, &spec, 3, 9),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn caps_include_margins_and_all_measures_even_for_sparse_inputs() -> Result<()> {
        check_size(MAX_ROWS, 1, 1)?;
        check_size(1, MAX_COLUMNS, 1)?;
        assert!(check_size(MAX_ROWS + 1, 1, 1).is_err());
        assert!(check_size(1, MAX_COLUMNS + 1, 1).is_err());
        check_size(499, 499, 2)?;
        assert!(check_size(500, 499, 2).is_err());
        let spec = PivotSpec {
            rows: vec![0],
            columns: vec![1],
            values: vec![(0, Sum), (0, Count)],
            ..PivotSpec::default()
        };
        let data: Vec<_> = (0..500).map(|i| vec![Number(f64::from(i)); 2]).collect();
        assert!(matches!(
            aggregate(&data, &spec),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }
}
